//! A tree stop's freeze of a cgroup leaf around its send, through the public calls on a `.contain()`
//! child: the CGROUP lane, as root.

use std::io::{BufRead as _, Write as _};
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::child::front_cgroup_tests::WithoutCap;
use crate::containment::cgroup::parse_frozen;
use crate::containment::cgroup::test_support::{freeze_as_another_party, FuseServer};
use crate::containment::TreeDrain;
use crate::stop::SendOutcome;
use crate::test_child::{command, Console};
use crate::test_groups::{cgroup, Group};
use crate::wait::block_probe::{on_each_block, WaitObject};
use crate::Containment;

/// What the leaf's own `cgroup.freeze` holds.
fn freeze_file(leaf: &Path) -> String {
    let read = std::fs::read_to_string(leaf.join("cgroup.freeze")).expect("read cgroup.freeze");
    read.trim().to_owned()
}

/// Whether the kernel reports every member of the leaf frozen.
fn frozen(leaf: &Path) -> bool {
    let events = std::fs::read_to_string(leaf.join("cgroup.events")).expect("read cgroup.events");
    parse_frozen(&events).expect("cgroup.events has a frozen key")
}

/// Whether `pid` has a `SIGTERM` pending, for itself or its thread group.
fn term_pending(pid: u32) -> bool {
    use crate::child::spawn::fork_exec::fork_exec_tests::signal_mask;
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).expect("the member's status");
    let pending = signal_mask(&status, "SigPnd:") | signal_mask(&status, "ShdPnd:");
    pending & (1 << (libc::SIGTERM - 1)) != 0
}

/// The leaf of a child the call contained in a cgroup.
fn leaf_of(child: &crate::Child) -> PathBuf {
    assert_eq!(child.containment(), Containment::CgroupV2);
    let leaf = child.tree.cgroup_leaf_for_test().expect("a cgroup leaf");
    leaf.path().to_owned()
}

/// Sets the mode of `path`.
fn chmod(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
}

/// This thread logged `marker` in exactly one record since `mark`, at `level`.
#[track_caller]
fn assert_logged_once(mark: usize, marker: &str, level: log::Level) {
    let records = crate::log_capture::records_since_on_current_thread(mark, marker);
    assert!(
        matches!(records.as_slice(), [(logged, _)] if *logged == level),
        "{marker:?} logged once, at {level}: {records:#?}"
    );
}

/// Moves `pid` into the leaf at `leaf`.
fn move_into(leaf: &Path, pid: u32) {
    std::fs::write(leaf.join("cgroup.procs"), pid.to_string()).expect("move the process into the leaf");
}

/// `cmd` runs the server's writer: a member whose write the server holds, so the leaf cannot reach
/// `frozen 1` until the server answers.
fn run_writer(cmd: &mut crate::Command, server: &FuseServer) {
    let writer = server.writer();
    cmd.arg(writer.get_program()).args(writer.get_args());
    cmd.stdin(crate::Stdio::pipe()).expect("set stdin pipe");
    cmd.contain();
}

/// A contained child whose root waits in a write `server` holds; `stdin` keeps the writer's `cat` once
/// its write is answered. The fields drop in order: the server first, which ends the write, so that the
/// child's drop, which waits for its leaf to drain, ends too when a test fails.
struct Stuck<C, S> {
    server: FuseServer,
    _stdin: S,
    child: C,
}

/// A [`Stuck`] child, once the server holds its write.
fn stuck_child() -> Stuck<crate::Child, crate::PipeWriter> {
    let mut server = FuseServer::start();
    let mut cmd = command(Console::Hidden);
    run_writer(&mut cmd, &server);
    let mut child = cmd.spawn().expect("spawn the writer");
    let stdin = child.stdin().expect("piped stdin");
    server.await_write();
    Stuck {
        server,
        _stdin: stdin,
        child,
    }
}

/// A contained child whose root blocks `SIGTERM`, so a `SIGTERM` sent to it stays pending: the
/// [`blocked_tree_root`](crate::test_child::blocked_tree_root) role, with its `cat` started.
fn term_blocking_child() -> (crate::Child, crate::PipeWriter) {
    term_blocking_child_with(|_| {})
}

/// [`term_blocking_child`], its command first given to `configure`.
fn term_blocking_child_with(configure: impl FnOnce(&mut crate::Command)) -> (crate::Child, crate::PipeWriter) {
    let mut cmd = command(Console::Hidden);
    cmd.arg(std::env::current_exe().expect("current_exe"))
        .args(crate::test_child::blocked_tree_root::ROLE.argv(&[]));
    cmd.stdin(crate::Stdio::pipe()).expect("set stdin pipe");
    cmd.stdout(crate::Stdio::pipe()).expect("set stdout pipe");
    cmd.contain();
    configure(&mut cmd);
    let mut child = cmd.spawn().expect("spawn the root");
    let stdin = child.stdin().expect("piped stdin");
    let mut stdout = std::io::BufReader::new(child.stdout().expect("piped stdout"));
    let mut line = String::new();
    stdout.read_line(&mut line).expect("the cat's pid");
    assert!(line.ends_with('\n'), "the root reported its cat: {line:?}");
    (child, stdin)
}

/// The root forks, when asked on its stdin, a process that blocks `SIGTERM` and then reports its own
/// `cat`'s pid. `$0` is this test binary, `$1` the role's flag.
const FORKS_WHEN_ASKED: &str = r#"exec 3<&0; read _; "$0" "$1" <&3 3<&- & wait"#;

/// The parent of `pid`, read from its `stat`.
fn parent_of(pid: u32) -> u32 {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).expect("the process's stat");
    let after_name = &stat[stat.rfind(')').expect("a stat line") + 2..];
    after_name
        .split(' ')
        .nth(1)
        .expect("a ppid field")
        .parse()
        .expect("a ppid")
}

/// A member asked to fork while the call lists the tree does not fork until the call has signalled it:
/// the tree is frozen from before the listing to after the send. The hook runs after the listing,
/// asks, and reads the leaf once: frozen, the fork cannot happen yet; otherwise it waits for the forked
/// process's report, so the fork lands between the listing and the send. After the call either nothing
/// was forked, or what was forked has the `SIGTERM` pending.
///
/// Mutant: "no freeze" (the forked process blocks `SIGTERM` and has none pending).
#[skuld::test]
fn terminate_tree_reaches_the_child_a_member_forks_during_the_call(#[fixture(cgroup)] _group: &Group) {
    use std::cell::RefCell;
    use std::rc::Rc;

    let mut cmd = command(Console::Hidden);
    cmd.args(["sh", "-c", FORKS_WHEN_ASKED])
        .arg(std::env::current_exe().expect("current_exe"))
        .args(crate::test_child::blocked_tree_root::ROLE.argv(&[]));
    cmd.stdin(crate::Stdio::pipe()).expect("set stdin pipe");
    cmd.stdout(crate::Stdio::pipe()).expect("set stdout pipe");
    cmd.contain();
    let mut child = cmd.spawn().expect("spawn the member");
    let leaf = leaf_of(&child);
    let stdin = child.stdin().expect("piped stdin");
    let stdout = Rc::new(RefCell::new(std::io::BufReader::new(
        child.stdout().expect("piped stdout"),
    )));
    let forked = Rc::new(RefCell::new(None::<u32>));

    let read_fork = {
        let stdout = Rc::clone(&stdout);
        move || {
            let mut line = String::new();
            stdout.borrow_mut().read_line(&mut line).expect("the fork's report");
            let cat: u32 = line.trim().parse().ok()?;
            Some(parent_of(cat))
        }
    };
    let _armed = crate::containment::cgroup::fault::set_after_procs_read({
        let forked = Rc::clone(&forked);
        let read_fork = read_fork.clone();
        let leaf = leaf.clone();
        let mut stdin = stdin.try_clone().expect("duplicate the stdin");
        move || {
            stdin.write_all(b"\n").expect("ask the member to fork");
            if !frozen(&leaf) {
                *forked.borrow_mut() = read_fork();
            }
        }
    });
    child.terminate_tree().expect("terminate_tree");
    _armed.assert_fired();

    let status = child.wait().expect("reap the member");
    assert_eq!(status.signal(), Some(libc::SIGTERM), "the member: {status:?}");
    // The member is gone: a fork it made after the call reports now, and none ends the output.
    let forked = forked.borrow_mut().take().or_else(read_fork);
    if let Some(forked) = forked {
        assert!(
            term_pending(forked),
            "the process {forked} forked during the call got no SIGTERM"
        );
    }
    drop(stdin);
    child.kill_tree().expect("kill what is left");
}

/// A probe that fails the test at a block of the wait for a freeze, a thread's or a task's, that is
/// unbounded, or armed for longer than `at_most`.
fn every_freeze_block_armed_within(at_most: Duration) -> impl Sized {
    on_each_block(move |block| {
        if matches!(block.on, WaitObject::Freeze | WaitObject::FreezeAwait) {
            assert!(
                block.armed.is_some_and(|armed| armed <= at_most),
                "a wait for a freeze armed past {at_most:?}: {block:?}"
            );
        }
    })
}

/// A timed call on a tree that cannot freeze (its member waits in a write a FUSE server holds) ends at
/// its deadline: `TimedOut` with nothing sent, the leaf thawed, and the member given no `SIGTERM`. Every
/// block of the wait for the freeze is bounded by the call's timeout.
///
/// Mutants: "the send goes out at the deadline" (the member has the `SIGTERM` pending); "the leaf is
/// not thawed at the deadline" (`cgroup.freeze` reads `1`); "the freeze wait ignores the deadline" (an
/// unbounded block, which the probe fails).
#[skuld::test]
fn terminate_tree_timeout_on_a_member_that_cannot_freeze_thaws_and_sends_nothing(#[fixture(cgroup)] _group: &Group) {
    let timeout = Duration::from_millis(100);
    let mut stuck = stuck_child();
    let leaf = leaf_of(&stuck.child);
    let probe = every_freeze_block_armed_within(timeout);

    let refused = stuck
        .child
        .terminate_tree_timeout(timeout)
        .expect_err("the tree never froze");
    drop(probe);

    assert!(
        matches!(refused.error(), crate::error::Error::TimedOut { .. }),
        "{refused:?}"
    );
    assert_eq!(refused.outcome(), SendOutcome::NotSent, "{refused:?}");
    assert_eq!(freeze_file(&leaf), "0", "the call left the leaf frozen");
    assert!(!term_pending(stuck.child.pid()), "the member was sent its SIGTERM");
    stuck.server.answer_writes();
    stuck.child.kill_tree().expect("kill the writer");
}

/// A tree that serves a FUSE file system to itself never freezes: the server is frozen, and its client
/// waits for it. A timed graceful shutdown with a longer grace ends the wait for the freeze at its
/// timeout, sends nothing, and its sweep's `cgroup.kill` ends the tree, so the root dies of the kill.
/// Every block of the wait for the freeze is bounded by the call's timeout.
///
/// Mutants: "no freeze" (the root dies of the `SIGTERM`); "the freeze wait is bounded by the grace
/// alone" (a block armed for the hour, which the probe fails).
#[skuld::test]
fn graceful_shutdown_tree_timeout_ends_a_tree_that_serves_fuse_to_itself(#[fixture(cgroup)] _group: &Group) {
    let timeout = Duration::from_millis(100);
    let stuck = stuck_child();
    move_into(&leaf_of(&stuck.child), stuck.server.pid());
    let probe = every_freeze_block_armed_within(timeout);

    let answer = stuck
        .child
        .graceful_shutdown_tree_timeout(Duration::from_secs(3600), timeout);
    drop(probe);

    // The sweep's wait may find the tree still draining when the timeout has run out.
    let status = match answer {
        Ok(status) => status,
        Err(crate::error::Error::TimedOut { .. }) => stuck.child.wait().expect("reap the root"),
        Err(other) => panic!("the timed shutdown's answer: {other:?}"),
    };
    crate::test_child::assert_killed("the root", status);
}

/// An untimed graceful shutdown of a tree that serves a FUSE file system to itself waits for the freeze
/// at most its grace, then sends nothing and sweeps at once: the call returns `Ok`, and the root dies of
/// the sweep's kill. Only the freeze's wait is bounded: the sweep's is untimed, and no grace is waited
/// after the freeze fell short. No signal went out, so the shortfall, which the stop action answered, is
/// logged once, at `warn`.
///
/// Mutants: "the untimed freeze wait is unbounded" (an unbounded `Freeze` block, which the probe fails);
/// "a shortfall goes on to the grace wait" (a `Drain` block armed for the grace); "the shortfall is
/// logged at `debug` alone"; "it is logged where the send met it too".
#[skuld::test]
fn graceful_shutdown_tree_ends_a_tree_that_serves_fuse_to_itself_by_the_grace(#[fixture(cgroup)] _group: &Group) {
    let grace = Duration::from_millis(100);
    let stuck = stuck_child();
    move_into(&leaf_of(&stuck.child), stuck.server.pid());
    let probe = on_each_block(move |block| match block.on {
        WaitObject::Freeze => assert!(
            block.armed.is_some_and(|armed| armed <= grace),
            "a wait for a freeze armed past the grace: {block:?}"
        ),
        WaitObject::Drain => assert!(
            block.armed.is_none(),
            "the call waited a grace after the freeze fell short: {block:?}"
        ),
        _ => {}
    });

    crate::log_capture::install();
    let mark = crate::log_capture::mark();

    let status = stuck
        .child
        .graceful_shutdown_tree(grace)
        .expect("the sweep ends the tree");
    drop(probe);

    crate::test_child::assert_killed("the root", status);
    assert_logged_once(mark, "within the grace", log::Level::Warn);
}

/// A grace that was over before the freeze: nothing tried to freeze the tree, and the caller asked for the kill,
/// so a call that succeeds logs the shortfall once, at `debug`.
///
/// Mutant: "every shortfall of a call that succeeds warns".
#[skuld::test]
fn graceful_shutdown_tree_with_a_zero_grace_does_not_warn_that_nothing_was_sent(#[fixture(cgroup)] _group: &Group) {
    let (child, stdin) = term_blocking_child();
    crate::log_capture::install();
    let mark = crate::log_capture::mark();

    let status = child
        .graceful_shutdown_tree(Duration::ZERO)
        .expect("the sweep ends the tree");

    crate::test_child::assert_killed("the root", status);
    assert_logged_once(mark, "before the tree could be frozen", log::Level::Debug);
    drop(stdin);
}

/// A graceful shutdown whose wait for the freeze fails (the leaf's watch stops: its pump fails, here at
/// a change to the leaf's parent made at the first block) sends nothing, thaws the leaf and goes on to
/// the sweep, whose kill ends the tree, and the call answers `Ok`: it does not stop at the failure with
/// the tree running.
///
/// Mutant: "a failed freeze wait ends the call" (the root runs on when the call returns, and no hook
/// after the stop action runs).
#[skuld::test]
fn graceful_shutdown_tree_sweeps_when_the_freeze_wait_fails(#[fixture(cgroup)] _group: &Group) {
    use crate::child::graceful::fault::{at, HookPoint};

    let stuck = stuck_child();
    let leaf = leaf_of(&stuck.child);
    move_into(&leaf, stuck.server.pid());
    let name = leaf
        .file_name()
        .and_then(|name| name.to_str())
        .expect("the leaf's name");
    crate::containment::cgroup::fault::set_force_pump_failure(name);
    let sibling = leaf.with_file_name(format!("{name}-sibling"));
    let mut changed = false;
    let probe = on_each_block(move |block| {
        if matches!(block.on, WaitObject::Freeze) && !changed {
            // Any event wakes the pump, which then fails.
            std::fs::create_dir(&sibling).expect("make a sibling cgroup");
            std::fs::remove_dir(&sibling).expect("remove the sibling cgroup");
            changed = true;
        }
    });
    let pid = stuck.child.pid();
    let seen = std::rc::Rc::new(std::cell::Cell::new(None));
    let _after = at(HookPoint::AfterTerminate, {
        let seen = std::rc::Rc::clone(&seen);
        let leaf = leaf.clone();
        move || seen.set(Some((freeze_file(&leaf), term_pending(pid))))
    });

    let answer = stuck.child.graceful_shutdown_tree(Duration::from_secs(3600));
    drop(probe);

    assert_eq!(
        seen.take(),
        Some(("0".to_owned(), false)),
        "after the stop action: the leaf thawed and no SIGTERM sent ({answer:?})"
    );
    let status = answer.unwrap_or_else(|e| {
        let left = stuck.child.try_wait().expect("look at the root");
        panic!("the sweep and the reap must answer the call: {e:?} (the root: {left:?})")
    });
    crate::test_child::assert_killed("the root", status);
}

/// A call whose bound is past before the freeze writes nothing and sends nothing: on a leaf another
/// party froze, which reports every member frozen, `terminate_tree_timeout(ZERO)` is `TimedOut` with
/// nothing sent.
///
/// Mutant: "the freeze is written and looked at once" (the look sees `frozen 1`, and the call sends).
#[skuld::test]
fn terminate_tree_timeout_zero_on_a_tree_another_party_froze_writes_nothing_and_sends_nothing(
    #[fixture(cgroup)] _group: &Group,
) {
    let (child, stdin) = term_blocking_child();
    let leaf = leaf_of(&child);
    freeze_as_another_party(child.tree.cgroup_leaf_for_test().expect("a cgroup leaf"));

    let refused = child
        .terminate_tree_timeout(Duration::ZERO)
        .expect_err("the bound was past");

    assert!(
        matches!(refused.error(), crate::error::Error::TimedOut { .. }),
        "{refused:?}"
    );
    assert_eq!(refused.outcome(), SendOutcome::NotSent, "{refused:?}");
    assert!(!term_pending(child.pid()), "the root was sent its SIGTERM");
    std::fs::write(leaf.join("cgroup.freeze"), "0").expect("thaw the leaf as the other party");
    child.kill_tree().expect("kill the tree");
    drop(stdin);
}

/// A graceful shutdown leaves another party's freeze on the leaf in place: the members, which handle
/// `SIGTERM`, are sent it while frozen, run no handler, and die of the sweep's kill.
///
/// Mutant: "the shutdown thaws a freeze it did not write" (`cgroup.freeze` reads `0`).
#[skuld::test]
fn graceful_shutdown_tree_leaves_another_partys_freeze_and_sweeps_the_tree(#[fixture(cgroup)] _group: &Group) {
    use crate::child::graceful::fault::{at, HookPoint};

    let (child, stdin, stdout) =
        crate::test_child::ready_tree(crate::test_child::signal_reporting_tree_argv(), |cmd| _ = cmd.contain());
    let leaf = leaf_of(&child);
    freeze_as_another_party(child.tree.cgroup_leaf_for_test().expect("a cgroup leaf"));
    let pid = child.pid();
    let seen = std::rc::Rc::new(std::cell::Cell::new(None));
    let _after = at(HookPoint::AfterTerminate, {
        let seen = std::rc::Rc::clone(&seen);
        let leaf = leaf.clone();
        move || seen.set(Some((freeze_file(&leaf), term_pending(pid))))
    });

    let status = child
        .graceful_shutdown_tree(Duration::from_millis(100))
        .expect("the sweep ends the tree");

    assert_eq!(
        seen.take(),
        Some(("1".to_owned(), true)),
        "after the stop action: the leaf still frozen and the SIGTERM pending"
    );
    assert_eq!(freeze_file(&leaf), "1", "the call thawed another party's freeze");
    crate::test_child::assert_killed("the root", status);
    let drained = child.wait_tree_timeout(Duration::ZERO).expect("look at the tree");
    assert_eq!(drained, TreeDrain::AllMembersExited);
    assert_eq!(
        crate::test_child::signal_reports_to_end(stdout),
        Vec::<String>::new(),
        "a member ran its handler"
    );
    drop(stdin);
}

/// Two `terminate_tree` calls on one child at once: the second, made while the first lists the tree,
/// sends and returns with the leaf still frozen for the first, which thaws it when it returns. Both
/// members then handle the `SIGTERM`.
///
/// Mutant: "each call thaws when it returns" (`cgroup.freeze` reads `0` while the first lists).
#[skuld::test]
fn two_terminate_tree_calls_at_once_both_send_and_the_leaf_ends_thawed(#[fixture(cgroup)] _group: &Group) {
    use std::sync::Arc;

    let (child, stdin, stdout) =
        crate::test_child::ready_tree(crate::test_child::signal_reporting_tree_argv(), |cmd| _ = cmd.contain());
    let leaf = leaf_of(&child);
    let child = Arc::new(child);
    let _armed = crate::containment::cgroup::fault::set_after_procs_read({
        let child = Arc::clone(&child);
        let leaf = leaf.clone();
        move || {
            let second = std::thread::spawn(move || child.terminate_tree().map_err(|e| e.to_string()));
            second
                .join()
                .expect("the second call")
                .expect("the second terminate_tree");
            assert_eq!(freeze_file(&leaf), "1", "the second call thawed the first's freeze");
        }
    });

    child.terminate_tree().expect("the first terminate_tree");
    _armed.assert_fired();

    assert_eq!(freeze_file(&leaf), "0", "the last call left the leaf frozen");
    drop(stdin);
    let mut reports = crate::test_child::signal_reports_to_end(stdout);
    reports.sort();
    assert_eq!(reports, ["leaf SIGTERM", "root SIGTERM"]);
    child.wait().expect("the root reported the signal and exited");
}

/// A freeze the kernel refuses (`cgroup.freeze` read-only, and the calling thread may not override it)
/// fails the call with nothing sent: the refusal is the answer, and the tree is not signalled unfrozen.
///
/// Mutant: "a refused freeze falls back to the unfrozen send" (the root has the `SIGTERM` pending).
#[skuld::test]
fn a_refused_freeze_sends_nothing(#[fixture(cgroup)] _group: &Group) {
    use std::os::unix::fs::PermissionsExt as _;

    let (child, stdin) = term_blocking_child();
    let file = leaf_of(&child).join("cgroup.freeze");
    let set_mode = |mode| {
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).expect("chmod cgroup.freeze");
    };
    set_mode(0o444);
    let refused = {
        let _refusing = WithoutCap::dropping(rustix::thread::CapabilitySet::DAC_OVERRIDE);
        child.terminate_tree()
    };
    set_mode(0o644);

    let refused = refused.expect_err("the freeze was refused");
    assert_eq!(refused.outcome(), SendOutcome::NotSent, "{refused:?}");
    assert_eq!(
        crate::error::first_os_code(refused.error()),
        Some(libc::EACCES),
        "{refused:?}"
    );
    assert!(!term_pending(child.pid()), "the root was sent its SIGTERM");
    drop(stdin);
    child.kill_tree().expect("kill the tree");
}

/// A probe for an untimed graceful shutdown of `child`, whose only armed wait for the tree's drain is the
/// grace's: there it keeps whether the root has a `SIGTERM` pending, then kills the tree through the leaf's
/// `cgroup.kill`, so the grace ends with the tree drained. `None` once the call returns: no grace was waited.
fn kill_at_the_grace(child: &crate::Child) -> (impl Sized, std::rc::Rc<std::cell::Cell<Option<bool>>>) {
    let at_grace = std::rc::Rc::new(std::cell::Cell::new(None));
    let kill = leaf_of(child).join("cgroup.kill");
    let pid = child.pid();
    let probe = on_each_block({
        let at_grace = std::rc::Rc::clone(&at_grace);
        move |block| {
            if matches!(block.on, WaitObject::Drain) && block.armed.is_some() && at_grace.get().is_none() {
                at_grace.set(Some(term_pending(pid)));
                std::fs::write(&kill, "1").expect("kill the tree at the grace");
            }
        }
    });
    (probe, at_grace)
}

/// The refused freeze of a `send_signal` made inside `target`'s stop action: `cgroup.freeze` read-only, and
/// the calling thread may not override it. The file is writable again on return.
fn send_with_a_refused_freeze(target: &crate::StopTarget<'_>) -> Result<(), crate::error::Error> {
    let file = leaf_of(target.child()).join("cgroup.freeze");
    chmod(&file, 0o444);
    let refused = {
        let _refusing = WithoutCap::dropping(rustix::thread::CapabilitySet::DAC_OVERRIDE);
        crate::stop::send_signal(target, crate::Signal::Term)
    };
    chmod(&file, 0o644);
    refused
}

/// An action that escalates (a signal that goes out, then a `SIGTERM` whose freeze the kernel refuses) and
/// answers that refusal: the first send went out, so the graceful shutdown still waits its grace for it,
/// and the sweep follows. The first signal is `SIGWINCH`, which no member dies of: a member that did could
/// end the tree before the grace. The tree got a signal and its grace, so the refusal is logged once, at
/// `debug`.
///
/// Mutants: "a freeze that falls short overwrites the call's earlier send" (no grace is waited); "a shortfall
/// after a send that went out warns".
#[skuld::test]
fn graceful_shutdown_tree_waits_the_grace_for_a_send_made_before_a_freeze_fell_short(
    #[fixture(cgroup)] _group: &Group,
) {
    let (child, stdin) = term_blocking_child_with(|cmd| {
        cmd.graceful_stop(|target| {
            crate::stop::send_signal(target, crate::Signal::Winch).expect("the first send goes out");
            send_with_a_refused_freeze(target)
        });
    });
    let (probe, at_grace) = kill_at_the_grace(&child);
    crate::log_capture::install();
    let mark = crate::log_capture::mark();

    let status = child
        .graceful_shutdown_tree(Duration::from_secs(3600))
        .expect("the kill at the grace ends the tree");
    drop(probe);

    assert_eq!(
        at_grace.get(),
        Some(false),
        "the grace, waited for the first send, with no SIGTERM sent"
    );
    crate::test_child::assert_killed("the root", status);
    assert_logged_once(mark, "cgroup.freeze", log::Level::Debug);
    drop(stdin);
}

/// An action that goes on past a refused freeze and answers `Ok` (it asks its program to stop its own way)
/// is given the grace, as after any refused send it goes on from, and the refusal is logged once, at `debug`.
///
/// Mutants: "a freeze that falls short skips the grace whatever the action answered"; "a refusal the action
/// did not return warns".
#[skuld::test]
fn graceful_shutdown_tree_waits_the_grace_for_an_action_that_goes_on_past_a_refused_freeze(
    #[fixture(cgroup)] _group: &Group,
) {
    let (child, stdin) = term_blocking_child_with(|cmd| {
        cmd.graceful_stop(|target| {
            send_with_a_refused_freeze(target).expect_err("the freeze was refused");
            Ok(())
        });
    });
    let (probe, at_grace) = kill_at_the_grace(&child);
    crate::log_capture::install();
    let mark = crate::log_capture::mark();

    let status = child
        .graceful_shutdown_tree(Duration::from_secs(3600))
        .expect("the kill at the grace ends the tree");
    drop(probe);

    assert_eq!(at_grace.get(), Some(false), "the grace, waited with no SIGTERM sent");
    crate::test_child::assert_killed("the root", status);
    assert_logged_once(mark, "cgroup.freeze", log::Level::Debug);
    drop(stdin);
}

/// A freeze the kernel refuses, then a sweep that fails too: the call's error holds both, so the freeze's
/// refusal is not logged.
///
/// Mutants: "the refused freeze is logged where the send met it"; "the refused freeze is not in the error".
#[skuld::test]
fn graceful_shutdown_tree_that_fails_holds_the_refused_freeze_in_its_error_alone(#[fixture(cgroup)] _group: &Group) {
    let (child, stdin) = term_blocking_child_with(|cmd| {
        cmd.graceful_stop(send_with_a_refused_freeze);
    });
    crate::log_capture::install();
    let mark = crate::log_capture::mark();

    let answer = {
        let _failing = crate::containment::cgroup::fault::fail_kill_writes();
        child.graceful_shutdown_tree(Duration::from_secs(3600))
    };

    let error = answer.expect_err("the sweep was refused");
    let report = crate::error::Report(&error).to_string();
    assert!(
        report.contains("cgroup.kill") && report.contains("cgroup.freeze"),
        "the sweep's refusal and the freeze's: {report}"
    );
    let records = crate::log_capture::records_since_on_current_thread(mark, "cgroup.freeze");
    assert!(records.is_empty(), "the call returned it: {records:#?}");
    child.kill_tree().expect("kill the tree");
    drop(stdin);
}

/// A freeze the kernel refuses, then a sweep that ends the tree and a reap that fails (the root is reaped
/// elsewhere before it): the call's error holds the refusal, so nothing logs it.
///
/// Mutant: "the log looks at the action's error alone, not at the reap".
#[skuld::test]
fn graceful_shutdown_tree_whose_reap_fails_holds_the_refused_freeze_in_its_error_alone(
    #[fixture(cgroup)] _group: &Group,
) {
    use crate::child::graceful::fault::{at, HookPoint};

    let (child, stdin) = term_blocking_child_with(|cmd| {
        cmd.graceful_stop(send_with_a_refused_freeze);
    });
    let pid = child.pid();
    let _reaped = at(HookPoint::BeforeReap, move || {
        crate::test_child::reaped_elsewhere::reap_behind(pid);
    });
    crate::log_capture::install();
    let mark = crate::log_capture::mark();

    let error = child
        .graceful_shutdown_tree(Duration::from_secs(3600))
        .expect_err("the root was reaped elsewhere");

    let report = crate::error::Report(&error).to_string();
    assert!(
        report.contains("reaped elsewhere") && report.contains("cgroup.freeze"),
        "the reap's failure and the freeze's refusal: {report}"
    );
    let records = crate::log_capture::records_since_on_current_thread(mark, "cgroup.freeze");
    assert!(records.is_empty(), "the call returned it: {records:#?}");
    drop(stdin);
}

/// An action that meets a refused freeze and answers an error of its own: the call sends no signal, and its one
/// record of that error, at `warn`, says too that the tree could not be frozen.
///
/// Mutant: "the warn gives the action's error alone".
#[skuld::test]
fn graceful_shutdown_tree_says_a_freeze_fell_short_whatever_error_the_action_answers(
    #[fixture(cgroup)] _group: &Group,
) {
    let (child, stdin) = term_blocking_child_with(|cmd| {
        cmd.graceful_stop(|target| {
            send_with_a_refused_freeze(target).expect_err("the freeze was refused");
            Err(crate::error::Error::Unassessable {
                detail: "the action's own failure".to_owned(),
                source: None,
            })
        });
    });
    crate::log_capture::install();
    let mark = crate::log_capture::mark();

    let status = child
        .graceful_shutdown_tree(Duration::from_secs(3600))
        .expect("the sweep ends the tree");

    crate::test_child::assert_killed("the root", status);
    let records = crate::log_capture::records_since_on_current_thread(mark, "the action's own failure");
    assert!(
        matches!(records.as_slice(), [(log::Level::Warn, line)] if line.contains("could not be frozen")),
        "{records:#?}"
    );
    drop(stdin);
}

/// The refused send of a `send_signal` made inside `target`'s stop action: the tree freezes, and the leaf's
/// `cgroup.procs` cannot be listed, the calling thread being unable to override its mode. The file is
/// readable again on return.
fn send_with_an_unlisted_leaf(target: &crate::StopTarget<'_>) {
    use rustix::thread::CapabilitySet;

    let file = leaf_of(target.child()).join("cgroup.procs");
    chmod(&file, 0o000);
    let refused = {
        let _refusing = WithoutCap::dropping(CapabilitySet::DAC_OVERRIDE | CapabilitySet::DAC_READ_SEARCH);
        crate::stop::send_signal(target, crate::Signal::Term)
    };
    chmod(&file, 0o644);
    refused.expect_err("the leaf could not be listed");
}

/// A `send_signal` made inside `target`'s stop action that reaches no process: the members are moved to a
/// cgroup beside the leaf for the send, and back after it.
fn send_to_an_emptied_leaf(target: &crate::StopTarget<'_>) {
    let leaf = leaf_of(target.child());
    let name = leaf
        .file_name()
        .and_then(|name| name.to_str())
        .expect("the leaf's name");
    let aside = leaf.with_file_name(format!("{name}-aside"));
    std::fs::create_dir(&aside).expect("make a cgroup beside the leaf");
    let members = std::fs::read_to_string(leaf.join("cgroup.procs")).expect("the members");
    let members: Vec<u32> = members.lines().map(|line| line.parse().expect("a pid")).collect();
    for &member in &members {
        move_into(&aside, member);
    }
    let sent = crate::stop::send_signal(target, crate::Signal::Term);
    for &member in &members {
        move_into(&leaf, member);
    }
    std::fs::remove_dir(&aside).expect("remove the cgroup beside the leaf");
    sent.expect("a send to an empty leaf");
    assert!(!term_pending(target.pid()), "the send reached the root");
}

/// An action that sends a signal that goes out, then a `SIGTERM` that is refused, then one whose freeze the
/// kernel refuses: the refusal between does not undo that the first went out, so the grace is still waited.
///
/// Mutants: "only the last record is read"; "a later refusal forgets the earlier send".
#[skuld::test]
fn graceful_shutdown_tree_waits_the_grace_for_a_send_made_before_a_refused_one_and_a_short_freeze(
    #[fixture(cgroup)] _group: &Group,
) {
    let (child, stdin) = term_blocking_child_with(|cmd| {
        cmd.graceful_stop(|target| {
            crate::stop::send_signal(target, crate::Signal::Winch).expect("the first send goes out");
            send_with_an_unlisted_leaf(target);
            send_with_a_refused_freeze(target)
        });
    });
    let (probe, at_grace) = kill_at_the_grace(&child);

    let status = child
        .graceful_shutdown_tree(Duration::from_secs(3600))
        .expect("the tree is killed");
    drop(probe);

    assert_eq!(
        at_grace.get(),
        Some(false),
        "the grace, waited for the first send, with no SIGTERM sent"
    );
    crate::test_child::assert_killed("the root", status);
    drop(stdin);
}

/// An action whose only send reached no process, then meets a freeze the kernel refuses: nobody was told to
/// stop, so the sweep follows at once.
///
/// Mutant: "a send that reached nobody counts" (a grace is waited for a signal nobody got).
#[skuld::test]
fn graceful_shutdown_tree_waits_no_grace_when_its_only_send_reached_nobody(#[fixture(cgroup)] _group: &Group) {
    let (child, stdin) = term_blocking_child_with(|cmd| {
        cmd.graceful_stop(|target| {
            send_to_an_emptied_leaf(target);
            send_with_a_refused_freeze(target)
        });
    });
    let (probe, at_grace) = kill_at_the_grace(&child);

    let status = child
        .graceful_shutdown_tree(Duration::from_secs(3600))
        .expect("the sweep ends the tree");
    drop(probe);

    assert_eq!(at_grace.get(), None, "a grace was waited for a signal nobody got");
    crate::test_child::assert_killed("the root", status);
    drop(stdin);
}

/// Makes `cgroup.freeze` of `leaf` read-only once the call has listed the tree, so that the thaw after the
/// send is refused to a thread that may not override it.
fn refuse_the_thaw(leaf: &Path) -> crate::oneshot_hook::Armed {
    let file = leaf.join("cgroup.freeze");
    crate::containment::cgroup::fault::set_after_procs_read(move || chmod(&file, 0o444))
}

/// A thaw the kernel refuses after the send is `terminate_tree`'s answer: the signal went out, and the
/// leaf stays frozen.
///
/// Mutant: "the thaw's error is dropped" (the call answers `Ok`).
#[skuld::test]
fn terminate_tree_answers_a_refused_thaw(#[fixture(cgroup)] _group: &Group) {
    let (child, stdin) = term_blocking_child();
    let leaf = leaf_of(&child);
    let armed = refuse_the_thaw(&leaf);

    let answer = {
        let _refusing = WithoutCap::dropping(rustix::thread::CapabilitySet::DAC_OVERRIDE);
        child.terminate_tree()
    };
    armed.assert_fired();

    let refused = answer.expect_err("the thaw was refused");
    assert_eq!(refused.outcome(), SendOutcome::Sent, "{refused:?}");
    assert!(
        matches!(refused.error(), crate::error::Error::Containment { .. })
            && crate::error::first_os_code(refused.error()) == Some(libc::EACCES),
        "the thaw's refusal: {refused:?}"
    );
    assert!(term_pending(child.pid()), "the root was not sent its SIGTERM");
    assert_eq!(freeze_file(&leaf), "1", "the refused thaw left the leaf running");
    child.kill_tree().expect("kill the tree");
    drop(stdin);
}

/// A send that fails (a cgroup under the leaf whose `cgroup.procs` the calling thread may not read, so its
/// members may have got no signal), then a thaw the kernel refuses: the send's error is the answer, with the
/// thaw's below it.
///
/// Mutants: "the thaw's error is dropped"; "the thaw's error replaces the send's".
#[skuld::test]
fn terminate_tree_answers_a_failed_send_with_the_refused_thaw_below_it(#[fixture(cgroup)] _group: &Group) {
    use rustix::thread::CapabilitySet;

    let (child, stdin) = term_blocking_child();
    let leaf = leaf_of(&child);
    let unlisted = leaf.join("claude-unlisted");
    std::fs::create_dir(&unlisted).expect("make a cgroup under the leaf");
    chmod(&unlisted.join("cgroup.procs"), 0o000);
    let armed = refuse_the_thaw(&leaf);

    let answer = {
        let _refusing = WithoutCap::dropping(CapabilitySet::DAC_OVERRIDE | CapabilitySet::DAC_READ_SEARCH);
        child.terminate_tree()
    };
    armed.assert_fired();

    let refused = answer.expect_err("the send failed and the thaw was refused");
    assert!(
        matches!(refused.error(), crate::error::Error::Unassessable { .. }),
        "the send's error: {refused:?}"
    );
    let report = crate::error::Report(refused.error()).to_string();
    assert!(report.contains("stays frozen"), "the thaw's refusal below it: {report}");
    child.kill_tree().expect("kill the tree");
    std::fs::remove_dir(&unlisted).expect("remove the cgroup under the leaf");
    drop(stdin);
}

/// In a graceful shutdown a thaw the kernel refuses after the send is logged once, at `warn`: the call goes on
/// to the grace and the sweep, and answers `Ok`, though the tree stayed frozen through the grace.
///
/// Mutants: "the refused thaw is only the call's cooperative error" (which the sweep supersedes at `debug`);
/// "the send answers the refused thaw too" (a second record).
#[skuld::test]
fn graceful_shutdown_tree_warns_of_a_refused_thaw(#[fixture(cgroup)] _group: &Group) {
    let (child, stdin) = term_blocking_child();
    let armed = refuse_the_thaw(&leaf_of(&child));
    let (probe, at_grace) = kill_at_the_grace(&child);
    crate::log_capture::install();
    let mark = crate::log_capture::mark();

    let answer = {
        let _refusing = WithoutCap::dropping(rustix::thread::CapabilitySet::DAC_OVERRIDE);
        child.graceful_shutdown_tree(Duration::from_secs(3600))
    };
    drop(probe);
    armed.assert_fired();

    let status = answer.expect("the kill at the grace ends the tree");
    crate::test_child::assert_killed("the root", status);
    assert_eq!(at_grace.get(), Some(true), "the grace, waited with the SIGTERM pending");
    assert_logged_once(mark, "stays frozen", log::Level::Warn);
    drop(stdin);
}

/// In a graceful shutdown the send answers for the send alone: an action whose send meets a refused thaw goes
/// on, and answers an error of its own. The grace's watch and the sweep fail too. The call's error holds the
/// action's error, and the thaw is logged once, at `warn`.
///
/// Mutants: "the send answers the refused thaw" (the action's `?` ends it, and its own error is lost); "the
/// thaw is logged only by a call that answers `Ok`".
#[skuld::test]
fn graceful_shutdown_tree_that_fails_warns_of_a_refused_thaw_and_holds_the_actions_error(
    #[fixture(cgroup)] _group: &Group,
) {
    let (child, stdin) = term_blocking_child_with(|cmd| {
        cmd.graceful_stop(|target| {
            crate::stop::send_signal(target, crate::Signal::Term)?;
            Err(crate::error::Error::Unassessable {
                detail: "the action's own failure".to_owned(),
                source: None,
            })
        });
    });
    let armed = refuse_the_thaw(&leaf_of(&child));
    crate::log_capture::install();
    let mark = crate::log_capture::mark();

    let answer = {
        let _refusing = WithoutCap::dropping(rustix::thread::CapabilitySet::DAC_OVERRIDE);
        let _failing = crate::containment::cgroup::fault::fail_kill_writes();
        // In place of the grace's wait, which nothing here would end.
        crate::wait::fault::set_force_watch_error(true);
        child.graceful_shutdown_tree(Duration::from_secs(3600))
    };
    armed.assert_fired();

    let error = answer.expect_err("the sweep was refused");
    let report = crate::error::Report(&error).to_string();
    assert!(
        report.contains("cgroup.kill") && report.contains("the action's own failure"),
        "the sweep's refusal and the action's error: {report}"
    );
    assert_logged_once(mark, "stays frozen", log::Level::Warn);
    child.kill_tree().expect("kill the tree");
    drop(stdin);
}

/// A send the front's rule refuses (`SIGHUP` to a live `doas` front, which relays `SIGTERM` alone) is
/// refused before the tree is frozen: the answer is the front's `Unsupported`, not the error of a freeze
/// that would fail (`cgroup.freeze` read-only, and the calling thread may not override it), and the front
/// is sent nothing.
///
/// Mutant: "the freeze comes before the gate" (the refused freeze's `EACCES` is the answer).
#[skuld::test]
fn send_signal_refused_by_the_front_freezes_nothing(#[fixture(cgroup)] _group: &Group) {
    use std::os::unix::fs::PermissionsExt as _;

    use crate::child::front_kill_tests::{assert_ends_unsignalled, cat, spawn_as};
    use crate::elevation::{Backend, ElevatedVia};
    use crate::stop::{StopTarget, TreeCall};

    let (child, stdin) = spawn_as(
        crate::child::front_cgroup_tests::in_cgroup(cat()),
        ElevatedVia::Wrapped(Backend::Doas),
    );
    let leaf = leaf_of(&child);
    let file = leaf.join("cgroup.freeze");
    let set_mode = |mode| {
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).expect("chmod cgroup.freeze");
    };
    set_mode(0o444);
    let refused = {
        let _refusing = WithoutCap::dropping(rustix::thread::CapabilitySet::DAC_OVERRIDE);
        crate::stop::send_signal(&StopTarget::tree(&child, TreeCall::SignalOnly), crate::Signal::Hup)
    };
    set_mode(0o644);

    let refused = refused.expect_err("the front relays no SIGHUP");
    assert!(
        matches!(refused, crate::error::Error::Unsupported { .. }),
        "the front's refusal: {refused:?}"
    );
    assert_eq!(freeze_file(&leaf), "0", "the call froze the leaf");
    assert_ends_unsignalled(&child, stdin);
}

// The awaited calls =====

/// A current-thread runtime with every driver.
#[cfg(feature = "tokio")]
fn runtime() -> ::tokio::runtime::Runtime {
    ::tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime")
}

/// [`stuck_child`] for the async `Child`.
#[cfg(feature = "tokio")]
async fn stuck_async_child() -> Stuck<crate::tokio::Child, crate::tokio::ChildStdin> {
    let mut server = FuseServer::start();
    let mut cmd = crate::test_child::tokio_command(Console::Hidden);
    run_writer(cmd.as_sync_mut(), &server);
    let mut child = cmd.spawn().await.expect("spawn the writer");
    let stdin = child.stdin().expect("piped stdin");
    server.await_write();
    Stuck {
        server,
        _stdin: stdin,
        child,
    }
}

/// The probe of an async call's waits for a freeze: a blocked thread fails the test, and the first
/// await notifies `awaited`.
#[cfg(feature = "tokio")]
fn notify_at_the_first_await(awaited: &std::rc::Rc<::tokio::sync::Notify>) -> impl Sized {
    let awaited = std::rc::Rc::clone(awaited);
    on_each_block(move |block| match block.on {
        WaitObject::Freeze => panic!("the async call blocked a thread on the freeze: {block:?}"),
        WaitObject::FreezeAwait => awaited.notify_one(),
        _ => {}
    })
}

/// The async `terminate_tree` awaits the freeze of a tree that serves a FUSE file system to itself, and
/// blocks no thread: on a current-thread runtime another task's `kill_tree` ends the tree, and the call
/// then returns.
///
/// Mutants: "no freeze" (the call returns before it awaits); "the async call blocks on the freeze" (a
/// blocked thread, which the probe fails).
#[cfg(feature = "tokio")]
#[skuld::test]
fn async_terminate_tree_awaits_the_freeze(#[fixture(cgroup)] _group: &Group) {
    use std::pin::pin;

    runtime().block_on(async {
        let stuck = stuck_async_child().await;
        move_into(&leaf_of(&stuck.child.inner), stuck.server.pid());
        let awaited = std::rc::Rc::new(::tokio::sync::Notify::new());
        let _probe = notify_at_the_first_await(&awaited);

        let mut terminated = pin!(stuck.child.terminate_tree());
        ::tokio::select! {
            biased;
            answer = &mut terminated => panic!("terminate_tree returned without awaiting the freeze: {answer:?}"),
            () = awaited.notified() => {}
        }
        // Either may end first once the tree is gone.
        let (_answer, killed) = ::tokio::join!(terminated, stuck.child.kill_tree());
        killed.expect("kill_tree");
    });
}

/// The async `send_signal` on a cgroup tree in a timed call awaits the freeze on tokio's timer alone: a
/// runtime with the time driver and no IO driver sends it.
///
/// Mutant: "the call asks for the drain's drivers" (the IO driver: tokio panics).
#[cfg(feature = "tokio")]
#[skuld::test]
fn async_send_signal_needs_no_io_driver_on_a_cgroup_tree(#[fixture(cgroup)] _group: &Group) {
    use crate::stop::{Deadline, StopTarget, TreeCall};

    let (child, stdin) = term_blocking_child();
    let runtime = ::tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("a runtime");
    runtime.block_on(async {
        let target =
            StopTarget::tree(&child, TreeCall::SignalOnly).with_deadline(Deadline::tokio(Duration::from_secs(3600)));
        crate::tokio::stop::send_signal(&target, crate::Signal::Term)
            .await
            .expect("send_signal");
    });
    assert!(term_pending(child.pid()), "the root was not sent its SIGTERM");
    child.kill_tree().expect("kill the tree");
    drop(stdin);
}

/// The async `send_signal` in an untimed shutdown, whose wait for the freeze the grace bounds on tokio's
/// timer, asks for the time driver at its entry: on a runtime with no driver it panics, as tokio does,
/// before it freezes the tree (here one that cannot freeze, so a wait is reached).
///
/// Mutant: "only a timeout asks for the driver" (the call reaches the wait for the freeze, and tokio
/// panics there).
#[cfg(feature = "tokio")]
#[skuld::test]
fn async_send_signal_in_a_shutdown_asks_for_the_time_driver_before_the_freeze(#[fixture(cgroup)] _group: &Group) {
    use crate::containment::treewalk::WalkToken;
    use crate::stop::{StopTarget, TreeCall};

    let mut stuck = stuck_child();
    let leaf = leaf_of(&stuck.child);
    let waited = std::rc::Rc::new(std::cell::Cell::new(false));
    let probe = on_each_block({
        let waited = std::rc::Rc::clone(&waited);
        move |block| {
            if matches!(block.on, WaitObject::FreezeAwait) {
                waited.set(true);
            }
        }
    });
    let walk = WalkToken::new();
    let target = StopTarget::tree(
        &stuck.child,
        TreeCall::Shutdown {
            walk: &walk,
            grace: Duration::from_secs(3600),
        },
    );
    let runtime = ::tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a runtime");
    let sent = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        runtime.block_on(crate::tokio::stop::send_signal(&target, crate::Signal::Term))
    }));
    drop(probe);

    assert!(sent.is_err(), "the call ran with no time driver: {sent:?}");
    assert!(
        !waited.get(),
        "the call froze the tree before it asked for the time driver"
    );
    assert_eq!(freeze_file(&leaf), "0", "the call left the leaf frozen");
    stuck.server.answer_writes();
    stuck.child.kill_tree().expect("kill the writer");
}

/// The async `send_signal` in a timed shutdown with a zero grace waits for no freeze, so it needs no
/// driver: on a runtime with none it answers the grace's shortfall, which names no member as its cause,
/// and sends nothing.
///
/// Mutants: "a timeout asks for the driver whatever the bound" (tokio panics at the entry); "a grace over
/// before the freeze is answered as a member that did not freeze".
#[cfg(feature = "tokio")]
#[skuld::test]
fn async_send_signal_in_a_shutdown_with_a_zero_grace_needs_no_driver(#[fixture(cgroup)] _group: &Group) {
    use crate::containment::treewalk::WalkToken;
    use crate::stop::{Deadline, StopTarget, TreeCall};

    let (child, stdin) = term_blocking_child();
    let runtime = ::tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a runtime");
    let walk = WalkToken::new();
    let sent = runtime.block_on(async {
        let target = StopTarget::tree(
            &child,
            TreeCall::Shutdown {
                walk: &walk,
                grace: Duration::ZERO,
            },
        )
        .with_deadline(Deadline::tokio(Duration::from_secs(3600)));
        crate::tokio::stop::send_signal(&target, crate::Signal::Term).await
    });

    let refused = sent.expect_err("a zero grace sends nothing");
    // No member was looked at, so the error names no cause in the tree.
    assert!(
        matches!(&refused, crate::error::Error::Containment { detail, .. }
            if detail.contains("before the tree could be frozen") && !detail.contains("member")),
        "the grace's shortfall: {refused:?}"
    );
    assert!(!term_pending(child.pid()), "the root was sent its SIGTERM");
    child.kill_tree().expect("kill the tree");
    drop(stdin);
}

/// An async `terminate_tree` dropped while it awaits the freeze thaws the leaf and sends nothing.
///
/// Mutants: "no freeze" (the call returns before it awaits); "the freeze is not let go when the future
/// is dropped" (`cgroup.freeze` reads `1`); "the dropped future sends" (the member has the `SIGTERM`
/// pending).
#[cfg(feature = "tokio")]
#[skuld::test]
fn a_dropped_async_terminate_tree_thaws_the_leaf(#[fixture(cgroup)] _group: &Group) {
    runtime().block_on(async {
        let mut stuck = stuck_async_child().await;
        let leaf = leaf_of(&stuck.child.inner);
        let awaited = std::rc::Rc::new(::tokio::sync::Notify::new());
        let _probe = notify_at_the_first_await(&awaited);

        ::tokio::select! {
            biased;
            answer = stuck.child.terminate_tree() => panic!("terminate_tree returned without awaiting the freeze: {answer:?}"),
            () = awaited.notified() => {}
        }

        assert_eq!(freeze_file(&leaf), "0", "the dropped call left the leaf frozen");
        // Before the write is answered, so a `SIGTERM` sent to the member is still pending.
        assert!(!term_pending(stuck.child.inner.pid()), "the dropped call sent the SIGTERM");
        stuck.server.answer_writes();
        stuck.child.kill_tree().await.expect("kill the writer");
    });
}

/// An async `graceful_shutdown_tree` dropped in its grace, after a thaw the kernel refused: the tree is left
/// frozen, so it is logged once, at `warn`.
///
/// Mutant: "the thaw is logged only by a call that answers".
#[cfg(feature = "tokio")]
#[skuld::test]
fn a_dropped_async_graceful_shutdown_tree_warns_of_a_refused_thaw(#[fixture(cgroup)] _group: &Group) {
    runtime().block_on(async {
        let mut cmd = crate::test_child::tokio_command(Console::Hidden);
        // It ignores `SIGTERM`, whose default action ends even a frozen process, and the grace with it.
        cmd.args(["sh", "-c", "trap '' TERM; echo ready; exec cat"]);
        cmd.stdin(crate::Stdio::pipe()).expect("set stdin pipe");
        cmd.stdout(crate::Stdio::pipe()).expect("set stdout pipe");
        cmd.contain();
        let mut child = cmd.spawn().await.expect("spawn the root");
        let stdin = child.stdin().expect("piped stdin");
        let mut stdout = child.stdout().expect("piped stdout");
        let mut ready = [0; 6];
        ::tokio::io::AsyncReadExt::read_exact(&mut stdout, &mut ready)
            .await
            .expect("the root ignores SIGTERM");
        let leaf = leaf_of(&child.inner);
        let armed = refuse_the_thaw(&leaf);
        let in_the_grace = std::rc::Rc::new(::tokio::sync::Notify::new());
        let probe = on_each_block({
            let in_the_grace = std::rc::Rc::clone(&in_the_grace);
            move |block| {
                if matches!(block.on, WaitObject::DrainAwait) {
                    in_the_grace.notify_one();
                }
            }
        });
        crate::log_capture::install();
        let mark = crate::log_capture::mark();

        {
            let _refusing = WithoutCap::dropping(rustix::thread::CapabilitySet::DAC_OVERRIDE);
            ::tokio::select! {
                biased;
                answer = child.graceful_shutdown_tree(Duration::from_secs(3600)) => {
                    panic!("graceful_shutdown_tree returned without awaiting the grace: {answer:?}")
                }
                () = in_the_grace.notified() => {}
            }
        }
        drop(probe);
        armed.assert_fired();

        assert_eq!(freeze_file(&leaf), "1", "the refused thaw left the leaf running");
        assert_logged_once(mark, "stays frozen", log::Level::Warn);
        child.kill_tree().await.expect("kill the tree");
        drop(stdin);
    });
}

/// [`terminate_tree_timeout_on_a_member_that_cannot_freeze_thaws_and_sends_nothing`] for the async
/// `Child`, which awaits the freeze.
///
/// Mutants: "the send goes out at the deadline" (the member has the `SIGTERM` pending); "the leaf is
/// not thawed at the deadline" (`cgroup.freeze` reads `1`); "the freeze wait ignores the deadline" (an
/// unbounded block, which the probe fails).
#[cfg(feature = "tokio")]
#[skuld::test]
fn async_terminate_tree_timeout_on_a_member_that_cannot_freeze_thaws_and_sends_nothing(
    #[fixture(cgroup)] _group: &Group,
) {
    runtime().block_on(async {
        let timeout = Duration::from_millis(100);
        let mut stuck = stuck_async_child().await;
        let leaf = leaf_of(&stuck.child.inner);
        let probe = every_freeze_block_armed_within(timeout);

        let refused = stuck
            .child
            .terminate_tree_timeout(timeout)
            .await
            .expect_err("the tree never froze");
        drop(probe);

        assert!(
            matches!(refused.error(), crate::error::Error::TimedOut { .. }),
            "{refused:?}"
        );
        assert_eq!(refused.outcome(), SendOutcome::NotSent, "{refused:?}");
        assert_eq!(freeze_file(&leaf), "0", "the call left the leaf frozen");
        assert!(
            !term_pending(stuck.child.inner.pid()),
            "the member was sent its SIGTERM"
        );
        stuck.server.answer_writes();
        stuck.child.kill_tree().await.expect("kill the writer");
    });
}
