//! A `TreeWalk` tree whose root has exited (unreaped, so its pid is still pinned): the kernel
//! reparented its children at the exit, so a walk from the root's pid finds none of them. A tree
//! call must not answer `Ok` for that, and a graceful shutdown kills the members its `SIGTERM` walk
//! found while the root was alive, by identity (#940). Linux only: on macOS a `TreeWalk` root is an fd
//! marker.

use std::sync::Arc;
use std::time::Duration;

use crate::containment::treewalk::Sighting;
use crate::error::Error;
use crate::identity::{FakeKernel, HostKernel, Liveness, ProcessId};
use crate::test_child::{wait_until_zombie, TERM_SURVIVOR_TREE_ARGV};
use crate::{ContainMode, Containment, Recursive};

/// The drop's warn over a tree the settlement could not vouch for.
const DROP_WARN: &str = "Child::drop: contained-tree teardown did not fully succeed";

/// A `TreeWalk` tree on one stdin pipe, which the test holds: a root (`cat`) that a `SIGTERM` ends, and
/// below it a subshell and its `cat` that ignore `SIGTERM`. The subshell is forked when `r` is read.
/// Returns the child, the stdin writer (dropping it ends every member on its own) and the identities of
/// the root's descendants.
fn survivor_tree() -> (crate::Child, crate::PipeWriter, Vec<ProcessId>) {
    tree_of(TERM_SURVIVOR_TREE_ARGV)
}

/// [`survivor_tree`] over `argv`, which prints `r\n` once its descendants are forked.
fn tree_of(argv: &[&str]) -> (crate::Child, crate::PipeWriter, Vec<ProcessId>) {
    tree_spawned_by(argv, crate::Command::spawn)
}

/// [`survivor_tree`] whose walks ask `kernel`.
fn survivor_tree_over(kernel: &Arc<FakeKernel<'static>>) -> (crate::Child, crate::PipeWriter, Vec<ProcessId>) {
    tree_spawned_by(TERM_SURVIVOR_TREE_ARGV, |cmd| {
        Ok(crate::child::spawn::spawn_with(cmd, Arc::clone(kernel))?)
    })
}

/// [`tree_of`], which `spawn` starts.
fn tree_spawned_by(
    argv: &[&str],
    spawn: impl FnOnce(&mut crate::Command) -> Result<crate::Child, Error>,
) -> (crate::Child, crate::PipeWriter, Vec<ProcessId>) {
    let contain = |cmd: &mut crate::Command| _ = cmd.contain_with(ContainMode::TreeWalk);
    let (child, stdin, stdout) = crate::test_child::ready_tree_spawned_by(argv, contain, spawn);
    drop(stdout);
    assert_eq!(child.containment(), Containment::TreeWalk);
    let survivors = child
        .id()
        .expect("the root's identity")
        .children(Recursive::Yes)
        .expect("the root's descendants");
    assert!(!survivors.is_empty(), "the subshell is a descendant of the root");
    for survivor in &survivors {
        assert_eq!(survivor.is_alive(), Liveness::Alive, "premise: {survivor:?} runs");
    }
    (child, stdin, survivors)
}

/// [`survivor_tree`] whose root is then killed through its own handle and is a zombie: the survivors
/// were reparented, and run on.
fn tree_with_exited_root() -> (crate::Child, crate::PipeWriter, Vec<ProcessId>) {
    let (child, stdin, survivors) = survivor_tree();
    child.kill().expect("kill the root alone");
    wait_until_zombie(child.pid());
    for survivor in &survivors {
        assert_eq!(survivor.is_alive(), Liveness::Alive, "{survivor:?} outlives the root");
    }
    (child, stdin, survivors)
}

/// A walk from a root that has exited finds nothing, so `kill_tree` says it could not see the tree
/// instead of `Ok`, naming the root and why.
///
/// Mutant: the walk's `Ok` for an exited root stands.
#[skuld::test]
fn kill_tree_over_an_exited_root_is_unassessable_and_names_why() {
    let (child, stdin, _survivors) = tree_with_exited_root();

    let err = child
        .kill_tree()
        .expect_err("a walk from an exited root finds no member");

    let Error::Unassessable { detail, .. } = &err else {
        panic!("expected Unassessable, got {err:?}");
    };
    assert!(
        detail.contains(&format!("pid {}", child.pid()))
            && detail.contains("has exited")
            && detail.contains("reparented")
            && detail.contains("no walk ran"),
        "{detail}"
    );
    drop(stdin);
    child.wait().expect("reap the root");
}

/// The drop of such a child warns once, naming the root's pid, where it logged a debug line.
///
/// Mutant: the drop's tree kill is `Ok` for an exited root.
#[skuld::test]
fn dropping_a_tree_walk_child_whose_root_exited_warns_once_naming_the_pid() {
    crate::log_capture::install();
    let (child, stdin, _survivors) = tree_with_exited_root();
    let pid = child.pid();

    let mark = crate::log_capture::mark();
    drop(child);

    let warns = crate::log_capture::records_since_on_current_thread(mark, DROP_WARN);
    assert_eq!(warns.len(), 1, "exactly one warn, got {warns:?}");
    let (level, text) = &warns[0];
    assert_eq!(*level, log::Level::Warn);
    assert!(text.contains(&format!("pid {pid}")), "the warn names the root: {text}");
    drop(stdin);
}

/// What a root that a `SIGTERM` ended leaves as its status.
fn assert_sigtermed(status: std::process::ExitStatus) {
    use std::os::unix::process::ExitStatusExt as _;
    assert_eq!(status.signal(), Some(libc::SIGTERM), "{status:?}");
}

/// The warns of dropping `child`: none when the call that came before vouched for the tree.
fn drop_warns(child: crate::Child) -> Vec<String> {
    crate::log_capture::install();
    let mark = crate::log_capture::mark();
    drop(child);
    crate::log_capture::warns_since(mark, "Child::drop")
}

/// The root ends on the `SIGTERM` and its descendants that ignore it are left. The sweep that follows
/// the grace cannot walk from the exited root, so it kills the members the call's own `SIGTERM` walk
/// found while the root was alive, by identity, and waits for them: the call's listing is then clear,
/// and it answers the root's status. The drop afterwards has nothing to warn of.
///
/// Mutants: the sweep walks from the exited root, finds nothing and answers `Ok` with the members
/// running; the held members are killed and the call still answers `Unassessable`.
#[skuld::test]
fn graceful_shutdown_tree_kills_the_members_its_sigterm_walk_found_after_the_root_exits() {
    let (child, stdin, survivors) = survivor_tree();

    let status = child
        .graceful_shutdown_tree(Duration::from_secs(30))
        .expect("every member its walk found is killed");

    assert_sigtermed(status);
    for survivor in &survivors {
        assert_eq!(
            survivor.is_alive(),
            Liveness::Dead,
            "{survivor:?} ignored the SIGTERM and must be killed by identity"
        );
    }
    assert_eq!(drop_warns(child), Vec::<String>::new());
    drop(stdin);
}

/// A root (`cat`) that a `SIGTERM` ends, and below it a subshell that ignores `SIGTERM` and reads a line from
/// the shared stdin. On that line it starts a second shell, and that one a `cat` on the same stdin. Prints
/// `r` once the subshell runs, and `f` once both are forked.
const FORKS_ON_A_LINE_ARGV: &[&str] = &[
    "sh",
    "-c",
    "exec 3<&0; { trap '' TERM; echo r; read -r _ <&3; sh -c 'cat <&3 & echo f; wait' & wait; } & exec cat",
];

/// A process that a listed member starts after the root exited is in no listing the call made before its sweep.
/// The sweep finds it by its parent, the member, which still runs, and kills it with what is below it.
///
/// Mutants: nothing is listed below a held member; only its direct children are.
#[skuld::test]
fn graceful_shutdown_tree_kills_what_a_listed_member_started_after_the_root_exited() {
    use std::cell::RefCell;
    use std::io::{Read as _, Write as _};
    use std::rc::Rc;

    let contain = |cmd: &mut crate::Command| _ = cmd.contain_with(ContainMode::TreeWalk);
    let (child, mut stdin, mut stdout) = crate::test_child::ready_tree(FORKS_ON_A_LINE_ARGV.iter().copied(), contain);
    let root = child.id().expect("the root's identity");
    let [subshell] = root.children(Recursive::No).expect("the root's child")[..] else {
        panic!("the root has one child, the subshell");
    };
    let started = Rc::new(RefCell::new(None));
    let hook = crate::graceful_hooks::at(crate::graceful_hooks::HookPoint::AfterTerminate, {
        let (started, pid) = (Rc::clone(&started), child.pid());
        move || {
            // The root reads the same stdin, so the line goes out once it is gone.
            wait_until_zombie(pid);
            stdin.write_all(b"\n").expect("tell the subshell to fork");
            let mut forked = [0u8; 2];
            stdout.read_exact(&mut forked).expect("the second shell's line");
            assert_eq!(&forked, b"f\n");
            let below = subshell.children(Recursive::Yes).expect("what the subshell started");
            *started.borrow_mut() = Some((below, stdin));
        }
    });
    let sends = crate::send_log::Capture::start();

    let status = child.graceful_shutdown_tree(Duration::ZERO);

    drop(hook);
    let killed = sends.killed_pids();
    let (below, stdin) = started.take().expect("the hook ran");
    assert_eq!(below.len(), 2, "premise: the second shell and its `cat`: {below:?}");
    for member in [subshell].iter().chain(&below) {
        assert_eq!(member.is_alive(), Liveness::Dead, "{member:?} is killed: {status:?}");
        assert_eq!(
            killed.iter().filter(|pid| **pid == member.pid()).count(),
            1,
            "{member:?} is sent one SIGKILL: {killed:?}"
        );
    }
    assert_sigtermed(status.expect("everything below the listed member is killed"));
    assert_eq!(drop_warns(child), Vec::<String>::new());
    drop(stdin);
}

/// A kill of the tree while a graceful shutdown runs, after the root exited, ends every member the
/// shutdown's own `SIGTERM` walk listed. The kill cannot say what they forked and is `Unassessable`; the
/// shutdown, whose walk was made while the root ran, answers the root's status once they are gone, and
/// the drop has nothing to warn of.
///
/// Mutants: the kill's settlement forgets that the shutdown's walk listed the members; the shutdown's sweep
/// refuses any unvouched tree.
#[skuld::test]
fn graceful_shutdown_tree_answers_the_roots_status_after_another_kill_ended_the_tree() {
    use std::cell::RefCell;
    use std::rc::Rc;

    type KillTree = fn(&crate::Child) -> Result<(), Error>;
    let kills: [(&str, KillTree); 2] = [
        ("kill_tree", crate::Child::kill_tree),
        ("send_kill_tree", crate::Child::send_kill_tree),
    ];
    for (name, kill) in kills {
        let (child, stdin, survivors) = survivor_tree();
        let child = Rc::new(child);
        let killed = Rc::new(RefCell::new(None));
        let hook = crate::graceful_hooks::at(crate::graceful_hooks::HookPoint::AfterTerminate, {
            let (child, killed) = (Rc::clone(&child), Rc::clone(&killed));
            move || {
                wait_until_zombie(child.pid());
                *killed.borrow_mut() = Some(kill(&child));
            }
        });

        let status = child.graceful_shutdown_tree(Duration::from_secs(30));

        drop(hook);
        let killed = killed.take().expect("the hook ran");
        assert!(matches!(killed, Err(Error::Unassessable { .. })), "{name}: {killed:?}");
        assert_sigtermed(status.unwrap_or_else(|left| panic!("{name}: the shutdown listed the tree: {left:?}")));
        for survivor in &survivors {
            assert_eq!(survivor.is_alive(), Liveness::Dead, "{name}: {survivor:?} is killed");
        }
        let child = Rc::into_inner(child).expect("the hook let go of the child");
        assert_eq!(drop_warns(child), Vec::<String>::new(), "{name}");
        drop(stdin);
    }
}

/// The same, with a kill whose walk could not be made: it ends the members the shutdown's own walk listed, and
/// finds nothing below them in a process table it can read by then. The root has exited, so the shutdown answers
/// the root's status. Whether a `wait` collected the exit before the kill makes no difference.
///
/// Mutant: a root whose own kill finds it gone is not known to have ended, and the members the kill ended take
/// the shutdown's list out.
#[skuld::test]
fn graceful_shutdown_tree_answers_the_roots_status_after_a_kill_that_made_no_walk_ended_the_members() {
    use std::cell::RefCell;
    use std::rc::Rc;

    let init = std::fs::read("/proc/1/stat").expect("the stat of pid 1");
    let mut refused = Vec::new();
    for waited in [false, true] {
        let row = format!("the exit collected before the kill: {waited}");
        // Each process table reads the `stat` of pid 1 once: the shutdown's `SIGTERM` walk, then the kill's walk,
        // which fails there, then every later table.
        let kernel = Arc::new(
            FakeKernel::over(&HostKernel)
                .on_read_after("1/stat", 1, Err(libc::EIO))
                .on_read_after("1/stat", 2, Ok(&init)),
        );
        let (child, stdin, survivors) = survivor_tree_over(&kernel);
        let child = Rc::new(child);
        let killed = Rc::new(RefCell::new(None));
        let hook = crate::graceful_hooks::at(crate::graceful_hooks::HookPoint::AfterTerminate, {
            let (child, killed) = (Rc::clone(&child), Rc::clone(&killed));
            move || {
                wait_until_zombie(child.pid());
                if waited {
                    assert_sigtermed(child.wait().expect("the root has exited"));
                }
                *killed.borrow_mut() = Some(child.kill_tree());
            }
        });

        let status = child.graceful_shutdown_tree(Duration::from_secs(30));

        drop(hook);
        let killed = killed.take().expect("the hook ran");
        assert_no_walk_was_made(&killed.expect_err("no walk was made"));
        for survivor in &survivors {
            assert_eq!(survivor.is_alive(), Liveness::Dead, "{row}: {survivor:?} is killed");
        }
        let child = Rc::into_inner(child).expect("the hook let go of the child");
        let warns = drop_warns(child);
        match status {
            Ok(status) => {
                assert_sigtermed(status);
                assert_eq!(warns, Vec::<String>::new(), "{row}");
            }
            Err(left) => refused.push((row, left)),
        }
        drop(stdin);
    }
    assert!(refused.is_empty(), "the shutdown listed the tree: {refused:?}");
}

/// A stop action that sends `SIGTERM` twice, the second time to a root that has exited: the first send's
/// walk listed the tree while the root ran, so the call kills the members and answers the root's status.
///
/// Mutant: the last send decides whether the call's list stands.
#[skuld::test]
fn graceful_shutdown_tree_whose_action_sends_again_after_the_root_exited_answers_its_status() {
    let (child, stdin, survivors) = tree_spawned_by(TERM_SURVIVOR_TREE_ARGV, |cmd| {
        cmd.graceful_stop(|target| {
            crate::stop::send_signal(target, crate::Signal::Term)?;
            wait_until_zombie(target.pid());
            crate::stop::send_signal(target, crate::Signal::Term)
        });
        cmd.spawn()
    });

    let status = child
        .graceful_shutdown_tree(Duration::from_secs(30))
        .expect("the first send's walk listed every member");

    assert_sigtermed(status);
    for survivor in &survivors {
        assert_eq!(
            survivor.is_alive(),
            Liveness::Dead,
            "{survivor:?} is killed by identity"
        );
    }
    assert_eq!(drop_warns(child), Vec::<String>::new());
    drop(stdin);
}

/// A root that ignores the `SIGTERM` outlives the grace, and the `SIGTERM` ends its child, which
/// reparents the member below it out of the sweep's walk from the root: the member the call's own walk
/// reached is killed by identity, and the root by the sweep. The call waits for the child to end
/// before the sweep, so the member is reparented whatever the scheduling. It is sent one `SIGKILL`.
///
/// Mutant: the sweep kills only what the walk from the live root finds.
#[skuld::test]
fn graceful_shutdown_tree_kills_a_member_reparented_while_the_root_outlives_the_grace() {
    let (child, stdin, members) = tree_of(crate::test_child::ROOT_OUTLIVING_THE_GRACE_ARGV);
    let root = child.id().expect("the root");
    let middle = root.children(Recursive::No).expect("the root's child");
    let reparented = crate::test_child::wait_for_the_middle_to_exit_after_the_term(root);
    let sends = crate::send_log::Capture::start();

    let status = child
        .graceful_shutdown_tree(Duration::ZERO)
        .expect("every member the walk reached is killed");

    reparented.assert_fired();
    let killed = sends.killed_pids();
    for member in members.iter().filter(|member| !middle.contains(member)) {
        assert_eq!(
            killed.iter().filter(|pid| **pid == member.pid()).count(),
            1,
            "{member:?} is sent one SIGKILL: {killed:?}"
        );
    }

    std::os::unix::process::ExitStatusExt::signal(&status)
        .filter(|signal| *signal == libc::SIGKILL)
        .unwrap_or_else(|| panic!("the sweep killed the live root: {status:?}"));
    for member in &members {
        assert_eq!(
            member.is_alive(),
            Liveness::Dead,
            "{member:?} is killed or ended by the SIGTERM"
        );
    }
    assert_eq!(drop_warns(child), Vec::<String>::new());
    drop(stdin);
}

/// A member that the call's `SIGTERM` walk and its sweep both reach is sent one `SIGKILL`, the sweep's
/// walk's. This process adopts the orphans and does not reap them, so a second kill would find each one
/// and be recorded.
///
/// Mutant: the settlement kills every held member, the ones the sweep's walk killed included.
#[skuld::test]
fn graceful_shutdown_tree_kills_a_member_both_its_walks_reach_once() {
    let Some(_done) = crate::test_own_process::own_process(
        crate::test_own_process::test_path!(graceful_shutdown_tree_kills_a_member_both_its_walks_reach_once),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    // SAFETY: `prctl` of this process, which runs this test alone.
    assert_eq!(unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1) }, 0);
    let (child, stdin, members) = tree_of(crate::test_child::TERM_IGNORING_TREE_ARGV);
    let mut once_each: Vec<u32> = members.iter().map(|member| member.pid()).chain([child.pid()]).collect();
    once_each.sort_unstable();
    let sends = crate::send_log::Capture::start();

    child
        .graceful_shutdown_tree(Duration::ZERO)
        .expect("the sweep killed the whole tree");

    let mut killed = sends.killed_pids();
    killed.sort_unstable();
    assert_eq!(killed, once_each, "the root and each member are sent one SIGKILL");
    drop(stdin);
}

/// A member whose kill an earlier call was refused is a new call's to try: the retry kills it by identity,
/// once, though the root has exited since and no walk finds it.
///
/// Mutant: a member that an earlier call tried is dropped from the retry.
#[skuld::test]
fn a_retry_kills_a_member_whose_kill_an_earlier_call_was_refused_once() {
    let (child, stdin, members) = tree_of(crate::test_child::TERM_IGNORING_TREE_ARGV);
    let refused = crate::signal::seams::refuse_kills();
    child.kill_tree().expect_err("every kill was refused");
    drop(refused);
    child.kill().expect("kill the root alone");
    wait_until_zombie(child.pid());
    let sends = crate::send_log::Capture::start();

    let err = child.kill_tree().expect_err("a walk from an exited root cannot vouch");

    assert!(matches!(err, Error::Unassessable { .. }), "{err:?}");
    let killed = sends.killed_pids();
    for member in &members {
        assert_eq!(
            killed.iter().filter(|pid| **pid == member.pid()).count(),
            1,
            "{member:?} is sent one SIGKILL: {killed:?}"
        );
        assert_eq!(member.is_alive(), Liveness::Dead, "{member:?} is killed by identity");
    }
    drop(stdin);
    child.wait().expect("reap the root");
}

/// The timed call stands on its own `SIGTERM` walk as the untimed one does: the root ends on the `SIGTERM`, the
/// sweep kills the members the call's own walk found by identity and waits for them within the timeout, and the
/// call answers the root's real status once they are gone. The drop afterwards has nothing to warn of.
///
/// Mutants: the timed call runs its stop as a bare signal that keeps no walk (the call answers `Unassessable`); the
/// held members are not waited for with the deadline's time left (the call answers `TimedOut`).
#[skuld::test]
fn a_timed_graceful_shutdown_tree_answers_the_roots_status_once_the_members_its_sigterm_walk_found_are_gone() {
    let (child, stdin, survivors) = survivor_tree();

    let status = child
        .graceful_shutdown_tree_timeout(Duration::from_secs(30), Duration::from_secs(3600))
        .expect("every member its walk found is killed");

    assert_sigtermed(status);
    for survivor in &survivors {
        assert_eq!(
            survivor.is_alive(),
            Liveness::Dead,
            "{survivor:?} ignored the SIGTERM and must be killed by identity"
        );
    }
    assert_eq!(drop_warns(child), Vec::<String>::new());
    drop(stdin);
}

/// The awaited twin of
/// [`a_timed_graceful_shutdown_tree_answers_the_roots_status_once_the_members_its_sigterm_walk_found_are_gone`].
///
/// Mutants: as the sync row's.
#[cfg(feature = "tokio")]
#[skuld::test]
async fn an_awaited_timed_graceful_shutdown_tree_answers_the_roots_status_once_the_walks_members_are_gone() {
    let (child, stdin, survivors) = survivor_tree();
    let mut child = crate::tokio::Child { inner: child };

    let status = child
        .graceful_shutdown_tree_timeout(Duration::from_secs(30), Duration::from_secs(3600))
        .await
        .expect("every member its walk found is killed");

    assert_sigtermed(status);
    for survivor in &survivors {
        assert_eq!(
            survivor.is_alive(),
            Liveness::Dead,
            "{survivor:?} must be killed by identity"
        );
    }
    assert_eq!(drop_warns(child.inner), Vec::<String>::new());
    drop(stdin);
}

/// A tree every member of which ends on the `SIGTERM` is the common case: the call answers the root's
/// status, and the drop does not warn.
///
/// Mutant: the root's exit leaves the call `Unassessable`, with the status lost.
#[skuld::test]
fn graceful_shutdown_tree_of_a_tree_that_ends_on_the_sigterm_is_ok_with_the_roots_status() {
    let (child, stdin, members) = tree_of(crate::test_child::CAT_TREE_ARGV);

    let status = child
        .graceful_shutdown_tree(Duration::from_secs(30))
        .expect("the tree ended on the SIGTERM");

    assert_sigtermed(status);
    for member in &members {
        assert_eq!(member.is_alive(), Liveness::Dead, "{member:?} ends on the SIGTERM");
    }
    assert_eq!(drop_warns(child), Vec::<String>::new());
    drop(stdin);
}

/// A root with no descendants that exits within the grace is an empty listing, not an unwalkable
/// tree: the call answers its status.
///
/// Mutant: an empty `SIGTERM` walk holds nothing, so the sweep over the exited root answers
/// `Unassessable`.
#[skuld::test]
fn graceful_shutdown_tree_of_a_root_with_no_descendants_is_ok_with_its_status() {
    let (child, stdin) = crate::test_child::held_treewalk_blocker();

    let status = child
        .graceful_shutdown_tree(Duration::from_secs(30))
        .expect("the root ended on the SIGTERM");

    assert_sigtermed(status);
    assert_eq!(drop_warns(child), Vec::<String>::new());
    drop(stdin);
}

/// The vouching holds inside the one call. Members a separate `terminate_tree` reached are held, and a
/// `kill_tree` met after the root exited kills them by identity and still cannot vouch for what they
/// forked: `Unassessable`.
///
/// Mutant: held members vouch outside the call that walked them.
#[skuld::test]
fn kill_tree_after_a_separate_terminate_tree_kills_the_held_members_and_is_unassessable() {
    let (child, stdin, survivors) = survivor_tree();
    child.terminate_tree().expect("the walk found the whole tree");
    wait_until_zombie(child.pid());

    let err = child.kill_tree().expect_err("the held members are all it can name");

    assert!(matches!(err, Error::Unassessable { .. }), "{err:?}");
    for survivor in &survivors {
        assert_eq!(
            survivor.is_alive(),
            Liveness::Dead,
            "{survivor:?} is killed by identity"
        );
    }
    drop(stdin);
    child.wait().expect("reap the root");
}

fn assert_no_walk_was_made(err: &Error) {
    let text = crate::error::Report(err).to_string();
    assert!(
        matches!(err, Error::Unassessable { .. }) && text.contains("the process snapshot could not be taken"),
        "{err:?}"
    );
}

/// A `kill_tree` whose walk could not be made over a root its handle sees running keeps the members the tree
/// holds, and the retry's walk from that root reaches what an interior member forked since: the held
/// subshell is not killed in the first call, so the leaf below it is still under the root when the
/// retry walks, and ends with it.
///
/// Mutant: the held subshell or the root is killed in the first call, so the retry's walk does not reach the
/// leaf.
#[skuld::test]
fn a_retry_after_an_unwalked_kill_tree_over_a_running_root_reaches_what_a_held_member_forked() {
    let kernel = Arc::new(FakeKernel::over(&HostKernel));
    let (child, stdin, survivors) = survivor_tree_over(&kernel);
    let root = child.id().expect("the root's identity");
    let [subshell] = root.children(Recursive::No).expect("the root's child")[..] else {
        panic!("the root has one child, the subshell");
    };
    let leaf = *survivors.iter().find(|member| **member != subshell).expect("the leaf");
    child.tree.hold_walked(
        Sighting::Listing(crate::test_child::over_fake::whole_listing(vec![subshell])),
        None,
    );

    let unreadable = kernel.state_every_pid_read("stat", Err(libc::EIO));
    let err = child.kill_tree().expect_err("no walk was made");
    drop(unreadable);

    assert_no_walk_was_made(&err);
    for kept in [root, subshell, leaf] {
        assert_eq!(kept.is_alive(), Liveness::Alive, "{kept:?} is kept for the retry");
    }

    child
        .kill_tree()
        .expect("the walk from the running root reaches the whole tree");

    for member in [subshell, leaf] {
        assert_eq!(
            member.is_alive(),
            Liveness::Dead,
            "{member:?} is under the root, and killed"
        );
    }
    drop(stdin);
    child.wait().expect("reap the root");
}

/// A `kill_tree` whose walk could not be made over a root that has exited kills the members the tree holds, by
/// identity and in that call: no later walk from the root could reach them.
///
/// Mutant: the held members are kept for a retry, as over a running root.
#[skuld::test]
fn an_unwalked_kill_tree_over_an_exited_root_kills_the_held_members() {
    let kernel = Arc::new(FakeKernel::over(&HostKernel));
    let (child, stdin, survivors) = survivor_tree_over(&kernel);
    child.terminate_tree().expect("the walk found the whole tree");
    wait_until_zombie(child.pid());

    kernel.state_pids(Err(libc::EIO));
    let err = child.kill_tree().expect_err("no walk was made");

    assert_no_walk_was_made(&err);
    for survivor in &survivors {
        assert_eq!(
            survivor.is_alive(),
            Liveness::Dead,
            "{survivor:?} is killed by identity"
        );
    }
    drop(stdin);
    child.wait().expect("reap the root");
}

/// The `SIGTERM` walk of a separate `terminate_tree` that met a process it could not read leaves a tree no
/// call vouches for: a later `kill_tree` kills all it finds and is `Unassessable`, and the drop warns once.
///
/// Mutant: only a graceful call's own walk records what it met.
#[skuld::test]
fn kill_tree_after_a_sigterm_walk_that_met_a_process_unread_kills_the_tree_and_is_unassessable() {
    let (child, stdin, members) = survivor_tree();
    child
        .tree
        .hold_walked(Sighting::Listing(crate::test_child::over_fake::unread_listing()), None);

    let err = child
        .kill_tree()
        .expect_err("whether the process still runs is unknown");

    assert!(
        matches!(&err, Error::Unassessable { detail, .. } if detail.contains("met a process that it could not read")),
        "{err:?}"
    );
    for member in &members {
        assert_eq!(member.is_alive(), Liveness::Dead, "{member:?} is killed by the walk");
    }
    let warns = drop_warns(child);
    assert_eq!(warns.len(), 1, "{warns:?}");
    assert!(warns[0].contains("met a process that it could not read"), "{warns:?}");
    drop(stdin);
}

/// A `graceful_shutdown_tree` whose `SIGTERM` walk cannot be made ends with the walk's failure, which is its
/// one report: no member was asked to exit, and none is killed.
///
/// Mutants: the call goes on to its sweep and drops the failure; the scan warns of the failure too.
#[skuld::test]
fn a_graceful_shutdown_tree_whose_walk_cannot_be_made_answers_the_walks_failure() {
    crate::log_capture::install();
    let kernel = Arc::new(FakeKernel::over(&HostKernel));
    let (child, stdin, members) = survivor_tree_over(&kernel);
    kernel.state_pids(Err(libc::EIO));
    let mark = crate::log_capture::mark();

    let err = child
        .graceful_shutdown_tree(Duration::ZERO)
        .expect_err("the SIGTERM walk was not made");

    assert_eq!(crate::log_capture::warns_since(mark, ""), Vec::<String>::new());
    assert_no_walk_was_made(&err);
    assert_eq!(crate::error::first_os_code(&err), Some(libc::EIO), "{err:?}");
    for member in &members {
        assert_eq!(member.is_alive(), Liveness::Alive, "{member:?} was sent nothing");
    }
    // No walk can be made through this kernel, so the members are ended by the close of the stdin they read.
    drop(stdin);
    child.wait().expect("reap the root");
}

/// The drop of a child whose walk could not be made returns no error, so it says the walk's failure: one
/// `warn`, with the OS error.
///
/// Mutants: the scan warns of the failure too; the drop leaves it out.
#[skuld::test]
fn dropping_a_child_whose_walk_cannot_be_made_warns_once_with_the_walks_failure() {
    crate::log_capture::install();
    let kernel = Arc::new(FakeKernel::over(&HostKernel));
    let (child, stdin, _members) = survivor_tree_over(&kernel);
    kernel.state_pids(Err(libc::EIO));
    let mark = crate::log_capture::mark();

    drop(child);

    let warns = crate::log_capture::warns_since(mark, "");
    let os_error = std::io::Error::from_raw_os_error(libc::EIO).to_string();
    assert!(
        matches!(warns.as_slice(), [warn] if warn.starts_with(DROP_WARN)
            && warn.contains("/proc could not be listed")
            && warn.contains(&os_error)),
        "{warns:?}"
    );
    // The drop reaches only the root, so its descendants end on their own once the stdin they read closes.
    drop(stdin);
}

/// The drop of a child whose root exited after a separate `terminate_tree` warns once, as for any tree it cannot
/// vouch for.
///
/// Mutant: a held member that is gone excuses the drop.
#[skuld::test]
fn dropping_a_child_after_a_separate_terminate_tree_and_the_roots_exit_warns_once() {
    let (child, stdin, _survivors) = survivor_tree();
    child.terminate_tree().expect("the walk found the whole tree");
    wait_until_zombie(child.pid());

    assert_eq!(drop_warns(child).len(), 1);

    // The drop only sends, so the members end on their own once the stdin they read closes.
    drop(stdin);
}

/// `terminate_tree` over a root that has exited, whose walk finds no member, answers
/// `Unassessable` and sends nothing: its children were reparented, so a walk from its pid says
/// nothing of the tree.
///
/// Mutant: the empty walk is `Ok`.
#[skuld::test]
fn terminate_tree_over_an_exited_root_with_an_empty_walk_is_unassessable_and_sends_nothing() {
    let (child, stdin) = crate::test_child::held_treewalk_blocker();
    child.kill().expect("kill the root");
    wait_until_zombie(child.pid());
    let sends = crate::send_log::Capture::start();

    let err = child
        .terminate_tree()
        .expect_err("a walk from an exited root finds no member");

    assert!(matches!(err.error(), Error::Unassessable { .. }), "{err:?}");
    assert_eq!(err.outcome(), crate::stop::SendOutcome::NotSent);
    assert_eq!(sends.entries(), vec![], "nothing was sent");
    drop(stdin);
    child.wait().expect("reap the root");
}

/// A `graceful_shutdown_tree` whose root exited before the call does not end at the refused `SIGTERM`:
/// it answers what `kill_tree` answers, so the members an earlier `terminate_tree` reached are killed.
///
/// Mutant: the refused `SIGTERM` ends the call with the held members running.
#[skuld::test]
fn graceful_shutdown_tree_over_an_exited_root_kills_the_held_members() {
    let (child, stdin, survivors) = survivor_tree();
    child.terminate_tree().expect("the walk found the whole tree");
    wait_until_zombie(child.pid());

    let err = child
        .graceful_shutdown_tree(Duration::from_secs(30))
        .expect_err("a root that exited before the call cannot vouch for the tree");

    assert!(matches!(err, Error::Unassessable { .. }), "{err:?}");
    for survivor in &survivors {
        assert_eq!(
            survivor.is_alive(),
            Liveness::Dead,
            "{survivor:?} is killed by identity"
        );
    }
    drop(stdin);
}
