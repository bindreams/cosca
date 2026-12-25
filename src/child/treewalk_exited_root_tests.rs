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
use crate::test_child::{only_child, wait_until_zombie, TERM_SURVIVOR_TREE_ARGV};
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

/// Holds a graceful tree shutdown after its `SIGTERM` until `root` has exited, for a call whose members ignore
/// it: with a grace of zero the call then sweeps at once, instead of waiting a grace out for them.
fn root_exits_before_the_grace(root: u32) -> crate::oneshot_hook::Armed {
    crate::graceful_hooks::at(crate::graceful_hooks::HookPoint::AfterTerminate, move || {
        wait_until_zombie(root)
    })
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
    let root_exits = root_exits_before_the_grace(child.pid());

    let status = child
        .graceful_shutdown_tree(Duration::ZERO)
        .expect("every member its walk found is killed");
    root_exits.assert_fired();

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
/// the root has exited, so the shutdown answers the root's status. Whether a `wait` collected the exit before the
/// kill makes no difference.
///
/// Mutant: a root whose own kill finds it gone is not known to have ended, and the members the kill ended take
/// the shutdown's list out.
#[skuld::test]
fn graceful_shutdown_tree_answers_the_roots_status_after_a_kill_that_made_no_walk_ended_the_members() {
    use std::cell::RefCell;
    use std::rc::Rc;

    let mut refused = Vec::new();
    for waited in [false, true] {
        let row = format!("the exit collected before the kill: {waited}");
        let kernel = Arc::new(FakeKernel::over(&HostKernel));
        let (child, stdin, survivors) = survivor_tree_over(&kernel);
        let child = Rc::new(child);
        let killed = Rc::new(RefCell::new(None));
        let hook = crate::graceful_hooks::at(crate::graceful_hooks::HookPoint::AfterTerminate, {
            let (child, killed, kernel) = (Rc::clone(&child), Rc::clone(&killed), Arc::clone(&kernel));
            move || {
                wait_until_zombie(child.pid());
                if waited {
                    assert_sigtermed(child.wait().expect("the root has exited"));
                }
                kernel.state_pids(Err(libc::EIO));
                *killed.borrow_mut() = Some(child.kill_tree());
                // The shutdown's own sweep can walk again.
                kernel.state_pids(Ok(&[child.pid()]));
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
/// With the root exited, a zero grace sweeps at once instead of waiting it out for them.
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
        .graceful_shutdown_tree(Duration::ZERO)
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
    let root_exits = root_exits_before_the_grace(child.pid());

    let status = child
        .graceful_shutdown_tree_timeout(Duration::ZERO, Duration::from_secs(3600))
        .expect("every member its walk found is killed");
    root_exits.assert_fired();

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
    let root_exits = root_exits_before_the_grace(child.pid());
    let mut child = crate::tokio::Child { inner: child };

    let status = child
        .graceful_shutdown_tree_timeout(Duration::ZERO, Duration::from_secs(3600))
        .await
        .expect("every member its walk found is killed");
    root_exits.assert_fired();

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

/// The grace is every held member's: the root exits on the `SIGTERM` at once, the leaf goes on until the
/// call waits for it, and the sweep then finds nobody to kill. The leaf's own report of the end of its input
/// shows that nothing killed it.
///
/// Mutant: the grace waits for the root alone (the sweep kills the leaf, which reports no end).
#[skuld::test]
fn graceful_shutdown_tree_waits_the_grace_for_a_member_that_exits_after_the_root() {
    let (child, stdin, stdout) = crate::test_child::ready_tree(crate::test_child::leaf_outliving_tree_argv(), |cmd| {
        cmd.contain_with(ContainMode::TreeWalk);
    });
    let (after_term, _blocks) = crate::test_child::end_stdin_at_the_first_wait_past_the_root(child.pid(), || (), stdin);

    let status = child
        .graceful_shutdown_tree(Duration::from_secs(30))
        .expect("every member exited in the grace");

    after_term.assert_fired();
    assert_eq!(
        crate::test_child::signal_reports_to_end(stdout),
        crate::test_child::LEAF_OUTLIVING_REPORTS
    );
    assert_eq!(status.code(), Some(0), "the root's own exit: {status:?}");
    assert_eq!(drop_warns(child), Vec::<String>::new());
}

/// Kills `member`, a descendant of the test's child, and returns once it has exited: its children are reparented by
/// then.
fn end_member(member: ProcessId) {
    let process = crate::Process::open(member)
        .expect("open the member")
        .expect("the member runs");
    process.kill().expect("kill the member");
    process.wait().expect("the member exits");
}

/// A member forked while the stop action runs, before the action's `SIGTERM` walk, is one that walk reaches: the
/// call waits the grace for it, and it ends by itself there, as its `done` shows. The member ignores the signal and
/// lives until its input ends, which the test does at the call's first wait past the root.
///
/// Mutant: the grace waits only for members the call knew before the action (the sweep kills this one, and nothing
/// is reported).
#[skuld::test]
fn graceful_shutdown_tree_waits_the_grace_for_a_member_forked_while_its_stop_action_ran() {
    use std::io::{Read as _, Write as _};
    use std::sync::{Arc, Mutex};

    /// Ends the tree's stdin, which the stop action shares, when it drops.
    struct EndsStdin(Arc<Mutex<Option<crate::PipeWriter>>>);
    impl Drop for EndsStdin {
        fn drop(&mut self) {
            drop(self.0.lock().expect("no panic holds the stdin").take());
        }
    }

    let argv = [
        "sh",
        "-c",
        "exec 3<&0; echo r; read _ <&3; (trap '' TERM; echo f; cat <&3 >/dev/null; echo done) & wait",
    ];
    let pipes: Arc<Mutex<Option<crate::PipeReader>>> = Arc::default();
    let stdin: Arc<Mutex<Option<crate::PipeWriter>>> = Arc::default();
    let (to_the_root, from_the_root) = (Arc::clone(&stdin), Arc::clone(&pipes));
    let (child, writer, reader) = crate::test_child::ready_tree(argv, |cmd| {
        cmd.contain_with(ContainMode::TreeWalk).graceful_stop(move |target| {
            let mut stdin = to_the_root.lock().expect("no panic holds the stdin");
            stdin.as_mut().expect("the tree's stdin").write_all(b"\n")?;
            let mut forked = [0u8; 2];
            let mut stdout = from_the_root.lock().expect("no panic holds the stdout");
            stdout.as_mut().expect("the tree's stdout").read_exact(&mut forked)?;
            assert_eq!(&forked, b"f\n", "the member is forked, and ignores the SIGTERM");
            crate::stop::send_signal(target, crate::Signal::Term)
        });
    });
    *stdin.lock().expect("the stdin") = Some(writer);
    *pipes.lock().expect("the stdout") = Some(reader);
    let (after_term, _blocks) =
        crate::test_child::end_stdin_at_the_first_wait_past_the_root(child.pid(), || (), EndsStdin(Arc::clone(&stdin)));

    let answer = child.graceful_shutdown_tree(Duration::from_secs(30));

    after_term.assert_fired();
    let stdout = pipes.lock().expect("the stdout").take().expect("the tree's stdout");
    assert_eq!(
        crate::test_child::signal_reports_to_end(stdout),
        ["done"],
        "the member ended by itself: {answer:?}"
    );
    assert_sigtermed(answer.expect("every member exited in the grace"));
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
        .graceful_shutdown_tree(Duration::ZERO)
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

// What the call's walk, or its grace, could not reach =====

/// [`survivor_tree`] with its stdout, its subshell and the leaf below that.
fn survivors_reporting() -> (crate::Child, crate::PipeWriter, crate::PipeReader, ProcessId, ProcessId) {
    let (child, stdin, stdout) = crate::test_child::ready_tree(TERM_SURVIVOR_TREE_ARGV.iter().copied(), |cmd| {
        cmd.contain_with(ContainMode::TreeWalk);
    });
    let subshell = only_child(child.id().expect("the root's identity"));
    (child, stdin, stdout, subshell, only_child(subshell))
}

/// A member that the call's `SIGTERM` walk could not read (here: open) does not take the others' grace: the walk
/// signalled the subshell, and the call waits for it. Nothing vouches for the unread leaf once the root is gone, so
/// the call is `Unassessable`. Both report the end of their input: nobody was killed.
///
/// Mutants: an incomplete walk ends the grace (the subshell is killed); it is not reported (`Ok`).
#[skuld::test]
fn graceful_shutdown_tree_waits_for_the_members_its_walk_read_when_it_could_not_read_another() {
    let (mut child, stdin, stdout, subshell, leaf) = survivors_reporting();
    let kernel = FakeKernel::over(&HostKernel).on_pidfd_open(leaf.pid(), Err(rustix::io::Errno::MFILE));
    crate::test_child::walk_over(&mut child, kernel);
    let (after_term, blocks) = crate::test_child::end_stdin_at_the_first_wait_past_the_root(child.pid(), || (), stdin);

    let answer = child.graceful_shutdown_tree(Duration::from_secs(30));

    after_term.assert_fired();
    let subshell = subshell.is_alive();
    // A call that never waited for the members has not ended their input.
    drop(blocks);
    let reports = crate::test_child::signal_reports_to_end(stdout);
    assert_eq!(subshell, Liveness::Dead, "{answer:?}");
    assert_eq!(reports, ["leaf", "sub"], "{answer:?}");
    assert!(matches!(answer, Err(Error::Unassessable { .. })), "{answer:?}");
}

/// A member that cannot be opened with grace left is the call's watch failure, and the others get their grace: the
/// leaf reports the end of its input, at the call's wait for it. The sweep then opens the member and kills it, if it
/// still runs.
///
/// Mutants: the failed open ends the wait (the leaf is killed); it is dropped (`Ok`).
#[skuld::test]
fn graceful_shutdown_tree_waits_for_the_others_when_a_member_cannot_be_opened_in_the_grace() {
    let (mut child, stdin, stdout, subshell, _) = survivors_reporting();
    let (refused, kernel) = crate::test_child::RefusedOpen::of(subshell);
    crate::test_child::walk_over(&mut child, kernel);
    let refuse = refused.refuse();
    let (after_term, blocks) =
        crate::test_child::end_stdin_at_the_first_wait_past_the_root(child.pid(), refuse, (refused, stdin));

    let answer = child.graceful_shutdown_tree(Duration::from_secs(30));

    after_term.assert_fired();
    // A call that never waited for the members has not ended their input.
    drop(blocks);
    let reports = crate::test_child::signal_reports_to_end(stdout);
    assert!(reports.iter().any(|report| report == "leaf"), "{reports:?}, {answer:?}");
    crate::test_child::assert_unwatched(&answer.expect_err("a member was not watched"), subshell);
}

/// A `kill_tree` from another thread while the call waits its grace for the members, which ignore the `SIGTERM`. The
/// kill comes at the call's first wait past the root and ends them, so the grace ends long before its hour. The call
/// listed them while the root ran, so it answers the root's status; the kill listed nothing then, and is
/// `Unassessable`. No member reports the end of its input: each was killed.
///
/// Mutants: the kill's settlement forgets the call's list (the call is `Unassessable`); the call holds the tree's claim
/// through its grace (the kill's wait for the claim ends the members' input, and they report it).
#[skuld::test]
fn graceful_shutdown_tree_answers_the_roots_status_when_another_thread_kills_the_tree_in_its_grace() {
    let (child, stdin, stdout, subshell, leaf) = survivors_reporting();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let (after_term, blocks) =
        crate::test_child::end_stdin_at_the_first_wait_past_the_root(child.pid(), || (), release);

    let (answer, killed) = std::thread::scope(|scope| {
        let child = &child;
        let killer = scope.spawn(move || {
            released.recv().expect_err("the call's first wait drops the sender");
            let _ends_stdin = crate::wait::block_probe::on_condvar_block(move || drop(stdin));
            child.kill_tree()
        });
        let answer = child.graceful_shutdown_tree(Duration::from_secs(3600));
        // A call that never waited past the root has not released the kill.
        drop(blocks);
        (answer, killer.join().expect("the kill does not panic"))
    });

    after_term.assert_fired();
    assert_eq!(
        crate::test_child::signal_reports_to_end(stdout),
        Vec::<String>::new(),
        "{answer:?}, {killed:?}"
    );
    assert!(matches!(killed, Err(Error::Unassessable { .. })), "{killed:?}");
    assert_sigtermed(answer.expect("the call listed every member while the root ran"));
    for member in [subshell, leaf] {
        assert_eq!(member.is_alive(), Liveness::Dead, "{member:?} is killed");
    }
    assert_eq!(drop_warns(child), Vec::<String>::new());
}

/// With no grace left nobody is opened for it, so a member that cannot be read is the sweep's failure alone: the
/// root outlives the grace, and the sweep's own walk names the member.
///
/// Mutant: a grace that is over is a watch failure of the members.
#[skuld::test]
fn graceful_shutdown_tree_with_no_grace_reports_an_unreadable_member_as_its_sweep_does() {
    let (mut child, stdin, stdout) =
        crate::test_child::ready_tree(crate::test_child::TERM_IGNORING_TREE_ARGV.iter().copied(), |cmd| {
            cmd.contain_with(ContainMode::TreeWalk);
        });
    let leaf = only_child(only_child(child.id().expect("the root's identity")));
    let kernel = FakeKernel::over(&HostKernel).on_pidfd_open(leaf.pid(), Err(rustix::io::Errno::MFILE));
    crate::test_child::walk_over(&mut child, kernel);

    let answer = child.graceful_shutdown_tree(Duration::ZERO);

    drop(stdin);
    drop(stdout);
    let err = answer.expect_err("the sweep left a member");
    let text = crate::error::Report(&err).to_string();
    assert!(text.contains(&format!("pid {}", leaf.pid())), "{text}");
    assert!(!text.contains("could not be watched"), "{text}");
}

// What left the tree around the call's walk =====

/// A stop action that runs `before` on the target's pid and then sends the default `SIGTERM`.
fn term_after(
    before: impl Fn(ProcessId) + Send + Sync + 'static,
) -> impl Fn(&crate::StopTarget<'_>) -> Result<(), Error> + Send + Sync + 'static {
    move |target| {
        before(target.child().id().expect("the root's identity"));
        crate::stop::send_signal(target, crate::Signal::Term)
    }
}

/// A member whose parent exits before the walk reads it has left the tree: it is not signalled, waited for or
/// killed. The parent is a zombie at the walk, so its own wait ends at once, and the call is `Ok`.
///
/// Mutant: an exited member is waited for as a running one, or is a watch failure.
#[skuld::test]
fn graceful_shutdown_tree_leaves_a_member_reparented_before_its_walk() {
    let (child, stdin, stdout) = crate::test_child::ready_tree(TERM_SURVIVOR_TREE_ARGV.iter().copied(), |cmd| {
        cmd.contain_with(ContainMode::TreeWalk)
            .graceful_stop(term_after(|root| end_member(only_child(root))));
    });
    let leaf = only_child(only_child(child.id().expect("the root's identity")));

    let answer = child.graceful_shutdown_tree(Duration::from_secs(30));

    let left = leaf.is_alive();
    drop(stdin);
    assert_eq!(crate::test_child::signal_reports_to_end(stdout), ["leaf"], "{answer:?}");
    assert_eq!(left, Liveness::Alive, "{answer:?}");
    assert_sigtermed(answer.expect("the walk reached the whole tree"));
}

/// A member that exited and was reaped before the walk is in no table: the call is `Ok`.
///
/// Mutant: the grace waits for a member the call knew before the walk, as unread.
#[skuld::test]
fn graceful_shutdown_tree_is_ok_when_a_member_was_reaped_before_its_walk() {
    use std::io::Read as _;
    use std::sync::Mutex;

    let argv = [
        "sh",
        "-c",
        "exec 3<&0; cat <&3 >/dev/null & echo r; wait; echo reaped; exec cat <&3 >/dev/null",
    ];
    let stdout: Arc<Mutex<Option<crate::PipeReader>>> = Arc::default();
    let from_the_root = Arc::clone(&stdout);
    let (child, stdin, reader) = crate::test_child::ready_tree(argv, |cmd| {
        cmd.contain_with(ContainMode::TreeWalk)
            .graceful_stop(term_after(move |root| {
                end_member(only_child(root));
                let mut reaped = [0u8; 7];
                let mut stdout = from_the_root.lock().expect("no panic holds the stdout");
                let stdout = stdout.as_mut().expect("the tree's stdout");
                stdout.read_exact(&mut reaped).expect("the root's report");
                assert_eq!(&reaped, b"reaped\n");
            }));
    });
    *stdout.lock().expect("the stdout") = Some(reader);

    let status = child
        .graceful_shutdown_tree(Duration::from_secs(30))
        .expect("the walk reached the whole tree");

    assert_sigtermed(status);
    drop(stdin);
}

/// A process forked after the last send is not waited for, and once the root has exited the sweep does not find it:
/// the call is `Ok` with the process running on. The member that forked it runs until the call waits for it; a wait
/// after that one would be for the process alone, and would end it.
///
/// Mutant: the grace lists the tree again, below the members it waits for.
#[skuld::test]
fn graceful_shutdown_tree_leaves_a_process_forked_after_its_last_send() {
    use std::cell::Cell;
    use std::io::{BufRead as _, Write as _};
    use std::rc::Rc;

    let argv = [
        "sh",
        "-c",
        "exec 3<&0; (trap '' TERM; echo r; read -r _ <&3; cat <&3 >/dev/null & echo $!; wait) & wait",
    ];
    let (child, mut stdin, stdout) = crate::test_child::ready_tree(argv, |cmd| {
        cmd.contain_with(ContainMode::TreeWalk);
    });
    let root = child.pid();
    let subshell = only_child(child.id().expect("the root's identity"));
    let (forked, held) = (Rc::new(Cell::new(None)), Rc::new(Cell::new(None)));
    let after_term = crate::graceful_hooks::at(crate::graceful_hooks::HookPoint::AfterTerminate, {
        let (forked, held) = (Rc::clone(&forked), Rc::clone(&held));
        move || {
            wait_until_zombie(root);
            stdin.write_all(b"\n").expect("tell the subshell to fork");
            let mut pid = String::new();
            std::io::BufReader::new(stdout)
                .read_line(&mut pid)
                .expect("the forked pid");
            let id = ProcessId::of(pid.trim().parse().expect("a pid"))
                .found()
                .expect("it runs");
            held.set(Some(stdin));
            forked.set(Some(id));
        }
    });
    let blocks = crate::wait::block_probe::on_each_block({
        let (forked, held) = (Rc::clone(&forked), Rc::clone(&held));
        let mut forker = Some(subshell);
        move |_| {
            if forked.get().is_none() {
                return;
            }
            match forker.take() {
                Some(forker) => end_member(forker),
                None => drop(held.take()),
            }
        }
    });

    let answer = child.graceful_shutdown_tree(Duration::from_secs(30));

    drop(blocks);
    after_term.assert_fired();
    let left = forked.get().expect("the subshell forked").is_alive();
    drop(held.take());
    assert_sigtermed(answer.expect("every member the walk reached exited in the grace"));
    assert_eq!(left, Liveness::Alive, "the call waited for it");
}

/// The documented limit: an action that makes no prepared send walks nothing, so when it ends the root itself the
/// call has no member to wait for or to kill. It says so at once, and the members run on.
///
/// Mutant: the call is `Ok`.
#[skuld::test]
fn graceful_shutdown_tree_after_an_action_that_sent_nothing_and_ended_the_root_is_unassessable() {
    let (child, stdin, stdout) = crate::test_child::ready_tree(TERM_SURVIVOR_TREE_ARGV.iter().copied(), |cmd| {
        cmd.contain_with(ContainMode::TreeWalk)
            .graceful_stop(|target: &crate::StopTarget<'_>| {
                end_member(target.child().id().expect("the root's identity"));
                Ok::<(), Error>(())
            });
    });

    let answer = child.graceful_shutdown_tree(Duration::from_secs(30));

    drop(stdin);
    assert_eq!(
        crate::test_child::signal_reports_to_end(stdout),
        ["leaf", "sub"],
        "{answer:?}"
    );
    assert!(matches!(answer, Err(Error::Unassessable { .. })), "{answer:?}");
}
