//! A `TreeWalk` tree whose root has exited (unreaped, so its pid is still pinned): the kernel
//! reparented its children at the exit, so a walk from the root's pid finds none of them. A tree
//! call must not answer `Ok` for that, and a graceful shutdown kills the members its `SIGTERM` walk
//! found while the root was alive, by identity (#940). Linux only: on macOS a `TreeWalk` root is an fd
//! marker.

use std::time::Duration;

use crate::error::Error;
use crate::identity::{Liveness, ProcessId};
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
    let (child, stdin, stdout) = crate::test_child::ready_tree(argv, |cmd| {
        cmd.contain_with(ContainMode::TreeWalk);
    });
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

/// A root that ignores the `SIGTERM` outlives the grace, and the `SIGTERM` ends its child, which
/// reparents the member below it out of the sweep's walk from the root: the member the call's own walk
/// reached is killed by identity, and the root by the sweep. The call waits for the child to end
/// before the sweep, so the member is reparented whatever the scheduling.
///
/// Mutant: the sweep kills only what the walk from the live root finds.
#[skuld::test]
fn graceful_shutdown_tree_kills_a_member_reparented_while_the_root_outlives_the_grace() {
    let (child, stdin, members) = tree_of(crate::test_child::ROOT_OUTLIVING_THE_GRACE_ARGV);
    let reparented = crate::test_child::wait_for_the_middle_to_exit_after_the_term(child.id().expect("the root"));

    let status = child
        .graceful_shutdown_tree(Duration::ZERO)
        .expect("every member the walk reached is killed");

    reparented.assert_fired();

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

/// The timed call keeps the walk's token as the untimed one does: the root ends on the `SIGTERM`, the sweep kills
/// the members the call's own walk found by identity and waits for them within the timeout, and the call answers the
/// root's real status once they are gone. The drop afterwards has nothing to warn of.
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

/// The grace is every listed member's: the root exits on the `SIGTERM` at once, the leaf goes on until the
/// call waits for it, and the sweep then finds nobody to kill. The leaf's own report of the end of its input
/// shows that nothing killed it.
///
/// Mutant: the grace waits for the root alone (the sweep kills the leaf, which reports no end).
#[skuld::test]
fn graceful_shutdown_tree_waits_the_grace_for_a_member_that_exits_after_the_root() {
    let (child, stdin, stdout) = crate::test_child::ready_tree(crate::test_child::leaf_outliving_tree_argv(), |cmd| {
        cmd.contain_with(ContainMode::TreeWalk);
    });
    let (after_term, _blocks) = crate::test_child::end_stdin_at_the_first_wait_past_the_root(child.pid(), stdin);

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

/// Has `child`, a `TreeWalk`, walk its tree through `kernel`, and stop by `between` and then the default action. The
/// listing before the stop reads `stat`, a member's, once, for its table: `kernel` refuses to open that member. The
/// stop's walk reads it again.
fn stop_through(
    child: &mut crate::Child,
    kernel: &std::sync::Arc<crate::identity::FakeKernel<'static>>,
    stat: String,
    between: impl Fn() + Send + Sync + 'static,
) {
    use crate::containment::mechanism::Mechanism;

    let kernel = std::sync::Arc::clone(kernel);
    let root = child.id().expect("the root's identity");
    let walker = crate::containment::treewalk::Walker::new(root, crate::identity::spawn_kernel(kernel.clone()));
    child.tree = crate::containment::Tree::contained(Mechanism::Walk(walker));
    child.proc.link_tree(child.tree.root_ended_record());
    child.stop = crate::stop::StopAction::sync(move |target| {
        assert_eq!(kernel.reads_of(&stat), 1, "the listing read the table once");
        between();
        crate::stop::default(target)?;
        assert!(kernel.reads_of(&stat) > 1, "the stop walked the tree");
        Ok(())
    });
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

/// A member that the listing before the stop could not read (`EMFILE`), and that the call's own `SIGTERM` walk read
/// and signalled, is waited for as any other. Nobody was left out of the wait, so the answer is the root's status.
///
/// Mutant: what the listing could not name stays a failure whatever the walk read.
#[skuld::test]
fn graceful_shutdown_tree_is_ok_when_its_sigterm_walk_read_whom_its_listing_could_not() {
    use crate::child::front_cgroup_tests::pidfd_of;
    use crate::identity::{FakeKernel, HostKernel};

    let (mut child, stdin, stdout) =
        crate::test_child::ready_tree(crate::test_child::leaf_outliving_tree_argv(), |cmd| {
            cmd.contain_with(ContainMode::TreeWalk);
        });
    let root = child.id().expect("the root's identity");
    let [leaf] = root.children(Recursive::Yes).expect("the root's descendants")[..] else {
        panic!("the root has one descendant, the leaf");
    };
    // The table of each walk reads the leaf's `stat` once, before the walk opens it.
    let stat = format!("{}/stat", leaf.pid());
    let kernel = std::sync::Arc::new(
        FakeKernel::over(&HostKernel)
            .on_pidfd_open(leaf.pid(), Err(rustix::io::Errno::MFILE))
            .on_pidfd_open_after_reads(leaf.pid(), &stat, 2, Ok(pidfd_of(leaf.pid()))),
    );
    stop_through(&mut child, &kernel, stat, || {});
    let (after_term, _blocks) = crate::test_child::end_stdin_at_the_first_wait_past_the_root(child.pid(), stdin);

    let answer = child.graceful_shutdown_tree(Duration::from_secs(30));

    after_term.assert_fired();
    assert_eq!(
        crate::test_child::signal_reports_to_end(stdout),
        crate::test_child::LEAF_OUTLIVING_REPORTS,
        "the leaf was signalled and waited for: {answer:?}"
    );
    let status = answer.expect("the walk read everybody, and everybody exited in the grace");
    assert_eq!(status.code(), Some(0), "the root's own exit: {status:?}");
}

/// A member that the listing could not read, and whose parent exits before the call's `SIGTERM` walk, is out of the
/// tree by then: the walk reads every candidate and never meets it. Nobody signals it, waits for it or kills it, and
/// the call's error names it.
///
/// Mutant: a complete walk drops every failure of the listing (the call answers the root's status).
#[skuld::test]
fn graceful_shutdown_tree_names_a_member_its_listing_could_not_read_and_its_complete_walk_never_met() {
    use crate::identity::{FakeKernel, HostKernel};

    let (mut child, stdin, survivors) = survivor_tree();
    let root = child.id().expect("the root's identity");
    let [middle] = root.children(Recursive::No).expect("the root's child")[..] else {
        panic!("the root has one child, the subshell");
    };
    let leaf = *survivors.iter().find(|member| **member != middle).expect("the leaf");
    let kernel =
        std::sync::Arc::new(FakeKernel::over(&HostKernel).on_pidfd_open(leaf.pid(), Err(rustix::io::Errno::MFILE)));
    stop_through(&mut child, &kernel, format!("{}/stat", leaf.pid()), move || {
        end_member(middle);
    });

    let answer = child.graceful_shutdown_tree(Duration::from_secs(30));

    assert_eq!(leaf.is_alive(), Liveness::Alive, "nobody ended the leaf: {answer:?}");
    let Err(Error::Unassessable { detail, .. }) = &answer else {
        panic!("the call left the leaf running and does not say so: {answer:?}");
    };
    assert!(
        detail.contains(&format!("pid {} ", leaf.pid())) && detail.contains("the grace did not wait for it"),
        "{detail}"
    );
    drop(stdin);
}

/// A member that the listing could not read, and that the call's `SIGTERM` walk found exited and unreaped, has
/// nothing left to wait for: the answer is the root's status.
///
/// Mutant: only a member that still runs is resolved (the call names one that has exited).
#[skuld::test]
fn graceful_shutdown_tree_is_ok_when_its_sigterm_walk_found_whom_its_listing_could_not_read_exited() {
    use crate::child::front_cgroup_tests::pidfd_of;
    use crate::identity::{FakeKernel, HostKernel};

    // The member says `r` once the root is `cat`, which reaps nobody: a shell may reap it as it exits.
    let (mut child, stdin, members) = tree_of(&[
        "sh",
        "-c",
        "exec 3<&0; \
         { until read -r name </proc/$$/comm && [ \"$name\" = cat ]; do :; done; echo r; exec cat <&3 3<&-; } & \
         exec cat",
    ]);
    let [member] = members[..] else {
        panic!("the root has one descendant: {members:?}");
    };
    let stat = format!("{}/stat", member.pid());
    let kernel = std::sync::Arc::new(
        FakeKernel::over(&HostKernel)
            .on_pidfd_open(member.pid(), Err(rustix::io::Errno::MFILE))
            .on_pidfd_open_after_reads(member.pid(), &stat, 2, Ok(pidfd_of(member.pid()))),
    );
    stop_through(&mut child, &kernel, stat, move || end_member(member));

    let answer = child.graceful_shutdown_tree(Duration::from_secs(30));

    assert_sigtermed(answer.expect("the walk found the member exited"));
    drop(stdin);
}

/// The members are listed before the stop action runs: an action that ends the root by a signal of its own,
/// with no prepared send, leaves the leaf reparented, and the call still waits the grace for it. The leaf ends
/// at that wait. No send of the call listed the tree, so its sweep cannot vouch for it and the answer is an
/// error.
///
/// Mutant: the listing is taken after the action (nobody is waited for, and the leaf runs on).
#[skuld::test]
fn graceful_shutdown_tree_lists_the_members_before_an_action_that_ends_the_root() {
    let (child, stdin, stdout) = crate::test_child::ready_tree(crate::test_child::leaf_outliving_tree_argv(), |cmd| {
        cmd.contain_with(ContainMode::TreeWalk).graceful_stop(|target| {
            let root = nix::unistd::Pid::from_raw(i32::try_from(target.pid()).expect("a pid fits"));
            nix::sys::signal::kill(root, nix::sys::signal::Signal::SIGTERM).expect("signal the root");
            wait_until_zombie(target.pid());
            Ok(())
        });
    });
    let [leaf] = child
        .id()
        .expect("the root's identity")
        .children(Recursive::Yes)
        .expect("the root's descendants")[..]
    else {
        panic!("the root has one descendant, the leaf");
    };
    let (after_term, blocks) = crate::test_child::end_stdin_at_the_first_wait_past_the_root(child.pid(), stdin);

    let answer = child.graceful_shutdown_tree(Duration::from_secs(30));

    after_term.assert_fired();
    assert_eq!(
        leaf.is_alive(),
        Liveness::Dead,
        "the call waited for the leaf: {answer:?}"
    );
    assert!(matches!(answer, Err(Error::Unassessable { .. })), "{answer:?}");
    drop(blocks);
    assert_eq!(
        crate::test_child::signal_reports_to_end(stdout),
        ["leaf eof", "root SIGTERM"]
    );
}

/// A member forked while the stop action runs is in no listing made before it, and the action's own `SIGTERM`
/// walk reaches it: the call waits the grace for it, and it ends by itself there, as its `done` shows. The member
/// ignores the signal and lives until its input ends, which the test does at the call's first wait past the root.
///
/// Mutant: the grace waits only for the members listed before the action (the sweep kills this one, and nothing is
/// reported).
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
        crate::test_child::end_stdin_at_the_first_wait_past_the_root(child.pid(), EndsStdin(Arc::clone(&stdin)));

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

/// A `kill_tree` whose walk was not made over a root its handle sees running keeps the members the tree
/// holds, and the retry's walk from that root reaches what an interior member forked since: the held
/// subshell is not killed in the first call, so the leaf below it is still under the root when the
/// retry walks, and ends with it. The first call is the sweep's own settlement, which the tree's
/// settlement answers as `Child::kill_tree`'s unwalked arm does over a running root: no real walk can
/// be made to fail.
///
/// Mutant: the held subshell is killed in the first call, so its leaf is reparented out of the retry's
/// walk and survives it.
#[skuld::test]
fn a_retry_after_an_unwalked_kill_tree_over_a_running_root_reaches_what_a_held_member_forked() {
    use crate::containment::dispatch::{Keeping, TreeKillOutcome};
    use crate::containment::treewalk::Listing;
    let (child, stdin, survivors) = survivor_tree();
    let root = child.id().expect("the root's identity");
    let [subshell] = root.children(Recursive::No).expect("the root's child")[..] else {
        panic!("the root has one child, the subshell");
    };
    let leaf = *survivors.iter().find(|member| **member != subshell).expect("the leaf");
    child.tree.hold_walked(
        Listing {
            members: vec![subshell],
            complete: true,
            unread: Vec::new(),
        },
        None,
    );
    let unwalked = Error::Unassessable {
        detail: "the process table could not be read".into(),
        source: None,
    };

    let settled = child.tree.settle_for_kill_tree(
        TreeKillOutcome::Unwalked(unwalked),
        false,
        Keeping::ForWalkFromRunningRoot,
    );

    assert!(
        matches!(settled.answer, Err(Error::Unassessable { .. })),
        "{:?}",
        settled.answer
    );
    assert_eq!(settled.killed_again, [], "the held subshell is kept for the retry");
    assert_eq!(subshell.is_alive(), Liveness::Alive, "the held subshell runs on");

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

/// The drop of such a child warns once, as for any tree it cannot vouch for.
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
