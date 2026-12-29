//! The sync `Child` asks its own handle whether the root is still its child: [`RootState`]. The
//! drop and the failed-spawn cleanup act on that answer alone.

use crate::log_capture::warns_since;
use crate::signal::RootState;
use crate::test_child::Console;

/// After this handle's own wait the root is still a zombie of ours: `Unreaped`, and nothing around
/// it warns.
///
/// Mutant: `RootHandle::state` reads a root whose exit was recorded as `Reaped`.
#[skuld::test]
fn state_after_own_wait_is_unreaped_without_a_warn() {
    crate::log_capture::install();
    let child = crate::test_child::command(Console::Hidden)
        .args(["true"])
        .spawn()
        .expect("spawn");
    child.wait().expect("wait");

    let mark = crate::log_capture::mark();
    let state = child.proc.state();
    drop(child);

    assert!(matches!(state, RootState::Unreaped), "{state:?}");
    assert_eq!(warns_since(mark, ""), Vec::<String>::new());
}

/// An uncontained root reaped elsewhere, whose handle is refused every look: nothing shows what became
/// of it. The teardown ends at the refused wait, says `Unknown` and warns once.
///
/// Mutant: a root whose number names no process is taken for reaped.
#[skuld::test]
fn a_teardown_of_an_uncontained_root_whose_every_look_is_refused_is_unknown() {
    use crate::error::ChildFate;
    use crate::os_process::fake::ReapAnswer;

    crate::log_capture::install();
    let mut child = crate::test_child::command(Console::Hidden)
        .args(["true"])
        .spawn()
        .expect("spawn");
    crate::test_child::reaped_elsewhere::reap_behind(child.pid());
    let fake = child.proc.script_over(|f| {
        f.peeks([Err(std::io::Error::other("forced peek failure"))])
            .reaps([ReapAnswer::Err(std::io::ErrorKind::PermissionDenied)])
    });

    let mark = crate::log_capture::mark();
    let torn = child.tear_down_dropped();

    fake.assert_peeks_exhausted();
    assert_eq!(torn.fate, ChildFate::Unknown);
    let warns = warns_since(mark, "");
    assert_eq!(warns.len(), 1, "one warn for the event: {warns:?}");
    assert!(
        warns[0].contains("RootState::Unknown") && warns[0].contains("the wait failed"),
        "{warns:?}"
    );
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::containment::unix::fault::record_kill_group;
    use crate::send_log::{Capture, Via};
    use crate::signal::Sig;
    use crate::test_child::pid_reuse::{in_fresh_pid_ns, reap_behind_and_reuse, sigusr1_and_wait};
    use crate::test_groups::namespaces;
    use crate::ContainMode;

    fn session_blocker() -> (crate::Child, crate::PipeWriter) {
        session_blocker_over(None, crate::identity::HostKernel)
    }

    /// [`session_blocker`] whose spawn reports `elevation` (a child launched behind that backend),
    /// over `kernel`.
    fn session_blocker_over(
        elevation: Option<crate::elevation::ElevationReport>,
        kernel: impl crate::identity::Kernel + Send + 'static,
    ) -> (crate::Child, crate::PipeWriter) {
        let (stdin, writer) = crate::test_child::held_writer_stdin();
        let mut cmd = crate::test_child::command(Console::Hidden);
        cmd.args(crate::test_child::BLOCKER_ARGV.iter().copied());
        cmd.stdin(stdin).expect("set stdin");
        cmd.contain_with(ContainMode::Session);
        cmd.set_elevation_report(elevation);
        let child = crate::child::spawn::spawn_with(&mut cmd, kernel)
            .map_err(crate::error::Error::from)
            .expect("spawn");
        (child, writer)
    }

    /// A process-group child reaped behind its back, and its pid reused: the child's own pidfd shows
    /// the reap. The drop sends no `killpg` by the group's number.
    ///
    /// Mutant: the drop takes no evidence from the handle (`DropView::read` ignores
    /// `proc.state()`).
    fn drop_after_foreign_reap_and_reuse_body() {
        let recorder = record_kill_group();
        let (child, writer) = session_blocker();
        assert!(
            child.tree.signals_a_group_for_test(),
            "the test needs a group named by the root's pid, which ContainMode::Session makes"
        );
        drop(writer);
        let reuser = reap_behind_and_reuse(child.pid());

        drop(child);

        assert_eq!(
            recorder.killed(),
            Vec::<i32>::new(),
            "no killpg by a reaped root's number"
        );
        assert_eq!(
            sigusr1_and_wait(reuser),
            Some(libc::SIGUSR1),
            "the reuser must have been signalled by the test alone"
        );
    }
    in_fresh_pid_ns!(
        namespaces_sync_pgroup_drop_after_foreign_reap_and_reuse_sends_no_killpg,
        fixture_sync_pgroup_drop_reuse_driver,
        fixture_sync_pgroup_drop_reuse_init,
        drop_after_foreign_reap_and_reuse_body
    );

    /// A peek that fails on the root's own pidfd cannot show the root is reaped or not: the drop
    /// names `RootState::Unknown`, skips the channels that name the tree by the root's number, and
    /// still kills the root, through its pidfd, and reaps it.
    ///
    /// Mutant: `Unknown` is taken as `Reaped` (no root kill, and the log names no `Unknown`).
    #[skuld::test]
    fn a_failed_root_peek_skips_number_named_channels_and_still_kills_the_root() {
        crate::log_capture::install();
        let recorder = record_kill_group();
        let (mut child, writer) = session_blocker_over(None, crate::test_child::without_group_signal());
        // Released once the drop's root kill returned, so a drop that sent none ends it with 0.
        let blocker = crate::child::spawn::fault::release_between_kill_and_wait(writer);
        let pid = child.pid();
        let sends = Capture::start();
        let mark = crate::log_capture::mark();
        let fake = child
            .proc
            .script_over(|f| f.peeks([Err(std::io::Error::other("forced peek failure"))]));

        drop(child);

        fake.assert_peeks_exhausted();
        blocker.assert_killed();
        assert!(!crate::test_child::is_unreaped_child(pid), "the drop reaped the root");
        assert!(
            crate::log_capture::contains_since(mark, "RootState::Unknown"),
            "the drop must name the unknown root state"
        );
        assert_eq!(
            recorder.killed(),
            Vec::<i32>::new(),
            "no killpg by an unconfirmed root's number"
        );
        assert_eq!(sends.entries(), vec![(pid, Sig::Kill, Via::Pidfd)]);
        let warns = warns_since(mark, "");
        assert_eq!(warns.len(), 1, "one warn for the event: {warns:?}");
        assert!(
            warns[0].contains(&format!("pgid {pid}")),
            "the warn names the group left alone: {warns:?}"
        );
        assert!(
            !crate::log_capture::contains_since(mark, "kill_tree()"),
            "no wait happened and kill_tree has no RootState gate: no remedy to name"
        );
    }

    /// A failed spawn's cleanup of an unknown root has the handle's failure in the spawn's error, and warns
    /// of nothing.
    ///
    /// Mutants: the cleanup warns too; the cleanup leaves the handle armed, so its drop warns "already
    /// reaped" about a `Child` the caller never received.
    ///
    /// Over a kernel without `PIDFD_SIGNAL_PROCESS_GROUP`, so the failed peek skips the group's kill
    /// and the root is killed alone through its handle; with the flag the recorder stops the only kill.
    #[skuld::test]
    fn an_unknown_root_of_a_failed_spawn_is_in_its_error() {
        crate::log_capture::install();
        let _recorder = record_kill_group();
        let (mut child, writer) = session_blocker_over(None, crate::test_child::without_group_signal());
        // Released once the cleanup's root kill returned, before its reap.
        let blocker = crate::child::spawn::fault::release_between_kill_and_wait(writer);
        let mark = crate::log_capture::mark();
        let fake = child
            .proc
            .script_over(|f| f.peeks([Err(std::io::Error::other("forced peek failure"))]));

        let err =
            crate::child::spawn::unix::finish_elevated(child, Err(crate::error::Error::Io(std::io::Error::other("w"))))
                .expect_err("the spawn fails");

        fake.assert_peeks_exhausted();
        blocker.assert_killed();
        // The handle the cleanup drops afterwards is disarmed and says nothing either.
        assert_eq!(warns_since(mark, ""), Vec::<String>::new(), "the error says it");
        let cleanup = crate::test_child::cleanup_of(&crate::error::Error::from(err));
        let said = crate::error::said(&**cleanup.first());
        assert!(said.contains("forced peek failure"), "{said}");
    }

    /// The cleanup's failure is of the read that stopped the tree's kill: the look saw the root
    /// unreaped, and the check right before the group's send could not say.
    ///
    /// Mutant: the skip is taken from the look, which trusts the number.
    #[skuld::test]
    fn a_cleanup_whose_check_before_the_send_fails_is_worded_from_the_check() {
        crate::log_capture::install();
        let (mut child, writer) = session_blocker_over(None, crate::test_child::without_group_signal());
        let blocker = crate::child::spawn::fault::release_between_kill_and_wait(writer);
        let mark = crate::log_capture::mark();
        let fake = child.proc.script_over(|f| {
            f.peeks([
                Ok(crate::os_process::child::PeekOutcome::Running),
                Err(std::io::Error::other("forced peek failure")),
            ])
        });

        let err =
            crate::child::spawn::unix::finish_elevated(child, Err(crate::error::Error::Io(std::io::Error::other("w"))))
                .expect_err("the spawn fails");

        fake.assert_peeks_exhausted();
        blocker.assert_killed();
        assert_eq!(warns_since(mark, ""), Vec::<String>::new(), "the error says it");
        let cleanup = crate::test_child::cleanup_of(&crate::error::Error::from(err));
        let said = crate::error::said(&**cleanup.first());
        assert!(said.contains("forced peek failure"), "{said}");
    }

    /// An unknown root behind a live elevation front the drop leaves running is one event, so one
    /// warn: it names the unknown state and the front.
    ///
    /// Mutants: the drop warns of the unknown root before it checks the front's gate, then again
    /// of the front; the one warn omits the front.
    #[skuld::test]
    fn an_unknown_root_behind_a_closed_front_gate_warns_once() {
        crate::log_capture::install();
        let recorder = record_kill_group();
        let (mut child, writer) = session_blocker_over(
            crate::child::front_kill_tests::sudo_report(),
            crate::identity::HostKernel,
        );
        let sends = Capture::start();
        let mark = crate::log_capture::mark();
        // The gate's two looks at the front see it run; the read after them sees the failed peek.
        let fake = child.proc.script_over(|f| {
            f.peeks([
                Ok(crate::os_process::child::PeekOutcome::Running),
                Ok(crate::os_process::child::PeekOutcome::Running),
                Err(std::io::Error::other("forced peek failure")),
            ])
        });

        drop(child);
        drop(writer);

        fake.assert_peeks_exhausted();
        assert_eq!(recorder.killed(), Vec::<i32>::new());
        assert!(sends.entries().is_empty(), "{:?}", sends.entries());
        let warns = warns_since(mark, "");
        assert_eq!(warns.len(), 1, "one warn for the event: {warns:?}");
        assert!(
            warns[0].contains("RootState::Unknown") && warns[0].contains("left running"),
            "{warns:?}"
        );
    }

    /// A root whose handle cannot say whether it was reaped: the tree kill is
    /// skipped and the tree is not marked killed, so a later drop still warns about what was left.
    ///
    /// Mutant: the skip marks the tree killed (or runs the kill, which marks it).
    #[skuld::test]
    fn a_failed_root_peek_does_not_mark_the_tree_killed() {
        let recorder = record_kill_group();
        let (mut child, _writer) = session_blocker();
        let fake = child
            .proc
            .script_over(|f| f.peeks([Err(std::io::Error::other("forced peek failure"))]));
        let view = crate::containment::DropView::read(
            crate::containment::dispatch::TeardownCaller::Drop,
            child.pid(),
            &child.proc,
        );
        fake.assert_peeks_exhausted();
        assert!(matches!(view.root, RootState::Unknown(_)), "{:?}", view.root);

        let unsure = crate::test_support::stated_root::StatedRoot::with_state(child.pid(), || {
            crate::signal::RootState::Unknown(std::sync::Arc::new(std::io::Error::other("forced peek failure")))
        });
        let kill = child.tree.kill_unsettled(Some(&unsure)).outcome();
        assert!(
            matches!(kill, crate::containment::dispatch::TreeKillOutcome::Skipped(_)),
            "the number-named kill must be skipped"
        );
        child.tree.settle(kill).answer.expect("a skip is not an error");

        assert!(!child.tree.is_killed(), "a skipped kill must not mark the tree killed");
        assert_eq!(recorder.killed(), Vec::<i32>::new());
    }

    /// A `kill_tree` on a root whose handle cannot say whether it is reaped sends nothing by the
    /// root's number, and kills the root through its pidfd, which names it exactly. The tree records the
    /// root killed, so `graceful_shutdown_tree` reaps it before it returns the error.
    ///
    /// Mutant: the tree does not record the root killed.
    #[skuld::test]
    fn kill_tree_after_a_failed_root_peek_says_it_killed_the_root_through_its_pidfd() {
        let recorder = record_kill_group();
        let (mut child, writer) = session_blocker_over(None, crate::test_child::without_group_signal());
        let pid = child.pid();
        let sends = Capture::start();
        let fake = child
            .proc
            .script_over(|f| f.peeks([Err(std::io::Error::other("forced peek failure"))]));

        let failure = child
            .kill_tree_after("kill_tree", None, None, crate::child::RootSeen::MayRun)
            .wait(None)
            .expect_err("the number may name another process");

        fake.assert_peeks_exhausted();
        assert!(child.tree.root_ended(), "{failure:?}");
        assert_eq!(sends.entries(), vec![(pid, Sig::Kill, Via::Pidfd)]);
        assert_eq!(
            recorder.killed(),
            Vec::<i32>::new(),
            "no killpg by an unconfirmed number"
        );
        drop(writer);
        crate::test_child::assert_killed("the root", child.wait().expect("reap the root"));
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use super::*;
    use crate::os_process::child::{Foreign, PeekOutcome};
    use crate::send_log::{Capture, Via};
    use crate::signal::Sig;
    use crate::ContainMode;

    /// A child contained with no process group, by its marker, whose one holder is the root.
    fn walked_blocker() -> (crate::Child, crate::PipeWriter) {
        walked_blocker_reporting(None)
    }

    /// [`walked_blocker`] whose spawn reports `elevation`: a child launched behind that backend.
    fn walked_blocker_reporting(
        elevation: Option<crate::elevation::ElevationReport>,
    ) -> (crate::Child, crate::PipeWriter) {
        let (stdin, writer) = crate::test_child::held_writer_stdin();
        let mut cmd = crate::test_child::command(Console::Hidden);
        cmd.args(crate::test_child::BLOCKER_ARGV.iter().copied());
        cmd.stdin(stdin).expect("set stdin");
        cmd.contain_with(ContainMode::TreeWalk);
        cmd.set_elevation_report(elevation);
        (cmd.spawn().expect("spawn"), writer)
    }

    /// A root launchd holds is not pinned by this process: it is neither signalled nor waited on by
    /// its pid, and the drop warns once.
    ///
    /// Mutant: `Unpinned` is `Unknown` (the drop kills by pid, and waits).
    #[skuld::test]
    fn an_orphaned_root_is_neither_signalled_nor_waited_on_and_warns_once() {
        crate::log_capture::install();
        let (mut child, writer) = walked_blocker();
        let pid = child.pid();
        let sends = Capture::start();
        let mark = crate::log_capture::mark();
        let fake = child
            .proc
            .script_over(|f| f.peeks([Ok(PeekOutcome::Foreign(Foreign::Orphaned))]));

        drop(child);

        fake.assert_peeks_exhausted();
        assert_eq!(
            sends.via(Via::Handle),
            vec![],
            "nothing may be sent to a root we do not pin"
        );
        assert!(
            crate::test_child::is_unreaped_child(pid),
            "the root was waited on: this process does not pin it"
        );
        let warns = warns_since(mark, "");
        assert_eq!(warns.len(), 1, "{warns:?}");
        assert!(warns[0].contains("launchd"), "{warns:?}");
        // The test's own child ended and collected, since the drop left it alone.
        drop(writer);
        crate::test_child::wait_until_zombie(pid);
        // SAFETY: `pid` is this test's own zombie child.
        unsafe { libc::waitpid(pid as libc::pid_t, std::ptr::null_mut(), 0) };
    }

    /// A root launchd holds, behind a live elevation front: the front is left running and the root
    /// is not pinned, which is one event, so one warn that names both.
    ///
    /// Mutants: the drop warns of the front apart from the unpinned root; the one warn omits the
    /// front.
    #[skuld::test]
    fn an_orphaned_root_behind_a_closed_front_gate_warns_once() {
        crate::log_capture::install();
        let (mut child, writer) = walked_blocker_reporting(crate::child::front_kill_tests::sudo_report());
        let pid = child.pid();
        let sends = Capture::start();
        let mark = crate::log_capture::mark();
        // The gate's two looks at the front, which see it run, then the read.
        let fake = child.proc.script_over(|f| {
            f.peeks([
                Ok(PeekOutcome::Running),
                Ok(PeekOutcome::Running),
                Ok(PeekOutcome::Foreign(Foreign::Orphaned)),
            ])
        });

        drop(child);

        fake.assert_peeks_exhausted();
        assert_eq!(sends.via(Via::Handle), vec![]);
        let warns = warns_since(mark, "");
        assert_eq!(warns.len(), 1, "{warns:?}");
        assert!(
            warns[0].contains("launchd") && warns[0].contains("left running"),
            "{warns:?}"
        );
        drop(writer);
        crate::test_child::wait_until_zombie(pid);
        // SAFETY: `pid` is this test's own zombie child.
        unsafe { libc::waitpid(pid as libc::pid_t, std::ptr::null_mut(), 0) };
    }

    /// Any other root we cannot get an answer for is still our unreaped child, pinned by us: the
    /// drop still kills it, once. Its marker's sweep does, by identity, as a holder.
    ///
    /// Mutants: every `Unknown` leaves the root alone; the root the sweep reached gets a second kill,
    /// through its handle.
    #[skuld::test]
    fn an_unknown_root_we_pin_is_still_killed_once() {
        crate::log_capture::install();
        let (mut child, writer) = walked_blocker();
        let pid = child.pid();
        let sends = Capture::start();
        let fake = child
            .proc
            .script_over(|f| f.peeks([Err(std::io::Error::other("forced peek failure"))]));

        drop(child);
        drop(writer);

        fake.assert_peeks_exhausted();
        assert_eq!(sends.entries(), vec![(pid, Sig::Kill, Via::Identity)]);
    }

    /// A Session (fd-marker) tree: its holders-only sweep must not signal the root, which holds the
    /// marker like any member but is not pinned by this process.
    fn session_blocker() -> (crate::Child, crate::PipeWriter) {
        let (stdin, writer) = crate::test_child::held_writer_stdin();
        let mut cmd = crate::test_child::command(Console::Hidden);
        cmd.args(crate::test_child::BLOCKER_ARGV.iter().copied());
        cmd.stdin(stdin).expect("set stdin");
        cmd.contain_with(ContainMode::Session);
        let child = cmd.spawn().expect("spawn");
        assert!(
            child.containment() == crate::containment::Containment::FdMarker,
            "the test needs an fd marker"
        );
        (child, writer)
    }

    /// Mutants: the holders-only sweep does not exclude the unpinned root; the sweep signals no
    /// holder at all (the control fails).
    #[skuld::test]
    fn an_orphaned_root_in_a_session_tree_is_not_signalled_by_the_sweep() {
        crate::log_capture::install();
        let _groups = crate::containment::unix::fault::record_kill_group();
        let holders = crate::containment::fdmarker::fault::record_holder_kills();
        // Control: a root that is a marker holder is swept when the handle says it is reaped, so
        // the assertion below is not vacuous.
        let (mut control, control_writer) = session_blocker();
        let control_pid = control.pid();
        let gone = control
            .proc
            .script_over(|f| f.peeks([Ok(PeekOutcome::Foreign(Foreign::Gone))]));
        drop(control);
        gone.assert_peeks_exhausted();
        drop(control_writer);
        assert!(holders.killed().contains(&control_pid), "{:?}", holders.killed());

        let (mut child, writer) = session_blocker();
        let pid = child.pid();
        let sends = Capture::start();
        let fake = child
            .proc
            .script_over(|f| f.peeks([Ok(PeekOutcome::Foreign(Foreign::Orphaned))]));

        drop(child);
        drop(writer);

        fake.assert_peeks_exhausted();
        assert_eq!(sends.via(Via::Handle), vec![]);
        assert!(
            !holders.killed().contains(&pid),
            "swept the root: {:?}",
            holders.killed()
        );
    }

    /// A failed spawn's cleanup leaves an unpinned root alone, and its error's cleanup has the walk
    /// that skip left undone.
    ///
    /// Mutants: `finish_elevated` signals and waits on the root regardless; the skip is not in the
    /// cleanup; it is warned of beside the error; the `detail` does not say that the root was left alone.
    #[skuld::test]
    fn finish_elevated_leaves_an_orphaned_root_alone() {
        crate::log_capture::install();
        let (mut child, writer) = walked_blocker();
        let pid = child.pid();
        let sends = Capture::start();
        let mark = crate::log_capture::mark();
        let fake = child
            .proc
            .script_over(|f| f.peeks([Ok(PeekOutcome::Foreign(Foreign::Orphaned))]));

        let err = crate::error::Error::from(
            crate::child::spawn::unix::finish_elevated(child, Err(crate::error::Error::Io(std::io::Error::other("w"))))
                .expect_err("the spawn fails"),
        );
        let cleanup = crate::test_child::cleanup_of(&err);
        let detail = crate::test_child::detail_of(&err);
        let (_, fate) = crate::child::spawn::failure::expect_may_have_started_with(err);
        drop(writer);

        assert!(
            detail.contains(&format!("child {pid} is not pinned by this process"))
                && detail.contains("neither signalled nor waited on"),
            "{detail}"
        );
        fake.assert_peeks_exhausted();
        assert_eq!(sends.via(Via::Handle), vec![]);
        assert_eq!(cleanup.iter().len(), 1, "{cleanup:?}");
        assert!(
            matches!(&**cleanup.first(), crate::error::Error::Unassessable { detail, .. }
                if detail.contains("did not walk")
                    && detail.contains(&format!("root pid {pid}"))
                    && detail.contains("launchd")),
            "{cleanup:?}"
        );
        assert_eq!(
            fate,
            crate::error::ChildFate::Gone,
            "a launchd-held zombie, sent nothing, is gone"
        );
        assert_eq!(warns_since(mark, ""), Vec::<String>::new(), "the error says it");
    }
}
