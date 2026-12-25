//! Unit tests for the sync spawn path: error-path teardown (driven by the shared `fault` seam,
//! defined in `super` and also used by `src/tokio/spawn_tests.rs`), the elevation branch, and the
//! Windows backend router, and that a refused spawn refuses before it touches our handle
//! inheritance. In the library (not `tests/`) because the seam is `pub(crate)`/`#[cfg(test)]` and
//! only reachable from within the crate. The batch gate's tests are in `spawn/batch_gate_tests.rs`.
//!
//! Teardown rows live beside `OwnedChild::tear_down` (`owned_tests`), not here.

use super::failure::{expect_may_have_started_with, expect_not_started};
use super::fault;
use super::policy::SpawnPolicy;
#[cfg(target_os = "linux")]
use crate::child::owned::OwnedChild;
use crate::command::Command;
use crate::error::ChildFate;
use crate::error::Error;
use crate::test_child::Console;
#[cfg(target_os = "linux")]
use crate::test_groups::{cgroup, setuid};
#[cfg(unix)]
use crate::test_groups::{stray_signal, Group};

/// A command for a child only a real kill ends, so a teardown leak shows as an alive process at the
/// assert rather than a self-exit, and a mutant that skips the kill fails an assertion on how the
/// child ended instead of hanging. See [`fault::teardown_blocker_stdin`] and `test_child::BLOCKER_ARGV`.
pub(super) fn teardown_blocker() -> (Command, fault::TeardownBlocker) {
    let fault::TeardownBlockerParts {
        argv,
        stdin,
        stdout,
        guard,
    } = fault::teardown_blocker_parts();
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.args(argv);
    cmd.stdin(stdin).expect("set stdin pipe");
    if let Some(stdout) = stdout {
        cmd.stdout(stdout).expect("set stdout");
    }
    (cmd, guard)
}

/// [`blocker`] whose stdin writer the caller keeps: for a test where only its own kill may end
/// the child.
#[cfg(unix)]
fn blocker_with_held_stdin() -> (Command, crate::PipeWriter) {
    let (stdin, writer) = crate::test_child::held_writer_stdin();
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.args(crate::test_child::BLOCKER_ARGV.iter().copied());
    cmd.stdin(stdin).expect("set stdin pipe");
    (cmd, writer)
}

/// An arbitrary status, told apart from another by its raw value.
#[cfg(unix)]
fn raw_status(raw: u32) -> std::process::ExitStatus {
    std::os::unix::process::ExitStatusExt::from_raw(raw as i32)
}
#[cfg(windows)]
fn raw_status(raw: u32) -> std::process::ExitStatus {
    std::os::windows::process::ExitStatusExt::from_raw(raw)
}

#[skuld::test]
fn a_teardown_reap_is_recorded_only_while_its_recorder_lives() {
    fault::record_teardown_reap(1, raw_status(9));
    let recorder = fault::record_teardown_reaps();
    assert_eq!(recorder.recorded(), vec![], "a reap from before arming is not recorded");
    fault::record_teardown_reap(2, raw_status(9));
    assert_eq!(recorder.recorded(), vec![(2, raw_status(9))]);
    drop(recorder);
    let later = fault::record_teardown_reaps();
    assert_eq!(later.recorded(), vec![], "a dropped recorder leaves nothing behind");
}

// Off macOS, a failed sync spawn must fully reap its child, not leak it. Each error arm is forced via
// the seam (which records the child's real identity); `fault::assert_child_reaped` then proves it
// was reaped. macOS ends those arms the same way, through its box (see `macos_*` below).

#[cfg(all(unix, not(target_os = "macos")))]
#[skuld::test]
fn identity_failure_reaps_the_spawned_child() {
    let (mut cmd, teardown) = teardown_blocker();
    fault::set_force_identity_vanished(true);
    let err = cmd.spawn().err();
    fault::set_force_identity_vanished(false);

    let (err, fate) = expect_may_have_started_with(err.expect("forced identity-vanish must make spawn return Err"));
    assert!(
        matches!(err, Error::Io(_)),
        "identity-vanish surfaces as an Io error, got {err:?}"
    );
    assert_eq!(fate, ChildFate::Reaped, "the teardown killed and reaped the child");
    fault::assert_child_reaped(fault::take_captured().expect("seam captured the child's identity"));
    teardown.assert_killed();
}

/// A tree walk names its tree by the root's identity, so an identity the OS refuses to report fails
/// the spawn with the read's own error (`Unassessable`: the refusal has no better cause), and the
/// child is killed and reaped: a refusal says nothing against the child.
///
/// Mutants: the spawn succeeds with a tree walk that has no root; the arm leaves the child running.
#[cfg(all(unix, not(target_os = "macos")))]
#[skuld::test]
fn an_unreadable_identity_fails_a_tree_walk_spawn_and_reaps_the_child() {
    let (mut cmd, teardown) = teardown_blocker();
    cmd.contain_with(crate::ContainMode::TreeWalk);
    fault::set_force_identity_unknown(true);
    let err = cmd.spawn().err();
    fault::set_force_identity_unknown(false);

    let (err, fate) = expect_may_have_started_with(err.expect("a tree walk without an identity must fail the spawn"));
    assert!(matches!(err, Error::Unassessable { .. }), "{err:?}");
    assert_eq!(
        fate,
        ChildFate::Reaped,
        "the handle pins the child, so the teardown reaps it"
    );
    fault::assert_child_reaped(fault::take_captured().expect("seam captured the child's identity"));
    teardown.assert_killed();
}

/// An identity the OS refuses to report does not end an uncontained child: the spawn returns it
/// with no identity, a pid, and a working `wait` and `kill`.
///
/// Mutants: the arm still tears the child down and fails the spawn; the kept child's pid is not the
/// spawned one; its kill or wait is unusable.
#[cfg(unix)]
#[skuld::test]
fn an_unreadable_identity_keeps_the_child_without_one() {
    let (mut cmd, _teardown) = teardown_blocker();
    fault::set_force_identity_unknown(true);
    let spawned = cmd.spawn();
    fault::set_force_identity_unknown(false);

    let child = spawned.expect("an unreadable identity keeps the child");
    let Some(crate::identity::Resolved::Found(captured)) = fault::take_captured() else {
        panic!("the seam captured the child's identity");
    };
    assert_eq!(child.id(), None, "the read failed, so the child has no identity");
    assert_eq!(child.pid(), captured.pid(), "the pid is the spawned child's");
    assert_eq!(child.try_wait().expect("try_wait"), None, "the child is still running");
    assert_eq!(
        child.is_alive(),
        crate::identity::Liveness::Alive,
        "is_alive looks through the handle"
    );
    child.kill().expect("a kept child is killed through its handle");
    let status = child.wait().expect("a kept child is waited on");
    assert!(!status.success(), "the kill ended the child: {status:?}");
    assert_eq!(child.is_alive(), crate::identity::Liveness::Dead);
}

/// A containment that attaches by pid or handle does not need the identity: a contained root whose
/// identity the OS refuses to report is kept, in the mechanism the request chose, and its tree is
/// killed through that mechanism.
///
/// Mutant: the attach fails early for want of an identity, whatever the mechanism.
#[cfg(target_os = "linux")]
fn assert_contained_root_is_kept_without_an_identity(mode: crate::ContainMode, expected: crate::Containment) {
    let (mut cmd, _teardown) = teardown_blocker();
    cmd.contain_with(mode);
    fault::set_force_identity_unknown(true);
    let spawned = cmd.spawn();
    fault::set_force_identity_unknown(false);

    let child = spawned.expect("an unreadable identity keeps a root whose containment needs none");
    assert_eq!(child.id(), None, "the read failed, so the child has no identity");
    assert_eq!(
        child.containment(),
        expected,
        "{mode:?} attached as the wrong mechanism"
    );
    child
        .kill_tree()
        .expect("the mechanism kills the tree by pid or handle");
    child.wait().expect("the kept child is waited on");
}

#[cfg(target_os = "linux")]
#[skuld::test]
fn an_unreadable_identity_keeps_a_session_root() {
    assert_contained_root_is_kept_without_an_identity(crate::ContainMode::Session, crate::Containment::Session);
}

/// `BestEffort` with no cgroup leaf made (forced, so whatever the host gives) is the process group.
#[cfg(target_os = "linux")]
#[skuld::test]
fn an_unreadable_identity_keeps_a_best_effort_root_in_a_process_group() {
    let (mode, _forced) = super::identity_group_tests::Container::Leafless.arm();
    assert_contained_root_is_kept_without_an_identity(mode, crate::Containment::ProcessGroup);
}

#[cfg(target_os = "linux")]
#[skuld::test]
fn an_unreadable_identity_keeps_a_cgroup_root(#[fixture(cgroup)] _group: &Group) {
    assert_contained_root_is_kept_without_an_identity(crate::ContainMode::Strongest, crate::Containment::CgroupV2);
}

/// macOS: a session or process-group root keeps its child when the identity is unreadable, as on
/// Linux, with no fd marker: a marker names its holders by the root's identity, so a marked root
/// is refused instead. CI-only.
///
/// Mutant: the attach fails early for want of an identity, whatever the mechanism.
#[cfg(target_os = "macos")]
#[skuld::test]
fn macos_an_unreadable_identity_keeps_a_session_or_process_group_root() {
    for (mode, expected) in [
        (crate::ContainMode::Session, crate::Containment::Session),
        (crate::ContainMode::Strongest, crate::Containment::ProcessGroup),
    ] {
        let (mut cmd, _teardown) = teardown_blocker();
        cmd.contain_with(mode).suppress_fd_marker();
        fault::set_force_identity_unknown(true);
        let spawned = cmd.spawn();
        fault::set_force_identity_unknown(false);

        let child = spawned.expect("an unreadable identity keeps a root whose containment needs none");
        assert_eq!(child.id(), None, "the read failed, so the child has no identity");
        assert_eq!(
            child.containment(),
            expected,
            "{mode:?} attached as the wrong mechanism"
        );
        child.kill().expect("a kept child is killed through its handle");
        child.wait().expect("the kept child is waited on");
    }
}

/// A kept child with no identity is torn down by its drop like any other: killed and reaped.
///
/// Mutants: the drop of a child with no identity kills nothing; it panics for want of an identity.
#[cfg(unix)]
#[skuld::test]
fn a_kept_child_without_an_identity_is_killed_and_reaped_on_drop() {
    let (mut cmd, teardown) = teardown_blocker();
    fault::set_force_identity_unknown(true);
    let spawned = cmd.spawn();
    fault::set_force_identity_unknown(false);
    let child = spawned.expect("an unreadable identity keeps the child");
    assert_eq!(child.id(), None);

    drop(child);

    teardown.assert_killed();
}

/// A child whose process object refuses every open by pid still has an identity: the spawn reads it
/// through the handle it holds, which the child's DACL does not govern. The child is restricted from
/// the spawn's `BeforeIdentity` point.
///
/// Mutant: the identity read goes back to opening the child by pid, so it is refused and the child
/// has no identity.
#[cfg(windows)]
#[skuld::test]
fn a_child_that_refuses_every_open_by_pid_has_an_identity_read_through_the_spawns_handle() {
    use crate::identity::windows_fixture::{deny_every_open_by_pid, drop_se_debug_privilege};
    use crate::identity::{HostKernel, ProcessId, Resolved};

    let Some(done) = crate::test_own_process::own_process(
        crate::test_own_process::test_path!(
            a_child_that_refuses_every_open_by_pid_has_an_identity_read_through_the_spawns_handle
        ),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    drop_se_debug_privilege(&done);
    let (mut cmd, teardown) = teardown_blocker();
    let _restrict = fault::set_at(fault::SpawnPoint::BeforeIdentity, || {
        deny_every_open_by_pid(fault::spawn_pid())
    });

    let child = cmd.spawn().expect("a child that refuses opens by pid is spawned");

    let (by_pid, _) = ProcessId::of_with(&HostKernel, child.pid());
    assert!(
        matches!(by_pid, Resolved::Unknown),
        "precondition: no open of the child by pid is granted: {by_pid:?}"
    );
    assert!(child.id().is_some(), "the identity is read through the spawn's handle");
    drop(child);
    teardown.assert_killed();
}

#[cfg(not(target_os = "macos"))]
#[skuld::test]
fn attach_failure_reaps_the_spawned_child() {
    let (mut cmd, teardown) = teardown_blocker();
    fault::set_force_attach_failure(true);
    let err = cmd.spawn().err();
    fault::set_force_attach_failure(false);

    let (err, fate) = expect_may_have_started_with(err.expect("forced attach failure must make spawn return Err"));
    assert_eq!(fate, ChildFate::Reaped, "the teardown killed and reaped the child");
    assert!(
        matches!(err, Error::Containment { .. }),
        "a real attach failure surfaces as Error::Containment, got {err:?}"
    );
    fault::assert_child_reaped(fault::take_captured().expect("seam captured the child's identity"));
    teardown.assert_killed();
}

/// A child kept with no identity, whose attach then fails for a reason of its own: the error says why it had
/// no identity, which its cause does not, and nothing is warned of.
///
/// Mutant: the failed read is only logged at `debug`.
#[cfg(not(target_os = "macos"))]
#[skuld::test]
fn an_attach_that_fails_for_its_own_reason_says_why_its_child_had_no_identity() {
    crate::log_capture::install();
    let (mut cmd, teardown) = teardown_blocker();
    fault::set_force_identity_unknown(true);
    fault::set_force_attach_failure(true);
    let mark = crate::log_capture::mark();
    let err = cmd.spawn().err();
    fault::set_force_attach_failure(false);
    fault::set_force_identity_unknown(false);

    let err = err.expect("the forced attach failure fails the spawn");
    let detail = crate::test_child::detail_of(&err);
    assert!(
        detail.contains("the OS refused to report the spawned child's identity"),
        "{detail}"
    );
    let (cause, fate) = expect_may_have_started_with(err);
    assert!(
        matches!(&cause, Error::Containment { detail, .. } if detail.contains("forced attach failure")),
        "{cause:?}"
    );
    assert_eq!(fate, ChildFate::Reaped);
    assert_eq!(crate::log_capture::warns_since(mark, ""), Vec::<String>::new());
    teardown.assert_killed();
}

/// The same for a child whose identity was read, and could not be checked against its pidfd.
///
/// Mutant: the kept check is only logged at `debug`.
#[cfg(target_os = "linux")]
#[skuld::test]
fn an_attach_that_fails_for_its_own_reason_has_the_kept_identity_check() {
    use std::sync::Arc;

    use crate::identity::{FakeKernel, HostKernel};

    crate::log_capture::install();
    let (mut cmd, teardown) = teardown_blocker();
    let kernel = Arc::new(FakeKernel::over(&HostKernel));
    let _hook = fault::set_at(fault::SpawnPoint::BeforeIdentity, {
        let kernel = Arc::clone(&kernel);
        move || kernel.state_peek(fault::spawn_pid(), Err(FATAL_REFUSAL.0))
    });
    fault::set_force_attach_failure(true);
    let mark = crate::log_capture::mark();
    let outcome = super::spawn_with(&mut cmd, Arc::clone(&kernel)).map_err(Error::from);
    fault::set_force_attach_failure(false);

    assert_eq!(kernel.peeks_left(), 0, "the identity check's peek was the refused one");
    let err = outcome.expect_err("the forced attach failure fails the spawn");
    let detail = crate::test_child::detail_of(&err);
    assert_eq!(detail.matches(FATAL_REFUSAL.1).count(), 1, "{detail}");
    let (_, fate) = expect_may_have_started_with(err);
    assert_eq!(fate, ChildFate::Reaped);
    assert_eq!(crate::log_capture::warns_since(mark, ""), Vec::<String>::new());
    teardown.assert_killed();
}

/// A failed spawn whose teardown kill is refused (as a setuid-root child refuses it) hands the child
/// back in the error, running, at both arms after the spawn: the identity read (which read none)
/// and the attach (which read one). Nothing is warned of: the error has the child, and the teardown's line
/// is a `debug` one.
///
/// The child is a setuid-root helper that is fully root once it has written its ready byte, which
/// is read before the teardown.
///
/// Mutants: a refused kill reports the child reaped, or leaves it running without handing it back;
/// the line says it is left; it is a warn.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_child_whose_teardown_kill_is_refused_is_handed_back(#[fixture(setuid)] _group: &Group) {
    let arms: [Arm; 2] = [
        (fault::set_force_identity_vanished, false),
        (fault::set_force_attach_failure, true),
    ];
    assert_a_refused_teardown_kill_is_handed_back(None, &arms);
}

/// As [`a_child_whose_teardown_kill_is_refused_is_handed_back`], for a child contained by a cgroup
/// leaf that did not take it (its placement write is made to fail): the child is outside the leaf,
/// so the leaf's kill cannot end it, and its process group's kill is refused too. Only the identity
/// read arm is forced: it reads none, so the child is handed back with no identity.
///
/// Needs both groups: the delegated cgroup, and a caller that is not root (the setuid helper
/// refuses a kill only from one), which only the CI step for the two groups gives.
///
/// Mutants: a refused kill of a child outside its leaf reports the child reaped, or leaves it
/// running without handing it back.
#[cfg(target_os = "linux")]
#[skuld::test]
fn cgroup_a_child_outside_its_leaf_whose_teardown_kill_is_refused_is_handed_back(
    #[fixture(cgroup)] _cgroup: &Group,
    #[fixture(setuid)] _setuid: &Group,
) {
    let arms: [Arm; 1] = [(fault::set_force_identity_vanished, false)];
    assert_a_refused_teardown_kill_is_handed_back(Some(super::identity_group_tests::Container::LeafNotTaken), &arms);
}

/// A failure to force on a spawn, and whether the spawn read an identity before it.
#[cfg(target_os = "linux")]
type Arm = (fn(bool), bool);

/// The body of the tests above: for each of `arms` (the failure to force, and whether the spawn
/// read an identity before it), spawns the setuid-root helper contained by `container` (none: the
/// command's default) and checks that the refused teardown kill hands the child back, running.
#[cfg(target_os = "linux")]
fn assert_a_refused_teardown_kill_is_handed_back(
    container: Option<super::identity_group_tests::Container>,
    arms: &[Arm],
) {
    use crate::child::spawn::fault::SpawnPoint;
    use crate::test_child::expect_handed_back;

    crate::log_capture::install();
    for &(force_arm, identified) in arms {
        let (mut cmd, writer, until_root) = crate::test_privilege::setuid_blocker_for_a_failing_spawn();
        // Ends the forced placement failure, which only the forked child takes, when the spawn is done.
        let _placement = container.map(|container| {
            let (mode, placement) = container.arm();
            cmd.contain_with(mode);
            placement
        });
        // Before the identity read, once the spawn has returned: the helper has become root.
        let _root = fault::set_at(SpawnPoint::BeforeIdentity, until_root);
        let mark = crate::log_capture::mark();
        force_arm(true);
        let err = cmd.spawn().expect_err("the forced arm fails the spawn");
        force_arm(false);
        let Some(crate::identity::Resolved::Found(id)) = fault::take_captured() else {
            panic!("the seam captured the child's identity");
        };

        let (_, fate, handed_back) = expect_handed_back(err, writer);

        assert_eq!(
            fate,
            ChildFate::Running {
                id: identified.then_some(id)
            }
        );
        assert_eq!(handed_back.unreaped().pid(), Some(id.pid()));
        assert_eq!(handed_back.unreaped().id(), identified.then_some(id));
        assert_eq!(
            crate::log_capture::levels_since(mark, "could not be terminated"),
            [log::Level::Debug]
        );
        let status = handed_back.wait();
        assert!(status.success(), "the helper exits on EOF: {status:?}");
    }
}

/// The spawn builds its child's box over the kernel it was started with, reads the child's identity
/// through it, and keeps nothing of it once the child is gone: the test's own handle on the kernel is
/// the only one left. The child's box answers from a stated row (Linux, macOS: for a pid no host
/// process can have; Windows: a `terminate` row, one per backend), and the identity read is counted:
/// on Linux a `pidfs_ino` of the held pidfd, on macOS a unique-id read of the child's pid, on Windows
/// one `creation_token` call per backend, of the handle the box holds (each backend's own key, and every row
/// consumed). The cgroup leaf's kernel is `cgroup_a_created_leaf_reads_through_the_kernel_it_was_created_over`'s.
///
/// Mutants: the child's box is built over its own kernel; `resolve_identity` reads through a host
/// kernel, or by pid; the box is leaked.
#[skuld::test]
fn a_spawn_hands_its_kernel_to_the_boxes_it_makes_and_keeps_nothing_after() {
    use std::sync::Arc;

    use crate::identity::FakeKernel;
    #[cfg(unix)]
    use crate::identity::HostKernel;

    /// The pid the stated row is about: above Linux's `PID_MAX_LIMIT` and macOS's `PID_MAX`, so no
    /// host process has it.
    #[cfg(unix)]
    const STATED: u32 = 2_000_000_000;

    // One row per backend: each child's box answers it once. The host would fail a `terminate` of a
    // null handle with `ERROR_INVALID_HANDLE`, not with this.
    #[cfg(windows)]
    let stated = windows::core::HRESULT::from_win32(windows::Win32::Foundation::ERROR_NOT_SUPPORTED.0);
    #[cfg(windows)]
    let kernel = Arc::new(
        FakeKernel::new()
            .on_any_creation_token(Ok(crate::identity::Key::from_raw(1)))
            .on_any_creation_token(Ok(crate::identity::Key::from_raw(2)))
            .on_terminate(Err(stated))
            .on_terminate(Err(stated)),
    );
    #[cfg(target_os = "linux")]
    let kernel = Arc::new(FakeKernel::over(&HostKernel).on_signal_probe(
        rustix::process::Pid::from_raw(STATED as i32).expect("a positive pid"),
        Err(rustix::io::Errno::PERM),
    ));
    #[cfg(target_os = "macos")]
    let kernel = Arc::new(FakeKernel::over(&HostKernel).on_peek(STATED, Ok(None)));

    // On Windows both backends: std's and the raw `CreateProcessW`'s, which an `executable()` routes to.
    #[cfg(unix)]
    let backends = [false];
    #[cfg(windows)]
    let backends = [false, true];
    #[cfg(windows)]
    let mut held = Vec::new();
    for raw in backends {
        let mut c = crate::test_child::command(Console::Hidden);
        #[cfg(unix)]
        c.args(["true"]);
        #[cfg(windows)]
        c.args(["cmd", "/C", "exit 0"]);
        #[cfg(windows)]
        if raw {
            c.executable("cmd");
        }
        {
            let child = super::spawn_with(&mut c, Arc::clone(&kernel)).expect("spawn");
            // The box lends the kernel it owns, which answers from the stated row.
            let lent: &dyn crate::identity::Kernel = child.proc.kernel();
            #[cfg(target_os = "linux")]
            assert_eq!(
                lent.signal_probe(rustix::process::Pid::from_raw(STATED as i32).expect("a positive pid")),
                Err(rustix::io::Errno::PERM),
                "the child's box asks the spawn's kernel"
            );
            #[cfg(target_os = "macos")]
            assert_eq!(
                lent.peek(STATED).expect("the stated row"),
                None,
                "the child's box asks the spawn's kernel"
            );
            #[cfg(windows)]
            assert_eq!(
                lent.terminate(windows::Win32::Foundation::HANDLE::default(), 0)
                    .expect_err("the stated row refuses")
                    .code(),
                stated,
                "the child's box asks the spawn's kernel (raw backend: {raw})"
            );
            // The identity check of the spawn, which no row can state: its pid is the child's.
            #[cfg(target_os = "linux")]
            assert!(
                kernel.pidfs_ino_calls() >= 1,
                "the identity check reads the held pidfd through the spawn's kernel"
            );
            #[cfg(target_os = "macos")]
            assert!(
                kernel.unique_info_reads(child.pid() as crate::identity::RawPid) >= 1,
                "the identity check reads the child through the spawn's kernel"
            );
            #[cfg(windows)]
            assert_eq!(
                child.id().map(|id| (id.pid(), id.key())),
                Some((child.pid(), crate::identity::Key::from_raw(if raw { 2 } else { 1 }))),
                "the identity is the stated row's, read through the spawn's kernel (raw backend: {raw})"
            );
            #[cfg(windows)]
            {
                use std::os::windows::io::AsRawHandle as _;

                held.push(child.proc.os_handle().as_raw_handle() as isize);
                assert_eq!(
                    kernel.creation_token_handles(),
                    held,
                    "the identity is read from the handle the box holds, once (raw backend: {raw})"
                );
            }
            assert!(child.wait().expect("wait").success());
        }
        assert_eq!(
            Arc::strong_count(&kernel),
            1,
            "no box or leaf of the spawn outlives its child (raw backend: {raw})"
        );
    }
    // Every row answered: a spawn that read through a host kernel leaves its `creation_token` row.
    #[cfg(windows)]
    assert!(kernel.all_rows_taken(), "each backend's spawn consumed its stated rows");
}

/// A tree-walk spawn's tree walks through the kernel the spawn was started with: its `kill_tree` asks
/// that kernel for the process table, and the row refuses it, so no walk is made and the answer is the
/// refusal.
///
/// Mutants: `prepare` (any of its returns) or an `attach_tree` arm gives the `Walker` a host kernel.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_tree_walk_spawns_tree_walks_through_the_kernel_the_spawn_was_started_with() {
    use std::sync::Arc;

    use crate::identity::{FakeKernel, HostKernel};

    let (mut cmd, writer) = blocker_with_held_stdin();
    cmd.contain_with(crate::ContainMode::TreeWalk);
    let kernel = Arc::new(FakeKernel::over(&HostKernel));
    let child = super::spawn_with(&mut cmd, Arc::clone(&kernel)).expect("spawn");
    kernel.state_pids(Err(libc::EIO));

    let err = child.kill_tree().expect_err("the process table cannot be read");

    assert_eq!(crate::error::first_os_code(&err), Some(libc::EIO), "{err:?}");
    // The walk was not made, so only the root's own end is left to do.
    child.kill().expect("end the root");
    drop(writer);
    child.wait().expect("reap the root");
}

/// A Windows raw spawn hands the kernel it was started with to its tree walk: the walk's kill of an
/// exited root that a delivered kill recorded as ended settles the root through a `creation_token` read
/// of its handle. A host kernel would answer it with the handle's real token and leave the row. The
/// handle's kill is a stated `terminate` that ends nothing; the root exits once its stdin closes.
///
/// Mutants: `prepare` or the Windows arm of `attach_tree` gives the `Walker` a host kernel; the kill's
/// wait settles the root through a host kernel.
#[cfg(windows)]
#[skuld::test]
fn a_windows_raw_tree_walk_spawn_walks_through_the_kernel_the_spawn_was_started_with() {
    use std::sync::Arc;

    use crate::identity::{FakeKernel, Key};

    let (stdin, writer) = crate::test_child::held_writer_stdin();
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.args(crate::test_child::BLOCKER_ARGV.iter().copied());
    // The raw backend: `CreateProcessW`, not std's spawn.
    cmd.executable(crate::test_child::BLOCKER_ARGV[0]);
    cmd.stdin(stdin).expect("set stdin");
    cmd.contain_with(crate::ContainMode::TreeWalk);
    // An armed drop would walk once more, after the rows were counted.
    cmd.kill_on_drop(false);
    let kernel = Arc::new(
        FakeKernel::new()
            .on_terminate(Ok(()))
            // The spawn's identity, the walk's proof of its root, and the wait's settlement of it.
            .on_any_creation_token(Ok(Key::from_raw(1)))
            .on_any_creation_token(Ok(Key::from_raw(1)))
            .on_any_creation_token(Ok(Key::from_raw(1)))
            .on_processes(Ok(Vec::new())),
    );
    let child = super::spawn_with(&mut cmd, Arc::clone(&kernel)).expect("spawn");
    child.kill().expect("the stated kill was delivered");
    drop(writer);
    child.wait().expect("the root exits once its stdin closes");

    // Its answer (an exited root names no process of the tree) is not the row's subject.
    _ = child.kill_tree();

    assert!(
        kernel.all_rows_taken(),
        "the walk's wait settled the root through the spawn's kernel"
    );
}

#[skuld::test]
fn spawn_unelevated_runs_a_plain_child() {
    let mut c = crate::test_child::command(Console::Hidden);
    #[cfg(unix)]
    c.args(["true"]);
    #[cfg(windows)]
    c.args(["cmd", "/C", "exit 0"]);
    #[cfg(windows)]
    let env = super::windows_raw::spawn_env(&c).unwrap();
    let child = super::spawn_unelevated(
        &mut c,
        SpawnPolicy::SYNC,
        crate::identity::spawn_kernel(crate::identity::HostKernel),
        #[cfg(unix)]
        crate::Env::from_process().expect("read the environment"),
        #[cfg(windows)]
        &env,
    )
    .expect("spawn");
    assert!(child.wait().expect("wait").success());
}

// A NON-elevated command must reach spawn_unelevated unchanged: the elevation branch
// is gated on `get_elevate()`, so a plain command never routes through it.
#[skuld::test]
fn non_elevated_spawn_skips_the_elevation_branch() {
    let mut c = crate::test_child::command(Console::Hidden);
    #[cfg(unix)]
    c.args(["true"]);
    #[cfg(windows)]
    c.args(["cmd", "/C", "exit 0"]);
    let child = super::spawn(&mut c).expect("non-elevated spawn");
    assert!(child.wait().expect("wait").success());
}

#[cfg(windows)]
#[skuld::test]
fn elevated_pipe_is_rejected_deterministically_regardless_of_privilege() {
    // DETERMINISTIC (no ambient-privilege branch): the honest config gate now runs BEFORE
    // the already-elevated short-circuit, so a piped elevated child is
    // Unsupported whether or not the runner is elevated — never a UAC prompt, never a hang.
    let mut c = crate::test_child::command(Console::Hidden);
    c.args(["whoami"]).elevate();
    c.stdout(crate::stdio::Stdio::pipe()).unwrap();
    assert!(matches!(
        super::spawn(&mut c),
        Err(super::SpawnFailure::NotStarted(crate::error::Error::Unsupported { .. }))
    ));
}

/// `spawn()` refuses an elevated `executable()` or `raw_executable()` itself, on the gate in
/// `elevation_argv`, before any launch. The raw backend's routing (`routes_to_raw_backend`) relies
/// on that: it asserts no elevated request reaches it. The argv[0] is extensionless, so with the
/// gate gone a later check refuses it as `InvalidInput`: still no launch, and the test fails on the
/// error kind instead of raising a consent prompt.
///
/// Mutant: `elevation_argv` stops refusing a program set by either setter.
#[cfg(windows)]
#[skuld::test]
fn an_elevated_executable_or_raw_executable_is_refused_by_spawn() {
    let program = r"C:\no-such-dir\tool";
    for setter in ["executable", "raw_executable"] {
        let mut c = crate::test_child::command(Console::Hidden);
        match setter {
            "executable" => c.executable(program),
            _ => c.raw_executable(program),
        };
        c.args([program]).elevate();
        match c.spawn() {
            Err(Error::Unsupported { op, detail, .. }) => {
                assert!(op.contains(&format!("{setter}()")), "{setter}: {op}");
                assert_eq!(detail, crate::elevation::SETTER_REFUSAL, "{setter}");
            }
            other => panic!("{setter}: expected Unsupported, got {:?}", other.map(|_| "a child")),
        }
    }
}

// ===== Windows backend routing =====

/// The rule both Windows routers read, in both directions and for all four shapes.
///
/// `tests/windows_creation_flags.rs` names a backend in every test name; its `executable()` legs
/// carry their own behavioural proof (the child's `argv[0]`), but its argv legs have none — an
/// argv-only command would report the same `argv[0]` whichever backend spawned it. Their
/// std-path claim rests on this rule, which is now one function rather than two copies.
///
/// The **high-descriptor-only** shape is the branch with no coverage anywhere today: every
/// shipped Windows high-descriptor test also sets an explicit `executable()`, which
/// short-circuits the rule before the fd term is ever evaluated.
#[cfg(windows)]
#[skuld::test]
fn routes_to_raw_backend_answers_for_executables_and_high_descriptors() {
    use crate::stdio::Stdio;

    let mut argv_only = crate::test_child::command(Console::Hidden);
    argv_only.args(["cmd", "/C", "exit 0"]);
    assert!(
        !super::routes_to_raw_backend(&argv_only),
        "an argv-only command stays on the std path"
    );

    let mut exe_only = crate::test_child::command(Console::Hidden);
    exe_only.executable("cmd").args(["cmd", "/C", "exit 0"]);
    assert!(super::routes_to_raw_backend(&exe_only), "an executable() routes to raw");

    // BOTH setters must route here. The rule asks only whether `get_executable()` is set, whatever
    // the variant, so this holds today — the case exists to stop it being "tightened" to
    // `Search` only. That would send `raw_executable()` down the std path, where std resolves a
    // bare name itself, breaking the no-resolution contract at the one backend that honours it.
    let mut raw_exe_only = crate::test_child::command(Console::Hidden);
    raw_exe_only.raw_executable("cmd").args(["cmd", "/C", "exit 0"]);
    assert!(
        super::routes_to_raw_backend(&raw_exe_only),
        "a raw_executable() routes to raw too"
    );

    let mut high_fd_only = crate::test_child::command(Console::Hidden);
    high_fd_only.args(["cmd", "/C", "exit 0"]);
    high_fd_only.fd(3, Stdio::pipe_out()).unwrap();
    assert!(
        super::routes_to_raw_backend(&high_fd_only),
        "a descriptor >= 3 routes to raw even with no executable(): std cannot carry it, and the \
         std path's fd >= 3 collection is unix-only, so it would be dropped in silence"
    );

    let mut both = crate::test_child::command(Console::Hidden);
    both.executable("cmd").args(["cmd", "/C", "exit 0"]);
    both.fd(3, Stdio::pipe_out()).unwrap();
    assert!(super::routes_to_raw_backend(&both));

    let mut close_fds_only = crate::test_child::command(Console::Hidden);
    close_fds_only.args(["cmd", "/C", "exit 0"]).close_fds();
    assert!(
        super::routes_to_raw_backend(&close_fds_only),
        "close_fds() routes to raw: std's CreateProcessW passes every inheritable handle"
    );
}

/// A spawn whose identity check fails takes the leaf's placement verdict before it kills the child:
/// the leaf then answers only for the tree, as it does after an attach failure.
///
/// Mutant: the identity-failure arm settles the verdict after the kill, or not at all.
#[cfg(target_os = "linux")]
#[skuld::test]
fn cgroup_sync_identity_failure_settles_the_leaf_verdict_before_the_kill(#[fixture(cgroup)] _group: &Group) {
    use std::cell::Cell;
    use std::rc::Rc;

    use crate::containment::cgroup::fault as cgroup_fault;
    use crate::send_log::Capture;
    use crate::signal::Sig;

    let (mut cmd, teardown) = teardown_blocker();
    cmd.contain();
    let capture = Rc::new(Capture::start());
    let sends_at_settle = Rc::new(Cell::new(None));
    let _hook = cgroup_fault::set_on_take_placement({
        let (capture, sends_at_settle) = (Rc::clone(&capture), Rc::clone(&sends_at_settle));
        move || sends_at_settle.set(Some(capture.entries().len()))
    });
    fault::set_force_identity_vanished(true);
    let err = cmd.spawn().err();
    fault::set_force_identity_vanished(false);
    err.expect("a vanished identity must fail the spawn");

    let Some(crate::identity::Resolved::Found(child)) = fault::take_captured() else {
        panic!("the seam must capture the child's identity");
    };
    assert_eq!(
        sends_at_settle.get(),
        Some(0),
        "the verdict must be settled, and before anything is sent to the child"
    );
    assert!(
        capture
            .entries()
            .iter()
            .any(|&(pid, sig, _)| pid == child.pid() && sig == Sig::Kill),
        "the child must be killed after the verdict: {:?}",
        capture.entries()
    );
    teardown.assert_killed();
}

// ===== A refused spawn leaves our handle inheritance alone =====

/// A refused spawn must not have mutated this process first. `clear_std_handle_inheritance` is a
/// real, process-global, un-undone `SetHandleInformation` on our own std handles, so running it
/// before the refusal would leave a disposition-less side effect behind.
///
/// The two legs differ by one bit and are one `#[skuld::test]` so their order is guaranteed; each
/// test runs on its own thread, so the thread-local seam starts clean. The positive leg is what
/// stops the negative one passing on a seam that was never wired.
///
/// The real handle flags are deliberately NOT measured instead: the mutation is process-global
/// and permanent, so any earlier contained spawn in this binary would already have made that
/// observation meaningless.
#[cfg(windows)]
#[skuld::test]
fn a_refused_raw_spawn_does_not_clear_our_handle_inheritance() {
    use crate::containment::windows::observe;

    let mut refused = crate::test_child::command(Console::Hidden);
    refused
        .executable("cmd")
        .args(["cmd", "/C", "exit 0"])
        .contain()
        .creation_flags(windows::Win32::System::Threading::CREATE_SUSPENDED.0);
    observe::take_inheritance_cleared();
    let err = expect_not_started(refused.spawn().expect_err("a reserved bit must be refused"));
    assert!(matches!(err, Error::Unsupported { .. }), "got {err:?}");
    assert!(
        !observe::take_inheritance_cleared(),
        "the refusal ran after the mutation it was supposed to precede"
    );

    // A refused stdio and a refused descriptor table: both are checked before the mutation too.
    for (slot, target, what) in [
        (3, crate::Stdio::inherit(), "inherit on fd 3 has no parent stream"),
        (100_000, crate::Stdio::null(), "the descriptor table is too large"),
    ] {
        let mut refused = crate::test_child::command(Console::Hidden);
        refused.executable("cmd").args(["cmd", "/C", "exit 0"]).contain();
        refused.fd(slot, target).expect("configure the slot");
        let err = expect_not_started(refused.spawn().expect_err(what));
        assert!(matches!(err, Error::Unsupported { .. }), "{what}: got {err:?}");
        assert!(
            !observe::take_inheritance_cleared(),
            "{what}: the refusal ran after the mutation it was supposed to precede"
        );
    }

    let mut allowed = crate::test_child::command(Console::Hidden);
    allowed.executable("cmd").args(["cmd", "/C", "exit 0"]).contain();
    let child = allowed
        .spawn()
        .expect("the same command without the reserved bit spawns");
    assert!(
        observe::take_inheritance_cleared(),
        "the seam must record a real call, else the negative leg above proves nothing"
    );
    child.wait().expect("reap");
}

/// An environment key with an embedded NUL is refused before the process-global handle mutation
/// too. The seam's wiring is proven by the positive leg of the test above.
#[cfg(windows)]
#[skuld::test]
fn a_raw_spawn_refusing_an_env_nul_does_not_clear_our_handle_inheritance() {
    use crate::containment::windows::observe;

    let mut refused = crate::test_child::command(Console::Hidden);
    refused
        .executable("cmd")
        .args(["cmd", "/C", "exit 0"])
        .contain()
        .env("A\0B", "x");
    observe::take_inheritance_cleared();
    let err = expect_not_started(refused.spawn().expect_err("an embedded NUL must be refused"));
    assert!(
        matches!(err, Error::Io(ref e) if e.kind() == std::io::ErrorKind::InvalidInput),
        "got {err:?}"
    );
    assert!(
        !observe::take_inheritance_cleared(),
        "the refusal ran after the mutation it was supposed to precede"
    );
}

/// The std-path counterpart of the test above. The std backend reaches the same process-global
/// mutation through `containment::prepare`, which composes and validates the creation-flag word
/// at its top — a separate ordering the raw backends' tests cannot see.
///
/// Argv-only and no `executable()`, asserted through `routes_to_raw_backend` so a future routing
/// change cannot quietly turn this into a third raw-backend test.
#[cfg(windows)]
#[skuld::test]
fn a_refused_std_spawn_does_not_clear_our_handle_inheritance() {
    use crate::containment::windows::observe;

    let mut refused = crate::test_child::command(Console::Hidden);
    refused
        .args(["cmd", "/C", "exit 0"])
        .contain()
        .creation_flags(windows::Win32::System::Threading::CREATE_SUSPENDED.0);
    assert!(
        !crate::child::spawn::routes_to_raw_backend(&refused),
        "this leg is only a std-path proof while the command stays off the raw backend"
    );
    observe::take_inheritance_cleared();
    let err = expect_not_started(refused.spawn().expect_err("a reserved bit must be refused"));
    assert!(matches!(err, Error::Unsupported { .. }), "got {err:?}");
    assert!(
        !observe::take_inheritance_cleared(),
        "the refusal ran after the mutation it was supposed to precede"
    );

    let mut allowed = crate::test_child::command(Console::Hidden);
    allowed.args(["cmd", "/C", "exit 0"]).contain();
    let child = allowed
        .spawn()
        .expect("the same command without the reserved bit spawns");
    assert!(
        observe::take_inheritance_cleared(),
        "the seam must record a real call, else the negative leg above proves nothing"
    );
    child.wait().expect("reap");
}

// kill_on_drop(false) commits only with the spawn -----
// The containment resource is disarmed when `spawn` hands the handle over, never before: a spawn
// that fails after its `Child` exists (the POSIX password write) still owns the tree it started.

/// An occupied temp leaf whose child entered it, which [`put_in_leaf`] gives a spawned child.
#[cfg(target_os = "linux")]
fn make_entered_leaf(leaf_path: &std::path::Path) {
    std::fs::create_dir(leaf_path).expect("create the leaf");
    std::fs::write(leaf_path.join("occupant"), "").expect("keep the leaf unremovable");
    std::fs::write(leaf_path.join("cgroup.kill"), b"").expect("create cgroup.kill");
}

/// `child`'s tree in the leaf `leaf_path`, which the child entered.
#[cfg(target_os = "linux")]
fn put_in_leaf(child: &mut crate::Child, leaf_path: &std::path::Path) {
    child.tree = crate::containment::Tree::contained(crate::containment::Mechanism::Cgroup(
        crate::containment::cgroup::test_support::entered_leaf_at(leaf_path.to_path_buf()),
    ));
}

/// A `kill_on_drop(false)` child that is dropped before its spawn commits is killed: the opt-out holds
/// for a child its caller was given. The rows are those whose resource has no kill of its own; a cgroup
/// leaf or a job would kill the child whatever the handle did.
///
/// Mutant: the child is made with the command's choice.
#[skuld::test]
fn dropping_an_uncommitted_kill_on_drop_false_child_kills_it() {
    use crate::Containment;
    let treewalk = Some(crate::ContainMode::TreeWalk);
    for (mode, expected) in [
        (None, Containment::None),
        (treewalk, crate::test_child::tree_walk_gives()),
    ] {
        let (mut cmd, teardown) = teardown_blocker();
        cmd.kill_on_drop(false);
        if let Some(mode) = mode {
            cmd.contain_with(mode);
        }
        let child = super::spawn_uncommitted(&mut cmd, SpawnPolicy::SYNC, crate::identity::HostKernel).expect("spawn");
        assert_eq!(child.containment(), expected);

        drop(child);

        teardown.assert_killed();
    }
}

/// A leaf kills its tree when its handle drops, until a commit with `kill_on_drop(false)` disarms it. A
/// commit with `true` leaves it armed.
#[cfg(target_os = "linux")]
#[skuld::test]
fn kill_on_drop_false_disarms_the_leaf_only_when_the_spawn_commits() {
    for (commit, kills) in [(None, true), (Some(false), false), (Some(true), true)] {
        let dir = tempfile::tempdir().expect("tempdir");
        let leaf_path = dir.path().join("cosca-commit-leaf");
        make_entered_leaf(&leaf_path);
        let (mut cmd, stdin) = blocker_with_held_stdin();
        cmd.kill_on_drop(false);
        let mut child =
            super::spawn_uncommitted(&mut cmd, SpawnPolicy::SYNC, crate::identity::HostKernel).expect("spawn");
        put_in_leaf(&mut child, &leaf_path);
        if let Some(kill_on_drop) = commit {
            child = child.commit(kill_on_drop).expect("commit");
        }
        child.kill().expect("end the stand-in root");
        // Released only after the kill, so a child that exits 0 was not killed.
        drop(stdin);
        let status = child.wait().expect("reap the stand-in root");
        assert_eq!(
            std::os::unix::process::ExitStatusExt::signal(&status),
            Some(libc::SIGKILL),
            "the stand-in root must die of the kill, got {status:?}"
        );
        drop(child);

        let expected: &[u8] = if kills { b"1" } else { b"" };
        assert_eq!(
            std::fs::read(leaf_path.join("cgroup.kill")).expect("read cgroup.kill"),
            expected,
            "committed with: {commit:?}"
        );
    }
}

/// A failed password write tears the tree down through the leaf, even when the leaf's own `Drop`
/// would not: the root alone is not the tree. The fake leaf's subtree cannot be read, so whether its
/// kill ended the root is not known, and the root is handed back.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_failed_password_write_kills_the_contained_tree() {
    let dir = tempfile::tempdir().expect("tempdir");
    let leaf_path = dir.path().join("cosca-password-leaf");
    make_entered_leaf(&leaf_path);
    let (mut cmd, writer) = blocker_with_held_stdin();
    cmd.kill_on_drop(false);
    let mut child = super::spawn_uncommitted(&mut cmd, SpawnPolicy::SYNC, crate::identity::HostKernel).expect("spawn");
    put_in_leaf(&mut child, &leaf_path);
    // Rule out the leaf's `Drop`: only the failure path itself may kill.
    child.tree.disarm().expect("disarm");

    let written = Err(Error::Elevation {
        kind: crate::error::ElevationErrorKind::PasswordNotDelivered,
        detail: "forced password-write failure".into(),
        source: None,
    });
    let error = Error::from(super::finish_elevated(child, written).expect_err("a failed write fails the spawn"));
    let (err, _, handed_back) = crate::test_child::expect_handed_back(error, writer);

    assert!(
        matches!(
            err,
            Error::Elevation {
                kind: crate::error::ElevationErrorKind::PasswordNotDelivered,
                ..
            }
        ),
        "got {err:?}"
    );
    assert_eq!(
        std::fs::read(leaf_path.join("cgroup.kill")).expect("read cgroup.kill"),
        crate::containment::cgroup::KILL_PAYLOAD,
        "the failed spawn must kill its tree through the leaf"
    );
    handed_back.wait();
}

/// After a failed password write the teardown waits for the killed tree to drain and removes the leaf,
/// warning of no leaf left behind. The members of the fake leaf exit when the wait is about to block,
/// not before. The fake leaf's subtree cannot be read, so the root is handed back.
///
/// Mutant: the leaf's teardown does not wait for the drain (`wait_drained_then_warn` returns at once).
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_failed_password_write_removes_the_leaf_once_the_tree_drains() {
    use crate::containment::cgroup::fault as leaf_fault;
    use crate::containment::cgroup::test_support::FakeLeaf;

    crate::log_capture::install();
    let fake = FakeLeaf::new("cosca-password-drains-leaf", true);
    let (path, events) = (fake.leaf.clone(), fake.events.clone());
    leaf_fault::set_rmdir_hook(move |_| FakeLeaf::rmdir(&path, &events));
    let members = fake.events.clone();
    let _exits = crate::wait::block_probe::on_drain_block(move || FakeLeaf::set_populated(&members, false));
    let (mut cmd, writer) = blocker_with_held_stdin();
    let mut child = super::spawn_uncommitted(&mut cmd, SpawnPolicy::SYNC, crate::identity::HostKernel).expect("spawn");
    put_in_leaf(&mut child, &fake.leaf);

    let mark = crate::log_capture::mark();
    let error = Error::from(super::finish_elevated(child, failed_write()).expect_err("a failed write fails the spawn"));
    leaf_fault::take_rmdir_hook();

    let (_, _, handed_back) = crate::test_child::expect_handed_back(error, writer);
    assert_eq!(fake.kill_written(), crate::containment::cgroup::KILL_PAYLOAD);
    assert!(!fake.leaf.exists(), "the drained leaf must be removed");
    assert_eq!(
        crate::log_capture::warns_since(mark, "was not removed"),
        Vec::<String>::new()
    );
    handed_back.wait();
}

/// A tree-teardown failure during a failed password write is in the spawn's error, naming the leaf and the
/// OS reason, and is not logged. The root, which the failed kill did not end, is handed back.
///
/// Mutants: the teardown warns of the failure too; the error's cleanup omits it.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_failed_password_write_returns_the_tree_kills_failure() {
    crate::log_capture::install();
    let dir = tempfile::tempdir().expect("tempdir");
    let leaf_path = dir.path().join("cosca-password-kill-fail-leaf");
    make_entered_leaf(&leaf_path);
    let (mut cmd, writer) = blocker_with_held_stdin();
    cmd.kill_on_drop(false);
    let mut child = super::spawn_uncommitted(&mut cmd, SpawnPolicy::SYNC, crate::identity::HostKernel).expect("spawn");
    put_in_leaf(&mut child, &leaf_path);
    // Rule out the leaf's `Drop`: only the failure path itself may kill.
    child.tree.disarm().expect("disarm");

    // Not ENOENT/ENODEV, so `hard_kill` treats it as a real failure: `open(O_WRONLY)` on a
    // directory fails EISDIR.
    std::fs::remove_file(leaf_path.join("cgroup.kill")).expect("remove the fixture's cgroup.kill file");
    std::fs::create_dir(leaf_path.join("cgroup.kill")).expect("make cgroup.kill a directory");
    let mark = crate::log_capture::mark();
    let error = Error::from(super::finish_elevated(child, failed_write()).expect_err("a failed write fails the spawn"));
    let cleanup = crate::test_child::cleanup_of(&error);
    let (err, fate, handed_back) = crate::test_child::expect_handed_back(error, writer);
    assert!(matches!(fate, ChildFate::Running { .. }), "{fate:?}");
    assert!(
        matches!(
            err,
            Error::Elevation {
                kind: crate::error::ElevationErrorKind::PasswordNotDelivered,
                ..
            }
        ),
        "got {err:?}"
    );
    let leaf = leaf_path.display().to_string();
    let errno_text = std::io::Error::from_raw_os_error(libc::EISDIR).to_string();
    let said = crate::error::said(&**cleanup.first());
    assert!(
        said.contains(&leaf) && said.contains(&errno_text),
        "the error names the leaf and the OS reason the write failed: {said}"
    );
    for part in ["finish_elevated:", errno_text.as_str()] {
        assert_eq!(crate::log_capture::warns_since(mark, part), Vec::<String>::new());
    }
    handed_back.wait();
}

/// A root that was killed but whose reap failed is not reported as reaped: the failed wait is the
/// cleanup's, beside the password write's failure, which stays the cause; the root is handed back,
/// the `detail` names its pid and says so, and nothing is warned of.
#[cfg(unix)]
#[skuld::test]
fn a_failed_password_write_reports_a_failed_root_reap() {
    crate::log_capture::install();
    let (mut cmd, writer) = blocker_with_held_stdin();
    let mut child = cmd.spawn().expect("spawn");
    let pid = child.pid();
    child
        .proc
        .script_over(|f| f.reaps([crate::os_process::fake::ReapAnswer::Err(std::io::ErrorKind::Other)]));
    let mark = crate::log_capture::mark();
    let error = Error::from(super::finish_elevated(child, failed_write()).expect_err("a failed write fails the spawn"));
    let cleanup = crate::test_child::cleanup_of(&error);
    assert_eq!(cleanup.iter().len(), 1, "{cleanup:?}");
    assert!(
        matches!(&**cleanup.first(), Error::Io(e) if e.kind() == std::io::ErrorKind::Other),
        "the failed wait: {cleanup:?}"
    );
    let detail = crate::test_child::detail_of(&error);
    let (err, fate, handed_back) = crate::test_child::expect_handed_back(error, writer);
    assert_eq!(fate, ChildFate::Killed, "killed, but not reaped");

    // The password write's failure is the cause: its code is the error's.
    assert_eq!(crate::error::first_os_code(&err), Some(libc::EPIPE), "{err:?}");
    assert!(matches!(err, Error::Elevation { .. }), "got {err:?}");
    assert_eq!(
        detail,
        format!("teardown of child {pid}: the wait failed; handed back to the caller in the error")
    );
    assert_eq!(crate::log_capture::warns_since(mark, ""), Vec::<String>::new());
    handed_back.wait();
}

/// Whether `pid`, a child of this process, has been reaped: `waitpid` no longer knows it.
#[cfg(target_os = "linux")]
fn reaped(pid: u32) -> bool {
    let mut status = 0;
    // SAFETY: a non-blocking query on a pid this process spawned; `status` is a valid int.
    let r = unsafe { libc::waitpid(pid as i32, &mut status, libc::WNOHANG) };
    r == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD)
}

/// The error a failed password write returns: `PasswordNotDelivered`, caused by the pipe's `EPIPE`.
#[cfg(unix)]
fn failed_write() -> Result<(), Error> {
    Err(Error::Elevation {
        kind: crate::error::ElevationErrorKind::PasswordNotDelivered,
        detail: "forced password-write failure".into(),
        source: Some(Error::io_cause(std::io::Error::from_raw_os_error(libc::EPIPE))),
    })
}

/// A `Delegated` spawn has no tree teardown of its own, but its root is still this spawn's child:
/// a failed password write kills and reaps it.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_failed_password_write_kills_and_reaps_a_delegated_root() {
    let (mut cmd, teardown) = teardown_blocker();
    cmd.kill_on_drop(false);
    let mut child = super::spawn_uncommitted(&mut cmd, SpawnPolicy::SYNC, crate::identity::HostKernel).expect("spawn");
    child.tree = crate::containment::Tree::delegated();
    let pid = child.pid();

    let error = Error::from(super::finish_elevated(child, failed_write()).expect_err("a failed write fails the spawn"));
    let (err, fate) = crate::child::spawn::failure::expect_may_have_started_with(error);
    assert_eq!(fate, ChildFate::Reaped);
    teardown.assert_killed();

    let reaped = reaped(pid);
    if !reaped {
        // SAFETY: `pid` is this process's own unreaped child; do not leak it past the test.
        unsafe { libc::kill(pid as i32, libc::SIGKILL) };
    }
    assert!(reaped, "the root must be killed and reaped, got {err:?}");
}

/// A tree kill that fails and a root whose handle cannot say whether it was reaped (`Unknown`) are both in
/// the `cleanup` of the error, which hands back the root the kill did not end. Neither is warned of.
///
/// Mutants: either failure is dropped, or warned of beside the error.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_failed_tree_kill_and_an_unknown_root_are_both_in_the_cleanup() {
    crate::log_capture::install();
    let dir = tempfile::tempdir().expect("tempdir");
    let leaf_path = dir.path().join("cosca-unkillable-leaf");
    std::fs::create_dir(&leaf_path).expect("create the leaf");
    // A directory: writing `cgroup.kill` fails with EISDIR, as a refused kill would.
    std::fs::create_dir(leaf_path.join("cgroup.kill")).expect("make cgroup.kill unwritable");
    let (mut cmd, writer) = blocker_with_held_stdin();
    cmd.kill_on_drop(false);
    let mut child = super::spawn_uncommitted(&mut cmd, SpawnPolicy::SYNC, crate::identity::HostKernel).expect("spawn");
    put_in_leaf(&mut child, &leaf_path);
    let mark = crate::log_capture::mark();
    let unsure = child
        .proc
        .script_over(|f| f.peeks([Err(std::io::Error::other("forced peek failure 7a2e"))]));

    let error = Error::from(super::finish_elevated(child, failed_write()).expect_err("a failed write fails the spawn"));

    unsure.assert_peeks_exhausted();
    let cleanup: Vec<String> = crate::test_child::cleanup_of(&error)
        .iter()
        .map(|failure| crate::error::said(&**failure))
        .collect();
    for said in [
        "could not say whether it was reaped",
        "forced peek failure 7a2e",
        &leaf_path.display().to_string(),
    ] {
        assert!(
            cleanup.iter().any(|failure| failure.contains(said)),
            "{said:?}: {cleanup:?}"
        );
    }
    let (_, _, handed_back) = crate::test_child::expect_handed_back(error, writer);
    let warns = crate::log_capture::warns_since(mark, "");
    let refusal = std::io::Error::from_raw_os_error(libc::EISDIR).to_string();
    // The leaf left behind is another resource's event: its line does not repeat the error's refusal.
    assert_eq!(warns.len(), 1, "{warns:?}");
    assert!(
        warns[0].contains("was not removed") && !warns[0].contains(&refusal),
        "{warns:?}"
    );
    handed_back.wait();
}

/// A piped stdout made while fds 0 and 1 are closed is a pipe on those two numbers, whose child end is
/// already on fd 1: the program starts, and what it writes reaches the parent. Runs in a process of its own:
/// closing 0 and 1 is process-wide.
///
/// Mutant: a source already on its own number keeps close-on-exec.
#[cfg(unix)]
#[skuld::test]
fn a_piped_stdout_with_fds_0_and_1_closed_reaches_the_parent() {
    use crate::stdio::Stdio;
    use crate::test_own_process::{own_process, test_path};

    let Some(done) = own_process(
        test_path!(a_piped_stdout_with_fds_0_and_1_closed_reaches_the_parent),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.args(["/bin/sh", "-c", "printf out"]);
    // Opened before the close, so it is above stdio.
    cmd.stdin(Stdio::from_file(
        std::fs::File::open("/dev/null").expect("open /dev/null"),
    ))
    .expect("stdin");
    cmd.stdout(Stdio::pipe()).expect("stdout");
    let restore = crate::test_stdio::RestoreStdio::close(&done, &[0, 1]);
    let output = cmd.spawn().and_then(|mut child| child.communicate(None));
    drop(restore);
    let output = output.expect("the program starts");
    assert_eq!(output.stdout, b"out");
    assert_eq!(output.status.code(), Some(0));
}

/// How many descriptors this process has open, from `/dev/fd`.
#[cfg(target_os = "macos")]
fn open_fd_count() -> usize {
    std::fs::read_dir("/dev/fd").expect("read /dev/fd").count()
}

/// macOS: a spawn that fails on the identity arms leaves no descriptor of ours
/// behind: the teardown kills and reaps the child through its box (the seam says the identity is
/// gone, but the child is ours and alive, so the box ends it) and drops it, which closes our ends of
/// its pipes (a piped stdin here). The count is of this process's own, in a test that runs alone in
/// its process under nextest.
///
/// Mutant: the arm forgets the child (`mem::forget`), which leaks its pipe ends.
#[cfg(target_os = "macos")]
#[skuld::test]
fn macos_identity_gone_closes_our_pipe_ends() {
    macos_failed_spawn_closes_our_pipe_ends(
        || fault::set_force_identity_vanished(true),
        || fault::set_force_identity_vanished(false),
        false,
        ChildFate::Reaped,
    );
}

/// As above for the attach arm (which only a seam makes a macOS spawn take): the teardown kills the
/// child through its verified id and drops it, which closes our ends of its pipes.
///
/// Mutant: the arm forgets the child (`mem::forget`), which leaks its pipe ends.
#[cfg(target_os = "macos")]
#[skuld::test]
fn macos_attach_failure_closes_our_pipe_ends() {
    macos_failed_spawn_closes_our_pipe_ends(
        || fault::set_force_attach_failure(true),
        || fault::set_force_attach_failure(false),
        false,
        ChildFate::Reaped,
    );
}

#[cfg(target_os = "macos")]
fn macos_failed_spawn_closes_our_pipe_ends(
    arm: impl FnOnce(),
    disarm: impl FnOnce(),
    tree_walk: bool,
    expected: ChildFate,
) {
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.args(crate::test_child::BLOCKER_ARGV.iter().copied());
    cmd.stdin(crate::stdio::Stdio::pipe_in()).expect("piped stdin");
    if tree_walk {
        cmd.contain_with(crate::ContainMode::TreeWalk);
    }
    let before = open_fd_count();
    arm();
    let err = cmd.spawn().err();
    disarm();
    let Some(crate::identity::Resolved::Found(captured)) = fault::take_captured() else {
        panic!("the forced arm captured the child's identity");
    };
    drop(cmd);

    // Each forced arm comes after `exec`.
    let (_err, fate) = expect_may_have_started_with(err.expect("the forced failure must fail the spawn"));
    assert_eq!(fate, expected);
    // The teardown reaped the child, not only said so: nothing is left for the test to end.
    assert!(
        !crate::test_child::is_unreaped_child(captured.pid()),
        "the failed spawn left its child unreaped"
    );
    assert_eq!(open_fd_count(), before, "the failed spawn must close our pipe ends");
}

/// A foreign-reaped child was never signalled, so the teardown error says it is `Gone`, not that it
/// was killed.
///
/// Mutant: a root reaped by someone else is reported `Killed`.
#[cfg(unix)]
#[skuld::test]
fn finish_elevated_after_a_foreign_reap_does_not_claim_a_kill() {
    let (mut cmd, writer) = blocker_with_held_stdin();
    let child = cmd.spawn().expect("spawn");
    foreign_reap(&child, writer);

    let error = Error::from(super::finish_elevated(child, failed_write()).expect_err("the spawn fails"));
    let (_, fate) = crate::child::spawn::failure::expect_may_have_started_with(error);
    assert_eq!(fate, ChildFate::Gone, "reaped by someone else");
}

/// A tree kill skipped because someone else reaped the root (its group's number may name another
/// group) has not killed the tree: the error's cleanup says so, and why, for a failed password write
/// and for a failed run (`output()`). Nothing is sent by the number.
///
/// Mutants: a skip settles as `Ok` and adds nothing to the cleanup (only the warn says it); the entry
/// does not say why the kill was skipped; the teardown kills the tree before it learns the root was reaped.
#[cfg(unix)]
#[skuld::test]
fn a_skipped_tree_kill_over_a_reaped_root_is_in_the_cleanup(#[fixture(stray_signal)] _stray: &Group) {
    for finish_elevated in [true, false] {
        let recorder = crate::containment::unix::fault::record_kill_group();
        let (mut cmd, writer) = blocker_with_held_stdin();
        cmd.contain_with(crate::containment::ContainMode::Session);
        let child = crate::test_child::spawn_without_group_signal(&mut cmd).expect("spawn");
        assert!(
            child.tree.signals_a_group_for_test(),
            "the test needs a group named by the root's pid, which ContainMode::Session makes"
        );
        let pid = child.pid();
        foreign_reap(&child, writer);

        let (fate, cleanup) = if finish_elevated {
            let error =
                Error::from(super::finish_elevated(child, failed_write()).expect_err("a failed write fails the spawn"));
            let cleanup = crate::test_child::cleanup_of(&error);
            let (_, fate, handed_back) = crate::test_child::expect_may_have_started_parts(error, ());
            assert!(handed_back.is_none(), "{fate:?}");
            (fate, cleanup)
        } else {
            let (fate, cleanup, _, handed_back) = crate::test_child::tear_down_holding_parts(
                child,
                (),
                crate::child::owned::teardown::Disposition::HandBack,
            );
            assert!(handed_back.is_none(), "{fate:?}");
            (fate, cleanup.expect("the skipped tree kill is in the cleanup"))
        };

        assert_eq!(recorder.killed(), Vec::<i32>::new(), "{finish_elevated}: no killpg");
        assert_eq!(fate, ChildFate::Gone, "{finish_elevated}");
        let why = format!("the root (pid {pid}) was reaped elsewhere, so its number may name another process");
        assert_eq!(cleanup.iter().len(), 1, "{finish_elevated}: {cleanup:?}");
        assert!(
            matches!(
                &**cleanup.first(),
                Error::Unassessable { detail, .. } if detail.contains(&why) && detail.contains("process group")
            ),
            "{finish_elevated}: {cleanup:?}"
        );
    }
}

/// The teardown of a child in a process group of its own, whose root someone else reaped after `before`
/// settled its tree, so the group's kill is skipped: the cleanup and the teardown's warns.
#[cfg(unix)]
fn skipped_kill_after(before: impl FnOnce(&crate::Child)) -> (Option<crate::error::Failures>, Vec<String>) {
    crate::log_capture::install();
    let (mut cmd, writer) = blocker_with_held_stdin();
    cmd.contain_with(crate::containment::ContainMode::Session);
    let child = crate::test_child::spawn_without_group_signal(&mut cmd).expect("spawn");
    before(&child);
    foreign_reap(&child, writer);
    let recorder = crate::containment::unix::fault::record_kill_group();
    let mark = crate::log_capture::mark();

    let (fate, cleanup, _, handed_back) =
        crate::test_child::tear_down_holding_parts(child, (), crate::child::owned::teardown::Disposition::HandBack);

    assert!(handed_back.is_none(), "{fate:?}");
    assert_eq!(recorder.killed(), Vec::<i32>::new(), "no killpg");
    (cleanup, crate::log_capture::warns_since(mark, ""))
}

/// A tree this handle already killed needs no kill, so the teardown skips none: nothing is in the cleanup
/// and nothing is warned of, though the root was reaped elsewhere since.
///
/// Mutant: the teardown kills the tree again (`TreeKilled::claim` never answers `Killed`), and that kill is
/// skipped.
#[cfg(unix)]
#[skuld::test]
fn a_tree_already_killed_leaves_no_skipped_kill_in_the_cleanup(#[fixture(stray_signal)] _stray: &Group) {
    let (cleanup, warns) = skipped_kill_after(|child| child.kill_tree().expect("the tree is killed"));

    assert!(cleanup.is_none(), "{cleanup:?}");
    assert_eq!(warns, Vec::<String>::new());
}

/// The skipped kill comes before the tree's own failure in the cleanup: here a tree an earlier kill left
/// unvouched.
///
/// Mutant: the tree's failure comes first.
#[cfg(unix)]
#[skuld::test]
fn a_skipped_kill_comes_before_the_trees_failure_in_the_cleanup(#[fixture(stray_signal)] _stray: &Group) {
    use crate::containment::dispatch::{TreeKillOutcome, Unkilled};
    let (cleanup, _) = skipped_kill_after(|child| {
        let left = Unkilled::from(Error::Containment {
            detail: "a member refused the kill".into(),
            source: None,
        });
        child
            .tree
            .settle(TreeKillOutcome::Ran(Err(left)), None)
            .answer
            .expect_err("the kill left a member");
    });

    let said: Vec<_> = cleanup
        .iter()
        .flat_map(|cleanup| cleanup.iter())
        .map(|failure| crate::error::said(&**failure))
        .collect();
    assert!(
        matches!(said.as_slice(), [skip, tree]
            if skip.contains("process group") && tree.contains("could not be vouched for")),
        "{said:?}"
    );
}

/// A failed password write ends a `kill_on_drop(false)` child too: the spawn never committed, so the
/// caller's choice does not hold yet.
///
/// Mutant: the child is made with the command's choice (it is left running).
#[cfg(unix)]
#[skuld::test]
fn a_failed_password_write_ends_a_kill_on_drop_false_child() {
    let (mut cmd, writer) = blocker_with_held_stdin();
    cmd.kill_on_drop(false);
    let child = super::spawn_uncommitted(&mut cmd, SpawnPolicy::SYNC, crate::identity::HostKernel).expect("spawn");
    let pid = child.pid();

    let error = Error::from(super::finish_elevated(child, failed_write()).expect_err("a failed write fails the spawn"));

    let (_, fate, handed_back) = crate::test_child::expect_may_have_started_parts(error, writer);
    assert_eq!(fate, ChildFate::Reaped, "killed and reaped");
    assert!(handed_back.is_none());
    assert!(!crate::test_child::is_unreaped_child(pid), "the child was reaped");
}

/// End `child` and reap it behind its handle's back, as an application that owns SIGCHLD would.
#[cfg(unix)]
fn foreign_reap(child: &crate::Child, writer: crate::PipeWriter) {
    let pid = child.pid();
    drop(writer);
    crate::test_child::wait_until_zombie(pid);
    let mut status = 0;
    // SAFETY: `pid` is this test's own zombie child.
    let reaped = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) };
    assert_eq!(reaped, pid as libc::pid_t, "{}", std::io::Error::last_os_error());
}

/// The spawn pid is readable only inside a hook: a stale one from an earlier spawn must not answer.
#[skuld::test]
fn spawn_pid_is_cleared_once_the_hook_has_run() {
    fault::run_at(fault::SpawnPoint::BeforeIdentity, 4242);
    assert!(
        std::panic::catch_unwind(fault::spawn_pid).is_err(),
        "spawn_pid must panic outside a hook"
    );
}

// Whether the program could have started =====

/// A bare program name no `PATH` holds.
const MISSING_PROGRAM: &str = "cosca-no-such-program-142";

/// A program that is nowhere fails the spawn before it could start: on Unix the search in the parent
/// finds no file, and on Windows std's spawn fails.
///
/// Mutant: that failure answers that the program may have started.
#[skuld::test]
fn a_failed_exec_did_not_start_the_program() {
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.args([MISSING_PROGRAM]);
    let err = expect_not_started(cmd.spawn().expect_err("a missing program fails the spawn"));
    assert!(
        matches!(err, Error::Io(ref e) if e.kind() == std::io::ErrorKind::NotFound),
        "{err:?}"
    );
}

/// A refusal before the fork, here of a merge into a merge, did not start the program.
///
/// Mutant: stdio resolution answers that the program may have started.
#[skuld::test]
fn a_refused_stdio_setup_did_not_start_the_program() {
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.args(crate::test_child::BLOCKER_ARGV.iter().copied());
    cmd.stdout(crate::stdio::Stdio::merge(crate::stdio::Fd::STDERR))
        .expect("stdout");
    cmd.stderr(crate::stdio::Stdio::merge(crate::stdio::Fd::STDOUT))
        .expect("stderr");
    let err = expect_not_started(cmd.spawn().expect_err("a merge into a merge is refused"));
    assert!(matches!(err, Error::Unsupported { .. }), "{err:?}");
}

/// `output`, `status` and `read` answer like `spawn` for a failed spawn, and say the program may
/// have started for any failure after it: here `read`'s invalid UTF-8.
///
/// Mutant: a failure after the spawn returns its cause bare.
#[cfg(unix)]
#[skuld::test]
fn run_to_completion_failures_after_the_spawn_may_have_started() {
    let mut missing = crate::test_child::command(Console::Hidden);
    missing.args([MISSING_PROGRAM]);
    expect_not_started(missing.read().expect_err("a missing program fails"));
    expect_not_started(missing.output().expect_err("a missing program fails"));
    expect_not_started(missing.status().expect_err("a missing program fails"));

    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.args(["printf", "\\377"]);
    let (err, fate) = expect_may_have_started_with(cmd.read().expect_err("invalid UTF-8 fails `read`"));
    assert_eq!(fate, ChildFate::Reaped, "`read` collected the exit");
    assert!(
        matches!(err, Error::Io(ref e) if e.kind() == std::io::ErrorKind::InvalidData),
        "{err:?}"
    );
}

/// A command with no program is refused before anything is made.
///
/// Mutant: building the `std` command answers that the program may have started.
#[skuld::test]
fn a_command_with_no_program_did_not_start() {
    let err = expect_not_started(
        crate::test_child::command(Console::Hidden)
            .spawn()
            .expect_err("no program, no spawn"),
    );
    assert!(matches!(err, Error::Io(_)), "{err:?}");
}

/// An elevated spawn its backend cannot express is refused before any backend runs.
///
/// Mutant: the elevation rewrite answers that the program may have started.
#[cfg(unix)]
#[skuld::test]
fn an_elevation_refused_for_its_shape_did_not_start() {
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.args(["/bin/sh", "-c", "true"]).elevate();
    cmd.fd(3, crate::stdio::Stdio::null()).expect("fd 3");
    let err = expect_not_started(cmd.spawn().expect_err("fd >= 3 is refused under elevation"));
    assert!(matches!(err, Error::Unsupported { .. }), "{err:?}");
}

// One OS situation, one fate =====

/// A child reaped behind the spawn's back after the teardown's kill was delivered is `Killed`: the
/// kill went first, and someone else collected the exit. (A child already reaped when the teardown
/// came to it is `Gone`: `identity_failure_after_a_foreign_reap_*`.)
///
/// Mutant: the teardown's `ECHILD` arm answers `Gone` whatever the kill did.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_child_reaped_elsewhere_after_the_teardowns_kill_is_killed() {
    let (stdin, writer) = crate::test_child::held_writer_stdin();
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.args(crate::test_child::BLOCKER_ARGV.iter().copied());
    cmd.stdin(stdin).expect("set stdin");
    // The hook reaps the zombie the kill made, so the teardown's own reap finds `ECHILD`. The
    // writer is released after the kill, so a kill that sent nothing fails the SIGKILL assertion.
    let pid = std::rc::Rc::new(std::cell::Cell::new(0));
    let _noted = fault::set_at(fault::SpawnPoint::BeforeIdentity, {
        let pid = std::rc::Rc::clone(&pid);
        move || pid.set(fault::spawn_pid())
    });
    let _foreign_reap = crate::graceful_hooks::at(crate::graceful_hooks::HookPoint::BetweenKillAndWait, move || {
        let pid = pid.get();
        assert_ne!(pid, 0, "the spawn noted the child's pid");
        drop(writer);
        crate::test_child::assert_zombie_sigkilled("the child", pid);
        let mut status = 0;
        // SAFETY: `pid` is this test's own zombie child; this plays the application that reaps it.
        let reaped = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) };
        assert_eq!(reaped, pid as libc::pid_t, "{}", std::io::Error::last_os_error());
    });
    fault::set_force_identity_vanished(true);
    let err = cmd.spawn().err();
    fault::set_force_identity_vanished(false);
    let (_err, fate) = expect_may_have_started_with(err.expect("the forced vanish fails the spawn"));
    assert_eq!(fate, ChildFate::Killed);
}

/// Every foreign verdict is one fate, decided by whether cosca's kill was delivered: `Killed` if it
/// was, `Gone` if cosca delivered nothing.
///
/// Mutant: either answer is swapped, or a verdict ignores the kill.
#[skuld::test]
fn a_foreign_verdict_is_killed_after_a_delivered_kill_and_gone_otherwise() {
    use crate::os_process::child::Foreign;
    for foreign in [Foreign::Gone, Foreign::Other, Foreign::Orphaned] {
        assert_eq!(foreign.fate(true), ChildFate::Killed, "{foreign:?}");
        assert_eq!(foreign.fate(false), ChildFate::Gone, "{foreign:?}");
    }
}

/// A diagnosis that no teardown step carried is logged when it is dropped, but not while the thread
/// unwinds: a logger that panics there would abort.
///
/// Mutants: it is never logged; it is logged while unwinding.
#[cfg(unix)]
#[skuld::test]
fn an_unfolded_diagnosis_is_logged_on_drop_but_not_while_unwinding() {
    crate::log_capture::install();
    let mark = crate::log_capture::mark();
    drop(super::Diagnosis::of("diagnosis 4e1c, dropped quietly".to_owned()));
    assert!(crate::log_capture::contains_since(
        mark,
        "diagnosis 4e1c, dropped quietly"
    ));

    let mark = crate::log_capture::mark();
    let unwound = std::panic::catch_unwind(|| {
        let _owed = super::Diagnosis::of("diagnosis 9b7a, dropped unwinding".to_owned());
        panic!("unwinding with a diagnosis owed");
    });
    assert!(unwound.is_err());
    assert!(!crate::log_capture::contains_since(
        mark,
        "diagnosis 9b7a, dropped unwinding"
    ));
}

/// A keep leaves the failed check at debug, but a note owed after the keep (a refused group kill, a
/// forgotten tokio handle) is the failure's own and warns, as it would on a diagnosis never kept.
/// No existing spawn seam reaches such a note from a kept child (only a tokio elevation front's
/// failed attach adds one), so the row drives the diagnosis directly.
///
/// Mutant: the keep demotes everything owed to debug, later notes too.
#[cfg(unix)]
#[skuld::test]
fn a_note_owed_after_a_keep_is_warned_and_the_kept_check_is_not() {
    crate::log_capture::install();
    let mark = crate::log_capture::mark();
    let mut why = super::Diagnosis::of_failed_check(
        "check 6d1f, kept".to_owned(),
        std::io::Error::other("forced check failure"),
    );
    let _ = super::kept_without_identity(1, Default::default(), &mut why);
    why.add("later note 2b9c");

    drop(why);

    let warns = crate::log_capture::warns_since(mark, "");
    assert_eq!(warns.len(), 1, "{warns:?}");
    assert!(
        warns[0].contains("later note 2b9c") && !warns[0].contains("check 6d1f"),
        "the later note is warned alone: {warns:?}"
    );
    assert_eq!(
        crate::log_capture::levels_since(mark, "check 6d1f, kept"),
        [log::Level::Debug],
        "the carried check is logged once, at debug"
    );
}

/// `resolve_identity` of a child reaped behind its back, whose pid a same-tick reuser (the child's
/// own start token) holds before the identity read: only the pidfd peek tells it from the child, so
/// the read is `Gone`.
///
/// Mutant: `resolve_identity` skips the peek through the handle.
#[cfg(target_os = "linux")]
#[skuld::test]
fn resolve_identity_of_a_reaped_child_whose_pid_a_same_tick_reuser_holds_is_gone() {
    use rustix::process::{pidfd_open, waitid, Pid, PidfdFlags, WaitId, WaitIdOptions};

    use crate::identity::stat_parse::stat_fixture;
    use crate::identity::{FakeKernel, HostKernel, Resolved};

    #[allow(
        clippy::zombie_processes,
        reason = "reaped through its pidfd; waiting by its number could reach a reused pid"
    )]
    let mut child = crate::test_child::blocker().into_inner();
    let pid = child.id();
    let raw = Pid::from_raw(pid as i32).expect("a child's pid is nonzero");
    let pidfd = pidfd_open(raw, PidfdFlags::empty()).expect("pidfd_open the child");
    // The `/proc` path: below Linux 6.9 the same-tick reuser has the child's own token.
    let id = crate::identity::ticks_id(pid);

    drop(child.stdin.take());
    crate::test_child::pid_reuse::wait_pollin(std::os::fd::AsFd::as_fd(&pidfd));
    let reaped = waitid(WaitId::PidFd(std::os::fd::AsFd::as_fd(&pidfd)), WaitIdOptions::EXITED).expect("raw reap");
    assert!(reaped.is_some(), "the raw reap must consume an exit record");

    let look_alike = stat_fixture("S", id.key().ticks());
    let kernel = FakeKernel::over(&HostKernel)
        .live_without_pidfs(pid, pidfd.try_clone().expect("the pidfd duplicates"))
        .same_view()
        .on_read(&format!("{pid}/stat"), Ok(&look_alike));
    let held = OwnedChild::over_pidfd(HostKernel, Some(pid), held_through(&kernel, pid), None);
    let (read, _, _) = super::resolve_identity(&kernel, pid, &held);
    assert!(
        matches!(read, Resolved::Gone),
        "a look-alike with the child's token is not the child: {read:?}"
    );
}

/// A pidfd that `kernel` has handed out for `pid`, so that its rows about `pid` answer for the
/// descriptor a test then holds.
#[cfg(target_os = "linux")]
fn held_through(kernel: &crate::identity::FakeKernel<'_>, pid: u32) -> std::os::fd::OwnedFd {
    use crate::identity::Kernel as _;

    let target = rustix::process::Pid::from_raw(pid as i32).expect("a child's pid is nonzero");
    kernel
        .pidfd_open(target, rustix::process::PidfdFlags::empty())
        .expect("the kernel's row hands out the pidfd")
}

/// A live child, and a pidfd to it that the test holds.
#[cfg(target_os = "linux")]
fn live_child_with_pidfd() -> (crate::test_child::StdChild, std::os::fd::OwnedFd) {
    let child = crate::test_child::blocker();
    let raw = rustix::process::Pid::from_raw(child.id() as i32).expect("a child's pid is nonzero");
    let pidfd = rustix::process::pidfd_open(raw, rustix::process::PidfdFlags::empty()).expect("pidfd_open the child");
    (child, pidfd)
}

/// The spawn reads its child's identity from the pidfd it holds: a `pidfd_open` of the pid that
/// fails (`EMFILE`: the process is out of descriptors) does not reach it, on pidfs or before it.
///
/// Mutant: `resolve_identity` opens the pid a second time to read the identity.
#[cfg(target_os = "linux")]
#[skuld::test]
fn resolve_identity_reads_the_held_pidfd_and_needs_no_second_open() {
    use crate::identity::{FakeKernel, HostKernel, ProcessId, Resolved};

    let (child, pidfd) = live_child_with_pidfd();
    let pid = child.id();
    let kernel = FakeKernel::over(&HostKernel).on_pidfd_open(pid, Err(rustix::io::Errno::MFILE));
    let (read, _, why) = super::resolve_identity(
        &kernel,
        pid,
        &OwnedChild::over_pidfd(HostKernel, Some(pid), pidfd, None),
    );
    let Resolved::Found(id) = read else {
        panic!("the held pidfd answers whatever a second open would: {read:?}")
    };
    assert!(!why.is_owed(), "a held pidfd that answers owes no diagnosis");
    assert_eq!(
        ProcessId::of(pid).found(),
        Some(id),
        "the key read from the held pidfd is the one the by-pid read gives"
    );
}

/// A held pidfd whose `fstat` fails says nothing about the child: `Unknown`, as a by-pid read that
/// failed the same way is.
#[cfg(target_os = "linux")]
#[skuld::test]
fn resolve_identity_with_a_failing_fstat_on_the_held_pidfd_is_unknown() {
    use crate::identity::{FakeKernel, HostKernel, Resolved};

    let (child, pidfd) = live_child_with_pidfd();
    let pid = child.id();
    let kernel = FakeKernel::over(&HostKernel)
        .on_pidfd_open(pid, Ok(pidfd.try_clone().expect("the pidfd duplicates")))
        .on_pidfs_ino(pid, Err(rustix::io::Errno::BADF));
    let held = OwnedChild::over_pidfd(HostKernel, Some(pid), held_through(&kernel, pid), None);
    let (read, _, _) = super::resolve_identity(&kernel, pid, &held);
    assert!(matches!(read, Resolved::Unknown), "{read:?}");
}

/// Where the held pidfd has no inode of its own (before Linux 6.9), the identity is the `/proc`
/// `starttime`, as it was.
///
/// Mutant: `resolve_identity` takes a pidfd with no inode for a failed read.
#[cfg(target_os = "linux")]
#[skuld::test]
fn resolve_identity_with_a_held_pidfd_that_has_no_inode_reads_proc() {
    use crate::identity::{FakeKernel, HostKernel, Resolved};

    let (child, pidfd) = live_child_with_pidfd();
    let pid = child.id();
    let kernel =
        FakeKernel::over(&HostKernel).live_without_pidfs(pid, pidfd.try_clone().expect("the pidfd duplicates"));
    let held = OwnedChild::over_pidfd(HostKernel, Some(pid), held_through(&kernel, pid), None);
    let (read, _, _) = super::resolve_identity(&kernel, pid, &held);
    match read {
        Resolved::Found(id) => assert_eq!(id, crate::identity::ticks_id(pid)),
        other => panic!("{other:?}"),
    }
}

/// The held pidfd of a reaped child still names it: its inode reads as a key (the row states one, so
/// that it does on every host), and only the peek through the pidfd, which shows the reap, makes
/// the read `Gone`.
///
/// Mutant: `resolve_identity` skips the peek through the handle.
#[cfg(target_os = "linux")]
#[skuld::test]
fn resolve_identity_of_a_reaped_child_is_gone() {
    use rustix::process::{pidfd_open, waitid, Pid, PidfdFlags, WaitId, WaitIdOptions};

    use crate::identity::{FakeKernel, HostKernel, Resolved};

    #[allow(
        clippy::zombie_processes,
        reason = "reaped through its pidfd; waiting by its number could reach a reused pid"
    )]
    let mut child = crate::test_child::blocker().into_inner();
    let pid = child.id();
    let raw = Pid::from_raw(pid as i32).expect("a child's pid is nonzero");
    let pidfd = pidfd_open(raw, PidfdFlags::empty()).expect("pidfd_open the child");

    drop(child.stdin.take());
    crate::test_child::pid_reuse::wait_pollin(std::os::fd::AsFd::as_fd(&pidfd));
    let reaped = waitid(WaitId::PidFd(std::os::fd::AsFd::as_fd(&pidfd)), WaitIdOptions::EXITED).expect("raw reap");
    assert!(reaped.is_some(), "the raw reap must consume an exit record");

    let kernel = FakeKernel::over(&HostKernel)
        .on_pidfd_open(pid, Ok(pidfd.try_clone().expect("the pidfd duplicates")))
        .on_pidfs_ino(pid, Ok(Some(1)));
    let held = OwnedChild::over_pidfd(HostKernel, Some(pid), held_through(&kernel, pid), None);
    let (read, _, _) = super::resolve_identity(&kernel, pid, &held);
    assert!(matches!(read, Resolved::Gone), "a reaped child is gone: {read:?}");
}

/// The refusals the identity-peek tests state, and what each says. Each is an errno no other call
/// of a spawn answers, so its text in a log line or an error is the stated peek's own.
#[cfg(target_os = "linux")]
const KEPT_REFUSAL: (rustix::io::Errno, &str) = (rustix::io::Errno::KEYREVOKED, "Key has been revoked");
#[cfg(target_os = "linux")]
const FATAL_REFUSAL: (rustix::io::Errno, &str) = (rustix::io::Errno::KEYREJECTED, "Key was rejected by service");

/// A failed identity peek (a seccomp or sandbox policy may answer `waitid` with an errno the kernel
/// never does: the kernel's own answers for our own child's pidfd are `ECHILD`, and `EBADF` or
/// `EINVAL` for a descriptor that is not one) cannot show the read named our child, but the pidfd pins
/// the child whatever the peek said: the spawn keeps the child with no identity, its pid intact. The
/// refusal is a peek row of the spawn's kernel, stated once the child exists.
///
/// Mutants: the failed check is taken for `Running` (the child has an identity); it warns though the
/// child is kept; it is never logged; the spawn fails, or kills the child.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_failed_identity_peek_keeps_the_child_without_an_identity() {
    use std::cell::Cell;
    use std::rc::Rc;
    use std::sync::Arc;

    use crate::identity::{FakeKernel, HostKernel};

    crate::log_capture::install();
    let (stdin, _teardown) = fault::teardown_blocker_stdin();
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.args(crate::test_child::BLOCKER_ARGV.iter().copied());
    cmd.stdin(stdin).expect("set stdin");
    let pid = Rc::new(Cell::new(0));
    let kernel = Arc::new(FakeKernel::over(&HostKernel));
    let _hook = fault::set_at(fault::SpawnPoint::BeforeIdentity, {
        let (pid, kernel) = (Rc::clone(&pid), Arc::clone(&kernel));
        move || {
            pid.set(fault::spawn_pid());
            kernel.state_peek(pid.get(), Err(KEPT_REFUSAL.0));
        }
    });
    let mark = crate::log_capture::mark();

    let outcome = super::spawn_with(&mut cmd, Arc::clone(&kernel)).map_err(Error::from);

    assert_eq!(kernel.peeks_left(), 0, "the identity check's peek was the refused one");
    let child = outcome.expect("a failed identity peek keeps the child");
    assert_eq!(
        child.id(),
        None,
        "the read could not be checked, so the child has no identity"
    );
    assert_ne!(pid.get(), 0, "the spawn noted the child's pid");
    assert_eq!(child.pid(), pid.get(), "the pid is the spawned child's");
    assert_eq!(
        crate::log_capture::warns_since(mark, ""),
        Vec::<String>::new(),
        "a kept child warns of nothing"
    );
    assert_eq!(
        crate::log_capture::levels_since(mark, KEPT_REFUSAL.1),
        [log::Level::Debug],
        "the failed check is logged once, at debug, naming its own error"
    );
    assert_eq!(
        crate::log_capture::levels_since(mark, "kept without an identity"),
        [log::Level::Debug],
        "the keep is logged once, at debug"
    );
    child.kill().expect("a kept child is killed through its pidfd");
    let status = child.wait().expect("a kept child is waited on");
    assert_eq!(
        std::os::unix::process::ExitStatusExt::signal(&status),
        Some(libc::SIGKILL),
        "the kill ended the child"
    );
}

/// A tree walk cannot do without the identity, so the failed peek fails the spawn with the kept
/// error and the child is torn down: killed and reaped. The error has the failed check, which is logged once,
/// at `debug`.
///
/// Mutants: the check is warned of too; the child is not reaped; the error is built from the read's cause,
/// and not from the failed peek; its `detail` repeats the check.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_failed_identity_peek_fails_a_tree_walk_spawn_whose_error_has_the_check() {
    use std::sync::Arc;

    use crate::identity::{FakeKernel, HostKernel};

    crate::log_capture::install();
    let (stdin, _teardown) = fault::teardown_blocker_stdin();
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.args(crate::test_child::BLOCKER_ARGV.iter().copied());
    cmd.stdin(stdin).expect("set stdin");
    cmd.contain_with(crate::ContainMode::TreeWalk);
    let kernel = Arc::new(FakeKernel::over(&HostKernel));
    let _hook = fault::set_at(fault::SpawnPoint::BeforeIdentity, {
        let kernel = Arc::clone(&kernel);
        move || kernel.state_peek(fault::spawn_pid(), Err(FATAL_REFUSAL.0))
    });
    let mark = crate::log_capture::mark();

    let outcome = super::spawn_with(&mut cmd, Arc::clone(&kernel)).map_err(Error::from);

    assert_eq!(kernel.peeks_left(), 0, "the identity check's peek was the refused one");
    let err = outcome.expect_err("a tree walk without an identity fails the spawn");
    assert!(
        matches!(&err, Error::MayHaveStarted { detail: None, .. }),
        "the check is the cause: {err:?}"
    );
    let (err, fate) = expect_may_have_started_with(err);
    assert!(
        matches!(
            &err,
            Error::Unassessable { source: Some(source), .. }
                if crate::error::said(&**source).contains(FATAL_REFUSAL.1)
        ),
        "a failed peek is Unassessable with the peek's own error as source, not a vanish: {err:?}"
    );
    assert_eq!(
        fate,
        ChildFate::Reaped,
        "the child is killed and reaped through its pidfd"
    );
    assert_eq!(
        crate::log_capture::warns_since(mark, ""),
        Vec::<String>::new(),
        "the error says it"
    );
    assert_eq!(
        crate::log_capture::levels_since(mark, "could not be checked against its handle ("),
        [log::Level::Debug]
    );
}

/// A held spawn of a tree walk whose identity check is refused, with `other_cause` failing the attach for a
/// reason of its own before the walk asks for the identity: the spawn's error, and what it logged at `warn`.
#[cfg(target_os = "linux")]
fn held_tree_walk_with_a_refused_check(other_cause: bool) -> (Error, Vec<String>) {
    use std::sync::Arc;

    use crate::identity::{FakeKernel, HostKernel};

    crate::log_capture::install();
    let (stdin, _teardown) = fault::teardown_blocker_stdin();
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.args(crate::test_child::BLOCKER_ARGV.iter().copied());
    cmd.stdin(stdin).expect("set stdin");
    cmd.contain_with(crate::ContainMode::TreeWalk);
    let kernel = Arc::new(FakeKernel::over(&HostKernel));
    let _hook = fault::set_at(fault::SpawnPoint::BeforeIdentity, {
        let kernel = Arc::clone(&kernel);
        move || kernel.state_peek(fault::spawn_pid(), Err(FATAL_REFUSAL.0))
    });
    fault::set_force_attach_failure(other_cause);
    let mark = crate::log_capture::mark();

    let failure = super::spawn_held(&mut cmd, super::policy::SpawnPolicy::SYNC, Arc::clone(&kernel)).err();

    fault::set_force_attach_failure(false);
    assert_eq!(kernel.peeks_left(), 0, "the identity check's peek was the refused one");
    let (cause, fate) = failure
        .expect("the attach fails the spawn")
        .expect_not_started_with_child();
    assert_eq!(fate, ChildFate::Reaped, "the held child is killed and reaped");
    (cause, crate::log_capture::warns_since(mark, ""))
}

/// A held child never ran, so its failed spawn's error is the bare cause. When that is the refused identity
/// check, which the tree walk cannot do without, the error has it and nothing is warned of.
///
/// Mutant: the teardown's warn takes the check whatever the attach failed for.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_held_spawn_that_fails_for_its_refused_identity_check_does_not_warn_of_it() {
    let (cause, warned) = held_tree_walk_with_a_refused_check(false);

    assert!(
        matches!(
            &cause,
            Error::Unassessable { source: Some(source), .. }
                if crate::error::said(&**source).contains(FATAL_REFUSAL.1)
        ),
        "{cause:?}"
    );
    assert_eq!(warned, Vec::<String>::new(), "the error says it");
}

/// The same child, whose attach fails for another cause: that error has no place for the refused check, so the
/// failed spawn's one warn says it.
///
/// Mutant: the check is left at `debug` whatever the attach failed for.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_held_spawn_that_fails_for_another_cause_warns_of_its_refused_identity_check() {
    let (cause, warned) = held_tree_walk_with_a_refused_check(true);

    assert!(
        matches!(&cause, Error::Containment { detail, .. } if detail.contains("forced attach failure")),
        "{cause:?}"
    );
    assert_eq!(warned.len(), 1, "{warned:?}");
    assert_eq!(warned[0].matches(FATAL_REFUSAL.1).count(), 1, "{warned:?}");
}

/// Every pipe a spawn makes is std's kind: the parent's end overlapped (no synchronous-I/O flag in
/// the file object's mode), the child's synchronous. A `CreatePipe` end, the pipe this spawn made
/// before, has the flag on both. The rows are the pipe in both directions, then the parent ends of
/// real spawns: the std slots, a merge target, and fd >= 3 (the raw backend).
///
/// Mutant: the spawn makes its pipe with `std::io::pipe`.
#[cfg(windows)]
#[skuld::test]
fn every_pipe_a_spawn_makes_is_overlapped_in_the_parent_and_synchronous_in_the_child() {
    use std::os::windows::io::{AsHandle as _, AsRawHandle as _, BorrowedHandle};

    use crate::pipe::windows::is_overlapped;
    use crate::stdio::{Direction, Fd, Stdio};

    for dir in [Direction::In, Direction::Out] {
        let (child_end, parent_end) = super::make_pipe(dir).expect("make the pipe");
        // SAFETY: `child_end` is live and outlives the borrow.
        let theirs = unsafe { BorrowedHandle::borrow_raw(child_end.as_raw_handle()) };
        assert!(
            !is_overlapped(theirs).expect("query the child's end"),
            "{dir:?}: the child's end is overlapped"
        );
        assert!(
            is_overlapped(crate::test_child::parent_handle(&parent_end)).expect("query the parent's end"),
            "{dir:?}: the parent's end is synchronous"
        );
    }

    // (row, pipes by slot, merge slot and target)
    type Row<'a> = (&'a str, &'a [(i32, Direction)], Option<(i32, i32)>);
    let rows: [Row; 3] = [
        (
            "std slots",
            &[(0, Direction::In), (1, Direction::Out), (2, Direction::Out)],
            None,
        ),
        ("merge target", &[(1, Direction::Out)], Some((2, 1))),
        ("fd >= 3", &[(3, Direction::Out), (4, Direction::In)], None),
    ];
    for (row, pipes, merge) in rows {
        let mut cmd = crate::test_child::command(Console::Hidden);
        cmd.args(["cmd", "/C", "exit 0"]);
        for &(slot, dir) in pipes {
            cmd.fd(
                slot,
                match dir {
                    Direction::In => Stdio::pipe_in(),
                    Direction::Out => Stdio::pipe_out(),
                },
            )
            .expect("set the pipe");
        }
        if let Some((slot, target)) = merge {
            cmd.fd(slot, Stdio::merge(Fd::from(target))).expect("set the merge");
        }
        let mut child = cmd.spawn().expect("spawn");
        for &(slot, dir) in pipes {
            let slot = Fd::from(slot);
            let mode = match dir {
                Direction::In => child
                    .fd_write_end(slot)
                    .map(|w| is_overlapped(w.as_handle()).expect("query the mode")),
                Direction::Out => child
                    .fd_read_end(slot)
                    .map(|r| is_overlapped(r.as_handle()).expect("query the mode")),
            };
            assert_eq!(mode, Some(true), "{row}: the parent's end for {slot} is not overlapped");
        }
        child.wait().expect("reap");
    }
}

/// Our overlapped end of one child's stdout, given to another child as its stdin, reaches it: the
/// second child's plain `ReadFile` (`findstr`) reads the overlapped handle. (Measured: the mode of
/// a pipe end cannot be changed, so the child gets the end as it is.)
#[cfg(windows)]
#[skuld::test]
fn piping_one_childs_stdout_into_anothers_stdin_delivers_the_bytes() {
    use std::io::Read as _;

    let mut first = crate::test_child::command(Console::Hidden);
    first.args(["cmd", "/C", "echo x-through-the-pipe"]);
    first.stdout(crate::Stdio::pipe()).expect("set stdout pipe");
    let mut first = first.spawn().expect("spawn the writer");
    let stdout = first.stdout().expect("piped stdout");

    let mut second = crate::test_spawn::spawn(
        std::process::Command::new("findstr")
            .arg("x")
            .stdin(std::process::Stdio::from(stdout))
            .stdout(std::process::Stdio::piped()),
    )
    .expect("spawn the reader");
    let mut out = String::new();
    second
        .stdout
        .take()
        .expect("piped stdout")
        .read_to_string(&mut out)
        .expect("read the second child's output");
    assert_eq!(out.trim(), "x-through-the-pipe");
    assert!(second.wait().expect("reap the reader").success());
    first.wait().expect("reap the writer");
}

/// Saves one of this process's std handles and restores it on drop. [`StdSwap::set`] stands in for
/// another thread's `SetStdHandle` during a spawn. The restore is for the next row of a test that
/// swaps several slots in turn: a row's handle closes after its row.
#[cfg(windows)]
pub(crate) struct StdSwap {
    which: windows::Win32::System::Console::STD_HANDLE,
    saved: windows::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
impl StdSwap {
    pub(crate) fn new(
        _alone: &crate::test_own_process::Completion,
        which: windows::Win32::System::Console::STD_HANDLE,
    ) -> StdSwap {
        use windows::Win32::System::Console::GetStdHandle;
        // SAFETY: a call with a plain argument.
        let saved = unsafe { GetStdHandle(which) }.expect("GetStdHandle");
        StdSwap { which, saved }
    }

    pub(crate) fn set(&self, h: std::os::windows::io::RawHandle) {
        use windows::Win32::System::Console::SetStdHandle;
        // SAFETY: a plain handle value, or null; `SetStdHandle` only stores it.
        unsafe { SetStdHandle(self.which, windows::Win32::Foundation::HANDLE(h)) }.expect("SetStdHandle");
    }
}

#[cfg(windows)]
impl Drop for StdSwap {
    fn drop(&mut self) {
        use windows::Win32::System::Console::SetStdHandle;
        // SAFETY: the handle this process had in that slot.
        unsafe { SetStdHandle(self.which, self.saved) }.expect("restore the std handle");
    }
}

/// A handle value no open handle can have: above the per-process limit of 2^24 handles, 4 apart.
#[cfg(windows)]
fn never_open_handle() -> std::os::windows::io::RawHandle {
    std::ptr::without_provenance_mut(0x7FFF_FFF0)
}

/// Whether two open handles name one object.
#[cfg(windows)]
fn same_object(a: &impl std::os::windows::io::AsRawHandle, b: &impl std::os::windows::io::AsRawHandle) -> bool {
    use windows::Win32::Foundation::{CompareObjectHandles, HANDLE};
    // SAFETY: both handles are open; `CompareObjectHandles` only reads them.
    unsafe { CompareObjectHandles(HANDLE(a.as_raw_handle()), HANDLE(b.as_raw_handle())) }.as_bool()
}

/// The std slots a test swaps, each with the direction of a pipe in it. Not stderr: a failing
/// assertion prints there.
#[cfg(windows)]
fn swappable_std_slots() -> [(
    crate::stdio::Fd,
    windows::Win32::System::Console::STD_HANDLE,
    crate::stdio::Direction,
); 2] {
    use crate::stdio::{Direction, Fd};
    use windows::Win32::System::Console::{STD_INPUT_HANDLE, STD_OUTPUT_HANDLE};
    [
        (Fd::STDIN, STD_INPUT_HANDLE, Direction::In),
        (Fd::STDOUT, STD_OUTPUT_HANDLE, Direction::Out),
    ]
}

/// A piped std slot's end is its pipe, never this process's handle for that slot.
///
/// Mutant: a std slot's child end is made by inheriting, whatever its configuration.
#[cfg(windows)]
#[skuld::test]
fn a_std_slot_that_does_not_inherit_gets_its_own_end() {
    use crate::stdio::ResolvedStdio;
    use std::os::windows::io::AsRawHandle;

    let Some(done) = crate::test_own_process::own_process(
        crate::test_own_process::test_path!(a_std_slot_that_does_not_inherit_gets_its_own_end),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    for (slot, which, dir) in swappable_std_slots() {
        let file = tempfile::tempfile().expect("tempfile");
        let std = StdSwap::new(&done, which);
        std.set(file.as_raw_handle());
        let fds = std::collections::BTreeMap::from([(slot, ResolvedStdio::Pipe(dir))]);

        let ends = super::resolve_stdio(&fds, false).expect("resolve the slots");
        assert!(
            !same_object(&ends.child_ends[&slot], &file),
            "{slot}: the piped slot's end is this process's handle"
        );
        assert!(ends.parent_ends.contains_key(&slot), "{slot}: no parent end");
    }
}

/// A std slot that does not inherit never has its handle copied: a stale handle there is no error.
///
/// Mutant: `resolve_stdio` copies every std slot's handle and discards the copy.
#[cfg(windows)]
#[skuld::test]
fn a_stale_std_handle_in_a_slot_that_does_not_inherit_is_no_error() {
    use crate::stdio::ResolvedStdio;

    let Some(done) = crate::test_own_process::own_process(
        crate::test_own_process::test_path!(a_stale_std_handle_in_a_slot_that_does_not_inherit_is_no_error),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    for (slot, which, dir) in swappable_std_slots() {
        let std = StdSwap::new(&done, which);
        std.set(never_open_handle());
        let fds = std::collections::BTreeMap::from([(slot, ResolvedStdio::Pipe(dir))]);

        if let Err(e) = super::resolve_stdio(&fds, false) {
            panic!("{slot}: the piped slot's stale handle was copied: {e}");
        }
    }
}

/// A std handle that cannot be copied fails the resolution of a slot that inherits it; the child
/// never gets an absent end in its place.
///
/// Mutant: a failed copy becomes an absent end.
#[cfg(windows)]
#[skuld::test]
fn a_failed_copy_of_an_inherited_std_handle_fails_the_resolution() {
    use windows::Win32::System::Console::STD_INPUT_HANDLE;

    let Some(done) = crate::test_own_process::own_process(
        crate::test_own_process::test_path!(a_failed_copy_of_an_inherited_std_handle_fails_the_resolution),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let std = StdSwap::new(&done, STD_INPUT_HANDLE);
    std.set(never_open_handle());

    let result = super::resolve_stdio(&std::collections::BTreeMap::new(), false);
    assert!(
        matches!(result, Err(Error::Io(_))),
        "inheriting a stale stdin: {:?}",
        result.as_ref().map(|_| "resolved")
    );
}

/// An inherited std end is a copy of this process's handle for that slot.
///
/// Mutant: an inherited stdin's end is a fresh handle to `NUL`.
#[cfg(windows)]
#[skuld::test]
fn an_inherited_std_end_is_a_copy_of_this_processs_handle() {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::System::Console::STD_INPUT_HANDLE;

    let Some(done) = crate::test_own_process::own_process(
        crate::test_own_process::test_path!(an_inherited_std_end_is_a_copy_of_this_processs_handle),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let file = tempfile::tempfile().expect("tempfile");
    let std = StdSwap::new(&done, STD_INPUT_HANDLE);
    std.set(file.as_raw_handle());

    let ends = super::resolve_stdio(&std::collections::BTreeMap::new(), false).expect("resolve the slots");
    assert!(
        same_object(&ends.child_ends[&crate::stdio::Fd::STDIN], &file),
        "the inherited stdin is not this process's stdin"
    );
}

/// An end is a console's when its device is the console device, whichever way it was opened and whether or
/// not this process still has a console; the null device, a pipe, a file and an absent end are not.
///
/// Mutants: the test is `GetConsoleMode` (the write-only handle, and every handle after `FreeConsole`, read
/// false); the test is `GetFileType` (the null device reads true).
#[cfg(windows)]
#[skuld::test]
fn only_a_console_device_handle_is_a_console_end() {
    use std::fs::OpenOptions;

    use super::parent_std::is_console;
    use super::ChildEnd;

    let Some(_done) = crate::test_own_process::own_process(
        crate::test_own_process::test_path!(only_a_console_device_handle_is_a_console_end),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let open = |name: &str, read: bool, write: bool| {
        ChildEnd::from(
            OpenOptions::new()
                .read(read)
                .write(write)
                .open(name)
                .unwrap_or_else(|e| panic!("open {name}: {e}")),
        )
    };
    let consoles = [
        ("CONOUT$ read-write", open("CONOUT$", true, true)),
        ("CONOUT$ write-only", open("CONOUT$", false, true)),
        ("CONIN$ read-only", open("CONIN$", true, false)),
    ];
    let (pipe_out, _pipe_in) = std::io::pipe().expect("make a pipe");
    let others = [
        ("NUL", open("NUL", true, true)),
        (
            "a pipe",
            ChildEnd::from(std::os::windows::io::OwnedHandle::from(pipe_out)),
        ),
        ("a file", ChildEnd::from(tempfile::tempfile().expect("tempfile"))),
        ("an absent end", ChildEnd::absent()),
    ];
    for (what, end) in &consoles {
        assert!(is_console(end), "{what} is a console");
    }
    for (what, end) in &others {
        assert!(!is_console(end), "{what} is not a console");
    }

    // A handle to a console stays one when this process has none.
    // SAFETY: no preconditions.
    unsafe { windows::Win32::System::Console::FreeConsole() }.expect("free the console");
    for (what, end) in &consoles {
        assert!(is_console(end), "{what} after FreeConsole is a console");
    }
}

/// A POSIX child's argv starts with the name `executable()` keeps, else with the program, and the
/// arguments follow as given.
///
/// Mutant: `Invocation::argv` always starts with the program.
#[cfg(unix)]
#[skuld::test]
fn a_posix_argv_starts_with_the_name_executable_keeps_else_the_program() {
    use std::ffi::OsStr;

    let mut plain = Command::new();
    plain.args(["name", "a", "b c"]);
    let mut named = Command::new();
    named.args(["name", "a", "b c"]).executable("/bin/sh");
    for (cmd, program) in [(&plain, "name"), (&named, "/bin/sh")] {
        let invocation = super::invocation(cmd).expect("an invocation");

        assert_eq!(invocation.program, OsStr::new(program));
        assert_eq!(
            invocation.argv(),
            [OsStr::new("name"), OsStr::new("a"), OsStr::new("b c")]
        );
    }
}

/// A pair no child can be given is the spawn's `InvalidInput`, before any child exists, on the
/// routes whose program search reads no pair: `raw_executable` on Unix, and both Windows backends
/// (the raw one searches the block it built, the std one leaves the search to std).
///
/// Mutant: the spawn does not check its command's pairs before its backends split.
#[skuld::test]
fn a_spawn_refuses_a_pair_no_child_can_be_given() {
    let routes = || -> Vec<(&str, Command)> {
        #[cfg(unix)]
        {
            let mut exact = crate::test_child::command(Console::Hidden);
            exact.raw_executable("/bin/sh").args(["sh", "-c", "exit 0"]);
            vec![("raw_executable", exact)]
        }
        #[cfg(windows)]
        {
            let mut raw = crate::test_child::command(Console::Hidden);
            raw.executable("cmd").args(["cmd", "/C", "exit 0"]);
            assert!(super::routes_to_raw_backend(&raw));
            let mut std = crate::test_child::command(Console::Hidden);
            std.args(["cmd", "/C", "exit 0"]);
            assert!(!super::routes_to_raw_backend(&std));
            vec![("raw backend", raw), ("std backend", std)]
        }
    };
    for (key, value) in [("PATH=/x", "y"), ("", "y")] {
        for (route, mut cmd) in routes() {
            cmd.env(key, value);
            match cmd.spawn() {
                Err(e) => {
                    let e = expect_not_started(e);
                    assert!(
                        matches!(e, Error::Io(ref io) if io.kind() == std::io::ErrorKind::InvalidInput),
                        "{route}, {key:?}: got {e:?}"
                    );
                }
                Ok(child) => {
                    child.wait().expect("reap");
                    panic!("{route}, {key:?}: the pair was given to a child");
                }
            }
        }
    }
}

/// An elevated spawn refuses such a pair as `InvalidInput` too, before its backend reads the
/// command: on Unix whatever the sanitizer keeps (the default one refuses the name as `Unsupported`,
/// an allowlist drops it unasked), on Windows before the elevation's own refusal of every `.env()`.
/// The program is harmless wherever a mutant lets it run.
///
/// Mutant: the pair check runs only on the unelevated spawn.
#[skuld::test]
fn an_elevated_spawn_refuses_a_pair_no_child_can_be_given() {
    let routes = || -> Vec<(&str, Command)> {
        #[cfg(unix)]
        {
            use crate::elevation::{Auth, Backend, EnvSanitizer};
            let elevated = || {
                let mut cmd = crate::test_child::command(Console::Hidden);
                cmd.args(["true"])
                    .elevation_backend(Backend::Doas)
                    .elevation_auth(Auth::NonInteractive);
                cmd
            };
            let mut allowlist = elevated();
            allowlist.sanitize_env(EnvSanitizer::allowlist(["LANG"]));
            vec![
                ("default sanitizer", elevated()),
                ("allowlist without the name", allowlist),
            ]
        }
        #[cfg(windows)]
        {
            let mut cmd = crate::test_child::command(Console::Hidden);
            cmd.args([r"C:\Windows\System32\whoami.exe"]).elevate();
            vec![("runas", cmd)]
        }
    };
    let mut wrong = Vec::new();
    for (key, value) in [("PATH=/x", "y"), ("", "y")] {
        for (route, mut cmd) in routes() {
            cmd.env(key, value);
            match cmd.spawn() {
                Err(Error::Io(io)) if io.kind() == std::io::ErrorKind::InvalidInput => {}
                Err(e) => wrong.push(format!("{route}, {key:?}: got {e:?}")),
                Ok(child) => {
                    child.wait().expect("reap");
                    wrong.push(format!("{route}, {key:?}: the pair was given to a child"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Dropping the call without a word would leave the child a variable its caller asked to remove.
///
/// Mutant: the check reads `EnvOp::Set` alone.
#[skuld::test]
fn an_env_remove_of_a_name_that_holds_a_nul_is_refused() {
    let mut c = crate::test_child::command(crate::test_child::Console::Hidden);
    c.args(["cosca-no-such-program"]).env_remove("COSCA\0NUL");
    let error = c.spawn().map(drop).expect_err("a NUL in the name");
    let io = crate::test_child::expect_io(&error, std::io::ErrorKind::InvalidInput, "a NUL in the name");
    assert_eq!(io.to_string(), "the environment key contains a NUL");
}
