//! `Command::spawn_suspended` and `SuspendedChild`, on real frozen children.
//!
//! Every Windows child is a windowless `more.com` blocker (no console window on a developer's
//! desktop), held by a pipe the test keeps, so it ends only when the code under test kills it.
//! `more.com` exits 0 on EOF, so a kill that sent nothing fails on how the child ended.

use static_assertions::assert_impl_all;

use crate::child::SuspendedChild;
#[cfg(not(windows))]
use crate::error::Error;

assert_impl_all!(SuspendedChild: Send);

/// Each kind of resume failure is the error its kind says, whatever the teardown gave: a failed
/// release or wait may have started the program, and says whether the child was behind an elevation
/// front; a not-started failure is its bare cause, as `spawn`'s conversion makes it.
///
/// Mutants: `NotStarted` is wrapped as `MayHaveStarted`; `behind_front` is dropped.
#[skuld::test]
fn a_resume_failure_is_the_error_its_kind_says() {
    use std::io;

    use crate::child::drop_teardown::Torn;
    use crate::child::suspended::{resume_failed, ResumeFailure};
    use crate::error::{first_os_code, ChildFate, Error};

    // A stated teardown that killed the child, and a cancelled one, whose fate is `Unknown`.
    fn torn_down(fate: ChildFate) -> Result<Torn, Error> {
        match fate {
            ChildFate::Unknown => Err(Error::Io(io::Error::other("the teardown was cancelled"))),
            fate => Ok(Torn::left(fate)),
        }
    }
    for fate in [ChildFate::Killed, ChildFate::Unknown] {
        for behind_front in [false, true] {
            let row = format!("{fate:?}, behind_front={behind_front}");
            let err = resume_failed(
                ResumeFailure::Release(io::Error::from_raw_os_error(libc::EACCES)),
                4_000_001,
                behind_front,
                torn_down(fate),
            );
            let Error::MayHaveStarted {
                source,
                wrapper_elevated,
                ..
            } = &err
            else {
                panic!("{row}: a failed release may have started the program, got {err:?}");
            };
            assert!(matches!(**source, Error::Containment { .. }), "{row}: {err:?}");
            assert_eq!(*wrapper_elevated, behind_front, "{row}: {err:?}");
            assert_eq!(first_os_code(&err), Some(libc::EACCES), "{row}: {err:?}");
            assert_eq!(err.fate(), Some(fate), "{row}: {err:?}");

            let err = resume_failed(
                ResumeFailure::Wait(Error::Io(io::Error::from_raw_os_error(libc::EIO))),
                4_000_001,
                behind_front,
                torn_down(fate),
            );
            let Error::MayHaveStarted {
                source,
                wrapper_elevated,
                ..
            } = &err
            else {
                panic!("{row}: a failed wait may have started the program, got {err:?}");
            };
            assert!(
                matches!(&**source, Error::Io(e) if e.raw_os_error() == Some(libc::EIO)),
                "{row}: {err:?}"
            );
            assert_eq!(*wrapper_elevated, behind_front, "{row}: {err:?}");
            assert_eq!(err.fate(), Some(fate), "{row}: {err:?}");

            let err = resume_failed(
                ResumeFailure::NotStarted(Error::Io(io::Error::from_raw_os_error(libc::ENOENT))),
                4_000_001,
                behind_front,
                torn_down(fate),
            );
            assert!(
                matches!(&err, Error::Io(e) if e.raw_os_error() == Some(libc::ENOENT)),
                "{row}: a program that did not start is the bare cause, got {err:?}"
            );
        }
    }
}

/// The wait for the program's start is the failure its answer says: an `ExecWait` that answers a
/// cause did not start the program, and a wait that failed may have.
///
/// Mutants: a done `Err` is read as a failed wait; a failed wait as a program that did not start.
#[skuld::test]
fn the_wait_for_the_programs_start_is_the_failure_its_answer_says() {
    use std::io;

    use crate::child::suspended::{exec_outcome, ResumeFailure};
    use crate::error::{first_os_code, Error};

    assert!(matches!(exec_outcome(Ok(Ok(()))), Ok(())));
    match exec_outcome(Ok(Err(Error::Io(io::Error::from_raw_os_error(libc::ENOENT))))) {
        Err(ResumeFailure::NotStarted(cause)) => assert_eq!(first_os_code(&cause), Some(libc::ENOENT), "{cause:?}"),
        other => panic!("an answered cause is a program that did not start, got {other:?}"),
    }
    match exec_outcome(Err(Error::Io(io::Error::from_raw_os_error(libc::EIO)))) {
        Err(ResumeFailure::Wait(e)) => assert_eq!(first_os_code(&e), Some(libc::EIO), "{e:?}"),
        other => panic!("a failed wait may have started the program, got {other:?}"),
    }
}

/// A not-started resume's teardown said what it did in its own warn, so `resume_failed` adds
/// nothing to it, whatever the child's fate and however many failures the teardown had. A teardown
/// that did not run warns nothing of its own: that one warn is `resume_failed`'s, naming the child,
/// the cause, why the teardown did not run, and the unknown fate.
///
/// Mutants: the `NotStarted` arm warns the teardown's failures, or a fate other than an end, again;
/// it drops the warn of a teardown that did not run.
#[skuld::test]
fn a_not_started_resume_warns_once_of_its_teardown_or_that_it_did_not_run() {
    use std::io;
    use std::sync::Arc;

    use crate::child::drop_teardown::Torn;
    use crate::child::suspended::{resume_failed, ResumeFailure};
    use crate::error::{ChildFate, Error, Failures};
    use crate::log_capture::{install, mark, warns_since};

    const PID: u32 = 4_000_001;
    let not_started = || ResumeFailure::NotStarted(Error::Io(io::Error::from_raw_os_error(libc::ENOENT)));
    let bare_cause = |err: &Error| matches!(err, Error::Io(e) if e.raw_os_error() == Some(libc::ENOENT));
    install();

    for fate in [
        ChildFate::Reaped,
        ChildFate::Killed,
        ChildFate::Gone,
        ChildFate::Running { id: None },
        ChildFate::Unknown,
    ] {
        let at = mark();
        let torn = Torn {
            cleanup: Failures::collect([
                Arc::new(Error::Io(io::Error::other("the kill was refused (marker)"))),
                Arc::new(Error::Io(io::Error::other("the wait failed (marker)"))),
            ]),
            report: Some("the teardown's report (marker)".to_owned()),
            ..Torn::left(fate)
        };
        let err = resume_failed(not_started(), PID, false, Ok(torn));
        assert!(bare_cause(&err), "{fate:?}: {err:?}");
        assert_eq!(
            warns_since(at, ""),
            ["the teardown's report (marker)"],
            "{fate:?}: the bare cause has no place for it, and the report says it all"
        );
    }

    let at = mark();
    let not_run = Err(Error::Io(io::Error::other("the teardown did not run (marker)")));
    let err = resume_failed(not_started(), PID, false, not_run);
    assert!(bare_cause(&err), "{err:?}");
    let warns = warns_since(at, "");
    assert_eq!(warns.len(), 1, "{warns:#?}");
    let enoent = io::Error::from_raw_os_error(libc::ENOENT).to_string();
    for part in [
        format!("child {PID}"),
        enoent,
        "the teardown did not run (marker)".to_owned(),
        "what became of its child is unknown".to_owned(),
    ] {
        assert!(warns[0].contains(&part), "the warn names {part:?}: {warns:#?}");
    }
}

/// The teardown of a not-started resume's child says every failure it had in its one warn, under
/// its own name: a refused kill and the failed look after it. A refused kill whose look found the child reaped
/// elsewhere is no failure, and nothing is warned of. Nothing else warns.
///
/// Mutants: `teardown_caller` answers `FailedRun` for `NotStarted`; `resume_failed` drops the report; a moot refusal
/// is warned of.
#[skuld::test]
fn a_not_started_resumes_teardown_says_every_failure_in_its_one_warn() {
    use std::io;

    use crate::child::owned::teardown::Disposition;
    use crate::child::suspended::{resume_failed, ResumeFailure};
    use crate::error::{ChildFate, Error};
    use crate::os_process::child::Foreign;
    use crate::os_process::fake::ReapAnswer;

    const REFUSED: &str = "cosca-refused-31c7";
    const LABEL: &str = "teardown after a resume whose program did not start: ";
    crate::log_capture::install();
    for (look, fate, said, warned) in [
        (
            ReapAnswer::Err(io::ErrorKind::Other),
            ChildFate::Unknown,
            "the wait failed",
            true,
        ),
        (
            ReapAnswer::Foreign(Foreign::Gone),
            ChildFate::Gone,
            "reaped by someone else",
            false,
        ),
    ] {
        let (stdin, writer) = crate::test_child::held_writer_stdin();
        let mut cmd = crate::test_child::command(crate::test_child::Console::Hidden);
        cmd.args(crate::test_child::BLOCKER_ARGV.iter().copied());
        cmd.stdin(stdin).expect("stdin");
        let mut child = cmd.spawn().expect("spawn");
        let pid = child.pid();
        let exit = crate::test_child::ExitGuard::new(Some(writer), child.id().expect(crate::test_child::IDENTITY_READ));
        child.proc.script_over(|f| {
            f.signals([Err(io::Error::new(io::ErrorKind::PermissionDenied, REFUSED))])
                .reaps([look])
        });
        let failure = ResumeFailure::NotStarted(Error::Io(io::Error::from_raw_os_error(libc::ENOENT)));
        let at = crate::log_capture::mark();

        let torn = child.tear_down_or_hand_back(failure.teardown_caller(), Disposition::Leave);
        assert_eq!(torn.fate, fate, "{said}");
        let err = resume_failed(failure, pid, false, Ok(torn));

        assert!(
            matches!(&err, Error::Io(e) if e.raw_os_error() == Some(libc::ENOENT)),
            "{said}: {err:?}"
        );
        let warns = crate::log_capture::warns_since(at, "");
        assert_eq!(warns.len(), usize::from(warned), "{said}: {warns:#?}");
        for warn in &warns {
            assert!(warn.starts_with(LABEL), "{said}: {warns:#?}");
            for part in [format!("(child {pid}: {fate})"), REFUSED.to_owned(), said.to_owned()] {
                assert!(warn.contains(&part), "{said}: the warn names {part:?}: {warns:#?}");
            }
        }
        drop(exit);
    }
}

/// The modes this platform refuses (`None`: `spawn_suspended()`, which is `Portable`): all but
/// `StartSuspended` on macOS, only `StartSuspended` on Linux, every mode elsewhere.
#[cfg(not(windows))]
pub(crate) const REFUSED_MODES: &[Option<crate::SuspendMode>] = &[
    #[cfg(not(target_os = "linux"))]
    None,
    #[cfg(not(target_os = "linux"))]
    Some(crate::SuspendMode::Portable),
    #[cfg(not(target_os = "macos"))]
    Some(crate::SuspendMode::StartSuspended),
    #[cfg(not(target_os = "linux"))]
    Some(crate::SuspendMode::HoldBeforeExec),
];

/// A mode this platform does not offer is refused, naming the mode, before the command is touched.
/// `spawn_suspended()` is refused as `Portable`.
#[cfg(not(windows))]
#[skuld::test]
fn modes_this_platform_lacks_are_unsupported() {
    use crate::SuspendMode;
    for &mode in REFUSED_MODES {
        let mut cmd = crate::test_child::command(crate::test_child::Console::Hidden);
        cmd.args(crate::test_child::BLOCKER_ARGV.iter().copied());
        cmd.kill_on_drop(false);

        let err = match mode {
            None => cmd.spawn_suspended(),
            Some(mode) => cmd.spawn_suspended_with(mode),
        }
        .expect_err("there is no frozen spawn here");

        let Error::Unsupported { op, .. } = &err else {
            panic!("{mode:?}: expected Unsupported, got {err:?}");
        };
        let named = mode.unwrap_or(SuspendMode::Portable);
        assert!(op.contains(&format!("{named:?}")), "{mode:?}: {op}");
        assert!(
            !cmd.get_kill_on_drop(),
            "{mode:?}: the refusal must leave the command as it was"
        );
    }
}

/// macOS: a start-suspended spawn with `elevate()` is refused, naming both, before the command is
/// touched.
#[cfg(target_os = "macos")]
#[skuld::test]
fn start_suspended_with_elevate_is_unsupported_on_macos() {
    let mut cmd = crate::test_child::command(crate::test_child::Console::Hidden);
    cmd.args(["/usr/bin/true"]);
    cmd.elevate();
    cmd.kill_on_drop(false);

    let err = cmd
        .spawn_suspended_with(crate::SuspendMode::StartSuspended)
        .expect_err("a frozen spawn cannot be elevated");

    let Error::Unsupported { op, .. } = &err else {
        panic!("expected Unsupported, got {err:?}");
    };
    assert!(op.contains("StartSuspended") && op.contains("elevate"), "{op}");
    assert!(!cmd.get_kill_on_drop(), "the refusal must leave the command as it was");
}

/// Linux: a held spawn with `elevate()` is refused, naming both, before the command is touched; so is
/// `spawn_suspended()`, which holds.
///
/// Mutant: `resolve` lets an elevated held spawn through.
#[cfg(target_os = "linux")]
#[skuld::test]
fn hold_before_exec_with_elevate_is_unsupported_on_linux() {
    for mode in [None, Some(crate::SuspendMode::HoldBeforeExec)] {
        let mut cmd = crate::test_child::command(crate::test_child::Console::Hidden);
        cmd.args(["/bin/true"]);
        cmd.elevate();
        cmd.kill_on_drop(false);

        let err = match mode {
            None => cmd.spawn_suspended(),
            Some(mode) => cmd.spawn_suspended_with(mode),
        }
        .expect_err("a held spawn cannot be elevated");

        let Error::Unsupported { op, platform, .. } = &err else {
            panic!("{mode:?}: expected Unsupported, got {err:?}");
        };
        let named = mode.unwrap_or(crate::SuspendMode::Portable);
        assert!(
            op.contains(&format!("{named:?}")) && op.contains("elevate"),
            "{mode:?}: {op}"
        );
        assert_eq!(*platform, "linux");
        assert!(
            !cmd.get_kill_on_drop(),
            "{mode:?}: the refusal must leave the command as it was"
        );
    }
}

#[cfg(windows)]
mod on_windows {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::System::Threading::{
        OpenProcess, TerminateProcess, WaitForSingleObject, INFINITE, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
    };

    use crate::containment::windows::fault::{force_next, Step};
    use crate::error::{ChildFate, Error};
    use crate::test_child::Console;
    use crate::test_frozen::{limit_flags, InitialThread, Remote, ResumeOnDrop};
    #[cfg(target_arch = "aarch64")]
    use crate::test_groups::x64_emulation;
    use crate::test_groups::{ctrl_proxy, Group};
    use crate::Containment;

    const ERROR_ACCESS_DENIED: u32 = 5;

    /// A windowless blocker that exits 0 once its stdin closes.
    fn blocker() -> crate::Command {
        let mut cmd = crate::test_child::command(Console::Hidden);
        cmd.args(crate::test_child::BLOCKER_ARGV.iter().copied());
        cmd.stdin(crate::Stdio::pipe()).expect("stdin pipe");
        cmd.stdout(crate::Stdio::null()).expect("stdout null");
        cmd.stderr(crate::Stdio::null()).expect("stderr null");
        cmd
    }

    /// [`blocker`] with a stdin whose write end the test holds, for a frozen child the test drops.
    fn held_blocker() -> (crate::Command, crate::PipeWriter) {
        let mut cmd = blocker();
        let (stdin, writer) = crate::test_child::held_writer_stdin();
        cmd.stdin(stdin).expect("stdin");
        (cmd, writer)
    }

    /// For a frozen child that the code under test tears down (a drop, a failed resume): release the
    /// stdin `writer` and resume the frozen thread after the teardown's kill. An unsent kill lets
    /// the blocker exit 0, which `assert_killed` rejects.
    fn release_at_teardown_kill(
        frozen: &crate::child::SuspendedChild,
        writer: crate::PipeWriter,
    ) -> crate::child::spawn::fault::TeardownBlocker {
        let thread = InitialThread::of(frozen.pid());
        crate::child::spawn::fault::release_between_kill_and_wait((writer, ResumeOnDrop(thread)))
    }

    /// Kill `child`, then release its stdin: it exits 0 on EOF, so an unsent kill shows.
    fn end(mut child: crate::Child) {
        let stdin = child.stdin().expect("the blocker's piped stdin");
        child.kill().expect("kill the resumed child");
        drop(stdin);
        crate::test_child::assert_killed("the resumed child", child.wait().expect("reap the resumed child"));
    }

    /// [`end`] for children alive at once. A child dropped while still holding its stdin blocks in
    /// the drop's wait, so every stdin is released before any assertion and before any child can
    /// drop: `stdins` is declared after `children`, so a panic anywhere unwinds it first.
    fn end_all(mut children: Vec<crate::Child>) {
        let stdins: Vec<_> = children
            .iter_mut()
            .map(|child| child.stdin().expect("the blocker's piped stdin"))
            .collect();
        for child in &mut children {
            child.kill().expect("kill the resumed child");
        }
        drop(stdins);
        for child in children {
            crate::test_child::assert_killed("the resumed child", child.wait().expect("reap the resumed child"));
        }
    }

    // Refusals =====

    #[skuld::test]
    fn spawn_suspended_with_elevate_is_unsupported_and_takes_nothing_from_the_command() {
        let mut cmd = blocker();
        cmd.elevate();

        let err = cmd.spawn_suspended().expect_err("a frozen spawn cannot be elevated");

        let Error::Unsupported { op, .. } = &err else {
            panic!("expected Unsupported, got {err:?}");
        };
        assert!(op.contains("elevate"), "{op}");
        assert!(
            cmd.get_stdin().is_some(),
            "a refusal before anything is taken must leave the stdio configuration in place"
        );
    }

    #[skuld::test]
    fn spawn_suspended_with_breakaway_and_contain_is_unsupported() {
        let mut cmd = blocker();
        cmd.contain().breakaway_from_job();

        let err = cmd.spawn_suspended().expect_err("breakaway and contain are refused");

        let Error::Unsupported { op, .. } = &err else {
            panic!("expected Unsupported, got {err:?}");
        };
        assert!(op.contains("breakaway_from_job"), "{op}");
    }

    #[skuld::test]
    fn windows_hold_before_exec_is_unsupported_before_the_command_is_touched() {
        let mut cmd = blocker();
        cmd.kill_on_drop(false);

        let err = cmd
            .spawn_suspended_with(crate::SuspendMode::HoldBeforeExec)
            .expect_err("Windows cannot hold a child before exec");

        let Error::Unsupported { op, .. } = &err else {
            panic!("expected Unsupported, got {err:?}");
        };
        assert!(op.contains("HoldBeforeExec"), "{op}");
        assert!(!cmd.get_kill_on_drop(), "the refusal must leave kill_on_drop as it was");
        assert!(
            cmd.get_stdin().is_some(),
            "a refusal before anything is taken must leave the stdio configuration in place"
        );
    }

    // The window =====

    /// Both modes Windows holds give a child created suspended, and say so.
    #[skuld::test]
    fn windows_portable_and_start_suspended_report_start_suspended() {
        for mode in [crate::SuspendMode::Portable, crate::SuspendMode::StartSuspended] {
            let frozen = blocker().spawn_suspended_with(mode).expect("spawn suspended");
            let thread = InitialThread::of(frozen.pid());
            assert_eq!(frozen.suspension(), crate::Suspension::StartSuspended, "{mode:?}");
            assert_eq!(thread.suspend_count(), 1, "{mode:?}: frozen until resumed");

            let child = frozen.resume().expect("resume");

            assert_eq!(thread.suspend_count(), 0, "{mode:?}: running after resume");
            end(child);
        }
    }

    /// Suspend count 1 is the kernel's statement that the initial thread has run nothing.
    #[skuld::test]
    fn frozen_child_has_executed_no_instruction_before_resume() {
        let frozen = blocker().spawn_suspended().expect("spawn suspended");
        let thread = InitialThread::of(frozen.pid());
        assert_eq!(thread.suspend_count(), 1, "frozen until resumed");

        let child = frozen.resume().expect("resume");

        assert_eq!(thread.suspend_count(), 0, "running after resume");
        end(child);
    }

    /// A frozen child has not run: the read of its start-up state finds `Ldr` null (`NotBegun`), and its
    /// console handle is not read. A stop through the proxy whose attach found no console (or failed as a
    /// child on the caller's console fails before its setup) reads that and answers `NotYet`: `terminate`
    /// and `terminate_tree` report it as the outcome, the graceful shutdowns end with the error and the
    /// child runs on, and the proxy was asked. The graceful shutdowns' records are read from the default
    /// action run on the root and, as `graceful_shutdown_tree` runs it, on the tree. The child is then
    /// resumed and ended.
    ///
    /// Mutants: the read is not made (the answer is `NotSent`); the stop reads `NotBegun` as finished (the
    /// stop is answered `NotSent`, not `NotYet`); a graceful shutdown's record is plain `NotSent` (the action
    /// rows read `NotSent`); a graceful shutdown goes on to kill (the child is not alive, or the error is
    /// not the proxy's).
    #[skuld::test]
    fn a_stop_through_the_proxy_before_the_child_has_run_is_not_yet() {
        use crate::identity::{HostKernel, Kernel};
        use crate::stop::proxy::protocol::{Cause, CtrlEvent, ProxyAnswer, ProxyExit, Step};
        use crate::stop::proxy::proxy_tests::Fixture;
        use crate::stop::{SendOutcome, StopTarget, TreeCall};
        use crate::test_child::ctrl_break::assert_proxy_answered;

        let exits: [(ProxyExit, String); 2] = [
            (
                ProxyAnswer::TargetHasNoConsole.into(),
                format!(
                    "the console-event proxy's attach to the child's console did not succeed (answer \
                     TargetHasNoConsole, exit {})",
                    ProxyAnswer::TargetHasNoConsole.code()
                ),
            ),
            (
                Cause::new(Step::AttachConsole, Some(31)).into(),
                "the console-event proxy's AttachConsole to the child's console failed with Win32 error 31 (exit"
                    .to_owned(),
            ),
        ];
        for (exit, saw) in exits {
            for call in [
                "terminate",
                "terminate_tree",
                "graceful_shutdown",
                "graceful_shutdown_tree",
                "the action on the root",
                "the action on the tree, as the shutdown runs it",
            ] {
                let fixture = Fixture::answering(exit.code());
                let mut cmd = blocker();
                cmd.contain().ctrl_proxy(fixture.setting());
                let frozen = cmd.spawn_suspended().expect("spawn suspended");
                let read = HostKernel
                    .start_state(windows::Win32::Foundation::HANDLE(frozen.child.process_handle()))
                    .expect("read a frozen child");
                assert_eq!(
                    read,
                    crate::identity::StartupRead::NotBegun,
                    "{call}: a child that has not run"
                );

                let (outcome, error) = match call {
                    "terminate" => {
                        let stopped = frozen.child.terminate().expect_err("the child has not started");
                        (Some(stopped.outcome()), Error::from(stopped))
                    }
                    "terminate_tree" => {
                        let stopped = frozen.child.terminate_tree().expect_err("the child has not started");
                        (Some(stopped.outcome()), Error::from(stopped))
                    }
                    "graceful_shutdown" => (
                        None,
                        frozen
                            .child
                            .graceful_shutdown(std::time::Duration::ZERO)
                            .expect_err("the call ends at the send"),
                    ),
                    "graceful_shutdown_tree" => (
                        None,
                        frozen
                            .child
                            .graceful_shutdown_tree(std::time::Duration::ZERO)
                            .expect_err("the call ends at the send"),
                    ),
                    "the action on the root" => {
                        let target = StopTarget::from(&frozen.child);
                        let error = crate::stop::default(&target).expect_err("the child has not started");
                        let record = target.into_root_record().expect("the send left a record");
                        (Some(record.outcome()), error)
                    }
                    _ => {
                        let token = crate::containment::treewalk::WalkToken::new();
                        let target = StopTarget::tree(
                            &frozen.child,
                            TreeCall::Shutdown {
                                walk: &token,
                                grace: std::time::Duration::ZERO,
                            },
                        );
                        let error = crate::stop::default(&target).expect_err("the child has not started");
                        let record = target.into_tree_record().expect("the send left a record");
                        (Some(record.outcome()), error)
                    }
                };

                if let Some(outcome) = outcome {
                    assert_eq!(outcome, SendOutcome::NotYet, "{call}");
                }
                let Error::Unsupported { detail, .. } = &error else {
                    panic!("{call}: {error:?}")
                };
                assert!(detail.starts_with(&saw), "{call}: {detail}");
                assert!(
                    detail.ends_with(&format!(
                        "and the child (pid {}) had not set its console up when the console-event proxy asked, so \
                         nothing was sent. Asking again can succeed.",
                        frozen.pid()
                    )),
                    "{call}: {detail}"
                );
                assert_proxy_answered(frozen.pid(), CtrlEvent::CtrlBreak, exit);
                assert!(fixture.ran().is_some(), "{call}: the proxy was asked");
                assert_eq!(
                    frozen.child.is_alive(),
                    crate::identity::Liveness::Alive,
                    "{call}: the child runs on"
                );
                end(frozen.resume().expect("resume"));
            }
        }
    }

    /// [`a_stop_through_the_proxy_before_the_child_has_run_is_not_yet`] against the real proxy (this test
    /// binary re-executed by `init_helpers`), so the answer that test hands the stop is the one the real
    /// attach gives. A child that has not run has set no console up: measured, the attach to it finds no
    /// console (Win32 error 6) or, for a child created on the caller's console, fails with error 31, and
    /// both lead to the read, which finds the child not begun. The stop is `NotYet`, nothing was sent, and
    /// the child is resumed and ended. A `CTRL_PROXY` test: CI, or a host after consenting.
    ///
    /// Mutant: the stop does not read the child (the outcome is `NotSent`).
    #[skuld::test]
    fn a_stop_through_the_real_proxy_before_the_child_has_run_is_not_yet(#[fixture(ctrl_proxy)] _group: &Group) {
        use crate::stop::proxy::protocol::CtrlEvent;
        use crate::stop::SendOutcome;

        let mut cmd = blocker();
        cmd.contain();
        cmd.graceful_stop(|target| crate::stop::send_console_event_via_proxy(target, CtrlEvent::CtrlBreak));
        let frozen = cmd.spawn_suspended().expect("spawn suspended");

        let stopped = frozen.child.terminate().expect_err("the child has not started");
        assert_eq!(stopped.outcome(), SendOutcome::NotYet, "{stopped:?}");
        assert_eq!(
            frozen.child.is_alive(),
            crate::identity::Liveness::Alive,
            "the child runs on"
        );
        end(frozen.resume().expect("resume"));
    }

    /// Something else started a running thread in the frozen child (an EDR agent, a debugger): the
    /// initial thread is still frozen exactly once, so the resume goes through, contained or not.
    #[skuld::test]
    fn resume_succeeds_when_another_party_started_a_running_thread_in_the_frozen_child() {
        for contain in [false, true] {
            let mut cmd = blocker();
            if contain {
                cmd.contain();
            }
            let frozen = cmd.spawn_suspended().expect("spawn suspended");
            let _injected = crate::test_frozen::inject_running_thread_into_pid(frozen.pid());

            let child = frozen
                .resume()
                .unwrap_or_else(|e| panic!("contain={contain}: a running second thread failed the resume: {e:?}"));

            end(child);
        }
    }

    /// A thread another party holds suspended in the frozen child is theirs: `resume` runs the initial
    /// thread and leaves the other at its count, contained or not.
    ///
    /// Mutant: `resume` resumes every thread of the child.
    #[skuld::test]
    fn resume_leaves_a_thread_another_party_holds_suspended() {
        for contain in [false, true] {
            let mut cmd = blocker();
            if contain {
                cmd.contain();
            }
            let frozen = cmd.spawn_suspended().expect("spawn suspended");
            let initial = InitialThread::of(frozen.pid());
            let held = crate::test_frozen::inject_suspended_thread_into_pid(frozen.pid());

            let child = frozen.resume().expect("the initial thread was suspended once");

            assert_eq!(
                initial.suspend_count(),
                0,
                "contain={contain}: the initial thread must run"
            );
            assert_eq!(
                held.suspend_count(),
                1,
                "contain={contain}: the other party's suspension"
            );
            end(child);
        }
    }

    /// `resume` needs no open of the child's thread by its id, which this process may be refused: it goes
    /// through the handle the start returned.
    ///
    /// Mutant: `resume` finds the thread by its id.
    #[skuld::test]
    fn resume_runs_a_child_whose_thread_refuses_every_open_by_id() {
        use crate::identity::windows_fixture::{deny_every_open_by_tid, drop_se_debug_privilege};
        use windows::Win32::System::Threading::{OpenThread, THREAD_QUERY_LIMITED_INFORMATION};

        let Some(done) = crate::test_own_process::own_process(
            crate::test_own_process::test_path!(resume_runs_a_child_whose_thread_refuses_every_open_by_id),
            crate::test_spawn::spawn,
        ) else {
            return;
        };
        drop_se_debug_privilege(&done);
        let frozen = blocker().spawn_suspended().expect("spawn suspended");
        let thread = InitialThread::of(frozen.pid());
        deny_every_open_by_tid(thread.tid());
        // SAFETY: a plain open, which is refused.
        unsafe { OpenThread(THREAD_QUERY_LIMITED_INFORMATION, false, thread.tid()) }
            .expect_err("precondition: no open of the thread by its id is granted");

        let child = frozen.resume().expect("resume");

        assert_eq!(thread.suspend_count(), 0, "running after resume");
        end(child);
    }

    #[skuld::test]
    fn id_recorded_while_frozen_equals_the_resumed_childs_id() {
        let frozen = blocker().spawn_suspended().expect("spawn suspended");
        let recorded = frozen.id().expect(crate::test_child::IDENTITY_READ);

        let child = frozen.resume().expect("resume");

        assert_eq!(child.id(), Some(recorded));
        end(child);
    }

    #[skuld::test]
    fn contained_frozen_child_is_inside_its_job_before_resume() {
        let mut cmd = blocker();
        cmd.contain();
        let frozen = cmd.spawn_suspended().expect("spawn suspended");
        assert!(frozen.test_job_handle_contains_self(), "in its job while frozen");

        let child = frozen.resume().expect("resume");

        assert_eq!(child.containment(), Containment::JobObject);
        assert!(child.test_job_handle_contains_self());
        end(child);
    }

    #[skuld::test]
    fn uncontained_frozen_child_has_no_cosca_job_and_reports_containment_none() {
        let frozen = blocker().spawn_suspended().expect("spawn suspended");
        assert!(!frozen.test_job_handle_contains_self(), "no containment job");
        assert_eq!(frozen.containment(), Containment::None);

        let child = frozen.resume().expect("resume");

        assert_eq!(child.containment(), Containment::None);
        end(child);
    }

    #[skuld::test]
    fn suspended_child_reports_the_containment_it_keeps() {
        let mut cmd = blocker();
        cmd.contain();
        let frozen = cmd.spawn_suspended().expect("spawn suspended");
        let reported = frozen.containment();

        let child = frozen.resume().expect("resume");

        assert_eq!(reported, Containment::JobObject);
        assert_eq!(child.containment(), reported);
        end(child);
    }

    /// The resumed child is armed as a `spawn()` child is, or not, as the command said.
    #[skuld::test]
    fn resumed_child_takes_the_commands_kill_on_drop() {
        for kill_on_drop in [true, false] {
            let mut cmd = blocker();
            cmd.contain().kill_on_drop(kill_on_drop);

            let child = cmd
                .spawn_suspended()
                .expect("spawn suspended")
                .resume()
                .expect("resume");

            assert_eq!(child.armed, kill_on_drop);
            let Some(job) = child.tree.job_for_test() else {
                panic!("expected a job, got {:?}", child.tree);
            };
            let kills_on_close =
                limit_flags(job).0 & windows::Win32::System::JobObjects::JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE.0 != 0;
            assert_eq!(kills_on_close, kill_on_drop, "kill_on_drop({kill_on_drop})");
            end(child);
        }
    }

    /// The command's `kill_on_drop` decides what dropping the resumed `Child` does, for every
    /// containment: a resumed child that stayed armed, as the frozen one is, would be killed by a
    /// command that opted out.
    ///
    /// The `true` leg releases the child's stdin only once the drop's kill returned, so it dies with
    /// the kill's exit code or the leg fails by assertion; the `false` leg keeps the writer, so no EOF
    /// can end the child, and a drop that kills regardless fails that leg's check.
    #[skuld::test]
    fn death_watch_dropping_a_resumed_child_follows_the_commands_kill_on_drop_for_every_containment() {
        for (shape, contain) in [
            ("uncontained", None),
            ("treewalk", Some(crate::ContainMode::TreeWalk)),
            ("strongest", Some(crate::ContainMode::Strongest)),
        ] {
            for kill_on_drop in [true, false] {
                let mut cmd = blocker();
                if let Some(mode) = contain {
                    cmd.contain_with(mode);
                }
                cmd.kill_on_drop(kill_on_drop);
                let (stdin, writer) = crate::test_child::held_writer_stdin();
                cmd.stdin(stdin).expect("stdin");
                // Armed legs release the writer once the drop's kill returned; the others keep it,
                // so only a kill could end the child.
                let (teardown, held) = if kill_on_drop {
                    (
                        Some(crate::child::spawn::fault::release_between_kill_and_wait(writer)),
                        None,
                    )
                } else {
                    (None, Some(writer))
                };
                let child = cmd
                    .spawn_suspended()
                    .expect("spawn suspended")
                    .resume()
                    .expect("resume");
                assert_eq!(child.armed, kill_on_drop, "{shape}");
                let remote = Remote::open(child.pid());

                drop(child);

                if let Some(teardown) = teardown {
                    remote.wait_for_death();
                    teardown.assert_killed();
                } else {
                    assert!(
                        !remote.is_dead_now(),
                        "{shape}: kill_on_drop(false) must leave the resumed child running"
                    );
                    remote.end();
                }
                drop(held);
            }
        }
    }

    // Refusals before anything exists =====

    /// A program that does not exist is the plain spawn error, not `MayHaveStarted`, and the command
    /// is as it was: its `kill_on_drop` is not changed, and the borrowed suspended request is put back.
    #[skuld::test]
    fn spawn_suspended_of_a_nonexistent_program_returns_the_plain_error_and_leaves_the_command_as_it_was() {
        for kill_on_drop in [true, false] {
            let mut cmd = crate::test_child::command(Console::Hidden);
            cmd.args(["cosca-49-no-such-program.exe"]);
            cmd.kill_on_drop(kill_on_drop);

            let err = cmd.spawn_suspended().expect_err("there is no such program");

            assert!(err.fate().is_none(), "nothing started, got {err:?}");
            assert!(matches!(err, Error::Io(_)), "got {err:?}");
            assert_eq!(cmd.get_kill_on_drop(), kill_on_drop);
            assert!(cmd.flags_request().suspended.is_none());
        }
    }

    // Drop =====

    /// A dropped frozen child is killed by the `Child` teardown whatever `kill_on_drop` says, for every
    /// containment: the uncontained and `TreeWalk` shapes have no job to end it, so the teardown's
    /// own kill is all that does. It is released and resumed after the teardown's kill (see
    /// `release_at_teardown_kill`), so a drop that does not kill fails the exit-code assertion. The
    /// teardown count shows which kill that was: the root's own for an uncontained child, and the
    /// tree's, which sends the root nothing after it, for a contained one.
    #[skuld::test]
    fn death_watch_dropping_a_frozen_child_kills_it_whatever_kill_on_drop_says() {
        for (shape, contain) in [
            ("uncontained", None),
            ("treewalk", Some(crate::ContainMode::TreeWalk)),
            ("strongest", Some(crate::ContainMode::Strongest)),
        ] {
            for kill_on_drop in [false, true] {
                let (mut cmd, writer) = held_blocker();
                if let Some(mode) = contain {
                    cmd.contain_with(mode);
                }
                cmd.kill_on_drop(kill_on_drop);
                let frozen = cmd.spawn_suspended().expect("spawn suspended");
                // Released and resumed after the drop's kill.
                let teardown = release_at_teardown_kill(&frozen, writer);
                let remote = Remote::open(frozen.pid());
                let teardowns = crate::child::owned::seams::record_root_teardowns();

                drop(frozen);

                remote.wait_for_death();
                let root_kills = u32::from(contain.is_none());
                assert_eq!(teardowns.count(), root_kills, "{shape}, kill_on_drop({kill_on_drop})");
                teardown.assert_killed();
            }
        }
    }

    /// Piped stdout and stderr on a dropped frozen child neither hang the drop nor keep the child
    /// alive.
    #[skuld::test]
    fn death_watch_dropping_a_frozen_child_with_piped_stdio_kills_it_without_hanging() {
        let (mut cmd, writer) = held_blocker();
        cmd.stdout(crate::Stdio::pipe()).expect("stdout pipe");
        let frozen = cmd.spawn_suspended().expect("spawn suspended");
        // Released and resumed after the drop's kill.
        let teardown = release_at_teardown_kill(&frozen, writer);
        let remote = Remote::open(frozen.pid());

        drop(frozen);

        remote.wait_for_death();
        teardown.assert_killed();
    }

    // Failure =====

    #[skuld::test]
    fn a_failed_thread_resume_kills_the_child_and_reports_its_fate() {
        let (mut cmd, writer) = held_blocker();
        let frozen = cmd.spawn_suspended().expect("spawn suspended");
        let id = frozen.id().expect(crate::test_child::IDENTITY_READ);
        let teardown = release_at_teardown_kill(&frozen, writer);
        let forced = force_next(Step::Resume, ERROR_ACCESS_DENIED);

        let err = frozen.resume().expect_err("the resume was forced to fail");
        drop(forced);

        assert!(matches!(err.fate(), Some(ChildFate::Reaped)), "got {err:?}");
        assert_eq!(
            crate::error::first_os_code(&err),
            Some(ERROR_ACCESS_DENIED as i32),
            "{err:?}"
        );
        assert_eq!(id.is_alive(), crate::identity::Liveness::Dead);
        teardown.assert_killed();
    }

    /// The failed resume of a frozen child reported as a launch that leaves no front does not say it
    /// is a front's.
    ///
    /// Mutants: `resume` sets the flag from `report.is_some()` or from `TrackedKind::runs_as_another_user`.
    #[skuld::test]
    fn a_failed_resume_of_a_child_without_a_front_sets_no_wrapper_flag() {
        use crate::elevation::elevation_tests::{report, VIAS_WITHOUT_A_FRONT};
        for via in VIAS_WITHOUT_A_FRONT {
            let (mut cmd, writer) = held_blocker();
            cmd.set_elevation_report(Some(report(via.clone())));
            let frozen = cmd.spawn_suspended().expect("spawn suspended");
            let teardown = release_at_teardown_kill(&frozen, writer);
            let forced = force_next(Step::Resume, ERROR_ACCESS_DENIED);

            let err = frozen.resume().expect_err("the resume was forced to fail");
            drop(forced);

            assert!(
                matches!(
                    err,
                    Error::MayHaveStarted {
                        wrapper_elevated: false,
                        ..
                    }
                ),
                "{via:?}: {err:?}"
            );
            teardown.assert_killed();
        }
    }

    /// A failed resume whose teardown cannot kill the frozen child leaves it, warned, and hands
    /// nothing back: a child whose initial thread may never run would block an `Unreaped` for ever.
    ///
    /// Mutant: `resume` hands the child back.
    #[skuld::test]
    fn a_failed_resume_of_a_child_whose_kill_is_refused_leaves_it() {
        crate::log_capture::install();
        let (mut cmd, writer) = held_blocker();
        let mut frozen = cmd.spawn_suspended().expect("spawn suspended");
        let id = frozen.id().expect(crate::test_child::IDENTITY_READ);
        let remote = Remote::open(id.pid());
        let release = (writer, ResumeOnDrop(InitialThread::of(id.pid())));
        frozen
            .child
            .proc
            .script_over(|f| f.signals([Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))]));
        let forced = force_next(Step::Resume, ERROR_ACCESS_DENIED);
        let mark = crate::log_capture::mark();

        let err = frozen.resume().expect_err("the resume was forced to fail");
        drop(forced);

        let (_, fate, handed_back) = crate::test_child::expect_may_have_started_parts(err, release);
        assert_eq!(fate, ChildFate::Running { id: Some(id) });
        assert!(handed_back.is_none(), "resume hands nothing back");
        assert_eq!(
            crate::log_capture::warns_since(mark, ""),
            Vec::<String>::new(),
            "the error holds the refusal, and names the child"
        );
        // The frozen thread runs and the blocker's stdin closes, so the blocker exits.
        drop(handed_back);
        remote.wait_for_death();
    }

    /// A frozen child that wants `kill_on_drop(false)` and whose job refuses the disarm, with the
    /// write end of its stdin.
    fn frozen_with_a_refusing_job() -> (crate::child::SuspendedChild, crate::PipeWriter) {
        let (mut cmd, writer) = held_blocker();
        let mut frozen = cmd.spawn_suspended().expect("spawn suspended");
        // The job holds its root, as every job a spawn makes does.
        let job = crate::containment::windows::JobHandle::create_without_set_access_for_test(&[frozen
            .child
            .process_handle()]);
        frozen.child.tree = crate::containment::Tree::contained(crate::containment::Mechanism::Job(job));
        frozen.wanted_kill_on_drop = false;
        (frozen, writer)
    }

    #[track_caller]
    fn assert_access_denied(error: &Error) {
        let Error::Io(io) = error else {
            panic!("expected Io, got {error:?}");
        };
        assert_eq!(io.raw_os_error(), Some(ERROR_ACCESS_DENIED as i32), "{io:?}");
    }

    /// `resume` of a `kill_on_drop(false)` child whose job refuses the disarm fails with the
    /// refusal as its cause, and the child is dead.
    ///
    /// Mutant: `resume` ignores the commit's failure and returns the child.
    #[skuld::test]
    fn resume_whose_disarm_is_refused_fails_and_kills_the_child() {
        let (frozen, writer) = frozen_with_a_refusing_job();
        let id = frozen.id().expect(crate::test_child::IDENTITY_READ);

        let err = frozen.resume().expect_err("the disarm was refused");

        let (cause, fate, handed_back) = crate::test_child::expect_may_have_started_parts(err, writer);
        assert_access_denied(&cause);
        assert_eq!(fate, ChildFate::Reaped);
        assert!(handed_back.is_none(), "the kill worked, so nothing is handed back");
        assert_eq!(id.is_alive(), crate::identity::Liveness::Dead);
    }

    /// The same refusal with the teardown's kill refused too: the job's close ends the child, so it
    /// is killed and nothing is handed back.
    ///
    /// Mutants: `resume` hands the child back as running; the job's close kills nothing, so the
    /// resumed child runs to its end once its stdin closes.
    #[skuld::test]
    fn resume_whose_disarm_and_kill_are_refused_leaves_the_child_to_the_jobs_close() {
        use crate::test_frozen::RELEASED_EXIT_CODE;
        use windows::Win32::System::SystemServices::JOB_OBJECT_QUERY;

        let (stdin, writer) = crate::test_child::held_writer_stdin();
        let mut cmd = crate::test_child::command(Console::Hidden);
        // `set /p` is `cmd`'s own read: the job's close has no `more.com` to end first, after which `cmd`
        // could still exit with the code.
        cmd.args(["cmd.exe", "/d", "/c", &format!("set /p x= & exit {RELEASED_EXIT_CODE}")]);
        cmd.stdin(stdin).expect("stdin");
        cmd.stdout(crate::Stdio::null()).expect("stdout");
        cmd.contain();
        let mut frozen = cmd.spawn_suspended().expect("spawn suspended");
        // The child's own job, through a handle the OS refuses both the disarm and the kill on.
        let refusing = frozen
            .child
            .tree
            .job_for_test()
            .expect("a job")
            .duplicate_with_access_for_test(JOB_OBJECT_QUERY);
        frozen.child.tree = crate::containment::Tree::contained(crate::containment::Mechanism::Job(refusing));
        frozen.wanted_kill_on_drop = false;
        // Opened while `frozen` holds the process, so the pid names nothing else.
        let remote = Remote::open(frozen.pid());

        let err = frozen.resume().expect_err("the disarm was refused");

        let (cause, fate, handed_back) = crate::test_child::expect_may_have_started_parts(err, writer);
        assert_access_denied(&cause);
        assert_eq!(fate, ChildFate::Killed);
        assert!(handed_back.is_none(), "a child the job's close ends was handed back");

        // Closes the child's stdin: a close that killed nothing lets it run to its end.
        drop(handed_back);
        remote.wait_for_death();
        assert_ne!(
            remote.exit_code(),
            RELEASED_EXIT_CODE as u32,
            "the job's close must end the child"
        );
    }

    /// Something else killed the frozen process. The process is observed dead (its handle is
    /// signalled) before `resume`, so the answer is not a race with the kill: an error with a fate,
    /// and no hang. The error says the child ended before the resume, not that it had run.
    ///
    /// Mutant: the ended thread's count of 0 is read as another party's resume.
    #[skuld::test]
    fn resume_after_an_external_kill_is_may_have_started_with_a_fate() {
        let frozen = blocker().spawn_suspended().expect("spawn suspended");
        let thread = InitialThread::of(frozen.pid());
        let ended = format!(
            "the child ended before it was resumed: thread {} of pid {} had ended",
            thread.tid(),
            frozen.pid()
        );
        // Opened while `frozen` holds the process, so the pid cannot name anything else.
        // SAFETY: plain Win32 calls; the handle is closed below.
        let victim: HANDLE = unsafe { OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, false, frozen.pid()) }
            .expect("open the frozen child");
        // SAFETY: `victim` is live.
        unsafe {
            TerminateProcess(victim, 1).expect("terminate the frozen child");
            // An event, not a timer: the process object signals when the process is gone.
            WaitForSingleObject(victim, INFINITE);
            _ = CloseHandle(victim);
        }

        let err = frozen.resume().expect_err("a dead child cannot be resumed");

        assert!(matches!(err, Error::MayHaveStarted { .. }), "{err:?}");
        let said = crate::error::said(&err);
        assert!(said.contains(&ended), "{said}");
        let fate = err
            .fate()
            .unwrap_or_else(|| panic!("expected MayHaveStarted, got {err:?}"));
        assert!(
            matches!(fate, ChildFate::Reaped | ChildFate::Killed | ChildFate::Gone),
            "{fate:?}"
        );
    }

    /// Something suspended the initial thread during the window. One resume would leave the child
    /// frozen, so `resume` must not return `Ok`.
    #[skuld::test]
    fn resume_when_the_initial_thread_was_suspended_twice_kills_the_child_instead_of_returning_ok() {
        let (mut cmd, writer) = held_blocker();
        let frozen = cmd.spawn_suspended().expect("spawn suspended");
        let id = frozen.id().expect(crate::test_child::IDENTITY_READ);
        let teardown = release_at_teardown_kill(&frozen, writer);
        InitialThread::of(id.pid()).suspend_once();

        let err = frozen.resume().expect_err("the child is still frozen after one resume");

        assert!(err.fate().is_some(), "got {err:?}");
        assert_eq!(id.is_alive(), crate::identity::Liveness::Dead);
        teardown.assert_killed();
    }

    /// Something resumed the initial thread during the window, so the child ran before `resume`, which must not
    /// return `Ok`.
    ///
    /// Mutant: the count is not checked.
    #[skuld::test]
    fn resume_when_the_initial_thread_was_already_resumed_kills_the_child_instead_of_returning_ok() {
        let (mut cmd, writer) = held_blocker();
        let frozen = cmd.spawn_suspended().expect("spawn suspended");
        let id = frozen.id().expect(crate::test_child::IDENTITY_READ);
        let teardown = release_at_teardown_kill(&frozen, writer);
        assert_eq!(InitialThread::of(id.pid()).release_one(), 1, "frozen until now");

        let err = frozen.resume().expect_err("the child ran before the resume");

        assert!(err.fate().is_some(), "got {err:?}");
        assert_eq!(id.is_alive(), crate::identity::Liveness::Dead);
        teardown.assert_killed();
    }

    // The command =====

    /// The spawn borrows the suspended request for its duration only, and leaves `kill_on_drop` alone.
    #[skuld::test]
    fn spawn_suspended_leaves_kill_on_drop_and_flags_as_they_were() {
        for kill_on_drop in [true, false] {
            let (mut cmd, writer) = held_blocker();
            cmd.kill_on_drop(kill_on_drop);
            let frozen = cmd.spawn_suspended().expect("spawn suspended");
            let teardown = release_at_teardown_kill(&frozen, writer);

            drop(frozen);

            assert_eq!(cmd.get_kill_on_drop(), kill_on_drop);
            assert!(cmd.flags_request().suspended.is_none());
            teardown.assert_killed();
        }
    }

    /// A command used for `spawn_suspended` and then for `spawn` yields a running child.
    #[skuld::test]
    fn the_command_spawns_an_ordinary_child_after_a_frozen_one() {
        let (mut cmd, writer) = held_blocker();
        let frozen = cmd.spawn_suspended().expect("spawn suspended");
        let teardown = release_at_teardown_kill(&frozen, writer);
        drop(frozen);
        teardown.assert_killed();

        // A spawn takes the stdio configuration out of the command. Without its own piped stdin the
        // second blocker would read the harness's stdin and, where that is at EOF, exit at once.
        cmd.stdin(crate::Stdio::pipe()).expect("stdin pipe");
        cmd.stdout(crate::Stdio::null()).expect("stdout null");
        cmd.stderr(crate::Stdio::null()).expect("stderr null");
        let child = crate::child::spawn::spawn_uncommitted(
            &mut cmd,
            crate::child::spawn::policy::SpawnPolicy::SYNC,
            crate::identity::HostKernel,
        )
        .expect("an ordinary spawn");

        assert_eq!(
            InitialThread::of(child.pid()).suspend_count(),
            0,
            "the spawn after a frozen one must run"
        );
        end(child);
    }

    #[skuld::test]
    fn two_frozen_children_can_be_held_at_once_and_resumed_in_either_order() {
        for in_spawn_order in [true, false] {
            let a = blocker().spawn_suspended().expect("first");
            let b = blocker().spawn_suspended().expect("second");
            let (x, y) = if in_spawn_order { (a, b) } else { (b, a) };
            let (cx, cy) = (x.resume().expect("resume x"), y.resume().expect("resume y"));
            end_all(vec![cx, cy]);
        }
    }

    /// No lock is held across the window: an ordinary spawn completes while another child is frozen.
    #[skuld::test]
    fn spawning_while_another_child_is_frozen_does_not_block() {
        let (mut cmd, writer) = held_blocker();
        let frozen = cmd.spawn_suspended().expect("spawn suspended");
        let teardown = release_at_teardown_kill(&frozen, writer);
        let other = blocker().spawn().expect("an ordinary spawn while one is frozen");
        end(other);
        drop(frozen);
        teardown.assert_killed();
    }

    #[skuld::test]
    fn a_suspended_child_resumes_on_another_thread() {
        let frozen = blocker().spawn_suspended().expect("spawn suspended");
        let child = std::thread::spawn(move || frozen.resume().expect("resume on another thread"))
            .join()
            .expect("the resuming thread");
        end(child);
    }

    /// A 32-bit child that has not run is read through its 32-bit PEB: `NotBegun`, and a stop whose attach found
    /// no console is `NotYet`.
    ///
    /// Mutants: the child is refused, as one of a layout that was not measured; the pointers are read as 8 bytes
    /// (the loader pointer's upper half is the parameters pointer, already set).
    #[skuld::test]
    fn a_32_bit_child_that_has_not_run_reads_not_begun_and_a_stop_is_not_yet() {
        use crate::identity::{HostKernel, Kernel, StartupRead};
        use crate::stop::proxy::protocol::{CtrlEvent, ProxyAnswer};
        use crate::stop::proxy::proxy_tests::Fixture;
        use crate::stop::SendOutcome;
        use crate::test_child::ctrl_break::assert_proxy_answered;

        let fixture = Fixture::answering(ProxyAnswer::TargetHasNoConsole.code());
        let frozen = crate::test_child::x86::command()
            .no_window()
            .ctrl_proxy(fixture.setting())
            .spawn_suspended()
            .expect("spawn the 32-bit child suspended");

        let state = HostKernel
            .start_state(HANDLE(frozen.child.process_handle()))
            .expect("read a 32-bit child");
        let stopped = frozen.child.terminate().expect_err("the child has not run");

        assert_eq!(state, StartupRead::NotBegun);
        assert_eq!(stopped.outcome(), SendOutcome::NotYet, "{stopped:?}");
        assert_proxy_answered(
            frozen.child.pid(),
            CtrlEvent::CtrlBreak,
            ProxyAnswer::TargetHasNoConsole,
        );
    }

    /// A 32-bit child held inside its start-up, by a debugger that does not continue its loader's breakpoint, reads
    /// `Initializing`, and a stop whose attach found no console is `NotYet`.
    ///
    /// Mutant: the start-up bit is not asked of a 32-bit child (the held child reads `Finished`).
    #[skuld::test]
    fn a_32_bit_child_held_inside_its_start_up_reads_initializing_and_a_stop_is_not_yet() {
        use crate::identity::{HostKernel, Kernel, StartupRead};
        use crate::stop::proxy::protocol::{CtrlEvent, ProxyAnswer};
        use crate::stop::proxy::proxy_tests::Fixture;
        use crate::stop::SendOutcome;
        use crate::test_child::ctrl_break::assert_proxy_answered;
        use crate::test_child::x86;

        let fixture = Fixture::answering(ProxyAnswer::TargetHasNoConsole.code());
        let frozen = x86::command()
            .no_window()
            .ctrl_proxy(fixture.setting())
            .spawn_suspended()
            .expect("spawn the 32-bit child suspended");
        let held = x86::HeldStart::of(&frozen.child);

        let state = HostKernel
            .start_state(HANDLE(frozen.child.process_handle()))
            .expect("read a 32-bit child");
        let stopped = frozen.child.terminate().expect_err("the child is inside its start-up");
        drop(held);

        assert_eq!(state, StartupRead::Initializing);
        assert_eq!(stopped.outcome(), SendOutcome::NotYet, "{stopped:?}");
        assert_proxy_answered(
            frozen.child.pid(),
            CtrlEvent::CtrlBreak,
            ProxyAnswer::TargetHasNoConsole,
        );
    }

    /// One child, read at each phase of its start-up: a program that stays in its start-up until its stdin
    /// closes (`cosca_testbin_held_start`). Before the resume the loader has not begun (`NotBegun`: `Ldr`
    /// null). After it, the child's byte says it is inside its start-up, which holds until the test closes
    /// stdin: `Initializing` (`Ldr` set, the bit set), the handle of its parameters block not read, because
    /// the loader moves that block. What cosca answers if the proxy found no console for a child in that
    /// state is pinned against the proxy fixture, which is told to say so: `NotYet`. The real attach does
    /// not find none for such a child (a console child has its console connected before its image's
    /// start-up callbacks run), and no outcome of a real proxy is asserted here. Once the child's first line
    /// shows its start-up over, the read is `Finished` with a real console's handle.
    ///
    /// Mutants: the bit is read from another place (bit 3 of the flags: clear inside the loader, so the held
    /// read is not `Initializing`); `start_state` reads the parameters pointer and the handle without
    /// stopping at the bit (the held child's read is `Finished` or fails); `Ldr` is read from another
    /// offset (the held child reads `NotBegun`). The race the order closes, a read that samples the bit and
    /// `Ldr` out of order, cannot be shown with a child that holds still.
    #[skuld::test]
    fn a_child_held_inside_its_start_up_reads_initializing_and_a_stop_whose_attach_found_no_console_is_not_yet() {
        assert_each_phase_of_a_held_start(crate::test_child::testbin("cosca_testbin_held_start"));
    }

    /// The same for an x64 child on an ARM64 host: its start-up state is where a native child's is.
    ///
    /// Mutant: such a child is refused, or read through the 32-bit PEB, which it does not have.
    #[cfg(target_arch = "aarch64")]
    #[skuld::test]
    fn an_x64_child_on_arm64_reads_each_phase_of_its_start_up(#[fixture(x64_emulation)] _group: &Group) {
        assert_each_phase_of_a_held_start(crate::test_child::held_start::x64_image());
    }

    /// Reads one child that runs `image`, a build of `cosca_testbin_held_start`, before its start-up, inside it and
    /// after it.
    fn assert_each_phase_of_a_held_start(image: std::path::PathBuf) {
        use crate::identity::{HostKernel, Kernel, StartupRead};
        use crate::stop::proxy::protocol::{CtrlEvent, ProxyAnswer};
        use crate::stop::proxy::proxy_tests::Fixture;
        use crate::stop::SendOutcome;
        use crate::test_child::ctrl_break::assert_proxy_answered;
        use crate::test_child::held_start;

        let fixture = Fixture::answering(ProxyAnswer::TargetHasNoConsole.code());
        let frozen = held_start::command(image)
            .no_window()
            .ctrl_proxy(fixture.setting())
            .spawn_suspended()
            .expect("spawn suspended");
        let at = |process: HANDLE| HostKernel.start_state(process).expect("read the child's start-up");

        assert_eq!(
            at(HANDLE(frozen.child.process_handle())),
            StartupRead::NotBegun,
            "before the resume"
        );

        // `stdin` is declared after `child`, so a failure below releases the callback before the child's drop.
        let mut child = frozen.resume().expect("resume");
        let stdin = child.stdin().expect("the held child's piped stdin");
        let mut stdout = child.stdout().expect("the held child's piped stdout");
        held_start::await_held(&mut stdout);

        assert_eq!(
            at(HANDLE(child.process_handle())),
            StartupRead::Initializing,
            "inside the start-up"
        );
        let stopped = child.terminate().expect_err("the child is inside its start-up");
        assert_eq!(stopped.outcome(), SendOutcome::NotYet, "{stopped:?}");
        assert_proxy_answered(child.pid(), CtrlEvent::CtrlBreak, ProxyAnswer::TargetHasNoConsole);
        assert!(fixture.ran().is_some(), "the proxy was asked");

        drop(stdin);
        held_start::await_started(stdout);
        let read = at(HANDLE(child.process_handle()));
        assert!(
            matches!(read, StartupRead::Finished { console_handle } if console_handle > 4),
            "after the first line, a real console's handle: {read:?}"
        );

        child.kill().expect("kill the child");
        crate::test_child::assert_killed("the held child", child.wait().expect("reap the held child"));
    }
}
