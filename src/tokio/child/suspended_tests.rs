//! `tokio::Command::spawn_suspended` and `tokio::SuspendedChild`, on real frozen children.
//!
//! Every Windows child is a windowless blocker (no console window on a developer's desktop): by
//! default `more.com`, which exits 0 on EOF, so a kill that sent nothing fails on how the child
//! ended; `findstr x` where a test needs its match. Tests that need a job, a
//! `TreeWalk` root or any other containment are named for it; the uncontained ones are the ones
//! that are safe to run on a developer's host.

use static_assertions::assert_impl_all;

use crate::test_child::Console;

use super::SuspendedChild;
#[cfg(not(windows))]
use crate::error::Error;

assert_impl_all!(SuspendedChild: Send);

/// The output of `future`, which must finish on its first poll: a refusal does, and needs no runtime.
fn answered_at_once<F: std::future::Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    match future
        .as_mut()
        .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
    {
        std::task::Poll::Ready(output) => output,
        std::task::Poll::Pending => panic!("the future waited, where an answer at once was expected"),
    }
}

/// What `spawn_suspended_with` is refused with for each mode this platform lacks, before the runtime
/// check: the same verdict inside and outside a runtime, naming the mode. `spawn_suspended()` is
/// refused as `Portable`.
#[cfg(not(windows))]
fn assert_spawn_suspended_is_refused() {
    use crate::SuspendMode;
    for &mode in crate::child::suspended::suspended_tests::REFUSED_MODES {
        let mut cmd = crate::test_child::tokio_command(Console::Hidden);
        cmd.args(crate::test_child::BLOCKER_ARGV.iter().copied());
        cmd.kill_on_drop(false);

        let err = match mode {
            None => answered_at_once(cmd.spawn_suspended()),
            Some(mode) => answered_at_once(cmd.spawn_suspended_with(mode)),
        }
        .expect_err("there is no frozen spawn here");

        let Error::Unsupported { op, .. } = &err else {
            panic!("{mode:?}: expected Unsupported, got {err:?}");
        };
        let named = mode.unwrap_or(SuspendMode::Portable);
        assert!(op.contains(&format!("{named:?}")), "{mode:?}: {op}");
        assert!(
            !cmd.sync().get_kill_on_drop(),
            "{mode:?}: the refusal must leave the command as it was"
        );
    }
}

#[cfg(not(windows))]
#[skuld::test]
fn modes_this_platform_lacks_are_unsupported() {
    assert_spawn_suspended_is_refused();
}

#[cfg(not(windows))]
#[skuld::test]
async fn modes_this_platform_lacks_are_unsupported_inside_a_runtime() {
    assert_spawn_suspended_is_refused();
}

#[cfg(windows)]
mod on_windows {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::System::Threading::{
        OpenProcess, TerminateProcess, WaitForSingleObject, INFINITE, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
    };

    use super::Console;
    use crate::containment::windows::fault::{force_next, Step};
    use crate::error::{ChildFate, Error};
    use crate::test_frozen::{limit_flags, InitialThread, Remote};
    use crate::tokio::{Child, Command};
    use crate::Containment;

    const ERROR_ACCESS_DENIED: u32 = 5;
    const ERROR_INVALID_HANDLE: u32 = 6;

    /// A windowless blocker that exits 0 once its stdin closes; `raw` routes it to the raw
    /// `CreateProcessW` backend by giving it an `executable()`.
    fn blocker(raw: bool) -> Command {
        let mut cmd = crate::test_child::tokio_command(Console::Hidden);
        cmd.args(crate::test_child::BLOCKER_ARGV.iter().copied());
        if raw {
            cmd.executable(crate::test_child::BLOCKER_ARGV[0]);
        }
        cmd.stdin(crate::Stdio::pipe()).expect("stdin pipe");
        cmd.stdout(crate::Stdio::null()).expect("stdout null");
        cmd.stderr(crate::Stdio::null()).expect("stderr null");
        cmd
    }

    /// [`blocker`] with `findstr x`: it prints the matching line, and exits 1 on input with no
    /// match.
    fn findstr_blocker(raw: bool) -> Command {
        let mut cmd = crate::test_child::tokio_command(Console::Hidden);
        cmd.args(["findstr", "x"]);
        if raw {
            cmd.executable("findstr");
        }
        cmd.stdin(crate::Stdio::pipe()).expect("stdin pipe");
        cmd.stdout(crate::Stdio::null()).expect("stdout null");
        cmd.stderr(crate::Stdio::null()).expect("stderr null");
        cmd
    }

    /// Both spawn backends, so a backend that drops the hold fails its own leg.
    const BACKENDS: [bool; 2] = [false, true];

    /// Whether a kill-on-drop teardown ran on the thread that made this: the hook sits on the
    /// teardown's kill, and reaches only the arming thread, so a teardown on the pool is not seen.
    struct TeardownHere {
        ran: std::rc::Rc<std::cell::Cell<bool>>,
        _armed: crate::oneshot_hook::Armed,
    }

    impl TeardownHere {
        fn get(&self) -> bool {
            self.ran.get()
        }
    }

    fn teardown_on_this_thread() -> TeardownHere {
        let ran = std::rc::Rc::new(std::cell::Cell::new(false));
        let armed = crate::graceful_hooks::at(crate::graceful_hooks::HookPoint::AfterDropKill, {
            let ran = std::rc::Rc::clone(&ran);
            move || ran.set(true)
        });
        TeardownHere { ran, _armed: armed }
    }

    /// Kill `child`, then release its stdin: it exits 0 on EOF, so a kill that sent nothing fails
    /// the assertion on how it ended instead of the reap blocking for ever.
    async fn end(mut child: Child) {
        let stdin = child.stdin().expect("the blocker's piped stdin");
        child.kill().expect("kill the resumed child");
        drop(stdin);
        crate::test_child::assert_killed("the resumed child", child.wait().await.expect("reap the resumed child"));
    }

    /// The blocker for one `kill_on_drop` leg of a drop test. Stdin decides the child's fate: the
    /// `true` leg is `more.com` (exit 0 on EOF) and returns its write end, which the test drops only
    /// after the drop's kill, so the exit code tells a kill (1) from a release (0). The `false` leg
    /// pipes stdin and stdout, which [`drop_and_expect_it_runs`] keeps past the drop.
    fn drop_leg_blocker(kill_on_drop: bool) -> (Command, Option<crate::PipeWriter>) {
        if kill_on_drop {
            let mut cmd = blocker(false);
            cmd.kill_on_drop(true);
            let (stdin, writer) = crate::test_child::held_writer_stdin();
            cmd.stdin(stdin).expect("stdin");
            (cmd, Some(writer))
        } else {
            let mut cmd = findstr_blocker(false);
            cmd.kill_on_drop(false);
            cmd.stdout(crate::Stdio::pipe()).expect("stdout pipe");
            (cmd, None)
        }
    }

    /// Drop `child` (built by [`drop_leg_blocker`]`(true)`), then release its stdin: the drop's kill
    /// came first, so the child dies with the kill's exit code, or the test fails by assertion.
    fn drop_and_expect_it_killed(child: Child, writer: Option<crate::PipeWriter>, what: &str) {
        let remote = Remote::open(child.pid());
        drop(child);
        drop(writer);
        remote.wait_for_death();
        assert_eq!(remote.exit_code(), 1, "{what}: the drop must kill the resumed child");
    }

    /// Drop `child` (built by [`drop_leg_blocker`]`(false)`) and prove the drop did not kill it, by
    /// a round trip only a live child answers: a line in through its stdin, the match out of its
    /// stdout (`findstr x` prints it once its input ends). The drop issues its kill before the
    /// first byte is written, so a child the drop killed answers nothing, whenever it dies.
    async fn drop_and_expect_it_runs(mut child: Child, what: &str) {
        use ::tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let mut stdin = child.stdin().expect("piped stdin");
        let mut stdout = child.stdout().expect("piped stdout");

        drop(child);

        stdin
            .write_all(b"x\n")
            .await
            .unwrap_or_else(|e| panic!("{what}: kill_on_drop(false) must leave the child running: {e}"));
        drop(stdin);
        let mut answer = String::new();
        stdout.read_to_string(&mut answer).await.expect("read the answer");
        assert_eq!(
            answer.trim_end(),
            "x",
            "{what}: kill_on_drop(false) must leave the child running"
        );
    }

    // Refusals =====

    #[skuld::test]
    async fn spawn_suspended_with_elevate_is_unsupported_and_takes_nothing_from_the_command() {
        let mut cmd = blocker(false);
        cmd.elevate();

        let err = cmd
            .spawn_suspended()
            .await
            .expect_err("a frozen spawn cannot be elevated");

        let Error::Unsupported { op, .. } = &err else {
            panic!("expected Unsupported, got {err:?}");
        };
        assert!(op.contains("elevate"), "{op}");
        assert!(
            cmd.sync().get_stdin().is_some(),
            "a refusal before anything is taken must leave the stdio configuration in place"
        );
    }

    #[skuld::test]
    async fn spawn_suspended_with_breakaway_and_contain_is_unsupported() {
        let mut cmd = blocker(false);
        cmd.contain().breakaway_from_job();

        let err = cmd
            .spawn_suspended()
            .await
            .expect_err("breakaway and contain are refused");

        let Error::Unsupported { op, .. } = &err else {
            panic!("expected Unsupported, got {err:?}");
        };
        assert!(op.contains("breakaway_from_job"), "{op}");
    }

    #[skuld::test]
    async fn windows_hold_before_exec_is_unsupported_before_the_command_is_touched() {
        let mut cmd = blocker(false);
        cmd.kill_on_drop(false);

        let err = cmd
            .spawn_suspended_with(crate::SuspendMode::HoldBeforeExec)
            .await
            .expect_err("Windows cannot hold a child before exec");

        let Error::Unsupported { op, .. } = &err else {
            panic!("expected Unsupported, got {err:?}");
        };
        assert!(op.contains("HoldBeforeExec"), "{op}");
        assert!(
            !cmd.sync().get_kill_on_drop(),
            "the refusal must leave kill_on_drop as it was"
        );
        assert!(
            cmd.sync().get_stdin().is_some(),
            "a refusal before anything is taken must leave the stdio configuration in place"
        );
    }

    /// The refusal comes before the runtime is asked for: outside one it is still `Unsupported`, not
    /// the missing runtime's error.
    #[skuld::test]
    fn windows_hold_before_exec_is_unsupported_outside_a_runtime() {
        let mut cmd = blocker(false);
        cmd.kill_on_drop(false);

        let err = super::answered_at_once(cmd.spawn_suspended_with(crate::SuspendMode::HoldBeforeExec))
            .expect_err("Windows cannot hold a child before exec");

        let Error::Unsupported { op, .. } = &err else {
            panic!("expected Unsupported, got {err:?}");
        };
        assert!(op.contains("HoldBeforeExec"), "{op}");
        assert!(
            !cmd.sync().get_kill_on_drop(),
            "the refusal must leave kill_on_drop as it was"
        );
        assert!(
            cmd.sync().get_stdin().is_some(),
            "a refusal before anything is taken must leave the stdio configuration in place"
        );
    }

    /// Outside any runtime the spawn is a typed error, as `spawn` gives, and the command is as it
    /// was.
    #[skuld::test]
    fn async_spawn_suspended_outside_a_runtime_is_a_typed_error() {
        for kill_on_drop in [true, false] {
            let mut cmd = blocker(false);
            cmd.kill_on_drop(kill_on_drop);

            let err = super::answered_at_once(cmd.spawn_suspended()).expect_err("there is no runtime");

            assert!(err.fate().is_none(), "nothing started, got {err:?}");
            assert!(matches!(err, Error::Io(_)), "got {err:?}");
            assert_eq!(cmd.sync().get_kill_on_drop(), kill_on_drop);
            assert!(cmd.sync().flags_request().suspended.is_none());
        }
    }

    // The window =====

    /// Both modes Windows holds give a child created suspended, and say so.
    #[skuld::test]
    async fn windows_portable_and_start_suspended_report_start_suspended() {
        for mode in [crate::SuspendMode::Portable, crate::SuspendMode::StartSuspended] {
            let frozen = blocker(false)
                .spawn_suspended_with(mode)
                .await
                .expect("spawn suspended");
            let thread = InitialThread::of(frozen.pid());
            assert_eq!(frozen.suspension(), crate::Suspension::StartSuspended, "{mode:?}");
            assert_eq!(thread.suspend_count(), 1, "{mode:?}: frozen until resumed");

            let child = frozen.resume().await.expect("resume");

            assert_eq!(thread.suspend_count(), 0, "{mode:?}: running after resume");
            end(child).await;
        }
    }

    /// Suspend count 1 is the kernel's statement that the initial thread has run nothing.
    #[skuld::test]
    async fn frozen_child_has_executed_no_instruction_before_resume() {
        for raw in BACKENDS {
            let frozen = blocker(raw).spawn_suspended().await.expect("spawn suspended");
            let thread = InitialThread::of(frozen.pid());
            assert_eq!(thread.suspend_count(), 1, "raw={raw}: frozen until resumed");

            let child = frozen.resume().await.expect("resume");

            assert_eq!(thread.suspend_count(), 0, "raw={raw}: running after resume");
            end(child).await;
        }
    }

    /// Something else started a running thread in the frozen child (an EDR agent, a debugger): the
    /// initial thread is still frozen exactly once, so the resume goes through.
    #[skuld::test]
    async fn resume_succeeds_when_another_party_started_a_running_thread_in_the_frozen_child() {
        for raw in BACKENDS {
            let frozen = blocker(raw).spawn_suspended().await.expect("spawn suspended");
            let _injected = crate::test_frozen::inject_running_thread_into_pid(frozen.pid());

            let child = frozen
                .resume()
                .await
                .unwrap_or_else(|e| panic!("raw={raw}: a running second thread failed the resume: {e:?}"));

            end(child).await;
        }
    }

    /// The frozen spawn is the async spawn: its child carries the async policy, as a plain async
    /// spawn's does (`the_async_spawn_hands_its_child_the_async_policy`).
    ///
    /// Mutant: the frozen spawn hands `spawn_frozen` the sync policy.
    #[skuld::test]
    async fn a_frozen_child_carries_the_async_policy() {
        use crate::child::owned::unreaped::DropKind;
        use crate::child::spawn::policy::SpawnPolicy;

        let _warn = crate::tokio::child::fault::warn_slow_teardowns_after(std::time::Duration::ZERO);
        for raw in BACKENDS {
            let frozen = blocker(raw).spawn_suspended().await.expect("spawn suspended");

            assert_eq!(
                frozen.child.inner.policy,
                SpawnPolicy {
                    teardown_warn_after: Some(std::time::Duration::ZERO),
                    unreaped_drop: DropKind::LetGo,
                },
                "raw={raw}"
            );
            end(frozen.resume().await.expect("resume")).await;
        }
    }

    #[skuld::test]
    async fn id_recorded_while_frozen_equals_the_resumed_childs_id() {
        for raw in BACKENDS {
            let frozen = blocker(raw).spawn_suspended().await.expect("spawn suspended");
            let recorded = frozen.id();

            let child = frozen.resume().await.expect("resume");

            assert_eq!(child.id(), recorded, "raw={raw}");
            end(child).await;
        }
    }

    #[skuld::test]
    async fn contained_frozen_child_is_inside_its_job_before_resume() {
        for raw in BACKENDS {
            let mut cmd = blocker(raw);
            cmd.contain();
            let frozen = cmd.spawn_suspended().await.expect("spawn suspended");
            assert!(
                frozen.test_job_handle_contains_self(),
                "raw={raw}: in its job while frozen"
            );

            let child = frozen.resume().await.expect("resume");

            assert_eq!(child.containment(), Containment::JobObject, "raw={raw}");
            assert!(child.test_job_handle_contains_self(), "raw={raw}");
            end(child).await;
        }
    }

    #[skuld::test]
    async fn uncontained_frozen_child_has_no_cosca_job_and_reports_containment_none() {
        for raw in BACKENDS {
            let frozen = blocker(raw).spawn_suspended().await.expect("spawn suspended");
            assert!(!frozen.test_job_handle_contains_self(), "raw={raw}: no containment job");
            assert_eq!(frozen.containment(), Containment::None, "raw={raw}");

            let child = frozen.resume().await.expect("resume");

            assert_eq!(child.containment(), Containment::None, "raw={raw}");
            end(child).await;
        }
    }

    #[skuld::test]
    async fn suspended_child_reports_the_containment_it_keeps() {
        for raw in BACKENDS {
            let mut cmd = blocker(raw);
            cmd.contain();
            let frozen = cmd.spawn_suspended().await.expect("spawn suspended");
            let reported = frozen.containment();

            let child = frozen.resume().await.expect("resume");

            assert_eq!(reported, Containment::JobObject, "raw={raw}");
            assert_eq!(child.containment(), reported, "raw={raw}");
            end(child).await;
        }
    }

    /// The resumed child is armed as a `spawn()` child is, or not, as the command said.
    #[skuld::test]
    async fn contained_resumed_child_takes_the_commands_kill_on_drop() {
        for kill_on_drop in [true, false] {
            let mut cmd = blocker(false);
            cmd.contain().kill_on_drop(kill_on_drop);

            let child = cmd
                .spawn_suspended()
                .await
                .expect("spawn suspended")
                .resume()
                .await
                .expect("resume");

            assert_eq!(child.inner.kill_on_drop, kill_on_drop);
            let Some(job) = child.inner.tree.job_for_test() else {
                panic!("expected a job, got {:?}", child.inner.tree);
            };
            let kills_on_close =
                limit_flags(job).0 & windows::Win32::System::JobObjects::JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE.0 != 0;
            assert_eq!(kills_on_close, kill_on_drop, "kill_on_drop({kill_on_drop})");
            end(child).await;
        }
    }

    // The resumed child is a tokio child =====

    /// The pipes the frozen spawn made serve the resumed child: a line written to its stdin comes
    /// back on its stdout, and the exit is awaited. The echoed match and exit 0 show it ran:
    /// `findstr x` on input with no match exits 1.
    #[skuld::test]
    async fn a_resumed_child_serves_its_piped_stdin_and_stdout_and_is_awaited() {
        use ::tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        for raw in BACKENDS {
            let mut cmd = findstr_blocker(raw);
            cmd.stdout(crate::Stdio::pipe()).expect("stdout pipe");
            let mut child = cmd
                .spawn_suspended()
                .await
                .expect("spawn suspended")
                .resume()
                .await
                .expect("resume");
            let mut stdin = child.stdin().expect("piped stdin");
            let mut stdout = child.stdout().expect("piped stdout");

            stdin.write_all(b"xyz\nabc\n").await.expect("write the child's stdin");
            drop(stdin);
            let mut answer = String::new();
            stdout
                .read_to_string(&mut answer)
                .await
                .expect("read the child's stdout");
            let status = child.wait().await.expect("await the exit");

            assert_eq!(answer.trim_end(), "xyz", "raw={raw}: only the matching line comes back");
            assert_eq!(status.code(), Some(0), "raw={raw}: findstr found a match");
        }
    }

    /// The resumed child's piped stderr carries what it writes: `findstr` names the file it cannot
    /// open there, and nothing reaches stdout.
    #[skuld::test]
    async fn a_resumed_child_serves_its_piped_stderr() {
        use ::tokio::io::AsyncReadExt as _;
        const MISSING: &str = "cosca-49-no-such-file.txt";
        for raw in BACKENDS {
            let mut cmd = crate::test_child::tokio_command(Console::Hidden);
            cmd.args(["findstr", "x", MISSING]);
            if raw {
                cmd.executable("findstr");
            }
            cmd.stdin(crate::Stdio::null()).expect("stdin null");
            cmd.stdout(crate::Stdio::pipe()).expect("stdout pipe");
            cmd.stderr(crate::Stdio::pipe()).expect("stderr pipe");
            let mut child = cmd
                .spawn_suspended()
                .await
                .expect("spawn suspended")
                .resume()
                .await
                .expect("resume");
            let mut stdout = child.stdout().expect("piped stdout");
            let mut stderr = child.stderr().expect("piped stderr");

            let (mut out, mut err) = (String::new(), String::new());
            stderr.read_to_string(&mut err).await.expect("read the child's stderr");
            stdout.read_to_string(&mut out).await.expect("read the child's stdout");
            let status = child.wait().await.expect("await the exit");

            assert!(err.contains(MISSING), "raw={raw}: stderr was {err:?}");
            assert_eq!(out, "", "raw={raw}");
            assert_ne!(status.code(), Some(0), "raw={raw}: the file does not exist");
        }
    }

    /// The command's `kill_on_drop` decides what dropping the resumed `Child` does: a resumed child
    /// that kept the frozen spawn's forced `true` would be killed by a command that opted out.
    ///
    /// The `true` leg's child dies with the kill's exit code, its stdin released only after the drop
    /// (see [`drop_and_expect_it_killed`]). The `false` leg proves the child alive after the drop with a
    /// round trip, not a look at the process.
    #[skuld::test]
    async fn death_watch_dropping_an_uncontained_resumed_child_follows_the_commands_kill_on_drop() {
        for kill_on_drop in [true, false] {
            let (mut cmd, writer) = drop_leg_blocker(kill_on_drop);
            let child = cmd
                .spawn_suspended()
                .await
                .expect("spawn suspended")
                .resume()
                .await
                .expect("resume");
            assert_eq!(child.inner.kill_on_drop, kill_on_drop);

            if kill_on_drop {
                drop_and_expect_it_killed(child, writer, "uncontained");
            } else {
                drop_and_expect_it_runs(child, "uncontained").await;
            }
        }
    }

    /// As above for every containment: a `TreeWalk` root and a job each follow the command too.
    #[skuld::test]
    async fn death_watch_dropping_a_contained_resumed_child_follows_the_commands_kill_on_drop() {
        for mode in [crate::ContainMode::TreeWalk, crate::ContainMode::Strongest] {
            for kill_on_drop in [true, false] {
                let (mut cmd, writer) = drop_leg_blocker(kill_on_drop);
                cmd.contain_with(mode);
                let child = cmd
                    .spawn_suspended()
                    .await
                    .expect("spawn suspended")
                    .resume()
                    .await
                    .expect("resume");
                assert_eq!(child.inner.kill_on_drop, kill_on_drop, "{mode:?}");

                if kill_on_drop {
                    drop_and_expect_it_killed(child, writer, &format!("{mode:?}"));
                } else {
                    drop_and_expect_it_runs(child, &format!("{mode:?}")).await;
                }
            }
        }
    }

    // Refusals before anything exists =====

    /// A program that does not exist fails as the same command's `spawn` does, and the command is as
    /// it was: the borrowed `kill_on_drop` and suspended request are put back.
    #[skuld::test]
    async fn spawn_suspended_of_a_nonexistent_program_fails_as_spawn_does_and_leaves_the_command_as_it_was() {
        fn io_kind(err: &Error) -> Option<std::io::ErrorKind> {
            match err {
                Error::Io(e) => Some(e.kind()),
                Error::MayHaveStarted { source, .. } => io_kind(source),
                _ => None,
            }
        }
        for raw in BACKENDS {
            for kill_on_drop in [true, false] {
                let mut cmd = crate::test_child::tokio_command(Console::Hidden);
                cmd.args(["cosca-49-no-such-program.exe"]);
                if raw {
                    cmd.executable("cosca-49-no-such-program.exe");
                }
                cmd.kill_on_drop(kill_on_drop);
                let plain = cmd.spawn().await.expect_err("there is no such program");

                let err = cmd.spawn_suspended().await.expect_err("there is no such program");

                assert_eq!(
                    io_kind(&err),
                    Some(std::io::ErrorKind::NotFound),
                    "raw={raw}: got {err:?}"
                );
                assert_eq!(io_kind(&err), io_kind(&plain), "raw={raw}");
                assert_eq!(err.fate(), plain.fate(), "raw={raw}");
                assert_eq!(cmd.sync().get_kill_on_drop(), kill_on_drop, "raw={raw}");
                assert!(cmd.sync().flags_request().suspended.is_none(), "raw={raw}");
            }
        }
    }

    // Drop =====

    /// Hold `cmd`'s stdin (`more.com` exits 0 on EOF): the test releases it only after the drop, so
    /// the exit code tells the drop's kill (1) from a release (0).
    fn hold_stdin(cmd: &mut Command) -> crate::PipeWriter {
        let (stdin, writer) = crate::test_child::held_writer_stdin();
        cmd.stdin(stdin).expect("stdin");
        writer
    }

    /// The text of the one failure in the `cleanup` of the error of a resume whose teardown did not
    /// run: the cancellation, and that the child was dropped in the teardown's place. The cause
    /// (the release's or the disarm's failure) does not say it.
    #[track_caller]
    fn cancelled_teardown(err: &Error) -> String {
        let Error::MayHaveStarted { source, cleanup, .. } = err else {
            panic!("expected MayHaveStarted, got {err:?}");
        };
        let cleanup = cleanup.as_ref().expect("the cancelled teardown is in the cleanup");
        assert_eq!(cleanup.iter().len(), 1, "{cleanup:?}");
        let cause = crate::error::said(&**source);
        assert!(!cause.contains("dropped as its handle's drop does"), "{cause}");
        let said = crate::error::said(&**cleanup.first());
        assert!(said.contains("dropped as its handle's drop does"), "{said}");
        said
    }

    /// Release a frozen child's stdin and let its initial thread run, once the code under test has
    /// torn it down. A frozen child runs nothing, so the release alone cannot end it; with the thread
    /// resumed, a kill that sent nothing lets the blocker exit 0 and fail the exit-code assertion
    /// instead of leaving the wait for its death to hang. After a real kill the resume fails, and is
    /// ignored.
    fn release_and_expect_it_killed(thread: &InitialThread, writer: crate::PipeWriter, remote: &Remote, what: &str) {
        drop(writer);
        thread.resume_whatever_the_outcome();
        remote.wait_for_death();
        assert_eq!(remote.exit_code(), 1, "{what}: the teardown must kill the frozen child");
    }

    /// Drop `frozen`, then release it (see [`release_and_expect_it_killed`]). The drop is the async
    /// `Child`'s bounded one: it signals and returns, so the proof is the process object, opened
    /// while the frozen child pins the pid.
    fn drop_frozen_and_expect_it_killed(frozen: crate::tokio::SuspendedChild, writer: crate::PipeWriter, what: &str) {
        let remote = Remote::open(frozen.pid());
        let thread = InitialThread::of(frozen.pid());
        drop(frozen);
        release_and_expect_it_killed(&thread, writer, &remote, what);
    }

    /// A dropped frozen child is killed whatever `kill_on_drop` says. Nothing but the drop can end
    /// it (its stdin is released only after the drop).
    #[skuld::test]
    async fn death_watch_dropping_an_uncontained_frozen_child_kills_it_whatever_kill_on_drop_says() {
        for kill_on_drop in [false, true] {
            let mut cmd = blocker(false);
            cmd.kill_on_drop(kill_on_drop);
            let writer = hold_stdin(&mut cmd);
            let frozen = cmd.spawn_suspended().await.expect("spawn suspended");

            drop_frozen_and_expect_it_killed(frozen, writer, "uncontained");
        }
    }

    /// As above for a `TreeWalk` root and a job.
    #[skuld::test]
    async fn death_watch_dropping_a_contained_frozen_child_kills_it_whatever_kill_on_drop_says() {
        for mode in [crate::ContainMode::TreeWalk, crate::ContainMode::Strongest] {
            for kill_on_drop in [false, true] {
                let mut cmd = blocker(false);
                cmd.contain_with(mode).kill_on_drop(kill_on_drop);
                let writer = hold_stdin(&mut cmd);
                let frozen = cmd.spawn_suspended().await.expect("spawn suspended");

                drop_frozen_and_expect_it_killed(frozen, writer, &format!("{mode:?}"));
            }
        }
    }

    /// Piped stdout and stderr on a dropped frozen child neither hang the drop nor keep the child
    /// alive.
    #[skuld::test]
    async fn death_watch_dropping_a_frozen_child_with_piped_stdio_kills_it_without_hanging() {
        for raw in BACKENDS {
            let mut cmd = blocker(raw);
            cmd.stdout(crate::Stdio::pipe()).expect("stdout pipe");
            cmd.stderr(crate::Stdio::pipe()).expect("stderr pipe");
            let writer = hold_stdin(&mut cmd);
            let frozen = cmd.spawn_suspended().await.expect("spawn suspended");

            drop_frozen_and_expect_it_killed(frozen, writer, &format!("raw={raw}"));
        }
    }

    // Failure =====

    /// Occupy `rt`'s one blocking thread until the returned sender is used.
    fn hold_the_pool(
        rt: &::tokio::runtime::Runtime,
    ) -> (
        std::sync::mpsc::Sender<()>,
        ::tokio::task::JoinHandle<Result<(), std::sync::mpsc::RecvError>>,
    ) {
        let (release, held) = std::sync::mpsc::channel::<()>();
        (release, rt.spawn_blocking(move || held.recv()))
    }

    /// A resume that needs no teardown needs no runtime: a healthy frozen child is resumed on a
    /// plain thread, polled by hand.
    ///
    /// Mutant: `resume` asks for a runtime before the release.
    #[skuld::test]
    fn a_healthy_resume_outside_a_runtime_resumes_the_child() {
        let rt = crate::tokio::test_runtime::single_thread_pool_runtime();
        let mut cmd = blocker(false);
        cmd.contain().kill_on_drop(false);
        let frozen = rt.block_on(cmd.spawn_suspended()).expect("spawn suspended");

        let child = std::thread::spawn(move || super::answered_at_once(frozen.resume()))
            .join()
            .expect("resume outside a runtime must not panic")
            .expect("a healthy resume needs no runtime");

        rt.block_on(end(child));
    }

    /// With no runtime, a resume that needs a teardown cannot hop: the cancelled hop's task, which
    /// held the frozen child, is dropped on the calling thread, and the child is dropped as its
    /// handle's drop does. The release error stays the cause, and the error says there was no
    /// runtime.
    ///
    /// Mutant: `resume` answers the missing runtime in place of the release error.
    #[skuld::test]
    async fn a_failed_resume_outside_a_runtime_drops_the_child_on_the_calling_thread() {
        let mut cmd = blocker(false);
        let writer = hold_stdin(&mut cmd);
        let frozen = cmd.spawn_suspended().await.expect("spawn suspended");
        let remote = Remote::open(frozen.pid());
        let thread = InitialThread::of(frozen.pid());

        let (err, dropped_there) = std::thread::spawn(move || {
            let forced = force_next(Step::Resume, ERROR_ACCESS_DENIED);
            let dropped_there = teardown_on_this_thread();
            let err = super::answered_at_once(frozen.resume()).expect_err("the resume failed");
            drop(forced);
            (err, dropped_there.get())
        })
        .join()
        .expect("resume outside a runtime must not panic");

        assert_eq!(err.fate(), Some(ChildFate::Unknown), "{err:?}");
        assert_eq!(
            crate::error::first_os_code(&err),
            Some(ERROR_ACCESS_DENIED as i32),
            "{err:?}"
        );
        let said = cancelled_teardown(&err);
        assert!(said.contains("Tokio runtime"), "{said}");
        assert!(dropped_there, "the child was not dropped on the calling thread");
        release_and_expect_it_killed(&thread, writer, &remote, "a resume outside a runtime");
    }

    /// The commit of `kill_on_drop` after a good release is the disarm, which asks the job one
    /// question: it runs on the calling thread, so a pool that is busy does not hold the resume up.
    ///
    /// Mutant: `resume` commits `kill_on_drop` through the pool.
    #[skuld::test]
    fn resume_commits_kill_on_drop_without_the_pool() {
        let rt = crate::tokio::test_runtime::single_thread_pool_runtime();
        let mut cmd = blocker(false);
        cmd.contain().kill_on_drop(false);
        let frozen = rt.block_on(cmd.spawn_suspended()).expect("spawn suspended");
        let (release, hold) = hold_the_pool(&rt);

        let child = rt
            .block_on(async { super::answered_at_once(frozen.resume()) })
            .expect("resume");

        release.send(()).expect("release the held thread");
        rt.block_on(end(child));
        drop(hold);
    }

    /// A failed release whose teardown the runtime's shutdown cancels keeps the release as its cause,
    /// with the cancellation noted beside it and fate `Unknown`; the dropped child is killed.
    ///
    /// The runtime is dropped, and its handle entered: a hop onto its pool is cancelled at once, as
    /// one made during its shutdown is.
    ///
    /// Mutants: `resume` answers the cancellation in place of the release error; it says the
    /// teardown "did not run"; the fate is `Running` with no identity.
    #[skuld::test]
    fn a_failed_resume_whose_teardown_is_cancelled_keeps_the_release_error() {
        let rt = crate::tokio::test_runtime::single_thread_pool_runtime();
        let mut cmd = blocker(false);
        let writer = hold_stdin(&mut cmd);
        let frozen = rt.block_on(cmd.spawn_suspended()).expect("spawn suspended");
        let remote = Remote::open(frozen.pid());
        let thread = InitialThread::of(frozen.pid());
        let handle = rt.handle().clone();
        drop(rt);
        let _entered = handle.enter();
        let forced = force_next(Step::Resume, ERROR_ACCESS_DENIED);
        let dropped_here = teardown_on_this_thread();

        let err = super::answered_at_once(frozen.resume()).expect_err("the resume failed");
        drop(forced);

        assert_eq!(err.fate(), Some(ChildFate::Unknown), "{err:?}");
        assert_eq!(
            crate::error::first_os_code(&err),
            Some(ERROR_ACCESS_DENIED as i32),
            "{err:?}"
        );
        let said = cancelled_teardown(&err);
        assert!(said.contains("cancelled"), "{said}");
        assert!(
            dropped_here.get(),
            "the cancelled task's child was not dropped on this thread"
        );
        release_and_expect_it_killed(&thread, writer, &remote, "a cancelled teardown's child");
    }

    /// A disarm the job refused, whose teardown the runtime's shutdown cancels, fails as a refused
    /// disarm does when its teardown ran: the cause is the refusal itself, the cancellation is noted
    /// beside it, and the child is dropped by the cancelled task as its handle's drop does. This
    /// child asked for `kill_on_drop(false)`, but its disarm was refused, so the job still holds it
    /// armed: it is armed before the hop, so that the drop kills it as the teardown would have.
    ///
    /// Mutants: the cancelled arm wraps the refusal in a `Containment` cause of its own; the child
    /// is moved into the hop with `kill_on_drop` still false, so the drop leaves it running.
    #[skuld::test]
    fn a_refused_disarm_whose_teardown_is_cancelled_has_the_refusal_for_its_cause() {
        let rt = crate::tokio::test_runtime::single_thread_pool_runtime();
        let (frozen, writer) = frozen_with_a_refusing_job(&rt);
        let remote = Remote::open(frozen.pid());
        let handle = rt.handle().clone();
        drop(rt);
        let _entered = handle.enter();

        let err = super::answered_at_once(frozen.resume()).expect_err("the disarm was refused");

        let said = cancelled_teardown(&err);
        let (cause, fate, handed_back) = crate::test_child::expect_may_have_started_parts(err, ());
        assert!(matches!(cause, Error::Io(_)), "{cause:?}");
        assert_eq!(
            crate::error::first_os_code(&cause),
            Some(ERROR_ACCESS_DENIED as i32),
            "{cause:?}"
        );
        assert!(said.contains("cancelled"), "{said}");
        assert_eq!(fate, ChildFate::Unknown);
        assert!(handed_back.is_none());
        // The drop killed the child (a kill exits with 1), though it would end with its stdin (0).
        drop(writer);
        remote.wait_for_death();
        assert_eq!(remote.exit_code(), 1, "the cancelled task's drop must kill the child");
    }

    /// With no runtime a refused disarm cannot hop, so its teardown runs on the calling thread, as the
    /// drop's does: the error is the refusal alone, with the fate the teardown found, and the child
    /// is dead.
    ///
    /// Mutant: `resume` drops the child on the calling thread with `kill_on_drop` false, so it is
    /// left running, and the fate says nothing.
    #[skuld::test]
    fn a_refused_disarm_outside_a_runtime_is_torn_down_on_the_calling_thread() {
        let rt = crate::tokio::test_runtime::single_thread_pool_runtime();
        let (frozen, writer) = frozen_with_a_refusing_job(&rt);
        let remote = Remote::open(frozen.pid());

        let err = std::thread::spawn(move || super::answered_at_once(frozen.resume()))
            .join()
            .expect("resume outside a runtime must not panic")
            .expect_err("the disarm was refused");

        let said = crate::error::said(&err);
        let (cause, fate, handed_back) = crate::test_child::expect_may_have_started_parts(err, ());
        assert!(matches!(cause, Error::Io(_)), "{cause:?}");
        assert_eq!(
            crate::error::first_os_code(&cause),
            Some(ERROR_ACCESS_DENIED as i32),
            "{cause:?}"
        );
        assert!(!said.contains("Tokio runtime"), "{said}");
        assert!(matches!(fate, ChildFate::Killed | ChildFate::Reaped), "{fate:?}");
        assert!(handed_back.is_none());
        drop(writer);
        remote.wait_for_death();
        assert_eq!(remote.exit_code(), 1, "the teardown must kill the child");
    }

    /// A resumable frozen `kill_on_drop(false)` child whose job refuses the disarm, and the write end
    /// of its stdin.
    fn frozen_with_a_refusing_job(rt: &::tokio::runtime::Runtime) -> (crate::tokio::SuspendedChild, crate::PipeWriter) {
        let mut cmd = blocker(false);
        let writer = hold_stdin(&mut cmd);
        let mut frozen = rt.block_on(cmd.spawn_suspended()).expect("spawn suspended");
        // The job holds its root, as every job a spawn makes does.
        let handle = frozen.child.inner.process_handle();
        let job = crate::containment::windows::JobHandle::create_without_set_access_for_test(&[handle]);
        frozen.child.inner.tree = crate::containment::Tree::contained(crate::containment::Mechanism::Job(job));
        frozen.wanted_kill_on_drop = false;
        (frozen, writer)
    }

    /// Drops the `resume` of `frozen`, whose teardown on the pool finds its job's kill refused, unread at
    /// `when`: exactly one warn is logged, on any thread. It names the child, its fate and the refusal, and
    /// not `cause`, what the resume itself failed with.
    fn expect_one_warn_of_a_dropped_resume(
        frozen: crate::tokio::SuspendedChild,
        when: crate::tokio::test_runtime::Unread,
        cause: &str,
    ) {
        let pid = frozen.pid();
        let mark = crate::log_capture::mark();
        crate::tokio::test_runtime::drop_unread(when, || {
            // Queued ahead of the teardown, on the pool's one thread. The fault is that thread's, so its
            // guard is not dropped: the teardown spends it.
            drop(::tokio::task::spawn_blocking(|| {
                std::mem::forget(force_next(Step::JobKill, ERROR_INVALID_HANDLE));
            }));
            frozen.resume()
        });

        let warned = crate::log_capture::warns_on_any_thread_since(mark);
        assert_eq!(warned.len(), 1, "{when:?}: {warned:?}");
        for part in [
            "after its future was dropped",
            &format!("the job's close ends child {pid}"),
            "TerminateJobObject",
            &format!("(child {pid}: its child was killed, its exit not collected)"),
        ] {
            assert!(warned[0].contains(part), "{when:?}: no {part:?} in {:?}", warned[0]);
        }
        assert!(!warned[0].contains(cause), "{when:?}: {cause:?} in {:?}", warned[0]);
    }

    /// A resume that fails and whose future is dropped before it reads its teardown's answer: that a child
    /// may be left, and why, is said once.
    ///
    /// Mutants: the teardown's answer is dropped without a word; the teardown warns of its own too; the
    /// warn has no fate.
    #[skuld::test]
    fn the_teardown_of_a_failed_resume_whose_future_was_dropped_is_warned_of_once() {
        use crate::tokio::test_runtime::Unread;
        crate::log_capture::install();
        let rt = crate::tokio::test_runtime::single_thread_pool_runtime();
        for when in [Unread::BeforeTheTask, Unread::AfterTheTask] {
            let mut cmd = blocker(false);
            let _writer = hold_stdin(&mut cmd);
            cmd.contain();
            let frozen = rt.block_on(cmd.spawn_suspended()).expect("spawn suspended");
            let _resume = force_next(Step::Resume, ERROR_ACCESS_DENIED);

            expect_one_warn_of_a_dropped_resume(frozen, when, "could not resume the frozen child");
        }
    }

    /// The same for a resume whose job refused the disarm.
    ///
    /// Mutants: as for the failed resume.
    #[skuld::test]
    fn the_teardown_of_a_refused_disarm_whose_future_was_dropped_is_warned_of_once() {
        use crate::tokio::test_runtime::Unread;
        crate::log_capture::install();
        let rt = crate::tokio::test_runtime::single_thread_pool_runtime();
        for when in [Unread::BeforeTheTask, Unread::AfterTheTask] {
            let (frozen, _writer) = frozen_with_a_refusing_job(&rt);

            expect_one_warn_of_a_dropped_resume(frozen, when, "SetInformationJobObject");
        }
    }

    #[skuld::test]
    async fn a_failed_thread_resume_kills_the_child_and_reports_its_fate() {
        crate::tokio::test_runtime::assert_current_thread();
        let mut cmd = blocker(false);
        let writer = hold_stdin(&mut cmd);
        let frozen = cmd.spawn_suspended().await.expect("spawn suspended");
        let remote = Remote::open(frozen.pid());
        let thread = InitialThread::of(frozen.pid());
        let forced = force_next(Step::Resume, ERROR_ACCESS_DENIED);
        let torn_down_here = teardown_on_this_thread();

        let err = frozen.resume().await.expect_err("the resume was forced to fail");
        drop(forced);

        assert!(
            !torn_down_here.get(),
            "the failed resume's teardown ran on the runtime thread"
        );
        let fate = err
            .fate()
            .unwrap_or_else(|| panic!("expected MayHaveStarted, got {err:?}"));
        assert!(matches!(fate, ChildFate::Killed | ChildFate::Reaped), "{fate:?}");
        assert_eq!(
            crate::error::first_os_code(&err),
            Some(ERROR_ACCESS_DENIED as i32),
            "{err:?}"
        );
        release_and_expect_it_killed(&thread, writer, &remote, "a failed resume");
    }

    /// Async twin of the sync `a_failed_resume_of_a_child_without_a_front_sets_no_wrapper_flag`.
    ///
    /// Mutants: `resume` sets the flag from `report.is_some()` or from `TrackedKind::runs_as_another_user`.
    #[skuld::test]
    async fn a_failed_resume_of_a_child_without_a_front_sets_no_wrapper_flag() {
        use crate::elevation::elevation_tests::{report, VIAS_WITHOUT_A_FRONT};
        crate::tokio::test_runtime::assert_current_thread();
        for via in VIAS_WITHOUT_A_FRONT {
            let mut cmd = blocker(false);
            let writer = hold_stdin(&mut cmd);
            cmd.set_elevation_report(Some(report(via.clone())));
            let frozen = cmd.spawn_suspended().await.expect("spawn suspended");
            let remote = Remote::open(frozen.pid());
            let thread = InitialThread::of(frozen.pid());
            let forced = force_next(Step::Resume, ERROR_ACCESS_DENIED);

            let err = frozen.resume().await.expect_err("the resume was forced to fail");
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
            release_and_expect_it_killed(&thread, writer, &remote, "a failed resume");
        }
    }

    /// `resume` of a `kill_on_drop(false)` child whose job refuses the disarm fails with the
    /// refusal as its cause, and the child is dead: killed, not released (its stdin is held).
    ///
    /// Mutant: `resume` ignores the commit's failure and returns the child.
    #[skuld::test]
    async fn resume_whose_disarm_is_refused_fails_and_kills_the_child() {
        crate::tokio::test_runtime::assert_current_thread();
        let mut cmd = blocker(false);
        let writer = hold_stdin(&mut cmd);
        let mut frozen = cmd.spawn_suspended().await.expect("spawn suspended");
        // The job holds its root, as every job a spawn makes does.
        let handle = frozen.child.inner.process_handle();
        let job = crate::containment::windows::JobHandle::create_without_set_access_for_test(&[handle]);
        frozen.child.inner.tree = crate::containment::Tree::contained(crate::containment::Mechanism::Job(job));
        frozen.wanted_kill_on_drop = false;
        let remote = Remote::open(frozen.pid());
        let torn_down_here = teardown_on_this_thread();

        let err = frozen.resume().await.expect_err("the disarm was refused");

        assert!(
            !torn_down_here.get(),
            "the refused disarm's teardown ran on the runtime thread"
        );
        let (cause, fate, handed_back) = crate::test_child::expect_may_have_started_parts(err, ());
        let Error::Io(io) = &cause else {
            panic!("expected Io, got {cause:?}");
        };
        assert_eq!(io.raw_os_error(), Some(ERROR_ACCESS_DENIED as i32), "{io:?}");
        assert_eq!(fate, ChildFate::Reaped);
        assert!(
            handed_back.is_none(),
            "the teardown ended the child, so none is handed back"
        );
        remote.wait_for_death();
        assert_eq!(remote.exit_code(), 1, "the teardown must kill the child");
        drop(writer);
    }

    /// Async twin of the sync `a_refused_disarm_of_a_child_without_a_front_sets_no_wrapper_flag`, through
    /// `resume`: a refused disarm of a child reported as a launch that leaves no front does not say it
    /// is a front's.
    ///
    /// Mutants: `resume` sets the flag from `report.is_some()` or from `TrackedKind::runs_as_another_user`.
    #[skuld::test]
    async fn a_refused_disarm_of_a_resumed_child_without_a_front_sets_no_wrapper_flag() {
        use crate::elevation::elevation_tests::{report, VIAS_WITHOUT_A_FRONT};
        crate::tokio::test_runtime::assert_current_thread();
        for via in VIAS_WITHOUT_A_FRONT {
            let mut cmd = blocker(false);
            let writer = hold_stdin(&mut cmd);
            cmd.set_elevation_report(Some(report(via.clone())));
            let mut frozen = cmd.spawn_suspended().await.expect("spawn suspended");
            // The job holds its root, as every job a spawn makes does.
            let handle = frozen.child.inner.process_handle();
            let job = crate::containment::windows::JobHandle::create_without_set_access_for_test(&[handle]);
            frozen.child.inner.tree = crate::containment::Tree::contained(crate::containment::Mechanism::Job(job));
            frozen.wanted_kill_on_drop = false;
            let remote = Remote::open(frozen.pid());

            let err = frozen.resume().await.expect_err("the disarm was refused");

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
            assert_eq!(err.fate(), Some(ChildFate::Reaped), "{via:?}");
            remote.wait_for_death();
            assert_eq!(remote.exit_code(), 1, "{via:?}: the teardown must kill the child");
            drop(writer);
        }
    }

    /// Something else killed the frozen process. The process is observed dead (its handle is
    /// signalled) before `resume`, so the answer is not a race with the kill: an error with a fate,
    /// and no hang.
    #[skuld::test]
    async fn resume_after_an_external_kill_is_may_have_started_with_a_fate() {
        let frozen = blocker(false).spawn_suspended().await.expect("spawn suspended");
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

        let err = frozen.resume().await.expect_err("a dead child cannot be resumed");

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
    async fn resume_when_the_initial_thread_was_suspended_twice_kills_the_child_instead_of_returning_ok() {
        let mut cmd = blocker(false);
        let writer = hold_stdin(&mut cmd);
        let frozen = cmd.spawn_suspended().await.expect("spawn suspended");
        let remote = Remote::open(frozen.pid());
        let thread = InitialThread::of(frozen.pid());
        thread.suspend_once();

        let err = frozen
            .resume()
            .await
            .expect_err("the child is still frozen after one resume");

        assert!(err.fate().is_some(), "got {err:?}");
        release_and_expect_it_killed(&thread, writer, &remote, "a half-resumed child");
    }

    // The command =====

    /// The spawn borrows `kill_on_drop` and the suspended request for its duration only.
    #[skuld::test]
    async fn spawn_suspended_leaves_kill_on_drop_and_flags_as_they_were() {
        for kill_on_drop in [true, false] {
            let mut cmd = blocker(false);
            cmd.kill_on_drop(kill_on_drop);

            drop(cmd.spawn_suspended().await.expect("spawn suspended"));

            assert_eq!(cmd.sync().get_kill_on_drop(), kill_on_drop);
            assert!(cmd.sync().flags_request().suspended.is_none());
        }
    }

    /// A command used for `spawn_suspended` and then for `spawn` yields a running child.
    ///
    /// Mutant: the second spawn is left frozen; the suspend-count assertion fails, before the wait.
    #[skuld::test]
    async fn death_watch_the_command_spawns_an_ordinary_child_after_a_frozen_one() {
        let mut cmd = blocker(false);
        drop(cmd.spawn_suspended().await.expect("spawn suspended"));

        // A spawn takes the stdio configuration out of the command, so the second one is given its own.
        cmd.stdin(crate::Stdio::pipe()).expect("stdin pipe");
        let mut child = cmd.spawn().await.expect("an ordinary spawn");
        assert_eq!(
            InitialThread::of(child.pid()).suspend_count(),
            0,
            "the spawn after a frozen one must run"
        );
        drop(child.stdin().expect("piped stdin"));

        let status = child.wait().await.expect("await the exit");

        assert!(
            status.success(),
            "the spawn after a frozen one must run to its end: {status:?}"
        );
    }

    #[skuld::test]
    async fn two_frozen_children_can_be_held_at_once_and_resumed_in_either_order() {
        for in_spawn_order in [true, false] {
            let a = blocker(false).spawn_suspended().await.expect("first");
            let b = blocker(false).spawn_suspended().await.expect("second");
            let (x, y) = if in_spawn_order { (a, b) } else { (b, a) };
            let (cx, cy) = (x.resume().await.expect("resume x"), y.resume().await.expect("resume y"));
            end(cx).await;
            end(cy).await;
        }
    }

    /// No lock is held across the window: an ordinary spawn completes while another child is frozen.
    #[skuld::test]
    async fn spawning_while_another_child_is_frozen_does_not_block() {
        let frozen = blocker(false).spawn_suspended().await.expect("spawn suspended");
        let other = blocker(false)
            .spawn()
            .await
            .expect("an ordinary spawn while one is frozen");
        end(other).await;
        drop(frozen);
    }

    #[skuld::test]
    async fn a_suspended_child_resumes_in_a_spawned_task() {
        let frozen = blocker(false).spawn_suspended().await.expect("spawn suspended");
        let child = ::tokio::spawn(async move { frozen.resume().await.expect("resume in a task") })
            .await
            .expect("the resuming task");
        end(child).await;
    }
}

#[cfg(target_os = "macos")]
mod on_macos {
    //! Async twins of the sync resume, identity and drop tests. The program of most is
    //! `/usr/bin/touch <marker>`: the marker exists once it has run, and never before.

    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use super::super::spawn_suspended_with_kernel;
    use super::Console;
    use crate::child::spawn::fault::{self, SpawnPoint};
    use crate::child::spawn::identity_macos_tests::is_reaped;
    use crate::child::suspended::platform::{CONTINUED, PROC_FLAG_EXEC};
    use crate::child::suspended::suspended_macos_tests::{read, NOT_EXECED};
    use crate::error::ChildFate;
    use crate::identity::exit_begun_tests::await_exit_without_reaping;
    use crate::identity::{FakeKernel, HostKernel};
    use crate::tokio::Command;
    use crate::{ContainMode, SuspendMode};

    /// A frozen spawn of `/usr/bin/touch marker`.
    fn touch(marker: &Path) -> Command {
        let mut cmd = crate::test_child::tokio_command(Console::Hidden);
        cmd.args([Path::new("/usr/bin/touch"), marker]);
        cmd
    }

    /// A temporary directory, and the path of the marker [`touch`] makes in it.
    fn marker() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("tempdir");
        let marker = dir.path().join("ran");
        (dir, marker)
    }

    #[skuld::test]
    async fn start_suspended_program_runs_only_after_resume() {
        let (_dir, marker) = marker();
        let frozen = touch(&marker)
            .spawn_suspended_with(SuspendMode::StartSuspended)
            .await
            .expect("spawn start-suspended");

        assert!(!marker.exists(), "the program has not run before resume");

        let status = frozen.resume().await.expect("resume").wait().await.expect("wait");
        assert!(status.success(), "{status:?}");
        assert!(marker.exists(), "the program ran after resume");
    }

    #[skuld::test]
    async fn start_suspended_reports_id_and_containment_before_resume() {
        let (_dir, marker) = marker();
        let mut cmd = touch(&marker);
        cmd.contain();
        let frozen = cmd
            .spawn_suspended_with(SuspendMode::StartSuspended)
            .await
            .expect("spawn start-suspended");

        let id = frozen.id().expect("the frozen child's identity");
        assert_eq!(frozen.containment(), crate::test_child::contain_without_cgroup_gives());
        assert!(!marker.exists(), "the program has not run before resume");

        let mut child = frozen.resume().await.expect("resume");
        assert_eq!(child.id(), Some(id), "the resumed child is the frozen one");
        assert!(child.wait().await.expect("wait").success());
    }

    // The wait for the stop, over stated reads =====

    /// A runtime whose blocking threads each arm `hook` at the spawn's `BeforeAttach` as they start:
    /// the async spawn runs on the pool, where a hook armed on the test's thread never fires.
    fn runtime_arming_before_attach(hook: impl Fn() + Send + Sync + 'static) -> ::tokio::runtime::Runtime {
        let hook = Arc::new(hook);
        ::tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .on_thread_start(move || {
                let hook = Arc::clone(&hook);
                // The thread keeps the hook armed for its life; the guard would clear it here.
                std::mem::forget(fault::set_at(SpawnPoint::BeforeAttach, move || hook()));
            })
            .build()
            .expect("build the runtime")
    }

    /// A frozen spawn of a program that would exit at once if it ran.
    fn exits_at_once() -> Command {
        let mut cmd = crate::test_child::tokio_command(Console::Hidden);
        cmd.args(["/usr/bin/true"]);
        cmd
    }

    /// Async twin of the sync `spawn_returns_only_after_the_child_is_seen_stopped`: the async
    /// spawn reads the child's state until a read shows it stopped, and only then returns.
    ///
    /// Mutant: the async spawn makes the child without the wait (the uncommitted spawn alone),
    /// leaving both rows.
    #[skuld::test]
    fn spawn_returns_only_after_the_child_is_seen_stopped() {
        let kernel = Arc::new(FakeKernel::over(&HostKernel));
        let stated = Arc::new(AtomicBool::new(false));
        let rt = runtime_arming_before_attach({
            let (kernel, stated) = (Arc::clone(&kernel), Arc::clone(&stated));
            move || {
                let pid = fault::spawn_pid();
                kernel.state_short_bsd(pid, read(libc::SRUN, NOT_EXECED));
                kernel.state_short_bsd(pid, read(libc::SRUN, NOT_EXECED));
                stated.store(true, Ordering::SeqCst);
            }
        });

        let frozen = rt
            .block_on(spawn_suspended_with_kernel(
                &mut exits_at_once(),
                SuspendMode::StartSuspended,
                Arc::clone(&kernel),
            ))
            .expect("spawn start-suspended");

        assert!(stated.load(Ordering::SeqCst), "the spawn's thread stated the rows");
        assert!(
            kernel.all_rows_taken(),
            "the spawn read the child's state until it saw the stop, before it returned"
        );
        drop(frozen);
    }

    /// Async twin of the sync `spawn_of_a_child_continued_before_resume_fails_as_may_have_started`:
    /// a child seen running after its exec, twice, fails the async spawn as one that may have
    /// started, and the spawn tears it down: killed and reaped.
    ///
    /// Mutant: the async spawn makes the child without the wait, and returns it.
    #[skuld::test]
    fn spawn_of_a_child_continued_before_resume_fails_as_may_have_started() {
        let kernel = Arc::new(FakeKernel::over(&HostKernel));
        let pid = Arc::new(Mutex::new(None));
        let rt = runtime_arming_before_attach({
            let (kernel, pid) = (Arc::clone(&kernel), Arc::clone(&pid));
            move || {
                let spawned = fault::spawn_pid();
                *pid.lock().expect("no panic holds the pid") = Some(spawned);
                kernel.state_short_bsd(spawned, read(libc::SRUN, PROC_FLAG_EXEC));
                kernel.state_short_bsd(spawned, read(libc::SRUN, PROC_FLAG_EXEC));
            }
        });

        let error = rt
            .block_on(spawn_suspended_with_kernel(
                &mut exits_at_once(),
                SuspendMode::StartSuspended,
                Arc::clone(&kernel),
            ))
            .expect_err("a child continued before resume fails the spawn");

        assert!(kernel.all_rows_taken(), "the spawn read the child's state");
        let (cause, fate) = crate::child::spawn::failure::expect_may_have_started_with(error);
        let crate::error::Error::Io(cause) = cause else {
            panic!("expected the wait's own error, got {cause:?}");
        };
        assert_eq!(cause.to_string(), CONTINUED, "the error says the program was continued");
        assert_eq!(fate, ChildFate::Reaped, "the teardown killed and reaped the child");
        let pid = pid
            .lock()
            .expect("no panic holds the pid")
            .expect("the hook saw the child");
        assert!(is_reaped(pid), "the child {pid} was reaped");
    }

    // Resume =====

    /// Async twin of the sync `resume_of_a_frozen_child_that_had_exited_fails_as_may_have_started`.
    ///
    /// Mutant: `release` answers `Ok` for a `SIGCONT` that reached no process.
    #[skuld::test]
    async fn resume_of_a_frozen_child_that_had_exited_fails_as_may_have_started() {
        let frozen = exits_at_once()
            .spawn_suspended_with(SuspendMode::StartSuspended)
            .await
            .expect("spawn start-suspended");
        let pid = frozen.pid();
        // SAFETY: `pid` is this test's own unreaped child.
        let killed = unsafe { libc::kill(libc::pid_t::try_from(pid).expect("a pid fits"), libc::SIGKILL) };
        assert_eq!(killed, 0, "kill: {}", std::io::Error::last_os_error());
        await_exit_without_reaping(pid);

        let error = frozen.resume().await.expect_err("the SIGCONT reached no process");

        let (cause, fate) = crate::child::spawn::failure::expect_may_have_started_with(error);
        assert_eq!(crate::error::first_os_code(&cause), Some(libc::ESRCH), "{cause:?}");
        assert_eq!(fate, ChildFate::Reaped, "the teardown reaped the child");
        assert!(is_reaped(pid), "the child {pid} was reaped");
    }

    // Drop =====

    /// A frozen child dropped before `resume` is killed and reaped, under every containment, and its
    /// program never runs.
    #[skuld::test]
    async fn unresumed_drop_kills_and_reaps() {
        for mode in [
            Some(ContainMode::Strongest),
            Some(ContainMode::Session),
            Some(ContainMode::TreeWalk),
            None,
        ] {
            let (_dir, marker) = marker();
            let mut cmd = touch(&marker);
            if let Some(mode) = mode {
                cmd.contain_with(mode);
            }
            let frozen = cmd
                .spawn_suspended_with(SuspendMode::StartSuspended)
                .await
                .expect("spawn start-suspended");
            let id = frozen.id().expect("the frozen child's identity");

            drop(frozen);

            assert_eq!(
                id.exists(),
                crate::identity::Existence::Gone,
                "{mode:?}: the drop killed and reaped the child"
            );
            assert!(!marker.exists(), "{mode:?}: the program never ran");
        }
    }

    /// Async twin of the sync `resumed_drop_with_kill_on_drop_off_leaves_the_child_running`, under
    /// `Strongest`.
    ///
    /// Mutant: the async `resume` leaves the frozen spawn's forced `kill_on_drop` on.
    #[skuld::test]
    async fn resumed_drop_with_kill_on_drop_off_leaves_the_child_running() {
        use ::tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};

        let mut cmd = crate::test_child::tokio_command(Console::Hidden);
        cmd.args(["/bin/cat"])
            .kill_on_drop(false)
            .contain_with(ContainMode::Strongest);
        cmd.stdin(crate::Stdio::pipe()).expect("stdin pipe");
        cmd.stdout(crate::Stdio::pipe()).expect("stdout pipe");
        let mut child = cmd
            .spawn_suspended_with(SuspendMode::StartSuspended)
            .await
            .expect("spawn start-suspended")
            .resume()
            .await
            .expect("resume");
        let pid = child.pid();
        let mut stdin = child.stdin().expect("piped stdin");
        let mut stdout = ::tokio::io::BufReader::new(child.stdout().expect("piped stdout"));

        drop(child);

        stdin.write_all(b"alive\n").await.expect("write to the child");
        let mut line = String::new();
        stdout.read_line(&mut line).await.expect("read from the child");
        assert_eq!(line, "alive\n", "the child runs after the drop");

        // SAFETY: `pid` is this test's own unreaped child.
        let killed = unsafe { libc::kill(libc::pid_t::try_from(pid).expect("a pid fits"), libc::SIGKILL) };
        assert_eq!(killed, 0, "kill: {}", std::io::Error::last_os_error());
        let mut status = 0;
        // SAFETY: as above; this blocks until the killed child exits.
        let reaped = unsafe { libc::waitpid(libc::pid_t::try_from(pid).expect("a pid fits"), &mut status, 0) };
        assert_eq!(
            u32::try_from(reaped).ok(),
            Some(pid),
            "waitpid: {}",
            std::io::Error::last_os_error()
        );
    }
}

#[cfg(target_os = "linux")]
mod on_linux {
    //! The async resume of a held child, which waits for the child's `execve` after the release. The
    //! program is `/usr/bin/touch <marker>`: the marker exists once it has run, and never before. Each
    //! child is stopped while held, so that its `execve` waits until the test continues it.

    use std::cell::Cell;
    use std::future::Future as _;
    use std::os::fd::{AsFd as _, OwnedFd};
    use std::path::{Path, PathBuf};
    use std::rc::Rc;
    use std::task::{Context, Poll, Waker};

    use rustix::event::{PollFd, PollFlags};
    use rustix::process::{pidfd_open, Pid, PidfdFlags};

    use super::{answered_at_once, Console, SuspendedChild};
    use crate::child::spawn::hold::hold_tests::until;
    use crate::tokio::Command;
    use crate::wait::block_probe::on_each_block;

    fn touch(marker: &Path) -> Command {
        let mut cmd = crate::test_child::tokio_command(Console::Hidden);
        cmd.args([Path::new("/usr/bin/touch"), marker]);
        cmd
    }

    fn marker() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("tempdir");
        let marker = dir.path().join("ran");
        (dir, marker)
    }

    fn runtime() -> ::tokio::runtime::Runtime {
        ::tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build the runtime")
    }

    fn signal(pidfd: &OwnedFd, signal: libc::c_int) {
        crate::identity::pidfd_send_signal(pidfd.as_fd(), signal, 0)
            .unwrap_or_else(|e| panic!("pidfd_send_signal({signal}): {e}"));
    }

    /// Whether the process `pid` is stopped, as its `/proc/<pid>/stat` state says.
    fn stopped(pid: u32) -> bool {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).expect("read the child's stat");
        let (_, after_name) = stat.rsplit_once(')').expect("a stat line");
        after_name.trim_start().starts_with('T')
    }

    fn pidfd_of(held: &SuspendedChild) -> OwnedFd {
        pidfd_open(
            Pid::from_raw(held.pid() as i32).expect("a positive pid"),
            PidfdFlags::empty(),
        )
        .expect("pidfd_open of the held child")
    }

    /// A held spawn of `touch marker` made on `rt`, stopped (`SIGSTOP`) and seen stopped, and a pidfd of
    /// it.
    fn held_and_stopped(rt: &::tokio::runtime::Runtime, cmd: &mut Command) -> (SuspendedChild, OwnedFd) {
        let held = rt.block_on(cmd.spawn_suspended()).expect("the held spawn");
        let pidfd = pidfd_of(&held);
        signal(&pidfd, libc::SIGSTOP);
        let pid = held.pid();
        until(|| stopped(pid).then_some(()));
        (held, pidfd)
    }

    /// Arms a hook on this thread that, at each block, notes it in the returned cell and continues the
    /// child of `pidfd`.
    fn continue_at_each_block(pidfd: &OwnedFd) -> (crate::wait::block_probe::Armed, Rc<Cell<bool>>) {
        let blocked = Rc::new(Cell::new(false));
        let pidfd = pidfd.try_clone().expect("dup the pidfd");
        let armed = on_each_block({
            let blocked = Rc::clone(&blocked);
            move |_| {
                blocked.set(true);
                signal(&pidfd, libc::SIGCONT);
            }
        });
        (armed, blocked)
    }

    /// Inside a runtime, the wait for the held child's `execve` blocks no thread: a poll of `resume`
    /// whose child cannot exec yet (it is stopped) is pending, and nothing blocked. Once the child is
    /// continued, the same future gives the child, whose program ran.
    ///
    /// Mutant: the wait runs the sync drive inside a runtime (the poll blocks; the hook continues the
    /// child, and the poll is ready).
    #[skuld::test]
    fn a_held_resume_inside_a_runtime_blocks_no_thread() {
        let rt = runtime();
        let (_dir, marker) = marker();
        let (held, pidfd) = held_and_stopped(&rt, &mut touch(&marker));
        let (_armed, blocked) = continue_at_each_block(&pidfd);

        let mut resume = std::pin::pin!(held.resume());
        {
            let _entered = rt.enter();
            let polled = resume.as_mut().poll(&mut Context::from_waker(Waker::noop()));
            assert!(polled.is_pending(), "the resume answered before the child's execve");
        }
        assert!(!blocked.get(), "the resume blocked the runtime's thread");

        signal(&pidfd, libc::SIGCONT);
        let mut child = rt.block_on(resume).expect("resume");
        assert!(rt.block_on(child.wait()).expect("wait").success());
        assert!(marker.exists(), "the program ran after resume");
    }

    /// `resume` on a runtime built without the IO driver panics as tokio does, before the release: the program
    /// never runs. The child is not killed on drop, so its end tells what it was sent: a released child runs its
    /// program, and one whose gate closed exits without it.
    ///
    /// Mutant: `resume` asks for the driver after the release, or not at all (the marker exists).
    #[skuld::test]
    fn a_resume_without_io_is_refused_before_the_release() {
        use crate::tokio::test_runtime::LACKING;

        for lacking in LACKING.iter().filter(|lacking| lacking.runtime && !lacking.io) {
            let (_dir, marker) = marker();
            let mut held = runtime()
                .block_on(touch(&marker).spawn_suspended())
                .expect("the held spawn");
            held.child.inner.kill_on_drop = false;
            let pidfd = pidfd_of(&held);

            lacking.assert_refuses("resume", held.resume());

            crate::wait::poll_ready(&mut [PollFd::new(&pidfd, PollFlags::IN)]).expect("wait for the child's end");
            assert!(!marker.exists(), "the program ran");
        }
    }

    /// `resume` waits for no exit, so it needs no time driver.
    ///
    /// Mutant: `resume` asks for both drivers.
    #[skuld::test]
    fn a_resume_needs_no_time_driver() {
        let (_dir, marker) = marker();
        let held = runtime()
            .block_on(touch(&marker).spawn_suspended())
            .expect("the held spawn");
        let io_alone = ::tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
            .expect("build the runtime");

        let child = io_alone.block_on(held.resume()).expect("resume");

        assert!(child.inner.wait().expect("wait").success());
        assert!(marker.exists(), "the program ran after resume");
    }

    /// Outside any runtime, the wait for the held child's `execve` blocks the calling thread, and the
    /// resume succeeds: the hook continues the child at the block.
    ///
    /// Mutant: the wait runs the tokio drive outside a runtime (it panics with no reactor).
    #[skuld::test]
    fn a_held_resume_outside_a_runtime_succeeds() {
        let rt = runtime();
        let (_dir, marker) = marker();
        let (held, pidfd) = held_and_stopped(&rt, &mut touch(&marker));

        let resumed = std::thread::spawn(move || {
            let (_armed, blocked) = continue_at_each_block(&pidfd);
            let resumed = answered_at_once(held.resume());
            assert!(blocked.get(), "the resume did not wait for the stopped child's execve");
            resumed
        })
        .join()
        .expect("the resuming thread");

        let mut child = resumed.expect("resume");
        assert!(rt.block_on(child.wait()).expect("wait").success());
        assert!(marker.exists(), "the program ran after resume");
    }

    /// A `resume` future dropped after its release, while it waits for the `execve`, drops the child it
    /// holds, still armed whatever `kill_on_drop` asked: the drop kills and reaps it, and its program never
    /// runs.
    ///
    /// Mutant: `resume` applies `kill_on_drop(false)` before the wait (the dropped child is left held).
    #[skuld::test]
    fn a_resume_future_dropped_after_its_send_kills_the_child() {
        let rt = runtime();
        let (_dir, marker) = marker();
        let mut cmd = touch(&marker);
        cmd.kill_on_drop(false);
        let (held, pidfd) = held_and_stopped(&rt, &mut cmd);

        let mut resume = Box::pin(held.resume());
        {
            let _entered = rt.enter();
            let polled = resume.as_mut().poll(&mut Context::from_waker(Waker::noop()));
            assert!(
                matches!(polled, Poll::Pending),
                "the resume answered before the child's execve"
            );
        }
        drop(resume);

        let ended = crate::os_process::poll::is_readable(pidfd.as_fd()).expect("look at the child's pidfd");
        if !ended {
            signal(&pidfd, libc::SIGKILL);
        }
        assert!(ended, "the dropped resume left its child alive");
        assert!(!marker.exists(), "the program never ran");
    }
}
