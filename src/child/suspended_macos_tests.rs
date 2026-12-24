//! macOS: the start-suspended spawn's wait for its child's stop, over stated rows of the kernel's
//! state reads.
//!
//! The window the wait closes lies inside the kernel's `exec` (the close-on-exec descriptors close
//! before the stop is set), which no test can open from user space; the rows say what each read
//! finds instead.

use std::cell::Cell;
use std::os::unix::process::ExitStatusExt as _;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use super::platform::{await_frozen, ExitBeforeStop, CONTINUED, ENDED, PROC_FLAG_EXEC};
use super::spawn_suspended_with_kernel;
use crate::child::owned::OwnedChild;
use crate::child::spawn::fault::{self, SpawnPoint};
use crate::child::spawn::identity_macos_tests::{is_reaped, other_unique_id};
use crate::error::first_os_code;
use crate::error::{ChildFate, Error};
use crate::identity::exit_begun_tests::await_exit_without_reaping;
use crate::identity::{short_info, spawn_kernel, FakeKernel, HostKernel, Kernel, ReadErr, UniqRead};
use crate::os_process::child::{ExitRecord, Foreign, PeekOutcome};
use crate::os_process::fake::FakeProcess;
use crate::test_child::Console;
use crate::test_own_process::{own_process, test_path};
use crate::SuspendMode;

/// The pid the pure tests' rows are about.
const PID: u32 = 4242;

/// The fake of a child at [`PID`] whose reads ask `kernel`. It answers no identity check yet.
fn fake_of(kernel: &Arc<FakeKernel<'static>>) -> FakeProcess {
    FakeProcess::new([])
        .with_pid(PID)
        .with_kernel(spawn_kernel(Arc::clone(kernel)))
}

/// The box of a child at [`PID`] whose reads ask `kernel`, and whose own identity check finds the
/// pid still naming the child at every look.
fn child_of(kernel: &Arc<FakeKernel<'static>>) -> OwnedChild {
    boxed(fake_of(kernel).peeks_always(|| Ok(PeekOutcome::Running)))
}

fn boxed(os: FakeProcess) -> OwnedChild {
    OwnedChild::new(Box::new(os), None)
}

/// The flags of a child that has not exec'd.
pub(crate) const NOT_EXECED: u32 = 0;

/// A state read of a process whose state is `status` and whose flags are `flags`.
pub(crate) fn read(status: u32, flags: u32) -> Result<libc::proc_bsdshortinfo, ReadErr> {
    let mut info = short_info(1, status);
    info.pbsi_flags = flags;
    Ok(info)
}

/// The exit record of a child killed by `SIGKILL`.
fn killed() -> ExitRecord {
    ExitRecord::Status(std::process::ExitStatus::from_raw(libc::SIGKILL))
}

/// Panics unless `error` is the wait's [`ENDED`] with no exit record.
#[track_caller]
fn assert_ended(error: &Error) {
    let Error::Io(io) = error else {
        panic!("expected the wait's own error, got {error:?}");
    };
    assert_eq!(io.to_string(), ENDED, "{io:?}");
}

/// Panics unless `error` is the wait's [`ExitBeforeStop`] carrying `record`, and says it.
#[track_caller]
fn assert_exit_before_stop(error: &Error, record: ExitRecord) {
    let Error::Io(io) = error else {
        panic!("expected the wait's own error, got {error:?}");
    };
    let found = io
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<ExitBeforeStop>())
        .unwrap_or_else(|| panic!("expected the exit record, got {io:?}"));
    assert_eq!(found.record, record);
    let ExitRecord::Status(status) = record else {
        panic!("the tests state a status");
    };
    assert_eq!(
        io.to_string(),
        format!("{ENDED}: {status}"),
        "the error says how the child ended"
    );
}

/// A frozen spawn of a program that would exit at once if it ran.
fn command() -> crate::Command {
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.args(["/usr/bin/true"]);
    cmd
}

/// Mutants: the wait returns at its first read, or reads on past the stop (a fourth read finds no
/// row and panics).
#[skuld::test]
fn await_frozen_returns_only_after_a_stopped_read() {
    let kernel = Arc::new(
        FakeKernel::new()
            .on_short_bsd(PID, read(libc::SRUN, NOT_EXECED))
            .on_short_bsd(PID, read(libc::SRUN, NOT_EXECED))
            .on_short_bsd(PID, read(libc::SSTOP, PROC_FLAG_EXEC)),
    );

    await_frozen(&child_of(&kernel)).expect("the third read shows the stop");

    assert!(kernel.all_rows_taken(), "the wait read until it saw the stop");
}

/// A stop that another process sends before the exec does not end the wait: only the stop the
/// exec sets, which a read shows with the exec flag, does.
///
/// Mutant: the wait ends on `SSTOP` alone, at the first read, leaving the second row.
#[skuld::test]
fn await_frozen_waits_past_a_stop_before_the_exec() {
    let kernel = Arc::new(
        FakeKernel::new()
            .on_short_bsd(PID, read(libc::SSTOP, NOT_EXECED))
            .on_short_bsd(PID, read(libc::SSTOP, PROC_FLAG_EXEC)),
    );

    await_frozen(&child_of(&kernel)).expect("the second read shows the exec's stop");

    assert!(
        kernel.all_rows_taken(),
        "the wait read on past a stop without the exec flag"
    );
}

/// A read can show the exec done and the child running for a child its exec stopped: the read
/// loads the state before the exec's stop and the flag after it. The next read decides.
///
/// Mutant: the first running read with the exec flag is taken as continued, and the wait fails.
#[skuld::test]
fn await_frozen_takes_a_running_execd_read_then_a_stopped_one_as_frozen() {
    let kernel = Arc::new(
        FakeKernel::new()
            .on_short_bsd(PID, read(libc::SRUN, PROC_FLAG_EXEC))
            .on_short_bsd(PID, read(libc::SSTOP, PROC_FLAG_EXEC)),
    );

    await_frozen(&child_of(&kernel)).expect("the second read shows the stop");

    assert!(kernel.all_rows_taken(), "the wait read again before it decided");
}

/// Mutants: the first running read with the exec flag decides, leaving the second row; the second
/// one rechecks too, and a third read finds no row and panics.
#[skuld::test]
fn await_frozen_of_two_running_execd_reads_is_continued() {
    let kernel = Arc::new(
        FakeKernel::new()
            .on_short_bsd(PID, read(libc::SRUN, PROC_FLAG_EXEC))
            .on_short_bsd(PID, read(libc::SRUN, PROC_FLAG_EXEC)),
    );

    let error = await_frozen(&child_of(&kernel)).expect_err("a child seen running twice was continued");

    let Error::Io(io) = &error else {
        panic!("expected the wait's own error, got {error:?}");
    };
    assert_eq!(io.to_string(), CONTINUED);
    assert!(kernel.all_rows_taken(), "the second read decided");
}

/// Mutant: a zombie is read as "not stopped yet", and the wait reads on (no row: a panic).
#[skuld::test]
fn await_frozen_of_a_zombie_is_an_error() {
    let kernel = Arc::new(
        FakeKernel::new()
            .on_short_bsd(PID, read(libc::SRUN, NOT_EXECED))
            .on_short_bsd(PID, read(libc::SZOMB, NOT_EXECED)),
    );

    let error = await_frozen(&child_of(&kernel)).expect_err("a child that exited never stops");

    assert_ended(&error);
    assert!(kernel.all_rows_taken());
}

/// The check after a zombie's read finds its exit record, which the error carries.
///
/// Mutant: the zombie fails as `ENDED` without the record.
#[skuld::test]
fn await_frozen_of_a_zombie_carries_its_exit_record() {
    let kernel = Arc::new(FakeKernel::new().on_short_bsd(PID, read(libc::SZOMB, NOT_EXECED)));
    let os = fake_of(&kernel).peeks([Ok(PeekOutcome::Exit(killed()))]);

    let error = await_frozen(&boxed(os.clone())).expect_err("a child that exited never stops");

    assert_exit_before_stop(&error, killed());
    assert!(kernel.all_rows_taken());
    os.assert_peeks_exhausted();
}

/// Mutant: a gone child is read as "not stopped yet", and the wait reads on (no row: a panic).
#[skuld::test]
fn await_frozen_of_a_gone_process_is_an_error() {
    let kernel = Arc::new(FakeKernel::new().on_short_bsd(PID, Err(ReadErr::Gone)));

    let error = await_frozen(&child_of(&kernel)).expect_err("a child that is gone never stops");

    assert_ended(&error);
    assert_eq!(crate::error::first_os_code(&error), Some(libc::ESRCH));
    assert!(kernel.all_rows_taken());
}

/// A read the kernel refuses, or answers in part, fails the wait with the read's own error.
///
/// Mutant: a failed read is "not stopped yet", and the wait reads on (no row: a panic).
#[skuld::test]
fn await_frozen_of_a_failed_read_is_the_reads_error() {
    let refusal = std::io::Error::from_raw_os_error(libc::EPERM).to_string();
    for (answer, errno, cause) in [
        (ReadErr::Refused(libc::EPERM), Some(libc::EPERM), refusal.as_str()),
        (ReadErr::Partial { wrote: 1, expected: 2 }, None, "1 of 2 bytes"),
    ] {
        let kernel = Arc::new(FakeKernel::new().on_short_bsd(PID, Err(answer)));

        let error = await_frozen(&child_of(&kernel)).expect_err("a failed read fails the wait");

        let Error::Io(io) = &error else {
            panic!("{answer:?}: expected the read's error, got {error:?}");
        };
        assert_eq!(
            io.to_string(),
            "reading whether the child has stopped at the start of its program",
            "{answer:?}"
        );
        assert_eq!(crate::error::first_os_code(&error), errno, "{answer:?}");
        let report = crate::error::Report(&error).to_string();
        assert!(report.ends_with(cause), "{answer:?}: {report}");
        assert!(kernel.all_rows_taken(), "{answer:?}");
    }
}

/// Every read is checked against the child's identity, whatever it shows: a read before the exec
/// and a running one after it whose check finds the pid naming another process, or the child's
/// exit record, fail as `ENDED` at once.
///
/// Mutant: the check runs only after a stopped read; each of these reads then rechecks, and the
/// next read finds no row and panics.
#[skuld::test]
fn await_frozen_checks_the_identity_after_every_read() {
    for flags in [NOT_EXECED, PROC_FLAG_EXEC] {
        for exit in [false, true] {
            let kernel = Arc::new(FakeKernel::new().on_short_bsd(PID, read(libc::SRUN, flags)));
            let peek = if exit {
                PeekOutcome::Exit(killed())
            } else {
                PeekOutcome::Foreign(Foreign::Other)
            };
            let os = fake_of(&kernel).peeks([Ok(peek)]);

            let error = await_frozen(&boxed(os.clone())).expect_err("the read was not the child's");

            if exit {
                assert_exit_before_stop(&error, killed());
            } else {
                assert_ended(&error);
            }
            assert!(kernel.all_rows_taken(), "flags {flags:#x}, exit {exit}");
            os.assert_peeks_exhausted();
        }
    }
}

/// The spawn reads the child's state until a read shows it stopped, and only then returns: the two
/// stated "running" reads are taken before it does, and the real reads after them see the stop.
///
/// Mutant: the spawn returns without the wait, leaving both rows.
#[skuld::test]
fn spawn_returns_only_after_the_child_is_seen_stopped() {
    let kernel = Arc::new(FakeKernel::over(&HostKernel));
    let _rows = fault::set_at(SpawnPoint::BeforeAttach, {
        let kernel = Arc::clone(&kernel);
        move || {
            let pid = fault::spawn_pid();
            kernel.state_short_bsd(pid, read(libc::SRUN, NOT_EXECED));
            kernel.state_short_bsd(pid, read(libc::SRUN, NOT_EXECED));
        }
    });

    let frozen = spawn_suspended_with_kernel(&mut command(), SuspendMode::StartSuspended, Arc::clone(&kernel))
        .expect("spawn start-suspended");

    assert!(
        kernel.all_rows_taken(),
        "the spawn read the child's state until it saw the stop, before it returned"
    );
    drop(frozen);
}

/// A child seen exited before it was seen stopped (something else killed it) fails the spawn as one
/// that may have started, and the spawn tears it down: killed and reaped.
///
/// Mutants: the wait's error is ignored and the spawn returns the child; the spawn fails without the
/// teardown, leaving the child unreaped.
#[skuld::test]
fn spawn_of_a_child_seen_exited_before_its_stop_fails_as_may_have_started() {
    let kernel = Arc::new(FakeKernel::over(&HostKernel));
    let pid = Rc::new(Cell::new(None));
    let _rows = fault::set_at(SpawnPoint::BeforeAttach, {
        let (kernel, pid) = (Arc::clone(&kernel), Rc::clone(&pid));
        move || {
            pid.set(Some(fault::spawn_pid()));
            kernel.state_short_bsd(fault::spawn_pid(), read(libc::SZOMB, NOT_EXECED));
        }
    });

    let error = spawn_suspended_with_kernel(&mut command(), SuspendMode::StartSuspended, Arc::clone(&kernel))
        .expect_err("a child seen exited fails the spawn");

    assert!(kernel.all_rows_taken(), "the spawn read the child's state");
    let (cause, fate) = crate::child::spawn::failure::expect_may_have_started_with(error);
    assert_ended(&cause);
    assert_eq!(fate, ChildFate::Reaped, "the teardown killed and reaped the child");
    let pid = pid.get().expect("the hook saw the child");
    assert!(is_reaped(pid), "the child {pid} was reaped");
}

/// A child seen running after its exec, twice (a `SIGCONT` from someone else reached it before the
/// wait looked), never reads as stopped again. The spawn fails as one whose program was continued
/// before `resume`, and tears the child down: killed and reaped.
///
/// Mutant: a running read with the exec flag is "not stopped yet"; the wait reads on, the real
/// reads find the real child's exec stop, and the spawn returns the child.
#[skuld::test]
fn spawn_of_a_child_continued_before_resume_fails_as_may_have_started() {
    let kernel = Arc::new(FakeKernel::over(&HostKernel));
    let pid = Rc::new(Cell::new(None));
    let _rows = fault::set_at(SpawnPoint::BeforeAttach, {
        let (kernel, pid) = (Arc::clone(&kernel), Rc::clone(&pid));
        move || {
            pid.set(Some(fault::spawn_pid()));
            kernel.state_short_bsd(fault::spawn_pid(), read(libc::SRUN, PROC_FLAG_EXEC));
            kernel.state_short_bsd(fault::spawn_pid(), read(libc::SRUN, PROC_FLAG_EXEC));
        }
    });

    let error = spawn_suspended_with_kernel(&mut command(), SuspendMode::StartSuspended, Arc::clone(&kernel))
        .expect_err("a child continued before resume fails the spawn");

    assert!(kernel.all_rows_taken(), "the spawn read the child's state");
    let (cause, fate) = crate::child::spawn::failure::expect_may_have_started_with(error);
    let Error::Io(cause) = cause else {
        panic!("expected the wait's own error, got {cause:?}");
    };
    assert_eq!(cause.to_string(), CONTINUED, "the error says the program was continued");
    assert_eq!(fate, ChildFate::Reaped, "the teardown killed and reaped the child");
    let pid = pid.get().expect("the hook saw the child");
    assert!(is_reaped(pid), "the child {pid} was reaped");
}

/// What the spawn's child's reads saw, from its first state read on.
#[derive(Default)]
struct AfterTheStop {
    /// The first state read was made: it showed the exec's stop.
    seen: AtomicBool,
    /// Unique-id reads of the child made after it.
    id_reads: AtomicUsize,
}

/// States, from the spawn hook, that the child's first state read shows the exec's stop, and that
/// the first unique-id read after it answers `id_after(pid)`. Every other read of the child is the
/// host's, so the teardown reaches the real child.
fn exec_stop_then(
    kernel: &Arc<FakeKernel<'static>>,
    id_after: fn(u32) -> UniqRead,
) -> (Arc<AfterTheStop>, Rc<Cell<Option<u32>>>, crate::oneshot_hook::Armed) {
    let after = Arc::new(AfterTheStop::default());
    let pid = Rc::new(Cell::new(None));
    let hook = fault::set_at(SpawnPoint::BeforeAttach, {
        let (kernel, after, seen_pid) = (Arc::clone(kernel), Arc::clone(&after), Rc::clone(&pid));
        move || {
            let pid = fault::spawn_pid();
            seen_pid.set(Some(pid));
            let state = Arc::clone(&after);
            kernel.state_every_short_bsd(pid, move || {
                if state.seen.swap(true, Ordering::SeqCst) {
                    HostKernel.short_bsd(pid)
                } else {
                    read(libc::SSTOP, PROC_FLAG_EXEC)
                }
            });
            kernel.state_every_unique_info(pid, move || {
                if after.seen.load(Ordering::SeqCst) && after.id_reads.fetch_add(1, Ordering::SeqCst) == 0 {
                    id_after(pid)
                } else {
                    HostKernel.unique_info(pid)
                }
            });
        }
    });
    (after, pid, hook)
}

/// A state read that shows the exec's stop counts only once the pid is seen, after it, still to
/// name the child: here another process has taken the pid by then (the child was killed and reaped
/// by someone else, and the pid reused). The spawn fails as one whose child ended, and is torn
/// down.
///
/// Mutants: the wait trusts the state read with no identity check, or checks the identity before
/// the read instead of after (the check then sees the child, the read the stranger): either way the
/// spawn returns `Ok`.
#[skuld::test]
fn spawn_whose_child_pid_names_another_process_after_the_stop_read_fails_as_ended() {
    let kernel = Arc::new(FakeKernel::over(&HostKernel));
    let (after, pid, _hook) = exec_stop_then(&kernel, other_unique_id);

    let error = spawn_suspended_with_kernel(&mut command(), SuspendMode::StartSuspended, Arc::clone(&kernel))
        .expect_err("a stop read of a pid that no longer names the child fails the spawn");

    assert!(after.seen.load(Ordering::SeqCst), "the spawn read the child's state");
    let (cause, fate) = crate::child::spawn::failure::expect_may_have_started_with(error);
    let Error::Io(cause) = cause else {
        panic!("expected the wait's own error, got {cause:?}");
    };
    assert_eq!(
        cause.to_string(),
        ENDED,
        "the error says the child ended before it was seen stopped"
    );
    assert_eq!(fate, ChildFate::Reaped, "the teardown killed and reaped the child");
    let pid = pid.get().expect("the hook saw the child");
    assert!(is_reaped(pid), "the child {pid} was reaped");
}

/// A state read that shows the exec's stop, with the pid still naming the child when its identity
/// is read after it, returns the child frozen.
///
/// Mutant: the stop read is trusted with no identity read after it (no unique-id read follows it).
#[skuld::test]
fn spawn_whose_child_is_still_its_pid_after_the_stop_read_returns_it_frozen() {
    let kernel = Arc::new(FakeKernel::over(&HostKernel));
    let (after, _pid, _hook) = exec_stop_then(&kernel, |pid| HostKernel.unique_info(pid));

    let frozen = spawn_suspended_with_kernel(&mut command(), SuspendMode::StartSuspended, Arc::clone(&kernel))
        .expect("a stop read confirmed by the child's identity returns the child");

    assert!(after.seen.load(Ordering::SeqCst), "the spawn read the child's state");
    assert!(
        after.id_reads.load(Ordering::SeqCst) >= 1,
        "the spawn read the child's identity after its state"
    );
    drop(frozen);
}

/// A frozen child that something else killed, and that had exited when the resume sent its
/// `SIGCONT`, fails the resume as one that may have started; the resume's teardown reaps it.
///
/// Mutant: `release` answers `Ok` for a `SIGCONT` that reached no process.
#[skuld::test]
fn resume_of_a_frozen_child_that_had_exited_fails_as_may_have_started() {
    let frozen = command()
        .spawn_suspended_with(SuspendMode::StartSuspended)
        .expect("spawn start-suspended");
    let pid = frozen.pid();
    // SAFETY: `pid` is this test's own unreaped child.
    let killed = unsafe { libc::kill(libc::pid_t::try_from(pid).expect("a pid fits"), libc::SIGKILL) };
    assert_eq!(killed, 0, "kill: {}", std::io::Error::last_os_error());
    await_exit_without_reaping(pid);

    let error = frozen.resume().expect_err("the SIGCONT reached no process");

    let (cause, fate) = crate::child::spawn::failure::expect_may_have_started_with(error);
    assert_eq!(first_os_code(&cause), Some(libc::ESRCH), "{cause:?}");
    assert_eq!(fate, ChildFate::Reaped, "the teardown reaped the child");
    assert!(is_reaped(pid), "the child {pid} was reaped");
}

// A host that ignores `SIGCHLD`, and a sandboxed one =====

/// Whether the process whose unique id is `unique` still has the pid `pid`, as a zombie or not.
fn holds_its_pid(pid: u32, unique: u64) -> bool {
    matches!(HostKernel.unique_info(pid), UniqRead::Found(info) if info.unique_id == unique)
}

/// Under `SIGCHLD` set to `SIG_IGN` the kernel reaps a child at its exit and keeps no status. A start-suspended
/// child still starts and resumes, and its wait ends at the exit with `ECHILD`, as every child's does.
///
/// Mutant: the wait on a child reaped by someone else does not answer `ECHILD`.
#[skuld::test]
fn a_child_of_a_host_that_ignores_sigchld_starts_resumes_and_is_waited_for() {
    let Some(_done) = own_process(
        test_path!(a_child_of_a_host_that_ignores_sigchld_starts_resumes_and_is_waited_for),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    crate::test_child::set_signal_ignored(libc::SIGCHLD, true);
    let child = command()
        .spawn_suspended_with(SuspendMode::StartSuspended)
        .expect("spawn start-suspended")
        .resume()
        .expect("resume");
    let error = child.wait().expect_err("the kernel kept no status");
    assert_eq!(first_os_code(&error), Some(libc::ECHILD), "{error:?}");
    crate::test_child::assert_no_child_of_this_thread("the child the kernel reaped");
}

/// A program whose exec fails is not started, with the exec's errno, also where the kernel reaps the child itself.
///
/// Mutant: a failed exec is taken as may-have-started.
#[skuld::test]
fn a_failed_exec_in_a_host_that_ignores_sigchld_is_not_started() {
    use std::os::unix::fs::PermissionsExt as _;

    let Some(_done) = own_process(
        test_path!(a_failed_exec_in_a_host_that_ignores_sigchld_is_not_started),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    // Neither a `#!` nor a Mach-O header.
    let dir = tempfile::tempdir().expect("tempdir");
    let plain = dir.path().join("plain");
    std::fs::write(&plain, "exit 0\n").expect("write the file");
    std::fs::set_permissions(&plain, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    crate::test_child::set_signal_ignored(libc::SIGCHLD, true);
    let mut cmd = crate::Command::new();
    cmd.raw_executable(&plain).arg("plain");
    let started = cmd.spawn_suspended_with(SuspendMode::StartSuspended);
    let error = crate::child::spawn::failure::expect_not_started(started.expect_err("the exec fails"));
    assert_eq!(first_os_code(&error), Some(libc::ENOEXEC), "{error:?}");
    crate::test_child::assert_no_child_of_this_thread("the child whose exec failed");
}

/// A frozen child that was killed, and reaped by the kernel, before `resume` fails it as may-have-started. Its
/// fate is `Gone`: cosca killed nothing and could collect nothing.
///
/// Mutant: a `SIGCONT` for a child that is gone is taken as sent.
#[skuld::test]
fn resume_of_a_killed_child_the_kernel_reaped_fails_with_the_child_gone() {
    let Some(_done) = own_process(
        test_path!(resume_of_a_killed_child_the_kernel_reaped_fails_with_the_child_gone),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    crate::test_child::set_signal_ignored(libc::SIGCHLD, true);
    let frozen = command()
        .spawn_suspended_with(SuspendMode::StartSuspended)
        .expect("spawn start-suspended");
    let pid = frozen.pid();
    let UniqRead::Found(info) = HostKernel.unique_info(pid) else {
        panic!("the frozen child {pid} has a unique id");
    };
    // SAFETY: `pid` is this test's own frozen child.
    let killed = unsafe { libc::kill(libc::pid_t::try_from(pid).expect("a pid fits"), libc::SIGKILL) };
    assert_eq!(killed, 0, "kill: {}", std::io::Error::last_os_error());
    // The kernel reaps it at its exit, which no event reports to a parent that is not watching.
    while holds_its_pid(pid, info.unique_id) {
        std::thread::yield_now();
    }

    let error = frozen.resume().expect_err("the SIGCONT reached no process");

    let (cause, fate) = crate::child::spawn::failure::expect_may_have_started_with(error);
    assert_eq!(first_os_code(&cause), Some(libc::ESRCH), "{cause:?}");
    assert_eq!(fate, ChildFate::Gone, "{cause:?}");
    crate::test_child::assert_no_child_of_this_thread("the child the kernel reaped");
}

/// A sandbox that denies outbound traffic, Unix sockets' included, does not keep a start-suspended child from
/// starting: the gate is a socket pair, which connects to nothing.
///
/// Mutant: the start connects a socket.
#[skuld::test]
fn a_sandbox_that_denies_outbound_traffic_does_not_stop_a_start_suspended_spawn() {
    let Some(_done) = own_process(
        test_path!(a_sandbox_that_denies_outbound_traffic_does_not_stop_a_start_suspended_spawn),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    crate::test_support::enter_sandbox(c"(version 1)(allow default)(deny network-outbound)");
    let refused = std::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, 9)).expect_err("the precondition");
    assert_eq!(
        refused.raw_os_error(),
        Some(libc::EPERM),
        "the precondition: the sandbox refuses a connect: {refused}"
    );
    let status = command()
        .spawn_suspended_with(SuspendMode::StartSuspended)
        .and_then(|frozen| frozen.resume())
        .and_then(|child| child.wait())
        .expect("spawn, resume and wait");
    assert!(status.success(), "{status:?}");
}

/// A sandbox that denies this process its own unique id fails the spawn before the fork: a child, which has the
/// same sandbox, would be denied too, and could not be reaped.
///
/// Mutant: a refused own id does not fail the spawn.
#[skuld::test]
fn a_sandbox_that_denies_process_info_fails_a_start_suspended_spawn_with_no_child() {
    let Some(_done) = own_process(
        test_path!(a_sandbox_that_denies_process_info_fails_a_start_suspended_spawn_with_no_child),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    crate::test_support::deny_process_info();
    let started = command().spawn_suspended_with(SuspendMode::StartSuspended);
    let error = crate::child::spawn::failure::expect_not_started(started.expect_err("no unique id can be read"));
    assert!(matches!(error, Error::Unassessable { .. }), "{error:?}");
    crate::test_child::assert_no_child_of_this_thread("the spawn that was refused");
}
