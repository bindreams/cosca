//! The teardowns of a Windows child over a real `CREATE_SUSPENDED` process, whose calls a
//! [`FakeProcess`] answers where a test must make the OS refuse, fail or slow down: a failed
//! spawn's ([`tear_down_failed_spawn`]) and the drop's ([`OwnedChild::tear_down`]).
//!
//! A "UAC handle" is one a UAC elevation returned, opened without `PROCESS_TERMINATE`, so its
//! `TerminateProcess` is denied. A handle with every right, as `CreateProcess` returns, is never refused
//! and never fails a wait, so a row where "a fake answers" needs an answer no real handle gives.

use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::sync::Arc;
use std::time::Duration;

use windows::core::HRESULT;
use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, HANDLE, WAIT_TIMEOUT};
use windows::Win32::System::Threading::{
    GetProcessId, OpenProcess, TerminateProcess, WaitForSingleObject, CREATE_SUSPENDED, EXTENDED_STARTUPINFO_PRESENT,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, STARTUPINFOEXW,
};

use super::proc::{create_process, without_error_box};
use crate::child::drop_teardown::Torn;
use crate::child::lifecycle::Wording;
use crate::child::owned::teardown::{Disposition, Kill};
use crate::child::owned::teardown::{HANDED_BACK, LEFT};
use crate::child::owned::{ChildWaitOutcome, OwnedChild};
use crate::child::spawn::failure::SpawnFailure;
use crate::child::spawn::held_teardown::{tear_down_after_failed_windows_attach, tear_down_failed_spawn};
use crate::child::spawn::policy::SpawnPolicy;
use crate::child::spawn::Diagnosis;
use crate::containment::windows::ThreadHandle;
use crate::elevation::elevation_tests::report;
use crate::elevation::ElevatedVia;
use crate::error::ChildFate;
use crate::identity::{refusing_the_next_terminate, HostKernel, Kernel, ProcessId};
use crate::os_process::child::{ExitRecord, KillRefusal, OsChild};
use crate::os_process::fake::{FakeProcess, ReapAnswer};
use crate::os_process::windows::WindowsProcess;
use crate::test_spawn::console_flags::NO_WINDOW;

const KIND: std::io::ErrorKind = std::io::ErrorKind::Other;

/// A `CREATE_SUSPENDED` process that never exits on its own; dropped, it is killed and reaped by a
/// direct `TerminateProcess`, so a test of a no-op kill cannot hang.
struct Suspended {
    owned: OwnedChild,
    pid: u32,
    /// Taken by a test that resumes the child.
    thread: Option<ThreadHandle>,
}

impl Suspended {
    fn spawn() -> Suspended {
        let mut cmdline: Vec<u16> = "cmd /C exit 0\0".encode_utf16().collect();
        let mut si = STARTUPINFOEXW::default();
        let (proc, pid, thread) = without_error_box(|off| {
            create_process(
                off,
                None,
                &mut cmdline,
                &mut si,
                None,
                &None,
                EXTENDED_STARTUPINFO_PRESENT.0 | CREATE_SUSPENDED.0 | NO_WINDOW,
            )
        })
        .expect("spawn suspended");
        Suspended {
            owned: OwnedChild::new(Box::new(WindowsProcess::for_child(HostKernel, proc, pid)), None),
            pid,
            thread: Some(thread),
        }
    }

    fn handle(&self) -> HANDLE {
        HANDLE(self.owned.os_handle().as_raw_handle())
    }

    fn id(&self) -> ProcessId {
        ProcessId::of(self.pid).found().expect("identity")
    }

    /// A second handle with every right, for a teardown to consume while `self` stays the way to
    /// end the process.
    fn duplicate(&self) -> OwnedHandle {
        self.owned
            .os_handle()
            .try_clone_to_owned()
            .expect("duplicate the process handle")
    }

    /// A handle that lacks `PROCESS_TERMINATE`, so its `TerminateProcess` is denied.
    fn without_terminate_right(&self) -> OwnedHandle {
        // SAFETY: plain `OpenProcess` on the live pid `self` pins.
        let h = unsafe { OpenProcess(PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, false, self.pid) }
            .expect("open without PROCESS_TERMINATE");
        // SAFETY: `h` is a fresh owned handle from `OpenProcess`.
        unsafe { OwnedHandle::from_raw_handle(h.0) }
    }

    /// End the process with exit code 0, which only a process no earlier `TerminateProcess` has
    /// claimed takes: a real kill (exit 1) has already marked the thread terminated, so a later
    /// call cannot change the exit code. That call returns success or `ERROR_ACCESS_DENIED`
    /// depending on timing.
    fn end_with_code_zero(&self) -> impl FnOnce() + 'static {
        let handle = self.handle();
        move || {
            // SAFETY: `self` outlives every use of the hook, and holds the handle open.
            match unsafe { TerminateProcess(handle, 0) } {
                Ok(()) => {}
                Err(e) if e.code() == HRESULT::from_win32(ERROR_ACCESS_DENIED.0) => {}
                Err(e) => panic!("TerminateProcess(handle, 0) failed: {e:?}"),
            }
        }
    }

    /// Block until the process has exited, through `self`'s own wait.
    fn wait_for_exit(&self) -> std::process::ExitStatus {
        match self.owned.wait(None) {
            Ok(crate::child::owned::ChildWaitOutcome::Exited(crate::os_process::child::ExitRecord::Status(s))) => s,
            other => panic!("expected an exit status, got {other:?}"),
        }
    }
}

impl Drop for Suspended {
    fn drop(&mut self) {
        // SAFETY: `self` holds the process handle open.
        _ = unsafe { TerminateProcess(self.handle(), 1) };
        _ = self.owned.wait(None);
    }
}

/// A fake that answers from its tables and, past them, from the real `handle` of the process `pid`,
/// as a `CreateProcess` handle is built.
fn real(handle: OwnedHandle, pid: u32) -> FakeProcess {
    real_over(HostKernel, handle, pid)
}

/// [`real`] whose handle's box owns `kernel`, which a test states rows of.
fn real_over(kernel: impl Kernel + Send + 'static, handle: OwnedHandle, pid: u32) -> FakeProcess {
    FakeProcess::over(Box::new(WindowsProcess::for_child(kernel, handle, pid)))
}

/// A [`WindowsProcess`] over a handle a UAC elevation returned, which allows what it was granted.
fn uac_process(handle: OwnedHandle, pid: u32) -> WindowsProcess<HostKernel> {
    WindowsProcess::for_uac(HostKernel, handle, Some(pid))
}

/// [`real`] for a handle a UAC elevation returned.
fn uac(handle: OwnedHandle, pid: u32) -> FakeProcess {
    FakeProcess::over(Box::new(uac_process(handle, pid)))
}

/// An [`OwnedChild`] over `fake`, and `fake` for the test to read what it was asked.
fn owned(fake: FakeProcess) -> (OwnedChild, FakeProcess) {
    (OwnedChild::new(Box::new(fake.clone()), None), fake)
}

/// An [`OwnedChild`] over a duplicate of `owner`'s handle whose box owns `kernel`, and the fake
/// under it, which `script` states rows of.
fn handle_over(
    owner: &Suspended,
    kernel: impl Kernel + Send + 'static,
    script: impl FnOnce(FakeProcess) -> FakeProcess,
) -> (OwnedChild, FakeProcess) {
    owned(script(real_over(kernel, owner.duplicate(), owner.pid)))
}

// A failed spawn's teardown =====

/// Both ways a caller disposes of a child its failed spawn's teardown could not collect.
const DISPOSITIONS: [Disposition; 2] = [Disposition::Leave, Disposition::HandBack];

/// A failed spawn's teardown of `child`, as a caller that disposes of an uncollected child as
/// `disposition` says, with the wait for a killed child warning past `warn_after`; its
/// fate, and the child if it was handed back.
fn after_a_failed_spawn(
    child: OwnedChild,
    id: Option<ProcessId>,
    disposition: Disposition,
    warn_after: Option<Duration>,
) -> (ChildFate, Option<crate::Unreaped>) {
    let torn = tear_down_failed_spawn(
        child,
        id,
        disposition,
        SpawnPolicy {
            teardown_warn_after: warn_after,
            ..SpawnPolicy::SYNC
        },
        &mut Diagnosis::default(),
    );
    (torn.fate, torn.unreaped)
}

/// A failed spawn's teardown with warnings on, whose child has already exited by the time it looks,
/// does not warn, under either disposition. The handle is a UAC handle, so only its signalled state
/// shows the exit.
///
/// Mutant: the look at the child's exit finds it late whatever its handle says.
#[skuld::test]
fn a_failed_spawn_teardown_of_an_exited_child_with_warnings_on_does_not_warn() {
    for disposition in DISPOSITIONS {
        let owner = Suspended::spawn();
        let id = owner.id();
        let (child, _fake) = owned(uac(owner.without_terminate_right(), owner.pid));
        owner.end_with_code_zero()();
        owner.wait_for_exit();

        crate::log_capture::install();
        let mark = crate::log_capture::mark();
        let (fate, unreaped) = after_a_failed_spawn(child, Some(id), disposition, Some(Duration::from_secs(1)));

        assert_eq!(fate, ChildFate::Reaped, "{disposition:?}");
        assert!(
            unreaped.is_none(),
            "a collected child is handed back by none: {disposition:?}"
        );
        let warns = crate::log_capture::records_since_on_current_thread(mark, "still waiting");
        assert!(warns.is_empty(), "{disposition:?}: {warns:?}");
    }
}

/// A failed spawn's teardown with warnings on whose child is still running when it looks (the kill is
/// forced to be refused as an exit under way, so nothing ends it until the wait blocks) warns once,
/// naming the pid, and goes on to the wait, under either disposition. The child is really
/// unsignalled: nothing overrides the look.
///
/// Mutants: the look finds the child exited whatever its handle says; the warn drops the pid.
#[skuld::test]
fn a_failed_spawn_teardown_of_a_running_child_with_warnings_on_warns_once_naming_it() {
    for disposition in DISPOSITIONS {
        let owner = Suspended::spawn();
        let kernel = Arc::new(refusing_the_next_terminate());
        let (child, _fake) = handle_over(&owner, Arc::clone(&kernel), |fake| fake);
        crate::log_capture::install();
        let mark = crate::log_capture::mark();
        // Ends the process once the wait blocks, which is after the look.
        let _end = crate::wait::block_probe::on_blocking(owner.end_with_code_zero());
        let (fate, unreaped) = after_a_failed_spawn(child, None, disposition, Some(Duration::ZERO));

        assert!(
            kernel.all_rows_taken(),
            "the kill reached TerminateProcess to be refused"
        );
        assert_eq!(
            fate,
            ChildFate::Reaped,
            "the wait goes on past the warn: {disposition:?}"
        );
        assert!(
            unreaped.is_none(),
            "a collected child is handed back by none: {disposition:?}"
        );
        let warns = crate::log_capture::records_since_on_current_thread(mark, "still waiting");
        assert_eq!(warns.len(), 1, "one warn: {disposition:?}: {warns:?}");
        assert!(
            warns[0].1.contains(&format!("child {} ", owner.pid)),
            "the warn names the child: {warns:?}"
        );
    }
}

/// A failed spawn's teardown whose `TerminateProcess` is denied on a live child (a UAC handle) asked
/// nothing to exit: it looks once, never waits, answers `Running { id }`, and warns of nothing: the
/// spawn's error has the refusal. A UAC handle may be refused for permission, so the contract holds.
///
/// Mutants: the failed-kill arm falls through to the wait; it answers without the look; the failed
/// `TerminateProcess` is warned of, where it is made or by the teardown.
#[skuld::test]
fn a_failed_spawn_teardown_with_a_denied_terminate_is_running_and_does_not_wait() {
    let owner = Suspended::spawn();
    let id = owner.id();
    crate::log_capture::install();
    let mark = crate::log_capture::mark();
    let (child, fake) = owned(uac(owner.without_terminate_right(), owner.pid));
    // Ends the process once a wait blocks, so a teardown that waits fails the checks below instead of
    // hanging.
    crate::wait::block_probe::take();
    let _end = crate::wait::block_probe::on_blocking(owner.end_with_code_zero());
    let (fate, unreaped) = after_a_failed_spawn(child, Some(id), Disposition::Leave, None);
    assert!(unreaped.is_none(), "a teardown that leaves its child hands none back");
    assert_eq!(fate, ChildFate::Running { id: Some(id) });
    assert_eq!(fake.looks(), 1, "one look, and no wait");
    assert_eq!(
        crate::wait::block_probe::take(),
        [],
        "a failed kill is never followed by a wait"
    );
    assert_eq!(crate::log_capture::warns_since(mark, ""), Vec::<String>::new());
}

/// A failed spawn's teardown whose kill fails on a child that has exited collects it from the look
/// and warns of nothing, under either disposition: the child is collected, so none is handed back.
/// The handle may be refused for permission, as a UAC handle's is.
///
/// Mutant: the failed-kill arm answers `Running` without looking, and warns.
#[skuld::test]
fn a_failed_spawn_teardown_with_a_failed_terminate_of_an_exited_child_is_reaped_silently() {
    for disposition in DISPOSITIONS {
        let owner = Suspended::spawn();
        let id = owner.id();
        crate::log_capture::install();
        let mark = crate::log_capture::mark();
        let fake = FakeProcess::new([])
            .with_kill_refusal(KillRefusal::Permission)
            .with_wait_may_fail(false)
            .reaps([ReapAnswer::Exited(ExitRecord::Status(
                std::process::ExitStatus::default(),
            ))])
            .signals([Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))]);
        let (child, fake) = owned(fake);
        let (fate, unreaped) = after_a_failed_spawn(child, Some(id), disposition, None);
        assert_eq!(fate, ChildFate::Reaped, "{disposition:?}");
        assert!(
            unreaped.is_none(),
            "a collected child is handed back by none: {disposition:?}"
        );
        assert_eq!(fake.looks(), 1);
        let warned = crate::log_capture::warns_since(mark, "");
        assert_eq!(warned, Vec::<String>::new(), "nothing is left running: {disposition:?}");
    }
}

/// The kill is delivered to a live process and the wait after it fails (a handle whose wait may fail,
/// which the fake states): the fate is `Killed`, and the kill is what
/// ended it (exit code 1). The child is uncollected: handed back under `HandBack`, said to be left
/// under `Leave`. The clause is at `debug`: the spawn's error has the failure.
///
/// The test ends the process with code 0 itself, on the same thread after the teardown returned and
/// before it waits: the teardown's kill is the only earlier call that can end it, so the exit code
/// says who did, and the wait is on a process that is ending either way.
///
/// Mutants: the teardown answers `Unknown` for any failed wait; the kill sends nothing, so the
/// process exits with code 0 and the exit code assertion fails; the teardown waits a second time;
/// `HandBack` drops the child, or says it is left.
#[skuld::test]
fn a_failed_spawn_teardown_with_a_delivered_terminate_and_a_failed_wait_is_killed() {
    for disposition in DISPOSITIONS {
        let owner = Suspended::spawn();
        let (child, fake) = owned(
            real(owner.duplicate(), owner.pid)
                .reaps([ReapAnswer::Err(KIND)])
                .with_wait_may_fail(true),
        );
        crate::log_capture::install();
        let mark = crate::log_capture::mark();
        let (fate, unreaped) = after_a_failed_spawn(child, None, disposition, None);
        assert_eq!(fate, ChildFate::Killed, "{disposition:?}");
        assert_eq!(
            unreaped.is_some(),
            disposition == Disposition::HandBack,
            "an uncollected child is handed back by HandBack alone: {disposition:?}"
        );
        assert_eq!(fake.looks(), 1, "the teardown made the wait that failed");
        owner.end_with_code_zero()();
        assert_eq!(
            owner.wait_for_exit().code(),
            Some(1),
            "the teardown's kill must have ended it"
        );
        // Worded as every teardown words a failed wait, under the failed spawn's name.
        let warns = crate::log_capture::records_since_on_current_thread(mark, "");
        let where_it_went = match disposition {
            Disposition::Leave => LEFT,
            // The debug line is written before there is an error to hand the child back in.
            Disposition::HandBack => "",
        };
        assert_eq!(
            warns,
            [(
                log::Level::Debug,
                format!(
                    "teardown after a failed spawn: teardown of child {}: the wait failed{where_it_went} ({})",
                    owner.pid,
                    crate::child::owned::owned_tests::teardown_lines::wait_error(),
                )
            )],
            "{disposition:?}"
        );
    }
}

/// A wait on a `CreateProcess` handle, which holds `SYNCHRONIZE`, does not fail: a failed wait after a
/// delivered kill is a breach of the contract, asserted after the clause is logged. A fake
/// answers the failed wait.
///
/// Mutants: `assert_contract` asserts nothing; `WindowsProcess` says any wait may fail.
#[cfg(debug_assertions)]
#[skuld::test]
#[should_panic(expected = "a wait on a child's own handle failed")]
fn a_failed_wait_on_a_createprocess_handle_breaks_the_contract() {
    let owner = Suspended::spawn();
    let (child, _fake) = owned(real(owner.duplicate(), owner.pid).reaps([ReapAnswer::Err(KIND)]));
    crate::log_capture::install();
    after_a_failed_spawn(child, None, Disposition::Leave, None);
}

// A UAC child that could not be tracked =====

/// A UAC child whose pid cannot be read is killed and waited for (`Reaped`); a refused kill comes
/// back as `Unreaped`, which the error's `detail` says. The error names no pid.
///
/// Mutant: the teardown's `detail` is dropped.
#[skuld::test]
fn a_uac_child_whose_pid_cannot_be_read_is_waited_for_and_a_refused_kill_hands_it_back() {
    use crate::elevation::windows::end_untracked;

    let read_failure = || windows::core::Error::from_hresult(HRESULT::from_win32(6));
    let process = |handle| WindowsProcess::for_uac(HostKernel, handle, None);
    let failed = |child| crate::error::Error::from(end_untracked(child, read_failure(), SpawnPolicy::SYNC));
    let ended = |child| crate::child::spawn::failure::error_parts(failed(child));

    let owner = Suspended::spawn();
    let child = OwnedChild::new(
        Box::new(process(owner.duplicate())),
        Some(report(ElevatedVia::WindowsUac)),
    );
    let (cause, fate, unreaped) = ended(child);
    assert_eq!(fate, ChildFate::Reaped, "the kill was waited for");
    assert!(unreaped.is_none(), "a collected child is handed back by none");
    assert!(
        !owner.wait_for_exit().success(),
        "the process was terminated, not left to run"
    );
    assert!(
        !format!("{cause:?}").contains(&owner.pid.to_string()),
        "a child with no pid is named by none: {cause:?}"
    );

    let owner = Suspended::spawn();
    let child = OwnedChild::new(
        Box::new(process(owner.without_terminate_right())),
        Some(report(ElevatedVia::WindowsUac)),
    );
    let error = failed(child);
    let detail = crate::test_child::detail_of(&error);
    assert!(
        detail.contains("could not be terminated") && detail.ends_with(HANDED_BACK),
        "{detail}"
    );
    let (cause, fate, unreaped) = crate::child::spawn::failure::error_parts(error);
    assert_eq!(fate, ChildFate::Running { id: None });
    assert!(
        !format!("{cause:?}").contains(&owner.pid.to_string()),
        "a refused child with no pid is named by none: {cause:?}"
    );
    unreaped.expect("a child whose kill was refused is handed back").leak();
}

/// A launched UAC child whose identity cannot be read is kept without one, as every spawn keeps a
/// child whose identity the OS refuses ([`Child::id`](crate::Child::id)): it keeps running and is
/// returned with no identity. The refusal is a `FakeKernel` row for the creation-time read, and the
/// kernel states no `terminate` row, so a `TerminateProcess` of the child would panic.
///
/// Mutants: the arm terminates the child and fails the spawn; the arm reads the identity by another
/// route than the kernel; the kept child's pid is not the launched one.
#[skuld::test]
fn a_uac_child_whose_identity_cannot_be_read_is_kept_without_one() {
    use crate::elevation::windows::{adopt_launched, RunasOutcome};
    use crate::identity::{spawn_kernel, FakeKernel};
    use crate::os_process::child::PeekOutcome;

    let owner = Suspended::spawn();
    let kernel = FakeKernel::new().on_creation_token(owner.pid, Err(HRESULT::from_win32(ERROR_ACCESS_DENIED.0)));
    let adopted = adopt_launched(owner.duplicate(), SpawnPolicy::SYNC, spawn_kernel(kernel));

    let Ok(RunasOutcome::Launched { owned, id, .. }) = adopted else {
        panic!("a UAC child whose identity cannot be read is kept")
    };
    assert_eq!(id, None, "no identity was read");
    assert_eq!(owned.pid(), Some(owner.pid), "the kept child is the launched one");
    assert!(
        matches!(owned.peek(), Ok(PeekOutcome::Running)),
        "the child keeps running"
    );
}

/// A UAC child's identity is read through the handle `ShellExecuteEx` returned, by the spawn's shared
/// read: the identity is the process's, and the read's own `AfterIdentityRead` point runs in the arm.
///
/// Mutants: the arm reads no identity; the arm skips the read's `AfterIdentityRead`.
#[skuld::test]
fn a_uac_childs_identity_is_read_by_the_shared_read() {
    use crate::child::spawn::fault::{set_at, SpawnPoint};
    use crate::elevation::windows::{adopt_launched, RunasOutcome};
    use crate::identity::spawn_kernel;

    let owner = Suspended::spawn();
    let reached = std::rc::Rc::new(std::cell::Cell::new(false));
    let _after = {
        let reached = std::rc::Rc::clone(&reached);
        set_at(SpawnPoint::AfterIdentityRead, move || reached.set(true))
    };
    let adopted = adopt_launched(owner.duplicate(), SpawnPolicy::SYNC, spawn_kernel(HostKernel));

    let Ok(RunasOutcome::Launched { id, .. }) = adopted else {
        panic!("a UAC child is adopted")
    };
    assert_eq!(id, Some(owner.id()));
    assert!(reached.get(), "the shared read's check point ran");
}

/// A UAC child lends the handle its launch returned, with that handle's access and no more: it names
/// the child and can be waited on, and a kill through it is denied.
///
/// Mutants: `for_uac` keeps a handle reopened with every right; `as_handle` lends another process's.
#[skuld::test]
fn a_uac_child_lends_the_handle_its_launch_returned() {
    use crate::elevation::windows::{adopt_launched, RunasOutcome};
    use crate::identity::spawn_kernel;
    use std::os::windows::io::AsHandle;

    let owner = Suspended::spawn();
    let adopted = adopt_launched(
        owner.without_terminate_right(),
        SpawnPolicy::SYNC,
        spawn_kernel(HostKernel),
    );
    let Ok(RunasOutcome::Launched { owned, id }) = adopted else {
        panic!("a UAC child is adopted")
    };
    let mut child = crate::child::Child::from_parts(
        owned,
        id,
        Default::default(),
        crate::containment::Attachment::uac_elevated(),
        SpawnPolicy::SYNC,
        Default::default(),
        Default::default(),
    );
    child.armed = false;
    let handle = HANDLE(child.as_handle().as_raw_handle());

    // SAFETY (all three): `child` owns the handle for the call.
    assert_eq!(unsafe { GetProcessId(handle) }, owner.pid);
    assert_eq!(unsafe { WaitForSingleObject(handle, 0) }, WAIT_TIMEOUT);
    let denied = unsafe { TerminateProcess(handle, 1) }.expect_err("a kill through the lent handle");
    assert_eq!(denied.code(), HRESULT::from_win32(ERROR_ACCESS_DENIED.0));
}

// What each handle kind allows: the contract of a kill's refusal and of a failed wait =====

/// Each kind of Windows handle states what its kill may be refused for from the access it was granted:
/// nothing with `PROCESS_TERMINATE`, want of permission without it. Each holds `SYNCHRONIZE`, so none
/// says its wait may fail.
///
/// Mutants: a constructor takes its handle to hold every right, or a granted right for a missing one;
/// a UAC handle says its wait may fail.
#[skuld::test]
fn each_windows_handle_kind_states_what_its_kill_may_be_refused_for_and_that_its_wait_does_not_fail() {
    let owner = Suspended::spawn();
    let kind = |process: WindowsProcess<HostKernel>| {
        assert!(!process.wait_may_fail(), "a child's handle can be waited on");
        process.kill_refusal()
    };
    assert_eq!(
        kind(WindowsProcess::for_child(HostKernel, owner.duplicate(), owner.pid)),
        KillRefusal::Never
    );
    assert_eq!(
        kind(WindowsProcess::for_child(
            HostKernel,
            owner.without_terminate_right(),
            owner.pid
        )),
        KillRefusal::Permission,
        "a child's handle without PROCESS_TERMINATE"
    );
    assert_eq!(
        kind(uac_process(owner.duplicate(), owner.pid)),
        KillRefusal::Never,
        "a UAC handle granted PROCESS_TERMINATE"
    );
    assert_eq!(
        kind(uac_process(owner.without_terminate_right(), owner.pid)),
        KillRefusal::Permission,
        "a UAC handle that was not"
    );
}

/// A kill refused because the child's handle lacks `PROCESS_TERMINATE` is an error, and the child still runs.
///
/// Mutant: `for_child` takes its handle to hold every right, so the refusal reads as the child's exit.
#[skuld::test]
fn a_kill_refused_to_a_childs_handle_without_terminate_is_an_error_and_the_child_runs() {
    use crate::os_process::child::PeekOutcome;
    use crate::os_process::OsProcess as _;

    let owner = Suspended::spawn();
    let child = WindowsProcess::for_child(HostKernel, owner.without_terminate_right(), owner.pid);

    let killed = child.signal(crate::signal::Sig::Kill);

    let Err(crate::error::Error::Io(e)) = &killed else {
        panic!("the refused kill of a running child is an error: {killed:?}");
    };
    assert_eq!(e.raw_os_error(), Some(ERROR_ACCESS_DENIED.0 as i32), "{e:?}");
    assert!(matches!(child.peek(), Ok(PeekOutcome::Running)), "nothing killed it");
}

/// The kill of a `CreateProcess` handle that holds `PROCESS_TERMINATE` is never refused: a refusal for
/// want of permission breaks the contract too. A fake answers the refusal.
///
/// Mutant: `for_child` allows a refusal of permission.
#[cfg(debug_assertions)]
#[skuld::test]
#[should_panic(expected = "never refused")]
fn a_kill_of_a_createprocess_handle_refused_for_permission_breaks_the_contract() {
    let owner = Suspended::spawn();
    let denied = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
    let (child, _fake) = owned(real(owner.duplicate(), owner.pid).signals([Err(denied)]));
    crate::log_capture::install();
    after_a_failed_spawn(child, None, Disposition::Leave, None);
}

/// The same for a UAC elevation's handle that was granted `PROCESS_TERMINATE`.
///
/// Mutant: `for_uac` allows a refusal of permission whatever it was granted.
#[cfg(debug_assertions)]
#[skuld::test]
#[should_panic(expected = "never refused")]
fn a_kill_of_a_uac_handle_granted_terminate_refused_for_permission_breaks_the_contract() {
    let owner = Suspended::spawn();
    let denied = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
    let (child, _fake) = owned(uac(owner.duplicate(), owner.pid).signals([Err(denied)]));
    crate::log_capture::install();
    after_a_failed_spawn(child, None, Disposition::Leave, None);
}

/// A kill of a handle that may be refused for permission (a UAC handle) is refused only for that: any
/// other refusal breaks the contract. A fake answers the refusal.
///
/// Mutant: `assert_contract` does not read the refusal's kind.
#[cfg(debug_assertions)]
#[skuld::test]
#[should_panic(expected = "refused for a reason other than permission")]
fn a_kill_refused_for_another_reason_than_permission_breaks_the_contract() {
    crate::log_capture::install();
    let fake = FakeProcess::new([])
        .with_kill_refusal(KillRefusal::Permission)
        .with_wait_may_fail(false)
        .reaps([ReapAnswer::Exited(ExitRecord::Status(
            std::process::ExitStatus::default(),
        ))])
        .signals([Err(std::io::Error::from(std::io::ErrorKind::Other))]);
    let (child, _fake) = owned(fake);
    after_a_failed_spawn(child, None, Disposition::Leave, None);
}

/// A failed spawn that hands its child back, whose `TerminateProcess` is denied on a live child (a UAC
/// handle), comes back with the child, still running and nothing sent to it, and warns of nothing.
///
/// Mutants: the child is dropped, or reported reaped; the kill is sent anyway (the child exits 1);
/// the teardown warns of the refusal the spawn's error has.
#[skuld::test]
fn a_failed_spawn_teardown_with_a_denied_terminate_hands_the_child_back() {
    let owner = Suspended::spawn();
    let id = owner.id();
    crate::log_capture::install();
    let mark = crate::log_capture::mark();
    let child = OwnedChild::new(
        Box::new(uac_process(owner.without_terminate_right(), owner.pid)),
        Some(report(ElevatedVia::WindowsUac)),
    );

    let (fate, unreaped) = after_a_failed_spawn(child, Some(id), Disposition::HandBack, None);

    assert_eq!(fate, ChildFate::Running { id: Some(id) });
    let unreaped = unreaped.expect("a refused kill under HandBack hands the child back");
    assert_eq!((unreaped.pid(), unreaped.id()), (Some(owner.pid), Some(id)));
    assert_eq!(crate::log_capture::warns_since(mark, ""), Vec::<String>::new());
    // Ends it with code 0, which a process the teardown had killed (code 1) would not report.
    owner.end_with_code_zero()();
    let status = unreaped.wait().expect("wait for the handed-back child");
    assert_eq!(status.code(), Some(0), "nothing was sent to the child: {status:?}");
}

/// What failed in a failed spawn's teardown of `child` (a refused kill, a failed wait), as the
/// `cleanup` of the error the spawn returns, with the child's fate and the child it handed back.
fn failed_spawn_cleanup(child: OwnedChild, id: Option<ProcessId>) -> crate::child::drop_teardown::Torn {
    tear_down_failed_spawn(
        child,
        id,
        Disposition::HandBack,
        SpawnPolicy::SYNC,
        &mut Diagnosis::default(),
    )
}

/// A kill the OS refuses is a failure of the spawn's teardown: it is in the error's `cleanup`, with
/// the refusal's code, beside the fate and the child handed back. The fate names the child, so there is
/// no `detail`; with no identity to name it by, the `detail` has its pid.
///
/// Mutants: the teardown reports the refusal to the log alone; the pid is left out; it is said twice.
#[skuld::test]
fn a_failed_spawn_teardown_with_a_denied_terminate_reports_the_refusal_as_its_cleanup() {
    for identified in [true, false] {
        let owner = Suspended::spawn();
        let id = identified.then(|| owner.id());
        let child = OwnedChild::new(
            Box::new(uac_process(owner.without_terminate_right(), owner.pid)),
            Some(report(ElevatedVia::WindowsUac)),
        );

        let Torn {
            fate,
            unreaped,
            detail,
            cleanup,
            ..
        } = failed_spawn_cleanup(child, id);

        assert_eq!(fate, ChildFate::Running { id });
        let cleanup = cleanup.expect("the refused kill is the teardown's failure");
        assert_eq!(cleanup.iter().len(), 1, "{cleanup:?}");
        assert_eq!(
            crate::error::first_os_code(&**cleanup.first()),
            Some(ERROR_ACCESS_DENIED.0 as i32),
            "{cleanup:?}"
        );
        assert!(
            crate::error::said(&**cleanup.first())
                .starts_with(&crate::error::io_said(format!("killing child {}: ", owner.pid))),
            "{cleanup:?}"
        );
        let unnamed = format!("child {} could not be terminated", owner.pid);
        assert_eq!(detail, Some(unnamed), "identified: {identified}");
        owner.end_with_code_zero()();
        unreaped
            .expect("handed back")
            .wait()
            .expect("wait for the handed-back child");
    }
}

/// A wait that fails after a delivered kill is a failure of the teardown: it is the `cleanup`, and the
/// `detail` names the child, without the failure.
///
/// Mutants: the failed wait is in the clause's text alone; the `detail` says the failure again.
#[skuld::test]
fn a_failed_spawn_teardown_with_a_failed_wait_reports_the_wait_as_its_cleanup() {
    let owner = Suspended::spawn();
    let (child, _fake) = owned(
        real(owner.duplicate(), owner.pid)
            .reaps([ReapAnswer::Err(KIND)])
            .with_wait_may_fail(true),
    );

    let Torn {
        fate,
        unreaped,
        detail,
        cleanup,
        ..
    } = failed_spawn_cleanup(child, None);

    assert_eq!(fate, ChildFate::Killed);
    assert_eq!(
        detail,
        Some(format!("teardown of child {}: the wait failed", owner.pid))
    );
    let cleanup = cleanup.expect("the failed wait is the teardown's failure");
    assert_eq!(cleanup.iter().len(), 1, "{cleanup:?}");
    assert!(
        matches!(&**cleanup.first(), crate::error::Error::Io(e) if e.kind() == KIND)
            && crate::error::said(&**cleanup.first()).starts_with(&crate::error::io_said("waiting for the child: ")),
        "{cleanup:?}"
    );
    drop(unreaped);
}

/// A failed resume whose job's kill landed, and whose wait for the child then fails (which the fake
/// states), hands back the child, killed and uncollected. Its handle sent it nothing, the failed wait is
/// the `cleanup`, and the wait warned once past the policy's threshold.
///
/// Mutants: the child is left and not handed back; the threshold is dropped; the root is killed through
/// its handle too.
#[skuld::test]
fn a_failed_resume_whose_job_kill_landed_and_whose_wait_fails_hands_the_child_back() {
    use crate::containment::windows::fault::{force_next, Step};

    let mut owner = Suspended::spawn();
    let (child, fake) = owned(
        real(owner.duplicate(), owner.pid)
            .reaps([ReapAnswer::Running, ReapAnswer::Err(KIND)])
            .with_wait_may_fail(true),
    );
    crate::log_capture::install();
    let mark = crate::log_capture::mark();
    let _resume = force_next(Step::Resume, ERROR_ACCESS_DENIED.0);
    let failure = crate::containment::windows::attach_job(
        owner.handle().0,
        owner.thread.take().expect("the thread of the suspended child"),
        true,
        crate::identity::spawn_kernel(HostKernel),
    )
    .expect_err("the resume failed");

    let failed = tear_down_after_failed_windows_attach(
        child,
        None,
        failure,
        SpawnPolicy {
            teardown_warn_after: Some(Duration::ZERO),
            ..SpawnPolicy::SYNC
        },
        &mut Diagnosis::default(),
    );

    assert_eq!(fake.signal_calls(), [], "the job's kill is the one kill");
    let SpawnFailure::MayHaveStarted {
        fate,
        unreaped,
        cleanup,
        ..
    } = failed
    else {
        panic!("expected MayHaveStarted: {failed:?}");
    };
    assert_eq!(fate, ChildFate::Killed);
    assert!(unreaped.is_some(), "an uncollected child is handed back");
    let cleanup = cleanup.expect("the failed wait is the cleanup");
    assert_eq!(cleanup.iter().len(), 1, "{cleanup:?}");
    assert!(
        matches!(&**cleanup.first(), crate::error::Error::Io(e) if e.kind() == KIND),
        "{cleanup:?}"
    );
    let slow = crate::log_capture::warns_since(mark, "still waiting");
    assert_eq!(slow.len(), 1, "one warn past the threshold: {slow:?}");
}

/// A teardown that ended the child with no failure has no `cleanup`, and nothing to add to the fate.
///
/// Mutant: an empty list, or the clause at `debug`, is reported where there is nothing.
#[skuld::test]
fn a_failed_spawn_teardown_that_failed_in_nothing_has_no_cleanup() {
    let owner = Suspended::spawn();
    let (child, _fake) = owned(real(owner.duplicate(), owner.pid));

    let Torn {
        fate,
        unreaped,
        detail,
        cleanup,
        ..
    } = failed_spawn_cleanup(child, None);

    assert_eq!(fate, ChildFate::Reaped);
    assert_eq!(detail, None);
    assert!(unreaped.is_none());
    assert!(cleanup.is_none(), "{cleanup:?}");
}

// The drop's teardown =====

/// The kill is delivered and the teardown waits for the exit it started, then answers `Reaped`.
///
/// Mutants: `TerminateProcess` a no-op reporting `Ok` or `ERROR_ACCESS_DENIED`, so the process is
/// ended with code 0 once the wait blocks; the wait after an accepted terminate dropped.
#[skuld::test]
fn a_kill_teardown_of_a_child_waits_for_the_exit_it_started() {
    let owner = Suspended::spawn();
    let (handle, _fake) = handle_over(&owner, HostKernel, |fake| fake);
    // Keeps a no-op terminate from hanging the wait; see `Suspended::end_with_code_zero`.
    let _end = crate::wait::block_probe::on_blocking(owner.end_with_code_zero());
    let torn = handle.tear_down(
        Some(owner.id()),
        Kill {
            disposition: Disposition::Leave,
            need: crate::elevation::front::KillNeed::ThenRoot,
        },
        None,
    );
    assert_eq!(torn.fate(), ChildFate::Reaped, "{torn:?}");
    assert!(
        matches!(torn.said(), Some(Wording::Collected(log::Level::Debug, _))),
        "{torn:?}"
    );
    assert!(handle.exit_seen(), "teardown must wait for the exit it started");
    let outcome = handle.wait(None).expect("wait after teardown");
    let ChildWaitOutcome::Exited(ExitRecord::Status(status)) = outcome else {
        panic!("the reaped child answers its status: {outcome:?}");
    };
    assert_eq!(
        status.code(),
        Some(1),
        "teardown must end it with TerminateProcess(1): {status:?}"
    );
}

/// A UAC handle to a live child: the teardown looks once, never waits, and leaves it running. What it
/// could not do comes back for the caller's one warn.
///
/// Mutants: wait for the exit when the kill is refused; a refusal on a handle without the right
/// reads as the exit; the failed `TerminateProcess` is warned of where it is made, as well as by
/// the caller.
#[skuld::test]
fn a_kill_teardown_never_blocks_on_a_handle_without_terminate() {
    let owner = Suspended::spawn();
    let id = owner.id();
    crate::log_capture::install();
    let mark = crate::log_capture::mark();
    let (child, fake) = owned(uac(owner.without_terminate_right(), owner.pid));
    let handle = child;
    // Ends the owner's process once a wait blocks, so a teardown that waits fails the checks below
    // instead of hanging.
    let _end = crate::wait::block_probe::on_blocking(owner.end_with_code_zero());
    let torn = handle.tear_down(
        Some(id),
        Kill {
            disposition: Disposition::Leave,
            need: crate::elevation::front::KillNeed::ThenRoot,
        },
        None,
    );
    assert_eq!(torn.fate(), ChildFate::Running { id: Some(id) }, "{torn:?}");
    assert!(
        matches!(torn.said(), Some(Wording::Uncollected(text)) if text.contains(&owner.pid.to_string())),
        "{torn:?}"
    );
    assert_eq!(fake.looks(), 1, "teardown looked once and did not wait");
    let warned = crate::log_capture::warns_since(mark, "");
    assert_eq!(
        warned,
        Vec::<String>::new(),
        "the teardown leaves the one warn to its caller"
    );
    assert!(
        matches!(
            handle.wait(Some(crate::wait::now())),
            Ok(ChildWaitOutcome::DeadlinePassed)
        ),
        "nothing ended the child"
    );
}

/// A UAC handle to a child that has exited: its signalled state is the exit, so the child is `Reaped`
/// and nothing is left running.
///
/// Mutant: the teardown reads the refusal by the handle's rights alone, so it leaves a dead child as
/// `Running`.
#[skuld::test]
fn teardown_of_a_handle_without_terminate_to_an_exited_child_reaps_it() {
    let owner = Suspended::spawn();
    let (child, _fake) = owned(uac(owner.without_terminate_right(), owner.pid));
    let handle = child;
    owner.end_with_code_zero()();
    owner.wait_for_exit();
    let torn = handle.tear_down(
        Some(owner.id()),
        Kill {
            disposition: Disposition::Leave,
            need: crate::elevation::front::KillNeed::ThenRoot,
        },
        None,
    );
    assert_eq!(torn.fate(), ChildFate::Reaped, "{torn:?}");
    assert!(
        matches!(torn.said(), Some(Wording::Collected(log::Level::Debug, _))),
        "{torn:?}"
    );
}

/// A child whose exit is under way but not signalled yet, on a handle that holds
/// `PROCESS_TERMINATE`: the refusal is the exit, and the teardown waits for it.
///
/// Mutant: a refusal is the exit only for a signalled process, so the child is left `Running`.
#[skuld::test]
fn teardown_of_an_exiting_unsignalled_child_reaps_it() {
    let owner = Suspended::spawn();
    let kernel = Arc::new(refusing_the_next_terminate());
    let (handle, _fake) = handle_over(&owner, Arc::clone(&kernel), |fake| fake);
    let _end = crate::wait::block_probe::on_blocking(owner.end_with_code_zero());
    let torn = handle.tear_down(
        Some(owner.id()),
        Kill {
            disposition: Disposition::Leave,
            need: crate::elevation::front::KillNeed::ThenRoot,
        },
        None,
    );
    assert!(
        kernel.all_rows_taken(),
        "the kill reached TerminateProcess to be refused"
    );
    assert_eq!(torn.fate(), ChildFate::Reaped, "{torn:?}");
    assert!(
        matches!(torn.said(), Some(Wording::Collected(log::Level::Debug, _))),
        "{torn:?}"
    );
}

/// The kill found the exit under way, so a failed wait still reads `Killed`, as after a delivered kill. One
/// scripted answer, so a second wait would be the real one and fail the count.
///
/// Mutants: a kill that found the exit begun counts as one that reached nothing (`Unknown`); the teardown skips
/// its kill.
#[skuld::test]
fn teardown_of_an_exiting_child_with_a_failed_wait_is_killed() {
    let owner = Suspended::spawn();
    let kernel = Arc::new(refusing_the_next_terminate());
    let (handle, fake) = handle_over(&owner, Arc::clone(&kernel), |fake| fake.reaps([ReapAnswer::Err(KIND)]));
    let torn = handle.tear_down(
        Some(owner.id()),
        Kill {
            disposition: Disposition::Leave,
            need: crate::elevation::front::KillNeed::ThenRoot,
        },
        None,
    );
    assert!(
        kernel.all_rows_taken(),
        "the kill reached TerminateProcess to be refused"
    );
    assert_eq!(torn.fate(), ChildFate::Killed, "{torn:?}");
    assert_eq!(fake.looks(), 1, "the teardown made the wait that failed");
}
