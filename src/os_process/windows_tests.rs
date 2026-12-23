use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
use std::time::Duration;

use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_INVALID_HANDLE, HANDLE};
use windows::Win32::System::Threading::CreateEventW;

use crate::error::Error;
use crate::identity::{refusing_the_next_terminate, FakeKernel, ProcessId};
use crate::os_process::drive::exited_held;
use crate::os_process::{kill, open, open_pid_with, open_with, terminate, Exit, OpenFailure, OsProcess as _, WaitFor};
use crate::signal::{Sent, Sig};
use crate::test_child::live_blocker as blocker;

/// One open: a look, a kill and a wait.
#[skuld::test]
fn one_open_serves_look_signal_and_wait() {
    let (child, _stdin, id) = blocker();
    let p = open(id).unwrap().expect("a live process opens");
    assert!(matches!(p.exited().unwrap(), Exit::Running(WaitFor::Signalled(_))));
    assert!(!exited_held(&*p, Some(Duration::ZERO)).unwrap());
    assert_eq!(p.signal(Sig::Kill).unwrap(), Sent::Delivered);
    assert!(exited_held(&*p, None).unwrap());
    child.wait().unwrap();
}

#[skuld::test]
fn open_with_wrong_start_token_is_none_and_sends_nothing() {
    let (child, _stdin, id) = blocker();
    let other = id.with_other_value();
    assert!(open(other).unwrap().is_none());
    // Still running: the right identity opens and sees no exit.
    let p = open(id).unwrap().expect("the blocker is alive");
    assert!(!exited_held(&*p, Some(Duration::ZERO)).unwrap());
    child.kill().unwrap();
    child.wait().unwrap();
}

/// The open reads the creation time once, from the handle it keeps, so a pid reused before that read
/// opens as the new holder.
///
/// Mutants: "`open_pid` reads the id through one handle and opens another": the open is `Ok(None)`
/// while a process holds the pid, or the process holds a handle the id was not read from.
#[skuld::test]
fn open_pid_opens_the_holder_its_one_handle_names() {
    let (child, _stdin, id) = blocker();
    let holder = id.with_other_value();
    let kernel = FakeKernel::new().on_creation_token(Ok(holder.key()));
    let (opened, process) = open_pid_with(&kernel, id.pid())
        .map_err(OpenFailure::into_open_error)
        .expect("the open is not an error")
        .expect("a process holds the pid");
    assert_eq!(opened, holder);
    assert_eq!(
        kernel.creation_token_handles(),
        [process.os_handle().as_raw_handle() as isize],
        "the id is read once, from the handle the process holds"
    );
    assert!(kernel.all_rows_taken());
    child.kill().unwrap();
    child.wait().unwrap();
}

/// A pid whose creation time cannot be read from the handle the open holds is `Unassessable`,
/// naming the pid, with the OS error as its source: a process holds the pid, so it is not gone.
///
/// Mutant: the failed read is `Ok(None)`.
#[skuld::test]
fn open_pid_of_a_pid_whose_creation_time_is_refused_is_unassessable() {
    use windows::core::HRESULT;

    let (child, _stdin, id) = blocker();
    let kernel = FakeKernel::new().on_creation_token(Err(HRESULT::from_win32(ERROR_ACCESS_DENIED.0)));
    let result = open_pid_with(&kernel, id.pid())
        .map_err(OpenFailure::into_open_error)
        .map(|opened| opened.map(|(id, _)| id));
    let Err(error @ Error::Unassessable { .. }) = result else {
        panic!("a refused read of a held pid is Unassessable, got {result:?}");
    };
    assert!(
        error.to_string().contains(&format!("pid {}", id.pid())),
        "the error names the pid: {error}"
    );
    assert_eq!(
        crate::error::first_os_code(&error),
        Some(ERROR_ACCESS_DENIED.0 as i32),
        "{error:?}"
    );
    assert!(kernel.all_rows_taken());
    child.kill().unwrap();
    child.wait().unwrap();
}

#[skuld::test]
fn exited_before_first_look_returns_true() {
    let (child, _stdin, id) = blocker();
    let p = open(id).unwrap().expect("a live process opens");
    child.kill().unwrap();
    // `TerminateProcess` returns before the process object is signalled; the child's own wait is
    // the barrier.
    child.wait().unwrap();
    assert!(exited_held(&*p, Some(Duration::ZERO)).unwrap());
}

/// Mutant: a refused `TerminateProcess` on an exited process is an error, or a kill of an exited
/// process whose handle is still held by its owner fails.
#[skuld::test]
fn kill_after_exit_is_ok() {
    let (child, _stdin, id) = blocker();
    child.kill().unwrap();
    child.wait().unwrap();
    let p = open(id)
        .unwrap()
        .expect("an exited process whose owner holds its handle opens");
    kill(&*p).expect("killing an exited process is success");
}

#[skuld::test]
fn signal_after_exit_is_exited() {
    let (child, _stdin, id) = blocker();
    let p = open(id).unwrap().expect("a live process opens");
    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!(p.signal(Sig::Kill).unwrap(), Sent::Exited);
}

#[skuld::test]
fn kill_ends_the_process() {
    let (child, _stdin, id) = blocker();
    let p = open(id).unwrap().expect("a live process opens");
    kill(&*p).unwrap();
    let status = child.wait().unwrap();
    assert!(
        !status.success(),
        "a killed blocker does not exit by itself: {status:?}"
    );
}

/// Windows has no graceful per-process signal, so a held process refuses it too: `Unsupported`, and
/// the process is untouched.
#[skuld::test]
fn terminate_of_a_windows_held_process_is_unsupported() {
    let (child, _stdin, id) = blocker();
    let p = open(id).unwrap().expect("a live process opens");
    let err = terminate(&*p).expect_err("Windows has no graceful per-process signal");
    assert!(matches!(err, Error::Unsupported { .. }), "{err:?}");
    assert!(!exited_held(&*p, Some(Duration::ZERO)).unwrap());
    child.kill().unwrap();
    child.wait().unwrap();
}

/// Mutant: a look hands out some other handle to wait on.
#[skuld::test]
fn the_wait_is_on_the_opened_process_handle() {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::Threading::GetProcessId;

    let (child, _stdin, id) = blocker();
    let p = open(id).unwrap().expect("a live process opens");
    match p.exited().unwrap() {
        // SAFETY: `h` is the live process handle `p` owns.
        Exit::Running(WaitFor::Signalled(h)) => {
            assert_eq!(unsafe { GetProcessId(HANDLE(h.as_raw_handle())) }, id.pid())
        }
        other => panic!("a live process reads Running(Signalled): {other:?}"),
    }
    child.kill().unwrap();
    child.wait().unwrap();
}

/// A `TerminateProcess` failure that is not a refusal by an exiting process is `Io` with the plain
/// Win32 code. An event is a real handle that is not a process, so `TerminateProcess` on it fails
/// with `ERROR_INVALID_HANDLE`.
///
/// Mutant: `signal` converts with `.into()`, so the code is `0x80070006`.
#[skuld::test]
fn signal_failure_carries_the_win32_code() {
    use windows::Win32::Foundation::ERROR_INVALID_HANDLE;

    let p = super::WindowsProcess::for_child(
        crate::identity::HostKernel,
        super::test_event::new_test_event().expect("create an event handle"),
        std::process::id(),
    );
    let err = p.signal(Sig::Kill).expect_err("an event cannot be terminated");
    let Error::Io(io) = err else {
        panic!("expected Io, got {err:?}");
    };
    assert_eq!(io.raw_os_error(), Some(ERROR_INVALID_HANDLE.0 as i32), "{io:?}");
}

/// A Windows box owns the kernel it was built with, lends it, and lets it go with the box: the test's
/// own handle on the kernel is the only one left once the box is dropped.
///
/// Mutant: the box drops its kernel at construction, or keeps it past its drop.
#[skuld::test]
fn a_windows_child_owns_the_kernel_it_was_built_with() {
    use std::sync::Arc;

    use crate::identity::Kernel;
    use crate::os_process::child::OsChild as _;

    let kernel = Arc::new(FakeKernel::new());
    let p = super::WindowsProcess::for_child(
        Arc::clone(&kernel),
        super::test_event::new_test_event().expect("create an event handle"),
        std::process::id(),
    );
    assert_eq!(Arc::strong_count(&kernel), 2, "the box owns a handle on the kernel");
    let _lent: &dyn Kernel = p.kernel();
    drop(p);
    assert_eq!(Arc::strong_count(&kernel), 1, "dropping the box releases the kernel");
}

/// A UAC handle whose access cannot be read is taken to hold `SYNCHRONIZE` and no more, so a
/// refused kill of its live child is a refusal of permission ([`KillRefusal::Permission`], which
/// `each_windows_handle_kind_states_what_its_kill_may_be_refused_for` states for a handle without
/// `PROCESS_TERMINATE`): an error, never an exit.
///
/// Mutant: the unreadable access is taken for every right (`PROCESS_ALL_ACCESS`), so a refused kill
/// breaks the contract instead of reporting it.
#[skuld::test]
fn a_uac_handle_whose_access_cannot_be_read_is_taken_to_hold_synchronize_only() {
    use windows::Win32::System::Threading::PROCESS_SYNCHRONIZE;

    let granted = super::access_of_uac_read(Err::<u32, _>(std::io::Error::other("unreadable")));
    assert_eq!(granted, PROCESS_SYNCHRONIZE);
}

/// A UAC handle that was read as not granted `SYNCHRONIZE` cannot be waited on, which its owner's
/// waits and looks depend on: a breach of the contract.
///
/// Mutant: the read access is passed on whatever it holds.
#[cfg(debug_assertions)]
#[skuld::test]
#[should_panic(expected = "holds SYNCHRONIZE")]
fn a_uac_handle_read_without_synchronize_breaks_the_contract() {
    use windows::Win32::System::Threading::PROCESS_TERMINATE;
    super::access_of_uac_read(Ok::<_, std::io::Error>(PROCESS_TERMINATE.0));
}

/// A UAC handle read as holding `SYNCHRONIZE` keeps the access it was read as.
#[skuld::test]
fn a_uac_handle_keeps_the_access_it_was_read_as() {
    use windows::Win32::System::Threading::{PROCESS_SYNCHRONIZE, PROCESS_TERMINATE};
    let read = PROCESS_SYNCHRONIZE.0 | PROCESS_TERMINATE.0;
    assert_eq!(super::access_of_uac_read(Ok::<_, std::io::Error>(read)).0, read);
}

/// A kill of a process that is exiting but not yet signalled is `Ok`; the `FakeKernel`'s terminate
/// row refuses and the process stays alive.
///
/// Mutant: a refusal is success only once the process reads signalled, so this one is `Err(Io)`.
#[skuld::test]
fn kill_of_a_process_that_is_exiting_but_not_signalled_is_ok() {
    let (child, _stdin, id) = blocker();
    // The open reads the handle's token through the kernel.
    let kernel = std::sync::Arc::new(refusing_the_next_terminate().on_creation_token(Ok(id.key())));
    let p = open_with(std::sync::Arc::clone(&kernel), id)
        .map_err(OpenFailure::into_open_error)
        .unwrap()
        .expect("a live process opens");
    let result = kill(&*p);
    // The row sent no terminate: end the fixture before asserting.
    child.kill().expect("end the fixture");
    child.wait().expect("reap the fixture");

    assert!(
        kernel.all_rows_taken(),
        "the kill reached TerminateProcess to be refused"
    );
    result.expect("a refusal on an exiting process is not a failed kill");
}

/// A refused kill through a handle without `PROCESS_TERMINATE`, when whether the exit has begun cannot be read
/// either, is the refusal, of its own kind and with its code, and says that the read failed and how.
///
/// Mutants: the failed read is taken for an exit that has begun; it is the error; it is left out.
#[skuld::test]
fn a_refused_kill_whose_exit_read_failed_is_the_refusal_with_the_reads_failure() {
    use std::os::windows::io::{FromRawHandle as _, OwnedHandle};

    use windows::Win32::Foundation::ERROR_INVALID_HANDLE;
    use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE};

    let (child, _stdin, id) = blocker();
    let rights = PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION;
    // SAFETY: `child` pins the pid, so the open names it.
    let limited = unsafe { OpenProcess(rights, false, id.pid()) }.expect("open without PROCESS_TERMINATE");
    // SAFETY: a fresh handle that nothing else owns.
    let limited = unsafe { OwnedHandle::from_raw_handle(limited.0) };
    let unread = windows::core::HRESULT::from_win32(ERROR_INVALID_HANDLE.0);
    let kernel = std::sync::Arc::new(refusing_the_next_terminate().on_exit_begun(Err(unread)));
    let process = super::WindowsProcess::for_uac(std::sync::Arc::clone(&kernel), limited, Some(id.pid()));
    let result = kill(&process);
    child.kill().expect("end the fixture");
    child.wait().expect("reap the fixture");

    assert!(kernel.all_rows_taken(), "the exit was read");
    let Err(failed @ Error::Io(refused)) = &result else {
        panic!("the kill was refused: {result:?}")
    };
    assert_eq!(refused.kind(), std::io::ErrorKind::PermissionDenied, "{refused:?}");
    assert_eq!(
        crate::error::first_os_code(failed),
        Some(ERROR_ACCESS_DENIED.0 as i32),
        "{refused:?}"
    );
    let text = refused.to_string();
    let read = std::io::Error::from_raw_os_error(ERROR_INVALID_HANDLE.0 as i32).to_string();
    assert!(
        text.contains("whether the process's exit had begun could not be read") && text.contains(&read),
        "{text}"
    );
}

// The access rule =====

/// The `Io` error of `ERROR_ACCESS_DENIED` that a refused look or kill carries.
fn assert_access_denied<T: std::fmt::Debug>(result: Result<T, Error>, what: &str) {
    let Err(Error::Io(io)) = result else {
        panic!("{what} must be Io(ERROR_ACCESS_DENIED), got {result:?}");
    };
    assert_eq!(io.raw_os_error(), Some(ERROR_ACCESS_DENIED.0 as i32), "{what}: {io:?}");
}

/// QUERY alone: no `SYNCHRONIZE`, so a look reads the exit code. A running process cannot be told
/// from exit code 259, so the look is refused. Any other code says that the exit has begun, not that
/// it has finished: the look counts as an exit where the question is whether it runs, and a driven look is
/// refused.
///
/// Mutants: a look without `SYNCHRONIZE` reads `STILL_ACTIVE` as running, or as an exit; the exit code
/// proves the end; `has_exited` is false for a begun exit.
#[skuld::test]
fn a_look_without_synchronize_reads_the_exit_code() {
    let Some(done) = crate::test_own_process::own_process(
        crate::test_own_process::test_path!(a_look_without_synchronize_reads_the_exit_code),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let child = crate::identity::windows_fixture::spawn_query_only(&done);
    let id =
        crate::identity::windows_identity_from_handle_result(&crate::identity::HostKernel, child.handle(), child.pid())
            .expect("the owned handle always yields an identity");
    let p = open(id).unwrap().expect("a live process opens with QUERY alone");
    assert_access_denied(p.exited(), "a look at a running process");
    assert_access_denied(
        exited_held(&*p, Some(Duration::ZERO)),
        "a driven look at a running process",
    );
    child.terminate();
    assert!(
        matches!(p.exited().unwrap(), Exit::Begun(_)),
        "an exit code proves only that the exit has begun"
    );
    assert!(crate::os_process::has_exited(&*p).unwrap(), "its exit has begun");
    assert_access_denied(
        exited_held(&*p, Some(Duration::ZERO)),
        "a driven look at a terminated process",
    );
}

/// A kill refused for lack of `PROCESS_TERMINATE` on a live process is the OS's denial, as `Io`,
/// and kills nothing.
///
/// Mutant: the refusal reads as an exit (`Gone`), or as `Unassessable`.
#[skuld::test]
fn kill_of_a_live_process_without_terminate_is_io_access_denied() {
    let Some(done) = crate::test_own_process::own_process(
        crate::test_own_process::test_path!(kill_of_a_live_process_without_terminate_is_io_access_denied),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let child = crate::identity::windows_fixture::spawn_query_only(&done);
    let id =
        crate::identity::windows_identity_from_handle_result(&crate::identity::HostKernel, child.handle(), child.pid())
            .expect("the owned handle always yields an identity");
    let p = open(id).unwrap().expect("a live process opens with QUERY alone");
    assert_access_denied(p.signal(Sig::Kill), "a kill without PROCESS_TERMINATE");
    assert!(child.is_running(), "nothing killed it");
}

// Win32 codes of failures =====
//
// Each site converts a `windows::core::Error` to an `io::Error`. A bare `.into()` keeps the
// HRESULT (`0x8007xxxx`) where std reports the Win32 code, so each test drives the failing call
// and asserts the code.

/// An event handle: a real handle that is not a process, so `GetProcessTimes` and
/// `TerminateProcess` on it fail with `ERROR_INVALID_HANDLE`.
fn event_handle() -> OwnedHandle {
    // SAFETY: creating an unnamed event has no preconditions.
    let event = unsafe { CreateEventW(None, true, false, None) }.expect("create an event handle");
    // SAFETY: the event was just created and nothing else owns it.
    unsafe { OwnedHandle::from_raw_handle(event.0 as _) }
}

/// An identity that cannot be read from the held handle is `Unassessable` with the plain Win32
/// code, through `open_verified`'s `holds_process`.
///
/// Mutant: `holds_process` converts with `.into()`, so the source's code is `0x80070006`.
#[skuld::test]
fn holds_process_of_an_unreadable_handle_carries_the_win32_code() {
    let event = event_handle();
    let err = super::holds_process(
        &crate::identity::HostKernel,
        HANDLE(event.as_raw_handle()),
        ProcessId::current(),
    )
    .expect_err("an event has no creation time");
    let crate::error::Error::Unassessable { source, .. } = err else {
        panic!("expected Unassessable, got {err:?}");
    };
    let io = source.expect("the OS error is preserved");
    assert_eq!(
        crate::error::first_os_code(&io),
        Some(ERROR_INVALID_HANDLE.0 as i32),
        "{io:?}"
    );
}

/// `open_verified` on a live process we may not open is `Unassessable` with the plain Win32 code of
/// its own open, which asks for each set of rights once. Needs the DACL fixture, which creates a Job
/// Object: CI only.
///
/// Mutants: the `Opened::Denied` arm of `open_verified` converts with `.into()`, so the code is
/// `0x80070005`; it opens the process again (a liveness look) before answering, so a set of rights
/// the process just refused is asked for a second time.
#[skuld::test]
fn open_verified_of_an_access_denied_live_process_answers_its_own_refusal() {
    let Some(done) = crate::test_own_process::own_process(
        crate::test_own_process::test_path!(open_verified_of_an_access_denied_live_process_answers_its_own_refusal),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    crate::log_capture::install();
    let mut opens = Vec::new();
    let io = denied_open_source(&done, |id| {
        let mark = crate::log_capture::mark();
        let result = super::open_verified(&crate::identity::HostKernel, id).map(|_| ());
        opens = crate::log_capture::records_since_on_current_thread(mark, &format!("OpenProcess({}, ", id.pid()));
        result
    });
    assert_eq!(io.raw_os_error(), Some(ERROR_ACCESS_DENIED.0 as i32), "{io:?}");
    // `open_classified` logs each refused open with its mask.
    let masks: Vec<&str> = opens
        .iter()
        .map(|(_, text)| text.split(") failed").next().expect("split yields a first part"))
        .collect();
    assert!(!masks.is_empty(), "the refused opens are logged");
    let distinct: std::collections::HashSet<&str> = masks.iter().copied().collect();
    assert_eq!(
        distinct.len(),
        masks.len(),
        "a refused mask is asked for again: {masks:#?}"
    );
}

/// The `Unassessable` source of a refused open of the unkillable fixture, which `call` runs `id`
/// through. Needs the DACL fixture, which creates a Job Object: CI only.
fn denied_open_source(
    done: &crate::test_own_process::Completion,
    call: impl FnOnce(ProcessId) -> Result<(), crate::error::Error>,
) -> std::io::Error {
    let child = crate::identity::windows_fixture::spawn_unkillable(done);
    let id =
        crate::identity::windows_identity_from_handle_result(&crate::identity::HostKernel, child.handle(), child.pid())
            .expect("the owned handle always yields an identity");
    assert!(child.is_running(), "precondition: the subject must be live");
    let err = call(id).expect_err("an unopenable live process is not 'gone'");
    let crate::error::Error::Unassessable { source, .. } = err else {
        panic!("expected Unassessable, got {err:?}");
    };
    let Some(crate::error::Error::Io(os)) = source.map(|source| std::sync::Arc::try_unwrap(source).expect("one owner"))
    else {
        panic!("the OS error is preserved");
    };
    os
}

// OsChild =====

/// A running child has no exit record: a peek says so, and consumes nothing.
#[skuld::test]
fn peek_of_a_running_child_is_running() {
    use crate::os_process::child::{adopted_blocker, PeekOutcome, TryObserveOutcome};
    let (os, _id, _stdin) = adopted_blocker();
    assert_eq!(os.peek().unwrap(), PeekOutcome::Running);
    os.signal(Sig::Kill).unwrap();
    assert!(exited_held(&*os, None).unwrap());
    assert!(matches!(os.try_observe().unwrap(), TryObserveOutcome::Exited(_)));
}

/// A look at a running child hands out the process handle to wait on.
#[skuld::test]
fn try_observe_of_a_running_child_waits_on_the_handle() {
    use crate::os_process::child::{adopted_blocker, TryObserveOutcome};
    let (os, _id, _stdin) = adopted_blocker();
    assert!(matches!(
        os.try_observe().unwrap(),
        TryObserveOutcome::Running(WaitFor::Signalled(_))
    ));
    os.signal(Sig::Kill).unwrap();
    assert!(exited_held(&*os, None).unwrap());
}

/// A look at an exited child reads its exit code.
///
/// Mutant: the look answers `Running` for a signalled handle, or reads the code of another process.
#[skuld::test]
fn try_observe_of_an_exited_child_reads_the_exit_code() {
    use crate::os_process::child::{adopted_blocker, ExitRecord, TryObserveOutcome};
    let (os, _id, _stdin) = adopted_blocker();
    os.signal(Sig::Kill).unwrap();
    assert!(exited_held(&*os, None).unwrap());
    let TryObserveOutcome::Exited(ExitRecord::Status(status)) = os.try_observe().unwrap() else {
        panic!("an exited child is seen to have exited");
    };
    // The code the kill's `TerminateProcess` ended the child with.
    assert_eq!(status.code(), Some(crate::identity::WINDOWS_TERMINATE_EXIT_CODE as i32));
}
