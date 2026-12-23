//! The proxy's own sequence (Windows): attach to the target's console, send the event to that whole
//! console, and answer. The console calls go through [`Console`]. Their order is the measured one: a call
//! moved, added or dropped is a different measurement.
//!
//! 1. Open the target by its identity (pid and key; [`Process::open`]) and hold the handle until the
//!    process ends, which pins the pid: a pid the caller read and that was reissued since is
//!    [`ProxyAnswer::TargetGone`], one that cannot be opened or read to check fails the step
//!    [`Step::OpenTarget`].
//! 2. `FreeConsole`, for a proxy that was started with a console: a process attached to one cannot
//!    attach to another.
//! 3. `AttachConsole(target)`. A refusal is answered by its error ([`answer_for_failed_attach`]); one with no
//!    answer fails the step [`Step::AttachConsole`].
//! 4. A handler routine, installed first after the attach, so that a control event between the
//!    attach and the generate does not end the proxy by the default handler (this order ran green on
//!    both Windows CI lanes). It signals an event object when the requested event arrives, and
//!    answers every other control event as handled. For the console's close and shutdown it must
//!    not return (Windows ends the process then): it tells the main thread and blocks, and the main
//!    thread answers and exits. A logoff is handled and otherwise ignored, because Microsoft's
//!    documentation says it does not name the user who logs off and that services receive it, and
//!    the proxy's main use is in session 0 under a service; this follows the documentation and was
//!    not measured in a session-0 proxy.
//! 5. For Ctrl+C, `SetConsoleCtrlHandler(NULL, FALSE)`: a process that inherited "Ctrl+C is
//!    ignored" would never see its own copy of the event.
//! 6. The caller-console check: if the attached console's process list holds the caller, nothing is
//!    sent.
//! 7. The event object is reset, so a control event that arrived since step 4 is not taken for the
//!    proxy's own copy.
//! 8. `GenerateConsoleCtrlEvent(event, 0)`, which reaches every process on the console, this one
//!    included. A close seen before the call sends nothing ([`Step::ConsoleClosing`]); one that
//!    races the call is answered [`ProxyAnswer::Unconfirmed`] by the wait.
//! 9. A wait, with no cap, for the routine to see this process's own copy: only then has the console
//!    host handed the event out, so only then may the console be left. The wait also ends when the
//!    console closes. A closed console is [`ProxyAnswer::Unconfirmed`]; a failed wait exits with the cause
//!    [`Step::WaitForOwnCopy`]. Measured on CI, on both Windows architectures, for both events, with one other
//!    process on a hidden console: the proxy saw its own copy and answered `Sent` in 2600 of 2600 runs,
//!    at the speed of the control (a handler that returns at once), while that process was in a handler
//!    that never returns (200 runs), had every thread suspended (200), was stopped under a debugger
//!    (400), or exited as the event was generated (1600). So another process on the console did not
//!    keep the proxy from seeing its own copy in those states. Not measured: a process frozen by a job
//!    or created suspended, a handler blocked in a close event, several such processes at once, a
//!    Windows Terminal console, a session-0 console.
//! 10. `FreeConsole`; the answer.
//!
//! Residual: a control event from another source while the proxy is attached can end it or be taken
//! for its own copy; the caller then gets no answer or an early one, never a false `Sent` for an
//! event that was not generated.

use windows::core::HRESULT;
use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_INVALID_HANDLE, ERROR_INVALID_PARAMETER};

use super::console::{Console, WaitOutcome, WatchError};
use super::protocol::{Cause, CtrlEvent, ProxyAnswer, ProxyArgs, ProxyExit, Step};
use crate::error::{win32_io_error, Error, RecordErrorKind};
use crate::identity::{Platform, ProcessId, ProcessIdRecord, RECORD_VERSION};
use crate::process::Process;
use crate::role;

/// Runs the sequence for `args` over `console` and returns what the proxy exits with: its answer, and for a
/// failed step the [`Cause`] that carries the step and the Win32 error.
pub(crate) fn run(console: &dyn Console, args: &ProxyArgs) -> ProxyExit {
    match send(console, args) {
        Ok(()) => ProxyAnswer::Sent.into(),
        Err(exit) => exit,
    }
}

fn send(console: &dyn Console, args: &ProxyArgs) -> Result<(), ProxyExit> {
    let _target = open_target(args)?;
    // Fails with `ERROR_INVALID_HANDLE` for a process with no console, which is the usual proxy; any
    // other failure leaves the proxy attached, and the attach below would be refused for that.
    if let Err(e) = console.free() {
        if e.code() != HRESULT::from_win32(ERROR_INVALID_HANDLE.0) {
            return Err(failed(Step::FreeConsole, "FreeConsole before the attach", e).into());
        }
    }
    let _attached = Attached::attach(console, args.target)?;
    let watch = console.watch(args.event).map_err(|e| match e {
        WatchError::CreateEvent(e) => failed(Step::CreateEvent, "CreateEventW", e),
        WatchError::InstallHandler(e) => failed(Step::InstallHandler, "installing the handler routine", e),
    })?;
    if args.event == CtrlEvent::CtrlC {
        console
            .reenable_ctrl_c()
            .map_err(|e| failed(Step::ReenableCtrlC, "re-enabling Ctrl+C", e))?;
    }
    let holds = console.holds(args.caller).map_err(|e| {
        role::line(
            role::PROXY,
            format_args!("reading the console's process list failed: {e}"),
        );
        Cause::new(Step::ConsoleProcessList, e.raw_os_error())
    })?;
    if holds {
        return Err(ProxyAnswer::ConsoleIsCallers.into());
    }
    watch
        .forget_own_copy()
        .map_err(|e| failed(Step::ResetEvent, "ResetEvent", e))?;
    if watch.closing() {
        return Err(Cause::new(Step::ConsoleClosing, None).into());
    }
    console
        .generate(args.event)
        .map_err(|e| failed(Step::Generate, "GenerateConsoleCtrlEvent", e))?;
    match watch.wait() {
        WaitOutcome::OwnCopy => Ok(()),
        WaitOutcome::ConsoleClosed => Err(ProxyAnswer::Unconfirmed.into()),
        WaitOutcome::Failed(e) => {
            role::line(role::PROXY, format_args!("WaitForMultipleObjects failed: {e}"));
            Err(Cause::new(Step::WaitForOwnCopy, e.raw_os_error()).into())
        }
        WaitOutcome::Unexpected(value) => {
            role::line(role::PROXY, format_args!("WaitForMultipleObjects returned {value:?}"));
            Err(Cause::new(Step::WaitForOwnCopy, None).into())
        }
    }
}

/// The cause of a failed `what`, a call of `step`: says so on standard error and carries the Win32 code of `e`.
/// Every site whose failure is a `windows::core::Error` builds its cause here, so the code is the `io::Error` one
/// ([`win32_io_error`]) and never the raw HRESULT, which no 16-bit code could hold.
fn failed(step: Step, what: impl std::fmt::Display, e: windows::core::Error) -> Cause {
    role::line(role::PROXY, format_args!("{what} failed: {e}"));
    Cause::new(step, win32_io_error(e).raw_os_error())
}

/// Opens the process `args` names by its identity and holds it, so its pid stays its own.
fn open_target(args: &ProxyArgs) -> Result<Process, ProxyExit> {
    let record = ProcessIdRecord {
        version: RECORD_VERSION,
        platform: Platform::Windows,
        pid: args.target,
        token: args.target_key,
        boot_id: None,
        pid_ns: None,
        token_kind: None,
    };
    let id = match ProcessId::try_from(&record) {
        Ok(id) => id,
        // Pid 0 names no process.
        Err(Error::IdentityRecord {
            kind: RecordErrorKind::InvalidPid,
            ..
        }) => return Err(ProxyAnswer::TargetGone.into()),
        Err(e) => {
            debug_assert!(
                false,
                "a Windows record of this version is refused only for its pid: {e}"
            );
            role::line(role::PROXY, format_args!("the target's identity is refused: {e}"));
            return Err(Cause::new(Step::TargetIdentity, crate::error::first_os_code(&e)).into());
        }
    };
    match Process::open(id) {
        Ok(Some(target)) => Ok(target),
        Ok(None) => Err(ProxyAnswer::TargetGone.into()),
        Err(e) => {
            role::line(
                role::PROXY,
                format_args!(
                    "the target cannot be opened or its identity read: {}",
                    crate::error::Report(&e)
                ),
            );
            Err(Cause::new(Step::OpenTarget, crate::error::first_os_code(&e)).into())
        }
    }
}

/// The answer to a refused `AttachConsole`, by its error. Measured: no console, a GUI program, a
/// `DETACHED_PROCESS` child and a child that has not set its console up yet are 6; an exited process
/// whose handle is still held is 5; a pid no process has is 87. Any other error is a refusal that
/// sent nothing, which has no answer (`None`): it fails a step.
pub(super) fn answer_for_failed_attach(code: HRESULT) -> Option<ProxyAnswer> {
    if code == HRESULT::from_win32(ERROR_INVALID_HANDLE.0) {
        Some(ProxyAnswer::TargetHasNoConsole)
    } else if code == HRESULT::from_win32(ERROR_ACCESS_DENIED.0) {
        Some(ProxyAnswer::AttachDenied)
    } else if code == HRESULT::from_win32(ERROR_INVALID_PARAMETER.0) {
        Some(ProxyAnswer::TargetGone)
    } else {
        None
    }
}

/// This process's attachment to the target's console, until dropped.
struct Attached<'c> {
    console: &'c dyn Console,
}

impl<'c> Attached<'c> {
    /// Attaches once: a second try would race the target's own console setup, and the answer is
    /// the caller's to act on.
    fn attach(console: &'c dyn Console, target: u32) -> Result<Attached<'c>, ProxyExit> {
        match console.attach(target) {
            Ok(()) => Ok(Attached { console }),
            Err(e) => match answer_for_failed_attach(e.code()) {
                Some(answer) => Err(answer.into()),
                None => Err(failed(Step::AttachConsole, format_args!("AttachConsole({target})"), e).into()),
            },
        }
    }
}

impl Drop for Attached<'_> {
    fn drop(&mut self) {
        // A failure leaves nothing to do but say so: the process exits next.
        if let Err(e) = self.console.free() {
            role::line(role::PROXY, format_args!("FreeConsole after the answer failed: {e}"));
        }
    }
}

#[cfg(test)]
#[path = "run_tests.rs"]
mod run_tests;
