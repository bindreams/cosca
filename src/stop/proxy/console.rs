//! The console calls of the proxy's sequence ([`super::run`]), one method each.

use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, Ordering};

use windows::core::{Result, BOOL};
use windows::Win32::Foundation::{SetLastError, HANDLE, WAIT_EVENT, WAIT_FAILED, WAIT_OBJECT_0, WIN32_ERROR};
use windows::Win32::System::Console::{
    AttachConsole, FreeConsole, GenerateConsoleCtrlEvent, GetConsoleProcessList, SetConsoleCtrlHandler,
    CTRL_BREAK_EVENT, CTRL_CLOSE_EVENT, CTRL_C_EVENT, CTRL_SHUTDOWN_EVENT,
};
use windows::Win32::System::Threading::{CreateEventW, ResetEvent, SetEvent, WaitForMultipleObjects, INFINITE};

use super::protocol::CtrlEvent;
use crate::role;

#[cfg(test)]
pub(crate) mod fake;

/// What the proxy asks of the console it sends the event to.
pub(crate) trait Console {
    /// `FreeConsole`: leaves the console this process is attached to.
    fn free(&self) -> Result<()>;

    /// `AttachConsole(target)`.
    fn attach(&self, target: u32) -> Result<()>;

    /// Installs the handler routine, which from then on handles every control event, notes this process's own
    /// copy of `event` and notes the console closing. Called once.
    fn watch(&self, event: CtrlEvent) -> std::result::Result<Box<dyn Watched + '_>, WatchError>;

    /// `SetConsoleCtrlHandler(NULL, FALSE)`: undoes an inherited "Ctrl+C is ignored".
    fn reenable_ctrl_c(&self) -> Result<()>;

    /// Whether the attached console's process list holds `pid`.
    fn holds(&self, pid: u32) -> std::io::Result<bool>;

    /// `GenerateConsoleCtrlEvent(event, 0)`: to every process on the attached console, this one included. A
    /// failed call generated nothing.
    fn generate(&self, event: CtrlEvent) -> Result<()>;
}

/// What the handler routine [`Console::watch`] installed has noted.
pub(crate) trait Watched {
    /// Drops an own copy the routine has noted, so that a control event which arrived since
    /// [`Console::watch`] does not pass for it.
    fn forget_own_copy(&self) -> Result<()>;

    /// Whether the routine has seen the console close.
    fn closing(&self) -> bool;

    /// Waits, with no cap, until the routine has noted this process's own copy or the console closing.
    fn wait(&self) -> WaitOutcome;
}

/// The part of [`Console::watch`] that failed.
#[derive(Debug)]
pub(crate) enum WatchError {
    /// `CreateEventW`, for either event object the routine signals.
    CreateEvent(windows::core::Error),
    /// `SetConsoleCtrlHandler`, for the routine.
    InstallHandler(windows::core::Error),
}

/// How [`Watched::wait`] ended.
#[derive(Debug)]
pub(crate) enum WaitOutcome {
    /// The routine saw this process's own copy of the event. It wins over a close seen as well.
    OwnCopy,
    /// The console closed first.
    ConsoleClosed,
    Failed(std::io::Error),
    /// The wait returned a value that is no result of it.
    Unexpected(WAIT_EVENT),
}

/// The console calls, made. One per process: the handler routine's state is static.
pub(crate) struct HostConsole;

impl Console for HostConsole {
    fn free(&self) -> Result<()> {
        // SAFETY: no preconditions.
        unsafe { FreeConsole() }
    }

    fn attach(&self, target: u32) -> Result<()> {
        // SAFETY: no preconditions.
        unsafe { AttachConsole(target) }
    }

    fn watch(&self, event: CtrlEvent) -> std::result::Result<Box<dyn Watched + '_>, WatchError> {
        let watch = Watch::new(event).map_err(WatchError::CreateEvent)?;
        // SAFETY: `routine` is an `extern "system"` handler that never unwinds.
        unsafe { SetConsoleCtrlHandler(Some(routine), true) }.map_err(WatchError::InstallHandler)?;
        Ok(Box::new(watch))
    }

    fn reenable_ctrl_c(&self) -> Result<()> {
        // SAFETY: no preconditions.
        unsafe { SetConsoleCtrlHandler(None, false) }
    }

    fn holds(&self, pid: u32) -> std::io::Result<bool> {
        console_holds(pid)
    }

    fn generate(&self, event: CtrlEvent) -> Result<()> {
        // SAFETY: no preconditions; group 0 is every process on the attached console.
        unsafe { GenerateConsoleCtrlEvent(win32_event(event), 0) }
    }
}

fn win32_event(event: CtrlEvent) -> u32 {
    match event {
        CtrlEvent::CtrlC => CTRL_C_EVENT,
        CtrlEvent::CtrlBreak => CTRL_BREAK_EVENT,
    }
}

/// Whether the attached console's process list holds `pid`. An error: the list cannot be read (the
/// call answers 0, though this process is on the console it attached to).
pub(crate) fn console_holds(pid: u32) -> std::io::Result<bool> {
    // Grown to the count the API reports: a buffer too small gets the required count back unfilled.
    let mut list = vec![0u32; 16];
    loop {
        // SAFETY: `list` is a valid writable slice. The last error is cleared first, so that a zero
        // return reads the code of this call and never one an earlier call left.
        let n = unsafe {
            SetLastError(WIN32_ERROR(0));
            GetConsoleProcessList(&mut list)
        } as usize;
        if n == 0 {
            let e = std::io::Error::last_os_error();
            return Err(if e.raw_os_error() == Some(0) {
                std::io::Error::other("GetConsoleProcessList returned no list and set no error")
            } else {
                e
            });
        }
        if n <= list.len() {
            return Ok(list[..n].contains(&pid));
        }
        list.resize(n, 0);
    }
}

// The handler routine -----

/// Raw handle of the event the routine signals for the wanted event (0: none yet).
static OWN_COPY: AtomicIsize = AtomicIsize::new(0);
/// The event the routine signals for.
static WANTED: AtomicU32 = AtomicU32::new(u32::MAX);
/// Raw handle of the event it signals when the console closes (0: none yet).
static CLOSING_EVENT: AtomicIsize = AtomicIsize::new(0);
/// Whether the console is closing: the routine saw `CTRL_CLOSE_EVENT` or `CTRL_SHUTDOWN_EVENT`.
static CLOSING: AtomicBool = AtomicBool::new(false);

fn signal(handle: &AtomicIsize) {
    let handle = handle.load(Ordering::Acquire);
    if handle != 0 {
        // SAFETY: the handle is an event [`Watch::new`] made.
        if let Err(e) = unsafe { SetEvent(HANDLE(handle as *mut c_void)) } {
            role::line(role::PROXY, format_args!("SetEvent in the handler routine failed: {e}"));
        }
    }
}

/// What the routine does once the event is noted.
#[derive(Debug, PartialEq, Eq)]
enum Routine {
    /// Returns, with the event handled.
    Returns,
    /// Never returns: Windows ends the process when a routine returns for the console's close or shutdown, and
    /// the main thread has yet to answer.
    Blocks,
}

/// Tells the main thread of `event`: signals [`OWN_COPY`] for the wanted one, and [`CLOSING_EVENT`] for the
/// console's close and shutdown. A logoff is handled and nothing more: it does not say which user logs off,
/// and a service proxy receives every user's.
fn note(event: u32) -> Routine {
    if matches!(event, CTRL_CLOSE_EVENT | CTRL_SHUTDOWN_EVENT) {
        CLOSING.store(true, Ordering::Release);
        signal(&CLOSING_EVENT);
        return Routine::Blocks;
    }
    if event == WANTED.load(Ordering::Acquire) {
        signal(&OWN_COPY);
    }
    Routine::Returns
}

/// Handles every event, so none ends the proxy before it has answered ([`note`]). Runs on a thread the OS
/// creates, and must not unwind.
unsafe extern "system" fn routine(event: u32) -> BOOL {
    match note(event) {
        Routine::Returns => BOOL(1),
        Routine::Blocks => loop {
            std::thread::park();
        },
    }
}

/// The event objects [`note`] signals. They are never closed: the process exits next, and a routine thread
/// may still be about to signal them.
struct Watch {
    own_copy: HANDLE,
    closing: HANDLE,
}

impl Watch {
    /// Makes the event objects and has [`note`] signal them, the own copy for `event`.
    fn new(event: CtrlEvent) -> Result<Watch> {
        debug_assert_eq!(OWN_COPY.load(Ordering::Relaxed), 0, "the proxy watches once");
        // SAFETY: no preconditions. Manual reset, so an event that arrives before the wait is not lost.
        let make = || unsafe { CreateEventW(None, true, false, None) };
        let (own_copy, closing) = (make()?, make()?);
        WANTED.store(win32_event(event), Ordering::Release);
        OWN_COPY.store(own_copy.0 as isize, Ordering::Release);
        CLOSING_EVENT.store(closing.0 as isize, Ordering::Release);
        Ok(Watch { own_copy, closing })
    }
}

impl Watched for Watch {
    fn forget_own_copy(&self) -> Result<()> {
        // SAFETY: `self.own_copy` is the live event `new` made.
        unsafe { ResetEvent(self.own_copy) }
    }

    fn closing(&self) -> bool {
        CLOSING.load(Ordering::Acquire)
    }

    fn wait(&self) -> WaitOutcome {
        // The own copy is first, so it wins when both are signalled.
        // SAFETY: both are live events `new` made.
        let waited = unsafe { WaitForMultipleObjects(&[self.own_copy, self.closing], false, INFINITE) };
        match waited {
            WAIT_OBJECT_0 => WaitOutcome::OwnCopy,
            w if w == WAIT_EVENT(WAIT_OBJECT_0.0 + 1) => WaitOutcome::ConsoleClosed,
            WAIT_FAILED => WaitOutcome::Failed(std::io::Error::last_os_error()),
            // Two manual-reset events and no timeout: nothing else is a result of this wait.
            other => {
                debug_assert!(false, "WaitForMultipleObjects returned {other:?}");
                WaitOutcome::Unexpected(other)
            }
        }
    }
}

#[cfg(test)]
#[path = "console_tests.rs"]
mod console_tests;
