//! Another thread's fork-without-exec, made where a test needs one: a child that never execs and holds a copy
//! of every descriptor open at its fork.

use std::cell::RefCell;

use crate::os_process::fork::{CloneKind, Fork, NewChild};
#[cfg(target_os = "linux")]
use crate::os_process::linux::fork::fork_with_pidfd as platform_fork;
#[cfg(target_os = "macos")]
use crate::os_process::macos::fork::fork_libc as platform_fork;

thread_local! {
    static HOLDER: RefCell<Option<NewChild>> = const { RefCell::new(None) };
}

/// A fork that first makes a child which never execs and holds a copy of every descriptor the spawn
/// has made so far, the status pipe's write end among them: another thread's fork-without-exec.
pub(crate) unsafe fn holder_then_fork(kind: CloneKind) -> Result<Fork, i32> {
    // SAFETY: the caller's contract; the holder pauses for ever, which is async-signal-safe.
    match unsafe { platform_fork(CloneKind::Plain) }? {
        Fork::Child => loop {
            // SAFETY: a plain system call.
            unsafe { libc::pause() };
        },
        Fork::Parent(holder) => HOLDER.with(|h| *h.borrow_mut() = Some(holder)),
    }
    // SAFETY: the caller's contract.
    unsafe { platform_fork(kind) }
}

/// The pid of the holder [`holder_then_fork`] made on this thread, while it lives.
#[cfg_attr(
    target_os = "macos",
    allow(dead_code, reason = "its macOS caller is the start-suspended spawn's (#1095 C1a)")
)]
pub(crate) fn holder_pid() -> Option<libc::pid_t> {
    HOLDER.with(|h| h.borrow().as_ref().map(|holder| holder.pid))
}

/// Ends the holder when the test does.
pub(crate) struct Holder;

impl Drop for Holder {
    fn drop(&mut self) {
        let Some(holder) = HOLDER.with(|h| h.borrow_mut().take()) else {
            return;
        };
        // SAFETY: the holder is this thread's own unreaped child.
        unsafe {
            assert_eq!(libc::kill(holder.pid, libc::SIGKILL), 0, "kill the holder");
            assert_eq!(
                libc::waitpid(holder.pid, std::ptr::null_mut(), 0),
                holder.pid,
                "reap the holder"
            );
        }
    }
}
