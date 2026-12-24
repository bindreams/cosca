//! macOS's fork: libc's `fork`. macOS has no pidfd, so the parent has the child's pid alone, which names the
//! child while it is unreaped.

use crate::os_process::fork::Fork;

/// The new child, as its parent sees it.
#[derive(Debug)]
pub(crate) struct NewChild {
    pub(crate) pid: libc::pid_t,
}

/// How the child is made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CloneKind {
    /// The parent runs on. The child may wait on the parent.
    Plain,
}

/// Forks this process by libc's `fork`, whose atfork handlers run, as on std's fork path. `Err` is the
/// errno, and no child was made.
///
/// # Safety
///
/// As for `fork` in a multithreaded process, and the caller holds [`spawn_lock`]. On [`Fork::Child`] the
/// caller's body makes raw system calls and async-signal-safe libc calls only: no allocation, no logging,
/// no formatted panic (a failing `assert!` or `unwrap` formats). It never returns into Rust: it ends in an
/// exec or `_exit`.
///
/// [`spawn_lock`]: crate::child::spawn::spawn_lock
pub(crate) unsafe fn fork_libc(kind: CloneKind) -> Result<Fork, i32> {
    debug_assert!(
        crate::child::spawn::spawn_lock_held_by_this_thread(),
        "a fork runs under spawn_lock"
    );
    let CloneKind::Plain = kind;
    // SAFETY: the caller's contract.
    match unsafe { libc::fork() } {
        // SAFETY: the calling thread's errno.
        -1 => Err(unsafe { *libc::__error() }),
        0 => Ok(Fork::Child),
        pid => Ok(Fork::Parent(NewChild { pid })),
    }
}
