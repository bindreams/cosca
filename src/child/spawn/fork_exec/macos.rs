//! macOS's half of the spawn core: the calls of the child and of the fork that differ from Linux's.
//!
//! A write to a pipe nobody reads raises no `SIGPIPE`, because `F_SETNOSIGPIPE` is set on each write end
//! before its first write, and the child's signal state is never touched. The flag is the open file's, so a
//! `dup2` of the descriptor has it too.

use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};

use super::{Handlers, Record, SpawnError};
use crate::os_process::fork::CloneKind;

/// The errno of the calling thread.
///
/// # Safety
///
/// None to keep; callable in the child of the fork.
pub(super) unsafe fn errno() -> i32 {
    // SAFETY: the calling thread's errno.
    unsafe { *libc::__error() }
}

/// What the fork does about signals: nothing. The child keeps this process's mask and handlers until its
/// exec.
#[derive(Clone, Copy)]
pub(super) struct SignalPlan;

impl SignalPlan {
    pub(super) fn before_fork(_kind: CloneKind, handlers: Handlers) -> Result<SignalPlan, SpawnError> {
        let Handlers::Kept = handlers;
        Ok(SignalPlan)
    }

    pub(super) fn in_parent(self) {}

    /// # Safety
    ///
    /// Called only in the child of the fork.
    pub(super) unsafe fn in_child(self) -> Result<(), i32> {
        Ok(())
    }
}

/// A refused fork: no child was made.
pub(super) fn fork_error(errno: i32) -> SpawnError {
    SpawnError::Fork(errno)
}

/// Makes the channel's write end raise no `SIGPIPE`.
pub(super) fn prepare_write_end(write: &OwnedFd) -> io::Result<()> {
    // SAFETY: `write` is open for the call.
    unsafe { set_no_sigpipe(write.as_raw_fd()) }.map_err(io::Error::from_raw_os_error)
}

/// # Safety
///
/// `write` is open for the call.
unsafe fn set_no_sigpipe(write: RawFd) -> Result<(), i32> {
    // SAFETY: the caller's contract; the calling thread's errno.
    unsafe {
        match libc::fcntl(write, libc::F_SETNOSIGPIPE, 1) {
            -1 => Err(errno()),
            _ => Ok(()),
        }
    }
}

/// # Safety
///
/// `fd` is open for the call.
unsafe fn set_cloexec(fd: RawFd) -> Result<(), i32> {
    // SAFETY: the caller's contract; the calling thread's errno.
    unsafe {
        match libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) {
            -1 => Err(errno()),
            _ => Ok(()),
        }
    }
}

/// A new pipe, `[read, write]`, both close-on-exec, whose write end raises no `SIGPIPE`. `Err` is the errno
/// of the call that failed, with nothing left open.
///
/// # Safety
///
/// Called only in the child of the fork.
pub(super) unsafe fn moved_pipe() -> Result<[RawFd; 2], i32> {
    let mut ends = [0 as RawFd; 2];
    // SAFETY: a valid pointer to two descriptors; the calls after it are on the descriptors it made.
    unsafe {
        #[expect(
            clippy::disallowed_methods,
            reason = "this is the forked child, which has one thread: nothing else forks before the flags are set"
        )]
        let made = libc::pipe(ends.as_mut_ptr());
        if made == -1 {
            return Err(errno());
        }
        let [read, write] = ends;
        let flagged = set_cloexec(read)
            .and_then(|()| set_cloexec(write))
            .and_then(|()| set_no_sigpipe(write));
        if let Err(e) = flagged {
            libc::close(read);
            libc::close(write);
            return Err(e);
        }
    }
    Ok(ends)
}

/// Puts `write` on the number `fd`, close-on-exec. `Err` is the errno of the `dup2` or of the flag.
///
/// # Safety
///
/// Called only in the child of the fork, with `write` open and `fd` the child's to replace.
pub(super) unsafe fn put_on(write: RawFd, fd: RawFd) -> Result<(), i32> {
    // SAFETY: the caller's contract; the calling thread's errno.
    unsafe {
        while libc::dup2(write, fd) == -1 {
            let e = errno();
            if e != libc::EINTR {
                return Err(e);
            }
        }
        set_cloexec(fd)
    }
}

/// One `write` of `record`, retried on `EINTR`. `Err` is the errno, or `EIO` for a write that took less than
/// the whole record (a pipe's four-byte write is whole or fails).
///
/// # Safety
///
/// Called only in the child of the fork, with a valid `fd`.
pub(super) unsafe fn write_record(fd: RawFd, record: Record) -> Result<(), i32> {
    let bytes = record.encode();
    loop {
        // SAFETY: `bytes` is valid for its length; the calling thread's errno.
        let (n, e) = unsafe { (libc::write(fd, bytes.as_ptr().cast(), bytes.len()), errno()) };
        match n {
            4 => return Ok(()),
            -1 if e == libc::EINTR => {}
            -1 => return Err(e),
            _ => return Err(libc::EIO),
        }
    }
}
