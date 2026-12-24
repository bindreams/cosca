//! macOS's half of the spawn core: the calls of the child and of the fork that differ from Linux's.
//!
//! A write to a pipe nobody reads raises no `SIGPIPE`, because `F_SETNOSIGPIPE` is set on each write end
//! before its first write, and no write touches the child's signal state. The flag is the open file's, so a
//! `dup2` of the descriptor has it too.

use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};

use super::{caught_action, set_ignore_in_child, CaughtAction, Handlers, Record, SpawnError};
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

/// What the fork does about signals: `mask` is the one to put back in the parent and in the child, every signal
/// being blocked across the fork.
#[derive(Clone, Copy)]
pub(super) struct SignalPlan {
    mask: libc::sigset_t,
}

impl SignalPlan {
    /// Blocks every signal across the fork, so none is delivered to the child before its reset.
    pub(super) fn before_fork(_kind: CloneKind, handlers: Handlers) -> Result<SignalPlan, SpawnError> {
        let Handlers::Reset = handlers;
        // SAFETY: an all-zero set is valid, and `sigfillset` fills it.
        let every = unsafe {
            let mut every: libc::sigset_t = std::mem::zeroed();
            libc::sigfillset(&mut every);
            every
        };
        let mask = set_thread_mask(&every).map_err(SpawnError::Mask)?;
        Ok(SignalPlan { mask })
    }

    /// Puts the spawning thread's mask back, in the parent.
    pub(super) fn in_parent(self) {
        // Cannot fail: the block's call, which differs in the set alone, succeeded.
        let restored = set_thread_mask(&self.mask);
        debug_assert_eq!(restored.err(), None, "pthread_sigmask(SIG_SETMASK)");
    }

    /// The reset, in the child: the handlers, then the mask. `Err` is the errno of the call that failed.
    ///
    /// # Safety
    ///
    /// Called only in the child of the fork.
    pub(super) unsafe fn in_child(self) -> Result<(), i32> {
        // SAFETY: the caller's contract; `sigprocmask` is async-signal-safe, on a valid set.
        unsafe {
            reset_handlers()?;
            match libc::sigprocmask(libc::SIG_SETMASK, &self.mask, std::ptr::null_mut()) {
                0 => Ok(()),
                _ => Err(errno()),
            }
        }
    }
}

/// Sets the calling thread's mask to `set` and returns the replaced one. For the parent alone: the child may not
/// call `pthread_sigmask`. `Err` is the errno.
fn set_thread_mask(set: &libc::sigset_t) -> Result<libc::sigset_t, i32> {
    // SAFETY: valid pointers to two sets, of which an all-zero one is valid.
    unsafe {
        let mut old: libc::sigset_t = std::mem::zeroed();
        match libc::pthread_sigmask(libc::SIG_SETMASK, set, &mut old) {
            0 => Ok(old),
            errno => Err(errno),
        }
    }
}

/// The highest signal number: `<sys/signal.h>`'s `__DARWIN_NSIG` is 32 and counts 0. The libc crate has no `NSIG`
/// for Apple targets.
const LAST_SIGNAL: libc::c_int = 31;

/// Gives each caught signal its [`caught_action`]. An ignored signal stays ignored, and one at `SIG_DFL` stays
/// there, a stop signal too: a Ctrl-Z stops this process with the child. Runs with every signal blocked. `Err` is
/// the errno of the first call that failed, with the actions after it left as they were.
///
/// # Safety
///
/// Called only in the child of the fork.
unsafe fn reset_handlers() -> Result<(), i32> {
    for signal in 1..=LAST_SIGNAL {
        if signal == libc::SIGKILL || signal == libc::SIGSTOP {
            continue;
        }
        // SAFETY: an all-zero `sigaction` is valid; a null new action only reads.
        let handler = unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            sigaction(signal, std::ptr::null(), &mut action)?;
            action.sa_sigaction
        };
        if handler == libc::SIG_IGN || handler == libc::SIG_DFL {
            continue;
        }
        match caught_action(signal) {
            // SAFETY: the caller's contract, with a signal libc accepts.
            CaughtAction::DoNothing => unsafe { set_ignore_in_child(signal) }?,
            // SAFETY: an all-zero `sigaction` is `SIG_DFL` with an empty mask.
            CaughtAction::Default => unsafe { sigaction(signal, &std::mem::zeroed(), std::ptr::null_mut()) }?,
        }
    }
    Ok(())
}

/// One `sigaction`, which is async-signal-safe. `Err` is the errno.
///
/// # Safety
///
/// `set` and `old` are null or valid records.
unsafe fn sigaction(signal: libc::c_int, set: *const libc::sigaction, old: *mut libc::sigaction) -> Result<(), i32> {
    // SAFETY: the caller's contract; the calling thread's errno.
    unsafe {
        match libc::sigaction(signal, set, old) {
            0 => Ok(()),
            _ => Err(errno()),
        }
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
