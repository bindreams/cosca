//! macOS's half of the spawn core: the calls of the child and of the fork that differ from Linux's.
//!
//! A write to a pipe nobody reads raises no `SIGPIPE`, because `F_SETNOSIGPIPE` is set on each write end
//! before its first write, and no write touches the child's signal state. The flag is the open file's, so a
//! `dup2` of the descriptor has it too.
//!
//! # The companion thread
//!
//! The calling thread forks, since the child is a copy of the thread that forks, and blocks every signal around the
//! fork. XNU gives a process's signal that no thread accepts to the oldest thread, for good: one that only the calling
//! thread accepts would be lost if it came during the block. So a short-lived thread, the [`Companion`], accepts
//! signals meanwhile. It inherits the calling thread's mask, and it is in the process's list of threads once
//! `pthread_create` returns, so it needs no handshake before the block. XNU offers a signal to the threads in the
//! order of their creation, so the companion gets only one that no other thread accepts.
//!
//! The main thread gets no companion. It is the oldest thread, so a signal that no thread accepts waits for it, and
//! its restore of the mask delivers it. The handlers of a program with one thread thus stay on that thread.
//!
//! In the parent the mask is restored first, and only then does the companion end: the other way round, a signal
//! between the two would find no thread that accepts it.
//!
//! Whoever the caller is, the companion may be given a signal until it ends. XNU passes over a thread that runs a
//! handler of the same signal, and over a GCD worker while any other thread accepts. So the companion retires before it
//! ends ([`accept_until`]): it blocks every signal, and unblocks them again as long as it finds that it was given one.

use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::sync::mpsc;
use std::thread::JoinHandle;

use super::{nobody_reads, reset_handlers, Handlers, Record, SpawnError};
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
/// being blocked across the fork. The child must not drop this: ending the companion is the parent's.
pub(super) struct SignalPlan {
    kind: CloneKind,
    mask: libc::sigset_t,
    /// `None` on the main thread (module docs).
    companion: Option<Companion>,
}

impl SignalPlan {
    /// Blocks every signal across the fork, so none is delivered to the child before its reset. The companion starts
    /// first: it inherits the mask of that moment.
    pub(super) fn before_fork(kind: CloneKind, handlers: Handlers) -> Result<SignalPlan, SpawnError> {
        let Handlers::Reset = handlers;
        // SAFETY: only asks which thread calls.
        let on_main_thread = unsafe { libc::pthread_main_np() } == 1;
        let companion = if on_main_thread {
            None
        } else {
            Some(Companion::start().map_err(SpawnError::Thread)?)
        };
        let mask = set_thread_mask(Some(&every_signal())).map_err(SpawnError::Mask)?;
        Ok(SignalPlan { kind, mask, companion })
    }

    /// Puts the spawning thread's mask back, in the parent, and then ends the companion.
    pub(super) fn in_parent(self) {
        // Cannot fail: the block's call, which differs in the set alone, succeeded.
        let restored = set_thread_mask(Some(&self.mask));
        debug_assert_eq!(restored.err(), None, "pthread_sigmask(SIG_SETMASK)");
        // Only now that this thread accepts signals again: one that came between an earlier end and the restore would
        // be lost.
        drop(self.companion);
    }

    /// The reset, in the child: the handlers, then the mask. `Err` is the errno of the call that failed.
    ///
    /// # Safety
    ///
    /// Called only in the child of the fork.
    pub(super) unsafe fn in_child(&self) -> Result<(), i32> {
        // SAFETY: the caller's contract; `sigprocmask` is async-signal-safe, on a valid set.
        unsafe {
            reset_handlers(self.kind)?;
            match libc::sigprocmask(libc::SIG_SETMASK, &self.mask, std::ptr::null_mut()) {
                0 => Ok(()),
                _ => Err(errno()),
            }
        }
    }
}

/// A thread that does nothing but accept its creator's signals while the creator blocks them. Drop retires it
/// ([`accept_until`]) and joins it, so every signal it was given has been handled and its handlers have returned.
struct Companion {
    /// Nothing is sent: the thread ends when this end is dropped. `None` only during the drop.
    until: Option<mpsc::Sender<()>>,
    /// `None` only during the drop.
    thread: Option<JoinHandle<()>>,
}

impl Companion {
    fn start() -> io::Result<Companion> {
        let inherited = set_thread_mask(None).map_err(io::Error::from_raw_os_error)?;
        let (until, ended) = mpsc::channel();
        // With std's default stack size: this process's handlers run on the thread.
        let thread = std::thread::Builder::new()
            .name("cosca-signals".into())
            .spawn(move || accept_until(ended, inherited))?;
        Ok(Companion {
            until: Some(until),
            thread: Some(thread),
        })
    }
}

impl Drop for Companion {
    fn drop(&mut self) {
        drop(self.until.take());
        if let Some(thread) = self.thread.take() {
            let joined = thread.join();
            debug_assert!(joined.is_ok(), "the companion panicked");
        }
    }
}

/// The companion's life: it accepts what its mask, `inherited`, does until the sender of `ended` is dropped, and then
/// retires. On return every signal is blocked on the thread, and none that `inherited` accepts is pending there.
pub(super) fn accept_until(ended: mpsc::Receiver<()>, inherited: libc::sigset_t) {
    // The error is the dropped sender's.
    _ = ended.recv();
    loop {
        // By `SIG_SETMASK`: XNU picks a thread for a signal and marks the signal pending there under one hold of the
        // process's lock, which this call takes before it returns and `SIG_BLOCK` does not. So from here on no sender
        // picks this thread, and `sigpending` shows the signal of one that already had.
        let blocked = set_thread_mask(Some(&every_signal()));
        debug_assert_eq!(blocked.err(), None, "pthread_sigmask(SIG_SETMASK)");
        // SAFETY: an all-zero set is valid, and is the out-parameter.
        let pending = unsafe {
            let mut pending: libc::sigset_t = std::mem::zeroed();
            let read = libc::sigpending(&mut pending);
            debug_assert_eq!(read, 0, "sigpending");
            pending
        };
        // One that `inherited` blocks would stay pending in every round.
        if pending & !inherited == 0 {
            return;
        }
        // The kernel runs its handler before this call returns.
        let unblocked = set_thread_mask(Some(&inherited));
        debug_assert_eq!(unblocked.err(), None, "pthread_sigmask(SIG_SETMASK)");
    }
}

/// The set of every signal.
fn every_signal() -> libc::sigset_t {
    // SAFETY: an all-zero set is valid, and `sigfillset` fills it.
    unsafe {
        let mut every: libc::sigset_t = std::mem::zeroed();
        libc::sigfillset(&mut every);
        every
    }
}

/// Sets the calling thread's mask to `set` (`None` leaves it) and returns the one before. For the parent alone: the
/// child may not call `pthread_sigmask`. The parent may not call `sigprocmask`, which on XNU sets the mask of every
/// thread. `Err` is the errno.
fn set_thread_mask(set: Option<&libc::sigset_t>) -> Result<libc::sigset_t, i32> {
    let set = set.map_or(std::ptr::null(), std::ptr::from_ref);
    // SAFETY: `set` is null, which changes nothing, or valid; an all-zero set is valid, and is the out-parameter.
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
pub(super) const LAST_SIGNAL: libc::c_int = 31;

/// The handler of `signal`: a function, `SIG_DFL` or `SIG_IGN`. `Err` is the errno.
///
/// # Safety
///
/// None to keep; callable in the child of the fork.
pub(super) unsafe fn handler_of(signal: libc::c_int) -> Result<libc::sighandler_t, i32> {
    // SAFETY: an all-zero `sigaction` is valid; a null new action only reads.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        sigaction(signal, std::ptr::null(), &mut action)?;
        Ok(action.sa_sigaction)
    }
}

/// Sets `signal`'s action to `SIG_DFL`. `Err` is the errno.
///
/// # Safety
///
/// Called only in the child of the fork.
pub(super) unsafe fn set_default(signal: libc::c_int) -> Result<(), i32> {
    // SAFETY: an all-zero `sigaction` is `SIG_DFL` with an empty mask.
    unsafe { sigaction(signal, &std::mem::zeroed(), std::ptr::null_mut()) }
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

/// The status channel's read and write ends: a close-on-exec pipe whose write end raises no `SIGPIPE`. The caller
/// holds `spawn_lock`, as for [`pipe::pair`](crate::pipe::pair).
pub(super) fn channel_pair() -> io::Result<(OwnedFd, OwnedFd)> {
    let (read, write) = crate::pipe::pair()?;
    // SAFETY: `write` is open for the call.
    unsafe { set_no_sigpipe(write.as_raw_fd()) }.map_err(io::Error::from_raw_os_error)?;
    Ok((read.into(), write.into()))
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

/// The moved channel's ends, `[read, write]`: a close-on-exec pipe whose write end raises no `SIGPIPE`. `Err` is the
/// errno of the call that failed, with nothing left open.
///
/// # Safety
///
/// Called only in the child of the fork.
pub(super) unsafe fn moved_pair() -> Result<[RawFd; 2], i32> {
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

/// One `write` of `record`, retried on `EINTR`. A record nobody reads is `Ok`. `Err` is the errno, or `EIO` for a
/// write that took less than the whole record (a pipe's four-byte write is whole or fails).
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
            -1 if nobody_reads(e) => return Ok(()),
            -1 => return Err(e),
            _ => return Err(libc::EIO),
        }
    }
}
