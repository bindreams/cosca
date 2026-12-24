//! Linux's half of the spawn core: the calls of the child and of the clone that differ from macOS's.

use std::io;
use std::os::fd::{OwnedFd, RawFd};

use super::{Handlers, Record, SpawnError};
use crate::os_process::linux::fork::CloneKind;
use crate::signal::{NOT_TERMINATING, STOPS};

/// The errno of the calling thread.
///
/// # Safety
///
/// None to keep; callable in the child of the clone.
pub(super) unsafe fn errno() -> i32 {
    // SAFETY: the calling thread's errno.
    unsafe { *libc::__errno_location() }
}

/// The answers of a clone that mean the kernel or its filter cannot make a child with a pidfd.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RefusalKind {
    Enosys,
    Eperm,
}

impl RefusalKind {
    pub(crate) fn errno(self) -> i32 {
        match self {
            RefusalKind::Enosys => libc::ENOSYS,
            RefusalKind::Eperm => libc::EPERM,
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            RefusalKind::Enosys => "ENOSYS",
            RefusalKind::Eperm => "EPERM",
        }
    }
}

/// A refused clone: no child was made.
pub(super) fn fork_error(errno: i32) -> SpawnError {
    match errno {
        libc::ENOSYS => SpawnError::Unsupported(RefusalKind::Enosys),
        libc::EPERM => SpawnError::Unsupported(RefusalKind::Eperm),
        errno => SpawnError::Fork(errno),
    }
}

/// Nothing: [`write_record`] keeps `SIGPIPE` from the child.
pub(super) fn prepare_write_end(_write: &OwnedFd) -> io::Result<()> {
    Ok(())
}

/// A new pipe, `[read, write]`, both close-on-exec. `Err` is the errno.
///
/// # Safety
///
/// Called only in the child of the clone.
pub(super) unsafe fn moved_pipe() -> Result<[RawFd; 2], i32> {
    let mut ends = [0 as RawFd; 2];
    // SAFETY: a valid pointer to two descriptors; the calling thread's errno.
    unsafe {
        if libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) == -1 {
            return Err(errno());
        }
    }
    Ok(ends)
}

/// Puts `write` on the number `fd`, close-on-exec. `Err` is the errno.
///
/// # Safety
///
/// Called only in the child of the clone, with `write` open and `fd` the child's to replace.
pub(super) unsafe fn put_on(write: RawFd, fd: RawFd) -> Result<(), i32> {
    // SAFETY: the caller's contract; the calling thread's errno.
    unsafe {
        loop {
            if libc::dup3(write, fd, libc::O_CLOEXEC) != -1 {
                return Ok(());
            }
            if errno() != libc::EINTR {
                return Err(errno());
            }
        }
    }
}

/// What a clone of `kind` does about signals: with [`Handlers::Reset`], `mask` is the one to put back in the
/// parent and in the child, every signal being blocked across the clone.
#[derive(Clone, Copy)]
pub(super) struct SignalPlan {
    kind: CloneKind,
    mask: Option<KernelSigSet>,
}

impl SignalPlan {
    /// Blocks every signal across the clone for [`Handlers::Reset`], so none is delivered to the child before
    /// its reset. By `SIG_SETMASK`, the call the restore makes.
    pub(super) fn before_fork(kind: CloneKind, handlers: Handlers) -> Result<SignalPlan, SpawnError> {
        let mask = match handlers {
            Handlers::Kept => None,
            Handlers::Reset => Some(set_thread_mask(libc::SIG_SETMASK, KernelSigSet::MAX).map_err(SpawnError::Mask)?),
        };
        Ok(SignalPlan { kind, mask })
    }

    /// Puts the spawning thread's mask back, in the parent.
    pub(super) fn in_parent(self) {
        if let Some(mask) = self.mask {
            // Cannot fail: the block's call succeeded, and a seccomp filter cannot read the set behind the
            // pointer.
            let restored = set_thread_mask(libc::SIG_SETMASK, mask);
            debug_assert_eq!(restored.err(), None, "rt_sigprocmask(SIG_SETMASK)");
        }
    }

    /// The reset, in the child: the handlers, then the mask. `Err` is the errno of the call that failed.
    ///
    /// # Safety
    ///
    /// Called only in the child of the clone.
    pub(super) unsafe fn in_child(self) -> Result<(), i32> {
        let Some(mask) = self.mask else { return Ok(()) };
        // SAFETY: the caller's contract.
        unsafe { reset_handlers(self.kind) }.and_then(|()| set_thread_mask(libc::SIG_SETMASK, mask).map(|_| ()))
    }
}

/// Applies `set` to the calling thread's mask by `how` and returns the replaced mask. Raw
/// `rt_sigprocmask`, so the child may call it. `Err` is the errno: with a valid `how` the call fails
/// only when a seccomp filter refuses it.
pub(super) fn set_thread_mask(how: libc::c_int, set: KernelSigSet) -> Result<KernelSigSet, i32> {
    let mut old: KernelSigSet = 0;
    // SAFETY: valid pointers to sets of the kernel's size; the calling thread's errno.
    unsafe {
        match libc::syscall(
            libc::SYS_rt_sigprocmask,
            how as libc::c_long,
            &set,
            &mut old,
            KERNEL_SIGSET_BYTES,
        ) {
            0 => Ok(old),
            _ => Err(*libc::__errno_location()),
        }
    }
}

/// A signal set as the kernel's `rt_sig*` calls take it: one bit per signal, signal `n` at bit `n - 1`.
/// Eight bytes on every architecture the raw clone supports.
type KernelSigSet = u64;
const KERNEL_SIGSET_BYTES: usize = std::mem::size_of::<KernelSigSet>();
const SIGPIPE_SET: KernelSigSet = 1 << (libc::SIGPIPE - 1);

/// One `write` of `record`, retried on `EINTR`, that never kills the child with `SIGPIPE` and leaves
/// the child's signal state as it found it: `SIGPIPE` is blocked for the write, and the one a broken
/// pipe raised is taken off the queue before the mask is put back. The disposition is never touched:
/// the program inherits it. A `SIGPIPE` that was already pending is the program's and stays. `Err` is
/// the errno, or `EIO` for a write that took less than the whole record (a pipe's four-byte write is
/// whole or fails).
///
/// # Safety
///
/// Called only in the child of the clone, with a valid `fd`.
pub(super) unsafe fn write_record(fd: RawFd, record: Record) -> Result<(), i32> {
    let bytes = record.encode();
    // SAFETY: the calling thread's errno.
    let errno = || unsafe { *libc::__errno_location() };
    // SAFETY: raw system calls on valid pointers to sets of the kernel's size, and `write` of `bytes`
    // for its length. The mask is the child's own: it has no `CLONE_THREAD`.
    unsafe {
        let mask = set_thread_mask(libc::SIG_BLOCK, SIGPIPE_SET)?;
        let mut pending: KernelSigSet = 0;
        libc::syscall(libc::SYS_rt_sigpending, &mut pending, KERNEL_SIGSET_BYTES);
        let written = loop {
            let n = libc::write(fd, bytes.as_ptr().cast(), bytes.len());
            match n {
                4 => break Ok(()),
                -1 if errno() == libc::EINTR => {}
                -1 => break Err(errno()),
                _ => break Err(libc::EIO),
            }
        };
        if written == Err(libc::EPIPE) && pending & SIGPIPE_SET == 0 {
            // A dequeue, not a wait: the broken pipe queued its `SIGPIPE` before `write` returned.
            let none = libc::timespec { tv_sec: 0, tv_nsec: 0 };
            libc::syscall(
                libc::SYS_rt_sigtimedwait,
                &SIGPIPE_SET,
                std::ptr::null_mut::<libc::c_void>(),
                &none,
                KERNEL_SIGSET_BYTES,
            );
        }
        _ = set_thread_mask(libc::SIG_SETMASK, mask);
        written
    }
}

/// The highest signal number of the kernel's sets.
const KERNEL_SIGNALS: libc::c_int = KernelSigSet::BITS as libc::c_int;

/// The kernel's `struct sigaction`, as `rt_sigaction` reads and writes it: the handler first, then the
/// flags, the restorer where the architecture has one, and the mask. At most 32 bytes on every
/// architecture the raw clone supports; all zeros is `SIG_DFL` with no flags and an empty mask.
pub(super) type KernelSigAction = [u64; 4];

/// The child's own handler, which [`reset_handlers`] gives some signals. `execve` resets it to `SIG_DFL` as
/// it does every caught one.
extern "C" fn ignore_in_child(_: libc::c_int) {}

/// Leaves every signal's action as `execve` would: a caught signal gets `SIG_DFL`, and an ignored one or
/// one at `SIG_DFL` stays. These get [`ignore_in_child`] instead:
/// - a caught one in [`NOT_TERMINATING`], because setting its `SIG_DFL` discards a pending one, which
///   `execve` keeps for the program;
/// - a caught one in [`STOPS`], because at `SIG_DFL` it would stop the child while the parent, which handles
///   the signal, runs on and waits for it;
/// - one in [`STOPS`] at `SIG_DFL`, in a [`CloneKind::Vfork`] child, because a stopped vfork child holds the
///   parent in a wait that cannot stop, with `spawn_lock`, until something continues the child. The parent
///   of a plain child stops and continues with it.
///
/// Reads and `SIG_DFL` are raw `rt_sigaction`s, which reach the signals libc's `sigaction` refuses
/// (glibc's 32 and 33). Runs with every signal blocked. `Err` is the errno of the first call that failed
/// (one a seccomp filter refuses), with the actions after it left as they were.
///
/// # Safety
///
/// Called only in the child of a clone of `kind`.
unsafe fn reset_handlers(kind: CloneKind) -> Result<(), i32> {
    for signal in 1..=KERNEL_SIGNALS {
        if signal == libc::SIGKILL || signal == libc::SIGSTOP {
            continue;
        }
        let mut action: KernelSigAction = [0; 4];
        // SAFETY: a record of the kernel's size, or larger.
        unsafe { kernel_sigaction(signal, std::ptr::null(), &mut action) }?;
        let handler = action[0] as libc::sighandler_t;
        if handler == libc::SIG_IGN {
            continue;
        }
        if handler == libc::SIG_DFL {
            if kind == CloneKind::Vfork && STOPS.contains(&signal) {
                // SAFETY: the caller's contract, with a signal libc accepts.
                unsafe { set_ignore_in_child(signal) }?;
            }
            continue;
        }
        // Caught.
        if NOT_TERMINATING.contains(&signal) || STOPS.contains(&signal) {
            // SAFETY: the caller's contract, with a signal libc accepts.
            unsafe { set_ignore_in_child(signal) }?;
        } else {
            // SAFETY: an all-zero record is `SIG_DFL`, which needs no restorer.
            unsafe { kernel_sigaction(signal, &[0; 4], std::ptr::null_mut()) }?;
        }
    }
    Ok(())
}

/// Sets `signal`'s action to [`ignore_in_child`], by libc's `sigaction`, which adds the restorer the kernel
/// needs to return from it on x86_64. `Err` is the errno.
///
/// # Safety
///
/// Called only in the child of the clone, with a signal libc's `sigaction` accepts.
unsafe fn set_ignore_in_child(signal: libc::c_int) -> Result<(), i32> {
    // SAFETY: an all-zero `sigaction` is valid: an empty mask.
    let mut ignore: libc::sigaction = unsafe { std::mem::zeroed() };
    ignore.sa_sigaction = ignore_in_child as *const () as libc::sighandler_t;
    ignore.sa_flags = libc::SA_RESTART;
    // SAFETY: async-signal-safe, on a valid record; the calling thread's errno.
    unsafe {
        match libc::sigaction(signal, &ignore, std::ptr::null_mut()) {
            0 => Ok(()),
            _ => Err(errno()),
        }
    }
}

/// One raw `rt_sigaction`. `Err` is the errno.
///
/// # Safety
///
/// `set` and `old` are null or valid records.
pub(super) unsafe fn kernel_sigaction(
    signal: libc::c_int,
    set: *const KernelSigAction,
    old: *mut KernelSigAction,
) -> Result<(), i32> {
    // SAFETY: the caller's contract; the calling thread's errno.
    unsafe {
        match libc::syscall(libc::SYS_rt_sigaction, signal, set, old, KERNEL_SIGSET_BYTES) {
            0 => Ok(()),
            _ => Err(*libc::__errno_location()),
        }
    }
}
