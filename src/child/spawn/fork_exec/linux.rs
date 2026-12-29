//! Linux's half of the spawn core: the calls of the child and of the clone that differ from macOS's.

use std::io;
use std::os::fd::{BorrowedFd, IntoRawFd as _, OwnedFd, RawFd};

use rustix::io::Errno;
use rustix::net::{AddressFamily, SendFlags, SocketFlags, SocketType};

use super::{nobody_reads, reset_handlers, Handlers, Record, SpawnError};
use crate::os_process::linux::fork::CloneKind;

/// The errno of the calling thread.
///
/// # Safety
///
/// None to keep; callable in the child of the clone.
pub(in crate::child::spawn) unsafe fn errno() -> i32 {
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

/// A close-on-exec stream socket pair: the gate, the status channel and the moved channel. The end this process
/// reads is first.
///
/// A stream, because a non-blocking read of a `SOCK_SEQPACKET` socket can answer the end while a message is
/// still queued. A child's send never blocks, which would hold a `CLONE_VFORK` parent: only the send buffer
/// limits it, and the smallest one holds every record a child writes.
pub(in crate::child::spawn) fn socket_pair() -> Result<(OwnedFd, OwnedFd), Errno> {
    rustix::net::socketpair(AddressFamily::UNIX, SocketType::STREAM, SocketFlags::CLOEXEC, None)
}

/// The status channel's read and write ends.
pub(super) fn channel_pair() -> io::Result<(OwnedFd, OwnedFd)> {
    Ok(socket_pair()?)
}

/// The moved channel's ends, `[read, write]`, for the child of the clone to make. `Err` is the errno.
pub(super) fn moved_pair() -> Result<[RawFd; 2], i32> {
    let (read, write) = socket_pair().map_err(|e| e.raw_os_error())?;
    Ok([read.into_raw_fd(), write.into_raw_fd()])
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

/// One `send` of `record`, retried on `EINTR`, which raises no `SIGPIPE`. A record nobody reads is `Ok`. `Err` is the
/// errno, or `EIO` for a send that took less than the whole record (the kernel queues four bytes whole or fails).
///
/// # Safety
///
/// Called only in the child of the clone, with a valid `fd`.
pub(super) unsafe fn write_record(fd: RawFd, record: Record) -> Result<(), i32> {
    // SAFETY: open for the call, by the caller's contract.
    let channel = unsafe { BorrowedFd::borrow_raw(fd) };
    let bytes = record.encode();
    match rustix::io::retry_on_intr(|| rustix::net::send(channel, &bytes, SendFlags::NOSIGNAL)) {
        Ok(4) => Ok(()),
        Ok(_) => Err(libc::EIO),
        Err(e) if nobody_reads(e.raw_os_error()) => Ok(()),
        Err(e) => Err(e.raw_os_error()),
    }
}

/// The highest signal number of the kernel's sets.
pub(super) const LAST_SIGNAL: libc::c_int = KernelSigSet::BITS as libc::c_int;

/// The kernel's `struct sigaction`, as `rt_sigaction` reads and writes it: the handler first, then the
/// flags, the restorer where the architecture has one, and the mask. At most 32 bytes on every
/// architecture the raw clone supports; all zeros is `SIG_DFL` with no flags and an empty mask.
pub(super) type KernelSigAction = [u64; 4];

/// The handler of `signal`: a function, `SIG_DFL` or `SIG_IGN`. By a raw `rt_sigaction`, as is [`set_default`]: it
/// reaches the signals libc's `sigaction` refuses (glibc's 32 and 33). `Err` is the errno: one a seccomp filter
/// refuses the call with.
///
/// # Safety
///
/// None to keep; callable in the child of the clone.
pub(super) unsafe fn handler_of(signal: libc::c_int) -> Result<libc::sighandler_t, i32> {
    let mut action: KernelSigAction = [0; 4];
    // SAFETY: a record of the kernel's size, or larger.
    unsafe { kernel_sigaction(signal, std::ptr::null(), &mut action) }?;
    Ok(action[0] as libc::sighandler_t)
}

/// Sets `signal`'s action to `SIG_DFL`. `Err` is the errno, as [`handler_of`]'s.
///
/// # Safety
///
/// Called only in the child of the clone.
pub(super) unsafe fn set_default(signal: libc::c_int) -> Result<(), i32> {
    // SAFETY: an all-zero record is `SIG_DFL`, which needs no restorer.
    unsafe { kernel_sigaction(signal, &[0; 4], std::ptr::null_mut()) }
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
