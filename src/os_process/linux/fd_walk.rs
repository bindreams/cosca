//! Closing a forked child's descriptors by a walk of its own `/proc/self/fd`, for a child that may
//! not use `close_range` (refused, or it must ask each descriptor's flags first).
//!
//! The walk runs between fork and exec, so it is bound by that window's contract: raw system calls
//! and async-signal-safe libc only, no allocation, formatting or panic.

use std::io;
use std::os::fd::{OwnedFd, RawFd};
use std::sync::Arc;

use crate::above_stdio::above_stdio;
use crate::error::io_context;
use crate::identity::{Kernel, ProcDir, ViewUnreadable};

/// Which of the listed descriptors [`close_listed`] closes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Closing {
    /// Every one.
    Every,
    /// Only those with `FD_CLOEXEC`: what an `execve` would close anyway, closed before it.
    CloseOnExec,
}

/// The call a failed walk failed in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WalkCall {
    Getdents64,
    Lseek,
    /// The `F_GETFD` of [`Closing::CloseOnExec`], or the `F_SETFD` of [`mark_listed`].
    Fcntl,
}

/// The failure of a walk: the call, and its errno.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WalkFailure {
    pub(crate) call: WalkCall,
    pub(crate) errno: i32,
}

/// What a visit of one listed descriptor did to the listing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Visit {
    /// The descriptor is still open and listed.
    Left,
    /// The descriptor was closed.
    Closed,
}

/// Calls `visit` on every number `dir` lists, but `dir` itself, until `dir` is read to its end. A
/// pass in which `visit` answered [`Visit::Closed`] starts the listing over, as glibc's `closefrom`
/// fallback does; the walk ends at a pass that closed none. `Err` is a failed `getdents64` or
/// `lseek`, or the one `visit` answered; `dir` is left open on every path.
///
/// # Safety
///
/// Called only in a forked child before `execve` (see the module docs), with `dir` a directory
/// descriptor it owns; `visit` makes only async-signal-safe calls.
unsafe fn walk(dir: RawFd, mut visit: impl FnMut(RawFd) -> Result<Visit, WalkFailure>) -> Result<(), WalkFailure> {
    /// `getdents64`'s buffer, aligned for its records.
    #[repr(C, align(8))]
    struct Buf([u8; 1024]);
    // `struct linux_dirent64`: `d_ino` (8), `d_off` (8), `d_reclen` (2), `d_type` (1), `d_name`.
    const RECLEN: usize = 16;
    const NAME: usize = 19;

    let mut buf = Buf([0; 1024]);
    // SAFETY: async-signal-safe calls in the forked child; the kernel fills `buf` with whole records.
    unsafe {
        let failed = |call| WalkFailure {
            call,
            errno: *libc::__errno_location(),
        };
        loop {
            let n = libc::syscall(libc::SYS_getdents64, dir, buf.0.as_mut_ptr(), buf.0.len());
            if n < 0 {
                return Err(failed(WalkCall::Getdents64));
            }
            if n == 0 {
                return Ok(());
            }
            let mut closed = false;
            let mut at = 0;
            while at < n as usize {
                let reclen = usize::from(u16::from_ne_bytes([buf.0[at + RECLEN], buf.0[at + RECLEN + 1]]));
                let name = &buf.0[at + NAME..at + reclen];
                at += reclen;
                let mut fd: RawFd = 0;
                let mut digits = 0;
                for &b in name.iter().take_while(|&&b| b != 0) {
                    if !b.is_ascii_digit() {
                        digits = 0;
                        break;
                    }
                    fd = fd.wrapping_mul(10).wrapping_add(RawFd::from(b - b'0'));
                    digits += 1;
                }
                if digits == 0 || fd == dir {
                    continue;
                }
                closed |= visit(fd)? == Visit::Closed;
            }
            if closed && libc::lseek(dir, 0, libc::SEEK_SET) < 0 {
                return Err(failed(WalkCall::Lseek));
            }
        }
    }
}

/// Closes the descriptors `dir` (this forked child's `/proc/self/fd`, opened by
/// [`ProcDir::open_own_fd_dir`](crate::identity::ProcDir::open_own_fd_dir)) lists, as `closing`
/// says, but those in `keep` and `dir` itself; then closes `dir`, on every path. Under
/// [`Closing::CloseOnExec`] a descriptor whose `F_GETFD` answers `EBADF` is skipped: it is closed
/// already. A `close` counts as closed whatever it answers: Linux has released the number. A pass
/// that closed any starts the listing over, as glibc's `closefrom` fallback does; the walk ends at a
/// pass that closes none. `Err` is a failed `getdents64` or `lseek`, or an `F_GETFD` that answers
/// anything else; some descriptors may be left open after it.
///
/// # Safety
///
/// Called only in a forked child before `execve` (see the module docs), with `dir` a directory
/// descriptor it owns, which this call closes.
pub(crate) unsafe fn close_listed(dir: RawFd, keep: &[RawFd], closing: Closing) -> Result<(), WalkFailure> {
    // SAFETY: the caller's contract; the visitor makes only async-signal-safe calls.
    unsafe {
        let walked = walk(dir, |fd| {
            if keep.contains(&fd) {
                return Ok(Visit::Left);
            }
            if closing == Closing::CloseOnExec {
                let flags = libc::fcntl(fd, libc::F_GETFD);
                if flags < 0 {
                    return match *libc::__errno_location() {
                        libc::EBADF => Ok(Visit::Left),
                        errno => Err(WalkFailure {
                            call: WalkCall::Fcntl,
                            errno,
                        }),
                    };
                }
                if flags & libc::FD_CLOEXEC == 0 {
                    return Ok(Visit::Left);
                }
            }
            // Whatever it answers, Linux has released the number (`f_op->flush` errors come after
            // the release), as `dup_avoiding` relies on too.
            libc::close(fd);
            Ok(Visit::Closed)
        });
        libc::close(dir);
        walked
    }
}

/// Sets `FD_CLOEXEC` on every descriptor from 3 up that `dir` (this forked child's `/proc/self/fd`,
/// opened by [`ProcDir::open_own_fd_dir`](crate::identity::ProcDir::open_own_fd_dir)) lists, but
/// `dir` itself, and closes none; then closes `dir`, on every path. A descriptor whose `F_SETFD`
/// answers `EBADF` is skipped: it is closed already. Marking does not change the listing, so one
/// pass is enough. `Err` is a failed `getdents64`, or an `F_SETFD` that answers anything else; some
/// descriptors may be left unmarked after it.
///
/// # Safety
///
/// Called only in a forked child before `execve` (see the module docs), with `dir` a directory
/// descriptor it owns, which this call closes.
pub(crate) unsafe fn mark_listed(dir: RawFd) -> Result<(), WalkFailure> {
    // SAFETY: the caller's contract; the visitor makes only async-signal-safe calls.
    unsafe {
        let walked = walk(dir, |fd| {
            if fd < 3 {
                return Ok(Visit::Left);
            }
            if libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) < 0 {
                return match *libc::__errno_location() {
                    libc::EBADF => Ok(Visit::Left),
                    errno => Err(WalkFailure {
                        call: WalkCall::Fcntl,
                        errno,
                    }),
                };
            }
            Ok(Visit::Left)
        });
        libc::close(dir);
        walked
    }
}

/// A spawn's one `/proc` handle, shared by its steps that list the child's descriptors, or why it could
/// not be opened.
pub(crate) type SpawnProc = Result<Arc<ProcDir>, Arc<ViewUnreadable>>;

/// Opens `/proc` through `kernel`, moved off stdio and off the numbers in `keep_off` (sorted ascending),
/// which the spawn's fd map `dup2`s onto. `Err` is a failed move.
pub(crate) fn open_spawn_proc(kernel: &dyn Kernel, keep_off: &[RawFd]) -> io::Result<SpawnProc> {
    match kernel.open_proc() {
        Ok(proc) => {
            let proc = proc
                .moved_off(keep_off)
                .map_err(|e| io_context("moving the /proc handle", e))?;
            Ok(Ok(Arc::new(proc)))
        }
        Err(failure) => Ok(Err(Arc::new(failure.into()))),
    }
}

/// What a spawn's child marks its descriptors close-on-exec through ([`mark_inherited`](Self::mark_inherited)),
/// made in the parent before the clone.
#[derive(Debug)]
pub(crate) struct FdListing {
    proc: SpawnProc,
    /// A close-on-exec descriptor above stdio that the child closes right before it opens its
    /// `/proc/self/fd`, so that open finds a free number in a full table.
    placeholder: OwnedFd,
}

/// What failed in [`FdListing::mark_inherited`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MarkCall {
    /// `close_range` was refused, and the spawn has no `/proc` to walk.
    CloseRange,
    /// The `openat2` of the walk's `/proc/self/fd`.
    Openat2,
    /// A call of the walk.
    Walk(WalkCall),
}

impl MarkCall {
    pub(crate) const ALL: [MarkCall; 5] = [
        MarkCall::CloseRange,
        MarkCall::Openat2,
        MarkCall::Walk(WalkCall::Getdents64),
        MarkCall::Walk(WalkCall::Lseek),
        MarkCall::Walk(WalkCall::Fcntl),
    ];

    pub(crate) const fn name(self) -> &'static str {
        match self {
            MarkCall::CloseRange => "close_range",
            MarkCall::Openat2 => "openat2",
            MarkCall::Walk(WalkCall::Getdents64) => "getdents64",
            MarkCall::Walk(WalkCall::Lseek) => "lseek",
            MarkCall::Walk(WalkCall::Fcntl) => "fcntl",
        }
    }
}

/// The failure of [`FdListing::mark_inherited`]: what failed, and its errno.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MarkFailure {
    pub(crate) call: MarkCall,
    pub(crate) errno: i32,
}

impl FdListing {
    /// Opens `/proc` ([`open_spawn_proc`]) and reserves the placeholder. A `/proc` that cannot be opened
    /// is kept as its failure, not returned: the child needs it only where `close_range` is refused.
    /// `Err` is a failed move or placeholder.
    pub(crate) fn open(kernel: &dyn Kernel, keep_off: &[RawFd]) -> io::Result<FdListing> {
        let proc = open_spawn_proc(kernel, keep_off)?;
        let placeholder = rustix::event::eventfd(0, rustix::event::EventfdFlags::CLOEXEC)
            .map_err(|e| io_context("making the descriptor the walk reserves", e.into()))
            .and_then(|fd| above_stdio(fd).map_err(|e| io_context("moving the descriptor the walk reserves", e)))?;
        Ok(FdListing { proc, placeholder })
    }

    /// The `/proc` of this listing, which the hold of the same spawn shares.
    pub(crate) fn proc(&self) -> &SpawnProc {
        &self.proc
    }

    /// Sets `FD_CLOEXEC` on every descriptor from 3 up, and closes none: `close_range(3, ~0U,
    /// CLOSE_RANGE_CLOEXEC)`, and where that is refused (`ENOSYS` before 5.9, `EINVAL` before 5.11, a
    /// filter's errno), a [`mark_listed`] walk of `/proc/self/fd`, opened here, in the child:
    /// `self` resolves at the open. The placeholder is closed right before that open.
    ///
    /// # Safety
    ///
    /// Called only in a forked child before `execve` (see the module docs).
    pub(crate) unsafe fn mark_inherited(&self) -> Result<(), MarkFailure> {
        let failed = |call, errno| MarkFailure { call, errno };
        // SAFETY: raw system calls in the forked child, on descriptors it holds; nothing allocates.
        unsafe {
            if libc::syscall(
                libc::SYS_close_range,
                3 as libc::c_uint,
                libc::c_uint::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            ) == 0
            {
                return Ok(());
            }
            let refused = *libc::__errno_location();
            let Ok(proc) = &self.proc else {
                return Err(failed(MarkCall::CloseRange, refused));
            };
            libc::close(std::os::fd::AsRawFd::as_raw_fd(&self.placeholder));
            let dir = proc
                .open_own_fd_dir()
                .map_err(|e| failed(MarkCall::Openat2, e.raw_os_error()))?;
            mark_listed(std::os::fd::IntoRawFd::into_raw_fd(dir))
                .map_err(|walk| failed(MarkCall::Walk(walk.call), walk.errno))
        }
    }
}

#[cfg(test)]
#[path = "fd_walk_tests.rs"]
mod fd_walk_tests;
