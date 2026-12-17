//! Closing a forked child's descriptors by a walk of its own `/proc/self/fd`, for a child that may
//! not use `close_range` (refused, or it must ask each descriptor's flags first).
//!
//! The walk runs between fork and exec, so it is bound by that window's contract: raw system calls
//! and async-signal-safe libc only, no allocation, formatting or panic.

use std::os::fd::RawFd;

/// Which of the listed descriptors [`close_listed`] closes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Closing {
    /// Every one.
    Every,
    /// Only those with `FD_CLOEXEC`: what an `execve` would close anyway, closed before it.
    CloseOnExec,
}

/// The call a failed [`close_listed`] failed in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WalkCall {
    Getdents64,
    Lseek,
    /// The `F_GETFD` of [`Closing::CloseOnExec`].
    Fcntl,
}

/// The failure of a [`close_listed`]: the call, and its errno.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WalkFailure {
    pub(crate) call: WalkCall,
    pub(crate) errno: i32,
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
        let walked = 'walk: loop {
            let n = libc::syscall(libc::SYS_getdents64, dir, buf.0.as_mut_ptr(), buf.0.len());
            if n < 0 {
                break Err(failed(WalkCall::Getdents64));
            }
            if n == 0 {
                break Ok(());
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
                if digits == 0 || fd == dir || keep.contains(&fd) {
                    continue;
                }
                if closing == Closing::CloseOnExec {
                    let flags = libc::fcntl(fd, libc::F_GETFD);
                    if flags < 0 {
                        match *libc::__errno_location() {
                            libc::EBADF => continue,
                            errno => {
                                break 'walk Err(WalkFailure {
                                    call: WalkCall::Fcntl,
                                    errno,
                                })
                            }
                        }
                    }
                    if flags & libc::FD_CLOEXEC == 0 {
                        continue;
                    }
                }
                // Whatever it answers, Linux has released the number (`f_op->flush` errors come after
                // the release), as `dup_avoiding` relies on too.
                libc::close(fd);
                closed = true;
            }
            if closed && libc::lseek(dir, 0, libc::SEEK_SET) < 0 {
                break Err(failed(WalkCall::Lseek));
            }
        };
        libc::close(dir);
        walked
    }
}

#[cfg(test)]
#[path = "fd_walk_tests.rs"]
mod fd_walk_tests;
