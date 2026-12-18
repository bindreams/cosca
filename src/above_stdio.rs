//! Moving a descriptor out of the stdio slots.
//!
//! With 0, 1 or 2 closed, the lowest free number is a stdio slot, and a descriptor created there is
//! at risk twice: the application may `dup2` its stdio back over it, and std `dup2`s a child's
//! stdio into those slots before any `pre_exec` hook runs. A descriptor this crate holds for a
//! child's lifetime is therefore moved to 3 or above.

use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};

/// `fd`, moved to 3 or above, close-on-exec. A descriptor already at 3 or above is returned as it
/// is, so it must already be close-on-exec.
///
/// This narrows the hazard, it does not close it: no syscall that makes a descriptor takes a
/// minimum number, so each creates it at the lowest free number first, and the move follows. A
/// `dup2` by another thread onto a closed stdio slot in that gap is outside this function's
/// contract.
pub(crate) fn above_stdio(fd: OwnedFd) -> io::Result<OwnedFd> {
    above_stdio_keeping(fd).map_err(|(e, _)| e)
}

/// [`above_stdio`], handing `fd` back if it could not be moved.
#[cfg_attr(
    not(target_os = "linux"),
    allow(dead_code, reason = "only the Linux spawn keeps a pidfd it could not move")
)]
pub(crate) fn above_stdio_keeping(fd: OwnedFd) -> Result<OwnedFd, (io::Error, OwnedFd)> {
    if fd.as_raw_fd() >= FIRST_ABOVE_STDIO {
        return Ok(fd);
    }
    dup_cloexec(fd.as_fd(), FIRST_ABOVE_STDIO).map_err(|e| (e, fd))
}

/// `fd`, moved to 3 or above and off every number in `avoid` (sorted ascending), close-on-exec:
/// [`above_stdio`]'s, then a [`dup_avoiding`] dup when its number is one to avoid. A dup shares the
/// open file description. `Err` is the move's, after which `fd` is closed.
#[cfg_attr(
    not(target_os = "linux"),
    allow(dead_code, reason = "only Linux code keeps a descriptor off given numbers")
)]
pub(crate) fn above_stdio_avoiding(fd: OwnedFd, avoid: &[RawFd]) -> io::Result<OwnedFd> {
    debug_assert!(avoid.is_sorted(), "the numbers to avoid are sorted: {avoid:?}");
    let fd = above_stdio(fd)?;
    if avoid.binary_search(&fd.as_raw_fd()).is_err() {
        return Ok(fd);
    }
    let moved = dup_avoiding(fd.as_raw_fd(), avoid)?;
    // SAFETY: `moved` was just returned by a successful `F_DUPFD_CLOEXEC`: a fresh descriptor nothing
    // else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(moved) })
}

/// The first descriptor number above the stdio slots. Every `min` passed below is this or above it.
pub(crate) const FIRST_ABOVE_STDIO: RawFd = 3;
// A negative `min` would make `EINVAL` mean a bad argument, not a full table. A compile-time check:
// the forked child calls these, and an assertion there would format.
const _: () = assert!(FIRST_ABOVE_STDIO >= 0);

/// `fcntl(fd, F_DUPFD_CLOEXEC, min)` — a fresh, `FD_CLOEXEC`-set duplicate of `fd`, at the
/// lowest available number `>= min`. Retries `EINTR`. Async-signal-safe.
///
/// `EMFILE` when no number from `min` up is left. The kernel answers `EINVAL` for a `min` at or above
/// the descriptor limit; `min` is never negative here, so that is the only `EINVAL` and it is mapped to
/// `EMFILE`.
pub(crate) fn dup_fd_cloexec_at_or_above(fd: RawFd, min: RawFd) -> io::Result<RawFd> {
    // SAFETY: the caller keeps `fd` open for the call.
    let from = unsafe { BorrowedFd::borrow_raw(fd) };
    dup_cloexec(from, min).map(IntoRawFd::into_raw_fd)
}

/// [`dup_fd_cloexec_at_or_above`] for a caller that wants an owned descriptor: the one mapping of the
/// errnos.
fn dup_cloexec(from: BorrowedFd<'_>, min: RawFd) -> io::Result<OwnedFd> {
    rustix::io::retry_on_intr(|| rustix::io::fcntl_dupfd_cloexec(from, min)).map_err(|e| match e {
        rustix::io::Errno::INVAL => io::Error::from_raw_os_error(libc::EMFILE),
        e => io::Error::from(e),
    })
}

/// A `FD_CLOEXEC` duplicate of `fd`, at [`FIRST_ABOVE_STDIO`] or above and at a number not in `forbidden` (sorted
/// ascending). Re-requests above any candidate that lands on a forbidden number, closing the
/// collision first so its number is free again for whoever wants it.
///
/// Bounded by `forbidden.len()` retries: each collision raises `min` past that exact number, and
/// nothing in this loop ever frees a lower number back up, so the same forbidden number can
/// never be returned twice — each retry permanently rules out one more element of `forbidden`.
///
/// `EMFILE` when no number below the descriptor limit is left, including when the last one is
/// forbidden, so that the next `min` is the limit itself ([`dup_fd_cloexec_at_or_above`]). The
/// overflow of `min` is the same answer: no number is left above `i32::MAX`.
///
/// Async-signal-safe: no allocation. `dup_fd_cloexec_at_or_above`'s `?` propagates any other OS
/// failure as-is.
pub(crate) fn dup_avoiding(fd: RawFd, forbidden: &[RawFd]) -> io::Result<RawFd> {
    let mut min = FIRST_ABOVE_STDIO;
    loop {
        let tmp = dup_fd_cloexec_at_or_above(fd, min)?;
        if forbidden.binary_search(&tmp).is_err() {
            return Ok(tmp);
        }
        // SAFETY: `tmp` was just returned by a successful F_DUPFD_CLOEXEC — a fresh,
        // uniquely-owned descriptor nothing else references yet; closing it just frees its
        // number back up for whoever wants it.
        //
        // The result is intentionally ignored — the same way `OwnedFd`'s own `Drop` ignores
        // `close`'s result. On Linux, `close` runs the file's `f_op->flush` on EVERY close, not
        // just the last reference, so closing a dup of an NFS file with a pending writeback error
        // (`EIO`), or of a FUSE-backed file whose daemon returned an error to `FUSE_FLUSH`
        // (likewise `EIO`), can return -1 even though the fd table slot is released regardless.
        // `close` can also report `EINTR` for the same reason (the kernel maps a restarted signal
        // to `EINTR` after the slot is already cleared). `fd_map`'s `fd` is any caller-supplied
        // `Stdio::from_file`, so it can live on either. Treating that as fatal — worse, as a
        // `debug_assert!`ed logic bug — would panic `fd_map`'s post-fork child on a `close` that
        // did exactly what it was asked; std aborts a panicking child silently, so `spawn()` would
        // then wrongly return `Ok` for a child that never reached `exec`.
        let _ = unsafe { libc::close(tmp) };
        min = tmp
            .checked_add(1)
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EMFILE))?;
    }
}

#[cfg(test)]
#[path = "above_stdio_tests.rs"]
mod above_stdio_tests;
