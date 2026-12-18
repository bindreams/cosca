//! Marking a forked child's descriptors close-on-exec by a walk of `/dev/fd`, exactly: the walk
//! lists the child's own descriptor table, not a range of numbers.
//!
//! Why the listing is exact (xnu-12377.1.9):
//! - `bsd/miscfs/devfs/devfs_fdesc_support.c`, `devfs_devfd_readdir`, reads `current_proc()` when
//!   it runs, so a directory opened in the parent lists the table of whichever process reads it.
//!   It lists every slot below `fd_nfiles` that is occupied and not `UF_RESERVED`, bounded by the
//!   table and not by `RLIMIT_NOFILE`. Each entry's name is the decimal descriptor number.
//! - `bsd/vfs/vfs_syscalls.c`: `getdirentries64` calls `vnode_readdir64`. devfs lacks
//!   `VFC_VFSREADDIR_EXTENDED` (`bsd/vfs/vfs_conf.c`), so the kernel reads plain `dirent`s
//!   (`devfs_devfd_readdir` refuses the extended flag with `EINVAL`) into a kernel buffer of 3/8 of
//!   the user's size and converts each to a `struct direntry` in the user's buffer.
//!
//! The directory is opened by the parent, so a spawn that cannot open `/dev/fd` fails before it
//! forks. Its file offset is shared with the parent's copy: the walk starts with `lseek` to 0.
//!
//! The walk runs between fork and exec, so it is bound by that window's contract: raw system calls
//! and async-signal-safe libc only, no allocation, formatting or panic. `lseek` and `fcntl` are on
//! POSIX.1-2017's list of async-signal-safe functions; `__getdirentries64` is a bare trap into the
//! kernel with the buffer on the stack.
//!
//! `__getdirentries64` is libsystem_kernel's stub for `SYS_getdirentries64`, which Apple's own
//! `readdir` calls. It is private and not in `libc`; a failure of the walk is an error, never a
//! fallback.

use std::io;
use std::os::fd::{OwnedFd, RawFd};

unsafe extern "C" {
    /// The stub for `SYS_getdirentries64` (344): fills `buf` with `struct direntry` records and
    /// returns the bytes written, `0` at the end of the directory, `-1` and `errno` on failure. A
    /// buffer of at least `GETDIRENTRIES64_EXTENDED_BUFSIZE` (1024) bytes has its last 4 bytes
    /// taken by the kernel for flags: the return value counts record bytes only.
    fn __getdirentries64(
        fd: libc::c_int,
        buf: *mut libc::c_void,
        nbytes: libc::size_t,
        basep: *mut libc::off_t,
    ) -> libc::ssize_t;
}

/// `struct direntry` (`bsd/sys/dirent.h`, `__DARWIN_STRUCT_DIRENTRY`) up to its name.
#[repr(C)]
struct Direntry {
    d_ino: u64,
    d_seekoff: u64,
    d_reclen: u16,
    d_namlen: u16,
    d_type: u8,
    d_name: [u8; 0],
}

const RECLEN: usize = std::mem::offset_of!(Direntry, d_reclen);
const NAMLEN: usize = std::mem::offset_of!(Direntry, d_namlen);
const NAME: usize = std::mem::offset_of!(Direntry, d_name);
const _: () = assert!(RECLEN == 16 && NAMLEN == 18 && NAME == 21);
const _: () = assert!(std::mem::size_of::<Direntry>() == 24);

/// Sets `FD_CLOEXEC` on every descriptor from 3 up that `dir` lists, but `dir` itself, and closes
/// none: `dir` is an `open("/dev/fd", O_RDONLY | O_DIRECTORY | O_CLOEXEC)` the parent made before
/// the fork, and is left open (the parent owns it). The listing is the calling process's own table.
/// A descriptor whose `F_SETFD` answers `EBADF` is skipped: it is closed already. Marking does not
/// change the listing, so one pass is enough. `Err` is the errno of a failed `lseek`,
/// `__getdirentries64` or any other `fcntl` failure, or `EIO` for a record that is not a well-formed
/// entry with a decimal name (see [`visit_records`]); some descriptors may be left unmarked after it.
///
/// # Safety
///
/// Called only in a forked child before `execve` (see the module docs), with `dir` as above and
/// owned by this one spawn: the child shares the parent's open file description, so its offset is
/// shared with every process holding it, and two walks of one `dir` would skip entries. The parent
/// opens `dir` per spawn ([`FdListing`]) and closes it after the fork; it is never cached or shared
/// between spawns.
unsafe fn mark_listed(dir: RawFd) -> Result<(), i32> {
    /// The read buffer, aligned for its records.
    #[repr(C, align(8))]
    struct Buf([u8; 4096]);

    let mut buf = Buf([0; 4096]);
    let mut base: libc::off_t = 0;
    // SAFETY: async-signal-safe calls in the forked child; the kernel fills `buf` with whole records.
    unsafe {
        if libc::lseek(dir, 0, libc::SEEK_SET) < 0 {
            return Err(*libc::__error());
        }
        loop {
            let n = __getdirentries64(dir, buf.0.as_mut_ptr().cast(), buf.0.len(), &raw mut base);
            if n < 0 {
                return Err(*libc::__error());
            }
            if n == 0 {
                return Ok(());
            }
            let Some(records) = buf.0.get(..n as usize) else {
                return Err(libc::EIO);
            };
            visit_records(records, dir, |fd| {
                if libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) < 0 {
                    match *libc::__error() {
                        libc::EBADF => {}
                        errno => return Err(errno),
                    }
                }
                Ok(())
            })?;
        }
    }
}

/// Calls `visit` with the number of every record in `records` (one `__getdirentries64` batch) that
/// names a descriptor from 3 up other than `dir`. A record that does not fit the batch, is shorter
/// than its header and name, or whose name is not 1 or more decimal digits fitting a `c_int`
/// answers `Err(EIO)`; a `visit` error is returned as it is. It cannot panic or loop: it runs in the
/// forked child.
fn visit_records(records: &[u8], dir: RawFd, mut visit: impl FnMut(RawFd) -> Result<(), i32>) -> Result<(), i32> {
    let mut at = 0;
    while at < records.len() {
        let Some(record) = records.get(at..) else {
            return Err(libc::EIO);
        };
        let field = |offset: usize| {
            let bytes = <[u8; 2]>::try_from(record.get(offset..offset + 2)?).ok()?;
            Some(usize::from(u16::from_ne_bytes(bytes)))
        };
        let (Some(reclen), Some(namlen)) = (field(RECLEN), field(NAMLEN)) else {
            return Err(libc::EIO);
        };
        // `reclen` covers the header and the name, which also keeps it above 0.
        if reclen > record.len() || NAME + namlen > reclen {
            return Err(libc::EIO);
        }
        let Some(name) = record.get(NAME..NAME + namlen) else {
            return Err(libc::EIO);
        };
        let mut fd: Option<RawFd> = Some(0);
        for &b in name {
            fd = if b.is_ascii_digit() {
                fd.and_then(|fd| fd.checked_mul(10)?.checked_add(RawFd::from(b - b'0')))
            } else {
                None
            };
        }
        match fd {
            Some(fd) if !name.is_empty() => {
                if fd >= 3 && fd != dir {
                    visit(fd)?;
                }
            }
            _ => return Err(libc::EIO),
        }
        at += reclen;
    }
    Ok(())
}

/// What a spawn's child marks its descriptors close-on-exec through
/// ([`mark_inherited`](Self::mark_inherited)): `/dev/fd`, opened by the parent for this one spawn.
#[derive(Debug)]
pub(crate) struct FdListing {
    dev_fd: OwnedFd,
}

/// The failure of [`FdListing::mark_inherited`]: the errno of the walk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MarkFailure {
    pub(crate) errno: i32,
}

impl FdListing {
    /// Opens `/dev/fd` and moves it above stdio. `Err` names `/dev/fd`; no child exists then.
    pub(crate) fn open() -> io::Result<FdListing> {
        let named = |e: io::Error| crate::error::io_context("opening /dev/fd", e);
        let dev_fd = rustix::fs::open(
            "/dev/fd",
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .map_err(|e| named(e.into()))?;
        let dev_fd = crate::above_stdio::above_stdio(dev_fd).map_err(named)?;
        Ok(FdListing { dev_fd })
    }

    /// [`mark_listed`] of this listing's `/dev/fd`.
    ///
    /// # Safety
    ///
    /// As [`mark_listed`]'s.
    pub(crate) unsafe fn mark_inherited(&self) -> Result<(), MarkFailure> {
        // SAFETY: the caller's contract; `dev_fd` is this spawn's own.
        unsafe { mark_listed(std::os::fd::AsRawFd::as_raw_fd(&self.dev_fd)) }.map_err(|errno| MarkFailure { errno })
    }
}

#[cfg(test)]
#[path = "fd_walk_tests.rs"]
mod fd_walk_tests;
