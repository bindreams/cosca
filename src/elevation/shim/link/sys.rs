//! The link's system calls: its sockets and descriptors.
//!
//! Every descriptor is created `CLOEXEC`. macOS cannot do it atomically, so creation runs under
//! `spawn_lock`: a cosca spawn never inherits one, but a program started without cosca can: see
//! [`spawn_lock`](crate::spawn_lock).

use std::io::{self, PipeReader, PipeWriter};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;

use rustix::event::{PollFd, PollFlags};
use rustix::io::Errno;
use rustix::net::SendFlags;

use super::probe::Probe;
use crate::elevation::shim::private_dir::PrivateDir;

/// Runs `create`, which makes descriptors, under `spawn_lock` on macOS.
fn create_fds<T>(probe: &Probe, create: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    #[cfg(target_os = "macos")]
    let _guard = crate::child::spawn::spawn_lock();
    let made = create()?;
    probe.fd_created(spawn_lock_is_held());
    Ok(made)
}

#[cfg(all(test, target_os = "macos"))]
fn spawn_lock_is_held() -> bool {
    crate::child::spawn::spawn_lock_held_by_this_thread()
}

#[cfg(not(all(test, target_os = "macos")))]
fn spawn_lock_is_held() -> bool {
    false
}

// macOS: the connection carries `SO_NOSIGPIPE` (see `bind_listener`). Linux: suppressed per send.
#[cfg(target_os = "macos")]
const SEND_FLAGS: SendFlags = SendFlags::empty();
#[cfg(not(target_os = "macos"))]
const SEND_FLAGS: SendFlags = SendFlags::NOSIGNAL;

/// Why the socket's path could not be made. Only Linux goes through `/proc`, so only there can it
/// fail.
#[cfg(target_os = "linux")]
pub(super) enum SocketPathError {
    /// `/proc` is not mounted, not this process's, or not readable.
    Proc(io::Error),
    /// Anything else (out of descriptors or memory).
    Other(io::Error),
}

#[cfg(not(target_os = "linux"))]
pub(super) enum SocketPathError {}

impl SocketPathError {
    /// Whether the error is about `/proc`, and the underlying error.
    pub(super) fn into_parts(self) -> (bool, io::Error) {
        #[cfg(target_os = "linux")]
        return match self {
            SocketPathError::Proc(e) => (true, e),
            SocketPathError::Other(e) => (false, e),
        };
        #[cfg(not(target_os = "linux"))]
        match self {}
    }
}

/// The path to bind the socket named `name` in `dir` at.
///
/// Linux: through `/proc/thread-self/fd/<dir fd>` (`/proc/self` is the main thread's, which is wrong
/// after `unshare(CLONE_FILES)` or when that thread is gone), so that `sun_path` holds a short name whatever the length
/// of `TMPDIR`. The path is tried and compared with the descriptor before it is used; if `/proc` is
/// not usable (not mounted, a different one mounted), that is the error, and there is no fallback to
/// the long path.
#[cfg(target_os = "linux")]
pub(super) fn socket_path(probe: &Probe, dir: &PrivateDir, name: &str) -> Result<std::path::PathBuf, SocketPathError> {
    use std::os::fd::AsRawFd;
    let via_proc = probe
        .proc_root()
        .join(format!("thread-self/fd/{}", dir.dir_fd().as_raw_fd()));
    let opened = match probe.proc_open_error() {
        Some(injected) => Err(injected),
        None => rustix::fs::openat(
            rustix::fs::CWD,
            &via_proc,
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        ),
    };
    let opened = opened.map_err(|e| {
        // Only these say that `/proc` is not what it must be; running out of descriptors or memory
        // is not about `/proc`.
        // EPERM is how TOMOYO and seccomp deny it; SELinux, AppArmor and Smack use EACCES.
        if matches!(
            e,
            Errno::NOENT | Errno::NOTDIR | Errno::LOOP | Errno::ACCESS | Errno::PERM
        ) {
            SocketPathError::Proc(e.into())
        } else {
            SocketPathError::Other(e.into())
        }
    })?;
    let (through_proc, own) = (
        rustix::fs::fstat(&opened).map_err(|e| SocketPathError::Other(e.into()))?,
        rustix::fs::fstat(dir.dir_fd()).map_err(|e| SocketPathError::Other(e.into()))?,
    );
    if (through_proc.st_dev, through_proc.st_ino) != (own.st_dev, own.st_ino) {
        return Err(SocketPathError::Proc(io::Error::other(format!(
            "{} is not this process's descriptor {}",
            via_proc.display(),
            dir.dir_fd().as_raw_fd()
        ))));
    }
    Ok(via_proc.join(name))
}

/// The longest `<real tmp>/<directory name>/<name>` that works. macOS binds by that full path, so
/// the limit is `sun_path` less its NUL. Linux binds through `/proc`, but the shim opens the
/// directory by its full path (and a path of `PATH_MAX` or more cannot be opened), so the limit is
/// `PATH_MAX` less the NUL.
pub(super) fn socket_path_limit() -> usize {
    #[cfg(target_os = "linux")]
    return libc::PATH_MAX as usize - 1;
    #[cfg(not(target_os = "linux"))]
    // SAFETY: an all-zero `sockaddr_un` is valid.
    return unsafe { std::mem::zeroed::<libc::sockaddr_un>() }.sun_path.len() - 1;
}

/// Whether the socket's full path, `<real tmp>/<directory name>/<name>`, is short enough.
/// `Err((length, limit))`: it would be `length` bytes, over the longest that works, `limit`.
pub(super) fn full_path_fits(real_tmp: &Path, name: &str) -> Result<(), (usize, usize)> {
    let length = real_tmp.as_os_str().len() + 1 + crate::elevation::shim::private_dir::NAME_LEN + 1 + name.len();
    let limit = socket_path_limit();
    if length > limit {
        Err((length, limit))
    } else {
        Ok(())
    }
}

/// macOS has no `bindat`, so the socket is bound at its full path.
#[cfg(not(target_os = "linux"))]
pub(super) fn socket_path(_: &Probe, dir: &PrivateDir, name: &str) -> Result<std::path::PathBuf, SocketPathError> {
    Ok(dir.path().join(name))
}

/// Removes the socket named `name` from the directory open as `dir`: relative to the descriptor, so
/// no path length matters.
pub(super) fn unlink_socket(dir: BorrowedFd<'_>, name: &str) -> Result<(), Errno> {
    rustix::fs::unlinkat(dir, name, rustix::fs::AtFlags::empty())
}

/// Binds the listener at `path`, nonblocking.
pub(super) fn bind_listener(probe: &Probe, path: &Path) -> io::Result<UnixListener> {
    let listener = create_fds(probe, || {
        let listener = UnixListener::bind(path)?;
        // macOS: std sets `SO_NOSIGPIPE` when it makes the socket, before `listen`
        // (`library/std/src/sys/net/connection/socket/unix.rs`), and XNU copies it into every
        // connection `accept` returns (`sonewconn_internal`, `bsd/kern/uipc_socket2.c`).
        #[cfg(target_os = "macos")]
        debug_assert!(
            matches!(rustix::net::sockopt::socket_nosigpipe(listener.as_fd()), Ok(true)),
            "std sets SO_NOSIGPIPE on the listener"
        );
        probe.listener_made(listener.as_fd());
        Ok::<_, io::Error>(listener)
    })?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

/// Accepts one connection, which the caller prepares ([`prepare_conn`]). `Ok(None)` when none is
/// queued.
///
/// On macOS the accepted socket inherits `O_NONBLOCK` and `SO_NOSIGPIPE` from the listener; on Linux
/// it does not inherit `O_NONBLOCK`.
pub(super) fn accept(probe: &Probe, listener: &UnixListener) -> io::Result<Option<UnixStream>> {
    match create_fds(probe, || listener.accept().map(|(conn, _)| conn)) {
        Ok(conn) => Ok(Some(conn)),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
        Err(e) => Err(e),
    }
}

/// Makes an accepted connection nonblocking. On macOS it already is ([`accept`]).
pub(super) fn prepare_conn(conn: &UnixStream) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        debug_assert!(
            matches!(rustix::net::sockopt::socket_nosigpipe(conn.as_fd()), Ok(true)),
            "an accepted connection inherits SO_NOSIGPIPE from the listener"
        );
        debug_assert!(
            matches!(rustix::fs::fcntl_getfl(conn), Ok(flags) if flags.contains(rustix::fs::OFlags::NONBLOCK)),
            "an accepted connection inherits O_NONBLOCK from the listener"
        );
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    conn.set_nonblocking(true)
}

/// A pipe with a nonblocking write end, for the wake pipe and the settled pipe. A write to a full
/// pipe then fails with `EAGAIN` instead of blocking, and the pipe is readable, which is all either
/// byte is for.
pub(super) fn pipe(probe: &Probe) -> io::Result<(PipeReader, PipeWriter)> {
    create_fds(probe, || {
        let (reader, writer) = crate::pipe::pair()?;
        crate::pipe::set_nonblocking(&writer)?;
        Ok((reader, writer))
    })
}

/// Writes one byte to a nonblocking pipe.
pub(super) fn write_byte(fd: BorrowedFd<'_>) -> Result<(), Errno> {
    rustix::io::retry_on_intr(|| rustix::io::write(fd, &[1])).map(drop)
}

/// The effective uid of the process that connected `conn`.
#[cfg(target_os = "linux")]
pub(super) fn peer_euid(conn: BorrowedFd<'_>) -> io::Result<u32> {
    Ok(rustix::net::sockopt::socket_peercred(conn)?.uid.as_raw())
}

#[cfg(not(target_os = "linux"))]
pub(super) fn peer_euid(conn: BorrowedFd<'_>) -> io::Result<u32> {
    use std::os::fd::AsRawFd;
    let (mut uid, mut gid) = (0, 0);
    // SAFETY: `conn` is a live socket and both out-pointers are valid for the call.
    if unsafe { libc::getpeereid(conn.as_raw_fd(), &mut uid, &mut gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(uid)
}

/// Sends one byte without ever raising `SIGPIPE`.
pub(super) fn send_byte(conn: BorrowedFd<'_>, byte: u8) -> Result<(), Errno> {
    match rustix::io::retry_on_intr(|| rustix::net::send(conn, &[byte], SEND_FLAGS)) {
        Ok(1) => Ok(()),
        // A one-byte send that sends nothing cannot be told from a full buffer.
        Ok(_) => Err(Errno::AGAIN),
        Err(e) => Err(e),
    }
}

/// Sends the answer, `A` or `N`. Linux names cosca's pid, effective uid and effective gid explicitly
/// (`SCM_CREDENTIALS`): the shim checks them against argv, and the kernel attaches only the real uid
/// to a plain send, which a cosca whose real and effective uids differ would fail. macOS has the
/// shim read cosca's token from the listener instead.
pub(super) fn send_answer(conn: BorrowedFd<'_>, byte: u8) -> Result<(), Errno> {
    #[cfg(target_os = "linux")]
    {
        use crate::elevation::shim::creds::{send_with_credentials, Creds};
        send_with_credentials(conn, byte, Creds::own_effective()).map_err(|e| match e.kind() {
            io::ErrorKind::WouldBlock => Errno::AGAIN,
            _ => Errno::from_io_error(&e).unwrap_or(Errno::IO),
        })
    }
    #[cfg(not(target_os = "linux"))]
    send_byte(conn, byte)
}

/// What one nonblocking read found.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Read {
    Bytes(usize),
    Eof,
    /// Nothing to read yet.
    Empty,
    Failed(Errno),
}

pub(super) fn read_some(conn: BorrowedFd<'_>, buf: &mut [u8]) -> Read {
    debug_assert!(!buf.is_empty(), "a read of nothing reads as EOF");
    match rustix::io::retry_on_intr(|| rustix::io::read(conn, &mut *buf)) {
        Ok(0) => Read::Eof,
        Ok(n) => Read::Bytes(n),
        Err(Errno::AGAIN) => Read::Empty,
        Err(e) => Read::Failed(e),
    }
}

/// Blocks until `conn` is readable (or hung up, or in error) or `settled` is. `on_armed` gets the
/// number of descriptors about to be polled.
pub(super) fn wait_for_frame_or_outcome(
    conn: BorrowedFd<'_>,
    settled: &PipeReader,
    on_armed: impl FnOnce(usize),
) -> Result<(), Errno> {
    let mut fds = [PollFd::new(&conn, PollFlags::IN), PollFd::new(settled, PollFlags::IN)];
    on_armed(fds.len());
    crate::wait::poll_ready(&mut fds)
}
