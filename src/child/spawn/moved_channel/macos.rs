//! macOS's half of the gate. No call here makes a descriptor close-on-exec at once, so `spawn_lock` covers
//! the making and the flag: no cosca spawn on another thread inherits one in between.

use std::io;
use std::os::fd::{BorrowedFd, OwnedFd};

use rustix::io::{fcntl_setfd, Errno, FdFlags};
use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType};

use super::{ExitEdge, Part};
use crate::error::Error;
use crate::os_process::macos::ExitWatch;

/// A child's exit as its box's exit watch shows it.
impl ExitEdge for ExitWatch {
    fn exited(&self) -> io::Result<bool> {
        ExitWatch::exited(self).map_err(Error::into_io)
    }

    fn as_fd(&self) -> BorrowedFd<'_> {
        ExitWatch::as_fd(self)
    }
}

/// None: the socket carries `SO_NOSIGPIPE`.
pub(super) const SEND_FLAGS: SendFlags = SendFlags::empty();

/// A close-on-exec socket pair, this process's end first; a send on the child's raises no `SIGPIPE`. The
/// caller holds `spawn_lock`.
pub(super) fn socket_pair() -> io::Result<(OwnedFd, OwnedFd)> {
    debug_assert!(
        crate::child::spawn::spawn_lock_held_by_this_thread(),
        "a gate is made under spawn_lock on macOS"
    );
    let (parent, child) = rustix::net::socketpair(AddressFamily::UNIX, SocketType::STREAM, SocketFlags::empty(), None)?;
    fcntl_setfd(&parent, FdFlags::CLOEXEC)?;
    fcntl_setfd(&child, FdFlags::CLOEXEC)?;
    rustix::net::sockopt::set_socket_nosigpipe(&child, true)?;
    Ok((parent, child))
}

/// One `recvmsg` of `gate` into `data`, without blocking, its descriptor close-on-exec. Takes `spawn_lock`.
///
/// Stated limit: a program another thread starts outside cosca's spawns can inherit the descriptor, a read
/// end, if it is started between the two calls.
pub(super) fn receive(gate: BorrowedFd<'_>, data: &mut [u8]) -> Result<Part, Errno> {
    let _lock = crate::child::spawn::spawn_lock();
    let part = super::recvmsg(gate, data, RecvFlags::DONTWAIT)?;
    if let Some(channel) = &part.channel {
        fcntl_setfd(channel, FdFlags::CLOEXEC)?;
    }
    Ok(part)
}
