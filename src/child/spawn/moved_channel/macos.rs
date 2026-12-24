//! macOS's half of the gate. No call here makes a descriptor close-on-exec at once, so `spawn_lock` covers
//! the making and the flag: no cosca spawn on another thread inherits one in between.

use std::io;
use std::os::fd::{BorrowedFd, OwnedFd};

use rustix::io::{fcntl_setfd, Errno, FdFlags};
use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType};

use super::{ExitEdge, Part};
use crate::error::Error;
use crate::identity::Kernel;
use crate::os_process::macos::child::ArmedChild;
use crate::os_process::Exit;

/// A child's watches before it has a box, as the edge of its exit ([`ArmedChild::look`]).
pub(crate) struct ArmedEdge<'a, K> {
    pub(crate) armed: &'a ArmedChild<K>,
    /// This process's unique id, read before the fork.
    pub(crate) own: u64,
}

impl<K: Kernel + Send> ExitEdge for ArmedEdge<'_, K> {
    fn look(&mut self) -> io::Result<Exit<'_>> {
        self.armed.look(self.own).map_err(Error::into_io)
    }
}

/// What a [`MoveFailed`](super::MoveFailed)'s error calls the child.
pub(super) const CHILD: &str = "start-suspended";

/// What that error calls what the wait looks at for the child's exit.
pub(super) const EXIT: &str = "exit";

/// How that error says the kernel marked a message whose descriptor did not come: it need not (see [`receive`]).
pub(super) const NO_DESCRIPTOR: &str = "";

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
/// At a full descriptor table XNU fails that call with `EMFILE`, drops the descriptor and leaves the data
/// queued, so a second one follows at once. If it brings no data, the answer is the `EMFILE`, never "nothing
/// yet": a wait that went on would take the gate's later end for a child that never sent.
///
/// Stated limit: a program another thread starts outside cosca's spawns can inherit the descriptor, a read
/// end, if it is started between the two calls.
pub(super) fn receive(gate: BorrowedFd<'_>, data: &mut [u8]) -> Result<Part, Errno> {
    let _lock = crate::child::spawn::spawn_lock();
    let part = match super::recvmsg(gate, data, RecvFlags::DONTWAIT) {
        Err(Errno::MFILE) => match super::recvmsg(gate, data, RecvFlags::DONTWAIT) {
            Ok(part) if part.bytes > 0 => part,
            _ => return Err(Errno::MFILE),
        },
        first => first?,
    };
    if let Some(channel) = &part.channel {
        fcntl_setfd(channel, FdFlags::CLOEXEC)?;
    }
    Ok(part)
}
