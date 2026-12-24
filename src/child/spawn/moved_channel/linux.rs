//! Linux's half of the gate.

use std::io;
use std::os::fd::{BorrowedFd, OwnedFd};

use rustix::io::Errno;
use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType};

use super::Part;

/// What a [`MoveFailed`](super::MoveFailed)'s error calls the child.
pub(super) const CHILD: &str = "held child";

/// What that error calls what the wait looks at for the child's exit.
pub(super) const EXIT: &str = "pidfd";

/// How that error says the kernel marked a message whose descriptor did not come.
pub(super) const NO_DESCRIPTOR: &str = " (MSG_CTRUNC)";

pub(in crate::child::spawn) const SEND_FLAGS: SendFlags = SendFlags::NOSIGNAL;

/// A close-on-exec socket pair, this process's end first. It keeps message boundaries.
pub(super) fn socket_pair() -> io::Result<(OwnedFd, OwnedFd)> {
    rustix::net::socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, SocketFlags::CLOEXEC, None)
        .map_err(io::Error::from)
}

/// One `recvmsg` of `gate` into `data`, without blocking, its descriptor close-on-exec.
pub(super) fn receive(gate: BorrowedFd<'_>, data: &mut [u8]) -> Result<Part, Errno> {
    super::recvmsg(gate, data, RecvFlags::DONTWAIT | RecvFlags::CMSG_CLOEXEC)
}
