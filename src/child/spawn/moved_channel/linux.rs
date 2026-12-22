//! Linux's half of the gate.

use std::io;
use std::os::fd::{BorrowedFd, OwnedFd};

use rustix::io::Errno;
use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType};

use super::Part;

pub(super) const SEND_FLAGS: SendFlags = SendFlags::NOSIGNAL;

/// A close-on-exec socket pair, this process's end first. It keeps message boundaries.
pub(super) fn socket_pair() -> io::Result<(OwnedFd, OwnedFd)> {
    rustix::net::socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, SocketFlags::CLOEXEC, None)
        .map_err(io::Error::from)
}

/// One `recvmsg` of `gate` into `data`, without blocking, its descriptor close-on-exec.
pub(super) fn receive(gate: BorrowedFd<'_>, data: &mut [u8]) -> Result<Part, Errno> {
    super::recvmsg(gate, data, RecvFlags::DONTWAIT | RecvFlags::CMSG_CLOEXEC)
}
