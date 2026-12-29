//! Linux's half of the gate.

use std::os::fd::BorrowedFd;

use rustix::io::Errno;
use rustix::net::{RecvFlags, SendFlags};

use super::Part;
pub(super) use crate::child::spawn::fork_exec::socket_pair;

/// What a [`MoveFailed`](super::MoveFailed)'s error calls the child.
pub(super) const CHILD: &str = "held child";

/// What that error calls what the wait looks at for the child's exit.
pub(super) const EXIT: &str = "pidfd";

/// How that error says the kernel marked a message whose descriptor did not come.
pub(super) const NO_DESCRIPTOR: &str = " (MSG_CTRUNC)";

pub(in crate::child::spawn) const SEND_FLAGS: SendFlags = SendFlags::NOSIGNAL;

/// One `recvmsg` of `gate` into `data`, without blocking, its descriptor close-on-exec.
pub(super) fn receive(gate: BorrowedFd<'_>, data: &mut [u8]) -> Result<Part, Errno> {
    super::recvmsg(gate, data, RecvFlags::DONTWAIT | RecvFlags::CMSG_CLOEXEC)
}
