//! The held spawn's hold before the `execve`, the last in-child step on the fork-exec core
//! ([`fork_exec`](super::fork_exec), "The held spawn"), and its release. What differs by OS is in
//! [`platform`].
//!
//! Before the clone, this process makes the gate ([`moved_channel`](super::moved_channel)). In the child,
//! [`hold`]:
//!
//! 1. has the platform close what the `execve` would and report "held" ([`platform::ready`]);
//! 2. waits in `poll`, with no timeout, on the gate and on the descriptor, if the platform gives one,
//!    that shows this process's death. On every wake it reads the gate first: a release byte lets the
//!    child go on to its `execve`, whatever else is ready. This process's send of the release has finished
//!    before it ends, so once its death shows, an empty gate means no release is coming. That, or the
//!    gate's end, ends the child with `_exit` and no record: nobody is left to read one, and the program
//!    never runs.
//!
//! This process waits for the `execve` after the release through the moved channel ([`ExecWait`]), which
//! no other process can hold open.

use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::Arc;

use rustix::io::Errno;

use super::fork_exec::{errno, Reporter, Status};
use super::moved_channel::{ExecWait, SEND_FLAGS};
use crate::error::{io_context, Error};

#[cfg(target_os = "linux")]
#[path = "hold/linux.rs"]
pub(crate) mod platform;

/// The release byte; the child accepts any one byte.
const RELEASE: u8 = 1;

/// What the child's hold uses, every descriptor made in this process before the clone, at 3 or above and
/// on none of the fd map's numbers. Close-on-exec, so a spawn that does not hold leaves none of them to
/// its program.
#[derive(Debug)]
pub(crate) struct HoldStep {
    /// The child's end of the gate.
    gate: Arc<OwnedFd>,
    platform: platform::HoldStep,
}

/// A call the held child makes that `spawn`'s child does not, as a failure of it is named.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Call {
    Poll,
    Recv,
    /// One of [`platform::ready`]'s.
    Ready(platform::Call),
}

impl Call {
    /// Every call, the platform's included.
    pub(crate) fn all() -> impl Iterator<Item = Call> {
        platform::Call::ALL
            .into_iter()
            .map(Call::Ready)
            .chain([Call::Poll, Call::Recv])
    }

    pub(crate) const fn name(self) -> &'static str {
        match self {
            Call::Ready(call) => call.name(),
            Call::Poll => "poll",
            Call::Recv => "recv",
        }
    }

    const fn failed(self, errno: i32) -> HoldFailure {
        HoldFailure { call: self, errno }
    }

    /// The held spawn's error for this call failing in its child with `errno`: the platform's refusal of
    /// its own call ([`platform::Call::unsupported`]), else [`Error::Io`] naming the call.
    pub(crate) fn error(self, errno: i32) -> Error {
        let named = || {
            Error::Io(io_context(
                format!("the held child's {}", self.name()),
                io::Error::from_raw_os_error(errno),
            ))
        };
        match self {
            Call::Ready(call) => call.unsupported(errno).unwrap_or_else(named),
            Call::Poll | Call::Recv => named(),
        }
    }
}

/// A failed call of the hold in the child: the call, and its errno.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HoldFailure {
    pub(crate) call: Call,
    pub(crate) errno: i32,
}

/// The hold (module docs): returns once the release byte has come. `Err` is a failed call the core
/// writes as this step's failure: [`platform::ready`]'s, or, once the child is held, a failed `poll` or a
/// read of the gate that fails, on the moved channel. An end of this process with no release on the gate,
/// or the end of the gate, ends the child here, with no record.
///
/// # Safety
///
/// Called only in the child of the clone, as the last step: bound by the core's contract (raw system
/// calls only). `reporter` is the core's.
pub(crate) unsafe fn hold(step: &HoldStep, reporter: Reporter) -> Result<(), HoldFailure> {
    let gate = step.gate.as_raw_fd();
    // SAFETY: `ready`'s contract is this function's. -1 is no descriptor's number, which `poll` skips.
    let this_process = unsafe { platform::ready(step, reporter) }?.unwrap_or(-1);
    // SAFETY: raw system calls and async-signal-safe wrappers on descriptors this child holds; nothing
    // allocates.
    unsafe {
        loop {
            let mut fds = [
                libc::pollfd {
                    fd: gate,
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: this_process,
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            if libc::poll(fds.as_mut_ptr(), 2, -1) == -1 {
                match errno() {
                    libc::EINTR => continue,
                    e => return Err(Call::Poll.failed(e)),
                }
            }
            // The gate first, whatever woke the poll (module docs).
            let mut byte = 0u8;
            match libc::recv(gate, (&raw mut byte).cast(), 1, libc::MSG_DONTWAIT) {
                1 => return Ok(()),
                // Every copy of this process's end is closed: the release can no longer come.
                0 => reporter.end_step(),
                _ => match errno() {
                    libc::EINTR => continue,
                    libc::EAGAIN => {}
                    e => return Err(Call::Recv.failed(e)),
                },
            }
            if fds[1].revents != 0 {
                reporter.end_step();
            }
        }
    }
}

/// A held child: this process's end of the gate and the moved channel.
#[derive(Debug)]
pub(crate) struct Hold {
    gate: OwnedFd,
    status: Status,
    pid: u32,
}

impl Hold {
    /// The hold of the child `pid`, whose `status` reads the moved channel
    /// ([`MoveOutcome::Moved`](super::moved_channel::MoveOutcome::Moved)).
    pub(crate) fn new(gate: OwnedFd, status: Status, pid: u32) -> Hold {
        Hold { gate, status, pid }
    }

    /// Sends the release byte and closes the gate: the child goes on to its `execve`. A send that finds
    /// the child's end gone (`EPIPE`, `ECONNRESET`, `ECONNREFUSED`) still gives the wait: the child has
    /// ended, and the channel says why. `Err` is any other failure of the send; the child is still held,
    /// or has ended.
    pub(crate) fn release(self) -> io::Result<ExecWait> {
        let Hold { gate, status, pid } = self;
        loop {
            match rustix::net::send(&gate, &[RELEASE], SEND_FLAGS) {
                Ok(1) | Err(Errno::PIPE | Errno::CONNRESET | Errno::CONNREFUSED) => break,
                // A one-byte message is whole or not sent.
                Ok(_) => return Err(io::ErrorKind::WriteZero.into()),
                Err(Errno::INTR) => {}
                Err(e) => return Err(e.into()),
            }
        }
        drop(gate);
        Ok(ExecWait::new(status, pid))
    }
}

#[cfg(test)]
#[path = "hold_tests.rs"]
pub(crate) mod hold_tests;
