//! The moved status channel, from both sides. A child that runs beside its parent moves the channel onto a
//! pipe only it can write to ([`Reporter::move_channel`]) and sends the new read end over the *gate*, a
//! socket pair made before the fork ([`gate_pair`], [`send_part`]). The parent waits for that message
//! ([`await_move`]), and then for the child's exec, which the moved channel's end shows (`ExecWait`): no
//! other process can hold it open.
//!
//! The message's data is the sender's: its length is all this module knows of it ([`GateReader`]). A sender
//! may send it in parts: what came before the child failed or ended is the reader's to give. Linux's held
//! child sends one byte with the descriptor. macOS's child sends its unique id first, alone, and then the
//! descriptor with one more byte.
//!
//! [`Reporter::move_channel`]: super::fork_exec::Reporter::move_channel

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::time::Duration;

use rustix::event::{PollFd, PollFlags};
use rustix::io::Errno;
use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags};

use super::fork_exec::{Progress, Status};
use crate::above_stdio::{above_stdio, above_stdio_keeping, FIRST_ABOVE_STDIO};
use crate::error::{io_context, Error};
use crate::os_process::drive::{Control, Ended, Looked, Next};
use crate::os_process::poll::readable;
use crate::os_process::{Exit, WaitFor};

#[cfg(target_os = "linux")]
#[path = "moved_channel/linux.rs"]
mod platform;
#[cfg(target_os = "macos")]
#[path = "moved_channel/macos.rs"]
mod platform;
#[cfg(target_os = "macos")]
pub(crate) use platform::ArmedEdge;
#[cfg(target_os = "linux")]
pub(super) use platform::SEND_FLAGS;

#[path = "moved_channel/exec_wait.rs"]
mod exec_wait;
pub(crate) use exec_wait::{ExecWait, Execed};

// The gate =====

/// A new gate: this process's end, then the child's. Both are at 3 or above and close-on-exec, and a send
/// on the child's raises no `SIGPIPE`. On macOS the caller holds `spawn_lock`, as for
/// [`pipe::pair`](crate::pipe::pair).
pub(crate) fn gate_pair() -> io::Result<(OwnedFd, OwnedFd)> {
    let (parent, child) = platform::socket_pair()?;
    Ok((above_stdio(parent)?, above_stdio(child)?))
}

/// Sends `data`, the gate's message or a part of it, on `gate`, the child's end of a [`gate_pair`], with the
/// moved channel's read end attached (`SCM_RIGHTS`) if `channel` is one. Never raises `SIGPIPE`. `Err` is the
/// errno.
///
/// XNU's `ENOBUFS` is no failure of a send this small: its one allocation waits until it succeeds (`sosend`'s
/// `MGETHDR(M_WAIT)`, `mz_alloc`'s `Z_NOFAIL`; the older `mcache_alloc` retries a waiting call).
///
/// # Safety
///
/// `gate` and `channel` are open. Callable in the child of a fork: it allocates nothing.
pub(crate) unsafe fn send_part(gate: RawFd, data: &[u8], channel: Option<RawFd>) -> Result<(), i32> {
    use rustix::net::{sendmsg, SendAncillaryBuffer, SendAncillaryMessage};

    // SAFETY: both are open for the call, by the caller's contract.
    let (gate, channel) = unsafe {
        (
            BorrowedFd::borrow_raw(gate),
            channel.map(|channel| [BorrowedFd::borrow_raw(channel)]),
        )
    };
    let mut space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if let Some(channel) = &channel {
        if !control.push(SendAncillaryMessage::ScmRights(channel)) {
            // The buffer is sized for this one message.
            return Err(libc::EINVAL);
        }
    }
    loop {
        match sendmsg(gate, &[io::IoSlice::new(data)], &mut control, platform::SEND_FLAGS) {
            Ok(sent) if sent == data.len() => return Ok(()),
            // The gate holds a few bytes at most, so a part is whole or not sent.
            Ok(_) => return Err(libc::EIO),
            Err(Errno::INTR) => {}
            Err(e) => return Err(e.raw_os_error()),
        }
    }
}

/// What one non-blocking read of the gate found.
#[derive(Debug)]
pub(crate) enum Received {
    /// The message is whole, and this is its descriptor, close-on-exec.
    Channel(OwnedFd),
    /// The message is whole, and its descriptor is not there.
    Truncated,
    /// No whole message yet.
    Nothing,
    /// Every copy of the child's end is closed.
    End,
}

/// What one `recvmsg` answered.
#[derive(Debug)]
struct Part {
    bytes: usize,
    flags: ReturnFlags,
    channel: Option<OwnedFd>,
}

/// One `recvmsg` of `gate` into `data`. Retries `EINTR`.
fn recvmsg(gate: BorrowedFd<'_>, data: &mut [u8], flags: RecvFlags) -> Result<Part, Errno> {
    let mut space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let message = rustix::io::retry_on_intr(|| {
        rustix::net::recvmsg(gate, &mut [io::IoSliceMut::new(data)], &mut control, flags)
    })?;
    let channel = control.drain().find_map(|message| match message {
        RecvAncillaryMessage::ScmRights(mut fds) => fds.next(),
        _ => None,
    });
    Ok(Part {
        bytes: message.bytes,
        flags: message.flags,
        channel,
    })
}

/// Reads the one message of a gate, which a stream may hand over in parts.
#[derive(Debug)]
pub(crate) struct GateReader<'g> {
    gate: BorrowedFd<'g>,
    /// As long as the message's data, of which the first `arrived` bytes have come.
    data: Vec<u8>,
    arrived: usize,
    channel: Option<OwnedFd>,
    truncated: bool,
}

impl<'g> GateReader<'g> {
    /// A reader of `gate`, this process's end, for a message of `len` bytes of data.
    pub(crate) fn new(gate: BorrowedFd<'g>, len: usize) -> GateReader<'g> {
        debug_assert!(len > 0, "a message with no data reads as the gate's end");
        GateReader {
            gate,
            data: vec![0; len],
            arrived: 0,
            channel: None,
            truncated: false,
        }
    }

    /// One read, without blocking. Not called again once the message is whole. On macOS it takes
    /// `spawn_lock` for the call, so the caller does not hold it.
    pub(crate) fn read(&mut self) -> io::Result<Received> {
        debug_assert!(!self.is_whole(), "the gate is read past its message");
        let part = match platform::receive(self.gate, &mut self.data[self.arrived..]) {
            Ok(part) => part,
            Err(Errno::AGAIN) => return Ok(Received::Nothing),
            Err(e) => return Err(e.into()),
        };
        if part.bytes == 0 {
            return Ok(Received::End);
        }
        self.arrived += part.bytes;
        self.truncated |= part.flags.contains(ReturnFlags::CTRUNC);
        self.channel = self.channel.take().or(part.channel);
        if !self.is_whole() {
            return Ok(Received::Nothing);
        }
        Ok(match self.channel.take() {
            Some(channel) if !self.truncated => Received::Channel(channel),
            _ => Received::Truncated,
        })
    }

    fn is_whole(&self) -> bool {
        self.data().len() == self.data.len()
    }

    /// The message's data that has arrived so far, whatever became of its descriptor.
    pub(crate) fn data(&self) -> &[u8] {
        &self.data[..self.arrived]
    }

    pub(crate) fn as_fd(&self) -> BorrowedFd<'g> {
        self.gate
    }
}

// The wait for the move =====

/// The exit of a child, as the wait for its move looks at it and blocks on it.
pub(crate) trait ExitEdge {
    /// Whether the child has exited, and if not, what turns readable once that may have changed. Does not
    /// block. [`Exit::Recheck`]: nothing will, and the wait looks again after a backoff.
    fn look(&mut self) -> io::Result<Exit<'_>>;
}

/// How the wait for a child's move ended.
#[derive(Debug)]
pub(crate) enum MoveOutcome {
    /// The child sent its channel, which `status` now reads.
    Moved,
    /// The channel holds a failure, or ended with no message: the child ended before its move.
    Settled,
    /// The child exited, and neither a message nor the channel's end came: another process holds the
    /// channel's write end. The program did not start.
    ExitedUnmoved,
    /// The wait could not be seen through. The child may go on.
    Failed(MoveFailed),
}

/// Why a child's move could not be seen through.
#[derive(Debug)]
pub(crate) enum MoveFailed {
    /// The gate's message came without its descriptor (this process is at `RLIMIT_NOFILE`, or a security
    /// module refused it). The child has moved its channel and goes on.
    Truncated,
    /// The channel came, and could not be moved above stdio, with this error. The child goes on, as for
    /// `Truncated`.
    Unmovable(io::Error),
    /// The gate or the channel could not be read, with this error. The child may have moved its channel,
    /// or have ended.
    Unknown(io::Error),
    /// A look at the child's exit failed with this error, or the `poll` that waits for it, the channel and
    /// the gate did. The child may have moved its channel, or have ended.
    Unlooked(io::Error),
}

impl MoveFailed {
    /// The spawn's error for this failure.
    pub(crate) fn error(self) -> Error {
        use platform::{CHILD, EXIT, NO_DESCRIPTOR};

        Error::Io(match self {
            MoveFailed::Truncated => io::Error::other(format!(
                "the {CHILD}'s status channel arrived without its descriptor{NO_DESCRIPTOR}: this process is \
                 at RLIMIT_NOFILE, or a security module refused it"
            )),
            MoveFailed::Unmovable(e) => io_context(format!("moving the {CHILD}'s status channel above stdio"), e),
            MoveFailed::Unknown(e) => io_context(format!("reading the {CHILD}'s gate or status channel"), e),
            MoveFailed::Unlooked(e) => io_context(format!("looking at the {CHILD}'s {EXIT}"), e),
        })
    }
}

/// Waits, with no timeout, until the child whose exit is `child` has moved its channel, or shows it never
/// will, reading `gate` and `status` (the channel). The child's progress through its steps bounds the wait.
/// On [`MoveOutcome::Moved`], `status` reads the moved channel. What the child sent of the message's data is
/// `gate`'s to give, whatever the outcome but an error of the gate.
///
/// Each round reads, in this order: whether the child has exited, then the channel, then the gate, each
/// without blocking, and only then decides. The child writes its records before its message, and sends that
/// before its move closes the old channel, so a child seen exited has said all it will, and a message is
/// never missed for the channel's end. A failure record decides first, then the whole message: once the
/// child has moved, it does not matter that a look at its exit failed. Neither the exit's descriptor nor the
/// gate may sit in a stdio slot: another thread may `dup2` over it.
pub(crate) fn await_move(gate: &mut GateReader<'_>, status: &mut Status, child: &mut dyn ExitEdge) -> MoveOutcome {
    debug_assert!(
        gate.as_fd().as_raw_fd() >= FIRST_ABOVE_STDIO,
        "the gate sits in a stdio slot"
    );
    let mut gate_open = true;
    let mut control = Control::new();
    // A block that failed, or that an error of a descriptor ended: the next round's look.
    let mut failed_block = None;
    loop {
        control.before_look(None);
        let exit = match failed_block.take() {
            Some(e) => Err(e),
            None => child.look(),
        };
        let progress = status.progress();
        let arrived = gate.arrived;
        let received = if gate_open { gate.read() } else { Ok(Received::End) };

        // The child sent what it did before it failed, so the one read above has it all.
        if let Ok(Progress::Failed(_)) = progress {
            return MoveOutcome::Settled;
        }
        match received {
            Ok(Received::Channel(read)) => {
                return match above_stdio_keeping(read) {
                    Ok(read) => match status.move_to(read) {
                        Ok(()) => MoveOutcome::Moved,
                        Err(e) => MoveOutcome::Failed(MoveFailed::Unknown(e)),
                    },
                    Err((e, _)) => MoveOutcome::Failed(MoveFailed::Unmovable(e)),
                };
            }
            Ok(Received::Truncated) => return MoveOutcome::Failed(MoveFailed::Truncated),
            // The rest may be there too, and nothing else read above may settle the wait before it is read.
            Ok(Received::Nothing) if gate.arrived > arrived => continue,
            Ok(Received::Nothing) => {}
            // Every copy of the child's end is closed: its end stays readable, so it is not polled again.
            Ok(Received::End) => gate_open = false,
            Err(e) => return MoveOutcome::Failed(MoveFailed::Unknown(e)),
        }
        let progress = match progress {
            Ok(progress) => progress,
            Err(e) => return MoveOutcome::Failed(MoveFailed::Unknown(e)),
        };
        let exit = match exit {
            Ok(exit) => exit,
            Err(e) => return MoveOutcome::Failed(MoveFailed::Unlooked(e)),
        };
        if let Progress::Ended { .. } = progress {
            return MoveOutcome::Settled;
        }
        let (looked, exit) = match exit {
            Exit::Exited => return MoveOutcome::ExitedUnmoved,
            Exit::Running(WaitFor::Readable(exit)) => (Looked::Wait, Some(exit)),
            Exit::Recheck => (Looked::Recheck, None),
        };
        debug_assert!(
            exit.is_none_or(|exit| exit.as_raw_fd() >= FIRST_ABOVE_STDIO),
            "the child's exit descriptor sits in a stdio slot"
        );
        let pause = match control.after_look(looked, None) {
            Next::Wait => None,
            Next::Pause(step) => Some(step),
            next => unreachable!("{next:?} answers an unbounded wait that is not done"),
        };
        let gate = gate_open.then(|| gate.as_fd());
        failed_block = block(&mut wake_set(exit, status.as_fd(), gate), pause).err();
        if pause.is_none() {
            control.waited(Ended::NotReleased);
        }
    }
}

/// One block of [`await_move`] on `set`, for up to `pause`. An error a descriptor reports is the block's: the
/// `poll` answers it at once each time, so a wait that went on would spin.
fn block(set: &mut [PollFd<'_>], pause: Option<Duration>) -> io::Result<()> {
    crate::wait::poll_within(set, pause)?;
    set.iter().try_for_each(|polled| readable(polled.revents()))
}

/// What [`await_move`] blocks on: the child's exit, if it has a descriptor to wait on, the channel, and the
/// gate until its end.
pub(super) fn wake_set<'a>(
    exit: Option<BorrowedFd<'a>>,
    channel: BorrowedFd<'a>,
    gate: Option<BorrowedFd<'a>>,
) -> Vec<PollFd<'a>> {
    [exit, Some(channel), gate]
        .into_iter()
        .flatten()
        .map(|fd| PollFd::from_borrowed_fd(fd, PollFlags::IN))
        .collect()
}

#[cfg(test)]
#[path = "moved_channel_tests.rs"]
mod moved_channel_tests;
