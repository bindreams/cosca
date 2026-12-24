//! Linux: the held spawn's hold before the `execve`, the last in-child step on the fork-exec core
//! ([`fork_exec`](super::fork_exec), "The held spawn").
//!
//! Before the clone, this process makes the gate ([`moved_channel`]), a pidfd of itself and a `/proc`
//! handle ([`open`]). In the child, [`hold`]:
//!
//! 1. closes every close-on-exec descriptor but its own and the one the program's path names, if any
//!    ([`exec_through`]), which the `execve` would close: a held child would otherwise keep another
//!    spawn's pipe ends, and that spawn's output, open;
//! 2. moves the status channel onto a pipe it makes ([`Reporter::move_channel`]) and sends the read end
//!    over the gate: the message also says "held";
//! 3. waits in `poll`, with no timeout, on the gate and on the pidfd of this process. On every wake it
//!    reads the gate first: a release byte lets the child go on to its `execve`, whatever else is ready.
//!    This process's send of the release has finished before it ends, so once its pidfd is readable an
//!    empty gate means no release is coming. That, or the gate's end, ends the child with `_exit` and no
//!    record: nobody is left to read one, and the program never runs.
//!
//! The gate alone would not do: another thread's fork-without-exec may hold a copy of this process's end
//! for as long as it lives, and the child would outlive this process, held for good. `PR_SET_PDEATHSIG`
//! would not do either: it fires when the thread that made the child exits.
//!
//! This process waits for the message ([`await_move`](moved_channel::await_move)), and for the `execve`
//! after the release through the moved channel ([`ExecWait`]), which no other process can hold open.

use std::ffi::OsStr;
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Component, Path};
use std::sync::Arc;

use rustix::io::Errno;
use rustix::net::SendFlags;

use super::fork_exec::{MoveFailure, Reporter, Status};
use super::moved_channel::{self, ExecWait, ExitEdge};
use super::program::Program;
use crate::above_stdio::above_stdio_avoiding;
use crate::error::{io_context, Error};
use crate::identity::{FailedCall, Kernel, ProcDir};
use crate::os_process::linux::fd_walk::{close_listed, Closing, SpawnProc, WalkCall};
use crate::os_process::{Exit, WaitFor};

/// What a refusal of this step's needs names: the request that needs them.
const OP: &str = "spawn_suspended_with(SuspendMode::HoldBeforeExec)";

/// The data of the message that the child is held.
const HELD: [u8; HELD_LEN] = [0];

/// The length of that message's data.
pub(crate) const HELD_LEN: usize = 1;

/// The release byte; the child accepts any one byte.
const RELEASE: u8 = 1;

/// What the child's hold uses, every descriptor made in this process before the clone, at 3 or above and
/// on none of the fd map's numbers. Close-on-exec, so a spawn that does not hold leaves none of them to
/// its program.
#[derive(Debug)]
pub(crate) struct HoldStep {
    /// The child's end of the gate.
    gate: OwnedFd,
    /// This process, as the child polls it for its end.
    this_process: OwnedFd,
    /// `/proc`, through which the child lists its own descriptors.
    proc: Arc<ProcDir>,
    /// The descriptor the program's path names ([`exec_through`]), which the hold leaves open.
    exec_through: Option<RawFd>,
    /// The step failure kind of a `dup3` that fails after the channel's send.
    dup3_kind: u8,
}

/// A call the held child makes that `spawn`'s child does not, as a failure of it is named.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Call {
    /// Of its `/proc/self/fd`.
    Openat2,
    Getdents64,
    Lseek,
    Fcntl,
    Pipe2,
    Sendmsg,
    Dup3,
    Poll,
    Recv,
}

impl Call {
    pub(crate) const ALL: [Call; 9] = [
        Call::Openat2,
        Call::Getdents64,
        Call::Lseek,
        Call::Fcntl,
        Call::Pipe2,
        Call::Sendmsg,
        Call::Dup3,
        Call::Poll,
        Call::Recv,
    ];

    pub(crate) const fn name(self) -> &'static str {
        match self {
            Call::Openat2 => "openat2",
            Call::Getdents64 => "getdents64",
            Call::Lseek => "lseek",
            Call::Fcntl => "fcntl",
            Call::Pipe2 => "pipe2",
            Call::Sendmsg => "sendmsg",
            Call::Dup3 => "dup3",
            Call::Poll => "poll",
            Call::Recv => "recv",
        }
    }

    const fn failed(self, errno: i32) -> HoldFailure {
        HoldFailure { call: self, errno }
    }

    /// The held spawn's error for this call failing in its child with `errno`. A refused `openat2` is
    /// `Unsupported`, as this process's own is ([`open`]); any other failure is [`Error::Io`] naming
    /// the call.
    pub(crate) fn error(self, errno: i32) -> Error {
        let named = || {
            Error::Io(io_context(
                format!("the held child's {}", self.name()),
                io::Error::from_raw_os_error(errno),
            ))
        };
        match self {
            Call::Openat2 => FailedCall::openat2(Errno::from_raw_os_error(errno))
                .unsupported(OP)
                .unwrap_or_else(named),
            _ => named(),
        }
    }
}

/// A failed call of the hold in the child: the call, and its errno.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HoldFailure {
    pub(crate) call: Call,
    pub(crate) errno: i32,
}

/// Opens what the hold of `program`'s spawn needs (module docs), off the numbers in `keep_off` that the
/// fd map `dup2`s onto, and returns this process's end of the gate beside the step. `proc` is the
/// spawn's, already off those numbers. `dup3_kind` is the step failure kind the child writes for a
/// `dup3` that fails after the channel's send.
///
/// A refused `pidfd_open` or `/proc` is `Unsupported`, naming the request; any other failure is
/// [`Error::Io`]. No child exists yet.
pub(crate) fn open(
    kernel: &dyn Kernel,
    proc: SpawnProc,
    keep_off: &[RawFd],
    program: &Program,
    dup3_kind: u8,
) -> Result<(OwnedFd, HoldStep), Error> {
    let exec_through = exec_through(Path::new(OsStr::from_bytes(program.file().to_bytes())));
    let mut keep_off = keep_off.to_vec();
    keep_off.sort_unstable();
    let moved = |fd: OwnedFd, what: &str| {
        above_stdio_avoiding(fd, &keep_off).map_err(|e| Error::Io(io_context(format!("moving {what}"), e)))
    };
    let (parent, child) =
        moved_channel::gate_pair().map_err(|e| Error::Io(io_context("making the held child's gate", e)))?;
    let this_process = kernel
        .pidfd_open(rustix::process::getpid(), rustix::process::PidfdFlags::empty())
        .map_err(|errno| {
            FailedCall::pidfd_open(errno)
                .unsupported(OP)
                .unwrap_or_else(|| Error::Io(io_context("pidfd_open of this process", errno.into())))
        })?;
    let proc = proc.map_err(|view| match view.unsupported(OP) {
        Some(refused) => refused,
        None => Error::Io(io_context(
            "opening /proc, which the held child lists to close its descriptors",
            io::Error::other(view),
        )),
    })?;
    let step = HoldStep {
        gate: moved(child, "the held child's gate")?,
        this_process: moved(this_process, "the pidfd of this process")?,
        proc,
        exec_through,
        dup3_kind,
    };
    Ok((moved(parent, "this process's end of the gate")?, step))
}

/// The descriptor number `N` an `execve` of `path` reaches through, read from the path's form alone:
/// `/proc/self/fd/N`, `/proc/thread-self/fd/N` or `/dev/fd/N`, with or without more after it. The
/// `execve` resolves its path before it closes close-on-exec descriptors, so the hold keeps `N` open
/// for it. A path with `..` is not read: it cannot be resolved without the filesystem.
///
/// Stated limit: a descriptor the path reaches any other way (a symlink, a relative path) is closed.
fn exec_through(path: &Path) -> Option<RawFd> {
    let mut parts = path.components();
    if parts.next()? != Component::RootDir || path.components().any(|part| part == Component::ParentDir) {
        return None;
    }
    let mut next = || match parts.next()? {
        Component::Normal(name) => name.to_str(),
        _ => None,
    };
    let fd = match next()? {
        "proc" if matches!(next()?, "self" | "thread-self") && next()? == "fd" => next()?,
        "dev" if next()? == "fd" => next()?,
        _ => return None,
    };
    // As `/proc` names a descriptor: decimal digits, with no leading zero.
    if !fd.bytes().all(|b| b.is_ascii_digit()) || (fd.len() > 1 && fd.starts_with('0')) {
        return None;
    }
    fd.parse().ok()
}

/// The hold (module docs): returns once the release byte has come. `Err` is a failed call the core
/// writes as this step's failure: before the channel's move ended, on the old channel, which is intact
/// then; after it, on the moved one (a failed `poll`, or a read of the gate that fails). A `dup3` that
/// fails after the move's send writes its own record, of the step's `dup3_kind`. An end of this process
/// with no release on the gate, or the end of the gate, ends the child here, with no record.
///
/// # Safety
///
/// Called only in the child of the clone, as the last step: bound by the core's contract (raw system
/// calls only). `reporter` is the core's.
pub(crate) unsafe fn hold(step: &HoldStep, reporter: Reporter) -> Result<(), HoldFailure> {
    let gate = step.gate.as_raw_fd();
    let this_process = step.this_process.as_raw_fd();
    // SAFETY: raw system calls and async-signal-safe wrappers on descriptors this child holds; nothing
    // allocates.
    unsafe {
        let errno = || *libc::__errno_location();
        let dir = step
            .proc
            .open_own_fd_dir()
            .map_err(|e| Call::Openat2.failed(e.raw_os_error()))?;
        close_listed(
            std::os::fd::IntoRawFd::into_raw_fd(dir),
            // -1 is no descriptor's number.
            &[gate, this_process, reporter.fd(), step.exec_through.unwrap_or(-1)],
            Closing::CloseOnExec,
        )
        .map_err(|failed| {
            match failed.call {
                WalkCall::Getdents64 => Call::Getdents64,
                WalkCall::Lseek => Call::Lseek,
                WalkCall::Fcntl => Call::Fcntl,
            }
            .failed(failed.errno)
        })?;
        reporter
            .move_channel(step.dup3_kind, &mut |read| {
                moved_channel::send_part(gate, &HELD, Some(read))
            })
            .map_err(|failed| match failed {
                MoveFailure::Pipe(errno) => Call::Pipe2.failed(errno),
                MoveFailure::Send(errno) => Call::Sendmsg.failed(errno),
            })?;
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

/// A child's pidfd, as the edge of its exit.
#[derive(Debug)]
pub(crate) struct PidfdEdge<'a>(pub(crate) BorrowedFd<'a>);

impl ExitEdge for PidfdEdge<'_> {
    fn look(&mut self) -> io::Result<Exit<'_>> {
        Ok(if crate::os_process::poll::is_readable(self.0)? {
            Exit::Exited
        } else {
            Exit::Running(WaitFor::Readable(self.0))
        })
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
    /// ([`MoveOutcome::Moved`](moved_channel::MoveOutcome::Moved)).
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
            match rustix::net::send(&gate, &[RELEASE], SendFlags::NOSIGNAL) {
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
