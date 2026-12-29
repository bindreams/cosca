//! Linux's half of the hold ([`hold`](super)).
//!
//! Before the clone, this process makes the gate ([`moved_channel`]), a pidfd of itself and a `/proc`
//! handle ([`open`]). In the child, [`ready`]:
//!
//! 1. closes every close-on-exec descriptor but its own and the one the program's path names, if any
//!    ([`exec_through`]), which the `execve` would close: a held child would otherwise keep another
//!    spawn's pipe ends, and that spawn's output, open;
//! 2. moves the status channel onto a new one ([`Reporter::move_channel`]) and sends the read end
//!    over the gate: the message also says "held".
//!
//! This process waits for that message ([`await_move`](moved_channel::await_move)).
//!
//! The hold polls the pidfd of this process beside the gate. The gate alone would not do: another thread's
//! fork-without-exec may hold a copy of this process's end for as long as it lives, and the child would
//! outlive this process, held for good. `PR_SET_PDEATHSIG` would not do either: it fires when the thread
//! that made the child exits.

use std::ffi::OsStr;
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Component, Path};
use std::sync::Arc;

use rustix::io::Errno;

use super::HoldFailure;
use crate::above_stdio::above_stdio_avoiding;
use crate::child::spawn::fork_exec::{MoveFailure, Reporter};
use crate::child::spawn::moved_channel::{self, ExitEdge};
use crate::child::spawn::program::Program;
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

/// What of [`super::HoldStep`] is Linux's.
#[derive(Debug)]
pub(crate) struct HoldStep {
    /// This process, as the child polls it for its end.
    pub(super) this_process: OwnedFd,
    /// `/proc`, through which the child lists its own descriptors.
    proc: Arc<ProcDir>,
    /// The descriptor the program's path names ([`exec_through`]), which the hold leaves open.
    exec_through: Option<RawFd>,
    /// The step failure kind of a `dup3` that fails after the channel's send.
    dup3_kind: u8,
}

/// A call of [`ready`], as a failure of it is named.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Call {
    /// Of the child's `/proc/self/fd`.
    Openat2,
    Getdents64,
    Lseek,
    Fcntl,
    Socketpair,
    Sendmsg,
    Dup3,
}

impl Call {
    pub(super) const ALL: [Call; 7] = [
        Call::Openat2,
        Call::Getdents64,
        Call::Lseek,
        Call::Fcntl,
        Call::Socketpair,
        Call::Sendmsg,
        Call::Dup3,
    ];

    pub(super) const fn name(self) -> &'static str {
        match self {
            Call::Openat2 => "openat2",
            Call::Getdents64 => "getdents64",
            Call::Lseek => "lseek",
            Call::Fcntl => "fcntl",
            Call::Socketpair => "socketpair",
            Call::Sendmsg => "sendmsg",
            Call::Dup3 => "dup3",
        }
    }

    const fn failed(self, errno: i32) -> HoldFailure {
        super::Call::Ready(self).failed(errno)
    }

    /// The held spawn's error for a refusal of this call with `errno`, or `None` if it is not one. A
    /// refused `openat2` is `Unsupported`, as this process's own is ([`open`]).
    pub(super) fn unsupported(self, errno: i32) -> Option<Error> {
        match self {
            Call::Openat2 => FailedCall::openat2(Errno::from_raw_os_error(errno)).unsupported(OP),
            Call::Getdents64 | Call::Lseek | Call::Fcntl | Call::Socketpair | Call::Sendmsg | Call::Dup3 => None,
        }
    }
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
) -> Result<(OwnedFd, super::HoldStep), Error> {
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
    let step = super::HoldStep {
        gate: Arc::new(moved(child, "the held child's gate")?),
        platform: HoldStep {
            this_process: moved(this_process, "the pidfd of this process")?,
            proc,
            exec_through,
            dup3_kind,
        },
    };
    Ok((moved(parent, "this process's end of the gate")?, step))
}

/// The descriptor number `N` an `execve` of `path` reaches through, read from the path's form alone:
/// `/proc/self/fd/N`, `/proc/thread-self/fd/N` or `/dev/fd/N`, with or without more after it. The
/// `execve` resolves its path before it closes close-on-exec descriptors, so the hold keeps `N` open
/// for it. A path with `..` is not read: it cannot be resolved without the filesystem.
///
/// Stated limit: a descriptor the path reaches any other way (a symlink, a relative path) is closed.
pub(super) fn exec_through(path: &Path) -> Option<RawFd> {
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

/// Closes what the exec would, then reports "held". Returns a second descriptor to poll for this
/// process's death, or `None` if the gate's end shows it.
///
/// Here the report is the channel's move, and the descriptor is always the pidfd of this process. `Err`
/// is a failed call before the move ended, on the old channel, which is intact then. A `dup3` that fails
/// after the move's send writes its own record, of the step's `dup3_kind`, and ends the child.
///
/// # Safety
///
/// As [`hold`](super::hold).
pub(super) unsafe fn ready(step: &super::HoldStep, reporter: Reporter) -> Result<Option<RawFd>, HoldFailure> {
    let gate = step.gate.as_raw_fd();
    let step = &step.platform;
    let this_process = step.this_process.as_raw_fd();
    // SAFETY: raw system calls and async-signal-safe wrappers on descriptors this child holds; nothing
    // allocates.
    unsafe {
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
                MoveFailure::Channel(errno) => Call::Socketpair.failed(errno),
                MoveFailure::Send(errno) => Call::Sendmsg.failed(errno),
            })?;
    }
    Ok(Some(this_process))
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
