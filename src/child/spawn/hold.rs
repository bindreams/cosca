//! Linux: the held spawn's hold before the `execve`, the last in-child step on the fork-exec core
//! ([`fork_exec`](super::fork_exec), "The held spawn").
//!
//! Before the clone, this process makes the gate (a `SOCK_SEQPACKET` socket pair), a pidfd of itself and
//! a `/proc` handle ([`open`]). In the child, [`hold`]:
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
//! This process waits for the message ([`await_held`]), and for the `execve` after the release through
//! the moved channel ([`ExecWait`]), which no other process can hold open.

use std::ffi::OsStr;
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Component, Path};

use rustix::event::{PollFd, PollFlags};
use rustix::io::Errno;
use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendFlags};

use super::fork_exec::{MoveFailure, Progress, Reporter, Status};
use super::fork_spawn;
use super::program::Program;
use crate::above_stdio::{above_stdio_avoiding, above_stdio_keeping};
use crate::error::{io_context, Error};
use crate::identity::{FailedCall, Kernel, ProcDir, ViewUnreadable};
use crate::os_process::drive::{Step, Waitable};
use crate::os_process::linux::fd_walk::{close_listed, Closing, WalkCall};
use crate::os_process::WaitFor;

/// What a refusal of this step's needs names: the request that needs them.
const OP: &str = "spawn_suspended_with(SuspendMode::HoldBeforeExec)";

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
    proc: ProcDir,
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
/// fd map `dup2`s onto, and returns this process's end of the gate beside the step. `dup3_kind` is the
/// step failure kind the child writes for a `dup3` that fails after the channel's send.
///
/// A refused `pidfd_open` or `/proc` is `Unsupported`, naming the request; any other failure is
/// [`Error::Io`]. No child exists yet.
pub(crate) fn open(
    kernel: &dyn Kernel,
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
    let (parent, child) = rustix::net::socketpair(
        rustix::net::AddressFamily::UNIX,
        rustix::net::SocketType::SEQPACKET,
        rustix::net::SocketFlags::CLOEXEC,
        None,
    )
    .map_err(|e| Error::Io(io_context("making the held child's gate", e.into())))?;
    let this_process = kernel
        .pidfd_open(rustix::process::getpid(), rustix::process::PidfdFlags::empty())
        .map_err(|errno| {
            FailedCall::pidfd_open(errno)
                .unsupported(OP)
                .unwrap_or_else(|| Error::Io(io_context("pidfd_open of this process", errno.into())))
        })?;
    let proc = kernel.open_proc().map_err(|failure| {
        let view = ViewUnreadable::from(failure);
        match view.unsupported(OP) {
            Some(refused) => refused,
            None => Error::Io(io_context(
                "opening /proc, which the held child lists to close its descriptors",
                io::Error::other(view),
            )),
        }
    })?;
    let proc = proc
        .moved_off(&keep_off)
        .map_err(|e| Error::Io(io_context("moving the /proc handle", e)))?;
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
            .move_channel(step.dup3_kind, &mut |read| send_channel(gate, read))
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

/// Sends one byte on `gate` with `read` attached (`SCM_RIGHTS`). Never raises `SIGPIPE`. `Err` is the
/// errno.
///
/// # Safety
///
/// As [`hold`]'s; `read` is open.
unsafe fn send_channel(gate: RawFd, read: RawFd) -> Result<(), i32> {
    use rustix::net::{sendmsg, SendAncillaryBuffer, SendAncillaryMessage};

    // SAFETY: both are open for the call, by the caller's contract.
    let (gate, read) = unsafe { (BorrowedFd::borrow_raw(gate), BorrowedFd::borrow_raw(read)) };
    let mut space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    let fds = [read];
    if !control.push(SendAncillaryMessage::ScmRights(&fds)) {
        // The buffer is sized for this one message.
        return Err(libc::EINVAL);
    }
    loop {
        match sendmsg(gate, &[io::IoSlice::new(&[0])], &mut control, SendFlags::NOSIGNAL) {
            Ok(1) => return Ok(()),
            // A one-byte message is whole or not sent.
            Ok(_) => return Err(libc::EIO),
            Err(Errno::INTR) => {}
            Err(e) => return Err(e.raw_os_error()),
        }
    }
}

/// How the wait for a held child ended.
#[derive(Debug)]
pub(crate) enum HeldOutcome {
    /// The child sent its channel, which `status` now reads: it is held.
    Held,
    /// The channel holds a failure, or ended with no message: the child ended before its hold.
    Settled,
    /// The child exited, and neither a message nor the channel's end came: another process holds the
    /// channel's write end. The program did not start.
    ExitedUnheld,
    /// The gate's message came without its descriptor (`MSG_CTRUNC`: this process is at
    /// `RLIMIT_NOFILE`, or a security module refused it). The child is held, and cannot be resumed
    /// with confirmation.
    Truncated,
    /// The channel came, and could not be moved above stdio, with this error. The child is held.
    Unmovable(io::Error),
    /// The gate or the channel could not be read, with this error. The child may be held, or have
    /// ended; it was not released.
    Unknown(io::Error),
    /// A look at the child's pidfd failed with this error, so a wait on it may fail too. The child
    /// may be held, or have ended; it was not released.
    Unlooked(io::Error),
}

/// Waits, with no timeout, until the child whose pidfd is `child` is held, or shows it never will be,
/// reading `gate` (this process's end) and `status` (the channel). The child's progress through its steps
/// bounds the wait. On [`HeldOutcome::Held`], `status` reads the moved channel.
///
/// Each round reads, in this order: whether the child has exited, then the channel, then the gate, each
/// without blocking. The child writes its records before its message, and sends that before its move
/// closes the old channel, so a child seen exited has said all it will, and a message is never missed
/// for the channel's end. `child` must not sit in a stdio slot: another thread may `dup2` over it.
pub(crate) fn await_held(gate: BorrowedFd<'_>, status: &mut Status, child: BorrowedFd<'_>) -> HeldOutcome {
    debug_assert!(child.as_raw_fd() >= 3, "the child's pidfd sits in a stdio slot");
    let mut gate_open = true;
    loop {
        let exited = match crate::os_process::poll::is_readable(child) {
            Ok(exited) => exited,
            Err(e) => return HeldOutcome::Unlooked(e),
        };
        let progress = match status.progress() {
            Ok(progress) => progress,
            Err(e) => return HeldOutcome::Unknown(e),
        };
        if let Progress::Failed(_) = progress {
            return HeldOutcome::Settled;
        }
        if gate_open {
            match receive(gate) {
                Ok(Received::Channel(read)) => {
                    return match above_stdio_keeping(read) {
                        Ok(read) => match status.move_to(read) {
                            Ok(()) => HeldOutcome::Held,
                            Err(e) => HeldOutcome::Unknown(e),
                        },
                        Err((e, _)) => HeldOutcome::Unmovable(e),
                    };
                }
                Ok(Received::Truncated) => return HeldOutcome::Truncated,
                Ok(Received::Nothing) => {}
                // Every copy of the child's end is closed: its end stays readable, so it is not polled again.
                Ok(Received::End) => gate_open = false,
                Err(e) => return HeldOutcome::Unknown(e),
            }
        }
        if let Progress::Ended { .. } = progress {
            return HeldOutcome::Settled;
        }
        if exited {
            return HeldOutcome::ExitedUnheld;
        }
        let channel = status.as_fd();
        #[cfg(test)]
        crate::wait::block_probe::blocking(None, crate::wait::block_probe::WaitObject::Fd(gate));
        if let Err(e) = crate::wait::poll_ready(&mut wake_set(channel, child, gate_open.then_some(gate))) {
            return HeldOutcome::Unlooked(e.into());
        }
    }
}

/// What [`await_held`] blocks on: the channel, the child's pidfd, and the gate until its end.
fn wake_set<'a>(channel: BorrowedFd<'a>, child: BorrowedFd<'a>, gate: Option<BorrowedFd<'a>>) -> Vec<PollFd<'a>> {
    [Some(channel), Some(child), gate]
        .into_iter()
        .flatten()
        .map(|fd| PollFd::from_borrowed_fd(fd, PollFlags::IN))
        .collect()
}

/// What one non-blocking read of the gate found.
#[derive(Debug)]
enum Received {
    Channel(OwnedFd),
    /// A message without its descriptor.
    Truncated,
    /// No message yet.
    Nothing,
    /// Every copy of the child's end is closed.
    End,
}

/// One `recvmsg` of `gate`, without blocking, its descriptor close-on-exec. Retries `EINTR`.
fn receive(gate: BorrowedFd<'_>) -> io::Result<Received> {
    let mut byte = [0u8; 1];
    let mut space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let message = loop {
        match rustix::net::recvmsg(
            gate,
            &mut [io::IoSliceMut::new(&mut byte)],
            &mut control,
            RecvFlags::DONTWAIT | RecvFlags::CMSG_CLOEXEC,
        ) {
            Ok(message) => break message,
            Err(Errno::INTR) => {}
            Err(Errno::AGAIN) => return Ok(Received::Nothing),
            Err(e) => return Err(e.into()),
        }
    };
    // The child sends one byte: a message of none is the end.
    if message.bytes == 0 {
        return Ok(Received::End);
    }
    if message.flags.contains(ReturnFlags::CTRUNC) {
        return Ok(Received::Truncated);
    }
    let channel = control.drain().find_map(|message| match message {
        RecvAncillaryMessage::ScmRights(mut fds) => fds.next(),
        _ => None,
    });
    Ok(channel.map_or(Received::Truncated, Received::Channel))
}

/// A held child: this process's end of the gate and the moved channel.
#[derive(Debug)]
pub(crate) struct Hold {
    gate: OwnedFd,
    status: Status,
    pid: u32,
}

impl Hold {
    /// The hold of the child `pid`, whose `status` reads the moved channel ([`HeldOutcome::Held`]).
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
        Ok(ExecWait { status, pid })
    }
}

/// The wait for a released child's `execve`, on the moved channel, whose end is exact. Its output is
/// `Err` with the error the spawn gives for a program that did not start.
#[derive(Debug)]
pub(crate) struct ExecWait {
    status: Status,
    pid: u32,
}

impl Waitable for ExecWait {
    type Output = Result<(), Error>;

    fn look(&mut self) -> Result<Step<'_, Self::Output>, Error> {
        Ok(match self.status.progress() {
            Ok(Progress::Failed(failure)) => Step::Done(Err(fork_spawn::failed(self.pid, failure))),
            // The `execve` happened, or the child was killed between its ready record and the `execve`.
            Ok(Progress::Ended { ready: true }) => Step::Done(Ok(())),
            Ok(Progress::Ended { ready: false }) => Step::Done(Err(fork_spawn::died_before_exec(self.pid))),
            Ok(Progress::Pending | Progress::Ready) => Step::Wait(WaitFor::Readable(self.status.as_fd())),
            Err(e) => {
                fork_spawn::warn_garbled(self.pid, &e, true);
                Step::Done(Ok(()))
            }
        })
    }
}

#[cfg(test)]
#[path = "hold_tests.rs"]
pub(crate) mod hold_tests;
