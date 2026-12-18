//! The Linux spawn core: one fork that execs, on [`fork_with_pidfd`](crate::os_process::linux::fork::fork_with_pidfd).
//!
//! The parent builds everything the child needs ([`Program`]: the path to execute, argv and the env
//! block) and a status channel, clones the child, and gets its pidfd from the clone. The
//! child runs the caller's `steps`, writes a ready record, and attempts the `execve`. A failed step is a
//! record on the channel and an `_exit` with the caller's code; a failed `execve` is a record and an
//! `_exit(127)`. The channel's write end is close-on-exec, so a successful `execve` closes it.
//!
//! # What the parent can know
//!
//! The parent reads the channel without blocking ([`Status::progress`]) and never waits for its end:
//! another thread's fork-without-exec may hold a copy of the write end for as long as it lives. A
//! channel the child moved (below, "The held spawn") is the exception.
//!
//! - A failure record means the program did not start: the reset of [`Handlers::Reset`] failed, a step
//!   failed, or the `execve` failed.
//! - No ready record means the child ended before it got to the `execve`: not started. A child whose
//!   ready record cannot be written ends too, with the step code, and does not exec; only a broken
//!   pipe (nobody reads) lets it exec.
//! - A ready record and no failure means the program started, or was killed between the ready record
//!   and the `execve`. [`Progress::could_have_started`] says this much and no more: `true` means the
//!   spawn could not prove the program did not start, and the child's wait reports the signal.
//!
//! - A step may also write reports ([`Reporter::report`]): the core keeps the first ([`Status::reported`])
//!   and gives it no meaning. A report is neither a failure nor the ready record; it comes before the
//!   ready record, so it is in the channel whenever the ready record, a failure or the end is.
//!
//! The child's writes to the channel never kill it with `SIGPIPE` and leave its signal mask,
//! disposition and pending signals as they were: a parent that dropped the read end costs the child
//! its records, not its `execve`.
//!
//! With [`CloneKind::Vfork`] the kernel holds the parent until the child's `execve` or exit, so every
//! record the child writes is in the channel when [`spawn`] returns; with [`CloneKind::Plain`] the
//! caller reads the channel as it runs on.
//!
//! # The held spawn
//!
//! The held spawn clones with [`CloneKind::Plain`] and [`Handlers::Reset`], and its last step holds the
//! child before the `execve` until the parent releases it (`child::spawn::hold`). That step moves the
//! channel ([`Reporter::move_channel`]) onto a pipe the child makes after the clone and sends to the
//! parent, which reads on from it ([`Status::move_to`]). The child is single-threaded and never forks,
//! so its copy is the new pipe's only write end: the end means its `execve` happened or it ended, and
//! the parent may wait for it.
//!
//! # Before the steps
//!
//! The child first closes the channel's read end and the [`CloneOptions::parent_end`], if any.
//!
//! With [`Handlers::Reset`] no handler of this process runs in the child, and the program inherits the
//! dispositions, mask and pending signals that a spawn with its handlers kept gives it. The parent blocks
//! every signal on the calling thread across the clone, or fails with [`SpawnError::Mask`] before it, and
//! then restores its mask; the child, with every signal still blocked, leaves each signal's action as
//! `execve` would (`SIG_DFL` for a caught one, ignored ones and `SIG_DFL` kept), and then restores the
//! spawning thread's mask. A caught signal of [`NOT_TERMINATING`] gets a handler of the child's own that
//! does nothing instead of `SIG_DFL`: the kernel discards a pending one of these, `SIGCONT` included, when
//! its action is set to `SIG_DFL`, and `execve` keeps it. `execve` resets that handler too. A signal sent
//! to the child from then on acts as it would on the program at its first instruction. A call of the
//! reset that fails (one a seccomp filter refuses) is a [`Failure::Reset`] record, and the child exits
//! with the step code before its steps.
//!
//! # The child's contract
//!
//! The child comes from a raw clone ([`fork_with_pidfd`](crate::os_process::linux::fork::fork_with_pidfd)): no atfork handler ran, and a lock any other
//! thread held at the clone, `malloc`'s included, is held for ever in the child. From the clone to the
//! `execve` the child makes raw system calls and async-signal-safe libc wrappers only: no allocation,
//! no formatting, no panic and no `debug_assert!` (both format), no `getenv`, no std I/O, nothing that
//! reads libc's cached thread id (`raise`, `abort`, `pthread_*`). `steps` is bound by this too, and so
//! is every function it calls. The core's own child code makes only `close`, `write`, `rt_sigprocmask`,
//! `rt_sigpending`, `rt_sigtimedwait`, `rt_sigaction`, libc's `sigaction`, `execve` and `_exit`, and
//! calls `steps`; [`Reporter::move_channel`], when a step calls it, adds `pipe2` and `dup3`.
//! The program is not searched for in the child (libc's `execvp` is not async-signal-safe: it calls
//! `getenv`, and an older glibc's allocates past its stack cutoff, so a lock another thread held at the
//! clone could deadlock the child): the parent finds the file, and the child `execve`s that one file,
//! with no `/bin/sh` retry of `ENOEXEC`. Any failure of the `execve` (`ENOENT` for a file removed after
//! the search) is the spawn's error.
//!
//! The vfork kind's child never waits on the parent: the parent is suspended until the child's `execve`
//! or exit, so a wait on it never ends. The kernel releases the parent when the child's address space
//! is released, at the `execve` or at the exit. The close-on-exec close of the pipe's write end is not
//! ordered before the release, so the end of the pipe is never read as "the `execve` happened".
//!
//! Neither the steps nor the program may close or replace the channel's write end before the `execve`.
//! The write end is on none of the numbers the caller names in `keep_off`, which are the numbers its
//! steps `dup2` onto.
//!
//! # Locking
//!
//! The caller holds `spawn_lock` across [`spawn`], as `fork_with_pidfd` requires.

use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};

use rustix::io::Errno;

use super::program::Program;
use crate::above_stdio::{above_stdio, above_stdio_avoiding};
use crate::os_process::linux::fork::{CloneKind, Fork, ForkFn, NewChild};
use crate::signal::NOT_TERMINATING;

/// A step of the child that failed, in the caller's own terms. The program never runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StepFailure {
    /// What failed, as the caller numbers it.
    pub(crate) kind: u8,
    /// The errno, or whatever else the caller's kind carries; it fits 16 bits.
    pub(crate) value: u16,
}

/// Why the child ended before the program started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Failure {
    /// The reset of [`Handlers::Reset`] failed with this errno.
    Reset(i32),
    /// A step failed.
    Step(StepFailure),
    /// The `execve` failed with this errno.
    Exec(i32),
}

/// What the status channel has said so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Progress {
    /// Nothing, and the channel is open: the child has not got as far as its ready record.
    Pending,
    /// The ready record, and nothing after it yet.
    Ready,
    /// The child failed before the program started.
    Failed(Failure),
    /// Every copy of the write end is closed: the `execve` closed the child's, or the child ended.
    /// `ready` is whether the ready record came first.
    Ended { ready: bool },
}

impl Progress {
    /// Whether the program could have started, after a clone of `kind`: `false` only when the channel
    /// shows that no `execve` ran. A failure, and an end with no ready record, show it. So does a
    /// channel with nothing in it yet when the clone was [`CloneKind::Vfork`]: the kernel held the
    /// parent until the child's `execve` or exit, so a child that had got as far as the ready record
    /// has written it. After a [`CloneKind::Plain`] clone the child runs beside the parent, and a
    /// channel with nothing in it shows nothing, so the answer is `true`. The one gap, both kinds: a
    /// kill between the ready record and the `execve`.
    pub(crate) fn could_have_started(self, kind: CloneKind) -> bool {
        match self {
            Progress::Ready | Progress::Ended { ready: true } => true,
            Progress::Pending => kind == CloneKind::Plain,
            Progress::Failed(_) | Progress::Ended { ready: false } => false,
        }
    }
}

/// One record on the channel: a native-endian `u32`, `kind << 16 | value`. A write of four bytes to a
/// pipe is atomic, and the reader reads four at a time, so records never split.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Record {
    Ready,
    Reported(u16),
    /// The reset failed with this errno.
    Reset(u16),
    /// A step failed.
    Step(StepFailure),
    /// The `execve` failed with this errno.
    Exec(u16),
}

/// The kinds the core reserves; a caller's [`StepFailure::kind`] is a `u8`, so it cannot collide.
const KIND_READY: u16 = 0xffff;
const KIND_EXEC: u16 = 0xfffe;
const KIND_REPORT: u16 = 0xfffd;
const KIND_RESET: u16 = 0xfffc;

impl Record {
    fn encode(self) -> [u8; 4] {
        let (kind, value) = match self {
            Record::Ready => (KIND_READY, 0),
            Record::Reported(value) => (KIND_REPORT, value),
            Record::Exec(errno) => (KIND_EXEC, errno),
            Record::Reset(errno) => (KIND_RESET, errno),
            Record::Step(step) => (u16::from(step.kind), step.value),
        };
        (u32::from(kind) << 16 | u32::from(value)).to_ne_bytes()
    }

    /// `Err` is the kind of a record that is neither one the core reserves nor a step's (a `u8`).
    fn decode(bytes: [u8; 4]) -> Result<Record, u16> {
        let word = u32::from_ne_bytes(bytes);
        let (kind, value) = ((word >> 16) as u16, word as u16);
        match kind {
            KIND_READY => Ok(Record::Ready),
            KIND_REPORT => Ok(Record::Reported(value)),
            KIND_EXEC => Ok(Record::Exec(value)),
            KIND_RESET => Ok(Record::Reset(value)),
            kind => match u8::try_from(kind) {
                Ok(kind) => Ok(Record::Step(StepFailure { kind, value })),
                Err(_) => Err(kind),
            },
        }
    }
}

/// The read end of the status channel.
#[derive(Debug)]
pub(crate) struct Status {
    read: OwnedFd,
    /// How the child was cloned: whether a channel with nothing in it means "not started".
    kind: CloneKind,
    ready: bool,
    /// The first report a step wrote ([`Reporter::report`]), once read.
    reported: Option<u16>,
    /// A failure or the end, once read: the answer for good.
    settled: Option<Progress>,
    /// What made the channel unusable, once something did: for good.
    garbled: Option<Garbled>,
}

/// What the child never writes to the channel.
#[derive(Debug, Clone, Copy)]
enum Garbled {
    /// A read of this many bytes, fewer than a record.
    Short(usize),
    /// A record of this kind, which is neither a reserved one nor a step's.
    Kind(u16),
}

impl Garbled {
    fn error(self) -> io::Error {
        let what = match self {
            Garbled::Short(n) => format!("a short read of {n} bytes"),
            Garbled::Kind(kind) => format!("a record of kind {kind:#x}"),
        };
        io::Error::new(io::ErrorKind::InvalidData, format!("{what} from the status channel"))
    }
}

impl Status {
    /// What the channel says now, without blocking. Reads every record that is there: a failure is the
    /// answer even when the ready record is in the pipe before it, and once it or the end has been
    /// read it is the answer for good.
    ///
    /// A short read, or a record of a kind the child never writes, means something other than the
    /// child wrote to the channel: the bytes after it cannot be told from a record, so this and every
    /// later call is an error.
    pub(crate) fn progress(&mut self) -> io::Result<Progress> {
        if let Some(garbled) = self.garbled {
            return Err(garbled.error());
        }
        if let Some(settled) = self.settled {
            return Ok(settled);
        }
        loop {
            let mut bytes = [0u8; 4];
            match rustix::io::read(&self.read, &mut bytes) {
                Ok(4) => match Record::decode(bytes) {
                    Ok(Record::Ready) => self.ready = true,
                    Ok(Record::Reported(value)) => _ = self.reported.get_or_insert(value),
                    Ok(Record::Step(step)) => return Ok(self.fail(Failure::Step(step))),
                    Ok(Record::Exec(errno)) => return Ok(self.fail(Failure::Exec(i32::from(errno)))),
                    Ok(Record::Reset(errno)) => return Ok(self.fail(Failure::Reset(i32::from(errno)))),
                    Err(kind) => return Err(self.garble(Garbled::Kind(kind))),
                },
                Ok(0) => return Ok(*self.settled.insert(Progress::Ended { ready: self.ready })),
                Ok(n) => return Err(self.garble(Garbled::Short(n))),
                Err(Errno::INTR) => {}
                Err(Errno::AGAIN) => return Ok(if self.ready { Progress::Ready } else { Progress::Pending }),
                Err(e) => return Err(e.into()),
            }
        }
    }

    /// Settles the channel's answer on `failure`, for good.
    fn fail(&mut self, failure: Failure) -> Progress {
        *self.settled.insert(Progress::Failed(failure))
    }

    /// The first report a step wrote, as far as [`progress`](Self::progress) has read; final once it returns
    /// a failure, the end, or `Ready`.
    pub(crate) fn reported(&self) -> Option<u16> {
        self.reported
    }

    /// Ends the channel: a bug in debug builds, an error without them.
    fn garble(&mut self, garbled: Garbled) -> io::Error {
        self.garbled = Some(garbled);
        debug_assert!(false, "{}", garbled.error());
        garbled.error()
    }

    pub(crate) fn kind(&self) -> CloneKind {
        self.kind
    }

    /// The descriptor to poll for the channel having something to say: readable on a record and on the
    /// end.
    pub(crate) fn as_fd(&self) -> BorrowedFd<'_> {
        self.read.as_fd()
    }

    /// Reads on from `read`, the pipe the child moved the channel onto ([`Reporter::move_channel`]), once
    /// the child has sent it. Reads what the old pipe holds first, without waiting for its end: the child
    /// wrote its records there before the send. The old pipe's end, read now or before, means "moved", so
    /// it is not kept as the channel's end. The ready record and the first report are kept. `Err` is a
    /// garbled old pipe's ([`progress`](Self::progress)), or the failure to make `read` non-blocking; the
    /// old pipe is kept then.
    pub(crate) fn move_to(&mut self, read: OwnedFd) -> io::Result<()> {
        let drained = self.progress()?;
        debug_assert!(
            !matches!(drained, Progress::Failed(_)),
            "a child that sent its channel failed before it: {drained:?}"
        );
        crate::pipe::set_nonblocking(&read)?;
        self.read = read;
        if let Some(Progress::Ended { .. }) = self.settled {
            self.settled = None;
        }
        Ok(())
    }
}

/// The channel: a close-on-exec pipe, both ends moved out of the stdio slots, the read end
/// non-blocking, the write end on none of the numbers in `keep_off`, which a step may `dup2` onto.
pub(super) fn channel(kind: CloneKind, keep_off: &[RawFd]) -> io::Result<(Status, OwnedFd)> {
    let (read, write) = crate::pipe::pair()?;
    let read = above_stdio(OwnedFd::from(read))?;
    let mut keep_off = keep_off.to_vec();
    keep_off.sort_unstable();
    let write = above_stdio_avoiding(OwnedFd::from(write), &keep_off)?;
    crate::pipe::set_nonblocking(&read)?;
    Ok((
        Status {
            read,
            kind,
            ready: false,
            reported: None,
            settled: None,
            garbled: None,
        },
        write,
    ))
}

/// The answers of a clone that mean the kernel or its filter cannot make a child with a pidfd.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RefusalKind {
    Enosys,
    Eperm,
}

impl RefusalKind {
    pub(crate) fn errno(self) -> i32 {
        match self {
            RefusalKind::Enosys => libc::ENOSYS,
            RefusalKind::Eperm => libc::EPERM,
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            RefusalKind::Enosys => "ENOSYS",
            RefusalKind::Eperm => "EPERM",
        }
    }
}

/// Why no child was made.
#[derive(Debug)]
pub(crate) enum SpawnError {
    /// The clone answered `ENOSYS` or `EPERM`: the kernel or its filter cannot make a child with a pidfd.
    Unsupported(RefusalKind),
    /// The kernel refused the clone with this errno.
    Fork(i32),
    /// The status channel could not be made, with this errno.
    Pipe(i32),
    /// The calling thread's signal mask could not be blocked across the clone, with this errno.
    Mask(i32),
}

/// How [`spawn`] clones the child, and what the child does before its steps.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CloneOptions {
    pub(crate) kind: CloneKind,
    pub(crate) handlers: Handlers,
    /// A descriptor of the parent's that the child closes first, beside the channel's read end.
    pub(crate) parent_end: Option<RawFd>,
}

/// What the child does with the signal handlers it inherits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Handlers {
    /// The child runs with this process's handlers until its `execve`.
    Kept,
    /// Before its steps, the child leaves every signal's action as `execve` would.
    Reset,
}

/// Why [`Reporter::move_channel`] failed before its send: the old channel is intact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MoveFailure {
    /// The `pipe2`, with this errno.
    Pipe(i32),
    /// The send, with its errno.
    Send(i32),
}

/// The child as its parent sees it.
#[derive(Debug)]
pub(crate) struct Spawned {
    pub(crate) child: NewChild,
    pub(crate) status: Status,
}

/// The child's end of the status channel, which the steps write their reports to.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Reporter {
    fd: RawFd,
    /// The exit code of a child whose step failed ([`end_step`](Self::end_step)).
    step_exit: libc::c_int,
}

impl Reporter {
    /// The number of the channel's write end, which no step may close or replace before the `execve`.
    pub(crate) fn fd(self) -> RawFd {
        self.fd
    }

    /// Ends this child as a failed step does, with the core's step code and no record.
    ///
    /// # Safety
    ///
    /// Called only in the child of the clone, by a step.
    pub(crate) unsafe fn end_step(self) -> ! {
        // SAFETY: the caller's contract; `_exit` is async-signal-safe.
        unsafe { libc::_exit(self.step_exit) }
    }

    /// Moves the channel onto a pipe this child makes, so that this child's is the only write end and the
    /// channel's end says exactly that its `execve` happened or it ended. `send` gets the new read end.
    /// Every record written from then on, the ready record among them, goes to the new pipe.
    ///
    /// `Err` is the pipe's failure or `send`'s, before anything was sent: the old channel is intact, and
    /// the step fails on it. A `dup3` that fails after the send writes a step failure of `kind` on the
    /// new pipe, which the parent now reads, and the child exits with the core's step code.
    ///
    /// # Safety
    ///
    /// Called only in the child of the clone, by a step, which the child's contract binds; so is `send`.
    pub(crate) unsafe fn move_channel(
        self,
        kind: u8,
        send: &mut dyn FnMut(RawFd) -> Result<(), i32>,
    ) -> Result<(), MoveFailure> {
        // SAFETY: raw system calls on descriptors this child owns, and the calling thread's errno.
        unsafe {
            let errno = || *libc::__errno_location();
            let mut ends = [0 as RawFd; 2];
            if libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) == -1 {
                return Err(MoveFailure::Pipe(errno()));
            }
            let [read, write] = ends;
            let sent = send(read);
            libc::close(read);
            if let Err(e) = sent {
                libc::close(write);
                return Err(MoveFailure::Send(e));
            }
            let moved = loop {
                if libc::dup3(write, self.fd, libc::O_CLOEXEC) != -1 {
                    break Ok(());
                }
                if errno() != libc::EINTR {
                    break Err(errno());
                }
            };
            if let Err(e) = moved {
                // A record that cannot be written is lost; the child ends either way.
                write_record(write, Record::Step(StepFailure { kind, value: e as u16 })).unwrap_or(());
                self.end_step()
            }
            libc::close(write);
            Ok(())
        }
    }

    /// Writes a report record, which the parent reads as [`Status::reported`]. The write never kills the
    /// child with `SIGPIPE` and leaves its signal state as it found it (see the module docs); a broken
    /// pipe is `Ok`: nobody reads, and the program runs, as with the ready record. `Err` is the errno of
    /// any other failure, with the report lost: a step whose report must reach the parent fails on it.
    ///
    /// # Safety
    ///
    /// Called only in the child of the clone, by a step, which the child's contract binds.
    pub(crate) unsafe fn report(self, value: u16) -> Result<(), i32> {
        // SAFETY: the caller's contract; `fd` is the child's open write end until its `execve`.
        match unsafe { write_record(self.fd, Record::Reported(value)) } {
            Err(libc::EPIPE) => Ok(()),
            written => written,
        }
    }
}

/// Clones a child by `fork` (`fork_with_pidfd`, or a stand-in) as `options` say, which runs `steps` and
/// then `program` (module docs, "Before the steps"). A child whose step fails, or whose ready record
/// cannot be written (a broken pipe aside), exits with `step_exit`, distinct from the 127 of a failed
/// `execve`. The channel's write end is on none of the numbers in `keep_off`: the descriptor numbers
/// `steps` may `dup2` onto. `steps` is given the child's [`Reporter`].
///
/// # Safety
///
/// The caller holds `spawn_lock`. `steps` is bound by the child's contract (the module docs): raw
/// system calls and async-signal-safe libc wrappers only. When it returns `Err` the child writes the
/// failure and exits; it may also end the process itself. With [`CloneKind::Vfork`] it never waits on
/// the parent.
pub(crate) unsafe fn spawn(
    options: CloneOptions,
    fork: ForkFn,
    program: &Program,
    keep_off: &[RawFd],
    steps: &mut dyn FnMut(Reporter) -> Result<(), StepFailure>,
    step_exit: libc::c_int,
) -> Result<Spawned, SpawnError> {
    let CloneOptions {
        kind,
        handlers,
        parent_end,
    } = options;
    let (status, write) =
        channel(kind, keep_off).map_err(|e| SpawnError::Pipe(e.raw_os_error().unwrap_or(libc::EIO)))?;
    // Every signal is blocked across the clone, so none is delivered to the child before its reset. By
    // `SIG_SETMASK`, the call the restore makes.
    let spawning_mask = match handlers {
        Handlers::Kept => None,
        Handlers::Reset => Some(set_thread_mask(libc::SIG_SETMASK, KernelSigSet::MAX).map_err(SpawnError::Mask)?),
    };
    let restore = || {
        if let Some(mask) = spawning_mask {
            // Cannot fail: the block's call succeeded, and a seccomp filter cannot read the set behind the
            // pointer.
            let restored = set_thread_mask(libc::SIG_SETMASK, mask);
            debug_assert_eq!(restored.err(), None, "rt_sigprocmask(SIG_SETMASK)");
        }
    };
    // SAFETY: the caller's contract.
    match unsafe { fork(kind) } {
        Err(errno) => {
            restore();
            Err(match errno {
                libc::ENOSYS => SpawnError::Unsupported(RefusalKind::Enosys),
                libc::EPERM => SpawnError::Unsupported(RefusalKind::Eperm),
                errno => SpawnError::Fork(errno),
            })
        }
        // SAFETY: this is the child, and the contract of `spawn` binds `steps`.
        Ok(Fork::Child) => unsafe {
            run_child(
                status.read.as_raw_fd(),
                write.as_raw_fd(),
                parent_end,
                spawning_mask,
                program,
                steps,
                step_exit,
            )
        },
        Ok(Fork::Parent(child)) => {
            restore();
            drop(write);
            Ok(Spawned { child, status })
        }
    }
}

/// Applies `set` to the calling thread's mask by `how` and returns the replaced mask. Raw
/// `rt_sigprocmask`, so the child may call it. `Err` is the errno: with a valid `how` the call fails
/// only when a seccomp filter refuses it.
fn set_thread_mask(how: libc::c_int, set: KernelSigSet) -> Result<KernelSigSet, i32> {
    let mut old: KernelSigSet = 0;
    // SAFETY: valid pointers to sets of the kernel's size; the calling thread's errno.
    unsafe {
        match libc::syscall(
            libc::SYS_rt_sigprocmask,
            how as libc::c_long,
            &set,
            &mut old,
            KERNEL_SIGSET_BYTES,
        ) {
            0 => Ok(old),
            _ => Err(*libc::__errno_location()),
        }
    }
}

/// A signal set as the kernel's `rt_sig*` calls take it: one bit per signal, signal `n` at bit `n - 1`.
/// Eight bytes on every architecture the raw clone supports.
type KernelSigSet = u64;
const KERNEL_SIGSET_BYTES: usize = std::mem::size_of::<KernelSigSet>();
const SIGPIPE_SET: KernelSigSet = 1 << (libc::SIGPIPE - 1);

/// One `write` of `record`, retried on `EINTR`, that never kills the child with `SIGPIPE` and leaves
/// the child's signal state as it found it: `SIGPIPE` is blocked for the write, and the one a broken
/// pipe raised is taken off the queue before the mask is put back. The disposition is never touched:
/// the program inherits it. A `SIGPIPE` that was already pending is the program's and stays. `Err` is
/// the errno, or `EIO` for a write that took less than the whole record (a pipe's four-byte write is
/// whole or fails).
///
/// # Safety
///
/// Called only in the child of the clone, with a valid `fd`.
unsafe fn write_record(fd: RawFd, record: Record) -> Result<(), i32> {
    let bytes = record.encode();
    // SAFETY: the calling thread's errno.
    let errno = || unsafe { *libc::__errno_location() };
    // SAFETY: raw system calls on valid pointers to sets of the kernel's size, and `write` of `bytes`
    // for its length. The mask is the child's own: it has no `CLONE_THREAD`.
    unsafe {
        let mask = set_thread_mask(libc::SIG_BLOCK, SIGPIPE_SET)?;
        let mut pending: KernelSigSet = 0;
        libc::syscall(libc::SYS_rt_sigpending, &mut pending, KERNEL_SIGSET_BYTES);
        let written = loop {
            let n = libc::write(fd, bytes.as_ptr().cast(), bytes.len());
            match n {
                4 => break Ok(()),
                -1 if errno() == libc::EINTR => {}
                -1 => break Err(errno()),
                _ => break Err(libc::EIO),
            }
        };
        if written == Err(libc::EPIPE) && pending & SIGPIPE_SET == 0 {
            // A dequeue, not a wait: the broken pipe queued its `SIGPIPE` before `write` returned.
            let none = libc::timespec { tv_sec: 0, tv_nsec: 0 };
            libc::syscall(
                libc::SYS_rt_sigtimedwait,
                &SIGPIPE_SET,
                std::ptr::null_mut::<libc::c_void>(),
                &none,
                KERNEL_SIGSET_BYTES,
            );
        }
        _ = set_thread_mask(libc::SIG_SETMASK, mask);
        written
    }
}

/// Everything between the clone and the end of the child: the reset, the steps, the ready record, the
/// `execve`. `spawning_mask` is the spawning thread's mask, given when the parent blocked every signal for
/// the child to reset its handlers.
///
/// # Safety
///
/// Called only in the child of the clone, bound by the module's contract.
unsafe fn run_child(
    read: RawFd,
    write: RawFd,
    parent_end: Option<RawFd>,
    spawning_mask: Option<KernelSigSet>,
    program: &Program,
    steps: &mut dyn FnMut(Reporter) -> Result<(), StepFailure>,
    step_exit: libc::c_int,
) -> ! {
    // SAFETY: raw system calls and async-signal-safe libc wrappers on valid arguments; nothing
    // allocates.
    unsafe {
        libc::close(read);
        if let Some(fd) = parent_end {
            libc::close(fd);
        }
        if let Some(mask) = spawning_mask {
            let reset = reset_handlers().and_then(|()| set_thread_mask(libc::SIG_SETMASK, mask));
            if let Err(errno) = reset {
                // A record that cannot be written is lost; the child ends either way.
                write_record(write, Record::Reset(errno as u16)).unwrap_or(());
                libc::_exit(step_exit)
            }
        }
        if let Err(failure) = steps(Reporter { fd: write, step_exit }) {
            // A record that cannot be written is lost; the child ends either way.
            write_record(write, Record::Step(failure)).unwrap_or(());
            libc::_exit(step_exit)
        }
        // A broken pipe means nobody reads the records: the program runs, and its parent learns of it
        // by its wait. Any other failure leaves no ready record, which reads as "not started", so the
        // program must not start.
        match write_record(write, Record::Ready) {
            Ok(()) | Err(libc::EPIPE) => {}
            Err(_) => libc::_exit(step_exit),
        }
        libc::execve(program.path, program.argv.as_ptr(), program.envp.as_ptr());
        write_record(write, Record::Exec(*libc::__errno_location() as u16)).unwrap_or(());
        libc::_exit(127)
    }
}

/// The highest signal number of the kernel's sets.
const KERNEL_SIGNALS: libc::c_int = KernelSigSet::BITS as libc::c_int;

/// The kernel's `struct sigaction`, as `rt_sigaction` reads and writes it: the handler first, then the
/// flags, the restorer where the architecture has one, and the mask. At most 32 bytes on every
/// architecture the raw clone supports; all zeros is `SIG_DFL` with no flags and an empty mask.
type KernelSigAction = [u64; 4];

/// The child's own handler for a caught signal of [`NOT_TERMINATING`]. `execve` resets it to `SIG_DFL`
/// as it does every caught one.
extern "C" fn ignore_in_child(_: libc::c_int) {}

/// Leaves every signal's action as `execve` would: a caught signal gets `SIG_DFL`, and an ignored one or
/// one at `SIG_DFL` stays. A caught signal in [`NOT_TERMINATING`] gets [`ignore_in_child`] instead,
/// because setting its `SIG_DFL` discards a pending one, which `execve` keeps for the program.
///
/// Reads and `SIG_DFL` are raw `rt_sigaction`s, which reach the signals libc's `sigaction` refuses
/// (glibc's 32 and 33). The handler is set by libc's `sigaction`, which adds the restorer the kernel
/// needs to return from it on x86_64. Runs with every signal blocked. `Err` is the errno of the first
/// call that failed (one a seccomp filter refuses), with the actions after it left as they were.
///
/// # Safety
///
/// Called only in the child of the clone.
unsafe fn reset_handlers() -> Result<(), i32> {
    for signal in 1..=KERNEL_SIGNALS {
        if signal == libc::SIGKILL || signal == libc::SIGSTOP {
            continue;
        }
        let mut action: KernelSigAction = [0; 4];
        // SAFETY: a record of the kernel's size, or larger.
        unsafe { kernel_sigaction(signal, std::ptr::null(), &mut action) }?;
        let handler = action[0] as libc::sighandler_t;
        if handler == libc::SIG_DFL || handler == libc::SIG_IGN {
            continue;
        }
        if NOT_TERMINATING.contains(&signal) {
            // SAFETY: an all-zero `sigaction` is valid: an empty mask.
            let mut ignore: libc::sigaction = unsafe { std::mem::zeroed() };
            ignore.sa_sigaction = ignore_in_child as *const () as libc::sighandler_t;
            ignore.sa_flags = libc::SA_RESTART;
            // SAFETY: async-signal-safe, on a valid record of a signal libc accepts; the calling
            // thread's errno.
            unsafe {
                if libc::sigaction(signal, &ignore, std::ptr::null_mut()) != 0 {
                    return Err(*libc::__errno_location());
                }
            }
        } else {
            // SAFETY: an all-zero record is `SIG_DFL`, which needs no restorer.
            unsafe { kernel_sigaction(signal, &[0; 4], std::ptr::null_mut()) }?;
        }
    }
    Ok(())
}

/// One raw `rt_sigaction`. `Err` is the errno.
///
/// # Safety
///
/// `set` and `old` are null or valid records.
unsafe fn kernel_sigaction(
    signal: libc::c_int,
    set: *const KernelSigAction,
    old: *mut KernelSigAction,
) -> Result<(), i32> {
    // SAFETY: the caller's contract; the calling thread's errno.
    unsafe {
        match libc::syscall(libc::SYS_rt_sigaction, signal, set, old, KERNEL_SIGSET_BYTES) {
            0 => Ok(()),
            _ => Err(*libc::__errno_location()),
        }
    }
}

#[cfg(test)]
#[path = "fork_exec_tests.rs"]
pub(crate) mod fork_exec_tests;
