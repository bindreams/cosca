//! The unix spawn core: one fork that execs, on the OS layer's fork ([`ForkFn`]): Linux's
//! `fork_with_pidfd`, a raw clone that hands the parent a pidfd, and macOS's `fork_libc`, libc's `fork`.
//! The calls that differ between the two are in `fork_exec/{linux,macos}.rs`.
//!
//! The parent builds everything the child needs ([`Program`]: the path to execute, argv and the env
//! block) and a status channel, and forks the child. The child makes the caller's `first` step, if any,
//! resets its signals (below, "Before the steps"), runs the caller's `steps`, writes a ready record, and
//! attempts the exec ([`Program`]'s: an `execve`, or on macOS the `posix_spawn` of a
//! start-suspended program, which stands for it below). A failed step is a record on the channel and an
//! `_exit` with the caller's code; a failed `execve` is a record and an `_exit(127)`. The channel's
//! write end is close-on-exec, so a successful `execve` closes it.
//!
//! # What the parent can know
//!
//! The parent reads the channel without blocking ([`Status::progress`]) and never waits for its end:
//! another thread's fork-without-exec may hold a copy of the write end for as long as it lives. A
//! channel the child moved (below, "The moved channel") is the exception.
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
//! - A step may also write reports (Linux's `Reporter::report`): the core keeps the first ([`Status::reported`])
//!   and gives it no meaning. A report is neither a failure nor the ready record; it comes before the
//!   ready record, so it is in the channel whenever the ready record, a failure or the end is.
//!
//! The child's writes to the channel never kill it with `SIGPIPE` and leave its signal mask,
//! disposition and pending signals as they were: a parent that dropped the read end costs the child
//! its records, not its `execve`. On Linux each write blocks `SIGPIPE` and takes its own off the queue;
//! on macOS the write ends have `F_SETNOSIGPIPE`, and no signal state is touched.
//!
//! With Linux's `CloneKind::Vfork` the kernel holds the parent until the child's `execve` or exit, so every
//! record the child writes is in the channel when [`spawn`] returns; with [`CloneKind::Plain`] the
//! caller reads the channel as it runs on.
//!
//! # The moved channel
//!
//! Two kinds of spawn clone with [`CloneKind::Plain`] and have a step move the channel
//! ([`Reporter::move_channel`]) onto a pipe the child makes after the clone and sends to the parent,
//! which reads on from it ([`Status::move_to`]). Linux's held spawn does so in its last step, which holds
//! the child before the `execve` until the parent releases it (`child::spawn::hold`). Every
//! macOS spawn does so in its `first` step, which sends the child's unique id before it makes the
//! pipe (`fork_spawn`'s `MoveStep`). The child is single-threaded and never forks, so its copy is the new
//! pipe's only write end: the end means its exec happened or it ended, and the parent may wait for it.
//!
//! # Before the steps
//!
//! The child first closes the channel's read end and the [`CloneOptions::parent_end`], if any. Then it makes
//! the `first` step, with every signal still blocked if its handlers are reset: until that step is done, only
//! `SIGKILL` and `SIGSTOP` act on the child. macOS's step sends the child's unique id, without which the parent
//! cannot reap it.
//!
//! With Linux's `Handlers::Kept`, the elevation shim's, the child keeps this process's handlers and mask
//! until the `execve`. With [`Handlers::Reset`] no handler of this process runs in the child, and the
//! program inherits the dispositions, mask and pending signals that a spawn with its handlers kept gives
//! it. The parent blocks every signal on the calling thread across the clone, or fails with
//! [`SpawnError::Mask`] before it, and then restores its mask (for a vfork clone, after the child's
//! `execve` or exit: until then only `SIGKILL` ends a caller with no other thread to take a signal). On macOS a
//! companion thread accepts signals meanwhile, unless the caller is the main thread (`fork_exec/macos.rs`). The
//! child, with every signal still blocked, leaves each signal's action as `execve` would (`SIG_DFL` for
//! a caught one, ignored ones and `SIG_DFL` kept), and then restores the spawning thread's mask. A
//! caught signal of [`NOT_TERMINATING`] gets a handler of the child's own that does nothing instead of
//! `SIG_DFL`: the kernel discards a pending one of these, `SIGCONT` included, when its action is set to
//! `SIG_DFL`, and `execve` keeps it.
//!
//! A caught `SIGTSTP`, `SIGTTIN` or `SIGTTOU` gets that handler too: at `SIG_DFL` it would stop the child
//! while this process, which handles the signal, runs on and waits for it. With Linux's `CloneKind::Vfork`
//! the three get it at `SIG_DFL` as well: a stopped vfork child holds the parent in a wait that cannot stop,
//! with `spawn_lock`, until something continues the child. The parent of a plain child stops and
//! continues with it.
//!
//! `execve` resets the handler. A signal sent to the child from then on acts as it would on the program at
//! its first instruction, except a stop signal with that handler, which does nothing, and one whose action
//! a step still changes: a `SIGPIPE` this process ignores is dropped until the caller's step sets its
//! default. A call of the reset that fails (on Linux, one a seccomp filter refuses) is a [`Failure::Reset`] record,
//! and the child exits with the step code before its steps.
//!
//! # The child's contract
//!
//! On Linux the child comes from a raw clone: no atfork handler ran, and a lock any other thread held at
//! the clone, `malloc`'s included, is held for ever in the child. On macOS libc's `fork` ran the atfork
//! handlers; a lock no handler resets is held for ever there too. From the fork to the `execve` the
//! child makes raw system calls and async-signal-safe libc wrappers only: no allocation, no formatting,
//! no panic and no `debug_assert!` (both format), no `getenv`, no std I/O, nothing that reads libc's
//! cached thread id (`raise`, `abort`, `pthread_*`). `first` and `steps` are bound by this too, and so
//! is every function they call. On Linux the core's own child code makes only `close`, `write`,
//! `rt_sigprocmask`, `rt_sigpending`, `rt_sigtimedwait`, `rt_sigaction`, libc's `sigaction`, `execve`
//! and `_exit`, and calls `steps`; [`Reporter::move_channel`], when a step calls it, adds `pipe2` and
//! `dup3`. On macOS it makes only `close`, `write`, `sigaction`, `sigprocmask`, `execve` or
//! `posix_spawn`, and `_exit`; `move_channel` adds `pipe`, `fcntl` and `dup2`. The steps of a macOS
//! child add `sendmsg`, `getpid`, `proc_pidinfo`, `signal`, `setpgid`, `setsid`, `chdir`, and the
//! close-inherited step's calls.
//!
//! The program is not searched for in the child (libc's `execvp` is not async-signal-safe: it calls
//! `getenv`, and an older glibc's allocates past its stack cutoff, so a lock another thread held at the
//! clone could deadlock the child): the parent finds a bare name's file, and the child `execve`s that
//! file. A name with a `/` is `execve`d as written, and a `raw_executable()` one as anchored
//! ([`anchor_posix`](crate::lookup::exact::anchor_posix)). Neither way retries an `ENOEXEC` through
//! `/bin/sh`. Any failure of the `execve` (`ENOENT` for a missing file, one removed after the search
//! among them) is the launch's error.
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
//! The caller holds `spawn_lock` across [`spawn`], as the fork requires.

use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};

use rustix::io::Errno;

#[cfg(target_os = "linux")]
pub(crate) use platform::RefusalKind;
#[cfg(target_os = "linux")]
pub(super) use platform::{errno, socket_pair};
use platform::{write_record, SignalPlan};

use super::program::Program;
use crate::above_stdio::{above_stdio, above_stdio_avoiding};
use crate::os_process::fork::{CloneKind, Fork, ForkFn, NewChild};
use crate::signal::{NOT_TERMINATING, STOPS};

#[cfg_attr(target_os = "linux", path = "fork_exec/linux.rs")]
#[cfg_attr(target_os = "macos", path = "fork_exec/macos.rs")]
mod platform;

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
    /// The exec failed with this errno.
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
    /// channel with nothing in it yet when the clone was Linux's `CloneKind::Vfork`: the kernel held the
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

/// Whether `errno`, a write's to a pipe or a stream socket, says that the other end is gone. Which of the four a
/// socket answers depends on when the other end closed, and on what it had left unread.
pub(super) fn nobody_reads(errno: i32) -> bool {
    matches!(
        errno,
        libc::EPIPE | libc::ECONNRESET | libc::ECONNREFUSED | libc::ENOTCONN
    )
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
    /// The first report a step wrote (Linux's `Reporter::report`), once read.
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
            match rustix::io::retry_on_intr(|| rustix::io::read(&self.read, &mut bytes)) {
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
    platform::prepare_write_end(&write)?;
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

/// Why no child was made.
#[derive(Debug)]
pub(crate) enum SpawnError {
    /// Linux: the clone answered `ENOSYS` or `EPERM`: the kernel or its filter cannot make a child with a
    /// pidfd.
    #[cfg(target_os = "linux")]
    Unsupported(RefusalKind),
    /// The kernel refused the fork with this errno.
    Fork(i32),
    /// The status channel could not be made, with this errno.
    Channel(i32),
    /// The calling thread's signal mask could not be blocked across the clone, with this errno.
    Mask(i32),
    /// macOS: the thread that accepts signals during the fork could not be started.
    #[cfg(target_os = "macos")]
    Thread(io::Error),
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
    /// Linux: the child runs with this process's handlers until its `execve`.
    #[cfg(target_os = "linux")]
    Kept,
    /// Before its steps, the child leaves every signal's action as `execve` would, except where that
    /// would lose a pending signal or let one stop the child. Whether a stop signal at its default may stop
    /// the child is the clone kind's (module docs, "Before the steps").
    Reset,
}

/// What a signal this process catches gets in a reset child.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CaughtAction {
    /// `SIG_DFL`: the signal acts as it would on the program.
    Default,
    /// [`ignore_in_child`].
    DoNothing,
}

/// The action of a caught `signal` in a reset child. At `SIG_DFL`, one of [`NOT_TERMINATING`] would lose a pending
/// signal, which `execve` keeps for the program, and one of [`STOPS`] would stop the child while the parent, which
/// handles the signal, runs on and waits for it.
fn caught_action(signal: libc::c_int) -> CaughtAction {
    if NOT_TERMINATING.contains(&signal) || STOPS.contains(&signal) {
        CaughtAction::DoNothing
    } else {
        CaughtAction::Default
    }
}

/// The child's own handler, which the reset gives some signals. `execve` resets it to `SIG_DFL` as it does every
/// caught one.
extern "C" fn ignore_in_child(_: libc::c_int) {}

/// Sets `signal`'s action to [`ignore_in_child`], by libc's `sigaction`, which adds what a return from a handler
/// needs (on x86_64 Linux the restorer, on macOS the trampoline). `Err` is the errno.
///
/// # Safety
///
/// Called only in the child of the clone, with a signal libc's `sigaction` accepts.
unsafe fn set_ignore_in_child(signal: libc::c_int) -> Result<(), i32> {
    // SAFETY: an all-zero `sigaction` is valid: an empty mask.
    let mut ignore: libc::sigaction = unsafe { std::mem::zeroed() };
    ignore.sa_sigaction = ignore_in_child as *const () as libc::sighandler_t;
    ignore.sa_flags = libc::SA_RESTART;
    // SAFETY: async-signal-safe, on a valid record; the calling thread's errno.
    unsafe {
        match libc::sigaction(signal, &ignore, std::ptr::null_mut()) {
            0 => Ok(()),
            _ => Err(platform::errno()),
        }
    }
}

/// Gives each caught signal its [`caught_action`]. An ignored signal stays ignored, and one at `SIG_DFL` stays
/// there, except one of [`STOPS`] in the child of a clone that holds its parent (Linux's `CloneKind::Vfork`), which
/// gets [`ignore_in_child`]: stopped, it would hold the parent in a wait that cannot stop, with `spawn_lock`, until
/// something continues the child. The parent of a plain child stops and continues with it.
///
/// Runs with every signal blocked. `Err` is the errno of the first call that failed, with the actions after it left
/// as they were.
///
/// # Safety
///
/// Called only in the child of a clone of `kind`.
unsafe fn reset_handlers(kind: CloneKind) -> Result<(), i32> {
    for signal in 1..=platform::LAST_SIGNAL {
        if signal == libc::SIGKILL || signal == libc::SIGSTOP {
            continue;
        }
        // SAFETY: async-signal-safe.
        let handler = unsafe { platform::handler_of(signal) }?;
        if handler == libc::SIG_IGN {
            continue;
        }
        if handler == libc::SIG_DFL {
            if kind != CloneKind::Plain && STOPS.contains(&signal) {
                // SAFETY: the caller's contract, with a signal libc accepts.
                unsafe { set_ignore_in_child(signal) }?;
            }
            continue;
        }
        match caught_action(signal) {
            // SAFETY: the caller's contract, with a signal libc accepts.
            CaughtAction::DoNothing => unsafe { set_ignore_in_child(signal) }?,
            // SAFETY: the caller's contract.
            CaughtAction::Default => unsafe { platform::set_default(signal) }?,
        }
    }
    Ok(())
}

/// Why [`Reporter::move_channel`] failed before its send: the old channel is intact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MoveFailure {
    /// The new channel could not be made, with this errno.
    Channel(i32),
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
    /// Linux's steps read it; on macOS only a test does.
    #[cfg(any(target_os = "linux", test))]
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

    /// Ends this child as [`end_step`](Self::end_step) does, with `record`, which is lost if it cannot be written.
    ///
    /// # Safety
    ///
    /// Called only in the child of the clone.
    unsafe fn fail(self, record: Record) -> ! {
        // SAFETY: the caller's contract; `fd` is the child's open write end until its `execve`.
        unsafe {
            write_record(self.fd, record).unwrap_or(());
            self.end_step()
        }
    }

    /// Moves the channel onto a pipe this child makes, so that this child's is the only write end and the
    /// channel's end says exactly that its `execve` happened or it ended. `send` gets the new read end.
    /// Every record written from then on, the ready record among them, goes to the new pipe.
    ///
    /// `Err` is the pipe's failure or `send`'s, before anything was sent: the old channel is intact, and
    /// the step fails on it. If the new pipe cannot be put on the channel's number after the send, the
    /// child writes a step failure of `kind` on the new pipe, which the parent now reads, and exits with
    /// the core's step code.
    ///
    /// # Safety
    ///
    /// Called only in the child of the clone, by a step, which the child's contract binds; so is `send`.
    pub(crate) unsafe fn move_channel(
        self,
        kind: u8,
        send: &mut dyn FnMut(RawFd) -> Result<(), i32>,
    ) -> Result<(), MoveFailure> {
        // SAFETY: raw system calls on descriptors this child owns.
        unsafe {
            let [read, write] = platform::moved_pipe().map_err(MoveFailure::Channel)?;
            let sent = send(read);
            libc::close(read);
            if let Err(e) = sent {
                libc::close(write);
                return Err(MoveFailure::Send(e));
            }
            if let Err(e) = platform::put_on(write, self.fd) {
                // A record that cannot be written is lost; the child ends either way.
                write_record(write, Record::Step(StepFailure { kind, value: e as u16 })).unwrap_or(());
                self.end_step()
            }
            libc::close(write);
            Ok(())
        }
    }

    /// Linux: writes a report record, which the parent reads as [`Status::reported`]. The write never kills the
    /// child with `SIGPIPE` and leaves its signal state as it found it (see the module docs). Where nobody
    /// reads it is `Ok`, and the program runs, as with the ready record. `Err` is the errno of
    /// any other failure, with the report lost: a step whose report must reach the parent fails on it.
    ///
    /// # Safety
    ///
    /// Called only in the child of the clone, by a step, which the child's contract binds.
    #[cfg(target_os = "linux")]
    pub(crate) unsafe fn report(self, value: u16) -> Result<(), i32> {
        // SAFETY: the caller's contract; `fd` is the child's open write end until its `execve`.
        unsafe { write_record(self.fd, Record::Reported(value)) }
    }
}

/// Steps of the child, bound by its contract (the module docs) and given its [`Reporter`].
pub(crate) type ChildStep<'a> = &'a mut dyn FnMut(Reporter) -> Result<(), StepFailure>;

/// Forks a child by `fork` (the platform's, or a stand-in) as `options` say, which runs `first`, `steps`
/// and then `program` (module docs, "Before the steps"). A child whose step fails, `first` among them,
/// or whose ready record cannot be written (a broken pipe aside), exits with `step_exit`, distinct from
/// the 127 of a failed `execve`. The channel's write end is on none of the numbers in `keep_off`: the
/// descriptor numbers `steps` may `dup2` onto.
///
/// # Safety
///
/// The caller holds `spawn_lock`. `first` and `steps` are bound by the child's contract (the module docs): raw
/// system calls and async-signal-safe libc wrappers only. When one returns `Err` the child writes the
/// failure and exits; it may also end the process itself. With Linux's `CloneKind::Vfork` neither waits on
/// the parent.
pub(crate) unsafe fn spawn(
    options: CloneOptions,
    fork: ForkFn,
    program: &Program,
    keep_off: &[RawFd],
    first: Option<ChildStep<'_>>,
    steps: ChildStep<'_>,
    step_exit: libc::c_int,
) -> Result<Spawned, SpawnError> {
    let CloneOptions {
        kind,
        handlers,
        parent_end,
    } = options;
    let (status, write) =
        channel(kind, keep_off).map_err(|e| SpawnError::Channel(e.raw_os_error().unwrap_or(libc::EIO)))?;
    let signals = SignalPlan::before_fork(kind, handlers)?;
    // SAFETY: the caller's contract.
    match unsafe { fork(kind) } {
        Err(errno) => {
            signals.in_parent();
            Err(platform::fork_error(errno))
        }
        // SAFETY: this is the child, and the contract of `spawn` binds `first` and `steps`.
        Ok(Fork::Child) => unsafe {
            run_child(
                status.read.as_raw_fd(),
                write.as_raw_fd(),
                parent_end,
                &signals,
                program,
                first,
                steps,
                step_exit,
            )
        },
        Ok(Fork::Parent(child)) => {
            signals.in_parent();
            drop(write);
            Ok(Spawned { child, status })
        }
    }
}

/// Everything between the fork and the end of the child: the first step, the reset, the steps, the ready
/// record, the exec.
///
/// # Safety
///
/// Called only in the child of the clone, bound by the module's contract.
#[allow(
    clippy::too_many_arguments,
    reason = "what `spawn` was given, and what it made of it"
)]
unsafe fn run_child(
    read: RawFd,
    write: RawFd,
    parent_end: Option<RawFd>,
    signals: &SignalPlan,
    program: &Program,
    first: Option<ChildStep<'_>>,
    steps: ChildStep<'_>,
    step_exit: libc::c_int,
) -> ! {
    let reporter = Reporter { fd: write, step_exit };
    // SAFETY: raw system calls and async-signal-safe libc wrappers on valid arguments; nothing
    // allocates.
    unsafe {
        libc::close(read);
        if let Some(fd) = parent_end {
            libc::close(fd);
        }
        // Before the reset lets a signal end the child.
        if let Some(Err(failure)) = first.map(|first| first(reporter)) {
            reporter.fail(Record::Step(failure))
        }
        if let Err(errno) = signals.in_child() {
            reporter.fail(Record::Reset(errno as u16))
        }
        if let Err(failure) = steps(reporter) {
            reporter.fail(Record::Step(failure))
        }
        // Where nobody reads, the program runs, and its parent learns of it by its wait. A failure leaves no
        // ready record, which reads as "not started", so the program must not start.
        if write_record(write, Record::Ready).is_err() {
            reporter.end_step()
        }
        let errno = program.exec();
        write_record(write, Record::Exec(errno as u16)).unwrap_or(());
        libc::_exit(127)
    }
}

#[cfg(test)]
#[path = "fork_exec_tests/support.rs"]
mod test_support;

#[cfg(test)]
#[path = "fork_exec_tests/signals.rs"]
pub(crate) mod signal_tests;

#[cfg(all(test, target_os = "macos"))]
#[path = "fork_exec/macos_tests.rs"]
mod macos_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "fork_exec_tests.rs"]
pub(crate) mod fork_exec_tests;
