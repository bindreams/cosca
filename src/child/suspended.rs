//! A child created frozen: the window in which its identity can be recorded before it executes
//! one instruction. See [`Command::spawn_suspended_with`](crate::Command::spawn_suspended_with).

use std::io;

use crate::child::drop_teardown::Torn;
use crate::child::owned::teardown::Disposition;
use crate::child::spawn::policy::SpawnPolicy;
use crate::child::spawn::{failed_after_teardown, SpawnFailure};
use crate::child::Child;
use crate::command::Command;
use crate::containment::dispatch::TeardownCaller;
use crate::error::{ChildFate, Error};
use crate::identity::ProcessId;
use crate::os_process::drive;

// What differs by OS: `resolve`, `spawn_held`, `release`, `Hold` and `ExecWait`. They and
// `spawn_frozen` are also the async frozen spawn's core.
#[cfg(any(windows, target_os = "macos"))]
#[path = "suspended/loaded.rs"]
mod loaded;
#[cfg(windows)]
#[path = "suspended/windows.rs"]
pub(crate) mod platform;
#[cfg(target_os = "macos")]
#[path = "suspended/macos.rs"]
pub(crate) mod platform;
#[cfg(target_os = "linux")]
#[path = "suspended/linux.rs"]
pub(crate) mod platform;
#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
#[path = "suspended/unsupported.rs"]
pub(crate) mod platform;

/// How a suspended spawn holds its child until `resume`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum SuspendMode {
    /// Whatever this OS offers that keeps the promises every mode keeps: the child's identity and
    /// containment can be read before the program runs, and the program runs only after `resume`. See
    /// [`Command::spawn_suspended_with`] for what each platform gives.
    #[default]
    Portable,
    /// The program is loaded and stopped before its first instruction. Windows, macOS.
    StartSuspended,
    /// The child waits before `exec` until this process releases it. Linux.
    HoldBeforeExec,
}

/// How a suspended child is held: what `SuspendMode::Portable` resolved to, or the mode asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Suspension {
    /// The program is loaded and stopped before its first instruction; `resume` lets it run.
    StartSuspended,
    /// The child waits before `exec` until this process releases it; `resume` lets it `exec`.
    HoldBeforeExec,
}

/// A child that exists but has not run: [`id`](Self::id) names it, and [`resume`](Self::resume)
/// lets it run.
///
/// Dropping it before `resume` kills the child, whatever
/// [`kill_on_drop`](Command::kill_on_drop) says: a frozen child nobody can resume is a leak. That
/// opt-out applies to the [`Child`] `resume` returns.
///
/// If this process dies while the child is frozen, what happens to the child is what the child's
/// containment gives, and on macOS its process group (see [`Command::spawn_suspended_with`]). On
/// Linux the held child never runs its program: it exits, or, if it is stopped then, is left to its
/// process group, as on macOS, and exits once continued.
#[derive(Debug)]
pub struct SuspendedChild {
    child: Child,
    /// The command's `kill_on_drop`, applied by `resume`. The child itself was made with `true`.
    wanted_kill_on_drop: bool,
    suspension: Suspension,
    /// The platform's [`Hold`](platform::Hold), which `release` takes.
    hold: platform::Hold,
}

impl Command {
    /// [`spawn_suspended_with`](Self::spawn_suspended_with)`(SuspendMode::Portable)`.
    ///
    /// # Errors
    ///
    /// As [`spawn_suspended_with`](Self::spawn_suspended_with).
    pub fn spawn_suspended(&mut self) -> Result<SuspendedChild, Error> {
        self.spawn_suspended_with(SuspendMode::Portable)
    }

    /// Spawn the configured command frozen, held as `mode` asks: created, contained as the command
    /// asks, and not yet run. Record the child's [`id`](SuspendedChild::id), then
    /// [`resume`](SuspendedChild::resume) it. [`suspension`](SuspendedChild::suspension) says how
    /// the child is held.
    ///
    /// | `mode` | Windows | macOS | Linux | Other platforms |
    /// | --- | --- | --- | --- | --- |
    /// | [`Portable`](SuspendMode::Portable) | [`Suspension::StartSuspended`] | [`Error::Unsupported`] | [`Suspension::HoldBeforeExec`] | [`Error::Unsupported`] |
    /// | [`StartSuspended`](SuspendMode::StartSuspended) | [`Suspension::StartSuspended`] | [`Suspension::StartSuspended`] | [`Error::Unsupported`] | [`Error::Unsupported`] |
    /// | [`HoldBeforeExec`](SuspendMode::HoldBeforeExec) | [`Error::Unsupported`] | [`Error::Unsupported`] | [`Suspension::HoldBeforeExec`] | [`Error::Unsupported`] |
    ///
    /// A mode this OS does not offer is refused before the command is touched, with an `op` that
    /// names the mode.
    ///
    /// # Windows
    ///
    /// The child is created suspended and executes no instruction until `resume`. A frozen child
    /// has exactly the lifetime guarantees of the containment the command asked for, and no more:
    ///
    /// - A [`Strongest`], [`BestEffort`] or [`Session`] root (`contain()`) is in its kill-on-close job before
    ///   `spawn_suspended_with` returns, so the job ends it if this process dies while it is frozen.
    /// - Any other child (no containment, a [`TreeWalk`] root, a member of an enclosing cosca tree)
    ///   gets no job of its own. **If this process dies while it is frozen, such a child stays
    ///   frozen until someone kills it**; its recorded [`id`](SuspendedChild::id) names it. A job
    ///   this process is itself in holds it as it holds any child, and ends it when that job closes,
    ///   if that job kills its members on close.
    /// - A crash between `CreateProcessW` returning and the job assignment can leave even a
    ///   [`Strongest`] root frozen with nothing to kill it.
    ///
    /// After `resume`, the child is the one an ordinary [`spawn`](Self::spawn) makes: the same jobs
    /// and the same `CREATE_BREAKAWAY_FROM_JOB` verdict.
    ///
    /// # macOS
    ///
    /// The child execs with `posix_spawn(POSIX_SPAWN_SETEXEC | POSIX_SPAWN_START_SUSPENDED)` in
    /// place of `execve`: the program is loaded and stopped before its first instruction, and
    /// `spawn_suspended_with` returns once the child is seen stopped. It gets the argv, environment,
    /// directory, descriptors and signal dispositions [`spawn`](Self::spawn) gives it. `resume` sends
    /// the child `SIGCONT`, so any process allowed to signal it can start the program early the same
    /// way, before `spawn_suspended_with` returns or after; a child in this process's process group
    /// also gets a shell's `fg`. A child that another process stops before its exec holds
    /// `spawn_suspended_with` until it is continued and reaches the exec. The spawn fails when it
    /// sees the program running; a program continued and stopped again before that read looks
    /// frozen and is returned as one.
    ///
    /// A file the exec refuses as not executable (`ENOEXEC`: no `#!` and no Mach-O header) fails the
    /// spawn with that error, and never runs.
    ///
    /// A program that another thread starts without cosca during the call can inherit the spawn's
    /// descriptors, unless it is started under [`spawn_lock`](crate::spawn_lock).
    ///
    /// If this process dies while the child is frozen, the kernel may send the child `SIGHUP` and
    /// `SIGCONT`. The child then dies of the `SIGHUP` before its program runs. **A child that inherited
    /// `SIGHUP` ignored is only continued: its program runs.** The program's `SIGHUP` disposition is
    /// this process's, as for `spawn`. A child sent nothing **stays frozen until someone kills or
    /// continues it**; its recorded [`id`](SuspendedChild::id) names it. Its process group decides:
    ///
    /// - **A group of its own** (a [`Strongest`] or [`BestEffort`] root): it is sent both signals when
    ///   this process dies, or already when this process calls `setsid`.
    /// - **A session of its own** ([`Session`]): it is sent nothing.
    /// - **A group it shares with this process** (a [`TreeWalk`] root, no containment, any other member
    ///   of an enclosing cosca tree): do not rely on either. It depends on other processes and on the
    ///   terminal. The signals can also come while this process is alive, and then it is sent them too.
    ///
    /// # Linux
    ///
    /// The child is made as [`spawn`](Self::spawn) makes it, and runs every step `spawn`'s child runs
    /// before its `execve` (stdio, directory, process group, containment). Then, in place of the
    /// `execve`, it waits until this process releases it; `spawn_suspended_with` returns once it waits.
    /// [`resume`](SuspendedChild::resume) releases it and returns once the `execve` has happened, or
    /// fails with the error `spawn` gives for an `execve` that failed. The program gets the argv,
    /// environment, directory, descriptors and signal dispositions, mask and pending signals that
    /// `spawn` gives it.
    ///
    /// **If this process dies while the child is held, the child exits before its `execve` (or, if it
    /// is stopped then, once it is continued), under every containment and whatever its `SIGHUP`
    /// disposition: its program never runs.**
    ///
    /// A signal sent to a held child acts as it would on the program at its first instruction: one
    /// whose default ends a process ends it, even if this process catches it. A held child that ends
    /// so fails `resume`. The exception is a `SIGTSTP`, `SIGTTIN` or `SIGTTOU` that this process catches:
    /// it does nothing to a held child. A held child that something stops (`SIGSTOP`, or one of those
    /// three at its default) holds `spawn_suspended_with`, or `resume`, until it is continued.
    ///
    /// A held child stopped when this process dies sees that death only once continued, and then exits
    /// without running its program. The kernel may send it `SIGHUP` and `SIGCONT`, which end it. A child
    /// sent nothing **stays stopped until someone continues or kills it**; its recorded
    /// [`id`](SuspendedChild::id) names it. Its process group decides:
    ///
    /// - **A group of its own** (a [`Strongest`] or [`BestEffort`] root): it is sent both signals, if this
    ///   process has not called `setsid` since the spawn and the process that adopts the child is not in
    ///   the child's session (as a subreaper, or a container's init, can be).
    /// - **A session of its own** ([`Session`]): it is sent nothing.
    /// - **A group it shares with this process** (a [`TreeWalk`] root, no containment, any other member
    ///   of an enclosing cosca tree): do not rely on either. It depends on other processes and on the
    ///   terminal.
    ///
    /// A held child is a copy-on-write image of this process: its memory grows with every page this
    /// process writes while it is held.
    ///
    /// The spawn needs `pidfd_open` of this process and `/proc`, which `spawn` does not: a seccomp
    /// profile that refuses `pidfd_open`, or an `openat2` refusal that leaves `/proc` unopened, is
    /// [`Error::Unsupported`], with no child made. The held child makes calls `spawn`'s child does not
    /// (`openat2`, `getdents64`, `fcntl`, `lseek`, `pipe2`, `sendmsg`, `dup3`, `poll`, `recv`), under the
    /// spawning thread's seccomp filter. A refused `openat2` there is [`Error::Unsupported`] too, and
    /// another refused call is the spawn's [`Error::Io`], naming the call. A filter that kills the child
    /// fails the spawn as for a child that died before its `execve`. The child calls `poll` and `recv`
    /// after it reports itself held, so the spawn may already have returned: a refusal or a kill at
    /// `recv` fails [`resume`](SuspendedChild::resume), and one at `poll` fails the spawn or `resume`,
    /// depending on whether the spawn's last read of the child's status shows it. In each case the
    /// program never runs.
    ///
    /// Two limits:
    ///
    /// - **A program reached through a close-on-exec descriptor:** the held child closes this
    ///   process's close-on-exec descriptors before it waits, as the `execve` would close them. It
    ///   keeps the one a program path names as `/proc/self/fd/N`, `/proc/thread-self/fd/N` or
    ///   `/dev/fd/N`, with or without more path after it. A program that reaches such a descriptor
    ///   any other way (a symlink into `/proc/self/fd`, a relative path under such a directory) fails
    ///   at `resume` with the `execve`'s `ENOENT`, not started. Use one of the forms above, or clear
    ///   `FD_CLOEXEC` on the descriptor.
    /// - **This process's `exec`:** do not exec this process while a `SuspendedChild` is alive;
    ///   resume or drop it first. If a process forked from this one without exec, not by cosca, is
    ///   alive then, the child stays held, never running its program, until that process ends or the
    ///   child is killed by its recorded id.
    ///
    /// # Errors
    ///
    /// As [`spawn`](Self::spawn), the refusal of a mode this OS does not offer, and one more that
    /// `spawn` would not give. A [`Strongest`], [`BestEffort`] or [`Session`] root whose Job Object
    /// assignment fails is an [`Error::Containment`] under every one of those modes: a frozen root
    /// without a Job Object is not worth having, so there is no [`TreeWalk`] fallback (which `spawn`
    /// makes under `BestEffort`). Unlike `spawn`'s, which answers not started under `Strongest` and
    /// `Session`, it is wrapped in [`Error::MayHaveStarted`], with the child's fate. On macOS, a
    /// child that had already exited when the spawn read its state (something else killed it), or
    /// that was seen running, or whose state could not be read, is torn down, and the spawn fails
    /// with [`Error::MayHaveStarted`]. So does a spawn that could not receive the child's status
    /// channel (this process at `RLIMIT_NOFILE`, for one), with the child's `fate`. A kill still in
    /// flight at that read may let the spawn return
    /// the child, and the kill shows in its `wait` after [`resume`](SuspendedChild::resume).
    /// On Linux, only a bare name that cosca searches for (`argv[0]` or
    /// [`executable`](Self::executable)) is looked for before the child exists: one that is not found fails
    /// the spawn. Nothing looks at a name with a `/`, or at a [`raw_executable`](Self::raw_executable)
    /// program, bare or not, before the `execve`, so one that is missing or cannot be started is
    /// [`resume`](SuspendedChild::resume)'s error. A child that ends before it waits fails the spawn as
    /// `spawn`'s child does, with the same error. So does one whose state could not be read, which is torn
    /// down: it never ran. A
    /// failed identity read or attach of the child is its bare cause, not wrapped in
    /// [`Error::MayHaveStarted`]: the child, never released, never ran, and is torn down. A
    /// suspended spawn with [`elevate`](Self::elevate) is
    /// [`Error::Unsupported`] on every platform, even for an already-elevated caller.
    ///
    /// [`Strongest`]: crate::ContainMode::Strongest
    /// [`BestEffort`]: crate::ContainMode::BestEffort
    /// [`Session`]: crate::ContainMode::Session
    /// [`TreeWalk`]: crate::ContainMode::TreeWalk
    pub fn spawn_suspended_with(&mut self, mode: SuspendMode) -> Result<SuspendedChild, Error> {
        spawn_suspended_with_kernel(self, mode, crate::identity::HostKernel)
    }
}

/// [`Command::spawn_suspended_with`], asking `kernel`.
pub(crate) fn spawn_suspended_with_kernel<K: crate::identity::Kernel + Send + 'static>(
    cmd: &mut Command,
    mode: SuspendMode,
    kernel: K,
) -> Result<SuspendedChild, Error> {
    let suspension = platform::resolve(cmd, mode)?;
    let ((child, hold), wanted_kill_on_drop) = spawn_frozen(cmd, suspension, |cmd| {
        platform::spawn_held(cmd, SpawnPolicy::SYNC, kernel)
    })?;
    Ok(SuspendedChild {
        child,
        wanted_kill_on_drop,
        suspension,
        hold,
    })
}

impl SuspendedChild {
    /// The child's identity, or `None` when the OS refused to report it; see [`Child::id`]. It names
    /// the same process after [`resume`](Self::resume).
    pub fn id(&self) -> Option<ProcessId> {
        self.child.id()
    }

    /// The pid the child had at spawn; see [`Child::pid`].
    pub fn pid(&self) -> u32 {
        self.child.pid()
    }

    /// The containment the child got at spawn, which it keeps after [`resume`](Self::resume); see
    /// [`Child::containment`].
    pub fn containment(&self) -> crate::Containment {
        self.child.containment()
    }

    /// How the child is held until [`resume`](Self::resume).
    pub fn suspension(&self) -> Suspension {
        self.suspension
    }

    /// Let the child run, returning the ordinary [`Child`].
    ///
    /// # Errors
    ///
    /// [`Error::MayHaveStarted`] when the resume failed or only partly happened (a thread that
    /// something else also suspended stays suspended), or, on Windows, when the command had
    /// `kill_on_drop(false)` and the job refused the disarm (the cause is then [`Error::Io`]). The
    /// child is then torn down and the error's `fate` says how. On Windows and macOS, a child killed
    /// by something else *before* the call is this error too, on macOS only one that had already
    /// exited when the `SIGCONT` was sent: a kill still in flight may give `Ok`, and shows in
    /// [`Child::wait`]. On macOS the resume also fails when the send failed.
    ///
    /// On Linux, a program that did not start is the error [`spawn`](Command::spawn) gives for it: the
    /// `execve`'s error (the file is missing or cannot be started), or a child that ended before its
    /// `execve` (killed before or during the call). A release that could not be sent is
    /// [`Error::Io`] naming the send: the child never ran. None of these is wrapped in
    /// [`Error::MayHaveStarted`], and the child has been reaped. `Ok` means the `execve` happened, or
    /// the child was killed right before it, which then shows in [`Child::wait`].
    ///
    /// `unreaped` is `None`, unless the job's kill ended the child but the wait for its exit failed (Windows, the
    /// disarm refusal): then it is `Some`, uncollected. A child whose kill is refused and that still runs is left,
    /// with `fate` `Running`, since its initial thread may stay frozen and waiting for it could block for ever.
    /// A refused job kill (Windows) does not leave it running: the job's close ends it, with `fate` `Killed`.
    pub fn resume(self) -> Result<Child, Error> {
        let SuspendedChild {
            mut child,
            wanted_kill_on_drop,
            suspension: _,
            hold,
        } = self;
        let resumed =
            platform::release(&child, hold).and_then(|mut wait| exec_outcome(drive::run_until_done(&mut wait)));
        if let Err(failure) = resumed {
            let pid = child.pid();
            let behind_front = child.proc.tracked_kind().front().is_some();
            let torn_down = child.tear_down_or_hand_back(failure.teardown_caller(), Disposition::Leave);
            return Err(resume_failed(failure, pid, behind_front, Ok(torn_down)));
        }
        child.kill_on_drop = wanted_kill_on_drop;
        child.commit_kill_on_drop().map_err(Error::from)
    }
}

/// Why a resume failed, sync and async alike.
#[derive(Debug)]
pub(crate) enum ResumeFailure {
    /// The release failed, and the program may have started: Windows and macOS, whose resume can
    /// happen in part.
    #[cfg_attr(
        all(target_os = "linux", not(test)),
        allow(
            dead_code,
            reason = "a Linux release that fails never reached the child: `NotStarted`"
        )
    )]
    Release(io::Error),
    /// The release was sent, and the program did not start: the error `spawn` gives for the same
    /// end.
    NotStarted(Error),
    /// The wait for the program's start failed: it may have started.
    Wait(Error),
}

impl ResumeFailure {
    /// Who tears the child down after this failure, leading the teardown's report.
    pub(crate) fn teardown_caller(&self) -> TeardownCaller {
        match self {
            ResumeFailure::NotStarted(_) => TeardownCaller::NotStartedResume,
            ResumeFailure::Release(_) | ResumeFailure::Wait(_) => TeardownCaller::FailedRun,
        }
    }
}

/// What the wait for the program's start, through [`drive::run_until_done`] or its async twin,
/// gives `resume`: the platform's `ExecWait` answers `Err` with the cause of a program that did not
/// start.
pub(crate) fn exec_outcome(waited: Result<Result<(), Error>, Error>) -> Result<(), ResumeFailure> {
    match waited {
        Ok(started) => started.map_err(ResumeFailure::NotStarted),
        Err(e) => Err(ResumeFailure::Wait(e)),
    }
}

/// The error of a resume of the child `pid` that failed as `failure` says, after the child was torn
/// down by [`teardown_caller`](ResumeFailure::teardown_caller) as `torn_down` says (`Err`: the
/// teardown did not run). A failed release or wait is [`failed_after_teardown`]'s error. A program
/// that did not start is its bare cause, as a spawn's not-started failure is, with no place for the
/// teardown: its report is warned of here, and so is a teardown that did not run, with the cause.
pub(crate) fn resume_failed(
    failure: ResumeFailure,
    pid: u32,
    behind_front: bool,
    torn_down: Result<Torn, Error>,
) -> Error {
    let cause = match failure {
        ResumeFailure::Release(e) => could_not_resume(e),
        ResumeFailure::Wait(e) => e,
        ResumeFailure::NotStarted(cause) => {
            let fate = match torn_down {
                Ok(Torn {
                    fate, unreaped, report, ..
                }) => {
                    debug_assert!(
                        unreaped.is_none(),
                        "a resume tears its child down with Disposition::Leave, which hands nothing back"
                    );
                    if let Some(report) = report {
                        log::warn!("{report}");
                    }
                    fate
                }
                Err(not_run) => {
                    let fate = ChildFate::Unknown;
                    log::warn!(
                        "the resume of {} failed: the program did not start ({}), and {}; {fate}",
                        crate::os_process::child_named(Some(pid)),
                        crate::error::Report(&cause),
                        crate::error::Report(&not_run)
                    );
                    fate
                }
            };
            return Error::from(SpawnFailure::NotStartedWithChild { cause, fate });
        }
    };
    Error::from(failed_after_teardown(cause, behind_front, torn_down))
}

/// A command borrowed for one frozen spawn: its `kill_on_drop` forced on and the suspension request
/// set, both put back when this drops, so a panic cannot leave the builder frozen.
struct Borrowed<'a> {
    cmd: &'a mut Command,
    /// The command's own `kill_on_drop`.
    kill_on_drop: bool,
    suspended: Option<Suspension>,
}

impl<'a> Borrowed<'a> {
    fn new(cmd: &'a mut Command, suspension: Suspension) -> Borrowed<'a> {
        let kill_on_drop = cmd.get_kill_on_drop();
        cmd.kill_on_drop(true);
        let suspended = cmd.set_suspended(Some(suspension));
        Borrowed {
            cmd,
            kill_on_drop,
            suspended,
        }
    }
}

impl Drop for Borrowed<'_> {
    fn drop(&mut self) {
        self.cmd.kill_on_drop(self.kill_on_drop);
        self.cmd.set_suspended(self.suspended);
    }
}

/// Spawn `cmd` held as `suspension`, which [`platform::resolve`] gave for it, through `spawn`: the
/// platform's [`spawn_held`](platform::spawn_held) with the policy and kernel its caller chose.
/// Returns what it made and the command's own `kill_on_drop`, which the caller applies on resume:
/// the child itself is made with `true`.
pub(crate) fn spawn_frozen<T>(
    cmd: &mut Command,
    suspension: Suspension,
    spawn: impl FnOnce(&mut Command) -> Result<T, SpawnFailure>,
) -> Result<(T, bool), SpawnFailure> {
    let mode = match suspension {
        Suspension::StartSuspended => SuspendMode::StartSuspended,
        Suspension::HoldBeforeExec => SuspendMode::HoldBeforeExec,
    };
    debug_assert!(
        matches!(platform::resolve(cmd, mode), Ok(resolved) if resolved == suspension),
        "spawn_frozen takes only a suspension platform::resolve gave for this command"
    );
    let borrowed = Borrowed::new(cmd, suspension);
    let spawned = spawn(&mut *borrowed.cmd)?;
    Ok((spawned, borrowed.kill_on_drop))
}

/// The cause of a resume that failed to release the child's initial thread, sync and async alike.
fn could_not_resume(release_error: io::Error) -> Error {
    Error::Containment {
        detail: "could not resume the frozen child".into(),
        source: Some(Error::io_cause(release_error)),
    }
}

#[cfg(test)]
#[path = "suspended_tests.rs"]
pub(crate) mod suspended_tests;

#[cfg(all(test, target_os = "macos"))]
#[path = "suspended_macos_tests.rs"]
pub(crate) mod suspended_macos_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "suspended_linux_tests.rs"]
mod suspended_linux_tests;
