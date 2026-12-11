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
#[cfg(not(any(windows, target_os = "macos")))]
#[path = "suspended/unsupported.rs"]
pub(crate) mod platform;

/// How a suspended spawn holds its child until `resume`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum SuspendMode {
    /// Whatever this OS offers that keeps the promises every mode keeps: the child's identity and
    /// containment can be read before the program runs, and the program runs only after `resume`.
    /// Windows: `StartSuspended`. Other platforms: [`Error::Unsupported`].
    #[default]
    Portable,
    /// The program is loaded and stopped before its first instruction. Windows, macOS.
    StartSuspended,
    /// The child stops before `exec`, on a pipe only this process holds. No platform offers it yet.
    HoldBeforeExec,
}

/// How a suspended child is held: what `SuspendMode::Portable` resolved to, or the mode asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Suspension {
    /// The program is loaded and stopped before its first instruction; `resume` lets it run.
    StartSuspended,
    /// The child waits before `exec` on a pipe only this process holds; `resume` lets it `exec`.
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
/// containment gives, and on macOS its process group (see [`Command::spawn_suspended_with`]).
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
    /// | `mode` | Windows | macOS | Other platforms |
    /// | --- | --- | --- | --- |
    /// | [`Portable`](SuspendMode::Portable) | [`Suspension::StartSuspended`] | [`Error::Unsupported`] | [`Error::Unsupported`] |
    /// | [`StartSuspended`](SuspendMode::StartSuspended) | [`Suspension::StartSuspended`] | [`Suspension::StartSuspended`] | [`Error::Unsupported`] |
    /// | [`HoldBeforeExec`](SuspendMode::HoldBeforeExec) | [`Error::Unsupported`] | [`Error::Unsupported`] | [`Error::Unsupported`] |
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
    /// directory, descriptors and signal dispositions [`spawn`](Self::spawn) gives it. A file the
    /// exec refuses as not executable (`ENOEXEC`: no `#!` and no Mach-O header) runs through
    /// `/bin/sh`, as `spawn` runs it. `resume` sends the child `SIGCONT`, so any process allowed to
    /// signal it can start the program early the same way, before `spawn_suspended_with` returns or
    /// after; a child in this process's process group also gets a shell's `fg`. A child that
    /// another process stops before its exec holds `spawn_suspended_with` until it is continued and
    /// reaches the exec. The spawn fails when it sees the program running; a program continued and
    /// stopped again before that read looks frozen and is returned as one.
    ///
    /// If this process dies while the child is frozen, the child's process group decides:
    ///
    /// - **A group this death orphans** (no member is left whose parent is in another group of the
    ///   same session) is sent `SIGHUP` and `SIGCONT` by the kernel, and the child dies of the
    ///   `SIGHUP` before its program runs. That is the child's own group (a [`Strongest`] or
    ///   [`BestEffort`] root), or the group it shares with this process (a [`TreeWalk`] root, no
    ///   containment, a member of an enclosing cosca tree) when this process was what tied that
    ///   group to its session, as the lone process of a job an interactive shell started is.
    ///   **A child that inherited `SIGHUP` ignored is only continued: its program runs.** The
    ///   program's `SIGHUP` disposition is this process's, as for `spawn`.
    /// - **A session of its own** (a [`Session`] root) is sent nothing.
    /// - **A shared group that another member still ties to its session** is sent nothing.
    ///
    /// A child sent nothing **stays frozen until someone kills or continues it**;
    /// its recorded [`id`](SuspendedChild::id) names it.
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
    /// with [`Error::MayHaveStarted`]. A kill still in flight at that read may let the spawn return
    /// the child, and the kill shows in its `wait` after [`resume`](SuspendedChild::resume).
    /// A suspended spawn with [`elevate`](Self::elevate) is [`Error::Unsupported`] on every platform,
    /// even for an already-elevated caller.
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
    /// child is then torn down and the error's `fate` says how. A child killed by something else
    /// *before* the call is this error too, on macOS only one that had already exited when the
    /// `SIGCONT` was sent: a kill still in flight may give `Ok`, and shows in [`Child::wait`]. On
    /// macOS the resume also fails when the send failed.
    ///
    /// If the kill is refused and the child still runs, `unreaped` depends on the arm. After a failed
    /// release it is `None`: the child is left and warned, with `fate` `Running`, since its initial
    /// thread may stay frozen and waiting for it could block for ever. After a successful release
    /// (the disarm refusal) it is `Some`: the child is handed back to settle.
    pub fn resume(self) -> Result<Child, Error> {
        let SuspendedChild {
            mut child,
            wanted_kill_on_drop,
            suspension: _,
            hold,
        } = self;
        let resumed = platform::release(&child, hold)
            .map_err(ResumeFailure::Release)
            .and_then(|mut wait| exec_outcome(drive::run_until_done(&mut wait)));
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
    /// The release failed: the program may have started.
    Release(io::Error),
    /// The release was sent, and the program did not start: the error `spawn` gives for the same
    /// end.
    NotStarted(Error),
    /// The wait for the program's start failed: it may have started.
    Wait(Error),
}

impl ResumeFailure {
    /// Who tears the child down after this failure, leading the teardown's one warn.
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
/// that did not start is its bare cause, as a spawn's not-started failure is. The teardown's own
/// warn said what it did; a teardown that did not run is warned here, with the cause.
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
                Ok(Torn { fate, unreaped, .. }) => {
                    debug_assert!(
                        unreaped.is_none(),
                        "a resume tears its child down with Disposition::Leave, which hands nothing back"
                    );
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
        let kill_on_drop = cmd.kill_on_drop_flag();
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
