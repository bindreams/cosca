//! The async frozen child: the window in which its identity can be recorded before it executes one
//! instruction. See [`Command::spawn_suspended_with`](crate::tokio::Command::spawn_suspended_with).

use super::Child;
use crate::child::drop_teardown::Torn;
use crate::child::owned::teardown::{Disposition, LET_GO};
use crate::child::refused_commit;
use crate::child::suspended::platform::{release, resolve, spawn_held, ExecWait, Hold};
use crate::child::suspended::{exec_outcome, resume_failed, spawn_frozen, ResumeFailure};
use crate::error::Error;
use crate::identity::ProcessId;
use crate::os_process::drive;
use crate::tokio::child::async_policy;
use crate::tokio::spawn::{on_pool, spawn_failure};
use crate::tokio::wait::{on_blocking_pool, Hop, HopValue, Unjoined};
use crate::tokio::Command;
use crate::{SuspendMode, Suspension};

/// What `resume`'s hops are called in their errors.
const RESUME: &str = "cosca::tokio::SuspendedChild::resume";

// Windows: `AsHandle` and the test-only accessors.
#[cfg(windows)]
#[path = "suspended/windows.rs"]
mod platform;

/// A child that exists but has not run: [`id`](Self::id) names it, and [`resume`](Self::resume)
/// lets it run. The async twin of [`cosca::SuspendedChild`](crate::SuspendedChild).
///
/// Dropping it before `resume` kills the child, whatever
/// [`kill_on_drop`](Command::kill_on_drop) says: a frozen child nobody can resume is a leak. That
/// opt-out applies to the [`Child`] `resume` returns. The drop is the async [`Child`]'s.
///
/// If this process dies while the child is frozen, the child fares as the sync
/// [`SuspendedChild`](crate::SuspendedChild) says.
#[derive(Debug)]
pub struct SuspendedChild {
    child: Child,
    /// The command's `kill_on_drop`, applied by `resume`. The child itself was made with `true`.
    wanted_kill_on_drop: bool,
    suspension: Suspension,
    /// The platform's `Hold`, which `release` takes.
    hold: Hold,
}

impl Command {
    /// [`spawn_suspended_with`](Self::spawn_suspended_with)`(SuspendMode::Portable)`.
    ///
    /// # Errors
    ///
    /// As [`spawn_suspended_with`](Self::spawn_suspended_with).
    pub async fn spawn_suspended(&mut self) -> Result<SuspendedChild, Error> {
        self.spawn_suspended_with(SuspendMode::Portable).await
    }

    /// Spawn the configured command frozen, held as `mode` asks: created, contained as the command
    /// asks, and not yet run. Record the child's [`id`](SuspendedChild::id), then
    /// [`resume`](SuspendedChild::resume) it. Mirrors
    /// [`cosca::Command::spawn_suspended_with`](crate::Command::spawn_suspended_with); see there
    /// for the modes each platform offers, and for what a frozen child's lifetime guarantees are in
    /// each containment and, on macOS, each process group.
    ///
    /// Like [`spawn`](Self::spawn), an `async fn` that must run inside a Tokio runtime and needs no
    /// driver itself, runs on the blocking pool until the process exists, and has the same contract for
    /// a dropped future and a runtime shutdown. A frozen child that a dropped future leaves is
    /// dropped as that contract says, and killed.
    ///
    /// # Errors
    ///
    /// As [`spawn`](Self::spawn), and the extra ones of
    /// [`cosca::Command::spawn_suspended_with`](crate::Command::spawn_suspended_with):
    /// [`Error::Unsupported`] for a mode this OS does not offer and with
    /// [`elevate`](Self::elevate), before the command is touched and inside or outside a runtime,
    /// and [`Error::Containment`] (inside [`Error::MayHaveStarted`]) for a
    /// [`Strongest`](crate::ContainMode::Strongest), [`BestEffort`](crate::ContainMode::BestEffort)
    /// or [`Session`](crate::ContainMode::Session) root whose Job Object assignment fails. On macOS,
    /// [`Error::MayHaveStarted`] also for a child seen exited or continued, or whose state could
    /// not be read, before it was seen stopped, and for one whose status channel could not be
    /// received.
    pub async fn spawn_suspended_with(&mut self, mode: SuspendMode) -> Result<SuspendedChild, Error> {
        spawn_suspended_with_kernel(self, mode, crate::identity::HostKernel).await
    }
}

/// [`Command::spawn_suspended_with`], asking `kernel`.
pub(crate) async fn spawn_suspended_with_kernel<K: crate::identity::Kernel + Send + 'static>(
    cmd: &mut Command,
    mode: SuspendMode,
    kernel: K,
) -> Result<SuspendedChild, Error> {
    // Before the runtime is asked for: a refusal is the same verdict inside and outside one.
    let suspension = resolve(cmd.as_sync_mut(), mode)?;
    let policy = async_policy();
    let ((child, hold), wanted_kill_on_drop) = on_pool(
        cmd.as_sync_mut(),
        "cosca::tokio::Command::spawn_suspended_with",
        move |cmd| spawn_frozen(cmd, suspension, |cmd| spawn_held(cmd, policy, kernel)),
    )
    .await
    .map_err(spawn_failure)??;
    Ok(SuspendedChild {
        child: Child::from_sync(child),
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

    /// Let the child run, returning the ordinary async [`Child`].
    ///
    /// The resume itself is bounded work on the calling thread that waits for no process exit (on
    /// Windows a walk of one snapshot of the system's threads, on macOS one `SIGCONT` send, on Linux
    /// one send of the release); so is the commit of `kill_on_drop`, which on Windows asks the job to
    /// disarm. On Linux the resume then waits for the `execve` (see Runtime). What can wait runs on
    /// the blocking pool, as [`spawn`](Command::spawn)'s work does: the teardown of a child whose
    /// resume failed or whose disarm was refused (a kill and the wait for the child to be reaped). A
    /// future dropped during that work leaves it running to its end on the pool.
    ///
    /// # Runtime
    ///
    /// A resume that succeeds needs no runtime: it can be polled on any thread. On Linux it waits for
    /// the child's `execve` after the release: inside a runtime without blocking a runtime thread,
    /// through the runtime's I/O driver (on a runtime built without it tokio panics, before the release:
    /// the program never runs); outside one on the calling thread, which then blocks. A future dropped
    /// after the release leaves the child to its handle's drop, which kills it, perhaps after its program
    /// started.
    ///
    /// A teardown needs a runtime, for its hop. Where it has none:
    ///
    /// - A refused disarm is torn down on the calling thread, as the child's drop would: the call
    ///   blocks it until a child the kill reached is reaped, and the error carries the teardown's real
    ///   fate.
    /// - After a failed release, the task that was to run the teardown is dropped on the calling
    ///   thread, and the child it held is dropped as its handle's drop does.
    ///
    /// Likewise when the runtime's shutdown cancels the hop (see [`spawn`](Command::spawn)'s
    /// "Runtime shutdown" for which thread drops the closure): the child's drop stands in for the
    /// teardown, and the error says so with `fate` [`ChildFate::Unknown`]. A refused disarm's child
    /// is armed first, so the drop kills it.
    ///
    /// # Errors
    ///
    /// [`Error::MayHaveStarted`] when the resume failed or only partly happened (a thread that
    /// something else also suspended stays suspended). The child is then torn down and the error's
    /// `fate` says how. On Windows and macOS, a child killed by something else *before* the call is
    /// this error too, on macOS only one that had already exited when the `SIGCONT` was sent: a kill
    /// still in flight may give `Ok`, and shows in [`Child::wait`]. On Windows the same error, with
    /// cause [`Error::Io`], is returned when the command had
    /// `kill_on_drop(false)` and the job refused the disarm. A child is handed back only when the
    /// job's kill ended it but the wait for its exit failed, and a refused kill is as for the sync
    /// [`SuspendedChild::resume`](crate::SuspendedChild::resume). The same
    /// error, with `fate` [`ChildFate::Unknown`], when a drop stood in for the teardown (see Runtime):
    /// its cause is still the release's (or the disarm's) failure, and the `cleanup` says that the
    /// teardown did not run.
    ///
    /// On Linux, a program that did not start is the error [`spawn`](Command::spawn) gives for it, as
    /// for the sync [`SuspendedChild::resume`](crate::SuspendedChild::resume): the `execve`'s error,
    /// or a child that ended before its `execve`, killed before or during the call. A release that
    /// could not be sent is [`Error::Io`] naming the send: the child never ran. None of these is wrapped
    /// in [`Error::MayHaveStarted`].
    ///
    /// [`ChildFate::Unknown`]: crate::error::ChildFate::Unknown
    pub async fn resume(self) -> Result<Child, Error> {
        #[cfg(target_os = "linux")]
        crate::tokio::wait::require_drivers_in_runtime(crate::tokio::wait::WaitKind::Exec);
        let SuspendedChild {
            mut child,
            wanted_kill_on_drop,
            suspension: _,
            hold,
        } = self;
        let behind_front = child.inner.proc.tracked_kind().front().is_some();
        let resumed = match release(&child.inner, hold) {
            Ok(wait) => program_started(wait).await,
            Err(failure) => Err(failure),
        };
        if let Err(failure) = resumed {
            let pid = child.inner.pid();
            let caller = failure.teardown_caller();
            let torn_down = on_blocking_pool(RESUME, move || {
                child.inner.tear_down_or_hand_back(caller, Disposition::Leave)
            })
            .await;
            return Err(resume_failed(
                failure,
                pid,
                behind_front,
                torn_down.map_err(dropped_instead),
            ));
        }
        child.inner.kill_on_drop = wanted_kill_on_drop;
        let Err(refusal) = child.inner.try_commit_kill_on_drop() else {
            return Ok(child);
        };
        let torn_down = match Hop::enter(RESUME) {
            // No pool to hop to: the teardown blocks this thread, as the child's drop would, and
            // reports the fate it found.
            Err(_) => Ok(child
                .inner
                .tear_down_refused_commit(crate::containment::dispatch::TeardownCaller::FailedRun)),
            Ok(hop) => {
                // The disarm was refused, so the job still holds the child armed, whatever the
                // command asked for. Arm the drop too before the child moves into the hop: a hop
                // the runtime's shutdown cancels drops its closure, and the child with it, and that
                // drop must kill it as the teardown would.
                child.inner.kill_on_drop = true;
                hop.run(move || {
                    child
                        .inner
                        .tear_down_refused_commit(crate::containment::dispatch::TeardownCaller::FailedRun)
                })
                .await
                .map_err(dropped_instead)
            }
        };
        Err(Error::from(refused_commit(refusal, behind_front, torn_down)))
    }
}

/// Wait for the program's start after the release: on the runtime when there is one, and otherwise
/// on the calling thread, which is then no runtime thread.
async fn program_started(mut wait: ExecWait) -> Result<(), ResumeFailure> {
    if ::tokio::runtime::Handle::try_current().is_ok() {
        exec_outcome(crate::tokio::drive::run_until_done(&mut wait).await)
    } else {
        exec_outcome(drive::run_until_done(&mut wait))
    }
}

/// The failure is the teardown's report. The resume's own cause is not in it: the call that would have
/// returned it was dropped.
impl HopValue for Torn {
    fn into_failure(self) -> (Option<String>, impl Send + 'static) {
        let placed = if self.unreaped.is_some() { LET_GO } else { "" };
        (self.report.as_ref().map(|report| format!("{report}{placed}")), self)
    }
}

/// The failure of a teardown whose hop gave no result, which goes beside the error as its cleanup:
/// for a task that did not run, it says that the child was dropped in the teardown's place, as its
/// handle's drop does.
fn dropped_instead(unjoined: Unjoined) -> Error {
    match unjoined {
        Unjoined::NotRun(e) => Error::Io(crate::error::io_context(
            "the teardown did not run, and the child was dropped as its handle's drop does",
            e.into_io(),
        )),
        Unjoined::Unknown(e) => e,
    }
}

#[cfg(test)]
#[path = "suspended_tests.rs"]
mod suspended_tests;
