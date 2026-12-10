//! A child created frozen: the window in which its identity can be recorded before it executes
//! one instruction. See [`Command::spawn_suspended`](crate::Command::spawn_suspended).

use crate::child::owned::teardown::Disposition;
use crate::child::spawn::failed_after_teardown;
use crate::child::Child;
use crate::command::Command;
use crate::error::Error;
use crate::identity::ProcessId;

// `platform::spawn_frozen` is also the async frozen spawn's core.
#[cfg(windows)]
#[path = "suspended/windows.rs"]
pub(crate) mod platform;
#[cfg(not(windows))]
#[path = "suspended/unsupported.rs"]
pub(crate) mod platform;

/// A child that exists but has not run: [`id`](Self::id) names it, and [`resume`](Self::resume)
/// lets it run.
///
/// Dropping it before `resume` kills the child, whatever
/// [`kill_on_drop`](Command::kill_on_drop) says: a frozen child nobody can resume is a leak. That
/// opt-out applies to the [`Child`] `resume` returns.
///
/// If this process dies while the child is frozen, what happens to the child is what the child's
/// containment gives (see [`Command::spawn_suspended`]).
#[derive(Debug)]
pub struct SuspendedChild {
    child: Child,
    /// The command's `kill_on_drop`, applied by `resume`. The child itself was made with `true`.
    wanted_kill_on_drop: bool,
}

impl Command {
    /// Spawn the configured command frozen: created, contained as the command asks, and not yet
    /// run. Record the child's [`id`](SuspendedChild::id), then [`resume`](SuspendedChild::resume)
    /// it.
    ///
    /// # Windows
    ///
    /// The child is created suspended and executes no instruction until `resume`. A frozen child
    /// has exactly the lifetime guarantees of the containment the command asked for, and no more:
    ///
    /// - A [`Strongest`], [`BestEffort`] or [`Session`] root (`contain()`) is in its kill-on-close job before
    ///   `spawn_suspended` returns, so the job ends it if this process dies while it is frozen.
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
    /// # Other platforms
    ///
    /// [`Error::Unsupported`], before the command is touched.
    ///
    /// # Errors
    ///
    /// As [`spawn`](Self::spawn), and one more that `spawn` would not give. A [`Strongest`],
    /// [`BestEffort`] or [`Session`] root whose Job Object assignment fails is an
    /// [`Error::Containment`] under every one of those modes: a frozen root without a Job Object is
    /// not worth having, so there is no [`TreeWalk`] fallback (which `spawn` makes under
    /// `BestEffort`). Unlike `spawn`'s, which answers not started under `Strongest` and `Session`,
    /// it is wrapped in [`Error::MayHaveStarted`], with the child's fate.
    /// `spawn_suspended` with [`elevate`](Self::elevate) is [`Error::Unsupported`] on every platform,
    /// even for an already-elevated caller.
    ///
    /// [`Strongest`]: crate::ContainMode::Strongest
    /// [`BestEffort`]: crate::ContainMode::BestEffort
    /// [`Session`]: crate::ContainMode::Session
    /// [`TreeWalk`]: crate::ContainMode::TreeWalk
    pub fn spawn_suspended(&mut self) -> Result<SuspendedChild, Error> {
        platform::spawn(self)
    }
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

    /// Let the child run, returning the ordinary [`Child`].
    ///
    /// # Errors
    ///
    /// [`Error::MayHaveStarted`] when the resume failed or only partly happened (a thread that
    /// something else also suspended stays suspended), or, on Windows, when the command had
    /// `kill_on_drop(false)` and the job refused the disarm (the cause is then [`Error::Io`]). The
    /// child is then torn down and the error's `fate` says how. A child killed by something else
    /// *before* the call is this error too.
    ///
    /// If the kill is refused and the child still runs, `unreaped` depends on the arm. After a failed
    /// release it is `None`: the child is left and warned, with `fate` `Running`, since its initial
    /// thread may stay frozen and waiting for it could block for ever. After a successful release
    /// (the disarm refusal) it is `Some`: the child is handed back to settle.
    pub fn resume(self) -> Result<Child, Error> {
        let SuspendedChild {
            mut child,
            wanted_kill_on_drop,
        } = self;
        match platform::release(&child) {
            Ok(()) => {
                child.kill_on_drop = wanted_kill_on_drop;
                child.commit_kill_on_drop().map_err(Error::from)
            }
            Err(e) => {
                let behind_front = child.proc.tracked_kind().front().is_some();
                let torn_down = child.tear_down_or_hand_back(Disposition::Leave);
                Err(Error::from(failed_after_teardown(
                    could_not_resume(e),
                    behind_front,
                    Ok(torn_down),
                )))
            }
        }
    }
}

/// The cause of a resume that failed to release the child's initial thread, sync and async alike.
pub(crate) fn could_not_resume(release_error: std::io::Error) -> Error {
    Error::Containment {
        detail: "could not resume the frozen child".into(),
        source: Some(Error::io_cause(release_error)),
    }
}

#[cfg(test)]
#[path = "suspended_tests.rs"]
mod suspended_tests;
