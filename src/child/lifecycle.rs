//! `Child` bounded waits. A submodule of `child` so it can reach `Child`'s private
//! `proc` handle.

use std::io;
use std::ops::ControlFlow;
use std::process::ExitStatus;
use std::time::{Duration, Instant};

use super::owned::teardown::Disposition;
use super::owned::{ChildWaitOutcome, OwnedChild};
use super::spawn::FrontFate;
use super::Child;
use crate::containment::TreeDrain;
use crate::error::{ChildFate, Error};
use crate::identity::ProcessId;
use crate::os_process::child::{ExitRecord, Foreign};
use crate::os_process::PIDLESS_CHILD;
use crate::wait::teardown_warn::{wait_warning, Due};

/// A wait's `outcome` on the child `pid` as the status `Child` answers: `Some` for an exit, `None`
/// for a deadline that passed. A foreign reap is the bare `ECHILD`. That launchd holds the zombie
/// (macOS), which the errno cannot say, is logged at `debug`.
pub(super) fn status_of_outcome(pid: Option<u32>, outcome: ChildWaitOutcome) -> Result<Option<ExitStatus>, Error> {
    match outcome {
        ChildWaitOutcome::Exited(ExitRecord::Status(status)) => Ok(Some(status)),
        ChildWaitOutcome::Exited(ExitRecord::Unreadable { si_code }) => Err(Error::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            unreadable_from_a_wait(si_code),
        ))),
        ChildWaitOutcome::Foreign(foreign) => {
            if foreign == Foreign::Orphaned {
                log::debug!("{}", orphaned_note(pid));
            }
            Err(Error::Io(echild()))
        }
        ChildWaitOutcome::DeadlinePassed => Ok(None),
    }
}

/// What became of a child after a wait, or a look at the present moment, answered `answer`
/// (`killed`: a kill reached the child, delivered by this handle or by a containment kill that
/// reached it). The one classification of that answer, which every teardown and
/// `Unreaped` asks for the fate, the fate of an elevation front, and what to say. Whether the child
/// is left uncollected (still this process's: neither reaped by it nor shown reaped elsewhere, so a
/// caller can hand it back) is the [`Wording`] variant, which is what the clause is built from.
///
/// | answer                       | [`fate`](Self::fate)  | uncollected                        | [`front_fate`](Self::front_fate) | [`wording`](Self::wording)                                  |
/// | ---------------------------- | --------------------- | ---------------------------------- | -------------------------------- | ----------------------------------------------------------- |
/// | `Exited(Status)`             | `Reaped`              | no                                 | `Reaped`                         | debug "reaped it" ("after the kill" only if `killed`)       |
/// | `Foreign(Gone, Other)`       | `f.fate(killed)`      | no                                 | `Unaccounted`                    | debug "reaped by someone else"                              |
/// | `Foreign(Orphaned)`          | `f.fate(killed)`      | no                                 | `Unaccounted`                    | warn "not ours to reap (launchd holds its zombie, ...)"     |
/// | `Err(e)`, `killed`           | `Killed`              | yes                                | `Unaccounted`                    | warn "the wait failed: e", and where the child goes         |
/// | `Err(e)`, not `killed`       | `Unknown`             | yes                                | `Unaccounted`                    | as above                                                    |
/// | `DeadlinePassed`, not killed | `Running { id }`      | yes                                | `LeftUnreaped`                   | warn: the caller's running clause, or "its wait ended with no exit" for a wait with no deadline |
/// | `DeadlinePassed`, `killed`   | none: a kill is followed by a wait with no deadline, and [`new`](Self::new) asserts it | | |                                                  |
///
/// Every row has a clause, and every line leads with the caller's subject, a zombie launchd holds
/// included.
#[derive(Debug)]
pub(crate) struct Settlement {
    answer: Result<ChildWaitOutcome, FailedWait>,
    killed: bool,
}

/// A wait that failed: the failure as the teardown reports it, naming its step, and as the wait's own
/// error said it, for the clause.
#[derive(Debug)]
struct FailedWait {
    failure: std::sync::Arc<Error>,
    said: String,
}

impl Settlement {
    pub(crate) fn new(answer: Result<ChildWaitOutcome, Error>, killed: bool) -> Settlement {
        debug_assert!(
            !(killed && matches!(answer, Ok(ChildWaitOutcome::DeadlinePassed))),
            "a kill is followed by a wait with no deadline"
        );
        Settlement {
            answer: answer.map_err(|e| FailedWait {
                said: crate::error::Report(&e).to_string(),
                failure: std::sync::Arc::new(e.in_step("waiting for the child")),
            }),
            killed,
        }
    }

    /// The failure of the wait, if it failed: the error a failed spawn's teardown reports beside
    /// its cause.
    pub(crate) fn failure(&self) -> Option<std::sync::Arc<Error>> {
        self.answer.as_ref().err().map(|failed| failed.failure.clone())
    }

    /// What became of the child, whose identity the caller read as `id`, if it did.
    pub(crate) fn fate(&self, id: Option<ProcessId>) -> ChildFate {
        match &self.answer {
            Ok(ChildWaitOutcome::Exited(_)) => ChildFate::Reaped,
            Ok(ChildWaitOutcome::Foreign(foreign)) => foreign.fate(self.killed),
            Err(_) if self.killed => ChildFate::Killed,
            Err(_) => ChildFate::Unknown,
            Ok(ChildWaitOutcome::DeadlinePassed) => ChildFate::Running { id },
        }
    }

    /// What became of an elevation front, which is sent nothing.
    #[cfg_attr(windows, allow(dead_code, reason = "no Windows spawn words a front it looked at"))]
    pub(crate) fn front_fate(&self) -> FrontFate {
        match &self.answer {
            Ok(ChildWaitOutcome::Exited(_)) => FrontFate::Reaped,
            Ok(ChildWaitOutcome::Foreign(_)) | Err(_) => FrontFate::Unaccounted,
            Ok(ChildWaitOutcome::DeadlinePassed) => FrontFate::LeftUnreaped,
        }
    }

    /// Whether the wait ended with an answer about the child: everything but a deadline that passed.
    pub(crate) fn ended(&self) -> bool {
        !matches!(self.answer, Ok(ChildWaitOutcome::DeadlinePassed))
    }

    /// The exit status, if the child exited and its record was read.
    pub(crate) fn status(&self) -> Option<ExitStatus> {
        match &self.answer {
            Ok(ChildWaitOutcome::Exited(ExitRecord::Status(status))) => Some(*status),
            _ => None,
        }
    }

    /// What to say of the child, and at what level: a clause for every answer, which the caller logs
    /// at that level or folds into its own warn. `subject` leads it. `running` is the whole line for
    /// a child still running; `None` for a wait with no deadline, which says it ended with no exit.
    /// `disposition` adds where an uncollected child goes; `None` for a caller that says so itself and
    /// returns the text in an error, which holds a failed wait itself ([`failure`](Self::failure)): the
    /// text then says only that it failed.
    pub(crate) fn wording(&self, subject: &str, running: Option<&str>, disposition: Option<Disposition>) -> Wording {
        let after = if self.killed { " after the kill" } else { "" };
        match &self.answer {
            Ok(ChildWaitOutcome::Exited(ExitRecord::Status(_))) => {
                Wording::Collected(log::Level::Debug, format!("{subject}: reaped it{after}"))
            }
            Ok(ChildWaitOutcome::Exited(ExitRecord::Unreadable { si_code })) => Wording::Collected(
                log::Level::Warn,
                format!("{subject}: {}", unreadable_from_a_wait(*si_code)),
            ),
            Ok(ChildWaitOutcome::Foreign(Foreign::Orphaned)) => {
                Wording::Collected(log::Level::Warn, format!("{subject}: {ORPHANED}"))
            }
            Ok(ChildWaitOutcome::Foreign(_)) => {
                Wording::Collected(log::Level::Debug, format!("{subject}: reaped by someone else"))
            }
            Err(failed) => Wording::Uncollected(match disposition {
                Some(disposition) => format!(
                    "{subject}: the wait failed: {}{}",
                    failed.said,
                    disposition.suffix(true)
                ),
                None => format!("{subject}: the wait failed"),
            }),
            Ok(ChildWaitOutcome::DeadlinePassed) => Wording::Uncollected(
                running.map_or_else(|| format!("{subject}: its wait ended with no exit"), str::to_owned),
            ),
        }
    }
}

/// What a [`Settlement`] says of the child: the clause of a child the caller collected, at the level
/// it is said at, or the warn of one it did not. A child still this process's has no level to
/// choose: its clause is a warn, so a clause that is not cannot be built for it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Wording {
    /// Reaped by this process, or shown reaped elsewhere; on Windows also ended by its job's close.
    Collected(log::Level, String),
    /// Still this process's: neither reaped by it nor shown reaped elsewhere; the text is a warn.
    Uncollected(String),
}

impl Wording {
    /// The level the clause is said at.
    pub(crate) fn level(&self) -> log::Level {
        match self {
            Wording::Collected(level, _) => *level,
            Wording::Uncollected(_) => log::Level::Warn,
        }
    }

    /// The clause.
    pub(crate) fn text(&self) -> &str {
        match self {
            Wording::Collected(_, text) | Wording::Uncollected(text) => text,
        }
    }
}

/// Block until `proc` is reaped, and answer how the wait ended, never with a deadline passed.
///
/// With `due`, it first waits as the handle does, bounded by the threshold, and warns once if the
/// wait ends with the deadline passed ([`wait_warning`]). That watch is the handle's own wait, not a
/// look at whether the child exited: a zombie a tracer holds is visible as exited but cannot be
/// reaped, so it is "not ended" until it can be. Any other outcome of the bounded wait (an exit, a
/// foreign reap, a failure) is the result, and nothing waits again. Only after the warn does the
/// unbounded wait run.
pub(super) fn wait_to_exit(proc: &OwnedChild, due: Option<Due>) -> Result<ChildWaitOutcome, Error> {
    let pid = proc.pid();
    wait_to_exit_saying(
        proc,
        due,
        |after| crate::child::spawn::warn_still_waiting(pid, after),
        None,
    )
}

/// [`wait_to_exit`] that says `warn` where it warns, for a wait that is not a teardown's, and that ends by
/// `deadline` (`None`: never): a [`DeadlinePassed`](ChildWaitOutcome::DeadlinePassed) is the answer only for
/// one. A threshold the deadline comes before is no threshold: the wait ends at the deadline, with nothing to
/// warn of.
pub(super) fn wait_to_exit_saying(
    proc: &OwnedChild,
    due: Option<Due>,
    warn: impl FnOnce(Duration),
    deadline: Option<Instant>,
) -> Result<ChildWaitOutcome, Error> {
    let due = due.filter(|due| deadline.is_none_or(|deadline| due.until < deadline));
    // The state carries the bounded wait's answer to `wait` when it is the result.
    let answer = wait_warning(
        (proc, None),
        due,
        |(proc, answer), until| {
            let bounded = proc.wait(Some(until));
            let ended = !matches!(bounded, Ok(ChildWaitOutcome::DeadlinePassed));
            if ended {
                *answer = Some(bounded);
            }
            ended
        },
        warn,
        |(proc, answer)| answer.unwrap_or_else(|| proc.wait(deadline)),
    );
    debug_assert!(
        deadline.is_some() || !matches!(answer, Ok(ChildWaitOutcome::DeadlinePassed)),
        "an unbounded wait ended with no exit"
    );
    answer
}

/// [`wait_to_exit`] with no threshold, as the status an unbounded blocking wait answers.
pub(super) fn wait_for_status(proc: &OwnedChild) -> Result<ExitStatus, Error> {
    unbounded_status(proc.pid(), wait_to_exit(proc, None)?)
}

/// The status an unbounded wait's `outcome` on the child `pid` answers: a deadline that passed is
/// an error, since there was none.
pub(super) fn unbounded_status(pid: Option<u32>, outcome: ChildWaitOutcome) -> Result<ExitStatus, Error> {
    status_of_outcome(pid, outcome)?.ok_or_else(|| Error::Io(io::Error::other("an unbounded wait ended with no exit")))
}

/// What to say of an unreadable exit record that a wait handed back. A wait observes and consumes
/// nothing, and a look yields an exit record only for an exit, so the record a wait hands back is
/// always a status: only the consuming reap at the end of a handle can meet one that is not (see
/// `OwnedChild`'s `Drop`). The contract is asserted in debug, except while unwinding; a release
/// build answers the error rather than panicking in a public call.
fn unreadable_from_a_wait(si_code: i32) -> String {
    debug_assert!(
        std::thread::panicking(),
        "a look at a zombie found si_code {si_code}, which is no exit record"
    );
    format!("the child's exit record was unreadable (si_code {si_code})")
}

/// What to say of a zombie launchd holds, after the child's name.
const ORPHANED: &str = "not ours to reap (launchd holds its zombie, because its tracer died)";

/// What to say of a child whose zombie launchd holds.
pub(super) fn orphaned_note(pid: Option<u32>) -> String {
    format!(
        "{}: {ORPHANED}",
        pid.map_or_else(|| PIDLESS_CHILD.to_owned(), |pid| format!("pid {pid}"))
    )
}

/// The `ECHILD` every wait answers when the child was reaped by someone else.
pub(crate) fn echild() -> io::Error {
    #[cfg(unix)]
    {
        io::Error::from_raw_os_error(libc::ECHILD)
    }
    #[cfg(windows)]
    {
        io::Error::other("the child was already reaped elsewhere")
    }
}

impl Child {
    /// Block up to `timeout` for the root process to exit. `Ok(Some(status))` =
    /// exited; `Ok(None)` = still running at expiry (not an error); `Err` = a wait
    /// failure. `Duration::ZERO` acts like [`try_wait`](Child::try_wait). Event-driven
    /// (no poll loop) and concurrent-safe with `kill` (the handle pins the child: a
    /// pidfd on Linux, the process handle on Windows, an unreaped zombie on macOS). Reaps **only the root**: a contained tree's descendants have
    /// no waitable handle. A `timeout` so large it would overflow `Instant` is treated as
    /// unbounded (blocks until exit) rather than panicking.
    pub fn wait_timeout(&self, timeout: Duration) -> Result<Option<ExitStatus>, Error> {
        // `Instant + Duration` panics on overflow (e.g. Duration::MAX). Convert to a deadline
        // with a saturating checked_add: on overflow the timeout is effectively infinite, so
        // block until exit.
        self.wait_root(crate::wait::now().checked_add(timeout))
    }

    /// Like [`wait_timeout`](Child::wait_timeout) but against an absolute `deadline`
    /// (at or before now behaves like [`try_wait`](Child::try_wait)).
    ///
    /// Never returns `None` before the clock reaches `deadline`: `OwnedChild` decides expiry
    /// from the clock after every wake, never from a primitive's own "timed out".
    pub fn wait_deadline(&self, deadline: Instant) -> Result<Option<ExitStatus>, Error> {
        self.wait_root(Some(deadline))
    }

    /// [`wait`](Child::wait) awaited: the async `Child`'s wait, which registers the root with the
    /// runtime and blocks no thread.
    #[cfg(feature = "tokio")]
    pub(crate) async fn wait_async(&mut self) -> Result<ExitStatus, Error> {
        let outcome = self.reap_outcome_async(None).await?;
        self.status_of_reap(outcome)
    }

    /// [`reap_outcome`](Child::reap_outcome), awaited: the one async reap of the root.
    #[cfg(feature = "tokio")]
    pub(crate) async fn reap_outcome_async(&mut self, deadline: Option<Instant>) -> Result<ChildWaitOutcome, Error> {
        #[cfg(test)]
        if let Some(error) = crate::child::spawn::failure::seams::take_wait_failure() {
            return Err(error);
        }
        self.proc.wait_async(deadline).await
    }

    /// The status [`wait`](Child::wait) answers for the root's `outcome` ([`reap_outcome`](Child::reap_outcome)): a
    /// root reaped elsewhere, or whose zombie launchd holds, is `ECHILD`.
    pub(crate) fn status_of_reap(&self, outcome: ChildWaitOutcome) -> Result<ExitStatus, Error> {
        unbounded_status(self.proc.pid(), outcome)
    }

    /// [`wait`](Child::wait), which calls `warn` once, with the threshold, if the wait is still going
    /// `after` into it, and goes on waiting (no cap unless `deadline`). `Ok(None)` is `deadline` passed with the
    /// child still running (as [`wait_deadline`](Child::wait_deadline)); no warn is made for a deadline that
    /// comes before the threshold.
    #[cfg(windows)]
    pub(crate) fn wait_saying(
        &self,
        after: Duration,
        warn: impl FnOnce(Duration),
        deadline: Option<Instant>,
    ) -> Result<Option<ExitStatus>, Error> {
        let outcome = wait_to_exit_saying(&self.proc, Due::in_(Some(after)), warn, deadline)?;
        status_of_outcome(self.proc.pid(), outcome)
    }

    /// One wait on the root through its handle, until `deadline` (`None`: for ever). `Ok(None)` is
    /// a deadline that passed with the root still running.
    pub(super) fn wait_root(&self, deadline: Option<Instant>) -> Result<Option<ExitStatus>, Error> {
        match deadline {
            Some(deadline) => status_of_outcome(Some(self.pid()), self.proc.wait(Some(deadline))?),
            None => wait_for_status(&self.proc).map(Some),
        }
    }

    /// Block until the contained tree's drain is observed: a cgroup leaf with no process left, a
    /// Windows job with no member left, a macOS marker with no holder left. A status is never
    /// collected by this call, only the root's own `wait`/`wait_timeout` does that. On Windows the
    /// job's list can empty before a member's process object is signalled, so an empty list is not the
    /// drain: the call waits for each job member a system process snapshot still names, within the
    /// limit below. Requires a mechanism with a real kernel drain edge (`Unsupported` otherwise — cgroup v2,
    /// a Windows job object, and the macOS fd marker have one; `ProcessGroup`/`Session`/`TreeWalk` and
    /// an uncontained or nested-`Delegated` child do not).
    ///
    /// On Linux the drain is the leaf's `populated 0`. Once the drain is seen, the call waits for the
    /// root's exit to be reported to this handle, so a [`try_wait`](Child::try_wait) or a drop right
    /// after sees it; a root found outside the tree by the one read the drain makes of its place (moved
    /// out of the leaf, or closed its marker) is not waited for, unless a kill through this handle
    /// reached it. On macOS a root that closed its marker and runs on is answered with
    /// [`TreeDrain::RootUnmarked`], which says nothing about its tree. Only the root's report is waited for
    /// (see [`ProcessId::is_alive`] for a member's). Where the root is (on macOS, whether its exit has
    /// begun) is read only when no kill through this handle reached it.
    ///
    /// # Limit (Linux)
    ///
    /// On a `/proc` mounted with `hidepid`, a root whose pidfd cannot place it (below 6.13, where the
    /// leaf's cgroup id cannot be read, or where a cgroup under the leaf is removed but not yet freed or
    /// cannot be listed) hides when it is non-dumpable, or is an elevated front (another
    /// user's) whatever its dumpability. It is counted inside its leaf: if it has left the leaf, this
    /// call waits until it exits. [`wait_tree_timeout`](Child::wait_tree_timeout) answers
    /// `MembersRemain` at its deadline instead.
    ///
    /// On a cgroup leaf the root's place is read once, when the drain is seen, and a root found in the leaf is recorded
    /// as ended. A root another process moves across the leaf's boundary around that read is a stated limit: one moved
    /// into the leaf before the read is waited for until it exits, though nothing killed it, and so is one
    /// moved out again after the read. The record is kept, so later calls on this handle (this one,
    /// [`kill_tree`](Child::kill_tree), [`graceful_shutdown_tree`](Child::graceful_shutdown_tree)) wait for
    /// that root too. [`kill`](Child::kill) from another thread reaches the root through its pidfd;
    /// [`wait_tree_timeout`](Child::wait_tree_timeout) answers `MembersRemain` at its deadline. A root found outside
    /// the leaf is not recorded: this call does not wait for it, and a later `kill_tree` still answers for one that an
    /// earlier kill could not place.
    ///
    /// # Limit (Windows)
    ///
    /// A Job member that refuses the caller query access is not seen once the Job's list is empty.
    /// One that refuses it (another user's, an elevated one, one whose DACL denies the query), or
    /// whose `IsProcessInJob` fails, cannot be shown to be a member and is skipped. So `wait_tree` after `send_kill_tree` (or after a kill made outside cosca) can answer
    /// while such a member is still finishing its exit: a live member is always in the Job's list, so
    /// this holds only during its exit. A later wait on the same Job whose count of processes ever
    /// (`TotalProcesses`) has not changed since a confirmation answers from that count, so a skipped
    /// member is not looked for again. A [`kill_tree`](Child::kill_tree) names a member that
    /// refused its kill's listing, drained or not, but one that refuses only afterwards only when it does not see the
    /// drain.
    pub fn wait_tree(&self) -> Result<TreeDrain, Error> {
        match self.after_drain(self.tree.wait_drained(None)?)? {
            ControlFlow::Break(answer) => Ok(answer),
            ControlFlow::Continue(drain) => {
                self.proc.exited_by(None)?;
                Ok(drain)
            }
        }
    }

    /// What a wait does once the tree's edge answered `drain`: `Continue`, wait for the root's exit report and
    /// then answer the verdict it holds; `Break`, answer its verdict now. The drain's answer is recorded
    /// ([`record_drain`](Child::record_drain)), and the tree's record then says whether the root ended
    /// ([`Tree::root_ended`](crate::containment::Tree::root_ended)), whose report always follows. A root that did
    /// not is outside what drained ([`TreeDrain::with_root_outside`]). `MembersRemain` records nothing.
    pub(crate) fn after_drain(&self, drain: TreeDrain) -> Result<ControlFlow<TreeDrain, TreeDrain>, Error> {
        if drain == TreeDrain::MembersRemain {
            return Ok(ControlFlow::Break(drain));
        }
        self.record_drain()?;
        Ok(if self.tree.root_ended() {
            ControlFlow::Continue(drain)
        } else {
            ControlFlow::Break(drain.with_root_outside())
        })
    }

    /// Like [`wait_tree`](Child::wait_tree) but bounded by `timeout`. `TreeDrain::MembersRemain`
    /// at expiry is not an error. A `timeout` so large it would overflow `Instant` is treated as
    /// unbounded, matching [`wait_timeout`](Child::wait_timeout). `MembersRemain` means the tree was
    /// not seen drained, or the root's exit not reported, by the deadline; on Windows the wait answers
    /// from the job's list as of its last look, in which a member that has just exited can still
    /// appear. The limits stated at [`wait_tree`](Child::wait_tree) hold.
    pub fn wait_tree_timeout(&self, timeout: Duration) -> Result<TreeDrain, Error> {
        let deadline = crate::wait::deadline_from(timeout);
        match self.after_drain(self.tree.wait_drained(deadline)?)? {
            ControlFlow::Break(answer) => Ok(answer),
            ControlFlow::Continue(drain) if self.proc.exited_by(deadline)? => Ok(drain),
            ControlFlow::Continue(_) => Ok(TreeDrain::MembersRemain),
        }
    }
}

#[cfg(test)]
#[path = "lifecycle_tests.rs"]
mod lifecycle_tests;
