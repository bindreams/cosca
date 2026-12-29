//! The public Job Object primitive, for a caller that must construct the child process itself
//! and cannot go through [`crate::Command`] — e.g. one that needs a process attribute `Command` does
//! not set, on its own `CreateProcessW` call. (A child on a pseudoconsole needs no such call:
//! [`Command::pseudoconsole`](crate::Command::pseudoconsole) with `contain()`.) See
//! [cosca#131](https://github.com/bindreams/cosca/issues/131). It also takes a child cosca spawned
//! as a [`SuspendedChild`](crate::SuspendedChild), for a caller that wants a job of its own around
//! it: assign its [`as_handle`](std::os::windows::io::AsHandle::as_handle), then
//! [`resume`](crate::SuspendedChild::resume) it.
//!
//! [`Job`] is a thin wrapper over a [`crate::containment::Tree`] of the exact same
//! [`crate::containment::windows::JobHandle`] that backs [`Command::contain()`](crate::Command::contain):
//! there is exactly one Job Object implementation in this crate, and one record of what a tree's kills left,
//! reused by both paths. It exposes only what teardown needs:
//! [`kill_tree`](Job::kill_tree), [`disarm`](Job::disarm), and the drain
//! ([`wait_tree`](Job::wait_tree) / [`wait_tree_timeout`](Job::wait_tree_timeout)).

use std::os::windows::io::{AsRawHandle, BorrowedHandle};
use std::time::{Duration, Instant};

use crate::containment::windows::assign_to_kill_on_close_job;
use crate::containment::{Call, KillTree, Mechanism, Tree, TreeDrain, TreeKilledNow};
use crate::error::Error;

/// An owned Windows Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` set, holding exactly
/// one assigned process tree.
///
/// # The mandatory sequence
///
/// A member must be inside the job before it executes any instruction of its own, or a
/// fast-forking grandchild can spawn and escape before assignment completes. There is exactly
/// one way to close that race, and it is on the caller:
///
/// 1. Create the process **suspended** (`CREATE_SUSPENDED` on `CreateProcessW`), or spawn it through
///    cosca as a [`SuspendedChild`](crate::SuspendedChild).
/// 2. Call [`Job::assign`] with its process handle (a `SuspendedChild`'s
///    [`as_handle`](std::os::windows::io::AsHandle::as_handle)).
/// 3. Only now resume the process's main thread (e.g. `ResumeThread`, or
///    [`SuspendedChild::resume`](crate::SuspendedChild::resume)).
///
/// Resuming before step 2 completes is a race: any instruction the process executes before it
/// is a job member — including forking a child of its own — can escape containment permanently.
/// This crate cannot enforce the ordering across an FFI boundary it does not own; get it right by
/// literally not calling anything that could resume the thread until [`Job::assign`] has
/// returned `Ok`.
///
/// # Dropping a `Job`
///
/// Dropping a `Job` closes the underlying job handle, which — because
/// `KILL_ON_JOB_CLOSE` is set — **terminates every process still in it**, exactly like
/// [`kill_tree`](Job::kill_tree). Call [`disarm`](Job::disarm) first to opt out.
#[derive(Debug)]
pub struct Job(Tree);

impl Job {
    /// Assign `process` to a freshly created `KILL_ON_JOB_CLOSE` job.
    ///
    /// `process` is **borrowed**, not owned: `Job` does not close it, wait on it, or resume it.
    /// It must have been created suspended and must not yet have been resumed — see the
    /// [type-level sequence](Job#the-mandatory-sequence). The handle must carry the
    /// `PROCESS_SET_QUOTA` and `PROCESS_TERMINATE` access rights (a handle fresh out of
    /// `CreateProcessW` always does).
    ///
    /// # On error
    ///
    /// If this returns `Err`, `process` was never assigned to any job. It is still suspended:
    /// **do not resume it** — an uncontained resume defeats the reason this call exists. Tear it
    /// down instead (e.g. `TerminateProcess`) and propagate the error.
    #[must_use = "dropping the returned `Job` immediately kills the whole tree just assigned to \
                  it, unless `disarm()` is called first"]
    pub fn assign(process: BorrowedHandle<'_>) -> Result<Job, Error> {
        // A `Job` has no spawn to take a kernel from.
        let kernel = crate::identity::spawn_kernel(crate::identity::HostKernel);
        let job = assign_to_kill_on_close_job(process.as_raw_handle(), kernel)?;
        Ok(Job(Tree::contained(Mechanism::Job(job))))
    }

    /// Terminate every process still in the job, and wait for them to exit.
    ///
    /// **`Ok` means every member the kill reached has exited**: the members the job listed before
    /// the kill are waited for one at a time through a handle opened by their identity, and then the
    /// job's own edge, with no deadline. A child created while the kill ran was not listed: it is
    /// terminated too, and the call waits for it only until it leaves the job's list. A member whose
    /// exit cannot be observed is an [`Error::Unassessable`] naming it, returned once the others have
    /// been waited for. One that the job's listing identified, and whose pid's holder then refuses every open, even for a
    /// query, is an error only when the job is not seen to drain. If it drains, `Ok` can come before that member's exit
    /// is over. [`send_kill_tree`](Job::send_kill_tree) only sends.
    ///
    /// **A job is killed once.** After a kill that landed, by this call or by
    /// [`send_kill_tree`](Job::send_kill_tree), a later one sends nothing. It waits as that kill's own wait would have,
    /// for each member the kill reached that no wait has seen exit, and for the job to drain. What the kill could not
    /// observe (a member that hid from its listing on, or a listing that failed) is the same error in every later call,
    /// though the job drains: nothing is left to look for it by. A kill that failed is sent again.
    ///
    /// After [`send_kill_tree`](Job::send_kill_tree), which lists no member, `Ok` is the job's drain alone.
    ///
    /// Whether a killed job accepts an explicit `AssignProcessToJobObject` varies by Windows build
    /// (accepted on 10.0.26100, refused with `ACCESS_DENIED` on the CI's Windows arm64 runner);
    /// cosca never makes one.
    pub fn kill_tree(&self) -> Result<(), Error> {
        let killed = self.kill(KillTree::Waiting);
        killed.answer?;
        killed.wait.without_root().wait(None)
    }

    /// [`kill_tree`](Job::kill_tree) that sends and does not wait.
    ///
    /// The kernel documents that termination of every member is initiated before
    /// `TerminateJobObject` returns, not that their teardown has finished: this does not wait.
    /// The job handle stays open, so [`wait_tree`](Job::wait_tree) after it waits until the job's list
    /// is empty, which does not promise the members are gone (see there): a caller that needs that
    /// uses [`kill_tree`](Job::kill_tree). The kill terminates every member, including a child created
    /// while it runs. A job already killed is sent nothing ([`kill_tree`](Job::kill_tree)).
    pub fn send_kill_tree(&self) -> Result<(), Error> {
        self.kill(KillTree::SendOnly).answer
    }

    /// The tree's one kill. A `Job` knows no root: it kills and waits for the members alone.
    fn kill(&self, wait: KillTree) -> TreeKilledNow<'_> {
        let call = Call {
            walk: None,
            walk_follows: &|| false,
        };
        self.0.kill(None, call, wait)
    }

    /// Clear `KILL_ON_JOB_CLOSE`, so that dropping (or having already dropped) this `Job` leaves
    /// its tree running.
    ///
    /// This is the "session ended normally, leave background processes alone" teardown path —
    /// the opposite of [`kill_tree`](Job::kill_tree)'s "peer disconnected, reap everything". It
    /// also clears the flag after [`kill_tree`](Job::kill_tree).
    ///
    /// # Errors
    ///
    /// [`Error::Io`] with the Win32 code when the OS refuses to clear the flag. The job is then
    /// still armed: dropping this `Job` kills the tree, as it did before the call.
    pub fn disarm(&self) -> Result<(), Error> {
        self.0.disarm().map_err(Error::Io)
    }

    /// Block until the job has no member left, or forever if it never does. An empty process list
    /// is not the drain, and the limit stated at [`Child::wait_tree`](crate::Child::wait_tree) holds; a
    /// caller that needs a member it hides named uses [`kill_tree`](Job::kill_tree).
    pub fn wait_tree(&self) -> Result<TreeDrain, Error> {
        self.wait_tree_deadline(None)
    }

    /// Like [`wait_tree`](Job::wait_tree), but give up and report
    /// [`TreeDrain::MembersRemain`] once `timeout`
    /// elapses, the tree not having been seen drained. The answer is the job's process list as of
    /// its last look, in which a member that has just exited can still appear. The limit stated at
    /// [`Child::wait_tree`](crate::Child::wait_tree) holds.
    pub fn wait_tree_timeout(&self, timeout: Duration) -> Result<TreeDrain, Error> {
        self.wait_tree_deadline(crate::wait::deadline_from(timeout))
    }

    /// Shared body of `wait_tree`/`wait_tree_timeout`.
    fn wait_tree_deadline(&self, deadline: Option<Instant>) -> Result<TreeDrain, Error> {
        // No process leaves a Job, its root included.
        Ok(self.0.wait_drained(deadline)?.tree_drain(true))
    }
}

#[cfg(test)]
#[path = "job_tests.rs"]
mod job_tests;
