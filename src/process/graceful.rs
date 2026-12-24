//! Foreign `Process` graceful shutdown — the soft-then-hard escalation trio over a process
//! the crate does not own (no stdio, no reap). Lone ops are identity-bound and surface real
//! failures; tree ops are best-effort identity-walk sweeps (the `TreeWalk` contract). A tree op
//! sends the root its signal through the held handle, with no second open of it.

use std::sync::Arc;
use std::time::Duration;

use super::Process;
use crate::child::graceful::shutdown::run_ready;
use crate::containment::dispatch::Keeping;
use crate::containment::mechanism::Mechanism;
use crate::containment::tree_kill::wait_for_member;
use crate::containment::treewalk::{Sighting, WalkToken, Walker};
use crate::containment::{SendAnswer, Tree};
use crate::error::Error;
use crate::identity::{spawn_kernel, HostKernel, ProcessId, SpawnKernel};
use crate::stop::{ClockKind, Deadline};

impl Process {
    /// Send `SIGTERM` to the process — a cooperative request to exit. Signal-only. Bound to the
    /// process this handle opened, as for [`kill`](Process::kill). Already-dead ⇒ `Ok`; a real
    /// failure (`EPERM`) ⇒ `Err`.
    ///
    /// **Windows: `Unsupported`.** `GenerateConsoleCtrlEvent` takes a raw pid, and Win32 exposes
    /// no way to learn whether a foreign pid leads a console process group, so a non-leader would
    /// silently signal *its* leader's whole group instead. An owned [`Child`](crate::Child) has
    /// no such problem: it created its group, so the pid can only ever name that child's own
    /// group.
    pub fn terminate(&self) -> Result<(), Error> {
        crate::os_process::terminate(&*self.os)
    }

    /// Cooperative-then-forced lone shutdown of the process: `SIGTERM`, wait up to
    /// `grace` for it to exit, then `SIGKILL` if it has not. No `ExitStatus` — the kernel hands
    /// exit status only to the real parent. Escalation proceeds even if `SIGTERM` is ignored.
    /// Unix only; Windows returns `Unsupported`. `grace` is relative; `ZERO` signals, polls
    /// once, then escalates.
    ///
    /// A watch failure surfaces only after the kill runs. A kill error is the call's error, and the
    /// watch failure joins it as a peer (`Error::with_peers_or_warn`).
    pub fn graceful_shutdown(&self, grace: Duration) -> Result<(), Error> {
        self.terminate()?;
        #[cfg(test)]
        crate::graceful_hooks::run_hook(crate::graceful_hooks::HookPoint::AfterTerminate);
        let call = || format!("graceful_shutdown({})", self.id.pid());
        crate::graceful::after_grace(call, self.wait_timeout(grace), || self.kill())?.map_or(Ok(()), Err)
    }

    /// Best-effort hard sweep of the foreign process's tree: an identity-walk that re-verifies
    /// each `(pid, ppid)` before `SIGKILL`/`TerminateProcess`, root then descendants. The root is
    /// killed through this handle, each descendant through a handle opened by its identity. Cannot be
    /// atomic against a forking tree — the `TreeWalk` contract. All platforms. A member it
    /// leaves running is an error. For a single-process kill that surfaces a failure use
    /// [`kill`](Process::kill).
    ///
    /// # Errors
    ///
    /// [`Error::Unassessable`] when the process table cannot be read, or the root exists but cannot
    /// be queried: nothing is killed, the root included. Also when the root's exit has begun (a zombie,
    /// a root reaped or no longer holding its pid, or one still exiting), or whether it has cannot be
    /// read: its children are reparented at its exit, so a walk from its pid says nothing of the tree.
    /// Members found are killed all the same, and nothing is vouched for; with none found, nothing was
    /// killed, and a retry can read an unreadable flag.
    ///
    /// [`Error::MembersLeft`] when the walk killed what it could and left members running, each a
    /// [`Error::MemberNotKilled`] naming it and why: its identity could not be read, or its kill was
    /// refused.
    ///
    /// **`Ok` means every member the walk killed has exited**, and so has the root: the call waits
    /// for each, with no deadline. `Ok` says nothing of a process the walk does not reach
    /// ([`Containment::TreeWalk`](crate::Containment::TreeWalk) lists them). On macOS a member whose
    /// own exit had begun before the walk's read may not be seen either: it needs no kill.
    /// On Linux below 6.9 a member that was killed and reaped, and whose pid was taken again within
    /// its own start tick, is waited for in its successor's place. A member whose exit cannot be observed is
    /// an [`Error::Unassessable`] naming it, returned once the others have been waited for. [`send_kill_tree`](Process::send_kill_tree) only sends.
    /// A caller that cannot wait without a bound uses [`kill_tree_timeout`](Process::kill_tree_timeout).
    pub fn kill_tree(&self) -> Result<(), Error> {
        self.kill_tree_with("kill_tree", &crate::identity::HostKernel, None)
    }

    /// [`kill_tree`](Process::kill_tree) in which the wait for what the kill reached (each member, and the
    /// root) ends by `timeout` from the call's start. A timeout too large for the clock is no bound, as for
    /// [`wait_timeout`](Process::wait_timeout).
    ///
    /// **The kill is always sent.** `Duration::ZERO` sends it and looks once.
    ///
    /// **`Ok` promises what `kill_tree`'s `Ok` does.**
    ///
    /// **When the timeout runs out the answer is [`Error::TimedOut`]**: `members` are the members and the root
    /// that were running at their final look, and the walk's other failures are below it. This handle keeps
    /// nothing of them: they were sent the kill.
    pub fn kill_tree_timeout(&self, timeout: Duration) -> Result<(), Error> {
        let deadline = Deadline::real(timeout);
        self.kill_tree_with("kill_tree_timeout", &crate::identity::HostKernel, deadline)
    }

    /// [`kill_tree`](Self::kill_tree) that sends and does not wait: `Ok` says every member the walk
    /// found was sent its kill, not that any has exited.
    pub fn send_kill_tree(&self) -> Result<(), Error> {
        self.send_kill_tree_with(&crate::identity::HostKernel)
    }

    /// [`kill_tree`](Self::kill_tree) for the call `op`, which a warn about its failed wait names,
    /// reading through `kernel`. Its wait ends by `deadline` (`None`: no bound).
    pub(crate) fn kill_tree_with(
        &self,
        op: &str,
        kernel: &dyn crate::identity::Kernel,
        deadline: Option<Deadline>,
    ) -> Result<(), Error> {
        self.kill_tree_swept(op, kernel, None, deadline)
    }

    /// [`kill_tree_with`](Self::kill_tree_with) for a graceful call, which keeps the members its
    /// `SIGTERM` walk reached in a settlement of its own (see [`sweep`](Self::sweep)).
    pub(crate) fn kill_tree_settling(
        &self,
        op: &str,
        settling: &Settling,
        deadline: Option<Deadline>,
    ) -> Result<(), Error> {
        self.kill_tree_swept(op, settling.kernel(), Some(settling), deadline)
    }

    fn kill_tree_swept(
        &self,
        op: &str,
        kernel: &dyn crate::identity::Kernel,
        call: Option<&Settling>,
        deadline: Option<Deadline>,
    ) -> Result<(), Error> {
        let (answer, wait) = self.sweep(kernel, call);
        let waited = wait.wait(deadline);
        crate::containment::tree_kill::answer_after_wait(op, answer, waited)
    }

    /// [`kill_tree_with`](Self::kill_tree_with), awaited, with no runtime thread blocked.
    #[cfg(feature = "tokio")]
    pub(crate) async fn kill_tree_with_async(
        &self,
        op: &str,
        kernel: &dyn crate::identity::Kernel,
        deadline: Option<Deadline>,
    ) -> Result<(), Error> {
        self.kill_tree_swept_async(op, kernel, None, deadline).await
    }

    /// [`kill_tree_settling`](Self::kill_tree_settling), awaited, with no runtime thread blocked.
    #[cfg(feature = "tokio")]
    pub(crate) async fn kill_tree_settling_async(
        &self,
        op: &str,
        settling: &Settling,
        deadline: Option<Deadline>,
    ) -> Result<(), Error> {
        self.kill_tree_swept_async(op, settling.kernel(), Some(settling), deadline)
            .await
    }

    #[cfg(feature = "tokio")]
    async fn kill_tree_swept_async(
        &self,
        op: &str,
        kernel: &dyn crate::identity::Kernel,
        call: Option<&Settling>,
        deadline: Option<Deadline>,
    ) -> Result<(), Error> {
        let (answer, wait) = self.sweep(kernel, call);
        let waited = wait.wait_async(deadline).await;
        crate::containment::tree_kill::answer_after_wait(op, answer, waited)
    }

    /// [`send_kill_tree`](Self::send_kill_tree), reading through `kernel`.
    pub(crate) fn send_kill_tree_with(&self, kernel: &dyn crate::identity::Kernel) -> Result<(), Error> {
        self.sweep(kernel, None).0
    }

    /// The walk's kills, the answer they come to, and the wait for what they reached: the members, and
    /// the root through this handle once its kill landed.
    ///
    /// A root whose exit has begun, reaped or not, answers [`Error::Unassessable`] whether or not its
    /// walk finds members (which are killed). `call`: a graceful call's settlement, which
    /// settles the walk as a `Child`'s tree does ([`TreeKilled::settle`](crate::containment::dispatch::TreeKilled::settle)).
    fn sweep<'a>(
        &'a self,
        kernel: &'a dyn crate::identity::Kernel,
        call: Option<&Settling>,
    ) -> (Result<(), Error>, crate::containment::KillWait<'a>) {
        let (report, mut wait) = crate::containment::treewalk::hard_kill(kernel, self.id, self).split();
        let landed = wait.root_reach() == crate::containment::RootReach::Reached;
        // The root is left as any member is, and the error holds every member.
        let answer = match call {
            Some(Settling { tree, walks, .. }) => {
                // A foreign handle has no retry of its own to keep anything for.
                let report = report.in_call(Some(walks)).root_ended(landed);
                let settled = tree.settle_for_kill_tree(report, Keeping::Nothing);
                wait.reaching(settled.killed_again);
                settled.answer
            }
            None => report.outcome.into_result().or_else(|left| left.unsettled(false)),
        };
        (answer, wait.with_root(&*self.os, self.id.pid(), Some(self.id), landed))
    }

    /// Best-effort graceful (`SIGTERM`) sweep of the foreign process's tree (identity-walk, root
    /// then descendants; the root through this handle). Signal-only. Unix only: on Windows this rests on
    /// [`terminate`](Process::terminate), whose absence — no way to learn whether a foreign
    /// pid leads a group — applies here too, so it returns `Unsupported`
    /// (use [`kill_tree`](Process::kill_tree) for a hard sweep).
    ///
    /// # Errors
    ///
    /// [`Error::Unassessable`] when the process table cannot be read, or the root exists but cannot
    /// be queried: nothing is signalled. Also when the root's exit has begun (a zombie, a root reaped,
    /// or one still exiting), or whether it has cannot be read, and its walk finds no member: its
    /// children were reparented at its exit, so a walk from its pid says nothing of the tree. Nothing is
    /// signalled, and each process the walk could not read is named below the error.
    ///
    /// [`Error::Unsupported`] on Linux when the kernel refuses `openat2`, which the walk needs: nothing is
    /// signalled.
    ///
    /// [`Error::Containment`] when a process of the tree refused the signal (one that runs as another user is
    /// the ordinary cause), and [`Error::Unassessable`] when none refused but one could not be read. Every
    /// other process is signalled all the same, and each that was not is named below the error, the
    /// refusals first.
    ///
    /// The outcome of the [`StopError`](crate::stop::StopError) is [`Sent`](crate::stop::SendOutcome::Sent)
    /// when the signal reached a process, and [`NotSent`](crate::stop::SendOutcome::NotSent) when it reached
    /// none.
    ///
    /// A walk that finds members signals them whether or not the root's exit has begun, and that alone is no
    /// error, but the members it found are not taken for the whole tree, and a graceful shutdown's sweep does
    /// not stand on them.
    ///
    /// **What `Ok` says.** Every process the walk found was signalled or is gone, so `Ok` does not say any
    /// signal reached a process: every one may have been gone. Nor does `Ok` say anything of a
    /// process the walk does not reach: [`Containment::TreeWalk`](crate::Containment::TreeWalk) lists
    /// them, and says what the call answers for one it cannot read.
    pub fn terminate_tree(&self) -> Result<(), crate::stop::StopError> {
        self.terminate_tree_with(&crate::identity::HostKernel)
    }

    /// [`terminate_tree`](Self::terminate_tree), reading through `kernel`.
    pub(crate) fn terminate_tree_with(
        &self,
        kernel: &dyn crate::identity::Kernel,
    ) -> Result<(), crate::stop::StopError> {
        let (answer, _) = self.terminate_walk(kernel);
        let outcome = answer.outcome();
        answer
            .into_tree_result()
            .map_err(|error| crate::stop::StopError::new(error, outcome))
    }

    /// The `SIGTERM` walk of [`terminate_tree`](Self::terminate_tree), with what it found: the members it
    /// listed, which a graceful shutdown stands on ([`sweep`](Self::sweep)).
    pub(crate) fn terminate_walk(&self, kernel: &dyn crate::identity::Kernel) -> (SendAnswer, Sighting) {
        #[cfg(unix)]
        {
            crate::containment::treewalk::terminate(kernel, self.id, self, crate::containment::TreeStop::default())
        }
        #[cfg(windows)]
        {
            let _ = (kernel, self.id);
            (
                SendAnswer::NotSent(
                    Error::Unsupported {
                        op: "foreign tree graceful terminate".into(),
                        platform: "windows",
                        detail: "Windows has no per-process graceful signal, and a foreign process \
                             shares no addressable process group with us; use kill_tree for a hard \
                             identity-walk sweep"
                            .into(),
                        source: None,
                    },
                    crate::containment::UnsentKind::NotSent,
                ),
                Sighting::Nothing,
            )
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (kernel, self.id);
            (
                SendAnswer::Sent(Ok(())),
                Sighting::Listing(crate::containment::treewalk::Listing {
                    members: Vec::new(),
                    unread: false,
                    root_ran: true,
                }),
            )
        }
    }

    /// The `SIGTERM` walk of a graceful shutdown through `kernel`, and the call-local settlement
    /// ([`Settling`]) its sweep answers to. A walk that was made and whose signal a process refused, or
    /// that could not read one, is no error here: the call goes on, and the settlement holds the refusal.
    ///
    /// # Errors
    ///
    /// As [`terminate_tree`](Process::terminate_tree) for a walk that could not be made: nothing is
    /// signalled. Windows: `Unsupported`.
    pub(crate) fn begin_graceful(&self, kernel: &crate::identity::SpawnKernel) -> Result<Settling, Error> {
        let (sent, sighting) = self.terminate_walk(&**kernel);
        let refusal = match sent {
            SendAnswer::NotSent(not_sent, _) => return Err(not_sent),
            SendAnswer::Unknown(failed) => {
                debug_assert!(false, "a walk's send is never unknown: {failed}");
                return Err(failed);
            }
            SendAnswer::Sent(checked) | SendAnswer::NoneReached(checked) => checked.err(),
            SendAnswer::RootExited(exited) => {
                log::debug!(
                    "graceful_shutdown_tree({}): sent no SIGTERM: {report}",
                    self.id.pid(),
                    report = crate::error::Report(&exited)
                );
                None
            }
        };
        let tree = Tree::contained(Mechanism::Walk(Walker::new(self.id, Arc::clone(kernel))));
        let walks = WalkToken::new();
        // Held with no claim: the tree is made after its walk, and no other thread has it.
        tree.hold_walked(sighting, Some(&walks));
        Ok(Settling {
            tree,
            walks,
            refusal,
            kernel: Arc::clone(kernel),
        })
    }

    /// Cooperative-then-forced shutdown of the foreign process's tree: `SIGTERM`-walk, wait up
    /// to `grace` for the root and then each member that walk listed to exit, then a hard identity-walk
    /// sweep. Best-effort (the `TreeWalk` contract); no `ExitStatus`. Unix only (Windows `terminate_tree` is
    /// `Unsupported`). [`Child::graceful_shutdown_tree`](crate::Child::graceful_shutdown_tree) says how the
    /// members are waited for.
    ///
    /// A grace-watch failure does not strand the tree between the soft signal and the sweep:
    /// the wait goes on for every other process it can watch, the hard sweep still runs, and the watch
    /// error is surfaced afterward. A sweep failure is the call's error, and the watch failure joins
    /// it as a peer, as for [`graceful_shutdown`](Process::graceful_shutdown). The sweep's errors
    /// are those of [`kill_tree`](Process::kill_tree); one that left members running carries the watch
    /// failure in its `others`.
    ///
    /// A process that refused the `SIGTERM`, or could not be read for it, does not end the call: the grace
    /// and the sweep follow. A sweep that cleared the tree supersedes a refusal (logged at debug), and to one
    /// that failed the error [`terminate_tree`](Process::terminate_tree) gives for it is a peer, before the
    /// watch failure. After a `SIGTERM` walk that met a process it could not read the call is never `Ok`, for
    /// what the process started may still run: it is the sweep's own error, or [`Error::Unassessable`] when
    /// the sweep left nothing else, with that error below it. The sweep kills what it finds all the same.
    ///
    /// As for a `Child` on a `TreeWalk` tree ([`Child::graceful_shutdown_tree`](crate::Child::graceful_shutdown_tree)): the members the call's
    /// own `SIGTERM` walk found are killed by identity if the root exits within the grace, and the call
    /// is `Ok` when that walk read every process it met and every one is gone. A process forked after that
    /// walk is not seen, and may still run after an `Ok`. Where the call's own sweep does meet one under a root
    /// whose exit has begun, it kills it and the call is [`Error::Unassessable`]: what else was forked since may
    /// still run. A root that had exited before the call is
    /// [`Error::Unassessable`]. A foreign handle keeps nothing for a retry: the members the call's own
    /// `SIGTERM` walk found are killed by identity on every sweep, walked or not. When the sweep's walk
    /// cannot be made (the process table cannot be read), they are killed and waited for, the root's
    /// reparented ones included, and the call is the walk's error. Children one of them forked after
    /// that walk are not seen (the limit of [`kill_tree`](Process::kill_tree)), nor does a retry find them:
    /// their parent's death took them out of the root's tree. The root is not killed, and a retry walks from
    /// it.
    ///
    /// A caller that cannot wait without a bound uses
    /// [`graceful_shutdown_tree_timeout`](Process::graceful_shutdown_tree_timeout).
    pub fn graceful_shutdown_tree(&self, grace: Duration) -> Result<(), Error> {
        self.shutdown_tree(&spawn_kernel(HostKernel), grace, None)
    }

    /// [`graceful_shutdown_tree`](Process::graceful_shutdown_tree) in which every wait the call makes ends by
    /// `timeout` from the call's start: the grace, and the wait for what the sweep killed.
    ///
    /// **The kill is always sent:** a timeout that runs out during the grace cuts it short, to nothing if it
    /// has passed, and the sweep is sent.
    ///
    /// `Ok` and the expiry answer are those of [`kill_tree_timeout`](Process::kill_tree_timeout). Windows:
    /// `Unsupported`, as for `graceful_shutdown_tree`.
    pub fn graceful_shutdown_tree_timeout(&self, grace: Duration, timeout: Duration) -> Result<(), Error> {
        self.shutdown_tree(&spawn_kernel(HostKernel), grace, Deadline::real(timeout))
    }

    /// Both graceful tree shutdowns, reading through `kernel`: every wait ends by `deadline` (`None`: no
    /// bound).
    fn shutdown_tree(&self, kernel: &SpawnKernel, grace: Duration, deadline: Option<Deadline>) -> Result<(), Error> {
        let mut settling = self.begin_graceful(kernel)?;
        let refusal = settling.refusal.take();
        #[cfg(test)]
        crate::graceful_hooks::run_hook(crate::graceful_hooks::HookPoint::AfterTerminate);

        let call = format!("graceful_shutdown_tree({})", self.id.pid());
        let by = Deadline::grace_by(deadline, grace, ClockKind::Real);
        let grace_end = by.and_then(|by| by.at_on(ClockKind::Real));
        let root = crate::os_process::drive::exited_until(&*self.os, grace_end);
        let watch = run_ready(crate::graceful::watch_tree(
            root,
            settling.held_members(),
            || by.is_some_and(|by| by.passed()),
            |id| std::future::ready(wait_for_member(settling.kernel(), id, grace_end)),
        ));
        crate::graceful::after_tree_grace(&call, refusal, watch.into_failure(), || {
            self.kill_tree_settling("graceful_shutdown_tree", &settling, deadline)
        })
    }
}

/// A graceful shutdown's settlement ([`Process::begin_graceful`]): the tree its `SIGTERM` walk held its
/// members in, and the token of the call, which that tree knows its walk by. It holds the walk's kernel for the
/// sweep, and the walk's `refusal`: the error of a process that refused the `SIGTERM` or could not be read,
/// which the call takes out for its answer.
pub(crate) struct Settling {
    tree: Tree,
    walks: WalkToken,
    pub(crate) refusal: Option<Error>,
    kernel: SpawnKernel,
}

impl Settling {
    /// The members the call's grace waits for after the root ([`Tree::held_members`]).
    pub(crate) fn held_members(&self) -> Vec<ProcessId> {
        self.tree.held_members()
    }

    pub(crate) fn kernel(&self) -> &dyn crate::identity::Kernel {
        &*self.kernel
    }
}

#[cfg(test)]
#[path = "graceful_tests.rs"]
mod graceful_tests;
