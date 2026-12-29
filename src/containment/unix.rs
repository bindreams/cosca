//! Unix process-group and session containment.
//!
//! Two mechanisms are available:
//! - **ProcessGroup** (`process_group(0)` / `setpgid`): the child becomes a
//!   process-group leader (pgid == pid). Teardown sends `killpg`. cgroup v2
//!   preempts this on Linux when the host offers it: `ContainMode::Strongest` has a process
//!   group only where none is offered, and `ContainMode::BestEffort` also where the leaf cannot
//!   be set up. On macOS the fd marker preempts it, and `ContainMode::BestEffort` has it where the
//!   marker cannot be installed.
//! - **Session** (`setsid`): the child becomes a session leader *and*
//!   process-group leader in a new session, detached from any controlling
//!   terminal. Teardown is identical (`killpg` on the session's initial pgroup,
//!   which equals the leader's pid). Useful for daemon-like children.
//!
//! **Mutual exclusivity:** `setsid` makes the child a session *and*
//! process-group leader simultaneously. Calling `setpgid`/`process_group(0)`
//! on a session leader fails with `EPERM`. Therefore Session mode applies
//! `setsid` *instead of* `process_group(0)` — never both.
//!
//! **The tree is the group.** A process that moves itself to another group or
//! session (`setpgid`, `setsid`) is outside it, a `ProcessGroup` root
//! included: the kill does not reach it and does not wait for it. After the
//! send, the kill reads the root's group by the root's own handle: a root in the
//! group gets the resend every member gets, and that send's answer says whether
//! the kill reached it ([`KillReach`]). The group's listing decides nothing about
//! the root. Not a sandbox.
//!
//! Parent-side signals use `nix` (not hand-rolled `libc`).
//!
//! # What `killpg` does and does not report
//! Its return value says only whether *at least one* member took the signal. A
//! group holding both a member we may signal and one we may not reports plain
//! success while the second keeps running, on both Unixes. macOS additionally
//! reports `EPERM` for a group whose survivors are all zombies, because xnu
//! excludes zombies from the pgrp iteration before counting. And on Linux even
//! `ESRCH` is not trustworthy as "definitely empty": `__kill_pgrp_info` keeps
//! overwriting its return value with each member's error until one succeeds, so
//! a departed member processed after a live refuser can leave the group's
//! overall `ESRCH` hiding that refuser. None of `killpg`'s three outcomes can be
//! trusted alone on either platform, so teardown always confirms itself against
//! the group's actual membership — see the `group` submodule.
//!
//! # PGID-reuse caveat
//! Once the leader is reaped its PID/PGID may be reissued, and `killpg` would then signal that
//! process's group. Where the kernel takes `PIDFD_SIGNAL_PROCESS_GROUP` (Linux 6.9+) the group's
//! signal goes through the root's pidfd, which names the group exactly. Every send by number runs
//! right after its own check of the root ([`check_number`]); a member's resend or probe checks the
//! root, then the member's identity. Nothing is sent once a check fails; the residual window is
//! documented on `Child::kill_tree`.

use std::io;

use nix::sys::signal::Signal;

use crate::containment::dispatch::{MemberLeft, TreeKillOutcome, Unkilled};
use crate::containment::drain_edge::DrainEdge;
use crate::containment::mechanism::{Contains, Release};
use crate::containment::root::{NotItsGroup, NumberLook, Refusal};
use crate::containment::treewalk::Sighting;
use crate::containment::{
    check_number, Containment, MemberName, Root, RootReach, SendAnswer, Skip, TerminateOutcome, TreeKill, TreeStop,
    UnsentKind, Why,
};
use crate::error::{Error, Failures};
use crate::identity::{Kernel, RawPid, SpawnKernel};
use std::sync::Arc;

/// A process group or a session, named by the root's pid (`pgid == sid == pid` for a session's
/// leader): its kill and its terminate send by that number, as the root's own state allows
/// ([`kill_group_tree`], [`term_group_tree`]).
pub(crate) struct Group {
    pgid: i32,
    session: bool,
    /// The kernel of the spawn that made the group: its kill's wait re-opens the members through it.
    kernel: SpawnKernel,
}

impl std::fmt::Debug for Group {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Group")
            .field("pgid", &self.pgid)
            .field("session", &self.session)
            .finish_non_exhaustive()
    }
}

impl Group {
    /// The process group `pgid`, led by the root.
    pub(crate) fn process_group(pgid: i32, kernel: SpawnKernel) -> Group {
        Group {
            pgid,
            session: false,
            kernel,
        }
    }

    /// The session whose initial process group is `pgid`, led by the root.
    pub(crate) fn session(pgid: i32, kernel: SpawnKernel) -> Group {
        Group {
            pgid,
            session: true,
            kernel,
        }
    }
}

impl Contains for Group {
    fn kill(&self, root: Option<&dyn Root>) -> TreeKill<'_> {
        kill_group_tree(&*self.kernel, self.pgid, root)
    }

    fn send_terminate(&self, _pid: u32, root: Option<&dyn Root>, how: TreeStop) -> (TerminateOutcome, Sighting) {
        (term_group_tree(self.pgid, root, how), Sighting::Nothing)
    }

    /// No kernel object says "every member has exited".
    fn drain_edge(&self) -> Option<DrainEdge<'_>> {
        None
    }

    fn kernel(&self) -> &dyn crate::identity::Kernel {
        &*self.kernel
    }

    fn kind(&self) -> Containment {
        if self.session {
            Containment::Session
        } else {
            Containment::ProcessGroup
        }
    }

    /// Dropping a group kills nothing.
    fn disarm(&self) -> io::Result<()> {
        Ok(())
    }

    /// A signal to a group is subject to the kernel's permission check, as the child's own kill is.
    fn would_reach(&self, _pid: u32, _pidfd: Option<std::os::fd::BorrowedFd<'_>>) -> Result<bool, Error> {
        Ok(false)
    }

    fn reached(&self, _child: &crate::child::owned::OwnedChild) -> Result<bool, Error> {
        Ok(false)
    }

    fn release(self) -> (Release, Option<Group>) {
        (Release::nothing(), Some(self))
    }

    #[cfg(all(feature = "tokio", target_os = "linux"))]
    fn awaitable_release(&self) -> Option<crate::containment::mechanism::AwaitableRelease<'_>> {
        None
    }
}

/// Apply pre-spawn session setup: a `setsid` step in the spawn's in-child steps (root spawns
/// only, `ContainMode::Session`).
///
/// `setsid` makes the child a session leader *and* process-group leader (pgid
/// == sid == pid), detached from any controlling terminal. Because the child is
/// already a process-group leader after `setsid`, calling `setpgid` on it would
/// return `EPERM` — do not add the process group step (`InChild::process_group`)
/// to the same spawn.
///
/// Failure of `setsid` aborts the spawn.
pub(crate) fn set_session(steps: &mut crate::child::spawn::in_child::InChild) {
    steps.session();
}

/// The record of one kill of a process group: what its `SIGKILL`s did.
///
/// The group is sent one `SIGKILL` in the whole kill, and each process of it at most one more by its identity, by
/// whichever route finds it first: the group's listing after the send, or a macOS marker's walk or its holders. A member
/// with no identity (Linux) goes by its number, which names it within one pass; a kill on Linux makes one.
///
/// The kill's error for these processes is built from the entries and from [`unread`](Self::unread), once, after the
/// last pass ([`tree_kill`](Self::tree_kill)). The failure of the group's step itself is apart ([`step`](Self::step)).
///
/// A process that the kill did not reach, for whatever cause, ran on until it exited, and may have forked. So a failure
/// that has an entry becomes [`MemberOutcome::Ended`] only where the tree is listed again after the exit was seen: in the
/// passes of a marker's sweep ([`settle_exits`](Self::settle_exits)). A plain group is listed once, and its entries stand.
/// A member found dead when its own `SIGKILL` was due leaves no failure: what it forked since the listing is the limit
/// that [`kill_group`] states.
#[derive(Debug, Default)]
pub(crate) struct KillReach {
    /// What the group's own `SIGKILL` reached. `None`: it was not made.
    group: Option<Reach>,
    /// The entry of each member, the root left out, in the order they were first met. `None`: it was found outside the
    /// tree.
    outcomes: Vec<(MemberName, Option<MemberOutcome>)>,
    /// Where in `outcomes` each name is.
    places: std::collections::HashMap<MemberName, usize>,
    /// The pids that a listing of the group named and could not read, each with the cause of its last read. They have no
    /// identity, so no entry. A listing that reads the pid as a member takes it out; one that failed, or does not have
    /// it, says nothing of it.
    unread: Vec<(RawPid, Arc<Error>)>,
    /// Why the group's step failed, its send, its listing or the root's check: the latest failure, unless a listing has
    /// succeeded since ([`kill_group`]).
    #[cfg(any(test, target_os = "macos"))]
    pub(crate) step: Option<Error>,
    /// What the last pass over the group listed. `None`: no pass was made.
    #[cfg(any(test, target_os = "macos"))]
    last_listing: Option<GroupListing>,
    /// The root's pid and its entry. Apart from `outcomes`: its owner waits for it, not the kill's wait. `None`:
    /// outside the group, or not looked at.
    pub(crate) root: Option<(RawPid, MemberOutcome)>,
    /// Each process, the root among them, whose failure became [`MemberOutcome::Ended`], and each unread one that ended,
    /// in the order the kill saw it.
    #[cfg_attr(
        not(any(test, target_os = "macos")),
        allow(dead_code, reason = "only a marker's sweep has a later pass to tell")
    )]
    exits: Vec<RawPid>,
}

/// What one listing of a group met ([`kill_group`]).
#[cfg(any(test, target_os = "macos"))]
#[derive(Debug)]
struct GroupListing {
    /// Where in [`KillReach::outcomes`] the members are that the pass listed and no earlier step of the kill had met, or
    /// had met and sent nothing, and this pass has.
    new: Vec<usize>,
    /// Whether it is the kill's first listing, which follows the group's own `SIGKILL` in the same pass. A member that
    /// a later listing meets is sent its `SIGKILL` only after that listing, so it may have forked in between.
    first: bool,
    /// How many [`KillReach::exits`] the kill had seen before it.
    exits: usize,
}

#[cfg(any(test, target_os = "macos"))]
impl GroupListing {
    /// Why a process that this listing did not find may be in the group, forked by a member of it since. `exits` is how
    /// many [`KillReach::exits`] the kill has seen by now. `None`: the listing met nobody new after the group's
    /// `SIGKILL`, and no process that the kill had not reached has exited since.
    fn outdated(&self, exits: usize) -> Option<&'static str> {
        if !self.first && !self.new.is_empty() {
            return Some("met a new member");
        }
        (exits > self.exits).then_some("was before the exit of a process that the kill had not reached")
    }
}

impl KillReach {
    /// Sends the member `name` its one `SIGKILL` by identity with `send`, if its entry allows, and gives what the kill
    /// knows of it then ([`group::send_once`]).
    pub(crate) fn send_to(
        &mut self,
        name: MemberName,
        exited: impl FnOnce() -> bool,
        send: impl FnOnce() -> Option<MemberOutcome>,
    ) -> Option<MemberOutcome> {
        let entry = self.entry(name);
        let before = entry.clone();
        let found = group::send_once(entry, name.pid(), exited, send);
        let after = entry.clone();
        self.note_exit(name.pid(), before, after.as_ref());
        found
    }

    /// [`send_to`](Self::send_to) for the root, whose pid is `pid`.
    pub(crate) fn send_to_root(
        &mut self,
        pid: RawPid,
        exited: impl FnOnce() -> bool,
        send: impl FnOnce() -> Option<MemberOutcome>,
    ) -> Option<MemberOutcome> {
        let before = self.root.take().map(|(_, outcome)| outcome);
        let mut entry = before.clone();
        let found = group::send_once(&mut entry, pid, exited, send);
        self.note_exit(pid, before, entry.as_ref());
        self.root = entry.map(|outcome| (pid, outcome));
        found
    }

    /// Adds the process `pid` to [`exits`](Self::exits) if its entry was a failure, `before`, and is `Ended`, `after`.
    fn note_exit(&mut self, pid: RawPid, before: Option<MemberOutcome>, after: Option<&MemberOutcome>) {
        use MemberOutcome::{Ended, NotAssessed, NotTried, Refused};
        if let (Some(Refused(_) | NotAssessed(_) | NotTried(_)), Some(Ended)) = (before, after) {
            self.exits.push(pid);
        }
    }

    /// The processes that the kill had not reached and has seen exited since, in that order. Each is in it once.
    #[cfg(any(test, target_os = "macos"))]
    pub(crate) fn exits(&self) -> impl ExactSizeIterator<Item = RawPid> + '_ {
        self.exits.iter().copied()
    }

    /// Takes one listing of the group into [`unread`](Self::unread): `read` says whether it read a pid as a member, and
    /// `unreadable` are the pids it could not read.
    fn note_unread(&mut self, read: impl Fn(RawPid) -> bool, unreadable: Vec<(RawPid, Error)>) {
        self.unread
            .retain(|(pid, _)| !read(*pid) && unreadable.iter().all(|(renewed, _)| renewed != pid));
        let unreadable = unreadable.into_iter().map(|(pid, why)| (pid, Arc::new(why)));
        self.unread.extend(unreadable);
    }

    /// Makes `latest` what is known of the group's [`step`](Self::step).
    #[cfg(any(test, target_os = "macos"))]
    fn note_step(&mut self, pgid: i32, latest: Option<Error>) {
        if let Some(earlier) = std::mem::replace(&mut self.step, latest) {
            log::debug!(
                "process group {pgid}: a later pass replaces this failure: {report}",
                report = crate::error::Report(&earlier)
            );
        }
    }

    fn entry(&mut self, name: MemberName) -> &mut Option<MemberOutcome> {
        let place = *self.places.entry(name).or_insert(self.outcomes.len());
        if place == self.outcomes.len() {
            self.outcomes.push((name, None));
        }
        &mut self.outcomes[place].1
    }

    /// The members new to the last pass over the group ([`kill_group`]): those it met first, and those met before that
    /// it was the first to send to. Each with whether its one `SIGKILL` was tried.
    #[cfg(any(test, target_os = "macos"))]
    pub(crate) fn newly_listed(&self) -> impl Iterator<Item = (crate::identity::ProcessId, bool)> + '_ {
        let new = self.last_listing.iter().flat_map(|listing| &listing.new);
        new.filter_map(|&place| Some((self.outcomes[place].0.identity()?, self.tried(place))))
    }

    /// Whether the kill has an outcome for the process `name`: it met it, and in the tree.
    #[cfg(any(test, target_os = "macos"))]
    fn has_outcome(&self, name: MemberName) -> bool {
        let place = self.places.get(&name);
        place.is_some_and(|&place| self.outcomes[place].1.is_some())
    }

    /// Whether the member at `place` of `outcomes` had its one `SIGKILL` tried.
    #[cfg(any(test, target_os = "macos"))]
    fn tried(&self, place: usize) -> bool {
        !matches!(self.outcomes[place].1, None | Some(MemberOutcome::NotTried(_)))
    }

    /// The members whose `SIGKILL` was delivered or found their exit begun: the kill's wait waits for them. Not a member
    /// that was already gone.
    pub(crate) fn members(&self) -> Vec<MemberName> {
        let delivered = |(name, outcome): &(MemberName, Option<MemberOutcome>)| {
            matches!(outcome, Some(MemberOutcome::Delivered)).then_some(*name)
        };
        self.outcomes.iter().filter_map(delivered).collect()
    }

    /// The [`TreeKill`] of the mechanism's `outcome`, whose own failures name no process with an entry here. Only here
    /// does what the kill left of those processes, the `root` among them, join an error: the call's, or, where the kill
    /// skipped what the root's number names, its holders' sweep's. It is one error, headed by `tree`, what was killed.
    /// A refusal goes before any other failure.
    ///
    /// With no `root` the caller ends the root itself, so what the kill left of it is apart ([`Unkilled::root`]).
    pub(crate) fn tree_kill<'k>(
        self,
        outcome: TreeKillOutcome,
        tree: &str,
        root: Option<&dyn Root>,
        kernel: &'k dyn Kernel,
    ) -> TreeKill<'k> {
        let members = self.members();
        let reach = match &self.root {
            None => RootReach::NotReached,
            Some((_, MemberOutcome::Delivered)) => RootReach::Reached,
            Some((_, MemberOutcome::Ended)) => RootReach::Ended,
            Some((_, MemberOutcome::Refused(_) | MemberOutcome::NotAssessed(_))) => RootReach::SendFailed,
            Some((_, MemberOutcome::NotTried(_))) => RootReach::Unknown,
        };
        let entries = self.outcomes.into_iter().map(|(name, outcome)| (name.pid(), outcome));
        let (root_entry, root_left) = match self.root {
            Some((pid, outcome)) if root.is_some() => (Some((pid, Some(outcome))), None),
            Some((pid, outcome)) => {
                let left = outcome
                    .into_failure()
                    .map(|source| Error::MemberNotKilled { pid, source });
                (None, left)
            }
            None => (None, None),
        };
        let state = group::verdict(entries.chain(root_entry), self.unread);
        let left = answer_of(state, tree, Signal::SIGKILL, self.group.unwrap_or(Reach::Nobody)).err();
        let outcome = match outcome {
            TreeKillOutcome::Ran(ran) => {
                let unkilled = ran.err().into_iter().flat_map(|unkilled| unkilled.members);
                let left = refusal_first(unkilled.map(MemberLeft::into_error).chain(left));
                TreeKillOutcome::Ran(if left.is_none() && root_left.is_none() {
                    Ok(())
                } else {
                    Err(Unkilled {
                        members: left.into_iter().map(MemberLeft::from).collect(),
                        root: root_left.map(Box::new),
                    })
                })
            }
            TreeKillOutcome::Skipped(mut skip) if skip.holders.is_some() => {
                debug_assert!(root_left.is_none(), "a skip is of a kill that was given its root");
                let swept = skip.holders.take().and_then(Result::err);
                skip.holders = Some(refusal_first(swept.into_iter().chain(left)).map_or(Ok(()), Err));
                TreeKillOutcome::Skipped(skip)
            }
            unsent => {
                debug_assert!(
                    left.is_none() && root_left.is_none(),
                    "a kill not made left an error of a process"
                );
                unsent
            }
        };
        TreeKill::of(outcome, kernel).reaching(members).root_reach(reach)
    }

    /// The look that ends a pass of a marker's sweep: a failure whose process has exited by now becomes
    /// [`MemberOutcome::Ended`], and its error goes. The caller lists the tree again after one
    /// ([`exits`](Self::exits)). The root is looked at through its handle, `root`; with none, by its identity,
    /// `root_id`, as a member is.
    ///
    /// An [`unread`](Self::unread) pid goes where it names no live process, which is an exit, or a process that has an
    /// entry, which speaks for it. Any other stays.
    /// One that is gone counts as not reached, even where an entry has its number: nothing shows that the two were one
    /// process.
    #[cfg(any(test, target_os = "macos"))]
    pub(crate) fn settle_exits(
        &mut self,
        root: Option<&dyn Root>,
        root_id: Option<crate::identity::ProcessId>,
        kernel: &dyn Kernel,
    ) {
        use crate::identity::Resolved;

        let dead = |id: Option<crate::identity::ProcessId>| {
            id.is_some_and(|id| id.is_alive_with(kernel) == crate::identity::Liveness::Dead)
        };
        for place in 0..self.outcomes.len() {
            let (name, mut entry) = self.outcomes[place].clone();
            let before = entry.clone();
            group::settle_exit(&mut entry, name.pid(), || dead(name.identity()));
            self.note_exit(name.pid(), before, entry.as_ref());
            self.outcomes[place].1 = entry;
        }
        // The exits since the pass's listing: an unread pid whose entry told of its exit is among them already.
        let since = self.last_listing.as_ref().map_or(0, |listing| listing.exits);
        for (pid, why) in std::mem::take(&mut self.unread) {
            let ended = match crate::identity::ProcessId::of_with(kernel, pid).0 {
                Resolved::Found(id) if self.has_outcome(id.into()) => continue,
                Resolved::Found(id) => dead(Some(id)),
                Resolved::Gone => true,
                Resolved::Unknown => false,
            };
            if !ended {
                self.unread.push((pid, why));
            } else if !self.exits[since..].contains(&pid) {
                self.exits.push(pid);
            }
        }
        let Some((pid, outcome)) = self.root.take() else {
            return;
        };
        let mut entry = Some(outcome.clone());
        group::settle_exit(&mut entry, pid, || {
            let Some(root) = root else {
                return dead(root_id);
            };
            root.exited().unwrap_or_else(|look| {
                log::debug!(
                    "containment::unix: the root (pid {pid}) could not be looked at after a pass, so what the kill \
                     found of it stands: {report}",
                    report = crate::error::Report(&look)
                );
                false
            })
        });
        self.note_exit(pid, Some(outcome), entry.as_ref());
        self.root = entry.map(|outcome| (pid, outcome));
    }
}

/// The failures of one kill as one error: the first refusal, or the first failure, with the others as its peers.
fn refusal_first(failures: impl Iterator<Item = Error>) -> Option<Error> {
    let mut left: Vec<Error> = failures.collect();
    left.sort_by_key(|error| !matches!(error, Error::Containment { .. }));
    let mut left = left.into_iter();
    let first = left.next()?;
    Some(first.with_peers(left.map(Arc::new)))
}

/// Hard-kill the whole process group, then confirm the group actually came
/// down. See [`signal_group`]. What it finds of each member goes to `killed`, whose
/// [`tree_kill`](KillReach::tree_kill) builds the error of those not reached. A send, a listing or a root's check that
/// failed is [`KillReach::step`], where the latest failure stands and a listing that succeeds clears it. `true`: this
/// one cleared it, so another pass must follow, for what a process forked while no listing succeeded.
///
/// The two together answer for every member the ONE
/// listing pass saw — not an atomic, ongoing guarantee: a member that forks a
/// new process into the group after that listing (an ordinary respawning supervisor, not
/// only an adversarial fork-bomb) is never seen, never signalled, and does not affect the
/// verdict. A cgroup (Linux cgroup v2, `cgroup.kill`) is fork-proof where this
/// mechanism structurally cannot be; prefer it when that atomicity matters.
///
/// A later pass of a kill that has sent the group its `SIGKILL` lists the
/// group again, and sends by identity to each member that the record allows.
///
/// Where the root's check fails, nothing is sent or listed. Before any listing that is the error. After one it is an
/// error, said once, only where [`GroupListing::outdated`] says that a member may have forked into the group since.
///
/// **Limit:** in a program that reaps its own children, the root can be reaped right after the group's `SIGKILL`, and
/// then no pass lists it again. Two kinds of process may then be left running under an `Ok`: one that joins the group
/// after the first listing, and one forked by a member that the group's `SIGKILL` did not reach, and that had exited
/// by the time of its own.
#[cfg(any(test, target_os = "macos"))]
pub(crate) fn kill_group(kernel: &dyn Kernel, pgid: i32, root: Option<&dyn Root>, killed: &mut KillReach) -> bool {
    let earlier = killed.last_listing.take();
    let exits = killed.exits.len();
    let met = killed.outcomes.len();
    let unsent: Vec<usize> = (0..met).filter(|&place| !killed.tried(place)).collect();
    match (kill_group_checked(kernel, pgid, root, killed), earlier) {
        (Ok(answer), earlier) => {
            let sent_now = unsent.into_iter().filter(|&place| killed.tried(place));
            let new = sent_now.chain(met..killed.outcomes.len()).collect();
            let first = earlier.is_none();
            killed.last_listing = Some(GroupListing { new, first, exits });
            let cleared = answer.is_ok() && killed.step.is_some();
            killed.note_step(pgid, answer.err());
            cleared
        }
        (Err(why), None) => {
            killed.note_step(pgid, Some(unchecked(pgid, Signal::SIGKILL, &why)));
            false
        }
        (Err(why), Some(last)) => {
            let outdated = last.outdated(exits);
            // Each reason is reported once: a later failed check must not repeat it.
            killed.last_listing = Some(GroupListing {
                new: Vec::new(),
                first: last.first,
                exits,
            });
            let Some(outdated) = outdated else {
                log::debug!(
                    "process group {pgid}: {why}, so it is not listed again; no member is known to have run on since \
                     its last listing"
                );
                return false;
            };
            let unlisted = Error::Unassessable {
                detail: format!(
                    "process group {pgid}: {why}, so its number may name another group, and it was not listed again; \
                     its last listing {outdated}, so a process forked into it since may be left running"
                ),
                source: why.cause(),
            };
            killed.note_step(pgid, Some(unlisted));
            false
        }
    }
}

/// [`kill_group`], with the root's check that stopped the send as the outer `Err`: nothing was sent.
fn kill_group_checked(
    kernel: &dyn Kernel,
    pgid: i32,
    root: Option<&dyn Root>,
    killed: &mut KillReach,
) -> Result<Result<(), Error>, NotItsGroup> {
    signal_group(kernel, pgid, Signal::SIGKILL, root, killed).map(SendAnswer::into_tree_result)
}

/// The error of `signal` that the root's failed check `why` kept from the group `pgid`.
fn unchecked(pgid: i32, signal: Signal, why: &NotItsGroup) -> Error {
    Error::Unassessable {
        detail: format!(
            "process group {pgid}: {why}, so its number may name another group, and {signal} was not sent by it"
        ),
        source: why.cause(),
    }
}

/// Test seam for [`kill_group`]. Thread-local, with an RAII reset.
#[cfg(test)]
pub(crate) mod fault {
    use std::cell::{Cell, RefCell};

    #[cfg(target_os = "linux")]
    pub(crate) use super::group::fault::list_instead;
    pub(crate) use super::group::fault::set_after_listing;

    thread_local! {
        static TERMED: RefCell<Option<Vec<i32>>> = const { RefCell::new(None) };
        static KILLED: RefCell<Option<Vec<i32>>> = const { RefCell::new(None) };
        static REFUSE_GROUP: Cell<bool> = const { Cell::new(false) };
        static GROUP_PROBE_ERRNO: Cell<Option<i32>> = const { Cell::new(None) };
        static PROBES_REFUSED: Cell<bool> = const { Cell::new(false) };
        static MEMBER_SESSION_ERRNO: Cell<Option<i32>> = const { Cell::new(None) };
    }

    /// While the guard lives, every signal-0 probe of a group's member on THIS thread answers
    /// `EPERM` and is not sent, as a process of another user answers.
    #[cfg(target_os = "linux")]
    pub(crate) fn refuse_probes() -> Refused {
        PROBES_REFUSED.with(|r| r.set(true));
        Refused(())
    }

    pub(super) fn probes_refused() -> bool {
        PROBES_REFUSED.with(Cell::get)
    }

    impl Refused {
        /// While the guard lives, the `getsid` of each probed member fails with `errno` on THIS thread.
        #[cfg(target_os = "linux")]
        pub(crate) fn with_member_sessions_failing(self, errno: i32) -> Self {
            MEMBER_SESSION_ERRNO.with(|e| e.set(Some(errno)));
            self
        }
    }

    pub(super) fn member_session_errno() -> Option<i32> {
        MEMBER_SESSION_ERRNO.with(Cell::get)
    }

    /// While the guard lives, every send to a whole group on THIS thread (the `killpg`, or the
    /// group send through the root's pidfd) is refused with `EPERM` and not sent, as the kernel
    /// refuses a group whose every member belongs to another user. The leader's signal and the
    /// members' resends after it are sent for real.
    pub(crate) fn refuse_group_sends() -> Refused {
        REFUSE_GROUP.with(|r| r.set(true));
        Refused(())
    }

    /// While the guard lives, the signal-0 send to a whole group (through its root's pidfd, or by its
    /// number) that asks whether it has a member fails with `errno` on THIS thread, and is not made.
    #[cfg(target_os = "linux")]
    pub(crate) fn answer_group_probes_with(errno: i32) -> Refused {
        GROUP_PROBE_ERRNO.with(|e| e.set(Some(errno)));
        Refused(())
    }

    #[must_use = "the sends go out again as soon as the guard is dropped"]
    pub(crate) struct Refused(());

    impl Drop for Refused {
        fn drop(&mut self) {
            REFUSE_GROUP.with(|r| r.set(false));
            GROUP_PROBE_ERRNO.with(|e| e.set(None));
            PROBES_REFUSED.with(|r| r.set(false));
            MEMBER_SESSION_ERRNO.with(|e| e.set(None));
        }
    }

    pub(super) fn group_sends_refused() -> bool {
        REFUSE_GROUP.with(Cell::get)
    }

    pub(super) fn group_probe_errno() -> Option<i32> {
        GROUP_PROBE_ERRNO.with(Cell::get)
    }

    /// From now on each `SIGKILL` to a whole group on THIS thread (the `killpg`, or the group send through the root's
    /// pidfd) records its group and is not sent, though it answers as sent. What follows it is real: the listing, the
    /// members' and the root's own kills. So are a `term_group`, a send by pid and a walk.
    pub(crate) fn record_kill_group() -> KillGroupRecorder {
        KILLED.with(|k| *k.borrow_mut() = Some(Vec::new()));
        KillGroupRecorder(())
    }

    /// From now on `term_group` on THIS thread records its group and sends nothing, as
    /// [`record_kill_group`] does for `kill_group`.
    pub(crate) fn record_term_group() -> TermGroupRecorder {
        TERMED.with(|t| *t.borrow_mut() = Some(Vec::new()));
        TermGroupRecorder(())
    }

    #[must_use = "recording stops as soon as the recorder is dropped"]
    pub(crate) struct TermGroupRecorder(());

    impl TermGroupRecorder {
        /// The groups `term_group` was asked to signal since the recorder was made.
        pub(crate) fn termed(&self) -> Vec<i32> {
            TERMED.with(|t| t.borrow().clone().expect("the recorder is live"))
        }
    }

    impl Drop for TermGroupRecorder {
        fn drop(&mut self) {
            TERMED.with(|t| *t.borrow_mut() = None);
        }
    }

    pub(super) fn intercept_term_group(pgid: i32) -> bool {
        TERMED.with(|t| t.borrow_mut().as_mut().map(|termed| termed.push(pgid)).is_some())
    }

    #[must_use = "recording stops as soon as the recorder is dropped"]
    pub(crate) struct KillGroupRecorder(());

    impl KillGroupRecorder {
        /// The group of each `SIGKILL` to a whole group since the recorder was made.
        pub(crate) fn killed(&self) -> Vec<i32> {
            KILLED.with(|k| k.borrow().clone().expect("the recorder is live"))
        }

        /// Asserts `pgid` was killed once, and nothing else was.
        #[track_caller]
        pub(crate) fn assert_killed_only(&self, pgid: i32) {
            assert_eq!(self.killed(), [pgid]);
        }
    }

    impl Drop for KillGroupRecorder {
        fn drop(&mut self) {
            KILLED.with(|k| *k.borrow_mut() = None);
        }
    }

    /// Whether a recorder stands in for the group `pgid`'s `SIGKILL`, each of which it records.
    pub(super) fn intercept_kill_group(pgid: i32) -> bool {
        KILLED.with(|k| k.borrow_mut().as_mut().map(|killed| killed.push(pgid)).is_some())
    }
}

/// Send `SIGTERM` to the whole process group, then confirm no live
/// member refused it. See [`signal_group`].
#[cfg(test)]
pub(crate) fn term_group(pgid: i32, root: Option<&dyn Root>) -> Result<(), Error> {
    term_group_sent(pgid, root, crate::signal::Signal::Term).into_tree_result()
}

/// [`term_group`], saying whether the signal went out: [`NotSent`](SendAnswer::NotSent) is a send that
/// did not happen, [`Sent`](SendAnswer::Sent) what the check after the send found.
pub(crate) fn term_group_sent(pgid: i32, root: Option<&dyn Root>, signal: crate::signal::Signal) -> SendAnswer {
    #[cfg(test)]
    if fault::intercept_term_group(pgid) {
        return SendAnswer::Sent(Ok(()));
    }
    // A cooperative signal is only probed, never resent: no member is reached by a handle of its own.
    signal_group(
        &crate::identity::HostKernel,
        pgid,
        signal.as_nix(),
        root,
        &mut KillReach::default(),
    )
    .unwrap_or_else(|why| SendAnswer::NotSent(unchecked(pgid, signal.as_nix(), &why), UnsentKind::NotSent))
}

/// What a process group's kill or terminate sends by the root's number, from one look at `root`
/// ([`look`](crate::containment::root::look)), decided again by the root's pidfd on Linux 6.9+. Each
/// send by the number after it checks the root again ([`check_number`]).
fn group_look(root: &dyn Root) -> NumberLook {
    let look = crate::containment::root::look(root);
    #[cfg(target_os = "linux")]
    let look = crate::containment::root::through_the_pidfd(look, root);
    #[cfg(test)]
    crate::graceful_hooks::run_hook(crate::graceful_hooks::HookPoint::AfterRootLook);
    look
}

/// What a skipped send to the group `pgid` left undone, and why.
fn skipped_group(pgid: i32, verb: &str, look: NumberLook) -> Skip {
    let (why, root_alone) = match look {
        NumberLook::Untrusted(state) => (Why::untrusted(&state), false),
        NumberLook::MayNameAnother { refusal, causes } => {
            let exact = cfg!(target_os = "linux") && matches!(refusal, Refusal::Unsure(..));
            (Why::MayNameAnother(refusal, causes), exact)
        }
        NumberLook::Trusted | NumberLook::GroupGone => {
            unreachable!("a send to a group that is not skipped has no skip to say")
        }
    };
    Skip {
        action: format!("{verb} its process group (pgid {pgid})"),
        why,
        root_alone,
        no_holder_reached: false,
        holders: None,
    }
}

/// What a group sends once empty: nothing.
fn log_empty_group(pgid: i32) {
    log::debug!(
        "containment::unix: the root's pidfd shows process group {pgid} has no member left, so nothing is sent"
    );
}

/// [`kill_group`], decided on one look at `root`: the group is killed as usual while the root's number
/// names it; sent nothing when it is empty ([`TreeKillOutcome::Answered`]); and skipped, nothing sent
/// by the number, when the number may name another process ([`TreeKillOutcome::Skipped`]: on Linux the
/// caller kills the root alone through its handle when [`Skip::root_alone`]). A check right before the send
/// that stops it is the same outcome as a look that does. A group kill is given its `root`, as
/// [`check_number`] needs it.
pub(crate) fn kill_group_tree<'a>(kernel: &'a dyn Kernel, pgid: i32, root: Option<&dyn Root>) -> TreeKill<'a> {
    let mut killed = KillReach::default();
    let ran = |sent: Result<(), Error>| TreeKillOutcome::Ran(sent.map_err(Unkilled::from));
    let unsent = |look| match look {
        NumberLook::GroupGone => {
            log_empty_group(pgid);
            TreeKillOutcome::Answered(Ok(()))
        }
        look => TreeKillOutcome::Skipped(skipped_group(pgid, "kill", look)),
    };
    let outcome = match root.map_or(NumberLook::Trusted, group_look) {
        NumberLook::Trusted => match kill_group_checked(kernel, pgid, root, &mut killed) {
            Ok(sent) => ran(sent),
            Err(NotItsGroup::Empty) => unsent(NumberLook::GroupGone),
            Err(NotItsGroup::Unproven(refusal, causes)) => unsent(NumberLook::refused(refusal, causes)),
            Err(why @ NotItsGroup::NoRoot) => ran(Err(unchecked(pgid, Signal::SIGKILL, &why))),
        },
        look => unsent(look),
    };
    killed.tree_kill(outcome, &named(pgid), root, kernel)
}

/// The process group `pgid`, as an error names it.
fn named(pgid: i32) -> String {
    format!("process group {pgid}")
}

/// [`term_group`] as a tree call decides it, on one look at `root` ([`kill_group_tree`]). A skip ends
/// the call, or, on Linux when the root's handle still names it exactly, leaves the root alone to the
/// caller ([`TerminateOutcome::RootThroughPidfd`]). A send that did not go out is
/// [`TerminateOutcome::NotSent`].
pub(crate) fn term_group_tree(pgid: i32, root: Option<&dyn Root>, how: TreeStop) -> TerminateOutcome {
    let signal = how.signal();
    let sent = |root: Option<&dyn Root>| TerminateOutcome::of(term_group_sent(pgid, root, signal), Some(how.earlier()));
    let Some(root) = root else {
        debug_assert!(false, "a group terminate was given no root to look at");
        return sent(None);
    };
    match group_look(root) {
        NumberLook::Trusted => sent(Some(root)),
        NumberLook::GroupGone => {
            log_empty_group(pgid);
            TerminateOutcome::NoneReached { result: Ok(()) }
        }
        look => {
            let skip = skipped_group(pgid, "signal", look);
            if skip.root_alone {
                TerminateOutcome::RootThroughPidfd(skip)
            } else {
                TerminateOutcome::End(skip)
            }
        }
    }
}

/// Signal the group and report what was actually achieved. `killpg`'s return value is a
/// best-effort first delivery attempt, never the final verdict — see the module docs
/// for why none of `Ok`/`ESRCH`/`EPERM` can be trusted alone on either platform.
///
/// `Err` is the failed check of the root, with nothing sent. The answer says whether the signal went out:
/// [`NotSent`](SendAnswer::NotSent) is a send that did not happen (an invalid `pgid`, a failed `killpg`),
/// [`Sent`](SendAnswer::Sent) what [`group::state`] found after a signal that reached at least one process, and
/// [`NoneReached`](SendAnswer::NoneReached) what it found after a send that reached none (the group had no
/// member, or the kernel refused it whole and the leader's fallback found nobody). Never
/// [`RootExited`](SendAnswer::RootExited): a group's send looks at no walk.
///
/// A `SIGKILL` is sent once per kill: where `killed` says that it was, the group is only listed, after the root's check,
/// since the listing names the group by the same number.
///
/// **The `pgid` guard lives HERE, before any signal is sent — not only in `group::state`.**
/// A `pgid` of `0` signals the CALLER's own process group (per POSIX); a negative one risks
/// the broadcast/double-negation hazard this file's Background measures. A check placed after
/// the dangerous syscall it claims to guard is not a guard.
fn signal_group(
    kernel: &dyn Kernel,
    pgid: i32,
    signal: Signal,
    root: Option<&dyn Root>,
    killed: &mut KillReach,
) -> Result<SendAnswer, NotItsGroup> {
    // NOT a debug_assert!: an invalid `pgid` reaching this function is a directly and deliberately
    // TESTED, ordinary input-validation outcome, not a "should never happen" internal contract —
    // `kill_group_and_term_group_reject_non_positive_pgid` (this file) calls this path with
    // `0`/`-1`/`i32::MIN` on purpose and asserts a plain `Err`, not a panic.
    if pgid <= 0 {
        return Ok(SendAnswer::NotSent(
            Error::Unassessable {
                detail: format!(
                    "process group {pgid} is not a valid group id to signal (0 addresses this \
                 process's own group; negative wraps to a broadcast or double-negation hazard)"
                ),
                source: None,
            },
            UnsentKind::NotSent,
        ));
    }
    let before = group::caller_session(signal);
    let sent = match killed.group {
        Some(reach) => {
            check_number(root)?;
            Ok(reach)
        }
        None => send_to_group(pgid, Some(signal), root)?.map(|()| Reach::Group),
    };
    if signal == Signal::SIGKILL {
        // Tried, whatever it answered.
        killed.group = Some(sent.unwrap_or(Reach::Nobody));
    }
    // A `SIGKILL` member's resend is not counted: it is the kill's check, and a kill's answer is not read for it.
    let reach = match sent {
        Ok(reach) => reach,
        // NOT trusted as "definitely empty": Linux's __kill_pgrp_info returns the LAST
        // per-member error once none succeed, so ESRCH can mean "empty" or "a departed member
        // processed after a live refuser" indistinguishably. `group::state` below re-lists and
        // settles it either way.
        Err(nix::errno::Errno::ESRCH) => Reach::Nobody,
        // A root still in the group is sent its own `SIGKILL` when it is settled; one that left is sent none.
        Err(nix::errno::Errno::EPERM) if signal == Signal::SIGKILL => Reach::Nobody,
        // A group that runs as another user (a `sudo` wrapper's): its leader may take the signal on its own.
        Err(nix::errno::Errno::EPERM) => match signal_direct(pgid, signal, root) {
            Ok(crate::signal::Sent::Delivered) => Reach::LeaderAlone,
            _ => Reach::Nobody,
        },
        Err(e) => {
            return Ok(SendAnswer::NotSent(
                Error::Containment {
                    detail: format!("{signal} could not be sent to process group {pgid}"),
                    source: Some(Error::io_cause(io::Error::from(e))),
                },
                UnsentKind::NotSent,
            ))
        }
    };
    let session = group::session_kept(before, signal);
    // The group's actual membership, not `killpg`'s answer, decides.
    let delivery = group::Delivery { reach, session };
    let checked = answer_of(
        group::state(kernel, pgid, signal, delivery, root, killed),
        &named(pgid),
        signal,
        reach,
    );
    Ok(match reach {
        Reach::Group | Reach::LeaderAlone => SendAnswer::Sent(checked),
        Reach::Nobody => SendAnswer::NoneReached(checked),
    })
}

/// What a group's signal reached before its listing: [`Group`](Self::Group), a process of the group
/// (`killpg`'s success); [`LeaderAlone`](Self::LeaderAlone), the leader by its own send after the group's
/// was refused; [`Nobody`](Self::Nobody), no process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reach {
    Group,
    LeaderAlone,
    Nobody,
}

impl Reach {
    /// What `signal`'s send did, in the words an answer whose listing failed says it with.
    fn said(self, signal: Signal) -> String {
        match self {
            Reach::Group => format!("{signal} was sent to the group"),
            Reach::LeaderAlone => format!("{signal} was refused for the group and reached its leader alone"),
            Reach::Nobody => format!("the group's own {signal} reached none of its members"),
        }
    }
}

/// The send of `signal`, or of signal 0 (`None`), to the whole group, and the kernel's answer to it. Where the root's kernel
/// takes `PIDFD_SIGNAL_PROCESS_GROUP` (Linux 6.9+) it goes through the root's pidfd with the flag. Without
/// the flag, for a root with no pidfd, and always
/// on macOS, it goes by the group's number, right after the root's check. A failed check sends
/// nothing and is the `Err`.
///
/// The check and the `killpg` are two syscalls: a reaper elsewhere in the process can reap the root
/// between them, and the number can then name another group. That window is a standing property of
/// process-group containment without the flag; a program with such a reaper should use cgroup
/// containment, whose kill names no pid.
fn send_to_group(pgid: i32, signal: Option<Signal>, root: Option<&dyn Root>) -> Result<nix::Result<()>, NotItsGroup> {
    #[cfg(test)]
    if signal == Some(Signal::SIGKILL) && fault::intercept_kill_group(pgid) {
        return Ok(Ok(()));
    }
    #[cfg(target_os = "linux")]
    if let Some(sent) = root.and_then(Root::pidfd).and_then(|pidfd| group_send(pidfd, signal)) {
        return Ok(sent);
    }
    check_number(root)?;
    Ok(send(Target::Group, Sys::Group(pgid), signal))
}

/// What a send through [`send_signal`] reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(test), allow(dead_code, reason = "only a test build records it"))]
pub(crate) enum Target {
    /// A whole process group.
    Group,
    /// A group's leader alone, after the group's send was refused.
    Leader,
    /// A member of a group, named by its pid: probed here. A member's `SIGKILL` resend goes
    /// through the handle opened for its identity, and a test build notes it itself.
    Member(u32),
    /// A member of a cgroup leaf, by its pid, that `CgroupLeaf::terminate` signals. A test build
    /// notes the send, with the route of the syscall made, in `cgroup::fault::take_member_terms`.
    #[cfg(target_os = "linux")]
    LeafMember(u32),
}

/// The syscall [`send_signal`] makes.
#[derive(Clone, Copy)]
#[cfg_attr(
    not(target_os = "linux"),
    allow(dead_code, reason = "only Linux sends through a pidfd")
)]
pub(crate) enum Sys<'a> {
    /// `pidfd_send_signal` through a pidfd, with its flags.
    Pidfd(std::os::fd::BorrowedFd<'a>, libc::c_uint),
    /// `killpg` of a group's number.
    Group(i32),
    /// `kill` of a pid.
    Process(i32),
}

/// Sends `signal` to `target` by `sys`, and gives the kernel's answer. See [`send`].
pub(crate) fn send_signal(target: Target, sys: Sys<'_>, signal: Signal) -> nix::Result<()> {
    send(target, sys, Some(signal))
}

/// Sends signal 0 to `target` by `sys`: whether it exists and may be signalled. See [`send`].
pub(crate) fn probe_signal(target: Target, sys: Sys<'_>) -> nix::Result<()> {
    send(target, sys, None)
}

/// Sends `signal`, or signal 0 (`None`), to `target` by `sys`, and gives the kernel's answer. Every send to a process
/// group, its leader or a member, signal 0 included, goes through here and makes its syscall here,
/// so a test build records it ([`GroupStep`](crate::send_log::GroupStep)) once the syscall
/// returned, with its signal number: a send that is skipped leaves no record. In a test build a
/// seam may answer in place of the kernel: `EPERM` for a group's signal, the seam's errno for a
/// group's probe, `EPERM` for a member's probe.
fn send(target: Target, sys: Sys<'_>, signal: Option<Signal>) -> nix::Result<()> {
    use nix::errno::Errno;
    let signo = signal.map_or(0, |signal| signal as libc::c_int);
    #[cfg(test)]
    let seam = match (target, sys) {
        (Target::Group, _) if signo == 0 => fault::group_probe_errno().map(Errno::from_raw),
        (Target::Group, _) if signo != 0 && fault::group_sends_refused() => Some(Errno::EPERM),
        (Target::Member(_), _) if signo == 0 && fault::probes_refused() => Some(Errno::EPERM),
        _ => None,
    };
    #[cfg(not(test))]
    let seam: Option<Errno> = None;
    let sent = match (seam, sys) {
        (Some(errno), _) => Err(errno),
        #[cfg(target_os = "linux")]
        (None, Sys::Pidfd(pidfd, flags)) => crate::identity::pidfd_send_signal(pidfd, signo, flags),
        #[cfg(not(target_os = "linux"))]
        (None, Sys::Pidfd(..)) => unreachable!("only Linux sends through a pidfd"),
        // SAFETY: plain syscalls on numbers. Each caller that sends a real signal checked the number right before.
        (None, Sys::Group(pgid)) => Errno::result(unsafe { libc::killpg(pgid, signo) }).map(drop),
        // SAFETY: as above.
        (None, Sys::Process(pid)) => Errno::result(unsafe { libc::kill(pid, signo) }).map(drop),
    };
    #[cfg(test)]
    {
        use crate::send_log::{GroupStep, Route};
        let route = match sys {
            Sys::Pidfd(..) => Route::Pidfd,
            Sys::Group(_) | Sys::Process(_) => Route::Number,
        };
        match target {
            Target::Group => crate::send_log::record_group(GroupStep::Group(route, signo)),
            Target::Leader => crate::send_log::record_group(GroupStep::Leader(route, signo)),
            Target::Member(pid) => crate::send_log::record_group(GroupStep::Member(route, pid, signo)),
            #[cfg(target_os = "linux")]
            Target::LeafMember(pid) => crate::containment::cgroup::fault::record_member_term(sys, pid, signo),
        }
    }
    #[cfg(not(test))]
    let _ = target;
    sent
}

/// The session of the group member probed as `target`. In a test build the probe seam may answer its errno in place
/// of the kernel ([`fault::refuse_probes`]).
fn member_session(target: libc::pid_t) -> nix::Result<nix::unistd::Pid> {
    #[cfg(test)]
    if let Some(errno) = fault::member_session_errno() {
        return Err(nix::errno::Errno::from_raw(errno));
    }
    nix::unistd::getsid(Some(nix::unistd::Pid::from_raw(target)))
}

/// `signal`, or signal 0 (`None`), to the process group `root`'s process leads, through its pidfd (a pidfd, or a `/proc/<pid>`
/// directory, which the kernel takes as one) with `PIDFD_SIGNAL_PROCESS_GROUP`, which names the group
/// exactly, where `root`'s kernel takes the flag (Linux 6.9+): the kernel's answer, whatever it is.
/// `None` where it answers `EINVAL`, as a kernel without the flag or a filter on this thread does: this
/// send goes by the group's number, and the next send asks again. Each send is its own ask
/// ([`Kernel::send_with_group_flag`]); nothing is kept between sends.
#[cfg(target_os = "linux")]
pub(crate) fn group_send(
    root: crate::containment::root::RootPidfd<'_>,
    signal: Option<Signal>,
) -> Option<crate::identity::GroupSent> {
    root.kernel.send_with_group_flag(&mut || {
        send(
            Target::Group,
            Sys::Pidfd(root.fd, libc::PIDFD_SIGNAL_PROCESS_GROUP),
            signal,
        )
    })
}

/// The contract answer for `state`, what `signal` left of `tree`, the group or a marker's tree. Each member that refused
/// or could not be assessed is held as an error of its own, naming its pid, with its cause: the refusers
/// first, as the `source` of the answer ([`Error::Several`] when there are two or more). A group that could
/// not be listed says what the send reached (`reach`), and that what only the listing serves (each
/// member's check and resend, and the wait for them) was not done.
fn answer_of(state: group::GroupState, tree: &str, signal: Signal, reach: Reach) -> Result<(), Error> {
    let member = |pid: u32, words: &str, cause: Arc<Error>, unassessed: bool| {
        Arc::new(Error::of_member(pid, words, cause, unassessed))
    };
    match state {
        group::GroupState::Cleared => Ok(()),
        group::GroupState::Refused { refused, unassessable } => {
            let mut detail = format!(
                "{signal} did not clear {n} member(s) of {tree}; the tree is still up \
                 and this process cannot bring it down",
                n = refused.len(),
            );
            if !unassessable.is_empty() {
                // The group's true state may be WORSE than `refused` alone says — these
                // members were never confirmed either way, not confirmed clear.
                detail.push_str(&format!(
                    "; additionally, {n} member(s) could not be assessed at all",
                    n = unassessable.len(),
                ));
            }
            let members = refused
                .into_iter()
                .map(|(pid, cause)| member(pid, "refused the signal", cause, false))
                .chain(
                    unassessable
                        .into_iter()
                        .map(|(pid, cause)| member(pid, "could not be assessed", cause, true)),
                );
            let source = Failures::collect(members).map(Failures::into_cause);
            Err(Error::Containment { detail, source })
        }
        group::GroupState::Unassessed { members } => {
            let detail = format!(
                "{n} member(s) of {tree} could not be assessed after {signal}",
                n = members.len(),
            );
            let members = members
                .into_iter()
                .map(|(pid, cause)| member(pid, "could not be assessed", cause, true));
            Err(Error::Unassessable {
                detail,
                source: Failures::collect(members).map(Failures::into_cause),
            })
        }
        group::GroupState::HiddenRefuser { errno } => Err(Error::Unassessable {
            detail: format!(
                "{tree} has a member that refuses signals, and the listing does not show it; {sent}",
                sent = reach.said(signal)
            ),
            source: Some(Error::io_cause(errno.into())),
        }),
        group::GroupState::Unasked { why, cause } => Err(Error::Unassessable {
            detail: format!(
                "the listing of {tree} shows nobody, and whether a member is hidden from it is not \
                 known: {why}; {sent}",
                sent = reach.said(signal)
            ),
            source: cause,
        }),
        group::GroupState::Unlistable { detail, source } => {
            Err(match source {
                // A refused listing is the platform's `Unsupported`, like a wait's or spawn's, not an unassessable
                // group.
                group::ListingFailure::Unsupported(refused) => Error::Unsupported {
                    op: refused.op,
                    platform: refused.platform,
                    detail: unlisted(&refused.detail, signal, reach),
                    source: refused.source,
                },
                group::ListingFailure::Failed(source) => Error::Unassessable {
                    detail: unlisted(&detail, signal, reach),
                    source: Some(Error::io_cause(source)),
                },
            })
        }
    }
}

/// `detail`, the failed listing's, then what `signal`'s send reached and what the listing would have served.
fn unlisted(detail: &str, signal: Signal, reach: Reach) -> String {
    format!(
        "{detail}; {sent}, and the check of its members, any resend to them and the wait for them could not be made",
        sent = reach.said(signal)
    )
}

/// Send the cooperative `signal` to the leader `pid` alone, after the kernel refused it for the group. Nothing else
/// delivers it: the group's pass only probes for a cooperative signal, since a program may take a second one as an
/// escalation.
///
/// Both kernels accept a signal to a zombie: [`Sent::Delivered`](crate::signal::Sent::Delivered). `ESRCH` is success
/// too, and what it means is the platform's. On macOS the root was just checked to be this process's unreaped child,
/// and the kernel finds no process while one is exiting and not yet a zombie:
/// [`Sent::Exited`](crate::signal::Sent::Exited). On Linux the root was reaped elsewhere, which a tree call allows
/// while its group has a member: [`Sent::Gone`](crate::signal::Sent::Gone).
///
/// A failure is logged, not propagated: the group's listing decides the contract answer either way.
///
/// On Linux it goes through the root's pidfd when it has one, which names the leader exactly;
/// otherwise by `pid`, right after the root's own check, and not at all if that fails.
fn signal_direct(pid: i32, signal: Signal, root: Option<&dyn Root>) -> io::Result<crate::signal::Sent> {
    #[cfg(target_os = "linux")]
    let sent = root
        .and_then(Root::pidfd)
        .map(|pidfd| send_signal(Target::Leader, Sys::Pidfd(pidfd.fd, 0), signal));
    #[cfg(not(target_os = "linux"))]
    let sent = None;
    let sent = match sent {
        Some(sent) => sent,
        None => {
            if let Err(why) = check_number(root) {
                log::debug!(
                    "containment::unix::signal_direct: {why}, so {signal} was not sent to pid {pid}",
                    why = crate::error::Report(&why)
                );
                return Err(io::Error::other(why));
            }
            send_signal(Target::Leader, Sys::Process(pid), signal)
        }
    };
    match sent {
        Ok(()) => Ok(crate::signal::Sent::Delivered),
        #[cfg(target_os = "macos")]
        Err(nix::errno::Errno::ESRCH) => Ok(crate::signal::Sent::Exited { seen: false }),
        #[cfg(not(target_os = "macos"))]
        Err(nix::errno::Errno::ESRCH) => Ok(crate::signal::Sent::Gone),
        Err(e) => {
            log::debug!(
                "containment::unix::signal_direct: kill({pid}, {signal}) failed: {report}",
                report = crate::error::Report(&e)
            );
            Err(io::Error::from(e))
        }
    }
}

#[path = "unix/group.rs"]
mod group;

pub(crate) use group::MemberOutcome;

#[cfg(test)]
#[path = "unix_tests.rs"]
mod unix_tests;

#[cfg(test)]
#[path = "unix_send_tests.rs"]
mod unix_send_tests;
