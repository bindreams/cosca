//! What a tree kill reached, and the wait for those members to exit ([`TreeKill`], [`KillWait`]).
//!
//! A kill names its members, and nothing is held for them past the send: [`KillWait`] holds a
//! [`MemberName`] for each, its identity where it has one, and re-opens them by it, one at a time, when
//! it waits. A member whose open finds nothing has exited, or has left the group it was named in. A number name lasts
//! only for that kill's wait; a later kill of the tree finds the member anew.
//!
//! The Linux limits of an open by a `Ticks` identity and by a number in a group apply (see
//! [`Child::kill_tree`](crate::Child::kill_tree)).

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Instant;

use crate::child::owned::RootHandle;
use crate::containment::dispatch::{KillReport, TreeKillOutcome, UnidentifiedKill};
use crate::containment::drain_edge::DrainEdge;
use crate::containment::kill_remainder::KillRemainder;
use crate::containment::TreeDrain;
use crate::error::Error;
use crate::identity::{Kernel, ProcessId};
use crate::os_process::{OpenFailure, OsProcess};
use crate::stop::{ClockKind, Deadline};

/// What a tree kill did ([`Contains::kill`](crate::containment::Contains::kill)) and what
/// it left to wait on. Its [`outcome`](Self::outcome) is what the kill left running; a caller that
/// settles the kill, or returns once the members have exited, [`split`](Self::split)s it.
#[must_use = "a kill is complete only once its wait settles"]
pub(crate) struct TreeKill<'a> {
    report: KillReport,
    wait: UnrootedWait<'a>,
}

/// What a kill's wait finds a member it reached by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum MemberName {
    Identity(ProcessId),
    /// A member whose identity the host does not tell: before Linux 6.9, where its `/proc` record is refused, and from
    /// then on where the inode of its pidfd could not be read. It is
    /// the process that holds the number `pid` while that is in process group `pgid`, the tree's. Not kept past the
    /// call whose kill reached it; see `open_by_number` for the checks at the wait.
    #[cfg_attr(
        not(target_os = "linux"),
        allow(dead_code, reason = "only Linux names a member by its number")
    )]
    InGroup {
        pid: crate::identity::RawPid,
        pgid: i32,
    },
}

impl From<ProcessId> for MemberName {
    fn from(id: ProcessId) -> MemberName {
        MemberName::Identity(id)
    }
}

impl MemberName {
    pub(crate) fn pid(self) -> crate::identity::RawPid {
        match self {
            MemberName::Identity(id) => id.pid(),
            MemberName::InGroup { pid, .. } => pid,
        }
    }

    pub(crate) fn identity(self) -> Option<ProcessId> {
        match self {
            MemberName::Identity(id) => Some(id),
            MemberName::InGroup { .. } => None,
        }
    }
}

/// The wait for what a kill reached, before the tree's root is given to it. A member may be named by its number, and a
/// wait for that one checks the root of its group: [`in_group_of`](Self::in_group_of) takes the root and makes the
/// [`KillWait`].
#[must_use = "the members the kill reached are waited for only by the wait this makes"]
pub(crate) struct UnrootedWait<'a> {
    /// Every member a send or a re-kill reached, in the order they were reached.
    members: Vec<MemberName>,
    /// What else to wait on. It has no member yet.
    wait: KillWait<'a>,
}

/// What the earlier kills of a tree left for a call that waits, once the call placed what they could not.
#[derive(Debug)]
pub(crate) struct Earlier {
    /// The members they reached that no wait has settled.
    pub(crate) reached: Vec<ProcessId>,
    /// What they could not observe, and what this call could not place.
    pub(crate) unnamed: Vec<Unnamed>,
}

/// A member a [`KillWait`] waits for, with what the wait needs to find it.
#[derive(Clone, Copy)]
enum Awaited<'a> {
    Identity(ProcessId),
    /// [`MemberName::InGroup`], in the group that `root` leads. Not a `dyn Root`, so that the awaited wait is `Send`.
    #[cfg_attr(
        not(target_os = "linux"),
        allow(dead_code, reason = "only Linux names a member by its number")
    )]
    InGroup {
        pid: crate::identity::RawPid,
        pgid: i32,
        root: RootHandle<'a>,
    },
}

/// The members a kill reached, and what else to wait on, as a value: the part of a [`TreeKill`] that a
/// caller settles the kill's outcome without. Every name is a member the kill reached (the root
/// is not one: its owner waits for it, [`with_root`](Self::with_root)), so it exits whether or not
/// the call answered `Ok`.
pub(crate) struct KillWait<'a> {
    /// Every member a send or a re-kill reached, in the order they were reached. One reached twice
    /// is waited for once.
    members: Vec<Awaited<'a>>,
    /// Members whose exit the kill already cannot observe.
    unobserved: Vec<Unnamed>,
    /// The tree's own edge for "no member runs", chosen by the mechanism: only a kernel tree whose
    /// kill landed has one. Its drain proves the tree empty ([`DrainEdge::proves_empty`]).
    edge: Option<DrainEdge<'a>>,
    root: RootEnd<'a>,
    /// The record of a kill that reached a member with no identity, which this wait ends
    /// ([`records_exits_in`](UnrootedWait::records_exits_in)).
    unidentified: Option<UnidentifiedKill>,
    /// The tree's record of what its kills left, which this wait takes each member out of as it settles it.
    /// `None` for a wait of no handle's tree.
    remainder: Option<&'a KillRemainder>,
    kernel: &'a dyn Kernel,
}

/// A member that a kernel tree listed before its kill: its identity, and on a cgroup leaf the cgroup id that placed it
/// there (`None` where `/proc` did, or the kernel gives no id). A check after the kill compares that id with the member's
/// id then, so that a member that has not moved is not walked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    not(target_os = "linux"),
    allow(dead_code, reason = "only a cgroup leaf places a member after its kill")
)]
pub(crate) struct Listed {
    pub(crate) id: ProcessId,
    pub(crate) seen: Option<u64>,
}

/// Something whose exit a kill could not observe. Each `why` is the whole error, naming what it is about.
#[derive(Debug)]
#[cfg_attr(
    not(target_os = "linux"),
    allow(dead_code, reason = "only a cgroup leaf places a member or the root after its kill")
)]
pub(crate) enum Unnamed {
    /// It has no identity to look for it by.
    Unobservable(Unobservable),
    /// A member listed before the kill, which could not be placed after it: a later call places it.
    Unplaced(UnplacedMember),
    /// The root, which could not be placed after the kill: a later call places it.
    Root(UnplacedRoot),
}

/// A member listed before a kill that landed, of which a call could not tell whether the kill reached it.
#[derive(Debug)]
pub(crate) struct UnplacedMember {
    pub(crate) member: Listed,
    pub(crate) why: Error,
    /// The open told only that something holds the member's number: the tree's edge settles it
    /// ([`Unobserved::held_back`]). It is no member to wait for: nothing showed that the kill reached it. It may have
    /// left the tree before the kill, and a wait that opened it later would not end while it runs.
    pub(crate) held_back: bool,
}

/// The root `pid`, of which a call could not tell whether a kill that landed reached it.
#[derive(Debug)]
pub(crate) struct UnplacedRoot {
    pub(crate) pid: u32,
    pub(crate) why: Error,
}

/// What no call can look for: the fields of the [`Error::Unassessable`] that each call answers.
#[derive(Debug, Clone)]
pub(crate) struct Unobservable {
    /// The member, whose identity could not be had. `None`: a listing that failed, or a member with no pid to name.
    pid: Option<u32>,
    detail: String,
    source: Option<Arc<Error>>,
}

/// Where a mechanism found, after a kill of it that landed, what the kill had left to place
/// ([`Contains::place`](crate::containment::Contains::place)).
#[derive(Debug, Default)]
pub(crate) struct Placing {
    /// The members the kill reached, or that have exited: a wait for one is for an exit already caused.
    pub(crate) reached: Vec<ProcessId>,
    /// The members of which the call could not tell whether the kill reached them.
    pub(crate) unplaced: Vec<UnplacedMember>,
    /// The root, if the call asked about it: `Ok`, it does not run (the kill reached it, or it has exited); else it is
    /// still to place.
    pub(crate) root: Option<Result<(), UnplacedRoot>>,
}

#[cfg(target_os = "linux")]
impl UnplacedMember {
    /// `member`, whose open or placement after the kill failed as `failure`.
    pub(crate) fn unopened(member: Listed, failure: OpenFailure) -> UnplacedMember {
        UnplacedMember {
            member,
            held_back: held_back(MemberName::Identity(member.id), &failure).is_some(),
            why: exit_unobserved(member.id.pid(), failure.into_open_error()),
        }
    }
}

impl Unnamed {
    /// The member `pid`, whose identity could not be had for `cause`.
    pub(crate) fn member(pid: u32, cause: Error) -> Unnamed {
        Unnamed::Unobservable(Unobservable {
            pid: Some(pid),
            detail: exit_unobserved_detail(pid),
            source: Some(Arc::new(cause)),
        })
    }

    /// A member, or a listing, with no pid to name: its error is an [`Error::Unassessable`] of `detail` and `source`.
    #[cfg(any(target_os = "linux", windows, test))]
    pub(crate) fn nameless(detail: String, source: Option<Arc<Error>>) -> Unnamed {
        Unnamed::Unobservable(Unobservable {
            pid: None,
            detail,
            source,
        })
    }

    /// The pid of the member or the root, where it has one.
    #[cfg(any(target_os = "linux", all(test, windows)))]
    pub(crate) fn pid(&self) -> Option<u32> {
        match self {
            Unnamed::Unobservable(what) => what.pid,
            Unnamed::Unplaced(unplaced) => Some(unplaced.member.id.pid()),
            Unnamed::Root(root) => Some(root.pid),
        }
    }

    /// The pid a wait that meets the same process again does not report again ([`Settled`]): none for one held back,
    /// which the tree's edge looks for.
    fn reported(&self) -> Option<u32> {
        match self {
            Unnamed::Unobservable(what) => what.pid,
            Unnamed::Unplaced(unplaced) => (!unplaced.held_back).then(|| unplaced.member.id.pid()),
            Unnamed::Root(root) => Some(root.pid),
        }
    }

    /// The error saying that the exit cannot be observed.
    pub(crate) fn into_why(self) -> Error {
        match self {
            Unnamed::Unobservable(Unobservable { detail, source, .. }) => Error::Unassessable { detail, source },
            Unnamed::Unplaced(unplaced) => unplaced.why,
            Unnamed::Root(root) => root.why,
        }
    }
}

/// What a kill's wait has settled when it waits on the tree's edge, which neither waits for nor reports
/// it again. Only a Job's edge reads it.
///
/// A snapshot entry with a readable identity is settled iff that identity is one of the `members`,
/// each of which the wait saw exit or reported (the root too, when its handle reads an identity). A member
/// whose open told nothing of who holds its number is neither ([`Unobserved::held_back`]), so the edge looks for it. An
/// entry whose identity cannot be read is settled iff its pid is one of the `reported`: the pid of a
/// member or the root whose wait failed, or of one the listing could not name. The pid of a member whose
/// exit was seen is never matched: it names another process now.
#[derive(Default)]
#[cfg_attr(
    not(windows),
    allow(dead_code, reason = "only a Job's edge reads what a wait settled")
)]
pub(crate) struct Settled {
    members: Vec<ProcessId>,
    reported: Vec<u32>,
}

#[cfg_attr(
    not(windows),
    allow(dead_code, reason = "only a Job's edge reads what a wait settled")
)]
impl Settled {
    pub(crate) fn new(members: Vec<ProcessId>, reported: Vec<u32>) -> Settled {
        Settled { members, reported }
    }

    /// Whether the member `id`, whose identity a snapshot read, is settled.
    pub(crate) fn covers_identity(&self, id: ProcessId) -> bool {
        self.members.contains(&id)
    }

    /// Whether the entry `pid`, whose identity a snapshot could not read, is settled.
    pub(crate) fn covers_unreadable(&self, pid: u32) -> bool {
        self.reported.contains(&pid)
    }
}

/// Whether a mechanism's kill reached the root, as what the kill sent shows it.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RootReach {
    /// Nothing the kill did shows that it reached the root, and it tried no send of the root's own.
    #[default]
    NotReached,
    /// A send that names the root, or one the root was found to have taken, reached it.
    Reached,
    /// The kill delivered nothing to the root, which had ended: it was seen exited, or its own send found it gone.
    Ended,
    /// The kill tried the root's own send, and it failed: the root refused it, or could not be opened, looked at or
    /// signalled. A kill tries that send once.
    SendFailed,
    /// Nothing shows it either way: the root's state or its place could not be read, and no send of its own was
    /// tried.
    #[cfg_attr(
        not(unix),
        allow(dead_code, reason = "only a Unix kill reads the root after its send")
    )]
    Unknown,
}

impl RootReach {
    /// Whether the kill leaves no root running: it reached it, or found it ended.
    pub(crate) fn landed(self) -> bool {
        matches!(self, RootReach::Reached | RootReach::Ended)
    }
}

/// What a [`KillWait`] does about the root, which its owner holds.
enum RootEnd<'a> {
    /// It is not waited for here, whether or not the mechanism's kill reached it: the tree records the reach
    /// ([`Tree::kill`](crate::containment::Tree::kill)), and a caller that holds its owner's handle waits
    /// through it for one that was reached ([`with_root`](KillWait::with_root)).
    NotWaited(RootReach),
    /// Its kill landed, and it is waited for through its owner's handle. `pid` is the root's, as its
    /// owner knows it, and `id` its identity, if its owner has one: a wait that ran out names it.
    Waited {
        os: &'a dyn OsProcess,
        pid: u32,
        id: Option<ProcessId>,
    },
}

impl<'a> TreeKill<'a> {
    /// A kill that did `outcome`, which reached no member yet. Its wait re-opens the members through
    /// `kernel`, the kernel of whatever made the kill.
    pub(crate) fn of(outcome: impl Into<TreeKillOutcome>, kernel: &'a dyn Kernel) -> TreeKill<'a> {
        TreeKill {
            report: KillReport::from(outcome.into()),
            wait: UnrootedWait::none(kernel),
        }
    }

    /// The kill reached `members`.
    pub(crate) fn reaching(mut self, members: impl IntoIterator<Item = impl Into<MemberName>>) -> TreeKill<'a> {
        self.wait.reaching(members);
        self
    }

    /// The kill's walk tried to kill each of `members`, by its identity, whatever that came to ([`KillReport`]).
    pub(crate) fn handling(mut self, members: Vec<ProcessId>) -> TreeKill<'a> {
        self.report = self.report.handling(members);
        self
    }

    /// The kill reached a member whose identity could not be had: `why`, an [`Error::Unassessable`], names it, and its
    /// exit cannot be observed.
    #[cfg(test)]
    pub(crate) fn unobserved(self, why: Error) -> TreeKill<'a> {
        let Error::Unassessable { detail, source } = why else {
            panic!("an exit that cannot be observed is an Unassessable: {why:?}");
        };
        self.missing(vec![Unnamed::nameless(detail, source)])
    }

    /// The kill could not observe `unnamed`.
    #[cfg(any(target_os = "linux", windows, test))]
    pub(crate) fn missing(mut self, unnamed: Vec<Unnamed>) -> TreeKill<'a> {
        self.wait.missing(unnamed);
        self
    }

    /// The kill of a tree the kernel names (a cgroup leaf, a Job Object), whose `members` were listed
    /// before it, as `sent` says it went. One that landed reached them and the tree's own `edge`, which
    /// sees a member forked after the listing. One that failed reached none of them: nothing is waited
    /// for, and the listing's `unobserved` failures are logged, not reported.
    #[cfg(any(target_os = "linux", windows))]
    pub(crate) fn listed(
        sent: TreeKillOutcome,
        members: Vec<ProcessId>,
        unobserved: Vec<Unnamed>,
        edge: DrainEdge<'a>,
        kernel: &'a dyn Kernel,
    ) -> TreeKill<'a> {
        if !matches!(sent, TreeKillOutcome::Ran(Ok(()))) {
            for unnamed in unobserved {
                log::debug!(
                    "the kill failed, so a member the listing could not name is not waited for: {report}",
                    report = crate::error::Report(&unnamed.into_why())
                );
            }
            return TreeKill::of(sent, kernel);
        }
        debug_assert!(
            edge.proves_empty(),
            "a kernel tree's edge does not prove the tree empty"
        );
        let mut kill = TreeKill::of(sent, kernel).reaching(members).missing(unobserved);
        kill.wait.wait.edge = Some(edge);
        kill
    }

    /// Records in `remainder` what the kill left, for a later call that waits. The kill's own wait takes out what it
    /// settles.
    pub(crate) fn recorded_in(mut self, remainder: &'a KillRemainder) -> TreeKill<'a> {
        let reached = self.wait.members().iter().filter_map(|member| member.identity());
        remainder.record(reached, &self.wait.wait.unobserved);
        self.wait.settles_in(remainder);
        self
    }

    /// Whether the mechanism's own kill reached the root.
    pub(crate) fn root_reach(mut self, reach: RootReach) -> TreeKill<'a> {
        self.wait.wait.root = RootEnd::NotWaited(reach);
        self
    }

    /// The last look of a kill given no handle on its root, whom nobody else asks: a root that the kill left, and that
    /// `exited` says has exited by now, is not left.
    pub(crate) fn looking_at_the_root(mut self, exited: impl FnOnce() -> bool) -> TreeKill<'a> {
        let TreeKillOutcome::Ran(Err(left)) = &mut self.report.outcome else {
            return self;
        };
        if left.root.is_none() || !exited() {
            return self;
        }
        if let Some(failure) = left.root.take() {
            log::debug!(
                "the root that the kill left has exited, so its failure is not reported: {report}",
                report = crate::error::Report(&*failure)
            );
        }
        if left.members.is_empty() {
            self.report.outcome = TreeKillOutcome::Ran(Ok(()));
        }
        self.root_reach(RootReach::Ended)
    }

    /// What the kill did, without its wait.
    #[cfg(test)]
    pub(crate) fn outcome(self) -> TreeKillOutcome {
        self.report.outcome
    }

    /// What the kill did, for its settlement, and the wait for what it reached, for a mechanism that names every member by its identity.
    /// A member named by its number is one whose exit cannot be observed, since there is no root to check:
    /// [`split_unrooted`](Self::split_unrooted) keeps it.
    pub(crate) fn split(self) -> (KillReport, KillWait<'a>) {
        (self.report, self.wait.without_root())
    }

    /// What the kill did, for its settlement, and what it reached, whose wait is made with the tree's root.
    pub(crate) fn split_unrooted(self) -> (KillReport, UnrootedWait<'a>) {
        (self.report, self.wait)
    }
}

impl<'a> UnrootedWait<'a> {
    /// A wait that names nothing yet; what it is given to wait for is re-opened through `kernel`.
    pub(crate) fn none(kernel: &'a dyn Kernel) -> UnrootedWait<'a> {
        UnrootedWait {
            members: Vec::new(),
            wait: KillWait::none(kernel),
        }
    }

    /// The wait over a tree an earlier kill of this handle settled as killed, which this call sent
    /// nothing to: what the tree's kills left, `earlier`, whose members it takes out of `remainder` as it settles them,
    /// and the tree's own `edge`, if it has one that proves the tree empty. The root is its owner's
    /// ([`with_root`](KillWait::with_root)).
    pub(crate) fn after_earlier_kill(
        edge: Option<DrainEdge<'a>>,
        earlier: Earlier,
        remainder: &'a KillRemainder,
        kernel: &'a dyn Kernel,
    ) -> UnrootedWait<'a> {
        let mut wait = UnrootedWait::none(kernel);
        wait.joining(earlier);
        wait.settles_in(remainder);
        debug_assert!(
            edge.as_ref().is_none_or(DrainEdge::proves_empty),
            "a kill waits for an edge that does not prove the tree empty"
        );
        wait.wait.edge = edge;
        wait
    }

    /// Adds `members` to the wait: those the kill's settlement killed, and those earlier kills reached,
    /// which may repeat ones already named.
    pub(crate) fn reaching(&mut self, members: impl IntoIterator<Item = impl Into<MemberName>>) {
        self.members.extend(members.into_iter().map(Into::into));
    }

    /// Adds `unnamed`, whose exit cannot be observed, to the answer.
    fn missing(&mut self, unnamed: Vec<Unnamed>) {
        self.wait.unobserved.extend(unnamed);
    }

    /// Adds what earlier kills of the tree left.
    pub(crate) fn joining(&mut self, earlier: Earlier) {
        self.reaching(earlier.reached);
        self.missing(earlier.unnamed);
    }

    /// The members a send or a re-kill reached, in the order they were reached.
    pub(crate) fn members(&self) -> &[MemberName] {
        &self.members
    }

    /// The wait ends `record` as soon as it has seen every member with no identity exit, whatever comes of the rest of
    /// what it waits for. One that did not see that records nothing.
    pub(crate) fn records_exits_in(&mut self, record: UnidentifiedKill) {
        self.wait.unidentified = Some(record);
    }

    /// The wait takes each member out of `remainder` at the moment it settles it, so a wait dropped or cut keeps what it
    /// saw.
    fn settles_in(&mut self, remainder: &'a KillRemainder) {
        self.wait.remainder = Some(remainder);
    }

    /// [`KillWait::root_reach`].
    pub(crate) fn root_reach(&self) -> RootReach {
        self.wait.root_reach()
    }

    /// The wait, for members in the group that `root` leads, which a wait for one named by its number checks through
    /// its handle.
    pub(crate) fn in_group_of(self, root: RootHandle<'a>) -> KillWait<'a> {
        let UnrootedWait { members, mut wait } = self;
        wait.members.extend(members.into_iter().map(|name| match name {
            MemberName::Identity(id) => Awaited::Identity(id),
            MemberName::InGroup { pid, pgid } => Awaited::InGroup { pid, pgid, root },
        }));
        wait
    }

    /// The wait for the members named by their identity; see [`TreeKill::split`].
    pub(crate) fn without_root(self) -> KillWait<'a> {
        let UnrootedWait { members, mut wait } = self;
        for name in members {
            match name {
                MemberName::Identity(id) => wait.members.push(Awaited::Identity(id)),
                MemberName::InGroup { pid, pgid } => {
                    let detail =
                        format!("pid {pid} is named by its number in process group {pgid}, whose root was not given");
                    wait.unobserved
                        .push(Unnamed::member(pid, Error::Unassessable { detail, source: None }));
                }
            }
        }
        wait
    }
}

impl Awaited<'_> {
    fn name(&self) -> MemberName {
        match *self {
            Awaited::Identity(id) => MemberName::Identity(id),
            Awaited::InGroup { pid, pgid, .. } => MemberName::InGroup { pid, pgid },
        }
    }
}

impl<'a> KillWait<'a> {
    /// A wait that names nothing yet; what it is given to wait for is re-opened through `kernel`.
    pub(crate) fn none(kernel: &'a dyn Kernel) -> KillWait<'a> {
        KillWait {
            members: Vec::new(),
            unobserved: Vec::new(),
            edge: None,
            root: RootEnd::NotWaited(RootReach::NotReached),
            unidentified: None,
            remainder: None,
            kernel,
        }
    }

    /// Adds `members` to the wait: those the kill's settlement killed, and those earlier kills reached,
    /// which may repeat ones already named.
    pub(crate) fn reaching(&mut self, members: impl IntoIterator<Item = ProcessId>) {
        self.members.extend(members.into_iter().map(Awaited::Identity));
    }

    /// The names of the members it waits for, in the order they were reached.
    #[cfg(test)]
    pub(crate) fn members(&self) -> Vec<MemberName> {
        self.members.iter().map(Awaited::name).collect()
    }

    /// Whether every member reached has exited by `until`: `false` only for a member still running at
    /// the final look at `until`, `true` for any look that cannot read (the unbounded
    /// [`wait`](Self::wait) meets that again).
    #[cfg(target_os = "macos")]
    pub(crate) fn members_exited_by(&self, until: Instant) -> bool {
        self.members
            .iter()
            .all(|&member| !matches!(wait_for(self.kernel, member, Some(until)), Ok(false)))
    }

    /// The members the kill reached whose exit cannot be observed, for a row that states what a
    /// mechanism could not name.
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn unobserved_for_test(&self) -> &[Unnamed] {
        &self.unobserved
    }

    /// Whether the mechanism's kill reached the root, as the mechanism reported it
    /// ([`TreeKill::root_reach`]). Read by the code that records it ([`Tree::kill`](crate::containment::Tree::kill)),
    /// and by a foreign `Process`'s walk, which has no record of its own.
    pub(crate) fn root_reach(&self) -> RootReach {
        match self.root {
            RootEnd::NotWaited(reach) => reach,
            RootEnd::Waited { .. } => RootReach::Reached,
        }
    }

    /// Whether the wait is for the root too ([`with_root`](Self::with_root)).
    #[cfg(test)]
    pub(crate) fn waits_for_root(&self) -> bool {
        matches!(self.root, RootEnd::Waited { .. })
    }

    /// Wait for the root, whose pid its owner knows as `pid` and whose identity is `id`, through its owner's
    /// handle if `landed`, whether its kill landed. A kill that did not land leaves what the mechanism recorded
    /// ([`TreeKill::root_reach`]) as it is.
    pub(crate) fn with_root(
        mut self,
        root: &'a dyn OsProcess,
        pid: u32,
        id: Option<ProcessId>,
        landed: bool,
    ) -> KillWait<'a> {
        if landed {
            self.root = RootEnd::Waited { os: root, pid, id };
        }
        self
    }

    /// Wait until every member reached has exited, then the root, then the tree's own edge. There is no deadline
    /// unless the call was given a timeout: `deadline` is that timeout's instant, `None` for ever.
    ///
    /// # Errors
    ///
    /// The first member whose exit could not be observed (a failed open or look is not an exit), as
    /// [`Error::Unassessable`] naming it, with the others whole below it ([`Error::with_peers`]), once
    /// every other member has been waited for. An open that told only that something holds the member's number is
    /// none once an edge that proves the tree empty has drained: it is logged at `debug`.
    ///
    /// [`Error::TimedOut`] when the deadline ran out with a member, the root or the tree's drain not seen
    /// to exit: `members` are the members and the root that were running at their final look, none for a
    /// drain edge, which names none, and the errors above are below it.
    pub(crate) fn wait(self, deadline: Option<Deadline>) -> Result<(), Error> {
        let KillWait {
            members,
            unobserved: unnamed,
            edge,
            root,
            unidentified,
            remainder,
            kernel,
        } = self;
        let by = deadline.and_then(|deadline| deadline.at_on(ClockKind::Real));
        let members: Vec<Awaited<'_>> = once_each(members).collect();
        let mut unseen = Unseen::new(unnamed, deadline.is_some(), &members, unidentified, remainder);
        for member in members {
            let name = member.name();
            unseen.after_member(name, wait_for(kernel, member, by));
        }
        if let RootEnd::Waited { os: root, pid, id } = root {
            let unsettled = unseen.after_root(pid, id, crate::os_process::drive::exited_until(root, by));
            settle_root(kernel, root, pid, unsettled, &mut unseen.settled);
        }
        if let Some(edge) = edge {
            // Every member reached is settled (it exited or was reported above, once) but the ones held back.
            let settled = std::mem::take(&mut unseen.settled);
            unseen.after_edge(edge.wait_past(by, &settled));
        }
        unseen.answer()
    }

    /// [`wait`](Self::wait), awaited: the same members in the same order, with no runtime thread
    /// blocked, and the same answer. Dropping the future stops the wait only; the kill was sent
    /// before it.
    #[cfg(feature = "tokio")]
    pub(crate) async fn wait_async(self, deadline: Option<Deadline>) -> Result<(), Error> {
        let KillWait {
            members,
            unobserved: unnamed,
            edge,
            root,
            unidentified,
            remainder,
            kernel,
        } = self;
        // A process is waited for on the clock its wait runs on, the tree's edge on tokio's.
        let by = deadline.and_then(|deadline| deadline.at_on(ClockKind::ASYNC_PROCESS_WAIT));
        let edge_by = deadline.and_then(|deadline| deadline.at_on(ClockKind::Tokio));
        let members: Vec<Awaited<'_>> = once_each(members).collect();
        let mut unseen = Unseen::new(unnamed, deadline.is_some(), &members, unidentified, remainder);
        for member in members {
            let name = member.name();
            unseen.after_member(name, wait_for_async(kernel, member, by).await);
        }
        if let RootEnd::Waited { os: root, pid, id } = root {
            let unsettled = unseen.after_root(pid, id, crate::tokio::drive::exited_until(root, by).await);
            settle_root(kernel, root, pid, unsettled, &mut unseen.settled);
        }
        if let Some(edge) = edge {
            let settled = std::mem::take(&mut unseen.settled);
            unseen.after_edge(edge.wait_async_past(edge_by, &settled).await);
        }
        unseen.answer()
    }
}

/// What a [`KillWait`] did not see happen: the failures of the exits it could not observe and, for a wait
/// that ran into its deadline, what was still running at the final look.
struct Unseen<'a> {
    /// The failures, in the order they were met.
    unobserved: Vec<Unobserved>,
    /// What the tree's edge neither waits for nor names again.
    settled: Settled,
    /// Whether the wait had a deadline to run into: one with none ends only on what it waits for.
    bounded: bool,
    /// The members and the root that were running when the deadline ran out, in the order waited for.
    running: Vec<ProcessId>,
    /// What the answer calls each member that was running then and has no identity, and the root if its owner
    /// knows none for it: by its pid.
    running_unidentified: Vec<String>,
    /// The tree's drain edge had not fired when the deadline ran out.
    drain_unseen: bool,
    /// How many of the members with no identity were not seen to exit. The last one's exit ends `unidentified`.
    unidentified_left: usize,
    /// The record of those members ([`UnrootedWait::records_exits_in`]).
    unidentified: Option<UnidentifiedKill>,
    /// The tree's record of what its kills left ([`UnrootedWait::settles_in`]).
    remainder: Option<&'a KillRemainder>,
}

/// An exit a wait could not observe.
struct Unobserved {
    why: Error,
    /// The member, when its open told only that something holds its number
    /// ([`OpenFailure::HolderHidden`](crate::os_process::OpenFailure::HolderHidden)): the tree's edge settles it. A
    /// drain shows that the holder is a stranger, or a member whose exit has begun, so `why` is dropped. With no edge,
    /// or no drain seen, `why` is a failure like any other.
    held_back: Option<ProcessId>,
}

impl From<Error> for Unobserved {
    fn from(why: Error) -> Unobserved {
        Unobserved { why, held_back: None }
    }
}

impl From<Unnamed> for Unobserved {
    fn from(unnamed: Unnamed) -> Unobserved {
        let held_back = match &unnamed {
            Unnamed::Unplaced(unplaced) if unplaced.held_back => Some(unplaced.member.id),
            _ => None,
        };
        Unobserved {
            why: unnamed.into_why(),
            held_back,
        }
    }
}

/// The member `name`, if `failure`, its open's, leaves it to the tree's edge ([`Unobserved::held_back`]).
fn held_back(name: MemberName, failure: &OpenFailure) -> Option<ProcessId> {
    match failure {
        OpenFailure::HolderHidden(_) => name.identity(),
        _ => None,
    }
}

impl<'a> Unseen<'a> {
    /// Before the wait for `members`, each named once.
    fn new(
        unnamed: Vec<Unnamed>,
        bounded: bool,
        members: &[Awaited<'_>],
        unidentified: Option<UnidentifiedKill>,
        remainder: Option<&'a KillRemainder>,
    ) -> Unseen<'a> {
        Unseen {
            settled: Settled::new(Vec::new(), unnamed.iter().filter_map(Unnamed::reported).collect()),
            unobserved: unnamed.into_iter().map(Unobserved::from).collect(),
            bounded,
            running: Vec::new(),
            running_unidentified: Vec::new(),
            drain_unseen: false,
            unidentified_left: members
                .iter()
                .filter(|member| member.name().identity().is_none())
                .count(),
            unidentified,
            remainder,
        }
    }

    /// The wait for the member `name` ended as `waited`. The tree's edge then neither waits for the member nor names it
    /// again ([`Settled`]), unless it is held back.
    fn after_member(&mut self, name: MemberName, waited: Result<bool, OpenFailure>) {
        let held_back = waited.as_ref().err().and_then(|failure| held_back(name, failure));
        if held_back.is_none() {
            self.settled.members.extend(name.identity());
            if !matches!(waited, Ok(true)) {
                self.settled.reported.push(name.pid());
            }
        }
        match waited {
            Ok(exited) => {
                self.exited_or_running(exited);
                match (name.identity(), exited) {
                    (Some(id), true) => self.settle(id),
                    (Some(id), false) => self.running.push(id),
                    (None, true) => self.unidentified_exited(),
                    (None, false) => self.running_unidentified.push(format!("pid {}", name.pid())),
                }
            }
            Err(why) => self.unobserved.push(Unobserved {
                why: exit_unobserved(name.pid(), why.into_open_error()),
                held_back,
            }),
        }
    }

    /// The member `id` is settled, so no later wait looks for it.
    fn settle(&self, id: ProcessId) {
        if let Some(remainder) = self.remainder {
            remainder.settle(id);
        }
    }

    /// A member with no identity was seen to exit.
    fn unidentified_exited(&mut self) {
        self.unidentified_left -= 1;
        if let (0, Some(record)) = (self.unidentified_left, &self.unidentified) {
            record.record_seen();
        }
    }

    /// The wait for the root, whose pid its owner knows as `pid` and whose identity as `id`, ended as `waited`.
    /// Whether the root is unsettled: its exit was not seen, or not observed.
    fn after_root(&mut self, pid: u32, id: Option<ProcessId>, waited: Result<bool, Error>) -> bool {
        match waited {
            Ok(exited) => {
                self.exited_or_running(exited);
                if !exited {
                    match id {
                        Some(id) => self.running.push(id),
                        None => self.running_unidentified.push(format!("the root, pid {pid},")),
                    }
                }
                !exited
            }
            Err(why) => {
                self.unobserved.push(root_unobserved(why).into());
                true
            }
        }
    }

    /// The tree's edge answered `waited`: `MembersRemain` is a drain not seen when the wait had a deadline,
    /// and no verdict when it had none ([`drained`]). A drain settles what was held back for it.
    fn after_edge(&mut self, waited: Result<TreeDrain, Error>) {
        match waited {
            Ok(TreeDrain::MembersRemain) if self.bounded => self.drain_unseen = true,
            waited => match waited.and_then(drained) {
                Ok(()) => self.settle_held_back(),
                Err(why) => self.unobserved.push(why.into()),
            },
        }
    }

    /// The tree drained, so each member held back has exited, or its exit has begun.
    fn settle_held_back(&mut self) {
        for Unobserved { why, held_back } in std::mem::take(&mut self.unobserved) {
            match held_back {
                Some(id) => {
                    log::debug!(
                        "the tree has drained, so whoever holds the number of its member pid {} is not waited for: {report}",
                        id.pid(),
                        report = crate::error::Report(&why)
                    );
                    self.settle(id);
                }
                None => self.unobserved.push(why.into()),
            }
        }
    }

    /// A wait that answered `exited`: one that did not exit is an answer only a wait with a deadline gives.
    fn exited_or_running(&self, exited: bool) {
        debug_assert!(exited || self.bounded, "a wait with no deadline ends only on an exit");
    }

    /// The answer: `Ok` when every exit was seen, [`Error::TimedOut`] when one was not, else the
    /// failures of the exits that could not be observed.
    fn answer(self) -> Result<(), Error> {
        let named = !self.running.is_empty() || !self.running_unidentified.is_empty();
        if !named && !self.drain_unseen {
            return answer_of(self.unobserved.into_iter().map(|unobserved| unobserved.why));
        }
        let detail = match (named, self.drain_unseen) {
            (true, true) => {
                "the call was waiting for the processes its kill reached to exit and for the tree to \
                             drain: it did not see the exit of the ones named, nor the tree's drain"
            }
            (true, false) => "the call was waiting for the processes its kill reached to exit",
            (false, _) => "the call was waiting for the killed tree to drain: the tree's drain was not seen",
        };
        let detail = self.running_unidentified.iter().fold(detail.to_owned(), |detail, who| {
            format!("{detail}; {who} was not seen to exit")
        });
        Err(Error::TimedOut {
            detail,
            members: self.running,
            source: None,
        }
        .with_peers(
            self.unobserved
                .into_iter()
                .map(|unobserved| std::sync::Arc::new(unobserved.why)),
        ))
    }
}

/// Settle the root, whose pid its owner gave as `pid`, once its wait ended: its identity, if its handle
/// can read one, is a settled member (it is matched by identity alone, never by its pid), and `pid` is
/// `reported` when the wait `failed` or ran out, so a snapshot entry for the root whose identity cannot be read is
/// not named again. A root whose identity cannot be read is logged at `warn`: what it would have
/// settled is lost, so a snapshot entry for it that reads an identity can be named a second time. Only a
/// Job's edge reads the settlement.
#[cfg(windows)]
fn settle_root(kernel: &dyn Kernel, root: &dyn OsProcess, pid: u32, failed: bool, settled: &mut Settled) {
    use std::os::windows::io::AsRawHandle as _;

    let raw = windows::Win32::Foundation::HANDLE(root.os_handle().as_raw_handle());
    if failed {
        settled.reported.push(pid);
    }
    match crate::identity::windows_identity_from_handle_result(kernel, raw, pid) {
        Ok(id) => settled.members.push(id),
        Err(e) => log::warn!(
            "the identity of the root, pid {pid}, cannot be read, so the drain's snapshot may name it again: \
             {report}",
            report = crate::error::Report(&e)
        ),
    }
}

/// Only a Job's edge reads the root's settlement ([`Settled`]).
#[cfg(not(windows))]
fn settle_root(_kernel: &dyn Kernel, _root: &dyn OsProcess, _pid: u32, _failed: bool, _settled: &mut Settled) {}

/// `members`, each one once, in the order they were reached.
fn once_each(members: Vec<Awaited<'_>>) -> impl Iterator<Item = Awaited<'_>> {
    let mut seen = HashSet::new();
    members.into_iter().filter(move |member| seen.insert(member.name()))
}

/// The detail of an error that has no words of its own for the exits it is about.
const EXITS_UNOBSERVED: &str = "the exit of the members a kill reached could not be observed";

/// The error of a wait that could not observe every exit: the first, with each other's whole error
/// below its variant ([`Error::with_peers`]). A first that is an [`Error::Io`] has no slot for them, so
/// it goes below an `Unassessable` with the others.
fn answer_of(unobserved: impl IntoIterator<Item = Error>) -> Result<(), Error> {
    let mut unobserved = unobserved.into_iter();
    let Some(first) = unobserved.next() else {
        return Ok(());
    };
    Err(first.with_peers_or_unassessable(|| EXITS_UNOBSERVED.to_owned(), unobserved.map(std::sync::Arc::new)))
}

fn root_unobserved(cause: Error) -> Error {
    Error::Unassessable {
        detail: "the root was killed, but its exit cannot be observed".to_owned(),
        source: Some(std::sync::Arc::new(cause)),
    }
}

/// What a wait for a tree's edge with no deadline comes to: `MembersRemain` is a verdict only of a
/// deadline's expiry, so one here says the edge did not hold, and the tree is not drained.
fn drained(verdict: TreeDrain) -> Result<(), Error> {
    match verdict {
        TreeDrain::AllMembersExited | TreeDrain::AllMarkersClosed => Ok(()),
        TreeDrain::MembersRemain => Err(Error::Unassessable {
            detail: "the tree's drain edge reported members remaining from a wait with no deadline".to_owned(),
            source: None,
        }),
    }
}

/// Wait for the member `id` to exit until `deadline` (`None`: for ever): re-open it by its identity,
/// wait on it, close it. `Ok(true)` is an exit, and so is a member that cannot be opened because it is
/// gone; `Ok(false)` is a member still running at the deadline's final look. One that cannot be opened for
/// another reason has not exited as far as anyone can tell: the error is that cause.
#[cfg(any(windows, all(test, target_os = "linux")))]
pub(crate) fn wait_for_member(kernel: &dyn Kernel, id: ProcessId, deadline: Option<Instant>) -> Result<bool, Error> {
    wait_for(kernel, Awaited::Identity(id), deadline).map_err(OpenFailure::into_open_error)
}

/// [`wait_for_member`] for a `member` that may be named by its number in a group. One no longer in that group is over,
/// as one that is gone is. The error is the open's own; a failed look at the opened process is
/// [`OpenFailure::Finished`].
fn wait_for(kernel: &dyn Kernel, member: Awaited<'_>, deadline: Option<Instant>) -> Result<bool, OpenFailure> {
    match open_member(kernel, member)? {
        Some(os) => Ok(crate::os_process::drive::exited_until(&*os, deadline)?),
        None => Ok(true),
    }
}

/// The process `member` names now, opened through `kernel`; `None` when it names none.
fn open_member<'k>(
    kernel: &'k dyn Kernel,
    member: Awaited<'_>,
) -> Result<Option<Box<dyn OsProcess + 'k>>, OpenFailure> {
    match member {
        Awaited::Identity(id) => crate::os_process::open_with(kernel, id),
        #[cfg(target_os = "linux")]
        Awaited::InGroup { pid, pgid, root } => open_by_number(kernel, pid, pgid, &root),
        #[cfg(not(target_os = "linux"))]
        Awaited::InGroup { .. } => unreachable!("only Linux names a member by its number"),
    }
}

/// The process that holds the number `pid` in group `pgid`, the group of `root`. `None` for a holder that has exited,
/// whatever the root shows: it is the member, or a stranger that took the number the member gave up.
///
/// For any other the root is checked after the open and its ask for the group: a check that holds then shows that the
/// group was the root's at the ask. One that shows the root's group empty shows the member gone; any other that fails
/// leaves the process unknown.
#[cfg(target_os = "linux")]
fn open_by_number<'k>(
    kernel: &'k dyn Kernel,
    pid: crate::identity::RawPid,
    pgid: i32,
    root: &RootHandle<'_>,
) -> Result<Option<Box<dyn OsProcess + 'k>>, OpenFailure> {
    use crate::containment::{check_number, NotItsGroup};

    let Some(os) = crate::os_process::open_in_group(kernel, pid, pgid)? else {
        return Ok(None);
    };
    match crate::os_process::has_exited(&*os) {
        Ok(true) => return Ok(None),
        Ok(false) => {}
        Err(look) => log::debug!(
            "pid {pid} could not be looked at, so the root says whether it may be a member of pgid {pgid}: {report}",
            report = crate::error::Report(&look)
        ),
    }
    match check_number(Some(root)) {
        Ok(()) => Ok(Some(os)),
        Err(why @ NotItsGroup::Empty) => {
            log::debug!("{why}, so pid {pid}, which its kill reached there, is gone");
            Ok(None)
        }
        Err(why) => Err(Error::Unassessable {
            detail: format!("{why}, so process group {pgid} may be another one, and pid {pid} another process"),
            source: why.cause(),
        }
        .into()),
    }
}

/// [`wait_for_member`], awaited. A Windows `deadline` is on the real clock.
#[cfg(all(feature = "tokio", windows))]
pub(crate) async fn wait_for_member_async(
    kernel: &dyn Kernel,
    id: ProcessId,
    deadline: Option<Instant>,
) -> Result<bool, Error> {
    wait_for_async(kernel, Awaited::Identity(id), deadline)
        .await
        .map_err(OpenFailure::into_open_error)
}

/// [`wait_for`], awaited.
#[cfg(feature = "tokio")]
async fn wait_for_async(
    kernel: &dyn Kernel,
    member: Awaited<'_>,
    deadline: Option<Instant>,
) -> Result<bool, OpenFailure> {
    match open_member(kernel, member)? {
        Some(os) => Ok(crate::tokio::drive::exited_until(&*os, deadline).await?),
        None => Ok(true),
    }
}

pub(crate) fn exit_unobserved(pid: u32, cause: Error) -> Error {
    Error::Unassessable {
        detail: exit_unobserved_detail(pid),
        source: Some(std::sync::Arc::new(cause)),
    }
}

fn exit_unobserved_detail(pid: u32) -> String {
    format!("pid {pid} was killed, but its exit cannot be observed")
}

/// [`exit_unobserved`] for a member whose open was refused, the cause the tests state.
#[cfg(test)]
pub(crate) fn refused_unobserved(pid: u32) -> Error {
    exit_unobserved(
        pid,
        Error::Unassessable {
            detail: "refused".to_owned(),
            source: None,
        },
    )
}

/// The call's answer once its wait has run: a call that failed answers as [`failure_after_wait`] says;
/// otherwise the wait's failure, if any, is the answer.
pub(crate) fn answer_after_wait(op: &str, answer: Result<(), Error>, waited: Result<(), Error>) -> Result<(), Error> {
    match answer {
        Ok(()) => waited,
        Err(failure) => Err(failure_after_wait(op, failure, waited)),
    }
}

/// A failed call's answer once its wait has run: a wait that ran out ([`Error::TimedOut`]) is the answer,
/// with `failure` below it; otherwise `failure` is the answer, over a wait that failed, whose error is
/// logged once, naming the call `op`.
pub(crate) fn failure_after_wait(op: &str, failure: Error, waited: Result<(), Error>) -> Error {
    match waited {
        Ok(()) => failure,
        Err(timed_out @ Error::TimedOut { .. }) => timed_out.with_peers([std::sync::Arc::new(failure)]),
        Err(waited) => {
            log_failed_wait(&format!("a failed {op}"), &waited);
            failure
        }
    }
}

/// Log the failed wait behind a failed answer, which stays the answer: the one place that policy's
/// log is written. `after` names the call that failed first. A wait that failed means a member's exit
/// was not seen, which the answer does not say, so it is a `warn`.
fn log_failed_wait(after: &str, waited: &Error) {
    log::warn!(
        "the wait after {after} also failed: {report}",
        report = crate::error::Report(waited)
    );
}

#[cfg(test)]
#[path = "tree_kill_tests.rs"]
mod tree_kill_tests;

// Only a cgroup leaf's and a Job's edge prove the tree empty.
#[cfg(all(test, any(windows, target_os = "linux")))]
#[path = "held_back_open_tests.rs"]
mod held_back_open_tests;
