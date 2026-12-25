//! What a contained tree is made of: the contract every way of naming a tree meets ([`Contains`]),
//! the closed set of them ([`Mechanism`]), and what a mechanism hands out: the end of its resource
//! (`Release`). Its drain edge is [`DrainEdge`].

use std::fmt;

use crate::containment::dispatch::Unkilled;
use crate::containment::drain_edge::DrainEdge;
use crate::containment::tree_kill::{Listed, Placing};
use crate::containment::treewalk::{Left, Sighting};
#[cfg(target_os = "linux")]
use crate::containment::TreeFreezer;
use crate::containment::{Containment, Root, TerminateOutcome, TreeKill, TreeStop};
use crate::error::Error;
use crate::identity::ProcessId;

/// What [`Contains::kill_left`] comes to.
pub(crate) struct KillLeftOutcome {
    /// What the kill's result comes to once the held members are answered.
    pub(crate) result: Result<(), Unkilled>,
    /// The members it leaves now.
    pub(crate) left: Vec<Left>,
    /// The held members it killed, which the kill's wait goes on to wait for.
    pub(crate) killed: Vec<ProcessId>,
}

/// [`Contains::kill_left`] of every mechanism but a tree walk: `result` as it is, with nothing held
/// and no held member killed. Only a tree walk leaves the root alone (the root's own death then
/// settles it).
pub(crate) fn nothing_held(result: Result<(), Unkilled>) -> KillLeftOutcome {
    debug_assert!(
        !matches!(&result, Err(left) if left.root.is_some()),
        "only a tree walk leaves the root alone"
    );
    KillLeftOutcome {
        result,
        left: Vec::new(),
        killed: Vec::new(),
    }
}

/// Windows: what [`Contains::member_ids`] names of a tree.
#[cfg(windows)]
#[derive(Debug, Default)]
pub(crate) struct Members {
    /// The members the mechanism named, by identity.
    pub(crate) named: Vec<ProcessId>,
    /// Each member, or pid that may be a member, it could not name, as the mechanism words it for a send.
    pub(crate) unnamed: Vec<Error>,
    /// Whether a tree walk made the listing and met a process it could not read
    /// ([`ProcessUnread`](crate::containment::UnvouchedKind::ProcessUnread)). A member a job could not name
    /// does not count: it is still in the job.
    pub(crate) unread: bool,
}

/// One way the OS names a process tree. Implemented by the mechanism types (`CgroupLeaf`, `JobHandle`,
/// `Group`, `Marker`, `Walker`) and by the test fake; a [`Tree`](crate::containment::Tree) holds one
/// as a [`Mechanism`] and asks it nothing about which it is.
pub(crate) trait Contains: fmt::Debug {
    /// Kill every member and return a [`TreeKill`] with the members reached and, for a kernel tree
    /// (a cgroup leaf, a Job Object) whose kill landed, its drain edge.
    /// A cgroup leaf and a Job Object list members first, which costs a pass over the tree; a caller
    /// that waits for none uses [`send_kill`](Self::send_kill). `root` is read right before each send
    /// by a mechanism that names its tree by the root's pid, which decides from it what to send; the
    /// outcome says what was skipped and why ([`Skip`](crate::containment::Skip)). Others ignore it.
    ///
    /// What `Ok` says depends on how the mechanism names the tree:
    ///
    /// - A cgroup leaf and a Job Object name it in the kernel: `Ok` says the kernel killed every
    ///   member, however it was spawned. The members the kernel listed before the kill are waited for
    ///   by identity, and then the tree's edge. A member forked after the listing is not
    ///   seen by the first, and the edge waits for it only until it leaves the kernel's list. A kill
    ///   that fails names nothing: a member it did not kill is not waited for.
    /// - A process group or session, and an fd marker, name it by a number or a pipe: `Ok` says every
    ///   member they list or find holding it was reached. A member outside it (one that left the
    ///   group), or on Linux one the host tells nothing of (`hidepid=2` or `4`, or a security policy), is not.
    /// - A tree walk names it by parentage: `Ok` says every descendant of the root at the walk's
    ///   snapshot was killed. A process already reparented away from the root (an orphan), or one the
    ///   snapshot did not list, is not a descendant to it and is not killed. A descendant it left
    ///   running is a [`Error::MemberNotKilled`], and the
    ///   `kill_tree` that returns them returns an [`Error::MembersLeft`].
    fn kill(&self, root: Option<&dyn Root>) -> TreeKill<'_>;

    /// [`kill`](Self::kill) for a caller that waits for nothing: the kill is sent, and what it reached is
    /// returned as `kill` names it, the root included ([`TreeKill::root_reach`]). Never waits. Only a
    /// cgroup leaf and a Job Object, whose `kill` reads the tree before the kill, override it: they send
    /// the bare kill their `kill` then sends, name no member, and say whether it reached the root.
    fn send_kill(&self, root: Option<&dyn Root>) -> TreeKill<'_> {
        self.kill(root)
    }

    /// Places `members`, which a kill of this mechanism that landed had listed, and `root` if it is given: each is
    /// opened and asked where it is, once. For a call after the kill's own, which could not place them. One outside the
    /// tree by then may have been moved out since the kill reached it, so it is placed only once it has exited. It sends
    /// nothing and waits for nothing. Only a cgroup leaf has a place to read.
    fn place(&self, members: Vec<Listed>, root: Option<&dyn Root>) -> Placing {
        debug_assert!(
            members.is_empty() && root.is_none(),
            "only a cgroup leaf leaves something to place"
        );
        Placing::default()
    }

    /// What a kill's `result` comes to once the held members it did not handle (`left`, which only a tree
    /// walk holds) are answered, the members it leaves now, and the ones of `left` it killed: the tree's
    /// settlement calls it for every kill, under its one lock
    /// ([`TreeKilled::settle`](crate::containment::TreeKilled::settle)). A tree walk kills by identity the
    /// ones it read ([`with_earlier`](crate::containment::treewalk::with_earlier)).
    /// Default: [`nothing_held`].
    fn kill_left(&self, result: Result<(), Unkilled>, left: Vec<Left>) -> KillLeftOutcome {
        debug_assert!(left.is_empty(), "only a tree walk holds members");
        nothing_held(result)
    }

    /// What a call that kills nothing still owes of the members an earlier kill left (`held`, which
    /// only a tree walk holds), read through the mechanism's own kernel
    /// ([`refused_still`](crate::containment::treewalk::refused_still)).
    fn refused_still(&self, held: &[Left]) -> Vec<Error> {
        debug_assert!(
            !held.iter().any(Left::is_refused),
            "only a tree walk holds a member an earlier kill refused"
        );
        Vec::new()
    }

    /// The cooperative stop `how` to every member it names, as [`send_kill`](Self::send_kill) decides
    /// it from `root`: on Unix the signal `how` carries; on Windows nothing is sent here, for the
    /// caller's stop function already made its send (the `CTRL_BREAK` to the root's group `pid`, a
    /// console event through the proxy, `WM_CLOSE` to the members' windows) and `how` carries the
    /// answer of that send, which the mechanism takes with the rest of its bookkeeping. Signal-only.
    /// Beside the outcome, what the walk that made it saw, which the tree keeps
    /// ([`Tree::terminate`](crate::containment::Tree::terminate)): [`Sighting::Nothing`] for a mechanism with
    /// no walk, and for the macOS fd marker, which walks but keeps nothing.
    fn send_terminate(&self, pid: u32, root: Option<&dyn Root>, how: TreeStop) -> (TerminateOutcome, Sighting);

    /// Whether its cooperative stop walks the tree and lists the members. The tree then holds its claim over the
    /// walk, the sends and the record ([`Tree::terminate`](crate::containment::Tree::terminate)).
    fn stop_walks(&self) -> bool {
        false
    }

    /// Windows: the members of the tree other than the root `root`, as the mechanism names them, for a
    /// send that must reach each member by itself (`WM_CLOSE` to its windows), and each member it could not
    /// name ([`Members`]). The root is the send's own to ask, by the handle that holds it, so it is neither
    /// named nor counted as a member that could not be named. It sends nothing and logs nothing: the send
    /// answers for each member it could not name. The error is a listing that could not be made. A Job
    /// Object lists its job, a tree walk walks from its root's identity, which the walk holds: a root whose
    /// pid names another process names no member, and a root that has exited and is held still anchors
    /// the walk.
    #[cfg(windows)]
    fn member_ids(&self, root: u32) -> Result<Members, Error>;

    /// The tree's own kernel edge for "no member runs" (a cgroup's `populated`, a job's process
    /// list, a marker pipe's EOF); `None` for a group, a session and a walk.
    fn drain_edge(&self) -> Option<DrainEdge<'_>>;

    /// Linux: what freezes the tree for one cooperative send, so that no member forks between the listing
    /// and its signal: a cgroup leaf's `cgroup.freeze`. Lent without acting; `None` for a mechanism that
    /// cannot freeze its tree.
    #[cfg(target_os = "linux")]
    fn tree_freezer(&self) -> Option<TreeFreezer<'_>> {
        None
    }

    /// The kernel the waits of this mechanism's kills re-open what they reached through
    /// ([`TreeKill`]), for a wait the tree makes with no kill of its own (over a tree already killed).
    fn kernel(&self) -> &dyn crate::identity::Kernel;

    /// What [`Child::containment`](crate::Child::containment) reports.
    fn kind(&self) -> Containment;

    /// Neutralize the resource's own kill on drop (`detach`, `kill_on_drop(false)`): a Job Object's
    /// `KILL_ON_JOB_CLOSE`, a cgroup leaf's `Drop` kill. `Ok` where there is none; only a Job's can
    /// fail (the OS refuses `SetInformationJobObject`), and the resource is then still armed.
    fn disarm(&self) -> std::io::Result<()>;

    /// Windows: whether closing the resource it owns ends every member still in it, while not
    /// [disarmed](Self::disarm): a Job Object's close does (`KILL_ON_JOB_CLOSE`). A tree walk owns
    /// no resource.
    #[cfg(windows)]
    fn close_ends_members(&self) -> bool;

    /// Whether a kill sent through it would reach `pid` (which `pidfd` names, when there is one)
    /// whatever its credentials: only a cgroup's `cgroup.kill` does, and only while `pid` is in it. A
    /// signal to a group or to walked members is subject to the kernel's permission check, so it is
    /// `false` for every other mechanism. `pid` must be this process's unreaped child, so its number
    /// is not reused.
    #[cfg(unix)]
    fn would_reach(&self, pid: u32, pidfd: Option<std::os::fd::BorrowedFd<'_>>) -> Result<bool, crate::error::Error>;

    /// Whether a kill through it has landed and reached `child` (see
    /// [`Reach`](crate::child::owned::teardown::Reach)): only then does the child's exit follow, so
    /// only then may it be waited for. `false` for every mechanism whose kill is subject to the kernel's
    /// permission check; an error where the child cannot be placed.
    #[cfg(unix)]
    fn reached(&self, child: &crate::child::owned::OwnedChild) -> Result<bool, crate::error::Error>;

    /// The end of the resource it owns, which the caller's wait over the [`Release`] completes: a cgroup
    /// leaf is killed through, drained and removed, and its release owns the leaf (`None`); a marker's
    /// release closes its read end (`None`). A mechanism that owns no resource a release ends is given
    /// back (`Some(self)`), so the tree that held it still asks it, as a walk's settlement does.
    #[cfg(unix)]
    #[must_use = "the resource is released only by its wait"]
    fn release(self) -> (Release, Option<Self>)
    where
        Self: Sized;

    /// The steps of [`release`](Self::release) that a caller can await instead of block on, taken with
    /// the resource left where it is: only a cgroup leaf has any. `None` for every other mechanism.
    #[cfg(all(feature = "tokio", target_os = "linux"))]
    fn awaitable_release(&self) -> Option<AwaitableRelease<'_>>;
}

/// The awaitable steps of a mechanism's release ([`Contains::awaitable_release`]): a cgroup leaf's
/// first step and its drain (see
/// [`CgroupLeaf::step_and_await_drain`](crate::containment::cgroup::CgroupLeaf::step_and_await_drain)).
#[cfg(all(feature = "tokio", target_os = "linux"))]
pub(crate) struct AwaitableRelease<'a> {
    leaf: &'a crate::containment::cgroup::CgroupLeaf,
}

#[cfg(all(feature = "tokio", target_os = "linux"))]
impl<'a> AwaitableRelease<'a> {
    pub(crate) fn of_leaf(leaf: &'a crate::containment::cgroup::CgroupLeaf) -> AwaitableRelease<'a> {
        AwaitableRelease { leaf }
    }

    /// Take the steps. A future dropped mid-await leaves the rest to the resource's release. `child`
    /// names it in debug lines. Returns the leaf's kill that the steps made and the kernel refused, which
    /// nothing else reports.
    pub(crate) async fn wait(&self, child: u32) -> Option<std::sync::Arc<crate::error::Error>> {
        self.leaf.step_and_await_drain(child).await
    }
}

/// The closed set of mechanisms a [`Tree`](crate::containment::Tree) is contained by, each variant
/// cfg'd as its mechanism is. Only `impl Contains for Mechanism` and the tree's `_for_test` accessors
/// match on it; everything else goes through [`Contains`].
#[derive(Debug)]
#[cfg_attr(
    test,
    allow(
        clippy::large_enum_variant,
        reason = "only the test build's `Fake`, a table of stated answers, is large"
    )
)]
pub(crate) enum Mechanism {
    /// Linux cgroup v2 leaf + `cgroup.kill`.
    #[cfg(target_os = "linux")]
    Cgroup(crate::containment::cgroup::CgroupLeaf),
    /// Windows Job Object + `KILL_ON_JOB_CLOSE`.
    #[cfg(windows)]
    Job(crate::containment::windows::JobHandle),
    /// A Unix process group or session, named by the root's pid.
    #[cfg(unix)]
    Group(crate::containment::unix::Group),
    /// macOS inherited-fd marker: membership survives `setsid`, `setpgid`, reparenting and `exec`.
    /// Owns the supervisor's read end of the marker pipe, which keeps the pipe's kernel identity
    /// from being re-issued, plus, when the mode created one, the pgid.
    #[cfg(target_os = "macos")]
    Marker(crate::containment::fdmarker::Marker),
    /// Identity-aware tree-walk teardown (cross-platform): the root's identity is re-enumerated and
    /// killed by identity at teardown. The universal fallback, and selectable on every OS.
    Walk(crate::containment::treewalk::Walker),
    /// A table of stated answers, for the tests of what consumes a tree.
    #[cfg(test)]
    Fake(crate::containment::fake::FakeContains),
}

impl Contains for Mechanism {
    fn kill(&self, root: Option<&dyn Root>) -> TreeKill<'_> {
        match self {
            #[cfg(target_os = "linux")]
            Mechanism::Cgroup(m) => m.kill(root),
            #[cfg(windows)]
            Mechanism::Job(m) => m.kill(root),
            #[cfg(unix)]
            Mechanism::Group(m) => m.kill(root),
            #[cfg(target_os = "macos")]
            Mechanism::Marker(m) => m.kill(root),
            Mechanism::Walk(m) => m.kill(root),
            #[cfg(test)]
            Mechanism::Fake(m) => m.kill(root),
        }
    }

    fn send_kill(&self, root: Option<&dyn Root>) -> TreeKill<'_> {
        match self {
            #[cfg(target_os = "linux")]
            Mechanism::Cgroup(m) => m.send_kill(root),
            #[cfg(windows)]
            Mechanism::Job(m) => m.send_kill(root),
            #[cfg(unix)]
            Mechanism::Group(m) => m.send_kill(root),
            #[cfg(target_os = "macos")]
            Mechanism::Marker(m) => m.send_kill(root),
            Mechanism::Walk(m) => m.send_kill(root),
            #[cfg(test)]
            Mechanism::Fake(m) => m.send_kill(root),
        }
    }

    fn place(&self, members: Vec<Listed>, root: Option<&dyn Root>) -> Placing {
        match self {
            #[cfg(target_os = "linux")]
            Mechanism::Cgroup(m) => m.place(members, root),
            #[cfg(windows)]
            Mechanism::Job(m) => m.place(members, root),
            #[cfg(unix)]
            Mechanism::Group(m) => m.place(members, root),
            #[cfg(target_os = "macos")]
            Mechanism::Marker(m) => m.place(members, root),
            Mechanism::Walk(m) => m.place(members, root),
            #[cfg(test)]
            Mechanism::Fake(m) => m.place(members, root),
        }
    }

    fn kill_left(&self, result: Result<(), Unkilled>, left: Vec<Left>) -> KillLeftOutcome {
        match self {
            #[cfg(target_os = "linux")]
            Mechanism::Cgroup(m) => m.kill_left(result, left),
            #[cfg(windows)]
            Mechanism::Job(m) => m.kill_left(result, left),
            #[cfg(unix)]
            Mechanism::Group(m) => m.kill_left(result, left),
            #[cfg(target_os = "macos")]
            Mechanism::Marker(m) => m.kill_left(result, left),
            Mechanism::Walk(m) => m.kill_left(result, left),
            #[cfg(test)]
            Mechanism::Fake(m) => m.kill_left(result, left),
        }
    }

    fn refused_still(&self, held: &[Left]) -> Vec<Error> {
        match self {
            #[cfg(target_os = "linux")]
            Mechanism::Cgroup(m) => m.refused_still(held),
            #[cfg(windows)]
            Mechanism::Job(m) => m.refused_still(held),
            #[cfg(unix)]
            Mechanism::Group(m) => m.refused_still(held),
            #[cfg(target_os = "macos")]
            Mechanism::Marker(m) => m.refused_still(held),
            Mechanism::Walk(m) => m.refused_still(held),
            #[cfg(test)]
            Mechanism::Fake(m) => m.refused_still(held),
        }
    }

    fn send_terminate(&self, pid: u32, root: Option<&dyn Root>, how: TreeStop) -> (TerminateOutcome, Sighting) {
        match self {
            #[cfg(target_os = "linux")]
            Mechanism::Cgroup(m) => m.send_terminate(pid, root, how),
            #[cfg(windows)]
            Mechanism::Job(m) => m.send_terminate(pid, root, how),
            #[cfg(unix)]
            Mechanism::Group(m) => m.send_terminate(pid, root, how),
            #[cfg(target_os = "macos")]
            Mechanism::Marker(m) => m.send_terminate(pid, root, how),
            Mechanism::Walk(m) => m.send_terminate(pid, root, how),
            #[cfg(test)]
            Mechanism::Fake(m) => m.send_terminate(pid, root, how),
        }
    }

    fn stop_walks(&self) -> bool {
        match self {
            #[cfg(target_os = "linux")]
            Mechanism::Cgroup(m) => m.stop_walks(),
            #[cfg(windows)]
            Mechanism::Job(m) => m.stop_walks(),
            #[cfg(unix)]
            Mechanism::Group(m) => m.stop_walks(),
            #[cfg(target_os = "macos")]
            Mechanism::Marker(m) => m.stop_walks(),
            Mechanism::Walk(m) => m.stop_walks(),
            #[cfg(test)]
            Mechanism::Fake(m) => m.stop_walks(),
        }
    }

    #[cfg(windows)]
    fn member_ids(&self, root: u32) -> Result<Members, Error> {
        match self {
            Mechanism::Job(m) => m.member_ids(root),
            Mechanism::Walk(m) => m.member_ids(root),
            #[cfg(test)]
            Mechanism::Fake(m) => m.member_ids(root),
        }
    }

    fn drain_edge(&self) -> Option<DrainEdge<'_>> {
        match self {
            #[cfg(target_os = "linux")]
            Mechanism::Cgroup(m) => m.drain_edge(),
            #[cfg(windows)]
            Mechanism::Job(m) => m.drain_edge(),
            #[cfg(unix)]
            Mechanism::Group(m) => m.drain_edge(),
            #[cfg(target_os = "macos")]
            Mechanism::Marker(m) => m.drain_edge(),
            Mechanism::Walk(m) => m.drain_edge(),
            #[cfg(test)]
            Mechanism::Fake(m) => m.drain_edge(),
        }
    }

    #[cfg(target_os = "linux")]
    fn tree_freezer(&self) -> Option<TreeFreezer<'_>> {
        match self {
            Mechanism::Cgroup(m) => m.tree_freezer(),
            Mechanism::Group(m) => m.tree_freezer(),
            Mechanism::Walk(m) => m.tree_freezer(),
            #[cfg(test)]
            Mechanism::Fake(m) => m.tree_freezer(),
        }
    }

    fn kernel(&self) -> &dyn crate::identity::Kernel {
        match self {
            #[cfg(target_os = "linux")]
            Mechanism::Cgroup(m) => m.kernel(),
            #[cfg(windows)]
            Mechanism::Job(m) => m.kernel(),
            #[cfg(unix)]
            Mechanism::Group(m) => m.kernel(),
            #[cfg(target_os = "macos")]
            Mechanism::Marker(m) => m.kernel(),
            Mechanism::Walk(m) => m.kernel(),
            #[cfg(test)]
            Mechanism::Fake(m) => m.kernel(),
        }
    }

    fn kind(&self) -> Containment {
        match self {
            #[cfg(target_os = "linux")]
            Mechanism::Cgroup(m) => m.kind(),
            #[cfg(windows)]
            Mechanism::Job(m) => m.kind(),
            #[cfg(unix)]
            Mechanism::Group(m) => m.kind(),
            #[cfg(target_os = "macos")]
            Mechanism::Marker(m) => m.kind(),
            Mechanism::Walk(m) => m.kind(),
            #[cfg(test)]
            Mechanism::Fake(m) => m.kind(),
        }
    }

    fn disarm(&self) -> std::io::Result<()> {
        match self {
            #[cfg(target_os = "linux")]
            Mechanism::Cgroup(m) => Contains::disarm(m),
            #[cfg(windows)]
            Mechanism::Job(m) => Contains::disarm(m),
            #[cfg(unix)]
            Mechanism::Group(m) => m.disarm(),
            #[cfg(target_os = "macos")]
            Mechanism::Marker(m) => m.disarm(),
            Mechanism::Walk(m) => m.disarm(),
            #[cfg(test)]
            Mechanism::Fake(m) => m.disarm(),
        }
    }

    #[cfg(windows)]
    fn close_ends_members(&self) -> bool {
        match self {
            Mechanism::Job(m) => m.close_ends_members(),
            Mechanism::Walk(m) => m.close_ends_members(),
            #[cfg(test)]
            Mechanism::Fake(m) => m.close_ends_members(),
        }
    }

    #[cfg(unix)]
    fn would_reach(&self, pid: u32, pidfd: Option<std::os::fd::BorrowedFd<'_>>) -> Result<bool, crate::error::Error> {
        match self {
            #[cfg(target_os = "linux")]
            Mechanism::Cgroup(m) => m.would_reach(pid, pidfd),
            Mechanism::Group(m) => m.would_reach(pid, pidfd),
            #[cfg(target_os = "macos")]
            Mechanism::Marker(m) => m.would_reach(pid, pidfd),
            Mechanism::Walk(m) => m.would_reach(pid, pidfd),
            #[cfg(test)]
            Mechanism::Fake(m) => m.would_reach(pid, pidfd),
        }
    }

    #[cfg(unix)]
    fn reached(&self, child: &crate::child::owned::OwnedChild) -> Result<bool, crate::error::Error> {
        match self {
            #[cfg(target_os = "linux")]
            Mechanism::Cgroup(m) => m.reached(child),
            Mechanism::Group(m) => m.reached(child),
            #[cfg(target_os = "macos")]
            Mechanism::Marker(m) => m.reached(child),
            Mechanism::Walk(m) => m.reached(child),
            #[cfg(test)]
            Mechanism::Fake(m) => m.reached(child),
        }
    }

    #[cfg(unix)]
    fn release(self) -> (Release, Option<Mechanism>) {
        match self {
            #[cfg(target_os = "linux")]
            Mechanism::Cgroup(m) => {
                let (release, kept) = m.release();
                (release, kept.map(Mechanism::Cgroup))
            }
            Mechanism::Group(m) => {
                let (release, kept) = m.release();
                (release, kept.map(Mechanism::Group))
            }
            #[cfg(target_os = "macos")]
            Mechanism::Marker(m) => {
                let (release, kept) = m.release();
                (release, kept.map(Mechanism::Marker))
            }
            Mechanism::Walk(m) => {
                let (release, kept) = m.release();
                (release, kept.map(Mechanism::Walk))
            }
            #[cfg(test)]
            Mechanism::Fake(m) => {
                let (release, kept) = m.release();
                (release, kept.map(Mechanism::Fake))
            }
        }
    }

    #[cfg(all(feature = "tokio", target_os = "linux"))]
    fn awaitable_release(&self) -> Option<AwaitableRelease<'_>> {
        match self {
            Mechanism::Cgroup(m) => m.awaitable_release(),
            Mechanism::Group(m) => m.awaitable_release(),
            Mechanism::Walk(m) => m.awaitable_release(),
            #[cfg(test)]
            Mechanism::Fake(m) => m.awaitable_release(),
        }
    }
}

/// What places an elevation front once its leaf is gone: the leaf's subtree, or why it could not be
/// read. Linux only; elsewhere there is no leaf to read.
#[cfg(unix)]
pub(crate) struct FrontReach(
    #[cfg(target_os = "linux")] pub(crate) Result<Option<crate::containment::cgroup::Subtree>, crate::error::Error>,
);

#[cfg(unix)]
impl FrontReach {
    /// The reach of a front in no leaf.
    pub(crate) fn none() -> FrontReach {
        #[cfg(target_os = "linux")]
        {
            FrontReach(Ok(None))
        }
        #[cfg(not(target_os = "linux"))]
        {
            FrontReach()
        }
    }

    /// Makes `look` with this reach, as
    /// [`begin_look_at_front`](crate::child::owned::OwnedChild::begin_look_at_front) takes it.
    pub(crate) fn look<T>(
        self,
        look: impl FnOnce(Result<Option<&dyn crate::child::owned::teardown::Reach>, crate::error::Error>) -> T,
    ) -> T {
        #[cfg(target_os = "linux")]
        return match &self.0 {
            Ok(subtree) => look(Ok(subtree.as_ref().map(|subtree| subtree as _))),
            Err(_) => look(self.0.map(|_| None)),
        };
        #[cfg(not(target_os = "linux"))]
        look(Ok(None))
    }
}

/// The end of a mechanism's resource, which [`wait`](Self::wait) completes: a cgroup
/// leaf is killed through, drained and removed. [`front_reach`](Self::front_reach) reads what places
/// an elevation front before that, since the first step may remove the leaf.
#[cfg(unix)]
#[must_use = "the resource is released only by its wait"]
pub(crate) struct Release {
    held: Held,
}

/// The resource a [`Release`] owns until its wait ends it.
#[cfg(unix)]
enum Held {
    Nothing,
    #[cfg(target_os = "linux")]
    Leaf(crate::containment::cgroup::CgroupLeaf),
}

#[cfg(unix)]
impl Release {
    /// The release of a mechanism that owns nothing a wait ends.
    pub(crate) fn nothing() -> Release {
        Release { held: Held::Nothing }
    }

    /// The release of a cgroup leaf.
    #[cfg(target_os = "linux")]
    pub(crate) fn leaf(leaf: crate::containment::cgroup::CgroupLeaf) -> Release {
        Release { held: Held::Leaf(leaf) }
    }

    /// What places an elevation front once the resource is gone, read now: only a caller that looks
    /// at a front asks, and it asks before the first step of the teardown.
    pub(crate) fn front_reach(&self) -> FrontReach {
        match &self.held {
            Held::Nothing => FrontReach::none(),
            #[cfg(target_os = "linux")]
            Held::Leaf(leaf) => FrontReach(leaf.subtree().map(Some)),
        }
    }

    /// End the resource: a cgroup leaf is killed through if it is armed and occupied, drained
    /// (blocking, warned past the leaf's threshold) and removed. After `wait_async`
    /// it finds nothing left to wait for. It has no deadline: no caller needs one yet. Returns the
    /// refusal of the kill that this made, which nothing else reports.
    #[must_use = "nothing else reports the refused kill"]
    pub(crate) fn wait(self) -> Option<std::sync::Arc<crate::error::Error>> {
        match self.held {
            Held::Nothing => None,
            #[cfg(target_os = "linux")]
            Held::Leaf(leaf) => leaf.tear_down_answering(),
        }
    }

    /// The awaitable steps of [`wait`](Self::wait), through the resource's
    /// `awaitable_release`; a future dropped mid-await leaves the rest
    /// to `wait`. `child` names it in debug lines. Returns the resource's kill that the steps made and the
    /// kernel refused, which nothing else reports.
    #[cfg(feature = "tokio")]
    #[cfg_attr(
        not(target_os = "linux"),
        allow(unused_variables, reason = "only a Linux cgroup leaf has steps to await")
    )]
    pub(crate) async fn wait_async(&self, child: u32) -> Option<std::sync::Arc<crate::error::Error>> {
        #[cfg(target_os = "linux")]
        if let Held::Leaf(leaf) = &self.held {
            return leaf
                .awaitable_release()
                .expect("a cgroup leaf always has awaitable steps")
                .wait(child)
                .await;
        }
        None
    }
}
