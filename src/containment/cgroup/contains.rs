//! The cgroup leaf as a mechanism: `cgroup.kill` names the tree in the kernel.

use std::os::fd::BorrowedFd;
#[cfg(feature = "tokio")]
use std::sync::Arc;

use super::{CgroupLeaf, PlacedIn};
use crate::child::owned::teardown::Reach;
use crate::containment::dispatch::{TreeKillOutcome, Unkilled};
use crate::containment::drain_edge::DrainEdge;
#[cfg(feature = "tokio")]
use crate::containment::mechanism::AwaitableRelease;
use crate::containment::mechanism::{Contains, Release};
use crate::containment::tree_kill::{Listed, Placing, Unnamed};
use crate::containment::treewalk::Sighting;
use crate::containment::{Containment, Root, TerminateOutcome, TreeFreezer, TreeKill, TreeStop};

// The leaf's `Debug` hides its path; `subject` names it.
impl std::fmt::Debug for CgroupLeaf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CgroupLeaf").finish_non_exhaustive()
    }
}

impl CgroupLeaf {
    /// The `cgroup.kill` that [`kill`](Contains::kill) and [`send_kill`](Contains::send_kill) send.
    fn bare_kill(&self) -> TreeKillOutcome {
        TreeKillOutcome::Ran(self.hard_kill().map_err(Unkilled::from))
    }

    /// The steps of the leaf's drop that can be awaited instead of blocked on: its first step, the
    /// one its drop takes first ([`remove_else_kill`](Self::remove_else_kill)), then the drain a
    /// landed kill bounds, so that the drop finds it drained. A drain that cannot be watched is left
    /// to the drop. The leaf stays where it is, so a future dropped mid-await leaves the whole of the
    /// teardown to the drop. `child` is the child's pid, which names it in the debug lines.
    ///
    /// Returns the refusal of the leaf's `cgroup.kill` if this step wrote it, for the caller to report: the
    /// leaf's drop does not repeat it. A refused kill bounds no drain, so nothing is awaited after it.
    #[cfg(feature = "tokio")]
    pub(crate) async fn step_and_await_drain(&self, child: u32) -> Option<Arc<crate::error::Error>> {
        // An earlier write's refusal was answered to its caller.
        let answered = self.kill.answer().is_some();
        let mut refused = None;
        // The leaf's drop finishes from here and reports what remains. A leaf that is occupied is the
        // expected failure; one already gone is proof of a drain. Any other failure (EACCES, EIO) is the
        // environment's, so it is logged, never asserted.
        if let Err(super::RemovalFailure { rmdir: e, refused_kill }) = self.remove_else_kill() {
            refused = refused_kill.filter(|_| !answered);
            let occupied = matches!(e.raw_os_error(), Some(libc::EBUSY | libc::ENOTEMPTY));
            if !occupied && !super::removed_after_drain(&e) {
                log::debug!(
                    "child {child}: its leaf's first rmdir failed ({report})",
                    report = crate::error::Report(&e)
                );
            }
        }
        if !self.kill_landed() {
            return refused;
        }
        if let Err(e) = DrainEdge::Cgroup(self).wait_async(None).await {
            log::debug!(
                "child {child}: its leaf's drain cannot be watched ({report}); the teardown waits for it on this thread, blocking",
                report = crate::error::Report(&e)
            );
        }
        None
    }
}

impl Contains for CgroupLeaf {
    /// `Ok` says the kernel was told to kill every member, however it was spawned (see
    /// [`hard_kill`](CgroupLeaf::hard_kill)). The members `cgroup.procs` lists, in the leaf and in
    /// every cgroup under it, are read before the kill, each proved through its pidfd and named by
    /// its identity, so that a wait over it can wait for each member's own exit. The listing is kept
    /// because the leaf can read empty before a member's own exit shows (below Linux 6.19), and because it names
    /// the members still running when a wait runs out.
    ///
    /// Once the kill has landed, each listed member is placed through its pidfd
    /// ([`reached_by_kill`](CgroupLeaf::reached_by_kill)): one still in the leaf was reached whatever
    /// its credentials, and is waited for; one found outside is not waited for (see there); one that
    /// cannot be placed is an error saying its exit cannot be observed, which the drain settles if the member's number
    /// hid its holder. A later call that waits
    /// places such a member again ([`place`](Self::place)).
    ///
    /// The root is not a listed member: its owner waits for it. It is reported killed when the kill
    /// reached it ([`TreeKill::root_reach`]), as its place after the kill says
    /// ([`root_reached_by_kill`](CgroupLeaf::root_reached_by_kill)), not as the listing does. A root moved
    /// out of the leaf before the kill is not reached, and not waited for: its status is its handle's, so
    /// it is no error here. A live elevation front is not placed here: it is answered as not reached, and the
    /// elevation rule reads whether the kill reached it. Any other root whose place `/proc` hides is taken as
    /// reached and waited for. Whether the kill reached one whose place otherwise cannot be read is not known, and
    /// the call is `Unassessable` naming it.
    fn kill(&self, root: Option<&dyn Root>) -> TreeKill<'_> {
        let root_pid = root.map(Root::pid);
        let (mut listed, mut unobserved) = self.list_members();
        listed.retain(|member| Some(member.id.pid()) != root_pid);
        unobserved.retain(|unnamed| root_pid.is_none() || unnamed.pid() != root_pid);
        let sent = self.bare_kill();
        let (placing, (reach, unplaced_root)) = match sent {
            TreeKillOutcome::Ran(Ok(())) => (self.reached_by_kill(listed, PlacedIn::KillsCall), self.root_reach(root)),
            // It reached nothing.
            _ => Default::default(),
        };
        unobserved.extend(placing.unplaced.into_iter().map(Unnamed::Unplaced));
        unobserved.extend(unplaced_root.map(Unnamed::Root));
        TreeKill::listed(
            sent,
            placing.reached,
            unobserved,
            DrainEdge::Cgroup(self),
            &*self.kernel,
        )
        .root_reach(reach)
    }

    /// The bare `cgroup.kill`: no member is listed, for a caller that waits for none. It reached the root
    /// as [`kill`](Self::kill) decides it.
    fn send_kill(&self, root: Option<&dyn Root>) -> TreeKill<'_> {
        let sent = self.bare_kill();
        let (reach, unplaced_root) = match sent {
            TreeKillOutcome::Ran(Ok(())) => self.root_reach(root),
            // It reached nothing.
            _ => Default::default(),
        };
        // A send waits for nothing, so a place that cannot be read is no answer of its own: a later call that waits
        // reads it again.
        if let Some(unplaced) = &unplaced_root {
            log::debug!(
                "cgroup kill: the root's place could not be read, so whether the send reached it is not known: {report}",
                report = crate::error::Report(&unplaced.why)
            );
        }
        TreeKill::of(sent, &*self.kernel)
            .missing(unplaced_root.map(Unnamed::Root).into_iter().collect())
            .root_reach(reach)
    }

    fn place(&self, members: Vec<Listed>, root: Option<&dyn Root>) -> Placing {
        Placing {
            root: root.map(|root| self.place_root(root)),
            ..self.reached_by_kill(members, PlacedIn::LaterCall)
        }
    }

    fn send_terminate(&self, _pid: u32, _root: Option<&dyn Root>, how: TreeStop) -> (TerminateOutcome, Sighting) {
        let signal = how.signal();
        (
            TerminateOutcome::of(self.terminate(signal), Some(how.earlier())),
            Sighting::Nothing,
        )
    }

    fn drain_edge(&self) -> Option<DrainEdge<'_>> {
        Some(DrainEdge::Cgroup(self))
    }

    /// The leaf itself: its freeze ([`freeze`](CgroupLeaf::freeze)) freezes every cgroup under it too.
    fn tree_freezer(&self) -> Option<TreeFreezer<'_>> {
        Some(TreeFreezer::Cgroup(self))
    }

    fn kernel(&self) -> &dyn crate::identity::Kernel {
        &*self.kernel
    }

    fn kind(&self) -> Containment {
        Containment::CgroupV2
    }

    /// Stops the leaf's `Drop` firing `cgroup.kill`.
    fn disarm(&self) -> std::io::Result<()> {
        CgroupLeaf::disarm(self);
        Ok(())
    }

    /// Whether the task `pid` (which `pidfd` names, when there is one) is in this leaf or a cgroup
    /// under it (see [`Subtree::holds`](super::Subtree::holds)): a `cgroup.kill` reaches it whatever
    /// its credentials.
    fn would_reach(&self, pid: u32, pidfd: Option<BorrowedFd<'_>>) -> Result<bool, crate::error::Error> {
        self.subtree()?
            .holds(&*self.kernel, pid, pidfd)
            .and_then(super::ProcPlace::shown_inside)
    }

    /// A `cgroup.kill` that landed (or found the leaf gone) and where `child` is says it was in the
    /// leaf (see [`Subtree::reached_by`](super::Subtree::reached_by)).
    fn reached(&self, child: &crate::child::owned::OwnedChild) -> Result<bool, crate::error::Error> {
        self.subtree()?.reached(child)
    }

    /// The leaf is killed through if it is armed and occupied, drained and removed: the release owns it.
    fn release(self) -> (Release, Option<CgroupLeaf>) {
        (Release::leaf(self), None)
    }

    /// The first step of the leaf's release and its drain, with the leaf left in place.
    #[cfg(feature = "tokio")]
    fn awaitable_release(&self) -> Option<AwaitableRelease<'_>> {
        Some(AwaitableRelease::of_leaf(self))
    }
}
