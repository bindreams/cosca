//! Linux: a tree's freeze around a stop's send. The mechanism lends its [`TreeFreezer`], and a call takes a
//! [`TreeFreeze`] from it, the tree held frozen so that no member forks between the listing and its signal.

use std::time::Instant;

use crate::error::Error;

/// How a wait for a frozen tree ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FreezeOutcome {
    /// The kernel reports every member frozen: a listing now finds every member, and none forks.
    Frozen,
    /// The tree is empty or gone: there is no member to freeze.
    Drained,
    /// The caller's deadline passed first.
    DeadlinePassed,
}

/// What freezes a tree, lent by its mechanism
/// ([`Contains::tree_freezer`](crate::containment::Contains::tree_freezer)) without acting.
pub(crate) enum TreeFreezer<'a> {
    /// A cgroup leaf, through its `cgroup.freeze`.
    Cgroup(&'a crate::containment::cgroup::CgroupLeaf),
}

impl<'a> TreeFreezer<'a> {
    /// One call's hold on the tree's freeze.
    ///
    /// # Errors
    /// The freeze could not be made: nothing is held.
    pub(crate) fn freeze(&self) -> Result<TreeFreeze<'a>, Error> {
        match self {
            TreeFreezer::Cgroup(leaf) => leaf.freeze().map(TreeFreeze::Cgroup),
        }
    }
}

/// One call's hold on its tree's freeze, from [`TreeFreezer::freeze`]. [`thaw`](Self::thaw) lets go; so
/// does its drop (a dropped async call, a panic), which logs a failed thaw at `warn`.
pub(crate) enum TreeFreeze<'a> {
    /// A cgroup leaf's `cgroup.freeze`.
    Cgroup(crate::containment::cgroup::LeafFreeze<'a>),
}

impl TreeFreeze<'_> {
    /// Block until every member is frozen, the tree is empty, or `deadline` (on the real clock) passes.
    /// No cap but the caller's.
    pub(crate) fn wait(&self, deadline: Option<Instant>) -> Result<FreezeOutcome, Error> {
        match self {
            TreeFreeze::Cgroup(freeze) => freeze.wait(deadline),
        }
    }

    /// [`wait`](Self::wait), awaited, with no thread blocked; `deadline` is on tokio's clock. A future dropped
    /// mid-wait keeps the freeze until this hold is let go.
    #[cfg(feature = "tokio")]
    pub(crate) async fn wait_async(&self, deadline: Option<Instant>) -> Result<FreezeOutcome, Error> {
        match self {
            TreeFreeze::Cgroup(freeze) => freeze.wait_async(deadline).await,
        }
    }

    /// Let go of the freeze; the last call holding it thaws the tree, if the calls froze it.
    pub(crate) fn thaw(self) -> Result<(), Error> {
        match self {
            TreeFreeze::Cgroup(freeze) => freeze.thaw(),
        }
    }
}
