//! Freezing a leaf around a send: the leaf frozen, the wait for the kernel's `frozen 1`, the thaw.
//!
//! A call that signals the tree freezes the leaf first, so that no member forks between the listing
//! and its signal. Calls on one leaf may overlap: the leaf counts the calls that hold it frozen
//! ([`FreezeHolders`]). The first decides whose freeze it is, from the leaf's own `cgroup.freeze`: `1`
//! is another party's, which the calls neither write nor thaw. The last to let go thaws a freeze that
//! was theirs.

use std::time::Instant;

use super::{block_on_steps, parse_frozen, parse_populated, removed_after_drain, CgroupLeaf, LeafStep, LeafWaitAnswer};
use crate::error::Error;

/// The calls holding a leaf frozen, and whether the first of them froze it.
#[derive(Debug, Default)]
pub(crate) struct FreezeHolders {
    calls: usize,
    /// Whether the calls wrote the freeze, and so thaw it: false while another party's freeze holds,
    /// and true past a thaw the kernel refused, so the next call thaws it if it still holds. A `1` then
    /// counts as the calls' own, whoever wrote it last: the file does not say.
    ours: bool,
}

/// How a wait for a leaf's `frozen 1` ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FreezeOutcome {
    /// The kernel reports every member frozen: a listing now finds every member, and none forks.
    Frozen,
    /// The leaf is empty or removed: there is no member to freeze.
    Drained,
    /// The caller's deadline passed first.
    DeadlinePassed,
}

impl LeafWaitAnswer for FreezeOutcome {
    #[cfg(test)]
    const BLOCK: crate::wait::block_probe::WaitObject<'static> = crate::wait::block_probe::WaitObject::Freeze;
    #[cfg(all(test, feature = "tokio"))]
    const AWAIT: crate::wait::block_probe::WaitObject<'static> = crate::wait::block_probe::WaitObject::FreezeAwait;
    #[cfg(test)]
    const NAME: &'static str = "LeafFreeze::wait";
}

/// What [`LeafFreeze::step_on`] found.
pub(crate) type FreezeStep = LeafStep<FreezeOutcome>;

/// One call's hold on its leaf's freeze, from [`CgroupLeaf::freeze`]. [`thaw`](Self::thaw) lets go;
/// so does its drop, which logs a failed thaw at `warn`.
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "the tree stop that freezes around its send is its caller, in the next unit"
    )
)]
pub(crate) struct LeafFreeze<'a> {
    /// `None` once let go.
    leaf: Option<&'a CgroupLeaf>,
}

#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "the tree stop that freezes around its send is its caller, in the next unit"
    )
)]
impl CgroupLeaf {
    /// Hold the leaf frozen for one call. The first of overlapping calls reads the leaf's own
    /// `cgroup.freeze`: `1` is another party's freeze, which no call writes or thaws, unless an earlier
    /// call's thaw was refused, which leaves that call's; otherwise it writes `1`. A removed leaf has
    /// nothing to freeze, and the wait finds it drained.
    ///
    /// # Errors
    /// [`Error::Containment`] over the kernel's error when `cgroup.freeze` cannot be read or the write
    /// is refused: this call froze nothing, and no call holds the leaf.
    pub(crate) fn freeze(&self) -> Result<LeafFreeze<'_>, Error> {
        let mut holders = self.freeze_holders.lock().unwrap_or_else(|e| e.into_inner());
        if holders.calls == 0 {
            match self.dir.read("cgroup.freeze") {
                Ok(read) if read.trim() == "1" => {}
                Ok(_) => {
                    // Whatever freeze an earlier call left is over.
                    holders.ours = false;
                    match self.dir.write("cgroup.freeze", b"1") {
                        Ok(()) => holders.ours = true,
                        Err(e) if removed_after_drain(&e) => {}
                        Err(e) => return Err(self.freeze_error("the kernel refused the write of", e)),
                    }
                }
                Err(e) if removed_after_drain(&e) => holders.ours = false,
                Err(e) => return Err(self.freeze_error("the kernel refused the read of", e)),
            }
        }
        holders.calls += 1;
        Ok(LeafFreeze { leaf: Some(self) })
    }

    fn freeze_error(&self, what: &str, e: std::io::Error) -> Error {
        Error::Containment {
            detail: format!("{what} {}", self.leaf_path.join("cgroup.freeze").display()),
            source: Some(Error::io_cause(e)),
        }
    }

    /// Whether the leaf reports every member frozen, or holds none. `None`: neither yet.
    fn frozen_seen(&self) -> Result<Option<FreezeOutcome>, Error> {
        if self.watch.saw_removal() {
            return Ok(Some(FreezeOutcome::Drained));
        }
        let events = match self.dir.read("cgroup.events") {
            Ok(events) => events,
            Err(e) if removed_after_drain(&e) => return Ok(Some(FreezeOutcome::Drained)),
            Err(e) => return Err(Error::Io(e)),
        };
        let unexpected = |key| {
            Error::Io(std::io::Error::other(format!(
                "cgroup.events has no '{key}' field — unexpected kernel format"
            )))
        };
        if parse_frozen(&events).ok_or_else(|| unexpected("frozen"))? {
            return Ok(Some(FreezeOutcome::Frozen));
        }
        if !parse_populated(&events).ok_or_else(|| unexpected("populated"))? {
            return Ok(Some(FreezeOutcome::Drained));
        }
        self.watch_failure("freeze").map_or(Ok(None), Err)
    }
}

#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "the tree stop that freezes around its send is its caller, in the next unit"
    )
)]
impl LeafFreeze<'_> {
    fn leaf(&self) -> &CgroupLeaf {
        self.leaf.expect("a freeze is held until it is let go")
    }

    /// One step of the wait for `frozen 1`, shared by the sync and async waits: read the leaf, and
    /// answer if it is frozen or empty, or `deadline` has passed (read from `clock`, once, only when
    /// the leaf is neither). Otherwise listen to the leaf's watch, starting its pump, and read again:
    /// a change after that read is always heard, so the caller may block on the listener until
    /// `deadline`, then step again.
    pub(crate) fn step_on(
        &self,
        deadline: Option<Instant>,
        clock: impl FnOnce() -> Instant,
    ) -> Result<FreezeStep, Error> {
        let leaf = self.leaf();
        if let Some(outcome) = leaf.frozen_seen()? {
            return Ok(LeafStep::Done(outcome));
        }
        if crate::wait::remaining_at(deadline, clock()) == Some(std::time::Duration::ZERO) {
            return Ok(LeafStep::Done(FreezeOutcome::DeadlinePassed));
        }
        let listener = leaf.watch.listen().map_err(Error::Io)?;
        if let Some(outcome) = leaf.frozen_seen()? {
            return Ok(LeafStep::Done(outcome));
        }
        Ok(LeafStep::Block { listener, deadline })
    }

    /// Block until the leaf reports `frozen 1`, is empty or removed, or `deadline` passes. No cap
    /// but the caller's: a member the freezer cannot interrupt (a request to a FUSE file system)
    /// holds an untimed wait until its wait ends. So does another program that writes `0` to the leaf's
    /// `cgroup.freeze` before every member is frozen: the kernel reports nothing, and the wait goes on
    /// until the leaf is frozen again or empty. The file is cosca's to write while a call holds the leaf.
    pub(crate) fn wait(&self, deadline: Option<Instant>) -> Result<FreezeOutcome, Error> {
        block_on_steps(|| self.step_on(deadline, crate::wait::now))
    }

    /// [`wait`](Self::wait), awaited: it blocks no thread, and a future dropped mid-wait holds
    /// nothing another wait needs.
    #[cfg(feature = "tokio")]
    pub(crate) async fn wait_async(&self, deadline: Option<Instant>) -> Result<FreezeOutcome, Error> {
        crate::containment::drain_edge::await_leaf_steps(|| self.step_on(deadline, crate::tokio::wait::tokio_now)).await
    }

    /// Let go of the freeze. The last call holding it writes `0` to `cgroup.freeze` if the calls froze
    /// the leaf; a removed leaf needs no thaw.
    ///
    /// # Errors
    /// [`Error::Containment`] over the kernel's error when the write is refused: the leaf stays frozen
    /// until [`kill_tree`](crate::Child::kill_tree) ends its members, or something writes `0` to its
    /// `cgroup.freeze`.
    pub(crate) fn thaw(mut self) -> Result<(), Error> {
        self.let_go()
    }

    fn let_go(&mut self) -> Result<(), Error> {
        let Some(leaf) = self.leaf.take() else {
            return Ok(());
        };
        let mut holders = leaf.freeze_holders.lock().unwrap_or_else(|e| e.into_inner());
        debug_assert!(holders.calls > 0, "a held freeze is counted");
        holders.calls -= 1;
        if holders.calls > 0 || !holders.ours {
            return Ok(());
        }
        match leaf.dir.write("cgroup.freeze", b"0") {
            Ok(()) => {
                holders.ours = false;
                Ok(())
            }
            Err(e) if removed_after_drain(&e) => {
                holders.ours = false;
                Ok(())
            }
            Err(e) => Err(Error::Containment {
                detail: format!(
                    "the kernel refused the write of {}: the leaf stays frozen until kill_tree ends its members or \
                     something writes 0 to it",
                    leaf.leaf_path.join("cgroup.freeze").display()
                ),
                source: Some(Error::io_cause(e)),
            }),
        }
    }
}

impl Drop for LeafFreeze<'_> {
    fn drop(&mut self) {
        if let Err(e) = self.let_go() {
            log::warn!("{}", crate::error::Report(&e));
        }
    }
}

#[cfg(test)]
#[path = "freeze_tests.rs"]
mod freeze_tests;
