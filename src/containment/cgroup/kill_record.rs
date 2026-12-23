//! Whether what a leaf holds is dying: what its `cgroup.kill` writes answered, and its removal. The one
//! record every teardown of the leaf, and every look at a task placed in it, reads.

use std::sync::{Arc, Mutex};

use crate::error::Error;

/// What one `cgroup.kill` write answered, for a teardown that is told it and writes no more: `Ok`
/// landed or found the leaf gone, `Err` is the failure [`hard_kill`](super::CgroupLeaf::hard_kill)
/// returned.
pub(crate) type KillAnswer = Result<(), Arc<Error>>;

#[derive(Debug, Default)]
enum Written {
    /// No write was made, and the leaf was not seen gone.
    #[default]
    Never,
    /// A kill landed, or the leaf is gone: the exit of whatever is placed in it follows, so waiting
    /// for that, or for the leaf's drain, ends.
    Landed,
    /// Every write made failed, the last for this reason.
    Failed(Arc<Error>),
}

/// What the writes of one leaf's `cgroup.kill` answered, and whether the leaf is gone. A leaf is torn
/// down with one write, so a teardown that finds a write made reads its answer and makes no other. A
/// landed write stays the answer after a later failed one: its kill still bounds the drain. A removal
/// counts as a landed write: `rmdir` succeeds only on a leaf with no live task, so a task still placed
/// in it is exiting.
#[derive(Debug, Default)]
pub(crate) struct KillRecord(Mutex<Written>);

impl KillRecord {
    fn written(&self) -> std::sync::MutexGuard<'_, Written> {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Records the answer of a write, `Ok` if it landed or found the leaf gone, or, as `Ok`, the leaf's
    /// removal.
    pub(crate) fn record(&self, written: KillAnswer) {
        let mut record = self.written();
        match (written, &*record) {
            (Ok(()), _) => *record = Written::Landed,
            (Err(_), Written::Landed) => {}
            (Err(e), _) => *record = Written::Failed(e),
        }
    }

    /// Whether a kill landed, or the leaf is gone.
    pub(crate) fn landed(&self) -> bool {
        matches!(*self.written(), Written::Landed)
    }

    /// What the writes answered, `Ok` once the leaf is gone; `None` if no write was made and it is not.
    pub(crate) fn answer(&self) -> Option<KillAnswer> {
        match &*self.written() {
            Written::Never => None,
            Written::Landed => Some(Ok(())),
            Written::Failed(why) => Some(Err(why.clone())),
        }
    }
}
