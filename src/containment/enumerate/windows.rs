//! Windows `(pid, ppid)` snapshot: the pids of the kernel's process list ([`Kernel::processes`]). The
//! creation times in it are not used: the tree walk orders by the sequence number it reads from each
//! process later.

use crate::error::Error;
use crate::identity::{Kernel, RawPid};

/// Rows come in process-list insertion order, between unrelated processes too: a creator's row
/// precedes the rows of what it created, and a row listed before another is of a process that entered
/// the list first. `treewalk::descendants_with` relies on both to place a candidate it cannot open
/// (`treewalk::Anchors`). Keys of overlapping creations may be out of this order. Undocumented by
/// Windows; pinned by `windows_tests`.
///
/// A failed list is [`Error::Unassessable`] naming the call and its code: a partial list would read as
/// "no descendants" to the tree walk.
pub(crate) fn process_parents(kernel: &dyn Kernel) -> Result<Vec<(RawPid, RawPid)>, Error> {
    let rows = kernel.processes().map_err(snapshot_failed)?;
    Ok(rows.into_iter().map(|row| (row.id.pid(), row.creator)).collect())
}

fn snapshot_failed(e: std::io::Error) -> Error {
    log::warn!(
        "enumerate::process_parents: the process list could not be read ({report}); no process snapshot",
        report = crate::error::Report(&e)
    );
    Error::Unassessable {
        detail: "the process snapshot could not be taken: the process list could not be read".to_owned(),
        source: Some(Error::io_cause(e)),
    }
}

#[cfg(test)]
#[path = "windows_tests.rs"]
mod windows_tests;
