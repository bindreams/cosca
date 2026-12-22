//! Linux `(pid, ppid)` snapshot: list the numeric entries of the checked `/proc`
//! (`identity::linux::proc_scan`) and read field 4 of each `stat` via the comm-safe `parse_ppid`.

use super::Table;
use crate::error::Error;
use crate::identity::pid_file::{self, ReadOutcome};
use crate::identity::stat_parse::parse_ppid;
use crate::identity::Kernel;
use crate::identity::ProcScan;
use crate::identity::RawPid;

const SCAN: ProcScan = ProcScan {
    caller: "enumerate::process_parents",
    op: "listing the process table",
    failed: "the process snapshot could not be taken",
};

/// An outer pid namespace's `/proc` lists pids that mean nothing to the caller, and the tree walk
/// signals by pid, so it is an error, not a snapshot. So is every `stat` read that is not an
/// absence: the walk would miss that process and its subtree (see [`crate::identity::pid_file`]). Each
/// is the error [`ProcScan`] makes of it.
pub(crate) fn process_parents(kernel: &dyn Kernel) -> Result<Vec<(RawPid, RawPid)>, Error> {
    process_table(kernel).map(|table| table.parents)
}

/// [`process_parents`], with the `/proc` view it read through.
pub(crate) fn process_table(kernel: &dyn Kernel) -> Result<Table, Error> {
    let mut out = Vec::new();
    let (dir, pids) = SCAN.pids(kernel)?;
    for pid in pids {
        let stat = match pid_file::read(kernel, &dir, pid, "stat") {
            Ok(ReadOutcome::Read(stat)) => stat,
            // The process exited between the listing and the read, or `hidepid` hides it.
            Ok(ReadOutcome::Exited(e) | ReadOutcome::Missing(e) | ReadOutcome::Hidden(e)) => {
                log::debug!(
                    "enumerate::process_parents: {pid}/stat unreadable ({report}); omitting it",
                    report = crate::error::Report(&e)
                );
                continue;
            }
            Ok(ReadOutcome::Refused(refusal)) => return Err(SCAN.refused(&refusal)),
            Err(unreadable) => return Err(SCAN.unreadable(unreadable)),
        };
        match ppid_of_stat(pid, &stat) {
            Ok(ppid) => out.push((pid, ppid)),
            Err(e) => {
                debug_assert!(
                    false,
                    "the kernel printed an unparseable stat: {}",
                    crate::error::Report(&e)
                );
                return Err(e);
            }
        }
    }
    Ok(Table {
        parents: out,
        view: dir,
    })
}

/// Field 4 of `pid`'s `stat`. The kernel prints a parseable record for every pid, so a failure to
/// parse is [`Error::Unassessable`] naming the pid, never an absence.
fn ppid_of_stat(pid: RawPid, stat: &[u8]) -> Result<RawPid, Error> {
    parse_ppid(stat).ok_or_else(|| SCAN.unassessable(&format!("{pid}/stat has no parseable ppid field"), None))
}

#[cfg(test)]
#[path = "linux_tests.rs"]
mod linux_tests;

#[cfg(test)]
#[path = "linux_namespace_tests.rs"]
mod linux_namespace_tests;
