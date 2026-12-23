//! macOS `(pid, ppid)` snapshot: the pid set from `Kernel::pids`, then
//! `identity::macos_ppid_of` per pid (the identity read's own, which answers for any user's
//! process).
//!
//! - A parent that a listed process names and the list lacks is read by its pid and added ([`listing`]),
//!   so a list the kernel cut does not hide a running process from a walk.
//! - An edge is dropped when the pid exited between the snapshot and the read, and is denied when
//!   a sandbox refuses the read (a persistent `Unknown`). A pid that changed holder is read as its
//!   new holder.
//! - A failed snapshot, or a pid denied its ppid read, is `Error::Unassessable` from
//!   `process_parents`, never an empty or partial list: a tree walk over one skips the subtree.
//!   [`snapshot`] is the other consumer (the fd-marker sweep): it reports a failure as an empty
//!   pid list, which that sweep treats as a blind pass, and a denial as a count it returns beside
//!   the edges it could read.

use std::collections::HashSet;
use std::sync::Arc;

use crate::error::{Error, Failures};
use crate::identity::{Kernel, RawPid, Resolved, UnknownCause};

/// How many denied pids to name in a snapshot's log line — enough to start a debugging
/// session from, not so many that a snapshot with hundreds of denials floods the log.
const DENIED_SAMPLE_CAP: usize = 5;

/// Read the parent pid of `pid` via `identity::macos_ppid_of`. The tri-state is forwarded whole,
/// not collapsed to `Option`: [`join_edges`] needs to tell a genuine absence (`Gone` — the pid
/// exited, a legitimate exclusion) apart from a refused query (`Unknown` — a persistent sandbox
/// refusal, a real gap in the ppid-walk channel, not a legitimate one), and why it was refused.
fn ppid_of(kernel: &dyn Kernel, pid: libc::c_int) -> (Resolved<RawPid>, UnknownCause) {
    crate::identity::macos_ppid_of(kernel, pid as RawPid)
}

/// A pid list and its join.
type Listing = (Vec<libc::c_int>, Joined);

/// A failure reported as an empty listing (logged): [`snapshot`]'s contract.
fn listing_or_empty(listing: std::io::Result<Listing>) -> Listing {
    listing.unwrap_or_else(|e| {
        log::warn!(
            "enumerate: pid snapshot failed ({report}) - callers see an EMPTY process table, \
             so a tree walk over it finds no descendants",
            report = crate::error::Report(&e)
        );
        Listing::default()
    })
}

/// The `(pid, ppid)` edges a join read, and the reads it was denied.
#[derive(Debug, Default)]
struct Joined {
    edges: Vec<(RawPid, RawPid)>,
    denied: Denied,
}

/// The pids whose ppid read was denied.
#[derive(Debug, Default)]
struct Denied {
    count: usize,
    /// The first [`DENIED_SAMPLE_CAP`] of them.
    sample: Vec<libc::c_int>,
    /// The failed read of each pid in `sample`, naming it.
    failed: Vec<Arc<Error>>,
}

impl Denied {
    fn push(&mut self, pid: libc::c_int, cause: UnknownCause) {
        self.count += 1;
        if self.sample.len() < DENIED_SAMPLE_CAP {
            self.sample.push(pid);
            self.failed
                .extend(cause.into_error(&format!("pid {pid}")).map(Arc::new));
        }
    }

    /// The failed reads of the sampled pids, as one cause.
    fn into_cause(self) -> Option<Arc<Error>> {
        Failures::collect(self.failed).map(Failures::into_cause)
    }
}

/// Join pids to `(pid, ppid)` edges into `joined`, filtering non-positive pids first, reading each parent
/// through `kernel`.
///
/// A `Gone` pid is a legitimate exclusion, since it simply exited, and is not counted in
/// [`Joined::denied`]; only `Unknown` is, since that subtree is a real gap in the ppid-walk channel:
/// [`process_parents`] fails on it, [`snapshot`] returns the count.
fn join_edges(kernel: &dyn Kernel, pids: &[libc::c_int], joined: &mut Joined) {
    for &pid in pids {
        if pid <= 0 {
            continue; // pid 0 is the kernel process, not a real ppid edge
        }
        match ppid_of(kernel, pid) {
            (Resolved::Found(ppid), _) => joined.edges.push((pid as RawPid, ppid)),
            (Resolved::Gone, _) => {}
            (Resolved::Unknown, cause) => joined.denied.push(pid, cause),
        }
    }
}

/// The kernel's pids and their edges, and the same of each parent that a listed process names and the list
/// lacks: the kernel cut the list and dropped that parent, whose exit has begun ([`Kernel::pids`]), or the
/// parent is newer than the list. Without its row a walk could not reach the process. The parent is read
/// by its pid, which answers until it is reaped. The list is not taken again: meanwhile an exiting parent
/// could hand over the children that the first edges still name.
fn listing(kernel: &dyn Kernel) -> std::io::Result<Listing> {
    let mut pids = kernel.pids()?;
    let mut joined = Joined::default();
    join_edges(kernel, &pids, &mut joined);
    let mut listed: HashSet<libc::c_int> = pids.iter().copied().collect();
    // Each round adds the parents the last one named; each pid is added once.
    loop {
        let absent: Vec<libc::c_int> = joined
            .edges
            .iter()
            .map(|&(_, ppid)| ppid as libc::c_int)
            .filter(|&ppid| listed.insert(ppid))
            .collect();
        if absent.is_empty() {
            return Ok((pids, joined));
        }
        log::debug!("the pid list lacks {absent:?}, parents of listed processes; reading them by pid");
        join_edges(kernel, &absent, &mut joined);
        pids.extend(absent);
    }
}

/// [`Error::Unassessable`] naming the `proc_listallpids` failure when no pid list can be taken,
/// or the count and a sample of the pids denied a ppid read, with the sample's failed reads as its
/// source: each denied pid leaves its subtree out of the edges, and a walk over them would skip it.
/// [`snapshot`] applies its own policy to the same denial. The pids are listed, and each parent read,
/// through `kernel`.
pub(crate) fn process_parents(kernel: &dyn Kernel) -> Result<Vec<(RawPid, RawPid)>, Error> {
    let (raw, Joined { edges, denied }) = listing(kernel).map_err(|e| Error::Unassessable {
        detail: "the process snapshot could not be taken: proc_listallpids failed".to_owned(),
        source: Some(Error::io_cause(e)),
    })?;
    if denied.count > 0 {
        let detail = format!(
            "the process snapshot could not be taken: {} of {} pids denied a ppid read, so their \
             subtrees are missing from it; sample: {:?}",
            denied.count,
            raw.len(),
            denied.sample
        );
        return Err(Error::Unassessable {
            detail,
            source: denied.into_cause(),
        });
    }
    Ok(edges)
}

/// One `debug` line per snapshot, not per denied pid.
fn log_denied(denied: Denied, total: usize) {
    let (count, sample) = (denied.count, denied.sample.clone());
    if let Some(cause) = denied.into_cause() {
        log::debug!(
            "containment snapshot: {count} of {total} pids denied a ppid read; their subtrees are \
             invisible to the ppid-walk channel this round; sample: {sample:?}: {report}",
            report = crate::error::Report(&*cause)
        );
    }
}

/// Every listable pid, the `(pid, ppid)` edges readable from those pids, and how many pids the
/// OS DENIED a ppid read for (as opposed to simply having exited) — all from ONE enumeration,
/// so the ppid-walk teardown channel and macOS's fd-marker sweep (which additionally needs the
/// raw pid list to search for marker holders) cannot disagree about the host. All of it is read
/// through `kernel`.
///
/// A denied pid's subtree is a real gap in the ppid-walk channel — e.g. after a
/// credential-changing `exec`, the same scenario the marker channel already names — not a
/// legitimate absence like a pid that simply exited. `snapshot` logs the count (at `debug`) and
/// returns it; `Marker::sweep` folds a nonzero count into its `incomplete`.
pub(crate) fn snapshot(kernel: &dyn Kernel) -> (Vec<RawPid>, Vec<(RawPid, RawPid)>, usize) {
    let (raw, Joined { edges, denied }) = listing_or_empty(listing(kernel));
    let denied_count = denied.count;
    log_denied(denied, raw.len());
    let pids = raw.into_iter().filter(|&p| p > 0).map(|p| p as RawPid).collect();
    (pids, edges, denied_count)
}

#[cfg(test)]
#[path = "macos_tests.rs"]
mod macos_tests;
