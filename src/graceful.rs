//! What a graceful shutdown does once its cooperative stop has been sent: the answers of the grace
//! wait, the sweep and the reap, written once for every call (the stop itself is
//! [`stop`](crate::stop)'s).

use crate::error::Error;
use crate::identity::ProcessId;

/// The answer of a graceful shutdown that failed more than one way: `first`, the failure that is the
/// call's answer (a kill's, a sweep's or a reap's), with the others of the same call (`peers`: the
/// cooperative signal's refusal, the grace wait's failure) below it in order. What failed decides the
/// variant: see [`Error::with_peers_or_warn`] for a leaf `first`, which is the answer as it is and
/// logs its peers. `call` names the call and its process (`graceful_shutdown_tree(123)`), as the
/// warn does.
pub(crate) fn joined(call: &str, first: Error, peers: impl IntoIterator<Item = Error>) -> Error {
    first.with_peers_or_warn(call, peers)
}

/// What a graceful shutdown does once its grace wait has returned, for a lone process. `watch` is
/// the wait's result: `Ok(true)` means the process exited in time and `kill` is not called.
/// Otherwise (the grace ran out, or the wait itself failed, so the grace was unobservable)
/// `kill` runs. A kill error is the answer, with a watch error below it as its peer; with the kill
/// done, a watch error is handed back for the caller to surface once it has finished (`Ok(Some)`).
/// `call` names the call as for [`joined`], built only for a kill error.
pub(crate) fn after_grace(
    call: impl FnOnce() -> String,
    watch: Result<bool, Error>,
    kill: impl FnOnce() -> Result<(), Error>,
) -> Result<Option<Error>, Error> {
    if matches!(watch, Ok(true)) {
        return Ok(None);
    }
    let watch = watch.err();
    match kill() {
        Ok(()) => Ok(watch),
        Err(e) => Err(joined(&call(), e, watch)),
    }
}

/// What the grace of a tree with no drain edge saw ([`watch_tree`]).
#[derive(Debug)]
pub(crate) struct TreeWatch {
    /// Whether the root exited in the grace, whatever became of the members; the error is a root that
    /// could not be watched.
    pub(crate) root: Result<bool, Error>,
    /// Each member whose exit could not be watched, so that the grace did not wait for it.
    members: Vec<Error>,
}

impl TreeWatch {
    /// The call's watch failure, if there was any: the first, the root's before the members', with the later
    /// ones below it.
    pub(crate) fn into_failure(self) -> Option<Error> {
        let mut failures = self.root.err().into_iter().chain(self.members);
        let first = failures.next()?;
        let mut others = failures.map(std::sync::Arc::new).peekable();
        if others.peek().is_none() {
            return Some(first);
        }
        Some(first.with_peers_or_unassessable(
            || "the grace could not watch every process of the tree".to_owned(),
            None,
            others,
        ))
    }
}

/// The grace of a tree with no drain edge, once its wait for the root answered `root`: waits for each of
/// `members` in turn, one at a time, through `member_exited`, which answers `Ok(false)` for one still running
/// when the grace ends.
///
/// The grace is one instant, `member_exited`'s and the root wait's alike, and `over` says whether it has
/// passed: nobody is opened from then on. A member that cannot be watched does not end the wait: its failure
/// is kept, and the others are waited for.
pub(crate) async fn watch_tree<F: std::future::Future<Output = Result<bool, Error>>>(
    root: Result<bool, Error>,
    members: Vec<ProcessId>,
    over: impl Fn() -> bool,
    mut member_exited: impl FnMut(ProcessId) -> F,
) -> TreeWatch {
    let mut unwatched = Vec::new();
    for id in members {
        if over() {
            break;
        }
        match member_exited(id).await {
            Ok(true) => {}
            Ok(false) => break,
            Err(cause) => unwatched.push(Error::Unassessable {
                detail: format!(
                    "pid {} is a member of the tree whose exit could not be watched, so the grace did not wait for it",
                    id.pid()
                ),
                source: Some(std::sync::Arc::new(cause)),
            }),
        }
    }
    TreeWatch {
        root,
        members: unwatched,
    }
}

/// The tree twin of [`after_grace`]: `sweep` always runs, because a grace that every process it waited for
/// exited in says nothing of the others. A sweep error is the answer, with the refusal of the cooperative
/// signal (`refusal`) and then the watch failure (`watch`) below it as its peers. A sweep that succeeded
/// proved the tree clear, which supersedes the refusal: it is logged at debug, and a watch failure surfaces.
///
/// The async twin runs the two halves itself, with its sweep awaited between them, and calls
/// [`after_sweep`] with its answer.
pub(crate) fn after_tree_grace(
    call: &str,
    refusal: Option<Error>,
    watch: Option<Error>,
    sweep: impl FnOnce() -> Result<(), Error>,
) -> Result<(), Error> {
    after_sweep(call, sweep(), refusal, watch)
}

/// What [`after_tree_grace`] does with the sweep's answer.
pub(crate) fn after_sweep(
    call: &str,
    sweep: Result<(), Error>,
    refusal: Option<Error>,
    watch: Option<Error>,
) -> Result<(), Error> {
    match sweep {
        Ok(()) => {
            if let Some(refusal) = refusal {
                log::debug!(
                    "{call}: tree confirmed clear; discarding the superseded terminate_tree refusal: {report}",
                    report = crate::error::Report(&refusal)
                );
            }
            watch.map_or(Ok(()), Err)
        }
        Err(e) => Err(joined(call, e, refusal.into_iter().chain(watch))),
    }
}

/// What an owned child's graceful shutdown answers once the root is reaped: the reap's failure, with
/// the refusal of the cooperative signal (`refusal`) and the grace wait's failure (`watch`) below it,
/// else the watch failure alone, else the status. A reap that succeeded follows a sweep that proved the
/// tree clear, which supersedes the refusal.
pub(crate) fn after_reap(
    call: impl FnOnce() -> String,
    waited: Result<std::process::ExitStatus, Error>,
    refusal: Option<Error>,
    watch: Option<Error>,
) -> Result<std::process::ExitStatus, Error> {
    match waited {
        Ok(status) => watch.map_or(Ok(status), Err),
        Err(e) => Err(joined(&call(), e, refusal.into_iter().chain(watch))),
    }
}

#[cfg(test)]
#[path = "graceful_tests.rs"]
mod graceful_tests;
