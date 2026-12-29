//! A teardown that blocks a runtime thread on what it killed (principle 2): a failed async spawn's,
//! or the armed drop's; or on a start that uses the caller's pseudoconsole. Each of those waits runs
//! through [`wait_warning`], which warns once if the wait passes a threshold.

use std::time::{Duration, Instant};

/// How long a blocking wait on what a teardown killed (a failed spawn's, the armed drop's), on the
/// helper a stop starts (the console-event proxy), or on a start whose future was dropped, runs before it warns that it is still waiting.
/// Messaging only: no wait ends on it. A tokio test opts in with its own threshold, never this one.
#[cfg_attr(
    not(windows),
    allow(
        dead_code,
        reason = "the tokio teardowns read it outside tests; the proxy's wait is Windows-only"
    )
)]
pub(crate) const LATE: Duration = Duration::from_secs(1);

/// When a teardown's warn is due, and how long into the wait that is.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Due {
    pub(crate) until: Instant,
    pub(crate) after: Duration,
}

impl Due {
    /// Due `after` from now, if there is a threshold.
    pub(crate) fn in_(after: Option<Duration>) -> Option<Due> {
        after.map(|after| Due {
            until: crate::wait::now() + after,
            after,
        })
    }
}

/// Runs `wait` on `state`: a teardown's blocking wait for something it killed, or the wait
/// of a dropped future for its start, which uses the caller's pseudoconsole.
///
/// With `due`, `ended_by(state, due.until)` first watches for what `wait` waits for, blocking no
/// later than `due.until`, and `warn(due.after)` runs once if it answers `false`. `ended_by` answers
/// `true` for anything it cannot read, leaving it to `wait`. Then `wait` runs, unbounded, and its
/// answer is the result: the threshold picks the message and nothing else. Without `due`, only
/// `wait` runs.
pub(crate) fn wait_warning<S, R>(
    mut state: S,
    due: Option<Due>,
    ended_by: impl FnOnce(&mut S, Instant) -> bool,
    warn: impl FnOnce(Duration),
    wait: impl FnOnce(S) -> R,
) -> R {
    if let Some(due) = due {
        if !ended_by(&mut state, due.until) {
            warn(due.after);
        }
    }
    wait(state)
}

#[cfg(test)]
#[path = "teardown_warn_tests.rs"]
mod teardown_warn_tests;
