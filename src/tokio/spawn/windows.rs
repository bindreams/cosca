//! A start on a pseudoconsole uses a handle the caller owns, from a pool thread the caller cannot see. The drop of
//! the start's future is what tells the caller that this use is over: it takes back a start that has not begun, and
//! blocks until one that runs has ended.

use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use crate::command::Command;
use crate::tokio::child::slow_teardown_after;
use crate::wait::teardown_warn::{wait_warning, Due};

/// `run`, the start of `cmd` that the pool runs, and what its future holds while it runs. If `cmd` names a
/// pseudoconsole and the future's part is dropped before `run` began, `run` is not called and the answer is `None`.
/// Any other command's start always runs.
///
/// The start has ended when `run` returns or panics, or is dropped unrun: before its value is sent or dropped, whose
/// destructor can wait for a child.
pub(super) fn withdrawable<R>(
    cmd: &Command,
    what: &'static str,
    run: impl FnOnce(&mut Command) -> R + Send + 'static,
) -> (
    Option<FutureSide>,
    impl FnOnce(&mut Command) -> Option<R> + Send + 'static,
) {
    let start = cmd.get_pseudoconsole().map(|_| Arc::new(Start::new()));
    let job = start.clone().map(JobSide);
    let run = move |cmd: &mut Command| {
        if job.as_ref().is_some_and(|job| !job.begin()) {
            return None;
        }
        let made = run(cmd);
        drop(job);
        Some(made)
    };
    (start.map(|start| FutureSide { what, start }), run)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// The pool has not begun the start.
    Queued,
    Running,
    /// The start uses the pseudoconsole no more.
    Ended,
    /// The future was dropped before the start began.
    Withdrawn,
}

/// Where one start is, as its future and its job on the pool both see it.
struct Start {
    state: Mutex<State>,
    ended: Condvar,
}

impl Start {
    fn new() -> Start {
        Start {
            state: Mutex::new(State::Queued),
            ended: Condvar::new(),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Blocks until the start no longer runs, or `until` passes (`None`: never). Answers whether it no longer runs.
    fn wait(&self, until: Option<Instant>) -> bool {
        let mut state = self.state();
        while *state == State::Running {
            let remaining = until.map(|until| until.saturating_duration_since(crate::wait::now()));
            if remaining.is_some_and(|remaining| remaining.is_zero()) {
                return false;
            }
            let armed = remaining.map(crate::wait::clamp_block);
            #[cfg(test)]
            crate::wait::block_probe::blocking(armed, crate::wait::block_probe::WaitObject::Condvar);
            state = match armed {
                Some(armed) => {
                    self.ended
                        .wait_timeout(state, armed)
                        .unwrap_or_else(PoisonError::into_inner)
                        .0
                }
                None => self.ended.wait(state).unwrap_or_else(PoisonError::into_inner),
            };
        }
        true
    }
}

/// The start as its job holds it. Dropped, also by a panic or unrun, it says that the start has ended.
struct JobSide(Arc<Start>);

impl JobSide {
    /// Whether the start is to run: its future has not taken it back.
    fn begin(&self) -> bool {
        let mut state = self.0.state();
        if *state == State::Withdrawn {
            return false;
        }
        *state = State::Running;
        true
    }
}

impl Drop for JobSide {
    fn drop(&mut self) {
        *self.0.state() = State::Ended;
        self.0.ended.notify_all();
    }
}

/// The start as its future holds it.
pub(super) struct FutureSide {
    /// What the start is called in the warn.
    what: &'static str,
    start: Arc<Start>,
}

/// Waits in place, never in `block_in_place` (principle 3).
impl Drop for FutureSide {
    fn drop(&mut self) {
        let mut state = self.start.state();
        if *state == State::Queued {
            *state = State::Withdrawn;
        }
        if *state != State::Running {
            return;
        }
        drop(state);
        debug_assert!(
            !crate::child::spawn::spawn_lock_held_by_this_thread(),
            "the future of a start on a pseudoconsole was dropped under the guard of cosca::spawn_lock(), which the \
             start may be waiting for"
        );
        let what = self.what;
        wait_warning(
            &self.start,
            Due::in_(slow_teardown_after()),
            |start, until| start.wait(Some(until)),
            |after| {
                log::warn!(
                    "{what}: its future was dropped, and {after:?} later the start still runs and uses the \
                     caller's pseudoconsole; still waiting for it to end"
                );
            },
            |start| _ = start.wait(None),
        );
    }
}

#[cfg(test)]
#[path = "windows_tests.rs"]
mod windows_tests;
