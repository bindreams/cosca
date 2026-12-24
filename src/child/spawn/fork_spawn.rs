//! The spawn on the fork-exec core ([`fork_exec`]): the clone under `spawn_lock`, the error of a child's
//! failure record, and the teardowns of a child in its box. The start, and the verdict on its child, are
//! the platform's (`fork_spawn/{linux,macos}.rs`).

use std::io;

use super::fork_exec::{self, ChildStep, CloneOptions, Failure, Reporter, Spawned, StepFailure};
use super::in_child::{InChild, StepError};
use super::policy::SpawnPolicy;
use super::program::Program;
use super::{held_teardown, Diagnosis, NotStartedCause, SpawnFailure, SpawnLockGuard};
use crate::child::owned::OwnedChild;
use crate::error::{io_context, Error};
use crate::os_process::fork::ForkFn;

#[cfg_attr(target_os = "linux", path = "fork_spawn/linux.rs")]
#[cfg_attr(target_os = "macos", path = "fork_spawn/macos.rs")]
mod platform;

#[cfg(all(test, target_os = "linux"))]
pub(crate) use platform::hold_kind;
pub(super) use platform::keep_or_tear_down;
#[cfg(target_os = "macos")]
pub(super) use platform::own_id;
#[cfg(target_os = "linux")]
pub(super) use platform::Held;
#[cfg(any(test, target_os = "linux"))]
pub(super) use platform::Started;
#[cfg(all(test, target_os = "linux"))]
pub(super) use platform::{prepare_hold, start_held_via, start_via};
pub(super) use platform::{start, OnFailure};

/// The kind of step failure the child reports: an in-child step failed, with this errno.
pub(crate) const KIND_STEP: u8 = 1;

/// The exit status of a child whose step failed: not the 127 of a failed `execve`.
pub(crate) const STEP_EXIT: i32 = 126;

/// A step the child makes before its signals are reset. It owns the child's ends of the descriptors it uses.
type FirstStep = Box<dyn FnMut(Reporter) -> Result<(), StepFailure>>;

/// Clones the child of `program`, which runs `first` and then `steps`, under `lock`. The child's ends of its
/// descriptors (in `first` and `steps`) are closed under the lock, since a fork without exec on another thread would
/// hold a copy of one. The lock is then released, whether or not there is a child: what follows waits for the child
/// and logs, and neither may happen under the lock.
fn clone_child(
    fork: ForkFn,
    options: CloneOptions,
    program: &Program,
    mut first: Option<FirstStep>,
    mut steps: InChild,
    lock: SpawnLockGuard,
) -> Result<Spawned, SpawnFailure> {
    let keep_off = steps.mapped_fds();
    // SAFETY: this holds `spawn_lock` (`lock`), and `first` and `InChild::run` make raw system calls only and
    // never wait on the parent.
    let spawned = unsafe {
        fork_exec::spawn(
            options,
            fork,
            program,
            &keep_off,
            first.as_mut().map(|first| &mut **first as ChildStep<'_>),
            &mut |reporter| steps.run(reporter).map_err(step_failure),
            STEP_EXIT,
        )
    };
    drop(first);
    drop(steps);
    drop(lock);
    spawned.map_err(|error| SpawnFailure::NotStarted(platform::not_spawned(error)))
}

/// The failure record of a failed step.
fn step_failure(failed: StepError) -> StepFailure {
    StepFailure {
        kind: platform::step_kind(failed.step),
        // An error with no errno is an `EINVAL`.
        value: failed.error.raw_os_error().unwrap_or(libc::EINVAL) as u16,
    }
}

/// Why the program of the child `pid` did not start, from the child's record: a failed exec is its errno; a
/// step failure of a kind the platform owns is `platform::failed_kind`'s, which `context` goes to; a failed
/// reset names itself; any other step is the errno.
pub(super) fn failed(pid: u32, failure: Failure, context: platform::FailureContext<'_>) -> NotStartedCause {
    if let Failure::Step(StepFailure { kind, value }) = failure {
        if let Some(error) = platform::failed_kind(pid, kind, value, context) {
            return NotStartedCause::Other(error);
        }
    }
    let errno = match failure {
        Failure::Exec(errno) => return NotStartedCause::Exec(io::Error::from_raw_os_error(errno)),
        Failure::Reset(errno) => {
            return NotStartedCause::Other(Error::Io(io_context(
                "resetting the child's signal actions and mask before its program starts",
                io::Error::from_raw_os_error(errno),
            )))
        }
        Failure::Step(StepFailure { kind: KIND_STEP, value }) => i32::from(value),
        Failure::Step(other) => {
            debug_assert!(
                false,
                "a step failure of kind {} is not one this spawn reports",
                other.kind
            );
            libc::EIO
        }
    };
    NotStartedCause::Other(Error::Io(io::Error::from_raw_os_error(errno)))
}

/// The error of a spawn that could not block the calling thread's signals, with this errno. It made no child.
fn mask_not_blocked(errno: i32) -> Error {
    Error::Io(io_context(
        "blocking the calling thread's signals while the child is made",
        io::Error::from_raw_os_error(errno),
    ))
}

/// Warns that the status channel of the child `pid` is unreadable (`e`), so the child is taken to have
/// started, or, when it is known not to have, `started` false, that it did not.
#[cfg(target_os = "linux")]
pub(crate) fn warn_garbled(pid: u32, e: &io::Error, started: bool) {
    log::warn!(
        "{}: its status channel is unreadable ({}); {}",
        super::named(Some(pid)),
        crate::error::Report(e),
        if started {
            "taken to have started"
        } else {
            "it did not start"
        }
    );
}

/// What [`died_before_exec`]'s error says happened.
pub(super) const DIED_BEFORE_EXEC: &str = "died before exec";

/// The cause for a child that ended with no ready record and no record of a failure.
pub(super) fn died_before_exec(pid: u32) -> NotStartedCause {
    NotStartedCause::Other(Error::Io(io::Error::other(format!(
        "the spawned child ({}) {DIED_BEFORE_EXEC}: the program never ran",
        super::named(Some(pid))
    ))))
}

/// The failed spawn of the child in `owned` for `cause`, whose program did not start: it is torn down as
/// one that never ran.
pub(super) fn not_started(owned: OwnedChild, cause: NotStartedCause, policy: SpawnPolicy) -> SpawnFailure {
    let torn = held_teardown::tear_down_unexecuted(owned, None, policy, &mut Diagnosis::default());
    SpawnFailure::NotStartedWithChild { cause, fate: torn.fate }
}

#[cfg(all(test, target_os = "macos"))]
#[path = "fork_spawn/macos_tests.rs"]
mod macos_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "fork_spawn_tests.rs"]
mod fork_spawn_tests;

#[cfg(all(test, unix))]
#[path = "fork_spawn/channel_number_tests.rs"]
mod channel_number_tests;

#[cfg(all(test, unix))]
#[path = "fork_spawn/lookup_tests.rs"]
mod lookup_tests;

#[cfg(test)]
#[path = "fork_spawn/signal_tests.rs"]
mod signal_tests;

#[cfg(all(test, target_os = "linux", feature = "tokio"))]
#[path = "fork_spawn/slow_teardown_tests.rs"]
mod slow_teardown_tests;
