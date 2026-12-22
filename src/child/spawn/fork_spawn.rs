//! The spawn on the fork-exec core ([`fork_exec`]): the clone under `spawn_lock`, the error of a child's
//! failure record, and the teardowns of a child in its box. The start, and the verdict on its child, are
//! the platform's (`fork_spawn/linux.rs`).

use std::io;

use super::fork_exec::{self, CloneOptions, Failure, Spawned, StepFailure};
use super::in_child::{InChild, StepError};
use super::policy::SpawnPolicy;
use super::program::Program;
use super::{held_teardown, Diagnosis, SpawnFailure, SpawnLockGuard};
use crate::child::drop_teardown::Torn;
use crate::child::owned::teardown::{Disposition, Past};
use crate::child::owned::OwnedChild;
use crate::error::Error;
use crate::os_process::fork::ForkFn;

#[cfg_attr(target_os = "linux", path = "fork_spawn/linux.rs")]
mod platform;

#[cfg(test)]
pub(crate) use platform::hold_kind;
#[cfg(test)]
pub(super) use platform::{prepare_hold, start_held_via, start_via};
pub(super) use platform::{start, Held, OnFailure, Started};

/// The kind of step failure the child reports: an in-child step failed, with this errno.
pub(crate) const KIND_STEP: u8 = 1;

/// The exit status of a child whose step failed: not the 127 of a failed `execve`.
pub(crate) const STEP_EXIT: i32 = 126;

/// Clones the child of `program`, which runs `steps`, under `lock`. The child's ends of its descriptors
/// (`steps`) are closed under the lock, since a fork without exec on another thread would hold a copy of
/// one. The lock is then released, whether or not there is a child: what follows waits for the child and
/// logs, and neither may happen under the lock.
fn clone_child(
    fork: ForkFn,
    options: CloneOptions,
    program: &Program,
    mut steps: InChild,
    lock: SpawnLockGuard,
) -> Result<Spawned, SpawnFailure> {
    let keep_off = steps.mapped_fds();
    // SAFETY: this holds `spawn_lock` (`lock`), and `InChild::run` makes raw system calls only and never
    // waits on the parent.
    let spawned = unsafe {
        fork_exec::spawn(
            options,
            fork,
            program,
            &keep_off,
            &mut |reporter| steps.run(reporter).map_err(step_failure),
            STEP_EXIT,
        )
    };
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

/// The error of the child `pid`, which ended before the program started, from its record: a step failure
/// of a kind the platform owns is `platform::failed_kind`'s, which `context` goes to; any other is the
/// errno.
pub(super) fn failed(pid: u32, failure: Failure, context: platform::FailureContext<'_>) -> Error {
    if let Failure::Step(StepFailure { kind, value }) = failure {
        if let Some(error) = platform::failed_kind(pid, kind, value, context) {
            return error;
        }
    }
    let errno = match failure {
        Failure::Exec(errno) | Failure::Reset(errno) => errno,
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
    Error::Io(io::Error::from_raw_os_error(errno))
}

/// What [`died_before_exec`]'s error says happened.
pub(super) const DIED_BEFORE_EXEC: &str = "died before exec";

/// The error of a child that ended with no ready record and no record of a failure.
pub(super) fn died_before_exec(pid: u32) -> Error {
    Error::Io(io::Error::other(format!(
        "the spawned child ({}) {DIED_BEFORE_EXEC}: the program never ran",
        super::named(Some(pid))
    )))
}

/// Warns that the status channel of the child `pid` is unreadable (`e`), so the child is taken to have
/// started, or, when it is known not to have, `started` false, that it did not.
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

/// The failed spawn of the child in `owned` for `cause`, whose program did not start: it is torn down as
/// one that never ran, `past` saying what is known of its handle.
pub(super) fn not_started(owned: OwnedChild, cause: Error, past: Past, policy: SpawnPolicy) -> SpawnFailure {
    let torn = held_teardown::tear_down_unexecuted(owned, None, past, policy, &mut Diagnosis::default());
    SpawnFailure::NotStartedWithChild { cause, fate: torn.fate }
}

/// The failed spawn of the child in `owned` for `cause`, after which the child may be running: it is torn
/// down as it is, as any other failure of a held child.
pub(super) fn may_have_started(owned: OwnedChild, cause: Error, policy: SpawnPolicy) -> SpawnFailure {
    let how = held_teardown::HeldTeardown {
        id: None,
        reach: None,
        disposition: Disposition::HandBack,
        policy,
    };
    let (detail, torn) = held_teardown::tear_down_held(owned, how, &mut Diagnosis::default());
    let Torn {
        fate,
        unreaped,
        cleanup,
    } = torn;
    SpawnFailure::started(cause, fate, unreaped)
        .with_detail(detail)
        .with_cleanup(cleanup)
}

#[cfg(all(test, target_os = "linux"))]
#[path = "fork_spawn_tests.rs"]
mod fork_spawn_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "fork_spawn/lookup_tests.rs"]
mod lookup_tests;

#[cfg(all(test, target_os = "linux", feature = "tokio"))]
#[path = "fork_spawn/slow_teardown_tests.rs"]
mod slow_teardown_tests;
