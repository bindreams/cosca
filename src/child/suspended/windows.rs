//! The Windows frozen spawn: the ordinary spawn with a suspended request, and the token it leaves.

use std::os::windows::io::{AsHandle, AsRawHandle as _, BorrowedHandle};

use super::{ResumeFailure, SuspendMode, Suspension};
use crate::child::spawn::policy::SpawnPolicy;
use crate::child::spawn::SpawnFailure;
use crate::child::{Child, SuspendedChild};
use crate::command::Command;
use crate::containment::windows::ThreadHandle;
use crate::error::Error;

/// The frozen child's process handle, as its [`Child`] lends it, and the same one after
/// [`resume`](SuspendedChild::resume).
///
/// Before `resume` the child has no descendants, so a job of your own
/// ([`Job::assign`](crate::Job::assign)) assigned now holds its whole tree. The resume and the drop
/// stay cosca's.
impl AsHandle for SuspendedChild {
    fn as_handle(&self) -> BorrowedHandle<'_> {
        self.child.as_handle()
    }
}

/// Test-only accessors, `pub` so integration tests can call them.
impl SuspendedChild {
    /// Test-only: whether the child is inside its containment job.
    #[doc(hidden)]
    pub fn test_job_handle_contains_self(&self) -> bool {
        self.child.test_job_handle_contains_self()
    }

    /// Test-only: whether the child's containment job kills its members when its last handle closes.
    /// `false` if the child is not job-contained; panics if the job's limits cannot be queried.
    #[doc(hidden)]
    pub fn test_job_kills_on_close(&self) -> bool {
        self.child.tree.job_kills_on_close_for_test()
    }
}

/// How `cmd` is held when spawned frozen as `mode` asks, or why it cannot be, decided before
/// anything of it is touched or any runtime is asked for: both frozen spawns ask this first.
pub(crate) fn resolve(cmd: &Command, mode: SuspendMode) -> Result<Suspension, Error> {
    let suspension = match mode {
        SuspendMode::Portable | SuspendMode::StartSuspended => Suspension::StartSuspended,
        SuspendMode::HoldBeforeExec => {
            return Err(Error::Unsupported {
                op: format!("spawn_suspended_with(SuspendMode::{mode:?})"),
                platform: "windows",
                detail: "a Windows process cannot be held before exec: CreateProcessW creates it with \
                         its program already loaded; StartSuspended holds it before its first \
                         instruction"
                    .into(),
                source: None,
            });
        }
    };
    if cmd.get_elevate() {
        return Err(Error::Unsupported {
            op: format!("spawn_suspended_with(SuspendMode::{mode:?}) with elevate()"),
            platform: "windows",
            detail: "an elevated spawn goes through ShellExecuteEx, which cannot create a process \
                     suspended; drop one of the two"
                .into(),
            source: None,
        });
    }
    Ok(suspension)
}

pub(crate) use super::loaded::ExecWait;

/// The child's initial thread, as the start returned it, closed once `release` has resumed it.
#[derive(Debug)]
pub(crate) struct Hold(Option<ThreadHandle>);

/// The uncommitted spawn of `cmd`, whose suspended request creates the child suspended.
pub(crate) fn spawn_held<K: crate::identity::Kernel + Send + 'static>(
    cmd: &mut Command,
    policy: SpawnPolicy,
    kernel: K,
) -> Result<(Child, Hold), SpawnFailure> {
    crate::child::spawn::windows::spawn_held(cmd, policy, kernel).map(|(child, thread)| (child, Hold(thread)))
}

/// Resume the child's initial thread, which must have been suspended exactly once.
pub(crate) fn release(child: &Child, Hold(thread): Hold) -> Result<ExecWait, ResumeFailure> {
    ThreadHandle::kept(thread)
        .and_then(|thread| thread.release(child.as_handle().as_raw_handle()))
        .map_err(ResumeFailure::Release)?;
    Ok(ExecWait)
}
