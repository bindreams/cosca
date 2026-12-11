//! The Windows frozen spawn: the ordinary spawn with a suspended request, and the token it leaves.

use super::{ResumeFailure, SuspendMode, Suspension};
use crate::child::spawn::policy::SpawnPolicy;
use crate::child::spawn::{spawn_uncommitted, SpawnFailure};
use crate::child::{Child, SuspendedChild};
use crate::command::Command;
use crate::containment::windows::{resume_initial_threads, SuspendCount};
use crate::error::Error;
use crate::os_process::drive::{Step, Waitable};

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
    if cmd.elevation_request().enabled {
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

/// A suspended child carries nothing beyond its process handle, which [`release`] resumes through.
#[derive(Debug)]
pub(crate) struct Hold;

/// The wait for the program's start after [`release`]: the program is loaded already, so a resumed
/// thread runs it, and the first look is done.
#[derive(Debug)]
pub(crate) struct ExecWait;

impl Waitable for ExecWait {
    type Output = Result<(), ResumeFailure>;

    fn look(&mut self) -> Result<Step<'_, Self::Output>, Error> {
        Ok(Step::Done(Ok(())))
    }
}

/// The uncommitted spawn of `cmd`, whose suspended request creates the child suspended.
pub(crate) fn spawn_held<K: crate::identity::Kernel + Send + 'static>(
    cmd: &mut Command,
    policy: SpawnPolicy,
    kernel: K,
) -> Result<(Child, Hold), SpawnFailure> {
    Ok((spawn_uncommitted(cmd, policy, kernel)?, Hold))
}

/// Resume the child's initial thread, which must have been suspended exactly once.
pub(crate) fn release(child: &Child, _hold: Hold) -> std::io::Result<ExecWait> {
    resume_initial_threads(child.process_handle(), SuspendCount::ExactlyOne)?;
    Ok(ExecWait)
}
