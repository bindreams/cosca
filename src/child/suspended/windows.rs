//! The Windows frozen spawn: the ordinary spawn with a suspended request, and the token it leaves.

use super::{spawn_frozen, SuspendMode, Suspension};
use crate::child::spawn::policy::SpawnPolicy;
use crate::child::spawn::spawn_uncommitted;
use crate::child::{Child, SuspendedChild};
use crate::command::Command;
use crate::containment::windows::{resume_initial_threads, SuspendCount};
use crate::error::Error;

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

/// How Windows holds every child it spawns frozen: `CREATE_SUSPENDED`.
pub(crate) const SUSPENSION: Suspension = Suspension::StartSuspended;

/// Why `cmd` cannot be spawned frozen as `mode` asks, before anything of it is touched or any
/// runtime is asked for: both frozen spawns answer with it first.
pub(crate) fn refusal(cmd: &Command, mode: SuspendMode) -> Option<Error> {
    match mode {
        SuspendMode::Portable | SuspendMode::StartSuspended => {}
        SuspendMode::HoldBeforeExec => {
            return Some(Error::Unsupported {
                op: format!("spawn_suspended_with(SuspendMode::{mode:?})"),
                platform: "windows",
                detail: "a Windows process cannot be held before exec: CreateProcessW creates it with \
                         its program already loaded; StartSuspended holds it before its first \
                         instruction"
                    .into(),
                source: None,
            });
        }
    }
    cmd.elevation_request().enabled.then(|| Error::Unsupported {
        op: "spawn_suspended() with elevate()".into(),
        platform: "windows",
        detail: "an elevated spawn goes through ShellExecuteEx, which cannot create a process \
                 suspended; drop one of the two"
            .into(),
        source: None,
    })
}

pub(super) fn spawn(cmd: &mut Command, mode: SuspendMode) -> Result<SuspendedChild, Error> {
    spawn_suspended_with_kernel(cmd, mode, crate::identity::HostKernel)
}

/// [`spawn`] asking `kernel`, as [`spawn_with`](crate::child::spawn::spawn_with) is for the
/// ordinary spawn.
pub(crate) fn spawn_suspended_with_kernel<K: crate::identity::Kernel + Send + 'static>(
    cmd: &mut Command,
    mode: SuspendMode,
    kernel: K,
) -> Result<SuspendedChild, Error> {
    if let Some(refusal) = refusal(cmd, mode) {
        return Err(refusal);
    }
    let (child, wanted_kill_on_drop) =
        spawn_frozen(cmd, SUSPENSION, |cmd| spawn_uncommitted(cmd, SpawnPolicy::SYNC, kernel))?;
    Ok(SuspendedChild {
        child,
        wanted_kill_on_drop,
        suspension: SUSPENSION,
    })
}

/// Resume the child's initial thread, which must have been suspended exactly once.
pub(super) fn release(child: &Child) -> std::io::Result<()> {
    resume_initial_threads(child.process_handle(), SuspendCount::ExactlyOne)
}
