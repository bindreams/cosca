//! The Linux held spawn: the ordinary spawn on the fork-exec core, with the hold before the `execve` as
//! the child's last step ([`hold`](crate::child::spawn::hold)). `resume` releases the hold and waits for
//! the `execve`.

use super::{ResumeFailure, SuspendMode, Suspension};
use crate::child::spawn::fork_spawn::warn_garbled;
use crate::child::spawn::moved_channel::{self, Execed};
use crate::child::spawn::policy::SpawnPolicy;
use crate::child::spawn::SpawnFailure;
use crate::child::Child;
use crate::command::Command;
use crate::error::Error;
use crate::os_process::drive::{Step, Waitable};

pub(crate) use crate::child::spawn::hold::Hold;

/// How `cmd` is held as `mode` asks, or why it cannot be. Called first, before the command is touched or
/// a runtime is needed.
pub(crate) fn resolve(cmd: &Command, mode: SuspendMode) -> Result<Suspension, Error> {
    let suspension = match mode {
        SuspendMode::Portable | SuspendMode::HoldBeforeExec => Suspension::HoldBeforeExec,
        SuspendMode::StartSuspended => {
            return Err(Error::Unsupported {
                op: format!("spawn_suspended_with(SuspendMode::{mode:?})"),
                platform: "linux",
                detail: "cosca cannot start a Linux process stopped at its first instruction; \
                         SuspendMode::HoldBeforeExec holds it before exec"
                    .into(),
                source: None,
            });
        }
    };
    if cmd.elevation_request().enabled {
        return Err(Error::Unsupported {
            op: format!("spawn_suspended_with(SuspendMode::{mode:?}) with elevate()"),
            platform: "linux",
            detail: "an elevated spawn runs its program through a front (sudo, doas, pkexec), and the \
                     hold before exec would hold the front, not the program; drop one of the two"
                .into(),
            source: None,
        });
    }
    Ok(suspension)
}

/// Spawns `cmd` held and returns the child with its hold; the child is still uncommitted.
pub(crate) fn spawn_held<K: crate::identity::Kernel + Send + 'static>(
    cmd: &mut Command,
    policy: SpawnPolicy,
    kernel: K,
) -> Result<(Child, Hold), SpawnFailure> {
    crate::child::spawn::spawn_held(cmd, policy, kernel)
}

/// Releases the hold; the returned wait confirms the `execve`. A failed send is
/// [`ResumeFailure::NotStarted`]: the one-byte release is sent whole or not at all, so the child, still
/// held, never ran.
pub(crate) fn release(child: &Child, hold: Hold) -> Result<ExecWait, ResumeFailure> {
    hold.release()
        .map(|wait| ExecWait::new(wait, child.pid()))
        .map_err(|e| ResumeFailure::NotStarted(Error::Io(crate::error::io_context(RELEASE, e))))
}

/// The wait for the released child's `execve`, as `resume` reads it. A channel that cannot be read proves
/// nothing: the program is taken to have started, with a warning.
#[derive(Debug)]
pub(crate) struct ExecWait {
    wait: moved_channel::ExecWait,
    pid: u32,
}

impl ExecWait {
    pub(crate) fn new(wait: moved_channel::ExecWait, pid: u32) -> ExecWait {
        ExecWait { wait, pid }
    }
}

impl Waitable for ExecWait {
    type Output = Result<(), Error>;

    fn look(&mut self) -> Result<Step<'_, Self::Output>, Error> {
        Ok(match self.wait.look()? {
            Step::Done(Ok(Execed::Started)) => Step::Done(Ok(())),
            Step::Done(Ok(Execed::Garbled(e))) => {
                warn_garbled(self.pid, &e, true);
                Step::Done(Ok(()))
            }
            Step::Done(Err(cause)) => Step::Done(Err(cause)),
            Step::Wait(on) => Step::Wait(on),
            Step::Recheck => Step::Recheck,
        })
    }
}

/// What failed for a held child whose release could not be sent.
pub(crate) const RELEASE: &str = "sending the held child's release";
