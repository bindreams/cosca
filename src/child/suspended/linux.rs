//! The Linux held spawn: the ordinary spawn on the fork-exec core, with the hold before the `execve` as
//! the child's last step ([`hold`](crate::child::spawn::hold)). `resume` releases the hold and waits for
//! the `execve`.

use std::io;

use super::{SuspendMode, Suspension};
use crate::child::spawn::policy::SpawnPolicy;
use crate::child::spawn::SpawnFailure;
use crate::child::Child;
use crate::command::Command;
use crate::error::Error;

pub(crate) use crate::child::spawn::hold::{ExecWait, Hold};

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

/// Releases the hold; the returned wait confirms the `execve`.
pub(crate) fn release(_child: &Child, hold: Hold) -> io::Result<ExecWait> {
    hold.release()
}
