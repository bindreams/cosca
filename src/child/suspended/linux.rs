//! The Linux held spawn: the ordinary spawn on the fork-exec core, with the hold before the `execve` as
//! the child's last step ([`hold`](crate::child::spawn::hold)). `resume` releases the hold and waits for
//! the `execve`.

use std::io;

use super::{SuspendMode, Suspension};
use crate::child::spawn::policy::SpawnPolicy;
use crate::child::spawn::{spawn_uncommitted, SpawnFailure};
use crate::child::Child;
use crate::command::Command;
use crate::error::Error;

pub(crate) use crate::child::spawn::hold::{ExecWait, Hold};

/// How `cmd` is held as `mode` asks, or why it cannot be, before anything of it is touched or any
/// runtime is asked for: both frozen spawns answer with it first.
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

/// The uncommitted spawn of `cmd`, which carries the hold-before-exec request, returned once its child
/// is held.
pub(crate) fn spawn_held<K: crate::identity::Kernel + Send + 'static>(
    cmd: &mut Command,
    policy: SpawnPolicy,
    kernel: K,
) -> Result<(Child, Hold), SpawnFailure> {
    let mut child = spawn_uncommitted(cmd, policy, kernel)?;
    let hold = child.hold.take().expect("a held spawn's child carries its hold");
    Ok((child, hold))
}

/// Sends the child its release: it goes on to its `execve`, which the returned wait confirms.
pub(crate) fn release(_child: &Child, hold: Hold) -> io::Result<ExecWait> {
    hold.release()
}
