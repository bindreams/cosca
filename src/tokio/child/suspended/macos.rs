//! The macOS async frozen spawn: the sync start-suspended spawn, whose wait for the stop runs on the
//! blocking pool with the rest of the spawn.

use super::{Child, SuspendedChild};
use crate::child::suspended::platform::{resolve, spawn_stopped};
use crate::child::suspended::spawn_frozen;
use crate::error::Error;
use crate::tokio::child::async_policy;
use crate::tokio::spawn::{on_pool, spawn_failure};
use crate::tokio::Command;
use crate::SuspendMode;

pub(super) async fn spawn(cmd: &mut Command, mode: SuspendMode) -> Result<SuspendedChild, Error> {
    // Before the runtime is asked for: a refusal is the same verdict inside and outside one.
    let suspension = resolve(cmd.as_sync_mut(), mode)?;
    let policy = async_policy();
    let (child, wanted_kill_on_drop) = on_pool(
        cmd.as_sync_mut(),
        "cosca::tokio::Command::spawn_suspended_with",
        move |cmd| {
            spawn_frozen(cmd, suspension, |cmd| {
                spawn_stopped(cmd, policy, crate::identity::HostKernel)
            })
        },
    )
    .await
    .map_err(spawn_failure)??;
    Ok(SuspendedChild {
        child: Child::from_sync(child),
        wanted_kill_on_drop,
        suspension,
    })
}

/// The sync release: one `SIGCONT` send, which waits for nothing.
pub(super) fn release(child: &Child) -> std::io::Result<()> {
    crate::child::suspended::platform::release(&child.inner)
}
