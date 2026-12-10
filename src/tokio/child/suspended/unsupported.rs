//! Off Windows there is no frozen spawn yet: every mode is refused.

use super::{Child, SuspendedChild};
use crate::child::suspended::platform::resolve;
use crate::error::Error;
use crate::tokio::Command;
use crate::SuspendMode;

/// Refused before the command is touched, and before any runtime is asked for, so no hop is made.
pub(super) async fn spawn(cmd: &mut Command, mode: SuspendMode) -> Result<SuspendedChild, Error> {
    let suspension = resolve(cmd.as_sync_mut(), mode)?;
    unreachable!("resolve refuses every mode off Windows, yet gave {suspension:?}")
}

/// There is no `SuspendedChild` to resume here: `spawn` never returns one.
pub(super) fn release(_child: &Child) -> std::io::Result<()> {
    unreachable!("spawn_suspended_with never returns a SuspendedChild off Windows")
}
