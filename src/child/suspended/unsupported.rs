//! Off Windows there is no frozen spawn yet: every mode is refused.

use super::{SuspendMode, Suspension};
use crate::child::{Child, SuspendedChild};
use crate::command::Command;
use crate::error::Error;

/// The refusal both frozen spawns give, for every mode, before anything of the command is touched
/// or any runtime is asked for.
pub(crate) fn resolve(_cmd: &Command, mode: SuspendMode) -> Result<Suspension, Error> {
    Err(Error::Unsupported {
        op: format!("spawn_suspended_with(SuspendMode::{mode:?})"),
        platform: std::env::consts::OS,
        detail: "this version of cosca offers no suspended spawn on this platform".into(),
        source: None,
    })
}

pub(super) fn spawn(cmd: &mut Command, mode: SuspendMode) -> Result<SuspendedChild, Error> {
    let suspension = resolve(cmd, mode)?;
    unreachable!("resolve refuses every mode off Windows, yet gave {suspension:?}")
}

/// There is no `SuspendedChild` to resume here: `spawn` never returns one.
pub(super) fn release(_child: &Child) -> std::io::Result<()> {
    unreachable!("spawn_suspended_with never returns a SuspendedChild off Windows")
}
