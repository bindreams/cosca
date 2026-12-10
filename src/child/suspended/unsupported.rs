//! Off Windows there is no frozen spawn yet: every mode is refused.

use super::SuspendMode;
use crate::child::{Child, SuspendedChild};
use crate::command::Command;
use crate::error::Error;

/// The refusal both frozen spawns give, for every mode, before anything of the command is touched
/// or any runtime is asked for.
pub(crate) fn refusal(_cmd: &Command, mode: SuspendMode) -> Option<Error> {
    Some(Error::Unsupported {
        op: format!("spawn_suspended_with(SuspendMode::{mode:?})"),
        platform: std::env::consts::OS,
        detail: "a suspended spawn is implemented on Windows only: a POSIX child cannot be held \
                 before it runs without a gate in the child before exec, which std's blocking spawn \
                 does not allow"
            .into(),
        source: None,
    })
}

pub(super) fn spawn(cmd: &mut Command, mode: SuspendMode) -> Result<SuspendedChild, Error> {
    Err(refusal(cmd, mode).expect("every mode is refused here"))
}

/// There is no `SuspendedChild` to resume here: `spawn` never returns one.
pub(super) fn release(_child: &Child) -> std::io::Result<()> {
    unreachable!("spawn_suspended_with never returns a SuspendedChild off Windows")
}
