//! This platform has no frozen spawn yet: every mode is refused.

use super::{SuspendMode, Suspension};
use crate::child::spawn::policy::SpawnPolicy;
use crate::child::spawn::SpawnFailure;
use crate::child::Child;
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

/// There is no frozen spawn here: `resolve` refuses every mode first.
pub(crate) fn spawn_held<K: crate::identity::Kernel + Send + 'static>(
    _cmd: &mut Command,
    _policy: SpawnPolicy,
    _kernel: K,
) -> Result<Child, SpawnFailure> {
    unreachable!("resolve refuses every mode on this platform")
}

/// There is no `SuspendedChild` to resume here: `spawn` never returns one.
pub(crate) fn release(_child: &Child) -> std::io::Result<()> {
    unreachable!("spawn_suspended_with never returns a SuspendedChild on this platform")
}
