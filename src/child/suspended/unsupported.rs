//! This platform has no frozen spawn yet: every mode is refused.

use super::{ResumeFailure, SuspendMode, Suspension};
use crate::child::spawn::policy::SpawnPolicy;
use crate::child::spawn::SpawnFailure;
use crate::child::Child;
use crate::command::Command;
use crate::error::Error;
use crate::os_process::drive::{Step, Waitable};

/// No child is ever held here.
#[derive(Debug)]
pub(crate) enum Hold {}

/// No child is ever released here.
#[derive(Debug)]
pub(crate) enum ExecWait {}

impl Waitable for ExecWait {
    type Output = Result<(), ResumeFailure>;

    fn look(&mut self) -> Result<Step<'_, Self::Output>, Error> {
        match *self {}
    }
}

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
) -> Result<(Child, Hold), SpawnFailure> {
    unreachable!("resolve refuses every mode on this platform")
}

/// There is no `SuspendedChild` to resume here: no [`Hold`] exists.
pub(crate) fn release(_child: &Child, hold: Hold) -> std::io::Result<ExecWait> {
    match hold {}
}
