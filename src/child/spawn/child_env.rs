//! What a spawn does to the environment its child inherits. The [`Env`] is the spawn's one reading of this
//! process's. On Unix and the raw Windows route the program lookup searches the result, so the `PATH` that
//! is searched is the `PATH` the child has.

use crate::command::EnvOp;
#[cfg(unix)]
use crate::{command::Command, containment::MarkerOp};
use crate::{containment::NESTED_ENV, Env};

/// Apply a command's environment calls to `env`, in the order they were made.
pub(crate) fn apply(env: &mut Env, ops: &[EnvOp]) {
    for op in ops {
        match op {
            EnvOp::Set(name, value) => env.set(name, value),
            EnvOp::Remove(name) => env.remove(name),
            EnvOp::Clear => *env = Env::new(),
        }
    }
}

/// Give a child the nesting marker. After [`apply`], so that it survives an `env_clear`.
pub(super) fn mark(env: &mut Env) {
    env.set(NESTED_ENV, "1");
}

/// The environment `cmd`'s child gets: `env` (this process's, as the spawn read it) with `cmd`'s calls
/// applied, then the spawn's change to the nesting marker, and whether `env` carried the marker (this
/// process is inside a contained root's tree), for [`prepare`](crate::containment::prepare).
#[cfg(unix)]
pub(super) fn child_env_of(cmd: &Command, mut env: Env) -> (Env, bool) {
    let marker_present = env.get(NESTED_ENV).is_some();
    apply(&mut env, cmd.env_ops());
    match crate::containment::child_marker_op(&cmd.contain_request(), marker_present) {
        MarkerOp::Keep => {}
        MarkerOp::Set => mark(&mut env),
        MarkerOp::Remove => env.remove(NESTED_ENV),
    }
    (env, marker_present)
}

#[cfg(all(test, unix))]
#[path = "child_env_tests.rs"]
mod child_env_tests;
