//! What a spawn does to the environment its child inherits. The [`Env`] is the spawn's one reading of this
//! process's, and the program lookup searches the result, so the `PATH` that is searched is the `PATH` the
//! child has.

use crate::command::{Command, EnvOp};
use crate::containment::{child_marker_op, MarkerOp, NESTED_ENV};
use crate::Env;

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

/// The environment `cmd`'s child gets: `env` (this process's, as the spawn read it) with `cmd`'s calls
/// applied, then the spawn's change to the nesting marker, and whether `env` carried the marker (this
/// process is inside a contained root's tree), which decides whether the spawn is a root
/// ([`is_root_spawn`](crate::containment::dispatch::is_root_spawn)).
pub(super) fn child_env_of(cmd: &Command, mut env: Env) -> (Env, bool) {
    let marker_present = env.get(NESTED_ENV).is_some();
    apply(&mut env, cmd.env_ops());
    match child_marker_op(&cmd.contain_request(), marker_present) {
        MarkerOp::Keep => {}
        MarkerOp::Set => env.set(NESTED_ENV, "1"),
        MarkerOp::Remove => env.remove(NESTED_ENV),
    }
    (env, marker_present)
}

#[cfg(all(test, unix))]
#[path = "child_env_tests.rs"]
mod child_env_tests;
