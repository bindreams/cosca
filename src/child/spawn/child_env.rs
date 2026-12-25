//! What a spawn does to the environment its child inherits. The [`Env`] is the spawn's one reading of this
//! process's, and the program lookup searches the result, so the `PATH` that is searched is the `PATH` the
//! child has.

use std::ffi::OsStr;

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

/// What [`child_env_of`] makes of the environment a spawn read.
pub(super) struct ChildEnvironment {
    /// The environment the child gets.
    pub env: Env,
    /// Whether the environment read carries the nesting marker: this process is inside a contained root's tree.
    pub marker_present: bool,
    /// `false` when the command has no environment calls and the marker already was as the spawn leaves it.
    #[cfg_attr(
        not(windows),
        allow(
            dead_code,
            reason = "only a Windows spawn hands an unchanged child the block as read"
        )
    )]
    pub changed: bool,
}

/// The environment `cmd`'s child gets: `env` (this process's, as the spawn read it) with `cmd`'s calls
/// applied, then the spawn's change to the nesting marker.
pub(super) fn child_env_of(cmd: &Command, mut env: Env) -> ChildEnvironment {
    let marker_present = env.get(NESTED_ENV).is_some();
    apply(&mut env, cmd.env_ops());
    let mut changed = !cmd.env_ops().is_empty();
    match child_marker_op(&cmd.contain_request()) {
        MarkerOp::Set if env.get(NESTED_ENV) != Some(OsStr::new("1")) => {
            env.set(NESTED_ENV, "1");
            changed = true;
        }
        MarkerOp::Remove if env.get(NESTED_ENV).is_some() => {
            env.remove(NESTED_ENV);
            changed = true;
        }
        MarkerOp::Keep | MarkerOp::Set | MarkerOp::Remove => {}
    }
    ChildEnvironment {
        env,
        marker_present,
        changed,
    }
}

#[cfg(all(test, unix))]
#[path = "child_env_tests.rs"]
mod child_env_tests;
