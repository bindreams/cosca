//! The environment a unix child gets, built in the parent from the one reading of this process's
//! environment the spawn makes (`vars_os`), changed by the command's ops. The program lookup
//! ([`super::program`]) and the child share it, so the `PATH` that is searched is the `PATH` the child has.
//!
//! The reading drops an `environ` entry with no `=`, so no Unix child gets one. A Linux child gets the
//! list. A macOS child, start-suspended or not, gets one entry per name, in name order, even when nothing
//! changes the environment ([`one_per_name`]). [`child_env_over`] says which entry of a duplicated name a
//! child gets.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};

use crate::command::{Command, EnvOp};
use crate::containment::MarkerOp;

/// The environment `cmd`'s child gets: `inherited` (this process's, as the spawn read it) with `cmd`'s ops
/// applied, then the spawn's change to the nesting marker (see [`child_env_over`] for the form), and
/// whether `inherited` carries the marker (this process is inside a contained root's tree), for
/// [`prepare`](crate::containment::prepare). The change is decided here so that the program is searched
/// for over the `PATH` the child has.
pub(super) fn child_env_of(cmd: &Command, inherited: Vec<(OsString, OsString)>) -> (Vec<(OsString, OsString)>, bool) {
    let marker_present = inherited.iter().any(|(key, _)| key == crate::containment::NESTED_ENV);
    let marker = crate::containment::child_marker_op(&cmd.contain_request(), marker_present);
    (
        child_env_over(inherited.into_iter(), cmd.env_ops(), marker),
        marker_present,
    )
}

/// `inherited` with `ops` applied in order, then `marker`.
///
/// When nothing changes it, this is `inherited` as it is, in its order with duplicates kept: a Linux child
/// gets every entry, and a macOS child the first entry of a duplicated name ([`one_per_name`]). When
/// anything changes it (an op, or a `marker` other than `Keep`), it is in name order with one entry per
/// name, the last, on both.
pub(super) fn child_env_over(
    inherited: impl Iterator<Item = (OsString, OsString)>,
    ops: &[EnvOp],
    marker: MarkerOp,
) -> Vec<(OsString, OsString)> {
    if ops.is_empty() && marker == MarkerOp::Keep {
        return inherited.collect();
    }
    let mut env: BTreeMap<OsString, OsString> = inherited.collect();
    for op in ops {
        match op {
            EnvOp::Set(key, value) => {
                env.insert(key.clone(), value.clone());
            }
            EnvOp::Remove(key) => {
                env.remove(key);
            }
            EnvOp::Clear => env.clear(),
        }
    }
    match marker {
        MarkerOp::Keep => {}
        MarkerOp::Set => {
            env.insert(OsString::from(crate::containment::NESTED_ENV), OsString::from("1"));
        }
        MarkerOp::Remove => {
            env.remove(OsStr::new(crate::containment::NESTED_ENV));
        }
    }
    env.into_iter().collect()
}

/// `env` with one entry per name, the first (`getenv`'s answer, the one [`path_of`] reads), in name order:
/// the environment of every macOS child. std keeps a command's environment as a map in name order and
/// builds its envp from that, so the child std execs and the start-suspended one, both handed this, get
/// the same envp.
#[cfg(not(target_os = "linux"))]
pub(super) fn one_per_name(env: &[(OsString, OsString)]) -> BTreeMap<&OsStr, &OsStr> {
    let mut kept = BTreeMap::new();
    for (key, value) in env {
        kept.entry(key.as_os_str()).or_insert(value.as_os_str());
    }
    kept
}

/// The `PATH` of `env`: the first entry, as `getenv` reads it. `None` when it has none.
pub(crate) fn path_of(env: &[(OsString, OsString)]) -> Option<&OsStr> {
    env.iter()
        .find(|(key, _)| key == "PATH")
        .map(|(_, value)| value.as_os_str())
}

#[cfg(test)]
#[path = "child_env_tests.rs"]
mod child_env_tests;
