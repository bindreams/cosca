//! A raw spawn's child environment ([`ChildEnv`]), captured once per spawn from an [`EnvSnapshot`] and a
//! recorded [`EnvOp`] sequence, and the NUL checks of every wide string the backend builds.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::os::windows::ffi::OsStrExt;

use super::env_key::EnvKey;
use super::env_snapshot::EnvSnapshot;
use crate::command::EnvOp;
use crate::error::Error;

/// A child's environment: a snapshot of this process's, with ops applied.
pub(crate) enum ChildEnv {
    /// The snapshot's block verbatim, duplicates and order included, as std's NULL block hands a
    /// child this process's own.
    Inherited { block: Vec<u16> },
    /// Rebuilt from the snapshot's variables, as std's `CommandEnv::capture` rebuilds from
    /// `vars_os`.
    Captured(BTreeMap<EnvKey, OsString>),
}

impl ChildEnv {
    /// The environment of a child that inherits `snapshot` unchanged.
    pub(crate) fn inherit(snapshot: &EnvSnapshot) -> Self {
        Self::Inherited {
            block: snapshot.block().to_vec(),
        }
    }

    /// Capture the environment `ops` give a child that inherits `snapshot`, rebuilt even when
    /// `ops` is empty.
    ///
    /// With ops, keys collide when [`EnvKey`] says they are equal and the last write wins.
    ///
    /// The ops are recorded by std's own `Command` (via `apply_env`, exactly as the std
    /// backend records them), so the emitted name is the one std's
    /// `CommandEnv::{set, remove, clear, capture}` produces:
    /// - With no `Clear` in `ops`, a variable in `base` keeps its first name there,
    ///   whatever ops removed or re-set it; any other variable takes the name of the
    ///   first op that named it, a `Remove` included.
    /// - With a `Clear`, `base` and every op before the last `Clear` are dropped, and
    ///   a `Remove` deletes the variable's entry, so the name is that of the first
    ///   `Set` after both the last `Clear` and the variable's last `Remove`.
    pub(crate) fn capture(snapshot: &EnvSnapshot, ops: &[EnvOp]) -> Self {
        // std records the ops; `get_envs` yields its first-name keys and pending values.
        // What std does not expose is `capture`, the merge with `base`, replayed here.
        let mut changes = std::process::Command::new("");
        crate::child::spawn::apply_env(&mut changes, ops);
        let mut vars: BTreeMap<EnvKey, OsString> = BTreeMap::new();
        // std's `clear` flag is only ever set, never reset, so any `Clear` drops `base`.
        if !ops.iter().any(|op| matches!(op, EnvOp::Clear)) {
            for (key, val) in snapshot.vars() {
                // `BTreeMap::insert` keeps an existing equal key: the first name sticks.
                vars.insert(EnvKey::new(&key), val);
            }
        }
        for (key, change) in changes.get_envs() {
            match change {
                Some(val) => {
                    vars.insert(EnvKey::new(key), val.to_os_string());
                }
                None => {
                    vars.remove(&EnvKey::new(key));
                }
            }
        }
        Self::Captured(vars)
    }

    /// The variables of a captured environment, in block order; `None` for an inherited one.
    pub(crate) fn captured_vars(&self) -> Option<impl Iterator<Item = (&OsStr, &OsStr)>> {
        match self {
            Self::Inherited { .. } => None,
            Self::Captured(vars) => Some(vars.iter().map(|(key, val)| (key.name(), val.as_os_str()))),
        }
    }

    /// The `CreateProcessW` block, always passed explicitly, never as NULL, so the child gets
    /// exactly this environment. A captured one is `KEY=VAL\0` entries in [`EnvKey`] order, closed
    /// by a trailing `\0` (a double-NUL terminator); an embedded NUL in any key or value is
    /// [`std::io::ErrorKind::InvalidInput`].
    pub(crate) fn into_block(self) -> Result<Vec<u16>, Error> {
        let vars = match self {
            Self::Inherited { block, .. } => return Ok(block),
            Self::Captured(vars) => vars,
        };
        let mut block: Vec<u16> = Vec::new();
        // An empty-but-present environment is signalled by a leading NUL, so the
        // block is never a lone terminator that `CreateProcessW` reads as "inherit".
        if vars.is_empty() {
            block.push(0);
        }
        for (key, val) in &vars {
            let key = key.name();
            ensure_no_nul_wide("environment key", key)?;
            ensure_no_nul_wide("environment value", val)?;
            block.extend(key.encode_wide());
            block.push(u16::from(b'='));
            block.extend(val.encode_wide());
            block.push(0);
        }
        block.push(0);
        Ok(block)
    }
}

/// Reject a string carrying an embedded NUL, which Win32 would silently truncate at.
///
/// Serves every wide string built out of CALLER INPUT on either Windows launch path: the raw
/// backend's environment block, program token, working directory, argv tokens and command line,
/// and the elevated `SHELLEXECUTEINFOW`'s fields (via `elevation::windows::wide_nul`). `what`
/// names the offending field, so the refusal does not blame one caller's field for another's
/// defect. Shared rather than restated per path — the predicate and the sentence are the same, and
/// two copies of them drifted apart once already.
///
/// The raw backend's program image is the one wide string checked by assertion instead, because
/// it is already refused upstream by the time it is built; see [`debug_assert_no_nul_wide`].
pub(crate) fn ensure_no_nul_wide(what: &str, s: &OsStr) -> Result<(), Error> {
    if s.encode_wide().any(|unit| unit == 0) {
        return Err(Error::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("the {what} contains an embedded NUL, which Win32 would silently truncate"),
        )));
    }
    Ok(())
}

/// Assert the same property of a wide string that is ALREADY REFUSED upstream, rather than one
/// received unchecked here.
///
/// The one caller is `spawn_raw`'s image, and neither of the two ways that image is produced can
/// carry a NUL by the time it arrives:
///
/// - Found by `crate::lookup::windows::find_with` — every one of its answers is gated on
///   `fs::metadata` (through `crate::lookup`'s `is_file`), which fails for any path Win32 cannot
///   encode, so such a path is never returned.
/// - Completed by `raw_executable()`'s `Exact` arm of `windows_raw::target_with` — caller input, but
///   `reject_batch_program` runs FIRST and [`ensure_no_nul_wide`]s that same token as the "program
///   token".
///
/// So a NUL here would be a broken contract upstream, not a caller defect — and refusing it at
/// runtime advertises a caller-facing vector that does not exist, sending a reader to audit an
/// input they do not control. Asserted instead, so it still fails loudly in every debug build the
/// moment either of those two guarantees is dropped.
pub(crate) fn debug_assert_no_nul_wide(what: &str, s: &OsStr) {
    debug_assert!(
        !s.encode_wide().any(|unit| unit == 0),
        "the {what} contains an embedded NUL, which Win32 would silently truncate"
    );
}

#[cfg(test)]
#[path = "env_block_tests.rs"]
mod env_block_tests;
