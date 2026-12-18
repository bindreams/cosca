//! An environment ([`Env`]), which of its pairs a child can be given, and the `PATH` a search reads from
//! pairs. On Windows also the environment block, and the wide strings handed to Win32.

use std::ffi::OsStr;
#[cfg(unix)]
use std::ffi::OsString;

use crate::error::Error;

#[cfg(windows)]
mod block;
mod entries;
#[cfg(windows)]
mod key;
#[cfg(unix)]
mod posix;
#[cfg(windows)]
mod wide;

#[cfg(windows)]
use block::process_entries;
#[cfg(windows)]
pub(crate) use block::read_block;
#[cfg(all(test, windows))]
pub(crate) use entries::entries_tests::env_of;
pub use entries::Env;
#[cfg(windows)]
pub(crate) use key::EnvKey;
#[cfg(unix)]
use posix::{process_entries, EnvKey};
#[cfg(windows)]
pub(crate) use wide::{debug_assert_no_nul_wide, ensure_no_nul_wide, to_wide_nul};

/// Refuse a pair no child can read back as the variable it names, with `InvalidInput`:
///
/// - a NUL in either part, at which the child's entry would end;
/// - an empty name: the entry `=value` names no variable;
/// - a name with `=` after its first character: a child's name runs to the first such `=` (std's
///   reading on both hosts, glibc's and Windows' own), so `A=B` with value `v` reads as `A` = `B=v`.
///
/// A leading `=` is allowed: Windows keeps each drive's current directory under a name such as
/// `=C:`.
///
/// Every spawn calls this on its command's pairs at its entry, before its routes split, and each
/// host's [`lookup::find`](crate::lookup::find) on the pairs it is handed.
pub(crate) fn ensure_child_pair(key: &OsStr, value: &OsStr) -> Result<(), Error> {
    let refused = |message: String| {
        Err(Error::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            message,
        )))
    };
    let name = key.as_encoded_bytes();
    if name.contains(&0) {
        return refused("the environment key contains a NUL".into());
    }
    if value.as_encoded_bytes().contains(&0) {
        return refused("the environment value contains a NUL".into());
    }
    if name.is_empty() {
        return refused("the environment key is empty, which names no variable".into());
    }
    // `=` is one byte in every encoding `as_encoded_bytes` gives, never part of another character.
    if name[1..].contains(&b'=') {
        return refused(format!(
            "the environment key {key:?} holds '=' after its first character, where a child's name ends"
        ));
    }
    Ok(())
}

/// One step of reading a child's `PATH` from its pairs in order: `path` takes `value` when it is
/// still `None` and `key` is exactly `PATH`, so after the last pair it holds the first such entry, as
/// `getenv` reads it.
///
/// That is `getenv`'s answer only because no name holds `=` after its first character: a spawn
/// refuses such a pair ([`ensure_child_pair`]), and the reading of this process's environment never
/// makes one. A pair `("PATH=/x", "y")` would be the child's `PATH`, `/x=y`, and not taken here.
#[cfg(unix)]
pub(crate) fn keep_first_path<V>(path: &mut Option<V>, key: &OsStr, value: V) {
    if path.is_none() && key == "PATH" {
        *path = Some(value);
    }
}

/// The `PATH` of `env`, by [`keep_first_path`]. `None` when it has none.
#[cfg(unix)]
pub(crate) fn path_of(env: &[(OsString, OsString)]) -> Option<&OsStr> {
    let mut path = None;
    for (key, value) in env {
        keep_first_path(&mut path, key, value.as_os_str());
    }
    path
}

#[cfg(test)]
#[path = "env_tests.rs"]
mod env_tests;
