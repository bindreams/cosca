//! An environment ([`Env`]), and which of its pairs a child can be given. On Windows also the environment block, and the wide strings handed to Win32.

use std::ffi::OsStr;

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
#[cfg(test)]
pub(crate) use entries::entries_tests::env_of;
pub use entries::Env;
#[cfg(windows)]
pub(crate) use key::EnvKey;
#[cfg(unix)]
use posix::{process_entries, EnvKey};
#[cfg(windows)]
pub(crate) use wide::{debug_assert_no_nul_wide, ensure_no_nul_wide, to_wide_nul};

/// Refuse a name that holds a NUL, with `InvalidInput`: no variable has one.
pub(crate) fn ensure_no_nul_key(key: &OsStr) -> Result<(), Error> {
    if key.as_encoded_bytes().contains(&0) {
        return Err(Error::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "the environment key contains a NUL",
        )));
    }
    Ok(())
}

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
/// Every spawn calls this on its command's pairs at its entry, before its routes split, and
/// [`lookup::find`](crate::lookup::find) on the entries of the environment it is handed.
pub(crate) fn ensure_child_pair(key: &OsStr, value: &OsStr) -> Result<(), Error> {
    let refused = |message: String| {
        Err(Error::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            message,
        )))
    };
    ensure_no_nul_key(key)?;
    let name = key.as_encoded_bytes();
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

#[cfg(test)]
#[path = "env_tests.rs"]
mod env_tests;
