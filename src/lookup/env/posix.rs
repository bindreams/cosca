//! The POSIX half of an environment: exact names, and this process's `environ`.

use std::ffi::{OsStr, OsString};

use crate::error::Error;

/// A variable's name, compared by its bytes.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct EnvKey(OsString);

impl EnvKey {
    pub(crate) fn new(name: &OsStr) -> Self {
        Self(name.to_os_string())
    }
}

/// This process's variables in order, duplicates kept. An entry with no `=` after its first byte is
/// skipped.
pub(super) fn process_entries() -> Result<Vec<(OsString, OsString)>, Error> {
    Ok(std::env::vars_os().collect())
}
