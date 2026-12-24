//! The POSIX half of an environment: exact names, and this process's `environ`.

use std::ffi::{OsStr, OsString};

use crate::error::Error;

/// A variable's name, compared by its bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct EnvKey<'a>(&'a OsStr);

impl<'a> EnvKey<'a> {
    pub(crate) fn new(name: &'a OsStr) -> Self {
        Self(name)
    }
}

/// This process's variables in order, duplicates kept. An entry with no `=` after its first byte is
/// skipped.
pub(super) fn process_entries() -> Result<Vec<(OsString, OsString)>, Error> {
    Ok(std::env::vars_os().collect())
}
