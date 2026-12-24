//! [`Env`], an environment as the OS holds one: names and values in order, duplicates kept.

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};

use super::{process_entries, EnvKey};
use crate::error::Error;

/// An environment: an ordered list of variables, such as [`lookup::find`](crate::lookup::find) searches
/// with.
///
/// Names are compared as the host compares them: exactly on POSIX; on Windows without regard to case,
/// each UTF-16 unit by Windows' own table (`Path` is `PATH`, and `ß` is not `SS`).
///
/// An environment a process is started with can hold one name twice, and reading it keeps both entries.
/// A program that asks for such a name is given the first entry, and so is [`get`](Self::get).
/// [`raw`](Self::raw) shows every entry.
///
/// A name or a value is held as given. One that no child can be given (see
/// [`Command::env`](crate::Command::env)) is refused where the environment is used.
///
/// # Examples
///
/// ```
/// use cosca::Env;
///
/// let mut env = Env::new();
/// env.set("PATH", "/usr/bin");
/// env.set("LANG", "C");
/// env.set("PATH", "/opt/bin");
/// assert_eq!(env.get("PATH"), Some("/opt/bin".as_ref()));
/// env.remove("PATH");
/// assert_eq!(env.get("PATH"), None);
/// ```
#[derive(Clone, Debug, Default)]
pub struct Env {
    entries: Vec<(OsString, OsString)>,
}

impl Env {
    /// An environment with no variables.
    pub fn new() -> Self {
        Self::default()
    }

    /// This process's environment as it is now, in its order, duplicates kept. An entry with no `=`
    /// after its first character names no variable and is left out.
    ///
    /// # Errors
    ///
    /// Windows: the OS's error when it cannot give the environment. A Unix read does not fail.
    pub fn from_process() -> Result<Self, Error> {
        Ok(Self {
            entries: process_entries()?,
        })
    }

    /// The variables of `block`, duplicates kept in its order.
    #[cfg(windows)]
    pub(crate) fn from_block(block: &[u16]) -> Self {
        Self {
            entries: super::block::entries(block).collect(),
        }
    }

    /// The value of `name`: its first entry's.
    pub fn get(&self, name: impl AsRef<OsStr>) -> Option<&OsStr> {
        let name = name.as_ref();
        let key = EnvKey::new(name);
        self.entries
            .iter()
            .find(|(name, _)| EnvKey::new(name) == key)
            .map(|(_, value)| value.as_os_str())
    }

    /// Give `name` the value `value`.
    ///
    /// A name that is present keeps its first entry's place and spelling, and its later entries are
    /// dropped: on Windows, `PATH` set over an entry `Path=a` leaves `Path` with the new value, also where
    /// a later duplicate is spelled `PATH`. A new name goes before the first entry whose name sorts after
    /// it, else last.
    pub fn set(&mut self, name: impl AsRef<OsStr>, value: impl AsRef<OsStr>) {
        let name = name.as_ref();
        let key = EnvKey::new(name);
        let mut value = Some(value.as_ref().to_os_string());
        // Where a new name goes: the index of the first entry whose name sorts after it.
        let mut after = None;
        let mut others = 0;
        self.entries.retain_mut(|(present, held)| {
            let order = EnvKey::new(present).cmp(&key);
            if order.is_eq() {
                // Taken by the first match, so a later one finds none and goes.
                return value.take().map(|value| *held = value).is_some();
            }
            if order.is_gt() {
                after.get_or_insert(others);
            }
            others += 1;
            true
        });
        if let Some(value) = value {
            self.entries
                .insert(after.unwrap_or(self.entries.len()), (name.to_os_string(), value));
        }
    }

    /// Remove every entry of `name`.
    pub fn remove(&mut self, name: impl AsRef<OsStr>) {
        let name = name.as_ref();
        let key = EnvKey::new(name);
        self.entries.retain(|(present, _)| EnvKey::new(present) != key);
    }

    /// The variables in order, each name once, with the value [`get`](Self::get) answers.
    pub fn iter(&self) -> impl Iterator<Item = (&OsStr, &OsStr)> {
        let mut seen = BTreeSet::new();
        self.entries
            .iter()
            .filter(move |(name, _)| seen.insert(EnvKey::new(name)))
            .map(|(name, value)| (name.as_os_str(), value.as_os_str()))
    }

    /// Every entry in order, duplicates included.
    pub fn raw(&self) -> &[(OsString, OsString)] {
        &self.entries
    }

    /// Every entry, to change as a list: nothing orders or merges what is done here.
    pub fn raw_mut(&mut self) -> &mut Vec<(OsString, OsString)> {
        &mut self.entries
    }
}

#[cfg(test)]
#[path = "entries_tests.rs"]
pub(crate) mod entries_tests;
