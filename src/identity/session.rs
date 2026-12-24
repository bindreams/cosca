//! What stored ids are relative to: [`Session`].

use super::{backend, Key};
use crate::error::{Error, SessionErrorKind};

/// The format of a [`Session`] and of the ids stored with it. A new kind of key, a new meaning of one, and a new
/// field that decides whether an id is admitted each need another version: a reader ignores a field it does not
/// know. 1 to 3 were the formats of a record that held one id together with its session.
pub(super) const SESSION_VERSION: u32 = 4;

/// What ids written on this host are relative to: the format version, the platform, the boot, and on Linux the
/// pid and time namespaces. Store one beside a batch of ids, read by the process that read the ids. The caller
/// writes the file, atomically.
///
/// If the stored session equals [`Session::current()`], every id stored with it can be taken with
/// [`assume_current_session`](super::UncheckedProcessId::assume_current_session). If not,
/// [`check`](super::UncheckedProcessId::check) answers for each id.
///
/// | Platform | Boot | Namespaces |
/// |---|---|---|
/// | Linux | `/proc/sys/kernel/random/boot_id` | the inodes of `/proc/self/ns/pid` and `/proc/self/ns/time` |
/// | macOS | the `kern.bootsessionuuid` sysctl | none |
/// | Windows | the system's `BootId` | none |
///
/// The time namespace counts only for ids keyed by start time (before Linux 6.9), and another one refuses them
/// even if its clocks have the same offsets. The kernel can give a new namespace the inode number of a destroyed
/// one, so equal numbers do not prove an equal namespace.
///
/// A Windows `BootId` counts the boots of one installation, so two hosts, clones of one image, and one host whose
/// registry or disk was rolled back can have the same. An id of the other boot is then admitted, and names a
/// process here only if one has both its pid and its creation time, which Windows gives in units of 100 ns.
///
/// With the `serde` feature a `Session` is `Serialize` and `Deserialize`, for self-describing formats such as
/// JSON: a field its platform does not have is left out.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Session {
    #[cfg_attr(feature = "serde", serde(rename = "v"))]
    pub(super) version: u32,
    /// The writer's [`std::env::consts::OS`].
    pub(super) platform: String,
    #[cfg_attr(feature = "serde", serde(default, skip_serializing_if = "Option::is_none"))]
    pub(super) boot: Option<String>,
    #[cfg_attr(feature = "serde", serde(default, skip_serializing_if = "Option::is_none"))]
    pub(super) pid_ns: Option<u64>,
    /// `None` on a kernel without time namespaces too.
    #[cfg_attr(feature = "serde", serde(default, skip_serializing_if = "Option::is_none"))]
    pub(super) time_ns: Option<u64>,
}

impl Session {
    /// The session this process runs in.
    ///
    /// # Errors
    /// [`Error::Session`] with [`SessionErrorKind::Unreadable`] when this host does not say, as on Linux with no
    /// `/proc` mounted.
    pub fn current() -> Result<Session, Error> {
        backend::session()
    }

    /// This build's version and platform. A backend adds what its platform has.
    pub(super) fn unscoped() -> Session {
        Session {
            version: SESSION_VERSION,
            platform: std::env::consts::OS.to_owned(),
            boot: None,
            pid_ns: None,
            time_ns: None,
        }
    }

    /// Whether an id of this `key`, stored with this session, means the same in `live`. The version comes first,
    /// since another format may give the other fields another meaning, and the platform second, since it says which
    /// fields there are. A field that only one side has differs.
    pub(super) fn admits(&self, live: &Session, key: Key) -> Result<(), SessionErrorKind> {
        if self.version != live.version {
            Err(SessionErrorKind::UnknownVersion)
        } else if self.platform != live.platform {
            Err(SessionErrorKind::ForeignPlatform)
        } else if self.boot != live.boot {
            Err(SessionErrorKind::ForeignBootSession)
        } else if self.pid_ns != live.pid_ns {
            Err(SessionErrorKind::ForeignPidNamespace)
        } else if key.depends_on_time_ns() && self.time_ns != live.time_ns {
            Err(SessionErrorKind::ForeignTimeNamespace)
        } else {
            Ok(())
        }
    }
}

/// The error of a current session whose `what`, a file or a call, could not be read.
pub(super) fn unreadable(what: impl std::fmt::Display, source: std::io::Error) -> Error {
    Error::Session {
        kind: SessionErrorKind::Unreadable,
        detail: format!("{what} could not be read"),
        source: Some(Error::io_cause(source)),
    }
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod session_tests;

#[cfg(all(test, feature = "serde"))]
#[path = "session_serde_tests.rs"]
mod session_serde_tests;
