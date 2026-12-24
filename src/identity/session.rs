//! What stored ids are relative to: [`Session`].

use super::{backend, Key};
use crate::error::{Error, SessionErrorKind};

/// The format of a [`Session`] and of the ids stored with it. A new kind of key, a new meaning of one, and a new
/// field that decides whether an id is admitted each need another version: a reader ignores a field it does not
/// know. 1 to 3 are taken by the older one-id records.
///
/// This release decodes the whole session before it compares the version, so every later format keeps `v` and
/// `platform` and the JSON type of `pid_ns` and `time_ns`. What needs another type gets another name.
pub(super) const SESSION_VERSION: u32 = 4;

/// Which boot, and whose word that is. Each variant is a field of the stored session: a kind this build does not
/// know reads as no boot.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub(super) enum Boot {
    /// The kernel's own id: two that differ are two boots.
    #[cfg_attr(feature = "serde", serde(rename = "boot"))]
    Kernel(String),
    /// Linux: the id in a file mounted over the kernel's, as systemd-nspawn and LXC do. It names one start of a
    /// container, so two that differ can be of one boot.
    #[cfg_attr(
        not(target_os = "linux"),
        allow(dead_code, reason = "only the Linux backend builds it")
    )]
    #[cfg_attr(feature = "serde", serde(rename = "mounted_boot"))]
    Mounted(String),
}

impl Boot {
    /// The id itself, whoever says it.
    pub(super) fn text(&self) -> &str {
        match self {
            Boot::Kernel(id) | Boot::Mounted(id) => id,
        }
    }
}

/// What ids written on this host are relative to: the format version, the platform, the boot, and on Linux the
/// pid and time namespaces. Store one beside each batch of ids, taken by the process that read those ids. The
/// caller writes the file, atomically.
///
/// Decode it before the ids and [`check`](Self::check) it: a file of another version or platform may hold ids
/// this build cannot decode. Then [`check`](super::UncheckedProcessId::check) each id. If the stored session equals
/// [`Session::current()`], [`assume_current_session`](super::UncheckedProcessId::assume_current_session) is enough
/// for every id.
///
/// | Platform | Boot | Namespaces |
/// |---|---|---|
/// | Linux | `/proc/sys/kernel/random/boot_id`, and whether that is the kernel's file or one mounted over it | the inodes of `/proc/thread-self/ns/pid` and `/proc/thread-self/ns/time` |
/// | macOS | the `kern.bootsessionuuid` sysctl | none |
/// | Windows | the system's `BootId` | none |
///
/// The time namespace counts only for ids keyed by start time (before Linux 6.9), and another one refuses them
/// even if its clocks have the same offsets. The kernel can give a new namespace the inode number of a destroyed
/// one, so equal numbers do not prove an equal namespace.
///
/// A boot id mounted over the kernel's is taken to be new at each start of its container, as systemd-nspawn and LXC
/// make it. A fixed file mounted there makes two boots look like one. One that gives another id at each read, as
/// `/proc/sys/kernel/random/uuid` does, names no boot: the current session is then
/// [`Unreadable`](SessionErrorKind::Unreadable).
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
    #[cfg_attr(feature = "serde", serde(flatten))]
    pub(super) boot: Option<Boot>,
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

    /// Whether ids stored with this session can mean anything in the current one. It needs no id, so it also
    /// answers for a file whose ids this build cannot decode. `Ok` does not admit an id:
    /// [`UncheckedProcessId::check`](super::UncheckedProcessId::check) does, and on Linux before 6.9 it also refuses
    /// ids of another time namespace. Reads the current session on each call.
    ///
    /// # Errors
    /// [`Error::Session`]. With [`ForeignBootSession`](SessionErrorKind::ForeignBootSession) the ids name no
    /// process that runs here. With [`Unreadable`](SessionErrorKind::Unreadable) nothing is known of the stored
    /// session. With any other kind the processes may still run: keep the file.
    pub fn check(&self) -> Result<(), Error> {
        self.check_against(Session::current())
    }

    fn check_against(&self, live: Result<Session, Error>) -> Result<(), Error> {
        let live = live?;
        self.admits_any(&live).map_err(|kind| self.refused(&live, kind, ""))
    }

    /// The error of this stored session, or of an id stored with it, that `live` refuses as `kind`. `subject`
    /// starts its detail.
    pub(super) fn refused(&self, live: &Session, kind: SessionErrorKind, subject: impl std::fmt::Display) -> Error {
        Error::Session {
            kind,
            detail: format!("{subject}stored with {self:?}, not {live:?}"),
            source: None,
        }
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

    /// Whether an id of this `key`, stored with this session, means the same in `live`.
    pub(super) fn admits(&self, live: &Session, key: Key) -> Result<(), SessionErrorKind> {
        self.admits_any(live)?;
        if key.depends_on_time_ns() && self.time_ns != live.time_ns {
            Err(SessionErrorKind::ForeignTimeNamespace)
        } else {
            Ok(())
        }
    }

    /// The comparisons that hold for an id of any key. The version comes first, since another format may give the
    /// other fields another meaning, and the platform second, since it says which fields there are. A session that
    /// lacks one of them is refused before any other field is compared: only a whole session can say that its boot
    /// is another.
    pub(super) fn admits_any(&self, live: &Session) -> Result<(), SessionErrorKind> {
        if self.version != live.version {
            Err(SessionErrorKind::UnknownVersion)
        } else if self.platform != live.platform {
            Err(SessionErrorKind::ForeignPlatform)
        } else if self.lacks_a_field_of(live) {
            Err(SessionErrorKind::Incomplete)
        } else if self.boot != live.boot {
            // Only two ids of the kernel's own can show another boot.
            match (&self.boot, &live.boot) {
                (Some(Boot::Kernel(_)), Some(Boot::Kernel(_))) => Err(SessionErrorKind::ForeignBootSession),
                _ => Err(SessionErrorKind::IncomparableBootSession),
            }
        } else if self.pid_ns != live.pid_ns {
            Err(SessionErrorKind::ForeignPidNamespace)
        } else {
            Ok(())
        }
    }

    /// Whether this session lacks the boot or the pid namespace that `live`, of the same version and platform,
    /// has. A blank boot id is none. Not asked of the time namespace: a kernel can have none.
    fn lacks_a_field_of(&self, live: &Session) -> bool {
        let no_boot = self.boot.as_ref().is_none_or(|boot| boot.text().trim().is_empty());
        (no_boot && live.boot.is_some()) || (self.pid_ns.is_none() && live.pid_ns.is_some())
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
