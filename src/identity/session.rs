//! What stored ids are relative to: [`Session`].

use super::{backend, Key};
use crate::error::{Error, SessionErrorKind};

/// The format of a [`Session`] and of the ids stored with it. A new kind of key, a new meaning of one, and a new
/// field that decides whether an id is admitted each need another version: a reader ignores a field it does not
/// know. 1 to 3 are taken by the older one-id records.
///
/// This release decodes the whole session before it compares the version, so every later format keeps `v` and
/// `platform`, and the JSON type of every other field here. What needs another type gets another name.
pub(super) const SESSION_VERSION: u32 = 4;

/// What ids written on this host are relative to: the format version, the platform, the boot, and on Linux the
/// pid and time namespaces. Store one beside each batch of ids, taken by the process that read those ids. The
/// caller writes the file, atomically, and replaces the session whole: one merged into an older one can hold two
/// boot ids, and is then [`Incomplete`](SessionErrorKind::Incomplete).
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
/// JSON. It is written as a map, without the fields its platform does not have.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize))]
pub struct Session {
    #[cfg_attr(feature = "serde", serde(rename = "v"))]
    pub(super) version: u32,
    /// The writer's [`std::env::consts::OS`].
    pub(super) platform: String,
    /// The kernel's own boot id: two that differ are two boots. A session has this one or `mounted_boot`.
    pub(super) boot: Option<String>,
    /// Linux: the boot id in a file mounted over the kernel's, as systemd-nspawn and LXC do. It names one start of a
    /// container, so two that differ can be of one boot.
    pub(super) mounted_boot: Option<String>,
    pub(super) pid_ns: Option<u64>,
    /// `None` on a kernel without time namespaces too.
    pub(super) time_ns: Option<u64>,
}

/// A map, also in a format that writes a struct without its field names: a field that is left out would shift the
/// ones after it.
#[cfg(feature = "serde")]
impl serde::Serialize for Session {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap as _;

        let Session {
            version,
            platform,
            boot,
            mounted_boot,
            pid_ns,
            time_ns,
        } = self;
        let boots = [("boot", boot), ("mounted_boot", mounted_boot)];
        let namespaces = [("pid_ns", pid_ns), ("time_ns", time_ns)];
        let held = boots.iter().filter(|(_, id)| id.is_some()).count()
            + namespaces.iter().filter(|(_, inode)| inode.is_some()).count();
        let mut map = serializer.serialize_map(Some(2 + held))?;
        map.serialize_entry("v", version)?;
        map.serialize_entry("platform", platform)?;
        for (name, id) in boots {
            if let Some(id) = id {
                map.serialize_entry(name, id)?;
            }
        }
        for (name, inode) in namespaces {
            if let Some(inode) = inode {
                map.serialize_entry(name, inode)?;
            }
        }
        map.end()
    }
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
            mounted_boot: None,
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
        } else if (&self.boot, &self.mounted_boot) != (&live.boot, &live.mounted_boot) {
            // Only two ids of the kernel's own can show another boot.
            if self.boot.is_some() && live.boot.is_some() {
                Err(SessionErrorKind::ForeignBootSession)
            } else {
                Err(SessionErrorKind::IncomparableBootSession)
            }
        } else if self.pid_ns != live.pid_ns {
            Err(SessionErrorKind::ForeignPidNamespace)
        } else {
            Ok(())
        }
    }

    /// Whether this session lacks a boot, which every platform has, or the pid namespace that `live`, of the same
    /// version and platform, has. A blank boot id is none, and so are two: nothing says which one the ids are of.
    /// Not asked of the time namespace: a kernel can have none.
    fn lacks_a_field_of(&self, live: &Session) -> bool {
        let has_boot = match (&self.boot, &self.mounted_boot) {
            (Some(id), None) | (None, Some(id)) => boot_id(id).is_some(),
            _ => false,
        };
        !has_boot || (self.pid_ns.is_none() && live.pid_ns.is_some())
    }
}

/// The boot id in `text`. Blank text is none: it would equal that of every other boot.
pub(super) fn boot_id(text: &str) -> Option<&str> {
    Some(text.trim()).filter(|id| !id.is_empty())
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
