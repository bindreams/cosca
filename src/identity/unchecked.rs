//! An id read back from storage: [`UncheckedProcessId`].

#[cfg(any(windows, feature = "serde", test))]
use super::{Key, RawPid};
use super::{ProcessId, Session};
use crate::error::Error;

/// A stored [`ProcessId`], read back but not yet shown to mean the same process here. It becomes a `ProcessId`
/// through [`check`](Self::check) or [`assume_current_session`](Self::assume_current_session), and in no other way.
///
/// With the `serde` feature a `ProcessId` is `Serialize` and this type is `Deserialize`, in one form: the pid and
/// its key. The key says what its number is; that is part of the key, not of the session. Decode the [`Session`]
/// first, and [`check`](Session::check) it: a file of another version or platform may hold ids this build cannot
/// decode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize), serde(try_from = "StoredId"))]
pub struct UncheckedProcessId(ProcessId);

/// What `ProcessId`'s `Serialize` writes.
#[cfg(feature = "serde")]
#[derive(serde::Deserialize)]
struct StoredId {
    pid: RawPid,
    key: Key,
}

#[cfg(feature = "serde")]
impl TryFrom<StoredId> for UncheckedProcessId {
    type Error = InvalidPid;

    fn try_from(StoredId { pid, key }: StoredId) -> Result<UncheckedProcessId, InvalidPid> {
        UncheckedProcessId::new(pid, key)
    }
}

/// No `ProcessId` of this platform can have the pid.
#[cfg(any(windows, feature = "serde", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("no process here can have pid {0}")]
pub(crate) struct InvalidPid(RawPid);

/// Whether a `ProcessId` of this platform can have `pid`. Not whether it may be signalled: the send decides that.
/// Linux: an open by pid takes neither 0 nor a number above `i32::MAX`.
#[cfg(all(target_os = "linux", any(feature = "serde", test)))]
fn can_be_held(pid: RawPid) -> bool {
    super::probe::signal_target(pid).is_some()
}

/// Whether a `ProcessId` of this platform can have `pid`. Not whether it may be signalled: the send decides that.
/// macOS: 0 is `kernel_task`, and a number above `i32::MAX` turns negative in a C call.
#[cfg(all(target_os = "macos", any(feature = "serde", test)))]
fn can_be_held(pid: RawPid) -> bool {
    i32::try_from(pid).is_ok()
}

/// Whether a `ProcessId` of this platform can have `pid`. Not whether it may be signalled: the send decides that.
/// Windows: a pid is a whole `DWORD`, and no process opens as pid 0.
#[cfg(windows)]
fn can_be_held(pid: RawPid) -> bool {
    pid != 0
}

impl UncheckedProcessId {
    /// The one way in, for a decoded id and for the console-event proxy's arguments.
    #[cfg(any(windows, feature = "serde", test))]
    pub(crate) fn new(pid: RawPid, key: Key) -> Result<UncheckedProcessId, InvalidPid> {
        if can_be_held(pid) {
            Ok(UncheckedProcessId(ProcessId { pid, key }))
        } else {
            Err(InvalidPid(pid))
        }
    }

    /// The id, if it means the same in the current session as in `written_with`, the session stored beside it.
    /// Each call reads the current session.
    ///
    /// Not a liveness check. A time namespace counts only for ids keyed by start time (before Linux 6.9).
    ///
    /// # Errors
    /// [`Error::Session`], whose [`SessionErrorKind`](crate::error::SessionErrorKind) says how the sessions differ,
    /// or that the current one could not be read.
    pub fn check(&self, written_with: &Session) -> Result<ProcessId, Error> {
        self.check_against(written_with, Session::current())
    }

    fn check_against(&self, written_with: &Session, live: Result<Session, Error>) -> Result<ProcessId, Error> {
        let live = live?;
        written_with
            .admits(&live, self.0.key)
            .map_err(|kind| written_with.refused(&live, kind, format_args!("pid {} was ", self.0.pid)))?;
        Ok(self.0)
    }

    /// The id. Reads nothing and cannot fail. The caller states that the id was written in the current session. If
    /// that is false, the id can name another process, or read a live one as gone.
    pub fn assume_current_session(&self) -> ProcessId {
        self.0
    }
}

#[cfg(test)]
#[path = "unchecked_tests.rs"]
mod unchecked_tests;

#[cfg(all(test, feature = "serde"))]
#[path = "unchecked_serde_tests.rs"]
mod unchecked_serde_tests;
