//! Which directory a drive-relative name (`E:tool`) is completed onto, as Win32 chooses it: the
//! child's directory when that is on the name's drive, else the child's own current directory on
//! that drive. One function for every caller; each passes its own readers, so this module reads no
//! process state.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use cosca_path::windows;

use super::{is_fully_qualified, is_verbatim, same_name};
use crate::error::Error;

/// The directory a drive-relative name is completed onto.
pub(crate) enum DriveBase<'a> {
    /// The child's directory.
    Cwd(&'a Path),
    /// The child's directory on the name's drive, or that drive's root.
    Drive(PathBuf),
}

impl DriveBase<'_> {
    pub(crate) fn path(&self) -> &Path {
        match self {
            DriveBase::Cwd(cwd) => cwd,
            DriveBase::Drive(dir) => dir,
        }
    }
}

/// The directory `name`, a drive-relative path (`C:x`), is completed onto, and the rest of the name
/// after its drive. On the drive of `cwd` (compared by [`same_name`]; a `cwd` with no drive, a UNC or
/// verbatim one, is on none) that is `cwd`. On another it is `drive_dir`'s answer for the drive's
/// prefix (`E:`), else the drive's root. `drive_dir` is called only for another drive, and answers
/// only a directory the caller has found usable (so fully qualified).
///
/// The caller appends the rest as units, never `Path::join`ed: see [`windows::append`].
///
/// # Panics
///
/// If `name` is not drive-relative; in debug builds, if `drive_dir` answers a directory that is not
/// fully qualified.
pub(super) fn drive_base<'a, 'n>(
    name: &'n windows::Path,
    cwd: &'a Path,
    drive_dir: impl FnOnce(&OsStr) -> Result<Option<OsString>, Error>,
) -> Result<(DriveBase<'a>, &'n windows::OsStr), Error> {
    debug_assert!(name.is_drive_relative(), "{name:?} is not drive-relative");
    let (drive, rest) = name.split_drive().expect("a drive-relative path has a drive");
    let drive = &drive.to_os_string();
    if on_drive_of(name, cwd) {
        return Ok((DriveBase::Cwd(cwd), rest));
    }
    let base = match drive_dir(drive)? {
        Some(dir) => {
            debug_assert!(
                is_fully_qualified(Path::new(&dir)),
                "the directory of {drive:?} must be fully qualified: {dir:?}"
            );
            dir
        }
        None => {
            let mut root = drive.clone();
            root.push("\\");
            root
        }
    };
    Ok((DriveBase::Drive(PathBuf::from(base)), rest))
}

/// Whether `name`, a drive-relative path, is on the drive of `cwd`, and so completed onto `cwd`.
pub(super) fn on_drive_of(name: &windows::Path, cwd: &Path) -> bool {
    let drive = name.split_drive().map(|(drive, _)| drive.to_os_string());
    drive.is_some_and(|drive| drive_of(cwd).is_some_and(|d| same_name(&d, &drive)))
}

/// The drive (`C:`) the directory `dir` is on. A verbatim one is on none: Win32 completes `C:x` in drive
/// C's own directory there.
fn drive_of(dir: &Path) -> Option<OsString> {
    if is_verbatim(dir) {
        return None;
    }
    let dir = windows::PathBuf::from_std_path(dir).ok()?;
    let (drive, _) = dir.split_drive()?;
    Some(drive.to_os_string())
}

#[cfg(test)]
#[path = "drive_relative_tests.rs"]
mod drive_relative_tests;
