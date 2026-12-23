//! The POSIX program lookup, behind [`crate::lookup::find`]. It is the one search every unix spawn makes
//! in the parent (the Linux ordinary spawn, the Linux elevation shim and the macOS spawn, through
//! `Invocation::find`), and elevation's detection of its front.
//!
//! The rules:
//!
//! - A bare name is searched in the child's `PATH` and nowhere else. A child with no `PATH` searches
//!   nothing (no system default path), an empty or relative element is skipped (never the working
//!   directory), and the result is absolute.
//! - The first candidate that exists as a file is the match, whatever its mode. The execute bit is
//!   not part of the search: starting it is, and its failure (`EACCES`, `ENOEXEC`) is the launch's
//!   own error, not `NotFound` and not a reason to search on.
//! - Under [`ErrorPolicy::STOP`], a candidate that cannot be examined (`EACCES` on a locked entry,
//!   `ELOOP`, `EIO`, an unreachable mount) stops the search with an error of the cause's kind that
//!   names the entry and the candidate and holds the OS code down its `source()` chain (where
//!   [`first_os_code`](crate::error::first_os_code) reads it), so `PATH=/locked:/usr/bin` is
//!   `PermissionDenied` even when `/usr/bin` holds the program. Only a definite absence (`ENOENT`,
//!   `ENOTDIR`) goes on. What other policies do is [`ErrorPolicy`]'s.
//! - A name with a `/` is not searched: it is the one entry it names, read against the child's
//!   directory, whatever the entry is (a directory or a device is the match too, and starting it is
//!   the launch's own error). The file found is the base joined to the name; a spawn hands the child
//!   the name as written instead, for the child to read against that directory itself (the child
//!   enters it first), so that no path of any directory is read: a process whose own directory has
//!   no path (removed, outside a chroot) spawns `../tool`. A
//!   `current_dir` that is missing or not a directory is the answer for such a name, as the
//!   child's `chdir` would have said.
//! - A name that names no file, or holds a NUL, is refused before the directory is looked at.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use cosca_path::{posix, PurePath};

use super::{first_file, is_file, posix_name, ErrorPolicy, NameKind, Target};
use crate::error::Error;
use crate::lookup::env::Env;

/// [`crate::lookup::classify`] on POSIX.
pub(super) fn classify(program: &OsStr) -> Result<NameKind, Error> {
    let name = posix_name(program)?;
    Ok(if name.is_bare_name() {
        NameKind::Bare
    } else if name.is_absolute() {
        NameKind::Absolute
    } else {
        NameKind::Relative
    })
}

/// The file `program` resolves to for a spawn with `current_dir(base)` and the environment `env`, by
/// the module doc's rules, under `policy`. `None`: searched, nothing found.
///
/// `base` is read only for a relative name (a missing or non-directory base is its own error, the
/// OS's, bare, as the child's `chdir` gives it), and nothing reads this process's directory.
pub(super) fn find(
    program: &OsStr,
    base: Option<&Path>,
    env: &Env,
    policy: &ErrorPolicy,
) -> Result<Option<Target>, Error> {
    let kind = classify(program)?;
    let file = match (kind, base) {
        (NameKind::Bare, _) => search_path(program, env.get("PATH"), policy)?,
        (NameKind::Relative, Some(base)) => {
            // The trailing separator makes the OS refuse a non-directory (`ENOTDIR`).
            std::fs::metadata(base.join("")).map_err(Error::Io)?;
            // A relative base is probed as given: the OS reads it against the directory this process
            // inherited, which is the directory the child reads the name against.
            located(base.join(program))?
        }
        (NameKind::Relative, None) | (NameKind::Absolute, _) => located(PathBuf::from(program))?,
    };
    Ok(file.map(|file| Target {
        file,
        dir: base.map(Path::to_path_buf),
        kind,
    }))
}

/// A name with a `/` is no search: whatever is at `path` is the match, and a failed probe is the OS's own
/// error, bare, for a spawn's caller to branch on.
fn located(path: PathBuf) -> Result<Option<PathBuf>, Error> {
    Ok(is_file(&path, true).map_err(Error::Io)?.then_some(path))
}

/// The bare name `program` in the entries of `path_var`, split on `:` alone: a `"` is a filename byte. An
/// entry that is not absolute, an empty one among them, is skipped: it means this process's directory,
/// or one in it.
fn search_path(program: &OsStr, path_var: Option<&OsStr>, policy: &ErrorPolicy) -> Result<Option<PathBuf>, Error> {
    let entries = path_var
        .unwrap_or_default()
        .as_bytes()
        .split(|&b| b == b':')
        .map(posix::Path::from_bytes)
        .filter(|entry| entry.is_absolute())
        .map(|entry| (entry.as_std_path(), entry.as_std_path().join(program)));
    first_file(entries, policy)
}

/// The errno for a lookup error, for a caller that can only say a number (the elevation shim's
/// wire): the error's own OS code, else `EINVAL` for the name that names no file.
#[cfg(target_os = "linux")]
pub(crate) fn errno_of(error: &Error) -> i32 {
    crate::error::first_os_code(error).unwrap_or_else(|| {
        debug_assert!(
            matches!(error, Error::Io(e) if e.kind() == std::io::ErrorKind::InvalidInput),
            "a lookup error is an OS answer or a refusal of the name: {error:?}"
        );
        libc::EINVAL
    })
}

#[cfg(test)]
#[path = "posix_tests.rs"]
pub(crate) mod posix_tests;
