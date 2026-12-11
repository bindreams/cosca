//! The POSIX program lookup: [`super::search`] on the POSIX grammar, behind [`crate::lookup::find`]. It
//! is the one search every unix spawn makes in the parent (the Linux ordinary spawn, the Linux elevation
//! shim and the macOS spawn, through `Invocation::find`), and elevation's detection of its front.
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
use std::path::Path;

use super::{check_base, name_kind, refusal, search, ErrorPolicy, ResolveInput, Target};
use crate::error::Error;
use crate::lookup::env::{ensure_child_pair, keep_first_path};

/// The file `program` resolves to for a spawn with `current_dir(base)` and the environment `env`, by
/// the module doc's rules, under `policy`. `None`: searched, nothing found.
///
/// Each pair passes [`ensure_child_pair`], in the one pass that keeps the `PATH` ([`keep_first_path`]).
/// `base` is read only for a relative name (a missing or non-directory base is its own error),
/// and nothing reads this process's directory.
pub(super) fn find(
    program: &OsStr,
    base: Option<&Path>,
    env: impl IntoIterator<Item = (impl AsRef<OsStr>, impl AsRef<OsStr>)>,
    policy: &ErrorPolicy,
) -> Result<Option<Target>, Error> {
    let mut path_var = None;
    for (key, value) in env {
        ensure_child_pair(key.as_ref(), value.as_ref())?;
        keep_first_path(&mut path_var, key.as_ref(), value);
    }
    if let Some(refused) = refusal(program, false) {
        return Err(refused);
    }
    let input = ResolveInput {
        program: Path::new(program),
        cwd: base,
        system_dirs: &|| Ok(Vec::new()),
        path_var: path_var.as_ref().map(AsRef::as_ref),
        windows: false,
        policy,
        normalise: &|path| Ok(path.to_path_buf()),
        child_drive_dir: &|_| None,
        same_drive: &|_, _| false,
    };
    check_base(&input)?;
    Ok(search(input)?.map(|file| Target {
        file,
        dir: base.map(Path::to_path_buf),
        kind: name_kind(program, false),
    }))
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
