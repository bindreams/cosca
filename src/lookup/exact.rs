//! `raw_executable()` on POSIX: making an `Exact` program unsearchable, which is the opposite of
//! searching for it. The spawn anchors it to the cwd the child inherits ([`anchor_posix`]).

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use cosca_path::PurePath;

use crate::error::Error;
use crate::lookup::posix_name;

/// The unelevated spawn's form of an `Exact` program: one no `exec` will search, resolved by the
/// child against the working directory it inherits at `fork` — **without reading this process's
/// cwd, searching, appending anything, or touching the filesystem**.
///
/// An absolute program is left as is. A relative one is prefixed with `./` unless it already
/// contains a `/` (`execvp` searches only a name without one). The child enters `child_cwd`
/// before the exec, so it reads the name against the directory it is about to run in, both relative
/// to the cwd it inherited: the file loaded and the directory run in cannot come from two readings,
/// and a cwd with no usable path (an unsearchable ancestor, an unlinked directory, one outside a
/// chroot) works.
///
/// Refused with `InvalidInput` before anything else: an interior NUL, which no exec argument can
/// carry, and a name that names no file — empty, `/`-terminated, or a
/// final `.`/`..`. POSIX grammar, byte-level, on every host.
// Off unix the std spawn never has an `Exact` program: it routes to the raw backend.
#[cfg_attr(
    not(unix),
    allow(
        dead_code,
        reason = "off-unix the std spawn never has an Exact program - it routes to the raw backend"
    )
)]
pub(crate) fn anchor_posix(program: &OsStr, child_cwd: Option<&Path>) -> Result<Anchored, Error> {
    let name = posix_name(program)?;
    let cwd = child_cwd.map(Path::to_path_buf);
    if name.is_absolute() {
        return Ok(Anchored {
            program: PathBuf::from(program),
            cwd,
        });
    }
    let program = if !name.is_bare_name() {
        PathBuf::from(program)
    } else {
        // Bytes, not `Path::join`: off unix that would insert the host's separator.
        let mut anchored = OsString::from("./");
        anchored.push(program);
        PathBuf::from(anchored)
    };
    Ok(Anchored { program, cwd })
}

/// [`anchor_posix`]'s answer.
#[derive(Debug, PartialEq, Eq)]
#[cfg_attr(
    not(unix),
    allow(
        dead_code,
        reason = "off-unix the std spawn never has an Exact program - it routes to the raw backend"
    )
)]
pub(crate) struct Anchored {
    pub(crate) program: PathBuf,
    /// `current_dir()` as given.
    pub(crate) cwd: Option<PathBuf>,
}

#[cfg(test)]
#[path = "exact_tests.rs"]
mod exact_tests;
