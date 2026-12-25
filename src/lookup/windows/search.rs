//! The Windows search: a bare name in the system directories and `PATH`, and a located name in the one
//! directory it names.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use cosca_path::windows::{self, append, complete, Anchor, RootedOnDevice};

use super::name::{
    located_filenames, name_kind, names_a_file, names_root, refused, same_root, searched_filename, Name,
};
use super::{drive_relative, full_path_name, is_fully_qualified, is_verbatim, std_path};
use crate::error::Error;
use crate::lookup::{entry_kind, first_file, invalid_input, unexamined_context, EntryKind, ErrorPolicy, NameKind};

/// Everything the search reads. Taken as parameters so the rules are testable without touching the
/// ambient environment.
pub(super) struct ResolveInput<'a> {
    pub program: &'a Name,
    /// The directory the CHILD will run in, the base a relative located name is read against. Fully
    /// qualified: the caller completes it as Win32 does ([`complete_on`](super::complete_on)), since
    /// that needs this process's cwd, which the search does not read.
    pub cwd: &'a Path,
    /// Directories searched for a bare name before `PATH`, in order. Called at most once, and only for a bare
    /// name, so a query that can fail cannot break the lookup of a located one. A real host passes
    /// [`windows_system_dirs`](super::windows_system_dirs), whose doc says which directories and why.
    pub system_dirs: &'a dyn Fn() -> Result<Vec<PathBuf>, Error>,
    /// The `PATH` the CHILD will see, after `env()`/`env_clear()`.
    pub path_var: Option<&'a OsStr>,
    /// What a bare name's search does at a directory it cannot examine. A located name stops at its
    /// first failed probe whatever this says.
    pub policy: &'a ErrorPolicy,
    /// How Win32 completes a located name that is verbatim (`\\?\`) only because the cwd base is:
    /// `GetFullPathNameW`, which the raw backend passes. Win32 normalises a name it completes
    /// against a verbatim cwd (`sub.\tool.exe` on `\\?\C:\d` is `\\?\C:\d\sub\tool.exe`), and
    /// the candidate is probed and returned as that. [`check_base`] completes the name so too, on a
    /// verbatim or device (`\\.\`) cwd, to refuse one that names no file. Nothing else reaches it: a name
    /// written verbatim, one joined onto a plain cwd, and every candidate of a `PATH` or system directory
    /// search, whose directories are written verbatim by whoever set them.
    pub normalise: &'a dyn Fn(&Path) -> std::io::Result<PathBuf>,
    /// The CHILD's own current directory on a drive, by the drive's prefix (`E:`): the directory
    /// `E:tool` is completed onto when `E:` is not the drive of [`cwd`](Self::cwd). `None` for none,
    /// which completes onto the drive's root. The caller decides what counts as one
    /// ([`DriveDirs`](super::DriveDirs)); an answer is fully qualified. Called lazily, at most
    /// once, and only for a drive-relative name.
    pub child_drive_dir: &'a dyn Fn(&OsStr) -> Option<OsString>,
}

/// Whether `name` is completed from `cwd`, the directory the child runs in: a relative or rooted name, or a
/// drive-relative one on the drive of `cwd`. Not a bare name, whose search never looks there, nor a name on
/// another drive.
pub(super) fn is_read_in(name: &Name, cwd: &Path) -> bool {
    name.kind() == NameKind::Relative
        && (!name.path().is_drive_relative() || drive_relative::on_drive_of(name.path(), cwd))
}

/// The checks of the base, made after the name's refusals and before [`search`]: first the refusals
/// that depend on the base and read no disk, `InvalidInput`; then, for a name read against the base
/// ([`is_read_in`]), the OS's error for a base that is missing or not a directory, naming the base: the
/// child could not run there, so a name under it is no miss.
pub(super) fn check_base(input: &ResolveInput<'_>) -> Result<(), Error> {
    let name = input.program;
    if !is_read_in(name, input.cwd) {
        return Ok(());
    }
    let base = input.cwd;
    if !name.path().is_drive_relative() {
        // Refused when rooted on a device: no file in the base's volume could be the one it names.
        let joined = complete(&windows::OsString::from(base.as_os_str()), name.written())
            .map_err(|e| rooted_on_device(name.written(), e))?;
        // On a verbatim or device base Win32's `..` climbs past the share or the drive, to a share root, a
        // path on no share or another device (measured). Win32 also strips a last part of only dots or spaces
        // there (measured on `\\?\` and `\\.\`), which leaves a directory and its separator. A verbatim base's
        // candidate is probed so stripped, so there it names no file; a device base's is probed as joined, as a
        // plain base's is, so it is searched. A completion that fails is left to `search`, which names the
        // candidate.
        let verbatim = is_verbatim(base);
        let device = windows::PathBuf::from_std_path(base)
            .ok()
            .filter(|base| !verbatim && matches!(base.anchor(), Anchor::Device { .. }));
        if verbatim || device.is_some() {
            if let Ok(path) = (input.normalise)(&std_path(&joined)) {
                let completed = windows::PathBuf::from_std_path(&path).ok();
                let climbed_off = device
                    .as_ref()
                    .is_some_and(|base| !completed.as_ref().is_some_and(|path| same_root(path, base)));
                let stripped = device.is_some() && path.as_os_str().as_encoded_bytes().ends_with(br"\");
                let refused = if climbed_off {
                    Some("is not on that directory's drive, share or device")
                } else if stripped || completed.is_some_and(|path| names_a_file(&path)) {
                    None
                } else {
                    Some("names no file")
                };
                if let Some(why) = refused {
                    return Err(invalid_input(format!(
                        "{:?} completes against {base:?} to {path:?}, which {why}",
                        name.written()
                    )));
                }
            }
        }
    }
    // The trailing separator makes the OS refuse a non-directory (`ERROR_DIRECTORY`, measured).
    std::fs::metadata(base.join(""))
        .map(drop)
        .map_err(|e| Error::Io(crate::error::io_context(format!("the base {base:?} cannot be used"), e)))
}

/// The refusal of the rooted name `name` in a verbatim (`\\?\`) or device (`\\.\`) directory, which
/// Win32 completes off that directory's volume. (A `raw_executable()` program is put on the directory's
/// volume instead, when the directory is verbatim and names one.)
pub(super) fn rooted_on_device(name: &windows::OsStr, e: RootedOnDevice) -> Error {
    refused(format!("{name:?} cannot be completed; spell it in full"), e)
}

/// The file `input.program` names.
///
/// A located name's match is the first candidate that is a file, else the first that is anything else.
/// `None` for a miss: the name was searched, and nothing matched. The caller has checked the base
/// ([`check_base`]) first: this reads no base.
pub(super) fn search(input: ResolveInput<'_>) -> Result<Option<PathBuf>, Error> {
    assert!(
        is_fully_qualified(input.cwd),
        "a Windows base must be fully qualified: {:?}",
        input.cwd
    );
    if input.program.kind() == NameKind::Bare {
        return search_dirs(&input);
    }
    let mut other = None;
    for (joined, made_verbatim) in located_candidates(&input)? {
        // Only the cwd base is a directory the caller did not spell verbatim: Win32 normalises a name
        // it completes against one.
        let probed = if made_verbatim {
            (input.normalise)(&joined)
        } else {
            Ok(joined.clone())
        }
        .and_then(|path| Ok(entry_kind(&path)?.map(|kind| (kind, path))));
        match probed {
            Ok(Some((EntryKind::File, path))) => return Ok(Some(path)),
            Ok(Some((EntryKind::Other, path))) => other = other.or(Some(path)),
            Ok(None) => {}
            // The policy is a bare name's: a located name ends at its first failed probe, so `name.exe`
            // is not tried in place of a `name` that may exist.
            Err(e) => {
                return Err(Error::Io(crate::error::io_context(
                    unexamined_context(&joined, None),
                    e,
                )));
            }
        }
    }
    Ok(other)
}

/// A bare name's search: the system directories, then `PATH`.
///
/// The cwd is never read here. The app directory is absent only because the
/// production `system_dirs` ([`windows_system_dirs`](super::windows_system_dirs)) omits it.
fn search_dirs(input: &ResolveInput<'_>) -> Result<Option<PathBuf>, Error> {
    let filename = searched_filename(input.program.written());
    let system = (input.system_dirs)()?;
    let path: Vec<PathBuf> = input
        .path_var
        .map(|path| std::env::split_paths(path).collect())
        .unwrap_or_default();
    first_file(search_candidates(&system, &path, &filename), input.policy)
}

/// A bare name's candidates in search order, `filename` in each of `system` and then `path`, each with
/// the directory it is in.
fn search_candidates<'a>(
    system: &'a [PathBuf],
    path: &'a [PathBuf],
    filename: &'a windows::OsStr,
) -> impl Iterator<Item = (&'a Path, PathBuf)> {
    system
        .iter()
        .chain(path)
        .filter_map(move |dir| match directory_kind(dir) {
            DirectoryKind::Searched => {
                let candidate = std_path(&append(&windows::OsString::from(dir.as_os_str()), filename));
                debug_assert!(
                    windows::PathBuf::from_std_path(&candidate)
                        .is_ok_and(|path| name_kind(&path) == NameKind::Absolute),
                    "{candidate:?} must not resolve through a current directory"
                );
                Some((dir.as_path(), candidate))
            }
            DirectoryKind::Relative => None,
            DirectoryKind::Unsearchable(why) => {
                log::warn!("skipping the search directory {dir:?}: {why}");
                None
            }
        })
}

/// What a bare name's search does with a directory.
enum DirectoryKind {
    /// Its root is its own, or `GetFullPathNameW` fails on it: then the probe's error goes to the policy.
    Searched,
    /// Relative, rooted, drive-relative (`C:`, `C:tools`) or empty: it would resolve through a current
    /// directory, where the search never looks.
    Relative,
    /// It holds no candidate, for the reason given.
    Unsearchable(String),
}

/// The one rule for which directory is searched: one whose root (a drive, a server and share, a device) is
/// its own, whatever the filename in it. The directory is judged as `GetFullPathNameW` resolves it, and a
/// verbatim one (`\\?\`), which Win32 takes as written, as it is. Links behind a device or drive name
/// (`\\.\GLOBALROOT\..`, `\\.\Global\UNC\server`) are not followed.
fn directory_kind(dir: &Path) -> DirectoryKind {
    let path = match windows::PathBuf::from_std_path(dir) {
        Ok(path) => path,
        Err(e) => return DirectoryKind::Unsearchable(format!("it cannot be read as a Windows path: {e}")),
    };
    // First, since `GetFullPathNameW` would complete these from this process's own directories.
    if name_kind(&path) != NameKind::Absolute {
        return DirectoryKind::Relative;
    }
    let has_root = if is_verbatim(dir) {
        names_root(&path)
    } else {
        // With its closing separator: Win32 strips a last name's dots and spaces as it does no inner one's.
        match full_path_name(&dir.join("")) {
            Ok(full) => windows::PathBuf::from_std_path(&full).is_ok_and(|full| names_root(&full)),
            Err(_) => return DirectoryKind::Searched,
        }
    };
    if has_root {
        DirectoryKind::Searched
    } else {
        // True of the server `?` too: `\\.\UNC\?\a` has a root of its own, but no server has that name.
        DirectoryKind::Unsearchable("it names no drive, device, or server and share for a file to be in".to_owned())
    }
}

/// The paths a located name is probed at, in order, each with whether only the base made it verbatim.
fn located_candidates(input: &ResolveInput<'_>) -> Result<Vec<(PathBuf, bool)>, Error> {
    let name = input.program;
    if name.kind() == NameKind::Absolute {
        let files = located_filenames(name.written());
        return Ok(files.iter().map(|file| (std_path(file), false)).collect());
    }
    if name.path().is_drive_relative() {
        let (base, rest) =
            drive_relative::drive_base(name.path(), input.cwd, |drive| Ok((input.child_drive_dir)(drive)))?;
        let base = windows::OsString::from(base.path().as_os_str());
        // Appended as units: `D:\x` after `C:` is a file in the directory, not drive D's root.
        let files = located_filenames(rest);
        return Ok(files
            .iter()
            .map(|file| (std_path(&append(&base, file)), false))
            .collect());
    }
    let cwd = windows::OsString::from(input.cwd.as_os_str());
    let made_verbatim = is_verbatim(input.cwd);
    Ok(located_filenames(name.written())
        .iter()
        .map(|file| {
            let joined = complete(&cwd, file).expect("check_base refuses a rooted name on a device base");
            (std_path(&joined), made_verbatim)
        })
        .collect())
}

#[cfg(test)]
#[path = "search_tests.rs"]
pub(crate) mod search_tests;
