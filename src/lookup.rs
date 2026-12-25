//! Which file a program name loads, found by the rules a [`Command`](crate::Command) spawn follows,
//! for a program that checks a command line or shows where a name resolves before it spawns
//! anything.
//!
//! [`classify`] says how a program string names its file: a bare name is searched, a relative name
//! is read against a base directory, an absolute name is its own location. [`find`] answers which
//! file that is for a given base directory and environment.
//!
//! A bare name is searched in the system directories (Windows only: System32, then the Windows
//! directory) and then the `PATH` of the environment `find` is handed, never this process's. A
//! relative or empty `PATH` element is skipped, and with no `PATH` there is no default. On Windows two
//! more kinds are skipped, whatever the policy, and logged at `warn` by each search that reaches them:
//!
//! - a verbatim element (`\\?\`) with a `/`, a `.` or `..`, or a doubled separator other than one right
//!   after a local volume's root (`\\?\C:/tools`, `\\?\C:\tools\\`), which Windows takes as written, so that
//!   no launch finds a program in it. Only Windows knows where the root ends in a device path
//!   (`\\?\Volume{..}\tools\\`), so one with a single doubled separator is searched as written;
//! - an element that names no drive, device, or server and share of its own, as `GetFullPathNameW`
//!   resolves it (a verbatim one as written): in `\\server`, a filename would be read as the share.
//!
//! The search never looks in the current directory, the base, or the directory this program's own image
//! is in.
//! On Windows a bare name is looked for as `name.exe` alone, unless it already ends in `.exe` or
//! `.com`; a name with a separator is tried as written, then as `name.exe` when it carries no
//! extension. POSIX appends nothing. Whether the file found can start (its mode, its format) is the
//! launch's concern, not the search's.
//!
//! # Answers
//!
//! - `Ok(Some(target))`: the file, the directory a spawn runs it in, and the name's kind ([`Target`]).
//! - `Ok(None)`: a miss. The name was searched and no candidate exists. A spawn reports a miss as
//!   [`std::io::ErrorKind::NotFound`].
//! - [`std::io::ErrorKind::InvalidInput`]: the name was refused on its shape and nothing was looked
//!   for, because no filesystem could make it name a file (`""`, `tool/`, `..`, a NUL).
//! - Another error: the base cannot be used, or the search could not tell whether a candidate exists
//!   (a denied `PATH` directory, a symlink loop, an unreachable share). The second names the
//!   candidate, and for a bare name the entry it was joined to, with the OS code down its
//!   [`source()`](std::error::Error::source) chain; for a POSIX name with a `/` it is the OS's own
//!   error.
//!
//! # Entries the search cannot examine
//!
//! [`ErrorPolicy`] decides what a bare name's search does at a directory whose candidate it cannot
//! examine. The default on every host, [`ErrorPolicy::STOP`], ends the search there with that
//! error, even when a later directory holds the program: going on would let a later entry, perhaps
//! one an attacker can write, supply it. A policy that passes over an entry goes on; its [`MissKind`]
//! says whether a search that then finds nothing is a miss or the first passed-over entry's error. Each
//! passed-over entry that is not in the returned error is logged at `warn` when the search ends.
//!
//! A name with a separator is no search, and the policy does not apply to it: its first probe that
//! fails ends the lookup. On Windows `name.exe` is then not tried in place of a `name` that may
//! exist.
//!
//! # The file and the directory
//!
//! On POSIX, `find` reads nothing of this process, and reads the base only for a relative name:
//!
//! - [`Target::file`]: for a bare name the absolute path found; for a relative name the base joined
//!   to the name, or the name as written with no base; an absolute name as written.
//! - [`Target::dir`]: the base as given; `None` with no base, for the directory the OS reads itself.
//!
//! On Windows, `find` completes the base for every name, as a spawn completes `current_dir`, from
//! this process's current directory (read at most once) and, for a drive-relative base on another
//! drive, the `=X:` entry of the environment it is handed, by the rule
//! [`Command::executable`](crate::Command::executable) states:
//!
//! - [`Target::dir`]: the completed base, always `Some`; this process's directory with no base.
//! - [`Target::file`]: an absolute path. For a relative name it is completed against `dir`; a
//!   drive-relative name on another drive (`D:tool`) is completed from the `=D:` entry of the
//!   environment `find` is handed, by the rule [`Command::executable`](crate::Command::executable)
//!   states.
//!
//! # Spawns that use this lookup
//!
//! Each search below runs under the command's policy,
//! [`on_lookup_error`](crate::Command::on_lookup_error) (default [`ErrorPolicy::STOP`]).
//!
//! On Linux and macOS an unelevated spawn finds a bare name with `find` over the child's environment, and
//! elevation detects `sudo`, `doas` and `pkexec` with `find` on this process's `PATH`. A spawn looks up no
//! name with a `/`: the child enters its directory and starts the name as written, and the OS's answer there
//! is the spawn's. `find` looks at such a name from this process, before any spawn, so the two can differ:
//! for a file that appears or goes in between, and for a name that goes through the child's own descriptors
//! (`/dev/fd/N`).
//!
//! On Windows every spawn that is not launched through UAC finds its program with `find`'s rules, over
//! the child's environment and the directory the child runs in, and starts [`Target::file`]. A
//! [`raw_executable`](crate::Command::raw_executable) program is completed and not searched for.

// Each host has its own `find` and `classify`, in `posix.rs` and `windows.rs`, over its own path
// grammar; what they share is the walk over a bare name's candidates (`first_file`), the existence test
// (`entry_kind`) and the words of a refusal. Every spawn that searches calls `find`; for a name with a `/` a
// POSIX one calls `classify` alone. A spawn checks its
// command's pairs once, at its entry, and `find` checks the entries of the `Env` it is handed. Each host's
// `find` first makes the name's refusals, before it reads or completes the base, and then the ones that
// depend on the base, before it probes the base; `classify` makes the name's.
// A refusal is made explicitly and early, never left to fall out of candidate filtering: that reports
// the right kind by accident and changes it silently when the filtering does. The test for a new
// rule: could a different filesystem make this input succeed? No means `InvalidInput`, yes means a
// miss. So `C:\` is a refusal, while a missing `C:\abs\missing.exe` is a miss.
//
// A `raw_executable()` (`Exact`) program does not come through `find`: loading exactly a file is
// the absence of a search. Where a sink would search a relative name it is put in a form none
// searches (POSIX: `exact::anchor_posix`; Windows: `windows::absolutise_exact_on`). It is refused
// by the same rules. On Windows
// it also loads the name `GetFullPathNameW` completes, so it is judged on that too: a name that only
// the completion leaves with no file or share (`C:\t\...`) is refused there and searched by
// `executable()`. An elevated spawn refuses both setters; the Windows elevated path searches nothing
// for `argv[0]`, holds it to `.exe`/`.com` by `reject_unloadable_image`, and hands `ShellExecuteEx`
// the name `raw_executable()` would load.

use crate::error::Error;
use cosca_path::PurePath;
use env::{ensure_child_pair, Env};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

pub(crate) mod env;
pub(crate) mod exact;
mod policy;
#[cfg(unix)]
pub(crate) mod posix;
#[cfg(windows)]
pub(crate) mod windows;

#[cfg(unix)]
use posix as host;
#[cfg(windows)]
use windows as host;

pub use policy::{ErrorPolicy, MissKind};

/// How a program string names its file, by the host's grammar.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NameKind {
    /// No separator and (Windows) no drive: searched, in the system directories (Windows) and `PATH`.
    Bare,
    /// Read against a base directory: `bin/tool`, `../tool`; on Windows also `\tool` (the base's drive
    /// root) and `C:tool` (drive C's own directory, from the environment's `=C:` entry).
    Relative,
    /// Its own location.
    Absolute,
}

/// How `program` names its file, by this host's grammar.
///
/// # Errors
///
/// `InvalidInput` for a string that names no file whatever the base (empty, ends in a separator, a
/// final `.` or `..`, a UNC name with no share) or holds a NUL. A lookup makes these refusals through
/// the same rules.
pub fn classify(program: &OsStr) -> Result<NameKind, Error> {
    host::classify(program)
}

/// The file a lookup resolved, the directory a spawn runs it in, and how the name named it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    /// The candidate that matched. For a bare name, the file found. For a located name on POSIX, the
    /// name joined to the base, or the name as written. On Windows, an absolute path: a relative name
    /// is completed against `dir`, except that a drive-relative name on another drive is completed
    /// from that drive's `=X:` entry of the environment `find` was handed, or its root. It may carry
    /// an appended `.exe`, and is normalised (`GetFullPathNameW`) when the base is verbatim.
    pub file: PathBuf,
    /// Windows: the base completed as a spawn completes `current_dir` (fully qualified, a
    /// drive-relative one from the `=X:` entry of the environment `find` was handed; this process's
    /// directory, read once, for `None`). POSIX: the base as given, nothing read; `None` is
    /// the directory the OS reads itself.
    pub dir: Option<PathBuf>,
    /// How the program named the file, as [`classify`] says: a bare name's file was searched for.
    pub kind: NameKind,
}

/// The file `program` resolves to, by the rules of a spawn of a [`Command`](crate::Command) with
/// `executable(program)`, `current_dir(base)` and the environment `env` on this
/// host, under `policy`, and the directory that spawn runs it in. `None`: searched, nothing found.
///
/// This answers the lookup, not whether a spawn accepts the program: a refusal a spawn makes of the
/// program itself is the spawn's. On Windows a spawn refuses a batch file (`tool.bat`), which `find`
/// still looks up by its rules (as `tool.bat.exe`).
///
/// - A relative name is joined onto the base. On POSIX the base is read only for a relative name,
///   and nothing reads this process's directory. On Windows the base is completed for every name,
///   as a spawn completes `current_dir`, from this process's directory and `env`'s `=X:` entries.
/// - A name with a separator is no search. The answer is the entry at that path as this process
///   sees it, a directory or device included, which a launch refuses. On Windows a file at `name.exe`
///   comes before a directory at `name`. A POSIX spawn does not look: the
///   child starts the name itself, so a spawn's answer can differ (see the [module](self) docs).
/// - On both hosts the base of a relative name that is missing or not a directory is the base's own
///   error, never `None`; for a bare or absolute name, and on Windows a drive-relative one on another
///   drive, such a base is left to the spawn. An empty base is refused on Windows for every name, as a
///   spawn refuses an empty `current_dir`.
///
/// `env` is the child's whole environment. The `PATH` searched is the one [`Env::get`] answers, as are
/// the `=X:` entries a Windows drive-relative name is completed from. An entry no child can be given
/// (see [`Command::env`](crate::Command::env)) is `InvalidInput`, before the search.
///
/// # Errors
///
/// `InvalidInput` for a name [`classify`] refuses, and for the refusals that depend on the base;
/// [`InvalidFilename`](std::io::ErrorKind::InvalidFilename) for an empty base on Windows; the
/// base's own error; and the error of an entry the search cannot examine that `policy` does not
/// pass over, naming the entry and the candidate, with the OS code down its `source()` chain.
///
/// # Examples
///
/// ```no_run
/// use std::ffi::OsStr;
/// use std::path::Path;
///
/// use cosca::lookup::{self, ErrorPolicy, NameKind};
/// use cosca::Env;
///
/// # fn main() -> Result<(), cosca::error::Error> {
/// let program = OsStr::new("tool");
/// let base = Path::new("/srv/app");
/// match lookup::find(program, Some(base), &Env::from_process()?, &ErrorPolicy::default())? {
///     Some(target) if target.kind == NameKind::Bare => println!("found on PATH: {:?}", target.file),
///     Some(target) => println!("named: {:?}", target.file),
///     None => match lookup::classify(program)? {
///         NameKind::Bare => println!("not on PATH"),
///         NameKind::Relative | NameKind::Absolute => println!("no such file"),
///     },
/// }
/// # Ok(())
/// # }
/// ```
pub fn find(program: &OsStr, base: Option<&Path>, env: &Env, policy: &ErrorPolicy) -> Result<Option<Target>, Error> {
    for (name, value) in env.raw() {
        ensure_child_pair(name, value)?;
    }
    host::find(program, base, env, policy)
}

/// Refuse a program that holds a NUL, which no path can.
pub(crate) fn refuse_nul(program: &OsStr) -> Result<(), Error> {
    if program.as_encoded_bytes().contains(&0) {
        return Err(invalid_input(
            "the program path contains an embedded NUL, so it names no file".into(),
        ));
    }
    Ok(())
}

/// `program` as a POSIX path, on any host, or its refusal: a NUL, or a name that names no file. The one rule
/// for a searched program and a `raw_executable()` one.
#[cfg_attr(
    not(unix),
    allow(dead_code, reason = "called by the POSIX spawn alone; off unix only the tests do")
)]
fn posix_name(program: &OsStr) -> Result<&cosca_path::posix::Path, Error> {
    refuse_nul(program)?;
    let name = cosca_path::posix::Path::from_bytes(program.as_encoded_bytes());
    if name.file_name().is_none() {
        return Err(names_no_file(program));
    }
    Ok(name)
}

/// The refusal of a program that names no file: `""`, a name that ends in a separator, a root, a final
/// `.` or `..`.
///
/// A name with no stem does not merely fail to resolve, it INVENTS one: Windows' `.exe` rule turned `""`
/// into the candidate `.exe`, `.` into `..exe`, and `C:\t\.` into `C:\t\..exe`, each a file that a writer
/// of the searched directory can plant under a name the caller never wrote. Guarding one candidate rule
/// at a time leaves the next spelling open, so the shape is refused outright.
fn names_no_file(program: &OsStr) -> Error {
    invalid_input(format!("the program path names no file: {program:?}"))
}

fn invalid_input(message: String) -> Error {
    Error::Io(std::io::Error::new(std::io::ErrorKind::InvalidInput, message))
}

/// The first of a bare name's candidates that exists as a file: the one search on every host. Each
/// candidate comes with the entry it was joined to. `policy` decides what a candidate that cannot be
/// examined does. `None`: no candidate exists.
fn first_file<'a>(
    candidates: impl IntoIterator<Item = (&'a Path, PathBuf)>,
    policy: &ErrorPolicy,
) -> Result<Option<PathBuf>, Error> {
    let mut passed_over: Vec<(PathBuf, &Path, std::io::Error)> = Vec::new();
    let found = candidates
        .into_iter()
        .find_map(|(dir, candidate)| match entry_kind(&candidate) {
            Ok(Some(EntryKind::File)) => Some(Ok(candidate)),
            Ok(Some(EntryKind::Other) | None) => None,
            Err(e) if policy.passes_over(&e) => {
                passed_over.push((candidate, dir, e));
                None
            }
            // Going on would let a later directory, perhaps one on `PATH` an attacker can write, supply
            // the program. The error names the candidate and the entry; the OS code is down its
            // `source()` chain, as the `Error` docs say.
            Err(e) => {
                let context = unexamined_context(&candidate, Some(dir));
                Some(Err(Error::Io(crate::error::io_context(context, e))))
            }
        })
        .transpose();
    let mut dropped = passed_over.into_iter();
    // The one failure the answer holds, so it is not logged.
    let returned = match (&found, policy.miss()) {
        (Ok(None), MissKind::FirstError) => dropped.next(),
        _ => None,
    };
    for (candidate, _, e) in dropped {
        log::warn!(
            "skipping {candidate:?}, whose existence could not be determined: {report}",
            report = crate::error::Report(&e)
        );
    }
    match returned {
        Some((candidate, dir, e)) => Err(Error::Io(crate::error::io_context(
            format!("could not tell whether {candidate:?} exists in {dir:?}, and no later entry holds the program"),
            e,
        ))),
        None => found,
    }
}

/// What a search says when it stops at `candidate`, which it cannot examine: in `dir`, the entry the
/// candidate was joined to, when it has one (a bare name; a located one has none).
fn unexamined_context(candidate: &Path, dir: Option<&Path>) -> String {
    match dir {
        Some(dir) => format!("could not tell whether {candidate:?} exists in {dir:?}, so the search stops"),
        None => format!("could not tell whether {candidate:?} exists, so the search stops"),
    }
}

/// What a path that exists names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EntryKind {
    File,
    /// A directory or a device. A bare name's search goes past it; for a path the caller wrote it is the match,
    /// which a launch refuses with its own error: a miss would say the program is not there when it is.
    Other,
}

/// What is at `path`. `None`: nothing.
///
/// Existence and kind are the whole test, on both platforms: the execute bit, and every other reason the
/// file cannot be started, is the launch's own error (`EACCES`, `ENOEXEC`), reported as that and
/// not as a miss, and no later candidate is tried in its place.
///
/// `Err` when the filesystem could not say whether `path` exists (a permission, I/O or network
/// failure), as distinct from saying it does not. Only a missing file or directory, a non-directory in
/// the path, and a name no filesystem accepts are a definite "not here".
pub(crate) fn entry_kind(path: &Path) -> std::io::Result<Option<EntryKind>> {
    match std::fs::metadata(path) {
        Ok(meta) if meta.is_file() => Ok(Some(EntryKind::File)),
        Ok(_) => Ok(Some(EntryKind::Other)),
        Err(e) if is_absence(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Whether a metadata error says definitely "no such file": nothing at the path, a non-directory
/// in it, a name no filesystem accepts, or (Windows) no such drive.
///
/// Decided on the raw OS code, not [`std::io::ErrorKind`]: std maps `ERROR_BAD_NETPATH` and
/// `ERROR_BAD_NET_NAME` to `NotFound` too, and an unreachable share may only be unreachable for now.
fn is_absence(e: &std::io::Error) -> bool {
    let Some(code) = e.raw_os_error() else {
        return e.kind() == std::io::ErrorKind::NotFound;
    };
    #[cfg(windows)]
    {
        // FILE_NOT_FOUND, PATH_NOT_FOUND, INVALID_DRIVE, INVALID_NAME, BAD_PATHNAME, DIRECTORY.
        matches!(code, 2 | 3 | 15 | 123 | 161 | 267)
    }
    #[cfg(unix)]
    {
        matches!(code, libc::ENOENT | libc::ENOTDIR)
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = code;
        e.kind() == std::io::ErrorKind::NotFound
    }
}

#[cfg(test)]
#[path = "lookup_tests.rs"]
pub(crate) mod lookup_tests;

#[cfg(all(test, unix))]
#[path = "lookup_base_tests.rs"]
pub(crate) mod lookup_base_tests;

#[cfg(test)]
#[path = "lookup_classify_tests.rs"]
mod lookup_classify_tests;

#[cfg(all(test, windows))]
#[path = "lookup_windows_tests.rs"]
pub(crate) mod lookup_windows_tests;
