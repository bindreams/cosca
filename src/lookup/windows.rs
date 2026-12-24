//! The Windows program lookup: [`search`] with the base completed against
//! this process's current directory and the child's environment, and the system directories queried
//! as `CreateProcessW` would. [`find`] is [`find_with`] over the real host; tests pass a stated one. A
//! Windows spawn completes `current_dir` by [`complete_base`] before its routes split; one that is
//! not launched through UAC then calls [`find_in`] for a searched program, and completes a
//! `raw_executable()` program by [`exact_in`], which searches nothing, both against that directory
//! and the child's environment.
//!
//! A bare name is looked up in the system directories (System32, then the Windows directory) and then
//! `PATH`, through `name.exe` alone; neither the app directory (the directory this process's own image
//! loaded from) nor the current directory is ever searched. A name containing a separator is not
//! searched: it is tried as written, then as `name.exe` only when it carries no extension. This is not
//! `CreateProcessW`'s whole search: it keeps `.bat`/`.cmd` out of the lookup, so refusing a batch
//! program stays a separate concern. Which directories count as system directories: see
//! [`windows_system_dirs`].

use std::ffi::{OsStr, OsString};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use cosca_path::windows::{append, complete, is_verbatim_spelling, Anchor};
use cosca_path::{windows as grammar, PurePath};
use windows::core::PCWSTR;
use windows::Win32::Storage::FileSystem::GetFullPathNameW;
use windows::Win32::System::SystemInformation::{GetSystemDirectoryW, GetSystemWindowsDirectoryW};

use super::{names_no_file, ErrorPolicy, NameKind, Target};
use crate::error::Error;
use crate::lookup::env::{debug_assert_no_nul_wide, ensure_no_nul_wide, to_wide_nul, Env, EnvKey};

mod drive_relative;
mod name;
mod search;

use drive_relative::DriveBase;
use name::{name_kind, names_root, parse, refuse_nameless, refused};
pub(crate) use name::{reject_unloadable_image, Name};
use search::{check_base, rooted_on_device, search, ResolveInput};

// The lookup =====

/// [`crate::lookup::classify`] on Windows.
pub(super) fn classify(program: &OsStr) -> Result<NameKind, Error> {
    Ok(Name::new(program)?.kind())
}

/// The state of this process a lookup reads, each part at most once per call.
pub(crate) struct Host<'a> {
    /// This process's current directory: the base when none is given, and what a relative, rooted or
    /// same-drive drive-relative base is completed against.
    pub process_cwd: &'a mut dyn FnMut() -> Result<PathBuf, Error>,
    /// The directories searched for a bare name before `PATH`: [`windows_system_dirs`] on a real host.
    pub system_dirs: &'a dyn Fn() -> Result<Vec<PathBuf>, Error>,
    /// Whether an `=X:` value names a directory ([`DriveDirs`]): `Path::is_dir` on a real host.
    pub is_dir: fn(&Path) -> bool,
}

impl<'a> Host<'a> {
    /// The real host: its system directories and directory probe, with `process_cwd` as the read of
    /// this process's cwd.
    pub(crate) fn live(process_cwd: &'a mut dyn FnMut() -> Result<PathBuf, Error>) -> Self {
        Self {
            process_cwd,
            system_dirs: &windows_system_dirs,
            is_dir: Path::is_dir,
        }
    }
}

/// [`crate::lookup::find`] on Windows: [`find_with`] on the real host, over `env` as the child's
/// environment.
pub(crate) fn find(
    program: &OsStr,
    base: Option<&Path>,
    env: &Env,
    policy: &ErrorPolicy,
) -> Result<Option<Target>, Error> {
    find_with(
        program,
        base,
        env,
        policy,
        Host::live(&mut || std::env::current_dir().map_err(Error::Io)),
    )
}

/// The file `program` resolves to for a child that runs in `base` with the environment `env`, under
/// `policy`, and the directory it runs in: `base` completed as [`complete_base`] completes it, whatever
/// the name. [`find_in`] over that directory, with one [`DriveDirs`] over `env` for the base and the
/// program. This process's cwd is read at most once, and not before the name is refused.
pub(crate) fn find_with(
    program: &OsStr,
    base: Option<&Path>,
    env: &Env,
    policy: &ErrorPolicy,
    host: Host<'_>,
) -> Result<Option<Target>, Error> {
    let drive_dirs = DriveDirs::with_probe(env, host.is_dir);
    find_in(
        program,
        || complete_base(base, host.process_cwd, &drive_dirs).map(|done| done.path),
        env,
        &drive_dirs,
        policy,
        host.system_dirs,
    )
}

/// The file `program` resolves to for a child that runs in the directory `dir` gives, fully
/// qualified, with the environment `env`, under `policy`, and that directory. `None`: searched,
/// nothing found. A name [`Name::new`] refuses is its error before `dir` is called. Then
/// [`check_base`]: a refusal that depends on the base before the base is probed, and the base's
/// error, naming it, before any candidate is.
///
/// The child's `PATH` and `=X:` entries are read from `env`, as the child reads them; `drive_dirs`
/// is over `env`.
///
/// A bare name is never looked for in the base, since that would load a planted `helper.exe` from
/// the directory the child runs in (`.\helper` reaches it explicitly).
pub(crate) fn find_in(
    program: &OsStr,
    dir: impl FnOnce() -> Result<PathBuf, Error>,
    env: &Env,
    drive_dirs: &DriveDirs<'_>,
    policy: &ErrorPolicy,
    system_dirs: &dyn Fn() -> Result<Vec<PathBuf>, Error>,
) -> Result<Option<Target>, Error> {
    let name = Name::new(program)?;
    let dir = dir()?;
    let input = ResolveInput {
        program: &name,
        cwd: &dir,
        system_dirs,
        path_var: env.get("PATH"),
        policy,
        normalise: &normalise_candidate,
        child_drive_dir: &|drive| drive_dirs.get(drive),
    };
    check_base(&input)?;
    let found = search(input)?;
    Ok(found.map(|file| Target {
        file,
        dir: Some(dir),
        kind: name.kind(),
    }))
}

/// A `raw_executable()` program, completed by [`absolutise_exact_on`] and never searched, and the
/// directory it runs in, which `dir` gives, fully qualified. The program is completed against that
/// directory, the child's own, and a drive-relative one on another drive by `drive_dirs`.
///
/// The program as written is judged before `dir` is read. `dir` may be called twice (to complete the
/// program, then for [`Target::dir`]), so it must return the same value each time.
pub(crate) fn exact_in(
    program: &Path,
    dir: impl Fn() -> Result<PathBuf, Error>,
    drive_dirs: &DriveDirs<'_>,
) -> Result<Target, Error> {
    let file = absolutise_exact_on(program, &dir, |drive| Ok(drive_dirs.get(drive)))?;
    Ok(Target {
        // Never `Bare`: nothing is searched for.
        kind: match file.origin {
            Origin::Written => NameKind::Absolute,
            Origin::ProcessCwd | Origin::DriveVar { .. } | Origin::DriveRoot { .. } => NameKind::Relative,
        },
        file: file.path,
        dir: Some(dir()?),
    })
}

/// The directory a child runs in, fully qualified, from the base it is given, and where it came from.
///
/// - A base is checked ([`check_current_dir`]), then completed by [`complete_on`], with a drive's own
///   directory from `drive_dirs`, by [`DriveDirs`]' rule. It must then be fully qualified, so
///   `current_dir(r"\\server")` is refused.
/// - With none, it is this process's cwd.
///
/// `process_cwd` is called at most once. A spawn hands this directory on when it completed the program from
/// it: with NULL, `CreateProcessW` would read the cwd again, and a `set_current_dir` in between could load
/// one directory's file and run the child in another.
pub(crate) fn complete_base(
    base: Option<&Path>,
    process_cwd: impl FnOnce() -> Result<PathBuf, Error>,
    drive_dirs: &DriveDirs<'_>,
) -> Result<Completed, Error> {
    match base {
        Some(dir) => {
            check_current_dir(dir)?;
            let done = complete_on(dir, process_cwd, |drive| Ok(drive_dirs.get(drive)))?;
            reject_not_fully_qualified("working directory", &done.path)?;
            Ok(done)
        }
        None => Ok(Completed {
            path: process_cwd()?,
            origin: Origin::ProcessCwd,
        }),
    }
}

/// The checks a lookup makes on a base as written, before anything reads or completes it: no
/// interior NUL, which Win32 would truncate at, and not empty. `""` names no directory, and
/// completing it would silently yield this process's cwd; it is `InvalidFilename`, the kind of
/// `CreateProcessW`'s own answer to `""`.
///
/// Every spawn route reaches it: a Windows spawn completes `current_dir` before its routes split
/// (`windows_raw::SpawnEnv`).
fn check_current_dir(dir: &Path) -> Result<(), Error> {
    ensure_no_nul_wide("working directory", dir.as_os_str())?;
    if dir.as_os_str().is_empty() {
        return Err(Error::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidFilename,
            "current_dir(\"\") names no directory",
        )));
    }
    Ok(())
}

/// Whether `path` names its own drive, share or device ([`names_root`]): not `Path::is_absolute`, which
/// knows only letter drives.
pub(crate) fn is_fully_qualified(path: &Path) -> bool {
    grammar::PathBuf::from_std_path(path).is_ok_and(|path| names_root(&path))
}

/// Refuse a completed field that is still not fully qualified: Win32 reads a path starting with two
/// separators as UNC, and one naming no share (`\\tool.exe`) completes to itself, a path neither
/// on a drive nor on a share.
fn reject_not_fully_qualified(what: &str, path: &Path) -> Result<(), Error> {
    if is_fully_qualified(path) {
        return Ok(());
    }
    Err(Error::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        format!("the {what} names no drive or share once completed: {path:?}"),
    )))
}

// The system directories =====

/// The real system directories: System32, then the Windows directory. `CreateProcessW` with a NULL
/// `lpApplicationName` documents six steps: the app directory, the current directory, System32, the 16-bit
/// system directory, the Windows directory, `PATH`. Three are left out:
///
/// - The app directory and the current directory, as planting vectors: a per-user install, an extracted
///   zip or a build directory is writable by whoever runs it, while planting a file in either system
///   directory takes privileges such a writer lacks on an ordinary install. `std::process::Command` does
///   search the app directory, and not the current one. A name that only one of these two and a
///   user-writable `PATH` entry hold is taken from `PATH` here, which on some installs is the less
///   trustworthy file.
/// - The 16-bit system directory: Microsoft's `CreateProcess` reference says "There is no function that
///   obtains the path of this directory", and it is not reconstructed from its name, `System`.
///
/// The two that stay come before `PATH`, as in `CreateProcessW`: without them a user-writable directory
/// early on `PATH` (`%LOCALAPPDATA%\...\WindowsApps`) could shadow `System32\find.exe`.
///
/// Both directories come from the API, never from `%SystemRoot%`/`%windir%`, which any process can
/// set. `GetSystemWindowsDirectoryW`, not `GetWindowsDirectoryW`: under Terminal Services
/// compatibility the latter can return a per-user directory.
///
/// This function is [`Host::system_dirs`] on a real host: [`find`] and the raw backend pass it,
/// unevaluated, and [`find_in`] hands it on as [`ResolveInput::system_dirs`], so
/// [`search`] only calls it for a bare name. A located name never reaches this call, so a failed Win32
/// query cannot break resolving one.
///
/// For a bare name, a step this process cannot determine fails that lookup, rather than being
/// dropped and falling through to whatever is left: a failed `GetSystemDirectoryW` or
/// `GetSystemWindowsDirectoryW` call is returned to [`find_with`]'s caller as an error instead of
/// letting the lookup continue on the other directory, then `PATH`, where a planted file could take the
/// place of a system one.
pub(crate) fn windows_system_dirs() -> Result<Vec<PathBuf>, Error> {
    windows_system_dirs_via(
        |buf| {
            // SAFETY: `GetSystemDirectoryW` writes into the given buffer, or reports the required
            // length via its return value when the buffer is too small; both are honoured by
            // `grow_wide_buffer`.
            unsafe { GetSystemDirectoryW(buf) }
        },
        |buf| {
            // SAFETY: see the `GetSystemDirectoryW` closure above — `GetSystemWindowsDirectoryW` has the
            // identical contract.
            unsafe { GetSystemWindowsDirectoryW(buf) }
        },
    )
}

/// [`windows_system_dirs`] with each Win32 call injectable — `sys` for `GetSystemDirectoryW`
/// (`System32`, step 3), `win` for `GetSystemWindowsDirectoryW` (the Windows directory, step 5) — the
/// exact function `windows_system_dirs` calls, with only its two real closures replaced. A test can
/// therefore force either query to fail independently and check that the resulting error names the
/// correct API, which catches `windows_system_dirs` accidentally pairing the wrong closure with the
/// wrong api-string — invisible on the success path, since both queries return an equally
/// valid-looking directory — as well as it silently discarding a failure instead of propagating it.
fn windows_system_dirs_via(
    sys: impl Fn(Option<&mut [u16]>) -> u32,
    win: impl Fn(Option<&mut [u16]>) -> u32,
) -> Result<Vec<PathBuf>, Error> {
    Ok(vec![
        get_system_directory_via(sys)?,
        get_system_windows_directory_via(win)?,
    ])
}

/// `GetSystemDirectoryW`, injectable — the exact call [`windows_system_dirs`] makes for `System32`
/// (step 3 of `CreateProcessW`'s search order), through [`windows_system_dirs_via`]'s `sys`
/// parameter. Step 1, the directory the running process's own image was loaded from (the app
/// directory), and step 2, the parent's current directory, are both directories this crate
/// deliberately never searches: see [`windows_system_dirs`]'s doc for why.
fn get_system_directory_via(f: impl Fn(Option<&mut [u16]>) -> u32) -> Result<PathBuf, Error> {
    query_wide_dir("GetSystemDirectoryW", f)
}

/// `GetSystemWindowsDirectoryW`, injectable — the [`windows_system_dirs_via`] `win` mirror of
/// [`get_system_directory_via`]; see its doc, and [`windows_system_dirs`]'s for why step 4 (the
/// 16-bit system directory) is not derived from this one's result.
fn get_system_windows_directory_via(f: impl Fn(Option<&mut [u16]>) -> u32) -> Result<PathBuf, Error> {
    query_wide_dir("GetSystemWindowsDirectoryW", f)
}

/// Call a `GetXDirectoryW`-shaped Win32 function, growing the buffer until the directory fits, and
/// naming `api` (e.g. `"GetSystemDirectoryW"`) in the error on failure — [`grow_wide_buffer`]'s own
/// `std::io::Error` carries the OS's reason but not which of the two identically-shaped calls made
/// it, and a bare name's resolution fails on either (see [`windows_system_dirs`]'s doc), so the
/// error a caller sees needs to say which query failed.
///
/// Wrapped through [`crate::error::io_context`] rather than a hand-rolled `std::io::Error::new` with
/// a formatted message: that would fold the OS reason into a `String` and lose it, so a caller
/// branching on `raw_os_error()` would see `None` instead of the real code. `io_context` keeps the
/// original `std::io::Error` reachable via `.source()` instead.
fn query_wide_dir(api: &str, f: impl Fn(Option<&mut [u16]>) -> u32) -> Result<PathBuf, Error> {
    grow_wide_buffer(f).map_err(|e| Error::Io(crate::error::io_context(format!("{api} failed"), e)))
}

/// The shared buffer-growth loop, preserving the Win32 failure reason.
///
/// Same convention for every `GetXW`-shaped path API used here — `GetSystemDirectoryW`,
/// `GetSystemWindowsDirectoryW` and `GetFullPathNameW` alike: the copied length EXCLUDING the NUL on
/// success, the required length INCLUDING it when the buffer was too small, and `0` on failure.
fn grow_wide_buffer(f: impl Fn(Option<&mut [u16]>) -> u32) -> Result<PathBuf, std::io::Error> {
    let mut buf = vec![0u16; 260];
    loop {
        let len = f(Some(&mut buf)) as usize;
        if len == 0 {
            return Err(std::io::Error::last_os_error());
        }
        if len < buf.len() {
            buf.truncate(len);
            return Ok(PathBuf::from(OsString::from_wide(&buf)));
        }
        // The documented convention leaves `len == buf.len()` unreachable: success returns the
        // copied length EXCLUDING the NUL (so strictly less than the buffer), and a too-small
        // buffer returns the required length INCLUDING it (so strictly greater). Loud in debug if
        // that is ever violated.
        debug_assert!(
            len > buf.len(),
            "GetXDirectoryW returned {len} for a {}-element buffer: the documented convention makes \
             equality unreachable, and treating it as 'too small' would not grow the buffer",
            buf.len()
        );
        // `.max(buf.len() + 1)` is load-bearing in RELEASE, where the assert is compiled out: a
        // bare `resize(len, 0)` with `len == buf.len()` is a NO-OP, so `f` would be re-called with
        // an identical buffer and this loop would spin forever — a hang on every raw-backend
        // spawn, not a wrong answer. Growing by at least one guarantees progress on every
        // iteration, which is what makes the loop terminate without an arbitrary iteration cap.
        buf.resize(len.max(buf.len() + 1), 0);
    }
}

/// Refuse a program that names no file or share ([`refuse_nameless`]) and, unless written verbatim, one
/// whose file name is only dots and spaces: `GetFullPathNameW` strips such a name whole on every base,
/// drive, UNC or verbatim (measured), so the completed name is a directory.
///
/// `raw_executable("")` is the sharpest case: as `lpApplicationName` an empty string becomes a
/// pointer to a lone NUL rather than the NULL pointer, and whether `CreateProcessW` treats those
/// identically is undocumented. If it does, the image search this crate exists to prevent is
/// back, including the current directory. The wider rule covers the rest of the shape:
/// `raw_executable(r"C:\t\dir\")` promises "load exactly this file" while naming a directory, a
/// promise no completion can keep.
///
/// A searched name is judged by the same [`refuse_nameless`], in [`Name::new`].
fn reject_unnameable_program(program: &Path) -> Result<(), Error> {
    let path = parse(program.as_os_str())?;
    refuse_nameless(program.as_os_str(), &path)?;
    let only_dots_and_spaces = path
        .file_name()
        .is_some_and(|name| name.to_string_lossy().chars().all(|c| matches!(c, '.' | ' ')));
    if only_dots_and_spaces && !is_verbatim(program) {
        return Err(names_no_file(program.as_os_str()));
    }
    Ok(())
}

/// A path Win32 has completed, and where the directory it was completed onto came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Completed {
    pub(crate) path: PathBuf,
    pub(crate) origin: Origin,
}

/// Where a completion took the directory a path was completed onto.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Origin {
    /// Nowhere: the path was fully qualified as written, and only normalised.
    Written,
    /// This process's current directory. A drive-relative path on another drive reads it only to
    /// learn the current drive, and is not completed from it.
    ProcessCwd,
    /// Another drive's own directory: `value`, the `var` (`=E:`) that [`DriveDirs`]' rule accepted.
    DriveVar { var: OsString, value: OsString },
    /// Another drive's root, `var` holding no directory [`DriveDirs`]' rule accepts.
    DriveRoot { var: OsString },
}

/// What a completion does with a rooted name (`\x`) on a verbatim or device directory, which Win32
/// completes off that directory's volume (`\\t.exe`, measured).
#[derive(Clone, Copy)]
enum OnDevice {
    /// Refuse it: a working directory, which Win32 completes again where it is used.
    Refuse,
    /// Put it on a verbatim directory's drive, share or volume GUID, in its verbatim spelling, and
    /// refuse it in any other namespace or on a device directory: a program, named in full, so Win32
    /// never completes it.
    PutOnVolume,
}

/// Whether two names of a drive (`C:`), a device, a server or a share are one: Windows upcases both by the
/// table an environment key uses (`é:` and `É:` are one drive to `RtlGetFullPathName_U`).
fn same_name(a: &OsStr, b: &OsStr) -> bool {
    EnvKey::new(a) == EnvKey::new(b)
}

/// Complete `path` as `GetFullPathNameW` would, with the working directory read through
/// `process_cwd` (at most once) and another drive's own current directory through `drive_cwd`,
/// instead of by `GetFullPathNameW` itself. `GetFullPathNameW` then only normalises a path that is
/// already fully qualified, which reads neither. A path written verbatim (`\\?\`) is kept as written,
/// and refused when `GetFullPathNameW` would rewrite it. One made verbatim by a verbatim cwd is
/// normalised like any other, as Win32 completes a relative name against that cwd.
///
/// By the path's [`Anchor`]:
///
/// - A UNC, device or drive-absolute one: as written. Nothing is read.
/// - A drive-relative one (`C:x`): the cwd is read to learn the current drive. On that drive the rest
///   is appended to the cwd. On another, it is appended to that drive's own directory as `drive_cwd`
///   reports it ([`DriveDirs`] for a spawn), else to the drive's root, and the cwd is not used.
/// - A rooted one (`\x`): appended to the cwd's drive or share. Refused on a verbatim or device cwd,
///   where Win32 completes it off the cwd's volume (`\\t.exe`, measured).
/// - A relative one: appended to the cwd. On a verbatim cwd it is appended as written, so
///   `GetFullPathNameW` collapses its `..` with Win32's floor, after `\\?\UNC\` (measured), not std's.
///
/// Appended as units, never `Path::join`ed: `join` replaces its base when the rest parses a prefix
/// of its own, so `C:D:\x` would become `D:\x` where Win32 reads `C:\cwd\D:\x`.
pub(crate) fn complete_on(
    path: &Path,
    process_cwd: impl FnOnce() -> Result<PathBuf, Error>,
    drive_cwd: impl FnOnce(&OsStr) -> Result<Option<OsString>, Error>,
) -> Result<Completed, Error> {
    let anchored = anchor(path, process_cwd, drive_cwd, OnDevice::Refuse)?;
    // A path WRITTEN verbatim names what it spells, and is kept as written only when
    // `GetFullPathNameW` leaves it alone. It does rewrite some (a trailing dot, measured), and
    // whatever completes the child's `lpCurrentDirectory` may rewrite it the same way (ReactOS
    // `CreateProcessInternalW` runs `GetFullPathNameW` on it), so a rewritten one is refused: the
    // directory resolved against must be the one run in.
    if is_verbatim(path) {
        let normalised = full_path_name(&anchored.path)?;
        if normalised != anchored.path {
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "the verbatim path {:?} would be rewritten to {normalised:?} where it is used as a \
                     directory; spell it as that",
                    anchored.path
                ),
            )));
        }
        return Ok(anchored);
    }
    Ok(Completed {
        path: full_path_name(&anchored.path)?,
        origin: anchored.origin,
    })
}

/// [`complete_on`] without the final normalisation, a rooted name on a verbatim or device directory
/// handled as `on_device` says.
fn anchor(
    path: &Path,
    process_cwd: impl FnOnce() -> Result<PathBuf, Error>,
    drive_cwd: impl FnOnce(&OsStr) -> Result<Option<OsString>, Error>,
    on_device: OnDevice,
) -> Result<Completed, Error> {
    let written = || Completed {
        path: path.to_path_buf(),
        origin: Origin::Written,
    };
    if is_verbatim(path) {
        return Ok(written());
    }
    let name = parse(path.as_os_str())?;
    let done = match name.anchor() {
        Anchor::Unc { .. } | Anchor::Device { .. } | Anchor::Drive { rooted: true, .. } => written(),
        Anchor::Drive { rooted: false, .. } => {
            let cwd = process_cwd()?;
            // `drive_base` asks for a drive's directory only when the name is on another drive.
            let mut asked = None;
            let (base, rest) = drive_relative::drive_base(&name, &cwd, |drive| {
                let dir = drive_cwd(drive)?;
                let var = drive_cwd_var(drive);
                asked = Some(match &dir {
                    Some(value) => Origin::DriveVar {
                        var,
                        value: value.clone(),
                    },
                    None => Origin::DriveRoot { var },
                });
                Ok(dir)
            })?;
            debug_assert_eq!(asked.is_none(), matches!(base, DriveBase::Cwd(_)));
            Completed {
                path: std_path(&append(&grammar::OsString::from(base.path().as_os_str()), rest)),
                origin: asked.unwrap_or(Origin::ProcessCwd),
            }
        }
        Anchor::Rooted | Anchor::None => {
            let dir = process_cwd()?;
            let cwd = grammar::OsString::from(dir.as_os_str());
            let completed = complete(&cwd, name.as_os_str()).or_else(|e| {
                match on_device {
                    OnDevice::PutOnVolume if is_verbatim(&dir) => put_on_volume(&dir, &name),
                    OnDevice::PutOnVolume | OnDevice::Refuse => None,
                }
                .ok_or_else(|| rooted_on_device(name.as_os_str(), e))
            })?;
            Completed {
                path: std_path(&completed),
                origin: Origin::ProcessCwd,
            }
        }
    };
    // `GetFullPathNameW` completes such a path without reading any process state.
    debug_assert!(
        is_verbatim(&done.path)
            || parse(done.path.as_os_str()).is_ok_and(|path| name_kind(&path) == NameKind::Absolute),
        "{path:?} must anchor to a fully qualified path, got {:?}",
        done.path
    );
    Ok(done)
}

/// The rooted name `name` on the volume of the verbatim directory `dir`, in its verbatim spelling. `None`
/// for one that is on no drive, share or volume GUID:
/// `\\?\GLOBALROOT` or a server with no share leaves the name nothing to be rooted on.
fn put_on_volume(dir: &Path, name: &grammar::Path) -> Option<grammar::OsString> {
    let dir = grammar::PathBuf::from_std_path(dir).ok()?;
    let names_volume = match dir.anchor() {
        Anchor::Drive { .. } => true,
        Anchor::Unc { .. } => dir.is_fully_qualified(),
        Anchor::Device { name } => {
            let name = name.to_string_lossy().to_ascii_lowercase();
            name.starts_with("volume{") && name.ends_with('}')
        }
        Anchor::None | Anchor::Rooted => false,
    };
    if !names_volume {
        return None;
    }
    // In normal form first, so a `..` in the name stops at the volume's root.
    dir.join(&name.lexically_normal()).to_verbatim().ok()
}

/// Each drive's own directory for one spawn: the `=Q:` value in the child's environment
/// when all of these hold, else none, so the drive's root is used:
///
/// - it is drive-absolute (`Q:\x`), so not UNC, verbatim or device, rooted, relative, or a bare `Q:`;
/// - `GetFullPathNameW` returns it unchanged, so not `Q:/x`, `Q:\x\.`, `Q:\x.` or `Q:\x\\y`;
/// - it is at most 259 UTF-16 units, so it fits `MAX_PATH` with its NUL. A long-path-aware child
///   ignores a longer one too, so this is not a long-path feature;
/// - it names an existing directory.
///
/// These clauses stand in for the check `GetFullPathNameW` makes, which opens `\??\<value>` as a
/// directory (Wine makes none: it uses any value), so some values differ from it, among them a bare
/// drive, a trailing separator on a directory that is no root, a directory whose name ends in a dot
/// or a space, and a directory this process can see but may not open.
///
/// This is the one rule: the search, the exact arm and `current_dir` all follow it.
///
/// Each directory is probed at most once, so every step of one spawn completes against the same
/// answer even if the directory appears or vanishes meanwhile.
pub(crate) struct DriveDirs<'a> {
    env: &'a Env,
    is_dir: fn(&Path) -> bool,
    probed: std::cell::RefCell<DriveProbes>,
}

/// Each `=X:` directory a [`DriveDirs`] probed, and whether it was one.
pub(crate) type DriveProbes = Vec<(OsString, bool)>;

impl<'a> DriveDirs<'a> {
    /// The drive directories `env` names, each found to be one by `is_dir`.
    pub(crate) fn with_probe(env: &'a Env, is_dir: fn(&Path) -> bool) -> Self {
        Self::resumed(env, is_dir, Vec::new())
    }

    /// [`with_probe`](Self::with_probe), with the answers [`probed`](Self::probed) took from an
    /// earlier view over the same environment, so a step later in one spawn sees what an earlier step
    /// saw.
    pub(crate) fn resumed(env: &'a Env, is_dir: fn(&Path) -> bool, probed: DriveProbes) -> Self {
        Self {
            env,
            is_dir,
            probed: std::cell::RefCell::new(probed),
        }
    }

    /// The answers of every probe made so far, for [`resumed`](Self::resumed).
    pub(crate) fn probed(self) -> DriveProbes {
        self.probed.into_inner()
    }

    /// `drive`'s own directory, or `None` for its root. The value's length and spelling are checked
    /// before it is probed, so a relative value never reads this process's cwd.
    pub(crate) fn get(&self, drive: &OsStr) -> Option<OsString> {
        let dir = self.env.get(drive_cwd_var(drive)).filter(|dir| {
            dir.encode_wide().count() <= MAX_PATH_UNITS
                && is_drive_absolute(dir)
                // A drive-absolute path is normalised without reading any process state.
                && full_path_name(Path::new(dir)).is_ok_and(|full| full.as_os_str() == *dir)
        })?;
        let known = self
            .probed
            .borrow()
            .iter()
            .find(|(d, _)| *d == dir)
            .map(|&(_, is_dir)| is_dir);
        let is_dir = known.unwrap_or_else(|| {
            let is_dir = (self.is_dir)(Path::new(&dir));
            self.probed.borrow_mut().push((dir.to_os_string(), is_dir));
            is_dir
        });
        is_dir.then(|| dir.to_os_string())
    }
}

/// The longest plain path Win32 takes without long paths, and the longest `=X:` value it uses, in UTF-16
/// units: `MAX_PATH` less its NUL.
const MAX_PATH_UNITS: usize = 259;

/// The name of the variable holding `drive`'s own current directory: `=Q:` for `Q:`.
pub(crate) fn drive_cwd_var(drive: &OsStr) -> OsString {
    let mut name = OsString::from("=");
    name.push(drive);
    name
}

/// Complete a possibly-relative `raw_executable()` program into an absolute path, **without
/// searching or appending an extension**, as [`complete_on`] completes a path, against the directory
/// `process_cwd` gives: [`exact_in`] passes the child's. One difference: a rooted name on a
/// verbatim directory is not refused but put on that directory's drive, share or volume GUID, in its
/// verbatim spelling (`\t.exe` on `\\?\C:\d` is `\\?\C:\t.exe`): the file is named in full, so Win32
/// never completes it. A directory in another namespace (`\\?\GLOBALROOT`) has no volume to put it on,
/// and is refused, as a device directory (`\\.\`) is. The filesystem is touched only to ask
/// whether a drive-relative name's `=Q:` directory exists, by [`DriveDirs`]' rule.
///
/// This is the `Exact` counterpart to [`find_with`]. `CreateProcessW` would complete a partial
/// `lpApplicationName` itself ("the function uses the current drive and current directory to
/// complete the specification. The function will not use the search path"), against this process's
/// directory, from its own, second read of the cwd. This completes it first, so the file loaded and
/// the directory the child runs in come from the same value.
pub(crate) fn absolutise_exact_on(
    program: &Path,
    process_cwd: impl FnOnce() -> Result<PathBuf, Error>,
    drive_cwd: impl FnOnce(&OsStr) -> Result<Option<OsString>, Error>,
) -> Result<Completed, Error> {
    let mut origin = Origin::Written;
    let path = complete_exact(program, || {
        let anchored = anchor(program, process_cwd, drive_cwd, OnDevice::PutOnVolume)?;
        origin = anchored.origin;
        Ok(anchored.path)
    })?;
    Ok(Completed { path, origin })
}

/// Whether `path` is verbatim (`\\?\`), which Win32 passes to the filesystem unparsed.
fn is_verbatim(path: &Path) -> bool {
    is_verbatim_spelling(&grammar::OsString::from(path.as_os_str()))
}

/// The string `path` spells, as a `std` path.
fn std_path(path: &grammar::OsStr) -> PathBuf {
    PathBuf::from(path.to_os_string())
}

/// Whether `path` is `Q:\x`, not verbatim.
fn is_drive_absolute(path: &OsStr) -> bool {
    !is_verbatim(Path::new(path))
        && parse(path).is_ok_and(|path| matches!(path.anchor(), Anchor::Drive { rooted: true, .. }))
}

/// `GetFullPathNameW` on `path`.
fn full_path_name(path: &Path) -> Result<PathBuf, Error> {
    // `to_wide_nul` would truncate at an interior NUL, so `GetFullPathNameW` would complete a path
    // the caller never named.
    debug_assert_no_nul_wide("path to complete", path.as_os_str());
    let wide = to_wide_nul(path.as_os_str());
    grow_wide_buffer(|buf| unsafe {
        // SAFETY: `wide` is NUL-terminated; `GetFullPathNameW` writes into the given buffer or
        // reports the required length, both honoured by `grow_wide_buffer`. The `lpFilePart`
        // out-param is optional and unused here.
        GetFullPathNameW(PCWSTR(wide.as_ptr()), buf, None)
    })
    // No `query_wide_dir`-style API-name prefix here: `GetFullPathNameW`'s failures are
    // INPUT-dependent (`ERROR_INVALID_NAME`, `ERROR_FILENAME_EXCED_RANGE`), so the bad path
    // already identifies the call for its caller — unlike the system-directory queries, which take
    // no caller-supplied argument that could otherwise distinguish one from the other.
    .map_err(Error::Io)
}

/// The string a Win32 call is handed for `path`, fully qualified. It names the same file or directory, plain
/// wherever a plain string can: a child started by a `\\?\` name, or in a `\\?\` directory, sees that name,
/// and many programs cannot use it (`cmd` runs in the Windows directory instead). `long_paths`: this process
/// may use plain paths past `MAX_PATH`.
///
/// - A `\\?\` drive or share path loses its prefix, unless Win32 would read the rest as another name
///   (`x.`, `nul.exe`) or it is too long. Any other `\\?\` path is kept.
/// - A plain path that is too long is normalised, and gets the prefix if it still is.
pub(crate) fn api_string(path: &Path, long_paths: bool) -> Result<PathBuf, Error> {
    let fits = |path: &Path| long_paths || path.as_os_str().encode_wide().count() <= MAX_PATH_UNITS;
    if is_verbatim(path) {
        let plain = grammar::PathBuf::from_std_path(path)
            .ok()
            .filter(|p| matches!(p.anchor(), Anchor::Drive { .. } | Anchor::Unc { .. }) && p.is_fully_qualified())
            .and_then(|p| p.to_win32_string().ok())
            .map(|p| std_path(&p));
        return Ok(plain.filter(|p| fits(p)).unwrap_or_else(|| path.to_path_buf()));
    }
    if fits(path) {
        return Ok(path.to_path_buf());
    }
    let full = full_path_name(path)?;
    if fits(&full) {
        return Ok(full);
    }
    let verbatim = parse(full.as_os_str())?
        .to_verbatim()
        .map_err(|e| refused(format!("{path:?} is too long, and has no verbatim form"), e))?;
    Ok(std_path(&verbatim))
}

/// The checks on a `raw_executable()` token as written, before it is completed. The token holds no
/// NUL: the spawn's batch gate refused one first, so the shape below is judged on the whole string.
fn check_exact(program: &Path) -> Result<(), Error> {
    debug_assert_no_nul_wide("raw_executable() path", program.as_os_str());
    // The shape is checked TWICE, on purpose, because the two checks catch different things.
    //
    // BEFORE: normalisation can also REMOVE the shape. `C:\t\.` normalises to `C:\t`, whose final
    // component `t` names a file, so only the spelling shows that the caller named a directory. A
    // final `...` is refused here too, so that no directory is read for it.
    reject_unnameable_program(program)?;
    Ok(())
}

/// The checks around `GetFullPathNameW`, applied to whatever `anchored` makes of `program` once
/// the first checks pass. A token written verbatim is taken as written, as
/// `CreateProcessW` loads it; one made verbatim by its base is normalised.
///
/// The elevated path hands `ShellExecuteEx` this too, for a program it has already held fully
/// qualified, which `anchored` then returns as it is.
pub(crate) fn complete_exact(
    program: &Path,
    anchored: impl FnOnce() -> Result<PathBuf, Error>,
) -> Result<PathBuf, Error> {
    check_exact(program)?;
    let anchored = anchored()?;
    // A token written verbatim is taken as written, as `std::path::absolute` takes one: the loader
    // hands it to the filesystem unparsed, so `\\?\C:\t\tool.exe.` names that file, which
    // normalising would turn into its sibling `tool.exe`. A verbatim base is not the caller's
    // spelling: `tool.exe.` on `\\?\C:\d` is what Win32 completes it to, `\\?\C:\d\tool.exe`.
    let loaded = if is_verbatim(program) {
        anchored
    } else {
        let full = full_path_name(&anchored)?;
        // AFTER: normalisation can CREATE the shape the pre-check refuses: `sub\nul` on a drive is
        // the device `\\.\nul`, and a relative name's `..` can climb past a verbatim share.
        // Checking only the spelling refuses the spelling and not the shape.
        reject_unnameable_program(&full)?;
        full
    };
    Ok(loaded)
}

/// [`ResolveInput::normalise`]: `GetFullPathNameW`, as [`complete_exact`] completes
/// a `raw_executable()` token on a verbatim cwd. A candidate holds no NUL: the name, the base and the
/// environment it is built from were each checked or cannot hold one.
fn normalise_candidate(candidate: &Path) -> std::io::Result<PathBuf> {
    full_path_name(candidate).map_err(Error::into_io)
}

#[cfg(test)]
#[path = "windows_tests.rs"]
mod windows_tests;

#[cfg(test)]
#[path = "windows_completion_tests.rs"]
mod windows_completion_tests;
