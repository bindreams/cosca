//! What a program name says on its own, before any directory is read: whether a lookup refuses it, how
//! it names its file, and which filenames it is looked for as.

use std::ffi::OsStr;
use std::path::Path;

use cosca_path::windows::{self, Anchor};
use cosca_path::PurePath;

use super::same_name;
use crate::error::Error;
use crate::lookup::{invalid_input, names_no_file, refuse_nul, NameKind};

/// A program name a lookup accepts.
pub(crate) struct Name {
    /// The name as the caller wrote it: a verbatim one is probed with its prefix, which `path` drops.
    written: windows::OsString,
    path: windows::PathBuf,
}

impl Name {
    /// `program`, or its refusal whatever the base: a NUL, a name that names no file, a UNC name with no
    /// share, a verbatim name no launch can load.
    pub(crate) fn new(program: &OsStr) -> Result<Name, Error> {
        refuse_nul(program)?;
        let path = parse(program)?;
        refuse_nameless(program, &path)?;
        Ok(Name {
            written: program.into(),
            path,
        })
    }

    pub(super) fn written(&self) -> &windows::OsStr {
        &self.written
    }

    pub(super) fn path(&self) -> &windows::Path {
        &self.path
    }

    pub(super) fn kind(&self) -> NameKind {
        name_kind(&self.path)
    }
}

/// How a program path names its file.
///
/// `C:tool` has no separator, but it names a file relative to drive C's own current directory: joining
/// a search directory onto it gives `C:tool` back, so a search would be a lie.
pub(super) fn name_kind(path: &windows::Path) -> NameKind {
    match path.anchor() {
        Anchor::None if path.is_bare_name() => NameKind::Bare,
        Anchor::None | Anchor::Rooted | Anchor::Drive { rooted: false, .. } => NameKind::Relative,
        Anchor::Drive { rooted: true, .. } | Anchor::Unc { .. } | Anchor::Device { .. } => NameKind::Absolute,
    }
}

/// `program` as a path. Refused: a verbatim name with a `/`, `.` or `..` in it, or an empty name that no
/// local volume reads through. No launch loads one, with one gap: that Windows opens nothing on a server
/// named `.` (`\\?\UNC\.\s\x.exe`) is not measured.
pub(super) fn parse(program: &OsStr) -> Result<windows::PathBuf, Error> {
    windows::PathBuf::from_std_path(Path::new(program))
        .map_err(|e| refused(format!("{program:?} cannot be read as a Windows path"), e))
}

/// An `InvalidInput` that says `message`, over the typed error `source`.
pub(super) fn refused(message: String, source: impl std::error::Error + Send + Sync + 'static) -> Error {
    let source = std::io::Error::new(std::io::ErrorKind::InvalidInput, source);
    Error::Io(crate::error::io_context(message, source))
}

/// Refuse `path`, spelled `program`, when it names no file, or starts with two separators and names no
/// share. `PathBuf::join` would put the latter on the base's drive (`\\tool.exe` on `C:\d` is
/// `C:\tool.exe`), a file the caller never named.
pub(super) fn refuse_nameless(program: &OsStr, path: &windows::Path) -> Result<(), Error> {
    if matches!(path.anchor(), Anchor::Unc { .. }) && path.file_name().is_some() && !path.is_fully_qualified()
        || matches!(path.anchor(), Anchor::Unc { server, share } if !is_empty(server) && is_empty(share))
    {
        return Err(invalid_input(format!(
            "program starts with two separators, which Win32 reads as a UNC path, but names no share: {program:?}"
        )));
    }
    if !names_a_file(path) {
        return Err(names_no_file(program));
    }
    Ok(())
}

fn is_empty(s: &windows::OsStr) -> bool {
    s.to_str().is_some_and(str::is_empty)
}

/// Whether `path` names a file rather than a directory, a root, a share or a device: as written, and as
/// Win32 completes it, which applies `.` and `..` past a device's name (`\\.\d\..\x` is the device `x`)
/// and reads `\\.\UNC\s\h\x` as a UNC path, whose file must be in that share.
pub(super) fn names_a_file(path: &windows::Path) -> bool {
    path.file_name().is_some()
        && path.lexically_normal().file_name().is_some()
        && path.device_unc().is_none_or(|unc| unc.file_name().is_some())
}

/// Whether `path` names a rooted drive, a server and a share, or a device of its own. The namespace `UNC` is
/// no device: what follows it (`\\.\UNC\s\h`) is a server and a share.
pub(super) fn names_root(path: &windows::Path) -> bool {
    let unc = path.device_unc();
    let path = unc.as_deref().unwrap_or(path);
    match path.anchor() {
        Anchor::Device { name } => !name
            .to_str()
            .is_some_and(|name| name.is_empty() || name.eq_ignore_ascii_case("UNC")),
        _ => path.is_fully_qualified(),
    }
}

/// Whether two device paths, each as Win32 completes it, are on one root: one server and share for paths in
/// the namespace `UNC`, else one device, a drive (`\\.\C:`) included.
pub(super) fn same_root(a: &windows::Path, b: &windows::Path) -> bool {
    let same = |a: &windows::OsStr, b: &windows::OsStr| same_name(&a.to_os_string(), &b.to_os_string());
    let (a_unc, b_unc) = (a.device_unc(), b.device_unc());
    match (
        a_unc.as_deref().unwrap_or(a).anchor(),
        b_unc.as_deref().unwrap_or(b).anchor(),
    ) {
        (Anchor::Unc { server, share }, Anchor::Unc { server: s, share: h }) => same(server, s) && same(share, h),
        (Anchor::Device { name: a }, Anchor::Device { name: b }) => same(a, b),
        _ => false,
    }
}

// The filenames looked for =====

/// The filenames tried for a located name (`Relative` or `Absolute`), in order. A bare name's one is
/// [`searched_filename`].
///
/// **`.exe` is a property of names that get SEARCHED, not of files that get LOADED.** That split
/// is what the two functions encode, and it is the platform's own, not this crate's invention:
///
/// - The PE/COFF format makes no extension normative — an image is identified by `MZ`, the `PE\0\0`
///   signature at the offset in `0x3c`, and header flags such as `IMAGE_FILE_DLL`. A valid PE
///   named `myapp` or `payload.tmp` is a valid PE.
/// - `CreateProcessW` documents, for the `lpApplicationName` this resolver actually feeds: "This
///   parameter must include the file name extension; **no default extension is assumed**." Its
///   command-line mode agrees the moment a path is involved: ".exe is appended" only "if the file
///   name does not contain a directory path".
/// - `PATHEXT` is a `cmd.exe` feature, and it cannot express "no extension" — there is no entry
///   meaning "try the bare name". That, not the loader, is why an extensionless image is
///   unreachable by bare name.
/// - Microsoft's current app model draws the same line: `uap5:ExecutionAlias`/`uap8:ExecutionAlias`
///   require the `Alias` — the name a user TYPES — to end in `.exe`, while the manifest's
///   `Executable=` path, which names the file, carries no such constraint.
///
/// # The rule
///
/// - Final path component already ending in `.exe`/`.com` (compared CASE-INSENSITIVELY,
///   so `TOOL.EXE` is never doubled into `TOOL.EXE.exe`): `name` unchanged, bare or located. There is
///   nothing to append that would not name a file the caller did not write.
/// - A bare name: `name` + `.exe`, and ONLY that, appended to the name AS
///   WRITTEN. `tool.` yields `tool..exe` and `...` yields `....exe` — odd-looking, but the one
///   rule unbranched, and appending to anything but what the caller wrote would search for a file
///   they did not name.
/// - A located name: `name` first, always. `name` + `.exe` follows ONLY when the
///   name carries no extension at all AND names a file — see [`takes_the_exe_fallback`].
///
/// # Why a located name tries the exact name first
///
/// A located name visits exactly one directory: the one the caller named. There is no search to
/// bias, so the ordering answers only "did the caller mean this file?" — and they wrote it, so yes.
/// Refusing it would make `executable()` unable to name a perfectly loadable image (a staged
/// `payload.tmp`, a content-addressed cache entry, a `.scr`, anything named by hash), a restriction
/// neither the format, the loader, nor the app model imposes.
///
/// The `.exe` fallback stays because it is the reason the rule exists at all: someone writing
/// `executable("bin/my-program")` for code that builds on both platforms must not be forced to
/// append `.exe` conditionally themselves.
///
/// One consequence, stated plainly: where both `bin/tool` and `bin/tool.exe` exist, the
/// extensionless one wins. A writer who can create files in that directory but not overwrite a
/// locked, running `tool.exe` can therefore decide the outcome. Kept deliberately: the alternative loses
/// the ability to name an exact file, which is the whole point of the located axis.
///
/// # Why `.exe` *and* `.com`
///
/// `.exe` and `.com` are exactly the two extensions `CreateProcessW` loads directly as a PE image.
/// A `.com` file on a modern Windows install (`more.com`, `chcp.com`, `tree.com`, all shipped in
/// `System32`) is an ordinary PE whose extension is cosmetic; leaving `.com` off the allowlist
/// would turn `args(["more.com"])` into a search for the nonexistent `more.com.exe`, breaking
/// resolution of a name the system-directory search makes work today.
///
/// Script extensions (`.bat`/`.cmd`) are deliberately NOT in the allowlist — but NOT because this
/// crate treats a script as an illegitimate target. Resolving a bare name to a script is a
/// SEPARATE, CURRENTLY UNIMPLEMENTED feature: batch support needs its own `cmd.exe`
/// metacharacter quoter (alongside the existing MSVCRT one) plus PATHEXT-based resolution. This
/// is unrelated to — and does not weaken — this crate's existing, separate batch-path rejection
/// (see `reject_batch_path`'s own message: "cmd.exe batch escaping is not implemented
/// (CVE-2024-24576)").
///
/// # Why a bare name has one candidate
///
/// Measured on Windows CI (amd64, arm64): `CreateProcessW` with a NULL `lpApplicationName`, `cmd.exe`,
/// `pwsh` 7 and Windows PowerShell 5.1 all refuse to run an extensionless PE by bare name. The three
/// shells run `foo.bar.exe` for `foo.bar`, so a dotted name gets `.exe` too.
///
/// `tool.`, `...`, `.. ` and `tool. ` get `.exe` too, though the shells' PATHEXT behaviour was measured only
/// on `foo.bar`. Trimming the dot instead would search for `tool.exe`, which the caller did not write, and
/// would refuse `...`, a name some filesystem holds.
///
/// # Not a permanent rule
///
/// The one-candidate rule for a BARE name is expected to be superseded by proper PATHEXT-based
/// resolution once batch support lands (see the `.bat`/`.cmd` note above) — a future reader should
/// not assume it is permanent. The located behaviour is expected to survive that change
/// unchanged, because PATHEXT is a search mechanism and the located axis does not search.
pub(super) fn located_filenames(name: &windows::OsStr) -> Vec<windows::OsString> {
    let mut filenames = vec![name.to_owned()];
    if takes_the_exe_fallback(name) {
        filenames.push(with_exe(name));
    }
    filenames
}

/// The one filename the bare name `name` is searched for as: `name` + `.exe`, unless it ends in `.exe`
/// or `.com` already. Why: see [`located_filenames`].
pub(super) fn searched_filename(name: &windows::OsStr) -> windows::OsString {
    if has_loadable_extension(name) {
        return name.to_owned();
    }
    with_exe(name)
}

fn with_exe(name: &windows::OsStr) -> windows::OsString {
    let units: Vec<u16> = name.to_wide().into_iter().chain(".exe".encode_utf16()).collect();
    windows::OsString::from_wide(&units)
}

/// Whether a located name gets the second, `.exe` candidate: it names a file, and that file's name has
/// no extension.
///
/// A name that carries an extension must not gain `name.exe`. One that names no file must not either:
/// there `.exe` becomes the whole file name, a dotfile inside the directory (`C:\tools\dir\` ->
/// `C:\tools\dir\.exe`) or a sibling of it (`C:\t\.` -> `C:\t\..exe`), which a writer of that directory
/// can plant.
///
/// Reachable: a lookup refuses a whole name that names no file, but not a drive-relative name's rest
/// (`C:D:` passes; its rest `D:` names none).
fn takes_the_exe_fallback(name: &windows::OsStr) -> bool {
    windows::PathBuf::parse(name).is_ok_and(|path| {
        path.file_name()
            .is_some_and(|file| path.extension().is_none() && !has_loadable_extension(file))
    })
}

/// Whether the file name `name` ends in `.exe` or `.com`, compared case-insensitively: `TOOL.EXE` must
/// not become `TOOL.EXE.exe`. These are the two extensions `CreateProcessW` loads directly as a PE
/// image; see [`located_filenames`]'s doc for why exactly these two and no others.
fn has_loadable_extension(name: &windows::OsStr) -> bool {
    let name = name.to_string_lossy();
    let name = name.as_bytes();
    [b".exe", b".com"]
        .iter()
        .any(|suffix| name.len() >= suffix.len() && name[name.len() - suffix.len()..].eq_ignore_ascii_case(*suffix))
}

/// Refuse an image whose name does not end in `.exe`/`.com` — the ELEVATED path's allowlist.
///
/// `ShellExecuteEx` does not open `lpFile`, it RESOLVES it, and it applies `PATHEXT` even when
/// `lpFile` is absolute. Measured on both CI architectures and on a real desktop: `PATHEXT`
/// OUTRANKS AN EXISTING FILE, so an absolute `C:\dir\tool` with a planted `C:\dir\tool.bat`
/// beside it runs the batch file even when `tool` is a real PE. From an unelevated caller that
/// child runs at High integrity, and the consent dialog reads "Windows Command Processor",
/// Microsoft Corporation (verified) — the batch resolves to its signed handler, so the bypass
/// launders the one thing the user is being asked to judge.
///
/// Existence therefore cannot be the test; only the NAME can be. An ALLOWLIST rather than a
/// denylist of script extensions, because `ShellExecuteEx` resolves any registered association:
/// `.lnk`, `.vbs`, `.ps1`, `.js`, `.hta` and `.msi` are all refused here by construction, where
/// a denylist would have to enumerate a registry the caller's machine controls. `.lnk` is the
/// sharp case — a shortcut's target can be `cmd.exe /c ...`, elevating a program never named.
///
/// Those measurements are of a launch without a class. cosca launches as `exefile`
/// (`SEE_MASK_CLASSNAME`), and whether that launch applies `PATHEXT` on the consent route an
/// unelevated caller takes is unmeasured.
///
/// The allowlist closes the extensionless case only, whatever that answer is. Whether
/// `ShellExecuteEx` applies `PATHEXT` to an `lpFile` that already ends in `.exe` — a real
/// `tool.exe` beside a planted `tool.exe.bat` — is unmeasured on every route, and this rule makes
/// no claim about it.
///
/// # Deliberately stricter than an unelevated spawn
///
/// `CreateProcessW` does NOT extend `lpApplicationName` ("no default extension is assumed"), so
/// it loads an extensionless PE by absolute path quite safely; `ShellExecuteEx` does extend, so
/// the same name is plantable there. The asymmetry is the platform's, and this rule follows it
/// rather than papering over it: `.elevate()` refuses names an ordinary spawn accepts.
/// `args([r"C:\t\tool"]).elevate()` wants `C:\t\tool.exe`.
///
/// Over-rejection is the safe direction and is taken where the two disagree: `tool.exe.` (trailing
/// dot) resolves to `tool.exe` on Windows but is refused here, because a trailing dot does NOT
/// suppress `PATHEXT` (measured) and reasoning about which spellings Windows silently trims is
/// how the plantability bug got in.
pub(crate) fn reject_unloadable_image(program: &Path) -> Result<(), Error> {
    // The file name, not the string: the share root `\\server\share.exe` ends in `.exe` and names no
    // file.
    if parse(program.as_os_str())?
        .file_name()
        .is_some_and(has_loadable_extension)
    {
        return Ok(());
    }
    Err(unloadable_image(program))
}

fn unloadable_image(program: &Path) -> Error {
    Error::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        format!(
            "elevation requires an image named .exe or .com, because ShellExecuteEx may apply \
             PATHEXT to any other name and a planted script would then outrank it: {program:?}"
        ),
    ))
}

#[cfg(test)]
#[path = "name_tests.rs"]
pub(super) mod name_tests;
