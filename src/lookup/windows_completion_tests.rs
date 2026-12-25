//! [`super::complete_on`], [`super::absolutise_exact_on`] and the base [`super::complete_base`] and
//! [`super::find_with`] complete: a path completed with this process's cwd and a drive's own current
//! directory read through readers, the cwd at most once. No test changes this process's cwd or
//! environment.

use std::cell::Cell;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use super::{
    absolutise_exact_on, api_string, complete_base, complete_on, find_with, Completed, DriveDirs, Host, Origin,
};
use crate::error::Error;
use crate::lookup::env::Env;
use crate::test_child::expect_io;

fn no_drive(_: &std::ffi::OsStr) -> Result<Option<OsString>, Error> {
    Ok(None)
}

/// The real `=X:` directory, as `GetFullPathNameW` uses it.
fn real_drive(drive: &std::ffi::OsStr) -> Result<Option<OsString>, Error> {
    let env = Env::from_process()?;
    Ok(DriveDirs::with_probe(&env, Path::is_dir).get(drive))
}

/// An environment holding the one variable `var` (`NAME=value`).
fn env_with(var: &str) -> Env {
    Env::from_block(&format!("{var}\0\0").encode_utf16().collect::<Vec<_>>())
}

fn letter_of(p: &Path) -> char {
    p.to_string_lossy().chars().next().unwrap().to_ascii_uppercase()
}

/// `GetFullPathNameW` on `token`, called directly: Win32's own completion against this process's
/// real cwd and `=X:` values.
fn win32_full_path(token: &str) -> std::io::Result<PathBuf> {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::GetFullPathNameW;
    let wide: Vec<u16> = std::ffi::OsStr::new(token).encode_wide().chain([0]).collect();
    let mut buf = vec![0u16; 1];
    loop {
        // SAFETY: `wide` is NUL-terminated and outlives the call; `buf` is a writable slice whose
        // length the call is told.
        let n = unsafe { GetFullPathNameW(PCWSTR(wide.as_ptr()), Some(&mut buf), None) } as usize;
        if n == 0 {
            return Err(std::io::Error::last_os_error());
        }
        // Fits: `n` excludes the NUL. Too small: `n` is the size needed, NUL included.
        if n < buf.len() {
            buf.truncate(n);
            return Ok(PathBuf::from(OsString::from_wide(&buf)));
        }
        buf.resize(n, 0);
    }
}

/// With the real cwd and environment as readers, the result is Win32's for every shape, UNC-shaped
/// ones included: `GetFullPathNameW` on the token, with the name-no-file check on the token and on
/// the result, as `absolutise_exact_on` applies them. A name it then reads as UNC with no share is
/// refused.
#[skuld::test]
fn matches_get_full_path_name_given_the_real_cwd() {
    let cwd = std::env::current_dir().unwrap();
    let letter = letter_of(&cwd);
    let other = if letter == 'Q' { 'R' } else { 'Q' };
    for token in [
        "tool.exe".to_owned(),
        r".\a\..\tool.exe".to_owned(),
        r"\tool.exe".to_owned(),
        r"sub\tool.exe.".to_owned(),
        format!("{letter}:tool.exe"),
        format!("{}:tool.exe", letter.to_ascii_lowercase()),
        format!("{other}:tool.exe"),
        r"C:\abs\tool.exe".to_owned(),
        r"\\tool.exe".to_owned(),
        "//tool.exe".to_owned(),
        r"\/tool.exe".to_owned(),
        r"/\tool.exe".to_owned(),
        r"\\srv\\x.exe".to_owned(),
        r"\\srv\shr\tool.exe".to_owned(),
        // Win32 collapses the doubled separator, so this names a share.
        r"\\srv\\shr\tool.exe".to_owned(),
        // A drive's rest is appended as units, never parsed: `C:D:\x` is not `D:\x`.
        format!(r"{letter}:D:\x.exe"),
        "C:D:x.exe".to_owned(),
        // A separator in slot 0 is rooted, whatever follows it.
        r"\:x.exe".to_owned(),
        "/:x.exe".to_owned(),
        r"\:\x.exe".to_owned(),
        // Any one unit is a drive.
        "1:tool.exe".to_owned(),
    ] {
        // Compared as outcomes: some shapes (`\\srv\\x.exe` normalises to a share root) are
        // refused by both, and must be refused alike.
        let outcome = |r: Result<PathBuf, Error>| match r {
            Ok(p) => Ok(p),
            Err(Error::Io(e)) => Err(e.kind()),
            Err(other) => panic!("{token:?}: unexpected error {other:?}"),
        };
        let names_no_file = |p: &std::ffi::OsStr| Path::new(p).file_name().is_none();
        let oracle = || {
            if names_no_file(token.as_ref()) {
                return Err(std::io::ErrorKind::InvalidInput);
            }
            let full = win32_full_path(&token).map_err(|e| e.kind())?;
            if names_no_file(full.as_os_str()) {
                return Err(std::io::ErrorKind::InvalidInput);
            }
            // The two-separator spellings of `tool.exe` above complete to this: a server and no share.
            if full.as_os_str() == std::ffi::OsStr::new(r"\\tool.exe") {
                return Err(std::io::ErrorKind::InvalidInput);
            }
            Ok(full)
        };
        let want = oracle();
        let got = outcome(absolutise_exact_on(Path::new(&token), || Ok(cwd.clone()), real_drive).map(|c| c.path));
        assert_eq!(got, want, "{token:?}");
    }
}

/// Mutants: a device path into the namespace `UNC` is fully qualified with no share; the namespace alone is.
#[skuld::test]
fn fully_qualified_names_its_drive_share_or_device() {
    for (name, want) in [
        (r"C:\t\tool", true),
        ("1:/tool", true),
        (r"\\srv\\shr\tool", true),
        (r"\\?\C:\t\tool", true),
        (r"\\.\dev\tool", true),
        (r"\\?\unc\srv\shr\tool", true),
        (r"\\.\UNC\\srv\shr\tool", true),
        (r"\\srv", false),
        (r"\\?\UNC\srv\", false),
        (r"\\.\unc\srv", false),
        (r"\\.\UNC", false),
        (r"\\?\unc", false),
        (r"\\.\", false),
        ("//?/UNC/t.exe", false),
        (r"\\?\C:/t/tool", false),
        (r"\t\tool", false),
        ("C:tool", false),
        ("tool", false),
        ("", false),
    ] {
        assert_eq!(super::is_fully_qualified(Path::new(name)), want, "{name:?}");
    }
}

fn counted<'a>(base: &str, reads: &'a Cell<u32>) -> impl FnMut() -> Result<PathBuf, Error> + 'a {
    let base = PathBuf::from(base);
    move || {
        reads.set(reads.get() + 1);
        Ok(base.clone())
    }
}

/// The directory a lookup runs its child in for `base`, with this process's cwd read through
/// `process_cwd` and the `=X:` entries of the child's environment `env`, each found a directory by
/// `is_dir`, by [`complete_base`].
fn base_on(
    base: Option<&Path>,
    env: &Env,
    is_dir: fn(&Path) -> bool,
    process_cwd: impl FnOnce() -> Result<PathBuf, Error>,
) -> Result<PathBuf, Error> {
    complete_base(base, process_cwd, &DriveDirs::with_probe(env, is_dir)).map(|done| done.path)
}

#[skuld::test]
fn a_relative_or_rooted_path_uses_one_read() {
    for (path, base, want) in [
        (r"sub\tool.exe", r"C:\base", r"C:\base\sub\tool.exe"),
        (r"\tool.exe", r"C:\base", r"C:\tool.exe"),
        (r"\tool.exe", r"\\srv\shr\d", r"\\srv\shr\tool.exe"),
        ("C:tool.exe", r"C:\base", r"C:\base\tool.exe"),
        ("c:tool.exe", r"C:\base", r"C:\base\tool.exe"),
        (r"C:D:\evil.exe", r"C:\base", r"C:\base\D:\evil.exe"),
        // Win32 upcases a drive unit by the Unicode table, not only ASCII.
        ("\u{e9}:tool.exe", "\u{c9}:\\dir", "\u{c9}:\\dir\\tool.exe"),
        (r"\:x.exe", r"C:\base", r"C:\:x.exe"),
    ] {
        let reads = Cell::new(0);
        let got = complete_on(Path::new(path), counted(base, &reads), no_drive).unwrap();
        assert_eq!(got.path, PathBuf::from(want), "{path:?} on {base:?}");
        assert_eq!(got.origin, Origin::ProcessCwd, "{path:?}");
        assert_eq!(reads.get(), 1, "{path:?}");
    }
}

/// Another drive's relative path takes that drive's own current directory (`=Q:`), or its root,
/// never this process's cwd. The cwd is read once, to learn the current drive, and not used.
#[skuld::test]
fn another_drives_relative_path_does_not_use_the_cwd() {
    let qcwd = tempfile::tempdir().unwrap();
    let qcwd = qcwd.path().to_str().unwrap();
    let under_qcwd = format!(r"{qcwd}\tool.exe");
    for (drive, want) in [(None, r"Q:\tool.exe"), (Some(qcwd), under_qcwd.as_str())] {
        let reads = Cell::new(0);
        let got = complete_on(Path::new("Q:tool.exe"), counted(r"D:\base", &reads), |d| {
            assert_eq!(d, "Q:");
            Ok(drive.map(OsString::from))
        })
        .unwrap();
        assert_eq!(got.path, PathBuf::from(want));
        let var = OsString::from("=Q:");
        let origin = match drive {
            Some(value) => Origin::DriveVar {
                var,
                value: value.into(),
            },
            None => Origin::DriveRoot { var },
        };
        assert_eq!(got.origin, origin);
        assert_eq!(reads.get(), 1, "the cwd is read once, to learn the current drive");
    }
}

#[skuld::test]
fn an_absolute_or_unc_shaped_path_reads_nothing() {
    for path in [
        r"C:\abs\tool.exe",
        "C:/abs/tool.exe",
        r"\\srv\shr\tool.exe",
        r"\\?\C:\abs\tool.exe",
        r"\\tool.exe",
        "//tool.exe",
    ] {
        let got = complete_on(
            Path::new(path),
            || panic!("{path:?} must not read the cwd"),
            |_| panic!("{path:?} must not read a drive's cwd"),
        )
        .unwrap();
        assert_eq!(got.origin, Origin::Written, "{path:?}");
    }
}

#[skuld::test]
fn completed_is_what_a_caller_reads() {
    let Completed { path, origin } = complete_on(Path::new(r"C:\a\..\b"), || unreachable!(), no_drive).unwrap();
    assert_eq!(path, PathBuf::from(r"C:\b"));
    assert_eq!(origin, Origin::Written);
}

/// Any one unit is a drive: `1:tool.exe` is relative to drive `1`, never to this process's cwd.
#[skuld::test]
fn a_digit_drive_takes_that_drives_directory() {
    let reads = Cell::new(0);
    let got = complete_on(Path::new("1:tool.exe"), counted(r"C:\base", &reads), no_drive).unwrap();
    assert_eq!(got.path, PathBuf::from(r"1:\tool.exe"));
    assert_eq!(got.origin, Origin::DriveRoot { var: "=1:".into() });
}

/// `complete_on` completes a drive-relative name onto the directory its reader gives, on any drive. Which
/// value is usable is [`DriveDirs`]' rule.
#[skuld::test]
fn a_drive_directory_the_reader_gives_is_used() {
    for (dir, want) in [(r"Q:\qcwd", r"Q:\qcwd\tool.exe"), (r"Q:\", r"Q:\tool.exe")] {
        let got = complete_on(
            Path::new("Q:tool.exe"),
            || Ok(PathBuf::from(r"D:\base")),
            |_| Ok(Some(OsString::from(dir))),
        )
        .unwrap();
        assert_eq!(got.path, PathBuf::from(want), "{dir:?}");
    }
}

/// A spawn uses a drive's `=X:` value only when it is the drive's own directory by [`DriveDirs`]' rule,
/// on any drive; otherwise the drive's root. The rule stands in for Win32's own open of the value, and
/// differs from it for some values (`tests/windows_path_resolution/drive_rule.rs` measures it).
#[skuld::test]
fn only_an_existing_directory_given_as_a_drive_path_is_used() {
    let dir = tempfile::tempdir().unwrap();
    let existing = dir.path().to_str().unwrap().to_owned();
    let file = dir.path().join("afile");
    std::fs::write(&file, b"x").unwrap();
    let file = file.to_str().unwrap().to_owned();
    let gone = format!(r"{existing}\gone");
    let under_existing = format!(r"{existing}\tool.exe");
    for (value, want) in [
        (existing.as_str(), under_existing.as_str()),
        (gone.as_str(), r"Q:\tool.exe"),
        (file.as_str(), r"Q:\tool.exe"),
        ("Q:rel", r"Q:\tool.exe"),
        ("rel", r"Q:\tool.exe"),
        (r"\rooted", r"Q:\tool.exe"),
    ] {
        let env = env_with(&format!("=Q:={value}"));
        let got = base_on(Some(Path::new("Q:tool.exe")), &env, Path::is_dir, || {
            Ok(PathBuf::from(r"D:\base"))
        })
        .unwrap();
        assert_eq!(got, PathBuf::from(want), "=Q:={value:?}");
    }
}

/// `=Q:` values that [`DriveDirs`] ignores although every probe finds a directory, so only the
/// spelling decides: each is one Win32 ignores (measured), where a value spelled as Win32 normalises
/// it is used.
const IGNORED_DRIVE_VALUES: &[&str] = &[
    r"\\?\Q:\qcwd",
    r"\\?\UNC\srv\shr\d",
    r"\\?\q:\qcwd",
    r"//?/Q:/qcwd",
    r"\\.\Q:\qcwd",
    r"\\srv\shr\d",
    "Q:/qcwd",
    r"Q:\qcwd/sub",
    r"Q:\qcwd\\sub",
    r"Q:\qcwd\..\qcwd",
    r"Q:\qcwd\.",
    r"Q:\qcwd.",
    "Q:\\qcwd ",
    "Q:",
    "Q:rel",
    "rel",
    r"\rooted",
    "",
];

/// `=Q:` values [`DriveDirs`] uses when its probe finds a directory.
const USED_DRIVE_VALUES: &[&str] = &[r"Q:\qcwd", r"q:\qcwd", r"Q:\qcwd\", r"Q:\PROGRA~1", r"Q:\"];

#[skuld::test]
fn a_drive_value_win32_ignores_answers_as_no_directory() {
    for value in IGNORED_DRIVE_VALUES {
        let env = env_with(&format!("=Q:={value}"));
        let dirs = DriveDirs::with_probe(&env, |_| true);
        assert_eq!(dirs.get("Q:".as_ref()), None, "=Q:={value:?}");
    }
    for value in USED_DRIVE_VALUES {
        let env = env_with(&format!("=Q:={value}"));
        let dirs = DriveDirs::with_probe(&env, |_| true);
        assert_eq!(dirs.get("Q:".as_ref()), Some(OsString::from(value)), "=Q:={value:?}");
    }
}

/// A value of 260 UTF-16 units or more is ignored, 259 used: Win32's own limit (measured, in a child
/// that is long-path aware too), and the value is measured before anything is asked of the filesystem.
#[skuld::test]
fn a_drive_value_of_260_units_or_more_answers_as_no_directory() {
    thread_local! {
        static PROBED: Cell<bool> = const { Cell::new(false) };
    }
    fn probe(_: &Path) -> bool {
        PROBED.with(|p| p.set(true));
        true
    }
    let of_len = |units: usize| format!(r"Q:\{}", "a".repeat(units - 3));
    for (units, fits) in [(259, true), (260, false), (261, false)] {
        let value = of_len(units);
        assert_eq!(value.encode_utf16().count(), units);
        let env = env_with(&format!("=Q:={value}"));
        PROBED.with(|p| p.set(false));
        let got = DriveDirs::with_probe(&env, probe).get("Q:".as_ref());
        assert_eq!(got.is_some(), fits, "{units} units");
        assert_eq!(PROBED.with(Cell::get), fits, "{units} units: probed only when it fits");
    }
}

/// The drive-directory reader of one spawn, as `absolutise_exact_on` takes it.
fn drive_reader<'a>(dirs: &'a DriveDirs<'_>) -> impl FnOnce(&std::ffi::OsStr) -> Result<Option<OsString>, Error> + 'a {
    |drive| Ok(dirs.get(drive))
}

/// The exact arm and a drive-relative `current_dir` follow the same rule as the search: a value Win32
/// ignores (a verbatim one, or a forward-slash one) answers as no directory, so `Q:tool.exe` completes
/// onto the drive's root.
#[skuld::test]
fn a_drive_value_win32_ignores_sends_an_exact_name_to_the_drives_root() {
    for value in [r"\\?\Q:\qcwd", "Q:/qcwd"] {
        let env = env_with(&format!("=Q:={value}"));
        let dirs = DriveDirs::with_probe(&env, |_| true);
        let got = absolutise_exact_on(
            Path::new("Q:tool.exe"),
            || Ok(PathBuf::from(r"D:\base")),
            drive_reader(&dirs),
        )
        .unwrap();
        assert_eq!(got.path, PathBuf::from(r"Q:\tool.exe"), "=Q:={value:?}");
    }
}

#[skuld::test]
fn a_drive_value_win32_ignores_sends_a_current_dir_to_the_drives_root() {
    for value in [r"\\?\Q:\qcwd", "Q:/qcwd"] {
        let env = env_with(&format!("=Q:={value}"));
        let got = base_on(
            Some(Path::new("Q:sub")),
            &env,
            |_| true,
            || Ok(PathBuf::from(r"D:\base")),
        )
        .unwrap();
        assert_eq!(got, PathBuf::from(r"Q:\sub"), "=Q:={value:?}");
    }
}

/// Each drive is probed once per spawn, however many steps ask, and however they spell it.
#[skuld::test]
fn a_drive_directory_is_probed_once() {
    thread_local! {
        static PROBES: Cell<usize> = const { Cell::new(0) };
    }
    fn probe(_: &Path) -> bool {
        PROBES.with(|p| p.set(p.get() + 1));
        true
    }
    let env = env_with(r"=Q:=Q:\qcwd");
    let dirs = DriveDirs::with_probe(&env, probe);
    for drive in ["Q:", "q:", "Q:"] {
        assert_eq!(dirs.get(drive.as_ref()), Some(OsString::from(r"Q:\qcwd")), "{drive}");
    }
    // A relative value is never probed: it would read this process's cwd.
    let relative = env_with("=R:=rel");
    assert_eq!(DriveDirs::with_probe(&relative, probe).get("R:".as_ref()), None);
    assert_eq!(PROBES.with(Cell::get), 1);
}

/// On a verbatim cwd a relative name is joined as written and `GetFullPathNameW` collapses it,
/// with Win32's floor: after `\\?\UNC\`, not after the share (measured by
/// `tests/windows_process_cwd.rs`).
#[skuld::test]
fn a_relative_name_on_a_verbatim_unc_cwd_collapses_as_win32_does() {
    let cwd = || Ok(PathBuf::from(r"\\?\UNC\srv\shr\d"));
    for (name, want) in [
        (r"..\t.exe", r"\\?\UNC\srv\shr\t.exe"),
        (r"..\..\t.exe", r"\\?\UNC\srv\t.exe"),
        (r"..\..\..\t.exe", r"\\?\UNC\t.exe"),
    ] {
        let got = complete_on(Path::new(name), cwd, no_drive).unwrap();
        assert_eq!(got.path, PathBuf::from(want), "{name:?}");
    }
    let exact = absolutise_exact_on(Path::new(r"..\t.exe"), cwd, no_drive).unwrap();
    assert_eq!(exact.path, PathBuf::from(r"\\?\UNC\srv\shr\t.exe"));
    // Past the share, Win32's completion names a share root or no share at all, so no program.
    for name in [r"..\..\t.exe", r"..\..\..\t.exe"] {
        match absolutise_exact_on(Path::new(name), cwd, no_drive) {
            Err(Error::Io(e)) => assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput, "{name:?}: {e}"),
            Err(other) => panic!("{name:?}: expected Io, got {other:?}"),
            Ok(done) => panic!("{name:?}: must be refused, got {:?}", done.path),
        }
    }
}

/// The same on a verbatim drive cwd, whose floor is after `\\?\`, not after the drive (measured).
#[skuld::test]
fn a_relative_name_on_a_verbatim_drive_cwd_collapses_as_win32_does() {
    let got = complete_on(Path::new(r"..\..\t.exe"), || Ok(PathBuf::from(r"\\?\C:\d")), no_drive).unwrap();
    assert_eq!(got.path, PathBuf::from(r"\\?\t.exe"));
}

/// On a verbatim or device cwd a rooted path is refused: Win32 completes it to `\\t.exe`, off the
/// cwd's volume and share (measured; `tests/windows_process_cwd.rs` for a verbatim one).
#[skuld::test]
fn a_rooted_path_on_a_verbatim_or_device_cwd_is_refused() {
    for cwd in [r"\\?\UNC\srv\shr\d", r"\\?\C:\d", r"\\.\UNC\srv\shr\d", r"\\.\C:\d"] {
        match complete_on(Path::new(r"\t.exe"), || Ok(PathBuf::from(cwd)), no_drive) {
            Err(Error::Io(e)) => assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput, "{cwd:?}: {e}"),
            Err(other) => panic!("{cwd:?}: expected Io, got {other:?}"),
            Ok(done) => panic!("{cwd:?}: must be refused, got {:?}", done.path),
        }
    }
}

/// A rooted `raw_executable()` program on a verbatim directory is completed onto that directory's
/// drive or share, in its verbatim spelling.
///
/// Mutant: it is refused, as a rooted path on a verbatim cwd is.
#[skuld::test]
fn a_rooted_exact_program_on_a_verbatim_directory_takes_its_volume() {
    for (dir, want) in [
        (r"\\?\C:\long\path", r"\\?\C:\tools\x.exe"),
        (r"\\?\UNC\srv\shr\long\path", r"\\?\UNC\srv\shr\tools\x.exe"),
    ] {
        let got = absolutise_exact_on(Path::new(r"\tools\x.exe"), || Ok(PathBuf::from(dir)), no_drive);
        assert_eq!(
            got.map(|done| done.path).map_err(|e| e.to_string()),
            Ok(PathBuf::from(want)),
            "{dir:?}"
        );
    }
}

/// A rooted `raw_executable()` program is put on a verbatim directory's volume only when its prefix
/// names one: a drive, a full `\\?\UNC\server\share`, or a volume GUID. Any other namespace is
/// refused, as a rooted path on a verbatim directory is, since cutting the directory back to its
/// prefix would leave the volume (`\\?\GLOBALROOT\tools\x.exe`) or take `tools` for the share.
///
/// Mutants: every verbatim prefix is accepted; only a letter's drive is.
#[skuld::test]
fn a_rooted_exact_program_on_a_verbatim_directory_needs_a_volume_prefix() {
    for (dir, want) in [
        (r"\\?\C:\work", Some(r"\\?\C:\tools\x.exe")),
        // Any one unit is a drive (loaded from one in `tests/windows_process_cwd.rs`).
        (r"\\?\1:\work", Some(r"\\?\1:\tools\x.exe")),
        (r"\\?\UNC\srv\shr\work", Some(r"\\?\UNC\srv\shr\tools\x.exe")),
        (
            r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\work",
            Some(r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\tools\x.exe"),
        ),
        (r"\\?\GLOBALROOT\Device\HarddiskVolume3\work", None),
        (r"\\?\UNC\srv", None),
        (r"\\?\UNC\srv\", None),
        (r"\\?\pipe\work", None),
        // A device directory is refused whatever it names.
        (r"\\.\C:\work", None),
        (r"\\.\UNC\srv\shr\work", None),
    ] {
        let got = absolutise_exact_on(Path::new(r"\tools\x.exe"), || Ok(PathBuf::from(dir)), no_drive);
        match (got, want) {
            (Ok(done), Some(want)) => assert_eq!(done.path, PathBuf::from(want), "{dir:?}"),
            (Err(Error::Io(e)), None) => assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput, "{dir:?}: {e}"),
            (got, want) => panic!("{dir:?}: want {want:?}, got {:?}", got.map(|done| done.path)),
        }
    }
}

/// An empty environment: no drive has a directory of its own and there is no `PATH`.
pub(super) fn empty_env() -> Env {
    Env::new()
}

/// The raw backend's directory is completed by the same rule, so a digit-drive process cwd keeps
/// its drive for a rooted or relative `current_dir`, and another drive takes its own directory.
#[skuld::test]
fn the_base_is_completed_as_win32_completes_current_dir() {
    // The cwd is read once for every shape that needs it, the drive-relative one to learn the
    // current drive, and never for a drive-absolute one.
    for (cmd_cwd, want, want_reads) in [
        (None, r"1:\x", 1),
        (Some(r"\work"), r"1:\work", 1),
        (Some("sub"), r"1:\x\sub", 1),
        (Some("D:sub"), r"D:\sub", 1),
        (Some(r"C:\abs"), r"C:\abs", 0),
    ] {
        let reads = Cell::new(0);
        let got = base_on(
            cmd_cwd.map(Path::new),
            &empty_env(),
            Path::is_dir,
            counted(r"1:\x", &reads),
        )
        .unwrap();
        assert_eq!(got, PathBuf::from(want), "{cmd_cwd:?}");
        assert_eq!(reads.get(), want_reads, "{cmd_cwd:?}");
    }
}

/// A drive's own directory comes from the child's environment, not a read of this process's.
#[skuld::test]
fn the_base_reads_a_drive_directory_from_the_given_environment() {
    let qcwd = tempfile::tempdir().unwrap();
    let qcwd = qcwd.path().to_str().unwrap();
    let block: Vec<u16> = format!("=Q:={qcwd}\0\0").encode_utf16().collect();
    let got = base_on(Some(Path::new("Q:sub")), &Env::from_block(&block), Path::is_dir, || {
        Ok(PathBuf::from(r"D:\x"))
    })
    .unwrap();
    assert_eq!(got, PathBuf::from(format!(r"{qcwd}\sub")));
}

/// With no base, the directory is one read of this process's cwd, whatever the program.
#[skuld::test]
fn the_base_without_a_current_dir_is_one_read() {
    let reads = Cell::new(0);
    let got = base_on(None, &empty_env(), Path::is_dir, counted(r"C:\x", &reads)).unwrap();
    assert_eq!(got, PathBuf::from(r"C:\x"));
    assert_eq!(reads.get(), 1);
}

/// A `current_dir` Win32 reads as UNC with no share completes to itself, a path on no drive or
/// share, and is refused rather than handed to the resolver, whose contract it would break.
#[skuld::test]
fn the_base_refuses_a_share_less_unc_current_dir() {
    // `\\srv\\x` is not among them: Win32 collapses the doubled separator (measured), so it names
    // the share root `\\srv\x`.
    for dir in [
        r"\\server",
        "//server",
        r"\\?\UNC\srv",
        r"\\?\UNC\",
        r"\\?\UNC\srv/shr",
        r"\\.\UNC",
        "//./unc/",
        r"\\.\C:\..",
    ] {
        let refused = base_on(Some(Path::new(dir)), &empty_env(), Path::is_dir, || {
            panic!("{dir:?} must not read the cwd")
        })
        .expect_err(dir);
        expect_io(&refused, std::io::ErrorKind::InvalidInput, dir);
    }
}

/// A NUL in `current_dir` is refused as a NUL in the working directory before anything completes
/// it, which would otherwise search a truncated directory the caller never named.
#[skuld::test]
fn the_base_refuses_a_nul_before_completing() {
    use std::os::windows::ffi::OsStringExt;
    let dir = OsString::from_wide(&"sub\0x".encode_utf16().collect::<Vec<u16>>());
    match base_on(Some(Path::new(&dir)), &empty_env(), Path::is_dir, || {
        panic!("a NUL-bearing directory must not read the cwd")
    }) {
        Err(Error::Io(e)) => {
            assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput, "{e}");
            assert!(e.to_string().contains("working directory"), "{e}");
        }
        other => panic!("expected Io(InvalidInput), got {other:?}"),
    }
}

/// A verbatim base: `./tool.exe` is found in it, not probed as a literal `.` component, which a
/// `\\?\` path passes to the filesystem unparsed.
#[skuld::test]
fn a_verbatim_current_dir_finds_a_dot_relative_name() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("tool.exe"), b"x").unwrap();
    let mut verbatim = OsString::from(r"\\?\");
    verbatim.push(dir.path());
    let got = find_with(
        std::ffi::OsStr::new("./tool.exe"),
        Some(Path::new(&verbatim)),
        &empty_env(),
        &crate::lookup::ErrorPolicy::STOP,
        Host {
            process_cwd: &mut || panic!("a verbatim base reads no cwd"),
            system_dirs: &|| panic!("a located name searches no system directory"),
            is_dir: Path::is_dir,
        },
    )
    .unwrap()
    .expect("found");
    assert_eq!(got.file, Path::new(&verbatim).join("tool.exe"));
}

/// No caller passes a NUL: each input was refused upstream or cannot hold one. A NUL reaching
/// `GetFullPathNameW` would complete a truncated path, and the assertion catches it.
#[cfg(debug_assertions)] // the contract is a debug assertion: release has none to trigger
#[skuld::test]
#[should_panic(expected = "path to complete")]
fn a_nul_reaching_get_full_path_name_is_a_contract_violation() {
    use std::os::windows::ffi::OsStringExt;
    let p = OsString::from_wide(&"C:\\a\0b".encode_utf16().collect::<Vec<u16>>());
    _ = complete_on(Path::new(&p), || unreachable!(), no_drive);
}

/// What `GetFullPathNameW` makes of a verbatim path, as measured on both CI architectures: it
/// normalises after the `\\?\` prefix as it does anywhere else.
const VERBATIM_REWRITES: &[(&str, &str)] = &[
    (r"\\?\C:\t\a", r"\\?\C:\t\a"),
    (r"\\?\C:\t\a.", r"\\?\C:\t\a"),
    (r"\\?\C:\t\x\..\y", r"\\?\C:\t\y"),
    (r"\\?\C:\t\a ", r"\\?\C:\t\a"),
];

#[skuld::test]
fn get_full_path_name_rewrites_a_verbatim_path_as_measured() {
    for (path, want) in VERBATIM_REWRITES {
        assert_eq!(
            super::full_path_name(Path::new(path)).unwrap(),
            PathBuf::from(want),
            "{path:?}"
        );
    }
}

/// A verbatim `current_dir` is kept as written when `GetFullPathNameW` leaves it alone, and refused
/// when it would rewrite it: whatever completes the child's `lpCurrentDirectory` may rewrite it the
/// same way, and the directory resolved against must be the one run in.
#[skuld::test]
fn a_verbatim_directory_is_kept_or_refused_never_rewritten() {
    for (path, rewritten) in VERBATIM_REWRITES {
        match complete_on(Path::new(path), || panic!("must not read the cwd"), no_drive) {
            Ok(got) => {
                assert_eq!(path, rewritten, "{path:?} is rewritten, so it must be refused");
                assert_eq!(got.path, PathBuf::from(path), "{path:?}");
            }
            Err(Error::Io(e)) => {
                assert_ne!(path, rewritten, "{path:?} is not rewritten, so it must be kept: {e}");
                assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput, "{path:?}: {e}");
            }
            Err(other) => panic!("{path:?}: {other:?}"),
        }
    }
}

/// The raw backend takes a verbatim `raw_executable()` token as written, as `CreateProcessW` loads
/// it: `\\?\C:\t\tool.exe.` names that file, not its sibling `tool.exe`, and `...` is a file name
/// there.
#[skuld::test]
fn a_verbatim_exact_token_is_taken_as_written() {
    for token in [r"\\?\C:\t\tool.exe.", r"\\?\C:\\t\tool.exe", r"\\?\C:\t\..."] {
        let got = absolutise_exact_on(Path::new(token), || panic!("must not read the cwd"), no_drive).unwrap();
        assert_eq!(got.path, PathBuf::from(token), "{token:?}");
    }
}

/// A verbatim token that `CreateProcessW` cannot load (error 123, measured) is refused before the
/// launch, though `GetFullPathNameW` would make a file of it.
///
/// Mutant: a token that does not parse is taken as written.
#[skuld::test]
fn a_verbatim_exact_token_no_launch_loads_is_refused() {
    for token in [r"\\?\C:\t\x\..\tool.exe", r"\\?\C:\t\\tool.exe", r"\\?\C:/t/tool.exe"] {
        match absolutise_exact_on(Path::new(token), || panic!("must not read the cwd"), no_drive) {
            Err(Error::Io(e)) => assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput, "{token:?}: {e}"),
            Err(other) => panic!("{token:?}: expected Io, got {other:?}"),
            Ok(done) => panic!("{token:?}: must be refused, got {:?}", done.path),
        }
    }
}

/// A `..` in a rooted `raw_executable()` program stops at the root of the verbatim directory's volume.
///
/// Mutant: the name is put there before its `..` is applied.
#[skuld::test]
fn a_rooted_exact_program_does_not_climb_off_the_volume() {
    const VOLUME: &str = r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}";
    for root in [r"\\?\C:", r"\\?\UNC\srv\shr", VOLUME] {
        let dir = PathBuf::from(format!(r"{root}\work"));
        let got = absolutise_exact_on(Path::new(r"\a\..\..\..\tools\x.exe"), || Ok(dir.clone()), no_drive);
        assert_eq!(
            got.map(|done| done.path).map_err(|e| e.to_string()),
            Ok(PathBuf::from(format!(r"{root}\tools\x.exe"))),
            "{dir:?}"
        );
    }
}

/// A relative name completed against a verbatim PROCESS cwd is normalised, as Win32 completes it:
/// the `\\?\` came from the base, not the caller, so what loads and where the child runs are what
/// `CreateProcessW` would make of the name.
#[skuld::test]
fn a_relative_name_on_a_verbatim_process_cwd_is_normalised() {
    let cwd = || Ok(PathBuf::from(r"\\?\C:\d"));
    let got = absolutise_exact_on(Path::new("tool.exe."), cwd, no_drive).unwrap();
    assert_eq!(got.path, PathBuf::from(r"\\?\C:\d\tool.exe"));
    let got = base_on(Some(Path::new("sub.")), &empty_env(), Path::is_dir, cwd).unwrap();
    assert_eq!(got, PathBuf::from(r"\\?\C:\d\sub"));
}

/// The string handed to Win32, in a process that is not long-path aware and in one that is. `<T>` is a name
/// of 260 units.
///
/// Mutants: a volume GUID or share-less path loses its prefix; the prefix is cut without asking whether
/// Win32 reads the rest as the same name; `long_paths` is ignored; a long path gets the prefix as written; a
/// `\\.\` prefix is cut; a long `\\.\` name is kept.
#[skuld::test]
fn api_string_is_plain_wherever_a_plain_string_names_the_same_file() {
    for (path, unaware, aware) in [
        (r"\\?\C:\d\x.exe", r"C:\d\x.exe", r"C:\d\x.exe"),
        (r"\\?\UNC\s\h\x.exe", r"\\s\h\x.exe", r"\\s\h\x.exe"),
        (r"\\?\C:\d\x.exe.", r"\\?\C:\d\x.exe.", r"\\?\C:\d\x.exe."),
        (r"\\?\C:\d.\x.exe", r"\\?\C:\d.\x.exe", r"\\?\C:\d.\x.exe"),
        (r"\\?\C:\d\nul.exe", r"\\?\C:\d\nul.exe", r"\\?\C:\d\nul.exe"),
        (r"\\?\UNC\s", r"\\?\UNC\s", r"\\?\UNC\s"),
        (r"\\?\Volume{0}\x.exe", r"\\?\Volume{0}\x.exe", r"\\?\Volume{0}\x.exe"),
        (r"C:\d\..\x.exe", r"C:\d\..\x.exe", r"C:\d\..\x.exe"),
        (r"C:\<T>\x.exe", r"\\?\C:\<T>\x.exe", r"C:\<T>\x.exe"),
        (r"C:/<T>/a.\x.exe.", r"\\?\C:\<T>\a\x.exe", r"C:/<T>/a.\x.exe."),
        (r"C:\<T>\..\d\x.exe", r"C:\d\x.exe", r"C:\<T>\..\d\x.exe"),
        (r"\\s\h\<T>\x.exe", r"\\?\UNC\s\h\<T>\x.exe", r"\\s\h\<T>\x.exe"),
        (r"\\?\C:\<T>\x.exe", r"\\?\C:\<T>\x.exe", r"C:\<T>\x.exe"),
        // A `\\.\` name and its `\\?\` spelling open one file (measured).
        (r"\\.\C:\d\x.exe", r"\\.\C:\d\x.exe", r"\\.\C:\d\x.exe"),
        (r"\\.\C:\<T>\x.exe", r"\\?\C:\<T>\x.exe", r"\\.\C:\<T>\x.exe"),
        (
            r"\\.\UNC\s\h\<T>\x.exe",
            r"\\?\UNC\s\h\<T>\x.exe",
            r"\\.\UNC\s\h\<T>\x.exe",
        ),
    ] {
        let spell = |s: &str| PathBuf::from(s.replace("<T>", &"t".repeat(260)));
        for (long_paths, want) in [(false, unaware), (true, aware)] {
            let got = api_string(&spell(path), long_paths).map_err(|e| e.to_string());
            assert_eq!(got, Ok(spell(want)), "{path}, long_paths {long_paths}");
        }
    }
}

/// The longest plain path a process that is not long-path aware may use is 259 units.
///
/// Mutant: the limit is 260.
#[skuld::test]
fn api_string_adds_the_prefix_from_260_units() {
    let name = |units: usize| PathBuf::from(format!(r"C:\{}", "t".repeat(units - 3)));
    assert_eq!(api_string(&name(259), false).unwrap(), name(259));
    let long = api_string(&name(260), false).unwrap();
    assert_eq!(long, PathBuf::from(format!(r"\\?\{}", name(260).display())));
}
