use super::{append, complete, RootedOnDevice};
use crate::windows::{OsStr, OsString, PathBuf};

fn p(s: &str) -> PathBuf {
    PathBuf::parse(s).unwrap_or_else(|e| panic!("{s:?} does not parse: {e}"))
}

fn completed(dir: &str, name: &str) -> Result<OsString, RootedOnDevice> {
    complete(OsStr::new(dir), OsStr::new(name))
}

// Completion ==========================================================================================================

/// Mutants: `rest` is joined, so its own drive replaces `dir`; a bare drive gets a separator, which
/// moves the file to the drive's root.
#[skuld::test]
fn rest_is_appended_as_units() {
    for (dir, rest, want) in [
        (r"1:\work", "tool.exe", r"1:\work\tool.exe"),
        (r"1:\work\", "tool.exe", r"1:\work\tool.exe"),
        ("C:/work/", "tool.exe", "C:/work/tool.exe"),
        (r"C:\cwd", r"D:\evil.exe", r"C:\cwd\D:\evil.exe"),
        ("C:", "tool.exe", "C:tool.exe"),
        (r"C:\cwd", "", r"C:\cwd"),
        ("", "tool.exe", "tool.exe"),
        (r"\\?\C:", "tool.exe", r"\\?\C:\tool.exe"),
        (r"\\?\C:\bin\\", "tool.exe", r"\\?\C:\bin\\tool.exe"),
    ] {
        let got = append(OsStr::new(dir), OsStr::new(rest));
        assert_eq!(got.to_str(), Some(want), "{dir:?} + {rest:?}");
    }
}

/// A verbatim directory keeps its spelling, and a name's own `.` and `..` stay for Win32.
///
/// Mutant: a rooted name drops the directory's drive or share.
#[skuld::test]
fn name_is_completed_by_its_anchor() {
    for (dir, name, want) in [
        (r"C:\bin\", "tool.exe", r"C:\bin\tool.exe"),
        (r"1:\work", r"sub\t.exe", r"1:\work\sub\t.exe"),
        (r"1:\work", r"\tool.exe", r"1:\tool.exe"),
        (r"\\srv\shr\d", r"\t.exe", r"\\srv\shr\t.exe"),
        (r"\\srv\\shr\d", "/t.exe", r"\\srv\\shr/t.exe"),
        (r"C:\work", r"D:\t.exe", r"D:\t.exe"),
        (r"C:\work", "D:t.exe", "D:t.exe"),
        (r"C:\work", r"\\s\h\t.exe", r"\\s\h\t.exe"),
        (r"C:\work", r"\\?\C:\a\..\t.exe", r"\\?\C:\a\..\t.exe"),
        (r"\\?\C:\d", r"..\..\t.exe", r"\\?\C:\d\..\..\t.exe"),
        (r"\\?\UNC\srv\shr\d", r"..\..\t.exe", r"\\?\UNC\srv\shr\d\..\..\t.exe"),
    ] {
        let got = completed(dir, name).unwrap();
        assert_eq!(got.to_str(), Some(want), "{name:?} in {dir:?}");
    }
}

/// Mutant: the name is joined onto the directory's volume.
#[skuld::test]
fn rooted_name_in_a_verbatim_or_device_directory_is_refused() {
    for dir in [
        r"\\?\C:\d",
        r"\\?\UNC\srv\shr\d",
        r"\\.\C:\d",
        r"\\.\UNC\srv\shr\d",
        "//./C:/d",
        "//?/C:/d",
    ] {
        assert_eq!(completed(dir, r"\t.exe"), Err(RootedOnDevice), "{dir:?}");
    }
}

// Accessors ===========================================================================================================

/// Mutants: a rooted path's first `:` makes a drive; the separator stays with the drive.
#[skuld::test]
fn drive_is_split_from_the_rest() {
    for (path, want) in [
        ("C:tool", Some(("C:", "tool"))),
        (r"C:\t", Some(("C:", r"\t"))),
        (r"C:D:\x", Some(("C:", r"D:\x"))),
        ("1:", Some(("1:", ""))),
        ("é:x", Some(("é:", "x"))),
        (r"\\?\C:\t", Some(("C:", r"\t"))),
        (r"\:x", None),
        (r"\\.\C:\x", None),
        ("tool", None),
        // Two UTF-16 units before the `:`.
        ("\u{1f600}:x", None),
    ] {
        let path = p(path);
        let got = path
            .split_drive()
            .map(|(drive, rest)| (drive.to_str().unwrap(), rest.to_str().unwrap()));
        assert_eq!(got, want, "{path:?}");
    }
    let lone = PathBuf::from_wide(&[0xD800, u16::from(b':'), u16::from(b'x')]).unwrap();
    let (drive, rest) = lone.split_drive().unwrap();
    assert_eq!(drive.to_wide(), [0xD800, u16::from(b':')]);
    assert_eq!(rest.to_str(), Some("x"));
}

/// Mutants: a leading dot starts an extension; a trailing dot leaves none.
#[skuld::test]
fn extension_is_after_the_last_dot_of_the_file_name() {
    for (path, want) in [
        ("tool.exe", Some("exe")),
        (r"C:\a.b\tool", None),
        (r"C:\t\python3.11", Some("11")),
        (".helper", None),
        ("..helper", Some("helper")),
        ("tool.", Some("")),
        ("...", Some("")),
        (r"tool.exe\", None),
        (r"\\srv\share.exe", None),
        (r"a\..", None),
    ] {
        let path = p(path);
        assert_eq!(path.extension().map(|e| e.to_str().unwrap()), want, "{path:?}");
    }
}

/// Mutants: `UNC` is matched in one case; the path is read without its normal form.
#[skuld::test]
fn device_path_in_the_unc_namespace_names_a_unc_path() {
    for (path, want) in [
        (r"\\.\UNC\s\h\x", Some(r"\\s\h\x")),
        ("//?/unc//s//h/x", Some(r"\\s\h\x")),
        (r"\\.\.\UNC\.\s\h", Some(r"\\s\h")),
        (r"\\.\x\..\UNC\s\h\x", Some(r"\\s\h\x")),
        (r"\\.\UNC\s\..\h\x", Some(r"\\h\x")),
        (r"\\.\UNC\s", Some(r"\\s")),
        (r"\\.\UNC\", Some(r"\\")),
        (r"\\.\UNC", None),
        (r"\\.\UNC\..\C:\x", None),
        (r"\\.\UNCS\s\h", None),
        (r"\\.\UNC\?\h\x", None),
        (r"\\.\é", None),
        (r"\\s\h\x", None),
        (r"C:\UNC\s\h", None),
    ] {
        let path = p(path);
        let got = path.device_unc();
        assert_eq!(
            got.as_ref().map(|unc| unc.as_os_str().to_str().unwrap()),
            want,
            "{path:?}"
        );
    }
}

// Against Win32 =======================================================================================================

/// `GetFullPathNameW` of a completed name is what Win32 gives a process running in that directory
/// (`tests/windows_process_cwd.rs` in `cosca`): `..` climbs past a verbatim share and drive.
///
/// Mutant: the directory loses its prefix, so `..` stops at the share or the drive.
#[cfg(windows)]
#[skuld::test]
fn win32_applies_the_dots_of_a_completed_name() {
    use crate::windows::convert::convert_win32_tests::try_get_full_path_name;
    for (dir, name, want) in [
        (r"C:\bin\", "tool.exe", r"C:\bin\tool.exe"),
        (r"C:\d", r"..\..\t.exe", r"C:\t.exe"),
        (r"\\srv\shr\d", r"..\..\t.exe", r"\\srv\shr\t.exe"),
        (r"\\?\UNC\srv\shr\d", r"..\..\t.exe", r"\\?\UNC\srv\t.exe"),
        (r"\\?\UNC\srv\shr\d", r"..\..\..\..\t.exe", r"\\?\t.exe"),
        (r"\\?\C:\d", r"..\..\t.exe", r"\\?\t.exe"),
        (r"\\?\C:\d", r"sub.\t.exe.", r"\\?\C:\d\sub\t.exe"),
        (r"\\.\C:\d", r"..\..\t.exe", r"\\.\t.exe"),
    ] {
        let completed = completed(dir, name).unwrap();
        let full = try_get_full_path_name(completed.to_str().unwrap());
        assert_eq!(full.as_deref(), Some(want), "{name:?} in {dir:?}");
    }
}
