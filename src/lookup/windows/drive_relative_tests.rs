//! A drive-relative name (`E:tool`): the directory [`drive_base`] chooses for it, and the name
//! [`search`] makes of it. Every test states the child's directory and the reader of its per-drive
//! directories, so none reads this process's cwd or environment.

use std::cell::RefCell;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use cosca_path::windows;

use super::drive_base;
use crate::error::Error;
use crate::lookup::windows::search::search_tests::{named, no_system_dirs};
use crate::lookup::windows::search::{search, ResolveInput};
use crate::lookup::ErrorPolicy;

skuld::default_labels!(crate::test_harness::ROOT);

fn parsed(name: &str) -> windows::PathBuf {
    windows::PathBuf::parse(name).unwrap()
}

const CWD: &str = r"D:\cosca-149\work";

/// What [`drive_base`] made of `name` for a child running in `cwd`, whose directory on a drive is
/// `dirs`' answer: the completed path, and the drives the reader was asked about.
fn complete(name: &str, cwd: &str, dirs: &[(&str, &str)]) -> (PathBuf, Vec<OsString>) {
    let asked = RefCell::new(Vec::new());
    let name = parsed(name);
    let (base, rest) = drive_base(&name, Path::new(cwd), |drive| {
        asked.borrow_mut().push(drive.to_os_string());
        Ok(dirs
            .iter()
            .find(|(d, _)| drive.eq_ignore_ascii_case(d))
            .map(|(_, dir)| OsString::from(dir)))
    })
    .unwrap();
    let base = windows::OsString::from(base.path().as_os_str());
    let path = PathBuf::from(windows::append(&base, rest).to_os_string());
    (path, asked.into_inner())
}

/// On the drive of the child's directory the rest is appended to that directory, whatever the
/// drive's own directory holds, in either case of the letter. That directory is not asked for.
#[skuld::test]
fn on_the_childs_drive_the_name_is_appended_to_its_directory() {
    for (name, want) in [
        ("D:tool", r"D:\cosca-149\work\tool"),
        ("d:tool", r"D:\cosca-149\work\tool"),
        (r"D:sub\tool", r"D:\cosca-149\work\sub\tool"),
        (r"D:..\tool", r"D:\cosca-149\work\..\tool"),
    ] {
        let (path, asked) = complete(name, CWD, &[("D:", r"D:\cosca-149\elsewhere")]);
        assert_eq!(path, PathBuf::from(want), "{name}");
        assert_eq!(asked, Vec::<OsString>::new(), "{name}");
    }
}

/// On another drive the rest is appended to the child's own directory there, asked for once.
#[skuld::test]
fn on_another_drive_the_name_is_appended_to_the_childs_directory_there() {
    for (name, want) in [
        ("E:tool", r"E:\cosca-149\e\tool"),
        ("e:tool", r"E:\cosca-149\e\tool"),
        (r"E:sub\tool", r"E:\cosca-149\e\sub\tool"),
    ] {
        let (path, asked) = complete(name, CWD, &[("E:", r"E:\cosca-149\e")]);
        assert_eq!(path, PathBuf::from(want), "{name}");
        assert_eq!(asked.len(), 1, "{name}: asked once");
        assert_eq!(asked[0].to_ascii_uppercase(), "E:", "{name}");
    }
}

/// With no directory there, the drive's root. Which directory is usable is the reader's rule, not
/// the policy's.
#[skuld::test]
fn on_another_drive_without_a_directory_the_name_is_appended_to_the_root() {
    assert_eq!(complete(r"E:sub\tool", CWD, &[]).0, PathBuf::from(r"E:\sub\tool"));
}

/// A child directory with no drive, a UNC or a verbatim one, is on none: every drive-relative name
/// asks the reader, even one spelling the drive a verbatim directory names.
#[skuld::test]
fn a_child_directory_with_no_drive_is_on_none() {
    for cwd in [r"\\srv\shr\d", r"\\?\UNC\srv\shr\d", r"\\?\D:\work"] {
        let (path, asked) = complete("D:tool", cwd, &[("D:", r"D:\cosca-149\d")]);
        assert_eq!(path, PathBuf::from(r"D:\cosca-149\d\tool"), "{cwd}");
        assert_eq!(asked, [OsString::from("D:")], "{cwd}");
        assert_eq!(complete("D:tool", cwd, &[]).0, PathBuf::from(r"D:\tool"), "{cwd}");
    }
}

/// A reader that fails fails the completion with its error; a name on the child's own drive never
/// reaches it.
#[skuld::test]
fn a_failing_reader_fails_the_completion() {
    let failing = |_: &OsStr| Err(Error::Io(std::io::Error::other("no reading")));
    match drive_base(&parsed("E:tool"), Path::new(CWD), failing) {
        Err(Error::Io(e)) => assert_eq!(e.to_string(), "no reading"),
        Err(other) => panic!("the reader's own error is the answer, got {other:?}"),
        Ok(_) => panic!("a reader that fails fails the completion"),
    }
    assert!(drive_base(&parsed("D:tool"), Path::new(CWD), failing).is_ok());
}

/// Nothing else is a source: a child on another drive with no `=C:` of its own gets the root of
/// `C:`, not any directory of this process, which the policy cannot reach.
#[skuld::test]
fn this_processs_state_is_not_a_source() {
    assert_eq!(complete("C:tool", CWD, &[]).0, PathBuf::from(r"C:\tool"));
}

/// Any one unit before the `:` is a drive: `1:tool` is read against drive `1`.
#[skuld::test]
fn a_digit_is_a_drive() {
    let (path, asked) = complete("1:tool", CWD, &[("1:", r"C:\cosca-149\one")]);
    assert_eq!(path, PathBuf::from(r"C:\cosca-149\one\tool"));
    assert_eq!(asked, [OsString::from("1:")]);
    let (path, _) = complete("1:tool", r"1:\cosca-149\work", &[("1:", r"C:\cosca-149\one")]);
    assert_eq!(path, PathBuf::from(r"1:\cosca-149\work\tool"));
}

/// Drives are compared as Win32 compares them, by the upcase table of an environment key: `é:` is `É:`.
///
/// Mutant: they are compared by ASCII case.
#[skuld::test]
fn a_drive_outside_ascii_is_compared_without_case() {
    let (path, asked) = complete("é:tool", r"É:\cosca-149\work", &[("é:", r"C:\cosca-149\e")]);
    assert_eq!(path, PathBuf::from(r"É:\cosca-149\work\tool"));
    assert!(asked.is_empty(), "{asked:?}");
}

/// The names [`search`] handed to `normalise` and to the reader, for `name` and a child running in
/// `cwd`. `normalise` answers `answer`.
struct Run {
    normalised: Vec<PathBuf>,
    asked: Vec<OsString>,
}

fn run(name: &str, cwd: &str, dirs: &[(&str, &str)], answer: &dyn Fn(&Path) -> std::io::Result<PathBuf>) -> Run {
    let normalised = RefCell::new(Vec::new());
    let asked = RefCell::new(Vec::new());
    let normalise = |p: &Path| {
        normalised.borrow_mut().push(p.to_path_buf());
        answer(p)
    };
    let reader = |drive: &OsStr| {
        asked.borrow_mut().push(drive.to_os_string());
        dirs.iter()
            .find(|(d, _)| drive.eq_ignore_ascii_case(d))
            .map(|(_, dir)| OsString::from(dir))
    };
    _ = search(ResolveInput {
        program: &named(name),
        cwd: Path::new(cwd),
        system_dirs: &no_system_dirs,
        path_var: None,
        policy: &ErrorPolicy::STOP,
        normalise: &normalise,
        child_drive_dir: &reader,
    });
    Run {
        normalised: normalised.into_inner(),
        asked: asked.into_inner(),
    }
}

/// The reader is asked only for a drive-relative name on another drive: not for any other name, and
/// not for one on the child's own drive.
#[skuld::test]
fn the_reader_is_not_asked_for_any_other_name() {
    for name in [
        "tool",
        r"sub\tool",
        r"E:\abs\tool.exe",
        r"\rooted\tool",
        r"\\srv\shr\tool",
        r"D:\tool",
        "D:tool",
    ] {
        let run = run(name, CWD, &[], &|p| Ok(p.to_path_buf()));
        assert!(run.asked.is_empty(), "{name}");
    }
}

/// A completed name is not handed to `normalise`, which only a located name on a verbatim base is: a
/// drive-relative name's base never is, so a trailing dot or space of its own is not trimmed first
/// (`C:tool.` is `.\tool.`, not `tool`).
#[skuld::test]
fn a_completed_name_is_never_handed_to_normalise() {
    for name in [
        "D:tool",
        "D:tool.",
        "D:tool ",
        r"D:sub.\tool",
        "E:tool",
        "E:tool.",
        r"E:sub.\tool",
    ] {
        let run = run(name, CWD, &[("E:", r"E:\cosca-149\e")], &|p| Ok(p.to_path_buf()));
        assert!(run.normalised.is_empty(), "{name}: {:?}", run.normalised);
    }
}
