//! [`classify`]: the kind of each shape of name, and the names it refuses, by this host's grammar.

use std::ffi::OsStr;

use super::*;

fn kind_of(name: &str) -> NameKind {
    classify(OsStr::new(name)).unwrap_or_else(|e| panic!("{name:?} is refused: {e:?}"))
}

fn assert_refused(name: &str) {
    match classify(OsStr::new(name)) {
        Err(Error::Io(e)) => assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput, "{name:?}: {e:?}"),
        other => panic!("{name:?}: expected InvalidInput, got {other:?}"),
    }
}

/// Mutants: a name with a separator is bare; a relative name is absolute.
#[skuld::test]
fn classify_kinds() {
    for (name, kind) in [
        ("tool", NameKind::Bare),
        ("tool.exe", NameKind::Bare),
        ("bin/tool", NameKind::Relative),
        ("../tool", NameKind::Relative),
        ("./tool", NameKind::Relative),
    ] {
        assert_eq!(kind_of(name), kind, "{name:?}");
    }
}

/// On POSIX `\` and `:` are filename bytes.
///
/// Mutant: the Windows grammar on a POSIX host.
#[cfg(unix)]
#[skuld::test]
fn classify_kinds_posix() {
    for (name, kind) in [
        ("/bin/tool", NameKind::Absolute),
        (r"bin\tool", NameKind::Bare),
        ("C:tool", NameKind::Bare),
    ] {
        assert_eq!(kind_of(name), kind, "{name:?}");
    }
}

/// A rooted and a drive-relative name are read against a base; a drive with a root, and a share, are
/// their own location.
///
/// Mutants: the POSIX grammar on a Windows host; a rooted or drive-relative name is absolute.
#[cfg(windows)]
#[skuld::test]
fn classify_kinds_windows() {
    for (name, kind) in [
        (r"bin\tool", NameKind::Relative),
        (r"\tool", NameKind::Relative),
        ("/bin/tool", NameKind::Relative),
        ("C:tool", NameKind::Relative),
        (r"C:\t\tool", NameKind::Absolute),
        (r"\\srv\shr\tool", NameKind::Absolute),
        (r"\\?\C:\t\tool", NameKind::Absolute),
    ] {
        assert_eq!(kind_of(name), kind, "{name:?}");
    }
}

/// A name that names no file, or holds a NUL, is refused whatever the base.
///
/// Mutant: a name is classified before it is refused.
#[skuld::test]
fn classify_refuses() {
    for name in ["", ".", "..", "bin/", "bin/..", "a\0b"] {
        assert_refused(name);
    }
}

/// Also a separator-terminated name, a root, and a UNC name with no share.
#[cfg(windows)]
#[skuld::test]
fn classify_refuses_windows() {
    for name in [r"\\tool.exe", r"bin\", r"C:\", r"\\srv\shr"] {
        assert_refused(name);
    }
}
