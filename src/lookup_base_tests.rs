//! [`ResolveInput::cwd`]: which names need a base, and that `None` resolves those that do not.
//! Also the `PATH` entries that cannot be examined, and what each [`ErrorPolicy`] does with them.

use super::*;
#[cfg(unix)]
use crate::lookup::env::env_of;
#[cfg(unix)]
use crate::lookup::lookup_tests::{assert_unexamined, path_var_for};
#[cfg(unix)]
use crate::test_groups::{root, Group};

skuld::default_labels!(crate::test_harness::ROOT);

#[skuld::test]
fn absolute_names_by_grammar() {
    for (name, windows, want) in [
        (r"C:\t\tool", true, true),
        ("C:/t/tool", true, true),
        (r"\\srv\shr\tool", true, true),
        (r"\\?\C:\t\tool", true, true),
        (r"\\.\dev\tool", true, true),
        (r"\\?\UNC\srv\shr\tool", true, true),
        (r"\\?\UNC\srv\shr", true, true),
        // A verbatim UNC path with no share names no share, as the plain `\\srv` does.
        (r"\\?\UNC\srv", true, false),
        // The marker is matched case-insensitively, as NT matches it.
        (r"\\?\Unc\srv", true, false),
        (r"\\?\unc\srv\shr\tool", true, true),
        (r"\\?\UNC\srv\", true, false),
        (r"\\?\UNC\", true, false),
        (r"\\?\UNC\\shr", true, false),
        // After the verbatim marker only `\` separates, as the join reads it: `srv/shr` is the
        // server, and there is no share.
        (r"\\?\UNC\srv/shr", true, false),
        // Nor is `/` the `UNC` marker's separator: NT reads `\\?\UNC/srv` as the verbatim namespace
        // `UNC/srv`, which is fully qualified. std's `parse_prefix` rewrites `/` to `\` in the first
        // eight bytes and so reads a share-less UNC there; cosca follows NT, which is what opens the
        // path, and its own join, which reads the namespace.
        (r"\\?\UNC/srv", true, true),
        (r"\\?\UNC/srv\tool.exe", true, true),
        (r"\\srv", true, false),
        // Win32 reads a run of separators as one in a path it normalises.
        (r"\\srv\\shr\tool", true, true),
        (r"\\.\UNC\srv\shr", true, true),
        (r"\\.\UNC\\srv\shr\tool", true, true),
        (r"\\.\\UNC\srv\shr\tool", true, true),
        (r"\\.\unc\srv", true, false),
        (r"\\.\UNC\t.exe", true, false),
        (r"\\.\UNC\\t.exe", true, false),
        ("//?/UNC/t.exe", true, false),
        ("//?/UNC//srv/shr/tool", true, true),
        (r"\t\tool", true, false),
        ("C:tool", true, false),
        (r"t\tool", true, false),
        ("tool", true, false),
        ("/t/tool", false, true),
        ("t/tool", false, false),
        (r"C:\t\tool", false, false),
    ] {
        assert_eq!(
            is_absolute_name(OsStr::new(name), windows),
            want,
            "{name:?} (windows: {windows})"
        );
    }
}

/// An absolute name resolves with no base at all: joining it onto any directory yields it again.
#[skuld::test]
fn an_absolute_name_needs_no_base() {
    let dir = tempfile::tempdir().unwrap();
    let tool = dir.path().join("tool");
    std::fs::write(&tool, b"x").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let got = search(ResolveInput {
        program: &tool,
        cwd: None,
        system_dirs: &no_system_dirs,
        path_var: None,
        windows: cfg!(windows),
        policy: &ErrorPolicy::STOP,
        normalise: &as_written,
        child_drive_dir: &no_drive_dir,
        same_drive: &ascii_same_drive,
    });
    assert_eq!(got.unwrap().unwrap(), tool);
}

/// A bare name is searched on `PATH` alone, so it needs no base either.
#[skuld::test]
fn a_bare_name_needs_no_base() {
    let dir = tempfile::tempdir().unwrap();
    let name = if cfg!(windows) { "tool.exe" } else { "tool" };
    let tool = dir.path().join(name);
    std::fs::write(&tool, b"x").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let got = search(ResolveInput {
        program: Path::new("tool"),
        cwd: None,
        system_dirs: &no_system_dirs,
        path_var: Some(dir.path().as_os_str()),
        windows: cfg!(windows),
        policy: &ErrorPolicy::STOP,
        normalise: &as_written,
        child_drive_dir: &no_drive_dir,
        same_drive: &ascii_same_drive,
    });
    assert_eq!(got.unwrap().unwrap(), tool);
}

/// Win32 reads a name starting with two separators as UNC. One that parses no share names no
/// local file, so it is refused rather than joined onto a base, which would load a file on the
/// base's own drive (`\\tool.exe` onto `C:\d` is `C:\tool.exe`).
#[skuld::test]
fn a_unc_shaped_name_with_no_share_is_refused() {
    for name in [
        r"\\tool.exe",
        "//tool.exe",
        r"\/tool.exe",
        r"/\tool.exe",
        // The root of the share `x.exe`, which names no file.
        r"\\srv\\x.exe",
        r"\\?\UNC\\x\t.exe",
        r"\\?\UNC\srv\\x.exe",
        r"\\?\Unc\\x\t.exe",
        r"\\.\UNC\\x\t.exe",
        r"\\.\unc\t.exe",
        r"\\.\UNC\srv\\t.exe",
        r"\\.\\UNC\t.exe",
        "//?/UNC//x/t.exe",
        "//?/UNC/t.exe",
        r"\\?/UNC\\x\t.exe",
    ] {
        match refusal(OsStr::new(name), true) {
            Some(Error::Io(e)) => assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput, "{name:?}: {e}"),
            other => panic!("{name:?} must be refused, got {other:?}"),
        }
    }
}

/// A run of separators that Win32 collapses hides no server or share: such a name is admitted, as
/// `raw_executable()` admits the form Win32 completes it to.
///
/// Mutant: the server or the share of a normalised UNC path is read up to the next separator only.
#[skuld::test]
fn a_unc_name_with_doubled_separators_and_a_share_is_admitted() {
    for name in [
        r"\\srv\\shr\tool.exe",
        "//srv//shr/tool.exe",
        r"\\.\UNC\\srv\shr\tool.exe",
        r"\\.\UNC\srv\\shr\tool.exe",
        "//?/UNC//srv/shr/tool.exe",
        "//?/UNC/srv//shr/tool.exe",
    ] {
        let refused = refusal(OsStr::new(name), true);
        assert!(refused.is_none(), "{name:?}: {refused:?}");
    }
}

/// Exactly the names the resolver reads a base for: a relative located name, and a drive-relative
/// one, which it completes against the base. A bare name, an absolute one, and the refused UNC
/// shape do not.
#[skuld::test]
fn which_names_need_a_base() {
    for (name, want) in [
        (r"sub\tool.exe", true),
        (r".\tool.exe", true),
        (r"\tool.exe", true),
        ("tool.exe", false),
        (r"C:\t\tool.exe", false),
        (r"\\srv\shr\tool.exe", false),
        ("C:tool.exe", true),
        ("1:tool.exe", true),
        (r"\\tool.exe", false),
    ] {
        assert_eq!(needs_base(OsStr::new(name), true), want, "{name:?}");
    }
    assert!(needs_base(OsStr::new("sub/tool"), false));
    assert!(!needs_base(OsStr::new("/t/tool"), false));
}

/// Win32's path type (`RtlDetermineDosPathNameType_U`): separators first, then a drive of any one
/// UTF-16 unit before `:`.
#[skuld::test]
fn path_types_as_win32_reads_them() {
    use PathType::*;
    for (name, want) in [
        (r"\\srv\shr\x", Unc),
        ("//x", Unc),
        (r"\/x", Unc),
        (r"\\?\C:\x", Unc),
        (r"C:\x", DriveAbsolute),
        ("C:/x", DriveAbsolute),
        ("C:x", DriveRelative),
        ("1:tool.exe", DriveRelative),
        ("\u{e9}:x", DriveRelative),
        (r"C:D:\x", DriveRelative),
        ("::x", DriveRelative),
        (r"\x", Rooted),
        (r"\:x.exe", Rooted),
        ("/:x.exe", Rooted),
        (r"\:\x.exe", Rooted),
        ("x", Relative),
        (r"sub\x", Relative),
        // A supplementary character is two UTF-16 units, so the `:` is not in slot 1.
        ("\u{1f600}:x", Relative),
    ] {
        assert_eq!(path_type(OsStr::new(name)), want, "{name:?}");
    }
}

/// A lone surrogate is one UTF-16 unit, three WTF-8 bytes, so it is a drive like any other unit.
#[skuld::test]
fn a_lone_surrogate_is_a_drive() {
    for (rest, want) in [
        (&b":x"[..], PathType::DriveRelative),
        (br":\x", PathType::DriveAbsolute),
    ] {
        // U+D800 in WTF-8, the encoding `OsStr` uses on Windows.
        let bytes = [&[0xED, 0xA0, 0x80][..], rest].concat();
        assert_eq!(drive_len(&bytes), Some(4), "{bytes:?}");
        // SAFETY: WTF-8 bytes of an unpaired surrogate followed by ASCII, which is a valid `OsStr`
        // encoding on Windows; any bytes are one elsewhere.
        let name = unsafe { OsStr::from_encoded_bytes_unchecked(&bytes) };
        assert_eq!(path_type(name), want, "{bytes:?}");
    }
}

/// Every classifier agrees with the path type: `1:tool.exe` is drive-relative to all of them, so
/// it is never searched for on `PATH` (`1:tool.exe.exe`), and needs a base to be completed against.
#[skuld::test]
fn a_digit_drive_is_drive_relative_everywhere() {
    let name = OsStr::new("1:tool.exe");
    assert_eq!(shape(name, true), Shape::Located);
    assert!(is_drive_relative(name, true));
    assert!(!is_absolute_name(name, true));
    assert!(needs_base(name, true));
}

/// A separator in slot 0 is never a drive, so `\:x` has no prefix.
#[skuld::test]
fn a_leading_separator_is_never_a_drive_prefix() {
    assert_eq!(windows_prefix_len(br"\:x"), 0);
    assert_eq!(windows_prefix_len(b"1:x"), 2);
    assert_eq!(windows_prefix_len("\u{e9}:x".as_bytes()), 3);
}

/// On the Windows grammar a name that needs a base resolved without one is a caller's contract
/// violation, never a second, untracked read of this process's cwd. (On the POSIX grammar `None` is
/// the directory the process inherited, which the OS reads.)
#[skuld::test]
#[should_panic(expected = "needs a base")]
fn a_located_name_without_a_base_is_a_contract_violation() {
    _ = search(ResolveInput {
        program: Path::new(r"sub\tool"),
        cwd: None,
        system_dirs: &no_system_dirs,
        path_var: None,
        windows: true,
        policy: &ErrorPolicy::STOP,
        normalise: &as_written,
        child_drive_dir: &no_drive_dir,
        same_drive: &ascii_same_drive,
    });
}

/// A candidate is joined by the one classifier, never by `PathBuf::join`, which parses the base
/// with std's letter-only drive rule: a Rooted name on a digit-drive base keeps that drive.
#[skuld::test]
fn candidates_join_by_the_one_classifier() {
    let sep = std::path::MAIN_SEPARATOR_STR;
    for (dir, candidate, want) in [
        (r"1:\work", r"\tool.exe", r"1:\tool.exe".to_owned()),
        (r"1:\work", "tool.exe", format!(r"1:\work{sep}tool.exe")),
        (r"1:\work\", "tool.exe", r"1:\work\tool.exe".to_owned()),
        (r"\\srv\shr\d", r"\t.exe", r"\\srv\shr\t.exe".to_owned()),
        // A bare drive is that drive's current directory, so the result stays drive-relative.
        ("C:", "tool.exe", "C:tool.exe".to_owned()),
        ("", r"C:\t.exe", r"C:\t.exe".to_owned()),
        // A verbatim base is normalised as std normalises one, whatever the host separator.
        (r"\\?\C:\work", "./t.exe", r"\\?\C:\work\t.exe".to_owned()),
        (r"\\?\C:\work", "sub/../t.exe", r"\\?\C:\work\t.exe".to_owned()),
        (r"\\?\C:\work", "/t.exe", r"\\?\C:\t.exe".to_owned()),
    ] {
        assert_eq!(
            join_candidate(Path::new(dir), OsStr::new(candidate), true, false),
            PathBuf::from(&want),
            "{dir:?} + {candidate:?}"
        );
    }
}

/// A completed drive-relative name is appended as units: `D:\x` after `C:\work` is a file in it, where
/// a join would make it drive D's root.
#[skuld::test]
fn a_completed_drive_relative_name_is_appended_as_units() {
    let sep = std::path::MAIN_SEPARATOR_STR;
    let got = join_candidate(Path::new(r"C:\work"), OsStr::new(r"D:\x"), true, true);
    assert_eq!(got, PathBuf::from(format!(r"C:\work{sep}D:\x")));
    let got = join_candidate(Path::new(r"C:\work"), OsStr::new(r"D:\x"), true, false);
    assert_eq!(got, PathBuf::from(r"D:\x"));
}

/// Acceptance asks the one classifier too: `1:\tool.exe` is fully qualified to Win32 though std
/// knows no drive `1`.
#[skuld::test]
fn a_candidate_is_accepted_when_fully_qualified() {
    for (joined, want) in [
        (r"1:\tool.exe", true),
        (r"C:\tool.exe", true),
        (r"\\srv\shr\tool.exe", true),
        ("C:tool.exe", false),
        (r"\tool.exe", false),
        ("tool.exe", false),
    ] {
        assert_eq!(accepted(Path::new(joined), true), want, "{joined:?}");
    }
}

#[cfg(unix)]
#[skuld::test]
fn windows_path_var_resolves_two_ordinary_directories() {
    let first = tempfile::tempdir().unwrap();
    let second = tempfile::tempdir().unwrap();
    std::fs::write(second.path().join("tool.exe"), b"x").unwrap();
    let got = search_tool(&[first.path(), second.path()], true, &ErrorPolicy::STOP);
    assert_eq!(got.unwrap(), Some(second.path().join("tool.exe")));
}

/// An ambient `TMPDIR` containing the `PATH` separator must not merge two entries into one.
#[cfg(unix)]
#[skuld::test]
fn windows_path_var_resolves_a_directory_whose_name_contains_the_separator() {
    let first = tempfile::tempdir().unwrap();
    let second = tempfile::Builder::new().prefix("has;semicolon").tempdir().unwrap();
    std::fs::write(second.path().join("tool.exe"), b"x").unwrap();
    let got = search_tool(&[first.path(), second.path()], true, &ErrorPolicy::STOP);
    assert_eq!(got.unwrap(), Some(second.path().join("tool.exe")));
}

/// A `PATH` entry whose candidate cannot be checked, followed by one that holds the name.
///
/// The first entry is a symlink to itself, so `<loop>/tool.exe` is `ELOOP` for every uid: the
/// kernel's loop limit is not a DAC (discretionary access control) decision, which no capability
/// overrides. The precondition, a candidate `is_absence` cannot call absent, is asserted.
#[cfg(unix)]
fn loop_then_open() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let root = tempfile::tempdir().unwrap();
    let looping = root.path().join("loop");
    std::os::unix::fs::symlink("loop", &looping).unwrap();
    let open = root.path().join("open");
    std::fs::create_dir(&open).unwrap();
    std::fs::write(open.join("tool.exe"), b"x").unwrap();
    let candidate = looping.join("tool.exe");
    let e = std::fs::metadata(&candidate).unwrap_err();
    assert!(
        !is_absence(&e),
        "precondition: {candidate:?} must be undeterminable, not a definite absence: {e}"
    );
    (root, looping, open)
}

/// A `chmod 0o000` directory, and the guard that unlocks it on drop.
#[cfg(unix)]
pub(crate) struct Locked(
    pub(crate) PathBuf,
    #[allow(dead_code, reason = "held for its drop, which restores the directory's mode")]
    crate::test_child::RestoreMode,
);

#[cfg(unix)]
impl Locked {
    fn new(dir: PathBuf) -> Self {
        use std::os::unix::fs::PermissionsExt;
        let restore = crate::test_child::RestoreMode::new(&dir, 0o755);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o000)).unwrap();
        Locked(dir, restore)
    }
}

/// A `PATH` entry whose candidate is refused with `EACCES`, followed by one that holds the name:
/// the one failure whose kind is `PermissionDenied`.
///
/// Only a caller without DAC bypass gets `EACCES`: root's, or either DAC capability, would see an
/// empty directory. Callers therefore run in a fixture [`crate::test_child::run_fixture`] started
/// without it, and the precondition is asserted.
#[cfg(unix)]
pub(crate) fn locked_then_open() -> (tempfile::TempDir, Locked, PathBuf) {
    let root = crate::test_child::fixture_scratch_tempdir();
    let locked = root.path().join("locked");
    let open = root.path().join("open");
    std::fs::create_dir(&locked).unwrap();
    std::fs::create_dir(&open).unwrap();
    std::fs::write(open.join("tool.exe"), b"x").unwrap();
    let locked = Locked::new(locked);
    let candidate = locked.0.join("tool.exe");
    let e = std::fs::metadata(&candidate).unwrap_err();
    assert_eq!(
        e.raw_os_error(),
        Some(libc::EACCES),
        "precondition: {candidate:?} must be denied to this caller, not {e} — did the caller \
         forget run_fixture?"
    );
    (root, locked, open)
}

/// `tool.exe` searched in `dirs` under `policy`, on the given grammar: one candidate, `tool.exe`, on
/// either.
#[cfg(unix)]
fn search_tool(dirs: &[&Path], windows: bool, policy: &ErrorPolicy) -> Result<Option<PathBuf>, Error> {
    let path_var = if windows {
        path_var_for(dirs, true)
    } else {
        std::env::join_paths(dirs).unwrap()
    };
    search(ResolveInput {
        program: Path::new("tool.exe"),
        cwd: None,
        system_dirs: &no_system_dirs,
        path_var: Some(&path_var),
        windows,
        policy,
        normalise: &as_written,
        child_drive_dir: &no_drive_dir,
        same_drive: &ascii_same_drive,
    })
}

/// The env var [`stat_errno_via_grandchild`] sets `fixture_stat_errno_probe`'s target to.
#[cfg(unix)]
const FIXTURE_STAT_TARGET_ENV: &str = "COSCA_FIXTURE_STAT_TARGET";

/// Prefix of the line the probe writes to its real stderr: `stat`'s raw errno, `0` on success.
#[cfg(unix)]
const STAT_ERRNO_PREFIX: &str = "COSCA_FIXTURE_STAT_ERRNO=";

/// Inert in an ordinary suite run. `stat`s [`FIXTURE_STAT_TARGET_ENV`] and reports the raw errno on
/// its real stderr as `STAT_ERRNO_PREFIX<n>`. A number carries no locale, unlike `strerror()` text,
/// and unlike the exit status it cannot be confused with libtest's own codes.
#[cfg(unix)]
#[skuld::test]
fn fixture_stat_errno_probe() {
    use std::io::Write as _;
    let Some(target) = std::env::var_os(FIXTURE_STAT_TARGET_ENV) else {
        return; // picked up by an ordinary suite run — deliberately inert
    };
    if !crate::test_child::is_fixture_reexec() {
        return;
    }
    let errno = std::fs::metadata(&target)
        .err()
        .map_or(0, |e| e.raw_os_error().unwrap_or(-1));
    writeln!(std::io::stderr(), "{STAT_ERRNO_PREFIX}{errno}").expect("report the errno");
}

/// Re-execs [`fixture_stat_errno_probe`] against `target` in a fresh child, a real `execve` rather
/// than this thread's own `stat`, and returns the errno it saw (`None` on success). Panics unless
/// the probe passed its gate and reported.
#[cfg(unix)]
fn stat_errno_via_grandchild(target: &Path) -> Option<i32> {
    let child = crate::test_spawn::spawn(
        crate::test_child::fixture_command(crate::test_child::fixture_path!(fixture_stat_errno_probe))
            .env(FIXTURE_STAT_TARGET_ENV, target),
    )
    .expect("spawn the stat probe");
    let output = child.wait_with_output().expect("wait for the stat probe");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && stderr.contains(crate::test_child::FIXTURE_GATE_PASSED_LINE),
        "the stat probe did not run: {output:?}"
    );
    let errno: i32 = stderr
        .lines()
        .find_map(|l| l.strip_prefix(STAT_ERRNO_PREFIX))
        .unwrap_or_else(|| panic!("the stat probe reported no errno: {stderr}"))
        .parse()
        .expect("the reported errno is a number");
    (errno != 0).then_some(errno)
}

/// The default policy stops at an entry it cannot examine, though a later entry holds the program.
/// Uid-independent (`ELOOP`).
///
/// Mutant: the entry is passed over.
#[cfg(unix)]
#[skuld::test]
fn stop_ends_at_unexaminable_entry() {
    let (_root, looping, open) = loop_then_open();
    for windows in [false, true] {
        let got = search_tool(&[&looping, &open], windows, &ErrorPolicy::STOP);
        assert_unexamined(got, libc::ELOOP, &[&looping, &looping.join("tool.exe")]);
    }
}

/// The `EACCES` twin of [`stop_ends_at_unexaminable_entry`]. Runs in a re-exec, as a caller with no
/// DAC bypass.
#[cfg(unix)]
#[skuld::test]
fn stop_ends_at_denied_entry() {
    crate::test_child::run_fixture(crate::test_child::fixture_path!(fixture_stop_ends_at_denied_entry));
}

/// The child half of [`stop_ends_at_denied_entry`]; inert unless [`crate::test_child::run_fixture`]
/// started it.
#[cfg(unix)]
#[skuld::test]
fn fixture_stop_ends_at_denied_entry() {
    if !crate::test_child::is_fixture_reexec() {
        return; // picked up by an ordinary suite run — deliberately inert
    }
    let (_root, locked, open) = locked_then_open();
    for windows in [false, true] {
        let got = search_tool(&[&locked.0, &open], windows, &ErrorPolicy::STOP);
        assert_unexamined(got, libc::EACCES, &[&locked.0, &locked.0.join("tool.exe")]);
    }
}

/// Mutant: a passed-over entry still stops the search.
#[cfg(unix)]
#[skuld::test]
fn pass_over_any_finds_later() {
    let (_root, looping, open) = loop_then_open();
    for windows in [false, true] {
        let got = search_tool(&[&looping, &open], windows, &ErrorPolicy::PASS_OVER_ANY);
        assert_eq!(got.unwrap(), Some(open.join("tool.exe")), "windows: {windows}");
    }
}

/// `PASS_OVER_DENIED` passes over the host's denied code. Runs in a re-exec, as a caller with no DAC
/// bypass.
///
/// Mutant: `PASS_OVER_DENIED` holds another code.
#[cfg(unix)]
#[skuld::test]
fn pass_over_denied_finds_later() {
    crate::test_child::run_fixture(crate::test_child::fixture_path!(fixture_pass_over_denied_finds_later));
}

/// The child half of [`pass_over_denied_finds_later`].
#[cfg(unix)]
#[skuld::test]
fn fixture_pass_over_denied_finds_later() {
    if !crate::test_child::is_fixture_reexec() {
        return; // picked up by an ordinary suite run — deliberately inert
    }
    let (_root, locked, open) = locked_then_open();
    for windows in [false, true] {
        let got = search_tool(&[&locked.0, &open], windows, &ErrorPolicy::PASS_OVER_DENIED);
        assert_eq!(got.unwrap(), Some(open.join("tool.exe")), "windows: {windows}");
    }
}

/// Under `Absent`, a search that passed over an entry and found nothing is a miss.
///
/// Mutant: the passed-over error ends the search whatever the miss.
#[cfg(unix)]
#[skuld::test]
fn pass_over_any_then_absent() {
    let (_root, looping, _open) = loop_then_open();
    for windows in [false, true] {
        let got = search_tool(&[&looping], windows, &ErrorPolicy::PASS_OVER_ANY);
        assert_eq!(got.unwrap(), None, "windows: {windows}");
    }
}

/// Under `FirstError`, a search that passed over two entries and found nothing ends with the first
/// one's error. Both entries are under the locked directory, so neither can be searched. Runs in a
/// re-exec, as a caller with no DAC bypass.
///
/// Mutants: the search answers `Ok(None)` whatever the miss; the last passed-over entry is reported.
#[cfg(unix)]
#[skuld::test]
fn pass_over_denied_then_first_error() {
    crate::test_child::run_fixture(crate::test_child::fixture_path!(
        fixture_pass_over_denied_then_first_error
    ));
}

/// The child half of [`pass_over_denied_then_first_error`].
#[cfg(unix)]
#[skuld::test]
fn fixture_pass_over_denied_then_first_error() {
    if !crate::test_child::is_fixture_reexec() {
        return; // picked up by an ordinary suite run — deliberately inert
    }
    let (_root, locked, open) = locked_then_open();
    let (first, second) = (locked.0.join("a"), locked.0.join("b"));
    let denied = std::fs::metadata(second.join("tool.exe")).unwrap_err();
    assert_eq!(denied.raw_os_error(), Some(libc::EACCES), "precondition: {denied}");
    let empty = open.join("empty");
    std::fs::create_dir(&empty).unwrap();
    for windows in [false, true] {
        let got = search_tool(&[&first, &second, &empty], windows, &ErrorPolicy::PASS_OVER_DENIED);
        let report = assert_unexamined(got, libc::EACCES, &[&first, &first.join("tool.exe")]);
        assert!(report.contains("no later entry holds the program"), "{report}");
        assert!(!report.contains(&format!("{second:?}")), "{report}");
    }
}

/// A code the policy does not list stops the search as the default does.
///
/// Mutant: any code is passed over.
#[cfg(unix)]
#[skuld::test]
fn pass_over_unlisted_code_stops() {
    let (_root, looping, open) = loop_then_open();
    for windows in [false, true] {
        let got = search_tool(&[&looping, &open], windows, &ErrorPolicy::pass_over([libc::EACCES]));
        assert_unexamined(got, libc::ELOOP, &[&looping, &looping.join("tool.exe")]);
    }
}

/// A POSIX search stops at an entry that is denied to the caller, with `PermissionDenied`, though
/// the entry after it holds the program. Runs in a re-exec, as a caller
/// with no DAC bypass.
///
/// Mutant: the denied entry is skipped with a warning.
#[cfg(unix)]
#[skuld::test]
fn a_denied_entry_stops_a_posix_search_with_permission_denied() {
    crate::test_child::run_fixture(crate::test_child::fixture_path!(
        fixture_a_denied_entry_stops_a_posix_search_with_permission_denied
    ));
}

/// The child half of [`a_denied_entry_stops_a_posix_search_with_permission_denied`].
#[cfg(unix)]
#[skuld::test]
fn fixture_a_denied_entry_stops_a_posix_search_with_permission_denied() {
    if !crate::test_child::is_fixture_reexec() {
        return; // picked up by an ordinary suite run — deliberately inert
    }
    let (_root, locked, open) = locked_then_open();
    let path = std::env::join_paths([&locked.0, &open]).unwrap();
    match find(
        OsStr::new("tool.exe"),
        None,
        &env_of([("PATH", &path)]),
        &ErrorPolicy::STOP,
    ) {
        Err(e @ Error::Io(_)) => {
            assert_eq!(crate::error::first_os_code(&e), Some(libc::EACCES), "{e}");
            let Error::Io(io) = &e else { unreachable!() };
            assert_eq!(io.kind(), std::io::ErrorKind::PermissionDenied, "{e}");
        }
        other => panic!("a denied entry must stop the search: {other:?}"),
    }
}

/// A located name in a directory the caller cannot search is the directory's `PermissionDenied`, not
/// the program's `NotFound`. Runs in a re-exec, as a caller with no DAC bypass.
///
/// Mutant: a denied probe of the located name is a miss.
#[cfg(unix)]
#[skuld::test]
fn a_directory_that_cannot_be_searched_is_permission_denied_for_a_located_name() {
    crate::test_child::run_fixture(crate::test_child::fixture_path!(
        fixture_a_directory_that_cannot_be_searched_is_permission_denied_for_a_located_name
    ));
}

/// The child half of [`a_directory_that_cannot_be_searched_is_permission_denied_for_a_located_name`].
#[cfg(unix)]
#[skuld::test]
fn fixture_a_directory_that_cannot_be_searched_is_permission_denied_for_a_located_name() {
    if !crate::test_child::is_fixture_reexec() {
        return; // picked up by an ordinary suite run — deliberately inert
    }
    let (_root, locked, _open) = locked_then_open();
    match find(
        OsStr::new("./tool.exe"),
        Some(&locked.0),
        &Env::new(),
        &ErrorPolicy::STOP,
    ) {
        Err(Error::Io(e)) => assert_eq!(e.raw_os_error(), Some(libc::EACCES), "{e:?}"),
        other => panic!("a directory that cannot be searched must be the error: {other:?}"),
    }
}

/// An `execve` from the fixture must not give DAC bypass back. `test_privilege` sets
/// `no_new_privs` for exactly that: without it, a uid-0 `execve` regains the capabilities from the
/// bounding set (`capabilities(7)`, set-user-ID-root compatibility). The driver needs a DAC bypass
/// for there to be anything to drop, root or not; see [`crate::test_privilege::assert_holds_dac_bypass`].
#[cfg(unix)]
// `labels = []` drops the module's `ROOT` default, so the `root` fixture's own label selects this test.
#[skuld::test(labels = [])]
fn a_denied_candidate_is_denied_by_an_exec_child(#[fixture(root)] _group: &Group) {
    crate::test_privilege::assert_holds_dac_bypass();
    crate::test_child::run_fixture(crate::test_child::fixture_path!(
        fixture_a_denied_candidate_is_denied_by_an_exec_child
    ));
}

/// The child half of [`a_denied_candidate_is_denied_by_an_exec_child`]: an exec'd probe must be
/// denied too.
#[cfg(unix)]
#[skuld::test]
fn fixture_a_denied_candidate_is_denied_by_an_exec_child() {
    if !crate::test_child::is_fixture_reexec() {
        return; // picked up by an ordinary suite run — deliberately inert
    }
    let (_root, locked, open) = locked_then_open();
    assert_eq!(
        stat_errno_via_grandchild(&open.join("tool.exe")),
        None,
        "positive control: an exec'd child must reach the unlocked directory, or a denial below \
         proves nothing"
    );
    let errno = stat_errno_via_grandchild(&locked.0.join("tool.exe"));
    assert_eq!(
        errno,
        Some(libc::EACCES),
        "an exec'd child must not regain access this process was denied"
    );
}

/// Which metadata errors are a definite "not here": absence, a non-directory in the path, or no
/// such drive. A denied or failed check is not.
#[skuld::test]
fn only_definite_misses_count_as_absent() {
    #[cfg(windows)]
    let cases = [
        (2, true),
        (3, true),
        (15, true),
        (123, true),
        (161, true),
        (267, true),
        (5, false),
        (21, false),
        // Unreachable share: std calls it `NotFound`, but it may only be unreachable for now.
        (53, false),
        (67, false),
    ];
    #[cfg(unix)]
    let cases = [
        (libc::ENOENT, true),
        (libc::ENOTDIR, true),
        (libc::EACCES, false),
        (libc::EIO, false),
    ];
    for (code, want) in cases {
        let e = std::io::Error::from_raw_os_error(code);
        assert_eq!(is_absence(&e), want, "{e}");
    }
}

/// A Windows base must be fully qualified: the caller completes it as Win32 does. A relative one is
/// a contract violation, reported in debug at the call boundary and in release where it is used.
#[skuld::test]
#[should_panic(expected = "must be fully qualified")]
fn a_relative_windows_base_is_a_contract_violation() {
    _ = search(ResolveInput {
        program: Path::new(r"sub\tool.exe"),
        cwd: Some(Path::new("rel")),
        system_dirs: &no_system_dirs,
        path_var: None,
        windows: true,
        policy: &ErrorPolicy::STOP,
        normalise: &as_written,
        child_drive_dir: &no_drive_dir,
        same_drive: &ascii_same_drive,
    });
}

/// A candidate made verbatim by its base, not by the caller, is normalised as Win32 completes a
/// relative name against a verbatim cwd, and the normalised path is the one probed and returned.
#[skuld::test]
fn a_candidate_made_verbatim_by_its_base_is_normalised() {
    let dir = tempfile::tempdir().unwrap();
    let tool = dir.path().join("tool.exe");
    std::fs::write(&tool, b"x").unwrap();
    let seen = std::cell::RefCell::new(Vec::new());
    let normalise = |p: &Path| {
        seen.borrow_mut().push(p.to_path_buf());
        Ok(tool.clone())
    };
    let got = search(ResolveInput {
        program: Path::new(r"sub.\tool.exe"),
        cwd: Some(Path::new(r"\\?\C:\d")),
        system_dirs: &no_system_dirs,
        path_var: None,
        windows: true,
        policy: &ErrorPolicy::STOP,
        normalise: &normalise,
        child_drive_dir: &no_drive_dir,
        same_drive: &ascii_same_drive,
    });
    assert_eq!(got.unwrap().unwrap(), tool);
    assert_eq!(*seen.borrow(), [PathBuf::from(r"\\?\C:\d\sub.\tool.exe")]);
}

/// A name made verbatim by its base is joined as written, `..` included, so `normalise` collapses
/// it with Win32's floor rather than std's: past a verbatim share, not at it.
#[skuld::test]
fn a_candidate_made_verbatim_by_its_base_is_joined_as_written() {
    let seen = std::cell::RefCell::new(Vec::new());
    let normalise = |p: &Path| {
        seen.borrow_mut().push(p.to_path_buf());
        Ok(p.to_path_buf())
    };
    _ = search(ResolveInput {
        program: Path::new(r"..\..\..\t.exe"),
        cwd: Some(Path::new(r"\\?\UNC\srv\shr\d")),
        system_dirs: &no_system_dirs,
        path_var: None,
        windows: true,
        policy: &ErrorPolicy::STOP,
        normalise: &normalise,
        child_drive_dir: &no_drive_dir,
        same_drive: &ascii_same_drive,
    });
    assert_eq!(*seen.borrow(), [PathBuf::from(r"\\?\UNC\srv\shr\d\..\..\..\t.exe")]);
}

/// A rooted name on a verbatim or device base is refused: Win32 completes it off the base's volume
/// (`\\t.exe`, measured).
///
/// Mutant: only a verbatim base is refused, and the name is joined onto a device base's volume.
#[skuld::test]
fn a_rooted_name_on_a_verbatim_or_device_base_is_refused() {
    let never = |p: &Path| -> std::io::Result<PathBuf> { panic!("{p:?} must not be probed") };
    for cwd in [
        r"\\?\UNC\srv\shr\d",
        r"\\?\C:\d",
        r"\\.\UNC\srv\shr\d",
        r"\\.\C:\d",
        "//./C:/d",
        "//?/C:/d",
    ] {
        let got = check_base(&ResolveInput {
            program: Path::new(r"\t.exe"),
            cwd: Some(Path::new(cwd)),
            system_dirs: &no_system_dirs,
            path_var: None,
            windows: true,
            policy: &ErrorPolicy::STOP,
            normalise: &never,
            child_drive_dir: &no_drive_dir,
            same_drive: &ascii_same_drive,
        });
        match got {
            Err(Error::Io(e)) => assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput, "{cwd:?}: {e}"),
            other => panic!("{cwd:?}: must be refused, got {other:?}"),
        }
    }
}

/// A name written verbatim, or joined onto a plain base, is probed as it stands.
#[skuld::test]
fn only_a_verbatim_base_makes_a_candidate_normalised() {
    let never = |p: &Path| -> std::io::Result<PathBuf> { panic!("{p:?} must not be normalised") };
    for (program, cwd) in [
        (r"\\?\C:\d\sub.\tool.exe", None),
        (r"sub.\tool.exe", Some(Path::new(r"C:\d"))),
    ] {
        let got = search(ResolveInput {
            program: Path::new(program),
            cwd,
            system_dirs: &no_system_dirs,
            path_var: None,
            windows: true,
            policy: &ErrorPolicy::STOP,
            normalise: &never,
            child_drive_dir: &no_drive_dir,
            same_drive: &ascii_same_drive,
        });
        match got {
            Ok(None) => {}
            other => panic!("{program:?} must miss, got {other:?}"),
        }
    }
}

/// A verbatim `PATH` or system directory is written verbatim by whoever set it, so a candidate
/// under it is probed as written: `\\?\C:\x\bin.` is the directory `bin.`, never `bin`.
#[skuld::test]
fn a_verbatim_search_directory_is_taken_as_written() {
    let never = |p: &Path| -> std::io::Result<PathBuf> { panic!("{p:?} must not be normalised") };
    let system = [PathBuf::from(r"\\?\C:\a\..\b")];
    let system_fn = || -> Result<Vec<PathBuf>, Error> { Ok(system.to_vec()) };
    let got = search(ResolveInput {
        program: Path::new("tool"),
        cwd: None,
        system_dirs: &system_fn,
        path_var: Some(OsStr::new(r"\\?\C:\x\bin.")),
        windows: true,
        policy: &ErrorPolicy::STOP,
        normalise: &never,
        child_drive_dir: &no_drive_dir,
        same_drive: &ascii_same_drive,
    });
    match got {
        Ok(None) => {}
        other => panic!("nothing is on disk there, got {other:?}"),
    }
}

/// `UNC` marks a verbatim UNC prefix only before `\`, as NT reads it: after `UNC/` the prefix is
/// the namespace `\\?\UNC`, split on either separator as every prefix component is here, and
/// `tool.exe` is a file in it rather than a share.
#[skuld::test]
fn a_verbatim_unc_marker_needs_a_backslash() {
    assert_eq!(
        windows_prefix_len(br"\\?\UNC\srv\shr\tool.exe"),
        r"\\?\UNC\srv\shr".len()
    );
    assert_eq!(windows_prefix_len(br"\\?\UNC/srv\tool.exe"), r"\\?\UNC".len());
    assert_eq!(windows_prefix_len(br"\\?\UNC/srv"), r"\\?\UNC".len());
}

/// A made-verbatim candidate that Win32's completion turns into a share root, or a path on no
/// share, names no file: it is refused as `InvalidInput`, as `raw_executable()` refuses it, not
/// reported as a miss.
#[skuld::test]
fn a_normalised_candidate_that_names_no_file_is_refused() {
    for completed in [r"\\?\UNC\srv\t.exe", r"\\?\UNC\t.exe", r"\\?\t.exe"] {
        let normalise = |_: &Path| Ok(PathBuf::from(completed));
        let got = check_base(&ResolveInput {
            program: Path::new(r"..\..\t.exe"),
            cwd: Some(Path::new(r"\\?\UNC\srv\shr\d")),
            system_dirs: &no_system_dirs,
            path_var: None,
            windows: true,
            policy: &ErrorPolicy::STOP,
            normalise: &normalise,
            child_drive_dir: &no_drive_dir,
            same_drive: &ascii_same_drive,
        });
        match got {
            Err(Error::Io(e)) => assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput, "{completed:?}: {e}"),
            other => panic!("{completed:?} must be refused, got {other:?}"),
        }
    }
}
