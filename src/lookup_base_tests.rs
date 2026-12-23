//! The `PATH` entries that cannot be examined, and what each [`ErrorPolicy`] does with them. The Windows
//! twin is `lookup_windows_tests.rs`.

use super::*;
use crate::lookup::env::env_of;
use crate::lookup::lookup_tests::assert_unexamined;
use crate::test_groups::{root, Group};

skuld::default_labels!(crate::test_harness::ROOT);

/// A `PATH` entry whose candidate cannot be checked, followed by one that holds the name.
///
/// The first entry is a symlink to itself, so `<loop>/tool.exe` is `ELOOP` for every uid: the
/// kernel's loop limit is not a DAC (discretionary access control) decision, which no capability
/// overrides. The precondition, a candidate `is_absence` cannot call absent, is asserted.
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
pub(crate) struct Locked(
    pub(crate) PathBuf,
    #[allow(dead_code, reason = "held for its drop, which restores the directory's mode")]
    crate::test_child::RestoreMode,
);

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

/// `tool.exe` searched in `dirs` under `policy`.
fn search_tool(dirs: &[&Path], policy: &ErrorPolicy) -> Result<Option<PathBuf>, Error> {
    let env = env_of([("PATH", std::env::join_paths(dirs).unwrap())]);
    Ok(find(OsStr::new("tool.exe"), None, &env, policy)?.map(|target| target.file))
}

/// The env var [`stat_errno_via_grandchild`] sets `fixture_stat_errno_probe`'s target to.
const FIXTURE_STAT_TARGET_ENV: &str = "COSCA_FIXTURE_STAT_TARGET";

/// Prefix of the line the probe writes to its real stderr: `stat`'s raw errno, `0` on success.
const STAT_ERRNO_PREFIX: &str = "COSCA_FIXTURE_STAT_ERRNO=";

/// Inert in an ordinary suite run. `stat`s [`FIXTURE_STAT_TARGET_ENV`] and reports the raw errno on
/// its real stderr as `STAT_ERRNO_PREFIX<n>`. A number carries no locale, unlike `strerror()` text,
/// and unlike the exit status it cannot be confused with libtest's own codes.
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
#[skuld::test]
fn stop_ends_at_unexaminable_entry() {
    let (_root, looping, open) = loop_then_open();
    let got = search_tool(&[&looping, &open], &ErrorPolicy::STOP);
    assert_unexamined(got, libc::ELOOP, &[&looping, &looping.join("tool.exe")]);
}

/// The `EACCES` twin of [`stop_ends_at_unexaminable_entry`]. Runs in a re-exec, as a caller with no
/// DAC bypass.
#[skuld::test]
fn stop_ends_at_denied_entry() {
    crate::test_child::run_fixture(crate::test_child::fixture_path!(fixture_stop_ends_at_denied_entry));
}

/// The child half of [`stop_ends_at_denied_entry`]; inert unless [`crate::test_child::run_fixture`]
/// started it.
#[skuld::test]
fn fixture_stop_ends_at_denied_entry() {
    if !crate::test_child::is_fixture_reexec() {
        return; // picked up by an ordinary suite run — deliberately inert
    }
    let (_root, locked, open) = locked_then_open();
    let got = search_tool(&[&locked.0, &open], &ErrorPolicy::STOP);
    assert_unexamined(got, libc::EACCES, &[&locked.0, &locked.0.join("tool.exe")]);
}

/// Mutant: a passed-over entry still stops the search.
#[skuld::test]
fn pass_over_any_finds_later() {
    let (_root, looping, open) = loop_then_open();
    let got = search_tool(&[&looping, &open], &ErrorPolicy::PASS_OVER_ANY);
    assert_eq!(got.unwrap(), Some(open.join("tool.exe")));
}

/// `PASS_OVER_DENIED` passes over the host's denied code. Runs in a re-exec, as a caller with no DAC
/// bypass.
///
/// Mutant: `PASS_OVER_DENIED` holds another code.
#[skuld::test]
fn pass_over_denied_finds_later() {
    crate::test_child::run_fixture(crate::test_child::fixture_path!(fixture_pass_over_denied_finds_later));
}

/// The child half of [`pass_over_denied_finds_later`].
#[skuld::test]
fn fixture_pass_over_denied_finds_later() {
    if !crate::test_child::is_fixture_reexec() {
        return; // picked up by an ordinary suite run — deliberately inert
    }
    let (_root, locked, open) = locked_then_open();
    let got = search_tool(&[&locked.0, &open], &ErrorPolicy::PASS_OVER_DENIED);
    assert_eq!(got.unwrap(), Some(open.join("tool.exe")));
}

/// Under `Absent`, a search that passed over an entry and found nothing is a miss.
///
/// Mutant: the passed-over error ends the search whatever the miss.
#[skuld::test]
fn pass_over_any_then_absent() {
    let (_root, looping, _open) = loop_then_open();
    let got = search_tool(&[&looping], &ErrorPolicy::PASS_OVER_ANY);
    assert_eq!(got.unwrap(), None);
}

/// Under `FirstError`, a search that passed over two entries and found nothing ends with the first
/// one's error. Both entries are under the locked directory, so neither can be searched. Runs in a
/// re-exec, as a caller with no DAC bypass.
///
/// Mutants: the search answers `Ok(None)` whatever the miss; the last passed-over entry is reported.
#[skuld::test]
fn pass_over_denied_then_first_error() {
    crate::test_child::run_fixture(crate::test_child::fixture_path!(
        fixture_pass_over_denied_then_first_error
    ));
}

/// The child half of [`pass_over_denied_then_first_error`].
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
    let got = search_tool(&[&first, &second, &empty], &ErrorPolicy::PASS_OVER_DENIED);
    let report = assert_unexamined(got, libc::EACCES, &[&first, &first.join("tool.exe")]);
    assert!(report.contains("no later entry holds the program"), "{report}");
    assert!(!report.contains(&format!("{second:?}")), "{report}");
}

/// A code the policy does not list stops the search as the default does.
///
/// Mutant: any code is passed over.
#[skuld::test]
fn pass_over_unlisted_code_stops() {
    let (_root, looping, open) = loop_then_open();
    let got = search_tool(&[&looping, &open], &ErrorPolicy::pass_over([libc::EACCES]));
    assert_unexamined(got, libc::ELOOP, &[&looping, &looping.join("tool.exe")]);
}

/// A POSIX search stops at an entry that is denied to the caller, with `PermissionDenied`, though
/// the entry after it holds the program. Runs in a re-exec, as a caller
/// with no DAC bypass.
///
/// Mutant: the denied entry is skipped with a warning.
#[skuld::test]
fn a_denied_entry_stops_a_posix_search_with_permission_denied() {
    crate::test_child::run_fixture(crate::test_child::fixture_path!(
        fixture_a_denied_entry_stops_a_posix_search_with_permission_denied
    ));
}

/// The child half of [`a_denied_entry_stops_a_posix_search_with_permission_denied`].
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
#[skuld::test]
fn a_directory_that_cannot_be_searched_is_permission_denied_for_a_located_name() {
    crate::test_child::run_fixture(crate::test_child::fixture_path!(
        fixture_a_directory_that_cannot_be_searched_is_permission_denied_for_a_located_name
    ));
}

/// The child half of [`a_directory_that_cannot_be_searched_is_permission_denied_for_a_located_name`].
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
