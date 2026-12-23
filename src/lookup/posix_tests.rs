//! [`find`]: the rules of the module doc, one test each.

use std::ffi::OsString;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use super::*;
use crate::lookup::env::env_of;
use crate::lookup::NameKind;

fn plant(dir: &Path, name: &str, mode: u32) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, b"x").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    path
}

pub(crate) fn path_of(dirs: &[&Path]) -> OsString {
    std::env::join_paths(dirs).unwrap()
}

/// A directory entry that cannot be examined, `ELOOP` for every uid: a symlink to itself.
pub(crate) fn looping_entry(root: &Path) -> PathBuf {
    let entry = root.join("loop");
    std::os::unix::fs::symlink("loop", &entry).unwrap();
    let e = std::fs::metadata(entry.join("tool")).unwrap_err();
    assert_eq!(
        e.raw_os_error(),
        Some(libc::ELOOP),
        "precondition: the entry cannot be examined"
    );
    entry
}

fn kind_of(result: Result<Option<Target>, Error>) -> std::io::ErrorKind {
    match result {
        Err(Error::Io(e)) => e.kind(),
        other => panic!("expected an I/O error, got {other:?}"),
    }
}

/// The first file that exists is the match, with or without the execute bit.
///
/// Mutant: a candidate is skipped when it is not executable.
#[skuld::test]
fn a_file_without_the_execute_bit_is_the_match() {
    let cwd = tempfile::tempdir().unwrap();
    let first = tempfile::tempdir().unwrap();
    let second = tempfile::tempdir().unwrap();
    let dud = plant(first.path(), "tool", 0o644);
    plant(second.path(), "tool", 0o755);
    let path = path_of(&[first.path(), second.path()]);
    assert_eq!(
        find_on("tool", Some(cwd.path()), &path).unwrap(),
        target(NameKind::Bare, dud, Some(cwd.path()))
    );
}

/// A found target says how its name named the file, as [`classify`](crate::lookup::classify) does.
///
/// Mutant: `find` fills the wrong kind.
#[skuld::test]
fn a_found_target_carries_the_kind_of_its_name() {
    let dir = tempfile::tempdir().unwrap();
    let tool = plant(dir.path(), "tool", 0o755);
    for (program, kind) in [
        (OsStr::new("tool"), NameKind::Bare),
        (OsStr::new("./tool"), NameKind::Relative),
        (tool.as_os_str(), NameKind::Absolute),
    ] {
        let found = find_on(program, Some(dir.path()), dir.path().as_os_str()).unwrap();
        assert_eq!(found.map(|target| target.kind), Some(kind), "{program:?}");
    }
}

/// A located name is the one file it names, whatever its mode.
///
/// Mutant: the execute bit is checked for a located name.
#[skuld::test]
fn a_located_file_without_the_execute_bit_is_the_match() {
    let dir = tempfile::tempdir().unwrap();
    let dud = plant(dir.path(), "tool", 0o600);
    assert_eq!(
        find_in(&dud, None, &[]).unwrap(),
        target(NameKind::Absolute, &dud, None)
    );
    assert_eq!(
        find_in("./tool", Some(dir.path()), &[]).unwrap(),
        target(NameKind::Relative, dir.path().join("./tool"), Some(dir.path()))
    );
}

/// A child with no `PATH` searches nothing: not the system's default path. `sh` is in every default
/// path.
///
/// Mutant: an unset `PATH` searches `confstr(_CS_PATH)`.
#[skuld::test]
fn an_unset_path_searches_nothing() {
    let cwd = tempfile::tempdir().unwrap();
    assert_eq!(find_in("sh", Some(cwd.path()), &[]).unwrap(), None);
}

/// An empty element is not the working directory, and a relative one is skipped: `Cargo.toml` is in
/// the working directory of every test of this package, and in the child's directory too.
///
/// Mutants: an empty or relative element is joined and probed against this process's working
/// directory; against the child's directory.
#[skuld::test]
fn empty_and_relative_path_elements_are_skipped() {
    assert!(
        Path::new("Cargo.toml").is_file(),
        "precondition: the test runs in the package root"
    );
    let cwd = tempfile::tempdir().unwrap();
    plant(cwd.path(), "Cargo.toml", 0o644);
    for path in ["", ":", ".", "./", ":.:", "../lookup-no-such-dir:."] {
        assert_eq!(
            find_on("Cargo.toml", Some(cwd.path()), OsStr::new(path)).unwrap(),
            None,
            "PATH {path:?}"
        );
    }
}

/// An entry that cannot be examined stops the search with an error that names the entry as written
/// (with or without a trailing `/`) and the candidate, and carries the OS code (`ELOOP` here, the one
/// failure no uid is exempt from) down its `source()` chain, with the cause's kind kept.
///
/// Mutants: the entry is skipped with a warning; the error is the bare OS error, which names no entry;
/// the entry named is the candidate's parent, not the element as written.
#[skuld::test]
fn an_unexaminable_entry_stops_the_search_with_an_error_naming_it() {
    let root = tempfile::tempdir().unwrap();
    let looping = looping_entry(root.path());
    let open = root.path().join("open");
    std::fs::create_dir(&open).unwrap();
    plant(&open, "tool", 0o755);
    let cause = std::fs::metadata(looping.join("tool")).unwrap_err();
    assert_eq!(
        cause.raw_os_error(),
        Some(libc::ELOOP),
        "precondition: the entry cannot be examined"
    );

    for suffix in ["", "/"] {
        let mut element = looping.clone().into_os_string();
        element.push(suffix);
        let element = PathBuf::from(element);
        let path = path_of(&[&element, &open]);
        match find_on("tool", Some(root.path()), &path) {
            Err(error @ Error::Io(_)) => {
                let Error::Io(e) = &error else { unreachable!() };
                assert_eq!(e.kind(), cause.kind(), "{error:?}");
                assert_eq!(crate::error::first_os_code(&error), Some(libc::ELOOP), "{error:?}");
                let report = crate::error::Report(&error).to_string();
                for named in [&element, &looping.join("tool")] {
                    assert!(
                        report.contains(&format!("{named:?}")),
                        "{named:?} is not named: {report}"
                    );
                }
            }
            other => panic!("the entry {element:?} must stop the search: {other:?}"),
        }
    }
}

/// A located name whose file cannot be examined has no `PATH` entry to name: the OS's own error
/// stops it, bare, with the code on the error and no cause below it, for a spawn's caller to branch on.
///
/// Mutant: a located name's error is wrapped as a searched name's is (no code on the error).
#[skuld::test]
fn an_unexaminable_located_name_keeps_the_os_error_bare() {
    let root = tempfile::tempdir().unwrap();
    looping_entry(root.path());
    match find_in("loop/tool", Some(root.path()), &[]) {
        Err(Error::Io(e)) => {
            assert_eq!(e.raw_os_error(), Some(libc::ELOOP), "{e:?}");
            assert!(std::error::Error::source(&e).is_none(), "{e:?}");
        }
        other => panic!("the located name must stop with the OS's error: {other:?}"),
    }
}

/// A definite absence goes on: a missing directory, and an entry that is a file (`ENOTDIR`).
///
/// Mutant: an absence ends the search.
#[skuld::test]
fn an_absent_or_non_directory_entry_is_skipped() {
    let root = tempfile::tempdir().unwrap();
    let missing = root.path().join("missing");
    let file = plant(root.path(), "file", 0o755);
    let open = root.path().join("open");
    std::fs::create_dir(&open).unwrap();
    let tool = plant(&open, "tool", 0o755);
    let path = path_of(&[&missing, &file, &open]);
    assert_eq!(
        find_on("tool", Some(root.path()), &path).unwrap(),
        target(NameKind::Bare, tool, Some(root.path()))
    );
}

/// A directory is not a match, and the search goes on past it.
///
/// Mutant: existence, not being a file, is the test.
#[skuld::test]
fn a_directory_is_not_a_match() {
    let cwd = tempfile::tempdir().unwrap();
    let first = tempfile::tempdir().unwrap();
    let second = tempfile::tempdir().unwrap();
    std::fs::create_dir(first.path().join("tool")).unwrap();
    let tool = plant(second.path(), "tool", 0o755);
    let path = path_of(&[first.path(), second.path()]);
    assert_eq!(
        find_on("tool", Some(cwd.path()), &path).unwrap(),
        target(NameKind::Bare, tool, Some(cwd.path()))
    );
}

/// A symlink is read through: one to nothing (dangling) and one to a directory name no file, and the
/// first existing file is the match; a symlink to a file is one.
///
/// Mutants: a dangling symlink is an error, or a match (`symlink_metadata`); a symlink to a
/// directory is a match.
#[skuld::test]
fn a_symlink_is_read_through_and_the_first_existing_file_is_the_match() {
    let cwd = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    let dirs: Vec<PathBuf> = ["dangling", "to-a-dir", "to-a-file", "real"]
        .iter()
        .map(|name| root.path().join(name))
        .collect();
    for dir in &dirs {
        std::fs::create_dir(dir).unwrap();
    }
    let a_dir = root.path().join("a-dir");
    std::fs::create_dir(&a_dir).unwrap();
    let a_file = plant(root.path(), "a-file", 0o755);
    std::os::unix::fs::symlink(root.path().join("nothing"), dirs[0].join("tool")).unwrap();
    std::os::unix::fs::symlink(&a_dir, dirs[1].join("tool")).unwrap();
    std::os::unix::fs::symlink(&a_file, dirs[2].join("tool")).unwrap();
    let real = plant(&dirs[3], "tool", 0o755);
    let all = path_of(&dirs.iter().map(PathBuf::as_path).collect::<Vec<_>>());

    // The symlink to a file is the match, not the real file after it.
    assert_eq!(
        find_on("tool", Some(cwd.path()), &all).unwrap(),
        target(NameKind::Bare, dirs[2].join("tool"), Some(cwd.path()))
    );
    // Without it, the dangling symlink and the symlink to a directory are passed over.
    let without = path_of(&[&dirs[0], &dirs[1], &dirs[3]]);
    assert_eq!(
        find_on("tool", Some(cwd.path()), &without).unwrap(),
        target(NameKind::Bare, real, Some(cwd.path()))
    );
}

/// A located name is the one entry it names, whatever the entry is: a directory or a device is the
/// match, and starting it is the launch's own error, not a miss.
///
/// Mutant: a located name must name a regular file.
#[skuld::test]
fn a_located_name_that_names_a_non_file_is_the_match() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("sub")).unwrap();
    assert_eq!(
        find_in(dir.path(), None, &[]).unwrap(),
        target(NameKind::Absolute, dir.path(), None)
    );
    assert_eq!(
        find_in("/dev/null", None, &[]).unwrap(),
        target(NameKind::Absolute, "/dev/null", None)
    );
    assert_eq!(
        find_in("./sub", Some(dir.path()), &[]).unwrap(),
        target(NameKind::Relative, dir.path().join("./sub"), Some(dir.path()))
    );
}

/// A located name is read against the child's directory; a missing one is a miss, and is not searched
/// for in `PATH`.
///
/// Mutant: a located name is searched.
#[skuld::test]
fn a_located_name_is_read_against_the_childs_directory_and_never_searched() {
    let cwd = tempfile::tempdir().unwrap();
    let bin = tempfile::tempdir().unwrap();
    std::fs::create_dir(cwd.path().join("sub")).unwrap();
    plant(&cwd.path().join("sub"), "tool", 0o755);
    plant(bin.path(), "tool", 0o755);
    let path = path_of(&[bin.path()]);

    assert_eq!(
        find_on("sub/tool", Some(cwd.path()), &path).unwrap(),
        target(NameKind::Relative, cwd.path().join("sub/tool"), Some(cwd.path()))
    );
    assert_eq!(find_on("other/tool", Some(cwd.path()), &path).unwrap(), None);
}

/// A relative directory is read against the directory this process was started in, not joined to a
/// path of it: the answer is the directory as given joined to the name.
///
/// Mutant: the relative directory is completed onto this process's directory.
#[skuld::test]
fn a_located_name_under_a_relative_directory_stays_relative() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("sub");
    std::fs::create_dir(&dir).unwrap();
    plant(&dir, "tool", 0o755);
    let relative = pathdiff_from_current(&dir);
    assert_eq!(
        find_in("./tool", Some(&relative), &[]).unwrap(),
        target(NameKind::Relative, relative.join("./tool"), Some(&relative))
    );
}

/// `dir` as a path relative to this process's directory.
fn pathdiff_from_current(dir: &Path) -> PathBuf {
    let here = std::env::current_dir().unwrap();
    let up = here.components().count() - 1;
    let mut relative: PathBuf = std::iter::repeat_n("..", up).collect();
    relative.push(dir.strip_prefix("/").unwrap());
    relative
}

/// A directory that is missing, or is not a directory, is the answer for a located name: its own
/// error, not the program's `NotFound`. A bare name and an absolute one are not read against it.
///
/// Mutant: the directory is not looked at, so a located name in it is a miss (`ENOENT` for both).
#[skuld::test]
fn a_directory_that_cannot_be_entered_is_its_own_error_for_a_located_name() {
    let root = tempfile::tempdir().unwrap();
    let file = plant(root.path(), "file", 0o755);
    let missing = root.path().join("missing");
    let bin = tempfile::tempdir().unwrap();
    let tool = plant(bin.path(), "tool", 0o755);
    let path = path_of(&[bin.path()]);

    match find_on("./tool", Some(&file), &path) {
        Err(Error::Io(e)) => assert_eq!(e.raw_os_error(), Some(libc::ENOTDIR), "{e:?}"),
        other => panic!("a file as the directory: {other:?}"),
    }
    match find_on("./tool", Some(&missing), &path) {
        Err(Error::Io(e)) => assert_eq!(e.raw_os_error(), Some(libc::ENOENT), "{e:?}"),
        other => panic!("a missing directory: {other:?}"),
    }
    // The program is found whatever the directory: the child's `chdir` reports it.
    assert_eq!(
        find_on("tool", Some(&missing), &path).unwrap(),
        target(NameKind::Bare, &tool, Some(&missing))
    );
    assert_eq!(
        find_on(&tool, Some(&missing), &path).unwrap(),
        target(NameKind::Absolute, &tool, Some(&missing))
    );
}

/// A name with a NUL, and a name that names no file, are refused before any search.
///
/// Mutant: the NUL reaches the file system, or `""` is searched.
#[skuld::test]
fn a_name_that_cannot_name_a_file_is_invalid_input() {
    let bin = tempfile::tempdir().unwrap();
    let path = path_of(&[bin.path()]);
    for name in ["to\0ol", "", ".", "..", "bin/"] {
        assert_eq!(
            kind_of(find_on(name, None, &path)),
            std::io::ErrorKind::InvalidInput,
            "{name:?}"
        );
    }
    // With nothing to probe, only the check itself can refuse the NUL.
    assert_eq!(
        kind_of(find_on("to\0ol", None, OsStr::new(""))),
        std::io::ErrorKind::InvalidInput
    );
}

/// A name that names no file is refused whatever the directory: a located one under a directory that
/// is missing, or no directory, is `InvalidInput`, not the directory's error.
///
/// Mutant: the directory is looked at before the name.
#[skuld::test]
fn a_name_that_names_no_file_is_refused_before_the_directory_is_looked_at() {
    let root = tempfile::tempdir().unwrap();
    let file = plant(root.path(), "file", 0o755);
    let missing = root.path().join("missing");
    for dir in [&missing, &file] {
        for name in ["sub/", "./", "sub/.", "sub/.."] {
            assert_eq!(
                kind_of(find_in(name, Some(dir), &[])),
                std::io::ErrorKind::InvalidInput,
                "{name:?} under {dir:?}"
            );
        }
    }
}

// find =====

/// [`lookup::find`](crate::lookup::find) for `program` over the environment `pairs`, under [`ErrorPolicy::STOP`].
fn find_in(program: impl AsRef<OsStr>, base: Option<&Path>, pairs: &[(&str, &OsStr)]) -> Result<Option<Target>, Error> {
    crate::lookup::find(
        program.as_ref(),
        base,
        &env_of(pairs.iter().copied()),
        &ErrorPolicy::STOP,
    )
}

/// [`find_in`] with one pair, `PATH` = `path`.
fn find_on(program: impl AsRef<OsStr>, base: Option<&Path>, path: &OsStr) -> Result<Option<Target>, Error> {
    find_in(program, base, &[("PATH", path)])
}

fn target(kind: NameKind, file: impl Into<PathBuf>, dir: Option<&Path>) -> Option<Target> {
    Some(Target {
        file: file.into(),
        dir: dir.map(Path::to_path_buf),
        kind,
    })
}

/// `PATH` is the first pair named exactly `PATH`: a later one, and one named `path`, are not searched.
/// A bare name's file is the absolute match, and the directory is the base as given.
///
/// Mutants: the last `PATH` pair is searched; the name is compared without case; the first pair is
/// taken whatever its name.
#[skuld::test]
fn path_is_first_exact_pair() {
    let empty = tempfile::tempdir().unwrap();
    let bin = tempfile::tempdir().unwrap();
    let base = tempfile::tempdir().unwrap();
    let tool = plant(bin.path(), "tool", 0o755);
    let (empty, bin) = (empty.path().as_os_str(), bin.path().as_os_str());
    let base = Some(base.path());

    assert_eq!(find_in("tool", base, &[("PATH", empty), ("PATH", bin)]).unwrap(), None);
    assert_eq!(find_in("tool", base, &[("path", bin)]).unwrap(), None);
    assert_eq!(
        find_in("tool", base, &[("OTHER", empty), ("PATH", bin), ("PATH", empty)]).unwrap(),
        target(NameKind::Bare, tool, base)
    );
}

/// A NUL in an environment key or value is `InvalidInput` naming the environment, before the search:
/// the program is on `PATH`, and a spawn could not hand the child that environment.
///
/// Mutant: the pairs are not checked, so the program is found.
#[skuld::test]
fn find_refuses_a_nul_in_the_environment() {
    let bin = tempfile::tempdir().unwrap();
    plant(bin.path(), "tool", 0o755);
    let bin = bin.path().as_os_str();
    for pairs in [
        [("PATH", bin), ("OT\0HER", OsStr::new("x"))],
        [("PATH", bin), ("OTHER", OsStr::new("x\0y"))],
    ] {
        match find_in("tool", None, &pairs) {
            Err(Error::Io(e)) => {
                assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput, "{pairs:?}: {e}");
                assert!(e.to_string().contains("environment"), "{pairs:?}: {e}");
            }
            other => panic!("{pairs:?}: expected Io(InvalidInput), got {other:?}"),
        }
    }
}

/// A pair whose name is empty or holds `=` after its first character is `InvalidInput` before the
/// search, though the program is on `PATH`: no child reads it as the variable named. A leading `=`
/// (`=C:`) is accepted.
///
/// Mutant: `find` does not refuse such a pair, so the program is found.
#[skuld::test]
fn find_refuses_a_pair_a_child_cannot_be_given() {
    let bin = tempfile::tempdir().unwrap();
    let tool = plant(bin.path(), "tool", 0o755);
    let bin = bin.path().as_os_str();
    for (key, value) in [("PATH=/x", "y"), ("", "y")] {
        match find_in("tool", None, &[("PATH", bin), (key, OsStr::new(value))]) {
            Err(Error::Io(e)) => assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput, "{key:?}: {e}"),
            other => panic!("{key:?}: expected Io(InvalidInput), got {other:?}"),
        }
    }
    assert_eq!(
        find_in("tool", None, &[("PATH", bin), ("=C:", OsStr::new("/c"))]).unwrap(),
        target(NameKind::Bare, tool, None)
    );
}

/// A bare name that no entry holds, and one searched with no `PATH`, are `None`.
///
/// Mutants: a miss is an error; no `PATH` searches a default path (`sh` is in every one).
#[skuld::test]
fn bare_name_miss_is_none() {
    let empty = tempfile::tempdir().unwrap();
    assert_eq!(
        find_in("tool", None, &[("PATH", empty.path().as_os_str())]).unwrap(),
        None
    );
    assert_eq!(find_in("sh", None, &[]).unwrap(), None);
}

/// A relative name with no base is the name as written, read against the directory the OS holds for
/// this process: no path of it is read. (`src/lib.rs` is in the package root, where every test of
/// this package runs.)
///
/// Mutant: the name is joined onto `std::env::current_dir`.
#[skuld::test]
fn relative_name_without_base_is_as_written() {
    assert!(
        Path::new("src/lib.rs").is_file(),
        "precondition: the test runs in the package root"
    );
    assert_eq!(
        find_in("src/lib.rs", None, &[]).unwrap(),
        target(NameKind::Relative, "src/lib.rs", None)
    );
}

/// An absolute name is itself: the base is not read, even when it is missing, and is the directory.
///
/// Mutant: the base is checked for every located name.
#[skuld::test]
fn absolute_name_does_not_read_the_base() {
    let dir = tempfile::tempdir().unwrap();
    let tool = plant(dir.path(), "tool", 0o755);
    let missing = dir.path().join("missing");
    assert_eq!(
        find_in(tool.to_str().unwrap(), Some(&missing), &[]).unwrap(),
        target(NameKind::Absolute, &tool, Some(&missing))
    );
}

/// A relative name's base that is not a directory is its own error, before any probe: `ENOTDIR` for a
/// file, `ENOENT` for nothing there, as the child's `chdir` would answer.
///
/// Mutant: the base is not looked at, so the name under it is a miss.
#[skuld::test]
fn located_name_base_not_a_directory_is_enotdir() {
    let root = tempfile::tempdir().unwrap();
    let file = plant(root.path(), "file", 0o755);
    let missing = root.path().join("missing");
    for (base, errno) in [(&file, libc::ENOTDIR), (&missing, libc::ENOENT)] {
        match find_in("./tool", Some(base), &[]) {
            Err(Error::Io(e)) => assert_eq!(e.raw_os_error(), Some(errno), "{base:?}: {e:?}"),
            other => panic!("{base:?}: expected the base's own error, got {other:?}"),
        }
    }
}

/// The search runs under the policy `find` is given: an entry that cannot be examined stops it under
/// `STOP` and is passed over under `PASS_OVER_ANY`.
///
/// Mutant: `find` searches under `STOP` whatever it is given.
#[skuld::test]
fn find_searches_under_the_policy_given() {
    let root = tempfile::tempdir().unwrap();
    let looping = looping_entry(root.path());
    let open = root.path().join("open");
    std::fs::create_dir(&open).unwrap();
    let tool = plant(&open, "tool", 0o755);
    let path = path_of(&[&looping, &open]);
    let env = env_of([("PATH", &path)]);
    let find = |policy: &ErrorPolicy| super::find(OsStr::new("tool"), None, &env, policy);

    match find(&ErrorPolicy::STOP) {
        Err(error) => assert_eq!(crate::error::first_os_code(&error), Some(libc::ELOOP), "{error:?}"),
        other => panic!("STOP must stop at the entry: {other:?}"),
    }
    assert_eq!(
        find(&ErrorPolicy::PASS_OVER_ANY).unwrap(),
        target(NameKind::Bare, tool, None)
    );
}

// A relative name in a process whose own directory has no path -----

const REMOVED_CWD_MARKER: &str = "COSCA_FIXTURE_LOOKUP_REMOVED_CWD";

/// A relative name on a relative base is the base joined to the name, and the base, both as given:
/// nothing reads this process's directory, so a process whose directory has no path (removed here)
/// finds `bin/tool` under `../other`.
///
/// Mutant: `find` completes the base onto `std::env::current_dir`. Runs in a process of its own:
/// removing the directory is process-wide.
#[skuld::test]
fn relative_name_on_relative_base_reads_no_cwd() {
    let root = tempfile::tempdir().unwrap();
    let bin = root.path().join("other").join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    plant(&bin, "tool", 0o755);
    let cwd = root.path().join("gone");
    std::fs::create_dir(&cwd).unwrap();
    crate::test_child::run_fixture_with_cwd(
        crate::test_child::fixture_path!(fixture_relative_name_on_relative_base_reads_no_cwd),
        &cwd,
        REMOVED_CWD_MARKER,
    );
}

/// The child half of [`relative_name_on_relative_base_reads_no_cwd`].
#[skuld::test]
fn fixture_relative_name_on_relative_base_reads_no_cwd() {
    let Some(cwd) = crate::test_child::expected_cwd(REMOVED_CWD_MARKER) else {
        return; // picked up by an ordinary suite run: inert
    };
    std::fs::remove_dir(&cwd).expect("remove this process's own directory");
    assert!(
        std::env::current_dir().is_err(),
        "precondition: this process's directory has no path"
    );
    let base = Path::new("../other");
    assert_eq!(
        find_in("bin/tool", Some(base), &[]).unwrap(),
        target(NameKind::Relative, "../other/bin/tool", Some(base))
    );
}

/// `\` is a filename byte, so `bin\` and `a\.` are names with a stem.
///
/// Mutant: the Windows separator set on a POSIX host.
#[skuld::test]
fn a_name_with_a_stem_is_searched() {
    let bin = tempfile::tempdir().unwrap();
    let path = path_of(&[bin.path()]);
    for name in [
        r"bin\",
        r"a\.",
        ".helper",
        "..helper",
        "tool.",
        "tool ",
        "...",
        "python3.11",
    ] {
        let want = plant(bin.path(), name, 0o755);
        assert_eq!(
            find_on(name, None, &path).unwrap(),
            target(NameKind::Bare, want, None),
            "{name:?}"
        );
    }
}

/// Only `:` splits `PATH`: a `"` and a `;` are filename bytes, so an entry in quotes is a relative path.
///
/// Mutant: a quoted entry is unquoted.
#[skuld::test]
fn quotes_in_path_are_filename_bytes() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join(r#""a;b""#);
    std::fs::create_dir(&dir).unwrap();
    let want = plant(&dir, "tool", 0o755);
    assert_eq!(
        find_on("tool", None, dir.as_os_str()).unwrap(),
        target(NameKind::Bare, want, None)
    );
    let quoted = format!("\"{}\"", root.path().display());
    plant(root.path(), "tool", 0o755);
    assert_eq!(find_on("tool", None, OsStr::new(&quoted)).unwrap(), None);
}
