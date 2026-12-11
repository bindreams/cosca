//! [`Invocation::find`]: the file a unix launch runs, and the name the child reads.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use crate::child::spawn::invocation;
use crate::lookup::ErrorPolicy;
use crate::test_child::Console;

/// A script in `dir` called `name` that prints `says`.
fn script(dir: &Path, name: &str, says: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, format!("#!/bin/sh\necho {says}\n")).expect("write the script");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    path
}

/// The stdout of `cmd`'s program, which must exit 0.
fn stdout_of(cmd: &mut crate::Command) -> String {
    let output = cmd.output().expect("the program runs");
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    String::from_utf8(output.stdout).expect("UTF-8")
}

/// A located name is the one file it names, whatever its mode, and the child is given it as written,
/// to read after entering its directory.
///
/// Mutants: the execute bit is checked for a located name; a relative one is given as the base
/// joined to it.
#[skuld::test]
fn a_located_file_without_the_execute_bit_is_the_program_as_written() {
    let dir = tempfile::tempdir().expect("tempdir");
    let dud = dir.path().join("tool");
    std::fs::write(&dud, b"x").expect("write");
    std::fs::set_permissions(&dud, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let find = |program: &Path, cwd: Option<&Path>| {
        let mut cmd = crate::test_child::command(Console::Hidden);
        cmd.args([program]);
        if let Some(cwd) = cwd {
            cmd.current_dir(cwd);
        }
        let exec = invocation(&cmd)
            .and_then(|invocation| invocation.find(&[], &ErrorPolicy::STOP))
            .expect("a located name that exists is found");
        PathBuf::from(&exec.program)
    };
    assert_eq!(find(&dud, None), dud);
    assert_eq!(find(Path::new("./tool"), Some(dir.path())), Path::new("./tool"));
}

/// A miss is `ENOENT` itself: a spawn's caller branches on the raw errno.
///
/// Mutant: a miss is a code-less `NotFound`.
#[skuld::test]
fn a_miss_is_enoent() {
    let bin = tempfile::tempdir().expect("tempdir");
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.args(["tool"]);
    let env = [("PATH".into(), bin.path().into())];
    match invocation(&cmd).and_then(|invocation| invocation.find(&env, &ErrorPolicy::STOP)) {
        Err(crate::error::Error::Io(e)) => assert_eq!(e.raw_os_error(), Some(libc::ENOENT), "{e:?}"),
        Err(other) => panic!("expected a miss, got {other:?}"),
        Ok(exec) => panic!("expected a miss, found {:?}", exec.program),
    }
}

const RELATIVE_CWD_MARKER: &str = "COSCA_FIXTURE_RELATIVE_LOCATED_CWD";

/// A relative located name runs from the child's directory when that directory is itself relative:
/// `./tool` with `current_dir("sub")` runs `sub/tool`. Runs in a process whose own directory is set
/// for it, so that `sub` is relative to a directory the test owns.
///
/// Mutant: the child is given the base joined to the name (`sub/./tool`), which it reads after
/// entering `sub`: `sub/sub/tool`, missing.
#[skuld::test]
fn a_relative_located_name_runs_from_the_child_directory() {
    let root = tempfile::tempdir().expect("tempdir");
    std::fs::create_dir(root.path().join("sub")).expect("mkdir");
    script(&root.path().join("sub"), "tool", "sub");
    crate::test_child::run_fixture_with_cwd(
        crate::test_child::fixture_path!(fixture_a_relative_located_name_runs_from_the_child_directory),
        root.path(),
        RELATIVE_CWD_MARKER,
    );
}

/// The child half of [`a_relative_located_name_runs_from_the_child_directory`].
#[skuld::test]
fn fixture_a_relative_located_name_runs_from_the_child_directory() {
    if crate::test_child::expected_cwd(RELATIVE_CWD_MARKER).is_none() {
        return; // picked up by an ordinary suite run: inert
    }
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.args(["./tool"])
        .current_dir("sub")
        .on_lookup_error(ErrorPolicy::PASS_OVER_ANY);
    assert_eq!(stdout_of(&mut cmd), "sub\n");
}

/// Under `PASS_OVER_DENIED` a spawn passes over a `PATH` entry denied to the caller, and runs the
/// program in the next. Runs in a re-exec, as a caller with no DAC bypass.
///
/// Mutant: the spawn searches under `STOP`, whatever the command says.
#[skuld::test]
fn a_spawn_passes_over_a_denied_entry_under_pass_over_denied() {
    crate::test_child::run_fixture(crate::test_child::fixture_path!(
        fixture_a_spawn_passes_over_a_denied_entry_under_pass_over_denied
    ));
}

/// The child half of [`a_spawn_passes_over_a_denied_entry_under_pass_over_denied`].
#[skuld::test]
fn fixture_a_spawn_passes_over_a_denied_entry_under_pass_over_denied() {
    if !crate::test_child::is_fixture_reexec() {
        return; // picked up by an ordinary suite run: inert
    }
    let (_root, locked, open) = crate::lookup::lookup_base_tests::locked_then_open();
    script(&open, "tool.exe", "open");
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.args(["tool.exe"])
        .env("PATH", std::env::join_paths([&locked.0, &open]).expect("join"))
        .on_lookup_error(ErrorPolicy::PASS_OVER_DENIED);
    assert_eq!(stdout_of(&mut cmd), "open\n");
}

/// The errno of each kind of [`Invocation::find`] error, as the elevation shim puts it on its wire
/// (`lookup::posix::errno_of`): a stop's down its `source()` chain, a located name's own, a miss's
/// `ENOENT`, `EINVAL` for a name that names no file.
///
/// Mutants: the code is read from the top error only (a stop has none); a miss or a refused name is
/// given another code.
///
/// [`Invocation::find`]: crate::child::spawn::Invocation::find
#[cfg(target_os = "linux")]
#[skuld::test]
fn the_errno_of_a_lookup_error_is_its_code_down_the_chain_or_einval() {
    use crate::lookup::posix::posix_tests::{looping_entry, path_of};
    use std::ffi::OsString;

    let root = tempfile::tempdir().unwrap();
    let looping = looping_entry(root.path());
    let open = root.path().join("open");
    std::fs::create_dir(&open).unwrap();
    let error_of = |program: &str, path: Option<OsString>| {
        let mut cmd = crate::Command::new();
        cmd.arg(program).current_dir(root.path());
        let env: Vec<(OsString, OsString)> = path.map(|path| ("PATH".into(), path)).into_iter().collect();
        match invocation(&cmd).and_then(|invocation| invocation.find(&env, &ErrorPolicy::STOP)) {
            Ok(exec) => panic!("{program:?} was found: {:?}", exec.argv()),
            Err(error) => error,
        }
    };
    let stop = error_of("tool", Some(path_of(&[&looping, &open])));
    let located = error_of("loop/tool", None);
    let miss = error_of("tool", Some(path_of(&[&open])));
    let refused = error_of("bin/", None);
    for (what, error, errno) in [
        ("a stop", &stop, libc::ELOOP),
        ("a located name's own error", &located, libc::ELOOP),
        ("a miss", &miss, libc::ENOENT),
        ("a name that names no file", &refused, libc::EINVAL),
    ] {
        assert_eq!(crate::lookup::posix::errno_of(error), errno, "{what}: {error:?}");
    }
}
