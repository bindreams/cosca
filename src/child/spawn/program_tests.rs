//! [`Invocation::find`]: the file a unix launch runs, and the name the child reads.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use crate::child::spawn::invocation;
use crate::child::spawn::program::Program;
use crate::error::Error;
use crate::lookup::env::env_of;
use crate::lookup::ErrorPolicy;
use crate::test_child::{expect_io, Console};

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

/// A located name is the program as written, though this process sees no file there: the child reads it
/// after it enters its directory.
///
/// Mutants: this process looks the name up (a missing file or directory is refused); a relative one is
/// given as the base joined to it.
#[skuld::test]
fn a_located_name_is_the_program_as_written_and_is_not_looked_up() {
    let dir = tempfile::tempdir().expect("tempdir");
    let missing = dir.path().join("missing");
    let find = |program: &Path, cwd: Option<&Path>| {
        let mut cmd = crate::test_child::command(Console::Hidden);
        cmd.args([program]);
        if let Some(cwd) = cwd {
            cmd.current_dir(cwd);
        }
        let exec = invocation(&cmd)
            .and_then(|invocation| invocation.find(&crate::Env::new(), &ErrorPolicy::STOP))
            .expect("a located name is not looked up");
        PathBuf::from(&exec.program)
    };
    let relative = PathBuf::from("./tool");
    for name in [&missing, &relative] {
        for cwd in [None, Some(dir.path()), Some(missing.as_path())] {
            assert_eq!(&find(name, cwd), name, "current_dir {cwd:?}");
        }
    }
}

/// A miss is `ENOENT` itself: a spawn's caller branches on the raw errno.
///
/// Mutant: a miss is a code-less `NotFound`.
#[skuld::test]
fn a_miss_is_enoent() {
    let bin = tempfile::tempdir().expect("tempdir");
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.args(["tool"]);
    let env = env_of([("PATH", bin.path())]);
    match invocation(&cmd).and_then(|invocation| invocation.find(&env, &ErrorPolicy::STOP)) {
        Err(crate::error::Error::Io(e)) => assert_eq!(e.raw_os_error(), Some(libc::ENOENT), "{e:?}"),
        Err(other) => panic!("expected a miss, got {other:?}"),
        Ok(exec) => panic!("expected a miss, found {:?}", exec.program),
    }
}

/// A program that holds a NUL is refused by the lookup's reading of the name, whichever setter and form names
/// it: `InvalidInput`, which says so without a raw NUL.
///
/// Mutant: the reading of the name refuses no NUL (a bare name is a miss, and one with a `/` is refused as
/// any argument is, not naming the program).
#[skuld::test]
fn a_nul_in_the_program_is_refused_by_the_lookup() {
    for name in ["x.bat\0junk", "./x\0.bat", "/bin/sh\0junk"] {
        let mut argv = crate::test_child::command(Console::Hidden);
        argv.args([name]);
        let mut searched = crate::test_child::command(Console::Hidden);
        searched.executable(name).args(["x"]);
        let mut exact = crate::test_child::command(Console::Hidden);
        exact.raw_executable(name).args(["x"]);
        for (mut cmd, setter) in [(argv, "args"), (searched, "executable"), (exact, "raw_executable")] {
            match cmd.spawn() {
                Err(crate::error::Error::Io(e)) => {
                    assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput, "{setter} {name:?}: {e:?}");
                    assert_eq!(
                        e.to_string(),
                        "the program path contains an embedded NUL, so it names no file",
                        "{setter} {name:?}"
                    );
                }
                other => panic!("{setter} {name:?}: expected Io(InvalidInput), got {other:?}"),
            }
        }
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
/// (`lookup::posix::errno_of`): a stop's down its `source()` chain, a miss's `ENOENT`, `EINVAL` for a name
/// that names no file.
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
        let env = env_of(path.map(|path| ("PATH", path)));
        match invocation(&cmd).and_then(|invocation| invocation.find(&env, &ErrorPolicy::STOP)) {
            Ok(exec) => panic!("{program:?} was found: {:?}", exec.argv()),
            Err(error) => error,
        }
    };
    let stop = error_of("tool", Some(path_of(&[&looping, &open])));
    let miss = error_of("tool", Some(path_of(&[&open])));
    let refused = error_of("bin/", None);
    for (what, error, errno) in [
        ("a stop", &stop, libc::ELOOP),
        ("a miss", &miss, libc::ENOENT),
        ("a name that names no file", &refused, libc::EINVAL),
    ] {
        assert_eq!(crate::lookup::posix::errno_of(error), errno, "{what}: {error:?}");
    }
}

// A NUL in what a caller writes ----------------------------------------------------------------------

/// Where a NUL is, what puts it there, and the words that name the place.
type Field = (&'static str, fn(&mut crate::Command), &'static str);

const PROGRAM: &str = "the program path contains an embedded NUL, so it names no file";
const CWD: &str = "current_dir() contains an embedded NUL";

/// The places of a command every spawn takes, an elevated one too.
const ARGV_FIELDS: &[Field] = &[
    (
        "the program",
        |c| {
            c.args(["/bin/tr\0ue"]);
        },
        PROGRAM,
    ),
    (
        "argument 1",
        |c| {
            c.args(["/bin/true", "a\0b"]);
        },
        "argument 1 contains an embedded NUL",
    ),
    (
        "argument 2",
        |c| {
            c.args(["/bin/true", "x", "a\0b"]);
        },
        "argument 2 contains an embedded NUL",
    ),
    (
        "an environment name",
        |c| {
            c.args(["/bin/true"]).env("A\0B", "v");
        },
        "the environment key contains a NUL",
    ),
    (
        "an environment value",
        |c| {
            c.args(["/bin/true"]).env("COSCA_NUL", "a\0b");
        },
        "the environment value contains a NUL",
    ),
    (
        "current_dir",
        |c| {
            c.args(["/bin/true"]).current_dir("/a\0b");
        },
        CWD,
    ),
    // A relative program is looked for in the directory, so the search reads it.
    (
        "current_dir of a relative program",
        |c| {
            c.args(["./true"]).current_dir("/a\0b");
        },
        CWD,
    ),
];

/// The places set through what an elevated spawn refuses.
const UNELEVATED_FIELDS: &[Field] = &[
    (
        "argv[0] beside executable()",
        |c| {
            c.executable("/bin/true").args(["a\0b"]);
        },
        "argument 0 contains an embedded NUL",
    ),
    (
        "executable()",
        |c| {
            c.executable("/bin/tr\0ue").args(["true"]);
        },
        PROGRAM,
    ),
    (
        "raw_executable()",
        |c| {
            c.raw_executable("/bin/tr\0ue").args(["true"]);
        },
        PROGRAM,
    ),
    (
        "a commandline() word",
        |c| {
            c.commandline("/bin/true a\0b");
        },
        "argument 1 contains an embedded NUL",
    ),
    (
        "current_dir of a raw_executable()",
        |c| {
            c.raw_executable("true").args(["true"]).current_dir("/a\0b");
        },
        CWD,
    ),
];

#[cfg(target_os = "linux")]
const SUSPEND: crate::SuspendMode = crate::SuspendMode::HoldBeforeExec;
#[cfg(target_os = "macos")]
const SUSPEND: crate::SuspendMode = crate::SuspendMode::StartSuspended;

/// The rows of `fields`, each as a command of its own.
fn commands(fields: &'static [Field]) -> impl Iterator<Item = (&'static str, crate::Command, &'static str)> {
    fields.iter().map(|(what, set, words)| {
        let mut cmd = crate::test_child::command(Console::Hidden);
        set(&mut cmd);
        (*what, cmd, *words)
    })
}

#[track_caller]
fn assert_named(spawned: Result<(), Error>, words: &str, what: &str) {
    let error = spawned.expect_err(what);
    let io = expect_io(&error, std::io::ErrorKind::InvalidInput, what);
    assert_eq!(io.to_string(), words, "{what}");
}

/// A NUL in the program, an argument, an environment pair or `current_dir` is `InvalidInput` naming the
/// place, whether the spawn is ordinary or suspended.
///
/// Mutants: std's words for an argument; an argument's index is off by one; `current_dir` is checked after
/// the search.
#[skuld::test]
fn a_nul_is_named_by_the_spawns() {
    for (what, mut cmd, words) in commands(ARGV_FIELDS).chain(commands(UNELEVATED_FIELDS)) {
        assert_named(cmd.spawn().map(drop), words, &format!("{what}: spawn"));
    }
    for (what, mut cmd, words) in commands(ARGV_FIELDS).chain(commands(UNELEVATED_FIELDS)) {
        let spawned = cmd.spawn_suspended_with(SUSPEND);
        assert_named(spawned.map(drop), words, &format!("{what}: spawn_suspended"));
    }
}

/// As above for an elevated spawn, which names the caller's own argument and not the one in the tool's
/// command line.
///
/// Mutant: the tool's command line is built before the caller's words are checked.
#[skuld::test]
fn a_nul_is_named_by_the_elevated_spawn() {
    for (what, mut cmd, words) in commands(ARGV_FIELDS) {
        assert_named(
            cmd.elevate().spawn().map(drop),
            words,
            &format!("{what}: elevated spawn"),
        );
    }
}

/// As the two above, for the tokio spawns.
#[cfg(feature = "tokio")]
#[skuld::test]
async fn a_nul_is_named_by_the_tokio_spawns() {
    let tokio_commands = |fields: &'static [Field]| {
        fields.iter().map(|(what, set, words)| {
            let mut cmd = crate::test_child::tokio_command(Console::Hidden);
            set(cmd.as_sync_mut());
            (*what, cmd, *words)
        })
    };
    for (what, mut cmd, words) in tokio_commands(ARGV_FIELDS).chain(tokio_commands(UNELEVATED_FIELDS)) {
        let spawned = cmd.spawn().await;
        assert_named(spawned.map(drop), words, &format!("{what}: tokio spawn"));
    }
    for (what, mut cmd, words) in tokio_commands(ARGV_FIELDS).chain(tokio_commands(UNELEVATED_FIELDS)) {
        let spawned = cmd.spawn_suspended_with(SUSPEND).await;
        assert_named(spawned.map(drop), words, &format!("{what}: tokio spawn_suspended"));
    }
    for (what, mut cmd, words) in tokio_commands(ARGV_FIELDS) {
        let spawned = cmd.elevate().spawn().await;
        assert_named(spawned.map(drop), words, &format!("{what}: tokio elevated spawn"));
    }
}

/// An entry of the exec's environment that no caller wrote as a pair, such as `sudo`'s `SUDO_ASKPASS`, is
/// named by its name.
///
/// Mutant: std's words for an environment entry.
#[skuld::test]
fn a_nul_in_an_entry_of_the_execs_environment_names_the_entry() {
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.args(["/bin/true"]);
    let exec = invocation(&cmd)
        .and_then(|invocation| invocation.find(&crate::Env::new(), &ErrorPolicy::STOP))
        .expect("/bin/true is there");
    let made = Program::of(&exec, &env_of([("SUDO_ASKPASS", "/a\0b")]));
    assert_named(
        made.map(drop),
        "the environment entry \"SUDO_ASKPASS\" contains an embedded NUL",
        "an entry",
    );
}
