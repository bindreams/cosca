//! A NUL in a field the caller wrote is refused by that field's name, on every spawn route, before the spawn
//! opens, searches or prepares anything ([`ensure_deliverable`](super::ensure_deliverable)).

use crate::elevation::Auth;
use crate::error::Error;
use crate::stdio::{Fd, Stdio};
use crate::test_child::Console;

/// Where a NUL is, what puts it there, and the words that name the place.
type Field = (&'static str, fn(&mut crate::Command), &'static str);

const PROGRAM: &str = "the program path contains an embedded NUL, so it names no file";
const ARGUMENT_0: &str = "argument 0 contains an embedded NUL";
const ARGUMENT_1: &str = "argument 1 contains an embedded NUL";
const ENV_VALUE: &str = "the environment value contains a NUL";
const CWD: &str = "current_dir() contains an embedded NUL";
const ASKPASS: &str = "the Auth::Askpass program contains an embedded NUL";

/// On no `PATH`.
const NOWHERE: &str = "cosca-embedded-nul-no-such-program";

/// The places every spawn has.
const FIELDS: &[Field] = &[
    (
        "the program",
        |c| {
            c.args(["/bin/tr\0ue"]);
        },
        PROGRAM,
    ),
    (
        "a bare program",
        |c| {
            c.args(["tr\0ue"]);
        },
        PROGRAM,
    ),
    (
        "argument 1",
        |c| {
            c.args(["/bin/true", "a\0b"]);
        },
        ARGUMENT_1,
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
        "an environment name to remove",
        |c| {
            c.args(["/bin/true"]).env_remove("A\0B");
        },
        "the environment key contains a NUL",
    ),
    (
        "an environment value",
        |c| {
            c.args(["/bin/true"]).env("COSCA_NUL", "a\0b");
        },
        ENV_VALUE,
    ),
    (
        "current_dir",
        |c| {
            c.args(["/bin/true"]).current_dir("/a\0b");
        },
        CWD,
    ),
    // Before the search.
    (
        "argument 1 of a program that is nowhere",
        |c| {
            c.args([NOWHERE, "a\0b"]);
        },
        ARGUMENT_1,
    ),
    (
        "current_dir of a program that is nowhere",
        |c| {
            c.args([NOWHERE]).current_dir("/a\0b");
        },
        CWD,
    ),
    // Before the stdio.
    (
        "argument 1 of a contained command whose stdio is refused",
        |c| {
            c.args(["/bin/true", "a\0b"]).contain();
            c.stdout(Stdio::merge(Fd::STDERR)).expect("stdout");
            c.stderr(Stdio::merge(Fd::STDOUT)).expect("stderr");
        },
        ARGUMENT_1,
    ),
    // Of two, the first in the order: program, arguments, environment, directory.
    (
        "the program and argument 1",
        |c| {
            c.args(["/bin/tr\0ue", "a\0b"]);
        },
        PROGRAM,
    ),
    (
        "argument 1 and the environment",
        |c| {
            c.args(["/bin/true", "a\0b"]).env("COSCA_NUL", "a\0b");
        },
        ARGUMENT_1,
    ),
    (
        "the environment and current_dir",
        |c| {
            c.args(["/bin/true"]).env("COSCA_NUL", "a\0b").current_dir("/a\0b");
        },
        ENV_VALUE,
    ),
    // An elevated spawn refuses these shapes too; the NUL is named first.
    (
        "argv[0] beside executable()",
        |c| {
            c.executable("/bin/true").args(["a\0b"]);
        },
        ARGUMENT_0,
    ),
    (
        "argv[0] beside an executable() that is nowhere",
        |c| {
            c.executable(NOWHERE).args(["a\0b"]);
        },
        ARGUMENT_0,
    ),
    (
        "executable()",
        |c| {
            c.executable("/bin/tr\0ue").args(["true"]);
        },
        PROGRAM,
    ),
    (
        "executable() without arguments",
        |c| {
            c.executable("/bin/tr\0ue");
        },
        PROGRAM,
    ),
    (
        "raw_executable() without arguments",
        |c| {
            c.raw_executable("/bin/tr\0ue");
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
        "the program of a commandline()",
        |c| {
            c.commandline("/bin/tr\0ue x");
        },
        PROGRAM,
    ),
    (
        "a commandline() word",
        |c| {
            c.commandline("/bin/true a\0b");
        },
        ARGUMENT_1,
    ),
    (
        "word 0 of a commandline() beside executable()",
        |c| {
            c.executable("/bin/true").commandline("a\0b x");
        },
        ARGUMENT_0,
    ),
    (
        "word 1 of a commandline() beside executable()",
        |c| {
            c.executable("/bin/true").commandline("x a\0b");
        },
        ARGUMENT_1,
    ),
    (
        "executable() beside a commandline() that does not split",
        |c| {
            c.executable("/bin/tr\0ue").commandline("'x");
        },
        PROGRAM,
    ),
    (
        "the environment of a commandline() that does not split",
        |c| {
            c.commandline("/bin/true 'x").env("COSCA_NUL", "a\0b");
        },
        ENV_VALUE,
    ),
    (
        "current_dir of a raw_executable()",
        |c| {
            c.raw_executable("true").args(["true"]).current_dir("/a\0b");
        },
        CWD,
    ),
];

/// The places only an elevated spawn has.
const ELEVATED_FIELDS: &[Field] = &[
    (
        "Auth::Askpass",
        |c| {
            c.args(["/bin/true"]).elevation_auth(Auth::Askpass("/a\0b".into()));
        },
        ASKPASS,
    ),
    (
        "current_dir and Auth::Askpass",
        |c| {
            c.args(["/bin/true"])
                .current_dir("/a\0b")
                .elevation_auth(Auth::Askpass("/a\0b".into()));
        },
        CWD,
    ),
];

#[cfg(target_os = "linux")]
const SUSPEND: crate::SuspendMode = crate::SuspendMode::HoldBeforeExec;
#[cfg(target_os = "macos")]
const SUSPEND: crate::SuspendMode = crate::SuspendMode::StartSuspended;

/// Spawns a command of its own for each row, and collects every row not answered with its words.
fn assert_named(tables: [&'static [Field]; 2], mut spawn: impl FnMut(&mut crate::Command) -> Result<(), Error>) {
    let mut wrong = Vec::new();
    for (what, set, words) in tables.into_iter().flatten() {
        let mut cmd = crate::test_child::command(Console::Hidden);
        set(&mut cmd);
        wrong.extend(misnamed(what, spawn(&mut cmd), words));
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// What came back in place of `InvalidInput` in `words`.
fn misnamed(what: &str, spawned: Result<(), Error>, words: &str) -> Option<String> {
    match spawned {
        Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::InvalidInput && e.to_string() == words => None,
        Err(e) => Some(format!("{what}: {e:?}")),
        Ok(()) => Some(format!("{what}: spawned")),
    }
}

/// Mutants: the check runs after the search; an argument is left out of it.
#[skuld::test]
fn a_nul_is_named_by_the_spawn() {
    assert_named([FIELDS, &[]], |cmd| cmd.spawn().map(drop));
}

/// Mutant: the suspended spawn makes no check.
#[skuld::test]
fn a_nul_is_named_by_the_suspended_spawn() {
    assert_named([FIELDS, &[]], |cmd| cmd.spawn_suspended_with(SUSPEND).map(drop));
}

/// An elevated spawn names the caller's own argument, not the one in the tool's command line, whichever tool
/// this host has.
///
/// Mutants: the check reads the derived command, whose arguments are shifted; `Auth::Askpass` is left out; the
/// refusal of `executable()` comes before the check.
#[skuld::test]
fn a_nul_is_named_by_the_elevated_spawn() {
    assert_named([FIELDS, ELEVATED_FIELDS], |cmd| cmd.elevate().spawn().map(drop));
}

/// The blocking, suspended and elevated cases, through the tokio spawns.
#[cfg(feature = "tokio")]
#[skuld::test]
async fn a_nul_is_named_by_the_tokio_spawns() {
    let rows = |tables: [&'static [Field]; 2]| {
        tables.into_iter().flatten().map(|(what, set, words)| {
            let mut cmd = crate::test_child::tokio_command(Console::Hidden);
            set(cmd.as_sync_mut());
            (*what, cmd, *words)
        })
    };
    let mut wrong = Vec::new();
    for (what, mut cmd, words) in rows([FIELDS, &[]]) {
        let spawned = cmd.spawn().await.map(drop);
        wrong.extend(misnamed(&format!("{what}: spawn"), spawned, words));
    }
    for (what, mut cmd, words) in rows([FIELDS, &[]]) {
        let spawned = cmd.spawn_suspended_with(SUSPEND).await.map(drop);
        wrong.extend(misnamed(&format!("{what}: suspended"), spawned, words));
    }
    for (what, mut cmd, words) in rows([FIELDS, ELEVATED_FIELDS]) {
        let spawned = cmd.elevate().spawn().await.map(drop);
        wrong.extend(misnamed(&format!("{what}: elevated"), spawned, words));
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A `commandline()` that does not split has no words to check, and answers its own error.
///
/// Mutant: the spawn takes the line for one with no words.
#[skuld::test]
fn a_commandline_that_does_not_split_answers_its_own_error() {
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.commandline("/bin/true 'a\0b");
    let error = cmd.spawn().map(drop).expect_err("an unterminated quote");
    assert!(matches!(error, Error::Quote(_)), "{error:?}");
}

/// A spawn refused for what its caller wrote leaves the command its descriptors, so the caller can correct the
/// field and spawn again.
///
/// Mutant: the spawn keeps the descriptors it set apart for the check.
#[skuld::test]
fn a_refused_spawn_leaves_the_command_its_descriptors() {
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.args(["/bin/true", "a\0b"]);
    cmd.stdout(Stdio::null()).expect("stdout");
    cmd.spawn().map(drop).expect_err("a NUL in argument 1");
    assert_eq!(cmd.get_fds().map(|(fd, _)| fd).collect::<Vec<_>>(), [Fd::STDOUT]);
}
