//! A Unix spawn makes its decisions about the environment from the one reading of it that it is handed.

use std::io::Read as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use crate::child::spawn::policy::SpawnPolicy;
use crate::containment::{Nesting, NESTED_ENV};
use crate::lookup::env::env_of;
use crate::{Containment, Env};

const TOOL: &str = "cosca-env-once-tool";

/// Writes the tool into `dir`: a script that prints the shell words `printed`, one per line.
fn write_tool(dir: &Path, printed: &str) {
    let tool = dir.join(TOOL);
    let script = format!("#!/bin/sh\nprintf '%s\\n' {printed}\n");
    // A `fork` while the script's writable descriptor is open leaves the forked child holding it until it
    // execs, and `execve` of the script then fails with `ETXTBSY`. The lock is not reentrant: it is dropped
    // before the spawn.
    let _guard = crate::child::spawn::spawn_lock();
    std::fs::write(&tool, script).expect("write the tool");
    std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).expect("chmod the tool");
}

/// Runs `cmd` over `inherited`, and returns its containment and output.
fn run_tool(cmd: &mut crate::Command, inherited: Env) -> (Containment, String) {
    cmd.stdout(crate::Stdio::pipe()).expect("set the stdout pipe");
    let mut fds = std::mem::take(cmd.fds_mut());
    let mut child = crate::child::spawn::unix::spawn_reported(
        cmd,
        &mut fds,
        crate::child::spawn::program::Invocation::of(cmd),
        SpawnPolicy::SYNC,
        crate::identity::spawn_kernel(crate::identity::HostKernel),
        inherited,
        crate::child::spawn::unix::Ordinary,
    )
    .map(|(child, ())| child)
    .expect("spawn");
    let containment = child.containment();
    let mut out = String::new();
    child
        .stdout()
        .expect("piped stdout")
        .read_to_string(&mut out)
        .expect("read the child's output");
    assert!(child.wait().expect("wait").success(), "the tool ran: {out:?}");
    (containment, out)
}

/// The nesting marker, the `PATH` searched and the child's environment come from the environment the spawn
/// read, not from this process's at a later point. The reading handed in differs from this process's
/// environment, as if another thread had changed it after the read.
///
/// Mutants: `prepare` decides the root from this process's environment (the child is a root, not
/// `Delegated`); the child gets this process's environment in place of the reading (it prints this
/// process's `PATH` and no marker); the reading is layered over this process's environment (the child
/// prints this process's `HOME`).
#[skuld::test]
fn every_decision_comes_from_the_environment_the_spawn_read() {
    assert!(
        std::env::var_os(NESTED_ENV).is_none(),
        "precondition: this process is not in a contained root's tree"
    );
    assert!(
        std::env::var_os("HOME").is_some(),
        "precondition: this process has a HOME, which the reading lacks"
    );
    let dir = tempfile::tempdir().expect("tempdir");
    write_tool(
        dir.path(),
        &format!("\"$PATH\" \"${{{NESTED_ENV}-unset}}\" \"${{HOME-unset}}\""),
    );
    assert_ne!(
        std::env::var_os("PATH").as_deref(),
        Some(dir.path().as_os_str()),
        "precondition: this process's PATH is not the one the spawn is handed"
    );

    let inherited = env_of([("PATH", dir.path().as_os_str()), (NESTED_ENV, "1".as_ref())]);
    let mut cmd = crate::test_child::command(crate::test_child::Console::Hidden);
    cmd.args([TOOL]).contain_with(crate::ContainMode::BestEffort);
    let (containment, out) = run_tool(&mut cmd, inherited);

    assert_eq!(
        containment,
        Containment::Delegated,
        "the reading's marker decides the root"
    );
    assert_eq!(
        out,
        format!("{}\n1\nunset\n", dir.path().display()),
        "the child is given the PATH searched and the marker, and nothing the reading lacks"
    );
}

/// A child gets the reading with only the names its command gives changed, and every other entry in its
/// place, those of a name carried twice included, so it reads the first. A set name is changed where it is
/// first and its later entries go; a removed one goes whole.
///
/// Mutants: a change merges every duplicated name, or sorts the list; a set keeps the later entries; a
/// removal takes the first entry only.
#[skuld::test]
fn a_child_gets_every_entry_its_command_does_not_name() {
    let inherited = [("Z", "1"), ("COSCA_TWICE", "b"), ("A", "2"), ("COSCA_TWICE", "a")];
    type Change = fn(&mut crate::Command);
    let cases: [(&str, Change, &str); 6] = [
        ("nothing", |_| {}, "Z=1\nCOSCA_TWICE=b\nA=2\nCOSCA_TWICE=a\n"),
        (
            "another name set",
            |c| _ = c.env("A", "3"),
            "Z=1\nCOSCA_TWICE=b\nA=3\nCOSCA_TWICE=a\n",
        ),
        (
            "a new name",
            |c| _ = c.env("B", "3"),
            "B=3\nZ=1\nCOSCA_TWICE=b\nA=2\nCOSCA_TWICE=a\n",
        ),
        (
            "the name set",
            |c| _ = c.env("COSCA_TWICE", "c"),
            "Z=1\nCOSCA_TWICE=c\nA=2\n",
        ),
        ("the name removed", |c| _ = c.env_remove("COSCA_TWICE"), "Z=1\nA=2\n"),
        (
            "the marker added",
            |c| _ = c.contain_with(crate::ContainMode::Session),
            "Z=1\nCOSCA_TWICE=b\nA=2\nCOSCA_TWICE=a\n__COSCA_GROUP_ROOT=1\n",
        ),
    ];
    for (what, change, want) in cases {
        let mut cmd = crate::test_child::command(crate::test_child::Console::Hidden);
        cmd.args(["/usr/bin/env"]);
        change(&mut cmd);
        let (_, out) = run_tool(&mut cmd, env_of(inherited));
        assert_eq!(out, want, "{what}");
    }
}

/// The calls apply in the order they were made, then the marker: `env_clear` drops what was inherited and
/// set before it, and the marker of a contained spawn, root or nested, survives it. The child of an opaque
/// one loses an inherited marker. An uncontained spawn's child has what the calls leave.
///
/// Mutants: the marker is set before the calls; `Clear` is ignored; an opaque spawn keeps the marker; a
/// nested one that marks leaves it cleared; an uncontained one sets it again.
#[skuld::test]
fn the_calls_apply_in_order_and_then_the_marker() {
    let uncontained = || crate::test_child::command(crate::test_child::Console::Hidden);
    let contained = |mode, nesting| {
        let mut cmd = uncontained();
        cmd.contain_with(mode).nesting(nesting);
        cmd
    };
    let entries = |cmd: &crate::Command, inherited: Env| {
        let super::ChildEnvironment {
            env, marker_present, ..
        } = super::child_env_of(cmd, inherited);
        let env: Vec<_> = env
            .raw()
            .iter()
            .map(|(k, v)| format!("{k:?}={v:?}").replace('"', ""))
            .collect();
        (env.join(" "), marker_present)
    };
    let mut cleared = contained(crate::ContainMode::Session, Nesting::Mark);
    cleared
        .env("B", "1")
        .env_clear()
        .env("Z", "2")
        .env("A", "3")
        .env_remove("Z");
    assert_eq!(
        entries(&cleared, env_of([("I", "1")])),
        ("A=3 __COSCA_GROUP_ROOT=1".to_owned(), false)
    );
    let nested = || env_of([("Z", "1"), (NESTED_ENV, "1"), ("A", "2")]);
    for mode in [crate::ContainMode::Session, crate::ContainMode::Strongest] {
        assert_eq!(
            entries(&contained(mode, Nesting::Opaque), nested()),
            ("Z=1 A=2".to_owned(), true),
            "{mode:?}"
        );
        let mut cleared = contained(mode, Nesting::Mark);
        cleared.env_clear().env("B", "1");
        assert_eq!(
            entries(&cleared, nested()),
            ("B=1 __COSCA_GROUP_ROOT=1".to_owned(), true),
            "{mode:?}"
        );
    }
    let mut cleared = uncontained();
    cleared.env_clear().env("B", "1");
    assert_eq!(entries(&cleared, nested()), ("B=1".to_owned(), true));
}
