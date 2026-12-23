//! A Unix spawn makes its decisions about the environment from the one reading of it that it is handed.

use std::ffi::OsString;
use std::io::Read as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use crate::child::spawn::policy::SpawnPolicy;
use crate::containment::NESTED_ENV;
use crate::Containment;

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
fn run_tool(cmd: &mut crate::Command, inherited: Vec<(OsString, OsString)>) -> (Containment, String) {
    cmd.stdout(crate::Stdio::pipe()).expect("set the stdout pipe");
    let kill_on_drop = cmd.get_kill_on_drop();
    let mut child = crate::child::spawn::spawn_reported(
        cmd,
        kill_on_drop,
        SpawnPolicy::SYNC,
        None,
        crate::identity::spawn_kernel(crate::identity::HostKernel),
        inherited,
        crate::child::spawn::Ordinary,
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

    let inherited = vec![
        (OsString::from("PATH"), dir.path().as_os_str().to_owned()),
        (OsString::from(NESTED_ENV), OsString::from("1")),
    ];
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

/// A child whose environment nothing changes gets the reading as it is: every entry of a name it carries
/// twice, in the reading's order. `env` prints its environment entry by entry.
///
/// Mutants: the child gets one entry per name; the list is sorted.
#[skuld::test]
fn a_child_gets_every_entry_of_a_name_the_reading_carries_twice() {
    let pair = |key: &str, value: &str| (OsString::from(key), OsString::from(value));
    let inherited = vec![
        pair("Z", "1"),
        pair("COSCA_TWICE", "b"),
        pair("A", "2"),
        pair("COSCA_TWICE", "a"),
    ];
    let mut cmd = crate::test_child::command(crate::test_child::Console::Hidden);
    cmd.args(["/usr/bin/env"]);
    let (_, out) = run_tool(&mut cmd, inherited);
    assert_eq!(out, "Z=1\nCOSCA_TWICE=b\nA=2\nCOSCA_TWICE=a\n");
}
