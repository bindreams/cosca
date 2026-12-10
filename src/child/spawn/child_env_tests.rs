//! A Unix spawn makes its decisions about the environment from the one reading of it that it is handed.

use std::ffi::OsString;
use std::io::Read as _;
use std::os::unix::fs::PermissionsExt as _;

use crate::child::spawn::policy::SpawnPolicy;
use crate::containment::NESTED_ENV;
use crate::Containment;

/// The nesting marker, the `PATH` searched and the child's environment come from the environment the spawn
/// read, not from this process's at a later point. The reading here carries the marker and a `PATH` whose
/// one directory holds the program; this process has neither, as if another thread had changed its
/// environment after the read. The child is `Delegated` (the reading says the spawn is nested), runs the
/// program found on that `PATH`, and is given that `PATH` and the marker.
///
/// Mutants: `prepare` decides the root from this process's environment (the child is a `Session` root, not
/// `Delegated`); macOS lets std build the child's environment from this process's (the child prints this
/// process's `PATH` and no marker).
#[skuld::test]
fn every_decision_comes_from_the_environment_the_spawn_read() {
    assert!(
        std::env::var_os(NESTED_ENV).is_none(),
        "precondition: this process is not in a contained root's tree"
    );
    let dir = tempfile::tempdir().expect("tempdir");
    let tool = dir.path().join("cosca-env-once-tool");
    let script = format!("#!/bin/sh\nprintf '%s\\n%s\\n' \"$PATH\" \"${{{NESTED_ENV}-unset}}\"\n");
    std::fs::write(&tool, script).expect("write the tool");
    std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).expect("chmod the tool");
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
    cmd.args(["cosca-env-once-tool"])
        .contain_with(crate::ContainMode::Session)
        .stdout(crate::Stdio::pipe())
        .expect("set the stdout pipe");
    let kill_on_drop = cmd.kill_on_drop_flag();
    let mut child = crate::child::spawn::spawn_reported(
        &mut cmd,
        kill_on_drop,
        SpawnPolicy::SYNC,
        None,
        crate::identity::spawn_kernel(crate::identity::HostKernel),
        inherited,
    )
    .expect("spawn");
    let containment = child.containment();
    let mut out = String::new();
    child
        .stdout()
        .expect("piped stdout")
        .read_to_string(&mut out)
        .expect("read the child's output");
    assert!(child.wait().expect("wait").success(), "the tool ran: {out:?}");

    assert_eq!(
        containment,
        Containment::Delegated,
        "the reading's marker decides the root"
    );
    assert_eq!(
        out,
        format!("{}\n1\n", dir.path().display()),
        "the child is given the PATH searched and the marker"
    );
}
