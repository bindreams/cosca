//! Unit tests for the batch gate: which strings it refuses, and what the refusal advises. Which
//! spellings start cmd.exe is checked against Windows by `tests/windows_batch_launch.rs`, for every kind of
//! name here but a share's.

use super::reject_batch_path;
use crate::error::Error;
#[cfg(unix)]
use crate::test_child::Console;
use std::path::Path;

/// Mutants: the extension is compared by case; the trailing dots and spaces are kept; a batch name
/// anywhere in the string is refused.
#[skuld::test]
fn a_path_is_refused_when_it_ends_in_a_batch_extension() {
    for refused in [
        r"C:\t\x.bat",
        r"C:\t\X.BAT",
        r"C:\t\x.cmd",
        r"C:\t\.bat",
        r"C:\t\x.bat.",
        // One trailing space.
        r"C:\t\x.bat ",
        r"C:\t\x.cmd. .",
        r"C:\t\x.exe.bat",
        r"C:\t\y.exe:payload.bat",
        r"C:\t\x.bat:s.cmd",
        r"\\srv\share\x.bat",
    ] {
        for path in [refused.to_string(), format!(r"\\?\{refused}")] {
            match reject_batch_path(Path::new(&path)) {
                Err(Error::Unsupported {
                    op, platform, detail, ..
                }) => {
                    assert_eq!(op, format!("running {path}"));
                    assert_eq!(platform, "windows", "{path:?}");
                    assert!(detail.contains("CVE-2024-24576"), "{path:?}: {detail}");
                }
                other => panic!("{path:?}: expected Unsupported, got {other:?}"),
            }
        }
    }
    for passed in [
        r"C:\t\x.exe",
        r"C:\t\x.bat.exe",
        r"C:\t.bat\x.exe",
        r"C:\t\batch",
        r"C:\t\bat",
        r"C:\t\x.batch",
        r"C:\t\x.bat\",
        r"C:\t\x.bat:s",
        r"C:\t\x.bat:",
        r"C:\t\x.bat::$DATA",
        r"C:\t\x.bat:y.exe",
        r"C:\t\y.exe:payload.bat:$DATA",
    ] {
        for path in [passed.to_string(), format!(r"\\?\{passed}")] {
            assert!(reject_batch_path(Path::new(&path)).is_ok(), "{path:?}");
        }
    }
}

/// `.commandline()` alone is no way out: its first token is the program, which the gate judges too.
#[skuld::test]
fn the_refusal_advises_cmd_as_the_program() {
    let Err(Error::Unsupported { detail, .. }) = reject_batch_path(Path::new(r"C:\t\x.bat")) else {
        panic!("a batch file must be refused")
    };
    assert!(
        detail.contains(r#".executable("cmd.exe") plus a .commandline()"#),
        "{detail}"
    );
}

/// Off Windows `.bat` is an ordinary suffix, and no spawn asks the gate.
///
/// Mutant: `Invocation::find` asks it on every host.
#[cfg(unix)]
#[skuld::test]
fn a_posix_host_runs_its_own_executable_named_bat() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().expect("tempdir");
    let script = dir.path().join("deploy.bat");
    // The write is serialized against every other spawn's `fork`, and the guard is dropped before
    // OUR spawn — `spawn_unelevated` takes the same lock, and a `std::sync::Mutex` is not
    // reentrant, so holding it across `spawn()` deadlocks. Scoping it to the write is what the
    // race needs anyway: `fs::write`'s descriptor is writable, and a `fork` inside that window
    // leaves the forked child holding it until it execs, during which `execve` on this script
    // returns ETXTBSY. Measured: CI's linux/amd64 lane failed exactly that way while every other
    // lane passed. Once the descriptor is closed, no later spawn can inherit it.
    {
        let _guard = crate::child::spawn::spawn_lock();
        std::fs::write(&script, "#!/bin/sh\nexit 7\n").expect("write");
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }

    let mut c = crate::test_child::command(Console::Hidden);
    c.args([script.as_os_str()]);
    let child = c.spawn().expect("a .bat this host can run must not be refused");
    assert_eq!(
        child.wait().expect("wait").code(),
        Some(7),
        "the host ran the script, so its own exit code must come back"
    );
}
