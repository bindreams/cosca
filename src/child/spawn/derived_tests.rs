//! What a failed spawn of an elevated command blames: its backend, or anything else. The backend is a file the
//! test states, never a real one.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use crate::child::front_kill_tests::sudo_report;
use crate::child::spawn::policy::SpawnPolicy;
use crate::elevation::posix::PosixRewrite;
use crate::error::{first_os_code, ElevationErrorKind, Error};
use crate::identity::{spawn_kernel, HostKernel};

/// The error the spawn of `rewrite` fails with.
#[track_caller]
pub(crate) fn spawn_error(rewrite: PosixRewrite) -> Error {
    let inherited = crate::Env::from_process().expect("this process's environment");
    match super::spawn_derived(rewrite, SpawnPolicy::SYNC, spawn_kernel(HostKernel), inherited) {
        Err(failure) => failure.into(),
        Ok(child) => panic!("the spawn succeeded (child {:?})", child.pid()),
    }
}

/// The command that runs `backend` in `dir` as `sudo`.
fn through(backend: &Path, dir: &Path) -> PosixRewrite {
    let mut derived = crate::test_child::command(crate::test_child::Console::Hidden);
    derived.arg(backend).current_dir(dir);
    derived.set_elevation_report(sudo_report());
    PosixRewrite {
        derived,
        password_write: None,
        backend_path: Some(backend.to_owned()),
    }
}

/// A file in `dir` called `name`, with `body` and `mode`.
fn file(dir: &Path, name: &str, body: &str, mode: u32) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, body).expect("write the file");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).expect("chmod");
    path
}

/// A missing `current_dir` is the error, whatever the state of the backend: the child fails at its `chdir`,
/// before the exec.
///
/// Mutant: a look at the backend's file, or the errno, says whose failure it was.
#[skuld::test]
fn a_missing_current_dir_is_blamed_whatever_the_backend() {
    let dir = tempfile::tempdir().expect("tempdir");
    let missing = dir.path().join("missing");
    for backend in [
        file(dir.path(), "good", "#!/bin/sh\n", 0o755),
        file(dir.path(), "not-executable", "#!/bin/sh\n", 0o644),
        dir.path().join("absent"),
    ] {
        match spawn_error(through(&backend, &missing)) {
            Error::Io(e) => assert_eq!(e.raw_os_error(), Some(libc::ENOENT), "{backend:?}: {e:?}"),
            other => panic!("{backend:?}: expected the chdir's Io, got {other:?}"),
        }
    }
}

/// With a good `current_dir`, a backend that cannot be executed is `BackendUnavailable`, with the exec's errno as
/// the source.
///
/// Mutant: the exec's failure reaches the elevated arm as any other step's.
#[skuld::test]
fn a_backend_whose_exec_fails_is_blamed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let plain = file(dir.path(), "not-executable", "#!/bin/sh\n", 0o644);
    for (backend, errno) in [
        (plain.clone(), libc::EACCES),
        (dir.path().join("absent"), libc::ENOENT),
        (plain.join("sudo"), libc::ENOTDIR),
        (file(dir.path(), "no-format", "not a program\n", 0o755), libc::ENOEXEC),
    ] {
        match spawn_error(through(&backend, dir.path())) {
            Error::Elevation {
                kind: ElevationErrorKind::BackendUnavailable,
                detail,
                source: Some(source),
            } => {
                assert!(detail.contains(&backend.display().to_string()), "{detail}");
                assert_eq!(first_os_code(&source), Some(errno), "{backend:?}: {source:?}");
            }
            other => panic!("{backend:?}: expected BackendUnavailable, got {other:?}"),
        }
    }
}

/// An argument longer than any host's budget for an exec.
fn too_long() -> String {
    "x".repeat(8 << 20)
}

/// A command too long for the exec is `CommandTooLong`, with `E2BIG` as the source: the backend is a good one.
///
/// Mutant: every failed exec of a backend is `BackendUnavailable`.
#[skuld::test]
fn a_command_too_long_for_the_exec_is_command_too_long() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut rewrite = through(&file(dir.path(), "good", "#!/bin/sh\n", 0o755), dir.path());
    rewrite.derived.arg(too_long());
    match spawn_error(rewrite) {
        Error::Elevation {
            kind: ElevationErrorKind::CommandTooLong,
            source: Some(source),
            ..
        } => assert_eq!(first_os_code(&source), Some(libc::E2BIG), "{source:?}"),
        other => panic!("expected CommandTooLong, got {other:?}"),
    }
}

/// The command of an already elevated caller has no backend: its failed exec is the program's own error,
/// whatever the errno.
///
/// Mutant: every failed exec of an elevated command blames a backend.
#[skuld::test]
fn a_failed_exec_with_no_backend_is_the_programs() {
    let dir = tempfile::tempdir().expect("tempdir");
    let good = file(dir.path(), "good", "#!/bin/sh\n", 0o755);
    for (program, argument, errno) in [
        (dir.path().join("absent"), String::new(), libc::ENOENT),
        (good, too_long(), libc::E2BIG),
    ] {
        let mut rewrite = PosixRewrite {
            backend_path: None,
            ..through(&program, dir.path())
        };
        rewrite.derived.arg(argument);
        match spawn_error(rewrite) {
            Error::Io(e) => assert_eq!(e.raw_os_error(), Some(errno), "{e:?}"),
            other => panic!("{errno}: expected the exec's Io, got {other:?}"),
        }
    }
}
