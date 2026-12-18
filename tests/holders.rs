//! Windows: [`cosca::holders::of`] names a real process that uses a file.
//!
//! Each test asserts on the holder it looks for, never on the whole list: a virus scanner may have the file
//! open too.

#[cfg(windows)]
#[path = "common/mod.rs"]
mod common;

#[cfg(windows)]
use std::net::TcpStream;
#[cfg(windows)]
use std::path::{Path, PathBuf};

#[cfg(windows)]
use common::{kill_release_reap, spawn_blocker, spawn_control, testbin};
#[cfg(windows)]
use cosca::holders::Holder;

/// A file in a directory of its own, which goes with the returned guard.
#[cfg(windows)]
fn file() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let path = dir.path().join("held");
    std::fs::write(&path, b"held").expect("write the file");
    (dir, path)
}

/// A child that has `path` open when this returns; `extra` follows the path in its arguments.
#[cfg(windows)]
fn hold_file(path: &Path, extra: &[&str]) -> (cosca::Child, TcpStream) {
    let path = path.to_str().expect("a UTF-8 temporary path");
    spawn_control("hold-file", &[&["R", path], extra].concat(), false)
}

/// The holder of `path` that has pid `pid`.
#[cfg(windows)]
#[track_caller]
fn holder(path: &Path, pid: u32) -> Option<Holder> {
    let report = cosca::holders::of(path).expect("ask who uses the file");
    report.holders().iter().find(|holder| holder.pid() == pid).cloned()
}

/// Expects the holder of `path` with `child`'s pid to have `child`'s identity too, and returns it.
#[cfg(windows)]
#[track_caller]
fn assert_named(path: &Path, child: &cosca::Child) -> Holder {
    let found = holder(path, child.pid()).expect("the child is named");
    let id = child.id().expect("the child's identity was read at its spawn");
    assert_eq!(found.id(), Some(id));
    found
}

/// Mutants: `look` returns `NotUsing`; the image is never read.
#[cfg(windows)]
#[skuld::test]
fn a_process_that_has_the_file_open_is_named() {
    let (_dir, path) = file();
    let (child, sock) = hold_file(&path, &[]);

    let found = assert_named(&path, &child);

    let image = found.image().expect("the child's program is read");
    assert_eq!(image.file_name(), Path::new(testbin()).file_name());
    kill_release_reap(&child, sock);
}

/// Mutant: compare paths.
#[cfg(windows)]
#[skuld::test]
fn a_holder_is_found_through_a_hard_link() {
    let (dir, path) = file();
    let link = dir.path().join("link");
    std::fs::hard_link(&path, &link).expect("a hard link");
    let (child, sock) = hold_file(&path, &[]);

    assert_named(&link, &child);
    kill_release_reap(&child, sock);
}

/// Mutant: drop `FILE_FLAG_BACKUP_SEMANTICS`.
#[cfg(windows)]
#[skuld::test]
fn a_holder_of_a_directory_is_named() {
    let (dir, _path) = file();
    let (child, sock) = hold_file(dir.path(), &[]);

    assert_named(dir.path(), &child);
    kill_release_reap(&child, sock);
}

/// The usual cause of a sharing violation.
///
/// Mutant: open the target for reading data.
#[cfg(windows)]
#[skuld::test]
fn a_holder_that_shares_nothing_is_named() {
    let (_dir, path) = file();
    let (child, sock) = hold_file(&path, &["exclusive"]);

    assert_named(&path, &child);
    kill_release_reap(&child, sock);
}

/// No mutant in cosca: this pins the documented difference from Linux and macOS. It fails if Windows stops
/// naming the processes that run a file, and then the docs are wrong.
#[cfg(windows)]
#[skuld::test]
fn a_program_that_is_running_is_named() {
    let (child, sock) = spawn_blocker();

    assert_named(Path::new(testbin()), &child);
    kill_release_reap(&child, sock);
}

/// Mutant: any cached answer.
#[cfg(windows)]
#[skuld::test]
fn a_holder_that_exited_is_no_longer_named() {
    let (_dir, path) = file();
    let (child, sock) = hold_file(&path, &[]);
    let id = assert_named(&path, &child).id();

    kill_release_reap(&child, sock);

    let report = cosca::holders::of(&path).expect("ask again");
    assert!(report.holders().iter().all(|holder| holder.id() != id), "{report:?}");
}

/// Mutant: no filter for the caller.
#[cfg(windows)]
#[skuld::test]
fn the_caller_is_not_named_though_it_holds_the_file() {
    let (_dir, path) = file();
    let _own = std::fs::File::open(&path).expect("open the file here too");
    let (child, sock) = hold_file(&path, &[]);

    assert_named(&path, &child);
    assert!(holder(&path, std::process::id()).is_none());
    kill_release_reap(&child, sock);
}

/// Mutant: an empty report.
#[cfg(windows)]
#[skuld::test]
fn a_missing_file_is_not_found() {
    let (dir, _path) = file();

    let error = cosca::holders::of(dir.path().join("missing")).expect_err("there is no such file");

    let cosca::error::Error::Io(error) = error else {
        panic!("an I/O error: {error:?}");
    };
    assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
    assert!(error.raw_os_error().is_some(), "the OS's own error: {error:?}");
}

#[path = "../src/test_harness.rs"]
mod test_harness;

fn main() {
    #[cfg(windows)]
    common::temp_root::apply();
    let mut runner = skuld::TestRunner::new();
    runner.libtest_names();
    runner.require_known_labels();
    runner.run()
}
