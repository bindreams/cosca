//! Each test asserts on the holder it looks for, never on the whole list: another process may have the file
//! open too.

use std::net::TcpStream;
use std::path::{Path, PathBuf};

use cosca::holders::Holder;

use crate::common::{kill_release_reap, spawn_control, testbin};

/// A file in a directory of its own, which goes with the returned guard.
fn file() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let path = dir.path().join("held");
    std::fs::write(&path, b"held").expect("write the file");
    (dir, path)
}

/// A child that has `path` open when this returns; `extra` follows the path in its arguments.
fn hold_file(path: &Path, extra: &[&str]) -> (cosca::Child, TcpStream) {
    let path = path.to_str().expect("a UTF-8 temporary path");
    spawn_control("hold-file", &[&["R", path], extra].concat(), false)
}

/// The holder of `path` that has pid `pid`.
#[track_caller]
fn holder(path: &Path, pid: u32) -> Option<Holder> {
    let report = cosca::holders::of(path).expect("ask who uses the file");
    report.holders().iter().find(|holder| holder.pid() == pid).cloned()
}

/// Expects the holder of `path` with `child`'s pid to have `child`'s identity too, and returns it.
#[track_caller]
fn assert_named(path: &Path, child: &cosca::Child) -> Holder {
    let found = holder(path, child.pid()).expect("the child is named");
    let id = child.id().expect("the child's identity was read at its spawn");
    assert_eq!(found.id(), Some(id));
    found
}

/// Mutants: no holder is listed; the image is never read.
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
#[skuld::test]
fn a_holder_is_found_through_a_hard_link() {
    let (dir, path) = file();
    let link = dir.path().join("link");
    std::fs::hard_link(&path, &link).expect("a hard link");
    let (child, sock) = hold_file(&path, &[]);

    assert_named(&link, &child);
    kill_release_reap(&child, sock);
}

/// Mutant: follow no symlink.
#[skuld::test]
fn a_holder_is_found_through_a_symlink() {
    let (dir, path) = file();
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&path, &link).expect("a symlink");
    let (child, sock) = hold_file(&path, &[]);

    assert_named(&link, &child);
    kill_release_reap(&child, sock);
}

/// Mutant: ask about the `/proc` link of the descriptor and not about what it names.
#[skuld::test]
fn a_holder_of_a_fifo_is_named() {
    let (dir, _path) = file();
    let fifo = dir.path().join("fifo");
    nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRWXU).expect("a FIFO");
    let (child, sock) = hold_file(&fifo, &["read-write"]);

    assert_named(&fifo, &child);
    kill_release_reap(&child, sock);
}

/// A process that is not dumpable (after `setuid`, or `PR_SET_DUMPABLE` 0) may not read its own `fdinfo`
/// before Linux 5.14. nextest runs each test in a process of its own, so the flag stays in this one. What the
/// own `fdinfo` read gave is printed, for the oldest kernel's lane.
///
/// Mutant: the question fails on its own `fdinfo`.
#[skuld::test]
fn a_caller_that_is_not_dumpable_names_a_holder() {
    use std::os::fd::AsRawFd as _;

    let (_dir, path) = file();
    let (child, sock) = hold_file(&path, &[]);
    // SAFETY: `prctl(PR_SET_DUMPABLE)` takes integers and changes only this process's flag.
    let set = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
    assert_eq!(set, 0, "PR_SET_DUMPABLE: {}", std::io::Error::last_os_error());
    let own = std::fs::File::open(&path).expect("open the file");
    let fdinfo = std::fs::read_to_string(format!("/proc/thread-self/fdinfo/{}", own.as_raw_fd()));
    eprintln!("a process that is not dumpable reads its own fdinfo: {fdinfo:?}");

    assert_named(&path, &child);
    kill_release_reap(&child, sock);
}

/// `O_PATH` names the file and does not open it: such a descriptor can neither read nor write it.
///
/// Mutant: the flag is not looked at.
#[skuld::test]
fn a_process_that_opened_the_file_with_o_path_is_not_named() {
    let (_dir, path) = file();
    let (child, sock) = hold_file(&path, &["path-only"]);

    assert!(holder(&path, child.pid()).is_none(), "the child only names the file");
    kill_release_reap(&child, sock);
}

/// A thread's own descriptor table is shown under that thread alone.
///
/// Mutant: read the main thread's table only.
#[skuld::test]
fn a_file_opened_by_a_thread_with_its_own_table_is_named() {
    let (_dir, path) = file();
    let (child, sock) = hold_file(&path, &["own-table"]);

    assert_named(&path, &child);
    kill_release_reap(&child, sock);
}

/// The ended main thread has no table and no program.
///
/// Mutants: stop at the main thread's `EACCES`; read the program of the main thread.
#[skuld::test]
fn a_holder_whose_main_thread_ended_is_named() {
    let (_dir, path) = file();
    let (child, sock) = hold_file(&path, &["leader-exits"]);

    let found = assert_named(&path, &child);

    let image = found.image().expect("the child's program is read");
    assert_eq!(image.file_name(), Path::new(testbin()).file_name());
    // No status check: below Linux 5.17 the wait reports the ended main thread's code (#1127).
    child.kill().expect("kill");
    drop(sock);
    child.wait().expect("reap the killed child");
}

#[skuld::test]
fn a_holder_of_a_directory_is_named() {
    let (dir, _path) = file();
    let (child, sock) = hold_file(dir.path(), &[]);

    assert_named(dir.path(), &child);
    kill_release_reap(&child, sock);
}

/// Mutant: any cached answer.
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
