//! [`cosca::holders::of`] names a real process that uses a file.
//!
//! Each test asserts on the holder it looks for, never on the whole list: a virus scanner may have the file
//! open too.

#[cfg(any(windows, target_os = "linux"))]
#[path = "common/mod.rs"]
mod common;

#[cfg(any(windows, target_os = "linux"))]
use std::net::TcpStream;
#[cfg(any(windows, target_os = "linux"))]
use std::path::{Path, PathBuf};

#[cfg(windows)]
use common::spawn_blocker;
#[cfg(any(windows, target_os = "linux"))]
use common::{kill_release_reap, spawn_control, testbin};
#[cfg(any(windows, target_os = "linux"))]
use cosca::holders::Holder;

/// A file in a directory of its own, which goes with the returned guard.
#[cfg(any(windows, target_os = "linux"))]
fn file() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let path = dir.path().join("held");
    std::fs::write(&path, b"held").expect("write the file");
    (dir, path)
}

/// A child that has `path` open when this returns; `extra` follows the path in its arguments.
#[cfg(any(windows, target_os = "linux"))]
fn hold_file(path: &Path, extra: &[&str]) -> (cosca::Child, TcpStream) {
    let path = path.to_str().expect("a UTF-8 temporary path");
    spawn_control("hold-file", &[&["R", path], extra].concat(), false)
}

/// The holder of `path` that has pid `pid`.
#[cfg(any(windows, target_os = "linux"))]
#[track_caller]
fn holder(path: &Path, pid: u32) -> Option<Holder> {
    let report = cosca::holders::of(path).expect("ask who uses the file");
    report.holders().iter().find(|holder| holder.pid() == pid).cloned()
}

/// Expects the holder of `path` with `child`'s pid to have `child`'s identity too, and returns it.
#[cfg(any(windows, target_os = "linux"))]
#[track_caller]
fn assert_named(path: &Path, child: &cosca::Child) -> Holder {
    let found = holder(path, child.pid()).expect("the child is named");
    let id = child.id().expect("the child's identity was read at its spawn");
    assert_eq!(found.id(), Some(id));
    found
}

/// Mutants: no holder is listed; the image is never read.
#[cfg(any(windows, target_os = "linux"))]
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
#[cfg(any(windows, target_os = "linux"))]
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
#[cfg(target_os = "linux")]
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
#[cfg(target_os = "linux")]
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
#[cfg(target_os = "linux")]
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
#[cfg(target_os = "linux")]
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
#[cfg(target_os = "linux")]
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
#[cfg(target_os = "linux")]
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

/// Mutant: drop `FILE_FLAG_BACKUP_SEMANTICS` (Windows).
#[cfg(any(windows, target_os = "linux"))]
#[skuld::test]
fn a_holder_of_a_directory_is_named() {
    let (dir, _path) = file();
    let (child, sock) = hold_file(dir.path(), &[]);

    assert_named(dir.path(), &child);
    kill_release_reap(&child, sock);
}

/// `path` with the stream `name` written, and the path that names it.
#[cfg(windows)]
fn stream(path: &Path, name: &str) -> PathBuf {
    let mut stream = path.as_os_str().to_owned();
    stream.push(format!(":{name}"));
    let stream = PathBuf::from(stream);
    std::fs::write(&stream, b"stream").expect("write the stream");
    stream
}

/// Whoever holds a stream is in the way of deleting and renaming the file.
///
/// Mutant: only the unnamed stream is asked about.
#[cfg(windows)]
#[skuld::test]
fn a_holder_of_an_alternate_stream_is_named_for_the_file() {
    let (_dir, path) = file();
    stream(&path, "first");
    let held = stream(&path, "second");
    let (child, sock) = hold_file(&held, &[]);

    assert_named(&path, &child);
    kill_release_reap(&child, sock);
}

/// Mutant: only the directory itself is asked about.
#[cfg(windows)]
#[skuld::test]
fn a_holder_of_a_directorys_stream_is_named_for_the_directory() {
    let (dir, _path) = file();
    let held = stream(dir.path(), "stream");
    let (child, sock) = hold_file(&held, &[]);

    assert_named(dir.path(), &child);
    kill_release_reap(&child, sock);
}

/// Who holds the rest of the file is not in the way of the stream.
///
/// Mutants: the whole file is asked about; the stream's path fails.
#[cfg(windows)]
#[skuld::test]
fn a_path_to_a_stream_asks_about_that_stream_alone() {
    let (_dir, path) = file();
    let held = stream(&path, "held");
    let other = stream(&path, "other");
    let (of_file, file_sock) = hold_file(&path, &[]);
    let (of_stream, stream_sock) = hold_file(&held, &[]);

    assert_named(&held, &of_stream);
    assert!(holder(&held, of_file.pid()).is_none(), "the file's holder");
    assert!(holder(&other, of_stream.pid()).is_none(), "another stream's holder");
    kill_release_reap(&of_file, file_sock);
    kill_release_reap(&of_stream, stream_sock);
}

/// Its holders cannot be asked for, so the answer would be short without saying so.
///
/// Mutant: a stream that does not open is skipped, whatever the error.
#[cfg(windows)]
#[skuld::test]
fn a_held_stream_marked_for_deletion_fails_the_question() {
    let (_dir, path) = file();
    let stream = stream(&path, "stream");
    let _held = std::fs::File::open(&stream).expect("hold the stream");
    std::fs::remove_file(&stream).expect("mark the stream for deletion");

    let error = cosca::holders::of(&path).expect_err("one stream cannot be asked about");

    assert!(matches!(error, cosca::error::Error::Io(_)), "{error:?}");
    let code = cosca::error::first_os_code(&error);
    assert_eq!(code, Some(windows::Win32::Foundation::ERROR_ACCESS_DENIED.0 as i32));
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

/// No mutant in cosca: this pins the documented difference from Linux. It fails if Windows stops naming the
/// processes that run a file, and then the docs are wrong.
#[cfg(windows)]
#[skuld::test]
fn a_program_that_is_running_is_named() {
    let (child, sock) = spawn_blocker();

    assert_named(Path::new(testbin()), &child);
    kill_release_reap(&child, sock);
}

/// Mutant: any cached answer.
#[cfg(any(windows, target_os = "linux"))]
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
#[cfg(any(windows, target_os = "linux"))]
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
#[cfg(any(windows, target_os = "linux"))]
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
    #[cfg(any(windows, target_os = "linux"))]
    common::temp_root::apply();
    let mut runner = skuld::TestRunner::new();
    runner.libtest_names();
    runner.require_known_labels();
    runner.run()
}
