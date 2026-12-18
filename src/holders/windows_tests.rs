//! What the Windows backend decides from the kernel's answers, over a real file.

use std::io;
use std::path::Path;

use windows::core::HRESULT;
use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_NOT_SUPPORTED};

use super::super::{of_with, Holder, HolderReport};
use crate::error::{first_os_code, Error};
use crate::identity::{FakeKernel, HostKernel, Key, ListedProcess, ProcessId};
use crate::test_child::live_blocker;

const PID: u32 = 41;

/// A process list with one row: [`PID`], created at `time`.
fn listed(time: u64) -> Vec<ListedProcess> {
    vec![ListedProcess {
        id: ProcessId::from_parts_for_test(PID, Key::for_test(time)),
        creator: 4,
    }]
}

/// The one holder [`of_with`] finds over `kernel`, every answer of which it asks for.
#[track_caller]
fn the_holder(kernel: FakeKernel) -> Holder {
    let file = tempfile::NamedTempFile::new().expect("a temporary file");
    let report = of_with(&kernel, file.path()).expect("the kernel answered");
    assert!(kernel.all_rows_taken(), "a stated answer was not asked for");
    let [holder] = report.holders() else {
        panic!("one holder was stated: {report:?}");
    };
    holder.clone()
}

#[track_caller]
fn assert_unproved(holder: &Holder) {
    assert_eq!((holder.pid(), holder.id(), holder.image()), (PID, None, None));
}

/// Mutant: skip the second list.
#[skuld::test]
fn a_pid_that_changed_holder_between_the_lists_is_named_without_an_identity() {
    let kernel = FakeKernel::new()
        .on_processes(Ok(listed(1)))
        .on_file_users(Ok(vec![PID]))
        .on_processes(Ok(listed(2)));
    assert_unproved(&the_holder(kernel));
}

/// Mutant: take the id from the second list alone.
#[skuld::test]
fn a_pid_missing_from_the_first_list_is_named_without_an_identity() {
    let kernel = FakeKernel::new()
        .on_processes(Ok(Vec::new()))
        .on_file_users(Ok(vec![PID]))
        .on_processes(Ok(listed(1)));
    assert_unproved(&the_holder(kernel));
}

/// Asks over `kernel`, and expects [`Error::Io`] carrying the Win32 code `code`.
#[track_caller]
fn assert_fails_with(kernel: FakeKernel, code: u32) {
    let file = tempfile::NamedTempFile::new().expect("a temporary file");
    let error = of_with(&kernel, file.path()).expect_err("a refused question has no answer");
    assert!(matches!(error, Error::Io(_)), "{error:?}");
    assert_eq!(first_os_code(&error), Some(code as i32));
    assert!(kernel.all_rows_taken(), "a stated answer was not asked for");
}

fn refused<T>(code: u32) -> io::Result<T> {
    Err(io::Error::from_raw_os_error(code as i32))
}

/// Either list: the first and the second.
///
/// Mutant: treat the failure as an empty list.
#[skuld::test]
fn a_refused_process_list_fails_the_question() {
    let first = FakeKernel::new().on_processes(refused(ERROR_ACCESS_DENIED.0));
    assert_fails_with(first, ERROR_ACCESS_DENIED.0);

    let second = FakeKernel::new()
        .on_processes(Ok(listed(1)))
        .on_file_users(Ok(vec![PID]))
        .on_processes(refused(ERROR_ACCESS_DENIED.0));
    assert_fails_with(second, ERROR_ACCESS_DENIED.0);
}

/// Mutant: treat the failure as an empty list.
#[skuld::test]
fn a_refused_file_question_fails_the_question() {
    let kernel = FakeKernel::new()
        .on_processes(Ok(listed(1)))
        .on_file_users(refused(ERROR_NOT_SUPPORTED.0));
    assert_fails_with(kernel, ERROR_NOT_SUPPORTED.0);
}

// The program of a holder whose identity is proved -----

/// Asserts that `holder` is `id`, its program unread, and that this thread logged why since `mark`: one line,
/// at debug, with `cause` in it.
#[track_caller]
fn assert_program_unread(holder: &Holder, id: ProcessId, mark: usize, cause: &str) {
    assert_eq!((holder.pid(), holder.id(), holder.image()), (id.pid(), Some(id), None));
    let lines = crate::log_capture::records_since_on_current_thread(mark, "holders:");
    let [(level, line)] = lines.as_slice() else {
        panic!("one line says why: {lines:?}");
    };
    assert_eq!(*level, log::Level::Debug);
    assert!(
        line.contains(&format!("pid {}", id.pid())) && line.contains(cause),
        "{line}"
    );
}

/// The one holder found where both process lists name `id` and the process opened by its pid has the creation
/// time `token`.
#[track_caller]
fn the_holder_opened(id: ProcessId, token: Result<Key, HRESULT>) -> Holder {
    let row = || Ok(vec![ListedProcess { id, creator: 4 }]);
    let kernel = FakeKernel::new()
        .on_processes(row())
        .on_file_users(Ok(vec![id.pid()]))
        .on_processes(row())
        .on_creation_token(token);
    the_holder(kernel)
}

/// The holder exited after the question, and its pid is another process's when its program is read.
///
/// Mutants: the program of whoever has the pid now is the holder's; the holder is left out; the cause is not
/// logged.
#[skuld::test]
fn a_holder_whose_pid_went_to_another_process_has_no_program() {
    let (_child, _stdin, now) = live_blocker();
    let id = ProcessId::from_parts_for_test(now.pid(), Key::for_test(1));
    crate::log_capture::install();
    let mark = crate::log_capture::mark();

    let holder = the_holder_opened(id, Ok(Key::for_test(2)));

    assert_program_unread(&holder, id, mark, "exited before its program was read");
}

/// Mutants: the failure fails the question; the holder is left out; the cause is not logged.
#[skuld::test]
fn a_holder_that_could_not_be_identified_again_has_no_program() {
    let (_child, _stdin, now) = live_blocker();
    let id = ProcessId::from_parts_for_test(now.pid(), Key::for_test(1));
    crate::log_capture::install();
    let mark = crate::log_capture::mark();

    let holder = the_holder_opened(id, Err(HRESULT::from_win32(ERROR_ACCESS_DENIED.0)));

    assert_program_unread(&holder, id, mark, "could not be read");
}

/// A holder that exited while something still holds its handle opens, and Windows no longer has its path.
///
/// Mutants: the failure fails the question; the holder is left out; the cause is not logged.
#[skuld::test]
fn a_holder_that_exited_but_still_opens_has_no_program() {
    let (child, _stdin, now) = live_blocker();
    let id = ProcessId::from_parts_for_test(now.pid(), Key::for_test(1));
    child.kill().expect("kill the child");
    child.wait().expect("its exit");
    crate::log_capture::install();
    let mark = crate::log_capture::mark();

    let holder = the_holder_opened(id, Ok(Key::for_test(1)));

    assert_program_unread(&holder, id, mark, "could not be read");
}

/// The system process (pid 4) has `ntdll.dll` mapped. An ordinary caller may not open it, and an administrator
/// who may finds that it has no program path.
///
/// Mutants: the failure fails the question; the holder is left out; the cause is not logged.
#[skuld::test]
fn the_system_process_is_named_without_a_program() {
    const SYSTEM: u32 = 4;
    let root = std::env::var_os("SystemRoot").expect("SystemRoot");
    crate::log_capture::install();
    let mark = crate::log_capture::mark();

    let report = of_with(&HostKernel, &Path::new(&root).join(r"System32\ntdll.dll")).expect("ask about ntdll.dll");

    let system = report.holders().iter().find(|holder| holder.pid() == SYSTEM);
    let system = system.expect("the system process has ntdll.dll mapped");
    assert!(system.id().is_some(), "one process has pid 4 as long as Windows runs");
    assert_eq!(system.image(), None);
    let lines = crate::log_capture::records_since_on_current_thread(mark, "the program of pid 4 could not be read");
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0].0, log::Level::Debug);
}

// The streams -----

/// The report over `kernel` about `path`, every stated answer of which is asked for.
#[track_caller]
fn report_on(kernel: FakeKernel, path: &Path) -> HolderReport {
    let report = of_with(&kernel, path).expect("the kernel answered");
    assert!(kernel.all_rows_taken(), "a stated answer was not asked for");
    report
}

/// A temporary file with one alternate stream.
fn file_with_a_stream() -> tempfile::NamedTempFile {
    let file = tempfile::NamedTempFile::new().expect("a temporary file");
    let mut stream = file.path().as_os_str().to_owned();
    stream.push(":stream");
    std::fs::write(stream, b"stream").expect("write a stream");
    file
}

/// The file's own users and the stream's, each process once.
///
/// Mutants: the stream's answer replaces the file's; the streams are asked about after the second list.
#[skuld::test]
fn the_users_of_the_file_and_of_its_stream_are_merged() {
    let kernel = FakeKernel::new()
        .on_processes(Ok(Vec::new()))
        .on_file_users(Ok(vec![PID, 45]))
        .on_file_users(Ok(vec![49, PID]))
        .on_processes(Ok(Vec::new()));

    let report = report_on(kernel, file_with_a_stream().path());

    let pids: Vec<_> = report.holders().iter().map(Holder::pid).collect();
    assert_eq!(pids, [PID, 45, 49]);
}

/// Mutant: a refused stream is skipped.
#[skuld::test]
fn a_refused_stream_question_fails_the_question() {
    let kernel = FakeKernel::new()
        .on_processes(Ok(listed(1)))
        .on_file_users(Ok(vec![PID]))
        .on_file_users(refused(ERROR_NOT_SUPPORTED.0));
    let file = file_with_a_stream();

    let error = of_with(&kernel, file.path()).expect_err("a refused question has no answer");

    assert_eq!(first_os_code(&error), Some(ERROR_NOT_SUPPORTED.0 as i32));
    assert!(kernel.all_rows_taken(), "a stated answer was not asked for");
}

/// Where there are no streams, the one question about the file is the answer. The named pipe file system is
/// one without streams that every Windows has, and `NUL` is on no file system at all.
///
/// Mutants: the streams are listed without asking the volume; a device that has no volume fails the question.
#[skuld::test]
fn a_file_system_without_streams_is_asked_once() {
    for path in [r"\\.\pipe\", r"\\.\NUL"] {
        let kernel = FakeKernel::new()
            .on_processes(Ok(Vec::new()))
            .on_file_users(Ok(vec![PID]))
            .on_processes(Ok(Vec::new()));

        let report = report_on(kernel, Path::new(path));

        assert_eq!(report.holders().len(), 1, "{path}");
    }
}
