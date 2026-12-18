//! What the Windows backend decides from the kernel's answers, over a real file.

use std::io;

use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_NOT_SUPPORTED};

use super::super::{of_with, Holder};
use crate::error::{first_os_code, Error};
use crate::identity::{FakeKernel, Key, ListedProcess, ProcessId};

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
