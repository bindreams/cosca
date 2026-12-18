//! The grow loop, over stated answers.

use std::collections::VecDeque;
use std::mem::size_of;

use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, NTSTATUS, STATUS_ACCESS_DENIED, STATUS_BUFFER_OVERFLOW, STATUS_BUFFER_TOO_SMALL,
    STATUS_INFO_LENGTH_MISMATCH, STATUS_SUCCESS,
};

use super::{read_whole, Asked};
use crate::error::{first_os_code, said};

/// [`read_whole`] from a 16-byte buffer, over a query that answers `answers` in turn and fills the whole
/// buffer with `0xAB` each time: what it read, and the buffer lengths it asked with.
fn read_over(answers: impl IntoIterator<Item = (NTSTATUS, u32)>) -> (std::io::Result<Vec<u8>>, Vec<u32>) {
    let mut answers: VecDeque<_> = answers.into_iter().collect();
    let mut asked = Vec::new();
    let read = read_whole("TestQuery", 16, |buffer, bytes| {
        asked.push(bytes);
        buffer.fill(usize::from_ne_bytes([0xAB; size_of::<usize>()]));
        let (status, length) = answers.pop_front().expect("the loop asked more often than stated");
        Asked { status, length }
    });
    assert!(
        answers.is_empty(),
        "the loop stopped before the stated answers were taken"
    );
    (read.map(|reply| reply.bytes().to_vec()), asked)
}

/// Each "too small" status grows the buffer, to the length the OS returned or to twice the size, whichever
/// is larger, and the reply is the bytes the last call wrote, no more.
///
/// Mutants: return after the first retry; grow only to the returned length; grow only by doubling; one of
/// the three statuses is a failure; the reply is the whole buffer.
#[skuld::test]
fn a_list_larger_than_the_first_buffer_is_read_whole() {
    let (read, asked) = read_over([
        (STATUS_INFO_LENGTH_MISMATCH, 24),
        (STATUS_BUFFER_OVERFLOW, 200),
        (STATUS_BUFFER_TOO_SMALL, 0),
        (STATUS_SUCCESS, 300),
    ]);

    assert_eq!(asked, [16, 32, 200, 400]);
    assert_eq!(read.expect("the last call succeeded"), vec![0xAB; 300]);
}

/// Any other failure ends the loop, says which query failed, and keeps the Win32 code it maps to.
///
/// Mutants: every failure grows the buffer; the raw `NTSTATUS` is the code; the error does not name the
/// query; the code is dropped.
#[skuld::test]
fn a_refused_query_is_its_win32_code() {
    let (read, asked) = read_over([(STATUS_ACCESS_DENIED, 4096)]);

    assert_eq!(asked, [16]);
    let refused = read.expect_err("the query was refused");
    assert_eq!(first_os_code(&refused), Some(ERROR_ACCESS_DENIED.0 as i32));
    assert!(said(&refused).starts_with("TestQuery failed"), "{}", said(&refused));
}

/// A success that names more bytes than the buffer holds is an error.
///
/// Mutants: the length is cut to the buffer's; the error does not name the query.
#[skuld::test]
fn a_reply_longer_than_the_buffer_is_an_error() {
    let (read, _) = read_over([(STATUS_SUCCESS, 17)]);

    let error = read.expect_err("17 bytes are not in a 16-byte buffer");
    assert!(said(&error).contains("TestQuery"), "{}", said(&error));
}
