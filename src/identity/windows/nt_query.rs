//! The one loop that reads a variable-length answer of an `Nt` query: the buffer grows until the OS says
//! the answer fits. Beside it, the one walk along an answer's linked records.

use std::io;
use std::mem::{size_of, size_of_val};
use std::os::windows::io::{AsRawHandle as _, BorrowedHandle};

use windows::Wdk::Storage::FileSystem::{NtQueryInformationFile, FILE_INFORMATION_CLASS};
use windows::Win32::Foundation::{
    HANDLE, NTSTATUS, STATUS_BUFFER_OVERFLOW, STATUS_BUFFER_TOO_SMALL, STATUS_INFO_LENGTH_MISMATCH,
};
use windows::Win32::System::IO::IO_STATUS_BLOCK;

use crate::error::{io_context, nt_io_error};

/// What one call of the query answered.
pub(super) struct Asked {
    pub(super) status: NTSTATUS,
    /// The length the call returned: the bytes written on a success, the bytes wanted (or `0`) when the
    /// buffer was too small.
    pub(super) length: u32,
}

/// The whole answer of a query.
pub(super) struct Reply {
    /// `usize`, for the alignment of the records the `Nt` queries write.
    buffer: Vec<usize>,
    /// In bytes, at most the buffer's.
    length: usize,
}

impl Reply {
    pub(super) fn bytes(&self) -> &[u8] {
        let words = self.buffer.as_slice();
        // SAFETY: the pointer and the size are of `words`, which is initialized and borrowed as long as the
        // result; `u8` has alignment 1 and no invalid values.
        let bytes = unsafe { std::slice::from_raw_parts(words.as_ptr().cast::<u8>(), size_of_val(words)) };
        &bytes[..self.length]
    }
}

/// Calls `ask`, the query `call`, with a buffer and its length in bytes, at first `first`, until the answer
/// fits. A buffer the OS calls too small grows to the length the call returned or to twice its size,
/// whichever is larger; any other failure is the error ([`nt_io_error`]). Each error says `call` or the
/// check it failed.
pub(super) fn read_whole(
    call: &str,
    first: usize,
    mut ask: impl FnMut(&mut [usize], u32) -> Asked,
) -> io::Result<Reply> {
    let mut wanted = first;
    loop {
        let words = wanted.div_ceil(size_of::<usize>());
        let mut buffer: Vec<usize> = Vec::new();
        buffer.try_reserve_exact(words).map_err(|_| {
            io::Error::new(
                io::ErrorKind::OutOfMemory,
                format!("a buffer of {wanted} bytes for {call} cannot be allocated"),
            )
        })?;
        buffer.resize(words, 0);
        let size = size_of_val(buffer.as_slice());
        let bytes = u32::try_from(size)
            .map_err(|_| io::Error::other(format!("{call} cannot be given a buffer of {size} bytes")))?;

        let Asked { status, length } = ask(&mut buffer, bytes);
        if status.is_ok() {
            if length > bytes {
                return Err(io::Error::other(format!(
                    "{call} reported {length} bytes written into a buffer of {bytes}"
                )));
            }
            return Ok(Reply {
                buffer,
                length: length as usize,
            });
        }
        if ![
            STATUS_INFO_LENGTH_MISMATCH,
            STATUS_BUFFER_OVERFLOW,
            STATUS_BUFFER_TOO_SMALL,
        ]
        .contains(&status)
        {
            return Err(io_context(format!("{call} failed"), nt_io_error(status)));
        }
        wanted = (length as usize).max(size.saturating_mul(2));
    }
}

/// The whole answer of one `NtQueryInformationFile(class)` about `file`, a synchronous handle, the first
/// buffer `first` bytes.
pub(super) fn file_information(
    file: BorrowedHandle<'_>,
    class: FILE_INFORMATION_CLASS,
    first: usize,
) -> io::Result<Reply> {
    read_whole("NtQueryInformationFile", first, |buffer, bytes| {
        let mut answered = IO_STATUS_BLOCK::default();
        // SAFETY: `file` is a live synchronous handle, so nothing is written after the call returns;
        // `buffer` is writable for `bytes` bytes, its whole size, and any bytes written into it are valid
        // `usize`s; `answered` is an out-parameter.
        let status = unsafe {
            NtQueryInformationFile(
                HANDLE(file.as_raw_handle()),
                &mut answered,
                buffer.as_mut_ptr().cast(),
                bytes,
                class,
            )
        };
        Asked {
            status,
            length: u32::try_from(answered.Information).unwrap_or(u32::MAX),
        }
    })
}

/// Calls `visit` with each record of `bytes`, the answer `list`: records linked by the `NextEntryOffset`
/// they begin with, whose `0` ends the list. `visit` gets a record from its start to the end of `bytes`, at
/// least its `fixed` first bytes: a record without them is an error.
pub(super) fn records(
    list: &str,
    bytes: &[u8],
    fixed: usize,
    mut visit: impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<()> {
    let mut rest = bytes;
    loop {
        let next = rest
            .get(..fixed)
            .and_then(|record| record.first_chunk())
            .ok_or_else(|| malformed(list, "a record runs past its end"))?;
        visit(rest)?;
        let next = u32::from_ne_bytes(*next) as usize;
        if next == 0 {
            return Ok(());
        }
        rest = rest
            .get(next..)
            .ok_or_else(|| malformed(list, "a record starts past its end"))?;
    }
}

/// The error of an `answer` that is not what the query promises.
pub(super) fn malformed(answer: &str, what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("the {answer} is malformed: {what}"))
}

#[cfg(test)]
#[path = "nt_query_tests.rs"]
mod nt_query_tests;
