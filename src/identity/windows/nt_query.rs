//! The one loop that reads a variable-length answer of an `Nt` query: the buffer grows until the OS says
//! the answer fits.

use std::io;
use std::mem::{size_of, size_of_val};

use windows::Win32::Foundation::{
    NTSTATUS, STATUS_BUFFER_OVERFLOW, STATUS_BUFFER_TOO_SMALL, STATUS_INFO_LENGTH_MISMATCH,
};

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

#[cfg(test)]
#[path = "nt_query_tests.rs"]
mod nt_query_tests;
