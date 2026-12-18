//! The pids of the processes that use a file, from one
//! `NtQueryInformationFile(FileProcessIdsUsingFileInformation)`.

use std::io;
use std::mem::{offset_of, size_of};
use std::os::windows::io::{AsRawHandle as _, BorrowedHandle};

use windows::Wdk::Storage::FileSystem::{FileProcessIdsUsingFileInformation, NtQueryInformationFile};
use windows::Wdk::System::SystemServices::FILE_PROCESS_IDS_USING_FILE_INFORMATION;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::IO::IO_STATUS_BLOCK;

use super::nt_query::{read_whole, Asked};
use crate::identity::RawPid;

/// The first buffer, in bytes; a longer list grows it.
const FIRST_BUFFER: usize = 1 << 16;

/// See [`Kernel::file_users`](super::kernel::Kernel::file_users).
pub(super) fn of(file: BorrowedHandle<'_>) -> io::Result<Vec<RawPid>> {
    of_from(file, FIRST_BUFFER)
}

/// [`of`], the first buffer `first` bytes.
fn of_from(file: BorrowedHandle<'_>, first: usize) -> io::Result<Vec<RawPid>> {
    // Measured to return, naming every user, while another process holds a handle that blocks whoever asks
    // about it (a directory with a pending `ReadDirectoryChangesW`, a file waiting in `LockFileEx`), also when
    // that file is the one asked about:
    // https://github.com/bindreams/cosca/actions/runs/50327319356
    let reply = read_whole("NtQueryInformationFile", first, |buffer, bytes| {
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
                FileProcessIdsUsingFileInformation,
            )
        };
        Asked {
            status,
            // At most `bytes` on a success, and `0` or the bytes wanted otherwise.
            length: u32::try_from(answered.Information).unwrap_or(u32::MAX),
        }
    })?;
    pids(reply.bytes())
}

/// The pids of `bytes`, a `FILE_PROCESS_IDS_USING_FILE_INFORMATION`: a count, then that many
/// pointer-sized pids. A list that does not lie whole in `bytes` is an error.
fn pids(bytes: &[u8]) -> io::Result<Vec<RawPid>> {
    const COUNT: usize = offset_of!(FILE_PROCESS_IDS_USING_FILE_INFORMATION, NumberOfProcessIdsInList);
    const LIST: usize = offset_of!(FILE_PROCESS_IDS_USING_FILE_INFORMATION, ProcessIdList);

    let count = bytes
        .get(COUNT..)
        .and_then(|rest| rest.first_chunk())
        .ok_or_else(|| malformed("it has no count"))?;
    let count = u32::from_ne_bytes(*count) as usize;
    let list = count
        .checked_mul(size_of::<usize>())
        .and_then(|size| bytes.get(LIST..)?.get(..size))
        .ok_or_else(|| malformed(&format!("{count} pids do not fit its {} bytes", bytes.len())))?;
    let (list, _) = list.as_chunks();
    list.iter()
        .map(|pid| {
            let pid = usize::from_ne_bytes(*pid);
            RawPid::try_from(pid).map_err(|_| malformed(&format!("the pid {pid} is wider than a DWORD")))
        })
        .collect()
}

fn malformed(what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("the list of the processes using a file is malformed: {what}"),
    )
}

#[cfg(test)]
#[path = "file_users_tests.rs"]
mod file_users_tests;
