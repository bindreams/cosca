//! The pids of the processes that use a file, from one
//! `NtQueryInformationFile(FileProcessIdsUsingFileInformation)`.

use std::io;
use std::mem::{offset_of, size_of};
use std::os::windows::io::BorrowedHandle;

use windows::Wdk::Storage::FileSystem::FileProcessIdsUsingFileInformation;
use windows::Wdk::System::SystemServices::FILE_PROCESS_IDS_USING_FILE_INFORMATION;

use super::nt_query::{file_information, malformed};
use crate::identity::RawPid;

/// The first buffer, in bytes; a longer list grows it.
const FIRST_BUFFER: usize = 1 << 16;

const USERS: &str = "list of the processes using a file";

/// See [`Kernel::file_users`](super::kernel::Kernel::file_users).
pub(super) fn of(file: BorrowedHandle<'_>) -> io::Result<Vec<RawPid>> {
    of_from(file, FIRST_BUFFER)
}

/// [`of`], the first buffer `first` bytes.
fn of_from(file: BorrowedHandle<'_>, first: usize) -> io::Result<Vec<RawPid>> {
    // Returns, naming every user, even while another process holds a handle that blocks whoever asks about it
    // (a directory with a pending `ReadDirectoryChangesW`, a file waiting in `LockFileEx`), including the file
    // asked about.
    let reply = file_information(file, FileProcessIdsUsingFileInformation, first)?;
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
        .ok_or_else(|| malformed(USERS, "it has no count"))?;
    let count = u32::from_ne_bytes(*count) as usize;
    let list = count
        .checked_mul(size_of::<usize>())
        .and_then(|size| bytes.get(LIST..)?.get(..size))
        .ok_or_else(|| malformed(USERS, &format!("{count} pids do not fit its {} bytes", bytes.len())))?;
    let (list, _) = list.as_chunks();
    list.iter()
        .map(|pid| {
            let pid = usize::from_ne_bytes(*pid);
            RawPid::try_from(pid).map_err(|_| malformed(USERS, &format!("the pid {pid} is wider than a DWORD")))
        })
        .collect()
}

#[cfg(test)]
#[path = "file_users_tests.rs"]
mod file_users_tests;
