//! Every process the system lists, from one `NtQuerySystemInformation(SystemProcessInformation)`.

use std::io;
use std::mem::size_of;

use windows::Wdk::System::SystemInformation::{NtQuerySystemInformation, SystemProcessInformation};
use windows::Win32::System::WindowsProgramming::SYSTEM_PROCESS_INFORMATION;

use super::nt_query::{read_whole, Asked};
use crate::identity::{Key, ProcessId, RawPid};

/// One row of the process list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ListedProcess {
    /// Read without opening the process, so one the caller may not open has it too. Its creation time is
    /// wall-clock time: it tells two processes of one pid apart, and does not order two processes, since
    /// the clock can be set back.
    pub(crate) id: ProcessId,
    /// The pid of the process that created this one. Windows never updates it: the number may be another
    /// process's by now.
    pub(crate) creator: RawPid,
}

/// The first buffer, in bytes; a longer list grows it.
const FIRST_BUFFER: usize = 1 << 20;

/// Every process listed now, in the order Windows gives them. A failure is the caller's to log.
pub(super) fn list() -> io::Result<Vec<ListedProcess>> {
    list_from(FIRST_BUFFER)
}

/// [`list`], the first buffer `first` bytes.
fn list_from(first: usize) -> io::Result<Vec<ListedProcess>> {
    let reply = read_whole("NtQuerySystemInformation", first, |buffer, bytes| {
        let mut length = 0;
        // SAFETY: `buffer` is writable for `bytes` bytes, its whole size, and any bytes written into it are
        // valid `usize`s; `length` is an out-parameter. The call answers a pointer it finds misaligned with a
        // status.
        let status = unsafe {
            NtQuerySystemInformation(SystemProcessInformation, buffer.as_mut_ptr().cast(), bytes, &mut length)
        };
        Asked { status, length }
    })?;
    records(reply.bytes())
}

/// The rows of `bytes`: records linked by `NextEntryOffset`, whose `0` ends the list, each followed by the
/// records of its threads and its name. A record that does not lie whole in `bytes` is an error.
fn records(bytes: &[u8]) -> io::Result<Vec<ListedProcess>> {
    let mut rows = Vec::new();
    let mut rest = bytes;
    loop {
        let record = rest
            .get(..size_of::<SYSTEM_PROCESS_INFORMATION>())
            .ok_or_else(|| malformed("a record runs past its end"))?;
        // SAFETY: `record` is as many initialized bytes as the struct has, the read needs no alignment, and
        // the struct's fields (integers and raw pointers, which are not followed) have no invalid values.
        let record = unsafe { record.as_ptr().cast::<SYSTEM_PROCESS_INFORMATION>().read_unaligned() };
        rows.push(row(&record)?);
        if record.NextEntryOffset == 0 {
            return Ok(rows);
        }
        rest = rest
            .get(record.NextEntryOffset as usize..)
            .ok_or_else(|| malformed("a record starts past its end"))?;
    }
}

/// Two fields have no name in the `windows` crate, and `processes_tests` pins them: the creation time
/// (`CreateTime`) is bytes 24 to 32 of `Reserved1`, and the creator's pid
/// (`InheritedFromUniqueProcessId`) is `Reserved2`.
fn row(record: &SYSTEM_PROCESS_INFORMATION) -> io::Result<ListedProcess> {
    let created: [u8; 8] = std::array::from_fn(|i| record.Reserved1[24 + i]);
    Ok(ListedProcess {
        id: ProcessId {
            pid: pid_of(record.UniqueProcessId.0)?,
            key: Key::from_raw(u64::from_ne_bytes(created)),
        },
        creator: pid_of(record.Reserved2)?,
    })
}

/// A pid is a `DWORD` in a pointer-sized field.
fn pid_of(number: *mut std::ffi::c_void) -> io::Result<RawPid> {
    RawPid::try_from(number as usize).map_err(|_| malformed(&format!("the pid {number:?} is wider than a DWORD")))
}

fn malformed(what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("the process list is malformed: {what}"),
    )
}

#[cfg(test)]
#[path = "processes_tests.rs"]
mod processes_tests;
