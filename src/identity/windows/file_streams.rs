//! The alternate data streams of a file. Each has its own users: the question about the file does not name
//! them ([`Kernel::file_users`](super::kernel::Kernel::file_users)).

use std::io;
use std::mem::{offset_of, size_of, size_of_val};
use std::os::windows::io::{AsHandle as _, AsRawHandle as _, BorrowedHandle, FromRawHandle as _, OwnedHandle};

use windows::core::PWSTR;
use windows::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows::Wdk::Storage::FileSystem::{
    FileNameInformation, FileStreamInformation, NtOpenFile, FILE_NAME_INFORMATION, FILE_OPEN_FOR_BACKUP_INTENT,
    FILE_STREAM_INFORMATION, FILE_SYNCHRONOUS_IO_NONALERT,
};
use windows::Win32::Foundation::{ERROR_INVALID_FUNCTION, HANDLE, STATUS_OBJECT_NAME_NOT_FOUND, UNICODE_STRING};
use windows::Win32::Storage::FileSystem::{
    GetVolumeInformationByHandleW, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    SYNCHRONIZE,
};
use windows::Win32::System::SystemServices::FILE_NAMED_STREAMS;
use windows::Win32::System::IO::IO_STATUS_BLOCK;

use super::nt_query::{file_information, malformed, records};
use crate::error::{io_context, nt_io_error, win32_io_error};

/// The first buffer, in bytes; a longer answer grows it.
const FIRST_BUFFER: usize = 1 << 12;

const STREAM_LIST: &str = "list of a file's streams";

/// The unnamed stream, as the list has it: the file's own data.
const UNNAMED: &str = "::$DATA";

/// The name of an alternate stream as the list has it: `:name:$DATA`, in UTF-16.
#[derive(Debug, Clone, PartialEq, Eq)]
struct StreamName(Vec<u16>);

/// Asks `ask` about every alternate stream of `file`, each opened for the length of its question. A stream may be
/// asked about more than once.
pub(crate) fn each_alternate_stream(
    file: BorrowedHandle<'_>,
    mut ask: impl FnMut(BorrowedHandle<'_>) -> io::Result<()>,
) -> io::Result<()> {
    until_none_is_gone(
        || alternate_streams(file),
        |name| match open_stream(file, name)? {
            Some(stream) => ask(stream.as_handle()).map(|()| true),
            None => Ok(false),
        },
    )
}

/// Gives `visit` every stream of `list`, and takes the list again when one was gone (`visit` answers
/// `false`): a renamed stream is gone too, and still has its users. A name gone in two lists running is an
/// error, so a stream that is listed and never opens does not repeat this for ever.
fn until_none_is_gone(
    mut list: impl FnMut() -> io::Result<Vec<StreamName>>,
    mut visit: impl FnMut(&StreamName) -> io::Result<bool>,
) -> io::Result<()> {
    let mut gone_before: Vec<StreamName> = Vec::new();
    loop {
        let mut gone = Vec::new();
        for name in list()? {
            if !visit(&name)? {
                gone.push(name);
            }
        }
        if gone.is_empty() {
            return Ok(());
        }
        if let Some(name) = gone.iter().find(|name| gone_before.contains(name)) {
            let name = String::from_utf16_lossy(&name.0);
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("the stream {name} is listed, but was gone twice when it was opened"),
            ));
        }
        gone_before = gone;
    }
}

/// The alternate streams of the file or directory `file` names. None when `file` names a stream itself, and
/// where there are no streams: on a file system without them, and on a device. `file` is a synchronous handle
/// with `FILE_READ_ATTRIBUTES`.
fn alternate_streams(file: BorrowedHandle<'_>) -> io::Result<Vec<StreamName>> {
    if !has_streams(file)? || names_stream(&opened_name(file)?) {
        return Ok(Vec::new());
    }
    alternate_streams_from(file, FIRST_BUFFER)
}

/// The list of [`alternate_streams`], the first buffer `first` bytes.
fn alternate_streams_from(file: BorrowedHandle<'_>, first: usize) -> io::Result<Vec<StreamName>> {
    let reply = file_information(file, FileStreamInformation, first)?;
    streams(reply.bytes())
}

/// The stream `name` of `file`, opened to ask about it. `None` when the file no longer has it.
///
/// Opened relative to `file`: its path may name another file by now.
fn open_stream(file: BorrowedHandle<'_>, name: &StreamName) -> io::Result<Option<OwnedHandle>> {
    let length = u16::try_from(size_of_val(name.0.as_slice()))
        .map_err(|_| malformed(STREAM_LIST, "a name is longer than a name can be"))?;
    let object_name = UNICODE_STRING {
        Length: length,
        MaximumLength: length,
        Buffer: PWSTR(name.0.as_ptr().cast_mut()),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: HANDLE(file.as_raw_handle()),
        ObjectName: &object_name,
        ..Default::default()
    };
    let mut stream = HANDLE::default();
    let mut answered = IO_STATUS_BLOCK::default();
    // SAFETY: every pointer is to a live local or to `name`, which the call does not write to.
    let status = unsafe {
        NtOpenFile(
            &mut stream,
            (FILE_READ_ATTRIBUTES | SYNCHRONIZE).0,
            &attributes,
            &mut answered,
            (FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0,
            (FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_FOR_BACKUP_INTENT).0,
        )
    };
    if status == STATUS_OBJECT_NAME_NOT_FOUND {
        return Ok(None);
    }
    if status.is_err() {
        let name = String::from_utf16_lossy(&name.0);
        return Err(io_context(
            format!("opening the stream {name} failed"),
            nt_io_error(status),
        ));
    }
    // SAFETY: `NtOpenFile` succeeded, so the handle is ours to close.
    Ok(Some(unsafe { OwnedHandle::from_raw_handle(stream.0) }))
}

/// Whether the file system `file` is on has alternate streams.
fn has_streams(file: BorrowedHandle<'_>) -> io::Result<bool> {
    let mut flags = 0;
    let handle = HANDLE(file.as_raw_handle());
    // SAFETY: `file` is a live handle and `flags` an out-parameter.
    let read = unsafe { GetVolumeInformationByHandleW(handle, None, None, None, Some(&mut flags), None) };
    match read.map_err(win32_io_error) {
        Ok(()) => Ok(flags & FILE_NAMED_STREAMS != 0),
        // What a device (`NUL`, a raw volume) answers: no file system is behind the handle.
        Err(e) if e.raw_os_error() == Some(ERROR_INVALID_FUNCTION.0 as i32) => Ok(false),
        Err(e) => Err(io_context("GetVolumeInformationByHandleW failed", e)),
    }
}

/// The path `file` was opened by, without its volume.
fn opened_name(file: BorrowedHandle<'_>) -> io::Result<Vec<u16>> {
    const LENGTH: usize = offset_of!(FILE_NAME_INFORMATION, FileNameLength);
    const NAME: usize = offset_of!(FILE_NAME_INFORMATION, FileName);

    let reply = file_information(file, FileNameInformation, FIRST_BUFFER)?;
    text(reply.bytes(), LENGTH, NAME).ok_or_else(|| malformed("name of an open file", "it runs past its end"))
}

/// Whether `path` names an alternate stream: its last component is `file:stream` or `file:stream:$DATA`. On a
/// network share the path is as it was given, so `file::$DATA`, the file itself, comes here too.
fn names_stream(path: &[u16]) -> bool {
    let path = String::from_utf16_lossy(path);
    let last = path.rsplit('\\').next().unwrap_or_default();
    let mut parts = last.split(':').skip(1);
    let name = parts.next().unwrap_or_default();
    let is_data = parts.next().is_none_or(|kind| kind.eq_ignore_ascii_case("$DATA"));
    !name.is_empty() && is_data
}

/// The alternate streams in `bytes`, a chain of `FILE_STREAM_INFORMATION`. No bytes is no streams: a
/// directory has no unnamed one.
fn streams(bytes: &[u8]) -> io::Result<Vec<StreamName>> {
    const LENGTH: usize = offset_of!(FILE_STREAM_INFORMATION, StreamNameLength);
    const NAME: usize = offset_of!(FILE_STREAM_INFORMATION, StreamName);

    let mut names = Vec::new();
    if bytes.is_empty() {
        return Ok(names);
    }
    records(STREAM_LIST, bytes, NAME, |record| {
        let name = text(record, LENGTH, NAME).ok_or_else(|| malformed(STREAM_LIST, "a name runs past its end"))?;
        if !name.iter().copied().eq(UNNAMED.encode_utf16()) {
            names.push(StreamName(name));
        }
        Ok(())
    })?;
    Ok(names)
}

/// The UTF-16 text at `at` in `bytes`, whose length in bytes is the `u32` at `length_at`. `None` when it
/// does not lie whole in `bytes`.
fn text(bytes: &[u8], length_at: usize, at: usize) -> Option<Vec<u16>> {
    let length = u32::from_ne_bytes(*bytes.get(length_at..)?.first_chunk()?) as usize;
    let (units, _) = bytes.get(at..)?.get(..length)?.as_chunks();
    Some(units.iter().map(|unit| u16::from_ne_bytes(*unit)).collect())
}

#[cfg(test)]
#[path = "file_streams_tests.rs"]
mod file_streams_tests;
