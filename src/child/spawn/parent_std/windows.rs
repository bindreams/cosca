//! The child end of a slot that inherits this process's std stream, on Windows, and whether a std
//! handle the spawn replaces is non-null.

use std::os::windows::io::{AsHandle, AsRawHandle};

use super::ChildEnd;
use crate::stdio::ResolvedStdio;

/// The child's copy of `stream`'s handle, made as the handle is read: absent for a null handle (a
/// GUI process's or a service's; `std` reports -1 as null).
///
/// A later `SetStdHandle`, or a `CloseHandle` of the handle it replaced, does not reach the copy. A
/// call between `GetStdHandle` and the copy can still change what is copied, as it can for `std`'s
/// own uses of the handle.
pub(super) fn inherit(stream: impl AsHandle) -> std::io::Result<ChildEnd> {
    let h = stream.as_handle();
    if h.as_raw_handle().is_null() {
        return Ok(ChildEnd::absent());
    }
    h.try_clone_to_owned().map(ChildEnd::from)
}

/// Whether this process has a non-null handle for a std slot not configured `Inherit` (`configs`
/// are stdin's, stdout's and stderr's). Such a handle is read, never copied.
pub(super) fn replaced_live(configs: [&ResolvedStdio; 3]) -> bool {
    let live = |config: &ResolvedStdio, stream: &dyn AsHandle| {
        !matches!(config, ResolvedStdio::Inherit) && !stream.as_handle().as_raw_handle().is_null()
    };
    let [cin, cout, cerr] = configs;
    live(cin, &std::io::stdin()) || live(cout, &std::io::stdout()) || live(cerr, &std::io::stderr())
}

/// Whether `end` is a handle of a console, by its device type. `GetConsoleMode` is no test: it fails for a
/// console handle opened write-only, and for every console handle once this process has freed its console.
/// `GetFileType` is none either: it answers "character" for the null device too. False for an absent end
/// and for a query that fails, which is logged at debug level with its status.
pub(super) fn is_console(end: &ChildEnd) -> bool {
    use windows::Wdk::Storage::FileSystem::{FileFsDeviceInformation, NtQueryVolumeInformationFile};
    use windows::Wdk::System::SystemServices::FILE_FS_DEVICE_INFORMATION;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::Ioctl::FILE_DEVICE_CONSOLE;
    use windows::Win32::System::IO::IO_STATUS_BLOCK;

    let handle = end.as_raw_handle();
    if handle.is_null() {
        return false;
    }
    let mut io_status = IO_STATUS_BLOCK::default();
    let mut info = FILE_FS_DEVICE_INFORMATION::default();
    // SAFETY: `handle` is open for as long as `end` is borrowed; `io_status` and `info` are live out-parameters
    // of the size passed. The query reads the handle's device and waits for no pending read on it
    // (measured: it answered while a read was pending on the same synchronous pipe).
    let status = unsafe {
        NtQueryVolumeInformationFile(
            HANDLE(handle),
            &mut io_status,
            (&raw mut info).cast(),
            size_of::<FILE_FS_DEVICE_INFORMATION>() as u32,
            FileFsDeviceInformation,
        )
    };
    if status.is_err() {
        log::debug!(
            "the device type of a std handle could not be read (NTSTATUS {:#010x}): it is passed on",
            status.0
        );
        return false;
    }
    info.DeviceType == FILE_DEVICE_CONSOLE
}
