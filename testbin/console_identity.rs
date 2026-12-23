//! The `report-console-identity` mode, shared by the console-subsystem testbin and the
//! GUI-subsystem fixture: only the image's subsystem differs between them, and that difference
//! is the whole point of running the same probe from both.
//!
//! Every fact is measured BY THIS PROCESS ABOUT ITSELF, after it is running — console
//! registration is not synchronous with the spawner's `CreateProcess` returning, so a fact
//! measured from the parent at that instant reads "absent" for every flag word.

use std::io::{Read, Write};

use windows::core::BOOL;
use windows::Wdk::Storage::FileSystem::{FileFsDeviceInformation, NtQueryVolumeInformationFile};
use windows::Wdk::System::SystemServices::FILE_FS_DEVICE_INFORMATION;
use windows::Win32::Foundation::{SetLastError, ERROR_INVALID_HANDLE, ERROR_INVALID_PARAMETER, HANDLE, WIN32_ERROR};
use windows::Win32::Storage::FileSystem::{GetFileType, FILE_TYPE_PIPE};
use windows::Win32::System::Console::{
    GenerateConsoleCtrlEvent, GetConsoleMode, GetConsoleProcessList, GetConsoleWindow, GetStdHandle,
    SetConsoleCtrlHandler, CONSOLE_MODE, CTRL_BREAK_EVENT, STD_ERROR_HANDLE, STD_HANDLE, STD_INPUT_HANDLE,
    STD_OUTPUT_HANDLE,
};
use windows::Win32::System::Ioctl::FILE_DEVICE_NULL;
use windows::Win32::System::IO::IO_STATUS_BLOCK;
use windows::Win32::UI::WindowsAndMessaging::IsWindowVisible;

/// Percent-escape everything outside `[A-Za-z0-9._-]`, so an unbounded value stays ONE
/// whitespace-free token in a whitespace-delimited record. `argv[0]` is a filesystem path, and a
/// user profile or checkout directory containing a space would otherwise split the record.
fn escape(value: &str) -> String {
    let mut out = String::new();
    for b in value.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-') {
            out.push(*b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// This process's own console process list, or `None` when there is none / the probe failed.
///
/// Grows to whatever count the API reports rather than capping: a too-small buffer makes it
/// return the REQUIRED count without filling, which a fixed cap would silently read as "absent".
/// The last error is cleared first so a zero return is attributable to THIS call.
fn console_pids() -> Option<Vec<u32>> {
    let mut buf = vec![0u32; 16];
    loop {
        // SAFETY: both calls are standard Win32; `buf` is a valid writable slice.
        let n = unsafe {
            SetLastError(WIN32_ERROR(0));
            GetConsoleProcessList(&mut buf)
        } as usize;
        if n == 0 {
            return None;
        }
        if n <= buf.len() {
            buf.truncate(n);
            return Some(buf);
        }
        buf.resize(n, 0);
    }
}

/// What this process's std handle `which` is: `console` (a handle of this process's own console, which is
/// what `GetConsoleMode` answers for, and not for a copy of another console's handle), `pipe`, `null` (no
/// handle, or the null device) or `other`.
fn std_kind(which: STD_HANDLE) -> &'static str {
    // SAFETY: `GetStdHandle` takes a plain argument; `mode`, `io_status` and `info` are live out-parameters
    // of the sizes passed; the handle is this process's own, not closed here.
    unsafe {
        let Ok(handle) = GetStdHandle(which) else {
            return "null";
        };
        if GetConsoleMode(handle, &mut CONSOLE_MODE(0)).is_ok() {
            return "console";
        }
        if GetFileType(handle) == FILE_TYPE_PIPE {
            return "pipe";
        }
        let mut io_status = IO_STATUS_BLOCK::default();
        let mut info = FILE_FS_DEVICE_INFORMATION::default();
        let queried = NtQueryVolumeInformationFile(
            HANDLE(handle.0),
            &mut io_status,
            (&raw mut info).cast(),
            size_of::<FILE_FS_DEVICE_INFORMATION>() as u32,
            FileFsDeviceInformation,
        );
        if queried.is_ok() && info.DeviceType == FILE_DEVICE_NULL {
            "null"
        } else {
            "other"
        }
    }
}

/// Makes this process handle Ctrl+C and Ctrl+Break without ending.
pub fn install_ignore_break() {
    unsafe extern "system" fn ignore(_event: u32) -> BOOL {
        BOOL(1) // handled — do not die
    }
    // SAFETY: installing a console ctrl handler has no preconditions.
    unsafe { SetConsoleCtrlHandler(Some(ignore), true) }.expect("install ctrl handler");
}

/// Whether this process leads a process group that a Ctrl+Break sent to its pid reaches: `1` if the send
/// succeeds, `0` for `ERROR_INVALID_PARAMETER` (no such group), `?` for any other error. The break is
/// handled, so the process lives.
///
/// Only asked of a process that has a console its caller is not on: on a console it shares, the send
/// answers ok for a process that leads no group, and reaches the caller.
fn leads_a_group() -> &'static str {
    install_ignore_break();
    // SAFETY: a plain call; the group id is this process's own pid.
    match unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, std::process::id()) } {
        Ok(()) => "1",
        Err(e) if e.code() == ERROR_INVALID_PARAMETER.to_hresult() => "0",
        Err(_) => "?",
    }
}

/// Connect to `report_addr` FIRST (so a panic below reaches the test as socket EOF, never a
/// hang), report this process's console identity, then block on the same socket until the test
/// closes it — which is what makes the report describe a live process without any timer.
///
/// `caller_pid` is the spawning process's pid, whose presence in THIS process's console list is
/// the `sees_caller` field.
///
/// Every field is one whitespace-free token, because the report is parsed by splitting on
/// whitespace. `console` is three-way — `1` has one, `0` a MEASURED absence
/// (`ERROR_INVALID_HANDLE`), `?` the probe itself failed — so a broken probe can never satisfy
/// a test's `console=0` guard. `stdio` is the kind of each of the three std handles, `<in>,<out>,<err>`
/// (see `std_kind`); no screen is read. `ctrl_c_ignored` is whether this process ignores Ctrl+C (see
/// `ignores_ctrl_c`). `group` is whether a Ctrl+Break to this process's pid reaches a group it leads (see
/// `leads_a_group`): `1` or `0` when this process has a console its caller is not on, `?` otherwise. For a
/// child given a new console, `group`, not `ctrl_c_ignored`, answers whether it leads a group.
pub fn run(report_addr: &str, caller_pid: u32) {
    let ctrl_c_ignored = u8::from(crate::ctrl_c_ignored::ignores_ctrl_c());
    let mut sock = crate::ack::connect_control(report_addr).expect("connect report socket");

    let pids = console_pids();
    let (console, sees_caller) = match &pids {
        Some(list) => ("1", if list.contains(&caller_pid) { "1" } else { "0" }),
        // A zero return is also how this API reports failure, so the two are told apart by the
        // code THIS call set: a console-less process gets ERROR_INVALID_HANDLE.
        None if std::io::Error::last_os_error().raw_os_error() == Some(ERROR_INVALID_HANDLE.0 as i32) => ("0", "?"),
        None => ("?", "?"),
    };

    // SAFETY: standard Win32 calls; `GetConsoleWindow` returns null when there is no console
    // window, and `IsWindowVisible` tolerates any handle value (returning false for null).
    let (hwnd, visible) = unsafe {
        let h = GetConsoleWindow();
        if h.is_invalid() {
            ("0", "0")
        } else {
            ("1", if IsWindowVisible(h).as_bool() { "1" } else { "0" })
        }
    };

    let group = if (console, sees_caller) == ("1", "0") {
        leads_a_group()
    } else {
        "?"
    };

    let stdio = [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE]
        .map(std_kind)
        .join(",");

    let argv0 = std::env::args().next().unwrap_or_default();
    let line = format!(
        "pid={} console={console} sees_caller={sees_caller} hwnd={hwnd} visible={visible} stdio={stdio} ctrl_c_ignored={ctrl_c_ignored} group={group} argv0={}\n",
        std::process::id(),
        escape(&argv0),
    );
    sock.write_all(line.as_bytes()).expect("write report");
    sock.flush().expect("flush report");

    let mut buf = [0u8; 1];
    let _ = sock.read(&mut buf); // blocks until the test closes the socket
}
