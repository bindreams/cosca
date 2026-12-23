//! Shared by the testbins and the library's tests, so it names nothing of its crate.

use windows::Wdk::System::Threading::{NtQueryInformationProcess, ProcessBasicInformation};
use windows::Win32::System::Threading::{GetCurrentProcess, PROCESS_BASIC_INFORMATION};

/// Bit 0 of this process's `ConsoleFlags`: set by `SetConsoleCtrlHandler(NULL, TRUE)` and by
/// `CREATE_NEW_PROCESS_GROUP` (except together with `CREATE_NEW_CONSOLE`, measured on build 26100), and
/// inherited by a child. The `windows` crate leaves the field unnamed (the second of `Reserved2` in the
/// parameters block).
pub(crate) fn ignores_ctrl_c() -> bool {
    let mut info = PROCESS_BASIC_INFORMATION::default();
    // SAFETY: the pseudohandle of this process; class 0 writes a `PROCESS_BASIC_INFORMATION`, whose
    // size is passed.
    unsafe {
        NtQueryInformationProcess(
            GetCurrentProcess(),
            ProcessBasicInformation,
            (&raw mut info).cast(),
            size_of::<PROCESS_BASIC_INFORMATION>() as u32,
            std::ptr::null_mut(),
        )
    }
    .ok()
    .expect("find the own PEB");
    // SAFETY: this process's own PEB and parameters block, which live as long as the process.
    let flags = unsafe { (*(*info.PebBaseAddress).ProcessParameters).Reserved2[1] };
    flags as usize & 1 != 0
}
