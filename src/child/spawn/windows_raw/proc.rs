//! The `CreateProcessW` FFI primitives of the raw backend. [`create_process`] is the sole
//! `CreateProcessW` call site.

use std::io;
use std::marker::PhantomData;
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::os::windows::process::ExitStatusExt;
use std::process::ExitStatus;

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::Diagnostics::Debug::{
    GetThreadErrorMode, SetThreadErrorMode, SEM_FAILCRITICALERRORS, THREAD_ERROR_MODE,
};
use windows::Win32::System::Threading::{
    CreateProcessW, GetExitCodeProcess, PROCESS_CREATION_FLAGS, PROCESS_INFORMATION, STARTF_USESTDHANDLES,
    STARTUPINFOEXW,
};

use crate::child::spawn::SpawnLockGuard;
use crate::error::{win32_io_error, Error};

/// Read an exited process's status. Only valid after the handle has signaled. `pub(crate)`:
/// `wait::exit_only` reads a signalled handle's code through the same seam.
pub(crate) fn exit_status(handle: HANDLE) -> io::Result<ExitStatus> {
    let mut code: u32 = 0;
    // SAFETY: `handle` is a live, owned process handle; the process has exited so its code is final.
    unsafe { GetExitCodeProcess(handle, &mut code) }.map_err(win32_io_error)?;
    Ok(ExitStatus::from_raw(code))
}

/// Restores the calling thread's error mode when dropped, also on an unwind.
struct ErrorModeGuard {
    before: u32,
}

impl Drop for ErrorModeGuard {
    fn drop(&mut self) {
        // SAFETY: plain thread-state call, no pointers.
        if let Err(e) = unsafe { SetThreadErrorMode(THREAD_ERROR_MODE(self.before), None) } {
            log::warn!(
                "SetThreadErrorMode(restore): {report}",
                report = crate::error::Report(&e)
            );
        }
    }
}

/// Proof that the calling thread is inside [`without_error_box`]. Only that function builds one; the
/// raw route's [`create_process`] and the std route's [`spawn_std`] each take it, so a spawn that
/// skips the guard, or runs on another thread than the guarded one, does not compile (`!Send` and
/// `!Sync`: a `&ErrorBoxOff` cannot cross into a thread). That is why no runtime test checks the wiring.
pub(crate) struct ErrorBoxOff(PhantomData<*const ()>);

/// Runs `f` with `SEM_FAILCRITICALERRORS` set on the calling thread and the previous mode restored
/// afterwards, also when `f` unwinds. Only the thread's mode is touched: the process mode, and so the
/// mode a child inherits, stays as it was.
///
/// The bit stops the system from showing "the critical-error-handler message box" and sends "the
/// error to the calling thread" instead ([`SetThreadErrorMode`]); [`SetErrorMode`] says the same of
/// the process mode and adds "This is to prevent error mode dialogs from hanging the application."
/// In an unattended session (a service, an SSH session) nobody answers such a box, so a spawn that
/// raises one blocks. No test raises it: neither CI nor a developer host has a trigger, such as a
/// removable drive with no media, that would make one appear.
///
/// A failed `SetThreadErrorMode` is logged at `warn` and `f` runs anyway: the spawn is what the
/// caller asked for.
///
/// [`SetThreadErrorMode`]: https://learn.microsoft.com/en-us/windows/win32/api/errhandlingapi/nf-errhandlingapi-setthreaderrormode
/// [`SetErrorMode`]: https://learn.microsoft.com/en-us/windows/win32/api/errhandlingapi/nf-errhandlingapi-seterrormode
pub(crate) fn without_error_box<R>(f: impl FnOnce(&ErrorBoxOff) -> R) -> R {
    // SAFETY: plain thread-state call.
    let before = unsafe { GetThreadErrorMode() };
    // SAFETY: plain thread-state call, no pointers.
    let guard = match unsafe { SetThreadErrorMode(THREAD_ERROR_MODE(before | SEM_FAILCRITICALERRORS.0), None) } {
        Ok(()) => Some(ErrorModeGuard { before }),
        Err(e) => {
            log::warn!(
                "SetThreadErrorMode(FAILCRITICALERRORS): {report}",
                report = crate::error::Report(&e)
            );
            None
        }
    };
    let out = f(&ErrorBoxOff(PhantomData));
    drop(guard);
    out
}

/// The std route's spawn: `cmd.spawn()` under the spawn lock and inside [`without_error_box`].
pub(crate) fn spawn_std(
    cmd: &mut std::process::Command,
    _lock: &SpawnLockGuard,
    _off: &ErrorBoxOff,
) -> io::Result<std::process::Child> {
    #[allow(clippy::disallowed_methods, reason = "spawn_lock is held: `_lock`")]
    cmd.spawn()
}

/// The sole `CreateProcessW` call site of the raw backend. The caller
/// pre-fills `si.StartupInfo` (`dwFlags`/`hStd*`) and `si.lpAttributeList`, and passes a mutable
/// NUL-terminated `cmdline` (`CreateProcessW` may edit it in place). Sets `si.StartupInfo.cb` here
/// so every caller gets the extended-struct size right. Returns the owned process handle + pid.
///
/// `bInheritHandles` is TRUE exactly when `si.lpAttributeList` (the HANDLE_LIST) is set, so the
/// child inherits only the listed handles, never every inheritable handle of this process.
/// Microsoft's guidance ([`UpdateProcThreadAttribute`]) is to pass the list with `bInheritHandles`
/// TRUE; `STARTF_USESTDHANDLES` requires `bInheritHandles` ([`STARTUPINFOW`]), so cosca passes a
/// list whenever it sets the flag. The list scopes the child, not the window: another spawner in
/// this process that passes `bInheritHandles` TRUE with no list can still take a listed handle
/// while it is inheritable. See the module doc of `child::spawn::windows_raw`.
///
/// `_off`: the call runs with critical-error boxes off for this thread only ([`without_error_box`]).
///
/// [`UpdateProcThreadAttribute`]: https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute
/// [`STARTUPINFOW`]: https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/ns-processthreadsapi-startupinfow
pub(crate) fn create_process(
    _off: &ErrorBoxOff,
    app: Option<&[u16]>,
    cmdline: &mut [u16],
    si: &mut STARTUPINFOEXW,
    env: Option<&[u16]>,
    cwd: &Option<Vec<u16>>,
    flags: u32,
) -> Result<(OwnedHandle, u32), Error> {
    si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
    let mut pi = PROCESS_INFORMATION::default();
    let app = app.map_or(PCWSTR::null(), |w| PCWSTR(w.as_ptr()));
    let cwd = cwd.as_ref().map_or(PCWSTR::null(), |w| PCWSTR(w.as_ptr()));
    let env_ptr = env.map(|b| b.as_ptr() as *const core::ffi::c_void);
    let inherit = !si.lpAttributeList.0.is_null();
    debug_assert!(
        si.StartupInfo.dwFlags.0 & STARTF_USESTDHANDLES.0 == 0 || inherit,
        "STARTF_USESTDHANDLES requires a HANDLE_LIST"
    );
    // SAFETY: all pointers are valid for the call; `cmdline` is a mutable NUL-terminated buffer
    // `CreateProcessW` may edit in place; `&si.StartupInfo` is backed by the full `STARTUPINFOEXW`
    // (cb set above, EXTENDED_STARTUPINFO_PRESENT in `flags`).
    unsafe {
        CreateProcessW(
            app,
            Some(PWSTR(cmdline.as_mut_ptr())),
            None,
            None,
            inherit,
            PROCESS_CREATION_FLAGS(flags),
            env_ptr,
            cwd,
            &si.StartupInfo,
            &mut pi,
        )
    }
    .map_err(|e| Error::Io(win32_io_error(e)))?;
    // SAFETY: `CreateProcessW` succeeded, so `hProcess` is a valid handle we now own.
    let proc = unsafe { OwnedHandle::from_raw_handle(pi.hProcess.0) };
    // SAFETY: `hThread` is owned and unneeded; close it. This runs under the spawn lock, so a
    // panic here (debug_assert) would poison the lock and cascade to every future spawn — log only.
    if let Err(e) = unsafe { CloseHandle(pi.hThread) } {
        log::debug!("CloseHandle(hThread): {report}", report = crate::error::Report(&e));
    }
    Ok((proc, pi.dwProcessId))
}

#[cfg(test)]
#[path = "proc_tests.rs"]
mod proc_tests;
