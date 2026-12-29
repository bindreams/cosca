//! The `CreateProcessW` FFI primitives of the Windows spawn. [`create_process`] is the sole call site of
//! `CreateProcessW`, and of `CreateProcessAsUserW`, which makes a child with a token of the caller's.

use std::io;
use std::marker::PhantomData;
use std::os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::ExitStatusExt;
use std::process::ExitStatus;

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::Diagnostics::Debug::{
    GetThreadErrorMode, SetThreadErrorMode, SEM_FAILCRITICALERRORS, THREAD_ERROR_MODE,
};
use windows::Win32::System::Threading::{
    CreateProcessAsUserW, CreateProcessW, GetExitCodeProcess, PROCESS_CREATION_FLAGS, PROCESS_INFORMATION,
    STARTF_USESTDHANDLES, STARTUPINFOEXW,
};

use crate::containment::windows::ThreadHandle;
use crate::error::{win32_io_error, Error};

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn RtlAreLongPathsEnabled() -> u8;
}

/// Whether this process may use plain paths past `MAX_PATH`: its manifest opts in and the `LongPathsEnabled`
/// policy is set.
pub(crate) fn long_paths_enabled() -> bool {
    // SAFETY: no arguments; reads this process's own state.
    unsafe { RtlAreLongPathsEnabled() != 0 }
}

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

/// Proof that the calling thread is inside [`without_error_box`]. Only that function builds one, and
/// [`create_process`] takes it, so a spawn that skips the guard, or runs on another thread than the
/// guarded one, does not compile (`!Send` and `!Sync`: a `&ErrorBoxOff` cannot cross into a thread). That
/// is why no runtime test checks the wiring.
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

/// The sole call site of `CreateProcessW`, and of `CreateProcessAsUserW`, which makes the child when there is a
/// `token`. The two take the same arguments beside it, and a refusal of the one is never tried on the other. The
/// caller pre-fills `si.StartupInfo` (`dwFlags`/`hStd*`) and `si.lpAttributeList`, and passes a mutable
/// NUL-terminated `cmdline` (`CreateProcessW` may edit it in place). Sets `si.StartupInfo.cb` here
/// so every caller gets the extended-struct size right. Returns the owned process handle, the pid
/// and the initial thread.
///
/// `bInheritHandles` is TRUE exactly when `si.lpAttributeList` (the HANDLE_LIST) is set, so the
/// child inherits only the listed handles, never every inheritable handle of this process.
/// Microsoft's guidance ([`UpdateProcThreadAttribute`]) is to pass the list with `bInheritHandles`
/// TRUE; `STARTF_USESTDHANDLES` requires `bInheritHandles` ([`STARTUPINFOW`]), so cosca passes a
/// list whenever it sets the flag. The list scopes the child, not the window: another spawner in
/// this process that passes `bInheritHandles` TRUE with no list can still take a listed handle
/// while it is inheritable. See the module doc of `child::spawn::windows`.
///
/// `_off`: the call runs with critical-error boxes off for this thread only ([`without_error_box`]).
///
/// [`UpdateProcThreadAttribute`]: https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute
/// [`STARTUPINFOW`]: https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/ns-processthreadsapi-startupinfow
#[allow(
    clippy::too_many_arguments,
    reason = "mirrors the parameter list of the two calls it makes"
)]
pub(crate) fn create_process(
    _off: &ErrorBoxOff,
    token: Option<BorrowedHandle<'_>>,
    app: Option<&[u16]>,
    cmdline: &mut [u16],
    si: &mut STARTUPINFOEXW,
    env: Option<&[u16]>,
    cwd: &Option<Vec<u16>>,
    flags: u32,
) -> Result<(OwnedHandle, u32, ThreadHandle), Error> {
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
    debug_assert!(
        token.is_none_or(|token| !token.as_raw_handle().is_null()),
        "CreateProcessAsUserW takes a null token for none: the spawn refuses it at its entry"
    );
    // The one list of the arguments the two calls share.
    macro_rules! create {
        ($call:ident $(, $token:expr)?) => {
            $call(
                $($token,)?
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
        };
    }
    // SAFETY: all pointers are valid for the call; `cmdline` is a mutable NUL-terminated buffer
    // the call may edit in place; `&si.StartupInfo` is backed by the full `STARTUPINFOEXW`
    // (cb set above, EXTENDED_STARTUPINFO_PRESENT in `flags`); `token` is open for the call.
    unsafe {
        match token {
            Some(token) => create!(CreateProcessAsUserW, Some(HANDLE(token.as_raw_handle()))),
            None => create!(CreateProcessW),
        }
    }
    .map_err(|e| Error::Io(win32_io_error(e)))?;
    // SAFETY: the call succeeded, so `hProcess` is a valid handle we now own.
    let proc = unsafe { OwnedHandle::from_raw_handle(pi.hProcess.0) };
    // SAFETY: as `hProcess`.
    let thread = unsafe { OwnedHandle::from_raw_handle(pi.hThread.0) };
    Ok((
        proc,
        pi.dwProcessId,
        ThreadHandle::new(thread, pi.dwThreadId, pi.dwProcessId),
    ))
}

#[cfg(test)]
#[path = "proc_tests.rs"]
mod proc_tests;
