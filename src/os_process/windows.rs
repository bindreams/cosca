//! Windows: an [`OsProcess`] over a verified process handle. The handle pins the kernel object, so
//! a pid reused after [`open_with`](super::open_with) can be neither signalled nor mistaken for the original.
//!
//! Opening asks for `PROCESS_QUERY_LIMITED_INFORMATION` and for `SYNCHRONIZE` and `PROCESS_TERMINATE`,
//! and drops each of the two that the process refuses. Without `SYNCHRONIZE` a look reads the exit
//! code, which shows that an exit has begun, but neither that it has finished nor the absence of one:
//! every wait fails with `ERROR_ACCESS_DENIED`. Without `PROCESS_TERMINATE` a kill of a live process
//! fails with the OS's denial.

use std::os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle};

use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, HANDLE};
use windows::Win32::System::Threading::{
    PROCESS_ACCESS_RIGHTS, PROCESS_ALL_ACCESS, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
};

use super::child::{KillRefusal, OsChild, OsHandle, PeekOutcome, TryObserveOutcome};
use super::{Exit, OsProcess, WaitFor};
use crate::error::{win32_io_error, Error};
use crate::identity::{
    resolution_of, windows_exit_look, windows_granted_access, windows_open_dropping_refused, windows_terminate_held,
    HandleIdentity, Kernel, Look, Opened, ProcessId, Termination,
};
use crate::signal::{Sent, Sig};
use crate::wait::exit_only::{self, Target};

#[cfg(feature = "tokio")]
pub(crate) mod registered_wait;
#[cfg(test)]
pub(crate) mod test_event;

/// What a handle `CreateProcess` returned holds: every right, `SYNCHRONIZE` and `PROCESS_TERMINATE`
/// among them.
pub(crate) const CREATE_PROCESS_ACCESS: PROCESS_ACCESS_RIGHTS = PROCESS_ALL_ACCESS;

/// A process named by a handle. It owns the [`Kernel`] it was built with, which a read of the process by
/// its number asks (see [`OsChild::kernel`]).
pub(crate) struct WindowsProcess<K> {
    kernel: K,
    /// `None`: a UAC launch whose `GetProcessId` failed.
    pid: Option<u32>,
    handle: OwnedHandle,
    /// The access the handle was granted: `SYNCHRONIZE` decides how a look reads the exit, and
    /// `PROCESS_TERMINATE` what a refused kill means.
    granted: PROCESS_ACCESS_RIGHTS,
}

impl<K> std::fmt::Debug for WindowsProcess<K> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WindowsProcess")
            .field("pid", &self.pid)
            .field("handle", &self.handle)
            .field("granted", &self.granted)
            .finish_non_exhaustive()
    }
}

impl<K: Kernel + Send> WindowsProcess<K> {
    /// Open the process `id` names, asking `kernel`, which the process then owns. `Ok(None)`: it is
    /// gone, or its pid now names another process.
    pub(crate) fn open(kernel: K, id: ProcessId) -> Result<Option<Self>, Error> {
        let Some((handle, granted)) = open_verified(&kernel, id)? else {
            return Ok(None);
        };
        Ok(Some(Self {
            kernel,
            pid: Some(id.pid()),
            handle,
            granted,
        }))
    }

    /// Open the process holding `pid` now, with the id read through `kernel` from the one handle the
    /// process is built on. `Ok(None)`: no process has the pid.
    pub(crate) fn open_pid(kernel: K, pid: u32) -> Result<Option<(ProcessId, Self)>, Error> {
        let Some((handle, granted)) = open_granted(pid)? else {
            return Ok(None);
        };
        let id = resolution_of("pid", pid, ProcessId::of_held_with(&kernel, pid, handle.as_handle()))?;
        Ok(id.map(|id| {
            (
                id,
                Self {
                    kernel,
                    pid: Some(pid),
                    handle,
                    granted,
                },
            )
        }))
    }

    /// The child `pid` that `CreateProcess` created, by the handle it returned, which holds
    /// [`CREATE_PROCESS_ACCESS`]: its kill is never refused.
    pub(crate) fn for_child(kernel: K, handle: OwnedHandle, pid: u32) -> Self {
        Self {
            kernel,
            pid: Some(pid),
            handle,
            granted: CREATE_PROCESS_ACCESS,
        }
    }

    /// The child that a UAC elevation (`ShellExecuteEx`) created, by the handle it returned, whose
    /// pid is `pid` (`None`: it could not be read), with the access that handle was granted, read
    /// from it here ([`uac_access`]).
    pub(crate) fn for_uac(kernel: K, handle: OwnedHandle, pid: Option<u32>) -> Self {
        let granted = uac_access(HANDLE(handle.as_raw_handle()));
        Self {
            kernel,
            pid,
            handle,
            granted,
        }
    }

    fn raw(&self) -> HANDLE {
        HANDLE(self.handle.as_raw_handle())
    }

    fn has_synchronize(&self) -> bool {
        self.granted.0 & PROCESS_SYNCHRONIZE.0 != 0
    }
}

/// The access the process handle `ShellExecuteEx` returned was granted, read from the handle once,
/// where it is handed over: the kill, the wait and the spawn all take it from there.
fn uac_access(handle: HANDLE) -> PROCESS_ACCESS_RIGHTS {
    access_of_uac_read(windows_granted_access(handle))
}

/// What a UAC handle is taken to be granted, from the result of reading its access. A handle holds
/// `SYNCHRONIZE`: a look and a wait on it depend on that, so one that does not breaks the contract.
/// One whose access cannot be read is taken to hold `SYNCHRONIZE` and no more, so a refused kill of
/// it is a refusal of permission ([`KillRefusal::Permission`]).
pub(crate) fn access_of_uac_read(read: Result<u32, impl std::error::Error + 'static>) -> PROCESS_ACCESS_RIGHTS {
    let granted = match read {
        Ok(access) => PROCESS_ACCESS_RIGHTS(access),
        Err(e) => {
            log::debug!(
                "uac_access: the access granted to an elevated child's handle could not be read ({report})",
                report = crate::error::Report(&e)
            );
            PROCESS_SYNCHRONIZE
        }
    };
    if granted.0 & PROCESS_SYNCHRONIZE.0 == 0 {
        log::warn!("uac_access: an elevated child's handle was not granted SYNCHRONIZE; it cannot be waited on");
        debug_assert!(false, "an elevated child's handle holds SYNCHRONIZE");
    }
    granted
}

/// Whether `handle` still names `id`'s process. `Ok(false)`: the pid was recycled before the
/// open, so the original is gone.
fn holds_process(kernel: &dyn Kernel, handle: HANDLE, id: ProcessId) -> Result<bool, Error> {
    match crate::identity::windows_handle_identity(kernel, handle, id) {
        HandleIdentity::Same => Ok(true),
        HandleIdentity::Different => Ok(false),
        HandleIdentity::Unreadable(e) => Err(Error::Unassessable {
            detail: format!("pid {} opened but its identity could not be verified", id.pid()),
            source: Some(Error::io_cause(win32_io_error(e))),
        }),
    }
}

/// Opens `pid` with the rights it grants (see the module doc). `None`: no process has the pid.
fn open_granted(pid: u32) -> Result<Option<(OwnedHandle, PROCESS_ACCESS_RIGHTS)>, Error> {
    let (opened, granted) = windows_open_dropping_refused(pid, &[PROCESS_SYNCHRONIZE, PROCESS_TERMINATE]);
    match opened {
        // SAFETY: the open hands over a fresh handle that nothing else owns.
        Opened::Found(h) => Ok(Some((unsafe { OwnedHandle::from_raw_handle(h.0 as _) }, granted))),
        Opened::Gone => Ok(None),
        // `Denied` is not absence. It can also be a non-access failure that ended the mask search early.
        Opened::Denied(e) => Err(Error::Unassessable {
            detail: format!("pid {pid} could not be opened"),
            source: Some(Error::io_cause(win32_io_error(e))),
        }),
    }
}

/// Opens `id` with the rights it grants (see the module doc), verifies the handle names that
/// process, and returns it with the rights granted. `None`: it is gone, or its pid was recycled
/// before the open.
pub(crate) fn open_verified(
    kernel: &dyn Kernel,
    id: ProcessId,
) -> Result<Option<(OwnedHandle, PROCESS_ACCESS_RIGHTS)>, Error> {
    let Some((handle, granted)) = open_granted(id.pid())? else {
        return Ok(None); // no such pid => exited
    };
    // The handle already in hand answers the recycle question with no race; a second by-pid
    // lookup would not. An UNREADABLE token is not proof the target is gone, so it is an error.
    if !holds_process(kernel, HANDLE(handle.as_raw_handle()), id)? {
        return Ok(None); // recycled before open - the original is gone
    }
    Ok(Some((handle, granted)))
}

impl<K: Kernel + Send> OsProcess for WindowsProcess<K> {
    fn signal(&self, sig: Sig) -> Result<Sent, Error> {
        match sig {
            Sig::Kill => match windows_terminate_held(&self.kernel, self.raw(), self.granted) {
                Termination::Terminated => Ok(Sent::Delivered),
                Termination::Exited => Ok(Sent::Exited),
                // The caller that goes on to report the refusal warns of it: a refusal warns once.
                Termination::Failed(e) => {
                    log::debug!(
                        "wait: TerminateProcess({}) failed ({report})",
                        super::child_named(self.pid),
                        report = crate::error::Report(&e)
                    );
                    Err(Error::Io(e))
                }
            },
        }
    }

    fn exited(&self) -> Result<Exit<'_>, Error> {
        match windows_exit_look(self.raw(), self.has_synchronize()) {
            Ok(Look::Exited) => Ok(Exit::Exited),
            Ok(Look::Begun) => Ok(Exit::Begun(std::io::Error::from_raw_os_error(
                ERROR_ACCESS_DENIED.0 as i32,
            ))),
            // `exit_look` reports a running process only for a handle that can be waited on.
            Ok(Look::Running) => Ok(Exit::Running(WaitFor::Signalled(self.handle.as_handle()))),
            Err(e) => Err(Error::Io(win32_io_error(e))),
        }
    }

    fn os_handle(&self) -> OsHandle<'_> {
        self.handle.as_handle()
    }
}

impl<K: Kernel + Send> OsChild for WindowsProcess<K> {
    fn pid(&self) -> Option<u32> {
        self.pid
    }

    fn kernel(&self) -> &dyn Kernel {
        &self.kernel
    }

    fn kill_refusal(&self) -> KillRefusal {
        if self.granted.0 & PROCESS_TERMINATE.0 != 0 {
            KillRefusal::Never
        } else {
            KillRefusal::Permission
        }
    }

    fn wait_may_fail(&self) -> bool {
        debug_assert!(self.has_synchronize(), "a child's handle can be waited on");
        false
    }

    fn peek(&self) -> Result<PeekOutcome, Error> {
        debug_assert!(self.has_synchronize(), "a child's handle can be waited on");
        exit_only::peek(&Target::Handle(self.handle.as_handle())).map_err(Error::Io)
    }

    /// A signalled handle's exit code is the record.
    fn try_observe(&self) -> Result<TryObserveOutcome<'_>, Error> {
        debug_assert!(self.has_synchronize(), "a child's handle can be waited on");
        let handle = self.handle.as_handle();
        Ok(match exit_only::peek(&Target::Handle(handle)).map_err(Error::Io)? {
            PeekOutcome::Exit(record) => TryObserveOutcome::Exited(record),
            PeekOutcome::Running => TryObserveOutcome::Running(WaitFor::Signalled(handle)),
            PeekOutcome::Foreign(foreign) => TryObserveOutcome::Foreign(foreign),
        })
    }
}

#[cfg(test)]
#[path = "windows_tests.rs"]
mod windows_tests;
