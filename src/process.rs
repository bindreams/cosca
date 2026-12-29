//! An open handle on a process this process did not spawn — NO stdio (its pipes belong to its
//! real parent). The handle is opened from a `ProcessId`, never a bare pid, and every act through
//! it (`kill`, `terminate`, `wait*`, `graceful_shutdown`) reaches that process or reports it gone,
//! never a later holder of its pid. The tree acts (`kill_tree`, `terminate_tree`,
//! `graceful_shutdown_tree`) walk by identity and signal each member, through a handle opened by
//! its identity: a pidfd proved to name it on Linux, a process handle on Windows, an audit token on
//! macOS. The tree acts signal the root through this handle instead of a second open of it.
//! `wait()` is a death-watch, not an exit-status wait (see `Process::wait`). Its tree is
//! [`ProcessId::children`] and [`ProcessId::parent`].

use std::time::Duration;

use crate::containment::{RecordedExitWait, RootExit};
use crate::error::Error;
use crate::identity::{Liveness, ProcessId, RawPid};
use crate::os_process::{Exit, OsProcess};
use crate::signal::{Sent, Sig};

#[path = "process/graceful.rs"]
mod graceful;

/// An open handle on a process, held since [`open`](Self::open). Acts through the handle
/// (`kill`, `terminate`, `wait*`, `graceful_shutdown`) reach this process or report it gone; never
/// a later holder of its pid. The tree acts (`kill_tree`, `terminate_tree`,
/// `graceful_shutdown_tree`) signal each member through a handle opened by its identity, and the
/// root through this handle. Not `Clone`: open the [`ProcessId`] again.
///
/// For a process you spawn, use a [`Child`](crate::Child); to keep a process's identity for a later
/// open, use a [`ProcessId`].
#[derive(Debug)]
pub struct Process {
    id: ProcessId,
    /// Asked only by the handle's own [`OsProcess`], which records what it answers.
    os: Box<dyn OsProcess>,
    exit: RootExit,
}

impl Process {
    /// Open the process `id` names. `Ok(None)`: no process has this identity (it is fully gone, or
    /// its pid now names another process). On Linux before 6.9 also a process that has exited, when
    /// its `/proc` entry cannot be read, for whatever reason. Any other process that has exited but is
    /// not yet reaped, or whose handle someone else still holds, opens as `Some` and reads [`Liveness::Dead`].
    ///
    /// # Errors
    ///
    /// - [`Error::Unassessable`]: the process exists but cannot be opened or its identity
    ///   verified (access denied, a `/proc` that is not this pid namespace's).
    /// - [`Error::Unsupported`]: the OS lacks the mechanism (on Linux, a refused `pidfd_open`).
    /// - [`Error::NotThreadGroupLeader`]: on Linux, `id` names a live thread that is not its
    ///   process's leader.
    /// - [`Error::Io`]: the open failed otherwise (on Linux a failed pidfd call: `pidfd_open`, the
    ///   pidfd's inode read, or its `poll`, named for the call below the `Io`; a `poll` that fails after a
    ///   failed `/proc` read is in that failure's `source`). macOS opens no kqueue:
    ///   the first look at the process does ([`wait`](Self::wait)).
    pub fn open(id: ProcessId) -> Result<Option<Process>, Error> {
        Self::open_with(crate::identity::HostKernel, id)
    }

    /// [`open`](Self::open), re-verifying `id` through `kernel`, which the handle then owns.
    pub(crate) fn open_with<K: crate::identity::Kernel + Send + 'static>(
        kernel: K,
        id: ProcessId,
    ) -> Result<Option<Process>, Error> {
        Ok(crate::os_process::open_with(kernel, id)
            .map_err(crate::os_process::OpenFailure::into_open_error)?
            .map(|os| Process {
                id,
                os,
                exit: RootExit::default(),
            }))
    }

    /// [`open`](Self::open) the process holding `pid` now. `Ok(None)` if no process has the pid;
    /// an exited but unreaped one opens as for [`open`](Self::open), so before Linux 6.9 `Ok(None)` does not
    /// prove the number free. Errors as for `open`: a running process whose identity cannot be read is an
    /// `Err`, not `Ok(None)`; usually [`Error::Unassessable`], and on Linux a refused or failed pidfd call is
    /// [`Error::Unsupported`] or [`Error::Io`].
    pub fn open_pid(pid: RawPid) -> Result<Option<Process>, Error> {
        Self::open_pid_with(crate::identity::HostKernel, pid)
    }

    /// [`open_pid`](Self::open_pid), reading the pid's identity and opening it through `kernel`, as
    /// [`open_with`](Self::open_with) does.
    pub(crate) fn open_pid_with<K: crate::identity::Kernel + Send + 'static>(
        kernel: K,
        pid: RawPid,
    ) -> Result<Option<Process>, Error> {
        Ok(crate::os_process::open_pid_with(kernel, pid)
            .map_err(crate::os_process::OpenFailure::into_open_error)?
            .map(|(id, os)| Process {
                id,
                os,
                exit: RootExit::default(),
            }))
    }

    /// An open handle on this process itself. Errors as for [`open`](Self::open).
    pub fn current() -> Result<Process, Error> {
        Process::open(ProcessId::try_current()?).map(|p| p.expect("the current process is not gone from itself"))
    }

    /// The stable identity (`(pid, key)`).
    pub fn id(&self) -> ProcessId {
        self.id
    }

    /// Whether the process is still running (zombie-exclusive), read through the handle.
    /// [`Liveness::Dead`] once it has exited, [`Liveness::Unknown`] when the look fails (on
    /// Windows, a handle without `SYNCHRONIZE` on a process that has not exited; on macOS, a refused
    /// read of its unique id or state, or a failed `poll` of its exit watch).
    pub fn is_alive(&self) -> Liveness {
        match self.os().exited() {
            Ok(exit) => exit.liveness(),
            Err(e) => {
                log::debug!(
                    "is_alive: reading the exit state of pid {} failed: {report}",
                    self.id.pid(),
                    report = crate::error::Report(&e)
                );
                Liveness::Unknown
            }
        }
    }

    /// Block until the process exits. Death-watch: returns `()`, not an
    /// `ExitStatus` ([`Child::wait`](crate::Child::wait) returns one, as the parent). Non-reaping.
    /// Returns at once for a process that has already exited. On macOS
    /// "exited" is a zombie or gone: once this returns, [`ProcessId::is_alive`] never reads `Alive`.
    /// `Err` only on a wait failure; on Windows, for a handle without `SYNCHRONIZE`, while the
    /// process runs (`ERROR_ACCESS_DENIED`). On macOS the first look (a wait, timed wait or
    /// [`is_alive`](Self::is_alive)) arms the process's exit watch, a kqueue; a blocking wait on a
    /// running process holds one more until it returns. A wait can also fail with [`Error::Io`] when
    /// either cannot be created or armed (`EMFILE`), or [`Error::Unassessable`] when the process's
    /// unique id or state cannot be read.
    ///
    /// On macOS, a process that asks to be traced (`PT_TRACE_ME`, as a program launched under a
    /// debugger does) and exits before a signal reaches it is a zombie whose exit the kernel reports
    /// to its parent alone. A `wait` that was already blocked then returns once the parent waits for
    /// it or exits. [`is_alive`](Self::is_alive), a new `wait` and the end of a
    /// [`wait_timeout`](Self::wait_timeout) read the zombie themselves.
    pub fn wait(&self) -> Result<(), Error> {
        let exited = crate::os_process::drive::exited_held(self.os(), None)?;
        debug_assert!(exited);
        Ok(())
    }

    /// Block up to `timeout` for the process to exit. `Ok(true)` = exited; `Ok(false)` =
    /// still alive at expiry. `Duration::ZERO` polls once. Errors as for [`wait`](Self::wait).
    pub fn wait_timeout(&self, timeout: Duration) -> Result<bool, Error> {
        crate::os_process::drive::exited_held(self.os(), Some(timeout))
    }

    /// Hard-kill the process (`SIGKILL` / `TerminateProcess`). Already-dead ⇒ `Ok`; a real
    /// failure (no rights / `EPERM` / access-denied on a live process) ⇒ `Err`. Once a call through this
    /// handle has seen the exit, nothing is sent.
    /// A process that reused the pid is never signalled, by a different mechanism per OS:
    /// Linux uses `pidfd_send_signal` on the pidfd opened with this handle and Windows pins the
    /// kernel object via its handle. macOS (14.4 and later) has no pidfd; it signals with
    /// `proc_signal_with_audittoken` (the pid plus the process's `p_idversion`, which `exec`
    /// changes), and the kernel checks the version while it holds a reference to the process.
    /// The one residual there: `p_idversion` is 32 bits, so it matches a different process only
    /// if it wrapped by a multiple of 2^32 between the read and the call while the pid was
    /// reused.
    pub fn kill(&self) -> Result<(), Error> {
        crate::os_process::kill(self.os())
    }

    /// The handle as the one that signals the process and looks at it, with the record of its exit
    /// ([`OsProcess for Process`](OsProcess)).
    pub(crate) fn os(&self) -> &dyn OsProcess {
        self
    }
}

/// The held OS process, with the record of its exit: every look records the exit it sees, and once it is seen nothing
/// looks again and nothing is sent.
impl OsProcess for Process {
    fn signal(&self, sig: Sig) -> Result<Sent, Error> {
        if self.exit.is_seen() {
            return Ok(Sent::Exited);
        }
        let sent = self.os.signal(sig)?;
        if sig == Sig::Kill && matches!(sent, Sent::Delivered | Sent::Exited) {
            self.exit.record_certain();
        }
        Ok(sent)
    }

    fn exited(&self) -> Result<Exit<'_>, Error> {
        if self.exit.is_seen() {
            return Ok(Exit::Exited);
        }
        let exit = self.os.exited()?;
        if matches!(exit, Exit::Exited) {
            self.exit.record_seen();
        }
        Ok(exit)
    }

    /// The process's own wait, which on macOS does not look through [`exited`](OsProcess::exited).
    fn exit_wait(&self) -> crate::os_process::ExitWait<'_> {
        Box::new(RecordedExitWait {
            exit: &self.exit,
            wait: self.os.exit_wait(),
        })
    }

    #[cfg(any(target_os = "linux", windows))]
    fn os_handle(&self) -> crate::os_process::child::OsHandle<'_> {
        self.os.os_handle()
    }
}

/// The root of a tree walk that signals it through this handle. Never reaped by this handle, so
/// nothing is sent by its pid on its word (`RootState::unheld`).
impl crate::containment::Root for Process {
    fn pid(&self) -> u32 {
        self.id.pid()
    }

    fn exit(&self) -> &RootExit {
        &self.exit
    }

    fn signal(&self, sig: Sig) -> Result<Sent, Error> {
        self.os().signal(sig)
    }

    fn exited(&self) -> Result<bool, Error> {
        crate::os_process::has_exited(self.os())
    }

    #[cfg(unix)]
    fn state(&self) -> crate::signal::RootState {
        crate::signal::RootState::unheld()
    }

    /// A walk's root: no group is signalled through it, so it lends no pidfd.
    #[cfg(target_os = "linux")]
    fn pidfd(&self) -> Option<crate::containment::RootPidfd<'_>> {
        None
    }
}

#[cfg(test)]
#[path = "process_tests.rs"]
mod process_tests;
