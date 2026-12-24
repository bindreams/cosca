//! Async mirror of the open [`Process`](crate::Process). Opening and signalling delegate
//! synchronously; only the death-watch and the graceful pair are async (`tokio::wait`).
//! NO stdio (its pipes belong to its real parent); acts through the handle reach the process
//! opened, never a later holder of its pid, while the tree acts signal each member through a
//! handle opened by its identity: a pidfd proved to name it on Linux, a process handle on Windows,
//! an audit token on macOS (see [`Process`](crate::Process)); nothing here reaps (the real parent
//! collects the zombie).

use std::time::Duration;

use crate::error::Error;
use crate::identity::{ProcessId, RawPid};
use crate::tokio::wait::{require_drivers, require_drivers_within, WaitKind};

#[path = "process/graceful.rs"]
mod graceful;

/// An async handle on an open process. See [`Process`](crate::Process); the waits are async.
#[derive(Debug)]
pub struct Process {
    inner: crate::process::Process,
}

impl From<crate::process::Process> for Process {
    fn from(inner: crate::process::Process) -> Process {
        Process { inner }
    }
}

impl Process {
    /// Open the process `id` names (see [`Process::open`](crate::Process::open)).
    pub fn open(id: ProcessId) -> Result<Option<Process>, Error> {
        Ok(crate::process::Process::open(id)?.map(Process::from))
    }

    /// Open the process holding `pid` now (see [`Process::open_pid`](crate::Process::open_pid)).
    pub fn open_pid(pid: RawPid) -> Result<Option<Process>, Error> {
        Ok(crate::process::Process::open_pid(pid)?.map(Process::from))
    }

    /// An open handle on this process itself (see [`Process::current`](crate::Process::current)).
    pub fn current() -> Result<Process, Error> {
        crate::process::Process::current().map(Process::from)
    }

    /// The stable identity (`(pid, key)`).
    pub fn id(&self) -> ProcessId {
        self.inner.id()
    }

    /// Whether the process is still running, read through the handle (see
    /// [`Process::is_alive`](crate::Process::is_alive)).
    pub fn is_alive(&self) -> crate::identity::Liveness {
        self.inner.is_alive()
    }

    /// Resolve when the process exits. Death-watch: yields `()`, not an `ExitStatus`.
    /// Non-reaping and signal-free; `Err` only on a watch failure. Dropping the future cancels the
    /// watch on every platform (the Windows registered wait is unregistered). On macOS its errors, and
    /// when it sees the exit of a process that asked to be traced, are as for
    /// [`Process::wait`](crate::Process::wait).
    ///
    /// # Runtime
    ///
    /// On Unix it needs a runtime with the IO **and** time drivers enabled (the `#[tokio::main]` /
    /// `#[tokio::test]` defaults), on every call: missing either, tokio panics rather than returning a
    /// typed error, also when the process has already exited. On Windows the watch holds no thread and
    /// needs neither.
    pub async fn wait(&self) -> Result<(), Error> {
        require_drivers(WaitKind::Exit);
        let exited = crate::tokio::drive::exited_held(self.inner.os(), None).await?;
        debug_assert!(exited);
        Ok(())
    }

    /// Wait up to `timeout` for the process to exit. `Ok(true)` = exited; `Ok(false)` =
    /// still alive at expiry. `Duration::ZERO` polls once, and needs no driver. Non-reaping;
    /// cancellation and runtime requirements as on [`wait`](Process::wait). Errors as for
    /// [`wait`](Process::wait).
    pub async fn wait_timeout(&self, timeout: Duration) -> Result<bool, Error> {
        require_drivers_within(WaitKind::Exit, timeout);
        crate::tokio::drive::exited_held(self.inner.os(), Some(timeout)).await
    }

    /// Hard-kill the process (see [`Process::kill`](crate::Process::kill) for
    /// the per-OS race-freedom contract).
    pub fn kill(&self) -> Result<(), Error> {
        self.inner.kill()
    }

    /// Send `SIGTERM` (signal-only, bound to the opened process). Unix only; Windows returns
    /// `Unsupported`.
    pub fn terminate(&self) -> Result<(), Error> {
        self.inner.terminate()
    }

    /// Best-effort hard identity-walk sweep of the tree (all platforms; the `TreeWalk`
    /// contract — see [`Process::kill_tree`](crate::Process::kill_tree), which says what a member it
    /// leaves running is).
    ///
    /// As the sync [`Process::kill_tree`](crate::Process::kill_tree): same `Ok`, errors and stated
    /// limits. The kill is sent on the calling thread; the wait for the members and the root is
    /// awaited, blocking no runtime thread. [`send_kill_tree`](Self::send_kill_tree) is the call that
    /// only sends.
    ///
    /// Dropping the future after the kills were sent leaves the members killed and stops only the
    /// wait. A caller that cannot wait without a bound uses
    /// [`kill_tree_timeout`](Process::kill_tree_timeout).
    ///
    /// # Runtime
    ///
    /// As [`wait`](Process::wait); the panic comes before anything is sent.
    pub async fn kill_tree(&self) -> Result<(), Error> {
        require_drivers(WaitKind::Exit);
        self.inner
            .kill_tree_with_async("kill_tree", &crate::identity::HostKernel, None)
            .await
    }

    /// [`Process::kill_tree_timeout`](crate::Process::kill_tree_timeout), awaited.
    ///
    /// # Runtime
    ///
    /// As [`wait_timeout`](Process::wait_timeout).
    pub async fn kill_tree_timeout(&self, timeout: Duration) -> Result<(), Error> {
        require_drivers_within(WaitKind::Exit, timeout);
        let deadline = crate::stop::Deadline::tokio(timeout);
        self.inner
            .kill_tree_with_async("kill_tree_timeout", &crate::identity::HostKernel, deadline)
            .await
    }

    /// [`kill_tree`](Self::kill_tree) that sends and does not wait, as the sync
    /// [`Process::send_kill_tree`](crate::Process::send_kill_tree) does: `Ok` says every member the
    /// walk found was sent its kill, not that any has exited.
    pub fn send_kill_tree(&self) -> Result<(), Error> {
        self.inner.send_kill_tree()
    }

    /// Best-effort graceful (`SIGTERM`) identity-walk sweep. Unix only; Windows returns
    /// `Unsupported` (see [`Process::terminate_tree`](crate::Process::terminate_tree)).
    /// A failure is a [`StopError`](crate::stop::StopError) saying how the send went, as for the sync call.
    /// Errors, and what `Ok` says, are the sync call's.
    pub fn terminate_tree(&self) -> Result<(), crate::stop::StopError> {
        self.inner.terminate_tree()
    }
}

#[cfg(test)]
#[path = "process_tests.rs"]
mod process_tests;
