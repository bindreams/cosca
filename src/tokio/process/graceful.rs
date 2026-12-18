//! Async foreign graceful shutdown — mirrors the sync `Process` graceful methods on the
//! reactor-native grace-wait. No reap anywhere (the real parent collects the zombie).

use std::time::Duration;

use super::Process;
use crate::error::Error;
use crate::stop::{ClockKind, Deadline};

impl Process {
    /// Cooperative-then-forced lone shutdown of the foreign process: `SIGTERM`, wait up to
    /// `grace`, then `SIGKILL` if it has not exited. No `ExitStatus`. Escalation proceeds
    /// even if `SIGTERM` is ignored. Unix only; Windows returns `Unsupported`. `grace` is
    /// relative; `ZERO` polls once, then escalates.
    ///
    /// A watch failure surfaces only after the kill runs. A kill error is the call's error, and the
    /// watch failure joins it as a peer, as for the sync
    /// [`graceful_shutdown`](crate::Process::graceful_shutdown).
    /// Dropping this future mid-grace cancels the watch and performs no further signalling.
    ///
    /// # Runtime
    ///
    /// Needs the IO **and** time drivers on Unix (the `#[tokio::main]`/`#[tokio::test]`
    /// defaults) — missing either, tokio panics rather than returning a typed error.
    pub async fn graceful_shutdown(&self, grace: Duration) -> Result<(), Error> {
        self.terminate()?;
        #[cfg(test)]
        crate::graceful_hooks::run_hook(crate::graceful_hooks::HookPoint::AfterTerminate);
        let call = || format!("graceful_shutdown({})", self.id().pid());
        crate::graceful::after_grace(call, self.wait_timeout(grace).await, || self.kill())?.map_or(Ok(()), Err)
    }

    /// Cooperative-then-forced shutdown of the foreign process's tree: `SIGTERM`-walk, wait
    /// up to `grace` for the **root** to exit, then a hard identity-walk sweep. Best-effort
    /// (the `TreeWalk` contract); no `ExitStatus`. Unix only (Windows `terminate_tree` is
    /// `Unsupported`).
    ///
    /// A grace-watch failure does not strand the tree: the hard sweep still runs, and the
    /// watch error is surfaced afterward; a sweep failure is the call's error, and the watch
    /// failure joins it as a peer, as for the sync call. Dropping this
    /// future mid-grace cancels the watch and performs no further signalling. Runtime
    /// requirements as on [`graceful_shutdown`](Process::graceful_shutdown).
    ///
    /// A caller that cannot wait without a bound uses
    /// [`graceful_shutdown_tree_timeout`](Process::graceful_shutdown_tree_timeout).
    pub async fn graceful_shutdown_tree(&self, grace: Duration) -> Result<(), Error> {
        self.shutdown_tree(grace, None).await
    }

    /// [`Process::graceful_shutdown_tree_timeout`](crate::Process::graceful_shutdown_tree_timeout), awaited.
    pub async fn graceful_shutdown_tree_timeout(&self, grace: Duration, timeout: Duration) -> Result<(), Error> {
        self.shutdown_tree(grace, Deadline::tokio(timeout)).await
    }

    /// Both graceful tree shutdowns: every wait ends by `deadline` (`None`: no bound).
    async fn shutdown_tree(&self, grace: Duration, deadline: Option<Deadline>) -> Result<(), Error> {
        let kernel = crate::identity::spawn_kernel(crate::identity::HostKernel);
        let settling = self.inner.begin_graceful(&kernel)?;
        #[cfg(test)]
        crate::graceful_hooks::run_hook(crate::graceful_hooks::HookPoint::AfterTerminate);
        let grace_end = Deadline::grace_end(deadline, grace, ClockKind::ASYNC_PROCESS_WAIT);
        let watch = crate::tokio::drive::exited_until(self.inner.os(), grace_end).await;
        let swept = self
            .inner
            .kill_tree_settling_async("graceful_shutdown_tree", &settling, deadline)
            .await;
        let call = format!("graceful_shutdown_tree({})", self.id().pid());
        crate::graceful::after_sweep(&call, swept, watch)
    }
}

#[cfg(test)]
#[path = "graceful_tests.rs"]
mod graceful_tests;
