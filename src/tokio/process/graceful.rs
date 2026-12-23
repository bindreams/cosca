//! Async foreign graceful shutdown — mirrors the sync `Process` graceful methods on the
//! reactor-native grace-wait. No reap anywhere (the real parent collects the zombie).

use std::time::Duration;

use super::Process;
use crate::containment::tree_kill::wait_for_member_async;
use crate::error::Error;
use crate::identity::{spawn_kernel, HostKernel, SpawnKernel};
use crate::stop::{ClockKind, Deadline};
use crate::tokio::drive::exited_held;
use crate::tokio::wait::{require_drivers, require_drivers_within, WaitKind};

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
    /// defaults): missing either, tokio panics before anything is signalled, rather than returning a
    /// typed error. A zero `grace` needs neither: nothing is waited for.
    pub async fn graceful_shutdown(&self, grace: Duration) -> Result<(), Error> {
        require_drivers_within(WaitKind::Exit, grace);
        self.terminate()?;
        #[cfg(test)]
        crate::graceful_hooks::run_hook(crate::graceful_hooks::HookPoint::AfterTerminate);
        let call = || format!("graceful_shutdown({})", self.id().pid());
        let watch = exited_held(self.inner.os(), Some(grace)).await;
        crate::graceful::after_grace(call, watch, || self.kill())?.map_or(Ok(()), Err)
    }

    /// Cooperative-then-forced shutdown of the foreign process's tree: `SIGTERM`-walk, wait
    /// up to `grace` for the root and every member the walk listed to exit, then a hard identity-walk
    /// sweep. Best-effort (the `TreeWalk` contract); no `ExitStatus`. Unix only (Windows `terminate_tree`
    /// is `Unsupported`). The calling process, where it is the root or a member, is signalled and swept as any
    /// other, but not waited for: it cannot exit during the call.
    ///
    /// A grace-watch failure does not strand the tree: the hard sweep still runs, and the
    /// watch error is surfaced afterward; a sweep failure is the call's error, and the watch
    /// failure joins it as a peer, as for the sync call. Dropping this
    /// future mid-grace cancels the watch and performs no further signalling.
    ///
    /// A caller that cannot wait without a bound uses
    /// [`graceful_shutdown_tree_timeout`](Process::graceful_shutdown_tree_timeout).
    ///
    /// # Runtime
    ///
    /// Needs the IO **and** time drivers on Unix, also at a zero `grace`, because the sweep waits for what
    /// it killed: missing either, tokio panics before anything is signalled.
    pub async fn graceful_shutdown_tree(&self, grace: Duration) -> Result<(), Error> {
        require_drivers(WaitKind::Exit);
        self.shutdown_tree(&spawn_kernel(HostKernel), grace, None).await
    }

    /// [`Process::graceful_shutdown_tree_timeout`](crate::Process::graceful_shutdown_tree_timeout), awaited.
    ///
    /// # Runtime
    ///
    /// As [`graceful_shutdown_tree`](Process::graceful_shutdown_tree). A zero `timeout` needs neither driver:
    /// nothing is waited for.
    pub async fn graceful_shutdown_tree_timeout(&self, grace: Duration, timeout: Duration) -> Result<(), Error> {
        require_drivers_within(WaitKind::Exit, timeout);
        self.shutdown_tree(&spawn_kernel(HostKernel), grace, Deadline::tokio(timeout))
            .await
    }

    /// Both graceful tree shutdowns, reading through `kernel`: every wait ends by `deadline` (`None`: no
    /// bound).
    pub(crate) async fn shutdown_tree(
        &self,
        kernel: &SpawnKernel,
        grace: Duration,
        deadline: Option<Deadline>,
    ) -> Result<(), Error> {
        let mut settling = self.inner.begin_graceful(kernel)?;
        #[cfg(test)]
        crate::graceful_hooks::run_hook(crate::graceful_hooks::HookPoint::AfterTerminate);
        let call = || format!("graceful_shutdown_tree({})", self.id().pid());
        let by = Deadline::grace_by(deadline, grace, ClockKind::ASYNC_PROCESS_WAIT);
        let grace_end = by.and_then(|by| by.at_on(ClockKind::ASYNC_PROCESS_WAIT));
        let root = if crate::graceful::is_caller(self.id()) {
            Ok(false)
        } else {
            crate::tokio::drive::exited_until(self.inner.os(), grace_end).await
        };
        let watch = crate::graceful::watch_tree(
            call,
            root,
            settling.take_listed(),
            || by.is_some_and(|by| by.passed()),
            |id| wait_for_member_async(&**kernel, id, grace_end),
        )
        .await
        .into_failure();
        let swept = self
            .inner
            .kill_tree_settling_async("graceful_shutdown_tree", &settling, deadline)
            .await;
        crate::graceful::after_sweep(&call(), swept, watch)
    }
}

#[cfg(test)]
#[path = "graceful_tests.rs"]
mod graceful_tests;
