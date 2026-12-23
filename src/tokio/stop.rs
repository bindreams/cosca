//! The async counterparts of [`cosca::stop`](crate::stop): what [`tokio::Child::terminate`], its
//! `graceful_shutdown` and the two tree calls run before they wait, as an action the caller chooses
//! ([`tokio::Command::graceful_stop`](crate::tokio::Command::graceful_stop)) and the functions it is
//! composed of.
//!
//! An action is an async function of a [`StopTarget`], the same type the sync actions take. Each prepared
//! function here is the sync one of the same name over the same target, with its waits awaited: no
//! runtime thread blocks and no wait for a process uses the blocking pool. That holds for these
//! functions, not for an action that also calls the blocking ones of [`cosca::stop`](crate::stop) over
//! the same target. A prepared function that sends and does not wait (`send_ctrl_break_to_group`) is the
//! sync function made `async`, so an action composes it as it composes the others. So is `send_wm_close`,
//! whose awaits are only looks at the root. `send_signal` awaits a cgroup tree's freeze.
//!
//! [`tokio::Child::terminate`]: crate::tokio::Child::terminate

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use crate::error::Error;
use crate::stop::{ClockKind, Deadline, StopTarget, StopWaits};
use crate::tokio::wait::{require_drivers_within, WaitKind};

/// What an async stop action returns: a boxed future of the action's answer that borrows its
/// [`StopTarget`] and is `Send`, so the call that runs it can be spawned. Box an `async` block that
/// awaits the prepared functions of this module:
///
/// ```no_run
/// # #[cfg(unix)] fn demo() {
/// use cosca::tokio::{stop, Command};
/// use cosca::Signal;
///
/// let mut command = Command::new();
/// command.arg("my-service");
/// command.graceful_stop(|target| Box::pin(async move { stop::send_signal(target, Signal::Int).await }));
/// # }
/// ```
pub type StopFuture<'a> = Pin<Box<dyn Future<Output = Result<(), Error>> + Send + 'a>>;

/// The async driver of the waits a stop makes (the proxy's spawn uses the blocking pool, as every async
/// spawn does).
pub(crate) struct AsyncDriver<'a>(pub(crate) &'a crate::Child);

impl StopWaits for AsyncDriver<'_> {
    async fn root_exited(&self, within: Duration) -> Result<bool, Error> {
        crate::tokio::drive::exited_held(self.0.proc.os_process(), Some(within)).await
    }

    async fn root_exited_by(&self, by: Deadline) -> Result<bool, Error> {
        crate::tokio::drive::exited_until(self.0.proc.os_process(), by.at_on(ClockKind::ASYNC_PROCESS_WAIT)).await
    }

    #[cfg(target_os = "linux")]
    async fn tree_frozen(
        &self,
        freeze: &crate::containment::TreeFreeze<'_>,
        within: Option<Duration>,
    ) -> Result<crate::containment::FreezeOutcome, Error> {
        freeze
            .wait_async(within.and_then(crate::tokio::wait::deadline_from))
            .await
    }

    #[cfg(target_os = "linux")]
    async fn tree_frozen_by(
        &self,
        freeze: &crate::containment::TreeFreeze<'_>,
        by: Deadline,
    ) -> Result<crate::containment::FreezeOutcome, Error> {
        freeze.wait_async(by.at_on(ClockKind::Tokio)).await
    }

    #[cfg(windows)]
    type Proxy = crate::tokio::Child;

    #[cfg(windows)]
    async fn start_proxy(
        &self,
        exe: &std::path::Path,
        args: &crate::stop::proxy::protocol::ProxyArgs,
    ) -> Result<(u32, crate::tokio::Child), Error> {
        let mut command = crate::tokio::Command::new();
        crate::stop::proxy::configure_start(command.as_sync_mut(), exe, args)?;
        let proxy = command.spawn().await?;
        Ok((proxy.pid(), proxy))
    }

    #[cfg(windows)]
    async fn wait_proxy(
        &self,
        proxy: &mut crate::tokio::Child,
        after: Duration,
        late: impl FnOnce(Duration) + Send,
        deadline: Option<std::time::Instant>,
    ) -> Result<Option<std::process::ExitStatus>, Error> {
        proxy.wait_saying(after, late, deadline).await
    }
}

/// The stop a child does when its command set none. As [`stop::default`](crate::stop::default), with the
/// proxy's wait awaited on Windows; an async action calls this one, not the sync one.
///
/// # Runtime
///
/// On Unix it is `send_signal` with `SIGTERM`, and needs what that needs. On Windows the direct send needs
/// no runtime, but a stop
/// through the console-event proxy needs a runtime, on which the proxy is started, and no driver. Outside one it
/// panics as tokio does, before it looks at the child, so also for a child that has exited. A stop that can start
/// no proxy needs none: one in a call given a zero timeout, or one for a child the proxy is refused for (cosca did
/// not create it, or it has no identity).
///
/// # Panics
///
/// On Windows: see [`stop::default`](crate::stop::default#panics).
pub async fn default(target: &StopTarget<'_>) -> Result<(), Error> {
    #[cfg(unix)]
    return send_signal(target, crate::Signal::Term).await;
    #[cfg(windows)]
    {
        if !target.created_on_our_console() {
            require_proxy_runtime(target);
        }
        crate::stop::default_with(&AsyncDriver(target.child()), target).await
    }
}

/// Asks for the runtime a proxy for `target` is started on, unless none can be started: the child's handle and
/// the call's timeout say so.
#[cfg(windows)]
#[track_caller]
fn require_proxy_runtime(target: &StopTarget<'_>) {
    if crate::stop::proxy::starts_for(target) {
        require_drivers_within(WaitKind::Proxy, target.timeout().unwrap_or(Duration::MAX));
    }
}

/// Unix: sends `signal`. As [`stop::send_signal`](crate::stop::send_signal), with the same rules, on a root
/// target and on a tree target, and the wait for a cgroup leaf's freeze awaited: no thread blocks. A future
/// dropped during that wait sends nothing and lets go of its hold on the freeze: the leaf is thawed if this
/// was the last call holding a freeze that cosca made. What the freeze cannot do is listed under "When the
/// freeze cannot do its job" in the sync function's docs.
///
/// # Runtime
///
/// On a tree target whose tree freezes (a Linux cgroup leaf), the wait for the freeze is bounded by the call's
/// timeout, and in `graceful_shutdown_tree` by its grace, cut to the timeout. A non-zero bound needs a runtime
/// with the time driver, which the call asks for before it does anything, also when the bound has run out
/// by then. An untimed `terminate_tree`'s send, and one with a zero timeout or grace, need no driver, nor does
/// a send to any other target.
#[cfg(unix)]
pub async fn send_signal(target: &StopTarget<'_>, signal: crate::Signal) -> Result<(), Error> {
    #[cfg(target_os = "linux")]
    if target.covers_tree() && target.child().tree.tree_freezer().is_some() {
        if let Some(within) = target.freeze_within() {
            require_drivers_within(WaitKind::Freeze, within);
        }
    }
    crate::stop::send_signal_with(&AsyncDriver(target.child()), target, signal).await
}

/// Windows: sends `CTRL_BREAK` to the child's console process group from this process, and does not wait.
/// As [`stop::send_ctrl_break_to_group`](crate::stop::send_ctrl_break_to_group).
#[cfg(windows)]
pub async fn send_ctrl_break_to_group(target: &StopTarget<'_>) -> Result<(), Error> {
    crate::stop::send_ctrl_break_to_group(target)
}

/// Windows: sends `event` to the console of the child, from a process of its own. As
/// [`stop::send_console_event_via_proxy`](crate::stop::send_console_event_via_proxy), with the wait for the
/// proxy awaited: no runtime thread blocks, and the wait has no cap unless the call that runs it was given a
/// timeout ([`Child::terminate_timeout`](crate::tokio::Child::terminate_timeout),
/// [`Child::graceful_shutdown_timeout`](crate::tokio::Child::graceful_shutdown_timeout) or their tree forms).
///
/// The proxy is started with [`tokio::Command`](crate::tokio::Command), on the blocking pool as every async
/// spawn is, and the wait for its exit is registered with the OS.
///
/// After a dropped call, whether the event was sent is unknown. A proxy that had started is ended: by the
/// drop, which kills and reaps it before returning, when the call already held it; by the start, when it
/// completes on the pool, if the drop came during the start (the proxy has run since it was created, so it
/// may have attached and sent before it was ended).
///
/// # Runtime
///
/// It needs a runtime, on which the proxy is started, and no driver. Outside one it panics as tokio does, before
/// it looks at the child. A stop that can start no proxy, as [`default`] lists them, needs none.
///
/// # Panics
///
/// On Windows: see
/// [`stop::send_console_event_via_proxy`](crate::stop::send_console_event_via_proxy#panics).
#[cfg(windows)]
pub async fn send_console_event_via_proxy(target: &StopTarget<'_>, event: crate::CtrlEvent) -> Result<(), Error> {
    require_proxy_runtime(target);
    crate::stop::proxy::send(&AsyncDriver(target.child()), target, event).await
}

/// Windows: asks the child's windows to close, and does not wait. As
/// [`stop::send_wm_close`](crate::stop::send_wm_close), with the look at the root awaited: the windows are
/// listed and posted to on the calling thread, which is bounded work that waits for no process.
#[cfg(windows)]
pub async fn send_wm_close(target: &StopTarget<'_>) -> Result<(), Error> {
    crate::stop::send_wm_close_with(&AsyncDriver(target.child()), target).await
}

/// Waits up to `grace` for the child's root to exit, and whether it did, through the child's handle. As
/// [`StopTarget::wait_exit`], awaited: the wait reaps nothing, and the same for a root and a tree target.
///
/// # Runtime
///
/// On Unix, a non-zero `grace` arms a timer and registers the child with the reactor: it needs a runtime
/// with the IO **and** time drivers enabled (the `#[tokio::main]` / `#[tokio::test]` defaults), and on a
/// hand-built runtime missing either, tokio panics rather than returning a typed error, also when the
/// child has already exited. A zero `grace` is one look and needs neither, and so is any `grace` in a call
/// given a zero timeout. On Windows the wait holds no thread and needs neither driver.
pub async fn wait_exit(target: &StopTarget<'_>, grace: Duration) -> Result<bool, Error> {
    let timeout = target.timeout().map_or(grace, |call| call.min(grace));
    require_drivers_within(WaitKind::Exit, timeout);
    crate::stop::wait_exit_with(&AsyncDriver(target.child()), target, grace).await
}

#[cfg(test)]
#[path = "stop_tests.rs"]
mod stop_tests;

#[cfg(all(test, windows))]
#[path = "stop_real_tests.rs"]
mod stop_real_tests;
