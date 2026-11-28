//! Async `Child` graceful shutdown: `graceful_shutdown` and `graceful_shutdown_tree` are the sync
//! `Child`'s cores (`child::graceful::shutdown`), run over this `Child`'s awaited [`Waits`].

use std::process::ExitStatus;
use std::time::Duration;

use super::Child;
use crate::child::graceful::shutdown::Waits;
#[cfg(unix)]
use crate::child::graceful::HoldersShutdown;
use crate::containment::dispatch::{SweepFailure, Swept};
use crate::containment::TreeDrain;
use crate::error::Error;
use crate::stop::{ClockKind, Deadline, StopTarget, StopWaits};
use crate::tokio::stop::AsyncDriver;

impl Child {
    /// Send the child its cooperative shutdown signal — a request to exit, not an order.
    /// Signal-only: does not wait or reap.
    ///
    /// Awaits the child's stop action
    /// ([`Command::graceful_stop`](crate::tokio::Command::graceful_stop); [`stop::default`](crate::tokio::stop::default)
    /// when none was set) on a [`StopTarget`] that stands for the root alone, and answers
    /// what the action answers: the sync [`Child::terminate`](crate::Child::terminate) with the same
    /// default, awaited. The prepared functions of [`tokio::stop`](crate::tokio::stop) apply the rules of
    /// the sync ones, whoever calls them. After a future dropped while it holds the Windows console-event
    /// proxy, the proxy is ended and whether the event was sent is unknown (see
    /// `tokio::stop::send_console_event_via_proxy` for a drop during the proxy's start).
    ///
    /// On Unix the default is an identity-bound `SIGTERM` to this process alone, so it cannot race a
    /// concurrent reap onto a recycled pid.
    /// On Windows it is `CTRL_BREAK`, sent directly to the child's own **console process group** or by the
    /// console-event proxy, exactly as for the sync [`Child::terminate`](crate::Child::terminate), and
    /// [`stop::default`](crate::stop::default) says which child gets which and which are refused. `kill`
    /// is the always-available alternative.
    ///
    /// **What it reaches, what it refuses, and what success proves on Windows** are those of the sync
    /// [`Child::terminate`](crate::Child::terminate).
    ///
    /// **What a failure says of the send.** The error is a [`StopError`](crate::stop::StopError), as for the
    /// sync [`Child::terminate`](crate::Child::terminate): the error the action answered, and how its last
    /// prepared send went ([`outcome`](crate::stop::StopError::outcome), a [`SendOutcome`](crate::stop::SendOutcome)).
    ///
    /// **Every error means nothing was killed, and that nothing was sent or that a check after the send failed,
    /// except on Windows through the proxy:** an [`Error::Unassessable`](crate::error::Error::Unassessable) and an
    /// [`Error::MayHaveStarted`](crate::error::Error::MayHaveStarted) from the proxy's start say whether
    /// it was sent is unknown ([`Unknown`](crate::stop::SendOutcome::Unknown)). On Linux that includes a refused `pidfd_open`, which is `Unsupported` (see
    /// [`Error::Unsupported`](crate::error::Error::Unsupported)).
    ///
    /// **Windows, before the child has run.** As for the sync [`Child::terminate`](crate::Child::terminate) and
    /// [`stop::default`](crate::stop::default).
    ///
    /// **Windows, after the exit has been observed.** A console control event is addressed by pid
    /// alone. This handle pins the child's pid for its whole life, as the sync [`Child`](crate::Child)
    /// does, so a send never reaches a reissued pid. The call answers `Ok` before and after the exit
    /// has been observed (the direct send succeeds on the pinned pid, and the proxy path answers an
    /// exited child before it asks, see `stop::send_console_event_via_proxy`), except for a child
    /// created on this process's console that leads no group: the direct send refuses it with
    /// `Unsupported` before and after the exit alike.
    ///
    /// **A macOS graphically-elevated child** is refused, as for the sync
    /// [`Child::terminate`](crate::Child::terminate).
    ///
    /// **macOS, a root launchd holds** is refused with nothing sent, and an `Unknown` root is signalled
    /// through the handle, as for the sync [`Child::kill`](crate::Child::kill).
    ///
    /// See [`terminate_timeout`](Child::terminate_timeout) to bound the waits.
    ///
    /// # Runtime
    ///
    /// The default action on Unix waits for nothing and needs no driver; on Windows it may start the
    /// console-event proxy, on the blocking pool, and awaits its exit through a wait registered with the
    /// OS, which occupies no runtime thread; its timers (the warning that the proxy is slow, and a timeout) need
    /// the time driver. An action that awaits
    /// [`tokio::stop::wait_exit`](crate::tokio::stop::wait_exit) with a non-zero grace needs, on Unix, a
    /// runtime with the IO **and** time drivers enabled, as that function documents.
    ///
    /// # Panics
    ///
    /// On Windows: see [`stop::default`](crate::stop::default#panics).
    pub async fn terminate(&self) -> Result<(), crate::stop::StopError> {
        crate::child::graceful::shutdown::terminate(self, None).await
    }

    /// [`terminate`](Child::terminate), with a bound on the waits cosca makes for the stop action: they end by
    /// `timeout` from the call's start. This is the sync [`Child::terminate_timeout`](crate::Child::terminate_timeout),
    /// awaited, with what it says of the bound (which waits it covers, and what is not covered), of `wait_exit`
    /// and of the answers when the console-event proxy has not answered by then, or the timeout was past before
    /// it would be started. The timeout is the caller's own, and one too large for the clock is no bound.
    ///
    /// The proxy's start, which on Windows waits for a blocking-pool thread, is not bounded either: the sync
    /// call's rule for a timeout that passes before the start holds.
    ///
    /// A sync wait inside an async action ([`StopTarget::wait_exit`](crate::stop::StopTarget::wait_exit), or the
    /// proxy wait of the sync [`stop::default`](crate::stop::default)) blocks the runtime's thread and is timed on
    /// the real clock, for what is left of the timeout on tokio's clock when it starts. With tokio's clock paused,
    /// nothing advances it during such a wait, so each one can run that whole time in real time, and the call can
    /// answer `TimedOut` before tokio's clock reaches the timeout.
    ///
    /// # Runtime
    ///
    /// As [`terminate`](Child::terminate): an action that awaits
    /// [`tokio::stop::wait_exit`](crate::tokio::stop::wait_exit) needs, on Unix, a runtime with the IO **and**
    /// time drivers enabled, and the deadline is read on tokio's clock.
    ///
    /// # Panics
    ///
    /// On Windows: see [`stop::default`](crate::stop::default#panics).
    pub async fn terminate_timeout(&self, timeout: Duration) -> Result<(), crate::stop::StopError> {
        crate::child::graceful::shutdown::terminate(self, crate::stop::Deadline::tokio(timeout)).await
    }

    /// Cooperative-then-forced lone shutdown: [`terminate`](Child::terminate), wait up to
    /// `grace` for the child to exit, then hard-kill it if it has not — reaping either way and
    /// returning its `ExitStatus`. The status distinguishes a graceful exit from a forced one —
    /// best-effort at the boundary: a child that exits of its own accord between the grace
    /// elapsing and the kill landing reports its own status. Escalation proceeds even if the
    /// child ignores the cooperative signal. `grace` is relative; `Duration::ZERO` signals,
    /// polls once, then escalates.
    ///
    /// The cooperative half is [`terminate`](Child::terminate): the child's stop action
    /// ([`Command::graceful_stop`](crate::tokio::Command::graceful_stop), else
    /// [`stop::default`](crate::tokio::stop::default)) awaited on a root target, and every caveat on it applies. An
    /// error of the action propagates immediately: no grace is waited, nothing is killed, and the child
    /// is left running for the caller to `kill`. The escalation after the grace names what was sent
    /// before it as what the action's last prepared send sent, or "the stop action" when it made none, and
    /// as nothing when the last send was not sent.
    ///
    /// The grace starts when the stop action returns: an action that does not return holds the call.
    ///
    /// An untaken stdin pipe stays open through the grace: unlike [`wait`](Child::wait), the grace
    /// does not close it, so the signal, not an EOF on stdin, is what ends the child. The reap
    /// after the exit or the kill closes it.
    ///
    /// **Windows: the two halves have different radii.** The cooperative half reaches the child's whole
    /// console group when it is sent directly, and every process on the child's console when it goes
    /// through the proxy (see [`terminate`](Child::terminate)); the forced half reaches only the
    /// child. So a descendant that stayed in the child's group, or on its console, can be left
    /// told-to-exit but not killed: if the child itself exits within `grace`, this returns `Ok` while
    /// that descendant — possibly hung mid-shutdown — keeps running, with no hard backstop and no
    /// error. For a leaf child, the common case, the two radii are identical. Two routes give matched
    /// radii: the tree variants on a contained root
    /// ([`graceful_shutdown_tree`](Child::graceful_shutdown_tree) plus [`kill_tree`](Child::kill_tree)),
    /// or each level shutting down its own children.
    ///
    /// **Neither route is available to the holder of a nested contained child.** Its `_tree`
    /// ops are `Unsupported` by design, and the root that owns its teardown lives in the
    /// intermediate process that spawned it. What that holder can do is exactly this call: the
    /// cooperative half reaches the nested child's own group and the forced half reaches the
    /// child. Anything below it that left that group is the intermediate's business — and if the
    /// intermediate is itself contained by *its* holder, `kill_tree` there is the backstop.
    ///
    /// Dropping this future mid-grace cancels the exit watch (the `AsyncFd` deregisters and
    /// the fd closes) and performs no further signalling — the child stays owned, and
    /// `Drop`'s teardown still applies.
    ///
    /// A watch failure never skips the kill and reap; it surfaces only after they run. A kill or
    /// reap error is the call's error (the child then stays owned — `Drop`'s teardown applies), and
    /// the watch failure joins it as a peer, as for the sync
    /// [`graceful_shutdown`](crate::Child::graceful_shutdown).
    ///
    /// # Runtime
    ///
    /// Needs a runtime with the IO **and** time drivers enabled (the `#[tokio::main]` /
    /// `#[tokio::test]` defaults) — on a hand-built runtime missing either, tokio panics
    /// rather than returning a typed error.
    ///
    /// Behaves as the sync [`graceful_shutdown`](crate::Child::graceful_shutdown), awaiting each wait. The wait for
    /// the killed root has no bound: a caller that cannot wait without one uses
    /// [`graceful_shutdown_timeout`](Child::graceful_shutdown_timeout).
    ///
    /// # Panics
    ///
    /// On Windows: see [`stop::default`](crate::stop::default#panics).
    pub async fn graceful_shutdown(&mut self, grace: Duration) -> Result<ExitStatus, Error> {
        crate::child::graceful::shutdown::shutdown_lone(self, grace, None).await
    }

    /// As [`Child::graceful_shutdown_timeout`](crate::Child::graceful_shutdown_timeout), awaited; `timeout` is
    /// counted on tokio's clock. A sync wait in the action is not: see
    /// [`terminate_timeout`](Child::terminate_timeout). Everything it says of the bound, the answer and the handle holds.
    ///
    /// # Runtime
    ///
    /// As [`graceful_shutdown`](Child::graceful_shutdown).
    ///
    /// # Panics
    ///
    /// On Windows: see [`stop::default`](crate::stop::default#panics).
    pub async fn graceful_shutdown_timeout(&mut self, grace: Duration, timeout: Duration) -> Result<ExitStatus, Error> {
        crate::child::graceful::shutdown::shutdown_lone(self, grace, Deadline::tokio(timeout)).await
    }

    /// Cooperative-then-forced shutdown of the contained tree: run the child's stop action
    /// ([`Command::graceful_stop`](crate::tokio::Command::graceful_stop), else
    /// [`stop::default`](crate::tokio::stop::default)) awaited on a tree target, which by default sends the group its
    /// graceful signal (`SIGTERM` via `killpg`/cgroup, or `CTRL_BREAK` to the job/console group), wait
    /// up to `grace`, then hard-sweep any survivors and reap the root. Returns the root's
    /// `ExitStatus`. Requires an actionable containment mechanism (errors `Unsupported`
    /// otherwise — use [`graceful_shutdown`](Child::graceful_shutdown) for a lone child).
    /// Works on all platforms.
    ///
    /// **What the grace-wait watches depends on the mechanism.** On one with a real kernel
    /// drain edge ([`Containment::can_observe_drain`](crate::containment::Containment::can_observe_drain)
    /// — cgroup v2, a Windows job object, the macOS fd marker), the whole `grace` is spent
    /// watching the *entire tree* drain, and the hard sweep below runs only if `grace` elapses
    /// before the tree does — never on a tree that already cleared on its own. On every other
    /// mechanism (`ProcessGroup`, `Session`, `TreeWalk`) there is no kernel edge to observe
    /// descendants draining, so the wait watches the **root only** and the sweep always runs
    /// afterward regardless of what it saw.
    ///
    /// **Windows.** What the default signals, what it refuses, what the grace costs and what success
    /// proves are those of the sync [`Child::graceful_shutdown_tree`](crate::Child::graceful_shutdown_tree).
    ///
    /// The grace-wait is **non-reaping** (watches exit without collecting it), so a subsequent
    /// hard sweep runs while the root's pid — and thus the `killpg` group id — is still valid;
    /// reaping first could let `killpg` hit a recycled group. A skipped or no-op sweep alike
    /// preserve a graceful exit's status (the lone backstop no-ops on an already-dead root).
    ///
    /// Dropping this future mid-grace cancels the exit watch (on all platforms) and performs no
    /// further signalling — the
    /// child stays owned, and `Drop`'s teardown still applies.
    ///
    /// A watch failure never skips the sweep and reap. A sweep error is the call's error over it
    /// — and over a graceful root exit (survivors may remain) — and so is a reap
    /// error once the sweep succeeded. After a failed sweep the call looks at the root once, without
    /// waiting, as the sync call does. A refused graceful signal and then the watch failure join the
    /// error as peers, as for the sync
    /// [`graceful_shutdown_tree`](crate::Child::graceful_shutdown_tree).
    ///
    /// **A refused or unconfirmed graceful signal never skips the grace wait and hard sweep
    /// either.** If the signal went out and the check after it fails (a live member refuses it, or
    /// a member's state cannot be confirmed, whatever the error's variant: see
    /// [`terminate_tree`](Child::terminate_tree)), the grace is still waited and the sweep
    /// still runs, so a member that only needed the follow-up `SIGKILL` does not strand the
    /// rest of the tree. A subsequent successful sweep is fresher, positive proof the group
    /// cleared, which supersedes the earlier refusal: it is logged and discarded, and this
    /// call reports `Ok`. If the sweep fails too, the refusal is a peer of its error. A send that was made
    /// goes on to the grace and the sweep, whoever it reached. One that was not sent at all (`NoConsole`, an
    /// invalid process group, a root whose number may name another process, an fd marker whose group send
    /// failed with nothing else signalled) returns at once: there is nothing for a grace wait or sweep to act
    /// on yet.
    ///
    /// **The grace starts when the stop action returns.** An action that does not return holds the call.
    ///
    /// **An action's error ends the call before its grace unless its last prepared send was made.** When
    /// the last prepared send of the child's stop action was refused, or failed before it was made, or the
    /// action made none, the action's own `Err` is the call's answer, with nothing waited and nothing
    /// killed; this holds even when an earlier send of the same action went out and a later step failed.
    /// When its last prepared send was made, the call goes on to the grace and the sweep and keeps the
    /// action's error as the refusal above. An action of the caller's own that makes no prepared send and
    /// returns `Ok` goes on to the grace and the sweep, with nothing assumed about what it sent. An action that
    /// returns `Ok` after its last prepared send was refused goes on the same way, and the refusal is logged at
    /// `debug`.
    ///
    /// A refused Linux `pidfd_open` while watching the root is `Unsupported` (see [`Error::Unsupported`](crate::error::Error::Unsupported)); it is a
    /// watch failure where the grace watches the root (a mechanism with no drain edge), so the sweep still runs.
    ///
    /// An untaken stdin pipe stays open through the grace, as for
    /// [`graceful_shutdown`](Child::graceful_shutdown): the signal, not an EOF on stdin, is what
    /// ends the root.
    ///
    /// # Runtime
    ///
    /// Needs a runtime with the IO **and** time drivers enabled (the
    /// `#[tokio::main]` / `#[tokio::test]` defaults) — missing either, tokio panics rather
    /// than returning a typed error. On Windows the grace-wait holds no thread, and needs the time driver.
    ///
    /// **A root reaped by something else, a root its handle cannot vouch for, and one launchd
    /// holds** are answered as for the sync
    /// [`graceful_shutdown_tree`](crate::Child::graceful_shutdown_tree), with the grace awaited.
    ///
    /// The wait for the members the sweep killed, and for the root, has no bound: a caller that cannot wait for
    /// them without one uses [`graceful_shutdown_tree_timeout`](Child::graceful_shutdown_tree_timeout), and the
    /// sync [`graceful_shutdown_tree`](crate::Child::graceful_shutdown_tree) says why a composition of
    /// `terminate_tree`, `wait_tree_timeout` and `send_kill_tree` is not a replacement.
    ///
    /// # Panics
    ///
    /// On Windows: see [`stop::default`](crate::stop::default#panics).
    pub async fn graceful_shutdown_tree(&mut self, grace: Duration) -> Result<ExitStatus, Error> {
        crate::child::graceful::shutdown::shutdown_tree(self, grace, None).await
    }

    /// As [`Child::graceful_shutdown_tree_timeout`](crate::Child::graceful_shutdown_tree_timeout), awaited;
    /// `timeout` is counted on tokio's clock. A sync wait in the action is not: see
    /// [`terminate_timeout`](Child::terminate_timeout). Everything it says of the bound, the answer and the handle holds.
    ///
    /// # Runtime
    ///
    /// As [`graceful_shutdown_tree`](Child::graceful_shutdown_tree).
    ///
    /// # Panics
    ///
    /// On Windows: see [`stop::default`](crate::stop::default#panics).
    pub async fn graceful_shutdown_tree_timeout(
        &mut self,
        grace: Duration,
        timeout: Duration,
    ) -> Result<ExitStatus, Error> {
        crate::child::graceful::shutdown::shutdown_tree(self, grace, Deadline::tokio(timeout)).await
    }
}

impl StopWaits for Child {
    async fn root_exited(&self, within: Duration) -> Result<bool, Error> {
        AsyncDriver(&self.inner).root_exited(within).await
    }

    async fn root_exited_by(&self, by: Deadline) -> Result<bool, Error> {
        AsyncDriver(&self.inner).root_exited_by(by).await
    }

    #[cfg(windows)]
    type Proxy = Child;

    #[cfg(windows)]
    async fn start_proxy(
        &self,
        exe: &std::path::Path,
        args: &crate::stop::proxy::protocol::ProxyArgs,
    ) -> Result<(u32, Child), Error> {
        AsyncDriver(&self.inner).start_proxy(exe, args).await
    }

    #[cfg(windows)]
    async fn wait_proxy(
        &self,
        proxy: &mut Child,
        after: Duration,
        late: impl FnOnce(Duration) + Send,
        deadline: Option<Deadline>,
    ) -> Result<Option<std::process::ExitStatus>, Error> {
        AsyncDriver(&self.inner).wait_proxy(proxy, after, late, deadline).await
    }
}

/// The async `Child`'s waits for `graceful_shutdown` and `graceful_shutdown_tree`: each is awaited, on
/// tokio's clock.
impl Waits for Child {
    fn child(&self) -> &crate::Child {
        &self.inner
    }

    async fn stop(&self, target: &StopTarget<'_>) -> Result<(), Error> {
        self.inner.stop.run_async(target).await
    }

    async fn tree_drained(&self, grace: Duration, deadline: Option<Deadline>) -> Result<TreeDrain, Error> {
        self.inner
            .tree
            .wait_drained_async(Deadline::grace_end(deadline, grace, ClockKind::Tokio))
            .await
    }

    async fn sweep(&self, swept: Swept<'_>, deadline: Option<Deadline>) -> Result<(), SweepFailure> {
        swept.wait_async(deadline).await
    }

    async fn reap(&mut self, deadline: Option<Deadline>) -> Result<crate::child::owned::ChildWaitOutcome, Error> {
        self.reap_outcome(deadline.and_then(|deadline| deadline.at_on(ClockKind::Tokio)))
            .await
    }

    #[cfg(unix)]
    async fn holders_finish(&self, shutdown: HoldersShutdown<'_>, deadline: Option<Deadline>) -> Error {
        shutdown.finish_async(deadline).await
    }
}

#[cfg(test)]
#[path = "graceful_tests.rs"]
mod graceful_tests;

#[cfg(all(test, windows))]
#[path = "ctrl_break_tests.rs"]
mod ctrl_break_tests;

#[cfg(all(test, windows))]
#[path = "ctrl_break_proxy_tests.rs"]
mod ctrl_break_proxy_tests;
