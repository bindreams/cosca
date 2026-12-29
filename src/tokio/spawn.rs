//! Async spawn: the sync spawn, run whole on tokio's blocking pool, told the async policy (see
//! [`async_policy`]), whose child the async [`Child`] holds. Every platform, elevation and
//! containment arm is the sync spawn's, and so is every wait in it: none runs on a runtime thread.

use crate::child::owned::teardown::LET_GO;
use crate::child::spawn::SpawnFailure;
use crate::command::Command;
use crate::error::ChildFate;

use super::child::{async_policy, Child};
use super::wait::{Hop, HopValue, Unjoined};

#[cfg_attr(windows, path = "spawn/windows.rs")]
#[cfg_attr(unix, path = "spawn/unix.rs")]
mod platform;

/// Spawn `cmd` and apply its `kill_on_drop`: the sync spawn, on the pool. The child's last step
/// happens there too, so a future dropped before it ends leaves a child that is dropped as
/// `kill_on_drop` says.
///
/// Every failure says whether the program could have started; see [`SpawnFailure`].
pub(crate) async fn spawn(cmd: &mut Command) -> Result<Child, SpawnFailure> {
    spawn_with(cmd, crate::identity::HostKernel).await
}

/// [`spawn`] asking `kernel`, as [`spawn_with`](crate::child::spawn::spawn_with) does.
pub(crate) async fn spawn_with<K: crate::identity::Kernel + Send + 'static>(
    cmd: &mut Command,
    kernel: K,
) -> Result<Child, SpawnFailure> {
    let policy = async_policy();
    on_pool(cmd, "cosca::tokio::Command::spawn", move |cmd| {
        crate::child::spawn::spawn_committed(cmd, policy, kernel)
    })
    .await
    .map_err(spawn_failure)?
    .map(Child::from_sync)
}

/// The command, and what the work that took it made. `None` for work that was taken back before it began.
impl<R: HopValue> HopValue for Option<(Command, R)> {
    fn into_failure(self) -> (Option<String>, impl Send + 'static) {
        let Some((cmd, made)) = self else {
            return (None, None);
        };
        let (failure, rest) = made.into_failure();
        (failure, Some((cmd, rest)))
    }
}

/// The failure is the whole error the caller would have got: what the teardown did with the child, and what
/// failed in it, as well as the cause.
impl<T: Send + 'static> HopValue for Result<T, SpawnFailure> {
    fn into_failure(self) -> (Option<String>, impl Send + 'static) {
        self.map_err(|failure| failure.into_error_placing(LET_GO))
            .into_failure()
    }
}

/// What a spawn's hop onto the pool failing says of the program.
pub(super) fn spawn_failure(unjoined: Unjoined) -> SpawnFailure {
    match unjoined {
        Unjoined::NotRun(e) => SpawnFailure::NotStarted(e),
        // Nothing shows the task did not start the program, and nothing says what became of a child.
        Unjoined::Unknown(e) => SpawnFailure::started(e, ChildFate::Unknown, None),
    }
}

/// Run `run` on `cmd` on the blocking pool, and give `cmd` back as `run` leaves it.
///
/// The command is moved into the task when the future is first polled, and moved back when the task
/// ends. A future dropped before that, a panic, and a task the runtime's shutdown cancels all leave
/// `cmd` as [`Command::new`] makes it; a dropped future's task still runs to its end, dropping what
/// it made. For a command with a pseudoconsole the drop instead takes a queued task back, and waits
/// until a running `run` has ended (`platform::withdrawable`). With no runtime nothing is moved and
/// `cmd` is as it was; when the runtime's shutdown cancels the task before it ran, `run` did not run:
/// the error says so (see [`Hop`]).
pub(super) async fn on_pool<R: HopValue>(
    cmd: &mut Command,
    what: &'static str,
    run: impl FnOnce(&mut Command) -> R + Send + 'static,
) -> Result<R, Unjoined> {
    crate::child::spawn::assert_spawn_lock_not_held();
    let hop = Hop::enter(what)?;
    // Held until the value is here: its drop ends or takes back what `run` does.
    let (_start, run) = platform::withdrawable(cmd, what, run);
    let mut moved = std::mem::take(cmd);
    let (moved, made) = hop
        .run(move || run(&mut moved).map(|made| (moved, made)))
        .await?
        .expect("only the drop of this future takes its start back");
    *cmd = moved;
    Ok(made)
}

#[cfg(test)]
#[path = "spawn_tests.rs"]
mod spawn_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "spawn/slow_teardown_tests.rs"]
mod slow_teardown_tests;

#[cfg(all(test, target_os = "macos"))]
#[path = "spawn/slow_teardown_macos_tests.rs"]
mod slow_teardown_macos_tests;

#[cfg(all(test, windows))]
#[path = "spawn/slow_teardown_windows_tests.rs"]
mod slow_teardown_windows_tests;
