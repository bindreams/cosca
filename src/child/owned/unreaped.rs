//! [`Unreaped`]: a child a failed spawn or a failed `status`, `output` or `read` could not end,
//! handed to the caller who owns it.

use std::process::ExitStatus;

use super::slot::ChildSlot;
use super::teardown::{Disposition, LEAVING_RUNNING};
use super::OwnedChild;
#[cfg(feature = "tokio")]
use crate::child::lifecycle::unbounded_status;
use crate::child::lifecycle::{wait_for_status, wait_to_exit, Orphaned, Settlement};
use crate::error::Error;
use crate::identity::ProcessId;
use crate::os_process::child_named;

/// A child a failed spawn, or a [`Command::status`](crate::Command::status),
/// [`output`](crate::Command::output) or [`read`](crate::Command::read) (sync or tokio) that failed
/// after it, could not end: its kill was refused (`EPERM`, `ACCESS_DENIED`), or it is an elevation
/// front, which is sent none, or the wait for it failed after the kill; and it is not known to have
/// been collected. Its fate in the error is one of a child not known to be collected; see
/// [`Error::MayHaveStarted`], which it comes back in and the caller owns from then on.
///
/// Settle it with [`wait`](Unreaped::wait), which blocks until the child exits and reaps it, or
/// [`leak`](Unreaped::leak), which gives it up. A value from a sync call, dropped otherwise, does
/// what `wait` does, then logs one line naming the child, so the drop blocks. A value from a tokio
/// call, dropped otherwise, never blocks: it lets the child go, as a cancelled
/// `wait_async` does (see there). In async code settle either with
/// `wait_async` (the `tokio` feature) or `leak` it. `wait` waits for a front until it exits, which
/// the failed call would have done anyway.
///
/// A value from a sync call, dropped while its thread is panicking, does not wait: it gives the
/// child up, which keeps running unreaped until this process exits, and logs one `warn` naming its
/// pid.
///
/// ```
/// use cosca::error::{Error, Report};
///
/// fn settle(error: Error) {
///     if let Error::MayHaveStarted { unreaped: Some(child), .. } = error {
///         eprintln!("waiting for pid {:?}", child.pid());
///         match child.wait() {
///             Ok(status) => eprintln!("it exited: {status}"),
///             Err(e) => eprintln!("could not wait for it: {}", Report::new(&e)),
///         }
///     }
/// }
/// ```
#[derive(Debug)]
pub struct Unreaped {
    /// Empty once `wait`, `leak` or the drop has taken the child: it is settled once.
    child: ChildSlot,
    id: Option<ProcessId>,
    drop_kind: DropKind,
}

/// What dropping an [`Unreaped`] that still holds its child does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DropKind {
    /// Block until the child exits and reap it; while the thread is panicking, give it up and warn.
    Wait,
    /// Look once without waiting and reap it if it exited; warn once naming the pid, and if it was
    /// not reaped, give it up, unreaped. A child someone else reaped is logged at `debug` instead.
    LetGo,
}

impl Unreaped {
    /// Own `child`, whose identity the spawn read as `id`, if it did. Its drop does what `drop_kind`
    /// says (the spawn's, [`SpawnPolicy::unreaped_drop`]).
    ///
    /// [`SpawnPolicy::unreaped_drop`]: crate::child::spawn::policy::SpawnPolicy::unreaped_drop
    pub(crate) fn new(child: OwnedChild, id: Option<ProcessId>, drop_kind: DropKind) -> Unreaped {
        Unreaped {
            child: ChildSlot::new(child),
            id,
            drop_kind,
        }
    }

    /// The child's pid; `None` for a Linux child whose spawn learned only its pidfd.
    pub fn pid(&self) -> Option<u32> {
        self.child.pid()
    }

    /// The child's identity, if the spawn read one.
    pub fn id(&self) -> Option<ProcessId> {
        self.id
    }

    /// Block until the child exits and reap it. `Err` if someone else reaped it, or the wait
    /// failed; the child is settled either way.
    pub fn wait(mut self) -> Result<ExitStatus, Error> {
        let child = self.child.take().expect("a live Unreaped holds its child");
        wait_for_status(&child, Orphaned::Warn)
    }

    /// [`wait`](Unreaped::wait), awaited: the same status and errors, without blocking the runtime
    /// thread. Dropping the future, polled or not, lets the child go, warned: it sends no kill,
    /// looks at the child once without waiting and reaps it if it exited. It warns once naming the
    /// pid, except a child someone else reaped, which is logged at `debug`; a child not reaped is
    /// given up (a zombie once it exits).
    ///
    /// Needs the `tokio` feature. Portable code needs a runtime with the IO and time drivers (the
    /// `#[tokio::main]` / `#[tokio::test]` defaults): on Unix a runtime missing either makes tokio
    /// panic. On Windows the wait holds no thread and needs neither.
    #[cfg(feature = "tokio")]
    pub fn wait_async(mut self) -> impl std::future::Future<Output = Result<ExitStatus, Error>> {
        // Before the future exists, so a future dropped unpolled never blocks either.
        self.drop_kind = DropKind::LetGo;
        async move {
            let outcome = self.child.wait_async(None).await;
            // Settled once, whatever the outcome, as `wait` does.
            let child = self.child.take().expect("a live Unreaped holds its child");
            unbounded_status(child.pid(), outcome?, Orphaned::Warn)
        }
    }

    /// Give the child up without killing or waiting for it. Logs nothing. The end of its handle
    /// reaps an exited child as [`Child::detach`](crate::Child::detach) says; one that still runs is
    /// left, and is a zombie once it exits.
    pub fn leak(mut self) {
        drop(self.child.take());
    }
}

/// What both drops say of the child before anything else; `who` is [`child_named`].
fn dropped(who: &str) -> String {
    format!("{who} was dropped without wait or leak")
}

/// What both drops say of a child they reaped.
fn reaped_it(status: ExitStatus) -> String {
    format!("reaped it ({status})")
}

/// The one line of a [`LetGo`](DropKind::LetGo) drop, and its level, from its one `look` at the
/// present moment: `warn`, except a child someone else reaped, which is `debug` (principle 7). A
/// child the look did not collect is given up, so nothing waits for it ([`LEAVING_RUNNING`]).
pub(crate) fn let_go_line(pid: Option<u32>, look: &Settlement) -> (log::Level, String) {
    let dropped = dropped(&child_named(pid));
    if let Some(status) = look.status() {
        return (log::Level::Warn, format!("{dropped}: {}", reaped_it(status)));
    }
    let running = format!("{dropped}{LEAVING_RUNNING}");
    let said = look.wording(&dropped, Some(&running), Some(Disposition::Leave));
    (said.level(), said.text().to_owned())
}

impl Unreaped {
    /// The [`LetGo`](DropKind::LetGo) drop: the one look, and the one line [`let_go_line`] words.
    /// It sends no kill: that is the teardown's, which handed the child back.
    fn let_go(&self, child: &OwnedChild) {
        let look = Settlement::new(child.wait(Some(crate::wait::now())), false);
        let (level, line) = let_go_line(child.pid(), &look);
        log::log!(level, "{line}");
    }
}

impl Drop for Unreaped {
    fn drop(&mut self) {
        let Some(child) = self.child.take() else {
            return;
        };
        if self.drop_kind == DropKind::LetGo {
            self.let_go(&child);
            return;
        }
        let who = child_named(child.pid());
        // A destructor that blocks on a child during unwinding can hang the panic for good.
        if std::thread::panicking() {
            log::warn!(
                "{} while the thread is panicking; gave it up, not waited for",
                dropped(&who)
            );
            return;
        }
        let settlement = Settlement::new(wait_to_exit(&child, None), false);
        // The drop's own warn for a status, which the table words at debug: it names the status.
        if let Some(status) = settlement.status() {
            log::warn!("{}; waited for it and {}", dropped(&who), reaped_it(status));
            return;
        }
        let said = settlement.wording(&dropped(&who), None, Some(Disposition::Leave));
        log::log!(said.level(), "{}", said.text());
    }
}
