//! [`ProcessHandle`], a process held open with what is known of its exit.

use std::sync::atomic::{AtomicBool, Ordering};

use super::drive::{Step, Waitable};
use super::{Exit, ExitWait, OsProcess};
use crate::error::Error;
use crate::signal::{Sent, Sig};

/// What is known of a process's exit: two facts, neither of which implies the other, each set once and never cleared,
/// since a process that has exited does not run again.
#[derive(Debug, Default)]
pub(crate) struct ExitFacts {
    certain: AtomicBool,
    seen: AtomicBool,
}

impl ExitFacts {
    /// Records that the exit has happened or is already caused.
    pub(crate) fn record_certain(&self) {
        self.certain.store(true, Ordering::SeqCst);
    }

    /// Whether the exit is recorded as certain, so that a wait for it is for an exit already caused. `false`: no kill,
    /// drain or exit flag shows that the process must end, so nothing waits for it without a bound. It may be running,
    /// or be a zombie that its tracer holds ([`is_seen`](Self::is_seen)).
    pub(crate) fn is_certain(&self) -> bool {
        self.certain.load(Ordering::SeqCst)
    }

    /// Records that a look found the process exited, reaped or not. An exit that has only begun is not seen: the
    /// process may run on for a while, and is still waited for.
    pub(crate) fn record_seen(&self) {
        self.seen.store(true, Ordering::SeqCst);
    }

    /// Whether a look found the process exited, so that nobody looks again and it is sent nothing. A zombie may still
    /// be held by its tracer.
    pub(crate) fn is_seen(&self) -> bool {
        self.seen.load(Ordering::SeqCst)
    }
}

/// A process held open, with what is known of its exit. Every look and wait records the exit it sees. Once it is seen,
/// nothing looks again and nothing is sent.
#[derive(Debug)]
pub(crate) struct ProcessHandle<P: ?Sized> {
    exit: ExitFacts,
    /// Never lent, so that no caller goes past `exit`.
    os: Box<P>,
}

impl<P: ?Sized> ProcessHandle<P> {
    pub(crate) fn new(os: Box<P>) -> ProcessHandle<P> {
        ProcessHandle {
            exit: ExitFacts::default(),
            os,
        }
    }

    /// What is known of the exit. Lent for what only the caller learns: a tree's kill that reached the process.
    pub(crate) fn exit(&self) -> &ExitFacts {
        &self.exit
    }
}

impl<P: OsProcess + ?Sized> OsProcess for ProcessHandle<P> {
    /// A `SIGKILL` that was delivered, or found the exit begun, makes the exit certain.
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

    /// The process's own wait, which on macOS does not look through [`exited`](OsProcess::exited), and so records for
    /// itself.
    fn exit_wait(&self) -> ExitWait<'_> {
        Box::new(RecordedExitWait {
            exit: &self.exit,
            wait: self.os.exit_wait(),
        })
    }

    #[cfg(any(target_os = "linux", windows))]
    fn os_handle(&self) -> super::child::OsHandle<'_> {
        self.os.os_handle()
    }
}

/// `wait`, a process's own wait for its exit, unless `exit` has it as seen. It records the exit it sees.
struct RecordedExitWait<'a> {
    exit: &'a ExitFacts,
    wait: ExitWait<'a>,
}

impl Waitable for RecordedExitWait<'_> {
    type Output = ();

    fn look(&mut self) -> Result<Step<'_, ()>, Error> {
        if self.exit.is_seen() {
            return Ok(Step::Done(()));
        }
        let step = self.wait.look()?;
        if matches!(step, Step::Done(())) {
            self.exit.record_seen();
        }
        Ok(step)
    }

    fn block_failed(&mut self, e: Error) -> Result<(), Error> {
        self.wait.block_failed(e)
    }
}
