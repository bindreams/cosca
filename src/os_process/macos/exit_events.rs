//! The wait both [`MacosProcess`](super::MacosProcess) and [`MacosChild`](super::child::MacosChild)
//! make for an exit ([`OsProcess::exit_wait`]), on a kqueue of its own.

use std::os::fd::AsFd;
use std::sync::OnceLock;

use super::kqueue::Kqueue;
use super::ExitWatch;
use crate::error::Error;
use crate::identity::Kernel;
use crate::os_process::drive::{Step, Waitable};
use crate::os_process::{Exit, OsProcess, WaitFor};
use crate::wait::macos::{drain_exit_events, register_exit_events, TracerWatch};

/// The kqueue is armed for `NOTE_EXIT`, `NOTE_SIGNAL` and `NOTE_REAP` of the process and for `SIGCHLD`.
/// Every look drains it before it asks whether the process has exited, so what woke the wait is taken,
/// and what comes after the drain stays queued for the wait the look returns: no wake is lost, and none
/// is taken from another waiter. The shared exit watch is only polled.
///
/// The first look makes the kqueue, and only for a process that has not exited: it asks first, so a
/// wait on an exited process needs no descriptor for it. It asks again once the kqueue is armed, since
/// a change between the first answer and the arming queues no event.
///
/// It asks for more than the exit because XNU can withhold that `NOTE_EXIT` from this process:
///
/// - `NOTE_SIGNAL`: a tracer that attaches after the look sends a `SIGSTOP`, and from then on no
///   `NOTE_EXIT` reaches this process.
/// - `NOTE_REAP`: a process that asked to be traced and exited has its `NOTE_EXIT` withheld from
///   this process. If its parent then exits without waiting for it, no `NOTE_EXIT` follows, only
///   the reap (measured, macOS 26).
///
/// The registration is by pid. One made on a reused pid is harmless: the look after it compares the
/// unique id.
pub(super) struct ExitEvents<'a> {
    process: &'a dyn OsProcess,
    kernel: &'a dyn Kernel,
    pid: u32,
    watch: SharedWatch<'a>,
    /// `None` until a look finds the process not exited.
    armed: Option<Armed>,
}

/// The exit watch that every look at an [`ExitEvents`]' process polls.
pub(super) enum SharedWatch<'a> {
    /// A [`MacosChild`](super::child::MacosChild)'s, armed before the child has a box.
    Child(&'a ExitWatch),
    /// A [`MacosProcess`](super::MacosProcess)'s, armed by its first look.
    Process(&'a OnceLock<ExitWatch>),
}

impl<'a> SharedWatch<'a> {
    /// The watch, once armed.
    fn armed(&self) -> Option<&'a ExitWatch> {
        match *self {
            SharedWatch::Child(watch) => Some(watch),
            SharedWatch::Process(cell) => cell.get(),
        }
    }
}

/// The kqueue of an [`ExitEvents`], registered on its process, and what is known of its events.
struct Armed {
    kq: Kqueue,
    /// The registration found the pid past registration (`ESRCH`): no event will come.
    unarmed: bool,
    /// A look after the registration found the process running, so the registration is on it and not on a
    /// later process of its pid, whose exit says nothing of the watch.
    on_process: bool,
}

impl<'a> ExitEvents<'a> {
    /// The wait for `process`, whose pid is `pid` and whose exit watch is `watch`, to be registered
    /// through `kernel`.
    pub(super) fn new(kernel: &'a dyn Kernel, pid: u32, process: &'a dyn OsProcess, watch: SharedWatch<'a>) -> Self {
        Self {
            process,
            kernel,
            pid,
            watch,
            armed: None,
        }
    }
}

impl Armed {
    fn new(kernel: &dyn Kernel, pid: u32) -> Result<Self, Error> {
        let kq = Kqueue::new()?;
        let unarmed = register_exit_events(kernel, &kq, pid).map_err(Error::Io)?;
        Ok(Self {
            kq,
            unarmed,
            on_process: false,
        })
    }
}

impl Waitable for ExitEvents<'_> {
    type Output = ();

    fn look(&mut self) -> Result<Step<'_, ()>, Error> {
        let armed = match self.armed.take() {
            Some(armed) => armed,
            None => {
                if matches!(self.process.exited()?, Exit::Exited) {
                    return Ok(Step::Done(()));
                }
                Armed::new(self.kernel, self.pid)?
            }
        };
        let armed = self.armed.insert(armed);
        // A `NOTE_REAP` needs no answer of its own: the look below reads the process as gone.
        let (_reaped, exited) =
            drain_exit_events(&armed.kq, self.pid, &mut TracerWatch::default()).map_err(Error::Io)?;
        let watch = self.watch.armed();
        debug_assert!(
            watch.is_some(),
            "pid {}: the look before the arming armed its exit watch",
            self.pid
        );
        if let Some(watch) = watch.filter(|_| armed.on_process) {
            watch.debug_assert_contract(self.pid, exited);
        }
        Ok(match self.process.exited()? {
            Exit::Exited => Step::Done(()),
            Exit::Recheck => Step::Recheck,
            Exit::Running(_) if armed.unarmed => Step::Recheck,
            Exit::Running(_) => {
                armed.on_process = true;
                Step::Wait(WaitFor::Readable(armed.kq.as_fd()))
            }
        })
    }
}

#[cfg(test)]
#[path = "exit_events_tests.rs"]
mod exit_events_tests;
