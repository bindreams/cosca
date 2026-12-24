//! The kqueue registration a process's exit wait arms on macOS, and the non-blocking read of what it
//! got: `EVFILT_PROC` (`NOTE_EXIT | NOTE_REAP | NOTE_SIGNAL`) and `EVFILT_SIGNAL` (`SIGCHLD`). The
//! waits that block on it (a child's reap waiter, and `os_process::macos`'s `ExitEvents` for every
//! exit wait) own their blocking and their verdicts, through `drive`.
//!
//! - `NOTE_REAP` means the process was reaped: only a real reap fires it (the tracer's hand-back
//!   re-sends `NOTE_EXIT` and returns before `proc_knote(child, NOTE_REAP)`, both in
//!   `reap_child_locked`, xnu-12377.121.6 `kern_exit.c`). For a child of this process, something else
//!   reaped it: every caller reaps only after its wait returns. For a process this program did not
//!   start, its parent reaped it, which is the ordinary end.
//! - A traced child's `NOTE_EXIT` reaches this process only at its tracer's hand-back; a child's reap
//!   waiter follows the tracer chain ([`TracerWatch`]), `ExitEvents` rechecks. A signal to the process
//!   or to a tracer only makes the wait look again.
//! - `filt_procattach` sets `EV_CLEAR` on every `EVFILT_PROC` knote (`kern_event.c`, same tag), so
//!   `fflags` clear on each delivery and a `NOTE_EXIT` that is not one-shot (`NOTE_REAP` requested)
//!   does not repeat. `Kqueue::subscribe` passes the flag explicitly, for uniformity.
//! - Under `SIG_IGN` or `SA_NOCLDWAIT`, XNU reaps the child itself and sends no `SIGCHLD`
//!   (the `P_NOCLDWAIT` branch of `proc_exit`, `kern_exit.c`, same tag). The wait registers
//!   `EVFILT_PROC` itself, so a caller whose own registration got `ESRCH` still has a `NOTE_EXIT` to
//!   wait for.

use std::io;

use nix::sys::event::{EvFlags, EventFilter, FilterFlag, KEvent};

use super::TracerWatch;
use crate::identity::Kernel;
#[cfg(test)]
use crate::os_process::macos::kqueue::test_hooks;
use crate::os_process::macos::kqueue::{kevent_timeout, Event, Kqueue, Subscription};

/// Slots in one `kevent` batch.
const BATCH: usize = 8;

fn blank() -> KEvent {
    KEvent::new(0, EventFilter::EVFILT_PROC, EvFlags::empty(), FilterFlag::empty(), 0, 0)
}

/// What [`register_child`] subscribes for `pid`: its exit, its signals and its reap.
pub(crate) fn reap_registration(pid: u32) -> Subscription {
    Subscription::Process {
        pid,
        signals: true,
        reap: true,
    }
}

/// Register on `kq` `EVFILT_SIGNAL` for `SIGCHLD`.
pub(crate) fn register_signals(kernel: &dyn Kernel, kq: &Kqueue) -> io::Result<()> {
    kernel.subscribe(kq, Subscription::Signal(libc::SIGCHLD))
}

/// Register on `kq` `EVFILT_PROC` for the watched process `pid`, a child of this process or not.
/// `Ok(true)` when the receipt says `ESRCH` (the process is already past `P_REF_DEAD`), so no
/// `NOTE_EXIT` or `NOTE_REAP` will come.
pub(crate) fn register_child(kernel: &dyn Kernel, kq: &Kqueue, pid: u32) -> io::Result<bool> {
    match kernel.subscribe(kq, reap_registration(pid)) {
        Ok(()) => Ok(false),
        Err(e) if crate::error::first_os_code(&e) == Some(libc::ESRCH) => Ok(true),
        Err(e) => Err(e),
    }
}

/// [`register_signals`], then [`register_child`] and its answer, for a waiter that makes both at
/// once.
pub(crate) fn register_exit_events(kernel: &dyn Kernel, kq: &Kqueue, pid: u32) -> io::Result<bool> {
    register_signals(kernel, kq)?;
    register_child(kernel, kq, pid)
}

/// `(saw NOTE_REAP, saw NOTE_EXIT)` of the watched process `pid` in `events`. A signal, to the process
/// or to a tracer, and a tracer's exit are neither: they only wake the wait to look again.
fn scan(events: &[KEvent], pid: u32, tracer: &mut TracerWatch) -> (bool, bool) {
    let (mut reap, mut exit) = (false, false);
    for raw in events {
        #[cfg(test)]
        test_hooks::record_event(raw.filter().map_or(0, |f| f as i16), raw.fflags().bits());
        let Some(event) = Event::from_kevent(raw) else {
            continue;
        };
        if tracer.fired(&event, pid) {
            continue;
        }
        if let Event::Process { exited, reaped, .. } = event {
            reap |= reaped;
            exit |= exited;
        }
    }
    (reap, exit)
}

/// One `kevent` call that does not block: what is pending on `kq`, up to the buffer.
fn poll_round(kq: &Kqueue, events: &mut [KEvent; BATCH]) -> io::Result<usize> {
    let timeout = Some(kevent_timeout(std::time::Duration::ZERO));
    loop {
        match kq.native().kevent(&[], events, timeout) {
            Ok(n) => return Ok(n),
            Err(nix::errno::Errno::EINTR) => continue,
            Err(e) => return Err(e.into()),
        }
    }
}

/// Read every event pending on `kq` without blocking: whether one was the watched process `pid`'s
/// `NOTE_REAP`, and whether one was its `NOTE_EXIT`. The events of the tracers `tracer` watches are
/// neither.
pub(crate) fn drain_exit_events(kq: &Kqueue, pid: u32, tracer: &mut TracerWatch) -> io::Result<(bool, bool)> {
    let mut events = [blank(); BATCH];
    let (mut reaped, mut exited) = (false, false);
    loop {
        // A verdict from an earlier round stands over a later failure: nothing reports it again.
        let n = match poll_round(kq, &mut events) {
            Ok(n) => n,
            Err(e) if reaped || exited => {
                log::warn!(
                    "wait: reading pid {pid}'s kqueue failed after its exit was read: {report}",
                    report = crate::error::Report(&e)
                );
                return Ok((reaped, exited));
            }
            Err(e) => return Err(e),
        };
        let (reap, exit) = scan(&events[..n], pid, tracer);
        reaped |= reap;
        exited |= exit;
        if n < BATCH {
            return Ok((reaped, exited));
        }
    }
}
