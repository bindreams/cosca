//! macOS: an [`OsChild`] over the child's pid and unique id. There is no handle, so every act checks
//! the pid's unique id first, and a child is an unreaped zombie at worst, which pins the number.
//! The child owns the [`Kernel`] it asks.
//!
//! Three kinds of kqueue, deliberately, so that a kqueue that is read has one reader. The exit kqueue
//! ([`ExitWatch`]) is never read, so a look at it is a zero-timeout `poll` that takes nothing from
//! any waiter. The reap kqueue is drained by the one waiter that holds the reap, inside
//! [`OsChild::try_observe`], and waited on by it afterwards. Before there is a box, that one reader is the
//! spawn ([`ArmedChild::look`]). Each exit wait ([`OsProcess::exit_wait`])
//! arms and drains one of its own.
//!
//! The first two are the box's. They are made apart from the registrations on the child's pid
//! ([`ChildKqueues`]), so that a spawn can make them before its fork.

use std::os::fd::AsFd;
use std::sync::{Mutex, MutexGuard, PoisonError, TryLockError};

use super::{ExitWatch, Kqueue};
use crate::error::Error;
use crate::identity::{Kernel, ReadErr};
use crate::os_process::child::{Foreign, KillRefusal, OsChild, PeekOutcome, TryObserveOutcome};
use crate::os_process::drive::{Step, Waitable};
use crate::os_process::{Exit, ExitWait, OsProcess, WaitFor};
use crate::signal::{via_audit_token, Sent, Sig};
use crate::wait::exit_only::{self, Reap, Target};
use crate::wait::macos::{
    drain_exit_events, register_child, register_exit_events, register_signals, OnTracer, TracerWatch,
};

/// The two kqueues of a child's box before they know the child: the exit watch's and the reap
/// waiter's, both at 3 or above, with `SIGCHLD` subscribed on the reap waiter's. A spawn makes them
/// before its fork, so that a refusal here leaves no child behind.
pub(crate) struct ChildKqueues {
    exit: Kqueue,
    reap: Kqueue,
}

impl ChildKqueues {
    pub(crate) fn new(kernel: &dyn Kernel) -> Result<ChildKqueues, Error> {
        let exit = Kqueue::above_stdio()?;
        let reap = Kqueue::above_stdio()?;
        register_signals(kernel, &reap).map_err(Error::Io)?;
        Ok(ChildKqueues { exit, reap })
    }

    /// Registers the child `pid` on both.
    ///
    /// # Contract
    ///
    /// After [`new`](Self::new), only `ESRCH` refuses either registration, and it is no error: the
    /// child is past registration. `new`'s `SIGCHLD` knote made the process's `fd_knhash`, the one
    /// allocation of `kq_add_knote` that can fail for a knote that is not a descriptor's;
    /// `knote_alloc` cannot fail; and `filt_procattach` refuses with `ENOTSUP` or `EACCES` only for
    /// flags cosca does not ask for (xnu-12377.121.6 `kern_event.c`). Any other refusal breaks this
    /// contract: a debug assertion, and the error in release.
    pub(crate) fn arm<K: Kernel + Send>(self, kernel: K, pid: u32) -> Result<ArmedChild<K>, Error> {
        let broken = |e: &Error| debug_assert!(false, "pid {pid}: a registration was refused: {e:?}");
        let exit = ExitWatch::arm(self.exit, &kernel, pid).inspect_err(broken)?;
        // An ESRCH here is no news of the exit, which only the exit watch reports, but no event will
        // come on `reap`: a running look is a recheck.
        let unarmed = register_child(&kernel, &self.reap, pid)
            .map_err(Error::Io)
            .inspect_err(broken)?;
        let watches = Watches {
            exit,
            reap: self.reap,
            unarmed,
        };
        Ok(ArmedChild { kernel, pid, watches })
    }
}

/// [`ChildKqueues`] registered on a child's pid.
#[derive(Debug)]
pub(super) struct Watches {
    /// Armed for the child's exit and never read: [`OsProcess::exited`], and [`observe`](Self::observe)'s
    /// "an exit was seen".
    exit: ExitWatch,
    /// Armed for the child's exit, its reap and its signals, and for `SIGCHLD`: what the reap waiter
    /// drains and then waits on.
    pub(super) reap: Kqueue,
    /// The pid's registration on `reap` found it past registration (`ESRCH`): no event for the child
    /// will come there.
    unarmed: bool,
}

impl Watches {
    /// The reap waiter's look at the child `pid`, checked against its unique id `unique`:
    /// [`OsChild::try_observe`]'s. `tracer` is the waiter's, one for all its looks.
    fn observe(
        &self,
        kernel: &dyn Kernel,
        pid: u32,
        unique: u64,
        tracer: &mut TracerWatch,
    ) -> Result<TryObserveOutcome<'_>, Error> {
        let (reaped, _exited) = drain_exit_events(&self.reap, pid, tracer).map_err(Error::Io)?;
        if reaped {
            return Ok(TryObserveOutcome::Foreign(Foreign::Gone));
        }
        let (peeked, holder) = exit_only::peek_traced(&Target::pid(kernel, pid, Some(unique))).map_err(Error::Io)?;
        match peeked {
            PeekOutcome::Exit(record) => Ok(TryObserveOutcome::Exited(record)),
            PeekOutcome::Foreign(foreign) => Ok(TryObserveOutcome::Foreign(foreign)),
            PeekOutcome::Running => {
                if let Some(holder) = holder {
                    return Ok(
                        match tracer
                            .held_by(kernel, &self.reap, holder)
                            .map_err(|e| Error::Io(e.into()))?
                        {
                            OnTracer::Block => TryObserveOutcome::Running(WaitFor::Readable(self.reap.as_fd())),
                            // The loop's backoff governs; the watch's own interval is not used.
                            OnTracer::Recheck(_) => TryObserveOutcome::Recheck,
                        },
                    );
                }
                // Nothing is there to consume and no tracer holds the child. `reap` will never fire
                // if it is `unarmed`. If the exit was seen, XNU is still finishing it; the exit
                // kqueue stays readable, so this is read live.
                if self.unarmed || self.exit.exited()? {
                    return Ok(TryObserveOutcome::Recheck);
                }
                Ok(TryObserveOutcome::Running(WaitFor::Readable(self.reap.as_fd())))
            }
        }
    }
}

/// A child's box, short of its unique id: [`ChildKqueues`] registered on its pid, and the kernel the box asks.
pub(crate) struct ArmedChild<K> {
    kernel: K,
    pid: u32,
    pub(super) watches: Watches,
}

impl<K: Kernel + Send> ArmedChild<K> {
    /// Whether the child has exited, and what to wait on if not, for the spawn, which waits for the child
    /// before it knows its unique id. A child past its exit has exited, whoever holds it: it says nothing more.
    /// `own` is this process's unique id.
    ///
    /// The watches are asked first, then `waitid`. Where that answers `ECHILD`, as it does while a tracer holds
    /// the child, the live process that has the pid is the child if this process forked it
    /// ([`Kernel::live_parent_id`]). That holds until the child's exec, before which it sends its whole message. No
    /// event need come for a live child (see [`ExitWatch::look`]), so it is a recheck. A refused read is one too:
    /// a zombie or a free pid is never refused, and a live child under a debugger may be.
    ///
    /// Stated limit: if something else in this program reaps the child before the watches are registered, and
    /// another child of this process takes its pid, or any process does while a sandbox refuses the read, that
    /// process is taken for the child until it exits.
    pub(crate) fn look(&self, own: u64) -> Result<Exit<'_>, Error> {
        if self.watches.unarmed || self.watches.exit.exited()? {
            return Ok(Exit::Exited);
        }
        // No tracer is watched before there is a box.
        let (reaped, exited) =
            drain_exit_events(&self.watches.reap, self.pid, &mut TracerWatch::default()).map_err(Error::Io)?;
        if reaped || exited {
            return Ok(Exit::Exited);
        }
        match exit_only::peek(&Target::pid(&self.kernel, self.pid, None)).map_err(Error::Io)? {
            PeekOutcome::Exit(_) => Ok(Exit::Exited),
            PeekOutcome::Running => Ok(Exit::Running(WaitFor::Readable(self.watches.reap.as_fd()))),
            PeekOutcome::Foreign(_) => Ok(match self.kernel.live_parent_id(self.pid) {
                Err(ReadErr::Gone) => Exit::Exited,
                Ok(parent) if parent != own => Exit::Exited,
                Ok(_) | Err(ReadErr::Refused(_) | ReadErr::Partial { .. }) => Exit::Recheck,
            }),
        }
    }

    /// The box of the child, whose unique id is `unique`.
    pub(crate) fn adopt(self, unique: u64) -> MacosChild<K> {
        MacosChild {
            kernel: self.kernel,
            pid: self.pid,
            unique,
            watches: self.watches,
            tracer: Mutex::new(TracerWatch::default()),
        }
    }
}

/// A child of this process, named by its pid and `p_uniqueid`.
pub(crate) struct MacosChild<K> {
    /// What every read of the child asks.
    kernel: K,
    pid: u32,
    /// The child's unique id: never reused, so it tells the child from a process that took its pid.
    unique: u64,
    watches: Watches,
    /// The tracers the reap kqueue also watches. Locked only inside `try_observe`, which has one caller at a time.
    tracer: Mutex<TracerWatch>,
}

impl<K> std::fmt::Debug for MacosChild<K> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MacosChild")
            .field("pid", &self.pid)
            .field("unique", &self.unique)
            .field("watches", &self.watches)
            .field("tracer", &self.tracer)
            .finish_non_exhaustive()
    }
}

impl<K: Kernel + Send> MacosChild<K> {
    /// Take over the child `pid`, whose unique id the spawn read as `unique`, asking `kernel`, which
    /// the child then owns. A pid already past registration (`ESRCH`) is not a failure
    /// ([`ChildKqueues::arm`]). Any other refusal is, and the caller tears the child down.
    pub(crate) fn new(kernel: K, pid: u32, unique: u64) -> Result<MacosChild<K>, Error> {
        Ok(ChildKqueues::new(&kernel)?.arm(kernel, pid)?.adopt(unique))
    }

    fn target(&self) -> Target<'_> {
        Target::pid(&self.kernel, self.pid, Some(self.unique))
    }

    /// The tracer watch, for the one `try_observe` caller. A second concurrent caller breaks the
    /// contract; in release it waits its turn.
    fn tracer(&self) -> MutexGuard<'_, TracerWatch> {
        match self.tracer.try_lock() {
            Ok(guard) => guard,
            Err(TryLockError::Poisoned(e)) => e.into_inner(),
            Err(TryLockError::WouldBlock) => {
                debug_assert!(false, "try_observe has one caller at a time");
                self.tracer.lock().unwrap_or_else(PoisonError::into_inner)
            }
        }
    }
}

impl<K: Kernel + Send> OsProcess for MacosChild<K> {
    /// By audit token, which the kernel checks against the pid's `p_idversion`: a bare errno on a
    /// refused send; `Gone` once the unique id says the pid names another process; `Exited` for this
    /// child's own unreaped zombie, and for one whose exit has begun.
    fn signal(&self, sig: Sig) -> Result<Sent, Error> {
        via_audit_token(&self.kernel, self.pid, self.unique, sig).map_err(Error::Io)
    }

    /// [`ExitWatch::look`], as [`MacosProcess`](super::MacosProcess) answers it. A look reads the
    /// parent as of now: a tracer that attaches after it is caught by the wait
    /// ([`exit_wait`](OsProcess::exit_wait)), not by the look.
    ///
    /// The waiter's look ([`try_observe`](OsChild::try_observe)) does not come through here: it
    /// reads the watch raw and peeks `waitid` itself, so this adds nothing to it.
    fn exited(&self) -> Result<Exit<'_>, Error> {
        self.watches.exit.look(&self.kernel, self.pid, self.unique)
    }

    /// The wait that catches what a look cannot: a tracer attaching after the look (the attach's
    /// `SIGSTOP` is a `NOTE_SIGNAL`, and from then on no `NOTE_EXIT` reaches this process). It owns a
    /// kqueue armed before its first look, and no other wait or look reads it.
    fn exit_wait(&self) -> Result<ExitWait<'_>, Error> {
        Ok(Box::new(ChildExit::arm(self)?))
    }
}

/// One wait for a [`MacosChild`]'s exit, on a kqueue of its own: armed for `NOTE_EXIT`, `NOTE_SIGNAL`
/// and `NOTE_REAP` of the child and for `SIGCHLD`, as the reap waiter's is. Every look drains it
/// first, so what woke the wait is taken, and what comes after the drain stays queued for the wait
/// the look returns: no wake is lost, and none is taken from another waiter. The shared exit watch
/// is still only polled.
struct ChildExit<'a, K> {
    child: &'a MacosChild<K>,
    kq: Kqueue,
    /// The registration found the pid past registration (`ESRCH`): no event will come.
    unarmed: bool,
    /// A drain read the child's `NOTE_EXIT`. The shared watch's knote may not be queued yet, so the
    /// look it reads can still say `Running`: that is a recheck, never a wait on a kqueue whose
    /// `NOTE_EXIT` is gone.
    exit_seen: bool,
}

impl<'a, K: Kernel + Send> ChildExit<'a, K> {
    fn arm(child: &'a MacosChild<K>) -> Result<Self, Error> {
        let kq = Kqueue::new()?;
        let unarmed = register_exit_events(&child.kernel, &kq, child.pid).map_err(Error::Io)?;
        Ok(Self {
            child,
            kq,
            unarmed,
            exit_seen: false,
        })
    }
}

impl<K: Kernel + Send> Waitable for ChildExit<'_, K> {
    type Output = ();

    fn look(&mut self) -> Result<Step<'_, ()>, Error> {
        // A `NOTE_REAP` is a foreign reap: the look below reads it as the pid gone.
        let (_reaped, exited) =
            drain_exit_events(&self.kq, self.child.pid, &mut TracerWatch::default()).map_err(Error::Io)?;
        self.exit_seen |= exited;
        Ok(match self.child.exited()? {
            Exit::Exited => Step::Done(()),
            Exit::Recheck => Step::Recheck,
            Exit::Running(_) if self.unarmed || self.exit_seen => Step::Recheck,
            Exit::Running(_) => Step::Wait(WaitFor::Readable(self.kq.as_fd())),
        })
    }
}

impl<K: Kernel + Send> OsChild for MacosChild<K> {
    fn pid(&self) -> Option<u32> {
        Some(self.pid)
    }

    fn kernel(&self) -> &dyn Kernel {
        &self.kernel
    }

    /// The signal is refused with `EPERM` alone, but the identity read it is checked by is refused
    /// with whatever errno the kernel answers.
    fn kill_refusal(&self) -> KillRefusal {
        KillRefusal::Any
    }

    fn wait_may_fail(&self) -> bool {
        true
    }

    /// `waitid(WNOWAIT)` by pid, checked against the unique id; a running child whose id cannot be
    /// read is an error. Touches no kqueue.
    fn peek(&self) -> Result<PeekOutcome, Error> {
        exit_only::peek_verified(&self.target()).map_err(Error::Io)
    }

    /// The record is left in place; an event after the drain stays queued, so it wakes the returned
    /// wait.
    fn try_observe(&self) -> Result<TryObserveOutcome<'_>, Error> {
        self.watches
            .observe(&self.kernel, self.pid, self.unique, &mut self.tracer())
    }

    /// The peek-then-consume of [`exit_only::try_reap`], with `second_reap` for a child this process
    /// traces. Touches no kqueue: the handle is ending.
    fn try_reap(&self) -> Result<Reap, Error> {
        exit_only::try_reap(&self.target()).map_err(Error::Io)
    }

    fn exact_consume(&self) -> bool {
        false
    }
}
