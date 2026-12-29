//! macOS: an [`OsProcess`] over an exit watch and the kernel's audit-token signal, and the kqueue
//! behind [`WaitFor::Readable`].
//!
//! macOS has no pidfd. A signal goes through `proc_signal_with_audittoken` instead, with a token
//! that names the pid and the process's `p_idversion`: the kernel checks the version and signals
//! while it holds a reference, so a process that took a reused pid is never signalled.
//!
//! A [`MacosProcess`] owns the [`Kernel`] it asks, and [`open_with`](super::open_with) moves the
//! kernel it checked through into it.

use std::io;
use std::os::fd::{AsFd, BorrowedFd};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::OnceLock;

use mach2::message::audit_token_t;

use super::{Exit, ExitWait, OsProcess, WaitFor, EXIT_CONSEQUENCE, OPEN_CONSEQUENCE};
use crate::error::{io_context, Error};
use crate::identity::ExitState;
use crate::identity::{held_by, resolution_of, Held, Kernel, PidinfoFailure, ProcessId, UniqInfo};
use crate::signal::{Sent, Sig};
use exit_events::{ExitEvents, SharedWatch};
use kqueue::{Kqueue, Subscription};

pub(crate) mod child;
mod exit_events;
pub(crate) mod fd_walk;
pub(crate) mod fork;
pub(crate) mod kqueue;

unsafe extern "C" {
    /// `libproc.h`, macOS 14.4 and later. Not in `libc`. Returns `0` once the signal is sent, and
    /// otherwise the `errno` value itself (`libproc.c` returns `errno` when `__proc_info` fails),
    /// not `-1`. `EINVAL`: `sig` is not in `1..NSIG` (signal `0` is refused) or the pid is not
    /// positive. `ESRCH`: no process has the pid, or its `p_idversion` is not the token's.
    /// `EPERM`: this process may not signal it.
    fn proc_signal_with_audittoken(audittoken: *mut audit_token_t, sig: libc::c_int) -> libc::c_int;
}

/// A process, its exit watch, and what its audit token needs. `unique` is the process's
/// `p_uniqueid`: never reused, and kept across `exec`. `idversion` is its `p_idversion`: it changes
/// at `exec`, and `signal` follows it, so it is atomic. The watch, one kqueue descriptor, is armed
/// by the first look ([`exited`](OsProcess::exited)): an open costs no descriptor, and a send never
/// fails for want of one.
pub(crate) struct MacosProcess<K> {
    /// What every read of the process asks.
    kernel: K,
    id: ProcessId,
    unique: u64,
    idversion: AtomicI32,
    watch: OnceLock<ExitWatch>,
}

impl<K> std::fmt::Debug for MacosProcess<K> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MacosProcess")
            .field("id", &self.id)
            .field("unique", &self.unique)
            .field("idversion", &self.idversion)
            .field("watch", &self.watch)
            .finish_non_exhaustive()
    }
}

impl<K: Kernel + Send> MacosProcess<K> {
    /// Open the process `id` names, checking it through `kernel`, which the process then owns.
    /// `Ok(None)`: it is gone, or its pid now names another process.
    pub(crate) fn open(kernel: K, id: ProcessId) -> Result<Option<Self>, Error> {
        Ok(match confirm(&kernel, id)? {
            ConfirmOutcome::Held(read) => Some(Self::of_read(kernel, id, read)),
            ConfirmOutcome::Overtaken(..) | ConfirmOutcome::Gone => None,
        })
    }

    /// Open the process holding `pid` now, with its id. `Ok(None)`: no process has the pid. A holder
    /// that changes after the identity read ([`ConfirmOutcome::Overtaken`]) is opened as the holder
    /// the open's unique-id read found.
    pub(crate) fn open_pid(kernel: K, pid: u32) -> Result<Option<(ProcessId, Self)>, Error> {
        let Some(id) = resolution_of("pid", pid, ProcessId::of_with(&kernel, pid))? else {
            return Ok(None);
        };
        Ok(match confirm(&kernel, id)? {
            ConfirmOutcome::Held(read) => Some((id, Self::of_read(kernel, id, read))),
            ConfirmOutcome::Overtaken(now, read) => Some((now, Self::of_read(kernel, now, read))),
            ConfirmOutcome::Gone => None,
        })
    }

    /// The process `id`, from `read`, which [`confirm`] proved is `id`'s unique-id read.
    fn of_read(kernel: K, id: ProcessId, read: UniqInfo) -> Self {
        Self {
            kernel,
            id,
            unique: read.unique_id,
            idversion: AtomicI32::new(read.id_version),
            watch: OnceLock::new(),
        }
    }

    /// The watch on this process, armed on whatever holds the pid now; the same unique id read after
    /// arming proves it was this process, any other answer reads as exited.
    fn arm(&self) -> Result<ExitWatch, Error> {
        let pid = self.id.pid();
        let watch = ExitWatch::proc_exit(&self.kernel, pid)?;
        Ok(match read_for_open(&self.kernel, pid, EXIT_CONSEQUENCE)? {
            Some(now) if now.unique_id == self.unique => watch,
            Some(_) | None => watch.exited_now(),
        })
    }
}

/// How [`confirm`] ended.
enum ConfirmOutcome {
    /// `id`'s process holds the pid: its unique-id read.
    Held(UniqInfo),
    /// Another process holds the pid now: its id, and its unique-id read.
    Overtaken(ProcessId, UniqInfo),
    /// No process holds the pid.
    Gone,
}

/// The unique-id read of the process at `id`'s pid, whose unique id is `id`'s key. A refused read is
/// `Unassessable`, naming what the refusal leaves undone.
fn confirm(kernel: &dyn Kernel, id: ProcessId) -> Result<ConfirmOutcome, Error> {
    let pid = id.pid();
    Ok(match read_for_open(kernel, pid, OPEN_CONSEQUENCE)? {
        Some(read) if ProcessId::from_parts(pid, read.unique_id) == id => ConfirmOutcome::Held(read),
        Some(read) => ConfirmOutcome::Overtaken(ProcessId::from_parts(pid, read.unique_id), read),
        None => ConfirmOutcome::Gone,
    })
}

/// `pid`'s unique id for an open. `Ok(None)`: it is gone. A failed read is `Unassessable`, with the
/// failure as its source; the caller names what that leaves undone (`consequence`): an open opens
/// nothing, and an armed watch observes no exit. It logs nothing.
pub(crate) fn read_for_open(kernel: &dyn Kernel, pid: u32, consequence: &str) -> Result<Option<UniqInfo>, Error> {
    kernel.unique_info(pid).read().map_err(|failure| Error::Unassessable {
        detail: format!("pid {pid} identity could not be read; {consequence}"),
        source: Some(Error::io_cause(failure.into())),
    })
}

/// An audit token that names `pid` at `id_version`: `val[5]` and `val[7]`, the two words the kernel
/// reads.
fn audit_token(pid: u32, id_version: i32) -> audit_token_t {
    let mut token = audit_token_t::default();
    token.val[5] = pid;
    token.val[7] = id_version as u32;
    token
}

/// Signal `sig` to `pid` if its `p_idversion` is still `id_version`. `Err` is the errno.
fn send_with_token(pid: u32, id_version: i32, sig: Sig) -> Result<(), i32> {
    #[cfg(test)]
    let seam = crate::signal::seams::kills_refused();
    #[cfg(not(test))]
    let seam: Option<i32> = None;
    match seam {
        Some(errno) => Err(errno),
        None => {
            let mut token = audit_token(pid, id_version);
            // SAFETY: `token` is a fully initialised audit token that outlives the call.
            match unsafe { proc_signal_with_audittoken(&mut token, sig.as_libc()) } {
                0 => Ok(()),
                errno => Err(errno),
            }
        }
    }
}

/// The `p_idversion` of the process `unique` names, if `pid` still names it. `Ok(None)`: the pid is
/// gone or names another process. A failed read is an error that keeps its errno.
pub(crate) fn read_version(kernel: &dyn Kernel, pid: u32, unique: u64, sig: Sig) -> io::Result<Option<i32>> {
    match kernel.unique_info(pid).read() {
        Ok(Some(now)) if now.unique_id == unique => Ok(Some(now.id_version)),
        Ok(_) => Ok(None),
        Err(failure) => Err(io_context(
            format!("pid {pid}: its identity could not be read; {sig} not sent"),
            failure.into(),
        )),
    }
}

/// Send `sig` to the process `unique` names at `pid`, through an audit token at `idversion`, which
/// follows the process across an `exec` and is left at the version it was last sent at. The kernel
/// checks the pid with its `p_idversion` and signals while it holds a reference, so only the
/// documented 2^32 version wrap can redirect it. A refused send is the bare errno, so an `EPERM`
/// stays raw for the callers that promise it.
///
/// The kernel also refuses a send because the process's exit has begun: with `EPERM` once `P_LEXIT` is
/// set (measured for `SIGKILL`, `SIGTERM` and `SIGUSR1`), and with `ESRCH` from shortly before it is a
/// zombie until it is reaped. A read of the process `unique` names, taken after the refusal, tells what
/// it means:
///
/// - the process still holds the pid, and its exit has begun or finished: [`Sent::Exited`];
/// - reaped, or the pid names another process: [`Sent::Gone`];
/// - `EPERM`, and it is still running or the read is refused: the raw `EPERM`.
///
/// `pid` must be a single-process signal target. No cap on the loop: each pass past the first needs
/// a fresh `exec` of the process.
pub(crate) fn signal_by_token(
    kernel: &dyn Kernel,
    pid: u32,
    unique: u64,
    idversion: &mut i32,
    sig: Sig,
    #[cfg(test)] via: crate::send_log::Via,
) -> io::Result<Sent> {
    #[cfg(test)]
    {
        let mut attempts = 0;
        let outcome = send_until_settled(kernel, pid, unique, idversion, sig, &mut attempts);
        crate::send_log::record(pid, sig, via, attempts);
        outcome
    }
    #[cfg(not(test))]
    send_until_settled(kernel, pid, unique, idversion, sig)
}

/// The loop of [`signal_by_token`]: sends until the process answers. A test counts the sends in `attempts`.
fn send_until_settled(
    kernel: &dyn Kernel,
    pid: u32,
    unique: u64,
    idversion: &mut i32,
    sig: Sig,
    #[cfg(test)] attempts: &mut u32,
) -> io::Result<Sent> {
    loop {
        #[cfg(test)]
        {
            *attempts += 1;
        }
        match send_with_token(pid, *idversion, sig) {
            Ok(()) => return Ok(Sent::Delivered),
            Err(libc::ESRCH) => {}
            // `P_LEXIT` is never cleared, so an `EPERM` that came from the exit shows it at this read.
            Err(libc::EPERM) => {
                return match held_by(kernel, pid, unique) {
                    Held::Parent {
                        exit: ExitState::Exiting | ExitState::Zombie,
                        ..
                    } => {
                        log::debug!("{sig} to pid {pid}: refused with EPERM, its exit has begun or finished");
                        Ok(Sent::Exited { seen: false })
                    }
                    Held::Other | Held::Gone => {
                        log::debug!(
                            "{sig} to pid {pid}: refused with EPERM, and it is gone, or its pid names another process"
                        );
                        Ok(Sent::Gone)
                    }
                    Held::Refused(failure) => {
                        log::debug!(
                            "{sig} to pid {pid}: refused with EPERM, and its exit state could not be read: {report}",
                            report = crate::error::Report(&io::Error::from(failure))
                        );
                        Err(io::Error::from_raw_os_error(libc::EPERM))
                    }
                    Held::Parent {
                        exit: ExitState::Running,
                        ..
                    } => Err(io::Error::from_raw_os_error(libc::EPERM)),
                };
            }
            Err(errno) => return Err(io::Error::from_raw_os_error(errno)),
        }
        // `ESRCH` is an exit not yet reaped, an `exec`, or a process that is gone: read what the pid names.
        match read_version(kernel, pid, unique, sig)? {
            Some(now) if now == *idversion => {
                log::debug!("{sig} to pid {pid}: it has exited and is not reaped yet");
                return Ok(Sent::Exited { seen: false });
            }
            // It `exec`ed: the same process under a new version.
            Some(now) => *idversion = now,
            None => {
                log::debug!("{sig} to pid {pid}: it is gone, or its pid names another process");
                return Ok(Sent::Gone);
            }
        }
    }
}

impl<K: Kernel + Send> OsProcess for MacosProcess<K> {
    fn signal(&self, sig: Sig) -> Result<Sent, Error> {
        let pid = self.id.pid();
        // `kernel_task` is pid 0 and macOS resolves it, so an identity can name it. It is no
        // target, and the signal paths share one total guard against it.
        if crate::identity::probe::signal_target(pid).is_none() {
            return Err(Error::Unassessable {
                detail: format!("pid {pid} is not a signalable single-process target"),
                source: None,
            });
        }
        let mut idversion = self.idversion.load(Ordering::Relaxed);
        let sent = signal_by_token(
            &self.kernel,
            pid,
            self.unique,
            &mut idversion,
            sig,
            #[cfg(test)]
            crate::send_log::Via::Identity,
        );
        self.idversion.store(idversion, Ordering::Relaxed);
        sent.map_err(Error::Io)
    }

    /// `Exited` once the process is a zombie or gone: see [`ExitWatch::look`].
    fn exited(&self) -> Result<Exit<'_>, Error> {
        // Two threads that look first may each arm a watch; one is kept and the other closed.
        let watch = match self.watch.get() {
            Some(watch) => watch,
            None => {
                let armed = self.arm()?;
                self.watch.get_or_init(|| armed)
            }
        };
        watch.look(&self.kernel, self.id.pid(), self.unique)
    }

    /// [`ExitEvents`].
    fn exit_wait(&self) -> ExitWait<'_> {
        let watch = SharedWatch::Process(&self.watch);
        Box::new(ExitEvents::new(&self.kernel, self.id.pid(), self, watch))
    }
}

/// The error of a look's [`held_by`] read that failed as `failure`: [`Error::Unassessable`] (a
/// liveness read that could not be made), saying `situation`, the failure its `source`.
fn exit_read_refused(pid: u32, failure: PidinfoFailure, situation: &str) -> Error {
    Error::Unassessable {
        detail: format!("pid {pid}: {situation}"),
        source: Some(Error::io_cause(failure.into())),
    }
}

/// A kqueue armed for the exit of one process, and nothing else. Nothing ever reads it: at exit XNU
/// leaves the `NOTE_EXIT` knote queued (`EV_EOF | EV_ONESHOT`, which a registration without
/// `NOTE_REAP` gets), and a kqueue descriptor polls readable while its queue is non-empty, so a
/// zero-timeout `poll` is the look and any number of threads may look at once. A `kevent` read would
/// take the event away from every later look. No wait sleeps on it: each wait has a kqueue of its own.
///
/// # Contract
///
/// Once a drain of another kqueue of this process returns `NOTE_EXIT`, from a knote registered on
/// the watched process after this watch was armed, [`exited`](Self::exited) is true. In
/// xnu-10063.101.15 (macOS 14.4):
///
/// - `proc_knote` posts to all of a process's knotes in one pass under `proc_klist_lock`, and
///   `filt_procprocess`, which reads a fired one, takes that lock: the drain returns after the pass.
/// - Whether `filt_procevent` withholds `NOTE_EXIT` depends on the process's `p_oppid` and `p_ppid`
///   and on the kqueue's owner, which is this process for both knotes. A `ptrace` attach or detach
///   and a tracer's `proc_exit` write the two fields without `proc_klist_lock`, holding a process
///   reference, which the watched process's `proc_exit` waits out (`proc_refdrain`) before it posts.
///   One write takes no reference: a tracer's exit reparents to launchd a traced child whose own
///   exit has already cleared `P_LTRACED`, so `p_ppid` can change during the pass. The verdict still
///   cannot flip: `p_oppid` stays set, and neither the tracer nor launchd is this process.
/// - The hand-back from a tracer (`reap_child_locked`) clears `p_oppid` before a pass of its own,
///   which posts to both knotes.
///
/// The waits on a [`MacosChild`](child::MacosChild) and on a [`MacosProcess`] rely on it: without it, one
/// would wait on a drained kqueue for a `NOTE_EXIT` already taken.
#[derive(Debug)]
pub(crate) struct ExitWatch {
    kq: Kqueue,
    /// The pid was already past registration (`ESRCH`) when the watch was armed: the process has
    /// exited, and no event will ever be queued.
    exited: bool,
    /// A look has confirmed the exit. A zombie or gone process never runs again, so later looks
    /// make no read. Set once, never cleared.
    confirmed: AtomicBool,
}

impl ExitWatch {
    pub(super) fn new(kq: Kqueue) -> Self {
        Self {
            kq,
            exited: false,
            confirmed: AtomicBool::new(false),
        }
    }

    /// This watch, for a process that is gone: it reads as exited whatever its queue holds.
    fn exited_now(mut self) -> Self {
        self.exited = true;
        self
    }

    /// What [`ExitWatch::proc_exit`] registers: the exit of `pid` and nothing else.
    pub(crate) fn registration(pid: u32) -> Subscription {
        Subscription::Process {
            pid,
            signals: false,
            reap: false,
        }
    }

    /// Arm `NOTE_EXIT` for `pid`. A pid that is already gone is a watch that reads as exited.
    pub(crate) fn proc_exit(kernel: &dyn Kernel, pid: u32) -> Result<Self, Error> {
        Self::arm(Kqueue::new()?, kernel, pid)
    }

    /// [`proc_exit`](Self::proc_exit) on `kq`, a kqueue the caller made.
    pub(crate) fn arm(kq: Kqueue, kernel: &dyn Kernel, pid: u32) -> Result<Self, Error> {
        match kernel.subscribe(&kq, Self::registration(pid)) {
            Ok(()) => Ok(Self::new(kq)),
            Err(e) if crate::error::first_os_code(&e) == Some(libc::ESRCH) => Ok(Self::new(kq).exited_now()),
            Err(e) => Err(Error::Io(e)),
        }
    }

    /// Whether the exit has happened. Reads nothing from the queue.
    pub(crate) fn exited(&self) -> Result<bool, Error> {
        if self.exited {
            return Ok(true);
        }
        crate::os_process::poll::is_readable(self.kq.as_fd()).map_err(Error::Io)
    }

    /// Debug-asserts the [contract](Self#contract) after a drain that answered `drained_exit` for
    /// `pid`. A failed look is no breach, as it says nothing of the watch. Release builds do not look.
    pub(crate) fn debug_assert_contract(&self, pid: u32, drained_exit: bool) {
        debug_assert!(
            !drained_exit || !matches!(self.exited(), Ok(false)),
            "pid {pid}: NOTE_EXIT was drained, and the exit watch has not fired"
        );
    }

    /// One look at the process `unique` names at `pid`, which this watch is armed for: the answer
    /// both [`MacosProcess`] and [`MacosChild`](child::MacosChild) give for [`OsProcess::exited`].
    ///
    /// Each look polls the watch, then reads who holds the process and its state ([`held_by`], which
    /// keys on the unique id: a pid another process holds is gone). A zombie or gone process is
    /// `Exited`, the state from which [`ProcessId::is_alive`] never reads `Alive`, and later looks
    /// read nothing. A zombie's watch may not have fired: XNU's hand-back from a tracer reparents the
    /// zombie before it re-sends `NOTE_EXIT` (`reap_child_locked` in xnu-12377.121.6 `kern_exit.c`).
    /// Otherwise:
    ///
    /// - a fired watch is `Recheck`, which the driver's uncapped backoff re-reads: the watch fires
    ///   early, as `NOTE_EXIT` precedes `p_stat = SZOMB` and a pid past `P_REF_DEAD` refuses
    ///   registration before either;
    /// - an unfired watch is `Recheck` when the process is traced or exiting and `p_ppid` is not this
    ///   process: no event may come;
    /// - any other unfired watch is `Running`. It carries the watch's descriptor, which no wait may
    ///   sleep on ([`Exit::Running`]).
    ///
    /// XNU withholds `NOTE_EXIT` from this process while `p_oppid` is set and `p_ppid` is not this
    /// process (`filt_procevent` in xnu-12377.121.6 `kern_event.c`): a tracer holds it, or launchd
    /// does after its tracer died. The read has no `p_oppid`, but in that tag `p_oppid != 0` implies
    /// `P_LTRACED` or `P_LEXIT`, which it has (`PROC_FLAG_TRACED`, `PROC_FLAG_INEXIT`). The sources
    /// below are all in xnu-12377.121.6:
    ///
    /// - `PT_TRACE_ME` and `PT_ATTACH` in `ptrace` (`mach_process.c`) set `P_LTRACED` and `p_oppid`
    ///   together, and `proc_exec_switch_task` (`kern_exec.c`) copies both;
    /// - `PT_DETACH` in `ptrace` and a tracer's `proc_exit` (`kern_exit.c`) clear both, `p_oppid`
    ///   first;
    /// - the process's own exit clears `P_LTRACED` (`proc_prepareexit`, `kern_exit.c`) and keeps
    ///   `p_oppid` until the reap (`reap_child_locked`). `P_LEXIT` is set before `proc_prepareexit`
    ///   runs, by `exit_with_reason`, or by `proc_exit` for a process whose last thread was terminated,
    ///   and is never cleared.
    ///
    /// The test's only excess is an untraced process mid-exit that another process holds: `Recheck`
    /// until it is a zombie, which the driver's backoff re-reads.
    ///
    /// A failed read is `Unassessable` with the failure as its source, never `Exited`.
    pub(crate) fn look(&self, kernel: &dyn Kernel, pid: u32, unique: u64) -> Result<Exit<'_>, Error> {
        if self.confirmed.load(Ordering::Relaxed) {
            return Ok(Exit::Exited);
        }
        let fired = self.exited()?;
        match held_by(kernel, pid, unique) {
            Held::Parent {
                exit: ExitState::Zombie,
                ..
            }
            | Held::Other
            | Held::Gone => {
                self.confirmed.store(true, Ordering::Relaxed);
                Ok(Exit::Exited)
            }
            Held::Parent { .. } if fired => Ok(Exit::Recheck),
            Held::Parent { ppid, traced, exit }
                if (traced || exit == ExitState::Exiting) && ppid != std::process::id() =>
            {
                Ok(Exit::Recheck)
            }
            Held::Parent { .. } => Ok(Exit::Running(WaitFor::Readable(self.as_fd()))),
            Held::Refused(failure) => Err(exit_read_refused(
                pid,
                failure,
                if fired {
                    "its exit watch fired, but whether it has exited could not be read"
                } else {
                    "its exit watch has not fired, and whether it has exited could not be read"
                },
            )),
        }
    }

    /// The kqueue's descriptor: readable once the exit has happened.
    pub(crate) fn as_fd(&self) -> BorrowedFd<'_> {
        self.kq.as_fd()
    }
}

#[cfg(test)]
#[path = "macos_tests.rs"]
mod macos_tests;
