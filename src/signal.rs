//! The signals cosca sends to a process it owns, and the one place each addressing mode's
//! "already gone" is decided.

#[cfg(unix)]
use std::io;
#[cfg(unix)]
use std::sync::Arc;

#[cfg(unix)]
mod public;
#[cfg(unix)]
pub use public::Signal;

/// The signals whose default action neither terminates nor stops: ignore, or continue (`SIGCONT`).
#[cfg(unix)]
pub(crate) const NOT_TERMINATING: &[libc::c_int] = &[
    libc::SIGCHLD,
    libc::SIGURG,
    libc::SIGWINCH,
    libc::SIGCONT,
    #[cfg(target_os = "macos")]
    libc::SIGIO,
    #[cfg(target_os = "macos")]
    libc::SIGINFO,
];

/// The signals whose default action stops the process, `SIGSTOP` aside, which cannot be caught.
#[cfg(unix)]
pub(crate) const STOPS: [libc::c_int; 3] = [libc::SIGTSTP, libc::SIGTTIN, libc::SIGTTOU];

/// A signal cosca sends to an owned process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Sig {
    Kill,
    /// A cooperative signal, as the caller's stop chose it.
    #[cfg(unix)]
    Graceful(Signal),
}

#[cfg(target_os = "linux")]
impl Sig {
    fn as_rustix(self) -> rustix::process::Signal {
        match self {
            Sig::Kill => rustix::process::Signal::KILL,
            Sig::Graceful(signal) => signal.as_rustix(),
        }
    }
}

#[cfg(unix)]
impl Sig {
    pub(crate) fn as_nix(self) -> nix::sys::signal::Signal {
        match self {
            Sig::Kill => nix::sys::signal::Signal::SIGKILL,
            Sig::Graceful(signal) => signal.as_nix(),
        }
    }
}

#[cfg(any(target_os = "macos", all(test, target_os = "linux")))]
impl Sig {
    pub(crate) fn as_libc(self) -> libc::c_int {
        self.as_nix() as libc::c_int
    }
}

#[cfg(unix)]
impl std::fmt::Display for Sig {
    /// The signal's name as the platform spells it: `SIGTERM`, `SIGKILL`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_nix().as_str())
    }
}

/// What a send did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Sent {
    /// The signal was handed to the OS for the child.
    Delivered,
    /// Nothing was delivered: the process's exit has begun or finished.
    ///
    /// `seen: false`: the send found it. The process is not reaped, so its pid still names it (macOS: a signal
    /// answered `ESRCH`, which begins before the process is a zombie, or `EPERM` with `P_WEXIT` set; Windows: a
    /// `TerminateProcess` refused because the process is exiting or has exited, whose handle still names it; every
    /// platform: a refused kill whose process a look then found exiting or exited). A kill waits for its exit as after
    /// a delivered one.
    ///
    /// `seen: true`: the process was seen exited before, so nothing was sent, whether or not it was reaped since. A
    /// child's handle and a foreign [`Process`](crate::Process)'s answer so once they have seen the exit.
    Exited { seen: bool },
    /// Nothing was delivered because the process is gone: reaped, or its pid no longer names it; logged at
    /// `debug`. Not an error. Only Unix answers it: a Windows process handle pins its process.
    #[cfg_attr(windows, allow(dead_code, reason = "only Unix answers it"))]
    Gone,
}

impl Sent {
    /// Whether the send reached the process, running or exiting. Told from what decided the send, never from the
    /// handle's record, which another wait may write after it.
    pub(crate) fn reached(self) -> bool {
        match self {
            Sent::Delivered | Sent::Exited { seen: false } => true,
            Sent::Exited { seen: true } | Sent::Gone => false,
        }
    }
}

/// Whether an owned child's root is still its own child to act on, as its own handle says.
///
/// Unix only: a Windows process handle pins its process, so nothing there asks.
#[cfg(unix)]
#[derive(Debug, Clone)]
pub(crate) enum RootState {
    /// The root is an unreaped child (a zombie at worst): its pid names it, and a signal through
    /// its handle reaches it.
    Unreaped,
    /// Someone else reaped the root (or it was gone when adopted): its pid may name another process.
    Reaped,
    /// The handle could not say: a failed peek, or (macOS) a refused unique-id read. Treated as
    /// neither reaped nor unreaped; callers skip what a reuse of the pid could redirect, and act
    /// only through the handle.
    ///
    /// The error is shared, so every clone of the state keeps the original ([`crate::error::shared_io`]).
    Unknown(Arc<io::Error>),
    /// The root exists, but this process does not pin it (macOS: launchd holds its zombie after
    /// its tracer died, and reaps it on its own schedule). Its pid is not ours: nothing may be
    /// signalled or waited on by it. [`UNPINNED_WHY`] says why.
    #[cfg_attr(
        not(target_os = "macos"),
        allow(dead_code, reason = "only macOS reports an unpinned root")
    )]
    Unpinned,
}

/// Why a root is [`RootState::Unpinned`], for every message that reports it.
#[cfg(unix)]
#[cfg_attr(
    not(target_os = "macos"),
    allow(dead_code, reason = "only macOS reports an unpinned root")
)]
pub(crate) const UNPINNED_WHY: &str = "launchd holds its zombie (its tracer died), so it is not ours to reap";

/// The root of `op` is [`RootState::Unpinned`] at the end of it: the exit status of a zombie launchd
/// holds cannot be collected.
#[cfg(target_os = "macos")]
pub(crate) fn unpinned_status(pid: u32, op: &str) -> crate::error::Error {
    crate::error::Error::Unassessable {
        detail: format!("pid {pid}: {op}: the root's exit status cannot be collected: {UNPINNED_WHY}"),
        source: None,
    }
}

/// Why `state` leaves the root's number untrusted: this layer's words, without the error of a
/// [`RootState::Unknown`]. That error is the `source` of an error using these words;
/// [`why_untrusted_with_cause`] is for a line that is only printed.
#[cfg(unix)]
pub(crate) fn why_untrusted(state: &RootState) -> String {
    match state {
        RootState::Unpinned => format!("the root is not pinned by this process (RootState::Unpinned: {UNPINNED_WHY})"),
        RootState::Unknown(_) => "the root could not be shown to be unreaped (RootState::Unknown)".to_owned(),
        RootState::Unreaped | RootState::Reaped => {
            debug_assert!(false, "{state:?} leaves the root's number trusted");
            "the root's number is trusted".to_owned()
        }
    }
}

/// [`why_untrusted`], with the error of an `Unknown` state after it, for a log line or a note.
#[cfg(unix)]
pub(crate) fn why_untrusted_with_cause(state: &RootState) -> String {
    match state {
        RootState::Unknown(e) => format!("{}: {}", why_untrusted(state), crate::error::Report(e)),
        _ => why_untrusted(state),
    }
}

#[cfg(unix)]
impl RootState {
    /// What a peek through the root's own handle shows.
    pub(crate) fn of_peek(peeked: io::Result<crate::os_process::child::PeekOutcome>) -> RootState {
        use crate::os_process::child::PeekOutcome;
        match peeked {
            Ok(PeekOutcome::Running | PeekOutcome::Exit(_)) => RootState::Unreaped,
            Ok(PeekOutcome::Foreign(crate::os_process::child::Foreign::Orphaned)) => RootState::Unpinned,
            Ok(PeekOutcome::Foreign(_)) => RootState::Reaped,
            Err(e) => RootState::Unknown(Arc::new(e)),
        }
    }

    /// What a root that is signalled through a handle but never reaped or peeked says: it cannot say
    /// whether its process was reaped, so nothing is sent by its pid on its word.
    pub(crate) fn unheld() -> RootState {
        RootState::Unknown(Arc::new(io::Error::other(
            "the root is held by a handle that does not show whether it was reaped",
        )))
    }
}

/// Send `sig` through `pidfd`, which names the child for good, so a reused pid cannot be hit, with
/// the bare errno of a refused send, for a caller that promises its own caller the raw errno. `pid`
/// only names the child in messages and in the test send log (where `None` is 0); the send goes by
/// `pidfd`.
#[cfg(target_os = "linux")]
pub(crate) fn send_pidfd(
    pidfd: std::os::fd::BorrowedFd<'_>,
    pid: Option<u32>,
    sig: Sig,
) -> Result<Sent, rustix::io::Errno> {
    #[cfg(test)]
    let seam = seams::kills_refused();
    #[cfg(not(test))]
    let seam: Option<i32> = None;
    let sent = match seam {
        Some(errno) => Err(rustix::io::Errno::from_raw_os_error(errno)),
        None => rustix::process::pidfd_send_signal(pidfd, sig.as_rustix()),
    };
    #[cfg(test)]
    crate::send_log::record(pid.unwrap_or(0), sig, crate::send_log::Via::Pidfd, 1);
    match sent {
        Ok(()) => Ok(Sent::Delivered),
        Err(rustix::io::Errno::SRCH) => {
            log::debug!(
                "pidfd_send_signal({sig}) to {}: it is already gone",
                crate::os_process::child_named(pid)
            );
            Ok(Sent::Gone)
        }
        Err(e) => Err(e),
    }
}

/// A process's unique id by pid: the 64-bit id that is never reused and survives `exec`, which is
/// the only identity macOS checks a by-pid action against. `Ok(None)` is a pid with no process
/// (`ESRCH`); `Err` is a failed read. Tests only: a spawn takes the id the child sends.
#[cfg(all(target_os = "macos", test))]
pub(crate) fn read_identity(
    kernel: &dyn crate::identity::Kernel,
    pid: u32,
) -> Result<Option<u64>, crate::identity::PidinfoFailure> {
    Ok(kernel.unique_info(pid).read()?.map(|info| info.unique_id))
}

/// The error for adopting a child whose by-pid identity read failed as `failure`. Tests
/// only: a spawn takes the id the child sends.
#[cfg(all(target_os = "macos", test))]
pub(crate) fn identity_unreadable(pid: u32, failure: crate::identity::PidinfoFailure) -> crate::error::Error {
    crate::error::Error::Unassessable {
        detail: format!("pid {pid}: its identity could not be read; the child was not adopted"),
        source: Some(crate::error::Error::io_cause(failure.into())),
    }
}

/// Send `sig` to the child at `pid` through an audit token, only while the pid still has the unique
/// id `unique`. The kernel checks the pid with its `p_idversion` and signals while it holds a
/// reference, so a reused pid is never signalled; only the documented 2^32 version wrap is left, and
/// the id read right before each send follows an `exec`. A refused send is the bare errno, so an
/// `EPERM` stays raw; a refused id read keeps its errno's kind, so an `EPERM` stays `PermissionDenied`.
///
/// Exited-but-unreaped, or exit begun: [`Sent::Exited`]; pid reused or reaped: [`Sent::Gone`].
#[cfg(target_os = "macos")]
pub(crate) fn via_audit_token(
    kernel: &dyn crate::identity::Kernel,
    pid: u32,
    unique: u64,
    sig: Sig,
) -> io::Result<Sent> {
    use crate::os_process::macos::{read_version, signal_by_token};

    let Some(mut idversion) = read_version(kernel, pid, unique, sig)? else {
        log::debug!("child {pid} is gone or its pid names another process; {sig} not sent");
        return Ok(Sent::Gone);
    };
    signal_by_token(
        kernel,
        pid,
        unique,
        &mut idversion,
        sig,
        #[cfg(test)]
        crate::send_log::Via::Handle,
    )
}

/// Test seam: while the guard lives, every kill sent on this thread is refused with `EPERM` and
/// not sent, as the kernel refuses a signal to another user's process. Thread-local, with an RAII
/// reset. The refusal is real: an unprivileged kill of a root-owned zombie fails with `EPERM`
/// (measured in a container), and #552's ELEVATION lanes run the real case.
#[cfg(all(test, unix))]
pub(crate) mod seams {
    use std::cell::Cell;

    thread_local! {
        static REFUSED: Cell<Option<i32>> = const { Cell::new(None) };
    }

    pub(crate) fn refuse_kills() -> RefusedKills {
        fail_kills_with(libc::EPERM)
    }

    /// [`refuse_kills`], failing each kill with `errno` instead.
    pub(crate) fn fail_kills_with(errno: i32) -> RefusedKills {
        REFUSED.with(|r| r.set(Some(errno)));
        RefusedKills(())
    }

    #[must_use = "kills are sent again as soon as the guard is dropped"]
    pub(crate) struct RefusedKills(());

    impl Drop for RefusedKills {
        fn drop(&mut self) {
            REFUSED.with(|r| r.set(None));
        }
    }

    pub(crate) fn kills_refused() -> Option<i32> {
        REFUSED.with(Cell::get)
    }
}

#[cfg(all(test, unix))]
#[path = "signal_tests.rs"]
mod signal_tests;
