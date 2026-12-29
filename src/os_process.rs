//! Layer 1 of the process stack: one OS-facing object per process, found by [`open_with`] and driven
//! by [`drive`].
//!
//! An [`OsProcess`] answers two questions about a process, "did it exit" and "signal it", and
//! never reaps it. It owns no wait loop: [`OsProcess::exit_wait`] makes what one wait for the exit
//! loops on, and the driver loops "look; if running, wait on what the look returned" ([`WaitFor`]).

use std::fmt;

use crate::error::Error;
use crate::identity::ProcessId;
use crate::signal::{Sent, Sig};

pub(crate) mod child;
pub(crate) mod drive;
#[cfg(test)]
pub(crate) mod fake;
#[cfg(unix)]
pub(crate) mod fork;
mod handle;
#[cfg(target_os = "linux")]
pub(crate) mod linux;
#[cfg(target_os = "macos")]
pub(crate) mod macos;
#[cfg(unix)]
pub(crate) mod poll;
#[cfg(windows)]
pub(crate) mod windows;

pub(crate) use handle::{ExitFacts, ProcessHandle};

#[cfg(unix)]
use std::os::fd::BorrowedFd;
#[cfg(windows)]
use std::os::windows::io::BorrowedHandle;

/// One process, as the OS names it. `Send` so a driver may move it to a blocking thread, and
/// `Sync` so one open serves a signal and a wait from different threads.
pub(crate) trait OsProcess: Send + Sync + fmt::Debug {
    /// Send `sig`. [`Sent::Gone`] when the process is no longer the one opened. A [`ProcessHandle`] that has seen
    /// the exit sends nothing and answers [`Sent::Exited`], reaped since or not.
    fn signal(&self, sig: Sig) -> Result<Sent, Error>;

    /// Look at the process once, without blocking. To wait for the exit, use
    /// [`exit_wait`](OsProcess::exit_wait): what an [`Exit::Running`] look carries can be waited on on
    /// Linux and Windows, and must not be on macOS. On macOS [`Exit::Exited`] means the process is a
    /// zombie or gone, not merely that its `NOTE_EXIT` has fired; [`ProcessId::is_alive`] never reads
    /// `Alive` afterwards. XNU withholds `NOTE_EXIT` from this process while a tracer holds the process,
    /// or launchd after its tracer died, so the look reads the zombie itself.
    fn exited(&self) -> Result<Exit<'_>, Error>;

    /// What one wait for the process's exit loops on ([`drive::exited_until`]): its own `Waitable`,
    /// which may own the readiness source it blocks on, since a source that is read has one reader.
    /// Making one arms nothing: a source is armed by a look, which then asks
    /// [`exited`](OsProcess::exited) again. The default looks with `exited` and waits on what that
    /// returns. On macOS that must not be waited on, so the macOS types override this, and it is the
    /// only way to wait for an `OsProcess`'s exit there.
    fn exit_wait(&self) -> ExitWait<'_> {
        Box::new(drive::ProcessExit(self))
    }

    /// The OS object that names the process, lent to platform-only consumers (Job Objects, resume,
    /// cgroup attach). A fake lends its own wake fd or event, which names no process: code that
    /// uses a handle is tested against real processes.
    #[cfg(any(target_os = "linux", windows))]
    fn os_handle(&self) -> child::OsHandle<'_>;
}

/// Whether `os` has exited, reaped or not: one look ([`OsProcess::exited`]), with no wait.
pub(crate) fn has_exited(os: &dyn OsProcess) -> Result<bool, Error> {
    Ok(matches!(os.exited()?, Exit::Exited))
}

/// The wait [`OsProcess::exit_wait`] makes: `Send`, so the asynchronous driver's future is.
pub(crate) type ExitWait<'a> = Box<dyn drive::Waitable<Output = ()> + Send + 'a>;

/// What one look at a process found.
#[derive(Debug)]
pub(crate) enum Exit<'a> {
    Exited,
    /// Not exited. Carries what to wait on for the next change, with one exception: on macOS, an
    /// [`OsProcess::exited`] look carries the shared exit watch's descriptor, which must not be waited
    /// on. It misses a tracer that attaches after the look, and an exit that only the reap reports.
    /// Wait through [`OsProcess::exit_wait`].
    Running(WaitFor<'a>),
    /// macOS: the exit edge has fired but the process is not yet a zombie (or gone), or no edge will
    /// come (XNU withholds it while a tracer, or launchd after the tracer died, holds the process), and
    /// nothing will signal the change:
    /// look again after a backoff. A look that only asks whether it runs reads this as running.
    #[cfg_attr(
        not(target_os = "macos"),
        allow(dead_code, reason = "only macOS's exit edge precedes the state the exit is read in")
    )]
    Recheck,
}

impl Exit<'_> {
    /// Whether the look found the process running; a [`Exit::Recheck`] counts as running.
    pub(crate) fn liveness(&self) -> crate::identity::Liveness {
        use crate::identity::Liveness;
        match self {
            Exit::Exited => Liveness::Dead,
            Exit::Running(_) | Exit::Recheck => Liveness::Alive,
        }
    }
}

/// What to block or register on to learn that a running process may have changed. Spurious
/// wakes are allowed; a wake is never the answer, the next look is.
#[derive(Debug)]
pub(crate) enum WaitFor<'a> {
    /// Unix: a descriptor that polls readable on a change. Linux: the pidfd, readable once the process
    /// has exited; nothing reads it. macOS: a kqueue. One that a wait lends is readable on any change it
    /// is armed for (exit, signal, reap), and only that wait reads it, draining it before each look. The
    /// one an [`OsProcess::exited`] look lends is the shared exit watch, which nothing reads and no wait
    /// may sleep on.
    #[cfg(unix)]
    Readable(BorrowedFd<'a>),
    /// Windows: the process handle; signalled once the process has exited.
    #[cfg(windows)]
    Signalled(BorrowedHandle<'a>),
}

/// What is left undone when the look that arms an exit watch cannot go ahead (macOS).
#[cfg(target_os = "macos")]
pub(crate) const EXIT_CONSEQUENCE: &str = "its exit cannot be observed";

/// What is left undone when an [`open_with`] cannot go ahead, for the errors it returns. It says nothing of
/// signals: the open does not know what its caller sent before.
#[cfg(unix)]
pub(crate) const OPEN_CONSEQUENCE: &str = "it was not opened";

/// What a message calls a child whose pid is not known ([`OsChild::pid`](child::OsChild::pid)).
pub(crate) const PIDLESS_CHILD: &str = "the child (pid unknown)";

/// How a message names a child: `child 4242`, or what stands for a pid that is not known.
pub(crate) fn child_named(pid: Option<u32>) -> String {
    pid.map_or_else(|| PIDLESS_CHILD.to_owned(), |pid| format!("child {pid}"))
}

/// Open the process `id` names. `Ok(None)`: it is gone, or its pid now names another process. The
/// tests' entry; the library opens through [`open_with`].
#[cfg(test)]
pub(crate) fn open(id: ProcessId) -> Result<Option<Box<dyn OsProcess>>, Error> {
    open_with(crate::identity::HostKernel, id).map_err(OpenFailure::into_open_error)
}

/// Why an [`open_with`] opened nothing and found nothing gone. It logs nothing: the caller that
/// returns the error passes it on, and one that drops it warns.
#[derive(Debug)]
pub(crate) enum OpenFailure {
    /// Linux: a pidfd call failed for a reason that says nothing about the target. The call and its
    /// errno are for a consumer to build its own error from: [`into_open_error`](Self::into_open_error)
    /// is [`Process::open`](crate::Process::open)'s.
    #[cfg(target_os = "linux")]
    Call(crate::identity::FailedCall),
    /// Something holds the pid, and the OS hides who: the process meant, or a stranger that took its number. The error
    /// is in its final form. Windows: every open of it is denied, the query-only one included. Linux below 6.9: the
    /// pid's `/proc` record is hidden (`hidepid`), whether its pidfd opened or a thread that leads no group has the pid.
    #[cfg_attr(
        target_os = "macos",
        allow(
            dead_code,
            reason = "macOS: a refused read by pid does not tell a hidden holder from a failure"
        )
    )]
    HolderHidden(Error),
    /// An error already in its final form: every other failure, on every platform.
    Finished(Error),
}

impl From<Error> for OpenFailure {
    fn from(error: Error) -> Self {
        OpenFailure::Finished(error)
    }
}

impl OpenFailure {
    /// This failure, an error in its final form, with `peer`, another failure of the same open, beside it
    /// ([`Error::with_peers`]).
    #[cfg(target_os = "linux")]
    fn with_peer(self, peer: std::sync::Arc<Error>) -> OpenFailure {
        match self {
            OpenFailure::Call(call) => unreachable!("{call:?} opened no pidfd, so nothing beside it can fail"),
            OpenFailure::HolderHidden(error) => OpenFailure::HolderHidden(error.with_peers([peer])),
            OpenFailure::Finished(error) => OpenFailure::Finished(error.with_peers([peer])),
        }
    }

    /// The error [`Process::open`](crate::Process::open) documents: a failed call is
    /// `open_error`, the rest as they are.
    pub(crate) fn into_open_error(self) -> Error {
        match self {
            #[cfg(target_os = "linux")]
            OpenFailure::Call(call) => linux::open::open_error(call),
            OpenFailure::HolderHidden(error) | OpenFailure::Finished(error) => error,
        }
    }
}

/// Open `id` through `kernel`: the one entry to the open, on every platform. It checks `id`
/// through `kernel`, and the process it returns owns the same `kernel`, so every later read of it asks
/// that one. The kernel is as long-lived as the process: a borrow (what the walks pass, of one kernel
/// they open every member from) gives a process that lives inside the walk.
pub(crate) fn open_with<'k, K: crate::identity::Kernel + Send + 'k>(
    kernel: K,
    id: ProcessId,
) -> Result<Option<Box<dyn OsProcess + 'k>>, OpenFailure> {
    #[cfg(target_os = "linux")]
    {
        Ok(linux::open::open_verified_with(&kernel, id)?
            .map(|pidfd| Box::new(linux::LinuxProcess::new(kernel, Some(id.pid()), pidfd)) as Box<dyn OsProcess + 'k>))
    }
    #[cfg(windows)]
    {
        Ok(windows::WindowsProcess::open(kernel, id)?.map(|p| Box::new(p) as Box<dyn OsProcess + 'k>))
    }
    #[cfg(target_os = "macos")]
    {
        Ok(macos::MacosProcess::open(kernel, id)?.map(|p| Box::new(p) as Box<dyn OsProcess + 'k>))
    }
}

/// [`open_with`] of a process whose identity the host does not tell, by its number and its group
/// ([`linux::open::open_in_group`]).
#[cfg(target_os = "linux")]
pub(crate) fn open_in_group<'k, K: crate::identity::Kernel + Send + 'k>(
    kernel: K,
    pid: crate::identity::RawPid,
    pgid: i32,
) -> Result<Option<Box<dyn OsProcess + 'k>>, OpenFailure> {
    Ok(linux::open::open_in_group(&kernel, pid, pgid)?
        .map(|pidfd| Box::new(linux::LinuxProcess::new(kernel, Some(pid), pidfd)) as Box<dyn OsProcess + 'k>))
}

/// A process's id and the process opened from it.
pub(crate) type IdAndProcess<'k> = (ProcessId, Box<dyn OsProcess + 'k>);

/// [`open_with`] of the process holding `pid` now, with the id read of it.
pub(crate) fn open_pid_with<'k, K: crate::identity::Kernel + Send + 'k>(
    kernel: K,
    pid: crate::identity::RawPid,
) -> Result<Option<IdAndProcess<'k>>, OpenFailure> {
    #[cfg(target_os = "linux")]
    {
        Ok(linux::open::open_pid_with(&kernel, pid)?.map(|(id, pidfd)| {
            (
                id,
                Box::new(linux::LinuxProcess::new(kernel, Some(pid), pidfd)) as Box<dyn OsProcess + 'k>,
            )
        }))
    }
    #[cfg(windows)]
    {
        Ok(windows::WindowsProcess::open_pid(kernel, pid)?
            .map(|(id, process)| (id, Box::new(process) as Box<dyn OsProcess + 'k>)))
    }
    #[cfg(target_os = "macos")]
    {
        Ok(macos::MacosProcess::open_pid(kernel, pid)?
            .map(|(id, process)| (id, Box::new(process) as Box<dyn OsProcess + 'k>)))
    }
}

/// Hard-kill the held process. Already gone, or its exit begun: `Ok`.
pub(crate) fn kill(p: &dyn OsProcess) -> Result<(), Error> {
    p.signal(Sig::Kill).map(|_: Sent| ())
}

/// Send the graceful termination signal to the held process, without waiting. Already gone: `Ok`.
#[cfg(unix)]
pub(crate) fn terminate(p: &dyn OsProcess) -> Result<(), Error> {
    p.signal(Sig::Graceful(crate::signal::Signal::Term)).map(|_: Sent| ())
}

/// There is no [`Sig`] to send for it on Windows: `Unsupported`.
#[cfg(windows)]
pub(crate) fn terminate(_p: &dyn OsProcess) -> Result<(), Error> {
    Err(Error::terminate_unsupported())
}

#[cfg(test)]
#[path = "os_process_tests.rs"]
mod os_process_tests;
