//! Linux pidfd primitives for [`crate::os_process`]. `pidfd_open` returns a fd that
//! becomes readable (POLLIN) when the task becomes a zombie (exits); polling never reaps.
//! A signal through the pidfd is identity-bound (no pid-reuse race). A refused `pidfd_open` is
//! [`Error::Unsupported`], a transient one [`Error::Io`] prefixed `pidfd_open:`; the errno
//! classification is documented once, on [`Error::Unsupported`]. [`open_verified_with`] keeps a
//! failed pidfd call apart from the errors it has finished ([`OpenFailure`]), so each consumer builds
//! its error from the call and its errno. No open logs: the caller that drops its error warns.
//!
//! The kernel floor, the per-syscall versions, and how a refused syscall is classified
//! (`Unsupported` versus `Io`) are in the crate root's "Platform requirements". Without `openat2`
//! the checked `/proc` view cannot be built, and `open_verified_with` of an id told by its
//! `starttime` (a host before Linux 6.9) is `Unsupported` naming `openat2`; an id told by its pidfd's
//! inode needs no `/proc` view.
//! `spawn` calls no `pidfd_open`: the clone that makes the child gives its pidfd (see
//! `child::spawn::fork_exec`).

use std::os::fd::AsFd as _;

use rustix::process::{Pid, PidfdFlags};

use crate::error::Error;
use crate::identity::stat_parse::Task;
use crate::identity::{
    Existence, FailedCall, Kernel, Liveness, Numbering, Occupant, OfOpenedOutcome, Opened, ProcView, ProcessId, Proof,
    RawPid, UnknownCause, ViewUnreadable,
};
use crate::os_process::poll::{look_readable, PollFailure};
use crate::os_process::{OpenFailure, OPEN_CONSEQUENCE};

/// The operation an `Unsupported` open names.
const OP_NAME: &str = "process open";

/// [`open_verified_with`] with its failure as the error [`Process::open`](crate::Process::open)
/// documents. The tests' entry.
#[cfg(test)]
pub(crate) fn open_verified_error_with(
    kernel: &dyn Kernel,
    id: ProcessId,
) -> Result<Option<rustix::fd::OwnedFd>, Error> {
    open_verified_with(kernel, id).map_err(OpenFailure::into_open_error)
}

/// Open a pidfd for `id` through `kernel`, re-verifying identity. `Ok(None)` => already gone (treat
/// as exited).
///
/// A `Pidfs` id is proved by its pidfd's inode and reads no `/proc`. For a `Ticks` id every `/proc`
/// read goes through one checked `/proc` dirfd shown to describe `id`'s pid namespace; otherwise
/// [`Error::Unassessable`], never a `Gone` off a foreign `/proc`.
pub(crate) fn open_verified_with(
    kernel: &dyn Kernel,
    id: ProcessId,
) -> Result<Option<rustix::fd::OwnedFd>, OpenFailure> {
    debug_assert!(
        id.pid() <= i32::MAX as u32,
        "pid {} exceeds i32::MAX; pidfd cast would truncate",
        id.pid()
    );
    if let Some(ino) = id.pidfs_ino() {
        return open_proved(kernel, id, ino);
    }
    let raw = Pid::from_raw(id.pid() as i32).expect("a resolvable ProcessId is never pid 0");
    match kernel.pidfd_open(raw, PidfdFlags::empty()) {
        Ok(pidfd) => verify_pidfd_target(kernel, id, pidfd).map_err(OpenFailure::Finished),
        Err(rustix::io::Errno::SRCH) => Ok(None),
        // pidfd_open needs a pid that resolves to a thread-group leader task. EINVAL (< 6.16) /
        // ENOENT (>= 6.16) means either a reaped process-group leader whose pid lives on as a PGID
        // (gone), or a non-leader tid: live, or a ptraced zombie thread kept until its tracer
        // waits. Errno alone can't tell, so re-verify.
        Err(e @ (rustix::io::Errno::INVAL | rustix::io::Errno::NOENT)) => verify_without_pidfd(kernel, id, e)
            .map(|()| None)
            .map_err(OpenFailure::Finished),
        Err(e) => Err(OpenFailure::Call(FailedCall::pidfd_open(e))),
    }
}

/// Open the process holding `pid` now, through `kernel`, with the pidfd its identity read opened.
/// `Ok(None)`: no process holds the pid. A thread leading no group, which no pidfd opens before
/// Linux 6.9, is [`Error::NotThreadGroupLeader`] while it runs and `Ok(None)` once it has exited.
///
/// The read is made again, with no cap, only when it saw the pid change holder
/// ([`OfOpenedOutcome::Overtaken`]): each read made again follows a new holder.
pub(crate) fn open_pid_with(
    kernel: &dyn Kernel,
    pid: RawPid,
) -> Result<Option<(ProcessId, rustix::fd::OwnedFd)>, OpenFailure> {
    loop {
        if let Some(answer) = answer_of(pid, ProcessId::of_opened_with(kernel, pid)) {
            return answer;
        }
    }
}

/// What [`open_pid_with`] answers of `read`, one identity read of `pid`: `None` when the read saw the
/// pid change holder ([`OfOpenedOutcome::Overtaken`]) and is made again.
fn answer_of(
    pid: RawPid,
    read: OfOpenedOutcome<ProcessId>,
) -> Option<Result<Option<(ProcessId, rustix::fd::OwnedFd)>, OpenFailure>> {
    Some(match read {
        OfOpenedOutcome::Held { id, opened } => held(pid, opened).map(|fd| fd.map(|fd| (id, fd))),
        OfOpenedOutcome::Unopened { liveness } => leading_no_group(pid, liveness, rustix::io::Errno::INVAL)
            .map(|()| None)
            .map_err(OpenFailure::Finished),
        OfOpenedOutcome::Gone => Ok(None),
        OfOpenedOutcome::Unknown(cause) => Err(match cause.call() {
            Some(call) => OpenFailure::Call(call),
            None => OpenFailure::Finished(crate::identity::unqueryable(&format!("pid {pid}"), cause)),
        }),
        OfOpenedOutcome::Overtaken => return None,
    })
}

/// Open the process that holds the number `pid` while that is in process group `pgid`, through `kernel`. For a pid of
/// a `/proc` listing, which names thread-group leaders alone. `Ok(None)`: the number is free, held by a thread that
/// leads no group (so the process listed is gone), or in another group.
///
/// The group is asked after the open, so while the pidfd's process is not reaped the answer is about it: it holds the
/// number until then. A delivered or refused send, or a pidfd that does not poll readable, shows it was not reaped.
pub(crate) fn open_in_group(
    kernel: &dyn Kernel,
    pid: RawPid,
    pgid: i32,
) -> Result<Option<rustix::fd::OwnedFd>, OpenFailure> {
    use rustix::io::Errno;

    debug_assert!(pid <= i32::MAX as u32, "pid {pid} exceeds i32::MAX");
    let raw = Pid::from_raw(pid as i32).expect("/proc lists no pid 0");
    let pidfd = match kernel.pidfd_open(raw, PidfdFlags::empty()) {
        Ok(pidfd) => pidfd,
        Err(Errno::SRCH | Errno::INVAL | Errno::NOENT) => return Ok(None),
        Err(e) => return Err(OpenFailure::Call(FailedCall::pidfd_open(e))),
    };
    match group_of_number(kernel, raw) {
        Ok(group) if group == Some(pgid) => Ok(Some(pidfd)),
        Ok(_) => Ok(None),
        Err(e) => Err(OpenFailure::Finished(Error::Io(crate::error::io_context(
            "getpgid",
            std::io::Error::from(e),
        )))),
    }
}

/// The process group the number `pid` is in now ([`Kernel::process_group`]). `None`: no task holds the number.
pub(crate) fn group_of_number(kernel: &dyn Kernel, pid: Pid) -> Result<Option<i32>, rustix::io::Errno> {
    match kernel.process_group(pid) {
        Ok(group) => Ok(Some(group)),
        Err(rustix::io::Errno::SRCH) => Ok(None),
        Err(e) => Err(e),
    }
}

/// `open_verified_with` for a `Pidfs` id: the pidfd's inode proves it, so no `/proc` is read. A
/// process reaped after the open still has its inode, so the pidfd is returned and polls readable.
fn open_proved(kernel: &dyn Kernel, id: ProcessId, ino: u64) -> Result<Option<rustix::fd::OwnedFd>, OpenFailure> {
    match crate::identity::prove(kernel, id.pid(), ino) {
        Proof::Holds { fd, thread } => held(id.pid(), Opened { fd, thread }),
        Proof::Lost => Ok(None),
        Proof::Unknown(call) => Err(OpenFailure::Call(call)),
    }
}

/// `opened`, a pidfd opened by `pid`, as the open's answer. A pid that holds a thread leading no
/// group opens with `PIDFD_THREAD`: a live one is [`Error::NotThreadGroupLeader`], and one that has
/// exited (a ptraced zombie thread kept until its tracer waits; its pidfd polls readable) is gone.
fn held(pid: RawPid, opened: Opened) -> Result<Option<rustix::fd::OwnedFd>, OpenFailure> {
    let Some(errno) = opened.thread else {
        return Ok(Some(opened.fd));
    };
    match look_readable(opened.fd.as_fd()) {
        Ok(true) => Ok(None),
        Ok(false) => Err(OpenFailure::Finished(Error::NotThreadGroupLeader {
            pid,
            detail: OPEN_CONSEQUENCE.into(),
            source: Error::io_cause(std::io::Error::from(errno)),
        })),
        Err(PollFailure::Call(errno)) => Err(OpenFailure::Call(FailedCall::poll(errno))),
        // `POLLERR` and `POLLNVAL` carry no errno.
        Err(PollFailure::Revents(e)) => Err(OpenFailure::Finished(Error::Io(crate::error::io_context("poll", e)))),
    }
}

/// The error [`Process::open`](crate::Process::open) returns for a failed pidfd call; see
/// [`io_or_unsupported`].
pub(crate) fn open_error(call: FailedCall) -> Error {
    io_or_unsupported(OP_NAME, call)
}

/// `call` as [`Error::Unsupported`] naming `op` if the OS refused it (classification: see
/// [`Error::Unsupported`]), else [`Error::Io`]. The one place this mapping is stated.
fn io_or_unsupported(op: &str, call: FailedCall) -> Error {
    call.unsupported(op).unwrap_or_else(|| {
        Error::Io(crate::error::io_context(
            call.name(),
            std::io::Error::from(call.errno()),
        ))
    })
}

/// `Unassessable` reason for an existence read that said nothing.
const EXISTENCE_UNREAD: &str = "the existence query could not be read";

/// `pidfd_open` refused `id`'s pid with `errno`. `Ok` when the process is provably gone;
/// otherwise an error, since a live target cannot be waited on or signalled through a pidfd.
///
/// - [`ProcView::Same`]: one read of `{pid}/stat` decides. A read that fails asks `kill(pid, 0)`
///   once: `ESRCH` is gone. A process still there is a non-leader thread, and the same `stat` says
///   whether it runs: `Dead` (a ptraced zombie) is exited, `Alive` is [`Error::NotThreadGroupLeader`].
///   `Unknown` is `Unassessable`.
/// - `Diverged`, or a view that could not be established: `kill(pid, 0)` answering `ESRCH` is `Gone`
///   whatever `/proc` shows; otherwise `Unassessable` naming the view and the `pidfd_open` errno. A
///   raw `Io` here would surface as a bare `NotFound` on 6.16+, which reads as "gone".
fn verify_without_pidfd(kernel: &dyn Kernel, id: ProcessId, errno: rustix::io::Errno) -> Result<(), Error> {
    match crate::identity::proc_view_with(kernel) {
        ProcView::Same(proc_dir) => match id.occupant_in(kernel, &proc_dir, Task::Thread) {
            Occupant::Gone => Ok(()),
            Occupant::Present(liveness) => leading_no_group(id.pid(), liveness, errno),
            Occupant::Unknown(cause) => Err(existence_unread(id.pid(), cause, Some(errno))),
        },
        ProcView::Diverged => gone_by_signal_or(kernel, id, || {
            unassessable(
                id.pid(),
                "this process's /proc is an outer pid namespace's",
                None,
                Some(errno),
            )
        }),
        ProcView::Unassessable(why) => gone_by_signal_or(kernel, id, || view_unreadable(id.pid(), why, Some(errno))),
    }
}

/// [`Error::Unassessable`] for an existence read of `pid` that said nothing: `cause` is its source,
/// beside the `pidfd_open` errno when there is one.
fn existence_unread(pid: RawPid, cause: UnknownCause, pidfd_errno: Option<rustix::io::Errno>) -> Error {
    unassessable(
        pid,
        EXISTENCE_UNREAD,
        cause.into_error(&format!("pid {pid}")).map(std::sync::Arc::new),
        pidfd_errno,
    )
}

/// `Ok` when `kill(pid, 0)` answers `ESRCH` for `id`'s pid, else `otherwise`, the error of the `/proc`
/// view that cannot be read through.
fn gone_by_signal_or(kernel: &dyn Kernel, id: ProcessId, otherwise: impl FnOnce() -> Error) -> Result<(), Error> {
    if id.signal_says_no_such_process(kernel) {
        Ok(())
    } else {
        Err(otherwise())
    }
}

/// A thread leading no group at `pid`, which `pidfd_open` refused with `errno`, as `liveness` says:
/// `Ok` once it has exited (a ptraced zombie thread), [`Error::NotThreadGroupLeader`] while it runs.
fn leading_no_group(pid: RawPid, liveness: Liveness, errno: rustix::io::Errno) -> Result<(), Error> {
    match liveness {
        Liveness::Dead => Ok(()),
        Liveness::Alive => Err(Error::NotThreadGroupLeader {
            pid,
            detail: OPEN_CONSEQUENCE.into(),
            source: Error::io_cause(std::io::Error::from(errno)),
        }),
        // A held stat parsed its start time (field 22), so its state (field 3) parsed too, and a
        // `Task::Thread` never reads the thread count.
        Liveness::Unknown => unreachable!("pid {pid}: a thread's held stat always says whether it runs"),
    }
}

/// `pidfd_open` succeeded. Confirm that this process's `/proc` describes the target before
/// comparing its start token, and read that token through the same `/proc` dirfd.
///
/// The pidfd's fdinfo `Pid:` is the target as the mounted procfs numbers it (`0` if invisible
/// there). Equal to `id.pid()` means that procfs names the target under this number, so
/// `{pid}/stat` describes it: the start token then tells a recycled pid from the original.
/// Anything else is `Unassessable`.
fn verify_pidfd_target(
    kernel: &dyn Kernel,
    id: ProcessId,
    pidfd: rustix::fd::OwnedFd,
) -> Result<Option<rustix::fd::OwnedFd>, Error> {
    let proc_dir = kernel
        .open_proc()
        .map_err(|why| view_unreadable(id.pid(), why.into(), None))?;
    match crate::identity::pidfd_numbers(kernel, &proc_dir, pidfd.as_fd(), id.pid()) {
        Ok(Numbering::Matches) => {}
        // Reaped after `pidfd_open`: gone, and nothing to signal.
        Ok(Numbering::Reaped) => return Ok(None),
        Err(why) => return Err(view_unreadable(id.pid(), why, None)),
    }
    // A pid recycled before open means the original is already gone. An unassessable pid
    // (hidepid, EPERM) is NOT gone and must not be treated as one.
    match id.exists_in_explained(kernel, &proc_dir) {
        (Existence::Present, _) => Ok(Some(pidfd)),
        (Existence::Gone, _) => Ok(None),
        (Existence::Unknown, cause) => Err(existence_unread(id.pid(), cause, None)),
    }
}

/// `why`, the `/proc` view that could not be established, as an error for `pid`:
/// [`Error::Unsupported`] naming `openat2` when that is missing, else [`unassessable`].
fn view_unreadable(pid: RawPid, why: ViewUnreadable, pidfd_errno: Option<rustix::io::Errno>) -> Error {
    match why.unsupported(OP_NAME) {
        Some(unsupported) => unsupported,
        None => unassessable(pid, &why.reason, why.source.map(Error::io_cause), pidfd_errno),
    }
}

/// [`Error::Unassessable`] for `pid`. `source()` is the OS error behind `why` and the `pidfd_open`
/// errno, whichever exist: both, the view's first, as an [`Error::Several`].
fn unassessable(
    pid: RawPid,
    why: &str,
    source: Option<std::sync::Arc<Error>>,
    pidfd_errno: Option<rustix::io::Errno>,
) -> Error {
    let causes = source.into_iter().chain(
        pidfd_errno.map(|errno| Error::io_cause(crate::error::io_context("pidfd_open", std::io::Error::from(errno)))),
    );
    Error::Unassessable {
        detail: format!("pid {pid} identity could not be confirmed: {why}; {OPEN_CONSEQUENCE}"),
        source: crate::error::Failures::collect(causes).map(crate::error::Failures::into_cause),
    }
}

#[cfg(test)]
#[path = "open_tests.rs"]
mod open_tests;

#[cfg(test)]
#[path = "open_namespace_tests.rs"]
mod open_namespace_tests;

#[cfg(test)]
#[path = "open_pid_tests.rs"]
mod open_pid_tests;

#[cfg(test)]
#[path = "open_pidfs_tests.rs"]
mod open_pidfs_tests;

#[cfg(test)]
#[path = "open_without_pidfd_tests.rs"]
mod open_without_pidfd_tests;
