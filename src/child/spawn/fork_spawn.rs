//! Linux: the spawn, ordinary and held, on the fork-exec core ([`fork_exec`]).
//!
//! The child is cloned with [`CloneKind::Vfork`]: the parent is suspended until the child's `execve` or
//! exit, so every record the child wrote is in the status channel when the clone returns, and the
//! parent reads them without waiting. The pidfd comes from the clone, so the box over the child exists
//! at once. The spawn's answer is decided by the records alone:
//!
//! - an errno record: a step or the `execve` failed, the program did not start, and the errno is the
//!   spawn's error;
//! - no ready record: the child ended before its `execve`; the program did not start, and the child is
//!   torn down through its box ([`Past::Unexecuted`]). Exception: a refused placement, which goes to the
//!   attach (see `OnFailure::refusing_placement`);
//! - a ready record and no errno: the program started, or was killed between the ready record and the
//!   `execve`. `Ok` means the spawn could not prove the program did not start, and the child's wait
//!   reports the signal.
//!
//! A held spawn ([`start_held`]) clones [`CloneKind::Plain`] instead: its child runs beside the parent
//! and holds before its `execve` ([`hold`]). The spawn waits for the hold, and judges by that wait as well
//! as by the records ([`verdict`]).
//!
//! The channel also carries the child's placement report when it has a cgroup leaf: the spawn records it
//! on the leaf, whatever becomes of the child, and the leaf's verdict reads it without waiting. A channel
//! the spawn cannot read leaves the placement unknown
//! ([`PlacementReport::Unknown`]): the child may be in the leaf, in its process group, or neither, so the
//! attach fails the spawn and tears the child down, and the leaf is killed through.
//!
//! The child's steps are [`InChild`]'s (stdio, directory, process group, then cosca's own). Neither side
//! waits for the other: no step may wait on the parent.
//!
//! The program is found before the clone ([`Invocation::find`](super::Invocation::find)), by cosca's own
//! search over the child's environment ([`lookup::find`](crate::lookup::find)): the
//! child only `execve`s the path, and the [`Program`] is made only from the
//! [`Exec`](super::program::Exec) the search made. A program that is not found is an error with no child
//! made; a file removed after the search fails the `execve` with `ENOENT`.

use std::io;
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, OwnedFd};
use std::sync::Arc;

use super::fork_exec::{self, CloneOptions, Failure, Handlers, Progress, SpawnError, Spawned, Status, StepFailure};
use super::hold::{Hold, PidfdEdge, HELD_LEN};
use super::in_child::{InChild, Step, StepError};
use super::moved_channel::{await_move, GateReader, MoveOutcome};
use super::policy::SpawnPolicy;
use super::program::Program;
use super::{held_teardown, hold, Diagnosis, SpawnFailure, SpawnLockGuard};
use crate::child::drop_teardown::Torn;
use crate::child::owned::teardown::{Disposition, Past};
use crate::child::owned::OwnedChild;
use crate::containment::cgroup::{CgroupLeaf, PlacementReport};
use crate::error::{io_context, Error};
use crate::identity::{FailedCall, Kernel, SpawnKernel, ViewUnreadable};
use crate::os_process::linux::fd_walk::{open_spawn_proc, MarkCall, WalkCall};
use crate::os_process::linux::fork::{fork_with_pidfd, CloneKind, ForkFn, NewChild};

/// The kind of step failure the child reports: an in-child step failed, with this errno.
pub(crate) const KIND_STEP: u8 = 1;

/// The kind of step failure of the placement step: the child's cgroup placement failed, with this errno.
const KIND_PLACEMENT: u8 = 2;

/// The kind of step failure of the hold's `call`: one kind per call, after the placement's.
pub(crate) const fn hold_kind(call: hold::Call) -> u8 {
    match call {
        hold::Call::Openat2 => 3,
        hold::Call::Getdents64 => 4,
        hold::Call::Lseek => 5,
        hold::Call::Fcntl => 6,
        hold::Call::Pipe2 => 7,
        hold::Call::Sendmsg => 8,
        hold::Call::Dup3 => 9,
        hold::Call::Poll => 10,
        hold::Call::Recv => 11,
    }
}

/// Step failure kind: `close_range` was refused and there is no `/proc` to walk; the value is its errno.
const KIND_CLOSE_UNLISTED: u8 = 12;

/// The kind of step failure of the close-inherited step's `call`: one kind per call, after the hold's.
const fn mark_kind(call: MarkCall) -> u8 {
    match call {
        MarkCall::CloseRange => KIND_CLOSE_UNLISTED,
        MarkCall::Openat2 => 13,
        MarkCall::Walk(WalkCall::Getdents64) => 14,
        MarkCall::Walk(WalkCall::Lseek) => 15,
        MarkCall::Walk(WalkCall::Fcntl) => 16,
    }
}

/// The exit status of a child whose step failed: not the 127 of a failed `execve`.
pub(crate) const STEP_EXIT: i32 = 126;

/// A spawned child, in the box over the pidfd its clone gave it.
pub(super) struct Started {
    pub(super) pid: u32,
    pub(super) owned: OwnedChild,
}

/// What a failed spawn does with the child it made.
pub(super) struct OnFailure<'a> {
    /// The spawn's: when the wait for a child it killed warns, and what an `Unreaped` it hands back does.
    pub(super) policy: SpawnPolicy,
    /// What the spawn's elevation achieved, for the child's box: a front is sent nothing.
    pub(super) elevation: Option<crate::elevation::ElevationReport>,
    /// The cgroup leaf the child is placed in, if it has one: the child's placement report is recorded
    /// on it, whatever becomes of the child.
    pub(super) placement: Option<&'a mut CgroupLeaf>,
    /// Whether the child must not run without its placement (its slot refuses a failed write). A child
    /// of such a spawn that reported its placement refused is handed over as it is, ended: the attach
    /// reads the report.
    pub(super) refusing_placement: bool,
}

/// Clones the child of `program`, which runs `steps`, under `lock`. The child's ends of its descriptors
/// (`steps`) are closed under the lock, since a fork without exec on another thread would hold a copy of
/// one. The lock is then released, whether or not there is a child: what follows waits for the child and
/// logs, and neither may happen under the lock.
fn clone_child(
    fork: ForkFn,
    options: CloneOptions,
    program: &Program,
    mut steps: InChild,
    lock: SpawnLockGuard,
) -> Result<Spawned, SpawnFailure> {
    let keep_off = steps.mapped_fds();
    // SAFETY: this holds `spawn_lock` (`lock`), and `InChild::run` makes raw system calls only and never
    // waits on the parent.
    let spawned = unsafe {
        fork_exec::spawn(
            options,
            fork,
            program,
            &keep_off,
            &mut |reporter| steps.run(reporter).map_err(step_failure),
            STEP_EXIT,
        )
    };
    drop(steps);
    drop(lock);
    spawned.map_err(|error| SpawnFailure::NotStarted(not_spawned(error)))
}

/// Spawns `program` after `steps` under `lock` ([`clone_child`] releases it). The box owns `kernel`.
pub(super) fn start(
    program: &Program,
    steps: InChild,
    kernel: SpawnKernel,
    on_failure: OnFailure<'_>,
    lock: SpawnLockGuard,
) -> Result<Started, SpawnFailure> {
    start_via(fork_with_pidfd, program, steps, kernel, on_failure, lock)
}

/// [`start`] with the clone `fork`, which a test replaces.
pub(super) fn start_via(
    fork: ForkFn,
    program: &Program,
    steps: InChild,
    kernel: SpawnKernel,
    on_failure: OnFailure<'_>,
    lock: SpawnLockGuard,
) -> Result<Started, SpawnFailure> {
    let options = CloneOptions {
        kind: CloneKind::Vfork,
        handlers: Handlers::Kept,
        parent_end: None,
    };
    let unlistable = steps.unlistable().cloned();
    let Spawned { child, mut status } = clone_child(fork, options, program, steps, lock)?;
    conclude(child, &mut status, None, unlistable.as_ref(), kernel, on_failure)
}

/// Spawns `program` held before its `execve`, after `steps` (whose last is the hold [`prepare_hold`]
/// readied), under `lock` ([`clone_child`] releases it). The child is cloned [`CloneKind::Plain`] with
/// handlers reset, since it runs beside this process. Returns the child and the hold `resume` releases.
pub(super) fn start_held(
    program: &Program,
    steps: InChild,
    gate: OwnedFd,
    kernel: SpawnKernel,
    on_failure: OnFailure<'_>,
    lock: SpawnLockGuard,
) -> Result<(Started, Hold), SpawnFailure> {
    start_held_via(fork_with_pidfd, program, steps, gate, kernel, on_failure, lock)
}

/// [`start_held`] with the clone `fork`.
pub(super) fn start_held_via(
    fork: ForkFn,
    program: &Program,
    steps: InChild,
    gate: OwnedFd,
    kernel: SpawnKernel,
    on_failure: OnFailure<'_>,
    lock: SpawnLockGuard,
) -> Result<(Started, Hold), SpawnFailure> {
    let options = CloneOptions {
        kind: CloneKind::Plain,
        handlers: Handlers::Reset,
        parent_end: Some(gate.as_raw_fd()),
    };
    let unlistable = steps.unlistable().cloned();
    let Spawned { child, mut status } = clone_child(fork, options, program, steps, lock)?;
    let started = conclude(
        child,
        &mut status,
        Some(gate.as_fd()),
        unlistable.as_ref(),
        kernel,
        on_failure,
    )?;
    let hold = Hold::new(gate, status, started.pid);
    Ok((started, hold))
}

/// The held start ([`Start`](super::Start)): the child is held before its `execve`, and the spawn hands
/// back its hold beside it.
pub(super) struct Held;

impl super::Start for Held {
    type Hold = Hold;
    const HOLDS: bool = true;

    fn start(
        self,
        program: &Program,
        mut steps: InChild,
        kernel: SpawnKernel,
        on_failure: OnFailure<'_>,
        guard: SpawnLockGuard,
    ) -> Result<(Started, Hold), SpawnFailure> {
        let gate = match prepare_hold(&*kernel, &mut steps, program) {
            Ok(gate) => gate,
            Err(e) => {
                // As `clone_child` closes them: under the lock.
                drop(steps);
                drop(guard);
                return Err(SpawnFailure::NotStarted(e));
            }
        };
        start_held(program, steps, gate, kernel, on_failure, guard)
    }
}

/// Readies `steps` to hold the child of `program`'s spawn before its `execve`, as their last step
/// ([`hold`]): the gate and a pidfd of this process are opened here, off the fd map's numbers, beside
/// `/proc` (the close-inherited step's, if `steps` has one, else opened here). `steps` owns the child's
/// ends of them, so dropping it closes them in this process. Returns this process's end of the gate. A
/// failure is the spawn's, before any child: `Unsupported` for a refused `pidfd_open` or `/proc`.
pub(super) fn prepare_hold(kernel: &dyn Kernel, steps: &mut InChild, program: &Program) -> Result<OwnedFd, Error> {
    let keep_off = steps.mapped_fds();
    let proc = match steps.listing_proc() {
        Some(proc) => proc.clone(),
        None => open_spawn_proc(kernel, &keep_off).map_err(Error::Io)?,
    };
    let (gate, step) = hold::open(kernel, proc, &keep_off, program, hold_kind(hold::Call::Dup3))?;
    steps.hold(step);
    Ok(gate)
}

/// The failure record of a failed step: the placement step's own kind, or the other steps'.
fn step_failure(failed: StepError) -> StepFailure {
    StepFailure {
        kind: match failed.step {
            Step::Placement => KIND_PLACEMENT,
            Step::Hold(call) => hold_kind(call),
            Step::CloseInherited(failed) => mark_kind(failed.call),
            _ => KIND_STEP,
        },
        // An error with no errno is an `EINVAL`.
        value: failed.error.raw_os_error().unwrap_or(libc::EINVAL) as u16,
    }
}

fn not_spawned(error: SpawnError) -> Error {
    match error {
        SpawnError::Unsupported(refusal) => Error::Unsupported {
            op: "spawn".into(),
            platform: "linux",
            detail: format!(
                "cosca requires a clone that returns the child's pidfd (clone with CLONE_PIDFD; \
                 Linux \u{2265} 5.2), refused here: clone answered {} (kernel {})",
                refusal.name(),
                kernel_release()
            ),
            source: Some(std::sync::Arc::new(Error::Io(io::Error::from_raw_os_error(
                refusal.errno(),
            )))),
        },
        SpawnError::Fork(errno) | SpawnError::Pipe(errno) | SpawnError::Mask(errno) => {
            Error::Io(io::Error::from_raw_os_error(errno))
        }
    }
}

/// The running kernel's release string, as `uname -r` gives it.
fn kernel_release() -> String {
    // SAFETY: an all-zero `utsname` is a valid out-parameter, and `uname` fills `release` with a NUL-terminated
    // string.
    unsafe {
        let mut name: libc::utsname = std::mem::zeroed();
        if libc::uname(&mut name) != 0 {
            return "unknown".into();
        }
        std::ffi::CStr::from_ptr(name.release.as_ptr())
            .to_string_lossy()
            .into_owned()
    }
}

/// The error of the child `pid`, which ended before the program started, from its record: a failure of the
/// placement step is [`Error::Containment`]; one of the hold's calls is [`hold::Call::error`]'s; one of
/// the close-inherited step's is [`mark_error`]'s, to which `unlistable` ([`InChild::unlistable`]) goes;
/// any other is the errno.
pub(super) fn failed(pid: u32, failure: Failure, unlistable: Option<&Arc<ViewUnreadable>>) -> Error {
    if let Failure::Step(StepFailure { kind, value }) = failure {
        if let Some(call) = MarkCall::ALL.into_iter().find(|&call| mark_kind(call) == kind) {
            return mark_error(call, i32::from(value), unlistable);
        }
        if let Some(call) = hold::Call::ALL.into_iter().find(|&call| hold_kind(call) == kind) {
            return call.error(i32::from(value));
        }
    }
    let errno = match failure {
        Failure::Exec(errno) | Failure::Reset(errno) => errno,
        Failure::Step(StepFailure { kind: KIND_STEP, value }) => i32::from(value),
        Failure::Step(StepFailure {
            kind: KIND_PLACEMENT,
            value,
        }) => {
            return Error::Containment {
                detail: format!(
                    "the spawned child ({}) died before exec in its cgroup placement step: the program never ran",
                    super::named(Some(pid))
                ),
                source: Some(Error::io_cause(io::Error::from_raw_os_error(i32::from(value)))),
            };
        }
        Failure::Step(other) => {
            debug_assert!(
                false,
                "a step failure of kind {} is not one this spawn reports",
                other.kind
            );
            libc::EIO
        }
    };
    Error::Io(io::Error::from_raw_os_error(errno))
}

/// The request that adds the close-inherited step, as its failures name it.
const CLOSE_FDS: &str = "Command::close_fds";

/// The error of the close-inherited step whose `call` failed in the child with `errno`.
///
/// A refused `close_range` with no `/proc` to walk names both causes, the second from `unlistable`: a
/// refused `openat2` of `/proc` is a limit of the host, `Unsupported`; any other reason is [`Error::Io`].
/// A refused `openat2` of the walk is `Unsupported` too, as [`hold::Call::error`]'s is. Any other failure
/// is [`Error::Io`] naming the call.
fn mark_error(call: MarkCall, errno: i32, unlistable: Option<&Arc<ViewUnreadable>>) -> Error {
    let os = io::Error::from_raw_os_error(errno);
    if let (MarkCall::CloseRange, Some(view)) = (call, unlistable) {
        let refused = "the child's close_range(CLOSE_RANGE_CLOEXEC) was refused";
        let unlisted = "the walk of /proc/self/fd that replaces it has no /proc";
        return match view.refusal() {
            Some(refusal) => Error::Unsupported {
                op: CLOSE_FDS.into(),
                platform: "linux",
                detail: format!("{refused}, and {unlisted}: {view}: {}", refusal.requirement()),
                source: Some(Arc::new(Error::Io(os))),
            },
            None => Error::Io(io_context(
                format!("{CLOSE_FDS}: {refused} ({os}), and {unlisted}"),
                io::Error::other(Arc::clone(view)),
            )),
        };
    }
    debug_assert!(
        call != MarkCall::CloseRange,
        "the child walks where close_range is refused, unless the spawn has no /proc"
    );
    let unsupported = match call {
        MarkCall::Openat2 => FailedCall::openat2(rustix::io::Errno::from_raw_os_error(errno)).unsupported(CLOSE_FDS),
        MarkCall::CloseRange | MarkCall::Walk(_) => None,
    };
    unsupported.unwrap_or_else(|| {
        Error::Io(io_context(
            format!("{CLOSE_FDS}: marking the child's descriptors: {}", call.name()),
            os,
        ))
    })
}

/// What [`died_before_exec`]'s error says happened.
pub(super) const DIED_BEFORE_EXEC: &str = "died before exec";

/// The error of a child that ended with no ready record and no record of a failure.
pub(super) fn died_before_exec(pid: u32) -> Error {
    Error::Io(io::Error::other(format!(
        "the spawned child ({}) {DIED_BEFORE_EXEC}: the program never ran",
        super::named(Some(pid))
    )))
}

/// Warns that the status channel of the child `pid` is unreadable (`e`), so the child is taken to have
/// started, or, when it is known not to have, `started` false, that it did not.
pub(crate) fn warn_garbled(pid: u32, e: &io::Error, started: bool) {
    log::warn!(
        "{}: its status channel is unreadable ({}); {}",
        super::named(Some(pid)),
        crate::error::Report(e),
        if started {
            "taken to have started"
        } else {
            "it did not start"
        }
    );
}

/// What a spawn's channel, and for a held spawn its wait for the hold, say of the child.
#[derive(Debug)]
pub(super) enum Verdict {
    /// The program started, or may have: the spawn goes on.
    Started,
    /// The program did not start, for this reason: the child is torn down as one that never ran, with
    /// what is known of its pidfd.
    NotStarted(Error, Past),
}

/// Why a held child whose gate message came without its descriptor ([`MoveOutcome::Truncated`]) did not
/// start.
pub(super) const TRUNCATED: &str = "the held child's status channel arrived without its descriptor (MSG_CTRUNC): \
                                    this process is at RLIMIT_NOFILE, or a security module refused it";

/// What failed for a held child whose channel could not be moved above stdio ([`MoveOutcome::Unmovable`]).
pub(super) const UNMOVABLE: &str = "moving the held child's status channel above stdio";

/// What failed for a held child whose gate or channel could not be read ([`MoveOutcome::Unknown`]).
pub(super) const UNREADABLE: &str = "reading the held child's gate or status channel";

/// What failed for a held child whose pidfd could not be looked at ([`MoveOutcome::Unlooked`]).
pub(super) const UNLOOKED: &str = "looking at the held child's pidfd";

/// What failed for a child whose pidfd could not be moved above stdio.
pub(super) const UNMOVABLE_PIDFD: &str = "moving the child's pidfd above stdio";

/// The verdict on the child `pid`, cloned as `kind`, from `progress`, what its status channel says now,
/// and `held`, how the wait for its hold ended (`None`: an ordinary spawn's child). `refused`: the child
/// reported that its refusing placement failed, which the attach reads. `unlistable` is [`failed`]'s.
///
/// A child that was held, or settled before its hold, is judged by its channel as any child is. Any
/// other held child never ran: it `execve`s only after the release, which only `resume` sends, once
/// the spawn has returned it.
pub(super) fn verdict(
    pid: u32,
    held: Option<MoveOutcome>,
    progress: io::Result<Progress>,
    kind: CloneKind,
    refused: bool,
    unlistable: Option<&Arc<ViewUnreadable>>,
) -> Verdict {
    let not_started = |cause| Verdict::NotStarted(cause, Past::Unexecuted);
    match held {
        None | Some(MoveOutcome::Moved | MoveOutcome::Settled) => {
            if refused {
                return Verdict::Started;
            }
            match progress {
                Ok(Progress::Failed(failure)) => not_started(failed(pid, failure, unlistable)),
                Ok(progress) if !progress.could_have_started(kind) => not_started(died_before_exec(pid)),
                Ok(_) => Verdict::Started,
                // A status channel that cannot be read proves nothing: the program did start, as far as
                // this spawn can tell.
                Err(e) => {
                    warn_garbled(pid, &e, true);
                    Verdict::Started
                }
            }
        }
        Some(MoveOutcome::ExitedUnmoved) => not_started(match progress {
            Ok(Progress::Failed(failure)) => failed(pid, failure, unlistable),
            Ok(_) => died_before_exec(pid),
            Err(e) => {
                warn_garbled(pid, &e, false);
                died_before_exec(pid)
            }
        }),
        Some(MoveOutcome::Truncated) => not_started(Error::Io(io::Error::other(TRUNCATED))),
        Some(MoveOutcome::Unmovable(e)) => not_started(Error::Io(io_context(UNMOVABLE, e))),
        Some(MoveOutcome::Unknown(e)) => not_started(Error::Io(io_context(UNREADABLE, e))),
        Some(MoveOutcome::Unlooked(e)) => Verdict::NotStarted(Error::Io(io_context(UNLOOKED, e)), Past::WaitMayFail),
    }
}

/// What `status` says so far and what the child reported of its placement, which is recorded on `leaf`
/// when there is one. The records are final once the progress is a failure, the end or `Ready`.
///
/// A channel that cannot be read does not say where the child is, nor whether it reported: that is
/// [`PlacementReport::Unknown`], not a placement and not an absence (a kill through the leaf is owed
/// wherever there is no proof of absence, and the attach builds nothing on a proof it lacks).
fn read_records(status: &mut Status, leaf: Option<&mut CgroupLeaf>) -> (io::Result<Progress>, Option<PlacementReport>) {
    let progress = status.progress();
    let reported = status.reported().map(PlacementReport::of_record);
    let report = match (&progress, reported) {
        (_, Some(report)) => Some(report),
        // An error with no errno is an `EIO`.
        (Err(e), None) => Some(PlacementReport::Unknown(e.raw_os_error().unwrap_or(libc::EIO))),
        (Ok(progress), None) => {
            // The child's placement step writes the report before its ready record.
            debug_assert!(
                leaf.is_none() || !matches!(progress, Progress::Ready | Progress::Ended { ready: true }),
                "a child with a cgroup leaf reached its execve with no placement report"
            );
            None
        }
    };
    if let (Some(leaf), Some(report)) = (leaf, report) {
        leaf.record_placement(report);
    }
    (progress, report)
}

/// What the status channel says of `child`: started, or torn down, and the program did not start. The
/// child's placement report, if the channel holds one, is recorded on `on_failure.placement`. With
/// `gate`, a held child's, the hold is waited for first ([`await_move`]). `unlistable` is [`failed`]'s.
fn conclude(
    child: NewChild,
    status: &mut Status,
    gate: Option<BorrowedFd<'_>>,
    unlistable: Option<&Arc<ViewUnreadable>>,
    kernel: SpawnKernel,
    mut on_failure: OnFailure<'_>,
) -> Result<Started, SpawnFailure> {
    let pid = child.pid.unsigned_abs();
    // First of all: the clone's pidfd takes the lowest free number, which can be a stdio slot that another
    // thread of the application may `dup2` over, closing it. A pidfd that cannot be moved is a failed spawn
    // of a child that may be running, whatever the channel would have said (the leaf still learns what the
    // child reported of its placement). A held child is not running: its release is never sent.
    let pidfd = match crate::above_stdio::above_stdio_keeping(child.pidfd) {
        Ok(pidfd) => pidfd,
        Err((e, pidfd)) => {
            _ = read_records(status, on_failure.placement.as_deref_mut());
            let cause = Error::Io(io_context(UNMOVABLE_PIDFD, e));
            return Err(match gate {
                // Another thread may have `dup2`'d over the slot: a wait on it may fail.
                Some(_) => not_started(pid, pidfd, cause, Past::WaitMayFail, kernel, on_failure),
                None => may_have_started(pid, pidfd, cause, kernel, on_failure),
            });
        }
    };
    let held = gate.map(|gate| await_move(&mut GateReader::new(gate, HELD_LEN), status, &PidfdEdge(pidfd.as_fd())));
    let (progress, report) = read_records(status, on_failure.placement.as_deref_mut());
    // A child whose refusing placement failed ended in its placement step: the attach reads the report,
    // which says why, and ends the child.
    let refused = on_failure.refusing_placement && matches!(report, Some(PlacementReport::WriteFailed(_)));
    match verdict(pid, held, progress, status.kind(), refused, unlistable) {
        Verdict::Started => Ok(Started {
            pid,
            owned: OwnedChild::over_pidfd(kernel, Some(pid), pidfd, on_failure.elevation),
        }),
        Verdict::NotStarted(cause, past) => Err(not_started(pid, pidfd, cause, past, kernel, on_failure)),
    }
}

/// The failed spawn of the child `pid` for `cause`, whose program did not start: it is torn down through
/// the box over `pidfd` as one that never ran, `past` saying what is known of the pidfd.
fn not_started(
    pid: u32,
    pidfd: OwnedFd,
    cause: Error,
    past: Past,
    kernel: SpawnKernel,
    on_failure: OnFailure<'_>,
) -> SpawnFailure {
    let torn = held_teardown::tear_down_unexecuted(
        OwnedChild::over_pidfd(kernel, Some(pid), pidfd, on_failure.elevation),
        None,
        past,
        on_failure.policy,
        &mut Diagnosis::default(),
    );
    SpawnFailure::NotStartedWithChild { cause, fate: torn.fate }
}

/// The failed spawn of the child `pid` for `cause`, after which the child may be running: it is torn
/// down through the box over `pidfd` as it is, as any other failure of a held child.
fn may_have_started(
    pid: u32,
    pidfd: OwnedFd,
    cause: Error,
    kernel: SpawnKernel,
    on_failure: OnFailure<'_>,
) -> SpawnFailure {
    let owned = OwnedChild::over_pidfd(kernel, Some(pid), pidfd, on_failure.elevation);
    let how = held_teardown::HeldTeardown {
        id: None,
        reach: None,
        disposition: Disposition::HandBack,
        policy: on_failure.policy,
    };
    let (detail, torn) = held_teardown::tear_down_held(owned, how, &mut Diagnosis::default());
    let Torn {
        fate,
        unreaped,
        cleanup,
    } = torn;
    SpawnFailure::started(cause, fate, unreaped)
        .with_detail(detail)
        .with_cleanup(cleanup)
}

#[cfg(test)]
#[path = "fork_spawn_tests.rs"]
mod fork_spawn_tests;

#[cfg(test)]
#[path = "fork_spawn/lookup_tests.rs"]
mod lookup_tests;

#[cfg(all(test, feature = "tokio"))]
#[path = "fork_spawn/slow_teardown_tests.rs"]
mod slow_teardown_tests;
