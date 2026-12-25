//! Linux's start, ordinary and held, on the fork-exec core ([`fork_exec`](crate::child::spawn::fork_exec)).
//!
//! The child is cloned with [`CloneKind::Vfork`]: the parent is suspended until the child's `execve` or
//! exit, so every record the child wrote is in the status channel when the clone returns, and the
//! parent reads them without waiting. The pidfd comes from the clone, so the box over the child exists
//! at once. No handler of this process runs in the child ([`Handlers::Reset`]). The spawn's answer is
//! decided by the records alone:
//!
//! - an errno record: the signal reset, a step or the `execve` failed, the program did not start, and the
//!   spawn's error holds the errno;
//! - no ready record: the child ended before its `execve`; the program did not start, and the child is
//!   torn down through its box. Exception: a refused placement, which goes to the attach (see
//!   `OnFailure::prepared`);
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
//! A searched bare name is found before the clone ([`Invocation::find`](crate::child::spawn::program::Invocation::find)),
//! by cosca's own search over the child's environment ([`lookup::find`](crate::lookup::find)); one that is
//! not found is an error with no child made. The child only `execve`s the path. The [`Program`] is made
//! only from the [`Exec`](crate::child::spawn::program::Exec) that `Invocation::find` made.

use std::io;
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, OwnedFd};
use std::sync::Arc;

use super::{clone_child, died_before_exec, failed, not_started, KIND_STEP};
use crate::child::owned::OwnedChild;
use crate::child::spawn::fork_exec::{CloneOptions, Handlers, Progress, SpawnError, Spawned, Status};
use crate::child::spawn::held_teardown::tear_down_after_containment;
use crate::child::spawn::hold::{self, Hold, PidfdEdge, HELD_LEN};
use crate::child::spawn::in_child::{InChild, Step};
use crate::child::spawn::moved_channel::{await_move, GateReader, MoveOutcome};
use crate::child::spawn::policy::SpawnPolicy;
use crate::child::spawn::program::Program;
use crate::child::spawn::{
    failure, front_subtree, held_teardown, kept_without_identity, named, owe_failed_kills, spawn_identity_error,
    Diagnosis, NotStartedCause, SpawnFailure, SpawnLockGuard, Start,
};
use crate::containment::cgroup::{CgroupLeaf, PlacementReport};
use crate::containment::mechanism::FrontReach;
use crate::containment::{ChildHandle, Prepared};
use crate::error::{io_context, Error};
use crate::identity::{FailedCall, Kernel, ProcessId, Resolved, SpawnKernel, UnknownCause, ViewUnreadable};
use crate::os_process::linux::fd_walk::{open_spawn_proc, MarkCall, WalkCall};
use crate::os_process::linux::fork::{fork_with_pidfd, CloneKind, ForkFn, NewChild};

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
pub(super) const fn mark_kind(call: MarkCall) -> u8 {
    match call {
        MarkCall::CloseRange => KIND_CLOSE_UNLISTED,
        MarkCall::Openat2 => 13,
        MarkCall::Walk(WalkCall::Getdents64) => 14,
        MarkCall::Walk(WalkCall::Lseek) => 15,
        MarkCall::Walk(WalkCall::Fcntl) => 16,
    }
}

/// A spawned child, in the box over the pidfd its clone gave it.
pub(crate) struct Started {
    pub(in crate::child::spawn) pid: u32,
    pub(in crate::child::spawn) owned: OwnedChild,
}

/// What a failed spawn does with the child it made.
pub(in crate::child::spawn) struct OnFailure<'a> {
    /// The spawn's: when the wait for a child it killed warns, and what an `Unreaped` it hands back does.
    pub(in crate::child::spawn) policy: SpawnPolicy,
    /// What the spawn's elevation achieved, for the child's box: a front is sent nothing.
    pub(in crate::child::spawn) elevation: Option<crate::elevation::ElevationReport>,
    /// The spawn's containment, which has no tree yet. The child's placement report is recorded on its
    /// cgroup leaf, if it has one, whatever becomes of the child. A child that must not run without its
    /// placement ([`refuses_failed_placement`](Prepared::refuses_failed_placement)) and reported it refused is
    /// handed over as it is, ended: the attach reads the report.
    pub(in crate::child::spawn) prepared: &'a mut Prepared,
}

/// Spawns `program` after `steps` under `lock` ([`clone_child`] releases it). The box owns `kernel`.
pub(in crate::child::spawn) fn start(
    program: &Program,
    steps: InChild,
    kernel: SpawnKernel,
    on_failure: OnFailure<'_>,
    lock: SpawnLockGuard,
) -> Result<Started, SpawnFailure> {
    start_via(fork_with_pidfd, program, steps, kernel, on_failure, lock)
}

/// [`start`] with the clone `fork`, which a test replaces.
pub(in crate::child::spawn) fn start_via(
    fork: ForkFn,
    program: &Program,
    steps: InChild,
    kernel: SpawnKernel,
    on_failure: OnFailure<'_>,
    lock: SpawnLockGuard,
) -> Result<Started, SpawnFailure> {
    let options = CloneOptions {
        kind: CloneKind::Vfork,
        handlers: Handlers::Reset,
        parent_end: None,
    };
    let unlistable = steps.unlistable().cloned();
    let Spawned { child, status } = clone_child(fork, options, program, steps, lock)?;
    let (started, _status) = conclude(child, status, None, unlistable.as_ref(), kernel, on_failure)?;
    Ok(started)
}

/// Spawns `program` held before its `execve`, after `steps` (whose last is the hold [`prepare_hold`]
/// readied), under `lock` ([`clone_child`] releases it). The child is cloned [`CloneKind::Plain`], since it
/// runs beside this process. Returns the child and the hold `resume` releases.
fn start_held(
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
pub(in crate::child::spawn) fn start_held_via(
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
    let Spawned { child, status } = clone_child(fork, options, program, steps, lock)?;
    let (started, status) = conclude(
        child,
        status,
        Some(gate.as_fd()),
        unlistable.as_ref(),
        kernel,
        on_failure,
    )?;
    let hold = Hold::new(gate, status, started.pid);
    Ok((started, hold))
}

/// The held start ([`Start`]): the child is held before its `execve`, and the spawn hands
/// back its hold beside it.
pub(in crate::child::spawn) struct Held;

impl Start for Held {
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
pub(in crate::child::spawn) fn prepare_hold(
    kernel: &dyn Kernel,
    steps: &mut InChild,
    program: &Program,
) -> Result<OwnedFd, Error> {
    let keep_off = steps.mapped_fds();
    let proc = match steps.listing_proc() {
        Some(proc) => proc.clone(),
        None => open_spawn_proc(kernel, &keep_off).map_err(Error::Io)?,
    };
    let (gate, step) = hold::open(kernel, proc, &keep_off, program, hold_kind(hold::Call::Dup3))?;
    steps.hold(step);
    Ok(gate)
}

/// The kind of the failure record of a failed `step`: the placement step, each of the hold's calls and each
/// of the close-inherited step's have their own.
pub(super) fn step_kind(step: Step) -> u8 {
    match step {
        Step::Placement => KIND_PLACEMENT,
        Step::Hold(call) => hold_kind(call),
        Step::CloseInherited(failed) => mark_kind(failed.call),
        _ => KIND_STEP,
    }
}

pub(super) fn not_spawned(error: SpawnError) -> Error {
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
        SpawnError::Mask(errno) => Error::Io(io_context(
            "blocking the calling thread's signals while the child is made",
            io::Error::from_raw_os_error(errno),
        )),
        SpawnError::Fork(errno) | SpawnError::Pipe(errno) => Error::Io(io::Error::from_raw_os_error(errno)),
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

/// Warns that the status channel of the child `pid` is unreadable (`e`), so the child is taken to have
/// started, or, when it is known not to have, `started` false, that it did not.
pub(crate) fn warn_garbled(pid: u32, e: &io::Error, started: bool) {
    log::warn!(
        "{}: its status channel is unreadable ({}); {}",
        named(Some(pid)),
        crate::error::Report(e),
        if started {
            "taken to have started"
        } else {
            "it did not start"
        }
    );
}

/// What the Linux spawn tells [`failed`] beside the record: [`InChild::unlistable`].
pub(in crate::child::spawn) type FailureContext<'a> = Option<&'a Arc<ViewUnreadable>>;

/// The error of the child `pid` for a step failure of a `kind` Linux owns: the placement step's is
/// [`Error::Containment`]; one of the hold's calls is [`hold::Call::error`]'s; one of the close-inherited
/// step's is [`mark_error`]'s, to which `unlistable` goes. `None` for any other kind.
pub(super) fn failed_kind(pid: u32, kind: u8, value: u16, unlistable: FailureContext<'_>) -> Option<Error> {
    if let Some(call) = MarkCall::ALL.into_iter().find(|&call| mark_kind(call) == kind) {
        return Some(mark_error(call, i32::from(value), unlistable));
    }
    if let Some(call) = hold::Call::ALL.into_iter().find(|&call| hold_kind(call) == kind) {
        return Some(call.error(i32::from(value)));
    }
    (kind == KIND_PLACEMENT).then(|| Error::Containment {
        detail: format!(
            "the spawned child ({}) died before exec in its cgroup placement step: the program never ran",
            named(Some(pid))
        ),
        source: Some(Error::io_cause(io::Error::from_raw_os_error(i32::from(value)))),
    })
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

/// What a spawn's channel, and for a held spawn its wait for the hold, say of the child.
#[derive(Debug)]
pub(super) enum Verdict {
    /// The program started, or may have: the spawn goes on.
    Started,
    /// The program did not start, for this reason: the child is torn down.
    NotStarted(NotStartedCause),
}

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
    match held {
        None | Some(MoveOutcome::Moved | MoveOutcome::Settled) => {
            if refused {
                return Verdict::Started;
            }
            match progress {
                Ok(Progress::Failed(failure)) => Verdict::NotStarted(failed(pid, failure, unlistable)),
                Ok(progress) if !progress.could_have_started(kind) => Verdict::NotStarted(died_before_exec(pid)),
                Ok(_) => Verdict::Started,
                // A status channel that cannot be read proves nothing: the program did start, as far as
                // this spawn can tell.
                Err(e) => {
                    warn_garbled(pid, &e, true);
                    Verdict::Started
                }
            }
        }
        Some(MoveOutcome::ExitedUnmoved) => Verdict::NotStarted(match progress {
            Ok(Progress::Failed(failure)) => failed(pid, failure, unlistable),
            Ok(_) => died_before_exec(pid),
            Err(e) => {
                warn_garbled(pid, &e, false);
                died_before_exec(pid)
            }
        }),
        Some(MoveOutcome::Failed(why)) => Verdict::NotStarted(NotStartedCause::Other(why.error())),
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

/// The failed start of the child `pid`, in `owned`, for `cause`, after which its program may be running: its
/// containment is ended, and then the child.
fn tear_down_contained(
    owned: OwnedChild,
    pid: u32,
    cause: Error,
    prepared: &mut Prepared,
    policy: SpawnPolicy,
) -> SpawnFailure {
    let front = owned.tracked_kind().front();
    // Captured while the leaf exists: its teardown removes it.
    let reach = front_subtree(front.and(prepared.cgroup_leaf.as_ref()));
    if front.is_some() {
        prepared.watch_front(pid);
    }
    let handle = ChildHandle {
        pid,
        pidfd: owned.os_handle(),
    };
    // The failure is `cause` whatever the leaf's verdict says of the program.
    _ = prepared.settle_verdict(handle);
    let containment = prepared.tear_down(handle);
    tear_down_after_containment(owned, cause, containment, reach, policy, &mut Diagnosis::default())
}

/// What the status channel says of `child`: started, and the channel comes back, or torn down, and the program
/// did not start. The child's placement report, if the channel holds one, is recorded on the leaf of
/// `on_failure.prepared`. With `gate`, a held child's, the hold is waited for first ([`await_move`]).
/// `unlistable` is [`failed`]'s.
pub(super) fn conclude(
    child: NewChild,
    mut status: Status,
    gate: Option<BorrowedFd<'_>>,
    unlistable: Option<&Arc<ViewUnreadable>>,
    kernel: SpawnKernel,
    on_failure: OnFailure<'_>,
) -> Result<(Started, Status), SpawnFailure> {
    let pid = child.pid.unsigned_abs();
    // First of all: the clone's pidfd takes the lowest free number, which can be a stdio slot that another
    // thread of the application may `dup2` over, closing it. A pidfd that cannot be moved is a failed spawn
    // of a child that may be running, whatever the channel would have said (the leaf still learns what the
    // child reported of its placement). A held child is not running: its release is never sent.
    let pidfd = match crate::above_stdio::above_stdio_keeping(child.pidfd) {
        Ok(pidfd) => pidfd,
        Err((e, pidfd)) => {
            _ = read_records(&mut status, on_failure.prepared.placement_leaf());
            // The move fails mostly because no descriptor number is free, and the teardown opens files:
            // `cgroup.kill`, and, to record where a front is, two at once.
            drop(status);
            let cause = Error::Io(io_context(UNMOVABLE_PIDFD, e));
            let owned = OwnedChild::over_pidfd(kernel, Some(pid), pidfd, on_failure.elevation);
            return Err(match gate {
                Some(_) => not_started(owned, NotStartedCause::Other(cause), on_failure.policy),
                None => tear_down_contained(owned, pid, cause, on_failure.prepared, on_failure.policy),
            });
        }
    };
    let held = gate.map(|gate| {
        await_move(
            &mut GateReader::new(gate, HELD_LEN),
            &mut status,
            &mut PidfdEdge(pidfd.as_fd()),
        )
    });
    let (progress, report) = read_records(&mut status, on_failure.prepared.placement_leaf());
    // A child whose refusing placement failed ended in its placement step: the attach reads the report,
    // which says why, and ends the child.
    let refused =
        on_failure.prepared.refuses_failed_placement() && matches!(report, Some(PlacementReport::WriteFailed(_)));
    let verdict = verdict(pid, held, progress, status.kind(), refused, unlistable);
    let owned = OwnedChild::over_pidfd(kernel, Some(pid), pidfd, on_failure.elevation);
    match verdict {
        Verdict::Started => Ok((Started { pid, owned }, status)),
        Verdict::NotStarted(cause) => Err(not_started(owned, cause, on_failure.policy)),
    }
}

/// What becomes of the child `pid`, in `owned`, whose identity check came to `check`, not to `Found`. A
/// child the OS refused the check of is kept without an identity, and comes back with the check's error,
/// which a containment that needs the identity fails the attach with. One another party reaped is torn
/// down, its containment first.
///
/// `reach` is what places a front once its leaf is gone, and comes back with a child that is kept. `held`: the child waits before its `execve`.
#[allow(
    clippy::too_many_arguments,
    reason = "what the spawn knows of the child, as macOS's takes it, which takes its unique id too"
)]
pub(in crate::child::spawn) fn keep_or_tear_down(
    owned: OwnedChild,
    pid: u32,
    mut prepared: Prepared,
    check: (Resolved<ProcessId>, UnknownCause),
    reach: FrontReach,
    held: bool,
    policy: SpawnPolicy,
    why: &mut Diagnosis,
) -> Result<(OwnedChild, Prepared, FrontReach, Error), SpawnFailure> {
    let (outcome, cause) = check;
    if matches!(outcome, Resolved::Unknown) {
        return Ok((owned, prepared, reach, kept_without_identity(pid, cause, why)));
    }
    // A vanish is not a refusal: the child was reaped by another party.
    let handle = ChildHandle {
        pid,
        pidfd: owned.os_handle(),
    };
    // Settle the leaf's verdict before any kill, so the kill never races its reads.
    let never_ran = prepared.settle_verdict(handle);
    // A child the leaf's verdict says never ran its program (its steps ended it before
    // `exec`) is the attach's not-started failure, whoever reaped it: its zombie is gone,
    // but the verdict is not. So is a held child, never released.
    if never_ran.is_some() || held {
        let error = match never_ran {
            Some(failure) => failure.cause,
            None => spawn_identity_error(outcome, cause),
        };
        owe_failed_kills(prepared.tear_down_leaf().as_ref(), why);
        let torn = held_teardown::tear_down_unexecuted(owned, None, policy, why);
        return Err(failure::failed_attach(true, error, None, torn));
    }
    let containment = prepared.tear_down(handle);
    Err(tear_down_after_containment(
        owned,
        spawn_identity_error(outcome, cause),
        containment,
        reach,
        policy,
        why,
    ))
}
