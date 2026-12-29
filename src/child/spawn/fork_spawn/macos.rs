//! macOS's start on the fork-exec core ([`fork_exec`](crate::child::spawn::fork_exec)), of any [`Program`].
//!
//! The child is forked [`CloneKind::Plain`] by libc's `fork`, so it runs beside this process, which may hold
//! no `spawn_lock` while it waits for it. No handler of this process runs in the child ([`Handlers::Reset`]). Its
//! first step ([`MoveStep`]), made with every signal still blocked, reads its own unique id and sends it
//! over the gate, then moves the status channel onto a pipe only it can write to and sends the new read end,
//! with one more byte. The parent, once [`clone_child`] has released the lock, waits for that message or the
//! child's exit ([`await_move`]), and then for the moved channel's end, which only the exec or the child's exit
//! closes ([`ExecWait`]). The exec ([`Program::exec`]) is an `execve`, after which the program runs, or a
//! start-suspended program's `posix_spawn(SETEXEC | START_SUSPENDED)`, which stops it before its first
//! instruction. With the child's id in hand, a channel that cannot be read to its end fails either start as one
//! that may have started, and the child is ended.
//!
//! The id is in hand once the message's first eight bytes are, whatever the child did after it sent them. A
//! child whose id came is in a box ([`ArmedChild::adopt`]) and torn down through it; if its program may have
//! started, its tree is killed too ([`Prepared::tree_to_kill`]). One whose id never came is
//! given up ([`leave_child_without_id`]): nothing shows that its pid still names it. An elevation front that may
//! have started its program is sent nothing on either way.
//!
//! The kqueues of the box and the gate are made before the fork, and this process reads its own unique id
//! ([`own_id`]): a refusal of any of them fails the spawn with no child. The wait for the message tells the
//! child from a process that took its pid by that id ([`ArmedChild::look`], which states the limit).

use std::io;
use std::os::fd::{AsFd as _, AsRawFd as _, OwnedFd};
use std::sync::Arc;

use super::{clone_child, died_before_exec, failed, mask_not_blocked, not_started, KIND_STEP};
use crate::child::owned::teardown::Disposition;
use crate::child::owned::OwnedChild;
use crate::child::spawn::failure::failed_after_steps;
use crate::child::spawn::fork_exec::{
    CloneOptions, Handlers, MoveFailure, Progress, Reporter, SpawnError, Spawned, StepFailure,
};
use crate::child::spawn::held_teardown::{settle_after_tree_kill, tear_down_held, HeldTeardown};
use crate::child::spawn::in_child::{InChild, Step};
use crate::child::spawn::moved_channel::{
    await_move, gate_pair, send_part, ArmedEdge, ExecWait, Execed, GateReader, MoveFailed, MoveOutcome,
};
use crate::child::spawn::policy::SpawnPolicy;
use crate::child::spawn::program::Program;
use crate::child::spawn::unix::{
    leave_child_without_id, note_group_left_running, sweep_tree, SweptChild, TreeSweep, Unidentified,
};
use crate::child::spawn::{
    identity_check_error, kept_without_identity, Diagnosis, NotStartedCause, SpawnFailure, SpawnLockGuard,
};
use crate::containment::mechanism::FrontReach;
use crate::containment::Prepared;
use crate::elevation::front::TrackedKind;
use crate::elevation::ElevationReport;
use crate::error::{io_context, Error, Failures};
use crate::identity::{Kernel, ProcessId, RawPid, Resolved, SpawnKernel, UnknownCause};
use crate::os_process::fork::{CloneKind, ForkFn};
use crate::os_process::macos::child::{ArmedChild, ChildKqueues};
use crate::os_process::macos::fork::fork_libc;
use crate::signal::Sent;

/// A call of the child's first step ([`MoveStep`]) that failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StartCall {
    /// The read of the child's own unique id (`proc_pidinfo`).
    UniqueId,
    /// The moved channel's pipe.
    Pipe,
    /// The send of its read end over the gate.
    Sendmsg,
    /// The move of its write end onto the channel's number, after the send.
    Dup2,
    /// The send of the unique id over the gate, before the pipe is made.
    SendId,
}

impl StartCall {
    const ALL: [StartCall; 5] = [
        StartCall::UniqueId,
        StartCall::Pipe,
        StartCall::Sendmsg,
        StartCall::Dup2,
        StartCall::SendId,
    ];

    /// The kind of the failure record of this call: one per call, after the core's own step kind.
    pub(crate) const fn kind(self) -> u8 {
        match self {
            StartCall::UniqueId => 3,
            StartCall::Pipe => 4,
            StartCall::Sendmsg => 5,
            StartCall::Dup2 => 6,
            StartCall::SendId => 7,
        }
    }

    /// The spawn's error for this call failing in the child with `errno`.
    pub(crate) fn error(self, errno: i32) -> Error {
        let call = match self {
            StartCall::UniqueId => return refused_error(errno),
            StartCall::Pipe => "pipe",
            StartCall::Sendmsg => "sendmsg of its status channel",
            StartCall::Dup2 => "dup2",
            StartCall::SendId => "sendmsg of its unique id",
        };
        Error::Io(io_context(
            format!("the child's {call}"),
            io::Error::from_raw_os_error(errno),
        ))
    }
}

/// The error for a child that could not read its own unique id (`errno`). It is a refusal, not a
/// vanish.
fn refused_error(errno: i32) -> Error {
    Error::Unassessable {
        detail: "the spawned child could not read its own unique id; it was stopped before exec, so the program did not start"
            .into(),
        source: Some(Error::io_cause(io::Error::from_raw_os_error(errno))),
    }
}

/// The child's first step: it reads its own unique id and sends it over the gate, then moves its status channel and
/// sends the new read end with one more byte. The id goes first, so the parent has it even if a later call fails or,
/// after the reset, a signal ends the child. Nothing may exec before this step: until the id has come, the parent
/// tells the child from a stranger with its pid by the id of the process that forked it, which an exec takes again.
/// Owns the child's end of the gate, which is close-on-exec: no later step uses its number, so the fd map may take it.
pub(crate) struct MoveStep {
    gate: OwnedFd,
}

impl MoveStep {
    /// The step. A failure before the channel is sent is written on the old one, as any step's; one after
    /// that, on the moved channel ([`Reporter::move_channel`]).
    ///
    /// # Safety
    ///
    /// Called only in the child of the fork, which the core's contract binds.
    pub(crate) unsafe fn run(&self, reporter: Reporter) -> Result<(), (StartCall, i32)> {
        let id = crate::identity::own_unique_id().map_err(|errno| (StartCall::UniqueId, errno))?;
        let gate = self.gate.as_raw_fd();
        // SAFETY: the gate is open in the child, and the send allocates nothing.
        unsafe { send_part(gate, &id.to_ne_bytes(), None) }.map_err(|errno| (StartCall::SendId, errno))?;
        // SAFETY: the caller's contract, and as above.
        unsafe { reporter.move_channel(StartCall::Dup2.kind(), &mut |read| send_part(gate, &[0], Some(read))) }.map_err(
            |failed| match failed {
                MoveFailure::Pipe(errno) => (StartCall::Pipe, errno),
                MoveFailure::Send(errno) => (StartCall::Sendmsg, errno),
            },
        )
    }
}

/// The length of the gate's message: the child's unique id, and the byte its channel comes with.
const MESSAGE_LEN: usize = std::mem::size_of::<u64>() + 1;

/// This process's unique id, which its child's `p_puniqueid` is until the child's exec. A refusal fails the
/// start: the child, which has this process's credentials and sandbox, would be refused its own id too, and a
/// child with no id cannot be reaped.
pub(in crate::child::spawn) fn own_id(kernel: &dyn Kernel) -> Result<u64, Error> {
    let cause = match kernel.unique_info(std::process::id() as RawPid).read() {
        Ok(Some(info)) => return Ok(info.unique_id),
        Ok(None) => io::Error::from_raw_os_error(libc::ESRCH),
        Err(failure) => failure.into(),
    };
    Err(Error::Unassessable {
        detail: "this process could not read its own unique id, which a macOS spawn needs; no child was started".into(),
        source: Some(Error::io_cause(cause)),
    })
}

/// A spawned child, in the box its unique id built.
pub(crate) struct Started {
    pub(in crate::child::spawn) pid: u32,
    pub(in crate::child::spawn) owned: OwnedChild,
    pub(in crate::child::spawn) unique: u64,
}

/// What a failed spawn does with the child it made.
pub(in crate::child::spawn) struct OnFailure {
    /// The spawn's: when the wait for a child it killed warns, and what an `Unreaped` it hands back does.
    pub(in crate::child::spawn) policy: SpawnPolicy,
    /// What the spawn's elevation achieved, for the child's box: a front is sent nothing.
    pub(in crate::child::spawn) elevation: Option<ElevationReport>,
}

/// Spawns `program` after `steps`, under `lock` ([`clone_child`] releases it). Returns once the child has made
/// its exec, with `prepared` back. The box owns `kernel`. A failed spawn consumes `prepared`: a child that may
/// have started its program has its tree swept ([`Prepared::tree_to_kill`]), or with no id its marker's holders
/// alone, unless it is an elevation front, which is sent nothing. `own` is this process's unique id ([`own_id`]).
pub(in crate::child::spawn) fn start(
    program: &Program,
    steps: InChild,
    prepared: Prepared,
    kernel: SpawnKernel,
    own: u64,
    on_failure: OnFailure,
    lock: SpawnLockGuard,
) -> Result<(Started, Prepared), SpawnFailure> {
    start_via(fork_libc, program, steps, prepared, kernel, own, on_failure, lock)
}

/// [`start`] with the fork `fork`, which a test replaces.
#[allow(clippy::too_many_arguments, reason = "what `start` takes, and the fork")]
pub(in crate::child::spawn) fn start_via(
    fork: ForkFn,
    program: &Program,
    steps: InChild,
    prepared: Prepared,
    kernel: SpawnKernel,
    own: u64,
    on_failure: OnFailure,
    lock: SpawnLockGuard,
) -> Result<(Started, Prepared), SpawnFailure> {
    let OnFailure { policy, elevation } = on_failure;
    let made = ChildKqueues::new(&*kernel).and_then(|kqueues| Ok((kqueues, gate_pair().map_err(Error::Io)?)));
    let (kqueues, gate, step) = match made {
        Ok((kqueues, (gate, childs_gate))) => (kqueues, gate, MoveStep { gate: childs_gate }),
        Err(e) => {
            // As `clone_child` closes them: under the lock.
            drop(steps);
            drop(lock);
            return Err(SpawnFailure::NotStarted(e));
        }
    };
    let options = CloneOptions {
        kind: CloneKind::Plain,
        handlers: Handlers::Reset,
        parent_end: Some(gate.as_raw_fd()),
    };
    let first = Box::new(move |reporter: Reporter| {
        // SAFETY: `clone_child` runs it in the child of the fork alone.
        unsafe { step.run(reporter) }.map_err(|(call, errno)| StepFailure {
            kind: call.kind(),
            value: errno as u16,
        })
    });
    let Spawned { child, mut status } = clone_child(fork, options, program, Some(first), steps, lock)?;
    let pid = child.pid.unsigned_abs();
    let front = TrackedKind::of(elevation.as_ref()).front();
    // A child with no id that may have started its program.
    let unidentified = |prepared: Prepared| match front {
        Some(front) => Unidentified::BehindFront(front),
        None => Unidentified::MayHaveStarted {
            holders: prepared.marker_holders(),
        },
    };
    let armed = match kqueues.arm(kernel, pid) {
        Ok(armed) => armed,
        // A broken contract of `arm`, which has asserted.
        Err(e) => return Err(leave_child_without_id(pid, e, unidentified(prepared), policy)),
    };
    let mut reader = GateReader::new(gate.as_fd(), MESSAGE_LEN);
    let outcome = await_move(&mut reader, &mut status, &mut ArmedEdge { armed: &armed, own });
    debug_assert!(status.reported().is_none(), "no macOS step writes a report");
    let unique = reader.data().first_chunk().copied().map(u64::from_ne_bytes);
    debug_assert!(
        unique.is_some() || !matches!(outcome, MoveOutcome::Moved | MoveOutcome::Failed(MoveFailed::Truncated)),
        "the child's id comes before its channel"
    );
    // Why the start cannot be followed, and the child's box and id if the id came.
    let (cause, held) = match (outcome, unique) {
        (MoveOutcome::Moved, Some(unique)) => {
            let owned = adopt(armed, unique, elevation);
            let cause = match crate::os_process::drive::run_until_done(&mut ExecWait::new(status, pid)) {
                Ok(Ok(Execed::Started)) => return Ok((Started { pid, owned, unique }, prepared)),
                Ok(Err(cause)) => return Err(not_started(owned, cause, policy)),
                Ok(Ok(Execed::Garbled(e))) => Error::Io(io_context(GARBLED, e)),
                Err(e) => e,
            };
            (cause, Some((owned, unique)))
        }
        (outcome @ (MoveOutcome::Settled | MoveOutcome::ExitedUnmoved), unique) => {
            // The ready record comes after the move, so a channel that settled before it shows no exec ran.
            // After `ExitedUnmoved` it is not asked: a fork's copy of the old channel leaves it pending.
            debug_assert!(
                !matches!(outcome, MoveOutcome::Settled)
                    || !matches!(status.progress(), Ok(progress) if progress.could_have_started(status.kind())),
                "a child that settled before its move could have started"
            );
            let cause = ended(pid, status.progress());
            if let Some(unique) = unique {
                let owned = adopt(armed, unique, elevation);
                return Err(not_started(owned, cause, policy));
            }
            // So the cause loses no mark of a failed exec as it becomes an `Error`.
            debug_assert!(
                !matches!(cause, NotStartedCause::Exec(_)),
                "a child that never sent its id did not reach its exec: the send is its first step"
            );
            return Err(leave_child_without_id(
                pid,
                cause.into(),
                Unidentified::NeverStarted,
                policy,
            ));
        }
        (MoveOutcome::Failed(why), unique) => (
            why.error(),
            unique.map(|unique| (adopt(armed, unique, elevation), unique)),
        ),
        // Asserted above.
        (MoveOutcome::Moved, None) => {
            let why = MoveFailed::Unknown(io::Error::other("it came without the child's unique id"));
            (why.error(), None)
        }
    };
    let Some((owned, unique)) = held else {
        return Err(leave_child_without_id(pid, cause, unidentified(prepared), policy));
    };
    let mut why = Diagnosis::default();
    Err(swept_and_torn_down(
        owned, pid, unique, cause, prepared, policy, &mut why,
    ))
}

/// The box of the child `armed` watches, whose unique id is `unique`, launched as `elevation` says.
fn adopt(armed: ArmedChild<SpawnKernel>, unique: u64, elevation: Option<ElevationReport>) -> OwnedChild {
    OwnedChild::new(Box::new(armed.adopt(unique)), elevation)
}

/// What becomes of the child `pid`, in `owned`, whose identity check came to `check`, not to `Found`. A
/// child the OS refused the check of is kept without an identity, and comes back with the check's error,
/// unless its containment needs the identity. That child, and one another party reaped, is torn down
/// ([`swept_and_torn_down`]).
///
/// `unique` is the id the child reported. `reach` is empty and `held` is false: macOS has
/// no cgroup leaf, and no start that holds its child.
#[allow(
    clippy::too_many_arguments,
    reason = "what the spawn knows of the child, as Linux's takes it, and its unique id"
)]
pub(in crate::child::spawn) fn keep_or_tear_down(
    owned: OwnedChild,
    pid: u32,
    unique: u64,
    prepared: Prepared,
    check: (Resolved<ProcessId>, UnknownCause),
    reach: FrontReach,
    held: bool,
    policy: SpawnPolicy,
    why: &mut Diagnosis,
) -> Result<(OwnedChild, Prepared, FrontReach, Error), SpawnFailure> {
    debug_assert!(!held, "a macOS child is not held");
    let (outcome, cause) = check;
    if matches!(outcome, Resolved::Unknown) && !prepared.tree_name().needs_identity() {
        return Ok((owned, prepared, reach, kept_without_identity(pid, cause, why)));
    }
    // Reaped by another party, or refused an identity the containment needs.
    let error = identity_check_error(outcome, cause, why);
    Err(swept_and_torn_down(owned, pid, unique, error, prepared, policy, why))
}

/// The failed spawn, for `cause`, of the child `pid`, in `owned`, whose unique id is `unique` and whose program
/// may have started: its tree, if it has one that can be named ([`Prepared::tree_to_kill`]), is killed, the
/// child is settled, and then the killed are waited for ([`sweep_tree`]). What failed of the sweep is in the failure's
/// `cleanup`, before what failed of the child's own kill. `why` leads its `detail`.
///
/// The child is sent one kill in all, by its tree's kill or through its box, as both open it by the same unique id and
/// send by the same token. One that its tree's kill reached, or found ended, is only reaped. One whose send failed there
/// is looked at once, and handed back if it still runs. One that it sent nothing is ended through its box.
///
/// A walk from a root that is gone kills nothing, as its descendants were reparented: that is its failure.
///
/// An elevation front is sent nothing, and has no marker: `sudo` and `doas` are started with it suppressed,
/// and a contained command is never elevated through `osascript`.
fn swept_and_torn_down(
    owned: OwnedChild,
    pid: u32,
    unique: u64,
    cause: Error,
    prepared: Prepared,
    policy: SpawnPolicy,
    why: &mut Diagnosis,
) -> SpawnFailure {
    let tree = if owned.tracked_kind().front().is_some() {
        debug_assert!(prepared.marker.is_none(), "an elevation front has no marker");
        None
    } else {
        note_group_left_running(prepared.group_is_containment().then_some(pid), why);
        prepared.tree_to_kill(pid, unique)
    };
    let end = |child| {
        let disposition = Disposition::HandBack;
        let sent = match child {
            SweptChild::Reached => Ok(Sent::Delivered),
            SweptChild::Ended => Ok(Sent::Gone),
            SweptChild::Refused(refused) => Err(refused),
            SweptChild::NotTried => {
                let how = HeldTeardown {
                    id: None,
                    reach: FrontReach::none(),
                    disposition,
                    policy,
                };
                return tear_down_held(owned, how, why);
            }
        };
        settle_after_tree_kill(owned, None, sent, disposition, policy, why)
    };
    let Some(tree) = tree else {
        return failed_after_steps(cause, None, end(SweptChild::NotTried));
    };
    let TreeSweep {
        answer,
        waited,
        among: _,
        between: torn_down,
    } = sweep_tree(&tree, pid, policy, end);
    let swept = [answer.err(), waited.err()].into_iter().flatten().map(Arc::new);
    failed_after_steps(cause, Failures::collect(swept), torn_down)
}

/// Why the program of the child `pid`, which ended before its move, did not start, from what its channel says
/// (`progress`). A channel that cannot be read may hold why it ended, so the read's failure is the cause.
pub(super) fn ended(pid: u32, progress: io::Result<Progress>) -> NotStartedCause {
    match progress {
        Ok(Progress::Failed(failure)) => failed(pid, failure, NoContext),
        Ok(_) => died_before_exec(pid),
        Err(e) => NotStartedCause::Other(MoveFailed::Unknown(e).error()),
    }
}

/// What failed for a child whose moved channel turned unreadable ([`Execed::Garbled`]).
pub(super) const GARBLED: &str = "reading the child's moved status channel";

/// The kind of the failure record of a failed `step`, the same for every step.
pub(super) fn step_kind(_step: Step) -> u8 {
    KIND_STEP
}

/// What the macOS spawn tells [`failed`] beside the record: nothing.
#[derive(Debug, Default, Clone, Copy)]
pub(in crate::child::spawn) struct NoContext;

/// [`NoContext`], as the shared code names the platform's context.
pub(in crate::child::spawn) type FailureContext<'a> = NoContext;

/// The error for a step failure of a `kind` macOS owns: one of the move's calls, [`StartCall::error`]'s.
/// `None` for any other kind.
pub(super) fn failed_kind(_pid: u32, kind: u8, value: u16, _context: FailureContext<'_>) -> Option<Error> {
    StartCall::ALL
        .into_iter()
        .find(|&call| call.kind() == kind)
        .map(|call| call.error(i32::from(value)))
}

pub(super) fn not_spawned(error: SpawnError) -> Error {
    match error {
        SpawnError::Mask(errno) => mask_not_blocked(errno),
        SpawnError::Thread(error) => Error::Io(io_context(
            "starting the thread that accepts signals while the child is forked",
            error,
        )),
        SpawnError::Fork(errno) | SpawnError::Pipe(errno) => Error::Io(io::Error::from_raw_os_error(errno)),
    }
}
