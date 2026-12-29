//! A failed spawn's teardown of the child it holds after the spawn: on Linux, through its pidfd when
//! the identity read or the attach that follows fails (sync and async) and of the child the status
//! channel shows never ran the program (`fork_spawn`); on Windows, the spawn's child over its process
//! handle; on macOS, over the `MacosChild` the spawn builds from the unique id the child sends.

use super::Diagnosis;
use crate::child::drop_teardown::Torn;
#[cfg(windows)]
use crate::child::owned::teardown::TeardownOutcome;
use crate::child::owned::teardown::{Disposition, Expect, HandleTeardown, Kill};
#[cfg(unix)]
use crate::child::owned::teardown::{LookedAt, NotKilled};
use crate::child::owned::unreaped::DropKind;
use crate::child::owned::OwnedChild;
use crate::child::spawn::policy::SpawnPolicy;
#[cfg(unix)]
use crate::containment::mechanism::FrontReach;
use crate::elevation::front::KillNeed;
use crate::identity::ProcessId;
#[cfg(any(windows, target_os = "macos"))]
use crate::signal::Sent;
use crate::Unreaped;

/// What a held child's teardown is told.
#[cfg(unix)]
pub(crate) struct HeldTeardown {
    /// The child's identity, if the spawn read one.
    pub(crate) id: Option<ProcessId>,
    /// What places a front once its leaf was killed through.
    pub(crate) reach: FrontReach,
    /// What the caller does with a child that still runs: hand it back, or leave it.
    pub(crate) disposition: Disposition,
    /// What the spawn was told of its teardowns: when the wait for a child the teardown killed, or a
    /// front its leaf's kill ended, warns, and what a child handed back does when dropped.
    pub(crate) policy: SpawnPolicy,
}

/// Tears `child` down after a failed spawn, and returns what became of it, for the spawn's error: the
/// child itself comes back if `how.disposition` hands
/// back one that still runs.
///
/// A child that is not a front is killed and reaped. A front is sent
/// nothing and looked at: reaped if it has exited, waited for (warning once past 1 s) if
/// `how.reach` shows that its leaf's kill reached it, and otherwise left running.
/// What `why` owes leads the `detail`.
#[cfg(unix)]
pub(crate) fn tear_down_held(child: OwnedChild, how: HeldTeardown, why: &mut Diagnosis) -> Torn {
    let HeldTeardown {
        id,
        reach,
        disposition,
        policy,
    } = how;
    let at = LookedAt::of(&child);
    if at == LookedAt::Child {
        return tear_down_failed_spawn(child, id, disposition, policy, why);
    }
    let look = reach.look(|reach| child.look_at_front(id, reach, policy.teardown_warn_after));
    let outcome = NotKilled::in_words("its spawn failed").word(child.pid(), at, disposition, look);
    let torn = HandleTeardown::new(outcome, Expect::of(&child));
    returned_torn(child, id, torn, disposition, policy.unreaped_drop, why)
}

/// The failure, for `cause`, of a spawn whose attach made no tree and whose program may be running, once its
/// containment was ended as `containment` says. The containment goes first, whoever reaped the root: the teardown
/// of `child` here waits for a contained front that the leaf's kill reached (`reach`), and says what became of
/// it. A child it cannot end is handed back.
#[cfg(target_os = "linux")]
pub(crate) fn tear_down_after_containment(
    child: OwnedChild,
    cause: crate::error::Error,
    containment: crate::containment::dispatch::ContainmentTeardown,
    reach: FrontReach,
    policy: SpawnPolicy,
    why: &mut Diagnosis,
) -> super::SpawnFailure {
    super::unix::note_group_left_running(containment.left_running, why);
    let how = HeldTeardown {
        id: None,
        reach,
        disposition: Disposition::HandBack,
        policy,
    };
    let torn = tear_down_held(child, how, why);
    super::failure::failed_after_steps(cause, containment.failures, torn)
}

/// Tears `child` down after a failed spawn or attach that proved it never ran the program (on Linux
/// it ended before `exec`, as its status channel or its placement report shows; on Windows it is still
/// suspended): killed and reaped, whether or not it is an elevation front, which never ran its
/// `sudo`.
///
/// A child whose kill the OS refuses (on Linux a seccomp filter or a security module can) or whose wait
/// fails is left, never handed back: a held one then ends itself once its gate closes, any other is
/// ending already, and either can stay a zombie until this process exits. A not-started error has no
/// place for the teardown: what it says goes in the failed spawn's one warn, led by `why`.
///
/// `id`: the identity the spawn read, `None` when that read failed.
pub(crate) fn tear_down_unexecuted(
    child: OwnedChild,
    id: Option<ProcessId>,
    policy: SpawnPolicy,
    why: &mut Diagnosis,
) -> Torn {
    let kill = Kill {
        disposition: Disposition::Leave,
        need: KillNeed::ThenRoot,
    };
    let outcome = child.tear_down(id, kill, policy.teardown_warn_after);
    let remains = HandleTeardown::new(outcome, Expect::of(&child)).say_as_failed_spawn(why);
    Torn::left(remains.fate)
}

/// The failure of a spawn whose attach failed as `failure` says, after `child` was torn down: as
/// [`tear_down_unexecuted`] ends it when the attach proved the program never ran
/// ([`failed_attach`](crate::child::spawn::failure::failed_attach) then answers not started), and as `otherwise` ends it for any other failure.
/// `otherwise` is each platform's own teardown of a child that may have run.
pub(crate) fn tear_down_after_failed_attach(
    child: OwnedChild,
    id: Option<ProcessId>,
    failure: crate::containment::dispatch::AttachFailure,
    policy: SpawnPolicy,
    why: &mut Diagnosis,
    otherwise: impl FnOnce(OwnedChild, &mut Diagnosis) -> Torn,
) -> super::SpawnFailure {
    let crate::containment::dispatch::AttachFailure {
        cause,
        cleanup,
        #[cfg(target_os = "linux")]
        left_running,
        not_started,
        needs_identity,
        // Held across the teardown: the root stays suspended until it is ended.
        #[cfg(windows)]
            proven: _proven,
        // The Windows caller's, to choose `otherwise`.
        #[cfg(windows)]
            job_end: _,
    } = failure;
    // A cause that needs the identity is the carried check itself.
    if !needs_identity {
        why.owe_carried_check();
    }
    let torn = if not_started {
        tear_down_unexecuted(child, id, policy, why)
    } else {
        #[cfg(target_os = "linux")]
        super::unix::note_group_left_running(left_running, why);
        otherwise(child, why)
    };
    super::failure::failed_attach(not_started, cause, cleanup, torn)
}

/// [`tear_down_after_failed_attach`] for a Windows spawn (std or raw): a suspended root that never ran
/// is ended as one ([`tear_down_unexecuted`]). Any other child is killed once, by its job if it had one
/// ([`JobEnd`]): one the job's kill ended is reaped, and one the job's close ends is not waited for. One
/// with no job is killed over its handle ([`tear_down_failed_spawn`]). A child whose reap fails, or whose
/// handle's kill is refused while it runs, is handed back.
///
/// [`JobEnd`]: crate::containment::windows::JobEnd
#[cfg(windows)]
pub(crate) fn tear_down_after_failed_windows_attach(
    child: OwnedChild,
    id: Option<ProcessId>,
    failure: crate::containment::dispatch::AttachFailure,
    policy: SpawnPolicy,
    why: &mut Diagnosis,
) -> super::SpawnFailure {
    use crate::containment::windows::JobEnd;
    let job_end = failure.job_end;
    tear_down_after_failed_attach(child, id, failure, policy, why, |child, why| {
        let disposition = Disposition::HandBack;
        let outcome = match job_end {
            JobEnd::NoJob => return tear_down_failed_spawn(child, id, disposition, policy, why),
            JobEnd::Killed => return settle_after_tree_kill(child, id, Ok(Sent::Delivered), disposition, policy, why),
            JobEnd::Closed => TeardownOutcome::ended_by_job_close(child.pid()),
        };
        let torn = HandleTeardown::new(outcome, Expect::of(&child));
        returned_torn(child, id, torn, disposition, policy.unreaped_drop, why)
    })
}

/// Kills and reaps `child`, which a failed spawn holds. The answer is for the spawn's error, and
/// what `why` owes leads its `detail`. The child itself comes back if `disposition` hands back one
/// the teardown could not collect, to do what `policy` says when dropped; the wait for the killed
/// child warns once past its threshold.
pub(crate) fn tear_down_failed_spawn(
    child: OwnedChild,
    id: Option<ProcessId>,
    disposition: Disposition,
    policy: SpawnPolicy,
    why: &mut Diagnosis,
) -> Torn {
    let kill = Kill {
        disposition,
        need: KillNeed::ThenRoot,
    };
    let outcome = child.tear_down(id, kill, policy.teardown_warn_after);
    let torn = HandleTeardown::new(outcome, Expect::of(&child));
    returned_torn(child, id, torn, disposition, policy.unreaped_drop, why)
}

/// Settles `child`, which a failed spawn holds and the kill of its tree sent its one kill, answered as `sent`: it is sent
/// nothing more. One that the kill reached, or that was gone, is reaped. One whose send failed is looked at once: reaped
/// if it has exited, else left running. The rest is as for [`tear_down_failed_spawn`].
#[cfg(any(windows, target_os = "macos"))]
pub(crate) fn settle_after_tree_kill(
    child: OwnedChild,
    id: Option<ProcessId>,
    sent: Result<Sent, crate::error::Error>,
    disposition: Disposition,
    policy: SpawnPolicy,
    why: &mut Diagnosis,
) -> Torn {
    let outcome = match sent {
        Ok(sent) => child
            .begin_reap_after_tree_kill(
                id,
                child.teardown_subject(),
                sent,
                disposition,
                policy.teardown_warn_after,
            )
            .settle(&child),
        Err(refused) => child.look_after_refused_kill(id, refused, disposition),
    };
    let torn = HandleTeardown::new(outcome, Expect::of(&child));
    returned_torn(child, id, torn, disposition, policy.unreaped_drop, why)
}

/// `torn` as the failed spawn's error has it ([`HandleTeardown::returned`]); hands `child` back per
/// `disposition` if it is uncollected, to do `unreaped_drop` when dropped.
fn returned_torn(
    child: OwnedChild,
    id: Option<ProcessId>,
    torn: HandleTeardown,
    disposition: Disposition,
    unreaped_drop: DropKind,
    why: &mut Diagnosis,
) -> Torn {
    let remains = torn.returned(why);
    let unreaped = disposition
        .hands_back(&remains)
        .then(|| Unreaped::new(child, id, unreaped_drop));
    Torn {
        fate: remains.fate,
        unreaped,
        detail: remains.detail,
        cleanup: remains.failures,
        report: remains.report,
    }
}
