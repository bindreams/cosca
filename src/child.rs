//! The owned child handle.

use crate::pipe::{ParentEnd, PipeReader, PipeWriter};
use std::collections::BTreeMap;
use std::time::Instant;

use crate::child::owned::teardown::Reach;
use crate::child::spawn::policy::SpawnPolicy;
use crate::command::Command;
use crate::containment::dispatch::Swept;
use crate::containment::treewalk::WalkToken;
use crate::containment::{Call, Containment, KillTree, TreeKilledNow};
#[cfg(unix)]
use crate::elevation::front::{AloneStep, KillRootOutcome, RootStep};
use crate::elevation::front::{Gated, KillNeed};
use crate::error::Error;
use crate::identity::ProcessId;
use crate::stdio::Fd;

#[path = "child/pump.rs"]
pub(crate) mod pump;

#[path = "child/spawn.rs"]
pub(crate) mod spawn;

#[cfg(unix)]
#[path = "child/drop_report.rs"]
pub(crate) mod drop_report;
#[path = "child/drop_teardown.rs"]
pub(crate) mod drop_teardown;
#[path = "child/owned.rs"]
pub(crate) mod owned;
use owned::slot::ChildSlot;
use owned::OwnedChild;

#[path = "child/lifecycle.rs"]
mod lifecycle;

#[path = "child/suspended.rs"]
pub(crate) mod suspended;
pub use owned::unreaped::Unreaped;
pub use suspended::{SuspendMode, SuspendedChild, Suspension};

#[path = "child/graceful.rs"]
pub(crate) mod graceful;

#[cfg(test)]
#[path = "child_tests.rs"]
mod child_tests;

#[cfg(test)]
#[path = "child/hand_back_tests.rs"]
mod hand_back_tests;

#[cfg(all(test, windows))]
#[path = "child/disarm_refused_tests.rs"]
mod disarm_refused_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "child/pid_reuse_tests.rs"]
mod pid_reuse_tests;

#[cfg(all(test, unix))]
#[path = "child/foreign_reap_tree_tests.rs"]
mod foreign_reap_tree_tests;

#[cfg(all(test, unix))]
#[path = "child/root_number_matrix_tests.rs"]
mod root_number_matrix_tests;

#[cfg(all(test, unix))]
#[path = "child/reap_at_drop_tests.rs"]
mod reap_at_drop_tests;

#[cfg(all(test, unix))]
#[path = "child/foreign_reap_after_look_tests.rs"]
pub(crate) mod foreign_reap_after_look_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "child/group_route_tests.rs"]
mod group_route_tests;

#[cfg(test)]
#[path = "child/root_kill_record_tests.rs"]
mod root_kill_record_tests;

#[cfg(test)]
#[path = "child/kill_tree_timeout_tests.rs"]
mod kill_tree_timeout_tests;

#[cfg(test)]
#[path = "child/reached_member_tests.rs"]
mod reached_member_tests;

#[cfg(test)]
#[path = "child/kill_remainder_tests.rs"]
mod kill_remainder_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "child/kill_remainder_leaf_tests.rs"]
mod kill_remainder_leaf_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "child/root_left_group_tests.rs"]
mod root_left_group_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "child/root_left_leaf_tests.rs"]
mod root_left_leaf_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "child/group_exact_tests.rs"]
pub(crate) mod group_exact_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "child/drop_group_exact_tests.rs"]
mod drop_group_exact_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "child/openat2_refused_drop_tests.rs"]
mod openat2_refused_drop_tests;

#[cfg(all(test, unix))]
#[path = "child/drop_reaped_tests.rs"]
mod drop_reaped_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "child/treewalk_exited_root_tests.rs"]
mod treewalk_exited_root_tests;

#[cfg(all(test, unix))]
#[path = "child/root_state_tests.rs"]
mod root_state_tests;

#[cfg(all(test, unix))]
#[path = "child/drop_report_tests.rs"]
mod drop_report_tests;

#[cfg(all(test, target_os = "macos"))]
#[path = "child/unpinned_public_tests.rs"]
pub(crate) mod unpinned_public_tests;

#[cfg(all(test, target_os = "macos"))]
#[path = "child/unpinned_graceful_tests.rs"]
mod unpinned_graceful_tests;

#[cfg(all(test, unix))]
#[path = "child/front_kill_tests.rs"]
pub(crate) mod front_kill_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "child/front_cgroup_tests.rs"]
pub(crate) mod front_cgroup_tests;

/// What an operation saw of the root before the step that kills its tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RootSeen {
    /// It saw the root's exit, which is final.
    Exited,
    /// It did not look, found the root running, or its look failed.
    MayRun,
}

/// A spawned child process the crate owns.
///
/// To act on a process this program did not spawn, hold it with a [`Process`](crate::Process); to
/// name a process exactly, or keep its identity for later, use a [`ProcessId`].
#[derive(Debug)]
pub struct Child {
    /// Empty only inside [`tear_down_or_hand_back`](Child::tear_down_or_hand_back), which consumes
    /// the child.
    pub(crate) proc: ChildSlot,
    /// See [`Child::id`].
    pub(crate) id: Option<ProcessId>,
    pub(crate) pipes: BTreeMap<Fd, ParentEnd>,
    pub(crate) kill_on_drop: bool,
    /// The tree this handle owns, and where it stands after its kills; see [`crate::containment::Tree`].
    pub(crate) tree: crate::containment::Tree,
    /// What the child's cooperative stop does: the caller's own, or [`stop::default`](crate::stop::default).
    pub(crate) stop: crate::stop::StopAction,
    /// Which program the child's stop starts as the console-event proxy.
    #[cfg(windows)]
    pub(crate) ctrl_proxy: std::sync::Arc<crate::stop::proxy::CtrlProxy>,
    /// What the spawn recorded about the child's console, which the Windows stop functions read.
    #[cfg(windows)]
    pub(crate) console: crate::containment::windows::ConsoleFacts,
    /// What the spawn that made this child was told about its teardowns.
    pub(crate) policy: SpawnPolicy,
}

/// What a commit fails with when the disarm of `kill_on_drop` was refused, sync and async alike: the
/// refusal is the cause, and `torn_down` is the teardown that followed it (see
/// [`failed_after_teardown`](crate::child::spawn::failed_after_teardown)).
pub(crate) fn refused_commit(
    refusal: std::io::Error,
    behind_front: bool,
    torn_down: Result<drop_teardown::Torn, Error>,
) -> crate::child::spawn::SpawnFailure {
    crate::child::spawn::failed_after_teardown(Error::Io(refusal), behind_front, torn_down)
}

impl Child {
    #[allow(
        clippy::too_many_arguments,
        reason = "the one construction of a child: each fact a spawn leaves is a parameter, as at every spawn route"
    )]
    pub(crate) fn from_parts(
        mut proc: OwnedChild,
        id: Option<ProcessId>,
        pipes: BTreeMap<Fd, ParentEnd>,
        kill_on_drop: bool,
        attachment: crate::containment::Attachment,
        policy: SpawnPolicy,
        stop: crate::stop::StopAction,
        #[cfg(windows)] ctrl_proxy: std::sync::Arc<crate::stop::proxy::CtrlProxy>,
    ) -> Child {
        debug_assert!(proc.pid().is_some(), "a child's process has the pid its spawn learned");
        debug_assert!(
            id.is_none_or(|id| proc.pid() == Some(id.pid())),
            "a child's process and identity name one pid"
        );
        // The root's handle writes the tree's record at its one send of the root's kill.
        proc.link_tree(attachment.tree.root_ended_record());
        Child {
            proc: ChildSlot::new(proc),
            id,
            pipes,
            kill_on_drop,
            tree: attachment.tree,
            stop,
            #[cfg(windows)]
            ctrl_proxy,
            #[cfg(windows)]
            console: attachment.console,
            policy,
        }
    }

    /// [`as_handle`](std::os::windows::io::AsHandle::as_handle), raw.
    #[cfg(windows)]
    pub(crate) fn process_handle(&self) -> std::os::windows::io::RawHandle {
        use std::os::windows::io::{AsHandle, AsRawHandle};
        self.as_handle().as_raw_handle()
    }

    /// Commit the spawn: apply `kill_on_drop` to the containment resource (see
    /// [`Tree::honor_kill_on_drop`](crate::containment::Tree::honor_kill_on_drop)).
    ///
    /// A refused disarm (Windows) fails the commit: the still-armed child is torn down as a failed
    /// run's is, with the refusal as the cause. Only a job refuses a disarm: where the job's kill is
    /// refused too, its close ends the child. A child is handed back in the error only when the job's
    /// kill ended it but the wait for its exit failed.
    pub(crate) fn commit_kill_on_drop(mut self) -> Result<Child, crate::child::spawn::SpawnFailure> {
        match self.try_commit_kill_on_drop() {
            Ok(()) => Ok(self),
            Err(refusal) => {
                let behind_front = self.proc.tracked_kind().front().is_some();
                Err(refused_commit(
                    refusal,
                    behind_front,
                    Ok(self.tear_down_refused_commit(crate::containment::dispatch::TeardownCaller::FailedRun)),
                ))
            }
        }
    }

    /// The disarm half of [`commit_kill_on_drop`](Self::commit_kill_on_drop): what it asks of the
    /// containment resource, which is bounded work that waits for nothing. A refusal leaves the child
    /// armed, for [`tear_down_refused_commit`](Self::tear_down_refused_commit).
    pub(crate) fn try_commit_kill_on_drop(&mut self) -> std::io::Result<()> {
        self.tree.honor_kill_on_drop(self.kill_on_drop)
    }

    /// Tears down a child whose spawn did not commit (a refused disarm, see
    /// [`commit_kill_on_drop`](Self::commit_kill_on_drop), or a failed password write) as a failed run's
    /// is, whatever `kill_on_drop` says. `caller` leads the report. Waits for a child the kill reached to be
    /// reaped.
    pub(crate) fn tear_down_refused_commit(
        mut self,
        caller: crate::containment::dispatch::TeardownCaller,
    ) -> drop_teardown::Torn {
        // The teardown leaves a `kill_on_drop(false)` child.
        self.kill_on_drop = true;
        self.tear_down_or_hand_back(caller, crate::child::owned::teardown::Disposition::HandBack)
    }

    /// The achieved elevation state, or `None` if elevation was not requested
    /// (mirrors [`Child::containment`]).
    pub fn elevation(&self) -> Option<crate::elevation::ElevationReport> {
        self.proc.elevation().cloned()
    }

    /// The tree-teardown mechanism for this child: a nested member reports
    /// [`Containment::Delegated`], an uncontained child [`Containment::None`]. [`Containment`] says
    /// which tree calls each variant serves.
    pub fn containment(&self) -> Containment {
        self.tree.containment()
    }

    /// The entry check of `kill_tree`, `send_kill_tree`, `terminate_tree(_timeout)` and
    /// `graceful_shutdown_tree(_timeout)`, sync and async; callees do not re-check. `wait_tree(_timeout)` does
    /// not call this: its check is [`Tree::require_drain_edge`](crate::containment::Tree::require_drain_edge).
    pub(crate) fn require_contained(&self) -> Result<(), Error> {
        self.tree.require_contained()
    }

    /// This child's stable identity (see [`crate::identity::ProcessId`]), or `None` when the OS
    /// refused to report it at spawn (below Linux 6.9 with no usable `/proc`, or a refused query on
    /// another OS). Such a child is otherwise a child like any other: [`pid`](Self::pid), `wait`,
    /// `kill` and the drop go through its handle. A containment that names its tree by the root's
    /// identity (a tree walk, the macOS fd marker) cannot be had without one, and the spawn fails.
    pub fn id(&self) -> Option<ProcessId> {
        self.id
    }

    /// The pid the child had at spawn. A number only: it does not say the process still holds it
    /// (an identity is [`id`](Self::id)).
    ///
    /// The handle's pid is an `Option` because a handle may exist pid-less (a box built over a
    /// pidfd alone); a `Child` always has one, asserted in `from_parts`.
    pub fn pid(&self) -> u32 {
        self.proc
            .pid()
            .expect("a Child's process has the pid its spawn learned")
    }

    /// Whether the child is still running, read through the child's own handle, with or without an
    /// [`id`](Self::id): a recycled pid never reads as alive. An exited child that has not been
    /// reaped is dead, and an exit this handle's wait recorded is dead without asking the OS.
    /// [`crate::identity::Liveness::Unknown`] when the OS read fails: on macOS a refused read of the
    /// child's unique id or state (a sandbox or MACF policy may refuse it) or a failed `poll` of its
    /// exit watch, on Linux a failed `poll`
    /// of its pidfd, on Windows a failed wait on its handle.
    pub fn is_alive(&self) -> crate::identity::Liveness {
        self.proc.liveness().unwrap_or_else(|e| {
            log::debug!(
                "child {}: its liveness could not be read ({report})",
                self.pid(),
                report = crate::error::Report(&e)
            );
            crate::identity::Liveness::Unknown
        })
    }

    /// Block until the child exits, returning its status.
    ///
    /// Observes the exit and consumes nothing: the root stays a zombie, which pins its number, until
    /// this handle drops (see `Drop`). So a [`kill_tree`](Child::kill_tree) or the drop after `wait`
    /// still names a process group, a session or a macOS marker's group by the root's number, and is
    /// exact, on every platform. A tree walk names no tree by the root's number, and walks nothing
    /// from an exited root, zombie or not. The cost is one process-table slot (and, on Linux, one
    /// `RLIMIT_NPROC` and pids-cgroup charge) per exited handle that has not dropped; a handle that is
    /// leaked (`mem::forget`) leaks its zombie.
    pub fn wait(&self) -> Result<std::process::ExitStatus, Error> {
        self.status_of_reap(self.reap_outcome(None)?)
    }

    /// The root's reap, as the wait ended, until `deadline` (`None`: for ever): the exit record, or the
    /// foreign verdict (reaped elsewhere, or a zombie launchd holds), or a deadline that passed with the root
    /// running ([`DeadlinePassed`](owned::ChildWaitOutcome::DeadlinePassed)), not folded into an error and
    /// not warned of.
    pub(crate) fn reap_outcome(&self, deadline: Option<Instant>) -> Result<owned::ChildWaitOutcome, Error> {
        #[cfg(test)]
        if let Some(error) = crate::child::spawn::failure::seams::take_wait_failure() {
            return Err(error);
        }
        lifecycle::wait_to_exit_saying(&self.proc, None, |_| {}, deadline)
    }

    /// Return the exit status if the child has already exited.
    pub fn try_wait(&self) -> Result<Option<std::process::ExitStatus>, Error> {
        self.wait_root(Some(crate::wait::now()))
    }

    /// Hard-kill the process. Returns `Ok(())` if already dead. Unlike
    /// [`Process::kill`](crate::Process::kill), which acts through a handle opened earlier, this
    /// signals through the child's own handle, so a refused Linux `pidfd_open` cannot fail it.
    ///
    /// **An elevated child behind a front** ([`Backend::Sudo`](crate::elevation::Backend::Sudo),
    /// [`Backend::Doas`](crate::elevation::Backend::Doas),
    /// [`ElevatedVia::MacosOsascript`](crate::elevation::ElevatedVia::MacosOsascript)): the tracked
    /// process is usually the wrapper, which outlives the root program, so a kill would orphan the
    /// program. While it runs, it is sent no signal. In a Linux cgroup ([`Containment::CgroupV2`])
    /// this kills through `cgroup.kill`, which reaches the front whatever its credentials, and every
    /// process still in the cgroup. A process root moved out of the cgroup (as
    /// `sudo systemd-run --scope` does) is not killed, and cosca cannot see it, so `Ok` says only
    /// that the front and what was still in the cgroup were killed. Otherwise, including when the
    /// front has left the cgroup, this sends nothing and returns
    /// [`ElevationErrorKind::Unkillable`](crate::error::ElevationErrorKind::Unkillable), and
    /// [`wait`](Child::wait) still returns only once the program has exited.
    ///
    /// Whether the cgroup kill reached the front is read after it; a front someone else moves out of
    /// the cgroup before it exits reads as moved, and this returns `Unkillable` though it is dying.
    /// The other `Unkillable` cases are listed on [`Command::contain`](crate::Command::contain).
    ///
    /// An elevated program that moves its front out of the cgroup and back again around the kill
    /// can make an `Ok` false, as [`Command::contain`](crate::Command::contain) says; `wait` stays
    /// truthful.
    ///
    /// **macOS, a root launchd holds** (a tracer reparented it and died) is a zombie: nothing is left
    /// to kill, and this returns `Ok`.
    ///
    /// A root the handle cannot vouch for (`Unknown`: a failed peek or an unreadable unique id) is
    /// still killed through the handle on Linux: its pidfd names it whoever reaped it. On macOS
    /// every root is signalled through its audit token: the kernel refuses the send if the pid now
    /// names another process. If the unique id read at spawn cannot be read again, nothing is sent
    /// and `kill` returns the error.
    pub fn kill(&self) -> Result<(), Error> {
        #[cfg(unix)]
        {
            let killed = self.proc.kill_root(
                Some(&self.tree),
                |_| {
                    debug_assert_eq!(
                        self.containment(),
                        Containment::CgroupV2,
                        "a front the rule leaves to its containment is in a cgroup"
                    );
                    // A cgroup kill names no group by the root's pid, so no root is given.
                    let call = Call {
                        walk: None,
                        walk_follows: &|| true,
                    };
                    AloneStep::<std::convert::Infallible>::Killed(self.tree.kill(None, call, KillTree::SendOnly).answer)
                },
                |_| RootStep::ThenRoot,
            );
            match killed {
                KillRootOutcome::Refused(refused) => Err(refused),
                KillRootOutcome::Answered(never) => match never {},
                KillRootOutcome::Contained(reached) => reached,
                KillRootOutcome::Root(sent) => sent.map(drop),
            }
        }
        // Returns Ok(()) for an already-exited child (std delegates to std::process::Child::kill;
        // the raw path maps an already-dead TerminateProcess to Ok). ACCESS_DENIED on a UAC child
        // becomes the typed `Unkillable`.
        #[cfg(not(unix))]
        {
            self.proc.kill_root_only(None).map(drop)
        }
    }

    /// Hard-kill the contained tree. Requires an actionable containment mechanism
    /// (errors `Unsupported` otherwise — use `kill()` for a lone process).
    ///
    /// **macOS `Containment::FdMarker`:** `Err` means at least one known or suspected tree member
    /// could not be assessed or signalled this call. Unlike `TreeWalk`'s [`Error::MembersLeft`]
    /// (below), it does not name which. The tree may still be partially alive after such an `Err`.
    /// This is a real, expected outcome on a real host (e.g. a member that `exec`s a setuid binary
    /// becomes unqueryable), not a bug to route around by ignoring the `Result`. `Err` can also mean
    /// the tree was still forking when the sweep stopped: a process forked during the last pass may
    /// be left running.
    ///
    /// The mechanism's kill is the one kill, and it ends the root with the rest: nothing is sent to the
    /// root after it, and a kill that failed is the answer, holding what it left. Where the mechanism
    /// names the root by nothing else, its kill sends the root its own kill through this handle, once:
    /// a tree walk that found no root, and on Linux a process group whose root's number may name
    /// another process while its pidfd names it exactly (below). A walk whose own kill of the root
    /// failed leaves it, a [`Error::MemberNotKilled`] in an [`Error::MembersLeft`]. A walk that could
    /// not be made kills nothing, the root included: it is its [`Error::Unassessable`] (or
    /// `Unsupported`) alone, or a `MembersLeft` of the held members an earlier kill refused that may
    /// still run (over a running root nothing is killed to find out), and, over a root the handle sees
    /// exited, of those that survived their kill by identity, with the walk's error beside them. A tree
    /// this handle already killed, by this call or by [`send_kill_tree`](Self::send_kill_tree), is sent
    /// nothing (except on Linux, where that kill reached a member with no identity and no call has seen its exit: see
    /// below), and the call waits, as that kill's own wait would have, for each member the kill reached and identified
    /// that no wait has seen exit, and for the tree's drain where it proves the tree empty (a cgroup, a Job Object);
    /// and for the root only when that kill reached it. The exception on Linux: where something else has reaped the
    /// root, that member can no longer be looked for (on 6.9+ the root's pidfd still finds it: see below); where the
    /// root's handle cannot say whether it was reaped, or the pidfd's probe of the group fails, it cannot be looked for
    /// in that call, and a later one can succeed. The tree stays killed, and each such call is an
    /// [`Error::Unassessable`] saying that the member's exit was not seen and which of the two holds, with no `warn`. A
    /// call that comes while another thread's kill of the tree runs waits for that kill to settle; one that failed
    /// leaves the tree to this call. On Unix, on the `TreeWalk` mechanism, it also waits for the sends of another
    /// thread's [`terminate_tree`](Child::terminate_tree) or
    /// [`graceful_shutdown_tree`](Child::graceful_shutdown_tree), not for what they signalled to exit.
    ///
    /// On the `TreeWalk` mechanism `Ok` says nothing of a process the walk does not reach
    /// ([`Containment::TreeWalk`] lists them), unless the handle holds it from an earlier walk.
    ///
    /// On the `TreeWalk` mechanism, a process table that could not be read or trusted is an
    /// [`Error::Unassessable`] (or `Unsupported`): the descendants could not be found, so NOTHING
    /// was killed, the root included, and a retry can work. The members the handle holds are the
    /// exception once the handle sees the root exited: no walk reaches anything then, so they are
    /// killed by identity in that call. While it sees the root running, or cannot say, they are kept
    /// for the retry: its walk from the root reaches the ones still under it, and what they forked
    /// since, and its settlement kills by identity the ones reparented meanwhile. (`Drop`
    /// cannot retry, so it kills the held members and the root, and warns that its other
    /// descendants may be orphaned.)
    /// A root whose exit has begun (a zombie, a reaped root or one that no longer holds its pid
    /// included), or whose exit flag cannot be read, is `Unassessable` too: its children are reparented
    /// at its exit, so the walk says nothing of the tree. Members found are killed all the same; with
    /// none found nothing is killed, and a retry can read an unreadable flag. That holds while a
    /// [`graceful_shutdown_tree`](Child::graceful_shutdown_tree) runs on another thread too: its `SIGTERM`
    /// listing counts for that call's answer, not this one's. A tree already vouched for (by a graceful
    /// shutdown that answered `Ok`, or an earlier kill) stays so.
    ///
    /// On the `TreeWalk` mechanism (on macOS, only where the ppid walk runs instead of the fd
    /// marker), a walk that killed what it could and left members running is an
    /// [`Error::MembersLeft`] of every member, each an [`Error::MemberNotKilled`] naming it and why:
    /// its identity could not be read, or its kill was refused. A held member the walk could not read is named
    /// once if this call cannot kill it by identity either, and not at all if it can. The handle keeps the
    /// members the walk left, and those a [`terminate_tree`](Child::terminate_tree) or
    /// [`graceful_shutdown_tree`](Child::graceful_shutdown_tree) `SIGTERM` walk reached: a later
    /// `kill_tree`, or the
    /// drop, kills them again by identity. That holds whatever the later walk finds, a root that is gone
    /// included. Once a walk of this handle, a `terminate_tree`'s or a `stop::send_wm_close`'s included,
    /// met a process whose identity could not be read, every later `kill_tree` kills what it finds and is an error,
    /// [`Error::Unassessable`] where nothing else is left: whether that process, or what it started, still
    /// runs is unknown, and the drop warns. A walk that cannot be made kills
    /// nothing of its own (the root stays for a retry's walk of what is still under it), and over a
    /// root the handle sees running it keeps the members held and still answers the ones an earlier
    /// kill refused (above). Once those
    /// members are gone, a gone root is `Unassessable` on every later call, saying the members an earlier kill left are
    /// gone and the tree could not be walked: the tree cannot be vouched for again. A walk that left
    /// only the root is a `MembersLeft` of the root, and the walk saw the root running and what it
    /// forked meanwhile was never looked for, so the tree is unvouched in the same way: a later
    /// `kill_tree` over the gone root is `Unassessable`, and the drop warns.
    ///
    /// On the Unix process-group and session mechanisms this returns
    /// [`Error::Containment`] when a live member of the
    /// group refused the signal — a setuid binary in the tree is the ordinary cause. The
    /// tree is still running and this process cannot bring it down.
    ///
    /// **On Linux a process group's or session's kill can return `Ok` with a live refuser left running, where the host
    /// tells this process nothing of that member.** Two hosts do so: one whose `/proc` is mounted with `hidepid=2` or
    /// `hidepid=4`, which does not list another user's processes, or this user's non-dumpable ones, and one whose
    /// security policy (SELinux, for example) refuses this process both the member's `/proc/<pid>/stat` and its `getpgid`.
    /// Such a member is not named, not sent the kill again and not waited for. A
    /// [`CgroupV2`](crate::Containment::CgroupV2) kill reaches it. The root is never such a member: its own handle judges
    /// it. Such a member is reported, as an [`Error::Unassessable`], only where the listing shows nobody, the root is not
    /// in the group, and the group refused the kill and still refuses a signal, or whether it does cannot be told.
    /// Under `hidepid=1` alone a member is found by its number, and is killed, waited for or reported as any other.
    ///
    /// **Kernel requirement.** Under [`CgroupV2`](crate::Containment::CgroupV2) the kill needs
    /// the `cgroup.kill` fork-race fix: see [`Command::kill_on_drop`](crate::Command::kill_on_drop).
    /// Without it, `wait_tree` also waits for a child that escaped the kill.
    ///
    /// **A root `/proc` hides** under `CgroupV2` (when, see [`wait_tree`](Child::wait_tree)'s limit) is
    /// counted as reached by the kill: if it has left its leaf, the call waits until it exits. A caller
    /// that needs a deadline uses [`kill_tree_timeout`](Child::kill_tree_timeout); a
    /// [`kill`](Child::kill) from another thread reaches the root through its pidfd wherever this
    /// process may signal it. A live elevated front that hides is not counted reached: the call is
    /// [`ElevationErrorKind::Unkillable`](crate::error::ElevationErrorKind::Unkillable), as
    /// [`Command::contain`](crate::Command::contain) states for a front no kill is shown to have reached.
    /// A root whose place cannot be read for another reason is not waited for, and the call is
    /// [`Error::Unassessable`] naming it.
    ///
    /// **An elevated child behind a front** (see [`kill`](Child::kill)) is reached only through a
    /// cgroup that holds it, and nothing is signalled after its kill. Under any other mechanism, or
    /// once it has left the cgroup, this sends nothing and returns
    /// [`ElevationErrorKind::Unkillable`](crate::error::ElevationErrorKind::Unkillable).
    ///
    /// **macOS, a root the handle cannot vouch for.** If the root is `Unpinned` (launchd holds its
    /// zombie, see [`kill`](Child::kill)) or `Unknown`, nothing that names the tree by the root's
    /// number runs: no `killpg`, no walk from its pid, and no kill of the root. An fd marker still
    /// kills its marker holders, which are named by identity (an `Unpinned` root is an exited zombie
    /// and is left alone), and the call is
    /// [`Error::Unassessable`] saying what was skipped even when
    /// every holder was reached; a holder that could not be reached is that holder's error. Any other
    /// mechanism has nothing left to send, and the call returns `Unassessable` saying that nothing
    /// was sent and what was skipped.
    ///
    /// **On Linux 6.9+, a process group whose root is reaped, or whose root's handle cannot say,** is
    /// still named exactly by the root's pidfd, whoever reaped it: while the group has a member it is
    /// killed through the pidfd as usual, and each member's resend checks the group the same way
    /// first (below). A process listed by the group's number once the group has no member left is
    /// in another group that took the number, and is sent nothing. A root reaped elsewhere, or whose
    /// pid is unreadable, whose group has no member left has no tree left: nothing is sent, and the
    /// call is `Ok`.
    ///
    /// **A root reaped by something else.** A process group, and a macOS fd marker's group and
    /// walk, are named by the root's pid. If the root's own handle shows it was reaped by another
    /// reaper in the process, that pid may name another process: nothing is sent by it, and the call
    /// returns [`Error::Unassessable`] naming what it skipped. If the marker holders' sweep failed
    /// (below), it returns that sweep's error instead, such as [`Error::Containment`]. A root whose
    /// handle cannot say is answered the same way, except that on Linux the root itself is still signalled through its
    /// pidfd, which names it exactly, and the error says so: `kill_tree` kills it,
    /// [`terminate_tree`](Child::terminate_tree) sends it the `SIGTERM`, and
    /// [`graceful_shutdown_tree`](Child::graceful_shutdown_tree) sends the `SIGTERM`, then the kill if
    /// it is still running after the grace; on macOS it is answered as in the paragraph above. An fd
    /// marker still kills its marker holders, which are named by the pipe they hold, so no pid reuse
    /// redirects the kill.
    ///
    /// **After this handle's [`wait`](Child::wait).** The root is still a zombie of this handle, which
    /// pins its number: a process group, a session and a macOS fd marker's group are killed by that
    /// number as for a running root, on every platform. The root's children were reparented at its
    /// exit, so no walk runs from its pid: a tree walk's kill walks nothing from an exited root (it
    /// kills the members it finds, and is `Unassessable` when it finds none). A tree this handle already killed is sent
    /// nothing, as above. The zombie is consumed when the handle drops.
    ///
    /// **A reap after the look.** All of this is decided on one look at the root. A
    /// [`wait`](Child::wait) on another thread consumes nothing, so it cannot free the root's number.
    /// Only a reaper outside the handle can. A process group's signal goes through the root's
    /// pidfd with `PIDFD_SIGNAL_PROCESS_GROUP` (Linux 6.9+), which names the group exactly, whoever reaps
    /// the root, and a send through it that fails is the call's answer, never retried by the group's
    /// number, except one answered `EINVAL` (a kernel without the flag, or a filter on the sending
    /// thread): that send goes by the number, and nothing is kept for a later call. Each send by
    /// the group's number (the `killpg` below 6.9 and on macOS, and the leader's signal) checks the
    /// root again right before it. Each member's resend opens the member by its identity, then
    /// checks the root, which shows the listing named the root's group, then sends through the
    /// member's handle. Nothing goes out once a check fails: on 6.9+ the root's check asks the pidfd
    /// whether the group still has a member, and a probe that fails fails the check; elsewhere it
    /// asks the root's handle whether the root was reaped elsewhere. A reap by another reaper between
    /// such a check and its send is not seen, and the send then goes to a number another process may hold; a program with such a reaper should use
    /// [`CgroupV2`](crate::Containment::CgroupV2), whose kill names no pid. An fd marker's walk from
    /// the root's pid checks each process it signals by its identity.
    ///
    /// **`Ok` means every member the kill reached has exited**, and so has the root when the kill
    /// reached it: the call waits for them, with no deadline. A process group's root that moved itself
    /// to another group is not reached, and not waited for (see
    /// [`Containment::ProcessGroup`]). On macOS "exited" is a zombie or gone, not
    /// merely a fired exit edge, so [`ProcessId::is_alive`](crate::identity::ProcessId::is_alive) never reads
    /// `Alive` for a member afterwards. What it waits on is what its mechanism's
    /// kill reached: a member forked after the kill's listing is not seen. On macOS one already
    /// exiting at that listing may not be seen either; it needs no kill. On a cgroup leaf, a
    /// member another process moves across the leaf's boundary while the call runs is a stated
    /// limit, in both directions. A member found outside the leaf after the kill is taken to have
    /// left before it, so one moved out after the kill reached it is not waited for, though it was
    /// sent `SIGKILL`. A process moved into the leaf after the kill is waited for until it exits,
    /// though it was not killed, as the drop's wait is (see
    /// [`kill_on_drop`](crate::Command::kill_on_drop)). On Linux below 6.9 a
    /// member that was killed and reaped, and whose pid was taken again within its own start tick, is
    /// waited for in its successor's place (a documented limit of the by-identity open there).
    /// A member with no identity (below 6.9, one whose `/proc` record is refused, as under `hidepid=1`; from 6.9, one whose
    /// pidfd cannot tell it) is waited for by its number in the tree's group. If another process of the group has taken the
    /// number, the call waits for that one; a member moved to another group after the kill is not waited for; and if
    /// something else reaped the root, the exit of a member that still runs cannot be observed. Until a call has seen
    /// it exit, a later `kill_tree` or `kill_tree_timeout` kills the group again to find such a member.
    /// A member whose exit cannot be observed (its identity cannot be read, or it cannot be opened or
    /// looked at) is an [`Error::Unassessable`] naming it, returned
    /// once the others have been waited for. In a cgroup or a Job Object there is one exception, for a member whose
    /// identity the kill had read: a later open that shows only that some process holds its pid, and not which one (on
    /// Windows the holder refuses even a query; on Linux below 6.9 `/proc` hides it, as under `hidepid`), is an error
    /// only when the tree is not seen to drain. The drain shows that no member is left to run.
    /// [`send_kill_tree`](Child::send_kill_tree) is the call that only sends. A caller that cannot wait without a bound
    /// uses [`kill_tree_timeout`](Child::kill_tree_timeout).
    ///
    /// **What a kill could not observe stays with this handle**, in a cgroup or a Job Object, though the tree drains. A
    /// member that hid from the kill's listing on, or a listing that failed, is the same error in every later
    /// `kill_tree`: nothing is left to look for it by. In a cgroup, a member the kill listed, or the root, whose place
    /// could not be read once the kill landed is looked for once more by each later call. One found in the cgroup is
    /// waited for, one that has exited is settled, and one whose place still cannot be read is the error again. One
    /// found outside the cgroup by then may have left it before the kill or after, so while it runs it is an
    /// [`Error::Unassessable`] too, saying that whether the kill reached it is not known. For the root,
    /// [`kill`](Child::kill) is the way out: it ends the root through its own handle, which settles it.
    /// [`wait_tree`](Child::wait_tree) answers by the drain, whatever a kill could not observe.
    ///
    /// **After [`send_kill_tree`](Child::send_kill_tree)** in a cgroup or a Job Object, `Ok` is the drain's and the
    /// root's alone: that call named no member to wait for. In a cgroup below Linux 6.19 the drain can come before a
    /// member's exit is reported, so `is_alive` can briefly read `Alive` for that member.
    ///
    /// **A member whose pid's holder is hidden**, as above, has only the drain to show its exit, so `Ok` can come
    /// before that exit is reported, or, in a cgroup, over a member that was moved out since and may run. In a cgroup this
    /// is below Linux 6.9 alone: from there a pidfd tells whose the pid
    /// is. In a Job Object it is a member that refuses every query after the kill's listing until its exit is over: once
    /// the Job's list is empty the call cannot see it (the limit stated at [`wait_tree`](Child::wait_tree)).
    pub fn kill_tree(&self) -> Result<(), Error> {
        self.require_contained()?;
        self.kill_tree_after("kill_tree", None, None, RootSeen::MayRun)
            .wait(None)
    }

    /// [`kill_tree`](Self::kill_tree) in which the wait for what the kill reached (each member, the root and the
    /// tree's own drain) ends by `timeout` from the call's start. A `timeout` too large for the clock is no bound, as
    /// for [`wait_tree_timeout`](Child::wait_tree_timeout).
    ///
    /// **The kill is always sent.** `Duration::ZERO` sends it and looks once at each member, the root and the drain.
    /// The timeout does not cut the send, so the call can outlast it. That includes waiting for a kill of this tree
    /// that another call is sending: that kill may fail and leave the send to this call. On Unix, on the `TreeWalk`
    /// mechanism, it includes another call's cooperative stop of the tree, while that sends.
    ///
    /// **`Ok` promises what `kill_tree`'s `Ok` does.**
    ///
    /// **When the timeout runs out the answer is [`Error::TimedOut`]**: `members` are the members the kill reached,
    /// and the root when the kill reached it and it has an identity, that were running at their final look. A
    /// mechanism that names no member (a cgroup's or a Job Object's drain edge) leaves it empty when only the tree's
    /// drain was not seen, and `detail` says so; a member or root with no identity is named in `detail` by its pid, so
    /// it can be empty for that too. `source` holds the kill's other failures.
    ///
    /// **What was not seen to exit stays with this handle**, as after
    /// [`graceful_shutdown_tree_timeout`](Child::graceful_shutdown_tree_timeout). A later `kill_tree` or
    /// `kill_tree_timeout` waits for the named members again. An armed drop waits for a root the kill reached and,
    /// under [`CgroupV2`](crate::Containment::CgroupV2), for the tree's leaf to drain, but for no other named member
    /// (see [`Command::kill_on_drop`](crate::Command::kill_on_drop)).
    pub fn kill_tree_timeout(&self, timeout: std::time::Duration) -> Result<(), Error> {
        self.require_contained()?;
        // Taken before the sweep, which the timeout covers too.
        let deadline = crate::stop::Deadline::real(timeout);
        self.kill_tree_after("kill_tree_timeout", None, None, RootSeen::MayRun)
            .wait(deadline)
    }

    /// [`kill_tree`](Self::kill_tree) that sends and does not wait: the tree is killed, and the call
    /// returns once the kill is sent, with the same errors for a kill that could not be sent. `Ok`
    /// says every member was reached, not that any has exited. A process group's kill is sent, then
    /// the group is listed for each member's resend: a listing that is refused or fails is an `Err`,
    /// though the group's `SIGKILL` may have gone out (the error's detail says what it reached). A caller that needs the members gone
    /// uses [`kill_tree`](Self::kill_tree), or [`wait_tree`](Child::wait_tree) after a send-only
    /// kill, which waits for the tree's drain and the root's exit report (on Windows, for each job
    /// member a system process snapshot still names; the limits are stated at
    /// [`wait_tree`](Child::wait_tree)). A tree this handle already killed is sent nothing, and the call is `Ok`, also
    /// where a [`kill_tree`](Self::kill_tree) of it answers that a member's exit can no longer be observed, or could not
    /// be looked for in that call.
    pub fn send_kill_tree(&self) -> Result<(), Error> {
        self.require_contained()?;
        self.send_kill_tree_after("send_kill_tree", None)
    }

    /// [`kill_tree`](Self::kill_tree) for the operation `op`, as a step of it that already sent
    /// `earlier`, so an error never claims the whole operation sent nothing. `op` names the call in
    /// what it reports. The [`Swept`] has the answer and the wait for what the kill reached: a caller that waits
    /// [`wait`](Swept::wait)s, and one that sends alone takes the [`answer`](Swept::answer). The caller has
    /// checked that the tree is contained ([`require_contained`](Self::require_contained)).
    ///
    /// `call`: the `graceful_shutdown_tree` call this is the sweep of, whose own `SIGTERM` walks it may stand on
    /// ([`TreeKilled::settle`](crate::containment::dispatch::TreeKilled::settle)); `None` for every
    /// other caller.
    pub(crate) fn kill_tree_after(
        &self,
        op: &'static str,
        earlier: Option<&str>,
        call: Option<&WalkToken>,
        seen: RootSeen,
    ) -> Swept<'_> {
        self.sweep(op, earlier, call, seen, KillTree::Waiting)
    }

    /// [`kill_tree_after`](Self::kill_tree_after) for a caller that sends and does not wait: the tree
    /// is killed without reading its members first, and the answer is what the kill left.
    pub(crate) fn send_kill_tree_after(&self, op: &'static str, earlier: Option<&str>) -> Result<(), Error> {
        self.sweep(op, earlier, None, RootSeen::MayRun, KillTree::SendOnly)
            .answer()
    }

    /// What places this child against its tree's kill: the tree, on Unix. A Job Object (Windows) has
    /// none to give: a process cannot leave its job.
    fn reach(&self) -> Option<&dyn Reach> {
        #[cfg(unix)]
        return Some(&self.tree);
        #[cfg(not(unix))]
        None
    }

    /// Records in the tree what a drain of it showed of the root
    /// ([`Tree::drained`](crate::containment::Tree::drained)), as the drain edge reads it
    /// ([`DrainEdge::showed_root`](crate::containment::drain_edge::DrainEdge::showed_root)). Every caller
    /// that sees a drain calls this and then reads
    /// [`Tree::root_ended`](crate::containment::Tree::root_ended). A failed read records nothing, so the
    /// next caller reads again; a root already recorded ended is not read.
    pub(crate) fn record_drain(&self) -> Result<(), Error> {
        if self.tree.root_ended() {
            return Ok(());
        }
        let Some(edge) = self.tree.drain_edge() else {
            debug_assert!(false, "a drain was seen on a tree with no drain edge");
            return Ok(());
        };
        self.tree.drained(edge.showed_root(&self.proc)?);
        Ok(())
    }

    /// Whether launchd holds the root's zombie now (macOS; `false` elsewhere, where the state is not
    /// read).
    fn root_is_unpinned(&self) -> bool {
        #[cfg(target_os = "macos")]
        return matches!(self.proc.state(), crate::signal::RootState::Unpinned);
        #[cfg(not(target_os = "macos"))]
        false
    }

    /// The sweep behind both: the rule, then the tree's one kill ([`Tree::kill`](crate::containment::Tree::kill)),
    /// which ends the root with the rest. The root is waited for through this handle when the tree's record says
    /// it ended ([`Tree::root_ended`](crate::containment::Tree::root_ended)), unless its exit was seen before the
    /// kill, or launchd adopted it during the sweep: that zombie is not this process's to wait on.
    #[cfg_attr(not(unix), allow(unused_variables, reason = "only a Unix skip words its call"))]
    fn sweep(
        &self,
        op: &'static str,
        earlier: Option<&str>,
        walk: Option<&WalkToken>,
        seen: RootSeen,
        kind: KillTree,
    ) -> Swept<'_> {
        debug_assert!(
            self.require_contained().is_ok(),
            "{op}: a sweep of a tree that is not contained"
        );
        let reach = self.reach();
        let kernel = self.proc.kernel();
        // The rule decides once, before the tree is killed: a front that may not be signalled is
        // refused whatever the root's number names, and its tree is not killed.
        let gated = self.proc.kill_contained(reach, seen, |need| {
            // A walk from the root follows unless the root has exited: the operation or the rule saw it, or one look
            // does, with no wait and no reap. A look that cannot say leaves the walk to follow.
            let walk_follows = || {
                need != KillNeed::Exited
                    && match self
                        .proc
                        .exited_by(crate::wait::deadline_from(std::time::Duration::ZERO))
                    {
                        Ok(exited) => !exited,
                        Err(look) => {
                            log::debug!(
                                "{op}: the root (pid {pid}) could not be looked at before its tree's kill, so a walk \
                                 from it is taken to follow: {report}",
                                pid = self.pid(),
                                report = crate::error::Report(&look)
                            );
                            true
                        }
                    }
            };
            let call = Call {
                walk,
                walk_follows: &walk_follows,
            };
            let root = self.proc.hold_for_kill(self.pid(), need);
            self.tree.kill(Some(&root), call, kind)
        });
        match gated {
            Gated::Refused(refusal) => Swept::unwaited(op, Err(refusal), kernel),
            // Nothing is sent after a front's cgroup kill, and nothing waits for the front: the rule read
            // after it whether the kill may be said to have reached it.
            Gated::FrontInCgroup { killed, reached, wait } => {
                let answer = reached.map_err(|unreached| unreached.into_refusal(killed.err()));
                Swept::new(op, answer, wait.in_group_of(self.proc.hold(self.pid())))
            }
            Gated::Killed(
                need,
                TreeKilledNow {
                    answer,
                    wait,
                    #[cfg(unix)]
                    skipped,
                    // A tree call's walk can follow, so it orphans nothing.
                    unwalked: _,
                },
            ) => {
                // The kill words nothing: what it skipped is this call's to word.
                #[cfg(unix)]
                let answer = match skipped {
                    Some(skipped) => self
                        .skip_call(op, crate::signal::Sig::Kill, earlier)
                        .word(answer, *skipped),
                    None => answer,
                };
                // Read after the sweep, which can be long: a root orphaned meanwhile is a zombie launchd holds.
                let waited = need != KillNeed::Exited && self.tree.root_ended() && !self.root_is_unpinned();
                let wait = wait.in_group_of(self.proc.hold(self.pid()));
                Swept::new(
                    op,
                    answer,
                    wait.with_root(self.proc.os_process(), self.pid(), self.id, waited),
                )
            }
        }
    }

    /// Runs the child's stop action ([`Command::graceful_stop`](crate::Command::graceful_stop);
    /// [`stop::default`](crate::stop::default) when none was set) on the contained tree, to ask the
    /// group to stop. The action is given a [`StopTarget`](crate::StopTarget) that
    /// [covers the tree](crate::StopTarget::covers_tree), and what the call answers is what the action
    /// answers. By default that is `SIGTERM` via `killpg`/cgroup, or `CTRL_BREAK` to the job/console
    /// group. **Signal-only:** does not wait for the members to exit, and does not reap. Requires an
    /// actionable containment mechanism (errors `Unsupported` otherwise). Cooperative best-effort: on the
    /// `TreeWalk` mechanism, [`Containment::TreeWalk`] says what the signal reaches, and what the call
    /// answers for a process the walk cannot read.
    ///
    /// **Linux [`CgroupV2`](Containment::CgroupV2): the call waits for the freeze.** The default freezes the
    /// tree for its send, and blocks the calling thread, with no bound, until every member is frozen. A
    /// member in a wait the kernel does not interrupt (such as a FUSE request its own tree serves) holds the
    /// call until that wait ends; [`terminate_tree_timeout`](Child::terminate_tree_timeout) bounds it. What
    /// else the freeze cannot do (the calling process in the tree, the calling process ending while it holds
    /// the freeze, another program writing the leaf's `cgroup.freeze`, credentials that changed after the
    /// spawn, a thaw the kernel refuses) is listed under "When the freeze cannot do its job" in
    /// `stop::send_signal`.
    ///
    /// What the rest of this documentation says of "the signal" is what the default action does, and
    /// what `stop::send_signal` does on a tree target with its signal. An
    /// action of the caller's own answers as it chooses: the call does nothing else.
    ///
    /// **What a failure says of the send.** The error is a [`StopError`](crate::stop::StopError): the
    /// [`Error`] the action answered, and its
    /// [`outcome`](crate::stop::StopError::outcome), how the action's last prepared send went
    /// ([`SendOutcome`](crate::stop::SendOutcome)):
    /// - [`Sent`](crate::stop::SendOutcome::Sent): the signal went out to at least one process, whatever the error says of what a check after it found;
    /// - [`NotSent`](crate::stop::SendOutcome::NotSent): nothing was sent; the error says why;
    /// - [`NotYet`](crate::stop::SendOutcome::NotYet): nothing was sent because the child's console was not set up yet; asking again can succeed (Windows proxy only);
    /// - [`Unknown`](crate::stop::SendOutcome::Unknown): whether it went out cannot be told, as for an action that made no prepared send and failed.
    ///
    /// **Windows: what the default signals.** For a root that leads its group on this process's console
    /// (see [`stop::default`](crate::stop::default)), `CTRL_BREAK` is delivered to the root's **process
    /// group**, not to the tree. A nested contained descendant that leads its own group never receives it,
    /// so from THIS handle only [`kill_tree`](Child::kill_tree) reaches every member. For a root created
    /// outside this process's console the default sends it through the proxy
    /// (`stop::send_console_event_via_proxy`), which reaches every process on the root's console, a nested
    /// contained descendant included, and no descendant that has a console of its own or was started
    /// detached. The layers the group signal skips are not beyond a polite shutdown, though: the holder of
    /// a nested descendant's own `Child` can drain it with [`terminate`](Child::terminate) or
    /// [`graceful_shutdown`](Child::graceful_shutdown) before this root is torn down.
    ///
    /// **A root that cannot be sent the event is refused:** the refusals, and the remedy each error
    /// names, are those of [`stop::default`](crate::stop::default), with nothing sent and the tree
    /// running. [`kill_tree`](Child::kill_tree) ends it. A direct send's success does not prove delivery:
    /// see [`terminate`](Child::terminate).
    ///
    /// **What an error of the default says on Windows.** As for [`terminate`](Child::terminate). One more
    /// [`Error::Unassessable`] says the opposite of the proxy's: a root
    /// the default sends through the proxy had exited when the call looked, and nothing was sent (the proxy
    /// cannot name a member that outlived the root), with no proxy started. The variant alone cannot tell
    /// the two apart; the [`outcome`](crate::stop::StopError::outcome) does ([`NotSent`](crate::stop::SendOutcome::NotSent)
    /// here, [`Unknown`](crate::stop::SendOutcome::Unknown) for the proxy's). A caller that only wants the tree
    /// gone calls [`kill_tree`](Child::kill_tree) after any error.
    ///
    /// **`Containment::TreeWalk`, and macOS `Containment::FdMarker`:** `Err` can mean that at least one
    /// known or suspected tree member could not be assessed or signalled this call; every other one was
    /// signalled all the same. The tree may still be partially alive after such an `Err`. This is a real,
    /// expected outcome on a real host (e.g. a member that `exec`s a setuid binary becomes
    /// unqueryable), not a bug to route around by ignoring the `Result`.
    ///
    /// On the Unix process-group and session mechanisms this returns
    /// [`Error::Containment`] when a live member of the
    /// group refused the signal — a setuid binary in the tree is the ordinary cause. The
    /// tree is still running and this process cannot bring it down.
    ///
    /// In a cgroup v2 leaf, a listed member that got no `SIGTERM` makes this
    /// [`Error::Containment`] if its send failed, else
    /// [`Error::Unassessable`] (it could not be pinned or shown to
    /// be in the leaf: a `hidepid`-hidden member of another user before Linux 6.13 or without a
    /// readable leaf id, or a member listed as pid `0` in an unseen pid namespace). The error names the
    /// leaf and pids. A cgroup under the leaf that could not be listed makes the call an error too, as its
    /// members may have got none. [`kill_tree`](Child::kill_tree) still reaches them.
    ///
    /// See [`kill_tree`](Child::kill_tree)'s doc for three things that also apply here: a
    /// process group's member that a Linux host tells nothing of, a root reaped by something else, and a reap between a
    /// check and its send, which may send the `SIGTERM` to a number another process holds.
    ///
    /// **macOS, a root the handle cannot vouch for.** If the root is `Unpinned` (launchd holds its
    /// zombie, see [`kill`](Child::kill)) or `Unknown`, nothing that names the tree by the root's
    /// number runs: no `killpg`, no walk from its pid. An fd marker still signals its marker holders,
    /// which are named by identity (an `Unpinned` root is left alone), and the call is `Ok` only if
    /// every holder was reached. Any other mechanism has nothing left to send, and the call returns
    /// [`Error::Unassessable`] saying that nothing was sent and what
    /// was skipped.
    ///
    /// **Linux, a root whose handle cannot say whether it was reaped.** On 6.9+ a process group
    /// that still has a member is signalled as usual through the root's pidfd, and the call is
    /// `Ok`. Otherwise the root is sent the `SIGTERM` through its pidfd, which names it exactly,
    /// nothing goes out by its number, and the call returns
    /// [`Error::Unassessable`], saying so.
    ///
    /// **`TreeWalk`: a root whose exit has begun** (reaped, a zombie, or still exiting), or whose exit
    /// flag cannot be read, and whose walk finds no member, is
    /// [`Error::Unassessable`] with nothing sent: its children were
    /// reparented at its exit, so the walk says nothing of the tree. A walk that finds members signals
    /// them and is `Ok`, but the handle does not take them for the whole tree. The handle holds the
    /// members the walk reached, and a later [`kill_tree`](Child::kill_tree) or the drop kills them by
    /// identity. On Unix a tree this handle already killed is sent nothing, and the call is `Ok`, whether or not
    /// its root has exited; a call that comes while another thread's kill or stop of the tree is sending waits
    /// for those sends first.
    ///
    /// See [`terminate_tree_timeout`](Child::terminate_tree_timeout) to bound the waits.
    ///
    /// # Panics
    ///
    /// On Windows: see [`stop::default`](crate::stop::default#panics).
    pub fn terminate_tree(&self) -> Result<(), crate::stop::StopError> {
        graceful::shutdown::run_ready(graceful::shutdown::terminate_tree(
            &graceful::shutdown::BlockingDriver(self),
            None,
        ))
    }

    /// [`terminate_tree`](Child::terminate_tree), with a bound on the waits cosca makes for the stop action: they
    /// end by `timeout` from the call's start. What [`terminate_timeout`](Child::terminate_timeout) says of the
    /// bound (which waits it covers, and what is not covered), of `wait_exit` and of the answers when the
    /// console-event proxy has not answered by then, or the timeout was past before it would be started, holds
    /// here. A Linux cgroup tree that has not frozen by then is sent nothing: the default's answer is
    /// [`Error::TimedOut`], with outcome [`NotSent`](crate::stop::SendOutcome::NotSent).
    ///
    /// On Unix, the timeout does not cut the wait for what another call is sending to a `TreeWalk` tree. That wait
    /// ends once those sends are made, not once anything exits. The stop is then sent whatever time is left, so the
    /// call can outlast the timeout.
    ///
    /// # Panics
    ///
    /// On Windows: see [`stop::default`](crate::stop::default#panics).
    pub fn terminate_tree_timeout(&self, timeout: std::time::Duration) -> Result<(), crate::stop::StopError> {
        graceful::shutdown::run_ready(graceful::shutdown::terminate_tree(
            &graceful::shutdown::BlockingDriver(self),
            crate::stop::Deadline::real(timeout),
        ))
    }

    /// A tree call on this child's tree that skipped what the root's number names ([`SkipCall`](crate::containment::SkipCall)).
    #[cfg(unix)]
    pub(crate) fn skip_call<'a>(
        &self,
        op: &'a str,
        signal: crate::signal::Sig,
        earlier: Option<&'a str>,
    ) -> crate::containment::SkipCall<'a> {
        crate::containment::SkipCall {
            op,
            pid: self.pid(),
            signal,
            earlier,
        }
    }

    /// Take the parent's write end of the child's stdin pipe, if configured.
    pub fn stdin(&mut self) -> Option<PipeWriter> {
        self.fd_write_end(Fd::STDIN)
    }

    /// Take the parent's read end of the child's stdout pipe, if configured.
    pub fn stdout(&mut self) -> Option<PipeReader> {
        take_reader(&mut self.pipes, Fd::STDOUT)
    }

    /// Take the parent's read end of the child's stderr pipe, if configured.
    pub fn stderr(&mut self) -> Option<PipeReader> {
        take_reader(&mut self.pipes, Fd::STDERR)
    }

    /// Take the parent's write end of a pipe configured for `fd` (child reads).
    /// Returns `None` if `fd` was not configured as a pipe, or the write end has
    /// already been taken.
    pub fn fd_write_end(&mut self, fd: Fd) -> Option<PipeWriter> {
        match self.pipes.remove(&fd) {
            Some(ParentEnd::Writer(w)) => Some(w),
            other => {
                if let Some(e) = other {
                    self.pipes.insert(fd, e);
                }
                None
            }
        }
    }

    /// Take the parent's read end of a pipe configured for `fd` (child writes).
    /// Returns `None` if `fd` was not configured as a pipe, or the read end has
    /// already been taken.
    pub fn fd_read_end(&mut self, fd: Fd) -> Option<PipeReader> {
        take_reader(&mut self.pipes, fd)
    }

    /// Consume the handle without killing or waiting for the child (opt out of
    /// kill-on-drop). The handle's end reaps an exited child (on macOS only one this handle's `wait`
    /// saw); one that still runs is left, and becomes a zombie once it exits, since cosca starts no
    /// reaper. Also disarms the containment resource, so its own `Drop` never kills the
    /// tree itself — though after a kill on this handle its `Drop` can still wait for that kill's
    /// drain before giving up the leaf. When it waits, and what it leaves behind, is stated on
    /// [`Command::kill_on_drop`](crate::Command::kill_on_drop).
    ///
    /// `Ok` promises that cosca no longer kills the tree: not this handle's drop, and not the
    /// containment resource's close. It makes no promise about a job the caller's own process runs
    /// in (see `breakaway_from_job()`).
    ///
    /// # Errors
    ///
    /// On Windows, the refusal of the OS to clear `KILL_ON_JOB_CLOSE` on the child's Job Object
    /// ([`Error::Io`], with the Win32 code). The disarm comes first, so nothing was consumed: the
    /// child comes back with the error, still armed, and dropping it kills the tree. Retry
    /// `detach`, keep the handle, or kill the tree on purpose. No other platform's disarm can fail.
    /// A child that `kill_on_drop(false)` already disarmed is `Ok` without asking the OS.
    #[allow(
        clippy::result_large_err,
        reason = "the child is handed back untouched for the caller to deal with"
    )]
    pub fn detach(mut self) -> Result<(), (Child, Error)> {
        match self.disarm() {
            Ok(()) => Ok(()),
            Err(refusal) => Err((self, refusal)),
        }
    }

    /// [`detach`](Self::detach) in place: the disarm, which leaves the handle armed if it is refused.
    pub(crate) fn disarm(&mut self) -> Result<(), Error> {
        if !self.kill_on_drop {
            return Ok(());
        }
        self.tree.disarm().map_err(Error::Io)?;
        self.kill_on_drop = false;
        Ok(())
    }

    /// Feed `input` to stdin (if piped) and capture stdout/stderr (if piped),
    /// serving all streams together to avoid deadlock. Returns the full
    /// `Output` and exit status.
    ///
    /// A child that stops reading stdin ends the input; it is not an error. A stream's failure is
    /// returned after the child has been waited for. A failure of the pump loop, which waits for the
    /// streams, is returned at once: the pipes are closed, and the exit is not waited for. When more
    /// than one of the wait, the pump loop and the streams fails, the first (in that order, then stdout,
    /// stderr, stdin) is the error, as it is. Each later one names its stream (`pump`, `stdout`,
    /// `stderr` or `stdin`) and joins the error as a peer (`Error::with_peers_or_warn`).
    ///
    /// `input` of `Some` for a child whose stdin is not piped, or was already taken, is an
    /// [`Error::Io`] of kind `InvalidInput`; no pipe is taken then.
    ///
    /// The streams are served by one loop on the calling thread (`poll` on Unix, overlapped I/O on
    /// Windows), so no thread is started after the child is. As with
    /// [`std::process::Command::output`], a grandchild that inherits a pipe
    /// and holds it open keeps `communicate` waiting, whether or not the child has exited.
    /// [`communicate_timeout`](Child::communicate_timeout) bounds the wait.
    ///
    /// On Windows each write of the input is sized to the room in the pipe, or is 1 byte when there is none,
    /// so that a deadline never cuts a write the child has read part of. A child that reads its stdin in
    /// blocks of 64 KiB or more gets about every other read as 1 byte, and lower throughput (about 40% lower
    /// in one measurement).
    pub fn communicate(&mut self, input: Option<&[u8]>) -> Result<crate::Output, Error> {
        pump::communicate(self, input, None).map(crate::CommunicateOutcome::without_deadline)
    }

    /// [`communicate`](Child::communicate) that ends by `timeout`. One deadline, counted from the call's start,
    /// covers the pipes and the wait for the exit. A `timeout` too large for the clock is no deadline.
    ///
    /// [`Finished`](crate::CommunicateOutcome::Finished) needs both: every pipe at its end, and the child
    /// exited. So a child that closed its pipes and runs on times out, and so does one that exited while a
    /// grandchild holds a pipe open ([`try_wait`](Child::try_wait) has its status).
    ///
    /// [`TimedOut`](crate::CommunicateOutcome::TimedOut) is a value, not an error, and holds what came until
    /// then. **The child keeps running**: nothing is killed and no pipe is closed. The pipes still open stay
    /// with this handle, so a next call, or [`stdout`](Child::stdout) and its like, goes on where this one
    /// stopped. A next call takes the rest of the input, `&input[written..]`, while
    /// [`stdin_open`](crate::PartialOutput::stdin_open) says so, and `None` after that; `None` while stdin is
    /// open closes it, which ends the input there.
    ///
    /// A zero `timeout` is one poll: each stream is served once, with one read of up to 64 KiB from each
    /// output and one write of the input, and nothing is waited for. A stream's end is found by a poll after
    /// the one that took its last bytes, so a child that has exited with output still in its pipes is
    /// `TimedOut` until a call has read the pipes to their end: a caller that polls with zero repeats until
    /// `Finished`.
    ///
    /// Errors are those of `communicate`. When a stream has failed by the time the deadline passes, the
    /// error is [`Error::Communicate`]: its `partial` is what the call moved, as `TimedOut`'s is, the pipes
    /// still open stay with this handle, and a next call goes on from there as after `TimedOut`.
    ///
    /// # Example
    ///
    /// The output of a program that gets three seconds, and is killed with its tree if it takes longer:
    ///
    /// ```no_run
    /// use std::time::Duration;
    /// use cosca::{CommunicateOutcome, Stdio};
    ///
    /// # fn main() -> Result<(), cosca::error::Error> {
    /// let mut command = cosca::run(["git", "status"]);
    /// command.contain().stdout(Stdio::pipe())?;
    /// let mut child = command.spawn()?;
    /// match child.communicate_timeout(None, Duration::from_secs(3))? {
    ///     CommunicateOutcome::Finished(output) => println!("{} bytes", output.stdout.len()),
    ///     CommunicateOutcome::TimedOut(_) => drop(child), // kills the tree
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn communicate_timeout(
        &mut self,
        input: Option<&[u8]>,
        timeout: std::time::Duration,
    ) -> Result<crate::CommunicateOutcome, Error> {
        pump::communicate(self, input, crate::wait::deadline_from(timeout))
    }

    pub(crate) fn take_stdin_writer(&mut self) -> Option<PipeWriter> {
        self.stdin()
    }

    pub(crate) fn take_reader(&mut self, fd: Fd) -> Option<PipeReader> {
        take_reader(&mut self.pipes, fd)
    }

    /// Test-only: whether this child is inside the crate's Job Object (`IsProcessInJob`
    /// against the held handle, not "any job"). `pub` so integration tests can call it.
    #[cfg(windows)]
    pub fn test_job_handle_contains_self(&self) -> bool {
        self.test_job_handle_contains(self.pid())
    }

    /// Test-only: [`test_job_handle_contains_self`](Self::test_job_handle_contains_self) for any
    /// `pid`, e.g. a descendant. `false` if the child is not job-contained or `pid` cannot be
    /// opened.
    #[cfg(windows)]
    pub fn test_job_handle_contains(&self, pid: u32) -> bool {
        self.tree.job_contains_for_test(pid)
    }

    /// Test-only: the marker pipe's kernel identity, for tests that must sweep this tree.
    #[cfg(all(test, target_os = "macos"))]
    #[allow(
        dead_code,
        reason = "awaits a unit-test consumer; not visible to integration tests (pub(crate))"
    )]
    pub(crate) fn test_marker_handle(&self) -> Option<u64> {
        self.tree.marker_handle_for_test()
    }

    /// Test-only: the fd-marker descriptor's number in the child, so this crate's OWN
    /// integration tests (`tests/*.rs`, which cannot name a `pub(crate)` item) can be TOLD the
    /// exact number rather than inferring it from ambient process state. A prior version of
    /// `tests/macos_fdmarker.rs` had a testbin mode scan its own open fds for "the one nobody
    /// explains" — passing locally but flaky on CI, where the runner hands the process extra
    /// inherited descriptors the scan could not tell apart from the marker (#59). This is the
    /// crate's own bookkeeping, not a guess: `None` if the child is not contained by an fd marker.
    /// `#[doc(hidden)]`: not public API, present only for this crate's own `tests/` binaries.
    #[doc(hidden)]
    #[cfg(target_os = "macos")]
    pub fn test_fdmarker_fd(&self) -> Option<i32> {
        self.tree.marker_fd_for_test()
    }

    /// Test-only: force the FdMarker mechanism's process-group id, so a test can drive
    /// `containment::unix::signal_group`'s real `pgid <= 0` guard — a real,
    /// privilege-free `Error::Unassessable { source: None, .. }` outcome, not a synthetic
    /// `Error` value — through this crate's own public `kill_tree`/`terminate_tree`/`Drop`
    /// path below. Exists because a live cross-uid
    /// refuser (the `Error::Containment` scenario) needs real root to construct at all — see
    /// `tests/group_teardown_setuid.rs`'s own module docs for why that is not reliably
    /// provisionable on macOS (SIP) — and because calling `Marker::hard_kill`/`terminate`
    /// directly, the way `fdmarker_tests.rs` otherwise does, bypasses the tree's dispatch to
    /// its marker mechanism entirely: exactly where an earlier version of this fix
    /// laundered `Error::Containment` into `Error::Io` without any test noticing.
    ///
    /// Panics if the child is not contained by an fd marker — a misuse of this seam by the caller,
    /// not a case to silently no-op past.
    #[cfg(all(test, target_os = "macos"))]
    pub(crate) fn test_force_fdmarker_pgid(&mut self, pgid: i32) {
        self.tree.force_marker_pgid_for_test(pgid);
    }

    /// The root a `TreeWalk` attachment walks from.
    #[cfg(all(test, unix))]
    pub(crate) fn test_treewalk_root(&self) -> Option<ProcessId> {
        self.tree.walk_root_for_test()
    }

    /// The root an fd marker's ppid-walk channel starts from.
    #[cfg(all(test, target_os = "macos"))]
    pub(crate) fn test_marker_root(&self) -> Option<ProcessId> {
        self.tree.marker_root_for_test()
    }
}

/// With `kill_on_drop` set (the default), hard-kills the contained tree, then kills and reaps the
/// root. See [`Command::kill_on_drop`](crate::Command::kill_on_drop) for the rest.
///
/// The drop is where the root is reaped, armed or not, and a root that still runs is left. On
/// Linux a root that has exited without a [`wait`](Child::wait) is reaped too. On macOS the
/// consume is by the root's number, so the handle consumes only an exit its own wait saw: an armed
/// drop's teardown waits, so it consumes such a root too, and a disarmed drop leaves it (see
/// [`Command::kill_on_drop`](crate::Command::kill_on_drop)). A root a foreign reaper took leaves
/// the drop's kills named by its number skipped, with a warn; see
/// [`Command::kill_on_drop`](crate::Command::kill_on_drop). On Linux 6.9+ a process group is decided
/// by the root's pidfd instead: killed while it has a member left. A tree walk proves its root
/// before it walks, so a reaped root, or one its handle cannot vouch for, walks as usual (on Linux).
///
/// An elevated child behind a front (see [`Child::kill`]) gets no signal of its own while it runs.
/// In a cgroup that holds it, the tree's kill ends it and the drop reaps it. Otherwise, or when
/// that kill fails, the drop tears its leaf down all the same, which kills what the leaf holds and
/// waits for it, and then looks at the front: one that has exited is reaped, and so is one the leaf
/// held, whose place shows it dying, which is waited for. One the leaf did not hold, which is
/// running, is left running and unreaped, with a warning.
impl Drop for Child {
    fn drop(&mut self) {
        if self.kill_on_drop {
            self.tear_down_dropped();
        }
    }
}

/// The child's process handle, to wait on, query or duplicate.
///
/// It has every access right, except for a child started through a UAC prompt: that handle has only
/// the access Windows granted.
///
/// The child stays cosca's. A wait on the handle takes nothing from [`wait`](Child::wait), which
/// still reads the exit status, and the drop still tears the child down as
/// [`kill_on_drop`](Command::kill_on_drop) says. To put a child in a job of your own
/// ([`Job::assign`](crate::Job::assign)), take the handle from its [`SuspendedChild`]: a job holds
/// none of the descendants a running child already has.
#[cfg(windows)]
impl std::os::windows::io::AsHandle for Child {
    fn as_handle(&self) -> std::os::windows::io::BorrowedHandle<'_> {
        self.proc.os_handle()
    }
}

fn take_reader(pipes: &mut BTreeMap<Fd, ParentEnd>, fd: Fd) -> Option<PipeReader> {
    match pipes.remove(&fd) {
        Some(ParentEnd::Reader(r)) => Some(r),
        other => {
            if let Some(e) = other {
                pipes.insert(fd, e);
            }
            None
        }
    }
}

impl Command {
    /// Spawn the configured command.
    ///
    /// # Unix
    ///
    /// The child starts with `SIGPIPE` at its default, as std's does. A binary built with nightly
    /// `-Zon-broken-pipe=error` or `=inherit` still gets that here, where std would pass the parent's
    /// disposition.
    ///
    /// The call returns once the program has started or the child has ended. If a signal ends the child before
    /// the program starts, the spawn fails with an error that says the program never ran. In the last moment
    /// before that start it can instead succeed, and the child's wait reports the signal.
    ///
    /// No signal handler of this process runs in the child. A signal that reaches the child before the
    /// program starts acts as it would on the program, with two exceptions, for signals the calling thread
    /// does not block:
    ///
    /// - `SIGTSTP`, `SIGTTIN` and `SIGTTOU` do nothing if this process catches them, because a stopped child
    ///   would hold up this process, which runs on. On Linux they do nothing at their default either.
    /// - `SIGPIPE` may do nothing if this process ignores it, as a Rust program does by default.
    ///
    /// # Linux
    ///
    /// After a Ctrl-Z before the program starts, this process stops as usual, and the program starts and runs
    /// on.
    ///
    /// A child held up before the program starts, by a `SIGSTOP` or by a directory on a network mount that
    /// does not answer, holds up this call and every other spawn of this process. The calling thread takes no
    /// signal meanwhile. In a program with no other thread to take it, a `SIGTERM` acts only once the child
    /// has gone on or ended; `SIGKILL` works at once.
    ///
    /// # macOS
    ///
    /// A stop signal at its default stops the child: after a Ctrl-Z it stops and continues with this process. A
    /// child held up before the program starts, by a stop or by a directory on a network mount that does not
    /// answer, holds up this call and no other spawn.
    ///
    /// While the child is forked, a signal that no thread but the calling one accepts runs its handler on a
    /// short-lived thread of cosca's, which has ended when this call returns. If the calling thread is the main one,
    /// the handler runs there, after the fork. If it is a worker of Grand Central Dispatch, such a signal can be lost
    /// when it comes as the short-lived thread ends: let another thread accept it too.
    ///
    /// # Errors
    ///
    /// Every error says whether the program could have started; see [`Error::MayHaveStarted`].
    ///
    /// # Programs started without cosca
    ///
    /// On macOS and Windows, a program another thread starts without cosca during this call can inherit the
    /// child's pipe ends. Reading such a pipe to its end, as [`output`](Command::output) does, then waits
    /// until that program exits. Start the program through cosca or under
    /// [`spawn_lock`](crate::spawn_lock), or not while cosca spawns with piped stdio.
    ///
    /// # Panics
    ///
    /// If this thread holds the guard of [`spawn_lock`](crate::spawn_lock).
    pub fn spawn(&mut self) -> Result<Child, Error> {
        Ok(spawn::spawn(self)?)
    }
}
