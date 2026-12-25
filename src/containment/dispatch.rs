//! Per-OS containment dispatch (two-phase: prepare before spawn, attach after).

use crate::containment::kill_remainder::KillRemainder;
use crate::containment::mechanism::{Contains, Mechanism};
use crate::containment::tree_kill::{Earlier, Placing};
use crate::containment::{ContainMode, ContainRequest, Nesting, Skip, Tree};
use crate::error::{Error, Failures};
use crate::identity::RawPid;
#[cfg(unix)]
use crate::signal::RootState;
use std::sync::Arc;

/// The pre-spawn containment decision produced by `prepare` (env-marker root
/// detection plus per-OS pre-spawn setup).
pub(crate) struct Prepared {
    pub mode: Option<ContainMode>,
    pub is_root: bool,
    /// Pre-created cgroup leaf (Linux only). `Some` means the child must be
    /// placed in the cgroup by the in-child placement step; `None` means the process-group
    /// mechanism: the host offers no cgroup, or a `BestEffort` spawn could not make a leaf.
    #[cfg(target_os = "linux")]
    pub cgroup_leaf: Option<crate::containment::cgroup::CgroupLeaf>,
    /// The [`LeafError::Unplaceable`](crate::containment::cgroup::LeafError::Unplaceable), where that is why
    /// `cgroup_leaf` is `None`. `prepare` does not warn of it:
    /// [`settle_unplaceable`](Prepared::settle_unplaceable) reports it, once.
    #[cfg(target_os = "linux")]
    pub unplaceable: Option<crate::containment::cgroup::LeafError>,
    /// Whether the child is an elevation front ([`watch_front`](Prepared::watch_front)), whose process
    /// group a failed spawn's [`tear_down`](Prepared::tear_down) sends nothing.
    #[cfg(target_os = "linux")]
    pub front: bool,
    /// The marker pipe for a contained macOS root. `None` for a nested member, an
    /// uncontained or elevation-derived spawn, or a failed install of any mode but `Strongest`
    /// (which degrades to the process group, or the tree walk for `TreeWalk`).
    #[cfg(target_os = "macos")]
    pub marker: Option<crate::containment::fdmarker::PreparedMarker>,
    /// Why a root that wanted a marker has none, in any mode but `Strongest`: owed to
    /// [`warn_if_unmarked`](Prepared::warn_if_unmarked), because `prepare` runs under `spawn_lock` and must not log.
    #[cfg(target_os = "macos")]
    pub marker_failure: Option<Error>,
    /// What the creation-flag word this spawn passed to `CreateProcessW` says about the child's console,
    /// and whether this process had one. Set by whichever backend chose that word, so the derivation reads
    /// what the OS was actually given.
    #[cfg(windows)]
    pub console: crate::containment::windows::ConsoleFacts,
    /// Whether the child is created suspended and `attach` must leave it so (see
    /// [`Command::spawn_suspended`](crate::Command::spawn_suspended)).
    #[cfg(windows)]
    pub frozen: bool,
    /// The kernel the spawn started with: the single source for whatever consumes a `Prepared`.
    pub kernel: crate::identity::SpawnKernel,
}

/// A child the spawn has just forked, as the spawn holds it: its pid, and the pidfd its clone
/// gave it from its first instant. The pidfd names the child whoever reaps it and whoever takes its
/// number, so everything about the child's exit asks it, and the pid only labels.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy)]
pub(crate) struct ChildHandle<'a> {
    pub(crate) pid: u32,
    pub(crate) pidfd: std::os::fd::BorrowedFd<'a>,
}

/// Linux: `SIGKILL`, through a root's pidfd, the root's process group while the group has a member,
/// where `kernel` takes `PIDFD_SIGNAL_PROCESS_GROUP` (6.9+;
/// [`group_send`](crate::containment::unix::group_send)). `pid` only labels the log. `Err` is why
/// nothing killed the group, whose members may be left running: a send answered as a kernel without
/// the flag (before 6.9, or a filter on this thread) sends nothing, as the group's number may name
/// another group, and a kill the kernel refused is its errno.
#[cfg(target_os = "linux")]
pub(crate) fn kill_group_through_pidfd(
    kernel: &dyn crate::identity::Kernel,
    pidfd: std::os::fd::BorrowedFd<'_>,
    pid: Option<u32>,
) -> Result<(), GroupUnkilled> {
    use nix::errno::Errno;
    let root = crate::containment::root::RootPidfd { fd: pidfd, kernel };
    let named = crate::child::spawn::named(pid);
    match crate::containment::unix::group_send(root, Some(nix::sys::signal::Signal::SIGKILL)) {
        None => return Err(GroupUnkilled::NoFlag),
        Some(Ok(())) => log::debug!("spawn teardown: sent SIGKILL to the process group of {named} through its pidfd"),
        Some(Err(Errno::ESRCH)) => log::debug!("spawn teardown: the process group of {named} has no member left"),
        Some(Err(e)) => return Err(GroupUnkilled::Refused(e)),
    }
    Ok(())
}

/// Why [`kill_group_through_pidfd`] killed no process group.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy)]
pub(crate) enum GroupUnkilled {
    /// `PIDFD_SIGNAL_PROCESS_GROUP` was answered as a kernel without it (before 6.9, or a filter on this
    /// thread): nothing was sent.
    NoFlag,
    /// The kernel refused the kill with this errno.
    Refused(nix::errno::Errno),
}

#[cfg(target_os = "linux")]
impl GroupUnkilled {
    /// The failure of a teardown that left the process group of the root `pid` unkilled for this reason.
    fn into_failure(self, pid: u32) -> Arc<Error> {
        let killing = format!("killing the process group of {}", crate::child::spawn::named(Some(pid)));
        match self {
            GroupUnkilled::NoFlag => Arc::new(Error::Unsupported {
                op: killing,
                platform: "linux",
                detail: "PIDFD_SIGNAL_PROCESS_GROUP was answered as a kernel without it (before Linux 6.9, or a \
                         filter on this thread), so nothing was sent to the group, whose number may name \
                         another group"
                    .to_owned(),
                source: None,
            }),
            GroupUnkilled::Refused(errno) => {
                Error::io_cause(crate::error::io_context(killing, std::io::Error::from(errno)))
            }
        }
    }
}

/// macOS: how the attach names a child's tree ([`Prepared::tree_name`]).
#[cfg(target_os = "macos")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TreeName {
    /// A root with an fd marker, whatever its mode: by the marker and the root's identity, and for a
    /// group's or a session's root by its pid too.
    Marker,
    /// A tree walk's root with no marker: by the root's identity.
    Walk,
    /// A group's or a session's root with no marker: by the root's pid.
    Group,
    /// The child has no tree of its own: a nested member, or an uncontained child.
    NotItsOwn,
}

#[cfg(target_os = "macos")]
impl TreeName {
    /// Whether the attach cannot name the tree without the root's identity.
    pub(crate) fn needs_identity(self) -> bool {
        match self {
            TreeName::Marker | TreeName::Walk => true,
            TreeName::Group | TreeName::NotItsOwn => false,
        }
    }
}

/// What [`Prepared::tear_down`] came to, for the failed spawn's error.
#[cfg(target_os = "linux")]
pub(crate) struct ContainmentTeardown {
    /// Each kill that failed, in the order they were made.
    pub(crate) failures: Option<Failures>,
    /// The root's pid when its process group was the containment and nothing killed it, for the error's note
    /// ([`note_group_left_running`](crate::child::spawn::note_group_left_running)).
    pub(crate) left_running: Option<u32>,
}

impl Prepared {
    /// macOS: says at `warn`, once, that this spawn's marker could not be installed, if it could not. For
    /// the spawn to call with `spawn_lock` released and no child started.
    #[cfg(target_os = "macos")]
    pub(crate) fn warn_if_unmarked(&mut self) {
        if let Some(e) = self.marker_failure.take() {
            log::warn!(
                "{report}; falling back to the pre-existing containment channel for this mode",
                report = crate::error::Report(&e)
            );
        }
    }

    /// macOS: the marker, when the child is a contained root with one, as a tree that names its members
    /// by the marker pipe alone: its holders, not its process group nor the processes its root's pid
    /// parents. The tree of a root that is not shown ours, or has no box.
    #[cfg(target_os = "macos")]
    pub(crate) fn marker_holders(self) -> Option<crate::containment::Tree> {
        if self.mode.is_none() || !self.is_root {
            return None;
        }
        self.marker.map(|marker| {
            crate::containment::Tree::contained(crate::containment::Mechanism::Marker(
                crate::containment::fdmarker::Marker::without_root(marker),
            ))
        })
    }

    /// macOS: the tree a failed spawn kills of the child `pid`, whose unique id is `unique`, before it ends
    /// the child itself: the marker's holders if there is a marker, else a tree walk's root and its
    /// descendants, by identity. `None` for any other child: a group has no exact kill, and a child that is no
    /// root has no tree of its own. An elevation front is the caller's to leave out.
    #[cfg(target_os = "macos")]
    pub(crate) fn tree_to_kill(self, pid: u32, unique: u64) -> Option<Tree> {
        use crate::containment::treewalk::Walker;

        match self.tree_name() {
            TreeName::Marker => self.marker_holders(),
            TreeName::Walk => {
                let root = crate::identity::ProcessId::from_parts(pid, unique);
                Some(Tree::contained(Mechanism::Walk(Walker::new(root, self.kernel))))
            }
            TreeName::Group | TreeName::NotItsOwn => None,
        }
    }

    /// macOS: how the attach names the child's tree.
    #[cfg(target_os = "macos")]
    pub(crate) fn tree_name(&self) -> TreeName {
        match self.mode {
            Some(_) if self.is_root && self.marker.is_some() => TreeName::Marker,
            Some(ContainMode::TreeWalk) if self.is_root => TreeName::Walk,
            Some(_) if self.is_root => TreeName::Group,
            _ => TreeName::NotItsOwn,
        }
    }

    /// Linux: the cgroup leaf this spawn made, if it made one, for the spawn to record the child's
    /// placement report on.
    #[cfg(target_os = "linux")]
    pub(crate) fn placement_leaf(&mut self) -> Option<&mut crate::containment::cgroup::CgroupLeaf> {
        self.cgroup_leaf.as_mut()
    }

    /// Linux: whether the leaf's slot refuses a failed placement (`Strongest`): the child of this spawn
    /// must not run outside the leaf, so one that reports a failed write has ended.
    #[cfg(target_os = "linux")]
    pub(crate) fn refuses_failed_placement(&self) -> bool {
        self.cgroup_leaf.is_some() && self.mode.is_some_and(ContainMode::is_strict)
    }

    /// Linux: ends the placement verdict of a spawn that failed while the caller still holds its child:
    /// take the verdict, as `attach` would, so the leaf answers only for the tree and
    /// never for the child the caller will reap. Nothing is taken without a leaf, or once the
    /// verdict is taken. A child the leaf does not hold is only logged: the leaf answers for the
    /// tree either way.
    ///
    /// The verdict that says the program never ran comes back as the attach's own not-started
    /// failure ([`not_started_failure`]), so a failed spawn that finds the child's identity gone
    /// answers as the attach would have.
    #[cfg(target_os = "linux")]
    pub(crate) fn settle_verdict(&mut self, child: ChildHandle<'_>) -> Option<AttachFailure> {
        if let Some(leaf) = self.cgroup_leaf.as_mut().filter(|leaf| leaf.holds_verdict_to_take()) {
            if let Err(reason) = leaf.take_placement(child) {
                let path = leaf.path().display().to_string();
                let strict = self.mode.is_some_and(ContainMode::is_strict);
                return match not_started_failure(reason, &path, strict) {
                    Ok(failure) => Some(failure),
                    Err(reason) => {
                        log::debug!(
                            "cgroup v2: a failed spawn's child is not placed in its leaf: {report}",
                            report = crate::error::Report(&reason)
                        );
                        None
                    }
                };
            }
        }
        None
    }

    /// Whether the root's process group is its containment: the root is a Session or process-group
    /// root, and no cgroup leaf holds all it can have started. A leaf does when the child provably entered
    /// it, and always under `Strongest`, whose child enters the leaf or never runs the program. A
    /// `BestEffort` child whose placement report could not be read may have run it in the process group.
    /// On Linux the leaf's verdict is taken first.
    #[cfg(unix)]
    pub(crate) fn group_is_containment(&self) -> bool {
        #[cfg(target_os = "linux")]
        let taken_by_a_leaf =
            self.cgroup_leaf.as_ref().is_some_and(|leaf| leaf.child_proven_in()) || self.refuses_failed_placement();
        #[cfg(not(target_os = "linux"))]
        let taken_by_a_leaf = false;
        self.is_root && !taken_by_a_leaf && matches!(self.mode, Some(mode) if !matches!(mode, ContainMode::TreeWalk))
    }

    /// Linux: ends the containment of a spawn that failed after its clone and before its attach made a
    /// tree, once the leaf's verdict is taken. The spawn tears `child` itself down after it. What failed is the
    /// caller's to report.
    ///
    /// The process group goes first, if it is the containment ([`group_is_containment`](Self::group_is_containment))
    /// and `child` is no elevation front, whose group is sent nothing and is not said to be left: `SIGKILL`
    /// through `child`'s pidfd ([`kill_group_through_pidfd`]), which names the group exactly, whoever reaped the
    /// root. Then the leaf ([`tear_down_leaf`](Self::tear_down_leaf)).
    #[cfg(target_os = "linux")]
    pub(crate) fn tear_down(&mut self, child: ChildHandle<'_>) -> ContainmentTeardown {
        let unkilled = (self.group_is_containment() && !self.front)
            .then(|| kill_group_through_pidfd(&*self.kernel, child.pidfd, Some(child.pid)).err())
            .flatten();
        ContainmentTeardown {
            failures: Failures::merged(
                Failures::collect(unkilled.map(|unkilled| unkilled.into_failure(child.pid))),
                self.tear_down_leaf(),
            ),
            left_running: unkilled.map(|_| child.pid),
        }
    }

    /// Linux: the part of [`tear_down`](Self::tear_down) for a child that never ran its program, so left
    /// nothing in its process group: removes the leaf, killed through if it is occupied and the child may
    /// have entered it. Answers with a refused `cgroup.kill`, for the caller to report.
    #[cfg(target_os = "linux")]
    pub(crate) fn tear_down_leaf(&mut self) -> Option<Failures> {
        Failures::collect(self.cgroup_leaf.take().and_then(|leaf| leaf.tear_down_answering()))
    }

    /// Answers a leaf in which no task can be placed, before the child is spawned. An elevation front
    /// (`behind_front`) is refused ([`front_refused`](crate::containment::cgroup::front_refused)). Any other
    /// child has the process group, which a `BestEffort` spawn warns of.
    #[cfg(target_os = "linux")]
    pub(crate) fn settle_unplaceable(&mut self, behind_front: bool) -> Result<(), crate::error::Error> {
        use crate::containment::cgroup::{front_refused, log_degrade};
        let Some(found) = self.unplaceable.take() else {
            return Ok(());
        };
        if behind_front {
            return Err(front_refused(found.into_containment()));
        }
        if !self.mode.is_some_and(ContainMode::is_strict) {
            log_degrade(&found);
        }
        Ok(())
    }

    /// The spawn forked the elevation front `pid`: its process group is sent nothing by
    /// [`tear_down`](Self::tear_down), and its cgroup leaf, if it has one, records its place before the
    /// leaf's removal (see `CgroupLeaf::watch_front`).
    pub(crate) fn watch_front(&mut self, pid: u32) {
        #[cfg(target_os = "linux")]
        {
            self.front = true;
            if let Some(leaf) = self.cgroup_leaf.as_mut() {
                leaf.watch_front(pid);
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = pid;
    }
}

/// What a spawn achieved, beyond the child handle itself: the tree it owns and, on Windows, what it
/// recorded about the child's console, which are independent axes.
///
/// Bundled rather than threaded as separate positional arguments so the spawn constructors do
/// not grow an argument per spawn fact, and so a new fact is a compile error at every
/// construction site rather than a silently diverging path.
pub(crate) struct Attachment {
    pub tree: Tree,
    #[cfg(windows)]
    pub console: crate::containment::windows::ConsoleFacts,
}

#[cfg(windows)]
impl Attachment {
    /// The attachment for a UAC-elevated spawn, which `ShellExecuteEx("runas")` creates through
    /// a system service with creation flags this process never sees and never chose.
    ///
    /// Its facts say `elevated`, so `stop::send_ctrl_break_to_group`
    /// refuses this child rather than addressing a console control event to its pid: cosca can claim
    /// neither a route to a group known to exist nor that no cooperative signal exists from any process,
    /// about a child it did not create.
    pub(crate) fn uac_elevated() -> Attachment {
        Attachment {
            tree: Tree::none(),
            console: crate::containment::windows::ConsoleFacts::uac_elevated(),
        }
    }
}

/// Who tears a child down. The caller prefixes the teardown's log lines and names its own event in
/// them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TeardownCaller {
    /// A `Child`'s own drop.
    Drop,
    /// A helper that owns the child and failed after its spawn (`Command::status`, `output`, `read`,
    /// a `SuspendedChild::resume` whose program may have started).
    FailedRun,
    /// A `SuspendedChild::resume` whose program did not start. Its error is the bare cause, with no
    /// place for the teardown's failures.
    NotStartedResume,
    /// A spawn's teardown of the child it holds, when its identity read or its attach fails, and the
    /// cleanup of a child the status channel shows never ran.
    #[cfg_attr(
        not(any(target_os = "linux", windows)),
        allow(dead_code, reason = "only the Linux and Windows spawns tear a child down")
    )]
    FailedSpawn,
    /// The cleanup of an elevated spawn that cannot finish.
    #[cfg(unix)]
    FinishElevated,
}

impl TeardownCaller {
    /// The prefix of the caller's report and log lines.
    pub(crate) fn label(self) -> &'static str {
        match self {
            TeardownCaller::Drop => "Child::drop",
            TeardownCaller::FailedRun => "teardown after a failed run",
            TeardownCaller::NotStartedResume => "teardown after a resume whose program did not start",
            TeardownCaller::FailedSpawn => "teardown after a failed spawn",
            #[cfg(unix)]
            TeardownCaller::FinishElevated => "finish_elevated",
        }
    }

    /// How a log line of the caller refers to its own event: a drop is "this drop", any other
    /// teardown is "this teardown".
    #[cfg(unix)]
    pub(crate) fn this_event(self) -> &'static str {
        match self {
            TeardownCaller::Drop => "this drop",
            TeardownCaller::FailedSpawn
            | TeardownCaller::FailedRun
            | TeardownCaller::NotStartedResume
            | TeardownCaller::FinishElevated => "this teardown",
        }
    }
}

/// What a `Child`'s drop knows about its root, for its report and for what it does to the root: the
/// one look at it. The mechanism's kill decides on [`look`](Self::look), the same look the report
/// is worded from.
#[cfg(unix)]
#[derive(Debug, Clone)]
pub(crate) struct DropView {
    /// The caller's name, prefixing its log lines.
    pub(crate) caller: TeardownCaller,
    pub(crate) root_pid: u32,
    /// The root's state as the look found it: the handle's own answer.
    pub(crate) root: RootState,
}

#[cfg(unix)]
impl DropView {
    /// Read the state a drop or a failed-spawn cleanup decides on: the root's own handle's answer.
    ///
    /// Reading emits no `warn`: the caller reports once, with a
    /// [`DropReport`](crate::child::drop_report::DropReport). `caller` names itself in log lines.
    pub(crate) fn read(caller: TeardownCaller, root_pid: u32, proc: &crate::child::owned::OwnedChild) -> DropView {
        DropView {
            caller,
            root_pid,
            root: proc.state(),
        }
    }

    /// The handle could not settle whether the root is still ours to act on: `Unknown`, or `Unpinned`.
    pub(crate) fn unsettled(&self) -> bool {
        matches!(self.root, RootState::Unknown(_) | RootState::Unpinned)
    }

    /// Whether the root itself is neither signalled nor waited on: it is reaped, or this process
    /// does not pin it (so its pid is not ours).
    pub(crate) fn leaves_root_alone(&self) -> bool {
        matches!(self.root, RootState::Reaped | RootState::Unpinned)
    }

    /// The look the mechanism's kill decides on: the one this view is worded from.
    pub(crate) fn look(&self) -> RootState {
        self.root.clone()
    }

    /// Takes in the kill the mechanism skipped: the root is as the read that stopped the kill found it,
    /// which is this view's own look, or the check right before the send. The `debug` record is all it
    /// logs: the caller's one report says what the skip left undone. A reaped root's skip is the drop's
    /// warn, and an unsettled root's is part of its state's.
    pub(crate) fn take_skip(&mut self, skip: &Skip) {
        self.root = skip.why.root_state();
        let action = &skip.action;
        let why = self.why_number_untrusted();
        let (label, this) = (self.caller.label(), self.caller.this_event());
        if !matches!(self.root, RootState::Reaped) {
            log::debug!("{label}: {why}, so {this} does not {action}");
        }
    }

    /// Why the root's number may not be trusted, for a log line or a note, with the error of a handle
    /// that could not say after it.
    pub(crate) fn why_number_untrusted(&self) -> String {
        match &self.root {
            RootState::Reaped => "the root is already reaped".to_owned(),
            untrusted => crate::signal::why_untrusted_with_cause(untrusted),
        }
    }
}

/// Where a `Child` handle's tree stands after the kills and drops that settled it
/// ([`TreeKilled::settle`] alone writes it): one state under one lock, so a reader sees what the last
/// settlement left. `settle` holds the lock across its kills by identity, which take a `Kernel` and
/// a `ProcessId` and never reach a `TreeKilled`, so the lock is not re-entered.
///
/// A drop reads it after its kill to see whether it has anything to warn about
/// ([`left_for_drop`](Self::left_for_drop)); a caller that has just run a kill reads the kill's own [`SettleOutcome`].
///
/// Beside the state, the record that the root ended ([`root_ended`](Self::root_ended)), which holds
/// whatever the state: a kill can end the root and leave a member running; and what the kills reached or could not
/// observe that no wait has settled ([`KillRemainder`]), which a later kill of a `Killed` tree answers for beside the
/// edge. A group's member with no identity is not in it; see [`Locked::unidentified`].
#[derive(Debug, Default)]
pub(crate) struct TreeKilled {
    state: std::sync::Mutex<Locked>,
    /// Notified when a claim ends ([`claim`](Self::claim)).
    claim_ended: std::sync::Condvar,
    /// Set once the root is known not to run, and never cleared: an ended root does not run again.
    root_ended: RootEnded,
    /// Written before the settlement that may make the tree `Killed` (a re-kill's under its lock), so a reader
    /// that sees `Killed` sees it.
    remainder: KillRemainder,
}

/// The record that the root does not run: set and never cleared, shared by the tree
/// ([`TreeKilled::root_ended`]) and the handle that sends the root its kill
/// ([`OwnedChild`](crate::child::owned::OwnedChild)). The handle writes it at its one send of `SIGKILL`,
/// when that send made the root's exit certain, so every caller that kills the root through it is
/// covered; the tree writes it for what a mechanism's kill or a drain showed
/// ([`Tree::kill`](crate::containment::Tree::kill), [`Tree::drained`](crate::containment::Tree::drained)).
#[derive(Debug, Default, Clone)]
pub(crate) struct RootEnded(std::sync::Arc<std::sync::atomic::AtomicBool>);

impl RootEnded {
    pub(crate) fn record(&self) {
        self.0.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    pub(crate) fn is_recorded(&self) -> bool {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// The settlement of a tree ([`TreeKilled`]): two facts the handle knows, the [`Vouching`] and the
/// members it holds, and [`next`] moves them by one rule. Only a walk that leaves nothing vouches for
/// the tree; only a member seen running, or a process a walk could not read, un-vouches it.
///
/// A walk of this handle that met a process it could not read, a kill's, a `SIGTERM` walk's or the one that
/// lists the members a `WM_CLOSE` asks, makes the tree [`ProcessUnread`](UnvouchedKind::ProcessUnread) from any state, and no settlement leaves that
/// kind: the process has no identity to look for, what it started was never listed, and the end of its
/// parent takes it out of every later walk. Members go on being held and killed over it. Otherwise a
/// settlement, from any state:
///
/// - leaves members with identities (held ones still left, or new ones): holds them, and keeps an
///   `Unvouched` tree's kind, unless this settlement saw the root running (the latest fact below); a
///   `Killed` tree is `Never`, since it was seen running on;
/// - is a walk (`Ran`) that leaves nothing, held members included: `Killed`;
/// - is a walk that killed all it found but could not read the root's exit flag
///   ([`ExitUnread`](TreeKillOutcome::ExitUnread)) and leaves no member: `Unvouched`, from any state;
/// - leaves something running that holds no identity (a member of a handle that is not a `TreeWalk`,
///   or a walk that left the root, whatever then ended it): `Unvouched`, from any state;
/// - otherwise (a gone root, a walk not made, or a skipped kill whose sweep left nothing: none saw a
///   member running) keeps the vouching, except that held members that all dropped out leave a `Never`
///   tree `Unvouched`. A held member ran on after it was found, from a kill that was refused or a
///   `SIGTERM` walk that reached it, and may have forked: killing it again by identity does not
///   reach its children.
///
/// The kind of an `Unvouched` state is the latest fact:
///
/// - a walk that saw the root running names [`RootSeenRunning`](UnvouchedKind::RootSeenRunning),
///   whether or not the root had ended, and whether or not it left members to hold;
/// - held members that all dropped out of a `Never` tree name
///   [`HeldMembersGone`](UnvouchedKind::HeldMembersGone);
/// - something else left running with no identity names [`Earlier`](UnvouchedKind::Earlier), from
///   any previous state;
/// - an unread exit flag names [`ExitUnread`](UnvouchedKind::ExitUnread).
///
/// A settlement with no new fact keeps the stored kind, held members included.
///
/// A `Killed` tree holds no members, and no `SIGTERM` walk is made on it: what the walk would find is still
/// dying from the kill ([`Tree::terminate`](crate::containment::Tree::terminate)).
///
/// Beside the vouching the tree remembers whose lists still stand for it ([`listed`](Self::listed)). A
/// `SIGTERM` walk writes them ([`TreeKilled::hold`]), and a settlement keeps or drops them ([`listed_after`]).
#[derive(Debug, Default)]
struct TreeState {
    vouching: Vouching,
    /// What a kill left, or a `SIGTERM` walk reached: empty when nothing is held, in every state. Every
    /// later kill and drop answers them first: the root's death reparents them out of a later walk, so
    /// the handle kills by identity the ones that the call's kill did not handle. The two kinds are
    /// told apart by the entry ([`Left`](crate::containment::treewalk::Left)): `Resolved` is a leftover
    /// of a kill that was refused it, `Termed` a member of a `SIGTERM` walk, which nothing has refused.
    held: Vec<crate::containment::treewalk::Left>,
    /// The lists that still stand for the tree: each names every member held. The sweep of such a call may
    /// vouch for the tree over a gone root.
    listed: Vec<CallList>,
}

/// A running graceful shutdown, and every member its own complete `SIGTERM` walks named or the tree already held
/// when the first of them joined. A member stays in it once a kill has ended it, so a walk that meets it again finds
/// nothing new.
#[derive(Debug, Clone)]
struct CallList {
    call: crate::containment::treewalk::WalkToken,
    members: Vec<crate::identity::ProcessId>,
}

impl CallList {
    /// Whether the list names each of `ids`.
    fn names_all(&self, ids: impl IntoIterator<Item = crate::identity::ProcessId>) -> bool {
        ids.into_iter().all(|id| self.members.contains(&id))
    }
}

/// What [`TreeKilled`]'s lock guards: the settlement, whether the tree is claimed, and whether the last kill left a
/// member that only another kill finds.
#[derive(Debug, Default)]
struct Locked {
    state: TreeState,
    /// A kill, or a tree walk's stop, claimed the tree and has not ended ([`TreeKilled::claim`]).
    claimed: bool,
    /// The record of the last kill that ran, if it reached a member with no identity
    /// ([`MemberName::InGroup`](crate::containment::MemberName)). The member's number is not kept, so while the
    /// record is not [`seen`](UnidentifiedKill::seen) a kill that waits kills the tree again to find it, also over a
    /// `Killed` tree.
    unidentified: Option<UnidentifiedKill>,
}

/// The record that one kill reached a member with no identity. The kill makes it, and its wait
/// ([`UnrootedWait::records_exits_in`](crate::containment::UnrootedWait::records_exits_in)) ends it. Each kill has its
/// own, so a wait says nothing of a member that a later kill reached.
#[derive(Debug, Default, Clone)]
pub(crate) struct UnidentifiedKill(std::sync::Arc<std::sync::OnceLock<()>>);

impl UnidentifiedKill {
    /// Every member with no identity that the kill reached has exited, so none is left to find.
    pub(crate) fn record_seen(&self) {
        _ = self.0.set(());
    }

    fn seen(&self) -> bool {
        self.0.get().is_some()
    }
}

/// A graceful shutdown of the tree while it walks and sweeps. However it ends, a dropped async call included,
/// it takes its list from the tree's ([`TreeState::listed`]).
pub(crate) struct ShutdownCall<'a>(
    pub(crate) &'a TreeKilled,
    pub(crate) crate::containment::treewalk::WalkToken,
);

impl Drop for ShutdownCall<'_> {
    fn drop(&mut self) {
        self.0.lock().state.listed.retain(|list| list.call != self.1);
    }
}

/// Whether a caller may act on the tree ([`TreeKilled::claim`]).
pub(crate) enum ClaimOutcome<'a> {
    /// The tree is killed and there is nothing to send: a kill does not wait, or every member the last kill reached
    /// has an identity to wait by or was seen to exit.
    Killed,
    /// The tree is this caller's to send to, and to record what came of it; that ends when the claim drops.
    Claimed(TreeClaim<'a>),
}

/// One caller's sends to the tree and their record, which every other claim waits for.
pub(crate) struct TreeClaim<'a>(&'a TreeKilled);

impl Drop for TreeClaim<'_> {
    fn drop(&mut self) {
        self.0.lock().claimed = false;
        self.0.claim_ended.notify_all();
    }
}

/// Whether a walk has vouched for a tree.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Vouching {
    /// Nothing has settled the tree: no kill left anything running, and no walk left nothing.
    #[default]
    Never,
    /// A walk left nothing: vouched for.
    Killed,
    /// A kill ran, and no walk since has vouched for the tree: a member seen running may have forked,
    /// and its children were never looked for. The kind says what was found where the tree became
    /// unvouched: every text over this state is chosen by it.
    Unvouched(UnvouchedKind),
}

impl Vouching {
    /// The vouching of a tree that holds members: a killed tree was seen to run on, so it is `Never`;
    /// `Never` stays; an unvouched tree keeps its kind, unless the settlement saw the root running,
    /// which is the latest fact.
    fn under_held(self, root_seen_running: bool) -> Vouching {
        match self {
            Vouching::Killed => Vouching::Never,
            Vouching::Unvouched(_) if root_seen_running => Vouching::Unvouched(UnvouchedKind::RootSeenRunning),
            kept @ (Vouching::Never | Vouching::Unvouched(_)) => kept,
        }
    }
}

impl TreeState {
    fn new(vouching: Vouching, held: Vec<crate::containment::treewalk::Left>, listed: Vec<CallList>) -> TreeState {
        debug_assert!(
            vouching != Vouching::Killed || held.is_empty(),
            "a killed tree holds no member"
        );
        debug_assert!(
            listed.is_empty()
                || matches!(
                    vouching,
                    Vouching::Never | Vouching::Unvouched(UnvouchedKind::HeldMembersGone | UnvouchedKind::ExitUnread)
                ),
            "no call's list stands for a {vouching:?} tree"
        );
        debug_assert!(
            listed
                .iter()
                .all(|list| list.names_all(held.iter().map(|member| member.id()))),
            "a call's list names every held member"
        );
        TreeState { vouching, held, listed }
    }
}

/// The lists that still stand ([`TreeState::listed`]) after a kill's settlement that moved `prev` to `vouching`
/// and `held`. A call's list stands only if all of these hold:
///
/// 1. The kill did not leave the root running (`root_left`): its walk did not leave the root, and the root's
///    own kill did not fail.
/// 2. If the kill ended any member (`ended_member`), the root is known to have ended (`root_ended`). A member
///    ended under a root that may run says nothing of what that root starts next.
/// 3. Every process the kill met was read, and the list names each one, whether the kill's walk handled it
///    (`handled`) or it is left (`held`). A process that the list does not name shows that the tree forked
///    since the list was made, and what else it forked may run too.
///
/// A `Killed` tree needs no list.
fn listed_after(
    prev: &TreeState,
    vouching: Vouching,
    held: &[crate::containment::treewalk::Left],
    handled: &[crate::identity::ProcessId],
    ended_member: bool,
    root_left: bool,
    root_ended: bool,
) -> Vec<CallList> {
    match vouching {
        Vouching::Killed
        | Vouching::Unvouched(UnvouchedKind::RootSeenRunning | UnvouchedKind::Earlier | UnvouchedKind::ProcessUnread) => {
            Vec::new()
        }
        Vouching::Never | Vouching::Unvouched(UnvouchedKind::HeldMembersGone | UnvouchedKind::ExitUnread) => {
            if root_left || (ended_member && !root_ended) {
                return Vec::new();
            }
            let met = || held.iter().map(|member| member.id()).chain(handled.iter().copied());
            prev.listed
                .iter()
                .filter(|list| list.names_all(met()))
                .cloned()
                .collect()
        }
    }
}

/// The vouching and the held members after a settlement, by the rule on [`TreeState`]. The facts:
/// `walked`, the outcome was a walk that ran; `left_now`, the members it left with identities; `running`, the outcome left
/// something running (the root included, whatever then ended it), not merely an error for a walk it
/// did not make (a gone root's or an unmade walk's error is not a member seen running);
/// `root_seen_running`, the walk left the root (whatever then ended it), which is `running`;
/// `exit_unread`, the walk killed all it found but could not read whether the root's exit had begun,
/// which leaves nothing running and the tree unvouched; `process_unread`, the walk met a process it could
/// not read ([`Unkilled::process_unread`]), which is `running`.
fn next(
    prev: &TreeState,
    walked: bool,
    left_now: Vec<crate::containment::treewalk::Left>,
    running: bool,
    root_seen_running: bool,
    exit_unread: bool,
    process_unread: bool,
) -> (Vouching, Vec<crate::containment::treewalk::Left>) {
    debug_assert!(
        !root_seen_running || running,
        "a root seen running is something left running"
    );
    debug_assert!(
        !exit_unread || (walked && !running),
        "an unread exit flag is a walk that left nothing running"
    );
    debug_assert!(
        !process_unread || (walked && running),
        "a process a walk could not read is something it left running"
    );
    if process_unread || prev.vouching == Vouching::Unvouched(UnvouchedKind::ProcessUnread) {
        return (Vouching::Unvouched(UnvouchedKind::ProcessUnread), left_now);
    }
    if !left_now.is_empty() {
        return (prev.vouching.under_held(root_seen_running), left_now);
    }
    // The kind the facts name, for a state they leave unvouched.
    let named = if root_seen_running {
        UnvouchedKind::RootSeenRunning
    } else if running {
        UnvouchedKind::Earlier
    } else {
        UnvouchedKind::HeldMembersGone
    };
    let vouching = match prev.vouching {
        _ if exit_unread => Vouching::Unvouched(UnvouchedKind::ExitUnread),
        _ if walked && !running => Vouching::Killed,
        Vouching::Never if !running && prev.held.is_empty() => Vouching::Never,
        Vouching::Killed if !running => Vouching::Killed,
        Vouching::Unvouched(kept) if !running => Vouching::Unvouched(kept),
        Vouching::Never | Vouching::Killed | Vouching::Unvouched(_) => Vouching::Unvouched(named),
    };
    (vouching, Vec::new())
}

impl TreeKilled {
    fn lock(&self) -> std::sync::MutexGuard<'_, Locked> {
        self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Claims the tree for one kill, or for one cooperative stop of a tree walk: [`Killed`](ClaimOutcome::Killed)
    /// for a tree already killed, else the claim, which this caller holds until it has recorded what its sends came
    /// to. A kill that waits (`kind`) claims a killed tree too where the last kill reached a member with no identity
    /// that its wait has not seen exit ([`Locked::unidentified`]). While another caller's claim is held, it waits for
    /// that one to end and decides from what it recorded: a kill that failed leaves the tree to this caller.
    ///
    /// A tree walk's stop claims because it lists the tree: a kill that settled between the walk and the record of
    /// its list would not be judged against that list. No other mechanism's stop lists anything, so none claims. On
    /// Windows a tree walk's stop does not either: it makes no walk, and its event is sent before it could claim.
    ///
    /// The wait has no bound: what it waits for is another call's sends, which are finite.
    pub(crate) fn claim(&self, kind: crate::containment::KillTree) -> ClaimOutcome<'_> {
        let mut locked = self.lock();
        while locked.claimed {
            #[cfg(test)]
            crate::wait::block_probe::blocking(None, crate::wait::block_probe::WaitObject::Condvar);
            locked = self
                .claim_ended
                .wait(locked)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        let unseen = locked.unidentified.as_ref().is_some_and(|kill| !kill.seen());
        let kills_again = unseen && matches!(kind, crate::containment::KillTree::Waiting);
        if locked.state.vouching == Vouching::Killed && !kills_again {
            return ClaimOutcome::Killed;
        }
        locked.claimed = true;
        ClaimOutcome::Claimed(TreeClaim(self))
    }

    /// Records whether the kill that ran under `_claim` reached a member with no identity
    /// ([`Locked::unidentified`]): `unidentified` is then the record its wait ends. Called before the kill's settlement.
    pub(crate) fn record_unidentified(&self, _claim: &TreeClaim<'_>, unidentified: Option<UnidentifiedKill>) {
        self.lock().unidentified = unidentified;
    }

    pub(crate) fn status(&self) -> TreeStatus {
        match self.lock().state.vouching {
            Vouching::Never => TreeStatus::NotKilled,
            Vouching::Killed => TreeStatus::Killed,
            Vouching::Unvouched(kind) => TreeStatus::Unvouched(kind),
        }
    }

    /// What a drop says of the tree once its kill answered `answer`: what is left, or a tree it cannot
    /// vouch for; `None` when nothing is. `unwalked`: what the kill killed over a walk not made.
    pub(crate) fn left_for_drop(
        &self,
        answer: Result<(), Error>,
        unwalked: Option<&crate::containment::UnwalkedKill>,
    ) -> Option<TreeLeft> {
        let (left, failure) = match answer {
            Err(left) => (crate::error::Report(&left).to_string(), left),
            Ok(()) => match self.status() {
                TreeStatus::Unvouched(kind) => (kind.drop_text(), kind.unvouched_error()),
                TreeStatus::NotKilled | TreeStatus::Killed => return None,
            },
        };
        let mut killed = Vec::new();
        if let Some(unwalked) = unwalked {
            if !unwalked.members.is_empty() {
                let pids: Vec<String> = unwalked.members.iter().map(|id| id.pid().to_string()).collect();
                killed.push(format!(
                    "the members this handle held were killed by identity (pid {})",
                    pids.join(", ")
                ));
            }
            if unwalked.root {
                killed.push("the root is killed regardless, so its other descendants may be orphaned".to_owned());
            }
        }
        let noted = (!killed.is_empty()).then(|| killed.join(", and "));
        let after = noted.as_ref().map(|noted| format!("; {noted}")).unwrap_or_default();
        Some(TreeLeft {
            text: format!("contained-tree teardown did not fully succeed: {left}{after}"),
            failure,
            noted,
        })
    }

    #[cfg(test)]
    pub(crate) fn is_set(&self) -> bool {
        self.status() == TreeStatus::Killed
    }

    /// Records that the root does not run: a kill of this handle reached it, or a drain of the tree
    /// showed it in the tree. A root not placed ([`root_unplaced`](Self::root_unplaced)) is then settled.
    pub(crate) fn record_root_ended(&self) {
        self.root_ended.record();
    }

    pub(crate) fn root_ended_record(&self) -> RootEnded {
        self.root_ended.clone()
    }

    /// Whether the root is recorded as not running ([`record_root_ended`](Self::record_root_ended)): a
    /// wait for it waits for an exit already caused. Set, it stays set.
    pub(crate) fn root_ended(&self) -> bool {
        self.root_ended.is_recorded()
    }

    /// What the kills of this handle left. A kill that finds the tree `Killed` sends nothing and answers for it, as the
    /// kill that left it would have.
    pub(crate) fn remainder(&self) -> &KillRemainder {
        &self.remainder
    }

    /// Whether a kill that landed left the root to place, and the root is not recorded as ended since.
    pub(crate) fn root_unplaced(&self) -> bool {
        self.remainder.root_unplaced(&self.root_ended)
    }

    /// Records where a later call found what a kill that landed could not place, and answers what the call is left with
    /// ([`KillRemainder::placed`]).
    pub(crate) fn placed(&self, placing: Placing) -> Earlier {
        if let Some(Ok(())) = placing.root {
            self.record_root_ended();
        }
        self.remainder.placed(placing, &self.root_ended)
    }

    /// Records that a walk of this handle met a process it could not read: the tree is
    /// [`ProcessUnread`](UnvouchedKind::ProcessUnread) from now on, whatever it was, and no call's list names
    /// all of it. For a walk that kills nothing; a kill's walk says so to its settlement
    /// ([`Unkilled::process_unread`]).
    pub(crate) fn record_process_unread(&self) {
        let mut locked = self.lock();
        let held = std::mem::take(&mut locked.state.held);
        locked.state = TreeState::new(Vouching::Unvouched(UnvouchedKind::ProcessUnread), held, Vec::new());
    }

    /// Holds the members of `listing`, which a `SIGTERM` walk found, as members a later kill answers first
    /// ([`held`](TreeState::held), as `Termed` entries, not as leftovers of a refused kill): the root's
    /// exit reparents them out of every later walk, so only their identities reach them. A member held
    /// already (the same process, by pid and start identity, in either kind) is held once, as it was. That
    /// the walk met a process it could not read is recorded first
    /// ([`record_process_unread`](Self::record_process_unread)), with members or none.
    ///
    /// `call` is the call that walked, if it will sweep. Its list joins the tree's
    /// ([`listed`](TreeState::listed)) when its listing is
    /// [`complete`](crate::containment::treewalk::Listing::complete), the tree is not unvouched and no held member
    /// was refused a kill; it takes in the members held before. A later complete listing of the call adds its members
    /// to that list. A list that misses a member of `listing` is dropped; `call`'s own can miss one only when `listing`
    /// is incomplete.
    pub(crate) fn hold(
        &self,
        listing: crate::containment::treewalk::Listing,
        call: Option<&crate::containment::treewalk::WalkToken>,
    ) {
        use crate::containment::treewalk::Left;

        debug_assert!(
            listing.members.is_empty() || self.status() != TreeStatus::Killed,
            "a walk listed members of a killed tree"
        );
        let call = call.filter(|_| listing.complete());
        if listing.unread {
            self.record_process_unread();
        }
        let mut locked = self.lock();
        let state = &mut locked.state;
        let mut held = state.held.clone();
        for &id in &listing.members {
            if !held.iter().any(|member| member.names(id)) {
                held.push(Left::Termed(id));
            }
        }
        let mut listed = state.listed.clone();
        if let Some(call) = call {
            match listed.iter_mut().find(|list| list.call == *call) {
                Some(own) => {
                    for &id in &listing.members {
                        if !own.names_all([id]) {
                            own.members.push(id);
                        }
                    }
                }
                // A list joins only a `Never` tree; a `Killed` tree needs none.
                None if state.vouching == Vouching::Never && !held.iter().any(Left::is_refused) => {
                    listed.push(CallList {
                        call: call.clone(),
                        members: held.iter().map(Left::id).collect(),
                    })
                }
                None => {}
            }
        }
        listed.retain(|list| list.names_all(listing.members.iter().copied()));
        *state = TreeState::new(state.vouching, held, listed);
    }
}

/// A tree kill that did not complete, and every member it left running. It reports none of them:
/// [`Tree::settle`] decides what the root's own death leaves, and the caller reports that, once.
#[derive(Debug)]
pub(crate) struct Unkilled {
    /// Every member left but the root. For a walk, in the order it found them; for a mechanism that
    /// is not a walk, its one error.
    pub(crate) members: Vec<MemberLeft>,
    /// The root, when a walk left it. Only a `TreeWalk` walk can: the root's own death then settles it.
    /// Boxed so that a `Result` of an `Unkilled` stays small.
    pub(crate) root: Option<Box<Error>>,
}

/// One of the [`Unkilled::members`].
#[derive(Debug)]
pub(crate) enum MemberLeft {
    /// The walk could not read the process under `pid`: it is named as not killed.
    Unread { pid: RawPid, why: Arc<Error> },
    /// What the process under `pid` started may not all have been found; the process itself is accounted for.
    NotLookedBelow { pid: RawPid, why: Arc<Error> },
    /// Read, and its kill sent nothing: held by `id` for the next kill.
    Refused {
        id: crate::identity::ProcessId,
        why: Arc<Error>,
    },
    /// An error handed on as it is.
    Other(Error),
}

/// Handed on as it is, also a [`Error::MemberNotKilled`]: it says nothing of a process unread.
impl From<Error> for MemberLeft {
    fn from(error: Error) -> MemberLeft {
        MemberLeft::Other(error)
    }
}

impl MemberLeft {
    /// The error the call reports for it.
    pub(crate) fn into_error(self) -> Error {
        match self {
            MemberLeft::Unread { pid, why } => Error::MemberNotKilled { pid, source: why },
            MemberLeft::NotLookedBelow { pid, why } => Error::Unassessable {
                detail: format!("the walk could not read pid {pid}, so whether what it started still runs is unknown"),
                source: Some(why),
            },
            MemberLeft::Refused { id, why } => Error::MemberNotKilled {
                pid: id.pid(),
                source: why,
            },
            MemberLeft::Other(error) => error,
        }
    }
}

impl Unkilled {
    /// Whether a `TreeWalk` walk met a process it could not read, or look below: no later kill vouches for
    /// the tree.
    pub(crate) fn process_unread(&self) -> bool {
        self.members
            .iter()
            .any(|member| matches!(member, MemberLeft::Unread { .. } | MemberLeft::NotLookedBelow { .. }))
    }

    /// The first member left (a member before the root), owned. A kill that completed is not an
    /// `Unkilled`, so there is one.
    #[cfg(any(test, windows))]
    pub(crate) fn into_error(self) -> Error {
        self.members
            .into_iter()
            .next()
            .map(MemberLeft::into_error)
            .or(self.root.map(|root| *root))
            .expect("an incomplete kill left a member")
    }

    /// What is still left once the root's own handle has had its say: `Ok` when nothing is, else the
    /// error that holds every member left, in order ([`Error::MembersLeft`]), with the errors that
    /// name no member as its `others` (a [`Error::Several`] when there are two or more). With no
    /// member, the first error that names none is the answer, in its own variant, with the others as
    /// its peers ([`Error::with_peers`]) (see
    /// [`Child::kill_tree`](crate::Child::kill_tree) for the contract).
    /// `root_ended`: the root is not running, so a root the walk left is not left.
    pub(crate) fn unsettled(self, root_ended: bool) -> Result<(), Error> {
        let root = self.root.filter(|_| !root_ended).map(|root| *root);
        let left = self.members.into_iter().map(MemberLeft::into_error).chain(root);
        let (mut members, mut unnamed) = (Vec::new(), Vec::new());
        for error in left {
            if matches!(error, Error::MemberNotKilled { .. }) {
                members.push(Arc::new(error));
            } else {
                unnamed.push(error);
            }
        }
        match Failures::collect(members) {
            Some(members) => {
                let unnamed = Failures::collect(unnamed.into_iter().map(Arc::new));
                Err(Error::members_left(members, unnamed.map(Failures::into_cause)))
            }
            // No member: the first error is the answer, in its own variant, and the others its peers.
            None => {
                let mut unnamed = unnamed.into_iter();
                match unnamed.next() {
                    None => Ok(()),
                    Some(first) => Err(first.with_peers(unnamed.map(Arc::new))),
                }
            }
        }
    }
}

#[cfg(target_os = "macos")]
impl Unkilled {
    /// What is left for a caller that ends the root right after the walk, and reports it if it cannot: the
    /// members, and in place of a root the walk left, that the tree cannot be vouched for
    /// ([`UnvouchedKind::RootSeenRunning`]).
    pub(crate) fn beside_the_roots_end(self) -> Result<(), Error> {
        let root = self
            .root
            .map(|_| Box::new(UnvouchedKind::RootSeenRunning.unvouched_error()));
        Unkilled { root, ..self }.unsettled(false)
    }
}

impl From<Error> for Unkilled {
    fn from(error: Error) -> Unkilled {
        Unkilled {
            members: vec![error.into()],
            root: None,
        }
    }
}

/// What a handle knows of its tree ([`TreeKilled::status`]), read without sending anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TreeStatus {
    /// Not killed by this handle, or killed and seen running on. A tree that drained with no kill is
    /// here too: a drain kills nothing, and what it showed of the root is
    /// [`TreeKilled::root_ended`]'s.
    NotKilled,
    /// Killed by this handle: a later kill sends nothing.
    Killed,
    /// A kill ran, and the tree cannot be vouched for: the kind says why.
    Unvouched(UnvouchedKind),
}

/// How a [`Tree::settle`] that found nothing left came out, by the state it left ([`TreeKilled`]):
/// the answer `Ok` does not say the tree is vouched for, this does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SettleOutcome {
    /// The kill ran, or found the killed tree already gone, and the state left is killed: nothing is
    /// left for the caller to report, and the tree is vouched for.
    Killed,
    /// The kill was skipped (and the sweep by identity of a macOS fd marker left nothing): it killed
    /// nothing, and the state left is not unvouched. `over_killed`: the tree was already killed when
    /// the settlement found it, read under the one lock that settled it.
    Skipped { over_killed: bool },
    /// The state left is [`Unvouched`](Vouching::Unvouched), whatever the call did: a skipped kill
    /// over a tree a skip moved there from held members (refused ones, or ones a `SIGTERM` walk
    /// reached) that are gone, or a walk that left only the root, whose own end then made the answer
    /// `Ok`. `kind` says what was found.
    Unvouched { kind: UnvouchedKind },
}

/// What a settlement found of a tree it cannot vouch for ([`SettleOutcome::Unvouched`]), as far as
/// the settlement knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UnvouchedKind {
    /// The tree held members, which are gone now: ones an earlier kill left (refused), or ones a
    /// `SIGTERM` walk reached that no sweep of the call that walked has vouched for. What they forked
    /// was never looked for.
    HeldMembersGone,
    /// A walk saw the root running and left it. If the root's own kill then ended it, the call was
    /// `Ok`. What the root forked meanwhile was never looked for.
    RootSeenRunning,
    /// A kill, this settlement's own or an earlier one, left something running that it could not name
    /// (members the handle holds no identity for, or members since gone), and the settlement
    /// no longer knows which.
    Earlier,
    /// A walk killed everything it found, but could not read whether the root's exit had begun
    /// ([`TreeKillOutcome::ExitUnread`]): nothing was seen running, and the children the exit may have
    /// reparented out of the walk were never looked for.
    ExitUnread,
    /// A walk of this handle, a kill's, a `SIGTERM` walk's or a member listing's, met a process it could not
    /// read ([`Unkilled::process_unread`], [`TreeKilled::record_process_unread`]). No settlement leaves this
    /// kind ([`TreeState`]).
    ProcessUnread,
}

impl UnvouchedKind {
    /// What the settlement found, as the clause of a text about a tree it cannot vouch for.
    fn found(self) -> &'static str {
        match self {
            UnvouchedKind::HeldMembersGone => {
                "the members an earlier kill left, or a cooperative walk reached, are gone now, but no later walk has \
                 checked what they forked"
            }
            UnvouchedKind::RootSeenRunning => {
                "the walk found the root running, and what the root forked meanwhile was never looked for"
            }
            UnvouchedKind::Earlier => {
                "a kill left something running that it could not name, and no later walk has checked what it forked"
            }
            UnvouchedKind::ExitUnread => {
                "the walk could not tell whether the root's exit had begun, so children it may have reparented out \
                 of the walk were never looked for"
            }
            UnvouchedKind::ProcessUnread => {
                "a walk of the tree met a process that it could not read, and whether that process, or what it \
                 started, still runs is unknown"
            }
        }
    }

    /// The text of a cleanup's or a drop's report over a tree it cannot vouch for.
    pub(crate) fn unvouched_text(self) -> String {
        format!("{}, so the tree could not be vouched for", self.found())
    }

    /// The error of a call or a drop that left nothing it knows of in a tree it cannot vouch for.
    fn unvouched_error(self) -> Error {
        Error::Unassessable {
            detail: self.unvouched_text(),
            source: None,
        }
    }

    /// The drop's warn for a settlement over a tree it cannot vouch for: a kind that came of a skipped
    /// kill says so.
    pub(crate) fn drop_text(self) -> String {
        match self {
            UnvouchedKind::HeldMembersGone | UnvouchedKind::Earlier => {
                format!("the drop skipped the kill, and {}", self.unvouched_text())
            }
            UnvouchedKind::RootSeenRunning | UnvouchedKind::ExitUnread | UnvouchedKind::ProcessUnread => {
                self.unvouched_text()
            }
        }
    }

    /// What a gone root answers over a tree of this kind: the tree could not be walked, but not
    /// nothing was killed.
    fn gone_root_text(self) -> &'static str {
        match self {
            UnvouchedKind::HeldMembersGone => {
                "the members an earlier kill left, or a cooperative walk reached, are gone; the tree could not be walked \
                 from its exited root, so what they forked is unknown"
            }
            UnvouchedKind::RootSeenRunning => {
                "the root an earlier walk found running is gone; the tree could not be walked from it, so what it \
                 forked is unknown"
            }
            UnvouchedKind::Earlier => {
                "a kill left something running that it could not name, and no walk since has checked what it \
                 forked; the tree could not be walked from its gone root"
            }
            UnvouchedKind::ExitUnread => {
                "an earlier walk could not tell whether the root's exit had begun, and the root is gone now; the tree \
                 could not be walked from it, so children its exit may have reparented are unknown"
            }
            UnvouchedKind::ProcessUnread => {
                "a walk of the tree met a process that it could not read, and whether that process, or what it \
                 started, still runs is unknown; the tree could not be walked from its exited root"
            }
        }
    }
}

/// What a tree kill did ([`Contains::kill`](crate::containment::Contains::kill)): the one value [`Tree::settle`] turns into what
/// is left and into the handle's state ([`TreeKilled`]).
#[derive(Debug)]
pub(crate) enum TreeKillOutcome {
    /// The kill ran; `Err` is what it left.
    Ran(Result<(), Unkilled>),
    /// The mechanism answered without a kill: its tree is empty (a Linux process group with no member
    /// left), so there is nothing to kill, or only the marker holders a macOS fd marker names by
    /// identity were. The call that sent it ends with this answer; a drop goes on to the root. `Err`
    /// is what it left.
    #[cfg_attr(
        not(unix),
        allow(dead_code, reason = "only a Unix mechanism answers by the root's number")
    )]
    Answered(Result<(), Unkilled>),
    /// A `TreeWalk` walk could not be made (the snapshot could not be taken, or the root exists but
    /// could not be queried), so the walk killed NOTHING, the root included: killing the root anyway
    /// would reparent its descendants out of the ppid walk, so a retry could no longer find them. The
    /// error says why. Where no walk from the root can follow ([`Keeping::Nothing`]), the tree's kill
    /// ([`Tree::kill`](crate::containment::Tree::kill)) kills the root through its handle and the
    /// settlement the members the tree holds by identity. Every other failure is a kill that was
    /// attempted, a `TreeWalk`'s [`Error::MemberNotKilled`] included.
    Unwalked(Error),
    /// A `TreeWalk` walk found its root gone, or holding its pid no longer, or (Unix) exited and not
    /// yet reaped: its children were reparented at its exit, so there is no tree to
    /// walk from, and this kill killed nothing. It is [`Error::Unassessable`]:
    /// [`no_root_error`](Self::no_root_error) over a tree never settled,
    /// [`no_root_after_kills_error`](Self::no_root_after_kills_error) over an unvouched one, worded by
    /// what the settlement knows of it ([`UnvouchedKind`]). The token, if there is one, is the call this
    /// is the sweep of ([`in_call`](Self::in_call)), which may stand on its own listing.
    NoRoot(u32, Option<crate::containment::treewalk::WalkToken>),
    /// A `TreeWalk` walk found the root's exit begun, as the kernel's exit flag shows, and killed every
    /// member it found: the exit may have moved other children out of its reach, so the walk is no proof
    /// of the tree. It settles as [`NoRoot`](Self::NoRoot) does, token included
    /// ([`in_call`](Self::in_call)). A walk that left a member is [`Ran`](Self::Ran), not this.
    #[cfg_attr(
        not(unix),
        allow(dead_code, reason = "only a Unix kernel reparents a root's children at its exit")
    )]
    RootExiting(u32, Option<crate::containment::treewalk::WalkToken>),
    /// A `TreeWalk` walk found members and killed every one it found, the root included, but could not
    /// read whether the root's exit had begun: the error says why the tree cannot be vouched for. It ran,
    /// and left nothing running that it knows of, so it is not a member seen running
    /// ([`Ran`](Self::Ran) with this error would be); it leaves the tree
    /// [`Unvouched`](UnvouchedKind::ExitUnread). A walk that left a member is `Ran`, not this.
    #[cfg_attr(
        not(unix),
        allow(dead_code, reason = "only a Unix kernel reparents a root's children at its exit")
    )]
    ExitUnread(Error),
    /// The root's number is untrusted, so the kill skipped what names the tree by it. The tree is
    /// not killed. A kill of the root through its handle follows when [`Skip::root_alone`]
    /// ([`Tree::kill`](crate::containment::Tree::kill)).
    #[cfg_attr(
        not(unix),
        allow(dead_code, reason = "only a Unix mechanism skips by the root's number")
    )]
    Skipped(Skip),
    /// A skipped kill as a tree call settles it ([`SkipCall`](crate::containment::SkipCall)): the call
    /// keeps the [`Skip`] to word it, and the settlement takes only the sweep by identity of a macOS fd
    /// marker's holders (`None`: the mechanism has none). It settles as [`Skipped`](Self::Skipped) does.
    #[cfg_attr(
        not(unix),
        allow(dead_code, reason = "only a Unix mechanism skips by the root's number")
    )]
    SkippedHolders(Option<Result<(), Error>>),
}

/// What a kill's settlement keeps for the walk that may follow it
/// ([`TreeKilled::settle_for_kill_tree`]), by whether a walk from the root can follow. It decides only
/// a walk that was not made ([`TreeKillOutcome::Unwalked`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Keeping {
    /// A walk from the root can follow (the root runs, or the look cannot say it has exited), and it
    /// reaches the held members, and what they forked since, below it: the walk not made kills nothing,
    /// the root and the held members included, and answers its own error.
    ForWalkFromRunningRoot,
    /// No walk from the root can follow, so nothing reaches what is not killed now: the held members are
    /// killed by identity.
    Nothing,
}

/// What a tree kill did, for its settlement. Only
/// [`TreeKill::handling`](crate::containment::TreeKill::handling) states what a kill handled, so a report made
/// of an outcome alone is of a kill that made no walk, and that knows nothing of the root.
#[derive(Debug)]
pub(crate) struct KillReport {
    pub(crate) outcome: TreeKillOutcome,
    /// The members the kill's own walk tried to kill, by identity: each was killed, had exited, was gone or
    /// refused. The settlement tries none of them again.
    handled: Vec<crate::identity::ProcessId>,
    /// The root does not run: this kill reached it, or its own kill found it ended or gone. A walk that left
    /// the root then does not count it.
    root_ended: bool,
}

impl From<TreeKillOutcome> for KillReport {
    fn from(outcome: TreeKillOutcome) -> KillReport {
        KillReport {
            outcome,
            handled: Vec::new(),
            root_ended: false,
        }
    }
}

impl KillReport {
    /// This report, of a kill whose walk tried `members`.
    pub(super) fn handling(self, members: Vec<crate::identity::ProcessId>) -> KillReport {
        KillReport {
            handled: members,
            ..self
        }
    }

    /// This report with [`root_ended`](Self::root_ended) set.
    pub(crate) fn root_ended(self, root_ended: bool) -> KillReport {
        KillReport { root_ended, ..self }
    }

    /// This report for the sweep of the call `call` ([`TreeKillOutcome::in_call`]).
    pub(crate) fn in_call(self, call: Option<&crate::containment::treewalk::WalkToken>) -> KillReport {
        KillReport {
            outcome: self.outcome.in_call(call),
            ..self
        }
    }
}

/// A kill that ran: what [`Tree::kill`] and the paths that send by hand return.
impl From<Result<(), Unkilled>> for TreeKillOutcome {
    fn from(result: Result<(), Unkilled>) -> TreeKillOutcome {
        TreeKillOutcome::Ran(result)
    }
}

impl TreeKillOutcome {
    /// This outcome for the sweep of the call `call`, whose own `SIGTERM` walks may have listed the tree
    /// ([`NoRoot`](Self::NoRoot) and [`RootExiting`](Self::RootExiting) are the only outcomes that stand
    /// on them).
    pub(crate) fn in_call(self, call: Option<&crate::containment::treewalk::WalkToken>) -> TreeKillOutcome {
        match self {
            TreeKillOutcome::NoRoot(pid, _) => TreeKillOutcome::NoRoot(pid, call.cloned()),
            TreeKillOutcome::RootExiting(pid, _) => TreeKillOutcome::RootExiting(pid, call.cloned()),
            other => other,
        }
    }

    /// What [`RootExiting`](Self::RootExiting) of the root `pid` is as an error, and the entry of a walk
    /// that left anything of a tree whose root's exit had begun: no member is named.
    #[cfg(unix)]
    pub(crate) fn exiting_root_error(pid: u32) -> Error {
        Error::Unassessable {
            detail: format!(
                "the root (pid {pid}) had begun to exit when the walk ended, so its children may have been \
                 reparented out of the walk and the tree cannot be vouched for"
            ),
            source: None,
        }
    }

    /// What [`NoRoot`](Self::NoRoot) of the root `pid` is as an error: nothing was killed, because no
    /// walk ran.
    pub(crate) fn no_root_error(pid: u32) -> Error {
        #[cfg(unix)]
        let detail = format!(
            "the root (pid {pid}) has exited, so its descendants were reparented and a walk from its pid finds \
             none: no walk ran and nothing was killed"
        );
        // Windows never reparents: the pid names no process of this tree any more.
        #[cfg(not(unix))]
        let detail =
            format!("the root's pid ({pid}) names no process of this tree: no walk ran and nothing was killed");
        Error::Unassessable { detail, source: None }
    }

    /// What a [`NoRoot`](Self::NoRoot) is as an error over a tree an earlier kill left unvouched
    /// (`kind` says what it found): the tree could not be walked, but not nothing was killed.
    pub(crate) fn no_root_after_kills_error(kind: UnvouchedKind) -> Error {
        Error::Unassessable {
            detail: kind.gone_root_text().to_owned(),
            source: None,
        }
    }

    /// What the kill left: `Ok` for one that ran and left nothing, or a skip whose sweep left
    /// nothing. A walk that was not made or found no root left its error, as the only member.
    pub(crate) fn into_result(self) -> Result<(), Unkilled> {
        match self {
            TreeKillOutcome::Ran(result) | TreeKillOutcome::Answered(result) => result,
            TreeKillOutcome::Skipped(Skip { holders, .. }) | TreeKillOutcome::SkippedHolders(holders) => {
                holders.unwrap_or(Ok(())).map_err(Unkilled::from)
            }
            TreeKillOutcome::Unwalked(error) => Err(Unkilled::from(error)),
            TreeKillOutcome::NoRoot(pid, _) => Err(Unkilled::from(Self::no_root_error(pid))),
            #[cfg(unix)]
            TreeKillOutcome::RootExiting(pid, _) => Err(Unkilled::from(Self::exiting_root_error(pid))),
            #[cfg(not(unix))]
            TreeKillOutcome::RootExiting(..) => unreachable!("only a Unix walk finds a root exiting"),
            TreeKillOutcome::ExitUnread(error) => Err(Unkilled::from(error)),
        }
    }
}

/// A settlement's answer and the held members it killed, which the kill's wait adds to its wait
/// ([`KillWait::reaching`](crate::containment::KillWait::reaching)).
pub(crate) struct Settled<A = Result<SettleOutcome, Error>> {
    pub(crate) answer: A,
    pub(crate) killed_again: Vec<crate::identity::ProcessId>,
}

impl<A> Settled<A> {
    /// An answer that killed no held member.
    pub(crate) fn of(answer: A) -> Settled<A> {
        Settled {
            answer,
            killed_again: Vec::new(),
        }
    }

    /// The same members, with the answer `f` makes of this one.
    pub(crate) fn map<B>(self, f: impl FnOnce(A) -> B) -> Settled<B> {
        Settled {
            answer: f(self.answer),
            killed_again: self.killed_again,
        }
    }
}

/// A `kill_tree` sweep's answer, with the wait for what it killed: a caller that returns once the
/// members have exited [`wait`](Self::wait)s, and one that sends alone takes the [`answer`](Self::answer).
/// Whether the kill ended the root is the tree's record ([`TreeKilled::root_ended`]), not the sweep's.
pub(crate) struct Swept<'a> {
    /// The call the sweep is a step of, which a warn about its wait names.
    op: &'static str,
    answer: Result<(), Error>,
    wait: crate::containment::KillWait<'a>,
}

impl<'a> Swept<'a> {
    pub(crate) fn new(
        op: &'static str,
        answer: Result<(), Error>,
        wait: crate::containment::KillWait<'a>,
    ) -> Swept<'a> {
        Swept { op, answer, wait }
    }

    /// The answer of a call that killed nothing, so it waits for nothing.
    pub(crate) fn unwaited(
        op: &'static str,
        answer: Result<(), Error>,
        kernel: &'a dyn crate::identity::Kernel,
    ) -> Swept<'a> {
        Swept::new(op, answer, crate::containment::KillWait::none(kernel))
    }

    /// The sweep's answer, for a caller that sends and does not wait.
    pub(crate) fn answer(self) -> Result<(), Error> {
        self.answer
    }

    /// The sweep's answer once every member it killed has exited, or `deadline` has passed (`None`: for
    /// ever). Which of the kill's and the wait's failures is the answer is
    /// [`answer_after_wait`](crate::containment::tree_kill::answer_after_wait)'s rule.
    pub(crate) fn wait(self, deadline: Option<crate::stop::Deadline>) -> Result<(), Error> {
        let waited = self.wait.wait(deadline);
        crate::containment::tree_kill::answer_after_wait(self.op, self.answer, waited)
    }

    /// [`wait`](Self::wait), awaited, with no runtime thread blocked.
    #[cfg(feature = "tokio")]
    pub(crate) async fn wait_async(self, deadline: Option<crate::stop::Deadline>) -> Result<(), Error> {
        let waited = self.wait.wait_async(deadline).await;
        crate::containment::tree_kill::answer_after_wait(self.op, self.answer, waited)
    }
}

/// `answer` with the `root` its own kill left: one more member of a `MembersLeft`, a peer of any other
/// error, or a `MembersLeft` of the root alone.
fn with_root_left(answer: Result<(), Error>, root: Error) -> Error {
    let root = Arc::new(root);
    match answer {
        Ok(()) => Error::members_left(Failures::new(root, []), None),
        Err(Error::MembersLeft { members, others }) => Error::members_left(
            Failures::new(
                Arc::clone(members.first()),
                members.iter().skip(1).cloned().chain([root]),
            ),
            others,
        ),
        Err(other) => other.with_peers([root]),
    }
}

impl TreeKilled {
    /// What a tree kill's `report` comes to once the root's own handle has had its say: the only place
    /// that writes the state. The mechanism decides what a kill left held
    /// ([`Contains::kill_left`](crate::containment::Contains::kill_left)); the settlement records it.
    /// `mechanism`: what names the tree, `None` for a tree that is none or delegated, which holds
    /// nothing. A root the walk left is left, unless the report says that it ended
    /// ([`KillReport::root_ended`]). `Ok` when nothing is left, else the error that
    /// holds every member left ([`Unkilled::unsettled`]).
    ///
    /// It decides under the one lock of the state, by it and the outcome, and leaves the state
    /// by the rule on [`TreeState`]. The members a `TreeWalk` state holds are answered first, whatever
    /// the outcome. A gone root over a killed tree is `Ok`, and over held members still left it adds no
    /// error of its own; over a tree never settled it is [`TreeKillOutcome::no_root_error`], and over
    /// an unvouched one (held members that are all gone, or left so earlier) it is
    /// [`TreeKillOutcome::no_root_after_kills_error`].
    ///
    /// A walk not made ([`Unwalked`](TreeKillOutcome::Unwalked)) that a walk can follow kills nothing:
    /// ending the root would reparent its descendants out of a retry's walk, so the root stays. The held
    /// members the call's kill did not handle are killed by identity, whichever the caller and whether the
    /// walk was made: a walk reaches only what is still under the root, and a member the handle holds may not be (a
    /// kill's refusal left it, or its parent or the root exited). The one exception is made before `settle`,
    /// by [`settle_for_kill_tree`](Self::settle_for_kill_tree): a `Child` that sees its root running
    /// keeps them over a walk not made, for the retry's walk from that root.
    ///
    /// A gone root whose outcome names a call ([`TreeKillOutcome::in_call`]) is that call's sweep, and
    /// it may stand on the call's own `SIGTERM` walks: while their list stands
    /// ([`listed`](TreeState::listed)) and names every process this sweep's own walk handled, and each held member
    /// is gone or killed by identity and waited for, the tree is vouched for, `Killed`, and the answer `Ok`; a
    /// walk that found nothing is an empty listing. Another kill keeps or drops the list by the rules on
    /// [`listed_after`]. The limits are those of [`TreeWalk`](crate::Containment::TreeWalk): a process forked after
    /// the listing, or already unlinked from the root, that no walk meets is not seen. Over a list that does not
    /// stand, the answer is the held members' own.
    ///
    /// Over a tree whose walk met a process it could not read
    /// ([`ProcessUnread`](UnvouchedKind::ProcessUnread)) no kill that ran answers `Ok`: one that left nothing
    /// is [`Error::Unassessable`].
    ///
    /// For a skip, which is made before any walk: its kill handled no held member.
    #[cfg_attr(windows, allow(dead_code, reason = "only a Unix skip settles alone"))]
    pub(crate) fn settle(&self, mechanism: Option<&Mechanism>, report: impl Into<KillReport>) -> Settled {
        self.settle_with_root(mechanism, report.into(), None)
    }

    /// [`settle`](Self::settle) of a kill that may have walked. A held member the kill handled, by its
    /// identity ([`KillReport`]), is settled by that kill: the settlement does not try it again.
    ///
    /// `root_left`: the root's own kill through its handle, which a walk that
    /// found no root ([`TreeKillOutcome::NoRoot`]) or was not made ([`TreeKillOutcome::Unwalked`]) made,
    /// failed with this error, so the root may run. It is something left running: the tree is not vouched
    /// for, even where the call's own walk listed it, and the answer names the root beside what the walk
    /// came to.
    fn settle_with_root(&self, mechanism: Option<&Mechanism>, report: KillReport, root_left: Option<Error>) -> Settled {
        let KillReport {
            outcome,
            handled,
            root_ended,
        } = report;
        debug_assert!(
            root_left.is_none() || matches!(outcome, TreeKillOutcome::NoRoot(..) | TreeKillOutcome::Unwalked(_)),
            "only a walk with no root, or one not made, kills the root through its handle"
        );
        let mut locked = self.lock();
        let state = &mut locked.state;
        let was_killed = state.vouching == Vouching::Killed;
        // Copied, not taken: the state is written once, at the end, so an unwind between leaves it as it was.
        let held = state
            .held
            .iter()
            .filter(|member| !handled.iter().any(|id| member.names(*id)))
            .cloned()
            .collect();
        let (gone_root_pid, call) = match &outcome {
            TreeKillOutcome::NoRoot(pid, call) | TreeKillOutcome::RootExiting(pid, call) => (Some(*pid), call.as_ref()),
            _ => (None, None),
        };
        let gone_root = gone_root_pid.is_some();
        let listing_stands = call.is_some_and(|call| {
            state
                .listed
                .iter()
                .any(|list| list.call == *call && list.names_all(handled.iter().copied()))
        });
        // The walk found the root gone, this kill's answer says it ended, or an earlier kill's record does. Read
        // before the held members are killed: a root that ends only later may have outlived them.
        let root_known_ended = gone_root || root_ended || self.root_ended();
        let ran = matches!(
            outcome,
            TreeKillOutcome::Ran(_) | TreeKillOutcome::Answered(_) | TreeKillOutcome::ExitUnread(_)
        );
        let exit_unread = matches!(outcome, TreeKillOutcome::ExitUnread(_));
        // What a walk not made, a gone root or an unread exit flag leaves is its error, not a member seen
        // running.
        let looked_for_no_member = matches!(
            outcome,
            TreeKillOutcome::NoRoot(..)
                | TreeKillOutcome::RootExiting(..)
                | TreeKillOutcome::Unwalked(_)
                | TreeKillOutcome::ExitUnread(_)
        );
        // A walk already covered the tree unless it was never settled: a gone root adds no error of its own.
        let covered = gone_root && (listing_stands || state.vouching != Vouching::Never || !state.held.is_empty());
        let result = if covered { Ok(()) } else { outcome.into_result() };
        let crate::containment::mechanism::KillLeftOutcome {
            mut result,
            left: left_now,
            killed: killed_again,
        } = match mechanism {
            Some(mechanism) => mechanism.kill_left(result, held),
            None => crate::containment::mechanism::nothing_held(result),
        };
        // A member the walk saw running un-vouches the tree, whatever ended it afterwards: it may have
        // forked first. Only the answer follows the root's end.
        let running = (result.is_err() && !looked_for_no_member) || root_left.is_some();
        let root_seen_running = matches!(&result, Err(left) if left.root.is_some());
        let process_unread = matches!(&result, Err(left) if left.process_unread());
        let (vouching, held) = next(
            state,
            ran,
            left_now,
            running,
            root_seen_running,
            exit_unread,
            process_unread,
        );
        let listing_clear = listing_stands && result.is_ok();
        let after = if listing_clear && root_left.is_none() {
            TreeState::new(Vouching::Killed, Vec::new(), Vec::new())
        } else {
            let listed = listed_after(
                state,
                vouching,
                &held,
                &handled,
                !(handled.is_empty() && killed_again.is_empty()),
                root_seen_running || root_left.is_some(),
                root_known_ended,
            );
            TreeState::new(vouching, held, listed)
        };
        if gone_root && result.is_ok() && !was_killed && !listing_clear {
            // What an earlier walk left is gone or unknown, but nothing walked the tree for what it forked.
            let error = match after.vouching {
                Vouching::Unvouched(kind) => TreeKillOutcome::no_root_after_kills_error(kind),
                Vouching::Never | Vouching::Killed => {
                    debug_assert!(
                        false,
                        "a gone root over held or unvouched members leaves the tree unvouched"
                    );
                    // Release: the gone-root answer of a tree no kill left unvouched.
                    TreeKillOutcome::no_root_error(gone_root_pid.expect("a gone root has its pid"))
                }
            };
            result = Err(Unkilled::from(error));
        }
        let unsettled = match result {
            Ok(()) => Ok(()),
            Err(left) => left.unsettled(root_ended),
        };
        let unsettled = match root_left {
            Some(root) => Err(with_root_left(unsettled, root)),
            None => unsettled,
        };
        let unsettled = match after.vouching {
            // No later walk shows what an unread process started.
            Vouching::Unvouched(kind @ UnvouchedKind::ProcessUnread) if ran => {
                unsettled.and_then(|()| Err(kind.unvouched_error()))
            }
            _ => unsettled,
        };
        // The answer follows the state left: `Killed` only over a vouched tree. A gone root answers
        // `Ok` only over a killed tree.
        let answer = unsettled.map(|()| match after.vouching {
            Vouching::Unvouched(kind) => SettleOutcome::Unvouched { kind },
            _ if ran || gone_root => {
                debug_assert!(after.vouching == Vouching::Killed, "`Killed` answers a killed tree");
                SettleOutcome::Killed
            }
            _ => SettleOutcome::Skipped {
                over_killed: was_killed,
            },
        });
        // Record before settling: a reader that sees `Killed` must see these.
        debug_assert!(
            killed_again.is_empty() || mechanism.is_none_or(|mechanism| mechanism.drain_edge().is_none()),
            "only a mechanism with no drain edge kills again"
        );
        self.remainder.record(killed_again.iter().copied(), &[]);
        *state = after;
        Settled { answer, killed_again }
    }

    /// [`settle`](Self::settle) for a `kill_tree` call: the error holds every member left, so the call
    /// reports each of them once, in it.
    ///
    /// `keeping`: with [`Keeping::ForWalkFromRunningRoot`] a walk not made
    /// ([`Unwalked`](TreeKillOutcome::Unwalked)) settles nothing: the state and the members it holds
    /// stay for the retry, which walks from the running root. The answer is its own error beside every
    /// held member an earlier kill refused and that may still run
    /// ([`refused_still`](crate::containment::treewalk::refused_still)), as a settlement would report
    /// it. Every other outcome is settled whatever `keeping` says. `root_left`: as for
    /// [`settle_with_root`](Self::settle_with_root).
    pub(crate) fn settle_for_kill_tree(
        &self,
        mechanism: Option<&Mechanism>,
        report: impl Into<KillReport>,
        keeping: Keeping,
        root_left: Option<Error>,
    ) -> Settled<Result<(), Error>> {
        match (report.into(), keeping) {
            (
                KillReport {
                    outcome: TreeKillOutcome::Unwalked(error),
                    handled,
                    ..
                },
                Keeping::ForWalkFromRunningRoot,
            ) => {
                debug_assert!(
                    handled.is_empty() && root_left.is_none(),
                    "a walk not made handles no member, and a root kept for the retry's walk is sent no kill"
                );
                let mut members = {
                    let locked = self.lock();
                    let state = &locked.state;
                    match mechanism {
                        Some(mechanism) => mechanism.refused_still(&state.held),
                        None => {
                            debug_assert!(
                                !state.held.iter().any(crate::containment::treewalk::Left::is_refused),
                                "a tree with no mechanism holds no refused member"
                            );
                            Vec::new()
                        }
                    }
                };
                members.push(error);
                Settled::of(
                    Unkilled {
                        members: members.into_iter().map(MemberLeft::from).collect(),
                        root: None,
                    }
                    .unsettled(false),
                )
            }
            (report, _) => self
                .settle_with_root(mechanism, report, root_left)
                .map(|answer| answer.map(drop)),
        }
    }
}

/// What a drop or a failed run's teardown found left of its contained tree
/// ([`TreeKilled::left_for_drop`]).
pub(crate) struct TreeLeft {
    /// The text of the teardown's report.
    pub(crate) text: String,
    /// What `text` says that `failure` does not: what was killed over a walk not made.
    pub(crate) noted: Option<String>,
    /// What is left, as an error: the tree kill's failure, or an `Unassessable` for a tree that is
    /// only not vouched for.
    pub(crate) failure: Error,
}

/// Whether a spawn of `mode` is the root of a tree of its own, for an environment that carries the
/// nesting marker or not (`marker_present`). A spawn with no marker is a root. Below a root that marks
/// its descendants, a `Session` spawn on Unix is a root too: it leads a session of its own, out of an
/// enclosing process group's or session's reach, so `Delegated` would be false. On Windows every nested
/// spawn stays in the enclosing job.
pub(crate) fn is_root_spawn(marker_present: bool, mode: Option<ContainMode>) -> bool {
    !marker_present || (cfg!(unix) && mode == Some(ContainMode::Session))
}

/// Which Unix setup action to apply to a root `Command` for a given mode.
/// Pure function: used by `prepare` and unit-tested separately to verify
/// mutual exclusivity: Session → setsid only; Strongest/default → pgroup
/// only; TreeWalk → neither (it must catch process-group escapees).
#[cfg(unix)]
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum UnixSetup {
    /// Add the `setsid` step to the spawn's in-child steps (ContainMode::Session). Must NOT be
    /// combined with ProcessGroup on the same Command (EPERM on a session leader).
    Session,
    /// Add the process group step to the spawn's in-child steps (ContainMode::Strongest or default).
    ProcessGroup,
    /// Apply NO pre-spawn grouping (ContainMode::TreeWalk). TreeWalk's whole
    /// point is to catch children that `setsid`/`setpgid` out of a process group,
    /// so it must not put the root in a group itself; teardown is by identity.
    None,
}

/// Decide which Unix mechanism to apply for `mode` (root spawns only).
/// Keeping this as a pure function makes the mutual-exclusivity invariant
/// directly unit-testable without a spawn.
#[cfg(unix)]
pub(crate) fn unix_setup_for(mode: Option<ContainMode>) -> UnixSetup {
    match mode {
        Some(ContainMode::Session) => UnixSetup::Session,
        Some(ContainMode::TreeWalk) => UnixSetup::None,
        _ => UnixSetup::ProcessGroup,
    }
}

/// The Windows pre-spawn containment decision, shared by the std `prepare` path and the raw
/// `CreateProcessW` backend. Encodes ONLY the decision; the caller applies it (`creation_flags`
/// onto the command, the root env marker, `clear_std_handle_inheritance`).
#[cfg(windows)]
pub(crate) struct WindowsContain {
    /// Whether the root starts suspended: a Strongest root, until it is in its job (assigned in attach).
    /// Nested, `TreeWalk` and uncontained spawns hold nothing back.
    pub suspend_root: bool,
    /// Whether the child leads a console process group when the caller's request does not say: every
    /// contained spawn, root or nested, and no uncontained one.
    pub default_group: bool,
    /// Whether this spawn must set the inherited root marker so descendants join THIS group.
    pub marker_env: bool,
}

/// Decide the Windows pre-spawn containment flags + marker for `req`/`is_root`. Pure — directly
/// unit-testable. Returns every field `false` when `req.mode` is `None`.
#[cfg(windows)]
pub(crate) fn windows_contain_setup(req: &ContainRequest, is_root: bool) -> WindowsContain {
    let Some(mode) = req.mode else {
        return WindowsContain {
            suspend_root: false,
            default_group: false,
            marker_env: false,
        };
    };
    WindowsContain {
        suspend_root: is_root && !matches!(mode, ContainMode::TreeWalk),
        default_group: true,
        marker_env: marks_environment(req, is_root),
    }
}

/// Whether the child's environment carries the nesting marker: it is the root of a tree, and the request
/// marks. A nested spawn inherits the marker it found.
#[cfg(windows)]
fn marks_environment(req: &ContainRequest, is_root: bool) -> bool {
    is_root && req.nesting == Nesting::Mark
}

/// What a unix spawn does to the nesting marker in its child's environment, after the caller's env ops.
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MarkerOp {
    /// No change: the marker is as the caller's env ops leave it.
    Keep,
    /// The child gets the marker.
    Set,
    /// The child loses an inherited marker.
    Remove,
}

/// Unix: what a spawn of `req` does to the nesting marker, for an inherited environment that carries it
/// or not (`marker_present`).
///
/// A contained root's child has the marker exactly when the root marks, so an opaque nested `Session`
/// removes the inherited one. Any other spawn leaves it alone. A nested spawn whose env ops drop the
/// marker (`env_clear`, `env_remove`) passes none to its child, whose contained spawns are then roots,
/// outside the ancestor's teardown.
#[cfg(unix)]
pub(crate) fn child_marker_op(req: &ContainRequest, marker_present: bool) -> MarkerOp {
    if req.mode.is_none() || !is_root_spawn(marker_present, req.mode) {
        return MarkerOp::Keep;
    }
    match req.nesting {
        Nesting::Mark => MarkerOp::Set,
        Nesting::Opaque if marker_present => MarkerOp::Remove,
        Nesting::Opaque => MarkerOp::Keep,
    }
}

/// Phase 1 (before spawn): env-marker root detection + pre-spawn OS setup. `marker_present` is
/// whether the spawn's one reading of this process's environment carries the nesting marker. On
/// Unix, what the child does for itself between `fork` and `exec` goes into `steps`.
///
/// `teardown_warn_after` is the spawn policy's: the cgroup leaf made here warns once this long into
/// each of its waits for its drain, whoever drops or abandons it (principle 2). The leaf owns a clone
/// of `kernel`, the spawn's, and asks it.
///
/// `reserved_fds` and `marker_suppressed` drive the macOS fd-marker install only; every
/// other platform ignores them. `flags` is the caller's creation-flag request, which only
/// Windows can honour.
///
/// Fallible on Windows (a reserved creation-flag bit; composed first, so nothing is left to
/// unwind, and above the uncontained early return, so an uncontained spawn carries the caller's
/// flags too) and for a `Strongest` spawn on Linux and macOS ([`Error::Containment`], nothing
/// forked).
#[allow(
    clippy::too_many_arguments,
    reason = "each Unix platform reads its own subset of the arguments"
)]
pub(crate) fn prepare(
    #[cfg(windows)] std_cmd: &mut std::process::Command,
    #[cfg(unix)] steps: &mut crate::child::spawn::in_child::InChild,
    req: &ContainRequest,
    marker_present: bool,
    #[cfg_attr(
        not(windows),
        allow(
            unused_variables,
            reason = "only Windows can honour the caller's creation-flag request"
        )
    )]
    flags: &crate::command::flags::FlagsRequest,
    #[cfg_attr(
        not(target_os = "macos"),
        allow(unused_variables, reason = "drives the macOS fd-marker install only")
    )]
    reserved_fds: &[i32],
    #[cfg_attr(
        not(target_os = "macos"),
        allow(unused_variables, reason = "drives the macOS fd-marker install only")
    )]
    marker_suppressed: bool,
    #[cfg_attr(
        not(target_os = "linux"),
        allow(unused_variables, reason = "only a Linux cgroup leaf waits for its drain")
    )]
    teardown_warn_after: Option<std::time::Duration>,
    kernel: &crate::identity::SpawnKernel,
) -> Result<Prepared, Error> {
    let mode = req.mode;
    let is_root = is_root_spawn(marker_present, mode);

    #[cfg(windows)]
    let console = {
        use std::os::windows::process::CommandExt;
        let spawn =
            crate::command::flags::windows_spawn(req, *flags, is_root, crate::command::flags::SpawnBackend::Std)?;
        std_cmd.creation_flags(spawn.creation_flags);
        // Sound for THIS derivation and no other: `ConsoleFacts::of` reads only
        // CREATE_NEW_PROCESS_GROUP / DETACHED_PROCESS / CREATE_NEW_CONSOLE / CREATE_NO_WINDOW,
        // and std adds and removes none of them. The word is what cosca supplies, never what
        // `CreateProcessW` receives — see `crate::command::flags`. This process's console is read
        // here, once, before the create.
        crate::containment::windows::ConsoleFacts::at_spawn(spawn.creation_flags)
    };

    if mode.is_none() {
        return Ok(Prepared {
            mode: None,
            is_root: false,
            #[cfg(target_os = "linux")]
            cgroup_leaf: None,
            #[cfg(target_os = "linux")]
            unplaceable: None,
            #[cfg(target_os = "linux")]
            front: false,
            #[cfg(target_os = "macos")]
            marker: None,
            #[cfg(target_os = "macos")]
            marker_failure: None,
            #[cfg(windows)]
            console,
            #[cfg(windows)]
            frozen: flags.suspended.is_some(),
            kernel: std::sync::Arc::clone(kernel),
        });
    }
    // Linux: session mode or (cgroup v2 + process group).
    // Mechanism selection via `unix_setup_for` (setsid/pgroup mutual exclusivity):
    // Session → setsid only; Strongest/BestEffort → process_group(0) + try cgroup; TreeWalk → neither.
    #[cfg(target_os = "linux")]
    {
        if is_root && mode.is_some() {
            match unix_setup_for(mode) {
                UnixSetup::Session => {
                    // Session: setsid only — no process_group(0) (would EPERM).
                    crate::containment::unix::set_session(steps);
                    return Ok(Prepared {
                        mode,
                        is_root,
                        cgroup_leaf: None, // cgroup not used for Session
                        unplaceable: None,
                        front: false,
                        kernel: std::sync::Arc::clone(kernel),
                    });
                }
                UnixSetup::None => {
                    // TreeWalk: NO process group / setsid / cgroup — teardown is
                    // by identity so we can catch process-group escapees.
                    return Ok(Prepared {
                        mode,
                        is_root,
                        cgroup_leaf: None,
                        unplaceable: None,
                        front: false,
                        kernel: std::sync::Arc::clone(kernel),
                    });
                }
                UnixSetup::ProcessGroup => {
                    // Strongest and BestEffort: a new process group, whether or not there is a cgroup leaf.
                    steps.process_group();
                }
            }

            let strict = mode.is_some_and(ContainMode::is_strict);
            let (leaf, unplaceable) = if strict {
                // `Strongest` decides by the setup calls (see `leaf_if_offered`). A host that
                // offers no cgroup is the process group set above.
                match crate::containment::cgroup::leaf_if_offered(
                    crate::containment::cgroup::offered_cgroup(),
                    kernel,
                    teardown_warn_after,
                )? {
                    crate::containment::cgroup::Offer::Leaf(leaf) => (Some(leaf), None),
                    crate::containment::cgroup::Offer::NoCgroup => (None, None),
                    crate::containment::cgroup::Offer::Unplaceable(found) => (None, Some(found)),
                }
            } else {
                // A failed leaf creation degrades this spawn to the process group set above, and
                // `log_degrade` names the step that failed and the kernel's reason for it.
                match crate::containment::cgroup::try_create_leaf(kernel, teardown_warn_after) {
                    Ok(leaf) => (Some(leaf), None),
                    Err(e @ crate::containment::cgroup::LeafError::Unplaceable { .. }) => (None, Some(e)),
                    Err(e) => {
                        crate::containment::cgroup::log_degrade(&e);
                        (None, None)
                    }
                }
            };
            if let Some(ref l) = leaf {
                // The child's self-placement step. Under `Strongest` a failed placement stops the
                // child before `exec` (see `placement_step`). Otherwise it returns Ok (e.g.
                // EBUSY — "no internal processes" rule), so the spawn proceeds and `attach` falls
                // back to the already-configured process group. Both the sync and the tokio spawn
                // add this one step through `prepare`.
                // SAFETY: the leaf, which owns the fd, stays in `Prepared` until after the spawn.
                unsafe { steps.place(l.procs_fd(), strict) };
            }
            return Ok(Prepared {
                mode,
                is_root,
                cgroup_leaf: leaf,
                unplaceable,
                front: false,
                kernel: std::sync::Arc::clone(kernel),
            });
        }
        return Ok(Prepared {
            mode,
            is_root,
            cgroup_leaf: None,
            unplaceable: None,
            front: false,
            kernel: std::sync::Arc::clone(kernel),
        });
    }

    // Non-Linux Unix: process group or session (mutually exclusive).
    // Mechanism selection via `unix_setup_for`: Session → setsid only;
    // Strongest (= ProcessGroup on macOS) → the process group step.
    #[cfg(all(unix, not(target_os = "linux")))]
    if is_root && mode.is_some() {
        match unix_setup_for(mode) {
            UnixSetup::Session => crate::containment::unix::set_session(steps),
            UnixSetup::ProcessGroup => steps.process_group(),
            UnixSetup::None => {} // TreeWalk: no pre-spawn grouping (identity teardown)
        }
    }

    // macOS: install the inherited-fd marker for every contained root, regardless of the
    // requested mode (decision: the marker survives what the mode-specific mechanism above
    // does not). `marker_wanted` gates on root/mode/suppression. A failed install fails a
    // `Strongest` spawn; every other mode degrades to the mechanism the marker outranks.
    #[cfg(target_os = "macos")]
    let (marker, marker_failure) = if crate::containment::fdmarker::marker_wanted(mode, is_root, marker_suppressed) {
        match crate::containment::fdmarker::install(steps, reserved_fds, kernel) {
            Ok(marker) => (Some(marker), None),
            Err(e) if mode.is_some_and(ContainMode::is_strict) => return Err(e),
            Err(e) => (None, Some(e)),
        }
    } else {
        (None, None)
    };

    // Windows: stop the child inheriting this process's std handles. Contained spawns only, and
    // below the composition above so a refused spawn has mutated nothing. The creation-flag word
    // itself is applied at the top, since an uncontained spawn never reaches this point.
    #[cfg(windows)]
    crate::containment::windows::clear_std_handle_inheritance();

    // On `target_os = "linux"` only, every path through the `#[cfg(target_os = "linux")]` block
    // above returns, so this expression is unreachable there — but it is the live tail expression
    // on every other target.
    #[cfg_attr(
        target_os = "linux",
        expect(unreachable_code, reason = "the linux block above returns on every path")
    )]
    Ok(Prepared {
        mode,
        is_root,
        #[cfg(target_os = "linux")]
        cgroup_leaf: None,
        #[cfg(target_os = "linux")]
        unplaceable: None,
        #[cfg(target_os = "linux")]
        front: false,
        #[cfg(target_os = "macos")]
        marker,
        #[cfg(target_os = "macos")]
        marker_failure,
        #[cfg(windows)]
        console,
        #[cfg(windows)]
        frozen: flags.suspended.is_some(),
        kernel: std::sync::Arc::clone(kernel),
    })
}

/// Why a child could not be contained, and what failed in the cleanup the attach made of it (on
/// Windows, the kill of the job after a failed resume): the failed spawn returns the cause, with the
/// cleanup beside it (`cleanup` of [`Error::MayHaveStarted`]).
#[derive(Debug)]
pub(crate) struct AttachFailure {
    pub(crate) cause: Error,
    pub(crate) cleanup: Option<Failures>,
    /// Linux: that cleanup's [`ContainmentTeardown::left_running`], for the `detail` of the spawn's error.
    #[cfg(target_os = "linux")]
    pub(crate) left_running: Option<u32>,
    /// The program never ran, and the attach proves it: on Linux the child's own report (a
    /// `Strongest` child stopped before `exec` because its placement in its leaf was refused, or a
    /// child in any mode sent no report, which its steps only leave unsent by ending the child
    /// before `exec`); on Windows a strict root that could not be put in its Job Object and is proved not
    /// to have run (`prove_not_started`). Every other failure may have started the program.
    #[cfg_attr(
        not(any(target_os = "linux", windows)),
        allow(dead_code, reason = "read only by the Linux and Windows arms of the spawn")
    )]
    pub(crate) not_started: bool,
    /// The cause is the error of the failed identity read, which the mechanism cannot do without.
    pub(crate) needs_identity: bool,
    /// Windows: the root's initial thread, held suspended by the proof that the program never ran,
    /// until the caller has ended the process (see [`ProvenRoot`](crate::containment::windows::ProvenRoot)).
    /// Boxed so that a `Result` of an `AttachFailure` stays small (`clippy::result_large_err`).
    #[cfg(windows)]
    pub(crate) proven: Option<Box<crate::containment::windows::ProvenRoot>>,
    /// Windows: what the root's job did to it, which says what the caller still owes it.
    #[cfg(windows)]
    pub(crate) job_end: crate::containment::windows::JobEnd,
}

/// The not-started failure of a child that is not in its leaf (`reason`, in the leaf at `path`), or
/// `reason` back when the child may have run its program.
///
/// The program never ran when the child sent no report (its steps end it before `exec` after every
/// report it can send), or, under `strict`, its placement write failed (it stops before `exec`). A
/// failed write otherwise is a child that went on in the process group. The error names the leaf;
/// the write's errno is its source, and a failed read of `cgroup.procs` for the diagnosis a second
/// cause beside it. The diagnosis itself is said at `debug`.
#[cfg(target_os = "linux")]
pub(crate) fn not_started_failure(
    reason: crate::containment::cgroup::NotPlaced,
    path: &str,
    strict: bool,
) -> Result<AttachFailure, crate::containment::cgroup::NotPlaced> {
    use crate::containment::cgroup::NotEntered;
    let (detail, source) = match reason.report() {
        NotEntered::NotReported => (
            format!(
                "cgroup v2: the child did not report its placement in leaf cgroup {path}, so the program did not run"
            ),
            None,
        ),
        NotEntered::WriteFailed(errno) if strict => (
            format!("cgroup v2: the child could not be placed in its leaf cgroup {path}, so the program did not run"),
            Some(Error::io_cause(std::io::Error::from_raw_os_error(errno))),
        ),
        NotEntered::WriteFailed(_) | NotEntered::Unknown(_) => return Err(reason),
    };
    log::debug!(
        "cgroup v2: the program did not run: {report}",
        report = crate::error::Report(&reason)
    );
    let cause = Error::Containment { detail, source }.with_peers(reason.into_read_failure().map(Error::io_cause));
    Ok(AttachFailure {
        cause,
        cleanup: None,
        #[cfg(target_os = "linux")]
        left_running: None,
        not_started: true,
        needs_identity: false,
        #[cfg(windows)]
        proven: None,
    })
}

/// The failure of an attach whose child has no proven placement (`reason`, in `prepared`'s leaf):
/// the spawn could not read the child's status channel, so the child may be in the leaf, in its process
/// group (a `BestEffort` write that failed), or neither, and the program may have run. Nothing is built on
/// it, in any mode: the failure is the spawn's, whose teardown ends the child, and the containment is ended
/// here ([`Prepared::tear_down`]), each kill that failed in the failure's `cleanup`. The read's errno is the
/// error's source, and a failed read of `cgroup.procs` for the diagnosis a second cause beside it.
#[cfg(target_os = "linux")]
fn unproven_failure(
    mut prepared: Prepared,
    reason: crate::containment::cgroup::NotPlaced,
    errno: i32,
    child: ChildHandle<'_>,
) -> AttachFailure {
    log::debug!(
        "cgroup v2: the child's placement is unknown: {report}",
        report = crate::error::Report(&reason)
    );
    let leaf = prepared
        .cgroup_leaf
        .as_ref()
        .expect("only a child with a leaf has a placement to prove");
    let path = leaf.path().display().to_string();
    let ContainmentTeardown { failures, left_running } = prepared.tear_down(child);
    let cause = Error::Containment {
        detail: format!(
            "cgroup v2: the spawn could not read the child's status channel, so it is not known whether the \
             child entered its leaf cgroup {path}; the child is torn down"
        ),
        source: Some(Error::io_cause(std::io::Error::from_raw_os_error(errno))),
    }
    .with_peers(reason.into_read_failure().map(Error::io_cause));
    AttachFailure {
        cleanup: failures,
        left_running,
        ..AttachFailure::from(cause)
    }
}

impl AttachFailure {
    /// The failure of a mechanism that names the tree by the root's identity, whose read failed with `cause`.
    fn needs_identity(cause: Error) -> AttachFailure {
        AttachFailure {
            needs_identity: true,
            ..AttachFailure::from(cause)
        }
    }
}

impl From<Error> for AttachFailure {
    fn from(cause: Error) -> AttachFailure {
        AttachFailure {
            cause,
            cleanup: None,
            #[cfg(target_os = "linux")]
            left_running: None,
            not_started: false,
            needs_identity: false,
            #[cfg(windows)]
            proven: None,
            #[cfg(windows)]
            job_end: crate::containment::windows::JobEnd::NoJob,
        }
    }
}

/// Phase 2 (after spawn, before the `OwnedChild` adopts): attach the mechanism and bundle it with the
/// spawn's other achieved facts. Consumes `prepared` so Linux cgroup leaf ownership transfers
/// cleanly to the cgroup mechanism without requiring interior mutability — hence the
/// console facts are read off it first.
///
/// `id` is the identity the spawn read of the root, or the error of the read that failed. A
/// mechanism that names the tree by the root's identity (a tree walk, the macOS fd marker) fails the
/// attach with that error; one that attaches by pid or handle (a cgroup, a process group, a Job
/// Object) does not need it.
pub(crate) fn attach(
    #[cfg(unix)] pid: u32,
    id: Result<crate::identity::ProcessId, Error>,
    #[cfg(target_os = "linux")] child: ChildHandle<'_>,
    #[cfg(windows)] proc_handle: std::os::windows::io::RawHandle,
    prepared: Prepared,
) -> Result<Attachment, AttachFailure> {
    #[cfg(windows)]
    let console = prepared.console;
    let tree = attach_tree(
        #[cfg(unix)]
        pid,
        id,
        #[cfg(target_os = "linux")]
        child,
        #[cfg(windows)]
        proc_handle,
        prepared,
    )?;
    Ok(Attachment {
        tree,
        #[cfg(windows)]
        console,
    })
}

/// The tree-teardown half of [`attach`]: which mechanism owns this child's tree.
fn attach_tree(
    #[cfg(unix)] pid: u32,
    id: Result<crate::identity::ProcessId, Error>,
    #[cfg(target_os = "linux")] child: ChildHandle<'_>,
    #[cfg(windows)] proc_handle: std::os::windows::io::RawHandle,
    prepared: Prepared,
) -> Result<Tree, AttachFailure> {
    use crate::containment::treewalk::Walker;
    #[cfg(unix)]
    use crate::containment::unix::Group;
    // Linux: session, or cgroup v2 / process group.
    #[cfg(target_os = "linux")]
    {
        let mut prepared = prepared;
        if prepared.mode.is_some() {
            if prepared.is_root {
                // TreeWalk root: no kernel container / process group; teardown is
                // by identity: the one the spawn verified against the child's handle.
                if matches!(prepared.mode, Some(ContainMode::TreeWalk)) {
                    return Ok(Tree::contained(Mechanism::Walk(Walker::new(
                        id.map_err(AttachFailure::needs_identity)?,
                        prepared.kernel,
                    ))));
                }

                let raw_pid = pid;
                debug_assert!(
                    raw_pid <= i32::MAX as u32,
                    "pid {raw_pid} exceeds i32::MAX; pgid cast would truncate"
                );
                let pgid = raw_pid as i32;

                // Session mode: setsid was applied pre-spawn; no cgroup.
                // pgid == sid == pid for the session leader; killpg works.
                if matches!(prepared.mode, Some(ContainMode::Session)) {
                    return Ok(Tree::contained(Mechanism::Group(Group::session(pgid, prepared.kernel))));
                }

                // Strongest and BestEffort: the cgroup leaf if `prepare` made one, else the
                // process group.
                if let Some(mut leaf) = prepared.cgroup_leaf.take() {
                    // The child's placement write can fail (EBUSY — the "no internal processes" rule
                    // when the supervisor is itself an undelegated leaf). The child's own
                    // report of that write decides membership; re-reading cgroup.procs cannot,
                    // because it lists only live tasks and a placed child may already have
                    // exited. The spawn read that report from the child's status channel and
                    // recorded it on the leaf; taking the verdict waits for nothing and
                    // releases the leaf's fd.
                    match leaf.take_placement(child) {
                        Ok(()) => {
                            return Ok(Tree::contained(Mechanism::Cgroup(leaf)));
                        }
                        // Nothing of the child's is in the leaf: its final report is not Placed. The
                        // process group set pre-spawn is the real container; the leaf is
                        // removed without writing cgroup.kill.
                        Err(reason) => {
                            // A report the spawn could not read proves nothing: no containment is built
                            // on it, and the leaf, which may hold the child, is killed through.
                            if let crate::containment::cgroup::NotEntered::Unknown(errno) = reason.report() {
                                prepared.cgroup_leaf = Some(leaf);
                                return Err(unproven_failure(prepared, reason, errno, child));
                            }
                            let path = leaf.path().display().to_string();
                            leaf.remove_unentered();
                            let strict = prepared.mode.is_some_and(ContainMode::is_strict);
                            return match not_started_failure(reason, &path, strict) {
                                Ok(failure) => Err(failure),
                                // A failed write under `BestEffort` is a child that went on to run
                                // in the process group set before the spawn: a degrade.
                                Err(reason) => {
                                    crate::containment::cgroup::log_degrade(&reason);
                                    Ok(Tree::contained(Mechanism::Group(Group::process_group(
                                        pgid,
                                        prepared.kernel,
                                    ))))
                                }
                            };
                        }
                    }
                }
                // No cgroup leaf (none offered, or a `BestEffort` spawn made none): the process
                // group set pre-spawn.
                return Ok(Tree::contained(Mechanism::Group(Group::process_group(
                    pgid,
                    prepared.kernel,
                ))));
            } else {
                // Nested member: it joined the ancestor's cgroup/process group (or the
                // root's tree-walk) rather than creating its own, so it owns no teardown —
                // the outermost root tears the whole tree down.
                return Ok(Tree::delegated());
            }
        }
    }

    // macOS. The identity is taken only where the tree's name needs it ([`TreeName::needs_identity`]).
    #[cfg(target_os = "macos")]
    {
        let raw_pgid = || {
            debug_assert!(
                pid <= i32::MAX as u32,
                "pid {pid} exceeds i32::MAX; pgid cast would truncate"
            );
            pid as i32
        };
        match prepared.tree_name() {
            // Installed for every contained root regardless of mode, so it takes priority over the
            // mode-specific mechanism: it survives the setsid/reparenting/exec that one does not.
            TreeName::Marker => {
                let pgid = match prepared.mode {
                    Some(ContainMode::TreeWalk) => None,
                    _ => Some(raw_pgid()),
                };
                let marker = prepared.marker.expect("only a root with a marker is named by it");
                return Ok(Tree::contained(Mechanism::Marker(
                    crate::containment::fdmarker::Marker::new(marker, id.map_err(AttachFailure::needs_identity)?, pgid),
                )));
            }
            // No process group; identity teardown.
            TreeName::Walk => {
                return Ok(Tree::contained(Mechanism::Walk(Walker::new(
                    id.map_err(AttachFailure::needs_identity)?,
                    prepared.kernel,
                ))));
            }
            // The child made itself the leader of its group or session before exec, so pgid == pid, and
            // killpg tears either down.
            TreeName::Group => {
                let group = match prepared.mode {
                    Some(ContainMode::Session) => Group::session(raw_pgid(), prepared.kernel),
                    _ => Group::process_group(raw_pgid(), prepared.kernel),
                };
                return Ok(Tree::contained(Mechanism::Group(group)));
            }
            // Nested member: it joined the ancestor's process group (or the root's tree-walk) rather
            // than creating its own, so it owns no teardown: the outermost root tears the whole tree
            // down.
            TreeName::NotItsOwn if prepared.mode.is_some() => {
                if prepared.marker.is_some() {
                    log::warn!(
                        "fd marker: a nested spawn's prepare() unexpectedly produced a marker; \
                         a nested member must inherit the root's marker, never create its own \
                         — discarding it"
                    );
                    debug_assert!(
                        false,
                        "a nested member inherits the root's marker and must never create one"
                    );
                }
                return Ok(Tree::delegated());
            }
            // Uncontained: below.
            TreeName::NotItsOwn => {}
        }
    }

    // Windows: a Job Object, or for a request that accepts less, TreeWalk.
    #[cfg(windows)]
    {
        if prepared.mode.is_some() && prepared.is_root {
            // TreeWalk root: no job; identity teardown, with CTRL_BREAK to the group as cooperative
            // term when the root leads one (the default for a contained spawn).
            if matches!(prepared.mode, Some(ContainMode::TreeWalk)) {
                return Ok(Tree::contained(Mechanism::Walk(Walker::new(
                    id.map_err(AttachFailure::needs_identity)?,
                    prepared.kernel,
                ))));
            }
            // A frozen root is assigned its job and left suspended. It gets no `TreeWalk` fallback:
            // a frozen root without a job would have nothing to kill it if its owner died.
            if prepared.frozen {
                return match crate::containment::windows::assign_held(proc_handle, prepared.kernel) {
                    Ok(job) => Ok(Tree::contained(Mechanism::Job(job))),
                    Err(e) => Err(Error::Containment {
                        detail: "the frozen child could not be put in its Job Object".to_owned(),
                        source: Some(Error::io_cause(e)),
                    }
                    .into()),
                };
            }
            let strict = prepared.mode.is_some_and(ContainMode::is_strict);
            match crate::containment::windows::attach_job(proc_handle, strict, std::sync::Arc::clone(&prepared.kernel))
            {
                Ok(Some(job)) => return Ok(Tree::contained(Mechanism::Job(job))),
                Ok(None) => {
                    // Fall back to the universal TreeWalk mechanism rather than silently yielding no
                    // containment.
                    // The root leads its own group unless the caller opted out, so `terminate`'s
                    // CTRL_BREAK still reaches it.
                    return Ok(Tree::contained(Mechanism::Walk(Walker::new(
                        id.map_err(AttachFailure::needs_identity)?,
                        prepared.kernel,
                    ))));
                }
                Err(failure) => return Err(failure),
            }
        } else if prepared.mode.is_some() {
            // Nested member: it inherits the ancestor's job (or the root's tree-walk; no
            // new job is created), so it owns no teardown — the outermost root's job tears
            // the whole tree down.
            return Ok(Tree::delegated());
        }
    }

    // Uncontained (or unsupported platform).
    let _ = prepared;
    Ok(Tree::none())
}

#[cfg(test)]
#[path = "dispatch_tests.rs"]
mod dispatch_tests;
