//! Process-tree containment. Spawn a child as a kill-group root and tear the
//! whole tree down as a unit. Mechanisms, strongest first, all *best-effort in
//! their own way* (the variant names the teardown method, not a quality grade):
//!
//! - [`Containment::CgroupV2`] (Linux): leaf cgroup + `cgroup.kill` — fork-proof.
//! - [`Containment::JobObject`] (Windows): Job + `KILL_ON_JOB_CLOSE`.
//! - [`Containment::ProcessGroup`]/[`Containment::Session`] (Unix): `killpg`.
//! - [`Containment::FdMarker`] (macOS): inherited-fd marker sweep — survives setsid/reparenting.
//! - [`Containment::TreeWalk`] (all): identity-aware descendant kill at teardown.
//! - [`Containment::Delegated`]: a nested member — it owns no tree.
//! - [`Containment::None`]: not contained — lone-process semantics.
//!
//! This is NOT a security sandbox: a determined child escapes every mechanism
//! (broker-spawned helpers, privilege, `setsid` out of a process group). It
//! reliably tears down *cooperative* trees and reports the achieved guarantee.
//!
//! [`Containment`] answers "who tears this tree down". What cooperative signal `terminate()`
//! sends the child is an independent axis — see [`stop`](crate::stop).

use std::fmt;

/// The teardown mechanism actually achieved for a spawned child (queried via
/// `Child::containment()`). Runtime-detected — the same binary meets hosts with
/// and without cgroup v2 / inside and outside an existing job. A request that asks for
/// [`ContainMode::Strongest`] gets the strongest mechanism its host offers or an error; one that
/// asks for [`ContainMode::BestEffort`] may get a weaker one.
///
/// Every variant but [`None`](Containment::None) and [`Delegated`](Containment::Delegated) has a tree
/// that [`kill_tree`](crate::Child::kill_tree) and [`terminate_tree`](crate::Child::terminate_tree) act
/// on. Of those, [`CgroupV2`](Containment::CgroupV2), [`JobObject`](Containment::JobObject) and
/// [`FdMarker`](Containment::FdMarker) also have a drain edge, which
/// [`wait_tree`](crate::Child::wait_tree) waits on. A tree call or wait that the variant cannot serve
/// returns [`Error::Unsupported`](crate::error::Error::Unsupported).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Containment {
    /// Linux cgroup v2 leaf + `cgroup.kill`. Fork-proof; a confined child can't leave.
    ///
    /// Dropping the handle kills the tree, waits for it to drain, then removes the leaf directory
    /// once, reporting at `warn` a leaf that still refuses removal: something another party put
    /// there since — a process moved in, a child cgroup, or a mount. See
    /// [`kill_on_drop`](crate::Command::kill_on_drop) for how long the wait can run.
    ///
    /// The removal goes by the leaf's name, checked first against the leaf cosca holds. A party
    /// with write access to the delegated parent, which already controls the subtree, can still
    /// swap the name between the check and the removal.
    ///
    /// Each leaf holds an inotify instance for its lifetime, to watch its drain; it counts against
    /// `fs.inotify.max_user_instances` (128 per user by default). A spawn that cannot get one is
    /// not contained in a leaf: it fails under `Strongest`, and degrades, as for any other failed
    /// step, under `BestEffort`. The first
    /// [`wait_tree`](crate::Child::wait_tree) on a handle that finds the tree still running, and
    /// may block, also starts one thread, owned by that handle, which reads the watch for every
    /// wait on it; dropping the handle stops and joins it. A wait that finds the tree drained, or
    /// whose timeout has already passed, starts none.
    ///
    /// A handle that opted out — [`Child::detach`](crate::Child::detach) or
    /// [`kill_on_drop(false)`](crate::Command::kill_on_drop) — never kills, and removes the leaf
    /// only if the tree has already exited; see `kill_on_drop` for when it stays.
    CgroupV2,
    /// Windows Job Object + `KILL_ON_JOB_CLOSE`. Kernel-enforced for direct descendants.
    JobObject,
    /// Unix process group (`setpgid`/`process_group(0)`) + `killpg`.
    ///
    /// The tree is the group: the processes in it when the kill is sent, and those a listing of it
    /// after the send finds, which are sent `SIGKILL` again. [`kill_tree`](crate::Child::kill_tree)
    /// waits for those, the root among them. A process that moved itself to another group or session
    /// (`setpgid`, `setsid`), the root included, is outside the tree: it is neither killed nor waited
    /// for. One whose move out of the group overlaps the send may have been killed: it is outside the
    /// tree too, and is not waited for.
    ProcessGroup,
    /// Unix session (`setsid`) + `killpg` of the session's first group, which the root leads. Its kill
    /// covers that group as for [`ProcessGroup`](Containment::ProcessGroup). The root, a session leader,
    /// cannot leave it; a member that moved itself to another group or session is outside the tree.
    Session,
    /// macOS inherited-fd marker: every descendant carries an inherited pipe descriptor, so
    /// membership survives `setsid`, `setpgid`, double-fork reparenting to launchd and `exec`.
    /// Teardown kills the union of three channels: marker holders and the ppid walk each
    /// verify the target's identity before signalling; the process group (when one was
    /// created) is signalled by `killpg(pgid)` with no additional re-verification beyond what
    /// the process-group mechanism already does — the same pgid-reuse caveat documented in
    /// `src/containment/unix.rs` applies to the FIRST group signal exactly as it does today.
    /// `kill_tree` (SIGKILL) re-snapshots the host and repeats until a pass finds nothing or the
    /// new-identity count stops falling (no fixed pass count). `Err` can then also mean the tree
    /// was still forking: a process forked during the last pass may be left running. A LATER pass
    /// re-signals the group too (closing a gap the single-shot `ProcessGroup` mechanism does not
    /// need to close: a process joining the group strictly between passes), but ONLY when that pass's own
    /// marker-holder scan just confirmed a live, `getpgid`-verified member of the group — proof
    /// the pgid had not yet been recycled at that instant — so a later pass never adds a NEW,
    /// unconditional instance of the reuse risk beyond pass 1's existing one (see
    /// `Marker::sweep_pass`, `src/containment/fdmarker.rs`, for the full argument and its
    /// stated limits). `terminate_tree` (SIGTERM, catchable and ignorable) takes exactly one
    /// pass and does not chase forks. In that pass, and in a chosen signal sent to a tree, the signal
    /// goes to the tree's process group, where it has one, and once by its identity to each member the
    /// walk or the marker scan finds; a member of the group that the walk or the scan also finds is sent
    /// it twice. Two sends of one signal pending together merge, so a handler that keeps its process
    /// running runs once or twice.
    ///
    /// See [`ProcessGroup`](Containment::ProcessGroup) for which roots `kill_tree` waits for.
    ///
    /// Naive-child containment, not a sandbox. A member leaves the set by closing the
    /// descriptor, by being spawned through a path that scrubs inherited descriptors (Python's
    /// `subprocess`, Node's `child_process`, `POSIX_SPAWN_CLOEXEC_DEFAULT`,
    /// [`Command::close_fds`](crate::Command::close_fds)), by changing credentials (e.g.
    /// `exec`ing a setuid binary makes its fd table unqueryable), or by being otherwise
    /// unqueryable — a holder whose identity or fd table the OS refuses to report is left running
    /// rather than signalled blind. The marker descriptor is inherited-only, not
    /// an IPC channel: a member that writes to it blocks (nothing drains it), and after
    /// `detach()` a write raises `SIGPIPE` instead. A spawn elevated THROUGH a `sudo`/`doas`/
    /// `pkexec` wrapper never reports this variant, since that wrapper closes every descriptor
    /// >= 3 before exec; an already-elevated caller's spawn has no such wrapper and can.
    ///
    /// A `sudo` run as an ordinary program, not through [`elevate`](crate::Command::elevate), reports this
    /// variant. Where it stays to wait for its command (as macOS sets it up), it keeps the marker itself and
    /// closes it for the command: [`wait_tree`](crate::Child::wait_tree) waits for `sudo`, and does not see what
    /// the command leaves behind. A root that closes the marker itself and runs on is answered with
    /// [`TreeDrain::RootUnmarked`].
    ///
    /// A program started without cosca during the spawn can inherit the marker too: see
    /// [`spawn_lock`](crate::spawn_lock).
    FdMarker,
    /// Identity-aware descendant enumeration at teardown. It reaches only the processes linked to the
    /// root by parent when it reads the process list. Not reached, each with its subtree:
    ///
    /// - a process forked after that read;
    /// - a process that an intermediate parent's earlier exit unlinked from the root (a daemon's double
    ///   fork);
    /// - a child whose parent, the root included, gives up its pid before the walk has proved it as
    ///   that child's parent, or on Unix exits before the walk has read the child;
    /// - on Linux, a process that `/proc` hides (a `hidepid` mount option other than 0);
    /// - a process whose identity cannot be read, or whose parent the walk cannot prove still holds
    ///   its pid.
    ///
    /// A `kill_tree` reports each process of the last kind as an
    /// [`Error::MemberNotKilled`](crate::error::Error::MemberNotKilled), except one the handle holds from an
    /// earlier walk and this call killed by its identity; on Unix a `terminate_tree` signals
    /// the others and is an [`Error::Unassessable`](crate::error::Error::Unassessable) naming it, or an
    /// [`Error::Containment`](crate::error::Error::Containment) when another process refused the signal. After a
    /// walk of a `Child`'s tree met one, no graceful tree shutdown or later `kill_tree` of that child is `Ok`:
    /// one that leaves nothing else is `Unassessable`. On macOS a process anywhere on the host that refuses
    /// the listing's read of its parent fails the listing itself: no walk is made, and both calls fail. On
    /// Windows a walk does not count one that the process list's order shows was created before its parent. There
    /// `terminate_tree` walks only if its stop action does. The default action does not;
    /// `stop::send_wm_close` does, and warns of such a process if it posted to a window, or else fails.
    ///
    /// It names the tree by the root's identity, so a spawn whose root's identity the OS refuses to
    /// report (see [`Child::id`](crate::Child::id)) fails with that error rather than returning one.
    TreeWalk,
    /// A nested member of an ancestor's containment, spawned below a root that marks its descendants
    /// ([`Nesting::Mark`]; see [`ContainMode`] for the exception). It owns no tree.
    ///
    /// It is still independently signallable through its own handle, by its child's stop action
    /// ([`Child::terminate`](crate::Child::terminate)) — owning no tree is not the same as having no
    /// cooperative shutdown.
    Delegated,
    /// No containment — `kill`/drop act on the lone process.
    None,
}

/// Whether every member of the contained tree has exited (not reaped — a descriptor/kernel-state
/// change, never a collected zombie; a caller wanting a status still waits on the root).
///
/// `AllMembersExited` and `AllMarkersClosed` are NOT interchangeable evidence, despite both
/// meaning "nothing more to wait for from this channel". [`Containment::CgroupV2`]'s
/// `cgroup.events` `populated` field and [`Containment::JobObject`]'s job membership count are
/// KERNEL-OWNED: a live process cannot leave a job, and leaves a cgroup only when a process allowed
/// to write the cgroup tree moves it to another cgroup, which takes it out of the tree. So
/// `AllMembersExited` from either is positive, sufficient proof that every process still in the tree
/// has exited — safe to skip a hard sweep on. A process moved out of a cgroup, the root included, is
/// not covered by it. [`Containment::FdMarker`]'s pipe EOF is ADVISORY, not membership-owning: a live process
/// can leave the marker's holder set early by closing its own copy of the inherited descriptor
/// (deliberately, or as a side effect of something else it does) while remaining alive. The wait
/// looks for that in the root alone and answers `RootUnmarked`; a descendant that did it goes unseen.
/// Treat `AllMarkersClosed` as "no more evidence of survivors from this channel", never as proof no
/// survivor exists; in particular, never use it alone to skip a hard sweep.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TreeDrain {
    /// Every member of the tree has exited, confirmed by a kernel-owned membership count. Statuses have
    /// NOT been collected. On a cgroup leaf below Linux 6.19 this can come before a member's exit is reported to its
    /// parent and to those who wait on its pidfd.
    AllMembersExited,
    /// The macOS fd marker's last held copy of the marker descriptor closed. Advisory, not
    /// authoritative — see this type's own doc.
    AllMarkersClosed,
    /// The macOS fd marker's last held copy closed while the root ran on, and no kill through this handle
    /// had reached the root: the root itself closed the descriptor, as a program does that closes every
    /// descriptor it did not open. It says nothing about the tree, which may be running whole.
    RootUnmarked,
    /// The tree was not seen drained by the deadline.
    MembersRemain,
}

impl TreeDrain {
    /// Whether this verdict is, on its own with no corroboration, positive kernel-confirmed
    /// proof the whole tree exited — strong enough that a hard sweep afterward would be pure
    /// overhead and can be skipped. Only `AllMembersExited` qualifies; see this type's own doc
    /// for why `AllMarkersClosed` does not, and `RootUnmarked` says nothing of the tree. Named for the
    /// decision, not the mechanism, and matched exhaustively (no wildcard) so adding a future
    /// variant is a compile error HERE — the one place this decision is made — rather than a silent
    /// default at every call site that would otherwise need its own copy of this match.
    pub(crate) fn permits_skipping_sweep(&self) -> bool {
        match self {
            TreeDrain::AllMembersExited => true,
            TreeDrain::AllMarkersClosed | TreeDrain::RootUnmarked | TreeDrain::MembersRemain => false,
        }
    }

    /// This verdict of a drain that did not show the root
    /// ([`DrainEdge::showed_root`](drain_edge::DrainEdge::showed_root)): the root runs outside what drained.
    /// A marker's then says nothing of the tree. A kernel-owned membership's still holds for every process
    /// in the tree, which the root has left.
    pub(crate) fn with_root_outside(self) -> TreeDrain {
        match self {
            TreeDrain::AllMarkersClosed | TreeDrain::RootUnmarked => TreeDrain::RootUnmarked,
            TreeDrain::AllMembersExited | TreeDrain::MembersRemain => self,
        }
    }
}

impl fmt::Display for Containment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Containment::CgroupV2 => "cgroup v2",
            Containment::JobObject => "job object",
            Containment::ProcessGroup => "process group",
            Containment::Session => "session",
            Containment::FdMarker => "inherited-fd marker",
            Containment::TreeWalk => "process-tree walk",
            Containment::Delegated => "delegated",
            Containment::None => "none",
        })
    }
}

/// The teardown strategy a caller *requests* via `Command::contain_with`.
///
/// What a spawn gets is the request's mechanism, except under a contained root that marks its
/// descendants (see [`Nesting`]): that spawn is [`Containment::Delegated`], except a
/// [`Session`](ContainMode::Session) spawn on Unix, which is a root of its own. A `Delegated` spawn gets
/// no container of its own and owns no tree, and [`Child::containment`](crate::Child::containment)
/// reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ContainMode {
    /// The strongest kernel container this host offers, or an error: the mechanism is chosen by what
    /// the host offers, and a failure to set it up fails the spawn with [`Error::Containment`] naming
    /// the mechanism and the cause, before the program runs. It never falls back to a weaker one;
    /// [`ContainMode::BestEffort`] does. A nested spawn is the exception: see [`Nesting`].
    ///
    /// - **Linux:** a cgroup v2 leaf, when the host offers one: `/proc/self/cgroup` names this
    ///   process's cgroup in the unified hierarchy, and the kernel lets this process use it. The
    ///   setup calls decide that, not a permission check beforehand. A host that offers none (no
    ///   `/proc/self/cgroup`, a cgroup v1 host, or a refusal from the kernel (`EACCES`, `EPERM` or
    ///   `EROFS`) when the own cgroup is opened, the leaf is made, or the leaf's `cgroup.procs` is
    ///   opened, or an own cgroup its mount does not show) gets a process group, with no error; so
    ///   does a host whose new leaf has no `cgroup.kill` (a kernel before Linux 5.14), that
    ///   refuses the `openat2` that holds the new leaf, or that cannot place a task in it, and the
    ///   leaf is removed. A host cannot place a task where it gives no cgroup id for the leaf, or
    ///   where neither `PIDFD_GET_INFO` (absent before Linux 6.13, or refused) nor `/proc` (an outer
    ///   pid namespace's, missing, refused, or not one that can be checked) places this process, or
    ///   where it refuses the check's own steps (`pidfd_open`, a fork with a pidfd) with `ENOSYS`,
    ///   `EPERM`, `EACCES` or `EOPNOTSUPP`. A check that fails for a passing reason (a shortage of
    ///   descriptors or memory, `EIO`, `EINTR`, `EAGAIN`) fails the spawn. So does every other
    ///   failure: a limit such as `cgroup.max.depth`, the inotify watch, and the
    ///   child's own placement write, whose failure stops the child before `exec`. A child whose
    ///   placement the spawn cannot learn (its status channel cannot be read) is not trusted to be
    ///   in its leaf: the spawn fails as [`Error::MayHaveStarted`], with the child torn down and
    ///   the leaf killed through.
    /// - **macOS:** the inherited-fd marker, always offered. A failure to install it fails the
    ///   spawn. An explicit [`Session`](ContainMode::Session) or [`TreeWalk`](ContainMode::TreeWalk)
    ///   installs the marker too, and degrades when it fails.
    /// - **Windows:** a Job Object, always offered. A failure to create the Job or assign the child
    ///   to it fails the spawn: the child, created suspended, is terminated and reaped before it
    ///   runs, and the error is an [`Error::Containment`] naming the Job Object, with the OS error as
    ///   its source. The spawn answers not started only when it has proved that from the process: its
    ///   initial thread is still suspended, it has no other thread, and the loader has not
    ///   initialised it. Otherwise it answers [`Error::MayHaveStarted`], whose source is an
    ///   [`Error::Containment`] naming the Job Object. That error's detail says that it could not be
    ///   shown that the program did not run, and what the proof saw, or that it could not be told;
    ///   its source is the failed assignment, with a failed read and a failed undo beside it.
    ///
    /// [`Error::Containment`]: crate::error::Error::Containment
    /// [`Error::MayHaveStarted`]: crate::error::Error::MayHaveStarted
    Strongest,
    /// The strongest kernel container that sets up, else the next one down, rather than an error.
    /// A cgroup v2 leaf on Linux, a Job Object on Windows and the inherited-fd marker on macOS,
    /// each falling back (to a process group on Linux and macOS, to [`ContainMode::TreeWalk`] on
    /// Windows) rather than to no containment. A fallback is logged at `warn`, and
    /// [`Child::containment`](crate::Child::containment) reports what the spawn got. A nested spawn is
    /// the exception: see [`Nesting`].
    ///
    /// - **Linux:** a failed step of setting up the leaf (no cgroup offered, no `cgroup.kill`, the
    ///   leaf's directory, `cgroup.procs` or inotify watch), or a child whose placement write
    ///   failed, degrades to the process group the spawn set up. A child that ends before it
    ///   reports its placement never ran its program, so that spawn fails as one that did not
    ///   start, as under `Strongest`, instead of handing back a child that never ran. A child
    ///   whose placement the spawn cannot learn does not degrade either: it fails as under
    ///   `Strongest`.
    /// - **macOS:** a failed install of the fd marker degrades to the process group.
    /// - **Windows:** a child that cannot be assigned to its Job Object is resumed anyway and
    ///   contained by [`ContainMode::TreeWalk`].
    ///
    /// [`Error::Containment`]: crate::error::Error::Containment
    BestEffort,
    /// Identity-aware process-tree walk at teardown — selectable directly (e.g.
    /// for a child known to `setsid` out of a process group). On Linux and Windows the spawn gets
    /// [`Containment::TreeWalk`], which says what the walk reaches. A cgroup (Linux, where the host
    /// offers one) or a Job Object (Windows), which [`Strongest`](ContainMode::Strongest) picks,
    /// keeps a member whatever its parent link. On macOS this mode installs the fd marker too, and
    /// the spawn gets [`Containment::FdMarker`], which also holds a process that keeps the marker's
    /// descriptor. Where the marker cannot be installed, or the spawn is elevated through a wrapper,
    /// it gets `TreeWalk`. The spawn fails if the OS refuses to report the root's identity.
    TreeWalk,
    /// Unix session containment via `setsid`: the child becomes a session leader
    /// and process-group leader, detached from any controlling terminal.
    /// Teardown sends `SIGKILL`/`SIGTERM` to the process group (which equals the
    /// session's initial process group). Useful for daemon-like children that
    /// must not inherit the parent's controlling terminal.
    ///
    /// **Mutual exclusivity:** `setsid` makes the child a session *and*
    /// process-group leader simultaneously; `setpgid`/`process_group(0)` on a
    /// session leader fails with `EPERM`. Therefore `Session` applies `setsid`
    /// *instead of* `process_group(0)` — never both.
    ///
    /// **The tree is the session's first group:** a member that calls `setsid` or `setpgid` itself
    /// leaves it, and is neither killed nor waited for, as under
    /// [`Containment::ProcessGroup`]. `Session` provides TTY detach and session grouping; it is not
    /// a security sandbox.
    ///
    /// On macOS this request installs the fd marker as well, and still degrades to the session
    /// when that fails. On Windows this request is treated as `Strongest`, failures included.
    ///
    /// On Unix a `Session` spawn below a root that marks its descendants (see [`Nesting`]) is not
    /// [`Containment::Delegated`]: it is a root of its own. Where the enclosing root is a process group
    /// or a session, that root's teardown does not reach it.
    Session,
}

impl ContainMode {
    /// Whether the mechanism this mode picks is the only one it accepts: a failure to set it up
    /// fails the spawn, where every other mode degrades to the mechanism below it. `Session` has no
    /// session on Windows, and is a Job Object there as `Strongest` is.
    pub(crate) fn is_strict(self) -> bool {
        match self {
            ContainMode::Strongest => true,
            ContainMode::Session => cfg!(windows),
            ContainMode::BestEffort | ContainMode::TreeWalk => false,
        }
    }
}

/// Whether a kill-group root marks its descendants as already-contained.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Nesting {
    /// Mark descendants (default): a contained spawn below this root is
    /// [`Containment::Delegated`], except a [`ContainMode::Session`] spawn on Unix, which is a root
    /// of its own. Where this root is a process group or a session, its teardown does not reach that
    /// spawn.
    #[default]
    Mark,
    /// Leave descendants unmarked: a contained child's own contained spawns
    /// create their own groups (which nest inside this one on Windows). Where the host's containment
    /// does not nest (a process group), this root's teardown does not reach what is in the inner group.
    Opaque,
}

/// The resolved containment request carried on a `Command` (crate-internal).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ContainRequest {
    /// `None` = not contained.
    pub mode: Option<ContainMode>,
    pub nesting: Nesting,
}

impl Default for ContainRequest {
    fn default() -> ContainRequest {
        ContainRequest {
            mode: None,
            nesting: Nesting::Mark,
        }
    }
}

/// The reserved, inherited env marker for kill-group root detection. Windows jobs nest but Unix process
/// groups do not, so descendants of a marking root inherit this marker and join its group instead of
/// creating one, except a `Session` spawn on Unix, which is a root of its own. **Reserved and
/// load-bearing: nothing outside this crate may set it.**
pub(crate) const NESTED_ENV: &str = "__COSCA_GROUP_ROOT";

#[cfg(unix)]
#[path = "containment/unix.rs"]
pub(crate) mod unix;

#[path = "containment/cgroup.rs"]
pub(crate) mod cgroup;

#[cfg(windows)]
#[path = "containment/windows.rs"]
pub(crate) mod windows;

/// The public Job Object primitive — see [`job::Job`].
#[cfg(windows)]
#[path = "containment/job.rs"]
pub(crate) mod job;
#[cfg(windows)]
pub use job::Job;

#[path = "containment/enumerate.rs"]
pub(crate) mod enumerate;

#[cfg(target_os = "macos")]
#[path = "containment/fdmarker.rs"]
pub(crate) mod fdmarker;

#[cfg(any(target_os = "macos", test))]
#[path = "containment/sweep_passes.rs"]
pub(crate) mod sweep_passes;

#[path = "containment/treewalk.rs"]
pub(crate) mod treewalk;

#[path = "containment/dispatch.rs"]
pub(crate) mod dispatch;

#[path = "containment/mechanism.rs"]
pub(crate) mod mechanism;

#[path = "containment/drain_edge.rs"]
pub(crate) mod drain_edge;

#[cfg(test)]
#[path = "containment/fake.rs"]
pub(crate) mod fake;

#[path = "containment/tree.rs"]
mod tree;

#[path = "containment/tree_kill.rs"]
pub(crate) mod tree_kill;

#[path = "containment/kill_remainder.rs"]
pub(crate) mod kill_remainder;

#[cfg(target_os = "linux")]
#[path = "containment/tree_freeze.rs"]
mod tree_freeze;

#[path = "containment/root.rs"]
mod root;

#[path = "containment/skip.rs"]
mod skip;
#[cfg(target_os = "linux")]
pub(crate) use dispatch::ChildHandle;
#[cfg(unix)]
pub(crate) use dispatch::DropView;
#[allow(
    unused_imports,
    reason = "not every re-exported name here is consumed on every target/feature combination; re-exporting uniformly beats per-item cfg_attr gating"
)]
pub(crate) use dispatch::{attach, prepare, Attachment, Prepared, TreeKilled};
#[cfg(unix)]
pub(crate) use dispatch::{child_marker_op, MarkerOp};
#[allow(unused_imports, reason = "a mechanism is named outside containment/ only by tests")]
pub(crate) use mechanism::{Contains, Mechanism};
#[cfg(all(test, unix))]
pub(crate) use root::Refusal;
pub(crate) use root::Root;
#[cfg(target_os = "linux")]
pub(crate) use root::RootPidfd;
#[cfg(unix)]
pub(crate) use root::Seen;
#[cfg(unix)]
pub(crate) use root::{check_number, NotItsGroup};
#[cfg(windows)]
pub(crate) use skip::earlier_of;
pub(crate) use skip::{SendAnswer, Skip, TerminateOutcome, TreeStop, UnsentKind};
#[cfg(unix)]
pub(crate) use skip::{SkipCall, SkippedKill, Why};
pub(crate) use tree::{Call, KillTree, Tree, TreeKilledNow, UnwalkedKill};
#[cfg(target_os = "linux")]
pub(crate) use tree_freeze::{FreezeOutcome, TreeFreeze, TreeFreezer};
#[allow(
    unused_imports,
    reason = "a wait is named outside containment/ only by the callers that wait; the rest send alone"
)]
pub(crate) use tree_kill::{KillWait, MemberName, RootReach, TreeKill, UnrootedWait};

#[cfg(target_os = "macos")]
#[path = "containment/marker_eof.rs"]
pub(crate) mod marker_eof;

#[cfg(test)]
#[path = "containment_tests.rs"]
mod containment_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "containment/strongest_tests.rs"]
mod strongest_tests;

#[cfg(all(test, windows))]
#[path = "containment/strongest_windows_tests.rs"]
mod strongest_windows_tests;
