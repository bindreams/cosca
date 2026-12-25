//! Identity-aware process-tree teardown — the cross-platform mechanism, used
//! both when requested directly (`ContainMode::TreeWalk`) and as the terminal
//! fallback on Windows, where a job-assign failure falls back to it for `ContainMode::BestEffort`
//! only; `ContainMode::Strongest` fails the spawn.
//!
//! Unlike a kernel container, this mechanism has no enforced membership: at
//! teardown it takes a `(pid, ppid)` snapshot of the host, walks the ppid chain
//! down from the root, and kills each *genuine* descendant by identity. It is
//! best-effort and reports as [`crate::containment::Containment::TreeWalk`], whose doc lists what it
//! misses: among them reparented orphans (on Unix, a child whose parent exited before the walk read
//! the child, so its ppid no longer chains to the root), a child whose parent, the root included,
//! gives up its pid before the walk has proved it as that child's parent, with its subtree (see the
//! parent read below), and broker-spawned escapes. On Windows it also
//! misses a genuine descendant whose creator exited and whose creator's pid now belongs to a later
//! in-tree process, with its subtree (see the parent-order rule below).
//!
//! # The PID-reuse / stale-ppid defense
//!
//! A `(pid, ppid)` snapshot is racy: a candidate's `pid` may have been recycled, or its `ppid` may
//! name a *recycled* pid. So a chained ppid alone does not prove descent: each candidate is read
//! again, under the parent the walk accepted for it (see the parent read below).
//!
//! The walk cannot defend a root whose own pid was recycled: the new owner's children read as
//! genuine. So it takes its snapshot first, then proves the root still holds its pid ([`anchor`]); a
//! root that does not walks nothing. A root that is gone walks nothing; one that exists but cannot
//! be read is an error (`Error::Unassessable`), never an empty walk.
//!
//! - **Linux/macOS** reparent orphans to pid 1 / launchd, so a process whose ppid, read after its
//!   parent was proved, still equals the parent's pid genuinely descends from it: ppid is
//!   *authoritative*, and no order rule applies. One would drop a child whose in-tree tracer started
//!   after it (XNU's `PT_ATTACH` makes the tracer the parent), or one older than the root that an
//!   in-tree debugger attached to. The root is only proved: one gone between the snapshot and the
//!   proof walks nothing, which loses no one, because its children are reparented at its exit and no
//!   longer descend from it.
//! - **Windows** never reparents, and the parent field is the *creator*, which survives its
//!   creator's exit and can name a pid a later process holds. So the proof of the root and its
//!   [`OrderKey`] (the process sequence number, a creation counter) are one read on one handle: a root
//!   that exits cannot be proved and then found gone with its unreparented children unwalked. The
//!   order key is then the bound of the rule below.
//!
//! # A root that has exited (Unix)
//!
//! The kernel reparents a process's children at its exit, so a walk from the pid of a root whose exit has
//! begun may find none of them or only some, and an empty walk says nothing of the tree. Whether the exit
//! has begun is the kernel's exit flag, read after every walk and before the root is signalled (cosca's
//! own signal would begin its exit), through the `/proc` view the walk's own snapshot was read through
//! ([`Table`]). The flag shows before the exit reparents the children and never clears, so a root that
//! shows it clear after the walk's last read had no child moved by its exit. Linux: every thread of the
//! group shows `PF_EXITING` (the leader alone is no sign, for `pthread_exit` sets it while the process
//! runs). macOS: `PROC_FLAG_INEXIT` in the short BSD info; where macOS 14's order differs the exit goes
//! unseen, which is the race of any parent below the root (see the parent read below). Windows never
//! reparents; nothing changes there.
//!
//! When the root's exit had begun when the walk ended, or its flag could not be read, a kill never answers
//! `Ok`, and nor does a `terminate` that found no member. A `terminate` that found members may be `Ok`, with a
//! [`Listing`] that is not complete:
//!
//! - **No member found:** [`TreeKillOutcome::NoRoot`] and `SendAnswer::RootExited`, nothing sent. With
//!   the flag unreadable, [`TreeKillOutcome::Unwalked`] (a `terminate`'s `SendAnswer::NotSent`):
//!   nothing is sent, and a retry can read it. A `terminate` whose walk met a process it could not read names
//!   it below its error, which is `SendAnswer::NoneReached` for an exit that had begun.
//! - **Members found:** they are killed or signalled all the same. A [`hard_kill`] that left nothing is
//!   [`TreeKillOutcome::RootExiting`], settled as a gone root is (a graceful call's own complete
//!   `SIGTERM` listing may vouch for the tree, as it does a moment later, when the root is a zombie); one
//!   that left anything (a member, a candidate it could not read, the root's own kill) adds an
//!   [`Error::Unassessable`] that names no member. A `terminate`'s [`Listing`] is not complete.
//! - **Flag unreadable, members found:** a [`hard_kill`] that left nothing else is
//!   [`TreeKillOutcome::ExitUnread`], not a member seen running; one that left something holds the read's
//!   error in its [`Unkilled`]. A `terminate`'s [`Listing`] is not complete.
//!
//! Members a `terminate` walk reached while the root ran are held by identity (`TreeKilled::hold`). A
//! walk that met a process it could not read says so ([`Unkilled::process_unread`], [`Sighting`]), whether
//! or not it sent anything: no later kill of the handle vouches for the tree.
//!
//! # The parent-order rule (Windows only)
//!
//! Where the parent field is the creator ([`ORDER_AFTER_PARENT`]), a candidate is kept only if its
//! key orders strictly after its accepted parent's, the root's for a root's child. An impostor — a
//! *stale ppid* pointing at a *recycled* pid — was created before the pid's later holder, so it
//! orders before it and is dropped. Keys are unique (one per process creation) and a process's
//! exceeds its creator's, so the strict rule loses no genuine child. [`children_of_with`] needs no
//! switch: its parent is the anchor. `ProcessId::parent` follows the same const.
//!
//! [`ORDER_AFTER_PARENT`]: crate::identity::ORDER_AFTER_PARENT
//!
//! The rule also drops a genuine descendant whose creator exited and whose creator's pid now belongs
//! to a later in-tree process, with its subtree: from the snapshot alone it cannot be told from a
//! stale-creator impostor.
//!
//! # The parent read (every platform)
//!
//! A snapshot row's ppid is only a number. The resolver reads the candidate again, and its parent
//! number and id (on Windows, also the order key) all come from that one read, so they describe the
//! same process. A candidate whose parent number is not the accepted parent's pid is dropped, and so is one whose accepted
//! parent no longer holds that pid when the read is done. So a child whose parent gives up its pid
//! before that proof is dropped with its subtree: the proof cannot tell that from a pid that changed
//! hands. On Linux and macOS so is a child whose parent exits before its read, for the exit
//! reparents it and its record names its new parent. On Windows the creator pid is never updated,
//! and a parent that exited still holds its pid while a handle to it is open, so its child is kept.
//! On Windows a candidate whose key does not
//! follow the bound (above) is dropped as `Gone` in the same read, before the parent is proved: a
//! process that cannot be the child is not a member the walk failed to assess. A candidate whose own
//! read fails (no record, on Windows no sequence number, or a parent number that cannot be read) goes to the proof of the accepted parent
//! first: a parent that is gone drops it quietly, as `Gone`; one that cannot be proved drops it with
//! an error naming `ppid N`; and only a held parent lets its own failure stand, an error naming the
//! candidate (on Windows, with the refused query's `NTSTATUS`, as a Win32 code, for its source).
//!
//! # A walk that could not assess a member
//!
//! Both of those drops are a candidate the walk could not assess, unlike a `Gone` one, which is
//! not a member and is dropped silently. The walk returns them in [`Walk::unassessed`] beside its
//! members, so no caller takes a short list for the whole tree: [`hard_kill`] returns each as a
//! member left behind, the fd marker's sweep reports itself incomplete, and `ProcessId::children`
//! is an error ([`Walk::complete_members`]), and so is a `terminate`. The walk logs nothing: its caller
//! reports, once. The fd marker's sweep, whose error does not name them, warns of each.
//!
//! A process the walk cannot read is not a member only when the listing's order shows it. On Windows
//! that includes a process it cannot open (one the caller may not query), whose creator pid is never
//! updated and whose parent number and key cannot be read. The listing ([`process_parents`]) is in
//! process-list insertion order, so a candidate listed before an anchor row (a process already listed
//! before the parent could create anything; see [`Anchors`]) is not the parent's child. A candidate
//! with no anchor row after it stays an error: every walk from that root is incomplete for as long as
//! it lives. Only a walk is affected: a Job Object holds its members by membership and never walks.
//!
//! [`process_parents`]: crate::containment::enumerate::process_parents

use crate::containment::dispatch::{MemberLeft, TreeKillOutcome, Unkilled};
use crate::containment::drain_edge::DrainEdge;
use crate::containment::enumerate::Table;
#[cfg(windows)]
use crate::containment::mechanism::Members;
#[cfg(unix)]
use crate::containment::mechanism::Release;
use crate::containment::mechanism::{Contains, KillLeftOutcome};
#[cfg(target_os = "macos")]
use crate::containment::Why;
use crate::containment::{Containment, Root, RootReach, Skip, TerminateOutcome, TreeKill, TreeStop};
#[cfg(not(windows))]
use crate::containment::{SendAnswer, UnsentKind};
use crate::error::Error;
#[cfg(unix)]
use crate::error::Failures;
use crate::identity::Resolved;
use crate::identity::{resolution_of, Kernel, OrderKey, ProcessId, RawPid, Resolution, SpawnKernel};
use crate::os_process::OsProcess;
#[cfg(unix)]
use crate::signal::RootState;
use crate::signal::{Sent, Sig};
use crate::Recursive;
use std::sync::Arc;

/// A tree named by parentage: the root's identity, from which its descendants are enumerated and
/// killed by identity at teardown ([`kill_tree`], [`terminate_tree`]), through the kernel it holds.
pub(crate) struct Walker {
    root: ProcessId,
    /// What the walk reads the process table, and every member it kills, through. A foreign graceful
    /// call's walker holds that call's one kernel.
    kernel: SpawnKernel,
}

impl std::fmt::Debug for Walker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Walker")
            .field("root", &self.root)
            .finish_non_exhaustive()
    }
}

impl Walker {
    pub(crate) fn new(root: ProcessId, kernel: SpawnKernel) -> Walker {
        Walker { root, kernel }
    }

    /// A walker over `root` that holds a test's `kernel`.
    #[cfg(test)]
    pub(crate) fn over(root: ProcessId, kernel: impl Kernel + Send + 'static) -> Walker {
        Walker::new(root, crate::identity::spawn_kernel(kernel))
    }

    /// The root the walk starts from.
    #[cfg(all(test, unix))]
    pub(crate) fn root(&self) -> ProcessId {
        self.root
    }
}

impl Contains for Walker {
    fn kill(&self, root: Option<&dyn crate::containment::Root>) -> TreeKill<'_> {
        kill_tree(&*self.kernel, self.root, root)
    }

    /// Kills the held members it is given and what runs below them ([`with_earlier`]), and holds the ones this
    /// kill leaves.
    fn kill_left(&self, result: Result<(), Unkilled>, left: Vec<Left>) -> KillLeftOutcome {
        let (merged, killed) = with_earlier(&*self.kernel, left, result);
        let left_now = match &merged {
            Ok(()) => Vec::new(),
            // A member a `SIGTERM` walk reached that this kill was refused is `Resolved` from now on.
            Err(left) => left
                .members
                .iter()
                .filter_map(|member| member.id)
                .map(Left::Resolved)
                .collect(),
        };
        KillLeftOutcome {
            result: merged,
            left: left_now,
            killed,
        }
    }

    fn refused_still(&self, held: &[Left]) -> Vec<Error> {
        refused_still(&*self.kernel, held)
    }

    fn send_terminate(
        &self,
        _pid: u32,
        root: Option<&dyn crate::containment::Root>,
        how: TreeStop,
    ) -> (TerminateOutcome, Sighting) {
        terminate_tree(&*self.kernel, self.root, root, how)
    }

    /// On Windows the stop is sent before the tree is asked, and no walk is made.
    fn stop_walks(&self) -> bool {
        cfg!(unix)
    }

    /// The descendants a walk from the root's identity finds: none for a root that is gone or whose pid
    /// names another process. A root that has exited but is held still anchors the walk. A candidate the
    /// walk could not assess is unnamed ([`listed_members`]).
    #[cfg(windows)]
    fn member_ids(&self, root: u32) -> Result<Members, Error> {
        debug_assert_eq!(root, self.root.pid(), "a walk lists the tree of the root it holds");
        let table = crate::containment::enumerate::process_table(&*self.kernel)?;
        let Some(walk) = walk_from(&*self.kernel, self.root, &table.parents, Recursive::Yes)? else {
            return Ok(Members::default());
        };
        Ok(listed_members(walk))
    }

    /// No kernel object says "every member has exited".
    fn drain_edge(&self) -> Option<DrainEdge<'_>> {
        None
    }

    fn kernel(&self) -> &dyn crate::identity::Kernel {
        &*self.kernel
    }

    fn kind(&self) -> Containment {
        Containment::TreeWalk
    }

    /// There is no kernel resource whose drop kills.
    fn disarm(&self) -> std::io::Result<()> {
        Ok(())
    }

    #[cfg(windows)]
    fn close_ends_members(&self) -> bool {
        false
    }

    /// A signal to a walked member is subject to the kernel's permission check, as the child's own
    /// kill is.
    #[cfg(unix)]
    fn would_reach(&self, _pid: u32, _pidfd: Option<std::os::fd::BorrowedFd<'_>>) -> Result<bool, crate::error::Error> {
        Ok(false)
    }

    #[cfg(unix)]
    fn reached(&self, _child: &crate::child::owned::OwnedChild) -> Result<bool, crate::error::Error> {
        Ok(false)
    }

    #[cfg(unix)]
    fn release(self) -> (Release, Option<Walker>) {
        (Release::nothing(), Some(self))
    }

    #[cfg(all(feature = "tokio", target_os = "linux"))]
    fn awaitable_release(&self) -> Option<crate::containment::mechanism::AwaitableRelease<'_>> {
        None
    }
}

/// What one identity-verified kill attempt achieved. `AlreadyGone`, `NotOpened` and `Refused` are
/// all "no signal was delivered", but only the first means there was nothing to deliver one to: the
/// other two are the only outcomes that can leave a process running. They warn of nothing: the caller
/// reports them ([`hard_kill`], `terminate`, the fd marker's sweep).
#[derive(Debug)]
pub(crate) enum KillOutcome {
    /// The signal reached the verified identity.
    Terminated,
    /// The verified identity's exit has begun or finished and it is not reaped ([`Sent::Exited`]): nothing was
    /// delivered. A kill treats it as [`Terminated`](KillOutcome::Terminated), its exit being what the kill
    /// asks for and waits on; a cooperative walk's record does not count it as a send that reached a process.
    Exited,
    /// The pid holds no process, or holds a different one - nothing to kill.
    AlreadyGone,
    /// No send was made: the process could not be opened, or proved to be the one meant, for this cause.
    NotOpened(Error),
    /// The send to the process held open failed, with this error.
    Refused(Error),
}

impl KillOutcome {
    /// What `sent`, the answer of the one send to a process held by identity, achieved. The one
    /// reading of a send's answer for every per-member send of a walk and of a group's resend. A
    /// refusal is the OS's own error, as `Process::kill` gives it. `Exited` and `Gone` are both success.
    pub(crate) fn of(sent: Result<Sent, Error>) -> KillOutcome {
        match sent {
            Ok(Sent::Delivered) => KillOutcome::Terminated,
            Ok(Sent::Exited) => KillOutcome::Exited,
            Ok(Sent::Gone) => KillOutcome::AlreadyGone,
            Err(refused) => KillOutcome::Refused(refused),
        }
    }
}

/// Warn of a best-effort kill of `id` with `signal` that sent nothing to a process that may be
/// running, for the fd marker's sweep, whose error does not name it.
#[cfg(target_os = "macos")]
pub(crate) fn warn_if_not_attempted(id: ProcessId, signal: Sig, outcome: &KillOutcome) {
    if let KillOutcome::NotOpened(why) | KillOutcome::Refused(why) = outcome {
        log::warn!(
            "treewalk: pid {} was sent no {signal}: {report}",
            id.pid(),
            report = crate::error::Report(why)
        );
    }
}

/// What a walk found: the genuine members, and the candidates it could not assess.
///
/// A candidate whose identity could not be read stays out of `members` (the walk cannot kill what it
/// cannot verify), and so does its subtree, which the walk cannot reach through it. It is counted in
/// `unassessed`, so a caller never takes a short `members` for the whole tree. A candidate that is
/// gone is in neither.
#[derive(Debug, Default)]
pub(crate) struct Walk {
    pub(crate) members: Vec<ProcessId>,
    /// Each candidate dropped for an `Unknown` read, with why ([`unqueryable_read`](crate::identity::unqueryable_read)):
    /// the candidate's own failure, or the proof of the parent it was read under.
    pub(crate) unassessed: Vec<(RawPid, Error)>,
}

impl Walk {
    /// The members, for a query that must not take a short list for the tree: `Err` when the walk
    /// could not assess a candidate, the first one's error, with each other's whole error below its
    /// variant ([`Error::with_peers`]), or below an `Unassessable` when the first is an [`Error::Io`],
    /// which has no slot for them. It logs nothing; the caller decides.
    pub(crate) fn complete_members(self) -> Result<Vec<ProcessId>, Error> {
        let Walk { members, unassessed } = self;
        let mut unassessed = unassessed.into_iter();
        let Some((_, first)) = unassessed.next() else {
            return Ok(members);
        };
        Err(first.with_peers_or_unassessable(
            || "the walk could not assess every candidate".to_owned(),
            unassessed.map(|(_, why)| Arc::new(why)),
        ))
    }
}

/// The members `Contains::member_ids` gives for a walk: the walk's members, and each candidate the walk
/// could not assess as unnamed, worded for a send ([`not_asked`]).
#[cfg(windows)]
fn listed_members(walk: Walk) -> Members {
    Members {
        unread: !walk.unassessed.is_empty(),
        named: walk.members,
        unnamed: walk
            .unassessed
            .into_iter()
            .map(|(pid, why)| not_asked(pid, why))
            .collect(),
    }
}

/// What a send says of the candidate `pid`, which the walk could not read, for `why`: it is not asked.
#[cfg(windows)]
fn not_asked(pid: RawPid, why: Error) -> Error {
    Error::Unassessable {
        detail: format!("pid {pid} is a candidate member of the tree that could not be read, so it is not asked"),
        source: Some(Arc::new(why)),
    }
}

/// Warn of each candidate in `unassessed` the walk could not read, for the fd marker's sweep, whose error
/// does not name them. The others report theirs in the error ([`hard_kill`], `terminate`,
/// `ProcessId::children`, `Contains::member_ids`), so a member is reported once.
#[cfg(target_os = "macos")]
pub(crate) fn warn_unassessed(unassessed: &[(RawPid, Error)]) {
    for (pid, why) in unassessed {
        log::warn!(
            "treewalk: pid {pid} dropped from the walk ({report})",
            report = crate::error::Report(why)
        );
    }
}

/// The tree-walk resolver. Denied is returned as `Err` (counted in [`Walk::unassessed`], which the
/// walk's caller reports); gone is `Ok(None)`.
///
/// `parent` is the process the walk accepted as the parent the snapshot gave `pid`. Where the read of
/// `pid` carries its parent, a candidate
/// is dropped when its parent's number is another now, which means the pid changed hands since the
/// snapshot or the same process was orphaned and is no longer in the tree; and when its parent's
/// number no longer holds `parent`, which means the parent was reaped and its number taken by a
/// process whose own children the candidate could be. `bound` is the order key the candidate must
/// follow ([`ProcessId::of_ordered_with`]), given only where the platform orders by it: one that
/// does not is dropped as gone, before `parent` is proved.
pub(crate) fn resolve_or_drop(
    kernel: &dyn Kernel,
    pid: RawPid,
    parent: ProcessId,
    bound: Option<OrderKey>,
) -> Resolution {
    resolution_of(
        "pid",
        pid,
        ProcessId::of_ordered_with(kernel, pid, Some(parent), None, bound),
    )
}

/// Pure descendant filter (host-testable on every OS). Walks `parents` down from
/// `root`, and for each pid whose ppid chains to `root.pid()` resolves its
/// identity via `resolve(pid, parent, bound)`, `parent` being the accepted process whose pid the
/// edge names, and `bound` the order key the candidate must follow (see module docs): the accepted
/// parent's, which only Windows gives (`root_bound` for the root's children, and the `Option<OrderKey>`
/// each resolution carries for the rest). The resolver answers `Ok(None)` for a candidate that does
/// not follow it. `resolve` is injected so the filter is pure: live code passes [`resolve_or_drop`],
/// tests pass a stub. A candidate the resolver errs on is dropped with its subtree and listed once in
/// [`Walk::unassessed`], unless the listing's order shows it was created before its parent
/// ([`Anchors::list_before`]; `reads` are its reads, injected like `resolve`):
/// then it is not a member, and dropped as gone.
///
/// The root itself is never included (callers kill the root explicitly first).
pub(crate) fn descendants_with(
    root: ProcessId,
    root_bound: Option<OrderKey>,
    parents: &[(RawPid, RawPid)],
    resolve: impl Fn(RawPid, ProcessId, Option<OrderKey>) -> Resolution,
    reads: &AnchorReads<'_>,
) -> Walk {
    // BFS over the ppid forest. `frontier` holds the accepted pids whose children we still
    // need to visit, each with the bound its children follow; it starts as just the root. A pid joins
    // the result (and the next frontier) only if its ppid is in the current accepted set AND the
    // resolver finds it ordered after the bound. No fixed iteration cap: the loop drains a
    // strictly shrinking set of not-yet-visited edges.
    let mut walk = Walk::default();
    let mut frontier: Vec<(ProcessId, Option<OrderKey>)> = vec![(root, root_bound)];
    // The rows of the remaining (pid, ppid) edges not yet attached to the tree.
    let mut pending: Vec<usize> = (0..parents.len()).collect();
    // Pids already accepted, so a duplicate edge (e.g. a snapshot that lists a
    // pid twice) never enumerates/kills the same process twice.
    let mut accepted: std::collections::HashSet<RawPid> = std::collections::HashSet::new();
    // Memoize identity resolution per pid so `resolve(pid)` runs at most once per
    // pid even when an edge is re-examined across frontier iterations or a pid
    // appears in multiple edges; identity is stable for the duration of the walk.
    let mut resolved: std::collections::HashMap<RawPid, Option<(ProcessId, Option<OrderKey>)>> =
        std::collections::HashMap::new();
    // Each parent's anchor rows, looked up at the first of its candidates that cannot be read.
    let mut anchors: std::collections::HashMap<RawPid, Anchors<'_>> = std::collections::HashMap::new();

    while !frontier.is_empty() {
        let mut next: Vec<(ProcessId, Option<OrderKey>)> = Vec::new();
        // Partition: edges whose ppid is in the current frontier are candidates.
        let mut still_pending: Vec<usize> = Vec::with_capacity(pending.len());
        for row in pending.drain(..) {
            let (pid, ppid) = parents[row];
            let Some(&(parent, bound)) = frontier.iter().find(|(p, _)| p.pid() == ppid) else {
                still_pending.push(row);
                continue;
            };
            // A process is never its own parent; guard against a degenerate
            // pid == ppid self-loop that would otherwise spin the BFS.
            if pid == ppid {
                continue;
            }
            let read = *resolved
                .entry(pid)
                .or_insert_with(|| match resolve(pid, parent, bound) {
                    Ok(None) => {
                        log::debug!(
                        "treewalk: pid {pid} gone, or an impostor (recycled pid / stale ppid) - dropping its subtree"
                    );
                        None
                    }
                    Ok(read) => read,
                    Err(why) => {
                        let anchors = anchors
                            .entry(parent.pid())
                            .or_insert_with(|| Anchors::new(parents, parent, bound, reads));
                        if anchors.list_before(row) {
                            log::debug!(
                                "treewalk: pid {pid} unreadable, and listed before an anchor row - not its child"
                            );
                        } else {
                            // Reported by the walk's caller, from the list.
                            walk.unassessed.push((pid, why));
                        }
                        None
                    }
                });
            let Some((id, children_bound)) = read else {
                continue;
            };
            // `accepted.insert` dedups so a duplicate edge never enumerates/kills the
            // same process twice.
            if accepted.insert(pid) {
                walk.members.push(id);
                next.push((id, children_bound));
            }
        }
        pending = still_pending;
        frontier = next;
    }

    walk
}

/// `anchor`, proved to hold its pid for a walk from it, and the bound its children follow
/// ([`ProcessId::anchor_bound_with`]): the proof is read after the snapshot, so a walk takes its
/// edges from the snapshot only for a root that held the pid throughout. [`walk_from`] is its only
/// caller.
///
/// # Errors
///
/// `Ok(None)` when `anchor` is gone or another process holds its pid now (logged at `debug`):
/// there is nothing to walk. [`Error::Unassessable`] (or `Unsupported`) when that cannot be told:
/// an empty walk there would let a caller kill the anchor and leave its descendants running.
fn anchor(kernel: &dyn Kernel, anchor: ProcessId) -> Result<Option<AnchorProof>, Error> {
    let proof = resolution_of("pid", anchor.pid(), anchor.anchor_bound_with(kernel))?;
    if proof.is_none() {
        log::debug!("treewalk: pid {pid} is gone - walking nothing", pid = anchor.pid());
    }
    Ok(proof.map(|bound| AnchorProof { bound }))
}

/// A walk's anchor, proved to hold its pid: the bound its children follow (see
/// [`ProcessId::anchor_bound_with`]).
struct AnchorProof {
    bound: Option<OrderKey>,
}

/// Pure one-level child filter (host-testable): keep each pid whose ppid == the parent's
/// pid and which the resolver finds ordered after `parent_bound`: `resolve(pid, parent, bound)` is
/// injected for purity, with `parent_bound` as the bound. The parent itself is never included. A pid
/// the resolver errs on is listed once in [`Walk::unassessed`], unless [`Anchors::list_before`] (by
/// `reads`) shows it is not the parent's child.
pub(crate) fn children_of_with(
    parent: ProcessId,
    parent_bound: Option<OrderKey>,
    parents: &[(RawPid, RawPid)],
    resolve: impl Fn(RawPid, ProcessId, Option<OrderKey>) -> Resolution,
    reads: &AnchorReads<'_>,
) -> Walk {
    let mut walk = Walk::default();
    let anchors = Anchors::new(parents, parent, parent_bound, reads);
    // Each pid is resolved once, so a duplicate edge cannot list a pid twice or be read differently.
    let mut resolved = std::collections::HashSet::new();
    for (row, &(pid, ppid)) in parents.iter().enumerate() {
        if ppid != parent.pid() || pid == ppid || !resolved.insert(pid) {
            continue;
        }
        match resolve(pid, parent, parent_bound) {
            Ok(Some((id, _))) => walk.members.push(id),
            Ok(None) => {
                log::debug!(
                    "treewalk: pid {pid} gone, or an impostor (recycled pid / stale ppid) - dropped from children"
                );
            }
            Err(_) if anchors.list_before(row) => {
                log::debug!("treewalk: pid {pid} unreadable, and listed before an anchor row - not its child");
            }
            Err(why) => walk.unassessed.push((pid, why)),
        }
    }
    walk
}

/// The two live reads [`Anchors`] makes: `key_of` the order key of the process that holds a pid now
/// (`None`: it cannot be opened, or is gone), `creator_of` the creator pid on a parent's own handle.
/// Injected like `resolve`, so the filters stay pure.
pub(crate) struct AnchorReads<'a> {
    pub(crate) key_of: &'a dyn Fn(RawPid) -> Option<OrderKey>,
    pub(crate) creator_of: &'a dyn Fn(ProcessId) -> Option<RawPid>,
}

/// The rows of the listing `parents` that stand for processes in the list before `parent` could
/// create anything, and so tell where a candidate it could not read was listed: a candidate listed
/// before such a row entered the list before the parent existed, so it is not the parent's child.
/// This rests on the listing being in process-list insertion order, between unrelated processes too
/// (the candidate is unrelated to the anchor): measured as no inversion in millions of row pairs on
/// Windows 11 and both CI images, and pinned by `windows_tests`. Windows only, where `bound` is the
/// parent's key: elsewhere no row is an anchor.
///
/// An anchor row is one of:
///
/// - the row of the parent's pid (the parent, or an earlier holder of its pid);
/// - the row of a creator `X` shown to be one: some `Y` whose key, read now, is no later than the
///   parent's names `X` as its creator (`Y`'s ppid in the listing; for the parent itself, `creator_of`,
///   its handle's creator pid), and `X`'s key, read now, precedes `Y`'s. `X` held its pid from before
///   `Y` was created until now, so it was in the list before `Y` was allocated, hence before the
///   parent. A pid that changed hands since then reads a newer key, so it only keeps the error.
///
/// A candidate with no anchor row after it stays an error, for the parent may have been created
/// between it and the rows after it (the parent has no row of its own once it exited and its handle
/// is held).
struct Anchors<'a> {
    parents: &'a [(RawPid, RawPid)],
    parent: ProcessId,
    bound: Option<OrderKey>,
    reads: &'a AnchorReads<'a>,
    /// The last anchor row, found at the first use: one pass for all of the parent's candidates.
    last: std::cell::OnceCell<Option<usize>>,
}

impl<'a> Anchors<'a> {
    fn new(
        parents: &'a [(RawPid, RawPid)],
        parent: ProcessId,
        bound: Option<OrderKey>,
        reads: &'a AnchorReads<'a>,
    ) -> Anchors<'a> {
        Anchors {
            parents,
            parent,
            bound,
            reads,
            last: std::cell::OnceCell::new(),
        }
    }

    /// Whether the candidate listed at `parents[row]` is listed before an anchor row.
    fn list_before(&self, row: usize) -> bool {
        self.last.get_or_init(|| self.last_row()).is_some_and(|last| row < last)
    }

    /// The row of the last anchor.
    fn last_row(&self) -> Option<usize> {
        use std::collections::HashMap;

        let bound = self.bound?;
        // A pid's anchor row is its first, so a pid the listing names twice is not read twice.
        let mut first_row: HashMap<RawPid, usize> = HashMap::new();
        let mut made_by: HashMap<RawPid, Vec<RawPid>> = HashMap::new();
        for (row, &(pid, creator)) in self.parents.iter().enumerate() {
            first_row.entry(pid).or_insert(row);
            if pid != creator {
                made_by.entry(creator).or_default().push(pid);
            }
        }
        let parents_creator = (self.reads.creator_of)(self.parent);
        let mut keys: HashMap<RawPid, Option<OrderKey>> = HashMap::new();
        let mut key = |pid| *keys.entry(pid).or_insert_with(|| (self.reads.key_of)(pid));

        for (row, &(pid, _)) in self.parents.iter().enumerate().rev() {
            if first_row[&pid] != row {
                continue;
            }
            if pid == self.parent.pid() {
                return Some(row);
            }
            let made = made_by.get(&pid).map(Vec::as_slice).unwrap_or_default();
            if parents_creator != Some(pid) && made.is_empty() {
                continue;
            }
            let Some(creator_key) = key(pid) else {
                continue;
            };
            let names_it = (parents_creator == Some(pid) && creator_key < bound)
                || made
                    .iter()
                    .any(|&made| key(made).is_some_and(|made| creator_key < made && made <= bound));
            if names_it {
                return Some(row);
            }
        }
        None
    }
}

/// The walk from `root` over `parents`, a snapshot taken BEFORE this call: the one entry to the
/// live walks. `depth` is `Recursive::No` for `root`'s direct children, `Yes` for its whole subtree:
/// the pure filters wired to [`resolve_or_drop`].
///
/// The anchor rule is here, so no caller can walk from a root it has not proved: `root` is proved
/// to hold its pid now ([`anchor`]), and `Ok(None)` means it is gone or another process holds its
/// pid, so there is nothing to walk.
///
/// # Errors
///
/// [`Error::Unassessable`] (or `Unsupported`) when the anchor cannot be proved.
///
/// `root` needs no row in `parents`: the walk reads only the rows that name it as their parent, and
/// a missing row of `root` says nothing about those. Windows, for one, drops the row of an exited
/// process whose handle is held (at once, or a moment after its exit), though its children, which
/// Windows does not reparent, run on. The candidates of such a root that cannot be read are placed
/// by the anchor rows instead, one of which is its creator's row, named by the root's handle
/// ([`Anchors`]).
pub(crate) fn walk_from(
    kernel: &dyn Kernel,
    root: ProcessId,
    parents: &[(RawPid, RawPid)],
    depth: Recursive,
) -> Result<Option<Walk>, Error> {
    let Some(AnchorProof { bound: root_bound }) = anchor(kernel, root)? else {
        return Ok(None);
    };
    let resolve = |pid, parent, bound| resolve_or_drop(kernel, pid, parent, bound);
    let key_of = |pid| match ProcessId::of_ordered_with(kernel, pid, None, None, None).0 {
        Resolved::Found((_, order)) => order,
        Resolved::Gone | Resolved::Unknown => None,
    };
    // The creator pid on the parent's own handle (the one read that names it where its row is gone).
    let creator_of = |parent: ProcessId| match parent.parent_number_and_order_with(kernel).0 {
        Resolved::Found((creator, _)) => Some(creator),
        Resolved::Gone | Resolved::Unknown => None,
    };
    let reads = AnchorReads {
        key_of: &key_of,
        creator_of: &creator_of,
    };
    Ok(Some(match depth {
        Recursive::No => children_of_with(root, root_bound, parents, resolve, &reads),
        Recursive::Yes => descendants_with(root, root_bound, parents, resolve, &reads),
    }))
}

/// Open `id` by identity, for one send. `Ok(None)`: it is gone, or its pid names another process.
/// An identity that cannot be read or proved leaves nothing to send to, so it is the error the walk
/// gives the same pid ([`unqueryable`](crate::identity::unqueryable)). It logs nothing: the walk's
/// caller reports it, once.
///
/// Linux reads the open's failure by call ([`OpenFailure`](crate::os_process::OpenFailure)) to build
/// that error.
#[cfg(any(unix, windows))]
fn open_by_identity<'k>(kernel: &'k dyn Kernel, id: ProcessId) -> Result<Option<Box<dyn OsProcess + 'k>>, Error> {
    crate::os_process::open_with(kernel, id).map_err(|failure| member_error(id.pid(), failure))
}

/// The error a walk gives `pid`, a member that cannot be opened by identity.
#[cfg(any(unix, windows))]
fn member_error(pid: RawPid, failure: crate::os_process::OpenFailure) -> Error {
    use crate::os_process::OpenFailure;

    match failure {
        #[cfg(target_os = "linux")]
        OpenFailure::Call(call) => crate::identity::call_error(&format!("pid {pid}"), call),
        OpenFailure::HolderHidden(error) => error,
        #[cfg(target_os = "linux")]
        OpenFailure::Finished(error @ (Error::Unassessable { .. } | Error::Unsupported { .. })) => error,
        #[cfg(target_os = "linux")]
        OpenFailure::Finished(other) => unproved(pid, other),
        #[cfg(not(target_os = "linux"))]
        OpenFailure::Finished(error) => {
            let _ = pid;
            error
        }
    }
}

/// `error`, which the open of `pid`'s pidfd finished with and which is no refusal of a signal (a
/// live thread that leads no group, a `poll` that reported `POLLERR`), as [`Error::Unassessable`]
/// with `error` as its source.
#[cfg(target_os = "linux")]
fn unproved(pid: RawPid, error: Error) -> Error {
    Error::Unassessable {
        detail: format!("pid {pid} identity could not be confirmed: its pidfd could not be proved to name it"),
        source: Some(Arc::new(error)),
    }
}

/// The one send to a walked member, through `opened`'s handle: nothing is sent to a process that is
/// gone, or that another process's pid names now. A member that refused and has exited refused nothing
/// ([`settle_refusal`](crate::containment::root::settle_refusal)).
#[cfg(any(unix, windows))]
fn kill_opened(id: ProcessId, opened: Result<Option<Box<dyn OsProcess + '_>>, Error>, sig: Sig) -> KillOutcome {
    match opened {
        Ok(Some(os)) => {
            // Test seam: makes the member exit between its open and its send.
            #[cfg(all(test, windows))]
            fault::run_before_terminate();
            KillOutcome::of(crate::containment::root::settle_refusal(
                id.pid(),
                os.signal(sig),
                || crate::os_process::has_exited(&*os),
            ))
        }
        Ok(None) => {
            log::debug!(
                "treewalk: skipping pid {pid} - identity changed or gone since the snapshot",
                pid = id.pid()
            );
            KillOutcome::AlreadyGone
        }
        Err(error) => KillOutcome::NotOpened(error),
    }
}

/// Signal `id` through a handle opened by identity ([`open_by_identity`]) — never a recycled pid.
/// The handle pins the process, so a pid reused after the open cannot be hit (macOS: by its audit
/// token, which the kernel checks). Already gone (`Ok(None)` from the open, or the send's own answer),
/// or its exit begun, is success. A process that cannot be opened or proved leaves no identity, so nothing is sent:
/// `NotOpened`. Best-effort.
#[cfg(unix)]
pub(crate) fn kill_by_identity(kernel: &dyn Kernel, id: ProcessId, signal: Sig) -> KillOutcome {
    kill_opened(id, open_by_identity(kernel, id), signal)
}

/// Terminate `id` through a handle opened by identity ([`open_by_identity`]). Already gone
/// (unresolvable), or exiting when the call came, is success. Best-effort.
#[cfg(windows)]
pub(crate) fn kill_by_identity(kernel: &dyn Kernel, id: ProcessId) -> KillOutcome {
    kill_opened(id, open_by_identity(kernel, id), Sig::Kill)
}

/// Whether `root`'s exit has begun, as the kernel's exit flag shows (see the module doc), read through
/// the view `table` was; a root that is a zombie, reaped, or no longer holding its pid is past its
/// beginning. Always `false` on Windows. Asked after a walk and before the root is signalled, for a root
/// cosca itself killed would show the flag.
///
/// On Unix, a root whose exit the call already saw (`held`, [`Root::exit_seen`]) answers `true` with its flag unread.
///
/// # Errors
///
/// [`Error::Unassessable`] when the flag cannot be read.
fn exit_begun(kernel: &dyn Kernel, table: &Table, root: ProcessId, held: &dyn Root) -> Result<bool, Error> {
    #[cfg(unix)]
    {
        if held.exit_seen() {
            return Ok(true);
        }
        let (read, cause) = table.exit_begun(kernel, root);
        match read {
            Resolved::Found(begun) => Ok(begun),
            Resolved::Gone => Ok(true),
            Resolved::Unknown => {
                let subject = format!("pid {pid}", pid = root.pid());
                Err(Error::Unassessable {
                    detail: format!(
                        "{subject}: whether the root's exit has begun could not be read, so a walk from it cannot be \
                         told to have reached its tree"
                    ),
                    source: cause.into_error(&subject).map(Arc::new),
                })
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (kernel, table, root, held);
        Ok(false)
    }
}

/// Hard-kill the tree rooted at `root`: snapshot once, compute
/// genuine descendants, kill the root FIRST then each descendant. SIGKILL on
/// Unix; `TerminateProcess` on Windows. Best-effort; a member that is already gone is success.
///
/// # Errors
///
/// [`TreeKillOutcome::Unwalked`], an [`Error::Unassessable`], when the process snapshot cannot be
/// taken, or `root` cannot be proved to hold its pid after it (a root that exists but cannot be
/// queried). Nothing is killed here, the root included: killing the root first would reparent its
/// descendants out of the ppid walk, so a retry could no longer find them. A
/// root that no longer holds its pid is [`TreeKillOutcome::NoRoot`], with nothing killed.
///
/// [`Error::MemberNotKilled`] when the walk ran but left a member behind: a candidate whose identity
/// could not be read (so it and its subtree were not walked), or an identity it resolved whose kill
/// was refused. Everything else was killed. The [`Unkilled`] holds every member left, the root
/// apart: the candidates the walk could not read, in the order it found them, then the descendants
/// whose kill sent nothing, in the order they were tried. It reports none of them: the caller does,
/// once, after the root's death by its handle has had its say (`Tree::settle`).
///
/// The root's kill goes through `held` ([`kill_root`](crate::containment::root::kill_root)), which must name `root`
/// ([`ByIdentity`] where the caller holds no handle on it). Each descendant is killed through a
/// handle opened by its identity. The [`TreeKill`] names every descendant whose kill was sent
/// (each re-opened by identity, through `kernel`, when a caller waits), whether the root's landed, and
/// every descendant tried, whatever its kill came to
/// ([`KillReport`](crate::containment::dispatch::KillReport)).
///
/// A root whose exit has begun, or whose exit flag cannot be read, answers as the module doc says
/// ([`TreeKillOutcome::NoRoot`], [`RootExiting`](TreeKillOutcome::RootExiting),
/// [`ExitUnread`](TreeKillOutcome::ExitUnread), or an [`Unkilled`] that holds an [`Error::Unassessable`]
/// naming no member beside what is left).
pub(crate) fn hard_kill<'a>(kernel: &'a dyn Kernel, root: ProcessId, held: &dyn Root) -> TreeKill<'a> {
    debug_assert_eq!(held.pid(), root.pid(), "the held root is not the walk's root");
    let table = match crate::containment::enumerate::process_table(kernel) {
        Ok(table) => table,
        Err(error) => return TreeKill::of(TreeKillOutcome::Unwalked(error), kernel),
    };
    let Walk {
        members: descendants,
        unassessed,
    } = match walk_from(kernel, root, &table.parents, Recursive::Yes) {
        Ok(Some(walk)) => walk,
        Ok(None) => return TreeKill::of(TreeKillOutcome::NoRoot(root.pid(), None), kernel),
        Err(error) => return TreeKill::of(TreeKillOutcome::Unwalked(error), kernel),
    };
    #[cfg(test)]
    fault::note_walk(root.pid());
    let process_unread = !unassessed.is_empty();
    // A candidate that could not be read is not killed, and nor is anything under it: left behind.
    let mut left: Vec<MemberLeft> = unassessed
        .into_iter()
        .map(|(pid, why)| not_killed(pid, why).into())
        .collect();
    let mut root_left: Option<Error> = None;
    // Forced-incomplete seam: fabricates a refused member.
    #[cfg(all(test, target_os = "linux"))]
    if let Some(forced) = fault::take_force_incomplete() {
        let forced_error = |pid| {
            not_killed(
                pid,
                Error::Unassessable {
                    detail: "the walk was forced incomplete".into(),
                    source: None,
                },
            )
        };
        if forced.leaves_root() {
            root_left = Some(forced_error(root.pid()));
        }
        if forced.leaves_descendant() {
            left.push(forced_error(root.pid().wrapping_add(1)).into());
        }
    }
    // After the walk and before the root is killed (its own kill would set the flag): a root whose exit
    // had begun when the walk ended may have had children reparented out of it.
    let walked = !descendants.is_empty() || !left.is_empty();
    // The read's error and where it stands among what is left, when the flag could not be read.
    let mut unread: Option<(usize, Error)> = None;
    let begun = match exit_begun(kernel, &table, root, held) {
        Ok(true) if !walked && root_left.is_none() => {
            return TreeKill::of(TreeKillOutcome::NoRoot(root.pid(), None), kernel);
        }
        Err(unreadable) if !walked && root_left.is_none() => {
            return TreeKill::of(TreeKillOutcome::Unwalked(unreadable), kernel);
        }
        Ok(begun) => begun,
        Err(unreadable) => {
            unread = Some((left.len(), unreadable));
            false
        }
    };
    let mut killed = Vec::new();
    let mut handled = Vec::new();
    #[cfg(not(any(unix, windows)))]
    let root_reach = RootReach::NotReached;
    #[cfg(any(unix, windows))]
    let root_reach = {
        let outcome = KillOutcome::of(crate::containment::root::kill_root(held, begun));
        let reach = match outcome {
            KillOutcome::NotOpened(_) | KillOutcome::Refused(_) => RootReach::NotReached,
            KillOutcome::Terminated | KillOutcome::Exited | KillOutcome::AlreadyGone => RootReach::Reached,
        };
        root_left = left_behind(root, outcome).map(|root| root.error).or(root_left);
        reach
    };
    #[cfg(any(unix, windows))]
    {
        for id in descendants {
            let outcome = kill_one(kernel, id);
            handled.push(id);
            if matches!(outcome, KillOutcome::Terminated | KillOutcome::Exited) {
                killed.push(id);
            }
            left.extend(left_behind(id, outcome));
        }
    }
    #[cfg(not(any(unix, windows)))]
    let _ = (kernel, root, descendants, held);
    let nothing_left = left.is_empty() && root_left.is_none();
    let outcome = if nothing_left {
        match unread {
            Some((_, unreadable)) => TreeKillOutcome::ExitUnread(unreadable),
            // Every member found was killed; the exit may have moved others out of the walk, as a root
            // that had exited when the walk ran leaves none to find.
            None if begun && walked => TreeKillOutcome::RootExiting(root.pid(), None),
            None => TreeKillOutcome::Ran(Ok(())),
        }
    } else {
        if let Some((at, unreadable)) = unread {
            left.insert(at, unreadable.into());
        }
        // Something is left of a tree whose root's exit had begun: the answer says the tree cannot be
        // vouched for beside it, so a later kill that ends the root does not settle it `Ok`.
        #[cfg(unix)]
        if begun && walked {
            left.push(TreeKillOutcome::exiting_root_error(root.pid()).into());
        }
        TreeKillOutcome::Ran(Err(Unkilled {
            members: left,
            root: root_left.map(Box::new),
            process_unread,
        }))
    };
    TreeKill::of(outcome, kernel)
        .reaching(killed)
        .handling(handled)
        .root_reach(root_reach)
}

/// `id`'s SIGKILL by identity (`TerminateProcess` on Windows).
#[cfg(any(unix, windows))]
fn kill_one(kernel: &dyn Kernel, id: ProcessId) -> KillOutcome {
    #[cfg(unix)]
    return kill_by_identity(kernel, id, Sig::Kill);
    #[cfg(windows)]
    kill_by_identity(kernel, id)
}

/// A member of a `TreeWalk` tree that a walk left, as the handle holds it for the next kill
/// ([`with_earlier`]): always by the identity a walk read. A process a walk could not read is not held:
/// the tree remembers that one was met
/// ([`ProcessUnread`](crate::containment::dispatch::UnvouchedKind::ProcessUnread)).
#[derive(Debug, Clone)]
pub(crate) enum Left {
    /// The walk read its identity and its kill was refused: a later kill kills it by identity again.
    Resolved(ProcessId),
    /// A `SIGTERM` walk reached it while the root ran, and nothing has refused it: a later kill, which
    /// cannot walk to it once the root has exited, kills it by identity.
    Termed(ProcessId),
}

/// A call that walks a tree with `SIGTERM` and will sweep it. The tree remembers what the complete walks of
/// each such call listed, and the call's own sweep asks whether its list still stands. One value per call,
/// equal only to its own clones.
#[derive(Debug, Clone)]
pub(crate) struct WalkToken(Arc<()>);

impl WalkToken {
    pub(crate) fn new() -> WalkToken {
        WalkToken(Arc::new(()))
    }
}

impl PartialEq for WalkToken {
    fn eq(&self, other: &WalkToken) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Left {
    /// Whether the member was refused by an earlier kill (so a later call owes it), rather than only
    /// reached by a `SIGTERM` walk.
    pub(crate) fn is_refused(&self) -> bool {
        !matches!(self, Left::Termed(_))
    }

    /// Whether this member is the process `id`, by its identity.
    pub(crate) fn names(&self, id: ProcessId) -> bool {
        self.id() == id
    }

    pub(crate) fn id(&self) -> ProcessId {
        match self {
            Left::Resolved(id) | Left::Termed(id) => *id,
        }
    }
}

/// What runs below the held members `roots`, from one process table read before any of them is killed.
#[derive(Default)]
struct Below {
    /// Each process found, once, none of `roots` among them.
    members: Vec<ProcessId>,
    /// Each process met that could not be read, once per pid, unless it was one of `roots`.
    unassessed: Vec<(RawPid, Error)>,
    /// Each of `roots` that no walk could read, with why it could not be walked from.
    unwalked: Vec<(ProcessId, Arc<Error>)>,
}

/// [`Below`] of `roots`. It reads no process table for none.
fn below(kernel: &dyn Kernel, roots: &[ProcessId]) -> Below {
    let mut below = Below::default();
    if roots.is_empty() {
        return below;
    }
    let table = match crate::containment::enumerate::process_table(kernel) {
        Ok(table) => table,
        Err(error) => {
            let why = Arc::new(error);
            below.unwalked = roots.iter().map(|&root| (root, Arc::clone(&why))).collect();
            return below;
        }
    };
    let mut named: std::collections::HashSet<ProcessId> = roots.iter().copied().collect();
    let mut unread = std::collections::HashSet::new();
    // Each process that a walk read, and so looked below.
    let mut read = std::collections::HashSet::new();
    for &root in roots {
        match walk_from(kernel, root, &table.parents, Recursive::Yes) {
            Ok(Some(walk)) => {
                read.insert(root);
                read.extend(walk.members.iter().copied());
                below
                    .members
                    .extend(walk.members.into_iter().filter(|&id| named.insert(id)));
                below
                    .unassessed
                    .extend(walk.unassessed.into_iter().filter(|&(pid, _)| unread.insert(pid)));
            }
            Ok(None) => {}
            Err(error) => below.unwalked.push((root, Arc::new(error))),
        }
    }
    // One walk may read a root that another could not. A root's identity is older than the table, so one that a walk
    // read after it is the process that the table lists under its pid. Neither a root that is gone nor a process
    // first read by a walk proves that: the pid may have changed hands.
    let read_roots: std::collections::HashSet<RawPid> =
        (roots.iter().filter(|&root| read.contains(root)).map(ProcessId::pid)).collect();
    below.unassessed.retain(|(pid, _)| !read_roots.contains(pid));
    below.unwalked.retain(|(root, _)| !read.contains(root));
    below
}

/// `walked`, the answer of a kill that walked a tree, with `earlier`, the held members this kill did not
/// handle. The death of its parent or of the root reparents a descendant out of any later walk, so such a
/// walk cannot find them: each is killed by its identity, so one that is gone stops failing the call and one
/// that refuses is `MemberNotKilled`. So is each process that runs [`below`] one of them, listed once, before the
/// first kill: a process forked after that listing is not seen. The earlier members come first, as the first
/// failure stands. Also the members killed here, which the kill's wait goes on to wait for.
///
/// Where what runs below a member it killed could not be listed, or a process there could not be read, the answer
/// says so and [`Unkilled::process_unread`] is set. An earlier member that refused its kill needs no such entry: it is
/// held, and the next kill lists again. One that could not be opened is held too, but a process that could not be
/// read under its pid may be another. So may one under the pid of a process found below, whatever its kill came to:
/// that process may have got the pid after the listing.
///
/// One pid names one process at a time. So where a process is there for its kill here, or cannot be told to
/// be gone, a process a walk could not read under the same pid is not a second member left
/// ([`not_looked_below`]). Where it is gone, the walk's process may be another that has the pid
/// now, and stays an entry of its own. The pid decides what the error lists, never the tree's state, what is
/// killed, or whether the call is `Ok`: a match by pid clears no [`Unkilled::process_unread`], unless it is with an
/// earlier member that was read, or refused its kill, after the listing.
pub(crate) fn with_earlier(
    kernel: &dyn Kernel,
    earlier: Vec<Left>,
    walked: Result<(), Unkilled>,
) -> (Result<(), Unkilled>, Vec<ProcessId>) {
    let mut walked = match walked {
        Ok(()) => Unkilled {
            members: Vec::new(),
            root: None,
            process_unread: false,
        },
        Err(left) => left,
    };
    let earlier: Vec<ProcessId> = earlier.iter().map(Left::id).collect();
    let Below {
        members: found,
        unassessed,
        unwalked,
    } = below(kernel, &earlier);
    let mut members = Vec::new();
    let mut killed = Vec::new();
    let mut not_gone = Vec::new();
    let mut earlier_refused = Vec::new();
    let earlier = earlier.into_iter().map(|id| (id, true));
    for (id, is_earlier) in earlier.chain(found.into_iter().map(|id| (id, false))) {
        #[cfg(any(unix, windows))]
        {
            let outcome = kill_one(kernel, id);
            if matches!(outcome, KillOutcome::Terminated | KillOutcome::Exited) {
                killed.push(id);
            }
            if !matches!(outcome, KillOutcome::AlreadyGone) {
                not_gone.push(id.pid());
            }
            if is_earlier && matches!(outcome, KillOutcome::Refused(_)) {
                earlier_refused.push(id.pid());
            }
            members.extend(left_behind(id, outcome));
        }
        #[cfg(not(any(unix, windows)))]
        let _ = (kernel, id, is_earlier);
    }
    let unassessed: Vec<_> = (unassessed.into_iter())
        .filter(|(pid, _)| !earlier_refused.contains(pid))
        .collect();
    let unwalked: Vec<_> = unwalked.into_iter().filter(|(id, _)| killed.contains(id)).collect();
    walked.process_unread |= !unassessed.is_empty() || !unwalked.is_empty();
    walked
        .members
        .extend(unassessed.into_iter().map(|(pid, why)| not_killed(pid, why).into()));
    if members.is_empty() && walked.members.is_empty() && walked.root.is_none() && unwalked.is_empty() {
        return (Ok(()), killed);
    }
    let unread: Vec<RawPid> = walked
        .members
        .iter()
        .filter_map(|member| match member {
            MemberLeft {
                error: Error::MemberNotKilled { pid, .. },
                id: None,
            } => Some(*pid),
            _ => None,
        })
        .collect();
    members.extend(walked.members.into_iter().map(|member| match member {
        MemberLeft {
            error: Error::MemberNotKilled { pid, source },
            id: None,
        } if not_gone.contains(&pid) => not_looked_below(pid, source).into(),
        other => other,
    }));
    // Last, so that the walk's own error stays first; one entry for a pid the walk could not read.
    members.extend(
        unwalked
            .into_iter()
            .filter(|(id, _)| !unread.contains(&id.pid()))
            .map(|(id, why)| not_looked_below(id.pid(), why).into()),
    );
    walked.members = members;
    (Err(walked), killed)
}

/// What is left of a failure, `why`, to read `pid` or to list what runs below it, once a member accounts for
/// the process itself: nothing was looked for below it ([`Walk`]).
fn not_looked_below(pid: RawPid, why: Arc<Error>) -> Error {
    Error::Unassessable {
        detail: format!("what pid {pid} started could not be looked for, so whether any of it still runs is unknown"),
        source: Some(why),
    }
}

/// What a call that kills nothing still owes of `held`: each member an earlier kill refused and that
/// may still run, as an [`Error::MemberNotKilled`] whose source says this call did not try again. A
/// member a `SIGTERM` walk reached was refused by nothing, so it is not owed.
pub(crate) fn refused_still(kernel: &dyn Kernel, held: &[Left]) -> Vec<Error> {
    held.iter()
        .filter_map(|left| match left {
            Left::Resolved(id) => (id.is_alive_with(kernel) != crate::identity::Liveness::Dead).then(|| {
                not_killed(
                    id.pid(),
                    Error::Unassessable {
                        detail: "an earlier kill could not kill it, and this call, which could not walk the tree, \
                                 did not try again"
                            .into(),
                        source: None,
                    },
                )
            }),
            Left::Termed(_) => None,
        })
        .collect()
}

/// The error for the member `pid` a walk left behind, `source` why.
fn not_killed(pid: RawPid, source: Error) -> Error {
    Error::MemberNotKilled {
        pid,
        source: Arc::new(source),
    }
}

/// `id` as a member left behind, when its kill's `outcome` is that nothing was sent to a process that may
/// be running.
#[cfg(any(unix, windows))]
fn left_behind(id: ProcessId, outcome: KillOutcome) -> Option<MemberLeft> {
    match outcome {
        KillOutcome::NotOpened(source) | KillOutcome::Refused(source) => Some(MemberLeft {
            error: not_killed(id.pid(), source),
            id: Some(id),
        }),
        KillOutcome::Terminated | KillOutcome::Exited | KillOutcome::AlreadyGone => None,
    }
}

/// A walk's root for a caller that holds no handle on it: opened by its identity through `kernel`
/// for each send, as a member is.
pub(crate) struct ByIdentity<'k> {
    kernel: &'k dyn Kernel,
    id: ProcessId,
}

impl<'k> ByIdentity<'k> {
    pub(crate) fn new(kernel: &'k dyn Kernel, id: ProcessId) -> ByIdentity<'k> {
        ByIdentity { kernel, id }
    }
}

impl Root for ByIdentity<'_> {
    fn pid(&self) -> u32 {
        self.id.pid()
    }

    fn signal(&self, sig: Sig) -> Result<Sent, Error> {
        match open_by_identity(self.kernel, self.id)? {
            Some(os) => os.signal(sig),
            None => Ok(Sent::Gone),
        }
    }

    fn exited(&self) -> Result<bool, Error> {
        open_by_identity(self.kernel, self.id)?.map_or(Ok(true), |os| crate::os_process::has_exited(&*os))
    }

    /// No handle is held, so none says whether the root was reaped.
    #[cfg(unix)]
    fn state(&self) -> RootState {
        RootState::unheld()
    }

    #[cfg(target_os = "linux")]
    fn pidfd(&self) -> Option<crate::containment::RootPidfd<'_>> {
        None
    }
}

/// Test-only faults of the walk, each armed on one thread and taken by the next walk there.
#[cfg(test)]
pub(crate) mod fault {
    #[cfg(target_os = "linux")]
    use std::cell::Cell;
    use std::cell::RefCell;
    thread_local! {
        static WALKS: RefCell<Option<Vec<u32>>> = const { RefCell::new(None) };
        #[cfg(target_os = "linux")]
        static FORCE_INCOMPLETE: Cell<Option<LeftBehind>> = const { Cell::new(None) };
        #[cfg(windows)]
        static BEFORE_TERMINATE: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
    }

    /// Run `hook` once on this thread in the next Windows `kill_by_identity`, between the identity
    /// check and `TerminateProcess` (where a member can exit on its own).
    #[cfg(windows)]
    pub(crate) fn set_before_terminate(hook: impl FnOnce() + 'static) {
        BEFORE_TERMINATE.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
    }

    #[cfg(windows)]
    pub(super) fn run_before_terminate() {
        if let Some(hook) = BEFORE_TERMINATE.with(|h| h.borrow_mut().take()) {
            hook();
        }
    }

    /// Which member a forced-incomplete walk leaves behind.
    #[cfg(target_os = "linux")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum LeftBehind {
        /// The root only.
        Root,
        /// A non-root member.
        Descendant,
        /// The root and a non-root member.
        RootAndDescendant,
    }

    #[cfg(target_os = "linux")]
    impl LeftBehind {
        pub(super) fn leaves_root(self) -> bool {
            match self {
                LeftBehind::Root => true,
                LeftBehind::Descendant => false,
                LeftBehind::RootAndDescendant => true,
            }
        }

        pub(super) fn leaves_descendant(self) -> bool {
            match self {
                LeftBehind::Root => false,
                LeftBehind::Descendant => true,
                LeftBehind::RootAndDescendant => true,
            }
        }
    }

    /// Make the next `hard_kill` on this thread leave `left` behind, as a refused kill would. Consumed
    /// by that call.
    #[cfg(target_os = "linux")]
    pub(crate) fn force_incomplete_once(left: LeftBehind) {
        FORCE_INCOMPLETE.with(|f| f.set(Some(left)));
    }

    #[cfg(target_os = "linux")]
    pub(super) fn take_force_incomplete() -> Option<LeftBehind> {
        FORCE_INCOMPLETE.with(|f| f.take())
    }

    /// From now on every ppid walk from a root's pid on THIS thread (`treewalk::hard_kill`,
    /// `terminate`, a macOS fd marker's channel 1+2) records that pid, so a test can tell a walk
    /// ran without a process having to die. The walk itself still runs.
    #[cfg(unix)]
    pub(crate) fn record_walks() -> WalkRecorder {
        WALKS.with(|w| *w.borrow_mut() = Some(Vec::new()));
        WalkRecorder(())
    }

    #[cfg(unix)]
    #[must_use = "recording stops as soon as the recorder is dropped"]
    pub(crate) struct WalkRecorder(());

    #[cfg(unix)]
    impl WalkRecorder {
        /// The root pids walked since the recorder was made.
        pub(crate) fn walked(&self) -> Vec<u32> {
            WALKS.with(|w| w.borrow().clone().expect("the recorder is live"))
        }
    }

    #[cfg(unix)]
    impl Drop for WalkRecorder {
        fn drop(&mut self) {
            WALKS.with(|w| *w.borrow_mut() = None);
        }
    }

    pub(crate) fn note_walk(root_pid: u32) {
        WALKS.with(|w| {
            if let Some(walked) = w.borrow_mut().as_mut() {
                walked.push(root_pid);
            }
        });
    }
}

/// Cooperative stop `how` of the tree rooted at `root`.
///
/// Unix: the same snapshot + identity walk with the signal `how` carries (root then descendants) —
/// cooperative shutdown that still re-verifies identity before each signal, so it
/// reaches the whole genuine tree that the walk could assess. A walk that cannot be made sends nothing
/// ([`SendAnswer::NotSent`], as [`hard_kill`]'s walk errors). A process that refused the signal, the root
/// included, and a candidate the walk could not assess ([`Walk::unassessed`]) are the answer's error
/// ([`unsignalled`]); every other one is signalled all the same.
///
/// Not on Windows, where the caller's stop function sends the event and [`terminate_tree`] takes its
/// answer from `how`: the walk lists no member there.
///
/// The root's signal goes through [`Root::signal`] of `held`, as [`hard_kill`]'s kill does.
///
/// The members it found, the root apart, are the [`Listing`] of its [`Sighting`]: once the root exits
/// they are reparented out of every later walk, so a later kill can reach them only by these
/// identities. A root whose exit has begun, reaped or not, and whose walk finds no member sends
/// nothing (see the module doc): [`SendAnswer::RootExited`] when the walk read every process it met, else
/// [`NoneReached`](SendAnswer::NoneReached) with an error that names each it could not. One whose walk finds
/// members signals them, and its [`Listing`] is not complete. So is the listing of a walk whose members were
/// signalled though the flag could not be read; with no member found, that error is the walk's, with each
/// process it could not assess below it.
///
/// How a send that was made went is a [`SendAnswer`]: [`Sent`](SendAnswer::Sent) when the signal reached a
/// process, [`NoneReached`](SendAnswer::NoneReached) when every process was gone, refused it or could not be
/// assessed. The [`Listing`] is beside it then, whether or not the answer holds an error.
#[cfg(not(windows))]
pub(crate) fn terminate(
    kernel: &dyn Kernel,
    root: ProcessId,
    held: &dyn Root,
    how: TreeStop,
) -> (SendAnswer, Sighting) {
    debug_assert_eq!(held.pid(), root.pid(), "the held root is not the walk's root");
    #[cfg(unix)]
    {
        let not_sent = |error, sighting| (SendAnswer::NotSent(error, UnsentKind::NotSent), sighting);
        let signal = how.signal();
        let table = match crate::containment::enumerate::process_table(kernel) {
            Ok(table) => table,
            Err(unreadable) => return not_sent(unreadable, Sighting::Nothing),
        };
        let walk = match walk_from(kernel, root, &table.parents, Recursive::Yes) {
            Ok(Some(walk)) => walk,
            Ok(None) => return (SendAnswer::RootExited(exited_root_error(root.pid())), Sighting::Nothing),
            Err(unwalkable) => return not_sent(unwalkable, Sighting::Nothing),
        };
        #[cfg(test)]
        fault::note_walk(root.pid());
        // Taken before the sends, which add the members they could not open.
        let unread = !walk.unassessed.is_empty();
        // A root whose exit has begun, and whose walk finds no member, sends nothing, whether or not the
        // walk could read every candidate: a signal to its zombie reaches no one, and the exit may have
        // reparented every child. Read before the root's own signal, which would begin its exit.
        // `None`: the flag could not be read.
        let begun = match exit_begun(kernel, &table, root, held) {
            Ok(true) if walk.members.is_empty() => {
                return match unread_below(walk.unassessed) {
                    None => (SendAnswer::RootExited(exited_root_error(root.pid())), Sighting::Nothing),
                    Some(failures) => (
                        SendAnswer::NoneReached(Err(exited_root_over_unread_error(root.pid(), failures))),
                        Sighting::ProcessUnread,
                    ),
                };
            }
            Ok(begun) => Some(begun),
            Err(unreadable) if walk.members.is_empty() => {
                return match unread_below(walk.unassessed) {
                    None => not_sent(unreadable, Sighting::Nothing),
                    Some(failures) => {
                        not_sent(unreadable.with_peers(failures.iter().cloned()), Sighting::ProcessUnread)
                    }
                };
            }
            // The members are signalled as before the flag was read; the listing cannot vouch for the tree.
            Err(unreadable) => {
                log::warn!(
                    "treewalk: the {name} walk of pid {pid} cannot vouch for its tree: {report}",
                    name = signal.name(),
                    pid = root.pid(),
                    report = crate::error::Report(&unreadable)
                );
                None
            }
        };
        let Walk {
            members,
            mut unassessed,
        } = walk;
        let sig = how.sig();
        let (mut reached, mut refused) = (false, Vec::new());
        let mut note = |id: ProcessId, outcome: KillOutcome| match outcome {
            KillOutcome::Terminated => reached = true,
            KillOutcome::Exited | KillOutcome::AlreadyGone => {}
            KillOutcome::NotOpened(why) => unassessed.push((id.pid(), why)),
            KillOutcome::Refused(why) => refused.push((id.pid(), why)),
        };
        let to_root = crate::containment::root::settle_refusal(root.pid(), held.signal(sig), || match begun {
            Some(true) => Ok(true),
            Some(false) | None => held.exited(),
        });
        note(root, KillOutcome::of(to_root));
        for id in &members {
            note(*id, kill_by_identity(kernel, *id, sig));
        }
        let checked = unsignalled(root.pid(), sig, refused, unassessed);
        (
            if reached {
                SendAnswer::Sent(checked)
            } else {
                SendAnswer::NoneReached(checked)
            },
            Sighting::Listing(Listing {
                members,
                unread,
                // A root whose exit had begun, or whose flag could not be read, may have had children
                // reparented out of the walk.
                root_ran: begun == Some(false),
            }),
        )
    }
    #[cfg(not(unix))]
    {
        let _ = (kernel, root, held, how);
        (
            SendAnswer::Sent(Ok(())),
            Sighting::Listing(Listing {
                members: Vec::new(),
                unread: false,
                root_ran: true,
            }),
        )
    }
}

/// The processes a cooperative walk could not assess, each as one failure with its cause, for below the walk's
/// error; `None` when there are none.
#[cfg(unix)]
fn unread_below(unassessed: Vec<(RawPid, Error)>) -> Option<Failures> {
    Failures::collect(
        unassessed
            .into_iter()
            .map(|(pid, why)| Arc::new(Error::of_member(pid, "could not be assessed", why, true))),
    )
}

/// What a cooperative walk of the tree rooted at `root` answers for the processes that refused `sig`
/// (`refused`) and those that could not be assessed (`unassessed`): `Ok` when there are none, else each as
/// one failure below the error, the refusals first. A refusal decides the variant: an
/// [`Error::Containment`], and without one an [`Error::Unassessable`].
#[cfg(unix)]
fn unsignalled(
    root: RawPid,
    sig: Sig,
    refused: Vec<(RawPid, Error)>,
    unassessed: Vec<(RawPid, Error)>,
) -> Result<(), Error> {
    let (refusals, unread) = (refused.len(), unassessed.len());
    let each = refused
        .into_iter()
        .map(|(pid, why)| Arc::new(Error::of_member(pid, "refused the signal", why, false)));
    let Some(failures) = Failures::merged(Failures::collect(each), unread_below(unassessed)) else {
        return Ok(());
    };
    let source = Some(failures.into_cause());
    if refusals == 0 {
        return Err(Error::Unassessable {
            detail: format!("{unread} process(es) in the tree of pid {root} could not be assessed and got no {sig}"),
            source,
        });
    }
    let mut detail = format!("{refusals} process(es) in the tree of pid {root} refused the {sig}");
    if unread > 0 {
        detail.push_str(&format!("; additionally, {unread} could not be assessed and got none"));
    }
    Err(Error::Containment { detail, source })
}

/// What a cooperative walk saw of the tree, for the handle to keep
/// ([`Tree::hold_walked`](crate::containment::Tree::hold_walked)).
#[derive(Debug)]
pub(crate) enum Sighting {
    /// Nothing to keep: no walk was made, or it sent nothing and every process it met was gone.
    Nothing,
    /// The walk found no member and sent nothing, and met a process it could not read.
    #[cfg_attr(windows, allow(dead_code, reason = "only a Unix walk signals"))]
    ProcessUnread,
    /// The walk went out, and found these.
    Listing(Listing),
}

/// What a cooperative walk that made its sends found, the root apart.
#[derive(Debug)]
pub(crate) struct Listing {
    /// Every member the walk read, one whose signal could not be sent included.
    pub(crate) members: Vec<ProcessId>,
    /// The walk met a process it could not read. A member that could not be opened for its signal was
    /// read, and is in `members`.
    pub(crate) unread: bool,
    /// The root's exit was read as not begun when the walk ended, so it reparented no child out of the walk.
    pub(crate) root_ran: bool,
}

impl Listing {
    /// Whether `members` list the tree whole as the walk saw it. Only such a listing vouches for the tree.
    pub(crate) fn complete(&self) -> bool {
        self.root_ran && !self.unread
    }
}

/// The error of a cooperative signal that sent nothing because the root `pid` has exited.
#[cfg(unix)]
fn exited_root_error(pid: u32) -> Error {
    Error::Unassessable {
        detail: format!(
            "the root (pid {pid}) has exited, so its descendants were reparented and a walk from its pid finds \
             none: nothing was sent"
        ),
        source: None,
    }
}

/// [`exited_root_error`] of a walk that found no member, and met the processes of `unread`, which it could not
/// assess.
#[cfg(unix)]
fn exited_root_over_unread_error(pid: u32, unread: Failures) -> Error {
    Error::Unassessable {
        detail: format!(
            "the root (pid {pid}) has exited, so its descendants were reparented, and {count} process(es) that a \
             walk from its pid met could not be assessed: nothing was sent",
            count = unread.iter().len()
        ),
        source: Some(unread.into_cause()),
    }
}

/// macOS: the skip of a walk that names the tree by the root's pid, when `root` cannot be shown to be
/// this process's unreaped child (`Unpinned` or `Unknown`). Elsewhere the walk is its own guard: it
/// proves its root still holds its pid ([`anchor`]), and a reaped root walks nothing. Without a root
/// to look at there is nothing to skip.
fn skipped_walk(root: Option<&dyn crate::containment::Root>) -> Option<Skip> {
    let root = root?;
    #[cfg(not(target_os = "macos"))]
    let _ = root;
    #[cfg(target_os = "macos")]
    let state = root.look_state();
    #[cfg(all(test, unix))]
    crate::graceful_hooks::run_hook(crate::graceful_hooks::HookPoint::AfterRootLook);
    #[cfg(target_os = "macos")]
    {
        if matches!(
            state,
            crate::signal::RootState::Unpinned | crate::signal::RootState::Unknown(_)
        ) {
            return Some(Skip {
                action: format!("walk the process table from the root's pid (root pid {})", root.pid()),
                why: Why::untrusted(&state),
                root_alone: false,
                no_holder_reached: false,
                holders: None,
            });
        }
    }
    None
}

/// [`hard_kill`] from `kernel`'s process table, the root killed through `owner`'s handle if there is
/// one, else by its identity: skipped where the root's number cannot be trusted ([`skipped_walk`]),
/// else walked.
pub(crate) fn kill_tree<'a>(kernel: &'a dyn Kernel, root: ProcessId, owner: Option<&dyn Root>) -> TreeKill<'a> {
    match skipped_walk(owner) {
        Some(skip) => TreeKill::of(TreeKillOutcome::Skipped(skip), kernel),
        None => hard_kill(kernel, root, owner.unwrap_or(&ByIdentity::new(kernel, root))),
    }
}

/// `terminate` from `kernel`'s process table, as [`kill_tree`] decides it, with what its walk saw.
pub(crate) fn terminate_tree(
    kernel: &dyn Kernel,
    root: ProcessId,
    owner: Option<&dyn Root>,
    how: TreeStop,
) -> (TerminateOutcome, Sighting) {
    match skipped_walk(owner) {
        Some(skip) => (TerminateOutcome::End(skip), Sighting::Nothing),
        None => {
            let earlier = how.earlier();
            // Windows: the event is the caller's stop function's send, which the walk neither makes nor
            // lists a member for.
            #[cfg(windows)]
            {
                let _ = (kernel, root, owner);
                let outcome = TerminateOutcome::of(how.into_sent(), Some(earlier));
                // The event may have gone out for an `Unknown` too, so the listing is the call's.
                let sighting = match outcome {
                    TerminateOutcome::Sent { .. } | TerminateOutcome::Unknown { .. } => Sighting::Listing(Listing {
                        members: Vec::new(),
                        unread: false,
                        root_ran: true,
                    }),
                    _ => Sighting::Nothing,
                };
                (outcome, sighting)
            }
            // `NotSent` is an error that comes before the first signal: the process table could not be
            // read or the walk made. A process that refused the signal is an error of `Sent`, or of
            // `NoneReached` when no process took it.
            #[cfg(not(windows))]
            {
                let (sent, sighting) = terminate(kernel, root, owner.unwrap_or(&ByIdentity::new(kernel, root)), how);
                (TerminateOutcome::of(sent, Some(earlier)), sighting)
            }
        }
    }
}

#[cfg(test)]
#[path = "treewalk_tests.rs"]
mod treewalk_tests;

#[cfg(all(test, unix))]
#[path = "treewalk_walks_tests.rs"]
mod treewalk_walks_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "treewalk_view_tests.rs"]
mod treewalk_view_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "treewalk_exiting_tests.rs"]
pub(crate) mod treewalk_exiting_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "treewalk_held_tests.rs"]
mod treewalk_held_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "treewalk_pidfs_tests.rs"]
mod treewalk_pidfs_tests;

#[cfg(all(test, target_os = "macos"))]
#[path = "treewalk_blind_tests.rs"]
mod treewalk_blind_tests;

#[cfg(all(test, windows))]
#[path = "treewalk_failed_list_tests.rs"]
mod treewalk_failed_list_tests;
