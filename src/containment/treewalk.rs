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
//! A kill or `terminate` whose root's exit had begun when its walk ended, or whose flag could not be
//! read, never answers `Ok`:
//!
//! - **No member found:** [`TreeKillOutcome::NoRoot`] and `SendAnswer::RootExited`, nothing sent. With
//!   the flag unreadable, [`TreeKillOutcome::Unwalked`] (a `terminate`'s `SendAnswer::NotSent`):
//!   nothing is sent, and a retry can read it.
//! - **Members found:** they are killed or signalled all the same. A [`hard_kill`] that left nothing is
//!   [`TreeKillOutcome::RootExiting`], settled as a gone root is (a graceful call's own complete
//!   `SIGTERM` listing may vouch for the tree, as it does a moment later, when the root is a zombie); one
//!   that left anything (a member, a candidate it could not read, the root's own kill) adds an
//!   [`Error::Unassessable`] that names no member. A `terminate`'s [`Listing`] is not complete.
//! - **Flag unreadable, members found:** a [`hard_kill`] that left nothing else is
//!   [`TreeKillOutcome::ExitUnread`], not a member seen running; one that left something holds the read's
//!   error in its [`Unkilled`]. A `terminate`'s [`Listing`] is not complete.
//!
//! Members a `terminate` walk reached while the root ran are held by identity (`TreeKilled::hold`).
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
//! is an error ([`Walk::complete_members`]). The walk logs nothing: its caller reports, once. A
//! caller with no error to return for them says each (`warn_unassessed`).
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

use crate::containment::dispatch::{TreeKillOutcome, Unkilled};
use crate::containment::drain_edge::DrainEdge;
use crate::containment::enumerate::Table;
#[cfg(unix)]
use crate::containment::mechanism::Release;
use crate::containment::mechanism::{Contains, KillLeftOutcome, Members};
use crate::containment::tree_kill::Unnamed;
#[cfg(target_os = "macos")]
use crate::containment::Why;
use crate::containment::{Containment, Root, RootReach, Skip, TerminateOutcome, TreeKill, TreeStop};
#[cfg(not(windows))]
use crate::containment::{SendAnswer, UnsentKind};
use crate::error::Error;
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

    /// Kills again the members an earlier kill left ([`with_earlier`]), and holds the ones this one
    /// leaves.
    fn kill_left(&self, result: Result<(), Unkilled>, left: Vec<Left>) -> KillLeftOutcome {
        let (merged, killed) = with_earlier(&*self.kernel, left, result);
        let left_now = match &merged {
            Ok(()) => Vec::new(),
            Err(left) => Left::of(left),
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
    ) -> (TerminateOutcome, Option<Listing>) {
        terminate_tree(&*self.kernel, self.root, root, how)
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

    /// The descendants a walk from the root's identity finds, as [`terminate`]'s walk finds them: none for a
    /// root that is gone, or that has exited and left its children to be reparented.
    #[cfg(unix)]
    fn grace_members(&self) -> Result<Members, Error> {
        let table = crate::containment::enumerate::process_table(&*self.kernel)?;
        let walk = walk_from(&*self.kernel, self.root, &table.parents, Recursive::Yes)?;
        Ok(walk.map(waited_members).unwrap_or_default())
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

    #[cfg(unix)]
    fn subject(&self) -> String {
        format!("TreeWalk({:?})", self.root)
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

/// What one identity-verified kill attempt achieved. `AlreadyGone` and `NotAttempted` are
/// both "no signal was delivered", but only the first means there was nothing to deliver one
/// to.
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
    /// A live-or-unassessable process we did not signal, with why. The only outcome that can leave a
    /// process running. Warns of nothing: the caller that reports it ([`hard_kill`]) or cannot
    /// (`warn_if_not_attempted`) says it.
    NotAttempted(Error),
}

impl KillOutcome {
    /// What `sent`, the answer of the one send to a process held by identity, achieved. The one
    /// reading of a send's answer for every per-member send of a walk and of a group's resend. A
    /// refusal is the OS's own error, as `Process::kill` gives it. Already gone (`ESRCH`, or exited
    /// when the call came) is success.
    pub(crate) fn of(sent: Result<Sent, Error>) -> KillOutcome {
        match sent {
            Ok(Sent::Delivered) => KillOutcome::Terminated,
            Ok(Sent::Exited) => KillOutcome::Exited,
            Ok(Sent::Gone) => KillOutcome::AlreadyGone,
            Err(refused) => KillOutcome::NotAttempted(refused),
        }
    }
}

/// Warn of a best-effort kill of `id` with `signal` that sent nothing to a process that may be
/// running, for a caller that returns no error for it ([`terminate`], the fd marker's sweep).
#[cfg(unix)]
pub(crate) fn warn_if_not_attempted(id: ProcessId, signal: Sig, outcome: &KillOutcome) {
    if let KillOutcome::NotAttempted(why) = outcome {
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
            None,
            unassessed.map(|(_, why)| Arc::new(why)),
        ))
    }
}

/// The members `Contains::member_ids` gives for a walk: the walk's members, and each candidate the walk
/// could not assess as unnamed, worded for a send ([`not_asked`]).
#[cfg(windows)]
fn listed_members(walk: Walk) -> Members {
    Members {
        named: walk.members,
        unnamed: walk
            .unassessed
            .into_iter()
            .map(|(pid, why)| Unnamed {
                pid: Some(pid),
                why: not_asked(pid, why),
            })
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

/// The members a grace waits for of a walk: the walk's members, and each candidate it could not assess as
/// unnamed, worded for the wait ([`not_waited`]).
#[cfg(unix)]
fn waited_members(walk: Walk) -> Members {
    Members {
        named: walk.members,
        unnamed: not_waited(walk.unassessed),
    }
}

/// What a grace says of each candidate a walk could not read: it is not waited for.
#[cfg(unix)]
fn not_waited(unassessed: Vec<(RawPid, Error)>) -> Vec<Unnamed> {
    unassessed
        .into_iter()
        .map(|(pid, why)| Unnamed {
            pid: Some(pid),
            why: Error::Unassessable {
                detail: format!(
                    "pid {pid} is a candidate member of the tree that could not be read, so the grace did not wait for it"
                ),
                source: Some(Arc::new(why)),
            },
        })
        .collect()
}

/// Warn of each candidate in `unassessed` the walk could not read, for a caller with no error to
/// return for them (`terminate`, the fd marker's sweep). The others report theirs in the error
/// ([`hard_kill`], `ProcessId::children`, `Contains::member_ids`), so a member is reported once.
#[cfg(unix)]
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
/// gone, or that another process's pid names now.
#[cfg(any(unix, windows))]
fn kill_opened(id: ProcessId, opened: Result<Option<Box<dyn OsProcess + '_>>, Error>, sig: Sig) -> KillOutcome {
    match opened {
        Ok(Some(os)) => {
            // Test seam: makes the member exit between its open and its send.
            #[cfg(all(test, windows))]
            fault::run_before_terminate();
            KillOutcome::of(os.signal(sig))
        }
        Ok(None) => {
            log::debug!(
                "treewalk: skipping pid {pid} - identity changed or gone since the snapshot",
                pid = id.pid()
            );
            KillOutcome::AlreadyGone
        }
        Err(error) => KillOutcome::NotAttempted(error),
    }
}

/// Signal `id` through a handle opened by identity ([`open_by_identity`]) — never a recycled pid.
/// The handle pins the process, so a pid reused after the open cannot be hit (macOS: by its audit
/// token, which the kernel checks). Already gone (`Ok(None)` from the open, or the send's own answer)
/// is success. A process that cannot be opened or proved leaves no identity, so nothing is sent:
/// `NotAttempted`. Best-effort.
#[cfg(unix)]
pub(crate) fn kill_by_identity(kernel: &dyn Kernel, id: ProcessId, signal: Sig) -> KillOutcome {
    kill_opened(id, open_by_identity(kernel, id), signal)
}

/// Terminate `id` through a handle opened by identity ([`open_by_identity`]). Already gone
/// (unresolvable, or exiting when the call came) is success. Best-effort.
#[cfg(windows)]
pub(crate) fn kill_by_identity(kernel: &dyn Kernel, id: ProcessId) -> KillOutcome {
    kill_opened(id, open_by_identity(kernel, id), Sig::Kill)
}

/// Whether `root`'s exit has begun, as the kernel's exit flag shows (see the module doc), read through
/// the view `table` was; a root that is a zombie, reaped, or no longer holding its pid is past its
/// beginning. Always `false` on Windows. Asked after a walk and before the root is signalled, for a root
/// cosca itself killed would show the flag.
///
/// # Errors
///
/// [`Error::Unassessable`] when the flag cannot be read.
fn exit_begun(kernel: &dyn Kernel, table: &Table, root: ProcessId) -> Result<bool, Error> {
    #[cfg(unix)]
    {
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
        let _ = (kernel, table, root);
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
/// (each re-opened by identity, through `kernel`, when a caller waits), and whether the root's landed.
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
    // A candidate that could not be read is not killed, and nor is anything under it: left behind.
    let mut left: Vec<Error> = unassessed.into_iter().map(|(pid, why)| not_killed(pid, why)).collect();
    let mut root_left: Option<Error> = None;
    // Forced-incomplete seam: fabricates a refused member.
    #[cfg(all(test, unix))]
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
            left.push(forced_error(root.pid().wrapping_add(1)));
        }
    }
    // After the walk and before the root is killed (its own kill would set the flag): a root whose exit
    // had begun when the walk ended may have had children reparented out of it.
    let walked = !descendants.is_empty() || !left.is_empty();
    // The read's error and where it stands among what is left, when the flag could not be read.
    let mut unread: Option<(usize, Error)> = None;
    let begun = match exit_begun(kernel, &table, root) {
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
    let mut resolved = Vec::new();
    let mut killed = Vec::new();
    #[cfg(not(any(unix, windows)))]
    let root_reach = RootReach::NotReached;
    #[cfg(any(unix, windows))]
    let root_reach = {
        let outcome = KillOutcome::of(crate::containment::root::kill_root(held, begun));
        let reach = match outcome {
            KillOutcome::NotAttempted(_) => RootReach::NotReached,
            KillOutcome::Terminated | KillOutcome::Exited | KillOutcome::AlreadyGone => RootReach::Reached,
        };
        root_left = left_behind(root, outcome).or(root_left);
        reach
    };
    #[cfg(any(unix, windows))]
    {
        for id in descendants {
            let outcome = kill_one(kernel, id);
            if matches!(outcome, KillOutcome::Terminated | KillOutcome::Exited) {
                killed.push(id);
            }
            if let Some(error) = left_behind(id, outcome) {
                left.push(error);
                resolved.push(id);
            }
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
            left.insert(at, unreadable);
        }
        // Something is left of a tree whose root's exit had begun: the answer says the tree cannot be
        // vouched for beside it, so a later kill that ends the root does not settle it `Ok`.
        #[cfg(unix)]
        if begun && walked {
            left.push(TreeKillOutcome::exiting_root_error(root.pid()));
        }
        TreeKillOutcome::Ran(Err(Unkilled {
            members: left,
            root: root_left.map(Box::new),
            resolved,
        }))
    };
    TreeKill::of(outcome, kernel).reaching(killed).root_reach(root_reach)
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
/// ([`with_earlier`]).
#[derive(Debug, Clone)]
pub(crate) enum Left {
    /// The walk read its identity and its kill was refused: a later kill kills it by identity again.
    Resolved(ProcessId),
    /// The walk never read its identity, so nothing can act on it: a later kill reports it again as
    /// the member it was first reported as, [`Error::MemberNotKilled`] with this `source` (the same
    /// `Arc`).
    Unread { pid: RawPid, source: Arc<Error> },
    /// A `SIGTERM` walk reached it while the root ran, and nothing has refused it: a later kill, which
    /// cannot walk to it once the root has exited, kills it by identity. `walk` names the call whose
    /// walk listed the tree whole and reached it, if one did ([`WalkToken`]); a member of a walk that
    /// could not read every candidate, or of a separate `terminate_tree`, has none.
    Termed { id: ProcessId, walk: Option<WalkToken> },
}

/// A call that walks a tree with `SIGTERM` and will sweep it: the tag of the members its complete
/// walk reached ([`Left::Termed`]), which that call's own sweep asks the settlement about, and the record of
/// what its walks found ([`Walked`]). One value per call, equal only to its own clones.
#[derive(Debug, Clone)]
pub(crate) struct WalkToken(Arc<std::sync::Mutex<Walked>>);

/// What the `SIGTERM` walks of one call found so far.
#[derive(Debug, Default)]
pub(crate) struct Walked {
    /// Every member that any of them read and sent its signal, one it found exited included: whom the call's grace
    /// waits for.
    pub(crate) signalled: std::collections::HashSet<ProcessId>,
    /// One of them read every candidate.
    complete: bool,
}

impl WalkToken {
    pub(crate) fn new() -> WalkToken {
        WalkToken(Arc::default())
    }

    /// A walk of the call signalled `members`. `complete`: it read every candidate.
    pub(crate) fn note_walk(&self, members: &[ProcessId], complete: bool) {
        let mut walked = self.walked();
        walked.signalled.extend(members);
        walked.complete |= complete;
    }

    /// What the call's walks found so far.
    pub(crate) fn walked(&self) -> std::sync::MutexGuard<'_, Walked> {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Drops from `unnamed`, which a listing made before the call's walks could not name, what they resolved:
    ///
    /// - An entry with a pid, once one of them read that pid: it signalled the member, or found it exited. The pid
    ///   is enough: where another process has it by then, the one that could not be named is gone. A walk that read
    ///   every candidate and never met the pid says nothing of it: a member whose parent exited first is out of
    ///   the tree, and runs on.
    /// - An entry without one (a listing that failed whole), once one of them read every candidate.
    pub(crate) fn drop_resolved(&self, unnamed: &mut Vec<Unnamed>) {
        let walked = self.walked();
        unnamed.retain(|one| match one.pid {
            Some(pid) => !walked.signalled.iter().any(|id| id.pid() == pid),
            None => !walked.complete,
        });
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
        !matches!(self, Left::Termed { .. })
    }

    /// Every member `left` names, in order: each [`Error::MemberNotKilled`]. The error of a walk that
    /// was not made, or found no root, or whose root's exit had begun, names no process, so none is
    /// held. A member never read shares its `source` with its `Left`.
    pub(crate) fn of(left: &Unkilled) -> Vec<Left> {
        let resolved = &left.resolved;
        let mut held = Vec::new();
        for member in &left.members {
            let Error::MemberNotKilled { pid, source } = member else {
                debug_assert!(
                    matches!(member, Error::Unassessable { .. } | Error::Unsupported { .. }),
                    "an error that is no member is the walk's not made, or its root's exit begun: {member:?}"
                );
                continue;
            };
            held.push(match resolved.iter().find(|id| id.pid() == *pid) {
                Some(id) => Left::Resolved(*id),
                None => Left::Unread {
                    pid: *pid,
                    source: Arc::clone(source),
                },
            });
        }
        held
    }

    pub(crate) fn pid(&self) -> RawPid {
        match self {
            Left::Resolved(id) | Left::Termed { id, .. } => id.pid(),
            Left::Unread { pid, .. } => *pid,
        }
    }
}

/// `walked`, the answer of a kill that walked a tree, with `earlier`, the members the kills before it
/// left. The root's death reparents a descendant out of any later walk, so such a walk cannot find
/// them: each one read is killed again by its identity, so one that is gone stops failing the call
/// and one that still refuses is `MemberNotKilled` again; one never read is `MemberNotKilled` again
/// as it was. A member the walk names itself is not repeated. The earlier members come first, as the
/// first failure stands. Also the members killed again, which the kill's wait goes on to wait for.
pub(crate) fn with_earlier(
    kernel: &dyn Kernel,
    earlier: Vec<Left>,
    walked: Result<(), Unkilled>,
) -> (Result<(), Unkilled>, Vec<ProcessId>) {
    let mut walked = match walked {
        Ok(()) => Unkilled {
            members: Vec::new(),
            root: None,
            resolved: Vec::new(),
        },
        Err(left) => left,
    };
    let named: Vec<RawPid> = walked
        .members
        .iter()
        .filter_map(|member| match member {
            Error::MemberNotKilled { pid, .. } => Some(*pid),
            _ => None,
        })
        .collect();
    let mut members = Vec::new();
    let mut killed = Vec::new();
    for left in earlier.into_iter().filter(|left| !named.contains(&left.pid())) {
        match left {
            // A member a `SIGTERM` walk reached that this kill refuses becomes a refused one: the
            // next kill finds it `Resolved`.
            Left::Resolved(id) | Left::Termed { id, .. } => {
                #[cfg(any(unix, windows))]
                {
                    let outcome = kill_one(kernel, id);
                    if matches!(outcome, KillOutcome::Terminated | KillOutcome::Exited) {
                        killed.push(id);
                    }
                    if let Some(error) = left_behind(id, outcome) {
                        members.push(error);
                        walked.resolved.push(id);
                    }
                }
                #[cfg(not(any(unix, windows)))]
                let _ = (kernel, id);
            }
            Left::Unread { pid, source } => members.push(Error::MemberNotKilled { pid, source }),
        }
    }
    if members.is_empty() && walked.members.is_empty() && walked.root.is_none() {
        return (Ok(()), killed);
    }
    members.append(&mut walked.members);
    walked.members = members;
    (Err(walked), killed)
}

/// What a call that kills nothing still owes of `held`: each member an earlier kill refused and that
/// may still run, as that kill's [`Error::MemberNotKilled`] (a member never read as it was reported; a
/// member whose identity was read, and that is not gone, with a source that says this call did not try
/// again). A member a `SIGTERM` walk reached was refused by nothing, so it is not owed.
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
            Left::Unread { pid, source } => Some(Error::MemberNotKilled {
                pid: *pid,
                source: Arc::clone(source),
            }),
            Left::Termed { .. } => None,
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

/// `id`'s kill's `outcome` as the error of a member left behind, when it sent nothing to a process
/// that may be running.
#[cfg(any(unix, windows))]
fn left_behind(id: ProcessId, outcome: KillOutcome) -> Option<Error> {
    match outcome {
        KillOutcome::NotAttempted(source) => Some(not_killed(id.pid(), source)),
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
    #[cfg(unix)]
    use std::cell::Cell;
    use std::cell::RefCell;
    thread_local! {
        static WALKS: RefCell<Option<Vec<u32>>> = const { RefCell::new(None) };
        #[cfg(unix)]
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
    #[cfg(unix)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum LeftBehind {
        /// The root only.
        Root,
        /// A non-root member.
        Descendant,
        /// The root and a non-root member.
        #[cfg(not(target_os = "macos"))]
        RootAndDescendant,
    }

    #[cfg(unix)]
    impl LeftBehind {
        pub(super) fn leaves_root(self) -> bool {
            match self {
                LeftBehind::Root => true,
                LeftBehind::Descendant => false,
                #[cfg(not(target_os = "macos"))]
                LeftBehind::RootAndDescendant => true,
            }
        }

        pub(super) fn leaves_descendant(self) -> bool {
            match self {
                LeftBehind::Root => false,
                LeftBehind::Descendant => true,
                #[cfg(not(target_os = "macos"))]
                LeftBehind::RootAndDescendant => true,
            }
        }
    }

    /// Make the next `hard_kill` on this thread leave `left` behind, as a refused kill would. Consumed
    /// by that call.
    #[cfg(unix)]
    pub(crate) fn force_incomplete_once(left: LeftBehind) {
        FORCE_INCOMPLETE.with(|f| f.set(Some(left)));
    }

    #[cfg(unix)]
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
        /// What the call's walks found so far.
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
/// ([`SendAnswer::NotSent`], as [`hard_kill`]'s walk errors). Unlike `hard_kill` it does not report a
/// candidate the walk could not assess ([`Walk::unassessed`]), nor a member whose signal was not
/// sent: they are warned of and not signalled, and the send is still `Sent(Ok(()))`.
///
/// Not on Windows, where the caller's stop function sends the event and [`terminate_tree`] takes its
/// answer from `how`: the walk lists no member there.
///
/// Best-effort by design.
///
/// The root's signal goes through [`Root::signal`] of `held`, as [`hard_kill`]'s kill does.
///
/// The members it found, the root apart, are its [`Listing`]: once the root exits
/// they are reparented out of every later walk, so a later kill can reach them only by these
/// identities. A root whose exit has begun, reaped or not, and whose walk finds no member sends
/// nothing ([`SendAnswer::RootExited`], see the module doc); one whose walk finds members signals
/// them, and its [`Listing`] is not complete. So is the listing of a walk whose members were signalled
/// though the flag could not be read; with no member found, that error is the walk's.
///
/// How the send went is a [`SendAnswer`]. The [`Listing`] is beside it exactly when it is
/// [`Sent`](SendAnswer::Sent) or [`NoneReached`](SendAnswer::NoneReached) (a walk whose every signal found its
/// process gone, or failed), and that is always `Ok(())`: a failed signal to the root or a member is only
/// warned of. Asserted in debug before the pair is handed on.
#[cfg(not(windows))]
pub(crate) fn terminate(
    kernel: &dyn Kernel,
    root: ProcessId,
    held: &dyn Root,
    how: TreeStop,
) -> (SendAnswer, Option<Listing>) {
    debug_assert_eq!(held.pid(), root.pid(), "the held root is not the walk's root");
    #[cfg(unix)]
    let paired = 'walk: {
        let not_sent = |error| (SendAnswer::NotSent(error, UnsentKind::NotSent), None);
        let signal = how.signal();
        let table = match crate::containment::enumerate::process_table(kernel) {
            Ok(table) => table,
            Err(unreadable) => break 'walk not_sent(unreadable),
        };
        let walk = match walk_from(kernel, root, &table.parents, Recursive::Yes) {
            Ok(Some(walk)) => walk,
            Ok(None) => break 'walk (SendAnswer::RootExited(exited_root_error(root.pid())), None),
            Err(unwalkable) => break 'walk not_sent(unwalkable),
        };
        #[cfg(test)]
        fault::note_walk(root.pid());
        // A root whose exit has begun, and whose walk finds no member, sends nothing, whether or not the
        // walk could read every candidate: a signal to its zombie reaches no one, and the exit may have
        // reparented every child. Read before the root's own signal, which would begin its exit.
        let begun = match exit_begun(kernel, &table, root) {
            Ok(true) if walk.members.is_empty() => {
                break 'walk (SendAnswer::RootExited(exited_root_error(root.pid())), None);
            }
            Ok(begun) => begun,
            Err(unreadable) if walk.members.is_empty() => break 'walk not_sent(unreadable),
            // The members are signalled as before the flag was read; the listing cannot vouch for the tree.
            Err(unreadable) => {
                log::warn!(
                    "treewalk: the {name} walk of pid {pid} cannot vouch for its tree: {report}",
                    name = signal.name(),
                    pid = root.pid(),
                    report = crate::error::Report(&unreadable)
                );
                true
            }
        };
        // Best effort by contract: a candidate that could not be read is warned of and not signalled.
        warn_unassessed(&walk.unassessed);
        let sig = how.sig();
        let mut reached = false;
        let mut note = |id: ProcessId, outcome: KillOutcome| {
            warn_if_not_attempted(id, sig, &outcome);
            reached |= matches!(outcome, KillOutcome::Terminated);
        };
        note(root, KillOutcome::of(held.signal(sig)));
        for id in &walk.members {
            note(*id, kill_by_identity(kernel, *id, sig));
        }
        (
            // A signal that reached no one (every send answered gone, or failed and was warned of) went out to
            // no process.
            if reached {
                SendAnswer::Sent(Ok(()))
            } else {
                SendAnswer::NoneReached(Ok(()))
            },
            Some(Listing {
                // A root whose exit had begun, or whose flag could not be read, may have had children
                // reparented out of the walk.
                complete: walk.unassessed.is_empty() && !begun,
                members: walk.members,
                unread: not_waited(walk.unassessed),
            }),
        )
    };
    #[cfg(not(unix))]
    let paired = {
        let _ = (kernel, root, held, how);
        (
            SendAnswer::Sent(Ok(())),
            Some(Listing {
                members: Vec::new(),
                complete: true,
                unread: Vec::new(),
            }),
        )
    };
    debug_assert!(
        paired.1.is_some() == matches!(paired.0, SendAnswer::Sent(Ok(())) | SendAnswer::NoneReached(Ok(()))),
        "a walk's listing is beside `Sent(Ok(()))` or `NoneReached(Ok(()))` and beside no other outcome: {:?}",
        paired.0
    );
    paired
}

/// The members a cooperative walk found and signalled, the root apart.
#[derive(Debug)]
pub(crate) struct Listing {
    pub(crate) members: Vec<ProcessId>,
    /// The walk assessed every candidate, so `members` list the tree whole as the walk saw it; one it
    /// could not read is warned of, and a listing without it cannot vouch for the tree.
    pub(crate) complete: bool,
    /// Each candidate the walk could not read, worded for a grace that waits for the listed members.
    pub(crate) unread: Vec<Unnamed>,
}

impl Listing {
    /// The members a grace waits for, for a call whose own walk this listing is. Takes what the listing
    /// says of the candidates it could not read; `members` stay, for the settlement.
    pub(crate) fn take_grace_members(&mut self) -> Members {
        Members {
            named: self.members.clone(),
            unnamed: std::mem::take(&mut self.unread),
        }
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

/// `terminate` from `kernel`'s process table, as [`kill_tree`] decides it, with the listing of the
/// walk that went out.
pub(crate) fn terminate_tree(
    kernel: &dyn Kernel,
    root: ProcessId,
    owner: Option<&dyn Root>,
    how: TreeStop,
) -> (TerminateOutcome, Option<Listing>) {
    match skipped_walk(owner) {
        Some(skip) => (TerminateOutcome::End(skip), None),
        None => {
            let earlier = how.earlier();
            // Windows: the event is the caller's stop function's send, which the walk neither makes nor
            // lists a member for.
            #[cfg(windows)]
            {
                let _ = (kernel, root, owner);
                let outcome = TerminateOutcome::of(how.into_sent(), Some(earlier));
                // The event may have gone out for an `Unknown` too, so the listing is the call's.
                let listing = matches!(
                    outcome,
                    TerminateOutcome::Sent { .. } | TerminateOutcome::Unknown { .. }
                )
                .then(|| Listing {
                    members: Vec::new(),
                    complete: true,
                    unread: Vec::new(),
                });
                (outcome, listing)
            }
            // `NotSent` is an error that comes before the first signal: the process table could not be
            // read or the walk made. A failed signal to the root or a member is only warned of, so it
            // is `Sent { Ok }`.
            #[cfg(not(windows))]
            {
                let (sent, listing) = terminate(kernel, root, owner.unwrap_or(&ByIdentity::new(kernel, root)), how);
                (TerminateOutcome::of(sent, Some(earlier)), listing)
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
mod treewalk_exiting_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "treewalk_pidfs_tests.rs"]
mod treewalk_pidfs_tests;

#[cfg(all(test, target_os = "macos"))]
#[path = "treewalk_blind_tests.rs"]
mod treewalk_blind_tests;

#[cfg(all(test, windows))]
#[path = "treewalk_failed_list_tests.rs"]
mod treewalk_failed_list_tests;
