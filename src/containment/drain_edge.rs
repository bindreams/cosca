//! A tree's own kernel edge for "no member runs" ([`DrainEdge`]), and the per-OS drivers that await
//! it. The drivers use the async waits' primitives (`crate::tokio::wait`'s clock, its armed
//! deadline and its readiness loop), which know nothing of a tree.

use std::time::Instant;

use crate::containment::tree_kill::Settled;
use crate::containment::TreeDrain;
use crate::error::Error;

/// A tree's own kernel edge for "every member has exited", borrowed from the tree that owns the
/// resource it watches for the child's whole life (a marker's read end must, to keep its pipe's
/// identity from being reissued). Both waits report an [`EdgeVerdict`].
pub(crate) enum DrainEdge<'a> {
    /// The leaf's own watch of `cgroup.events`.
    #[cfg(target_os = "linux")]
    Cgroup(&'a crate::containment::cgroup::CgroupLeaf),
    /// The job's live process list.
    #[cfg(windows)]
    Job(&'a crate::containment::windows::JobHandle),
    /// The marker pipe's read end, which reads EOF once the last holder of the write end is gone.
    #[cfg(target_os = "macos")]
    Marker(&'a crate::containment::fdmarker::Marker),
}

/// What a [`DrainEdge`] can answer of its tree. It says nothing of the root, which only the root's owner can look
/// at: [`tree_drain`](Self::tree_drain) makes a wait's public answer of the two. Each variant is what the
/// [`TreeDrain`] of its name says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EdgeVerdict {
    #[cfg_attr(
        target_os = "macos",
        allow(dead_code, reason = "macOS has no edge over a kernel-owned membership")
    )]
    AllMembersExited,
    #[cfg_attr(
        not(target_os = "macos"),
        allow(dead_code, reason = "only macOS's marker edge answers it")
    )]
    AllMarkersClosed,
    MembersRemain,
}

impl EdgeVerdict {
    /// Whether this verdict is, on its own with no corroboration, positive kernel-confirmed
    /// proof the whole tree exited — strong enough that a hard sweep afterward would be pure
    /// overhead and can be skipped. Only `AllMembersExited` qualifies; see [`TreeDrain`]
    /// for why `AllMarkersClosed` does not. Named for the decision, not the mechanism, and matched
    /// exhaustively (no wildcard) so adding a future variant is a compile error HERE — the one place this
    /// decision is made — rather than a silent default at every call site that would otherwise need its
    /// own copy of this match.
    pub(crate) fn permits_skipping_sweep(self) -> bool {
        match self {
            EdgeVerdict::AllMembersExited => true,
            EdgeVerdict::AllMarkersClosed | EdgeVerdict::MembersRemain => false,
        }
    }

    /// The public answer of a wait whose edge gave this verdict. `root_shown`: the root ended with what drained
    /// ([`DrainEdge::showed_root`]). A root that was not shown runs outside it: a marker's drain then says nothing
    /// of the tree, and a kernel-owned membership's still holds for every process in the tree, which the root has
    /// left.
    pub(crate) fn tree_drain(self, root_shown: bool) -> TreeDrain {
        match self {
            EdgeVerdict::AllMembersExited => TreeDrain::AllMembersExited,
            EdgeVerdict::AllMarkersClosed if root_shown => TreeDrain::AllMarkersClosed,
            EdgeVerdict::AllMarkersClosed => TreeDrain::RootUnmarked,
            EdgeVerdict::MembersRemain => TreeDrain::MembersRemain,
        }
    }
}

impl DrainEdge<'_> {
    /// Block until every member of the tree has EXITED (not reaped), or until `deadline` (`None`: for
    /// ever): `MembersRemain` at expiry.
    pub(crate) fn wait(&self, deadline: Option<Instant>) -> Result<EdgeVerdict, Error> {
        self.wait_past(deadline, &Settled::default())
    }

    /// [`wait`](Self::wait) for a caller that has already waited for the members `settled`, each of which
    /// exited or failed in a way it reported. Only a Job's edge, which confirms an empty listing from a
    /// system snapshot of its members, has anything to skip: it neither waits for them nor reports them
    /// again.
    #[cfg_attr(
        not(windows),
        allow(unused_variables, reason = "only a Job's edge reads what a wait settled")
    )]
    pub(crate) fn wait_past(&self, deadline: Option<Instant>, settled: &Settled) -> Result<EdgeVerdict, Error> {
        let verdict = match self {
            #[cfg(target_os = "linux")]
            DrainEdge::Cgroup(leaf) => leaf.wait_drained(deadline),
            #[cfg(windows)]
            DrainEdge::Job(job) => job.wait_drained_past(deadline, settled),
            #[cfg(target_os = "macos")]
            DrainEdge::Marker(m) => m.wait_drained(deadline),
        };
        self.assert_drained_verdict(&verdict);
        verdict
    }

    /// The verdict this edge reports once its tree drains: a cgroup's and a Job's membership is the
    /// kernel's ([`AllMembersExited`](EdgeVerdict::AllMembersExited)), a marker's EOF is advisory
    /// ([`AllMarkersClosed`](EdgeVerdict::AllMarkersClosed)).
    fn drained_verdict(&self) -> EdgeVerdict {
        match self {
            #[cfg(target_os = "linux")]
            DrainEdge::Cgroup(_) => EdgeVerdict::AllMembersExited,
            #[cfg(windows)]
            DrainEdge::Job(_) => EdgeVerdict::AllMembersExited,
            #[cfg(target_os = "macos")]
            DrainEdge::Marker(_) => EdgeVerdict::AllMarkersClosed,
        }
    }

    /// A drain this edge reports is its [`drained_verdict`](Self::drained_verdict).
    fn assert_drained_verdict(&self, verdict: &Result<EdgeVerdict, Error>) {
        debug_assert!(
            !matches!(verdict, Ok(v) if *v != EdgeVerdict::MembersRemain && *v != self.drained_verdict()),
            "the edge reported {verdict:?}, not its drained verdict {:?}",
            self.drained_verdict()
        );
    }

    /// Whether this edge's drain is the kernel's own count saying that no process is left in the tree, as its verdict
    /// says ([`EdgeVerdict::permits_skipping_sweep`]). It does not say that a member's own exit shows yet: a cgroup leaf
    /// can read empty before it does.
    pub(crate) fn proves_empty(&self) -> bool {
        self.drained_verdict().permits_skipping_sweep()
    }

    /// Whether the drain this edge saw showed `root`, so the root has exited with the rest and its report
    /// to its handle follows. A cgroup leaf answers by where the root is
    /// (`CgroupLeaf::drain_showed_root`, Linux). A marker cannot place: a root whose exit a look sees
    /// reported, or whose exit has begun (`P_WEXIT`, `Marker::root_exit_begun`, macOS), was shown; one
    /// whose exit has not begun closed its marker and left the tree. A process cannot leave its Job:
    /// `true`, with no look.
    #[cfg_attr(windows, allow(unused_variables, reason = "a Job shows its root with no look"))]
    pub(crate) fn showed_root(&self, root: &crate::child::owned::OwnedChild) -> Result<bool, Error> {
        match self {
            #[cfg(target_os = "linux")]
            DrainEdge::Cgroup(leaf) => leaf.drain_showed_root(root),
            #[cfg(windows)]
            DrainEdge::Job(_) => Ok(true),
            #[cfg(target_os = "macos")]
            DrainEdge::Marker(marker) => {
                if root.exited_by(crate::wait::deadline_from(std::time::Duration::ZERO))? {
                    return Ok(true);
                }
                marker.root_exit_begun()
            }
        }
    }

    /// [`wait`](Self::wait), awaited, with no thread blocked: macOS is reactor-native (`AsyncFd`);
    /// Linux awaits a broadcast from the pump thread its leaf owns (an `event_listener` future, no
    /// reactor registration); Windows awaits registered waits on the job's members (job objects
    /// have no pollable handle). `deadline` is on tokio's clock
    /// ([`deadline_from`](crate::tokio::wait::deadline_from)).
    #[cfg(feature = "tokio")]
    pub(crate) async fn wait_async(&self, deadline: Option<Instant>) -> Result<EdgeVerdict, Error> {
        self.wait_async_past(deadline, &Settled::default()).await
    }

    /// [`wait_past`](Self::wait_past), awaited.
    #[cfg(feature = "tokio")]
    #[cfg_attr(
        not(windows),
        allow(unused_variables, reason = "only a Job's edge reads what a wait settled")
    )]
    pub(crate) async fn wait_async_past(
        &self,
        deadline: Option<Instant>,
        settled: &Settled,
    ) -> Result<EdgeVerdict, Error> {
        let verdict = match self {
            #[cfg(target_os = "linux")]
            DrainEdge::Cgroup(leaf) => cgroup_wait_tree_drained(leaf, deadline).await,
            #[cfg(windows)]
            DrainEdge::Job(job) => job_wait_tree_drained(job, deadline, settled).await,
            #[cfg(target_os = "macos")]
            DrainEdge::Marker(m) => wait_tree_deadline(m.read_end(), deadline).await,
        };
        self.assert_drained_verdict(&verdict);
        verdict
    }
}

// The per-OS drivers -----

/// Resolve when every holder of the marker's write end has exited: poll-free, no internal deadline.
/// It never drains a sustained writer on its behalf (see `marker_eof`'s module doc); bound the
/// caller's patience with a deadline instant.
///
/// Exited is not reaped: this says nothing about statuses. A caller wanting a status waits on
/// the root as well.
///
/// The marker's own kqueue is what gets registered with the reactor, not the marker
/// descriptor: a knote is keyed on `(kqueue, fd, filter)`, so a second waiter registering the
/// same descriptor directly would take over the first's registration and park it forever —
/// each call arms its OWN private kqueue (`marker_eof::arm`).
#[cfg(all(feature = "tokio", target_os = "macos"))]
pub(crate) async fn wait_tree_drained(read_end: std::os::fd::BorrowedFd<'_>) -> Result<(), Error> {
    wait_tree_drained_watched(read_end, None).await
}

/// Deadline-bounded, [`EdgeVerdict`]-returning wrapper over [`wait_tree_drained_inner`] — the macOS
/// arm of `tokio::Child::wait_tree`/`wait_tree_timeout`. `Duration::ZERO` delegates to the sync
/// backend's one-shot, non-blocking probe (safe to call directly from async code).
///
/// The bounded arm passes `unbounded_wait: false`, as the sync `block_until_drained` does for a
/// real deadline; `wait_tree_drained` is always unbounded.
#[cfg(all(feature = "tokio", target_os = "macos"))]
pub(crate) async fn wait_tree_deadline(
    read_end: std::os::fd::BorrowedFd<'_>,
    deadline: Option<Instant>,
) -> Result<EdgeVerdict, Error> {
    use crate::tokio::wait::{arm_at, tokio_now};
    match deadline {
        None => {
            wait_tree_drained(read_end).await?;
            Ok(EdgeVerdict::AllMarkersClosed)
        }
        Some(at) => {
            if crate::wait::remaining_at(deadline, tokio_now()) == Some(std::time::Duration::ZERO) {
                return crate::containment::marker_eof::probe(read_end);
            }
            match arm_at(at, wait_tree_drained_inner(read_end, false, None)).await {
                Some(res) => res.map(|()| EdgeVerdict::AllMarkersClosed),
                // One final probe, so an EOF already pending is not missed.
                None => crate::containment::marker_eof::probe(read_end),
            }
        }
    }
}

/// Test seam: fires every time [`wait_tree_drained_inner`]'s watch loop gets
/// `DrainOutcome::Declined` (a genuine non-EOF event, retrieved and interpreted, that did not
/// resolve the wait; its bytes were discarded when `suppress_drain` is false and left buffered
/// when true). Never `Spurious`. A `#[cfg(test)]` thread-local installed by an RAII guard, so no
/// production signature carries it. It relies on a current-thread runtime: the future is polled on
/// the installing thread.
#[cfg(all(test, feature = "tokio", target_os = "macos"))]
pub(crate) mod declined_hook {
    use std::cell::RefCell;

    use ::tokio::sync::mpsc::UnboundedSender;

    thread_local! {
        static DECLINED: RefCell<Option<UnboundedSender<()>>> = const { RefCell::new(None) };
    }

    /// Fire this thread's installed hook, if any. Called only from
    /// [`super::wait_tree_drained_inner`]'s `DrainOutcome::Declined` arm.
    pub(crate) fn notify() {
        DECLINED.with(|d| {
            if let Some(tx) = d.borrow().as_ref() {
                let sent = tx.send(());
                debug_assert!(sent.is_ok(), "declined_hook receiver dropped before the hook fired");
            }
        });
    }

    /// RAII installer: clears the hook on `Drop`, including during unwinding.
    #[must_use]
    pub(crate) struct DeclinedGuard {
        _private: (),
    }

    impl DeclinedGuard {
        pub(crate) fn install(tx: UnboundedSender<()>) -> Self {
            DECLINED.with(|d| {
                let mut slot = d.borrow_mut();
                debug_assert!(slot.is_none(), "a declined_hook is already installed on this thread");
                *slot = Some(tx);
            });
            Self { _private: () }
        }
    }

    impl Drop for DeclinedGuard {
        fn drop(&mut self) {
            DECLINED.with(|d| {
                let prev = d.borrow_mut().take();
                debug_assert!(
                    prev.is_some(),
                    "declined_hook slot was cleared before its guard dropped"
                );
            });
        }
    }
}

/// Test-only entry point that reports the instant its kqueue is armed, on a channel the
/// CALLER owns — no shared/global observer state, so concurrently-running tests (this file
/// has four) cannot steal each other's notification.
#[cfg(all(test, feature = "tokio", target_os = "macos"))]
pub(crate) async fn wait_tree_drained_for_test(
    read_end: std::os::fd::BorrowedFd<'_>,
    armed: std::sync::mpsc::Sender<std::os::fd::RawFd>,
) -> Result<(), Error> {
    wait_tree_drained_watched(read_end, Some(armed)).await
}

/// The ONE call site for [`wait_tree_drained`]'s own "always unbounded" choice — shared with
/// `wait_tree_drained_for_test`.
#[cfg(all(feature = "tokio", target_os = "macos"))]
async fn wait_tree_drained_watched(
    read_end: std::os::fd::BorrowedFd<'_>,
    armed: Option<std::sync::mpsc::Sender<std::os::fd::RawFd>>,
) -> Result<(), Error> {
    wait_tree_drained_inner(read_end, true, armed).await
}

/// `unbounded_wait` must be the SAME expression the sync backend's `block_until_drained` uses
/// (`crate::wait::remaining(deadline).is_none()`) for whichever deadline the caller is honoring,
/// threaded through to `drain_kqueue`.
///
/// `armed`, if given, receives the raw fd of the kqueue this call just armed (test-only; see
/// `wait_tree_drained_for_test`). That fd is valid only while this future is alive.
/// `DrainOutcome::Declined` fires `declined_hook::notify` in test builds only.
#[cfg(all(feature = "tokio", target_os = "macos"))]
async fn wait_tree_drained_inner(
    read_end: std::os::fd::BorrowedFd<'_>,
    unbounded_wait: bool,
    armed: Option<std::sync::mpsc::Sender<std::os::fd::RawFd>>,
) -> Result<(), Error> {
    use std::os::fd::AsRawFd;

    use crate::containment::marker_eof::DrainOutcome;
    use crate::tokio::wait::watch_readable;
    use ::tokio::io::unix::AsyncFd;
    use ::tokio::io::Interest;
    let kq = crate::containment::marker_eof::arm(read_end)?;
    if let Some(tx) = armed {
        let sent = tx.send(kq.as_raw_fd());
        debug_assert!(
            sent.is_ok(),
            "the `armed` receiver was dropped before the kqueue was armed"
        );
    }
    let afd = AsyncFd::with_interest(kq, Interest::READABLE).map_err(Error::Io)?;
    watch_readable(&afd, move |kq| {
        match crate::containment::marker_eof::drain_kqueue(kq, read_end, unbounded_wait)? {
            DrainOutcome::Drained(_) => Ok(Some(())),
            DrainOutcome::Declined => {
                #[cfg(test)]
                declined_hook::notify();
                Ok(None)
            }
            DrainOutcome::Spurious => Ok(None),
        }
    })
    .await
}

/// Resolve when every process in the cgroup v2 leaf has EXITED (not reaped), or until `deadline`.
/// The async twin of `CgroupLeaf::wait_drained`, taking the same `CgroupLeaf::drain_step`s
/// through [`await_leaf_steps`].
#[cfg(all(feature = "tokio", target_os = "linux"))]
pub(crate) async fn cgroup_wait_tree_drained(
    leaf: &crate::containment::cgroup::CgroupLeaf,
    deadline: Option<Instant>,
) -> Result<EdgeVerdict, Error> {
    await_leaf_steps(|| leaf.drain_step_on(deadline, crate::tokio::wait::tokio_now)).await
}

/// Await the steps `step` takes until one answers: the async twin of
/// [`block_on_steps`](crate::containment::cgroup::block_on_steps), awaiting each broadcast where it
/// blocks. It never touches the leaf's watch itself, so a future dropped, or never polled again,
/// holds nothing another wait needs. Each round awaits for exactly the step's own remaining time;
/// no interval anywhere.
#[cfg(all(feature = "tokio", target_os = "linux"))]
pub(crate) async fn await_leaf_steps<T: crate::containment::cgroup::LeafWaitAnswer>(
    mut step: impl FnMut() -> Result<crate::containment::cgroup::LeafStep<T>, Error>,
) -> Result<T, Error> {
    use crate::containment::cgroup::LeafStep;
    use crate::tokio::wait::arm_at;
    #[cfg(test)]
    use crate::tokio::wait::tokio_now;

    loop {
        match step()? {
            LeafStep::Done(answer) => return Ok(answer),
            LeafStep::Block {
                listener,
                deadline: None,
            } => {
                #[cfg(test)]
                crate::wait::block_probe::blocking(None, T::AWAIT);
                #[cfg(test)]
                crate::tokio::wait::armed_deadline_seam::notify(
                    crate::tokio::wait::armed_deadline_seam::Armed::Unbounded,
                );
                listener.await
            }
            // The timeout is looked at by the next step, which reads the leaf once more.
            LeafStep::Block {
                listener,
                deadline: Some(at),
            } => {
                #[cfg(test)]
                crate::wait::block_probe::blocking(Some(at.saturating_duration_since(tokio_now())), T::AWAIT);
                let _ = arm_at(at, listener).await;
            }
        }
    }
}

/// What the snapshot of a job's members answered. It reads a job that lives on, so a future dropped before it read
/// the answer is owed no report of its failure.
#[cfg(all(feature = "tokio", windows))]
struct Snapshot(Result<Vec<crate::containment::windows::Found>, Error>);

#[cfg(all(feature = "tokio", windows))]
impl crate::tokio::wait::HopValue for Snapshot {
    fn into_failure(self) -> (Option<String>, impl Send + 'static) {
        (None, self)
    }
}

/// The members of `job` a system snapshot names ([`unsignalled_members_of`](super::windows::unsignalled_members_of)), found on tokio's
/// blocking pool: the scan opens every process on the system, which a runtime thread must not do.
/// The task owns a duplicate of the job's handle and a clone of its kernel, because it can outlive the
/// future that asked for it. The scan is bounded work that waits for no exit, as the pool is for.
#[cfg(all(feature = "tokio", windows))]
async fn snapshot_members_on_pool(
    job: &crate::containment::windows::JobHandle,
) -> Result<Vec<crate::containment::windows::Found>, Error> {
    use crate::containment::windows::unsignalled_members_of;
    use std::os::windows::io::AsHandle as _;

    let held = job.handle().try_clone_to_owned().map_err(|e| Error::Unassessable {
        detail: "the job's handle could not be duplicated for the snapshot of its members".to_owned(),
        source: Some(Error::io_cause(e)),
    })?;
    let kernel = job.shared_kernel();
    crate::tokio::wait::on_blocking_pool("the snapshot of a job's members", move || {
        Snapshot(unsignalled_members_of(&*kernel, held.as_handle()))
    })
    .await
    .map_err(|unjoined| {
        use crate::tokio::wait::Unjoined;

        let (detail, cause) = match unjoined {
            Unjoined::NotRun(cause) => (
                "the snapshot of the job's members did not run, so their exit cannot be observed",
                cause,
            ),
            Unjoined::Unknown(cause) => (
                "nothing can be said of what the snapshot of the job's members did, so their exit cannot be observed",
                cause,
            ),
        };
        Error::Unassessable {
            detail: detail.to_owned(),
            source: Some(std::sync::Arc::new(cause)),
        }
    })?
    .0
}

/// Resolve when every process in the Windows job has EXITED (not reaped), or until `deadline`.
/// Job objects expose no pollable handle, so — unlike the macOS arm, on the reactor, and the Linux
/// arm, awaiting its leaf's pump — this runs the sync wait's own rounds
/// ([`JobHandle::drain_round`](crate::containment::windows::JobHandle::drain_round)) and awaits each
/// round's member handles as registered waits where the sync wait blocks on them. The deadline is
/// the registrations' own timeout (see [`registered_wait`](crate::os_process::windows::registered_wait));
/// dropping the future unregisters the round's waits.
///
/// An empty listing is confirmed from a system snapshot, as the sync wait's `confirm_drained` does:
/// each job member it names, except those `settled`, is awaited in turn through the by-identity wait
/// a kill's wait uses.
///
/// The round's own work (up to two listings and the opens of the pids they name) runs on the polling
/// thread: it waits for no exit and is bounded. The snapshot of an empty listing, with one open per
/// process on the system, runs on the blocking pool ([`snapshot_members_on_pool`]).
#[cfg(all(feature = "tokio", windows))]
async fn job_wait_tree_drained(
    job: &crate::containment::windows::JobHandle,
    deadline: Option<Instant>,
    settled: &Settled,
) -> Result<EdgeVerdict, Error> {
    use crate::containment::tree_kill::wait_for_member_async;
    use crate::containment::windows::{ConfirmStep, ConfirmWalk, Ended, Round};
    use crate::identity::HostKernel;
    use crate::os_process::windows::registered_wait::{wait_any, Woke};

    // The registered waits run on the real clock, not tokio's.
    let deadline = crate::tokio::wait::to_real_clock(deadline);
    loop {
        // A round that starts past the deadline is the last, as in the sync wait.
        let last_round = deadline.is_some_and(|at| crate::wait::now() >= at);
        let round = match job.drain_round(last_round)? {
            Round::Watch(watch) => {
                let ended = if last_round {
                    watch.poll()?
                } else {
                    match wait_any(watch.handles(), deadline).await.map_err(Error::Io)? {
                        Woke::Signalled => Ended::Signalled,
                        // The deadline passed first: one look at the handles, as the sync wait takes.
                        Woke::TimedOut => watch.poll()?,
                    }
                };
                match ended {
                    Ended::Deadline => return Ok(EdgeVerdict::MembersRemain),
                    Ended::Signalled => job.after_signalled(&watch)?,
                }
            }
            round => round,
        };
        match round {
            Round::Answer(drain) => return Ok(drain),
            Round::Confirm => {
                let Some(count) = job.count_to_confirm()? else {
                    return Ok(EdgeVerdict::AllMembersExited);
                };
                let mut walk = ConfirmWalk::new(job, count, snapshot_members_on_pool(job).await, settled);
                loop {
                    match walk.next() {
                        ConfirmStep::Wait(id) => {
                            walk.waited(id, wait_for_member_async(&HostKernel, id, deadline).await)
                        }
                        ConfirmStep::Done(answer) => return answer,
                    }
                }
            }
            Round::List | Round::Watch(_) => {}
        }
        // A signal that was already waiting at registration resolves without a pending poll, and a
        // round that found every member gone reached no suspension at all: yield before listing
        // again.
        ::tokio::task::yield_now().await;
    }
}

#[cfg(test)]
#[path = "drain_edge_tests.rs"]
mod drain_edge_tests;
