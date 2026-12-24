//! The tree a [`Child`](crate::Child) owns: none, a nested member's (delegated), or contained by one
//! mechanism, with where that tree stands after the kills that settled it. Everything the child does to
//! its tree goes through [`Tree`], which asks its mechanism only through [`Contains`].

use crate::containment::dispatch::{
    ClaimOutcome, Keeping, KillReport, Settled, ShutdownCall, TreeKillOutcome, TreeKilled, TreeStatus, UnidentifiedKill,
};
use crate::containment::drain_edge::DrainEdge;
#[cfg(unix)]
use crate::containment::mechanism::Release;
use crate::containment::mechanism::{Contains, Mechanism};
use crate::containment::root::kill_root;
use crate::containment::tree_kill::{Earlier, Placing};
use crate::containment::treewalk::{Sighting, WalkToken};
use crate::containment::{Containment, Root, RootReach, TerminateOutcome, TreeStop, UnrootedWait};
use crate::error::Error;
#[cfg(unix)]
use crate::signal::Sig;

/// Whether a tree kill reads the members its kill will reach, for the wait that follows it.
#[derive(Clone, Copy)]
pub(crate) enum KillTree {
    Waiting,
    SendOnly,
}

/// The call a [`Tree::kill`] is a step of: what its settlement reads.
#[derive(Clone, Copy)]
pub(crate) struct Call<'a> {
    /// The `graceful_shutdown_tree` call the kill is the sweep of, whose own `SIGTERM` walks it may stand
    /// on ([`TreeKillOutcome::in_call`]); `None` for every other caller.
    pub(crate) walk: Option<&'a WalkToken>,
    /// Whether a walk from the root can follow this kill: asked only over a walk not made
    /// ([`Keeping`]) and a skip that leaves a root its handle pins ([`Skip::root_pinned`](crate::containment::Skip::root_pinned)).
    /// A call over a root the handle sees running, or cannot say has exited, answers yes; a drop, which
    /// nothing follows, answers no.
    pub(crate) walk_follows: &'a dyn Fn() -> bool,
}

/// What one [`Tree::kill`] came to: its answer, which holds what it left, and the wait for what it
/// reached.
pub(crate) struct TreeKilledNow<'a> {
    /// What the kill left. A skip's is its settlement's alone: the caller words the skip
    /// ([`skipped`](Self::skipped)).
    pub(crate) answer: Result<(), Error>,
    pub(crate) wait: UnrootedWait<'a>,
    /// What the kill skipped because the root's number may not name the root, settled: the facts the
    /// caller words ([`SkippedKill`](crate::containment::SkippedKill)).
    #[cfg(unix)]
    pub(crate) skipped: Option<Box<crate::containment::SkippedKill>>,
    /// What was killed without a walk, where the walk was not made and no walk follows the call.
    pub(crate) unwalked: Option<UnwalkedKill>,
}

/// What a tree's kill killed in place of a walk that was not made.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct UnwalkedKill {
    /// The members the tree held, killed by identity.
    pub(crate) members: Vec<crate::identity::ProcessId>,
    /// The root's kill through its handle was delivered, so its other descendants may be orphaned.
    pub(crate) root: bool,
}

/// Owns the OS containment resource for a spawned child. `killed` is where the tree stands after the
/// kills and drops that settled it ([`TreeKilled`]); it is the handle's, whatever it holds, and
/// outlives the mechanism's [`release`](Self::release).
#[derive(Debug, Default)]
pub(crate) struct Tree {
    holder: Holder,
    killed: TreeKilled,
    /// Whether [`release`](Self::release) ran: a released tree is not one to send to or wait on,
    /// whether or not its mechanism stays.
    released: bool,
    /// The containment a released cgroup leaf or marker had, so the tree still reports it; `None`
    /// while the mechanism stays.
    released_as: Option<Containment>,
}

/// What holds the tree.
#[derive(Debug, Default)]
#[allow(
    clippy::large_enum_variant,
    reason = "one per child, held inline: a leaf is the largest mechanism, and boxing it would add an allocation to every contained spawn"
)]
enum Holder {
    /// Uncontained: lone-process semantics. Also what a tree holds once its mechanism is consumed by
    /// a release.
    #[default]
    None,
    /// A nested containment member: it joined an ancestor's group/job and owns no teardown mechanism
    /// of its own (the outermost root tears the tree down). Distinct from `None` (genuinely
    /// uncontained) so `_tree` ops can error honestly.
    Delegated,
    /// Contained by this mechanism.
    Contained(Mechanism),
}

impl Tree {
    /// An uncontained tree, never settled.
    pub(crate) fn none() -> Tree {
        Tree::default()
    }

    /// A nested member's tree, never settled.
    pub(crate) fn delegated() -> Tree {
        Tree {
            holder: Holder::Delegated,
            ..Tree::default()
        }
    }

    /// A tree contained by `mechanism`, never settled.
    pub(crate) fn contained(mechanism: Mechanism) -> Tree {
        Tree {
            holder: Holder::Contained(mechanism),
            ..Tree::default()
        }
    }

    /// The teardown mechanism this tree achieved (queried via `Child::containment()`): the one source
    /// of it, and the same after the mechanism's [`release`](Self::release).
    pub(crate) fn containment(&self) -> Containment {
        match &self.holder {
            Holder::None => self.released_as.unwrap_or(Containment::None),
            Holder::Delegated => Containment::Delegated,
            Holder::Contained(mechanism) => mechanism.kind(),
        }
    }

    /// Guard for the `_tree` operations (single-sourced with the async `Child`): they act on the
    /// containment group's teardown mechanism, so a child that holds none has no tree to act on.
    pub(crate) fn require_contained(&self) -> Result<(), Error> {
        if !self.released && matches!(self.holder, Holder::Contained(_)) {
            return Ok(());
        }
        Err(Error::Unsupported {
            op: "a call on the process tree (kill_tree / terminate_tree / wait_tree)".into(),
            platform: std::env::consts::OS,
            detail: "this child holds no tree of its own (uncontained, or a nested member of an \
                     ancestor's containment group). Use kill() and wait() for the child alone, or \
                     make the call on the outermost .contain()ed handle."
                .into(),
            source: None,
        })
    }

    /// The tree's own drain edge, for `wait_tree`/`wait_tree_timeout` and a graceful shutdown's grace
    /// (single-sourced with the async `Child`): only a mechanism with a real kernel edge can answer
    /// "has the whole tree exited" without polling. `None` for everything else (an uncontained child,
    /// a nested `Delegated` member, or a teardown-only mechanism like a process group or a walk).
    pub(crate) fn drain_edge(&self) -> Option<DrainEdge<'_>> {
        match &self.holder {
            Holder::Contained(mechanism) if !self.released => mechanism.drain_edge(),
            Holder::Contained(_) | Holder::None | Holder::Delegated => None,
        }
    }

    /// Linux: [`Contains::tree_freezer`] of the mechanism; `None` also for a released tree.
    #[cfg(target_os = "linux")]
    pub(crate) fn tree_freezer(&self) -> Option<crate::containment::TreeFreezer<'_>> {
        match &self.holder {
            Holder::Contained(mechanism) if !self.released => mechanism.tree_freezer(),
            Holder::Contained(_) | Holder::None | Holder::Delegated => None,
        }
    }

    /// [`drain_edge`](Self::drain_edge), or the `Unsupported` a call that needs one answers:
    /// [`require_contained`](Self::require_contained)'s for a tree with no containment.
    pub(crate) fn require_drain_edge(&self) -> Result<DrainEdge<'_>, Error> {
        self.require_contained()?;
        self.drain_edge().ok_or_else(|| Error::Unsupported {
            op: "wait for the contained tree to drain (wait_tree / wait_tree_timeout)".into(),
            platform: std::env::consts::OS,
            detail: format!(
                "this child's containment mechanism ({containment}) exposes no kernel edge for \
                 tree drain — only cgroup v2, a Windows job object, and the macOS fd marker do. \
                 Use kill_tree()/terminate_tree() for teardown, or wait() to watch the root alone.",
                containment = self.containment()
            ),
            source: None,
        })
    }

    /// Block until every member has exited, or until `deadline`, through the tree's drain edge
    /// ([`DrainEdge::wait`]); `Unsupported` where it has none.
    pub(crate) fn wait_drained(
        &self,
        deadline: Option<std::time::Instant>,
    ) -> Result<crate::containment::TreeDrain, Error> {
        self.require_drain_edge()?.wait(deadline)
    }

    /// The one kill of this tree: the mechanism's, as it decides it from `root`, sent once and settled
    /// into the tree's state in the same call. A caller that comes while another's kill runs, or a tree walk's
    /// stop ([`terminate`](Self::terminate)), waits for it to end. A tree already killed is sent nothing and
    /// answers `Ok`; its wait is for what the earlier kills left ([`earlier`](Self::earlier)) and, where it proves
    /// the tree empty ([`DrainEdge::proves_empty`]), for the drain edge. A waiting kill may kill it again: see
    /// [`TreeKilled::claim`](crate::containment::TreeKilled::claim). A kill that kills again waits for what they
    /// left too, besides what it reaches. `wait` says whether the members the kill reaches are read for a wait. The
    /// wait is never for the root, which is its owner's to wait for. The kill writes the tree's record that the root
    /// ended ([`root_ended`](Self::root_ended)) from the reach the mechanism reports
    /// ([`TreeKill::root_reach`](crate::containment::TreeKill::root_reach)), and a kill through `root` at its own
    /// send ([`RootEnded`](crate::containment::dispatch::RootEnded)). A kill that failed, the root's through
    /// `root` included, leaves the tree not `Killed`, so a later kill kills again.
    ///
    /// The root is killed through `root` where the mechanism names it by nothing else: a walk that found
    /// no root, a walk not made in a call no walk follows ([`Call::walk_follows`]), a skip that leaves
    /// the root to its handle, and, in a call no walk follows, a skip over a root its handle pins that the
    /// mechanism's own kill did not reach. It logs nothing: the caller words what it answers.
    ///
    /// The caller has checked [`require_contained`](Self::require_contained): a tree with no mechanism
    /// panics in every build, and a released tree is the caller's contract, asserted in debug.
    pub(crate) fn kill(&self, root: Option<&dyn Root>, call: Call<'_>, wait: KillTree) -> TreeKilledNow<'_> {
        let Holder::Contained(mechanism) = &self.holder else {
            unreachable!("Tree::kill on a tree that is not contained: the tree calls check require_contained at their public entry");
        };
        debug_assert!(!self.released, "a send on a released tree");
        let claimed = match self.killed.claim(wait) {
            ClaimOutcome::Claimed(claimed) => claimed,
            ClaimOutcome::Killed => {
                let wait = match wait {
                    // The edge only where it proves the tree empty: the earlier kill did not wait on an advisory one.
                    KillTree::Waiting => UnrootedWait::after_earlier_kill(
                        mechanism.drain_edge().filter(DrainEdge::proves_empty),
                        self.earlier(mechanism, root),
                        self.killed.remainder(),
                        mechanism.kernel(),
                    ),
                    KillTree::SendOnly => UnrootedWait::none(mechanism.kernel()),
                };
                return TreeKilledNow {
                    answer: Ok(()),
                    wait,
                    #[cfg(unix)]
                    skipped: None,
                    unwalked: None,
                };
            }
        };
        let kill = match wait {
            KillTree::Waiting => mechanism.kill(root),
            KillTree::SendOnly => mechanism.send_kill(root),
        };
        // Taken before this kill is recorded, so what it could not place is not placed again in the same call. The
        // settlement reads what this kill handled from its report, never from the wait.
        let earlier = match wait {
            KillTree::Waiting => Some(self.earlier(mechanism, root)),
            KillTree::SendOnly => None,
        };
        let (report, mut killed) = self.keep(kill).split_unrooted();
        if matches!(report.outcome, TreeKillOutcome::Ran(_)) {
            let unidentified = killed.members().iter().any(|member| member.identity().is_none());
            let record = unidentified.then(UnidentifiedKill::default);
            if let Some(record) = &record {
                killed.records_exits_in(record.clone());
            }
            self.killed.record_unidentified(&claimed, record);
        }
        if let Some(earlier) = earlier {
            killed.joining(earlier);
        }
        let report = report.in_call(call.walk);
        // A walk not made keeps what it would reach for a walk from the root, where one can follow.
        let unwalked = matches!(report.outcome, TreeKillOutcome::Unwalked(_));
        let keeping = if unwalked && (call.walk_follows)() {
            Keeping::ForWalkFromRunningRoot
        } else {
            Keeping::Nothing
        };
        let landed = killed.root_reach() == RootReach::Reached;
        let send = |exit_seen| root.map(|root| (root.pid(), kill_root(root, exit_seen)));
        let root_kill = match &report.outcome {
            // A skip leaves the root to its handle where the handle reaches it exactly: always when the
            // skip says so, else only where no walk follows and the mechanism did not reach the root.
            #[cfg(unix)]
            TreeKillOutcome::Skipped(skip)
                if skip.root_alone || (skip.root_pinned() && !landed && !(call.walk_follows)()) =>
            {
                send(false)
            }
            TreeKillOutcome::NoRoot(..) | TreeKillOutcome::Unwalked(_) if keeping == Keeping::Nothing => {
                // A walk that found no root saw its exit.
                send(matches!(report.outcome, TreeKillOutcome::NoRoot(..)))
            }
            _ => None,
        };
        // A kill the root's handle delivered is the handle's to record. One that found the root gone is recorded
        // by nobody: the root was seen gone, which does not make this handle's wait for it certain to end.
        if landed || matches!(root_kill, Some((_, Ok(crate::signal::Sent::Exited)))) {
            self.killed.record_root_ended();
        }
        // Every answer of the root's own kill but an error shows that the root does not run.
        let report = report.root_ended(landed || matches!(root_kill, Some((_, Ok(_)))));
        let root_killed = matches!(root_kill, Some((_, Ok(crate::signal::Sent::Delivered))));
        #[cfg(unix)]
        let mut skipped = None;
        let settled = match (report, root_kill) {
            #[cfg(unix)]
            (
                KillReport {
                    outcome: TreeKillOutcome::Skipped(skip),
                    ..
                },
                root_kill,
            ) => {
                let root_kill = root_kill.map(|(_, sent)| sent);
                let (settled, skip) = crate::containment::SkippedKill::settle(self, Sig::Kill, skip, root_kill);
                skipped = Some(Box::new(skip));
                settled
            }
            (report, root_kill) => {
                // The root's own kill failed: it is left, and the settlement takes it as its own fact.
                let root_left = root_kill.and_then(|(pid, sent)| {
                    let source = std::sync::Arc::new(sent.err()?);
                    Some(Error::MemberNotKilled { pid, source })
                });
                self.killed
                    .settle_for_kill_tree(self.named_by(), report, keeping, root_left)
            }
        };
        let unwalked = (unwalked && keeping == Keeping::Nothing).then(|| UnwalkedKill {
            members: settled.killed_again.clone(),
            root: root_killed,
        });
        killed.reaching(settled.killed_again);
        TreeKilledNow {
            answer: settled.answer,
            wait: killed,
            #[cfg(unix)]
            skipped,
            unwalked,
        }
    }

    /// Records what `kill`, of this tree, left for a later call that waits
    /// ([`TreeKill::recorded_in`](crate::containment::TreeKill::recorded_in)). Whatever makes a kill that a call can wait
    /// after calls this before it hands the kill out, so before its settlement: a call that sees the tree `Killed` sees
    /// what the kill left.
    fn keep<'t>(&'t self, kill: crate::containment::TreeKill<'t>) -> crate::containment::TreeKill<'t> {
        kill.recorded_in(self.killed.remainder())
    }

    /// What the earlier kills left for a call that waits. What they could not place is placed here, once, by the
    /// mechanism, with the root through `root`: the wait places nothing.
    fn earlier(&self, mechanism: &Mechanism, root: Option<&dyn Root>) -> Earlier {
        let root_unplaced = self.killed.root_unplaced();
        debug_assert!(
            root.is_some() || !root_unplaced,
            "a waiting kill of a tree whose root is not placed is given no root"
        );
        let root = root.filter(|_| root_unplaced);
        let members = self.killed.remainder().unplaced();
        let placing = if members.is_empty() && root.is_none() {
            Placing::default()
        } else {
            mechanism.place(members, root)
        };
        self.killed.placed(placing)
    }

    /// What this handle knows of the tree now, without sending anything ([`TreeStatus`]).
    #[cfg_attr(
        not(unix),
        allow(dead_code, reason = "only a Unix skip reads the state outside a kill")
    )]
    pub(crate) fn state(&self) -> TreeStatus {
        self.killed.status()
    }

    /// What a drop says of the tree once its kill answered `answer` and `unwalked` says what it killed over a walk not made
    /// ([`TreeKilled::left_for_drop`]).
    pub(crate) fn left_for_drop(
        &self,
        answer: Result<(), Error>,
        unwalked: Option<&UnwalkedKill>,
    ) -> Option<crate::containment::dispatch::TreeLeft> {
        self.killed.left_for_drop(answer, unwalked)
    }

    /// Whether the tree's record says the root does not run ([`TreeKilled::root_ended`]): a `SIGKILL`
    /// this handle sent the root made its exit certain (the root's handle writes it, whichever call sent
    /// it), a kill of the tree reached it ([`kill`](Self::kill)), or a drain showed it in the tree
    /// ([`drained`](Self::drained)). A wait for the root then waits for an exit already caused; a root
    /// with no such record may run for ever. This is what a consumer outside the tree reads.
    pub(crate) fn root_ended(&self) -> bool {
        self.killed.root_ended()
    }

    /// The root's own handle holds this to write the record ([`RootEnded`](crate::containment::dispatch::RootEnded)).
    pub(crate) fn root_ended_record(&self) -> crate::containment::dispatch::RootEnded {
        self.killed.root_ended_record()
    }

    /// Records what a drain of the tree showed of the root, whatever kill came before it: `root_shown`, the root
    /// was in the tree that drained, so it has exited too. That holds while no
    /// other process moves the root across the leaf around the read of its place (a stated limit: see
    /// [`Child::wait_tree`](crate::Child::wait_tree)). A root not shown is outside the tree now, which does not say
    /// whether an earlier kill reached it: one that kill left to place stays so. A drain kills nothing: the state stays
    /// as it was ([`TreeStatus::NotKilled`] for a tree no kill settled).
    pub(crate) fn drained(&self, root_shown: bool) {
        if root_shown {
            self.killed.record_root_ended();
        }
    }

    /// The mechanism's kill as it decides it from `root`, recorded and unsettled: the
    /// [`TreeKill`](crate::containment::TreeKill) has what it reached. For a caller that settles it by its own words;
    /// [`kill`](Self::kill) is the tree's one kill. As for `kill`, the caller has checked [`require_contained`](Self::require_contained).
    #[cfg(any(unix, test))]
    pub(crate) fn kill_unsettled(&self, root: Option<&dyn Root>) -> crate::containment::TreeKill<'_> {
        let Holder::Contained(mechanism) = &self.holder else {
            unreachable!("Tree::kill_unsettled on a tree that is not contained: the tree calls check require_contained at their public entry");
        };
        debug_assert!(!self.released, "a send on a released tree");
        self.keep(mechanism.kill(root))
    }

    /// Send the cooperative stop `how` to the tree (signal-only), as [`kill`](Self::kill) decides it
    /// from `root`: the outcome says what went out, or what was skipped and what the caller does about
    /// it. What its walk found is held for `call` ([`hold_walked`](Self::hold_walked)). As for
    /// [`kill`](Self::kill), the caller has checked [`require_contained`](Self::require_contained): a tree
    /// with no mechanism panics in every build, and a released tree is asserted in debug.
    ///
    /// A stop that walks the tree ([`Contains::stop_walks`]) holds the tree's claim
    /// ([`TreeKilled::claim`](crate::containment::TreeKilled::claim)) from before the walk to the record of its list,
    /// so no kill settles between the two. It waits for the claim as a kill does, and no deadline cuts that wait. On
    /// a tree already killed it sends nothing: its root was killed or is gone, so a walk would meet only members
    /// still dying, and one forked past the kill is that kill's own limit.
    pub(crate) fn terminate(
        &self,
        pid: u32,
        root: Option<&dyn Root>,
        call: Option<&WalkToken>,
        how: TreeStop,
    ) -> TerminateOutcome {
        let Holder::Contained(mechanism) = &self.holder else {
            unreachable!("Tree::terminate on a tree that is not contained: the tree calls check require_contained at their public entry");
        };
        debug_assert!(!self.released, "a send on a released tree");
        let claimed = if mechanism.stop_walks() {
            // A stop only sends: it never kills a killed tree again.
            match self.killed.claim(KillTree::SendOnly) {
                ClaimOutcome::Claimed(claimed) => Some(claimed),
                ClaimOutcome::Killed => return TerminateOutcome::NoneReached { result: Ok(()) },
            }
        } else {
            None
        };
        let (outcome, sighting) = mechanism.send_terminate(pid, root, how);
        debug_assert!(
            claimed.is_some()
                || match &sighting {
                    Sighting::Nothing => true,
                    Sighting::ProcessUnread => false,
                    Sighting::Listing(listing) => listing.members.is_empty() && !listing.unread,
                },
            "only a stop that walks the tree lists it"
        );
        self.hold_walked(sighting, call);
        outcome
    }

    /// Windows: the members of the tree other than the root `root`, as its mechanism names them
    /// ([`Contains::member_ids`]). As for [`kill`](Self::kill), the caller has checked
    /// [`require_contained`](Self::require_contained): a tree with no mechanism panics in every build,
    /// and a released tree is asserted in debug. A listing whose walk met a process it could not read makes
    /// the tree [`ProcessUnread`](crate::containment::UnvouchedKind::ProcessUnread); the members named are not
    /// held.
    #[cfg(windows)]
    pub(crate) fn member_ids(&self, root: u32) -> Result<crate::containment::mechanism::Members, Error> {
        let Holder::Contained(mechanism) = &self.holder else {
            unreachable!("Tree::member_ids on a tree that is not contained: the tree calls check require_contained at their public entry");
        };
        debug_assert!(!self.released, "a listing of a released tree");
        let members = mechanism.member_ids(root)?;
        if members.unread {
            self.killed.record_process_unread();
        }
        Ok(members)
    }

    /// A graceful shutdown of this tree, which its walks are held under until it drops.
    pub(crate) fn shutdown_call(&self) -> ShutdownCall<'_> {
        ShutdownCall(&self.killed, WalkToken::new())
    }

    /// Keeps what a cooperative walk of `call` saw: a listing is held ([`TreeKilled::hold`]).
    pub(crate) fn hold_walked(&self, sighting: Sighting, call: Option<&WalkToken>) {
        match sighting {
            Sighting::Nothing => {}
            Sighting::ProcessUnread => self.killed.record_process_unread(),
            Sighting::Listing(listing) => self.killed.hold(listing, call),
        }
    }

    /// The members a graceful shutdown's grace waits for after the root, on a tree with no
    /// [`drain_edge`](Self::drain_edge) ([`TreeKilled::held_members`]).
    pub(crate) fn held_members(&self) -> Vec<crate::identity::ProcessId> {
        self.killed.held_members()
    }

    /// The kernel the grace re-opens those members through. As for [`kill`](Self::kill), the caller has checked
    /// [`require_contained`](Self::require_contained).
    pub(crate) fn kernel(&self) -> &dyn crate::identity::Kernel {
        let Holder::Contained(mechanism) = &self.holder else {
            unreachable!("Tree::kernel on a tree that is not contained: the tree calls check require_contained at their public entry");
        };
        debug_assert!(!self.released, "a grace over a released tree");
        mechanism.kernel()
    }

    /// Whether a kill sent through the mechanism would reach `pid` whatever its credentials (see
    /// [`Contains::would_reach`]): `false` for a tree that is none or delegated.
    #[cfg(unix)]
    pub(crate) fn would_reach(
        &self,
        pid: u32,
        pidfd: Option<std::os::fd::BorrowedFd<'_>>,
    ) -> Result<bool, crate::error::Error> {
        match &self.holder {
            Holder::None | Holder::Delegated => {
                debug_assert!(!self.released, "a send on a released tree");
                Ok(false)
            }
            Holder::Contained(mechanism) => {
                debug_assert!(!self.released, "a send on a released tree");
                mechanism.would_reach(pid, pidfd)
            }
        }
    }

    /// Apply a handle's `kill_on_drop` decision to the containment resource, once its spawn is
    /// committed.
    ///
    /// `Child::drop` returning early on `kill_on_drop == false` skips only ITS teardown. The
    /// resource is a field of that handle and drops with it regardless — and a `CgroupLeaf`'s
    /// `Drop` fires `cgroup.kill` over an occupied leaf, a Job Object's close fires
    /// `KILL_ON_JOB_CLOSE`. So the opt-out has to reach the resource as well, which is what
    /// [`disarm`](Self::disarm) is for.
    ///
    /// Called as spawn hands the handle over, not earlier (a later spawn failure must still tear the
    /// tree down) and not in `Drop` (a supervisor exiting without destructors still has its Job
    /// closed by the OS, and `KILL_ON_JOB_CLOSE` is the kill).
    ///
    /// # Errors
    ///
    /// The refusal of the disarm (Windows: `SetInformationJobObject`), when the handle opted out
    /// of `kill_on_drop`: the resource is then still armed, and the caller must not hand the child
    /// over as one cosca no longer kills.
    pub(crate) fn honor_kill_on_drop(&self, kill_on_drop: bool) -> std::io::Result<()> {
        if kill_on_drop {
            Ok(())
        } else {
            self.disarm()
        }
    }

    /// Neutralize teardown so `detach()` leaves the tree running (see [`Contains::disarm`]). A tree
    /// that is none or delegated owns nothing to neutralize.
    pub(crate) fn disarm(&self) -> std::io::Result<()> {
        match &self.holder {
            Holder::None | Holder::Delegated => {
                debug_assert!(!self.released, "a send on a released tree");
                Ok(())
            }
            Holder::Contained(mechanism) => {
                debug_assert!(!self.released, "a send on a released tree");
                mechanism.disarm()
            }
        }
    }

    /// Windows: whether closing the tree's resource ends its members (see
    /// [`Contains::close_ends_members`]). A tree that is none or delegated owns no resource.
    #[cfg(windows)]
    pub(crate) fn close_ends_members(&self) -> bool {
        match &self.holder {
            Holder::None | Holder::Delegated => false,
            Holder::Contained(mechanism) => mechanism.close_ends_members(),
        }
    }

    /// The end of the tree's resource (see [`Contains::release`]): a mechanism whose release owns it
    /// (a cgroup leaf, a marker) leaves the tree and its [`Release`] holds it until its wait; any
    /// other stays, so the tree still asks it (a walk's settlement re-kills its held members). A
    /// released tree is sent nothing and has no drain edge, whichever stays. What the kills left
    /// stays the tree's ([`TreeKilled`]), and so does what a consumed mechanism was
    /// ([`containment`](Self::containment)).
    #[cfg(unix)]
    #[must_use = "the resource is released only by its wait"]
    pub(crate) fn release(&mut self) -> Release {
        self.released = true;
        match std::mem::take(&mut self.holder) {
            Holder::Contained(mechanism) => {
                let kind = mechanism.kind();
                let (release, kept) = mechanism.release();
                match kept {
                    Some(mechanism) => self.holder = Holder::Contained(mechanism),
                    None => self.released_as = Some(kind),
                }
                release
            }
            unowned @ (Holder::None | Holder::Delegated) => {
                self.holder = unowned;
                Release::nothing()
            }
        }
    }

    /// The awaitable steps of the mechanism's release ([`Contains::awaitable_release`]) with the
    /// resource left in the tree; a no-op for a tree whose mechanism has none.
    #[cfg(all(feature = "tokio", target_os = "linux"))]
    pub(crate) async fn await_release_steps(&self, child: u32) {
        if let Some(steps) = self.named_by().and_then(Contains::awaitable_release) {
            steps.wait(child).await;
        }
    }

    /// Whether this handle already killed the tree completely, as the settlement left it.
    #[cfg(unix)]
    pub(crate) fn is_killed(&self) -> bool {
        self.state() == TreeStatus::Killed
    }

    /// What names the tree, for its settlement ([`TreeKilled`]) to ask: `None` for a tree that is
    /// none or delegated, or whose mechanism a release consumed.
    fn named_by(&self) -> Option<&Mechanism> {
        match &self.holder {
            Holder::Contained(mechanism) => Some(mechanism),
            Holder::None | Holder::Delegated => None,
        }
    }

    /// What a tree kill's `report` comes to once the root's own handle has had its say
    /// ([`TreeKilled::settle`]).
    #[cfg_attr(not(unix), allow(dead_code, reason = "only a Unix cleanup reads the answer itself"))]
    pub(crate) fn settle(&self, report: impl Into<KillReport>) -> Settled {
        self.killed.settle(self.named_by(), report)
    }

    /// [`TreeKilled::settle_for_kill_tree`], for a kill this tree's own [`kill`](Self::kill) did not make: a
    /// foreign `Process`'s walk, and the kill of a holders-only shutdown, which words its own answer.
    pub(crate) fn settle_for_kill_tree(
        &self,
        report: impl Into<KillReport>,
        keeping: Keeping,
    ) -> Settled<Result<(), Error>> {
        self.killed.settle_for_kill_tree(self.named_by(), report, keeping, None)
    }
}

/// Whether the tree kill of this mechanism reached the child ([`Contains::reached`]): `false` for a
/// tree that is none or delegated.
#[cfg(unix)]
impl crate::child::owned::teardown::Reach for Tree {
    fn reached(&self, child: &crate::child::owned::OwnedChild) -> Result<bool, crate::error::Error> {
        match &self.holder {
            Holder::None | Holder::Delegated => Ok(false),
            _ if self.released => Ok(false),
            Holder::Contained(mechanism) => mechanism.reached(child),
        }
    }

    /// Where `child` is, as [`Tree::would_reach`] reads it, through the child's own pidfd.
    fn would_reach(&self, child: &crate::child::owned::OwnedChild) -> Result<bool, crate::error::Error> {
        match child.pid() {
            Some(pid) => Tree::would_reach(self, pid, child.pidfd()),
            None => Err(crate::error::Error::Io(std::io::Error::other(
                "the child's pid is not known, so it cannot be placed",
            ))),
        }
    }
}

// Test accessors -----
//
// The `pub` accessors of `Child` that integration tests reach forward to them.

#[cfg(windows)]
impl Tree {
    /// Whether `pid` is inside this tree's Job Object (see
    /// [`job_contains_pid`](crate::containment::windows::job_contains_pid)). `false` for any other
    /// tree.
    pub(crate) fn job_contains_for_test(&self, pid: u32) -> bool {
        match self.job_for_test() {
            Some(job) => crate::containment::windows::job_contains_pid(job, pid),
            None => false,
        }
    }

    /// Whether this tree's Job Object kills its members when its last handle closes. `false` for any
    /// other tree. Panics, naming the cause, when the query fails.
    pub(crate) fn job_kills_on_close_for_test(&self) -> bool {
        match self.job_for_test() {
            Some(job) => crate::containment::windows::job_kills_on_close(job),
            None => false,
        }
    }

    /// The Job Object of this tree, if it is contained by one.
    pub(crate) fn job_for_test(&self) -> Option<&crate::containment::windows::JobHandle> {
        match &self.holder {
            Holder::Contained(Mechanism::Job(job)) => Some(job),
            _ => None,
        }
    }
}

#[cfg(target_os = "linux")]
impl Tree {
    /// The cgroup leaf of this tree, if it is contained by one.
    #[cfg(test)]
    pub(crate) fn cgroup_leaf_for_test(&self) -> Option<&crate::containment::cgroup::CgroupLeaf> {
        match &self.holder {
            Holder::Contained(Mechanism::Cgroup(leaf)) => Some(leaf),
            _ => None,
        }
    }
}

#[cfg(all(test, unix))]
impl Tree {
    /// Whether this tree signals a process group named by the root's pid: a process group, and a
    /// macOS fd marker whose mode made a group.
    pub(crate) fn signals_a_group_for_test(&self) -> bool {
        match &self.holder {
            Holder::Contained(Mechanism::Group(_)) => true,
            #[cfg(target_os = "macos")]
            Holder::Contained(Mechanism::Marker(m)) => m.pgid().is_some(),
            _ => false,
        }
    }

    /// The root a tree walk walks from; `None` for any other tree.
    pub(crate) fn walk_root_for_test(&self) -> Option<crate::identity::ProcessId> {
        match &self.holder {
            Holder::Contained(Mechanism::Walk(walk)) => Some(walk.root()),
            _ => None,
        }
    }
}

#[cfg(target_os = "macos")]
impl Tree {
    /// The fd-marker descriptor's number in the child, so this crate's OWN integration tests
    /// (`tests/*.rs`, which cannot name a `pub(crate)` item) can be TOLD the exact number rather than
    /// inferring it from ambient process state. `None` for any tree not contained by a marker.
    pub(crate) fn marker_fd_for_test(&self) -> Option<i32> {
        match &self.holder {
            Holder::Contained(Mechanism::Marker(m)) => Some(m.own_fd()),
            _ => None,
        }
    }

    /// The marker pipe's kernel identity, for tests that must sweep this tree.
    #[cfg(test)]
    pub(crate) fn marker_handle_for_test(&self) -> Option<u64> {
        match &self.holder {
            Holder::Contained(Mechanism::Marker(m)) => Some(m.handle()),
            _ => None,
        }
    }

    /// The root an fd marker's ppid-walk channel starts from.
    #[cfg(test)]
    pub(crate) fn marker_root_for_test(&self) -> Option<crate::identity::ProcessId> {
        match &self.holder {
            Holder::Contained(Mechanism::Marker(m)) => m.root(),
            _ => None,
        }
    }

    /// Force the fd marker's process-group id, so a test can drive `containment::unix::signal_group`'s
    /// real `pgid <= 0` guard through the real `kill_tree`/`terminate_tree`/`Drop` path. Panics for a
    /// tree not contained by a marker: a misuse of this seam, not a case to silently no-op past.
    #[cfg(test)]
    pub(crate) fn force_marker_pgid_for_test(&mut self, pgid: i32) {
        match &mut self.holder {
            Holder::Contained(Mechanism::Marker(m)) => m.force_pgid_for_test(pgid),
            other => panic!("force_marker_pgid_for_test called on a tree no marker contains: {other:?}"),
        }
    }
}

#[cfg(test)]
#[path = "tree_tests.rs"]
mod tree_tests;

#[cfg(test)]
#[path = "tree_one_kill_tests.rs"]
mod tree_one_kill_tests;

#[cfg(test)]
#[path = "tree_drop_kill_tests.rs"]
mod tree_drop_kill_tests;
