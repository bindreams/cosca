//! The teardown of a [`Child`] handle: what [`Drop`] does, and what the run-to-completion helpers do
//! to a child that failed after its spawn. One policy, whichever way it waits: it splits at its one
//! wait, as [`OwnedChild::begin_tear_down`] does. The first half ([`Child::begin_tear_down`]) never
//! blocks, and answers the teardown's [`Remains`] or the pending [`DropWait`]. The second half
//! reports and, with the policy's warn, blocks ([`DropWait::settle`]) or, for the async `Child`,
//! awaits ([`Child::tear_down_awaiting`]).

#[cfg(feature = "tokio")]
use crate::child::owned::teardown::Known;
use crate::child::owned::teardown::{
    BeginOutcome, Disposition, Kill, LookedAt, NotKilled, Remains, TeardownOutcome, TeardownWait,
};
#[cfg(unix)]
use crate::child::owned::teardown::{FrontLook, FrontWait};
use crate::child::owned::unreaped::Unreaped;
use crate::child::Child;
#[cfg(unix)]
use crate::child::RootSeen;
use crate::containment::dispatch::TeardownCaller;
#[cfg(unix)]
use crate::containment::mechanism::{FrontReach, Release};
use crate::containment::{Call, KillTree};
#[cfg(not(unix))]
use crate::elevation::front::KillNeed;
#[cfg(unix)]
use crate::elevation::front::{AloneStep, Gated, KillRootOutcome, RootStep, CGROUP_NOT_KILLED};
use crate::error::Error;

/// The drop's call to its tree's kill: nothing follows a drop, so a walk not made kills the root
/// through its handle ([`Call::walk_follows`]).
const DROP_CALL: Call<'static> = Call {
    walk: None,
    walk_follows: &|| false,
};

/// What a failed spawn's or run's teardown left of its child, which logged nothing of it above `debug`.
/// A caller that returns an error puts all of it but the `report` there; one that has no error to put it
/// in, or whose future was dropped, warns of the `report`.
pub(crate) struct Torn {
    pub(crate) fate: crate::error::ChildFate,
    /// The child itself, if it could not be ended and is handed back.
    pub(crate) unreaped: Option<Unreaped>,
    /// What the fate and the failures do not say (the error's `detail`).
    pub(crate) detail: Option<String>,
    /// The teardown's failures (the error's `cleanup`).
    pub(crate) cleanup: Option<crate::error::Failures>,
    /// All of the above in one line, for a log; `None` when nothing is worth a warn. A failed spawn's
    /// teardown has none: its caller always has an error.
    pub(crate) report: Option<String>,
}

impl Torn {
    /// A child the teardown left alone (it was disarmed): nothing ran, so nothing failed.
    pub(crate) fn left(fate: crate::error::ChildFate) -> Torn {
        Torn {
            fate,
            unreaped: None,
            detail: None,
            cleanup: None,
            report: None,
        }
    }

    /// The teardown of the child `pid` that left `remains`, and handed `unreaped` back.
    fn of(pid: u32, remains: Remains, unreaped: Option<Unreaped>) -> Torn {
        let Remains {
            fate,
            uncollected: _,
            refused: _,
            failures,
            detail,
            report,
        } = remains;
        Torn {
            fate,
            unreaped,
            detail,
            cleanup: failures,
            report: report.map(|report| format!("{report} (child {pid}: {fate})")),
        }
    }
}

impl Child {
    /// What [`Drop`] does, now, for a caller that owns the child and fails after its spawn: it answers
    /// what became of the child, with a report `caller` leads. With [`Disposition::HandBack`], a child
    /// whose teardown could not end it, a refused kill or an elevation front (which is sent none), is
    /// given back too if it still runs.
    ///
    /// Only a `kill_on_drop(false)` child is left whatever `disposition` says. The containment is
    /// torn down as `self` drops, before this returns. On Windows a refused root kill gets the
    /// single look.
    pub(crate) fn tear_down_or_hand_back(mut self, caller: TeardownCaller, disposition: Disposition) -> Torn {
        if !self.kill_on_drop {
            return Torn::left(self.fate_of_a_disarmed_child());
        }
        self.kill_on_drop = false;
        let pid = self.pid();
        let remains = self.tear_down(caller, disposition);
        let unreaped = disposition.hands_back(&remains).then(|| self.into_unreaped());
        Torn::of(pid, remains, unreaped)
    }

    /// [`tear_down_or_hand_back`](Self::tear_down_or_hand_back) for an `async fn`: the root's wait
    /// and the leaf's drain are awaited, with no warn (the warn is about a blocked thread).
    /// Dropped mid-teardown, the future settles as the drop does, and warns of the report.
    #[cfg(feature = "tokio")]
    pub(crate) async fn tear_down_or_hand_back_awaiting(mut self, disposition: Disposition) -> Torn {
        if !self.kill_on_drop {
            return Torn::left(self.fate_of_a_disarmed_child());
        }
        // Before the waits, so the handle's own drop does nothing more if this future is dropped.
        self.kill_on_drop = false;
        let pid = self.pid();
        let remains = self.tear_down_awaiting(TeardownCaller::FailedRun, disposition).await;
        let unreaped = disposition.hands_back(&remains).then(|| self.into_unreaped());
        Torn::of(pid, remains, unreaped)
    }

    /// What became of a child whose teardown a `kill_on_drop(false)` leaves, from a peek at the root:
    /// an exit is the handle's to consume at its drop (`Reaped`), but where that drop consumes only
    /// an exit its own wait saw, an exit it did not see stays a zombie, dead and uncollected
    /// (`Killed`). Another's reap is `Gone`; a root that shows no exit may still run, and so may
    /// one whose peek failed (the failure is logged at debug): the child is left alone either way,
    /// so `Running { id }` hands the caller its identity where `Unknown` would not.
    fn fate_of_a_disarmed_child(&self) -> crate::error::ChildFate {
        use crate::error::ChildFate;
        use crate::os_process::child::PeekOutcome;
        match self.proc.peek() {
            Ok(PeekOutcome::Exit(_)) if self.proc.consumes_at_drop() => ChildFate::Reaped,
            Ok(PeekOutcome::Exit(_)) => ChildFate::Killed,
            Ok(PeekOutcome::Foreign(_)) => ChildFate::Gone,
            Ok(PeekOutcome::Running) => ChildFate::Running { id: self.id },
            Err(e) => {
                log::debug!(
                    "a disarmed child's teardown could not look at it, so it may still run: {}",
                    crate::error::Report(&e)
                );
                ChildFate::Running { id: self.id }
            }
        }
    }

    /// The root, as an [`Unreaped`]. `self` has already torn its containment down by dropping.
    pub(super) fn into_unreaped(mut self) -> Unreaped {
        debug_assert!(!self.kill_on_drop, "a handed-back child is no longer killed on drop");
        let root = self.proc.take().expect("a child handed back still holds its root");
        Unreaped::new(root, self.id, self.policy.unreaped_drop)
    }

    /// The armed drop: the teardown, and its one warn, as no call returns the [`Remains`], which this answers.
    pub(crate) fn tear_down_dropped(&mut self) -> Remains {
        self.kill_on_drop = false;
        let remains = self.tear_down(TeardownCaller::Drop, Disposition::Leave);
        remains.warn_dropped(Disposition::Leave);
        remains
    }

    /// The kill-on-drop teardown, answering what became of the child. `caller` leads the event's
    /// report, and `disposition` words it for a child that still runs after a refused kill, and for an
    /// elevation front left running. Nothing worth a warn is logged: a caller that drops the
    /// [`Remains`] says so with [`Remains::warn_dropped`].
    pub(crate) fn tear_down(&mut self, caller: TeardownCaller, disposition: Disposition) -> Remains {
        match self.begin_tear_down(caller, disposition) {
            BeginOutcome::Done(remains) => remains,
            BeginOutcome::Wait(wait) => wait.settle(self),
        }
    }

    /// [`tear_down`](Self::tear_down) awaited, as [`tear_down_or_hand_back_awaiting`] has it.
    ///
    /// [`tear_down_or_hand_back_awaiting`]: Self::tear_down_or_hand_back_awaiting
    #[cfg(feature = "tokio")]
    pub(crate) async fn tear_down_awaiting(&mut self, caller: TeardownCaller, disposition: Disposition) -> Remains {
        let begun = self.begin_tear_down(caller, disposition);
        // What the teardown has come to stays in `settling` across every await, for the drop of this
        // future to settle and report.
        let mut settling = Settling {
            child: self,
            disposition,
            begun: Some(begun),
        };
        if let Some(BeginOutcome::Wait(wait)) = &mut settling.begun {
            let torn = wait.settle_async(&mut *settling.child).await;
            let Some(BeginOutcome::Wait(wait)) = settling.begun.take() else {
                unreachable!("the wait is held until it is settled")
            };
            let remains = wait.parts.finish(settling.child, torn);
            settling.begun = Some(BeginOutcome::Done(remains));
        }
        // The root is settled: what is left is the leaf's drain, which its kill
        // bounds. The awaited steps are taken here, and the leaf then drops with the handle in place,
        // which finds nothing left to wait for. Every other mechanism drops with the handle.
        #[cfg(target_os = "linux")]
        settling.child.tree.await_release_steps(settling.child.pid()).await;
        match settling.begun.take() {
            Some(BeginOutcome::Done(remains)) => remains,
            _ => unreachable!("the wait was settled above"),
        }
    }

    /// The first half of [`tear_down`](Self::tear_down), which never blocks. A contained child's one kill
    /// is its tree's ([`Tree::kill`](crate::containment::Tree::kill)); the root is then reaped if the
    /// tree's record says it ended ([`Tree::root_ended`](crate::containment::Tree::root_ended)), and
    /// looked at once, never waited for, if not. On Windows a root in a job whose kill failed is not
    /// looked at: it counts as killed, since the job's close ends it. An uncontained root's one kill is
    /// its own handle's. An unreaped root stays a zombie, pinning its number, until its teardown
    /// settles.
    pub(crate) fn begin_tear_down(
        &mut self,
        caller: TeardownCaller,
        disposition: Disposition,
    ) -> BeginOutcome<Remains, DropWait> {
        #[cfg(unix)]
        {
            self.begin_drop_unix(caller, disposition)
        }
        #[cfg(not(unix))]
        {
            let warn_after = self.policy.teardown_warn_after;
            if self.tree.require_contained().is_err() {
                let parts = DropParts {
                    caller,
                    tree: None,
                    unwalked: None,
                };
                // No elevation front exists off Unix.
                let kill = Kill {
                    disposition,
                    need: KillNeed::ThenRoot,
                };
                let begun = self.proc.begin_tear_down(self.id, kill, warn_after);
                return self.begun(parts, begun);
            }
            let killed = self
                .tree
                .kill(Some(&self.proc.hold(self.pid())), DROP_CALL, KillTree::SendOnly);
            let parts = DropParts {
                caller,
                tree: Some(killed.answer),
                unwalked: killed.unwalked,
            };
            if self.tree.root_ended() {
                #[cfg(test)]
                crate::graceful_hooks::run_hook(crate::graceful_hooks::HookPoint::AfterDropKill);
                let subject = self.proc.teardown_subject();
                let wait = self
                    .proc
                    .begin_reap_after_tree_kill(self.id, subject, disposition, warn_after);
                return BeginOutcome::Wait(DropWait {
                    parts,
                    wait: RootWait::Root(wait),
                });
            }
            let torn = if self.tree.close_ends_members() {
                // The tree drops with the handle, before the caller has this answer.
                TeardownOutcome::ended_by_job_close(Some(self.pid()))
            } else {
                let look = self.proc.look_at_front(self.id, Ok(None), None);
                NotKilled::in_words("the tree's kill did not end it").word(
                    self.pid(),
                    LookedAt::Child,
                    disposition,
                    look,
                )
            };
            BeginOutcome::Done(parts.finish(self, torn))
        }
    }

    /// What `begun`, the first half of a root's teardown, comes to: the teardown's end, or its wait.
    fn begun(
        &mut self,
        parts: DropParts,
        begun: BeginOutcome<TeardownOutcome, TeardownWait>,
    ) -> BeginOutcome<Remains, DropWait> {
        match begun {
            BeginOutcome::Done(torn) => BeginOutcome::Done(parts.finish(self, torn)),
            BeginOutcome::Wait(wait) => BeginOutcome::Wait(DropWait {
                parts,
                wait: RootWait::Root(wait),
            }),
        }
    }
}

#[cfg(unix)]
impl Child {
    /// [`begin_tear_down`](Self::begin_tear_down) on Unix, with one report of the event. A live
    /// elevation front gets no signal of its own: outside a cgroup it is sent nothing and stays running
    /// and unreaped, named by the warn; a `HandBack` caller then takes it.
    fn begin_drop_unix(&mut self, caller: TeardownCaller, disposition: Disposition) -> BeginOutcome<Remains, DropWait> {
        use crate::error::ChildFate;

        let at = LookedAt::of(&self.proc);
        let pid = Some(self.pid());
        if self.tree.require_contained().is_err() {
            return self.begin_drop_uncontained(caller, disposition, at);
        }
        // The rule reads first, so the look at the root is right before the kill it decides; the kill
        // decides on the view's look, the one its report is worded from.
        let mut read = None;
        let gated = self.proc.kill_contained(Some(&self.tree), RootSeen::MayRun, |need| {
            let view = crate::containment::DropView::read(caller, self.pid(), &self.proc);
            let root = self.proc.hold_for_kill(self.pid(), need);
            let seen = crate::containment::Seen::new(&root, view.look());
            read = Some(view);
            self.tree.kill(Some(&seen), DROP_CALL, KillTree::SendOnly)
        });
        // Refused: read after the rule, which sent nothing.
        let mut view = read.unwrap_or_else(|| crate::containment::DropView::read(caller, self.pid(), &self.proc));
        let untold = |view| DropParts {
            view,
            skipped: None,
            tree: None,
            unwalked: None,
            disposition,
            at,
        };
        let crate::containment::TreeKilledNow {
            answer,
            skipped,
            unwalked,
            wait: _,
        } = match gated {
            // The leaf stays armed: unless a kill was already made on it, whose failure is final, its
            // teardown kills what it holds, a front among it if it is in it. Run now, not at field drop, so
            // the look at the front comes after it.
            Gated::Refused(unkillable) => {
                return self.begin_leaf_and_front(NotKilled::by(unkillable), untold(view));
            }
            Gated::FrontInCgroup {
                killed,
                reached,
                wait: _,
            } => {
                let failed = killed.is_err();
                let parts = DropParts {
                    tree: Some(killed),
                    ..untold(view)
                };
                if parts.view.leaves_root_alone() {
                    return BeginOutcome::Done(parts.finish(self, TeardownOutcome::collected(ChildFate::Gone)));
                }
                let why = match reached {
                    Ok(()) => return self.begin_reap(parts),
                    // A kill that failed is final: the armed leaf writes no other.
                    Err(_) if failed => NotKilled::in_words(CGROUP_NOT_KILLED),
                    Err(unreached) => NotKilled::by(unreached.into_refusal(None)),
                };
                return self.begin_leaf_and_front(why, parts);
            }
            Gated::Killed(_, killed) => killed,
        };
        let (skipped, root_failure) = skipped.map_or((None, None), |skipped| {
            view.take_skip(skipped.skip());
            let action = skipped.skip().action.clone();
            let (failure, root) = (*skipped).into_errors();
            (Some(TreeSkipped { action, failure }), root)
        });
        // A tree this handle already killed is sent no kill (`Tree::kill`), so every skip left one undone.
        let parts = DropParts {
            skipped,
            view,
            tree: Some(answer),
            unwalked,
            disposition,
            at,
        };
        let refused = root_failure.map(NotKilled::by);
        // Either way out below is an end, of which the refusal is no failure: it is said at `debug`.
        let ended = |fate| {
            let failure = refused
                .as_ref()
                .and_then(|refused| refused.refusal_after(&at.named(pid), &fate));
            debug_assert!(
                failure.is_none(),
                "a refused kill of a root that ended is no failure: {failure:?}"
            );
        };
        // A reaped root is neither killed nor waited for: its number may name another child by now.
        // Neither is a root this process does not pin (macOS: launchd holds its zombie). The view says
        // the root is another's to have reaped, never this handle's (it consumes at its drop), and
        // nothing was signalled, so its fate is `Gone`, as the classifier has it.
        if parts.view.leaves_root_alone() {
            ended(ChildFate::Gone);
            return BeginOutcome::Done(parts.finish(self, TeardownOutcome::collected(ChildFate::Gone)));
        }
        if self.tree.root_ended() {
            // The wait's fate is an end, whatever it answers.
            ended(ChildFate::Killed);
            return self.begin_reap(parts);
        }
        // Nothing is known to have ended the root: it is never waited for, and the report names it.
        let why = match (refused, &parts.tree) {
            (Some(refused), _) => refused,
            // The tree's clause of the same report says how.
            (None, Some(Err(_))) => NotKilled::in_words("the tree's kill failed"),
            (None, _) => NotKilled::in_words(match &parts.skipped {
                Some(skipped) => format!("the kill was skipped, and would {}", skipped.action),
                None => "the kill completed, and nothing shows the child among what it ended".to_owned(),
            }),
        };
        self.begin_leaf_and_front(why, parts)
    }

    /// The drop of a child with no tree of its own (uncontained, or a nested member): the root's own
    /// kill is its one kill, unless the rule refuses it.
    fn begin_drop_uncontained(
        &mut self,
        caller: TeardownCaller,
        disposition: Disposition,
        at: LookedAt,
    ) -> BeginOutcome<Remains, DropWait> {
        // The root's kill is `begin_tear_down`'s, told what the rule saw of the root.
        let gated = self.proc.kill_root(
            Some(&self.tree),
            |_| -> AloneStep<_> {
                unreachable!("no containment reaches this root, so the rule never leaves it to one")
            },
            RootStep::Answered,
        );
        let view = crate::containment::DropView::read(caller, self.pid(), &self.proc);
        let parts = DropParts {
            view,
            skipped: None,
            tree: None,
            unwalked: None,
            disposition,
            at,
        };
        let need = match gated {
            KillRootOutcome::Refused(unkillable) => return self.begin_leaf_and_front(NotKilled::by(unkillable), parts),
            KillRootOutcome::Answered(need) => need,
            KillRootOutcome::Contained(_) | KillRootOutcome::Root(_) => unreachable!("neither step kills"),
        };
        // As for a contained root: a reaped root, or one this process does not pin, is left alone.
        if parts.view.leaves_root_alone() {
            let torn = TeardownOutcome::collected(crate::error::ChildFate::Gone);
            return BeginOutcome::Done(parts.finish(self, torn));
        }
        let begun = self
            .proc
            .begin_tear_down(self.id, Kill { disposition, need }, self.policy.teardown_warn_after);
        self.begun(parts, begun)
    }

    /// The reap of a root its tree's kill ended, which is sent nothing. A front's reap is worded as the
    /// front's.
    fn begin_reap(&mut self, parts: DropParts) -> BeginOutcome<Remains, DropWait> {
        #[cfg(test)]
        crate::graceful_hooks::run_hook(crate::graceful_hooks::HookPoint::AfterDropKill);
        let (id, subject) = match parts.at {
            LookedAt::Front(_) => (None, crate::elevation::front::front_named(Some(self.pid()))),
            LookedAt::Child => (self.id, self.proc.teardown_subject()),
        };
        let wait =
            self.proc
                .begin_reap_after_tree_kill(id, subject, parts.disposition, self.policy.teardown_warn_after);
        BeginOutcome::Wait(DropWait {
            parts,
            wait: RootWait::Root(wait),
        })
    }

    /// A drop's end for a root no kill ended: an elevation front it cannot be sure its cgroup kill
    /// reached, one the rule refused, or a root its tree's kill missed. Its leaf is torn down (killed
    /// through unless a kill was made, whose failure is final; drained; removed), and then the root is
    /// looked at once. The leaf's drain is the first of the teardown's waits, so the first half only
    /// names it ([`LookStep::Leaf`]) and blocks on nothing. `why` is why the root is not killed.
    fn begin_leaf_and_front(&mut self, why: NotKilled, parts: DropParts) -> BeginOutcome<Remains, DropWait> {
        BeginOutcome::Wait(DropWait {
            parts,
            wait: RootWait::Look(LookStep::Leaf { why }),
        })
    }

    /// The tree's resource released, with the reach that places the front once it is gone, read before
    /// any step of the release, which may remove the leaf. What the kills settled stays the handle's.
    fn release_tree_for_front(&mut self) -> (Release, FrontReach) {
        let release = self.tree.release();
        let reach = release.front_reach();
        (release, reach)
    }

    /// The second half of [`begin_leaf_and_front`](Self::begin_leaf_and_front): the tree's resource is
    /// released, so a leaf is killed through, drained and removed, and then the root is looked at
    /// ([`look_at_front_after_leaf`](Self::look_at_front_after_leaf)). The reach is the release's, read
    /// before its first step, which may remove the leaf. The refusal of the release's kill goes to `parts`.
    fn look_at_front_after_releasing(
        &mut self,
        (release, reach): (Release, FrontReach),
        parts: &mut DropParts,
    ) -> FrontLook {
        parts.released(self.pid(), release.wait());
        match self.look_at_front_after_leaf(reach) {
            BeginOutcome::Done(look) => look,
            BeginOutcome::Wait(wait) => wait.settle(&self.proc),
        }
    }

    /// The look at the root, once the leaf is gone, through
    /// [`begin_look_at_front`](OwnedChild::begin_look_at_front), which waits for it only if its place
    /// says the kill reached it. A front is never killed through [`tear_down`](OwnedChild::tear_down):
    /// that would orphan its program. How the look went is worded by [`NotKilled::word`].
    fn look_at_front_after_leaf(&mut self, reach: FrontReach) -> BeginOutcome<FrontLook, FrontWait> {
        reach.look(|reach| {
            self.proc
                .begin_look_at_front(self.id, reach, self.policy.teardown_warn_after)
        })
    }
}

/// A tree kill that was skipped, so the tree may still run.
#[cfg(unix)]
struct TreeSkipped {
    /// What the skip left undone, as an action ("kill its process group (pgid 7)").
    action: String,
    /// The skip as the teardown's failure.
    failure: Error,
}

/// What a teardown's report needs once its wait is over: the kill's outcome and the root's view.
struct DropParts {
    /// The look at the root.
    #[cfg(unix)]
    view: crate::containment::DropView,
    #[cfg(unix)]
    skipped: Option<TreeSkipped>,
    /// Who tore the child down: it names itself in the report. On Unix the root view holds it.
    #[cfg(not(unix))]
    caller: TeardownCaller,
    /// The answer of the tree's one kill ([`Tree::kill`](crate::containment::Tree::kill)), settled in
    /// it. `None`: no tree kill ran (an uncontained root, a closed front's gate). Behind a closed gate the
    /// release makes that kill, and a refused one is put here ([`released`](Self::released)).
    tree: Option<Result<(), Error>>,
    /// What the tree's kill killed over a walk not made.
    unwalked: Option<crate::containment::UnwalkedKill>,
    /// How the look at a root no kill ended words it while it still runs.
    #[cfg(unix)]
    disposition: Disposition,
    /// What the root is, for the words of its reap or its look.
    #[cfg(unix)]
    at: LookedAt,
}

impl DropParts {
    /// Takes the refusal of the kill that the release of the child `pid`'s tree made, as the answer of
    /// the tree's one kill.
    #[cfg(unix)]
    fn released(&mut self, pid: u32, refused: Option<std::sync::Arc<Error>>) {
        if let Some(refusal) = refused {
            debug_assert!(self.tree.is_none(), "the tree's one kill was already answered");
            self.tree = Some(Err(Error::Containment {
                detail: format!("the cgroup leaf of child {pid} was not killed"),
                source: Some(refusal),
            }));
        }
    }

    /// The teardown's end, once the root's `torn` is known: what became of the child, with the one
    /// report of it.
    #[cfg(unix)]
    fn finish(self, child: &mut Child, torn: TeardownOutcome) -> Remains {
        let DropParts {
            view,
            skipped,
            tree,
            unwalked,
            disposition: _,
            at: _,
        } = self;
        let mut report = crate::child::drop_report::DropReport::new(&view);
        let left = tree.and_then(|answer| child.tree.left_for_drop(answer, unwalked.as_ref()));
        let (action, skip) = skipped.map(|skipped| (skipped.action, skipped.failure)).unzip();
        report.skipped = action;
        let (unpinned, unknown) = report.root_unsettled();
        // The look at the root, the skipped kill's failure, the tree's, then the root's.
        let mut earlier: Vec<Error> = unknown.into_iter().chain(skip).collect();
        let mut noted = None;
        if let Some(left) = left {
            report.tree = Some(left.text);
            noted = left.noted;
            earlier.push(left.failure);
        }
        let remains = report.fold_clause(torn);
        Remains {
            report: report.line(),
            ..remains.after_tree_kill(earlier, [unpinned, noted])
        }
    }

    /// The teardown's end, once the root's `torn` is known: what became of the child, with the one
    /// report of it.
    #[cfg(not(unix))]
    fn finish(self, child: &mut Child, torn: TeardownOutcome) -> Remains {
        let (warn, mut remains) = torn.take_warn(self.caller);
        let mut left = Vec::new();
        let unwalked = self.unwalked.as_ref();
        if let Some(tree_left) = self.tree.and_then(|answer| child.tree.left_for_drop(answer, unwalked)) {
            left.push(tree_left.text);
            remains = remains.after_tree_kill([tree_left.failure], [tree_left.noted]);
        }
        left.extend(warn);
        remains.report = (!left.is_empty()).then(|| format!("{}: {}", self.caller.label(), left.join("; ")));
        remains
    }
}

/// The one wait of a handle's teardown, with what its second half needs: the root's reap, or the
/// leaf's teardown and the look at an elevation front that a kill sent elsewhere is ending.
#[must_use = "a pending wait that is dropped leaves the child unreaped"]
pub(crate) struct DropWait {
    parts: DropParts,
    wait: RootWait,
}

enum RootWait {
    Root(TeardownWait),
    /// The leaf's teardown, then the look at a root no kill is known to have ended.
    #[cfg(unix)]
    Look(LookStep),
}

/// How far a [`RootWait::Look`] has come. `why` is why the root was not killed when the teardown began. Every
/// step holds it for the words of the look ([`NotKilled::word`]).
#[cfg(unix)]
enum LookStep {
    /// The leaf is still held: its teardown, then the look at the front, are to come.
    Leaf { why: NotKilled },
    /// The tree's resource is being released, as an awaited teardown does it: held here until its wait
    /// completes, so a future dropped mid-await leaves it to the blocking settle, with the reach it
    /// read before its first step.
    #[cfg(feature = "tokio")]
    Releasing {
        why: NotKilled,
        released: Option<Box<(Release, FrontReach)>>,
    },
    /// The leaf's kill reached the root, whose exit an awaited teardown waits for.
    #[cfg(feature = "tokio")]
    Front { why: NotKilled, wait: FrontWait },
}

impl DropWait {
    /// Blocks until the root has exited and been reaped, warning once past the policy's threshold,
    /// then says what became of the child.
    pub(crate) fn settle(self, child: &mut Child) -> Remains {
        let DropWait { parts, wait } = self;
        let torn = match wait {
            RootWait::Root(wait) => wait.settle(&child.proc),
            #[cfg(unix)]
            RootWait::Look(step) => {
                let mut parts = parts;
                let (why, look) = match step {
                    LookStep::Leaf { why } => {
                        let released = child.release_tree_for_front();
                        (why, child.look_at_front_after_releasing(released, &mut parts))
                    }
                    #[cfg(feature = "tokio")]
                    LookStep::Releasing { why, released } => {
                        let released = *released.expect("held until its wait completes");
                        (why, child.look_at_front_after_releasing(released, &mut parts))
                    }
                    #[cfg(feature = "tokio")]
                    LookStep::Front { why, wait } => (why, wait.settle(&child.proc)),
                };
                let torn = why.word(child.proc.pid(), parts.at, parts.disposition, look);
                return parts.finish(child, torn);
            }
        };
        parts.finish(child, torn)
    }

    /// The outcome of a wait that is not made: the child `pid` is given up, with what is known of it at the
    /// step the teardown came to.
    #[cfg(feature = "tokio")]
    fn given_up(&self, pid: Option<u32>) -> TeardownOutcome {
        #[cfg(unix)]
        let at = self.parts.at;
        // No elevation front exists off Unix.
        #[cfg(not(unix))]
        let at = LookedAt::Child;
        let known = match &self.wait {
            RootWait::Root(wait) => Known::Reaping(wait),
            // Still at `Leaf` only if `release_tree_for_front` panicked: the same poll goes on to `Releasing`.
            #[cfg(unix)]
            RootWait::Look(LookStep::Leaf { why } | LookStep::Releasing { why, .. }) => Known::NotKilled(why),
            #[cfg(unix)]
            RootWait::Look(LookStep::Front { why, .. }) => Known::KilledThroughItsCgroup(why),
        };
        TeardownOutcome::given_up(pid, at, known)
    }
}

impl DropWait {
    /// [`settle`](Self::settle)'s wait, awaited, with no warn: the caller still holds the wait if
    /// its future is dropped, and then settles it blocking. The wait moves on as it is awaited
    /// (the leaf's teardown over, the look at the front under way), so a drop settles what is left.
    #[cfg(feature = "tokio")]
    async fn settle_async(&mut self, child: &mut Child) -> TeardownOutcome {
        match &mut self.wait {
            RootWait::Root(wait) => wait.settle_async(&mut child.proc).await,
            #[cfg(unix)]
            RootWait::Look(step) => {
                if let LookStep::Leaf { why } = step {
                    // Held in the wait before the first await: the reach is read before the leaf's first
                    // step, which may remove it, and the leaf is kept until its wait completes.
                    *step = LookStep::Releasing {
                        why: why.clone(),
                        released: Some(Box::new(child.release_tree_for_front())),
                    };
                }
                if let LookStep::Releasing { why, released } = step {
                    // The leaf is killed through and its drain awaited, so dropping it waits for nothing.
                    let release = &released.as_ref().expect("held until its wait completes").0;
                    let refused = release.wait_async(child.pid()).await;
                    self.parts.released(child.pid(), refused);
                    let (release, reach) = *released.take().expect("held until its wait completes");
                    self.parts.released(child.pid(), release.wait());
                    match child.look_at_front_after_leaf(reach) {
                        BeginOutcome::Done(look) => {
                            return why.word(child.proc.pid(), self.parts.at, self.parts.disposition, look)
                        }
                        BeginOutcome::Wait(wait) => *step = LookStep::Front { why: why.clone(), wait },
                    }
                }
                let LookStep::Front { why, wait } = step else {
                    unreachable!("the leaf's teardown is over")
                };
                let look = wait.settle_async(&mut child.proc).await;
                why.word(child.proc.pid(), self.parts.at, self.parts.disposition, look)
            }
        }
    }
}

/// A teardown that is being awaited. Dropped before its answer was taken (its future was), it warns
/// of the teardown's report, which no call returns. A wait still unfinished is settled first as the
/// drop would, blocking, with the policy's warn; while unwinding, the child is given up unreaped
/// instead, as an [`Unreaped`]'s drop does, and the report says so with its pid, after what the
/// teardown's kills left and with what is known of the child by then.
#[cfg(feature = "tokio")]
struct Settling<'a> {
    child: &'a mut Child,
    /// What the caller does with a child the teardown could not collect.
    disposition: Disposition,
    /// What the teardown has come to; `None` once its answer was taken.
    begun: Option<BeginOutcome<Remains, DropWait>>,
}

#[cfg(feature = "tokio")]
impl Drop for Settling<'_> {
    fn drop(&mut self) {
        match self.begun.take() {
            None => {}
            Some(BeginOutcome::Done(remains)) => remains.warn_dropped(self.disposition),
            Some(BeginOutcome::Wait(wait)) if std::thread::panicking() => {
                let torn = wait.given_up(self.child.proc.pid());
                // The clause says already that the child is left.
                wait.parts.finish(self.child, torn).warn_dropped(Disposition::Leave);
            }
            Some(BeginOutcome::Wait(wait)) => wait.settle(self.child).warn_dropped(self.disposition),
        }
    }
}

#[cfg(all(test, feature = "tokio"))]
#[path = "drop_teardown_tests.rs"]
pub(crate) mod drop_teardown_tests;
