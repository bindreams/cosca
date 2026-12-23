//! The teardown of a [`Child`] handle: what [`Drop`] does, and what the run-to-completion helpers do
//! to a child that failed after its spawn. One policy, whichever way it waits: it splits at its one
//! wait, as [`OwnedChild::begin_tear_down`] does. The first half ([`Child::begin_tear_down`]) never
//! blocks, and answers the teardown's [`Remains`] or the pending [`DropWait`]. The second half
//! reports and, with the policy's warn, blocks ([`DropWait::settle`]) or, for the async `Child`,
//! awaits ([`Child::tear_down_awaiting`]).

use crate::child::owned::teardown::{
    BeginOutcome, Disposition, Kill, LookedAt, NotKilled, Remains, TeardownOutcome, TeardownWait,
};
#[cfg(unix)]
use crate::child::owned::teardown::{FrontLook, FrontWait};
use crate::child::owned::unreaped::Unreaped;
use crate::child::Child;
use crate::containment::dispatch::TeardownCaller;
#[cfg(unix)]
use crate::containment::mechanism::{FrontReach, Release};
use crate::containment::{Call, KillTree};
#[cfg(not(unix))]
use crate::elevation::front::KillNeed;
#[cfg(unix)]
use crate::elevation::front::{AloneStep, Gated, KillRootOutcome, RootStep};
use crate::error::Error;

/// The drop's call to its tree's kill: nothing follows a drop, so a walk not made kills the root
/// through its handle ([`Call::walk_follows`]).
const DROP_CALL: Call<'static> = Call {
    walk: None,
    walk_follows: &|| false,
};

/// What a failed spawn's or run's teardown left of its child: its fate, the child itself if it could
/// not be ended, and the teardown's failures (the error's `cleanup`).
pub(crate) struct Torn {
    pub(crate) fate: crate::error::ChildFate,
    pub(crate) unreaped: Option<Unreaped>,
    pub(crate) cleanup: Option<crate::error::Failures>,
}

impl Torn {
    /// A child the teardown left alone (it was disarmed): nothing ran, so nothing failed.
    pub(crate) fn left(fate: crate::error::ChildFate) -> Torn {
        Torn {
            fate,
            unreaped: None,
            cleanup: None,
        }
    }
}

impl Child {
    /// What [`Drop`] does, now, for a caller that owns the child and fails after its spawn: it says
    /// what became of the child, in a warn `caller` leads. With [`Disposition::HandBack`], a child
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
        let torn = self.tear_down(caller, disposition);
        let unreaped = disposition.hands_back(&torn).then(|| self.into_unreaped());
        Torn {
            fate: torn.fate,
            unreaped,
            cleanup: torn.failures,
        }
    }

    /// [`tear_down_or_hand_back`](Self::tear_down_or_hand_back) for an `async fn`: the root's wait
    /// and the leaf's drain are awaited, with no warn (the warn is about a blocked thread).
    /// Dropped mid-teardown, the future settles as the drop does.
    #[cfg(feature = "tokio")]
    pub(crate) async fn tear_down_or_hand_back_awaiting(mut self, disposition: Disposition) -> Torn {
        if !self.kill_on_drop {
            return Torn::left(self.fate_of_a_disarmed_child());
        }
        // Before the waits, so the handle's own drop does nothing more if this future is dropped.
        self.kill_on_drop = false;
        let torn = self.tear_down_awaiting(TeardownCaller::FailedRun, disposition).await;
        let unreaped = disposition.hands_back(&torn).then(|| self.into_unreaped());
        Torn {
            fate: torn.fate,
            unreaped,
            cleanup: torn.failures,
        }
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

    /// The kill-on-drop teardown, answering what became of the child. `caller` prefixes the event's
    /// warn, and `disposition` words it for a child that still runs after a refused kill, and for an
    /// elevation front left running. The clause has been said: the warn, or a debug line, has said
    /// it, so what is left is the [`Remains`].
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
        let remains = match self.begin_tear_down(caller, disposition) {
            BeginOutcome::Done(remains) => remains,
            BeginOutcome::Wait(wait) => {
                let mut settling = Settling {
                    child: self,
                    wait: Some(wait),
                };
                // The wait stays in `settling` while it is awaited, for the drop of this future to
                // settle.
                let torn = settling
                    .wait
                    .as_mut()
                    .expect("held until it is settled")
                    .settle_async(&mut *settling.child)
                    .await;
                let wait = settling.wait.take().expect("held until it is settled");
                let remains = wait.parts.finish(settling.child, torn);
                drop(settling);
                remains
            }
        };
        // The root is reaped and the event reported: what is left is the leaf's drain, which its kill
        // bounds. The awaited steps are taken here, and the leaf then drops with the handle in place,
        // which finds nothing left to wait for. Every other mechanism drops with the handle.
        #[cfg(target_os = "linux")]
        self.tree.await_release_steps(self.pid()).await;
        remains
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
                // The tree's kill failed, and its close (a job's) ends the child. The tree drops with the handle,
                // before the caller has this answer. Nothing is left to look at, wait for or hand back.
                let said = format!(
                    "the job's close ends {}",
                    crate::os_process::child_named(Some(self.pid()))
                );
                TeardownOutcome::new(
                    crate::error::ChildFate::Killed,
                    crate::child::lifecycle::Wording::Collected(log::Level::Warn, said),
                )
            } else {
                let look = self.proc.look_at_front(self.id, Ok(None), None);
                NotKilled::in_words("the tree's kill did not end it".to_owned()).word(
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

        let at = if self.proc.tracked_kind().front().is_some() {
            LookedAt::Front
        } else {
            LookedAt::Child
        };
        if self.tree.require_contained().is_err() {
            return self.begin_drop_uncontained(caller, disposition, at);
        }
        // The rule reads first, so the look at the root is right before the kill it decides; the kill
        // decides on the view's look, the one its report is worded from.
        let mut read = None;
        let gated = self.proc.kill_contained(Some(&self.tree), |need| {
            let view = crate::containment::DropView::read(caller, self.pid(), self.id, &self.proc, &self.tree);
            let root = self.proc.hold_for_kill(self.pid(), need);
            let seen = crate::containment::Seen::new(&root, view.look());
            read = Some(view);
            self.tree.kill(Some(&seen), DROP_CALL, KillTree::SendOnly)
        });
        // Refused: read after the rule, which sent nothing.
        let mut view = read
            .unwrap_or_else(|| crate::containment::DropView::read(caller, self.pid(), self.id, &self.proc, &self.tree));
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
                    Err(unreached) if failed => NotKilled::in_words(unreached.why()),
                    Err(unreached) => {
                        let why = unreached.why();
                        NotKilled::by_because(unreached.into_refusal(None), why)
                    }
                };
                return self.begin_leaf_and_front(why, parts);
            }
            Gated::Killed(killed) => killed,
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
        // A reaped root is neither killed nor waited for: its number may name another child by now.
        // Neither is a root this process does not pin (macOS: launchd holds its zombie). The view says
        // the root is another's to have reaped, never this handle's (it consumes at its drop), and
        // nothing was signalled, so its fate is `Gone`, as the classifier has it.
        if parts.view.leaves_root_alone() {
            return BeginOutcome::Done(parts.finish(self, TeardownOutcome::collected(ChildFate::Gone)));
        }
        if self.tree.root_ended() {
            return self.begin_reap(parts);
        }
        // Nothing is known to have ended the root: it is never waited for, and the warn names it.
        let why = match (root_failure, &parts.tree) {
            (Some(refused), _) => NotKilled::by(refused),
            // The tree's clause of the same warn says how.
            (None, Some(Err(_))) => NotKilled::in_words("the tree's kill failed".to_owned()),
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
        let view = crate::containment::DropView::read(caller, self.pid(), self.id, &self.proc, &self.tree);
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
            LookedAt::Front => (None, crate::elevation::front::front_named(Some(self.pid()))),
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
    /// names it ([`RootWait::Leaf`]) and blocks on nothing. `why` is why the root is not killed.
    fn begin_leaf_and_front(&mut self, why: NotKilled, parts: DropParts) -> BeginOutcome<Remains, DropWait> {
        BeginOutcome::Wait(DropWait {
            parts,
            wait: RootWait::Leaf { why },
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
    /// ([`look_at_front_after_leaf`](Self::look_at_front_after_leaf)), and worded as `why` says it
    /// was not killed, as `parts` name it. The reach is the release's, read before its first step,
    /// which may remove the leaf.
    fn look_at_front_after_releasing(
        &mut self,
        (release, reach): (Release, FrontReach),
        why: &NotKilled,
        parts: &DropParts,
    ) -> TeardownOutcome {
        release.wait();
        let look = match self.look_at_front_after_leaf(reach) {
            BeginOutcome::Done(look) => look,
            BeginOutcome::Wait(wait) => wait.settle(&self.proc),
        };
        why.word(self.proc.pid(), parts.at, parts.disposition, look)
    }

    /// The look at the root, once the leaf is gone, through
    /// [`begin_look_at_front`](OwnedChild::begin_look_at_front), which waits for it only if its place
    /// says the kill reached it. A front is never killed through [`tear_down`](OwnedChild::tear_down):
    /// that would orphan its program. How the look went is worded by [`NotKilled::word`].
    #[cfg_attr(
        not(target_os = "linux"),
        allow(unused_variables, reason = "only a Linux cgroup leaf has a subtree")
    )]
    fn look_at_front_after_leaf(&mut self, reach: FrontReach) -> BeginOutcome<FrontLook, FrontWait> {
        use crate::child::owned::teardown::Reach;

        #[cfg(target_os = "linux")]
        let subtree;
        #[cfg(target_os = "linux")]
        let reach = match reach.0 {
            Ok(read) => {
                subtree = read;
                Ok(subtree.as_ref().map(|subtree| subtree as &dyn Reach))
            }
            Err(e) => Err(e),
        };
        #[cfg(not(target_os = "linux"))]
        let reach: Result<Option<&dyn Reach>, crate::error::Error> = Ok(None);
        self.proc
            .begin_look_at_front(self.id, reach, self.policy.teardown_warn_after)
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
    /// What the tree kill skipped, unless this handle had already killed the tree.
    #[cfg(unix)]
    skipped: Option<TreeSkipped>,
    /// Who tore the child down: it names itself in the report. On Unix the root view holds it.
    #[cfg(not(unix))]
    caller: TeardownCaller,
    /// The answer of the tree's one kill ([`Tree::kill`](crate::containment::Tree::kill)), settled in
    /// it. `None`: no tree kill ran (an uncontained root, a closed front's gate).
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
    /// The teardown's one report, once the root's `torn` is known: what became of the child.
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
        let (text, tree) = left.map(|left| (left.text, left.failure)).unzip();
        report.skipped = action;
        report.tree = text;
        // The skipped kill's failure, the tree's, then the root's.
        let remains = report.fold_clause(torn).after_tree_kill(skip.into_iter().chain(tree));
        report.emit();
        remains
    }

    /// The teardown's one report, once the root's `torn` is known: what became of the child.
    #[cfg(not(unix))]
    fn finish(self, child: &mut Child, torn: TeardownOutcome) -> Remains {
        let (warn, mut remains) = torn.take_warn(self.caller);
        let mut left = Vec::new();
        let unwalked = self.unwalked.as_ref();
        if let Some(tree_left) = self.tree.and_then(|answer| child.tree.left_for_drop(answer, unwalked)) {
            left.push(tree_left.text);
            remains = remains.after_tree_kill(Some(tree_left.failure));
        }
        left.extend(warn);
        if !left.is_empty() {
            log::warn!("{}: {}", self.caller.label(), left.join("; "));
        }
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
    /// The leaf is still held: its teardown, then the look at the front, are to come. `why` is why
    /// the front was not killed.
    #[cfg(unix)]
    Leaf {
        why: NotKilled,
    },
    /// The tree's resource is being released, as an awaited teardown does it: held here until its wait
    /// completes, so a future dropped mid-await leaves it to the blocking settle, with the reach it
    /// read before its first step. `why` is why the front was not killed.
    #[cfg(all(unix, feature = "tokio"))]
    Releasing {
        released: Option<Box<(Release, FrontReach)>>,
        why: NotKilled,
    },
    /// The look at the front is under way, as an awaited teardown leaves it; `why` is why the front
    /// was not killed.
    #[cfg(all(unix, feature = "tokio"))]
    Front {
        wait: FrontWait,
        why: NotKilled,
    },
}

impl DropWait {
    /// Blocks until the root has exited and been reaped, warning once past the policy's threshold,
    /// then reports and says what became of the child.
    pub(crate) fn settle(self, child: &mut Child) -> Remains {
        let DropWait { parts, wait } = self;
        let torn = match wait {
            RootWait::Root(wait) => wait.settle(&child.proc),
            #[cfg(unix)]
            RootWait::Leaf { why } => {
                let released = child.release_tree_for_front();
                child.look_at_front_after_releasing(released, &why, &parts)
            }
            #[cfg(all(unix, feature = "tokio"))]
            RootWait::Releasing { released, why } => {
                let released = *released.expect("held until its wait completes");
                child.look_at_front_after_releasing(released, &why, &parts)
            }
            #[cfg(all(unix, feature = "tokio"))]
            RootWait::Front { wait, why } => {
                why.word(child.proc.pid(), parts.at, parts.disposition, wait.settle(&child.proc))
            }
        };
        parts.finish(child, torn)
    }
}

impl DropWait {
    /// [`settle`](Self::settle)'s wait, awaited, with no warn: the caller still holds the wait if
    /// its future is dropped, and then settles it blocking. The wait moves on as it is awaited
    /// (the leaf's teardown over, the look at the front under way), so a drop settles what is left.
    #[cfg(feature = "tokio")]
    async fn settle_async(&mut self, child: &mut Child) -> TeardownOutcome {
        #[cfg(unix)]
        if let RootWait::Leaf { why } = &self.wait {
            // Held in the wait before the first await: the reach is read before the leaf's first step,
            // which may remove it, and the leaf is kept until its wait completes.
            self.wait = RootWait::Releasing {
                why: why.clone(),
                released: Some(Box::new(child.release_tree_for_front())),
            };
        }
        #[cfg(unix)]
        if let RootWait::Releasing { released, why } = &mut self.wait {
            // The leaf is killed through and its drain awaited, so dropping it waits for nothing.
            let release = &released.as_ref().expect("held until its wait completes").0;
            release.wait_async(child.pid()).await;
            let why = std::mem::take(why);
            let (release, reach) = *released.take().expect("held until its wait completes");
            release.wait();
            match child.look_at_front_after_leaf(reach) {
                BeginOutcome::Done(look) => {
                    return why.word(child.proc.pid(), self.parts.at, self.parts.disposition, look)
                }
                BeginOutcome::Wait(wait) => self.wait = RootWait::Front { wait, why },
            }
        }
        match &self.wait {
            RootWait::Root(wait) => wait.settle_async(&mut child.proc).await,
            #[cfg(unix)]
            RootWait::Leaf { .. } | RootWait::Releasing { .. } => unreachable!("the leaf's teardown is over"),
            #[cfg(unix)]
            RootWait::Front { wait, why } => {
                let look = wait.settle_async(&mut child.proc).await;
                why.word(child.proc.pid(), self.parts.at, self.parts.disposition, look)
            }
        }
    }
}

/// A teardown whose wait is being awaited. Dropped with the wait unfinished (its future was), it
/// settles it as the drop would, blocking, with the policy's warn. While unwinding it gives the
/// child up unreaped and warns with its pid, as an [`Unreaped`]'s drop does.
#[cfg(feature = "tokio")]
struct Settling<'a> {
    child: &'a mut Child,
    wait: Option<DropWait>,
}

#[cfg(feature = "tokio")]
impl Drop for Settling<'_> {
    fn drop(&mut self) {
        if let Some(wait) = self.wait.take() {
            if std::thread::panicking() {
                log::warn!(
                    "{} was given up unreaped: its teardown was dropped while the thread is panicking",
                    crate::os_process::child_named(self.child.proc.pid())
                );
            } else {
                _ = wait.settle(self.child);
            }
        }
    }
}
