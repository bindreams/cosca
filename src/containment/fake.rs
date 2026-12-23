//! A mechanism of stated answers, for the tests of what consumes a [`Tree`](crate::containment::Tree):
//! it names no process, and answers from what the test stated. It records only which sends it was
//! asked for, which is what a consumer's row reads.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use crate::containment::dispatch::{TreeKillOutcome, Unkilled};
use crate::containment::drain_edge::DrainEdge;
#[cfg(unix)]
use crate::containment::mechanism::Release;
use crate::containment::mechanism::{Contains, KillLeftOutcome, Members};
#[cfg(unix)]
use crate::containment::tree_kill::refused_unobserved;
use crate::containment::tree_kill::Unnamed;
use crate::containment::treewalk::{Left, Listing};
use crate::containment::{Containment, Root, TerminateOutcome, TreeKill, TreeStop};
use crate::identity::{spawn_kernel, HostKernel, ProcessId, SpawnKernel};

/// The sends a [`FakeContains`] was asked for, in order: `"kill"`, `"terminate"`, `"disarm"` and
/// `"release"`.
pub(crate) type Sends = Arc<Mutex<Vec<&'static str>>>;

/// The answers of a mechanism that names a tree no process is in.
pub(crate) struct FakeContains {
    kind: Containment,
    /// Whether a kill through it reaches the child asked about ([`Contains::would_reach`]).
    #[cfg_attr(windows, allow(dead_code, reason = "only Unix asks whether a kill reaches"))]
    reaches: bool,
    /// The members its kill states it reached, for the wait over them.
    killed: Vec<ProcessId>,
    /// The members its settlement states it killed again, for the wait over them.
    killed_again: Vec<ProcessId>,
    /// The pids its kill states it reached but whose exit cannot be observed, which fail the wait.
    #[cfg(unix)]
    unobserved: Vec<u32>,
    /// Whether its kill states that its walk was not made.
    unwalked: bool,
    /// What its kill states of the root, where a row states it; else a stated answer reached no root, and a
    /// kill that leaves nothing running reached it.
    root_reach: Option<crate::containment::RootReach>,
    /// The members it states it names, and what it states it could not name or list: for a send on Windows
    /// (`Contains::member_ids`), for a grace on Unix ([`Contains::grace_members`]).
    members: StatedMembers,
    /// Windows: whether closing it ends its members ([`Contains::close_ends_members`]).
    #[cfg(windows)]
    close_ends_members: bool,
    /// What each [`send_kill`](Contains::send_kill) answers, in order, once, and the members it reached where
    /// the answer states them (else `killed`); a send past them is the kill that leaves nothing running.
    kill_answers: Mutex<VecDeque<(TreeKillOutcome, Option<Vec<ProcessId>>)>>,
    /// What each [`send_terminate`](Contains::send_terminate) answers, in order, once; a send past them
    /// is, on Windows, the answer of the stop it is given, as a job states it, and on Unix the signal that
    /// went out and found nothing wrong.
    terminate_answers: Mutex<VecDeque<TerminateOutcome>>,
    /// The members each [`send_terminate`](Contains::send_terminate) states its walk signalled, and whether that
    /// walk read the whole tree, in order, once; a send past them states no listing.
    signalled: Mutex<VecDeque<(Vec<ProcessId>, bool)>>,
    sends: Sends,
    /// The kernel its kill's wait re-opens the members through. The members it states are host
    /// processes that a test ends.
    kernel: SpawnKernel,
    /// Holds its first kill until the gate opens ([`held_at_first_kill`](FakeContains::held_at_first_kill)).
    gate: Option<KillGate>,
    /// macOS: the marker whose EOF it lends as its drain edge ([`with_marker_edge`](FakeContains::with_marker_edge)).
    #[cfg(target_os = "macos")]
    edge: Option<crate::containment::fdmarker::Marker>,
}

/// Holds a [`FakeContains`]'s first kill, after it records the send, until the test or a later kill
/// opens it. The test can wait for the first kill to be held.
#[derive(Clone, Default)]
pub(crate) struct KillGate(Arc<(Mutex<GateState>, std::sync::Condvar)>);

#[derive(Default)]
struct GateState {
    entered: bool,
    open: bool,
}

impl KillGate {
    fn lock(&self) -> std::sync::MutexGuard<'_, GateState> {
        self.0 .0.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Lets the held kill go on.
    pub(crate) fn open(&self) {
        self.lock().open = true;
        self.0 .1.notify_all();
    }

    /// Blocks until the first kill is held.
    pub(crate) fn wait_entered(&self) {
        let mut state = self.lock();
        while !state.entered {
            state = self.0 .1.wait(state).unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }

    /// The first kill is held here until the gate opens; a later kill opens it.
    fn pass(&self) {
        let mut state = self.lock();
        if state.entered {
            state.open = true;
            self.0 .1.notify_all();
            return;
        }
        state.entered = true;
        self.0 .1.notify_all();
        while !state.open {
            state = self.0 .1.wait(state).unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }
}

impl std::fmt::Debug for FakeContains {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FakeContains")
            .field("kind", &self.kind)
            .field("killed", &self.killed)
            .finish_non_exhaustive()
    }
}

/// The members a [`FakeContains`] states it names, the ones it states it cannot name, and a listing it
/// states it cannot make.
#[derive(Debug, Default)]
struct StatedMembers {
    named: Vec<ProcessId>,
    /// The detail of each member it could not name.
    unnamed: Vec<String>,
    /// The detail of a listing it cannot make.
    unlistable: Option<String>,
}

impl FakeContains {
    /// A mechanism that reports `kind`, and whose kill reaches the child asked about if `reaches`,
    /// with the sends it was asked for.
    pub(crate) fn new(kind: Containment, reaches: bool) -> (FakeContains, Sends) {
        let sends = Sends::default();
        let fake = FakeContains {
            kind,
            reaches,
            killed: Vec::new(),
            killed_again: Vec::new(),
            #[cfg(unix)]
            unobserved: Vec::new(),
            unwalked: false,
            root_reach: None,
            members: StatedMembers::default(),
            #[cfg(windows)]
            close_ends_members: false,
            kill_answers: Mutex::default(),
            terminate_answers: Mutex::default(),
            signalled: Mutex::default(),
            sends: sends.clone(),
            kernel: spawn_kernel(HostKernel),
            gate: None,
            #[cfg(target_os = "macos")]
            edge: None,
        };
        (fake, sends)
    }

    /// A mechanism whose first kill is held at `gate` ([`KillGate`]).
    pub(crate) fn held_at_first_kill(mut self, gate: KillGate) -> FakeContains {
        self.gate = Some(gate);
        self
    }

    /// macOS: a mechanism whose drain edge is `marker`'s EOF, an edge that proves no exit. A fake of
    /// kind [`FdMarker`](Containment::FdMarker), as a tree with an edge must be.
    #[cfg(target_os = "macos")]
    pub(crate) fn with_marker_edge(mut self, marker: crate::containment::fdmarker::Marker) -> FakeContains {
        debug_assert_eq!(self.kind, Containment::FdMarker, "a marker edge is a marker tree's");
        self.edge = Some(marker);
        self
    }

    /// Windows: a mechanism whose close ends its members, as an armed job's does.
    #[cfg(windows)]
    pub(crate) fn ended_by_its_close(mut self) -> FakeContains {
        self.close_ends_members = true;
        self
    }

    /// A mechanism whose successive kills ([`kill`](Contains::kill) and
    /// [`send_kill`](Contains::send_kill) alike) answer `outcomes`, reaching the members it states, as a
    /// tree whose sweeps went one way or another.
    pub(crate) fn answering_kills(self, outcomes: impl IntoIterator<Item = TreeKillOutcome>) -> FakeContains {
        *self
            .kill_answers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            outcomes.into_iter().map(|outcome| (outcome, None)).collect();
        self
    }

    /// [`answering_kills`](Self::answering_kills), each kill stating the members it reached.
    pub(crate) fn answering_kills_reaching(
        self,
        answers: impl IntoIterator<Item = (TreeKillOutcome, Vec<ProcessId>)>,
    ) -> FakeContains {
        *self
            .kill_answers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = answers
            .into_iter()
            .map(|(outcome, reached)| (outcome, Some(reached)))
            .collect();
        self
    }

    /// A mechanism whose successive [`send_terminate`](Contains::send_terminate)s answer `outcomes`, as
    /// a tree whose cooperative route went one way or another (a skipped root, say).
    #[cfg_attr(
        not(target_os = "linux"),
        allow(dead_code, reason = "only a Linux row states what the cooperative route answered")
    )]
    pub(crate) fn answering_terminates(self, outcomes: impl IntoIterator<Item = TerminateOutcome>) -> FakeContains {
        *self
            .terminate_answers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = outcomes.into_iter().collect();
        self
    }

    /// A mechanism whose successive [`send_terminate`](Contains::send_terminate)s state that they walked the
    /// tree and signalled `listings`: each the members, and whether the walk read every candidate.
    pub(crate) fn signalling(self, listings: impl IntoIterator<Item = (Vec<ProcessId>, bool)>) -> FakeContains {
        *self.signalled.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = listings.into_iter().collect();
        self
    }

    /// A mechanism whose settlement states that it killed `members` again, as a tree walk does for
    /// the members an earlier kill left.
    pub(crate) fn killing_again(mut self, members: impl IntoIterator<Item = ProcessId>) -> FakeContains {
        self.killed_again = members.into_iter().collect();
        self
    }

    /// A mechanism whose kill states that it reached `members`: it kills none of them, so a wait over
    /// them ends when the test ends them.
    pub(crate) fn reaching(mut self, members: impl IntoIterator<Item = ProcessId>) -> FakeContains {
        self.killed = members.into_iter().collect();
        self
    }

    /// A mechanism whose kill states that it reached `pid`, whose exit cannot be observed: the wait
    /// over that kill fails.
    #[cfg(unix)]
    pub(crate) fn reaching_unobserved(mut self, pid: u32) -> FakeContains {
        self.unobserved.push(pid);
        self
    }

    /// A mechanism whose kill states that its walk was not made ([`TreeKillOutcome::Unwalked`]).
    #[cfg_attr(windows, allow(dead_code, reason = "only a Unix row states an unwalked walk"))]
    pub(crate) fn unwalked(mut self) -> FakeContains {
        self.unwalked = true;
        self
    }

    /// A mechanism whose kill that leaves nothing running states that it did not reach the root, as a
    /// process group's does for a root that moved to another group.
    pub(crate) fn missing_the_root(mut self) -> FakeContains {
        self.root_reach = Some(crate::containment::RootReach::NotReached);
        self
    }

    /// A mechanism whose kill states that it cannot tell whether it reached the root, as a process
    /// group's does when its listing after the send failed.
    #[cfg(unix)]
    pub(crate) fn unsure_of_the_root(mut self) -> FakeContains {
        self.root_reach = Some(crate::containment::RootReach::Unknown);
        self
    }

    /// A mechanism that states it names `members`.
    pub(crate) fn naming(mut self, members: impl IntoIterator<Item = ProcessId>) -> FakeContains {
        self.members.named = members.into_iter().collect();
        self
    }

    /// A mechanism that states it could not name a member, for `detail`: one more of the members
    /// it lists.
    pub(crate) fn unable_to_name(mut self, detail: &str) -> FakeContains {
        self.members.unnamed.push(detail.to_owned());
        self
    }

    /// A mechanism that states its listing cannot be made, for `detail`.
    pub(crate) fn unable_to_list(mut self, detail: &str) -> FakeContains {
        self.members.unlistable = Some(detail.to_owned());
        self
    }

    /// What it states it names ([`naming`](Self::naming), [`unable_to_name`](Self::unable_to_name),
    /// [`unable_to_list`](Self::unable_to_list)).
    fn stated_members(&self) -> Result<Members, crate::error::Error> {
        let unassessable = |detail: &String| crate::error::Error::Unassessable {
            detail: detail.clone(),
            source: None,
        };
        match &self.members.unlistable {
            Some(detail) => Err(unassessable(detail)),
            None => Ok(Members {
                named: self.members.named.clone(),
                unnamed: self
                    .members
                    .unnamed
                    .iter()
                    .map(|detail| Unnamed::nameless(unassessable(detail)))
                    .collect(),
            }),
        }
    }

    fn record(&self, send: &'static str) {
        self.sends
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(send);
    }
}

impl Contains for FakeContains {
    /// The kill that [`kill`](Self::kill) is.
    fn send_kill(&self, root: Option<&dyn Root>) -> TreeKill<'_> {
        self.kill(root)
    }

    /// The next answer [`answering_kills`](FakeContains::answering_kills) stated, which reached no root,
    /// else a kill that leaves nothing running, the root included; either reaches the root as a row
    /// states it ([`missing_the_root`](FakeContains::missing_the_root), `unsure_of_the_root`). Either
    /// states the members it reached.
    fn kill(&self, _root: Option<&dyn Root>) -> TreeKill<'_> {
        self.record("kill");
        if let Some(gate) = &self.gate {
            gate.pass();
        }
        let stated = self
            .kill_answers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pop_front();
        if let Some((answer, reached)) = stated {
            return TreeKill::of(answer, &*self.kernel)
                .reaching(reached.unwrap_or_else(|| self.killed.clone()))
                .root_reach(self.root_reach.unwrap_or_default());
        }
        if self.unwalked {
            let error = crate::error::Error::Unassessable {
                detail: "the process table could not be read".into(),
                source: None,
            };
            return TreeKill::of(TreeKillOutcome::Unwalked(error), &*self.kernel);
        }
        let kill = TreeKill::of(TreeKillOutcome::Ran(Ok(())), &*self.kernel)
            .reaching(self.killed.iter().copied())
            .root_reach(self.root_reach.unwrap_or(crate::containment::RootReach::Reached));
        #[cfg(unix)]
        let kill = self
            .unobserved
            .iter()
            .fold(kill, |kill, &pid| kill.unobserved(refused_unobserved(pid)));
        kill
    }

    fn kill_left(&self, result: Result<(), Unkilled>, _left: Vec<Left>) -> KillLeftOutcome {
        KillLeftOutcome {
            result,
            left: Vec::new(),
            killed: self.killed_again.clone(),
        }
    }

    fn send_terminate(
        &self,
        _pid: u32,
        _root: Option<&dyn Root>,
        how: TreeStop,
    ) -> (TerminateOutcome, Option<Listing>) {
        self.record("terminate");
        let stated = self
            .terminate_answers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pop_front();
        let sent = stated.unwrap_or_else(|| {
            let earlier = Some(how.earlier());
            #[cfg(windows)]
            return TerminateOutcome::of(how.into_sent(), earlier);
            // Unix: a `TreeStop` carries no answer of its own, so the signal went out.
            #[cfg(unix)]
            TerminateOutcome::Sent {
                result: Ok(()),
                earlier,
            }
        });
        let signalled = self
            .signalled
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pop_front();
        let listing = signalled.map(|(members, complete)| Listing {
            members,
            complete,
            unread: Vec::new(),
        });
        (sent, listing)
    }

    #[cfg(windows)]
    fn member_ids(&self, _root: u32) -> Result<Members, crate::error::Error> {
        self.stated_members()
    }

    #[cfg(unix)]
    fn grace_members(&self) -> Result<Members, crate::error::Error> {
        self.stated_members()
    }

    /// None, unless [`with_marker_edge`](FakeContains::with_marker_edge) lent one (macOS).
    fn drain_edge(&self) -> Option<DrainEdge<'_>> {
        #[cfg(target_os = "macos")]
        return self.edge.as_ref().map(DrainEdge::Marker);
        #[cfg(not(target_os = "macos"))]
        None
    }

    fn kernel(&self) -> &dyn crate::identity::Kernel {
        &*self.kernel
    }

    fn kind(&self) -> Containment {
        self.kind
    }

    fn disarm(&self) -> std::io::Result<()> {
        self.record("disarm");
        Ok(())
    }

    #[cfg(windows)]
    fn close_ends_members(&self) -> bool {
        self.close_ends_members
    }

    #[cfg(unix)]
    fn subject(&self) -> String {
        format!("{:?}", self.kind)
    }

    #[cfg(unix)]
    fn would_reach(&self, _pid: u32, _pidfd: Option<std::os::fd::BorrowedFd<'_>>) -> Result<bool, crate::error::Error> {
        Ok(self.reaches)
    }

    #[cfg(unix)]
    fn reached(&self, _child: &crate::child::owned::OwnedChild) -> Result<bool, crate::error::Error> {
        Ok(self.reaches)
    }

    #[cfg(unix)]
    fn release(self) -> (Release, Option<FakeContains>) {
        self.record("release");
        (Release::nothing(), Some(self))
    }

    #[cfg(all(feature = "tokio", target_os = "linux"))]
    fn awaitable_release(&self) -> Option<crate::containment::mechanism::AwaitableRelease<'_>> {
        None
    }
}
