//! A mechanism of stated answers, for the tests of what consumes a [`Tree`](crate::containment::Tree):
//! it names no process, and answers from what the test stated. It records only which sends it was
//! asked for, which is what a consumer's row reads.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use crate::containment::dispatch::{TreeKillOutcome, Unkilled};
use crate::containment::drain_edge::DrainEdge;
#[cfg(windows)]
use crate::containment::mechanism::Members;
#[cfg(unix)]
use crate::containment::mechanism::Release;
use crate::containment::mechanism::{Contains, KillLeftOutcome};
#[cfg(unix)]
use crate::containment::tree_kill::refused_unobserved;
use crate::containment::tree_kill::{Listed, Placing, Unnamed};
use crate::containment::treewalk::{Left, Sighting};
use crate::containment::{Containment, MemberName, Root, TerminateOutcome, TreeKill, TreeStop};
use crate::identity::{spawn_kernel, HostKernel, ProcessId, SpawnKernel};
use crate::os_process::ExitFacts;
#[cfg(windows)]
use crate::test_child::over_fake::live_member;

/// The sends a [`FakeContains`] was asked for, in order: `"kill"`, `"terminate"`, `"disarm"` and
/// `"release"`; and `"place"`, which sends nothing.
pub(crate) type Sends = Arc<Mutex<Vec<&'static str>>>;

/// The answers of a mechanism that names a tree no process is in.
pub(crate) struct FakeContains {
    kind: Containment,
    /// Whether a kill through it reaches the child asked about ([`Contains::would_reach`]).
    #[cfg_attr(windows, allow(dead_code, reason = "only Unix asks whether a kill reaches"))]
    reaches: bool,
    /// The members its kill states it reached, for the wait over them.
    killed: Vec<MemberName>,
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
    /// Windows: the members it states it names, and what it states it could not name or list
    /// ([`Contains::member_ids`]).
    #[cfg(windows)]
    members: StatedMembers,
    /// Windows: whether closing it ends its members ([`Contains::close_ends_members`]).
    #[cfg(windows)]
    close_ends_members: bool,
    /// What each [`send_kill`](Contains::send_kill) answers, in order, once, and the members it reached where
    /// the answer states them (else `killed`); a send past them is the kill that leaves nothing running.
    kill_answers: Mutex<VecDeque<(TreeKillOutcome, Option<Vec<MemberName>>)>>,
    /// What its first kill states it could not observe ([`leaving`](FakeContains::leaving)).
    left: Mutex<Vec<Unnamed>>,
    /// What each [`place`](Contains::place) answers, in order, once ([`placing`](FakeContains::placing)).
    placings: Mutex<VecDeque<StatedPlacing>>,
    /// What each [`send_terminate`](Contains::send_terminate) answers, in order, once; a send past them
    /// is, on Windows, the answer of the stop it is given, as a job states it, and on Unix the signal that
    /// went out and found nothing wrong.
    terminate_answers: Mutex<VecDeque<TerminateOutcome>>,
    /// What each [`send_terminate`](Contains::send_terminate) saw of the tree, in order, once; a send past them
    /// saw nothing.
    sightings: Mutex<VecDeque<Sighting>>,
    /// The members the walk of each of `kill_answers` tried, in order, once; an answer past them tried none.
    handled: Mutex<VecDeque<Vec<ProcessId>>>,
    sends: Sends,
    /// The root's record its [`kill_left`](Contains::kill_left) writes
    /// ([`ending_the_root_at_kill_left`](FakeContains::ending_the_root_at_kill_left)).
    root_ends_at_kill_left: Option<Arc<ExitFacts>>,
    /// The kernel its kill's wait re-opens the members through. The members it states are host
    /// processes that a test ends.
    kernel: SpawnKernel,
    /// Holds its first send of this name until the gate opens
    /// ([`held_at_first_kill`](FakeContains::held_at_first_kill),
    /// [`held_at_first_terminate`](FakeContains::held_at_first_terminate)).
    gate: Option<(&'static str, SendGate)>,
    /// What it lends its drain edge from ([`with_edge`](FakeContains::with_edge)).
    edge: Option<EdgeOwner>,
}

/// What happens while a placing is made, and what it answers.
type StatedPlacing = (Box<dyn FnOnce() + Send>, Placing);

/// What this platform's drain edge watches, and the kind of the tree that has it.
#[cfg(target_os = "linux")]
pub(crate) type EdgeOwner = crate::containment::cgroup::CgroupLeaf;
#[cfg(target_os = "linux")]
pub(crate) const EDGE_KIND: Containment = Containment::CgroupV2;
#[cfg(windows)]
pub(crate) type EdgeOwner = crate::containment::windows::JobHandle;
#[cfg(windows)]
pub(crate) const EDGE_KIND: Containment = Containment::JobObject;
#[cfg(target_os = "macos")]
pub(crate) type EdgeOwner = crate::containment::fdmarker::Marker;
#[cfg(target_os = "macos")]
pub(crate) const EDGE_KIND: Containment = Containment::FdMarker;

/// The drain edge that watches `owner`.
pub(crate) fn edge_of(owner: &EdgeOwner) -> DrainEdge<'_> {
    #[cfg(target_os = "linux")]
    return DrainEdge::Cgroup(owner);
    #[cfg(windows)]
    return DrainEdge::Job(owner);
    #[cfg(target_os = "macos")]
    return DrainEdge::Marker(owner);
}

/// What lends a drain edge that reads "empty", over no process, and what must outlive it.
#[cfg(target_os = "linux")]
pub(crate) fn drained_edge() -> (crate::containment::cgroup::test_support::FakeLeaf, EdgeOwner) {
    use crate::containment::cgroup::test_support::{entered_leaf_at, FakeLeaf};

    let files = FakeLeaf::new("cosca-drained-edge", false);
    let leaf = entered_leaf_at(files.leaf.clone());
    // Its drop writes no kill.
    leaf.disarm();
    (files, leaf)
}

#[cfg(windows)]
pub(crate) fn drained_edge() -> ((), EdgeOwner) {
    ((), EdgeOwner::create_empty_for_test())
}

#[cfg(target_os = "macos")]
pub(crate) fn drained_edge() -> ((), EdgeOwner) {
    use crate::containment::fdmarker::fdmarker_tests::{inert_root, marker_without_holders};

    // The marker's pipe is made under the spawn lock, as every install is.
    let _serialize = crate::spawn_lock();
    let kernel = crate::identity::spawn_kernel(crate::identity::HostKernel);
    ((), marker_without_holders(inert_root(), None, kernel))
}

/// What lends a drain edge that reads "not empty", what must outlive it, and what empties it.
#[cfg(target_os = "linux")]
pub(crate) fn undrained_edge() -> (
    crate::containment::cgroup::test_support::FakeLeaf,
    EdgeOwner,
    impl FnOnce() + 'static,
) {
    use crate::containment::cgroup::test_support::{entered_leaf_at, FakeLeaf};

    let files = FakeLeaf::new("cosca-undrained-edge", true);
    let leaf = entered_leaf_at(files.leaf.clone());
    // Its drop writes no kill.
    leaf.disarm();
    let events = files.events.clone();
    (files, leaf, move || FakeLeaf::set_populated(&events, false))
}

#[cfg(windows)]
pub(crate) fn undrained_edge() -> (crate::Child, EdgeOwner, impl FnOnce() + 'static) {
    use std::os::windows::io::{AsHandle as _, AsRawHandle as _};

    let (late, writer, _) = live_member();
    let job = EdgeOwner::create_empty_for_test();
    job.assign_for_test(late.as_handle().as_raw_handle())
        .expect("assign a process to the job");
    (late, job, move || drop(writer))
}

/// Holds a [`FakeContains`]'s first send of one name, after it records the send, until the test or a later
/// send of that name opens it. The test can wait for the first send to be held.
#[derive(Clone, Default)]
pub(crate) struct SendGate(Arc<(Mutex<GateState>, std::sync::Condvar)>);

#[derive(Default)]
struct GateState {
    entered: bool,
    open: bool,
}

impl SendGate {
    fn lock(&self) -> std::sync::MutexGuard<'_, GateState> {
        self.0 .0.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Lets the held send go on.
    pub(crate) fn open(&self) {
        self.lock().open = true;
        self.0 .1.notify_all();
    }

    /// Blocks until the first send is held.
    pub(crate) fn wait_entered(&self) {
        let mut state = self.lock();
        while !state.entered {
            state = self.0 .1.wait(state).unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }

    /// The first send is held here until the gate opens; a later one opens it.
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
#[cfg(windows)]
#[derive(Debug, Default)]
struct StatedMembers {
    named: Vec<ProcessId>,
    /// The detail of each member it could not name.
    unnamed: Vec<String>,
    /// Whether it states that its walk met a process it could not read.
    unread: bool,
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
            #[cfg(windows)]
            members: StatedMembers::default(),
            #[cfg(windows)]
            close_ends_members: false,
            kill_answers: Mutex::default(),
            left: Mutex::default(),
            placings: Mutex::default(),
            terminate_answers: Mutex::default(),
            sightings: Mutex::default(),
            handled: Mutex::default(),
            root_ends_at_kill_left: None,
            sends: sends.clone(),
            kernel: spawn_kernel(HostKernel),
            gate: None,
            edge: None,
        };
        (fake, sends)
    }

    /// A mechanism whose first kill is held at `gate` ([`SendGate`]).
    pub(crate) fn held_at_first_kill(mut self, gate: SendGate) -> FakeContains {
        self.gate = Some(("kill", gate));
        self
    }

    /// A mechanism whose first [`send_terminate`](Contains::send_terminate) is held at `gate` ([`SendGate`]).
    pub(crate) fn held_at_first_terminate(mut self, gate: SendGate) -> FakeContains {
        self.gate = Some(("terminate", gate));
        self
    }

    /// A mechanism whose successive [`send_terminate`](Contains::send_terminate)s saw `sightings`, as a tree
    /// walk's list the tree.
    #[cfg(unix)]
    pub(crate) fn seeing(self, sightings: impl IntoIterator<Item = Sighting>) -> FakeContains {
        *self.sightings.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = sightings.into_iter().collect();
        self
    }

    /// A mechanism whose successive stated kills ([`answering_kills`](Self::answering_kills)) each made a walk
    /// that tried these members ([`TreeKill::handling`]).
    #[cfg(unix)]
    pub(crate) fn handling(self, handled: impl IntoIterator<Item = Vec<ProcessId>>) -> FakeContains {
        *self.handled.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = handled.into_iter().collect();
        self
    }

    /// A mechanism whose drain edge is `owner`'s: what it reads is the test's to state. A fake of kind
    /// [`EDGE_KIND`], as a tree with that edge must be.
    pub(crate) fn with_edge(mut self, owner: EdgeOwner) -> FakeContains {
        debug_assert_eq!(self.kind, EDGE_KIND, "the edge is of another kind of tree");
        self.edge = Some(owner);
        self
    }

    /// A mechanism whose kill's wait re-opens the members through `kernel`.
    pub(crate) fn through(mut self, kernel: SpawnKernel) -> FakeContains {
        self.kernel = kernel;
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
        answers: impl IntoIterator<Item = (TreeKillOutcome, Vec<impl Into<MemberName>>)>,
    ) -> FakeContains {
        *self
            .kill_answers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = answers
            .into_iter()
            .map(|(outcome, reached)| (outcome, Some(reached.into_iter().map(Into::into).collect())))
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

    /// A mechanism whose settlement states that it killed `members` again, as a tree walk does for
    /// the members an earlier kill left.
    pub(crate) fn killing_again(mut self, members: impl IntoIterator<Item = ProcessId>) -> FakeContains {
        self.killed_again = members.into_iter().collect();
        self
    }

    /// A mechanism whose root's exit is recorded in `record` as certain while a settlement kills the held members.
    pub(crate) fn ending_the_root_at_kill_left(mut self, record: Arc<ExitFacts>) -> FakeContains {
        self.root_ends_at_kill_left = Some(record);
        self
    }

    /// A mechanism whose kill states that it reached `members`: it kills none of them, so a wait over
    /// them ends when the test ends them.
    pub(crate) fn reaching(mut self, members: impl IntoIterator<Item = impl Into<MemberName>>) -> FakeContains {
        self.killed = members.into_iter().map(Into::into).collect();
        self
    }

    /// A mechanism whose kill states that it reached `pid`, whose exit cannot be observed: the wait
    /// over that kill fails.
    #[cfg(unix)]
    pub(crate) fn reaching_unobserved(mut self, pid: u32) -> FakeContains {
        self.unobserved.push(pid);
        self
    }

    /// A mechanism whose first kill lands and states that it could not observe `unnamed`.
    pub(crate) fn leaving(self, unnamed: Unnamed) -> FakeContains {
        self.left
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(unnamed);
        self
    }

    /// A mechanism whose next [`place`](Contains::place) with no answer yet answers `answer`, after `meanwhile` ran:
    /// what another call does to the tree while this one places.
    pub(crate) fn placing(self, meanwhile: impl FnOnce() + Send + 'static, answer: Placing) -> FakeContains {
        self.placings
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push_back((Box::new(meanwhile), answer));
        self
    }

    /// A mechanism whose kill states that its walk was not made ([`TreeKillOutcome::Unwalked`]).
    pub(crate) fn unwalked(mut self) -> FakeContains {
        self.unwalked = true;
        self
    }

    /// A mechanism whose kill states that it reached the root, whatever it answers, as a tree walk's does for
    /// a root it saw running and killed.
    pub(crate) fn reaching_the_root(mut self) -> FakeContains {
        self.root_reach = Some(crate::containment::RootReach::Reached);
        self
    }

    /// A mechanism whose kill states that it found the root ended, as a macOS marker's does for a holder that was
    /// reaped before its send.
    #[cfg(unix)]
    pub(crate) fn finding_the_root_ended(mut self) -> FakeContains {
        self.root_reach = Some(crate::containment::RootReach::Ended);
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
    pub(crate) fn unsure_of_the_root(mut self) -> FakeContains {
        self.root_reach = Some(crate::containment::RootReach::Unknown);
        self
    }

    /// A mechanism whose kill states that its own send to the root failed, as a macOS marker's does for a holder
    /// that refuses it.
    #[cfg(unix)]
    pub(crate) fn failing_the_roots_send(mut self) -> FakeContains {
        self.root_reach = Some(crate::containment::RootReach::SendFailed);
        self
    }

    /// Windows: a mechanism that states it names `members`.
    #[cfg(windows)]
    pub(crate) fn naming(mut self, members: impl IntoIterator<Item = ProcessId>) -> FakeContains {
        self.members.named = members.into_iter().collect();
        self
    }

    /// Windows: a mechanism that states it could not name a member, for `detail`: one more of the members
    /// it lists.
    #[cfg(windows)]
    pub(crate) fn unable_to_name(mut self, detail: &str) -> FakeContains {
        self.members.unnamed.push(detail.to_owned());
        self
    }

    /// Windows: a mechanism that states its walk met a process it could not read.
    #[cfg(windows)]
    pub(crate) fn with_a_process_unread(mut self) -> FakeContains {
        self.members.unread = true;
        self
    }

    /// Windows: a mechanism that states its listing cannot be made, for `detail`.
    #[cfg(windows)]
    pub(crate) fn unable_to_list(mut self, detail: &str) -> FakeContains {
        self.members.unlistable = Some(detail.to_owned());
        self
    }

    /// Records `send`, then holds it where a row states so.
    fn record(&self, send: &'static str) {
        self.sends
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(send);
        if let Some((held, gate)) = &self.gate {
            if *held == send {
                gate.pass();
            }
        }
    }
}

impl Contains for FakeContains {
    /// The kill that [`kill`](Self::kill) is.
    fn send_kill(&self, root: Option<&dyn Root>) -> TreeKill<'_> {
        self.kill(root)
    }

    /// The next answer [`answering_kills`](FakeContains::answering_kills) stated, which reached no root,
    /// else a kill that leaves nothing running, the root included; either reaches the root as a row
    /// states it ([`reaching_the_root`](FakeContains::reaching_the_root),
    /// [`missing_the_root`](FakeContains::missing_the_root), `unsure_of_the_root`,
    /// `finding_the_root_ended`, `failing_the_roots_send`). Either states the members it reached.
    fn kill(&self, _root: Option<&dyn Root>) -> TreeKill<'_> {
        self.record("kill");
        let stated = self
            .kill_answers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pop_front();
        if let Some((answer, reached)) = stated {
            let handled = self
                .handled
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .pop_front();
            return TreeKill::of(answer, &*self.kernel)
                .handling(handled.unwrap_or_default())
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
            .root_reach(self.root_reach.unwrap_or(crate::containment::RootReach::Reached))
            .missing(std::mem::take(
                &mut *self.left.lock().unwrap_or_else(std::sync::PoisonError::into_inner),
            ));
        #[cfg(unix)]
        let kill = self
            .unobserved
            .iter()
            .fold(kill, |kill, &pid| kill.unobserved(refused_unobserved(pid)));
        kill
    }

    /// The next answer [`placing`](FakeContains::placing) stated, whatever it is asked to place.
    fn place(&self, _members: Vec<Listed>, _root: Option<&dyn Root>) -> Placing {
        self.record("place");
        let stated = self
            .placings
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pop_front();
        let (meanwhile, answer) = stated.expect("the test states every placing");
        meanwhile();
        answer
    }

    fn kill_left(&self, result: Result<(), Unkilled>, _left: Vec<Left>) -> KillLeftOutcome {
        if let Some(record) = &self.root_ends_at_kill_left {
            record.record_certain();
        }
        KillLeftOutcome {
            result,
            left: Vec::new(),
            killed: self.killed_again.clone(),
        }
    }

    fn send_terminate(&self, _pid: u32, _root: Option<&dyn Root>, how: TreeStop) -> (TerminateOutcome, Sighting) {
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
        let sighting = self
            .sightings
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pop_front();
        (sent, sighting.unwrap_or(Sighting::Nothing))
    }

    fn stop_walks(&self) -> bool {
        cfg!(unix) && self.kind == Containment::TreeWalk
    }

    /// What it states it names ([`naming`](FakeContains::naming), [`unable_to_name`](FakeContains::unable_to_name),
    /// [`unable_to_list`](FakeContains::unable_to_list)), whatever the root.
    #[cfg(windows)]
    fn member_ids(&self, _root: u32) -> Result<Members, crate::error::Error> {
        let unassessable = |detail: &String| crate::error::Error::Unassessable {
            detail: detail.clone(),
            source: None,
        };
        match &self.members.unlistable {
            Some(detail) => Err(unassessable(detail)),
            None => Ok(Members {
                named: self.members.named.clone(),
                unnamed: self.members.unnamed.iter().map(unassessable).collect(),
                unread: self.members.unread,
            }),
        }
    }

    /// None, unless [`with_edge`](FakeContains::with_edge) lent one.
    fn drain_edge(&self) -> Option<DrainEdge<'_>> {
        self.edge.as_ref().map(edge_of)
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
