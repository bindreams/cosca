//! The wait over a tree kill: its members re-opened by identity, the root through its owner's handle,
//! and nothing waited for by a call that only sends. Every row drives a `Child` over a mechanism and a
//! root of stated answers, with live held children as the members the mechanism states it reached; a
//! member's exit is ended by the wait's own blocking call, so no row depends on timing.

use std::cell::Cell;
use std::rc::Rc;

use crate::containment::dispatch::{Swept, TreeKillOutcome};
use crate::containment::fake::FakeContains;
use crate::containment::tree_kill::refused_unobserved;
use crate::containment::{Containment, KillWait, Mechanism, Tree, TreeKill};
use crate::error::Error;
use crate::identity::{HostKernel, Liveness};
#[cfg(target_os = "linux")]
use crate::os_process::child::{Foreign, PeekOutcome};
use crate::os_process::fake::{Answer, FakeProcess};
#[cfg(feature = "tokio")]
use crate::test_child::over_fake::tokio_child_reaching;
use crate::test_child::over_fake::{child_over, child_reaching, child_with, live_member, root_looking};
#[cfg(target_os = "linux")]
use crate::test_groups::{cgroup, Group};

/// The pid a row gives the fake root, which has no process to read one from.
const ROOT_PID: u32 = 4242;

/// `kill_tree` returns once every member its kill reached has exited. The member is alive when the
/// wait looks at it, so the wait blocks on it, and the test ends it there: a `kill_tree` that
/// returns without waiting never blocks, and the member is not ended.
///
/// Mutant: `Child::kill_tree` takes the answer and drops the wait.
#[skuld::test]
fn a_kill_tree_waits_for_each_member_its_kill_reached() {
    let (member, writer, id) = live_member();
    let root = root_looking([Answer::Exited]);
    let child = child_reaching(&root, &[id]);

    let writer = Cell::new(Some(writer));
    let ended = Rc::new(Cell::new(false));
    let _blocking = crate::wait::block_probe::on_blocking({
        let ended = ended.clone();
        move || {
            drop(writer.take());
            ended.set(true);
        }
    });
    child.kill_tree().expect("every member exited");

    assert!(
        ended.get(),
        "kill_tree returned without blocking on a member that was running"
    );
    assert_eq!(
        id.is_alive(),
        Liveness::Dead,
        "the member has exited when kill_tree returns"
    );
    _ = member.wait();
}

/// A call that only sends does not look at a member or at the root, and returns while the member it
/// reached runs: the root states no look, so one would panic.
///
/// Mutant: `send_kill_tree` waits.
#[skuld::test]
fn a_send_only_kill_tree_waits_for_nothing() {
    let (member, writer, id) = live_member();
    let root = root_looking([]);
    let child = child_reaching(&root, &[id]);

    // A call that waited would block on the member, and this ends it there, so a mutant fails by
    // assertion instead of hanging.
    let writer = Rc::new(Cell::new(Some(writer)));
    let blocked = Rc::new(Cell::new(false));
    let _blocking = crate::wait::block_probe::on_blocking({
        let (writer, blocked) = (writer.clone(), blocked.clone());
        move || {
            blocked.set(true);
            drop(writer.take());
        }
    });
    child.send_kill_tree().expect("the kill was sent");

    assert!(!blocked.get(), "the call waited for a member");
    assert_eq!(
        id.is_alive(),
        Liveness::Alive,
        "the fake killed nothing, and the member runs"
    );
    assert_eq!(root.looks(), 0, "the call looked at the root");
    drop(writer.take());
    _ = member.wait();
}

/// A kill given no handle on its root looks at a root that it left once more: one that has exited by then is not left,
/// and had ended, and the members left stay. One that runs stays left. A kill that left no root looks at nothing.
///
/// Mutants: the root stays left though it has exited; the members left go with it; a root that runs is cleared; the look
/// is made with no root left.
#[skuld::test]
fn a_root_that_a_kill_left_and_that_has_exited_is_not_left() {
    use crate::containment::dispatch::Unkilled;
    use crate::containment::RootReach;

    let failed = |pid| Error::MemberNotKilled {
        pid,
        source: std::sync::Arc::new(Error::Io(std::io::Error::other("refused"))),
    };
    for (root, member, exited) in [false, true]
        .into_iter()
        .flat_map(|root| [(root, false), (root, true)])
        .flat_map(|(root, member)| [(root, member, false), (root, member, true)])
    {
        let row = format!("a root left: {root}, a member left: {member}, the root has exited: {exited}");
        let ran = if root || member {
            Err(Unkilled {
                members: member.then(|| failed(7).into()).into_iter().collect(),
                root: root.then(|| Box::new(failed(ROOT_PID))),
                process_unread: false,
            })
        } else {
            Ok(())
        };
        let looks = Cell::new(0);

        let (report, wait) = TreeKill::of(TreeKillOutcome::Ran(ran), &HostKernel)
            .root_reach(RootReach::SendFailed)
            .looking_at_the_root(|| {
                looks.set(looks.get() + 1);
                exited
            })
            .split();

        assert_eq!(looks.get(), u32::from(root), "{row}");
        let reach = if root && exited {
            RootReach::Ended
        } else {
            RootReach::SendFailed
        };
        assert_eq!(wait.root_reach(), reach, "{row}");
        let TreeKillOutcome::Ran(answer) = report.outcome else {
            panic!("{row}: {report:?}");
        };
        let left = match &answer {
            Ok(()) => (false, 0),
            Err(left) => (left.root.is_some(), left.members.len()),
        };
        assert_eq!(left, (root && !exited, usize::from(member)), "{row}: {answer:?}");
        assert_eq!(answer.is_ok(), left == (false, 0), "{row}: {answer:?}");
    }
}

/// The root is waited for, through its owner's handle, once its kill landed.
///
/// Mutant: the root is not waited for; it is waited for when its kill was refused.
#[skuld::test]
fn a_kill_tree_waits_for_the_root_once_its_kill_landed() {
    let root = root_looking([Answer::Running, Answer::Exited]);
    let child = child_reaching(&root, &[]);

    child.kill_tree().expect("the root exited");

    assert_eq!(root.looks(), 2, "the wait looked at the root until it had exited");
}

/// A root whose kill was refused is not waited for: the call returns the refusal. The kill is a walk
/// that found no root, so the root is killed through its handle, which refuses. The root states no
/// look, so one would panic.
///
/// Mutant: the root is waited for whether or not its kill landed.
#[skuld::test]
fn a_kill_tree_does_not_wait_for_a_root_whose_kill_was_refused() {
    let root = root_looking([]).signals([Err(std::io::Error::other("refused"))]);
    let (fake, _) = FakeContains::new(Containment::TreeWalk, false);
    let child = crate::test_child::over_fake::child_with(
        &root,
        fake.answering_kills([TreeKillOutcome::NoRoot(crate::test_child::over_fake::ABSENT_PID, None)]),
    );

    child.kill_tree().expect_err("the root's kill was refused");

    assert_eq!(root.looks(), 0, "the call waited for a root it could not kill");
}

/// A member whose exit cannot be observed does not end the wait early: the members after it are waited
/// for, and the error names it.
///
/// Mutant: the wait returns the first member's error without waiting for the rest.
#[skuld::test]
fn a_member_whose_exit_cannot_be_observed_is_named_once_the_rest_are_waited_for() {
    let (member, writer, id) = live_member();
    let why = refused_unobserved(4242);
    let (_, wait) = TreeKill::of(TreeKillOutcome::Ran(Ok(())), &HostKernel)
        .unobserved(why)
        .reaching([id])
        .split();

    let writer = Cell::new(Some(writer));
    let ended = Rc::new(Cell::new(false));
    let _blocking = crate::wait::block_probe::on_blocking({
        let ended = ended.clone();
        move || {
            drop(writer.take());
            ended.set(true);
        }
    });
    let err = wait.wait(None).expect_err("a member's exit cannot be observed");

    assert!(ended.get(), "the wait returned before it waited for the live member");
    assert!(
        err.to_string()
            .contains("pid 4242 was killed, but its exit cannot be observed"),
        "the error names the member: {err}"
    );
    _ = member.wait();
}

/// A member that is gone has exited: it is neither waited for nor an error.
///
/// Mutant: a member that cannot be opened is an error.
#[skuld::test]
fn a_member_that_is_gone_has_exited() {
    let (member, writer, id) = live_member();
    drop(writer);
    member.wait().expect("the member exits when its stdin closes");
    drop(member);

    let (_, wait) = TreeKill::of(TreeKillOutcome::Ran(Ok(())), &HostKernel)
        .reaching([id])
        .split();
    wait.wait(None).expect("a member that is gone has exited");
}

/// A member whose open fails is not an exit: the wait goes on to the rest and names every member it could
/// not observe, and one reached twice is named once.
///
/// Mutant: a failed open counts as an exit; the wait stops at the first failure; a member reached twice
/// is waited for twice.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_failed_open_is_not_an_exit() {
    use crate::identity::FakeKernel;

    let (first, first_writer, first_id) = live_member();
    let (second, second_writer, second_id) = live_member();
    let kernel = FakeKernel::over(&HostKernel)
        .on_pidfd_open(first_id.pid(), Err(rustix::io::Errno::MFILE))
        .on_pidfd_open(second_id.pid(), Err(rustix::io::Errno::MFILE));

    let (_, wait) = TreeKill::of(TreeKillOutcome::Ran(Ok(())), &kernel)
        .reaching([first_id, second_id, first_id])
        .split();
    let err = wait.wait(None).expect_err("neither member can be opened");

    let said = crate::error::said(&err);
    assert!(said.contains(&format!("pid {} was killed", first_id.pid())), "{said}");
    assert!(said.contains(&format!("pid {} was killed", second_id.pid())), "{said}");
    // The first member's error stands, with the second below it as a peer: each is named once.
    let Error::Unassessable {
        source: Some(source), ..
    } = &err
    else {
        panic!("{err:?}");
    };
    let Error::Several(members) = &**source else {
        panic!("expected Several, got {source:?}");
    };
    assert_eq!(
        members.iter().len(),
        2,
        "its own cause and the second member's error: {members:?}"
    );
    assert_eq!(
        said.matches(&format!("pid {} was killed", first_id.pid())).count(),
        1,
        "{said}"
    );
    assert_eq!(
        said.matches(&format!("pid {} was killed", second_id.pid())).count(),
        1,
        "{said}"
    );
    drop((first_writer, second_writer));
    _ = (first.wait(), second.wait());
}

/// `Swept::wait` still waits for the root its kill ended when a member's exit cannot be observed: the
/// root is looked at once, and the member's error is the answer.
///
/// Mutant: a wait error ends the wait before the root.
#[skuld::test]
fn a_wait_error_still_waits_for_the_killed_root() {
    let root = root_looking([Answer::Exited]);
    let (_, wait) = TreeKill::of(TreeKillOutcome::Ran(Ok(())), &HostKernel)
        .unobserved(refused_unobserved(4242))
        .split();

    let failure = Swept::new("kill_tree", Ok(()), wait.with_root(&root, ROOT_PID, None, true))
        .wait(None)
        .expect_err("a member's exit cannot be observed");

    assert_eq!(root.looks(), 1, "the root was waited for: {failure:?}");
    assert_eq!(format!("{failure:?}"), format!("{:?}", refused_unobserved(4242)));
}

/// The root's state is the mechanism's record of its own kill, set by `root_reach` to what it is
/// told, and a caller that gives the root's handle for a kill that did not land does not
/// overwrite it. A kill that landed is waited for through the handle.
///
/// Mutant: `with_root(.., false)` resets the state; or `root_reach(NotReached)` leaves an earlier `Reached`.
#[skuld::test]
fn the_roots_state_is_set_by_root_reach_and_kept_by_with_root() {
    use crate::containment::RootReach;
    let root = root_looking([Answer::Exited]);
    let killed = |reach| {
        TreeKill::of(TreeKillOutcome::Ran(Ok(())), &HostKernel)
            .root_reach(reach)
            .split()
            .1
    };

    assert_eq!(
        killed(RootReach::Reached).root_reach(),
        RootReach::Reached,
        "a walk that killed the root says so"
    );
    assert_eq!(
        killed(RootReach::NotReached).root_reach(),
        RootReach::NotReached,
        "a walk that did not says so"
    );
    assert_eq!(
        TreeKill::of(TreeKillOutcome::Ran(Ok(())), &HostKernel)
            .root_reach(RootReach::Reached)
            .root_reach(RootReach::NotReached)
            .split()
            .1
            .root_reach(),
        RootReach::NotReached,
        "the last answer is the state"
    );
    assert_eq!(
        killed(RootReach::Reached)
            .with_root(&root, ROOT_PID, None, false)
            .root_reach(),
        RootReach::Reached,
        "a kill that did not land through the handle keeps what the walk recorded"
    );
    assert!(
        killed(RootReach::Reached)
            .with_root(&root, ROOT_PID, None, true)
            .waits_for_root(),
        "a kill that landed is waited for through the handle"
    );
    assert!(
        !killed(RootReach::NotReached)
            .with_root(&root, ROOT_PID, None, false)
            .waits_for_root(),
        "a root whose kill did not land is not waited for"
    );
}

/// An edge that says members remain, from a wait with no deadline, has not drained the tree: it is an
/// error, where an edge that says all members exited, or all markers closed, is none.
///
/// Mutant: `drained` takes every verdict of the edge as a drain. The row tests `drained` alone; that
/// `wait` and `wait_async` pass the edge's verdict through it is not shown here.
#[skuld::test]
fn an_edge_that_says_members_remain_is_no_drain() {
    use super::drained;
    use crate::containment::TreeDrain;

    drained(TreeDrain::AllMembersExited).expect("the edge says every member exited");
    drained(TreeDrain::AllMarkersClosed).expect("the edge says every marker closed");
    let err = drained(TreeDrain::MembersRemain).expect_err("a deadline's verdict from a wait with none is no drain");
    assert!(err.to_string().contains("members remaining"), "{err}");
}

/// A root whose look fails is named as the root, not as a member: its exit cannot be observed though its
/// kill landed.
///
/// Mutant: the root's failed look is worded as a member's, or is dropped.
#[skuld::test]
fn a_root_whose_look_fails_is_named_as_the_root() {
    let root = FakeProcess::new([Answer::Err(std::io::ErrorKind::PermissionDenied)]);

    let err = KillWait::none(&HostKernel)
        .with_root(&root, ROOT_PID, None, true)
        .wait(None)
        .expect_err("the root's exit cannot be observed");

    let said = crate::error::said(&err);
    assert!(
        said.contains("the root was killed, but its exit cannot be observed"),
        "{said}"
    );
    assert!(!said.contains("pid "), "a member is not named: {said}");
}

/// The wait goes to the members first, then the root: when the member is waited for, the root has not
/// been looked at, and when the wait has ended, it has.
///
/// Mutant: the root is waited for before the members.
#[skuld::test]
fn a_wait_goes_to_the_members_then_the_root() {
    let (member, writer, id) = live_member();
    let root = root_looking([Answer::Exited]);
    let writer = Cell::new(Some(writer));
    let _blocking = crate::wait::block_probe::on_blocking({
        let root = root.clone();
        move || {
            assert_eq!(
                root.looks(),
                0,
                "the root was looked at before the member was waited for"
            );
            drop(writer.take());
        }
    });
    let (_, wait) = TreeKill::of(TreeKillOutcome::Ran(Ok(())), &HostKernel)
        .reaching([id])
        .split();

    wait.with_root(&root, ROOT_PID, None, true)
        .wait(None)
        .expect("every wait ended");

    assert_eq!(id.is_alive(), Liveness::Dead, "the member has exited");
    assert_eq!(root.looks(), 1, "the root was looked at once the member had exited");
    _ = member.wait();
}

/// The tree's own edge is waited for after the root: the root's wait blocks, and the edge has not been
/// asked (a Job's edge lists its processes, once) when it does. The edge is a real Job's.
///
/// Mutant: the edge is waited for before the root.
#[cfg(windows)]
#[skuld::test]
fn the_edge_is_waited_for_after_the_root() {
    use crate::containment::windows::fault::{force_job_pid_list, job_pid_list_queries};

    let (job_child, writer, id) = crate::test_child::live_blocker();
    drop(writer);
    job_child.wait().expect("the job's member exits when its stdin closes");
    let edge = job_child.tree.drain_edge().expect("a Job has a drain edge");
    let root = root_looking([Answer::Running, Answer::Exited]);
    let _forced = force_job_pid_list(Vec::new());
    let _blocking = crate::wait::block_probe::on_blocking(|| {
        assert_eq!(
            job_pid_list_queries(),
            0,
            "the edge was asked before the root was waited for"
        );
    });
    let (_, wait) = TreeKill::listed(TreeKillOutcome::Ran(Ok(())), vec![id], Vec::new(), edge, &HostKernel).split();

    wait.with_root(&root, ROOT_PID, None, true)
        .wait(None)
        .expect("every wait ended");

    assert_eq!(job_pid_list_queries(), 1, "the edge was asked once, after the root");
}

/// A tree's own edge whose wait fails with no deadline, over what it watches: a Job through a handle
/// that may not list its processes (Windows), a leaf whose `cgroup.events` has no `populated` field
/// (Linux). A macOS kill wait has no edge: only [`TreeKill::listed`] (Linux, Windows) sets one, and the
/// fd marker's kill names none. So the rows that use this are not built there.
#[cfg(any(windows, target_os = "linux"))]
pub(super) struct FailingEdge {
    #[cfg(windows)]
    job: crate::containment::windows::JobHandle,
    // Before the fake: the leaf is closed before the directory it watches is removed.
    #[cfg(target_os = "linux")]
    leaf: crate::containment::cgroup::CgroupLeaf,
    #[cfg(target_os = "linux")]
    _fake: crate::containment::cgroup::test_support::FakeLeaf,
}

#[cfg(any(windows, target_os = "linux"))]
impl FailingEdge {
    pub(super) fn new() -> FailingEdge {
        #[cfg(windows)]
        {
            use windows::Win32::System::SystemServices::JOB_OBJECT_TERMINATE;

            let job = crate::containment::windows::JobHandle::create_empty_for_test()
                .duplicate_with_access_for_test(JOB_OBJECT_TERMINATE);
            FailingEdge { job }
        }
        #[cfg(target_os = "linux")]
        {
            let fake = crate::containment::cgroup::test_support::FakeLeaf::new("cosca-failing-edge", true);
            crate::containment::cgroup::test_support::FakeLeaf::set_unreadable(&fake.events);
            let leaf = crate::containment::cgroup::test_support::entered_leaf_at(fake.leaf.clone());
            // Keeps the drop from writing the fake's `cgroup.kill` and reporting a left-behind leaf.
            leaf.disarm();
            FailingEdge { leaf, _fake: fake }
        }
    }

    pub(super) fn edge(&self) -> crate::containment::drain_edge::DrainEdge<'_> {
        #[cfg(windows)]
        return crate::containment::drain_edge::DrainEdge::Job(&self.job);
        #[cfg(target_os = "linux")]
        return crate::containment::drain_edge::DrainEdge::Cgroup(&self.leaf);
    }
}

/// A tree's edge that fails with no deadline is the wait's error: nothing else in the wait failed, so
/// the answer is the edge's.
///
/// Mutant: the wait drops the edge's failure.
#[cfg(any(windows, target_os = "linux"))]
#[skuld::test]
fn an_edge_that_fails_is_the_waits_error() {
    let failing = FailingEdge::new();
    let (_, wait) = TreeKill::listed(
        TreeKillOutcome::Ran(Ok(())),
        Vec::new(),
        Vec::new(),
        failing.edge(),
        &HostKernel,
    )
    .split();

    let err = wait.wait(None).expect_err("the edge could not be waited on");

    assert_is_the_edges_error(&err);
}

#[cfg(any(windows, target_os = "linux"))]
fn assert_is_the_edges_error(err: &Error) {
    // An `Io` is a leaf with no slot for peers, so the wait's `Unassessable` holds it.
    assert!(
        matches!(err, Error::Unassessable { source: Some(source), .. } if matches!(&**source, Error::Io(_))),
        "{err:?}"
    );
}

/// `err` is a wait's error when the root's look and the edge both failed: the root's is first, and the
/// edge's is a peer of the root's own cause, in a `Several` below it.
#[cfg(any(windows, target_os = "linux"))]
fn assert_the_root_comes_before_the_edge(err: &Error) {
    let Error::Unassessable {
        detail,
        source: Some(source),
    } = err
    else {
        panic!("the root's error comes first: {err:?}");
    };
    assert!(detail.starts_with("the root was killed"), "{detail}");
    assert!(
        !detail.contains("more could not"),
        "no member's words are in the detail: {detail}"
    );
    let Error::Several(list) = &**source else {
        panic!("expected Several, got {source:?}");
    };
    assert_eq!(list.iter().len(), 2, "{list:?}");
    assert!(
        matches!(&**list.iter().nth(1).expect("the edge's error"), Error::Io(_)),
        "the edge's error is the second: {list:?}"
    );
}

/// The edge is waited for after the root, so when both fail the first error is the root's and the
/// edge's is a peer below it.
///
/// Mutant: the edge is waited for before the root.
#[cfg(any(windows, target_os = "linux"))]
#[skuld::test]
fn the_roots_error_comes_before_the_edges() {
    let failing = FailingEdge::new();
    let root = FakeProcess::new([Answer::Err(std::io::ErrorKind::PermissionDenied)]);
    let (_, wait) = TreeKill::listed(
        TreeKillOutcome::Ran(Ok(())),
        Vec::new(),
        Vec::new(),
        failing.edge(),
        &HostKernel,
    )
    .split();

    let err = wait
        .with_root(&root, ROOT_PID, None, true)
        .wait(None)
        .expect_err("neither the root's exit nor the edge could be observed");

    assert_the_root_comes_before_the_edge(&err);
}

/// A wait whose first failure is an `Error::Io` (a leaf, with no slot for peers) answers an
/// `Unassessable`, with that `Io` and every other failure below it, in order: none is dropped.
///
/// Mutants: the peers are dropped behind the `Io`; the `Io` is returned bare.
#[skuld::test]
fn a_wait_whose_first_failure_is_an_io_error_keeps_every_failure_below_an_unassessable() {
    let code = |error: &Error| crate::error::first_os_code(error);
    let io = |code: i32| Error::Io(std::io::Error::from_raw_os_error(code));
    let unobserved = vec![
        io(2),
        super::exit_unobserved(4242, io(3)),
        super::root_unobserved(io(5)),
    ];

    let err = super::answer_of(unobserved).expect_err("three exits could not be observed");

    let Error::Unassessable {
        source: Some(source), ..
    } = &err
    else {
        panic!("expected Unassessable, got {err:?}");
    };
    let Error::Several(list) = &**source else {
        panic!("expected Several, got {source:?}");
    };
    let codes: Vec<_> = list.iter().map(|member| code(member)).collect();
    assert_eq!(codes, [Some(2), Some(3), Some(5)]);

    let alone = super::answer_of(vec![io(2)]).expect_err("one exit could not be observed");
    assert!(matches!(&alone, Error::Unassessable { .. }), "{alone:?}");
    assert_eq!(code(&alone), Some(2));
}

/// A kill that failed is the call's answer whatever the wait finds, and the members it reached are
/// still waited for: the member is ended where the wait blocks.
///
/// Mutant: a failed kill's wait is not made; a wait error replaces the kill's.
fn a_failed_kill_is_the_answer_and_its_members_are_still_waited_for(wait_fails: bool) {
    let (member, writer, id) = live_member();
    let mut kill = TreeKill::of(TreeKillOutcome::Ran(Ok(())), &HostKernel).reaching([id]);
    if wait_fails {
        kill = kill.unobserved(refused_unobserved(4242));
    }
    let (_, wait) = kill.split();
    let writer = Cell::new(Some(writer));
    let blocked = Rc::new(Cell::new(false));
    let _blocking = crate::wait::block_probe::on_blocking({
        let blocked = blocked.clone();
        move || {
            blocked.set(true);
            drop(writer.take());
        }
    });
    let refused = Error::Containment {
        detail: "the kill was refused".into(),
        source: None,
    };

    let failure = Swept::new("kill_tree", Err(refused), wait)
        .wait(None)
        .expect_err("the kill was refused");

    assert!(
        failure.to_string().contains("the kill was refused"),
        "the kill's error stands: {failure}"
    );
    assert!(blocked.get(), "the member the kill reached was not waited for");
    assert_eq!(id.is_alive(), Liveness::Dead);
    _ = member.wait();
}

#[skuld::test]
fn a_failed_kill_whose_wait_is_ok_is_the_answer_and_its_members_are_waited_for() {
    a_failed_kill_is_the_answer_and_its_members_are_still_waited_for(false);
}

#[skuld::test]
fn a_failed_kill_whose_wait_fails_too_is_the_answer_and_its_members_are_waited_for() {
    a_failed_kill_is_the_answer_and_its_members_are_still_waited_for(true);
}

/// A kill that failed stays the answer over a wait that failed too, and the wait's failure is logged
/// once, at warn, through `Report`, naming the call: it is a failure the caller cannot see in the
/// answer.
///
/// Mutant: the failure is logged at debug, not logged, or logged twice.
#[skuld::test]
fn a_failed_waits_failure_behind_a_failed_kill_is_logged_once_at_warn() {
    crate::log_capture::install();
    let mark = crate::log_capture::mark();
    let (_, wait) = TreeKill::of(TreeKillOutcome::Ran(Ok(())), &HostKernel)
        .unobserved(refused_unobserved(4242))
        .split();
    let refused = Error::Containment {
        detail: "the kill was refused".into(),
        source: None,
    };

    let failure = Swept::new("graceful_shutdown_tree", Err(refused), wait)
        .wait(None)
        .expect_err("the kill was refused");

    assert!(failure.to_string().contains("the kill was refused"), "{failure}");
    let logged =
        crate::log_capture::records_since_on_current_thread(mark, "the wait after a failed graceful_shutdown_tree");
    assert!(
        matches!(&logged[..], [(log::Level::Warn, line)]
            if line.contains("pid 4242 was killed, but its exit cannot be observed")),
        "{logged:?}"
    );
}

/// A member the settlement killed again (a tree walk's held member, killed once more after the root's
/// death) is in the wait: the member is alive when the wait looks at it, and the wait blocks.
///
/// Mutant: `kill_tree` does not add the settlement's members to its wait.
#[skuld::test]
fn a_member_the_settlement_killed_again_is_waited_for() {
    let (member, writer, id) = live_member();
    let root = root_looking([Answer::Exited]);
    let (fake, _) = FakeContains::new(Containment::Session, false);
    let mut child = child_over(&root);
    child.tree = Tree::contained(Mechanism::Fake(fake.killing_again([id])));
    let writer = Cell::new(Some(writer));
    let ended = Rc::new(Cell::new(false));
    let _blocking = crate::wait::block_probe::on_blocking({
        let ended = ended.clone();
        move || {
            drop(writer.take());
            ended.set(true);
        }
    });

    child.kill_tree().expect("every member exited");

    assert!(
        ended.get(),
        "kill_tree returned without waiting for the re-killed member"
    );
    assert_eq!(id.is_alive(), Liveness::Dead);
    _ = member.wait();
}

/// A call that only sends reads no member list of a Job Object, though the call that waits does: the
/// listing is work for the wait alone.
///
/// Mutant: `send_kill_tree` goes through the kill that lists.
#[cfg(windows)]
#[skuld::test]
fn a_send_only_kill_tree_of_a_job_reads_no_list_of_its_members() {
    let (stdin, _writer) = crate::test_child::held_writer_stdin();
    let mut cmd = crate::test_child::command(crate::test_child::Console::Hidden);
    cmd.args(crate::test_child::BLOCKER_ARGV.iter().copied());
    cmd.stdin(stdin).expect("set stdin");
    cmd.contain();
    let child = cmd.spawn().expect("spawn");
    let _counting = crate::containment::windows::fault::force_job_pid_list(Vec::new());

    child.send_kill_tree().expect("the kill was sent");

    assert_eq!(
        crate::containment::windows::fault::job_pid_list_queries(),
        0,
        "a call that only sends read the job's list"
    );
    _ = child.wait();
}

/// A send-only kill of a Job Object records the root ended: a process cannot leave its job, so the kill
/// that landed reached it, and a later `kill_tree` or tree shutdown waits for it.
///
/// Mutant: the bare send reports no root.
#[cfg(windows)]
#[skuld::test]
fn a_send_only_kill_tree_of_a_job_records_the_root_ended() {
    a_send_only_kill_of_a_kernel_tree_records_the_root_ended();
}

/// [`a_send_only_kill_tree_of_a_job_records_the_root_ended`] for a cgroup leaf, whose root is placed in
/// the leaf after the bare send.
///
/// Mutant: the bare send reports no root.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_send_only_kill_tree_of_a_leaf_records_the_root_ended(#[fixture(cgroup)] _group: &Group) {
    a_send_only_kill_of_a_kernel_tree_records_the_root_ended();
}

#[cfg(any(windows, target_os = "linux"))]
fn a_send_only_kill_of_a_kernel_tree_records_the_root_ended() {
    let (child, writer) = crate::test_child::held_contained_blocker(crate::Stdio::null());

    child.send_kill_tree().expect("the kill was sent");

    assert!(child.tree.root_ended(), "the send's reach of the root was dropped");
    drop(writer);
    _ = child.wait();
}

// A wait with a deadline =====

/// A wait whose deadline has passed waits for nothing: each member is looked at once, and the ones still running
/// are the answer, named by identity in the order they were reached; a member that has exited is not. The wait never
/// blocks, and a hook at a block would end the running member, so a wait that ignored the deadline answers `Ok`.
///
/// Mutants: the deadline is not read; every member is named at the deadline; an exited member is named.
#[skuld::test]
fn a_wait_whose_deadline_has_passed_names_each_member_still_running_and_blocks_on_none() {
    use crate::stop::Deadline;

    let (running, writer, running_id) = live_member();
    let (gone, gone_writer, gone_id) = live_member();
    drop(gone_writer);
    _ = gone.wait();
    let (_, wait) = TreeKill::of(TreeKillOutcome::Ran(Ok(())), &HostKernel)
        .reaching([gone_id, running_id])
        .split();
    let writer = Cell::new(Some(writer));
    let blocked = Rc::new(Cell::new(false));
    let _blocking = crate::wait::block_probe::on_blocking({
        let blocked = blocked.clone();
        move || {
            blocked.set(true);
            drop(writer.take());
        }
    });

    let error = wait
        .wait(Deadline::real(std::time::Duration::ZERO))
        .expect_err("a member was still running");

    assert!(!blocked.get(), "a wait blocked past its deadline");
    let Error::TimedOut {
        members, source: None, ..
    } = &error
    else {
        panic!("{error:?}");
    };
    assert_eq!(members, &[running_id]);
    _ = running.wait();
}

/// The root a wait ran out on is named by the identity its owner gave, after the members; one whose owner has none
/// makes the wait `TimedOut` all the same, with no member to name. The exits that could not be observed are below
/// it, not instead of it.
///
/// Mutants: the root is not named; a root with no identity is not a timeout; the failures are dropped, or are the
/// answer in the timeout's place.
#[skuld::test]
fn a_root_still_running_at_the_deadline_is_named_by_its_identity_and_the_failures_are_below_it() {
    use crate::identity::{Key, ProcessId};
    use crate::stop::Deadline;

    let root_id = ProcessId::from_parts_for_test(ROOT_PID, Key::for_test(2));
    for (named, members) in [(Some(root_id), vec![root_id]), (None, vec![])] {
        let root = root_looking([Answer::Running]);
        let (_, wait) = TreeKill::of(TreeKillOutcome::Ran(Ok(())), &HostKernel)
            .unobserved(refused_unobserved(77))
            .split();

        let error = wait
            .with_root(&root, ROOT_PID, named, true)
            .wait(Deadline::real(std::time::Duration::ZERO))
            .expect_err("the root was still running");

        let Error::TimedOut { members: left, .. } = &error else {
            panic!("{error:?}");
        };
        assert_eq!(left, &members);
        let below = error.failures_below();
        assert!(
            matches!(&below[..], [Error::Unassessable { detail, .. }] if detail.contains("pid 77 was killed")),
            "{below:?}"
        );
        assert_eq!(root.looks(), 1, "the root was looked at once");
    }
}

/// `member`, which runs, by its number in the group it is in.
#[cfg(target_os = "linux")]
fn in_its_group(member: &crate::Child) -> crate::containment::MemberName {
    let pid = member.pid();
    let group = nix::unistd::getpgid(Some(nix::unistd::Pid::from_raw(pid as i32))).expect("the member's group");
    crate::containment::MemberName::InGroup {
        pid,
        pgid: group.as_raw(),
    }
}

/// A root whose looks answer `exits`, whose kill is delivered, and which nothing has reaped, on a kernel without
/// the group's flag: what the wait for a member named by its number checks.
#[cfg(target_os = "linux")]
fn unreaped_root(exits: impl IntoIterator<Item = Answer>) -> FakeProcess {
    root_peeking(exits, false, || PeekOutcome::Running)
}

/// A root that something else reaped, on a kernel that takes the group's `flag` or does not.
#[cfg(target_os = "linux")]
fn root_reaped_elsewhere(flag: bool) -> FakeProcess {
    root_peeking([], flag, || PeekOutcome::Foreign(Foreign::Gone))
}

#[cfg(target_os = "linux")]
fn root_peeking(exits: impl IntoIterator<Item = Answer>, flag: bool, peek: fn() -> PeekOutcome) -> FakeProcess {
    use crate::identity::{spawn_kernel, FakeKernel};
    FakeProcess::new(exits)
        .signals([Ok(crate::signal::Sent::Delivered)])
        .with_kernel(spawn_kernel(FakeKernel::new().on_pidfd_group_signal(flag)))
        .peeks_always(move || Ok(peek()))
}

/// The detail of a wait that timed out with no member named by an identity.
#[cfg(target_os = "linux")]
#[track_caller]
fn timed_out_naming_no_identity(error: &Error) -> &str {
    let Error::TimedOut { detail, members, .. } = error else {
        panic!("{error:?}");
    };
    assert_eq!(members, &[]);
    detail
}

/// A member named by its number in the group is waited for as any other: at a passed deadline the answer names the
/// one still running by its pid, and one that has exited is no failure.
///
/// Mutant: a member with no identity counts as exited.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_wait_for_a_member_with_no_identity_names_it_by_its_pid_until_it_exits() {
    use crate::stop::Deadline;

    let (member, writer, _) = live_member();
    let name = in_its_group(&member);
    let root = child_over(&unreaped_root([]));
    let wait_for = |deadline| {
        TreeKill::of(TreeKillOutcome::Ran(Ok(())), &HostKernel)
            .reaching([name])
            .split_unrooted()
            .1
            .in_group_of(root.proc.hold(root.pid()))
            .wait(deadline)
    };

    let error = wait_for(Deadline::real(std::time::Duration::ZERO)).expect_err("the member runs");

    let detail = timed_out_naming_no_identity(&error);
    assert!(
        detail.contains(&format!("pid {} was not seen to exit", member.pid())),
        "{detail}"
    );
    drop(writer);
    wait_for(None).expect("the member exited");
    _ = member.wait();
}

/// What the wait for a member named by its number answers when the root no longer proves the group's number:
/// something else reaped the root, or the root's pidfd shows its group empty. A holder of the number that runs, or
/// whose look fails, may be a stranger. One that has exited is the member, or shows that the member gave the number up.
/// `wait` drives the wait, with a deadline that has passed.
///
/// Mutants: the group's number is not checked (`TimedOut`); the root is checked before the member's open (an error
/// over a free number), or before the look at the holder (an error over a zombie); a look that fails is an exit.
#[cfg(target_os = "linux")]
fn waits_that_check_the_group_of_a_member_with_no_identity(wait: impl Fn(KillWait<'_>) -> Result<(), Error>) {
    use crate::identity::FakeKernel;

    let (member, writer, _) = live_member();
    let name = in_its_group(&member);
    let host = FakeKernel::over(&HostKernel);
    let free = FakeKernel::over(&HostKernel).on_process_group(member.pid(), Err(rustix::io::Errno::SRCH));
    let answer = |kernel: &FakeKernel<'_>, root: &FakeProcess| {
        let root = child_over(root);
        let (_, waiting) = TreeKill::of(TreeKillOutcome::Ran(Ok(())), kernel)
            .reaching([name])
            .split_unrooted();
        wait(waiting.in_group_of(root.proc.hold(root.pid())))
    };

    let error = answer(&host, &root_reaped_elsewhere(false)).expect_err("the number may name a stranger");
    assert!(
        matches!(&error, Error::Unassessable { detail, .. }
            if *detail == format!("pid {} was killed, but its exit cannot be observed", member.pid())),
        "{error:?}"
    );
    {
        let _empty = crate::containment::unix::fault::answer_group_probes_with(libc::ESRCH);
        answer(&host, &root_reaped_elsewhere(true)).expect("the group is empty, so the member is gone");
    }
    answer(&free, &root_reaped_elsewhere(false)).expect("the member's number is free, so it is gone");
    // The write end of a pipe with no reader polls `POLLERR`, so a look at it cannot say.
    let (reader, unreadable) = std::io::pipe().expect("a pipe");
    drop(reader);
    let unsure = FakeKernel::over(&HostKernel).on_pidfd_open(member.pid(), Ok(unreadable.into()));
    let error = answer(&unsure, &root_reaped_elsewhere(false)).expect_err("the look at the holder failed");
    assert!(matches!(&error, Error::Unassessable { .. }), "{error:?}");
    drop(writer);
    // The handle keeps the zombie, which holds the number and stays in the group.
    _ = member.wait();
    assert_eq!(in_its_group(&member), name, "the zombie is in the group");
    answer(&host, &root_reaped_elsewhere(false)).expect("the number's holder has exited, so the member is gone");
}

/// See [`waits_that_check_the_group_of_a_member_with_no_identity`].
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_wait_for_a_member_with_no_identity_checks_that_the_group_is_still_the_roots() {
    use crate::stop::Deadline;

    waits_that_check_the_group_of_a_member_with_no_identity(|wait| {
        wait.wait(Deadline::real(std::time::Duration::ZERO))
    });
}

/// A number that is free, or in another group, names no member: the wait does not look at the process that holds it.
///
/// Mutant: the wait waits for whoever holds the number.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_wait_for_a_number_no_longer_in_the_group_is_over() {
    use crate::identity::FakeKernel;
    use crate::stop::Deadline;

    let (member, writer, _) = live_member();
    let name = in_its_group(&member);
    let root = child_over(&unreaped_root([]));
    for group in [Ok(1), Err(rustix::io::Errno::SRCH)] {
        let kernel = FakeKernel::over(&HostKernel).on_process_group(member.pid(), group);
        let (_, wait) = TreeKill::of(TreeKillOutcome::Ran(Ok(())), &kernel)
            .reaching([name])
            .split_unrooted();

        wait.in_group_of(root.proc.hold(root.pid()))
            .wait(Deadline::real(std::time::Duration::ZERO))
            .unwrap_or_else(|e| panic!("{group:?}: {e:?}"));
    }
    drop(writer);
    _ = member.wait();
}

/// A wait made with no root cannot check the group of a member named by its number: its exit is one that cannot be
/// observed, and the member is not taken for gone.
///
/// Mutant: such a member is left out of the wait (`Ok`).
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_wait_with_no_root_does_not_observe_the_exit_of_a_member_with_no_identity() {
    let (member, writer, _) = live_member();
    let (_, wait) = TreeKill::of(TreeKillOutcome::Ran(Ok(())), &HostKernel)
        .reaching([in_its_group(&member)])
        .split();

    let error = wait.wait(None).expect_err("no root was given");

    assert!(
        matches!(&error, Error::Unassessable { detail, .. }
            if *detail == format!("pid {} was killed, but its exit cannot be observed", member.pid())),
        "{error:?}"
    );
    drop(writer);
    _ = member.wait();
}

/// A `kill_tree` after a send-only kill that reached a member with no identity kills the tree again, which finds the
/// member anew, and waits for it: the number the send found is not kept.
///
/// Mutant: a killed tree is never sent a kill again (`Ok` over a member that runs).
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_kill_tree_after_a_send_waits_for_a_member_with_no_identity() {
    let (member, writer, _) = live_member();
    let root = unreaped_root([Answer::Exited]);
    let (fake, sends) = FakeContains::new(Containment::Session, false);
    let child = child_with(&root, fake.reaching([in_its_group(&member)]));

    child.send_kill_tree().expect("the kill was sent");
    let error = child
        .kill_tree_timeout(std::time::Duration::ZERO)
        .expect_err("the member runs");

    let detail = timed_out_naming_no_identity(&error);
    assert!(detail.contains(&format!("pid {}", member.pid())), "{detail}");
    assert_eq!(*sends.lock().expect("the sends"), ["kill", "kill"]);
    drop(writer);
    _ = member.wait();
}

/// A `kill_tree` after a send-only kill whose every member has an identity sends nothing, and waits by identity.
///
/// Mutant: every kill that waits sends again.
#[skuld::test]
fn a_kill_tree_after_a_send_waits_for_a_member_by_its_identity_and_sends_nothing() {
    let (member, writer, id) = live_member();
    let root = root_looking([Answer::Exited]);
    let (fake, sends) = FakeContains::new(Containment::Session, false);
    let child = child_with(&root, fake.reaching([id]));

    child.send_kill_tree().expect("the kill was sent");
    let error = child
        .kill_tree_timeout(std::time::Duration::ZERO)
        .expect_err("the member runs");

    assert!(
        matches!(&error, Error::TimedOut { members, .. } if *members == [id]),
        "{error:?}"
    );
    assert_eq!(*sends.lock().expect("the sends"), ["kill"]);
    drop(writer);
    _ = member.wait();
}

/// A second send-only kill of a killed tree sends nothing, also where the first reached a member with no identity: it
/// waits for no member, so it needs to find none.
///
/// Mutant: the claim does not ask whether the kill waits.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_second_send_after_a_kill_of_a_member_with_no_identity_sends_nothing() {
    let (member, writer, _) = live_member();
    let root = unreaped_root([]);
    let (fake, sends) = FakeContains::new(Containment::Session, false);
    let child = child_with(&root, fake.reaching([in_its_group(&member)]));

    child.send_kill_tree().expect("the kill was sent");
    child.send_kill_tree().expect("a killed tree answers Ok");

    assert_eq!(*sends.lock().expect("the sends"), ["kill"]);
    drop(writer);
    _ = member.wait();
}

/// The last kill that ran says whether a `kill_tree` of a killed tree sends again: one that reached a member with no
/// identity makes it, one that was skipped leaves it, and one that reached only identities ends it.
///
/// Mutants: a kill that reached only identities changes nothing; a skipped kill ends it too.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_kill_tree_sends_again_until_a_kill_reaches_only_identities() {
    use crate::containment::{MemberName, Refusal, Skip, Why};
    use crate::test_child::over_fake::ABSENT_PID;

    let (member, writer, id) = live_member();
    let name = in_its_group(&member);
    drop(writer);
    _ = member.wait();
    let root = unreaped_root([]);
    let (fake, sends) = FakeContains::new(Containment::Session, false);
    let skipped = TreeKillOutcome::Skipped(Skip {
        action: "signal its process group".to_owned(),
        why: Why::MayNameAnother(Refusal::ReapedElsewhere(ABSENT_PID), None),
        root_alone: false,
        no_holder_reached: false,
        holders: None,
    });
    let child = child_with(
        &root,
        fake.answering_kills_reaching([
            (TreeKillOutcome::Ran(Ok(())), vec![name]),
            (skipped, Vec::new()),
            (TreeKillOutcome::Ran(Ok(())), vec![MemberName::from(id)]),
        ]),
    );

    child.send_kill_tree().expect("the kill was sent");
    for expected in [2, 3, 3] {
        _ = child.kill_tree();
        assert_eq!(sends.lock().expect("the sends").len(), expected);
    }
}

/// A `kill_tree` that saw every member its kill reached exit leaves nothing to send again: a later one sends nothing,
/// also where a member had no identity.
///
/// Mutant: only another kill ends the record of a member with no identity.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_kill_tree_that_saw_a_member_with_no_identity_exit_leaves_nothing_to_send_again() {
    let (member, writer, _) = live_member();
    let name = in_its_group(&member);
    drop(writer);
    _ = member.wait();
    let root = unreaped_root([Answer::Exited, Answer::Exited]);
    let (fake, sends) = FakeContains::new(Containment::Session, false);
    let child = child_with(&root, fake.reaching([name]));

    child.kill_tree().expect("the member has exited");
    child.kill_tree().expect("a killed tree answers Ok");

    assert_eq!(*sends.lock().expect("the sends"), ["kill"]);
}

/// A `kill_tree_timeout` that ran out with a member with no identity running leaves the next call to kill again. That
/// call sees the member exit, so the one after it sends nothing.
///
/// Mutant: a wait that ran out ends the record too.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_kill_tree_after_one_that_timed_out_on_a_member_with_no_identity_sends_again() {
    let (member, writer, _) = live_member();
    let root = unreaped_root([Answer::Exited, Answer::Exited, Answer::Exited]);
    let (fake, sends) = FakeContains::new(Containment::Session, false);
    let child = child_with(&root, fake.reaching([in_its_group(&member)]));

    let error = child
        .kill_tree_timeout(std::time::Duration::ZERO)
        .expect_err("the member runs");
    timed_out_naming_no_identity(&error);
    drop(writer);
    _ = member.wait();
    for _ in 0..2 {
        child.kill_tree().expect("the member has exited");
    }

    assert_eq!(*sends.lock().expect("the sends"), ["kill", "kill"]);
}

/// A wait that failed, or that was dropped, has not seen a member with no identity exit: the next `kill_tree` sends
/// again.
///
/// Mutants: a wait that failed ends the record too; a kill whose wait is dropped leaves no record.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_kill_tree_after_a_wait_that_failed_or_was_dropped_on_a_member_with_no_identity_sends_again() {
    use crate::containment::{Call, KillTree};

    let (member, writer, _) = live_member();
    // Each `kill_tree` looks once whether the root has exited.
    let root = root_peeking([Answer::Exited, Answer::Exited, Answer::Exited], false, || {
        PeekOutcome::Foreign(Foreign::Gone)
    });
    let (fake, sends) = FakeContains::new(Containment::Session, false);
    let child = child_with(&root, fake.reaching([in_its_group(&member)]));
    let kill_tree = || {
        let error = child.kill_tree().expect_err("the number may name a stranger");
        assert!(matches!(&error, Error::Unassessable { .. }), "{error:?}");
    };

    kill_tree();
    kill_tree();
    assert_eq!(
        *sends.lock().expect("the sends"),
        ["kill", "kill"],
        "after a failed wait"
    );

    let call = Call {
        walk: None,
        walk_follows: &|| true,
    };
    drop(child.tree.kill(None, call, KillTree::Waiting).wait);
    kill_tree();
    assert_eq!(*sends.lock().expect("the sends"), ["kill"; 4], "after a dropped wait");
    drop(writer);
    _ = member.wait();
}

/// What the kill of a group answers below 6.9 once something else reaped the root.
#[cfg(target_os = "linux")]
fn skipped_over_a_reaped_root() -> TreeKillOutcome {
    use crate::containment::{Refusal, Skip, Why};

    TreeKillOutcome::Skipped(Skip {
        action: "kill its process group (pgid 4242)".to_owned(),
        why: Why::MayNameAnother(Refusal::ReapedElsewhere(ROOT_PID), None),
        root_alone: false,
        no_holder_reached: false,
        holders: None,
    })
}

/// A `kill_tree` after a send-only kill that reached a member with no identity cannot look for that member once
/// something else reaped the root. Every such call answers that: the tree was killed, and the member's exit was not
/// seen and cannot be any more. It logs no warning beside the error, and the tree stays killed.
///
/// Mutants: the answer is a skipped kill's (it "did not kill its process group", with a warning); the answer is `Ok`.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_kill_tree_that_can_no_longer_find_a_member_with_no_identity_says_its_exit_was_not_seen() {
    crate::log_capture::install();
    let (member, writer, _) = live_member();
    let root = root_reaped_elsewhere(false);
    let (fake, sends) = FakeContains::new(Containment::Session, false);
    let child = child_with(
        &root,
        fake.answering_kills_reaching([
            (TreeKillOutcome::Ran(Ok(())), vec![in_its_group(&member)]),
            (skipped_over_a_reaped_root(), Vec::new()),
            (skipped_over_a_reaped_root(), Vec::new()),
        ]),
    );
    child.send_kill_tree().expect("the kill was sent");

    for call in ["first", "second"] {
        let mark = crate::log_capture::mark();
        let error = child.kill_tree().expect_err("the member's exit was not seen");

        let Error::Unassessable {
            detail,
            source: Some(source),
        } = &error
        else {
            panic!("{call}: {error:?}");
        };
        assert_eq!(
            detail,
            "kill_tree(): an earlier call killed the tree, and that kill reached a member with no identity, whose \
             exit was not seen and can no longer be observed; this call sent nothing",
            "{call}"
        );
        assert!(
            matches!(&**source, Error::Unassessable { detail, source: None }
                if detail.starts_with("the root (pid 4242) was reaped elsewhere")),
            "{call}: {source:?}"
        );
        let warns = crate::log_capture::warns_since(mark, "");
        assert!(
            warns.is_empty(),
            "{call}: a returned error is not logged too: {warns:?}"
        );
        assert!(child.tree.is_killed(), "{call}: the tree stays killed");
    }
    assert_eq!(*sends.lock().expect("the sends"), ["kill"; 3]);
    drop(writer);
    _ = member.wait();
}

/// What a second call says of a tree whose first call ran out of time, where the kill can be sent no more. Once each
/// member with no identity was seen to exit, the second call sends nothing and says of whatever still runs what the
/// first said, as for a tree whose every member has an identity. While one was not, the second call is about that
/// member. `child` makes the child, and `kill` calls its `kill_tree_timeout` with no time.
///
/// Mutants: only a wait that saw everything exit ends the record; the first exit of any member ends it; the first exit
/// of a member with no identity ends it.
#[cfg(target_os = "linux")]
fn kills_after_one_that_ran_out<C>(
    child: impl Fn(&FakeProcess, FakeContains) -> C,
    kill: impl Fn(&C) -> Result<(), Error>,
) {
    use crate::containment::{MemberName, RootReach};

    let (gone, gone_writer, gone_id) = live_member();
    let (running, writer, running_id) = live_member();
    let (gone_number, running_number) = (in_its_group(&gone), in_its_group(&running));
    drop(gone_writer);
    _ = gone.wait();
    let (gone_id, running_id) = (MemberName::from(gone_id), MemberName::from(running_id));
    // What the first kill reached: the members, and the root, which runs. Then whether every member with no identity
    // has exited.
    let cases = [
        ("only an identity", vec![running_id], RootReach::NotReached, true),
        (
            "an identity runs",
            vec![gone_number, running_id],
            RootReach::NotReached,
            true,
        ),
        (
            "an earlier identity runs",
            vec![running_id, gone_number],
            RootReach::NotReached,
            true,
        ),
        ("the root runs", vec![gone_number], RootReach::Reached, true),
        (
            "a number runs",
            vec![running_number, gone_id],
            RootReach::NotReached,
            false,
        ),
        (
            "one of two numbers runs",
            vec![gone_number, running_number],
            RootReach::NotReached,
            false,
        ),
    ];
    let mut waiting_for_the_identity = Vec::new();
    for (name, reached, root_reach, all_seen) in cases {
        let root = unreaped_root([Answer::Running, Answer::Running]);
        let (fake, sends) = FakeContains::new(Containment::Session, false);
        let fake = match root_reach {
            RootReach::Reached => fake.reaching_the_root(),
            _ => fake,
        };
        let killed = child(
            &root,
            fake.answering_kills_reaching([
                (TreeKillOutcome::Ran(Ok(())), reached),
                (skipped_over_a_reaped_root(), Vec::new()),
            ]),
        );

        let first = kill(&killed).expect_err(name);
        let second = kill(&killed).expect_err(name);

        assert!(matches!(first, Error::TimedOut { .. }), "{name}: {first:?}");
        if all_seen {
            assert_eq!(format!("{second:?}"), format!("{first:?}"), "{name}");
            assert_eq!(*sends.lock().expect("the sends"), ["kill"], "{name}");
            if root_reach == RootReach::NotReached {
                waiting_for_the_identity.push((name, killed));
            }
        } else {
            assert!(
                matches!(&second, Error::Unassessable { detail, .. }
                    if detail.contains("reached a member with no identity, whose exit was not seen")),
                "{name}: {second:?}"
            );
            assert_eq!(*sends.lock().expect("the sends"), ["kill", "kill"], "{name}");
        }
    }
    drop(writer);
    _ = running.wait();
    for (name, killed) in waiting_for_the_identity {
        kill(&killed).unwrap_or_else(|e| panic!("{name}: every member has exited: {e:?}"));
    }
}

/// See [`kills_after_one_that_ran_out`].
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_kill_tree_that_ran_out_ends_the_record_once_it_saw_each_member_with_no_identity_exit() {
    kills_after_one_that_ran_out(child_with, |child| child.kill_tree_timeout(std::time::Duration::ZERO));
}

/// The wait of one kill says nothing of a member that a later kill reached: that one is still to be found again.
///
/// Mutant: a finished wait ends the record of whichever kill ran last.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_wait_that_saw_its_members_exit_leaves_the_record_of_a_later_kill() {
    use crate::containment::{Call, KillTree};

    let (gone, gone_writer, _) = live_member();
    let (running, writer, _) = live_member();
    let (first, second) = (in_its_group(&gone), in_its_group(&running));
    drop(gone_writer);
    _ = gone.wait();
    let root = unreaped_root([]);
    let (fake, sends) = FakeContains::new(Containment::Session, false);
    let child = child_with(
        &root,
        fake.answering_kills_reaching([
            (TreeKillOutcome::Ran(Ok(())), vec![first]),
            (TreeKillOutcome::Ran(Ok(())), vec![second]),
            (TreeKillOutcome::Ran(Ok(())), vec![second]),
        ]),
    );
    let kill = || {
        let call = Call {
            walk: None,
            walk_follows: &|| true,
        };
        child.tree.kill(None, call, KillTree::Waiting).wait
    };

    let earlier = kill();
    drop(kill());
    earlier
        .in_group_of(child.proc.hold(child.pid()))
        .wait(None)
        .expect("the first kill's member has exited");
    drop(kill());

    assert_eq!(*sends.lock().expect("the sends"), ["kill", "kill", "kill"]);
    drop(writer);
    _ = running.wait();
}

/// A deadline far off is waited for, not treated as passed: the member the kill reached is waited for (the hook
/// ends it at the block) and the wait answers `Ok`, its block armed for no longer than the time left.
///
/// Mutants: a set deadline is treated as already passed; the block is armed past the deadline.
#[skuld::test]
fn a_wait_with_time_left_waits_for_its_members() {
    use crate::stop::Deadline;

    let timeout = std::time::Duration::from_secs(3600);
    let (member, writer, id) = live_member();
    let (_, wait) = TreeKill::of(TreeKillOutcome::Ran(Ok(())), &HostKernel)
        .reaching([id])
        .split();
    let writer = Cell::new(Some(writer));
    let _blocking = crate::wait::block_probe::on_blocking(move || drop(writer.take()));
    crate::wait::block_probe::take();

    wait.wait(Deadline::real(timeout)).expect("the member exited");

    let armed = crate::wait::block_probe::take();
    assert!(
        !armed.is_empty() && armed.iter().all(|armed| armed.is_some_and(|armed| armed <= timeout)),
        "the wait blocked, armed within the timeout: {armed:?}"
    );
    assert_eq!(id.is_alive(), Liveness::Dead);
    _ = member.wait();
}

/// A tree's drain edge that has not fired when the deadline passes is a timeout with no member to name (the edge
/// names none), and says so: the tree's drain was not seen. Windows (a Job) and Linux (a cgroup leaf) set an edge on
/// a kill's wait.
///
/// Mutants: the edge's `MembersRemain` is dropped (`Ok`); it is the failure of a wait with no deadline.
#[cfg(windows)]
#[skuld::test]
fn a_job_that_has_not_drained_at_the_deadline_is_a_timeout_naming_no_member() {
    a_drain_edge_that_has_not_fired_is_a_timeout_naming_no_member();
}

/// [`a_job_that_has_not_drained_at_the_deadline_is_a_timeout_naming_no_member`] for a cgroup leaf.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_leaf_that_has_not_drained_at_the_deadline_is_a_timeout_naming_no_member(#[fixture(cgroup)] _group: &Group) {
    a_drain_edge_that_has_not_fired_is_a_timeout_naming_no_member();
}

#[cfg(any(windows, target_os = "linux"))]
fn a_drain_edge_that_has_not_fired_is_a_timeout_naming_no_member() {
    use crate::stop::Deadline;

    let (child, writer) = crate::test_child::held_contained_blocker(crate::Stdio::null());
    let edge = child.tree.drain_edge().expect("the tree has a drain edge");
    let (_, wait) = TreeKill::listed(TreeKillOutcome::Ran(Ok(())), Vec::new(), Vec::new(), edge, &HostKernel).split();

    let error = wait
        .wait(Deadline::real(std::time::Duration::ZERO))
        .expect_err("a member of the tree runs");

    let Error::TimedOut { detail, members, .. } = &error else {
        panic!("{error:?}");
    };
    assert_eq!(members, &[]);
    assert!(detail.contains("the tree's drain was not seen"), "{detail}");
    drop(writer);
    _ = child.wait();
}

// The awaited wait: the rows above, driven by `KillWait::wait_async` over real held members that the
// test ends from a sibling task. The runtime is the test's current-thread one, so a wait that blocks
// its thread never lets the sibling run, and the test does not finish.

/// macOS: the bounded look a teardown's warning makes before its wait says `false` only for a member
/// still running at its look: a live member whose `until` has passed. A zombie has exited, a reaped
/// member is gone, and a member that cannot be opened is left to the unbounded wait. The look borrows,
/// so the wait still follows it.
///
/// Mutants: the look answers `true` always; it answers `false` for the refused open.
#[cfg(target_os = "macos")]
#[skuld::test]
fn members_exited_by_is_false_only_for_a_member_still_running() {
    let (member, writer, id) = live_member();
    let passed = std::time::Instant::now();

    let mut wait = KillWait::none(&HostKernel);
    wait.reaching([id]);
    assert!(!wait.members_exited_by(passed), "a live member at a passed `until`");
    let refused = crate::identity::unreadable(id.pid());
    let mut unreadable = KillWait::none(&refused);
    unreadable.reaching([id]);
    assert!(
        unreadable.members_exited_by(passed),
        "a member whose open is refused is left to the wait"
    );

    member.kill().expect("kill the member");
    drop(writer);
    // A zombie: `wait` observes the exit and leaves it unreaped while `member` lives.
    member.wait().expect("the killed member exits");
    assert!(wait.members_exited_by(passed), "a zombie has exited");
    drop(member);
    assert!(wait.members_exited_by(passed), "a reaped member is gone");
    wait.wait(None).expect("the wait follows the look");
}

#[cfg(feature = "tokio")]
mod awaited {
    use std::future::Future as _;
    use std::pin::pin;
    use std::task::{Context, Waker};

    use super::*;

    /// `wait_async` returns once the member its kill reached has exited, and not before: its first
    /// poll is pending with the member alive, and the member is gone when it resolves.
    ///
    /// Mutant: `wait_async` returns without waiting for a member.
    #[skuld::test]
    async fn an_awaited_wait_waits_for_each_member_its_kill_reached() {
        let (member, writer, id) = live_member();
        let (_, wait) = TreeKill::of(TreeKillOutcome::Ran(Ok(())), &HostKernel)
            .reaching([id])
            .split();

        let mut waiting = pin!(wait.wait_async(None));
        assert!(
            waiting
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending(),
            "a running member is waited for"
        );
        assert_eq!(id.is_alive(), Liveness::Alive);
        drop(writer);
        waiting.await.expect("every member exited");

        assert_eq!(
            id.is_alive(),
            Liveness::Dead,
            "the member has exited when the wait resolves"
        );
        _ = member.wait();
    }

    /// While `wait_async` is pending on a live member, another task on the same current-thread runtime
    /// runs, and its progress ends the wait (principle 2). `block_probe` turns a thread-blocking wait
    /// into a failed assertion instead of a hang.
    ///
    /// Mutant: `wait_async` waits through the sync `wait`.
    #[skuld::test]
    async fn an_awaited_wait_blocks_no_runtime_thread() {
        crate::tokio::test_runtime::assert_current_thread();
        let (member, writer, id) = live_member();
        let (_, wait) = TreeKill::of(TreeKillOutcome::Ran(Ok(())), &HostKernel)
            .reaching([id])
            .split();
        let writer = Rc::new(Cell::new(Some(writer)));
        let blocked = Rc::new(Cell::new(false));
        let _blocking = crate::wait::block_probe::on_blocking({
            let (writer, blocked) = (writer.clone(), blocked.clone());
            move || {
                blocked.set(true);
                drop(writer.take());
            }
        });
        let done = Cell::new(false);

        let (waited, ()) = ::tokio::join!(
            async {
                let waited = wait.wait_async(None).await;
                done.set(true);
                waited
            },
            async {
                ::tokio::task::yield_now().await;
                assert!(!done.get(), "the other task could not run until the wait was over");
                drop(writer.take());
            }
        );

        waited.expect("every member exited");
        assert!(!blocked.get(), "the wait blocked a runtime thread");
        _ = member.wait();
    }

    /// The awaited wait goes to the members first, then the root: while the member is waited for, a
    /// sibling finds the root not looked at, and once the wait has ended it has been.
    ///
    /// Mutant: the root is waited for before the members.
    #[skuld::test]
    async fn an_awaited_wait_goes_to_the_members_then_the_root() {
        crate::tokio::test_runtime::assert_current_thread();
        let (member, writer, id) = live_member();
        let root = root_looking([Answer::Exited]);
        let (_, wait) = TreeKill::of(TreeKillOutcome::Ran(Ok(())), &HostKernel)
            .reaching([id])
            .split();

        let (waited, ()) = ::tokio::join!(wait.with_root(&root, ROOT_PID, None, true).wait_async(None), async {
            ::tokio::task::yield_now().await;
            assert_eq!(
                root.looks(),
                0,
                "the root was looked at before the member was waited for"
            );
            drop(writer);
        });

        waited.expect("every wait ended");
        assert_eq!(id.is_alive(), Liveness::Dead, "the member has exited");
        assert_eq!(root.looks(), 1, "the root was looked at once the member had exited");
        _ = member.wait();
    }

    /// A tree's edge that fails with no deadline is the awaited wait's error.
    ///
    /// Mutant: the awaited wait drops the edge's failure.
    #[cfg(any(windows, target_os = "linux"))]
    #[skuld::test]
    async fn an_awaited_edge_that_fails_is_the_waits_error() {
        let failing = FailingEdge::new();
        let (_, wait) = TreeKill::listed(
            TreeKillOutcome::Ran(Ok(())),
            Vec::new(),
            Vec::new(),
            failing.edge(),
            &HostKernel,
        )
        .split();

        let err = wait
            .wait_async(None)
            .await
            .expect_err("the edge could not be waited on");

        assert_is_the_edges_error(&err);
    }

    /// The awaited wait waits for the edge after the root, as the sync one does: when both fail the
    /// first error is the root's, with the edge's below it.
    ///
    /// Mutant: the edge is awaited before the root.
    #[cfg(any(windows, target_os = "linux"))]
    #[skuld::test]
    async fn an_awaited_roots_error_comes_before_the_edges() {
        let failing = FailingEdge::new();
        let root = FakeProcess::new([Answer::Err(std::io::ErrorKind::PermissionDenied)]);
        let (_, wait) = TreeKill::listed(
            TreeKillOutcome::Ran(Ok(())),
            Vec::new(),
            Vec::new(),
            failing.edge(),
            &HostKernel,
        )
        .split();

        let err = wait
            .with_root(&root, ROOT_PID, None, true)
            .wait_async(None)
            .await
            .expect_err("neither the root's exit nor the edge could be observed");

        assert_the_root_comes_before_the_edge(&err);
    }

    /// A member whose exit cannot be observed does not end the awaited wait early: the members after it
    /// are waited for, and the error names it, as for the sync wait.
    ///
    /// Mutant: the awaited wait returns the first member's error without waiting for the rest.
    #[skuld::test]
    async fn an_awaited_wait_names_a_member_it_cannot_observe_once_the_rest_are_waited_for() {
        let (member, writer, id) = live_member();
        let why = refused_unobserved(4242);
        let (_, wait) = TreeKill::of(TreeKillOutcome::Ran(Ok(())), &HostKernel)
            .unobserved(why)
            .reaching([id])
            .split();

        let (waited, ()) = ::tokio::join!(wait.wait_async(None), async {
            ::tokio::task::yield_now().await;
            drop(writer);
        });

        let err = waited.expect_err("a member's exit cannot be observed");
        assert_eq!(id.is_alive(), Liveness::Dead, "the live member was waited for");
        assert!(
            err.to_string()
                .contains("pid 4242 was killed, but its exit cannot be observed"),
            "the error names the member: {err}"
        );
        _ = member.wait();
    }

    /// `Swept::wait_async` is the answer after the wait, as `Swept::wait` is: a kill that failed is the
    /// answer over a wait that is Ok or fails too, and the member it reached is still waited for.
    ///
    /// Mutant: a failed kill's wait is not made; a wait error replaces the kill's.
    async fn a_failed_kill_is_the_awaited_answer_and_its_members_are_still_waited_for(wait_fails: bool) {
        let (member, writer, id) = live_member();
        let mut kill = TreeKill::of(TreeKillOutcome::Ran(Ok(())), &HostKernel).reaching([id]);
        if wait_fails {
            kill = kill.unobserved(refused_unobserved(4242));
        }
        let (_, wait) = kill.split();
        let refused = Error::Containment {
            detail: "the kill was refused".into(),
            source: None,
        };

        let (swept, ()) = ::tokio::join!(Swept::new("kill_tree", Err(refused), wait).wait_async(None), async {
            ::tokio::task::yield_now().await;
            drop(writer);
        });

        let failure = swept.expect_err("the kill was refused");
        assert!(
            failure.to_string().contains("the kill was refused"),
            "the kill's error stands: {failure}"
        );
        assert_eq!(
            id.is_alive(),
            Liveness::Dead,
            "the member the kill reached was not waited for"
        );
        _ = member.wait();
    }

    #[skuld::test]
    async fn an_awaited_failed_kill_whose_wait_is_ok_is_the_answer_and_its_members_are_waited_for() {
        a_failed_kill_is_the_awaited_answer_and_its_members_are_still_waited_for(false).await;
    }

    #[skuld::test]
    async fn an_awaited_failed_kill_whose_wait_fails_too_is_the_answer_and_its_members_are_waited_for() {
        a_failed_kill_is_the_awaited_answer_and_its_members_are_still_waited_for(true).await;
    }

    /// `tokio::Child::kill_tree` resolves once every member its kill reached has exited, and not
    /// before: the sibling that ends the member finds the call still pending, and the root, whose kill
    /// landed, has been looked at once the call resolves.
    ///
    /// Mutant: `tokio::Child::kill_tree` takes the answer and drops the wait.
    #[skuld::test]
    async fn a_tokio_kill_tree_awaits_each_member_its_kill_reached() {
        let (member, writer, id) = live_member();
        let root = root_looking([Answer::Exited]);
        let child = tokio_child_reaching(&root, &[id]);
        let done = Cell::new(false);

        let (killed, ()) = ::tokio::join!(
            async {
                let killed = child.kill_tree().await;
                done.set(true);
                killed
            },
            async {
                ::tokio::task::yield_now().await;
                assert!(!done.get(), "kill_tree resolved while a member it killed was running");
                drop(writer);
            }
        );

        killed.expect("every member exited");
        assert_eq!(
            id.is_alive(),
            Liveness::Dead,
            "the member has exited when kill_tree resolves"
        );
        assert_eq!(root.looks(), 1, "the root whose kill landed was looked at");
        _ = member.wait();
    }

    /// `tokio::Child::graceful_shutdown_tree`'s escalation awaits what its sweep reached, as `kill_tree`
    /// does: the sibling that ends the member finds the call still pending. The root outlives the
    /// grace (its one look says running), so the sweep runs.
    ///
    /// Mutant: the escalation takes the sweep's answer and drops its wait.
    #[skuld::test]
    async fn a_tokio_graceful_escalation_awaits_each_member_its_sweep_reached() {
        use crate::os_process::child::ExitRecord;
        use crate::os_process::fake::ReapAnswer;

        crate::tokio::test_runtime::assert_current_thread();
        let (member, writer, id) = live_member();
        let root = root_looking([Answer::Running, Answer::Exited])
            .reaps([ReapAnswer::Exited(ExitRecord::Status(Default::default()))]);
        let mut child = tokio_child_reaching(&root, &[id]);
        let done = Cell::new(false);

        let (shut_down, ()) = ::tokio::join!(
            async {
                let shut_down = child.graceful_shutdown_tree(std::time::Duration::ZERO).await;
                done.set(true);
                shut_down
            },
            async {
                ::tokio::task::yield_now().await;
                assert!(
                    !done.get(),
                    "graceful_shutdown_tree resolved while a member its sweep killed was running"
                );
                drop(writer);
            }
        );

        shut_down.expect("the tree was shut down");
        assert_eq!(
            id.is_alive(),
            Liveness::Dead,
            "the member has exited when the escalation resolves"
        );
        _ = member.wait();
    }

    /// `tokio::Child::send_kill_tree` sends and returns: it looks at no member and no root, and the
    /// member it reached runs. The root states no look, so one would panic.
    ///
    /// Mutant: `send_kill_tree` waits.
    #[skuld::test]
    fn a_tokio_send_kill_tree_waits_for_nothing() {
        let (member, writer, id) = live_member();
        let root = root_looking([]);
        let child = tokio_child_reaching(&root, &[id]);
        let writer = Rc::new(Cell::new(Some(writer)));
        let blocked = Rc::new(Cell::new(false));
        let _blocking = crate::wait::block_probe::on_blocking({
            let (writer, blocked) = (writer.clone(), blocked.clone());
            move || {
                blocked.set(true);
                drop(writer.take());
            }
        });

        child.send_kill_tree().expect("the kill was sent");

        assert!(!blocked.get(), "the call waited for a member");
        assert_eq!(
            id.is_alive(),
            Liveness::Alive,
            "the fake killed nothing, and the member runs"
        );
        assert_eq!(root.looks(), 0, "the call looked at the root");
        drop(writer.take());
        _ = member.wait();
    }

    /// `Swept::wait_async` still waits for the root its kill ended when a member's exit cannot be observed,
    /// and the member's error is the answer, as for the sync wait.
    ///
    /// Mutant: a wait error ends the wait before the root.
    #[skuld::test]
    async fn an_awaited_wait_error_still_waits_for_the_killed_root() {
        let root = root_looking([Answer::Exited]);
        let why = refused_unobserved(4242);
        let (_, wait) = TreeKill::of(TreeKillOutcome::Ran(Ok(())), &HostKernel)
            .unobserved(why)
            .split();

        let failure = Swept::new("kill_tree", Ok(()), wait.with_root(&root, ROOT_PID, None, true))
            .wait_async(None)
            .await
            .expect_err("a member's exit cannot be observed");

        assert_eq!(root.looks(), 1, "the root was waited for: {failure:?}");
        assert_eq!(format!("{failure:?}"), format!("{:?}", refused_unobserved(4242)));
    }

    /// The awaited wait whose deadline has passed names the member still running and the root, as the sync wait does.
    /// A sibling task ends the member after one yield, so a wait that ignored the deadline is still pending and then
    /// answers `Ok`, which fails the assertion on the error (no hang).
    ///
    /// Mutants: the awaited wait ignores the deadline; it names the member and not the root.
    #[skuld::test]
    async fn an_awaited_wait_whose_deadline_has_passed_names_what_is_still_running() {
        use crate::identity::{Key, ProcessId};
        use crate::stop::Deadline;

        crate::tokio::test_runtime::assert_current_thread();
        let (member, writer, id) = live_member();
        let root_id = ProcessId::from_parts_for_test(ROOT_PID, Key::for_test(2));
        let root = root_looking([Answer::Running]);
        let (_, wait) = TreeKill::of(TreeKillOutcome::Ran(Ok(())), &HostKernel)
            .reaching([id])
            .split();

        let (error, ()) = ::tokio::join!(
            async {
                wait.with_root(&root, ROOT_PID, Some(root_id), true)
                    .wait_async(Deadline::tokio(std::time::Duration::ZERO))
                    .await
                    .expect_err("a member and the root were still running")
            },
            async {
                ::tokio::task::yield_now().await;
                drop(writer);
            }
        );

        let Error::TimedOut { members, .. } = &error else {
            panic!("{error:?}");
        };
        assert_eq!(members, &[id, root_id]);
        _ = member.wait();
    }

    /// [`a_wait_for_a_member_with_no_identity_names_it_by_its_pid_until_it_exits`](super::a_wait_for_a_member_with_no_identity_names_it_by_its_pid_until_it_exits),
    /// awaited.
    ///
    /// Mutant: a member with no identity counts as exited.
    #[cfg(target_os = "linux")]
    #[skuld::test]
    async fn an_awaited_wait_for_a_member_with_no_identity_names_it_by_its_pid_until_it_exits() {
        use crate::stop::Deadline;

        let (member, writer, _) = live_member();
        let name = super::in_its_group(&member);
        let root = child_over(&super::unreaped_root([]));
        let wait = || {
            TreeKill::of(TreeKillOutcome::Ran(Ok(())), &HostKernel)
                .reaching([name])
                .split_unrooted()
                .1
                .in_group_of(root.proc.hold(root.pid()))
        };

        let error = wait()
            .wait_async(Deadline::tokio(std::time::Duration::ZERO))
            .await
            .expect_err("the member runs");

        let detail = super::timed_out_naming_no_identity(&error);
        assert!(
            detail.contains(&format!("pid {} was not seen to exit", member.pid())),
            "{detail}"
        );
        drop(writer);
        wait().wait_async(None).await.expect("the member exited");
        _ = member.wait();
    }

    /// [`a_kill_tree_that_saw_a_member_with_no_identity_exit_leaves_nothing_to_send_again`](super::a_kill_tree_that_saw_a_member_with_no_identity_exit_leaves_nothing_to_send_again),
    /// awaited.
    ///
    /// Mutant: only another kill ends the record.
    #[cfg(target_os = "linux")]
    #[skuld::test]
    async fn a_tokio_kill_tree_that_saw_a_member_with_no_identity_exit_leaves_nothing_to_send_again() {
        let (member, writer, _) = live_member();
        let name = super::in_its_group(&member);
        drop(writer);
        _ = member.wait();
        let root = super::unreaped_root([Answer::Exited, Answer::Exited]);
        let (fake, sends) = FakeContains::new(Containment::Session, false);
        let child = crate::test_child::over_fake::tokio_child_with(&root, fake.reaching([name]));

        child.kill_tree().await.expect("the member has exited");
        child.kill_tree().await.expect("a killed tree answers Ok");

        assert_eq!(*sends.lock().expect("the sends"), ["kill"]);
    }

    /// See [`kills_after_one_that_ran_out`](super::kills_after_one_that_ran_out).
    #[cfg(target_os = "linux")]
    #[skuld::test]
    fn a_tokio_kill_tree_that_ran_out_ends_the_record_once_it_saw_each_member_with_no_identity_exit() {
        let runtime = ::tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");
        super::kills_after_one_that_ran_out(crate::test_child::over_fake::tokio_child_with, |child| {
            runtime.block_on(child.kill_tree_timeout(std::time::Duration::ZERO))
        });
    }

    /// A `kill_tree` future dropped while it waits for a member with an identity has already seen the one with none
    /// exit: the next call sends nothing.
    ///
    /// Mutant: the record is ended when the whole wait is over.
    #[cfg(target_os = "linux")]
    #[skuld::test]
    async fn a_tokio_kill_tree_dropped_after_it_saw_a_member_with_no_identity_exit_leaves_nothing_to_send_again() {
        use crate::containment::MemberName;

        let (gone, gone_writer, _) = live_member();
        let name = super::in_its_group(&gone);
        drop(gone_writer);
        _ = gone.wait();
        let (running, writer, id) = live_member();
        let root = super::unreaped_root([]);
        let (fake, sends) = FakeContains::new(Containment::Session, false);
        let child = crate::test_child::over_fake::tokio_child_with(
            &root,
            fake.answering_kills_reaching([
                (TreeKillOutcome::Ran(Ok(())), vec![name, MemberName::from(id)]),
                (super::skipped_over_a_reaped_root(), Vec::new()),
            ]),
        );

        {
            let mut killing = pin!(child.kill_tree());
            assert!(
                killing
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending(),
                "a running member is waited for"
            );
        }
        drop(writer);
        child.kill_tree().await.expect("every member has exited");

        assert_eq!(*sends.lock().expect("the sends"), ["kill"]);
        _ = running.wait();
    }

    /// See [`waits_that_check_the_group_of_a_member_with_no_identity`](super::waits_that_check_the_group_of_a_member_with_no_identity).
    #[cfg(target_os = "linux")]
    #[skuld::test]
    fn an_awaited_wait_for_a_member_with_no_identity_checks_that_the_group_is_still_the_roots() {
        use crate::stop::Deadline;

        let runtime = ::tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");
        super::waits_that_check_the_group_of_a_member_with_no_identity(|wait| {
            runtime.block_on(async { wait.wait_async(Deadline::tokio(std::time::Duration::ZERO)).await })
        });
    }

    /// With a deadline far off the awaited wait waits for the member, which a sibling task ends, and answers `Ok`.
    ///
    /// Mutant: a set deadline is treated as already passed.
    #[skuld::test]
    async fn an_awaited_wait_with_time_left_waits_for_its_members() {
        use crate::stop::Deadline;

        crate::tokio::test_runtime::assert_current_thread();
        let (member, writer, id) = live_member();
        let (_, wait) = TreeKill::of(TreeKillOutcome::Ran(Ok(())), &HostKernel)
            .reaching([id])
            .split();
        let done = Cell::new(false);

        let (waited, ()) = ::tokio::join!(
            async {
                let waited = wait
                    .wait_async(Deadline::tokio(std::time::Duration::from_secs(3600)))
                    .await;
                done.set(true);
                waited
            },
            async {
                ::tokio::task::yield_now().await;
                assert!(!done.get(), "the wait resolved while a member was running");
                drop(writer);
            }
        );

        waited.expect("the member exited");
        assert_eq!(id.is_alive(), Liveness::Dead);
        _ = member.wait();
    }

    /// The awaited twin of the sync drain-edge row: a Job's edge that has not fired when the deadline passes is a
    /// timeout naming no member, which says the tree's drain was not seen.
    ///
    /// Mutant: the edge's `MembersRemain` is dropped (`Ok`).
    #[cfg(windows)]
    #[skuld::test]
    async fn an_awaited_job_that_has_not_drained_at_the_deadline_is_a_timeout_naming_no_member() {
        awaited_drain_edge_that_has_not_fired().await;
    }

    /// [`an_awaited_job_that_has_not_drained_at_the_deadline_is_a_timeout_naming_no_member`] for a cgroup leaf.
    #[cfg(target_os = "linux")]
    #[skuld::test]
    async fn an_awaited_leaf_that_has_not_drained_at_the_deadline_is_a_timeout_naming_no_member(
        #[fixture(cgroup)] _group: &Group,
    ) {
        awaited_drain_edge_that_has_not_fired().await;
    }

    #[cfg(any(windows, target_os = "linux"))]
    async fn awaited_drain_edge_that_has_not_fired() {
        use crate::stop::Deadline;

        let (child, writer) = crate::test_child::held_contained_blocker(crate::Stdio::null());
        let edge = child.tree.drain_edge().expect("the tree has a drain edge");
        let (_, wait) =
            TreeKill::listed(TreeKillOutcome::Ran(Ok(())), Vec::new(), Vec::new(), edge, &HostKernel).split();

        let error = wait
            .wait_async(Deadline::tokio(std::time::Duration::ZERO))
            .await
            .expect_err("a member of the tree runs");

        let Error::TimedOut { detail, members, .. } = &error else {
            panic!("{error:?}");
        };
        assert_eq!(members, &[]);
        assert!(detail.contains("the tree's drain was not seen"), "{detail}");
        drop(writer);
        _ = child.wait();
    }
}
