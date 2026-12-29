//! A contained tree's one kill: the mechanism's, which ends the root with the rest. Nothing is sent to
//! the root after it, a tree this handle killed is sent nothing again (unless that kill reached a member with
//! no identity), and a kill that failed is the answer. Every row drives a `Child` over
//! a mechanism and a root of stated answers.

use crate::containment::dispatch::{TreeKillOutcome, Unkilled};
use crate::containment::fake::{FakeContains, SendGate};
use crate::containment::Containment;
use crate::error::Error;
use crate::os_process::fake::{Answer, FakeProcess};
use crate::signal::{Sent, Sig};
use crate::test_child::over_fake::{child_with, front_with, root_looking, ABSENT_PID};

/// A root whose kill is delivered `signals` times, and whose looks answer `exits` ([`root_looking`]).
fn root_signalling(signals: usize, exits: impl IntoIterator<Item = Answer>) -> FakeProcess {
    root_looking(exits).signals((0..signals).map(|_| Ok(Sent::Delivered)))
}

/// A mechanism whose kill completed ends the root with the rest: `kill_tree` sends the root no kill of
/// its own, and waits for it through its handle.
///
/// Mutant: a kill of the root through its handle follows the mechanism's (the backstop).
#[skuld::test]
fn a_kill_tree_sends_the_root_no_kill_after_its_mechanism_kill() {
    let root = root_signalling(1, [Answer::Exited]);
    let (fake, sends) = FakeContains::new(Containment::Session, false);
    let child = child_with(&root, fake);

    child.kill_tree().expect("the mechanism's kill completed");

    assert_eq!(*sends.lock().unwrap(), ["kill"], "one kill of the tree");
    assert_eq!(
        root.signal_calls(),
        [],
        "nothing was sent to the root after the tree's kill"
    );
    assert_eq!(root.looks(), 1, "the root the kill ended was waited for");
}

/// A mechanism whose kill completed but did not reach the root (a process group's root that moved
/// to another group) leaves the root unwaited: `kill_tree` returns without looking at it.
///
/// Mutant: a completed kill is taken to have ended the root, which is then waited for.
#[skuld::test]
fn a_completed_kill_that_did_not_reach_the_root_does_not_wait_for_it() {
    let root = root_signalling(0, [Answer::Exited]);
    let (fake, sends) = FakeContains::new(Containment::ProcessGroup, false);
    let child = child_with(&root, fake.missing_the_root());

    child.kill_tree().expect("the mechanism's kill completed");

    assert_eq!(*sends.lock().unwrap(), ["kill"], "one kill of the tree");
    assert_eq!(root.signal_calls(), [], "nothing was sent to the root");
    assert_eq!(root.looks(), 0, "the root the kill did not reach was not waited for");
}

/// A second `kill_tree` over a tree whose kill did not reach the root sends nothing and still does not
/// wait for the root: its record says no kill reached it.
///
/// Mutant: a tree already killed is taken to have had its root ended, which is then waited for.
#[skuld::test]
fn a_second_kill_tree_after_a_kill_that_did_not_reach_the_root_does_not_wait_for_it() {
    let root = root_signalling(0, [Answer::Exited]);
    let (fake, sends) = FakeContains::new(Containment::ProcessGroup, false);
    let child = child_with(&root, fake.missing_the_root());

    child.kill_tree().expect("the mechanism's kill completed");
    child.kill_tree().expect("a killed tree answers Ok");

    assert_eq!(*sends.lock().unwrap(), ["kill"], "the second call sent nothing");
    assert_eq!(
        root.looks(),
        0,
        "neither call waited for the root the kill did not reach"
    );
}

/// A second `kill_tree` over a tree whose kill reached the root sends nothing and waits for the root
/// again.
///
/// Mutant: a tree already killed is taken to have left its root unreached.
#[skuld::test]
fn a_second_kill_tree_after_a_kill_that_reached_the_root_waits_for_it() {
    let root = root_signalling(0, [Answer::Exited, Answer::Exited]);
    let (fake, sends) = FakeContains::new(Containment::Session, false);
    let child = child_with(&root, fake);

    child.kill_tree().expect("the mechanism's kill completed");
    child.kill_tree().expect("a killed tree answers Ok");

    assert_eq!(*sends.lock().unwrap(), ["kill"], "the second call sent nothing");
    assert_eq!(root.looks(), 2, "each call waited for the root the kill reached");
}

/// A `kill_tree` after a send-only kill that reached the root sends nothing and waits for the root: the
/// send recorded what it reached.
///
/// Mutant: the send-only kill drops the mechanism's word that it reached the root.
#[skuld::test]
fn a_kill_tree_after_a_send_only_kill_that_reached_the_root_waits_for_it() {
    for kind in [Containment::ProcessGroup, Containment::Session, Containment::TreeWalk] {
        let root = root_signalling(0, [Answer::Exited]);
        let (fake, sends) = FakeContains::new(kind, false);
        let child = child_with(&root, fake);

        child.send_kill_tree().expect("the mechanism's kill completed");
        child.kill_tree().expect("a killed tree answers Ok");

        assert_eq!(
            *sends.lock().unwrap(),
            ["kill"],
            "{kind:?}: the second call sent nothing"
        );
        assert_eq!(root.looks(), 1, "{kind:?}: the root the send reached was waited for");
    }
}

/// A tree this handle killed is sent nothing again: a second stop's kill answers `Ok` from the stored
/// state.
///
/// Mutant: every stop kills the tree again.
#[skuld::test]
fn a_tree_this_handle_killed_is_sent_nothing_again() {
    let root = root_signalling(2, []);
    let (fake, sends) = FakeContains::new(Containment::Session, false);
    let child = child_with(&root, fake);

    child.send_kill_tree().expect("the first kill completed");
    child.send_kill_tree().expect("a killed tree answers Ok");

    assert_eq!(*sends.lock().unwrap(), ["kill"], "the second stop sent nothing");
    assert_eq!(root.signal_calls(), [], "nothing was sent to the root");
}

/// A mechanism kill that failed is the answer, as it stated it, and no kill of the root follows it.
///
/// Mutant: a kill of the root through its handle follows the failed kill, and its answer joins the
/// mechanism's.
#[skuld::test]
fn a_failed_mechanism_kill_is_the_answer_with_no_root_kill_after_it() {
    let root = root_signalling(1, []);
    let failed = Error::Containment {
        detail: "the stated kill failed".to_owned(),
        source: None,
    };
    let (fake, _) = FakeContains::new(Containment::Session, false);
    let child = child_with(
        &root,
        fake.answering_kills([TreeKillOutcome::Ran(Err(Unkilled::from(failed)))]),
    );

    let error = child.send_kill_tree().expect_err("the mechanism's kill failed");

    assert!(
        matches!(&error, Error::Containment { detail, source: None } if detail == "the stated kill failed"),
        "the answer is the mechanism's own failure, with nothing beside it: {error:?}"
    );
    assert_eq!(root.signal_calls(), [], "no kill of the root followed the failed kill");
}

/// A walk that found no root kills the root through its handle, once: the mechanism's own route to a
/// root it names by nothing else.
///
/// Mutant: the root is not killed; it is killed twice.
#[skuld::test]
fn a_walk_with_no_root_kills_the_root_through_its_handle_once() {
    let root = root_signalling(1, []);
    let (fake, sends) = FakeContains::new(Containment::TreeWalk, false);
    let child = child_with(&root, fake.answering_kills([TreeKillOutcome::NoRoot(ABSENT_PID, None)]));

    child
        .send_kill_tree()
        .expect_err("a walk that found no root over a tree never settled is Unassessable");

    assert_eq!(*sends.lock().unwrap(), ["kill"], "one kill of the tree");
    assert_eq!(
        root.signal_calls(),
        [Sig::Kill],
        "the root was killed once, through its handle"
    );
}

/// A walk that found no root and whose kill of the root through its handle failed leaves the root:
/// the answer names it beside the walk's word that it found none.
///
/// Mutant: the root's failed kill is dropped, and the answer is the walk's alone.
#[skuld::test]
fn a_walk_with_no_root_whose_root_kill_failed_names_the_root() {
    let root = root_looking([]).signals([Err(std::io::Error::other("refused"))]);
    let (fake, _) = FakeContains::new(Containment::TreeWalk, false);
    let child = child_with(&root, fake.answering_kills([TreeKillOutcome::NoRoot(ABSENT_PID, None)]));

    let error = child.send_kill_tree().expect_err("the root's kill failed");

    let mut chain = std::iter::successors(Some(&error as &dyn std::error::Error), |e| e.source());
    assert!(
        chain.any(|e| matches!(
            e.downcast_ref::<Error>(),
            Some(Error::MemberNotKilled { pid, .. }) if *pid == ABSENT_PID
        )),
        "the root is named: {error:?}"
    );
}

/// A sweep whose walk found no root and whose kill of the root through its handle failed leaves the tree
/// not killed, even where the call's own walk listed the tree: the root may run, so a later `kill_tree`
/// kills again, the root through its handle included.
///
/// Mutant: the tree settles as the walk alone left it (`Killed`), and the failed root kill only joins the
/// answer.
#[skuld::test]
fn a_walk_with_no_root_whose_root_kill_failed_leaves_the_tree_to_a_later_kill() {
    let refused = || Err(std::io::Error::other("refused"));
    let root = root_looking([]).signals([refused(), refused()]);
    let (fake, sends) = FakeContains::new(Containment::TreeWalk, false);
    let child = child_with(
        &root,
        fake.answering_kills([
            TreeKillOutcome::NoRoot(ABSENT_PID, None),
            TreeKillOutcome::NoRoot(ABSENT_PID, None),
        ]),
    );
    let walk = crate::containment::treewalk::WalkToken::new();

    child
        .kill_tree_after(
            "graceful_shutdown_tree",
            None,
            Some(&walk),
            crate::child::RootSeen::MayRun,
        )
        .answer()
        .expect_err("the root's kill failed");

    assert_ne!(
        child.tree.state(),
        crate::containment::dispatch::TreeStatus::Killed,
        "a tree whose root's kill failed is not killed"
    );
    child.kill_tree().expect_err("the root's kill failed again");
    assert_eq!(
        *sends.lock().unwrap(),
        ["kill", "kill"],
        "the later call killed the tree again"
    );
    assert_eq!(
        root.signal_calls(),
        [Sig::Kill, Sig::Kill],
        "each call killed the root through its handle"
    );
}

/// Two `kill_tree` calls at once on one shared child send one kill: the second waits for the first to
/// settle, then finds the tree killed. The first kill is held inside the mechanism until the second is
/// parked; a second kill that reached the mechanism opens it itself.
///
/// Mutant: the state is read, then the kill sent, with no claim between: both send.
#[skuld::test]
fn two_kill_trees_at_once_send_one_kill() {
    let root = root_signalling(0, []);
    let (fake, sends) = FakeContains::new(Containment::Session, false);
    let gate = SendGate::default();
    let child = child_with(&root, fake.missing_the_root().held_at_first_kill(gate.clone()));

    std::thread::scope(|scope| {
        let first = scope.spawn(|| child.kill_tree());
        gate.wait_entered();
        let second = scope.spawn(|| {
            let _opens = crate::wait::block_probe::on_condvar_block({
                let gate = gate.clone();
                move || gate.open()
            });
            child.kill_tree()
        });
        second
            .join()
            .expect("the second call did not panic")
            .expect("a killed tree answers Ok");
        first
            .join()
            .expect("the first call did not panic")
            .expect("the mechanism's kill completed");
    });

    assert_eq!(*sends.lock().unwrap(), ["kill"], "one kill of the tree");
}

/// A stated member, which no process is.
#[cfg(unix)]
fn member(pid: u32) -> crate::identity::ProcessId {
    crate::identity::ProcessId::from_parts_for_test(pid, crate::identity::Key::for_test(1))
}

/// The sighting of a `SIGTERM` walk that found `members` and read every process it met, from a root that ran.
#[cfg(unix)]
fn whole(members: &[crate::identity::ProcessId]) -> crate::containment::treewalk::Sighting {
    crate::containment::treewalk::Sighting::Listing(crate::test_child::over_fake::whole_listing(members.to_vec()))
}

fn tree_of(fake: FakeContains) -> crate::containment::Tree {
    crate::containment::Tree::contained(crate::containment::Mechanism::Fake(fake))
}

/// A send-only kill of `tree`: the sweep of the graceful shutdown `walk`, or (`None`) another caller's kill.
fn kill_of(
    tree: &crate::containment::Tree,
    walk: Option<&crate::containment::treewalk::WalkToken>,
) -> Result<(), Error> {
    use crate::containment::{Call, KillTree};
    let walk_follows = &|| false;
    tree.kill(None, Call { walk, walk_follows }, KillTree::SendOnly).answer
}

/// Another thread's kill of `tree`, sent while the stop of `call` is held at `gate` inside the mechanism. The
/// stop goes on when the kill waits for the tree's claim, or once the kill has returned. Answers the kill's
/// answer, and whether it waited.
fn kill_during_a_stop(
    tree: &crate::containment::Tree,
    gate: &SendGate,
    call: Option<&crate::containment::treewalk::WalkToken>,
) -> (Result<(), Error>, bool) {
    std::thread::scope(|scope| {
        let stop = scope.spawn(|| {
            let how = crate::child::graceful::fault::default_stop();
            tree.terminate(ABSENT_PID, None, call, how)
        });
        gate.wait_entered();
        let kill = scope.spawn(|| {
            let waited = std::rc::Rc::new(std::cell::Cell::new(false));
            let _opens = crate::wait::block_probe::on_condvar_block({
                let (gate, waited) = (gate.clone(), waited.clone());
                move || {
                    waited.set(true);
                    gate.open();
                }
            });
            (kill_of(tree, None), waited.get())
        });
        let killed = kill.join();
        gate.open();
        let stopped = stop.join().expect("the stop did not panic");
        assert!(
            matches!(
                stopped,
                crate::containment::TerminateOutcome::Sent { result: Ok(()), .. }
            ),
            "{stopped:?}"
        );
        killed.expect("the kill did not panic")
    })
}

/// A `kill_tree` that comes while a graceful shutdown's `SIGTERM` walk is still sending kills a member the
/// walk did not list, under a root whose exit has begun. The shutdown's sweep does not vouch for the tree: what
/// else was forked since the walk may run.
///
/// Mutants: the walk takes no claim; it takes the claim only to record its list.
#[cfg(unix)]
#[skuld::test]
fn a_kill_during_a_shutdowns_walk_that_meets_an_unlisted_member_leaves_the_sweep_unassessable() {
    let (listed, forked) = (member(8), member(9));
    let gate = SendGate::default();
    let (fake, _) = FakeContains::new(Containment::TreeWalk, false);
    let tree = tree_of(
        fake.seeing([whole(&[listed])])
            .held_at_first_terminate(gate.clone())
            .answering_kills([
                TreeKillOutcome::RootExiting(ABSENT_PID, None),
                TreeKillOutcome::NoRoot(ABSENT_PID, None),
            ])
            .handling([vec![listed, forked]]),
    );
    let shutdown = tree.shutdown_call();

    let (killed, _) = kill_during_a_stop(&tree, &gate, Some(&shutdown.1));
    let swept = kill_of(&tree, Some(&shutdown.1));

    assert!(matches!(killed, Err(Error::Unassessable { .. })), "{killed:?}");
    assert!(matches!(swept, Err(Error::Unassessable { .. })), "{swept:?}");
    assert_ne!(tree.state(), crate::containment::dispatch::TreeStatus::Killed);
}

/// A `kill_tree` that comes while a graceful shutdown's `SIGTERM` walk is still sending finds the root gone, and
/// ends a member that an earlier `terminate_tree` left held. The shutdown listed that member while the root ran,
/// so its sweep vouches for the tree.
///
/// Mutants: the walk takes no claim; it takes the claim only to record its list.
#[cfg(unix)]
#[skuld::test]
fn a_kill_during_a_shutdowns_walk_that_ends_a_listed_member_leaves_the_sweep_ok() {
    let listed = member(8);
    let gate = SendGate::default();
    let (fake, _) = FakeContains::new(Containment::TreeWalk, false);
    let tree = tree_of(
        fake.seeing([whole(&[listed])])
            .held_at_first_terminate(gate.clone())
            .answering_kills([
                TreeKillOutcome::NoRoot(ABSENT_PID, None),
                TreeKillOutcome::NoRoot(ABSENT_PID, None),
            ])
            .killing_again([listed]),
    );
    tree.hold_walked(whole(&[listed]), None);
    let shutdown = tree.shutdown_call();

    let (killed, _) = kill_during_a_stop(&tree, &gate, Some(&shutdown.1));
    let swept = kill_of(&tree, Some(&shutdown.1));

    assert!(matches!(killed, Err(Error::Unassessable { .. })), "{killed:?}");
    swept.expect("the shutdown's walk listed the member");
    assert_eq!(tree.state(), crate::containment::dispatch::TreeStatus::Killed);
}

/// A `kill_tree` comes while a `terminate_tree` is still sending to a tree that a graceful shutdown has listed. The
/// kill vouches for the tree, and the list that the `terminate_tree` made before it takes nothing from that: the
/// shutdown's sweep is `Ok`.
///
/// Mutants: the walk takes no claim; it takes the claim only to record its list.
#[cfg(unix)]
#[skuld::test]
fn a_kill_during_a_separate_terminate_tree_leaves_the_tree_killed_for_a_shutdowns_sweep() {
    let listed = member(8);
    let gate = SendGate::default();
    let (fake, _) = FakeContains::new(Containment::TreeWalk, false);
    let tree = tree_of(
        fake.seeing([whole(&[listed])])
            .held_at_first_terminate(gate.clone())
            .answering_kills([TreeKillOutcome::Ran(Ok(())), TreeKillOutcome::NoRoot(ABSENT_PID, None)])
            .handling([vec![listed]]),
    );
    let shutdown = tree.shutdown_call();
    tree.hold_walked(whole(&[listed]), Some(&shutdown.1));

    let (killed, _) = kill_during_a_stop(&tree, &gate, None);
    let swept = kill_of(&tree, Some(&shutdown.1));

    killed.expect("the kill's walk left nothing");
    swept.expect("the kill vouched for the tree");
    assert_eq!(tree.state(), crate::containment::dispatch::TreeStatus::Killed);
}

/// A `terminate_tree` that comes while a `kill_tree` runs waits for it and then sends nothing: the members it would
/// find are dying from the kill. It is `Ok`, and so is the sweep of a graceful shutdown that listed the tree before.
///
/// Mutant: a killed tree is walked.
#[cfg(unix)]
#[skuld::test]
fn a_terminate_tree_during_a_kill_tree_sends_nothing_to_the_killed_tree() {
    let listed = member(8);
    let gate = SendGate::default();
    let root = root_looking([]);
    let (fake, sends) = FakeContains::new(Containment::TreeWalk, false);
    let child = child_with(&root, fake.seeing([whole(&[listed])]).held_at_first_kill(gate.clone()));
    let shutdown = child.tree.shutdown_call();
    child.tree.hold_walked(whole(&[listed]), Some(&shutdown.1));

    let stopped = std::thread::scope(|scope| {
        let kill = scope.spawn(|| kill_of(&child.tree, None));
        gate.wait_entered();
        let stop = scope.spawn(|| {
            let _opens = crate::wait::block_probe::on_condvar_block({
                let gate = gate.clone();
                move || gate.open()
            });
            child.terminate_tree()
        });
        let stopped = stop.join();
        gate.open();
        kill.join()
            .expect("the kill did not panic")
            .expect("the kill's walk left nothing");
        stopped.expect("the stop did not panic")
    });
    let swept = kill_of(&child.tree, Some(&shutdown.1));

    assert_eq!(*sends.lock().unwrap(), ["kill"], "the killed tree is sent nothing");
    assert_eq!(root.signal_calls(), [], "nor is its root");
    stopped.expect("a killed tree answers Ok");
    swept.expect("the kill vouched for the tree");
}

/// A `terminate_tree_timeout` that comes while a `kill_tree` runs waits for it with no bound, though its timeout has
/// passed. The kill fails and leaves the tree to the stop, which is then sent.
///
/// Mutants: the wait ends at the deadline; a deadline that passed refuses the send.
#[cfg(unix)]
#[skuld::test]
fn a_timed_terminate_tree_waits_for_a_kill_past_its_timeout_and_is_then_sent() {
    let gate = SendGate::default();
    let root = root_looking([]);
    let failed = TreeKillOutcome::Ran(Err(Unkilled::from(Error::Containment {
        detail: "the stated kill failed".to_owned(),
        source: None,
    })));
    let (fake, sends) = FakeContains::new(Containment::TreeWalk, false);
    let child = child_with(&root, fake.held_at_first_kill(gate.clone()).answering_kills([failed]));

    let (killed, stopped, armed) = std::thread::scope(|scope| {
        let kill = scope.spawn(|| kill_of(&child.tree, None));
        gate.wait_entered();
        let stop = scope.spawn(|| {
            let armed = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
            let _opens = crate::wait::block_probe::on_condvar_block_with({
                let (gate, armed) = (gate.clone(), armed.clone());
                move |timeout| {
                    armed.borrow_mut().push(timeout);
                    gate.open();
                }
            });
            let stopped = child.terminate_tree_timeout(std::time::Duration::ZERO);
            (stopped, armed.take())
        });
        let stopped = stop.join();
        gate.open();
        let killed = kill.join().expect("the kill did not panic");
        let (stopped, armed) = stopped.expect("the stop did not panic");
        (killed, stopped, armed)
    });

    assert_eq!(armed, [None], "the stop waited for the kill, with no bound");
    killed.expect_err("the stated kill failed");
    assert_eq!(*sends.lock().unwrap(), ["kill", "terminate"]);
    stopped.expect("the stop was sent");
}

/// A kill does not wait for a stop that makes no walk: that stop has nothing to record on the tree, so its order
/// with the kill does not matter. On Windows no stop makes one, a tree walk's included.
///
/// Mutants: the stop of every mechanism takes the tree's claim; a tree walk's takes it on Windows too.
#[skuld::test]
fn a_kill_does_not_wait_for_a_stop_that_makes_no_walk() {
    let mut waits = Vec::new();
    for kind in [
        Containment::CgroupV2,
        Containment::JobObject,
        Containment::ProcessGroup,
        Containment::Session,
        Containment::FdMarker,
        #[cfg(windows)]
        Containment::TreeWalk,
    ] {
        let gate = SendGate::default();
        let (fake, sends) = FakeContains::new(kind, false);
        let tree = tree_of(fake.held_at_first_terminate(gate.clone()));

        let (killed, waited) = kill_during_a_stop(&tree, &gate, None);

        killed.expect("the mechanism's kill completed");
        assert_eq!(*sends.lock().unwrap(), ["terminate", "kill"], "{kind:?}");
        if waited {
            waits.push(kind);
        }
    }
    assert!(waits.is_empty(), "the kill waited for the stop: {waits:?}");
}

/// A walk that found no root kills the root through its handle, and the root's record is written when
/// that send made the root's exit certain: delivered, or the exit found begun. A root found gone (reaped
/// already) is recorded by nothing, for this handle cannot wait for it; a refused send leaves it running.
///
/// Mutant: the record follows a second criterion, where a root found gone ended.
#[skuld::test]
fn a_walk_with_no_root_records_the_root_ended_when_its_kill_made_the_exit_certain() {
    let rows: [(&str, crate::os_process::fake::SignalAnswer, bool); 4] = [
        ("delivered", Ok(Sent::Delivered), true),
        ("exit begun", Ok(Sent::Exited { seen: false }), true),
        ("gone", Ok(Sent::Gone), false),
        ("refused", Err(std::io::Error::other("refused")), false),
    ];
    for (row, answer, ended) in rows {
        let root = root_looking([]).signals([answer]);
        let (fake, _) = FakeContains::new(Containment::TreeWalk, false);
        let child = child_with(&root, fake.answering_kills([TreeKillOutcome::NoRoot(ABSENT_PID, None)]));

        _ = child.send_kill_tree();

        assert_eq!(
            root.signal_calls(),
            [Sig::Kill],
            "{row}: the root was killed through its handle"
        );
        assert_eq!(child.proc.exit().is_certain(), ended, "{row}: the root's record");
    }
}

/// A root whose exit a wait has recorded is sent nothing after a walk that found no root. No kill reached it, so its
/// exit is not recorded as certain, and the call does not look for it.
///
/// Mutant: an exit recorded before the kill counts as one that the kill found begun.
#[skuld::test]
fn a_walk_with_no_root_over_a_recorded_exit_sends_nothing_and_does_not_look_for_it() {
    use crate::os_process::child::ExitRecord;
    use crate::os_process::fake::ReapAnswer;

    let exit = ExitRecord::Status(std::process::ExitStatus::default());
    let root = root_looking([Answer::Exited]).reaps([ReapAnswer::Exited(exit)]);
    let (fake, _) = FakeContains::new(Containment::TreeWalk, false);
    let child = child_with(&root, fake.answering_kills([TreeKillOutcome::NoRoot(ABSENT_PID, None)]));
    child.proc.wait(None).expect("the exit is recorded");
    let looks = root.looks();

    _ = child.kill_tree();

    assert_eq!(root.signal_calls(), [], "nothing was sent to the root");
    assert!(!child.proc.exit().is_certain(), "no kill made the exit certain");
    assert_eq!(root.looks(), looks, "the exit is not looked for again");
}

/// A skip whose root's number may name another process kills the root alone through its handle, and the
/// root's record follows that send as for any other: written when it was delivered, not when it found
/// the root gone.
///
/// Mutant: as for the walk with no root.
#[cfg(unix)]
#[skuld::test]
fn a_skip_that_kills_the_root_alone_records_the_root_ended_when_its_kill_was_delivered() {
    use crate::containment::{Refusal, Skip, Why};

    let rows: [(&str, crate::os_process::fake::SignalAnswer, bool); 2] = [
        ("delivered", Ok(Sent::Delivered), true),
        ("gone", Ok(Sent::Gone), false),
    ];
    for (row, answer, ended) in rows {
        let skip = Skip {
            action: format!("signal its process group (pgid {ABSENT_PID})"),
            why: Why::MayNameAnother(Refusal::Unpinned(ABSENT_PID), None),
            root_alone: true,
            no_holder_reached: false,
            holders: None,
        };
        let root = root_looking([]).signals([answer]);
        let (fake, _) = FakeContains::new(Containment::ProcessGroup, false);
        let child = child_with(&root, fake.answering_kills([TreeKillOutcome::Skipped(skip)]));

        _ = child.send_kill_tree();

        assert_eq!(root.signal_calls(), [Sig::Kill], "{row}: the root was killed alone");
        assert_eq!(child.proc.exit().is_certain(), ended, "{row}: the root's record");
    }
}

/// A kill that made no walk ends a member that a graceful shutdown listed, and kills the root through its handle.
/// Every answer of that send but an error shows that the root does not run, one that finds it gone included, so the
/// shutdown's sweep still stands on its list. After an error the root may run, and start others.
///
/// Mutant, for each kill: a root found gone is not taken to have ended.
#[skuld::test]
fn a_kill_that_made_no_walk_keeps_a_calls_list_unless_the_roots_own_kill_failed() {
    use crate::containment::treewalk::{Sighting, WalkToken};
    use crate::containment::{Call, KillTree};
    use crate::identity::{Key, ProcessId};
    use crate::os_process::fake::SignalAnswer;

    type Outcome = fn() -> TreeKillOutcome;
    let kills: &[(&str, Outcome)] = &[
        ("a walk not made", || {
            TreeKillOutcome::Unwalked(Error::Unassessable {
                detail: "the process table could not be read".into(),
                source: None,
            })
        }),
        #[cfg(unix)]
        ("a skip that leaves the root to its handle", || {
            use crate::containment::{Refusal, Skip, Why};
            TreeKillOutcome::Skipped(Skip {
                action: format!("signal its process group (pgid {ABSENT_PID})"),
                why: Why::MayNameAnother(Refusal::Unpinned(ABSENT_PID), None),
                root_alone: true,
                no_holder_reached: false,
                holders: None,
            })
        }),
    ];
    let member = ProcessId::from_parts_for_test(8, Key::for_test(1));
    let mut wrong = Vec::new();
    for (kill, outcome) in kills {
        let answers: [(&str, SignalAnswer, bool); 4] = [
            ("delivered", Ok(Sent::Delivered), true),
            ("exit begun", Ok(Sent::Exited { seen: false }), true),
            ("gone", Ok(Sent::Gone), true),
            ("refused", Err(std::io::Error::other("refused")), false),
        ];
        for (answer, sent, stands) in answers {
            let root = root_looking([]).signals([sent, Ok(Sent::Gone)]);
            let (fake, _) = FakeContains::new(Containment::TreeWalk, false);
            let child = child_with(
                &root,
                fake.answering_kills([outcome(), TreeKillOutcome::NoRoot(ABSENT_PID, None)])
                    .killing_again([member]),
            );
            let shutdown = WalkToken::new();
            let listing = crate::test_child::over_fake::whole_listing(vec![member]);
            child.tree.hold_walked(Sighting::Listing(listing), Some(&shutdown));
            let handle = child.proc.hold(child.pid());
            let kill_of = |walk| {
                let walk_follows = &|| false;
                let killed = child
                    .tree
                    .kill(Some(&handle), Call { walk, walk_follows }, KillTree::SendOnly);
                killed.answer
            };

            _ = kill_of(None);
            let swept = kill_of(Some(&shutdown));

            assert_eq!(root.signal_calls(), [Sig::Kill, Sig::Kill], "{kill}, {answer}");
            let as_stated = match &swept {
                Ok(()) => stands,
                Err(Error::Unassessable { .. }) => !stands,
                Err(_) => false,
            };
            if !as_stated {
                wrong.push((*kill, answer, swept));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:?}");
}

/// A kill ends a member that a graceful shutdown listed, and says nothing of the root itself. The shutdown's list then
/// stands only where an earlier kill through the root's handle made the root's exit certain: else the root may run, and
/// start others.
///
/// Mutant: the tree's kill settles without the root's record.
#[skuld::test]
fn a_kill_that_says_nothing_of_the_root_keeps_a_shutdowns_list_over_a_root_killed_before() {
    use crate::containment::treewalk::{Sighting, WalkToken};
    use crate::containment::{Call, KillTree};
    use crate::identity::{Key, ProcessId};

    type Outcome = fn() -> TreeKillOutcome;
    let kills: &[(&str, Outcome)] = &[
        ("a walk that could not read the root's exit flag", || {
            TreeKillOutcome::ExitUnread(Error::Unassessable {
                detail: "the root's exit flag could not be read".into(),
                source: None,
            })
        }),
        #[cfg(unix)]
        ("a skip that sends the root nothing", || {
            use crate::containment::{Refusal, Skip, Why};
            TreeKillOutcome::Skipped(Skip {
                action: format!("walk the process table from the root's pid (root pid {ABSENT_PID})"),
                why: Why::MayNameAnother(Refusal::Unpinned(ABSENT_PID), None),
                root_alone: false,
                no_holder_reached: false,
                holders: None,
            })
        }),
    ];
    let member = ProcessId::from_parts_for_test(8, Key::for_test(1));
    let mut wrong = Vec::new();
    for (kill, outcome) in kills {
        for killed_before in [true, false] {
            let sent = killed_before.then_some(Ok(Sent::Delivered));
            let root = root_looking([]).signals(sent.into_iter().chain([Ok(Sent::Gone)]));
            let (fake, _) = FakeContains::new(Containment::TreeWalk, false);
            let child = child_with(
                &root,
                fake.missing_the_root()
                    .answering_kills([outcome(), TreeKillOutcome::NoRoot(ABSENT_PID, None)])
                    .killing_again([member]),
            );
            let shutdown = WalkToken::new();
            let listing = crate::test_child::over_fake::whole_listing(vec![member]);
            child.tree.hold_walked(Sighting::Listing(listing), Some(&shutdown));
            if killed_before {
                child.proc.signal(Sig::Kill).expect("the kill was delivered");
            }
            let handle = child.proc.hold(child.pid());
            let kill_of = |walk| {
                let walk_follows = &|| false;
                let killed = child
                    .tree
                    .kill(Some(&handle), Call { walk, walk_follows }, KillTree::SendOnly);
                killed.answer
            };

            _ = kill_of(None);
            let swept = kill_of(Some(&shutdown));

            let as_stated = match &swept {
                Ok(()) => killed_before,
                Err(Error::Unassessable { .. }) => !killed_before,
                Err(_) => false,
            };
            if !as_stated {
                wrong.push((*kill, killed_before, swept));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:?}");
}

/// `kill_tree` over an elevation front the rule found exited, whose root kill the OS refuses (a root-owned
/// zombie keeps its credentials), as `outcome` sends the kill to the root alone. The refusal is the exit's
/// own: the root's record is written, and `kill_tree` does not look for the exit again, for the refusal or to wait.
fn kill_tree_over_an_exited_front_whose_kill_is_refused(containment: Containment, outcome: TreeKillOutcome) {
    use crate::os_process::child::{ExitRecord, PeekOutcome};

    let exited = Ok(PeekOutcome::Exit(ExitRecord::Status(Default::default())));
    let root = root_looking([Answer::Err(std::io::ErrorKind::InvalidData)])
        .peeks([exited])
        .signals([Err(std::io::ErrorKind::PermissionDenied.into())]);
    let (fake, _) = FakeContains::new(containment, false);
    let child = front_with(&root, fake.answering_kills([outcome]));

    _ = child.kill_tree();

    assert_eq!(
        root.signal_calls(),
        [Sig::Kill],
        "the root was killed through its handle"
    );
    assert!(child.proc.exit().is_certain(), "the root's record");
    assert_eq!(root.looks(), 0, "the exit the rule saw is not looked for again");
}

/// Over a walk that found no root.
///
/// Mutants: a refused kill of an exited front answers an exit that is not recorded; the front joins the wait though
/// the rule saw its exit.
#[skuld::test]
fn a_refused_kill_of_an_exited_front_records_it_ended_over_a_walk_with_no_root() {
    kill_tree_over_an_exited_front_whose_kill_is_refused(
        Containment::TreeWalk,
        TreeKillOutcome::NoRoot(ABSENT_PID, None),
    );
}

/// Over a skip that leaves the root to its own kill.
///
/// Mutants: as for the walk with no root.
#[cfg(unix)]
#[skuld::test]
fn a_refused_kill_of_an_exited_front_records_it_ended_over_a_skip_that_kills_the_root_alone() {
    use crate::containment::{Refusal, Skip, Why};

    let skip = Skip {
        action: format!("signal its process group (pgid {ABSENT_PID})"),
        why: Why::MayNameAnother(Refusal::Unpinned(ABSENT_PID), None),
        root_alone: true,
        no_holder_reached: false,
        holders: None,
    };
    kill_tree_over_an_exited_front_whose_kill_is_refused(Containment::ProcessGroup, TreeKillOutcome::Skipped(skip));
}

/// The rule saw a front exited, the walk's kill of it is refused, and any further look would fail. The exit that was
/// seen stays true: the root is recorded ended, and the tree's kill answers as over any exited root with no member
/// found, `Unassessable`, with neither the refusal nor a look's failure.
///
/// Mutant: the root of the tree's kill reads its exit again, though the rule saw it.
#[cfg(unix)]
#[skuld::test]
fn a_tree_kill_of_a_front_the_rule_saw_exited_does_not_look_again_when_its_kill_is_refused() {
    use crate::child::front_kill_tests::{cat, spawn_as};
    use crate::containment::dispatch::TreeStatus;
    use crate::elevation::{Backend, ElevatedVia};
    use crate::os_process::child::{ExitRecord, PeekOutcome};

    let mut cmd = cat();
    cmd.contain_with(crate::ContainMode::TreeWalk);
    // The marker would kill the root by its identity, not through the handle the script is over.
    #[cfg(target_os = "macos")]
    cmd.suppress_fd_marker();
    let (mut child, stdin) = spawn_as(cmd, ElevatedVia::Wrapped(Backend::Sudo));
    let fake = child.proc.script_over(|f| {
        f.peeks_always(|| Ok(PeekOutcome::Exit(ExitRecord::Status(Default::default()))))
            .signals([crate::os_process::fake::failed_signal(libc::EPERM)])
            .exits([Answer::Err(std::io::ErrorKind::InvalidData)])
    });

    let killed = child.send_kill_tree();

    assert_eq!(fake.signal_calls(), [Sig::Kill], "the walk sent the root its one kill");
    assert!(
        matches!(&killed, Err(Error::Unassessable { detail, source: None }) if detail.contains("has exited")),
        "{killed:?}"
    );
    assert!(child.proc.exit().is_certain(), "the root's record");
    assert_ne!(child.tree.state(), TreeStatus::Killed, "no walk vouches for the tree");
    drop(stdin);
}

/// The rule saw a front exited, the tree's walk is not made, and any further look would fail. No walk from an exited
/// root can follow, so the front is killed through its handle now, and is recorded ended.
///
/// Mutant: whether a walk follows is read again, though the rule saw the exit.
#[cfg(unix)]
#[skuld::test]
fn a_walk_not_made_over_a_front_the_rule_saw_exited_is_not_left_for_a_later_walk() {
    use crate::os_process::child::{ExitRecord, PeekOutcome};

    let unwalked = TreeKillOutcome::Unwalked(Error::Unassessable {
        detail: "the process table could not be read".into(),
        source: None,
    });
    let root = root_looking([Answer::Err(std::io::ErrorKind::InvalidData)])
        .peeks([Ok(PeekOutcome::Exit(ExitRecord::Status(Default::default())))])
        .signals([Ok(crate::signal::Sent::Exited { seen: false })]);
    let (fake, _) = FakeContains::new(Containment::TreeWalk, false);
    let child = front_with(&root, fake.answering_kills([unwalked]));

    _ = child.send_kill_tree();

    assert_eq!(root.signal_calls(), [Sig::Kill], "the root's own kill");
    assert!(child.proc.exit().is_certain(), "the root's record");
}

/// A skip leaves the root to its own kill, which is refused, and the look whether it has exited fails. The tree's
/// kill answers the skip's `Unassessable`, with the refusal alone below it; the look's error is one debug line.
///
/// Mutants: the look's error is dropped without a line; a look that failed is taken as an exit.
#[cfg(unix)]
#[skuld::test]
fn a_skip_whose_root_refuses_its_kill_and_cannot_be_looked_at_answers_the_skip_over_the_refusal_alone() {
    use crate::containment::{Refusal, Skip, Why};

    let skip = Skip {
        action: format!("signal its process group (pgid {ABSENT_PID})"),
        why: Why::MayNameAnother(Refusal::Unpinned(ABSENT_PID), None),
        root_alone: true,
        no_holder_reached: false,
        holders: None,
    };
    crate::log_capture::install();
    let root = root_looking([Answer::Err(std::io::ErrorKind::InvalidData)])
        .signals([crate::os_process::fake::failed_signal(libc::EPERM)]);
    let (fake, _) = FakeContains::new(Containment::ProcessGroup, false);
    let child = child_with(&root, fake.answering_kills([TreeKillOutcome::Skipped(skip)]));

    let mark = crate::log_capture::mark();
    let error = child.send_kill_tree().expect_err("the root refused its kill");

    assert!(
        matches!(&error, Error::Unassessable { detail, .. } if detail.contains("signal its process group")),
        "{error:?}"
    );
    let below: Vec<_> = error
        .failures_below()
        .into_iter()
        .map(|e| crate::error::said(e))
        .collect();
    let refusal = crate::error::io_said(std::io::Error::from_raw_os_error(libc::EPERM));
    assert_eq!(below, std::slice::from_ref(&refusal), "{error:?}");
    let look = crate::error::io_said(std::io::Error::from(std::io::ErrorKind::InvalidData));
    let lines = crate::log_capture::records_since_on_current_thread(mark, "could not be looked at");
    assert!(
        matches!(lines.as_slice(), [(log::Level::Debug, line)] if line.contains(&look) && line.contains(&refusal)),
        "{lines:?}"
    );
}

/// A second `kill_tree` over a killed tree whose drain edge does not prove it empty (a macOS marker's EOF, which an
/// orphan holding the marker keeps from firing) waits for the members the first kill reached, not for the
/// edge, which the first kill never waited on either. The first block of the second call ends the orphan,
/// so a call that waits on the edge returns, and the assertion names it.
///
/// Mutant: the killed tree's wait is for the tree's edge, whatever it proves.
#[cfg(target_os = "macos")]
#[skuld::test]
fn a_second_kill_tree_over_an_advisory_edge_waits_for_the_reached_members_alone() {
    use std::cell::Cell;
    use std::os::fd::{AsFd, OwnedFd};
    use std::rc::Rc;

    use crate::containment::fdmarker::{pipe_handle_of, Marker, PreparedMarker};

    let mut cmd = crate::test_child::command(crate::test_child::Console::Hidden);
    cmd.executable("/bin/sh").args(["sh", "-c", "exec cat >/dev/null"]);
    cmd.fd(0, crate::Stdio::pipe_in()).expect("stdin pipe");
    cmd.fd(3, crate::Stdio::pipe_out()).expect("marker pipe");
    let mut orphan = cmd.spawn().expect("spawn the orphan that holds the marker");
    let read = orphan.fd_read_end(3.into()).expect("marker read end");
    let orphan_stdin = Rc::new(Cell::new(Some(
        orphan.fd_write_end(crate::Fd::STDIN).expect("stdin write end"),
    )));
    let handle = pipe_handle_of(read.as_fd()).expect("handle");
    let marker = Marker::new(
        PreparedMarker {
            read: OwnedFd::from(read),
            handle,
            fd: 3,
            kernel: crate::identity::spawn_kernel(crate::identity::HostKernel),
        },
        crate::containment::fdmarker::fdmarker_tests::inert_root(),
        None,
    );
    let (member, member_stdin, member_id) = crate::test_child::over_fake::live_member();
    drop(member_stdin);
    member.wait().expect("the member exits on its own and is reaped");
    let root = root_signalling(0, []);
    let (fake, sends) = FakeContains::new(Containment::FdMarker, false);
    let child = child_with(&root, fake.missing_the_root().reaching([member_id]).with_edge(marker));
    child.kill_tree().expect("the mechanism's kill completed");

    let blocked = Rc::new(Cell::new(false));
    let _ends_the_orphan = crate::wait::block_probe::on_blocking({
        let (blocked, orphan_stdin) = (blocked.clone(), orphan_stdin.clone());
        move || {
            blocked.set(true);
            drop(orphan_stdin.take());
        }
    });
    child.kill_tree().expect("a killed tree answers Ok");

    assert!(
        !blocked.get(),
        "the second call blocked, on the edge the first never waited on"
    );
    assert_eq!(*sends.lock().unwrap(), ["kill"], "the second call sent nothing");
    drop(orphan_stdin.take());
    _ = orphan.wait();
}
