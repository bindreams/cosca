//! `Child::kill_tree_timeout` and `tokio::Child::kill_tree_timeout`: one deadline for the wait after the kill, the
//! kill always sent, and `TimedOut` naming what was not seen to exit. Each row drives a `Child` over a root of
//! stated answers and a fake mechanism whose kill states it reached a real held member, which only the test ends.

use std::cell::Cell;
use std::rc::Rc;
use std::time::Duration;

#[cfg(any(target_os = "linux", windows))]
use crate::containment::fake::undrained_edge;
use crate::containment::fake::{drained_edge, FakeContains, SendGate, EDGE_KIND};
use crate::containment::Containment;
use crate::error::Error;
use crate::identity::Liveness;
use crate::os_process::fake::Answer;
#[cfg(feature = "tokio")]
use crate::test_child::over_fake::tokio_child_with;
use crate::test_child::over_fake::{child_with, ended_at_the_block, live_member, root_looking, the_root};
use crate::wait::block_probe;

/// A timeout of zero still sends the kill, then looks once at the member it reached and at the root, blocks on
/// neither, and answers `TimedOut` naming both. The root's second answer is the one a wait with no bound would
/// take.
///
/// Mutants: the wait has no deadline (it blocks on the member, which the block ends, and answers `Ok`); the call
/// returns `TimedOut` with no kill once the deadline has passed; the root is left out of `members`.
#[skuld::test]
fn a_kill_tree_timeout_of_zero_sends_the_kill_and_names_the_member_and_the_root_still_running() {
    let (member, writer, id) = live_member();
    let root = root_looking([Answer::Running, Answer::Exited]);
    let (fake, sends) = FakeContains::new(Containment::Session, false);
    let child = child_with(&root, fake.reaching([id]));
    let writer = Rc::new(Cell::new(Some(writer)));
    let blocked = Rc::new(Cell::new(false));
    let _blocking = block_probe::on_blocking({
        let (writer, blocked) = (writer.clone(), blocked.clone());
        move || {
            blocked.set(true);
            drop(writer.take());
        }
    });

    let answer = child.kill_tree_timeout(Duration::ZERO);

    assert!(!blocked.get(), "a wait blocked past the call's deadline: {answer:?}");
    let Err(Error::TimedOut { members, .. }) = &answer else {
        panic!("the member and the root were running at their one look: {answer:?}");
    };
    let mut named = vec![id];
    named.extend(the_root(&child));
    assert_eq!(members, &named);
    assert_eq!(sends.lock().unwrap().as_slice(), ["kill"], "the kill is always sent");
    assert_eq!(root.looks(), 1, "one look at the root");
    assert_eq!(id.is_alive(), Liveness::Alive, "the fake killed nothing");
    drop(writer.take());
    _ = member.wait();
}

/// With time left the call waits for the member (which ends at the block) and for the root, as `kill_tree` does,
/// and answers `Ok`; every block is armed within the timeout.
///
/// Mutants: the deadline is dropped (a block is armed for ever); a set deadline counts as passed (`TimedOut`).
#[skuld::test]
fn a_kill_tree_timeout_with_time_left_waits_for_what_the_kill_reached() {
    let timeout = Duration::from_secs(3600);
    let (member, writer, id) = live_member();
    let root = root_looking([Answer::Running, Answer::Exited]);
    let (fake, _) = FakeContains::new(Containment::Session, false);
    let child = child_with(&root, fake.reaching([id]));
    let writer = Rc::new(Cell::new(Some(writer)));
    let _blocking = block_probe::on_blocking({
        let writer = writer.clone();
        move || drop(writer.take())
    });
    block_probe::take();

    child
        .kill_tree_timeout(timeout)
        .expect("the member and the root exited within the timeout");

    let armed = block_probe::take();
    assert!(
        !armed.is_empty() && armed.iter().all(|armed| armed.is_some_and(|armed| armed <= timeout)),
        "the call blocked, armed within the timeout: {armed:?}"
    );
    assert_eq!(
        id.is_alive(),
        Liveness::Dead,
        "the member exited before the call returned"
    );
    assert_eq!(root.looks(), 2, "the call waited until the root's exit showed");
    _ = member.wait();
}

/// The wait for the root is bounded too: a root still running when the deadline passes during its wait is
/// `TimedOut` naming it, after one more look. The clock is frozen and each block moves it on by what it is armed for,
/// so the wait is armed for the whole timeout and ends exactly at the deadline. The root's third answer is the one
/// a wait with no bound would take.
///
/// Mutants: the root's wait has no deadline (it is armed for ever, and answers `Ok`); the call answers `TimedOut`
/// without the look at the deadline.
#[skuld::test]
fn a_kill_tree_timeout_that_runs_out_in_the_roots_wait_names_the_root() {
    use crate::wait::test_clock::{advance, FrozenClockGuard};

    let timeout = Duration::from_secs(10);
    let root = root_looking([Answer::Running, Answer::Running, Answer::Exited]);
    let (fake, sends) = FakeContains::new(Containment::Session, false);
    let child = child_with(&root, fake);
    let (_clock, _) = FrozenClockGuard::install();
    let _blocks = block_probe::on_each_block(|block| {
        if let Some(armed) = block.armed {
            advance(armed);
        }
    });
    block_probe::take();

    let answer = child.kill_tree_timeout(timeout);

    assert_eq!(
        block_probe::take(),
        [Some(timeout)],
        "one wait, for the root, armed for the whole timeout: {answer:?}"
    );
    let Err(Error::TimedOut { members, .. }) = &answer else {
        panic!("the root was running when the timeout ran out: {answer:?}");
    };
    assert_eq!(members, &the_root(&child));
    assert_eq!(sends.lock().unwrap().as_slice(), ["kill"]);
    assert_eq!(root.looks(), 2, "a look after the block, at the deadline");
}

/// The timeout counts from the call's start, so the time the sweep takes is spent out of it. Here the sweep waits for
/// another thread's kill of the tree, and the frozen clock moves on during that wait; the member's wait is then armed
/// for what is left.
///
/// Mutant: the deadline is taken after the sweep (the member's wait is armed for the whole timeout).
#[skuld::test]
fn a_kill_tree_timeout_counts_the_sweep_against_the_timeout() {
    use crate::wait::test_clock::{advance, FrozenClockGuard};

    let timeout = Duration::from_secs(3600);
    let sweep = Duration::from_secs(1000);
    let (member, writer, id) = live_member();
    let root = root_looking([Answer::Running, Answer::Exited]);
    let (fake, _) = FakeContains::new(Containment::Session, false);
    let gate = SendGate::default();
    let child = child_with(&root, fake.reaching([id]).held_at_first_kill(gate.clone()));

    std::thread::scope(|scope| {
        let first = scope.spawn(|| child.send_kill_tree());
        gate.wait_entered();
        let (_clock, _) = FrozenClockGuard::install();
        let _sweep = block_probe::on_condvar_block({
            let gate = gate.clone();
            move || {
                advance(sweep);
                gate.open();
            }
        });
        let _ends = block_probe::on_blocking(move || drop(writer));
        block_probe::take();

        let answer = child.kill_tree_timeout(timeout);

        let armed = block_probe::take();
        // A spurious condvar wakeup repeats the unbounded wait for the other kill.
        let claim_waits = armed.iter().take_while(|armed| armed.is_none()).count();
        assert!(
            claim_waits >= 1 && armed.get(claim_waits) == Some(&Some(timeout - sweep)),
            "the wait for the other kill, then the member's, armed up to the call's deadline: {armed:?}"
        );
        answer.expect("the member and the root exited within the timeout");
        first
            .join()
            .expect("the first call did not panic")
            .expect("the mechanism's kill completed");
    });
    _ = member.wait();
}

/// A member a timed-out kill named stays with the handle: a later `kill_tree` of the tree that kill settled
/// `Killed` sends nothing and waits for it.
///
/// Mutant: the later kill waits for nothing (it returns with the member running).
#[skuld::test]
fn a_kill_tree_after_a_timed_out_one_waits_for_the_member_it_named() {
    let (member, writer, id) = live_member();
    let root = root_looking([Answer::Running, Answer::Exited]);
    let (fake, sends) = FakeContains::new(Containment::Session, false);
    let child = child_with(&root, fake.reaching([id]));
    let timed_out = child.kill_tree_timeout(Duration::ZERO);
    let Err(Error::TimedOut { members, .. }) = &timed_out else {
        panic!("the member and the root were running at their one look: {timed_out:?}");
    };
    assert_eq!(members.first(), Some(&id), "{timed_out:?}");
    let (_blocking, blocked) = ended_at_the_block(writer);

    child.kill_tree().expect("the member and the root exited");

    assert!(blocked.get(), "the later kill blocked on the member");
    assert_eq!(
        id.is_alive(),
        Liveness::Dead,
        "the member exited before the call returned"
    );
    assert_eq!(
        sends.lock().unwrap().as_slice(),
        ["kill"],
        "the killed tree is sent nothing again"
    );
    _ = member.wait();
}

/// A tree's drain edge can read "empty" before a member's own exit shows. A later `kill_tree` of a killed tree whose
/// edge reads so still waits for the member the first kill reached.
///
/// Mutants (Linux, Windows; a macOS marker's edge proves nothing, and is not waited on): the members are recorded only
/// where the edge does not prove the tree empty; the later wait takes only the edge.
#[skuld::test]
fn a_kill_tree_of_a_killed_tree_whose_edge_reads_empty_waits_for_the_member_the_first_kill_reached() {
    let (member, writer, id) = live_member();
    let root = root_looking([]);
    let (_files, edge) = drained_edge();
    let (fake, sends) = FakeContains::new(EDGE_KIND, false);
    let child = child_with(&root, fake.missing_the_root().reaching([id]).with_edge(edge));
    let timed_out = child.kill_tree_timeout(Duration::ZERO);
    let Err(Error::TimedOut { members, .. }) = &timed_out else {
        panic!("the member was running at its one look: {timed_out:?}");
    };
    assert_eq!(members, &[id], "{timed_out:?}");
    let drain = child.tree.wait_drained(crate::wait::deadline_from(Duration::ZERO));
    assert!(
        !matches!(
            drain,
            Err(_) | Ok(crate::containment::drain_edge::EdgeVerdict::MembersRemain)
        ),
        "the edge reads empty: {drain:?}"
    );
    let (blocking, blocked) = ended_at_the_block(writer);

    let answer = child.kill_tree();

    let after = id.is_alive();
    // Ends a member the call did not wait for.
    drop(blocking);
    _ = member.wait();
    assert!(
        blocked.get(),
        "the later kill returned with the member running: {answer:?}"
    );
    answer.expect("the member exited");
    assert_eq!(after, Liveness::Dead, "the member exited before the call returned");
    assert_eq!(
        sends.lock().unwrap().as_slice(),
        ["kill"],
        "the killed tree is sent nothing again"
    );
}

/// A later `kill_tree` of a killed tree waits for the tree's drain too, which alone covers a process the first kill's
/// listing did not name.
///
/// Mutant: the later wait takes only the members the first kill reached.
#[cfg(any(target_os = "linux", windows))]
#[skuld::test]
fn a_kill_tree_of_a_killed_tree_waits_for_the_drain_that_proves_it_empty() {
    let root = root_looking([]);
    let (_kept, edge, empty) = undrained_edge();
    let (fake, sends) = FakeContains::new(EDGE_KIND, false);
    let child = child_with(&root, fake.missing_the_root().with_edge(edge));
    child
        .kill_tree()
        .expect("the first kill states that it reached no member");
    let blocked = Rc::new(Cell::new(false));
    let _blocking = block_probe::on_blocking({
        let blocked = blocked.clone();
        move || {
            blocked.set(true);
            empty();
        }
    });

    child.kill_tree().expect("the tree drained");

    assert!(blocked.get(), "the later kill did not wait for the drain");
    assert_eq!(
        sends.lock().unwrap().as_slice(),
        ["kill"],
        "the killed tree is sent nothing again"
    );
}

/// A timed-out kill that also failed for another member leaves the tree unvouched, so a later `kill_tree` kills
/// again. It still waits for the member the first kill reached and named, though its own kill does not reach it.
///
/// Mutant: the later kill waits only for what its own kill reached (it returns with the member running).
#[skuld::test]
fn a_kill_tree_after_a_timed_out_kill_that_failed_waits_for_the_member_that_kill_reached() {
    use crate::containment::dispatch::{TreeKillOutcome, Unkilled};
    use crate::test_child::over_fake::ABSENT_PID;

    let (member, writer, id) = live_member();
    let root = root_looking([]);
    let refused = Unkilled::from(Error::MemberNotKilled {
        pid: ABSENT_PID,
        source: std::sync::Arc::new(Error::Io(std::io::ErrorKind::PermissionDenied.into())),
    });
    let (fake, sends) = FakeContains::new(Containment::Session, false);
    let child = child_with(
        &root,
        fake.answering_kills_reaching([
            (TreeKillOutcome::Ran(Err(refused)), vec![id]),
            (TreeKillOutcome::Ran(Ok(())), Vec::new()),
        ]),
    );
    let timed_out = child.kill_tree_timeout(Duration::ZERO);
    let Err(Error::TimedOut { members, .. }) = &timed_out else {
        panic!("the member was running at its one look: {timed_out:?}");
    };
    assert_eq!(members, &[id], "{timed_out:?}");
    let (_blocking, blocked) = ended_at_the_block(writer);

    let answer = child.kill_tree();

    assert!(blocked.get(), "the later kill blocked on the member: {answer:?}");
    assert_eq!(
        id.is_alive(),
        Liveness::Dead,
        "the member exited before the call returned"
    );
    assert_eq!(
        sends.lock().unwrap().as_slice(),
        ["kill", "kill"],
        "the unvouched tree is killed again"
    );
    _ = member.wait();
}

/// A root running at the deadline whose handle knows no identity for it is in no `members`: `detail` names it by
/// its pid.
///
/// Mutant: the root with no identity is named nowhere.
#[skuld::test]
fn a_kill_tree_timeout_names_a_root_with_no_identity_by_its_pid() {
    use crate::test_child::over_fake::ABSENT_PID;

    let root = root_looking([Answer::Running, Answer::Exited]);
    let (fake, _) = FakeContains::new(Containment::Session, false);
    let mut child = child_with(&root, fake);
    child.id = None;

    let answer = child.kill_tree_timeout(Duration::ZERO);

    let Err(Error::TimedOut { members, detail, .. }) = &answer else {
        panic!("the root was running at its one look: {answer:?}");
    };
    assert_eq!(members, &[], "the root has no identity to name");
    assert!(
        detail.contains(&format!("the root, pid {ABSENT_PID}, was not seen to exit")),
        "{detail}"
    );
}

/// A timeout too large for the clock is no bound: every wait is armed for ever, and the call waits for the member
/// and the root.
///
/// Mutants: the deadline is a far instant (a block is armed for a time); the overflow counts as a passed deadline
/// (`TimedOut`).
#[skuld::test]
fn a_kill_tree_timeout_too_large_for_the_clock_is_no_bound() {
    let (member, writer, id) = live_member();
    let root = root_looking([Answer::Running, Answer::Exited]);
    let (fake, _) = FakeContains::new(Containment::Session, false);
    let child = child_with(&root, fake.reaching([id]));
    let (_blocking, _) = ended_at_the_block(writer);
    block_probe::take();

    child
        .kill_tree_timeout(Duration::MAX)
        .expect("the member and the root exited, and the timeout bounded nothing");

    let armed = block_probe::take();
    assert!(
        !armed.is_empty() && armed.iter().all(Option::is_none),
        "every block was unbounded: {armed:?}"
    );
    assert_eq!(root.looks(), 2, "the call waited until the root's exit showed");
    _ = member.wait();
}

/// A child whose tree is not contained has no tree to kill: the call is `Unsupported`, as `kill_tree` is.
///
/// Mutant: the call does not check the containment.
#[skuld::test]
fn a_kill_tree_timeout_of_an_uncontained_child_is_unsupported() {
    let root = root_looking([]);
    let child = crate::test_child::over_fake::child_over(&root);

    let answer = child.kill_tree_timeout(Duration::ZERO);

    assert!(matches!(answer, Err(Error::Unsupported { .. })), "{answer:?}");
    assert_eq!(root.signal_calls(), [], "nothing was sent");
}

/// [`a_kill_tree_timeout_of_zero_sends_the_kill_and_names_the_member_and_the_root_still_running`], awaited, with no
/// runtime thread blocked. A sibling ends the member after one yield, so a wait with no bound is still pending then
/// and resolves `Ok`.
///
/// Mutants: the awaited wait has no deadline (it answers `Ok`); no kill once the deadline has passed.
#[cfg(feature = "tokio")]
#[skuld::test]
async fn a_tokio_kill_tree_timeout_of_zero_sends_the_kill_and_names_the_member_and_the_root_still_running() {
    use crate::tokio::test_runtime::never_blocking;

    crate::tokio::test_runtime::assert_current_thread();
    let (member, writer, id) = live_member();
    let root = root_looking([Answer::Running, Answer::Exited]);
    let (fake, sends) = FakeContains::new(Containment::Session, false);
    let child = tokio_child_with(&root, fake.reaching([id]));

    let ((answer, alive), ()) = ::tokio::join!(
        async {
            let answer = never_blocking(child.kill_tree_timeout(Duration::ZERO)).await;
            (answer, id.is_alive())
        },
        async {
            ::tokio::task::yield_now().await;
            drop(writer);
        }
    );

    let Err(Error::TimedOut { members, .. }) = &answer else {
        panic!("the member and the root were running at their one look: {answer:?}");
    };
    let mut named = vec![id];
    named.extend(child.id());
    assert_eq!(members, &named);
    assert_eq!(sends.lock().unwrap().as_slice(), ["kill"], "the kill is always sent");
    assert_eq!(root.looks(), 1, "one look at the root");
    assert_eq!(alive, Liveness::Alive, "the fake killed nothing");
    _ = member.wait();
}

/// [`a_kill_tree_timeout_with_time_left_waits_for_what_the_kill_reached`], awaited: the member, which a sibling ends,
/// and the root are awaited, and every awaited wait is bounded by the timeout. What it is armed for is read where
/// each platform reports it: the timer on Unix, the registered wait's reads of the time left on Windows.
///
/// Mutants: the awaited wait passes no deadline (no timer armed; an unbounded read); a set deadline counts as
/// passed (`TimedOut`).
#[cfg(feature = "tokio")]
#[skuld::test]
async fn a_tokio_kill_tree_timeout_with_time_left_waits_for_what_the_kill_reached() {
    use crate::tokio::test_runtime::never_blocking;

    crate::tokio::test_runtime::assert_current_thread();
    let timeout = Duration::from_secs(3600);
    let (member, writer, id) = live_member();
    let root = root_looking([Answer::Running, Answer::Exited]);
    let (fake, _) = FakeContains::new(Containment::Session, false);
    let child = tokio_child_with(&root, fake.reaching([id]));
    let (tx, rx) = std::sync::mpsc::channel();
    #[cfg(unix)]
    let _seam = crate::tokio::wait::armed_deadline_seam::install(tx);
    #[cfg(windows)]
    let _log = crate::wait::read_probe::install(tx);
    #[cfg(unix)]
    let before = crate::tokio::wait::tokio_now();
    let done = Cell::new(false);

    let (answer, ()) = ::tokio::join!(
        async {
            let answer = never_blocking(child.kill_tree_timeout(timeout)).await;
            done.set(true);
            answer
        },
        async {
            ::tokio::task::yield_now().await;
            assert!(
                !done.get(),
                "the call resolved while a member its kill reached was running"
            );
            drop(writer);
        }
    );

    answer.expect("the member and the root exited within the timeout");
    let armed: Vec<_> = rx.try_iter().collect();
    #[cfg(unix)]
    {
        use crate::tokio::wait::armed_deadline_seam::Armed;

        assert!(!armed.is_empty(), "no timer was armed");
        let after = crate::tokio::wait::tokio_now();
        let within = before + timeout..=after + timeout;
        assert!(
            armed
                .iter()
                .all(|armed| matches!(armed, Armed::At(at) if within.contains(at))),
            "every timer was armed at the call's deadline: {armed:?}"
        );
    }
    #[cfg(windows)]
    {
        use crate::wait::read_probe::Event;

        let left: Vec<_> = armed.iter().map(|Event::Read { remaining, .. }| *remaining).collect();
        assert!(
            !left.is_empty() && left.iter().all(|left| left.is_some_and(|left| left <= timeout)),
            "every wait was bounded by the timeout: {left:?}"
        );
    }
    assert_eq!(id.is_alive(), Liveness::Dead);
    assert_eq!(root.looks(), 2, "the call waited until the root's exit showed");
    _ = member.wait();
}

/// [`a_kill_tree_timeout_too_large_for_the_clock_is_no_bound`], awaited: the member, which a sibling ends, and the
/// root are awaited with no bound. What the wait is armed for is read as in
/// [`a_tokio_kill_tree_timeout_with_time_left_waits_for_what_the_kill_reached`].
///
/// Mutants: the async deadline for a timeout past the clock is a far instant (a timer is armed; a read says a time);
/// it is a passed deadline (`TimedOut`).
#[cfg(feature = "tokio")]
#[skuld::test]
async fn a_tokio_kill_tree_timeout_too_large_for_the_clock_is_no_bound() {
    use crate::tokio::test_runtime::never_blocking;

    crate::tokio::test_runtime::assert_current_thread();
    let (member, writer, id) = live_member();
    let root = root_looking([Answer::Running, Answer::Exited]);
    let (fake, _) = FakeContains::new(Containment::Session, false);
    let child = tokio_child_with(&root, fake.reaching([id]));
    let (tx, rx) = std::sync::mpsc::channel();
    #[cfg(unix)]
    let _seam = crate::tokio::wait::armed_deadline_seam::install(tx);
    #[cfg(windows)]
    let _log = crate::wait::read_probe::install(tx);

    let (answer, ()) = ::tokio::join!(never_blocking(child.kill_tree_timeout(Duration::MAX)), async {
        ::tokio::task::yield_now().await;
        drop(writer);
    });

    answer.expect("the member and the root exited, and the timeout bounded nothing");
    let armed: Vec<_> = rx.try_iter().collect();
    #[cfg(unix)]
    assert_eq!(armed, [], "no timer is armed");
    #[cfg(windows)]
    {
        use crate::wait::read_probe::Event;

        assert!(!armed.is_empty(), "the wait reads the clock");
        assert!(
            armed.iter().all(|Event::Read { remaining, .. }| remaining.is_none()),
            "every wait is unbounded: {armed:?}"
        );
    }
    assert_eq!(root.looks(), 2, "the call waited until the root's exit showed");
    _ = member.wait();
}

/// [`a_kill_tree_timeout_counts_the_sweep_against_the_timeout`], awaited, on tokio's paused clock: a sweep that takes
/// longer than the timeout leaves nothing of it, so the first poll looks once and answers.
///
/// Mutant: the deadline is taken after the sweep (the call is still waiting for the member).
#[cfg(feature = "tokio")]
#[skuld::test(runtime = crate::tokio::test_runtime::paused)]
async fn a_tokio_kill_tree_timeout_counts_the_sweep_against_the_timeout() {
    use std::task::Poll;

    use crate::tokio::drive::drive_tests::poll_once;

    let timeout = Duration::from_secs(10);
    let (member, writer, id) = live_member();
    let root = root_looking([Answer::Running]);
    let (fake, _) = FakeContains::new(Containment::Session, false);
    let gate = SendGate::default();
    let child = tokio_child_with(&root, fake.reaching([id]).held_at_first_kill(gate.clone()));

    std::thread::scope(|scope| {
        let first = scope.spawn(|| child.inner.send_kill_tree());
        gate.wait_entered();
        let _sweep = block_probe::on_condvar_block({
            let gate = gate.clone();
            move || {
                // The first poll moves the paused clock; the rest of `advance` only yields.
                _ = poll_once(::tokio::time::advance(timeout * 2));
                gate.open();
            }
        });

        let polled = poll_once(child.kill_tree_timeout(timeout));

        let Poll::Ready(Err(Error::TimedOut { members, .. })) = &polled else {
            panic!("the sweep outlasted the timeout, so one look answers: {polled:?}");
        };
        let mut named = vec![id];
        named.extend(child.id());
        assert_eq!(members, &named);
        first
            .join()
            .expect("the first call did not panic")
            .expect("the mechanism's kill completed");
    });
    drop(writer);
    _ = member.wait();
}

/// The awaited wait for the root is bounded: a timer that runs out under it ends it with a look at the deadline,
/// `TimedOut` naming the root. The runtime's clock is paused and the fake's wait held, and the call is polled by
/// hand, so it is read parked on its timer before the clock is moved by the timeout.
///
/// Mutants: the awaited wait passes no deadline (nothing is armed); the timer is armed for another instant.
#[cfg(all(feature = "tokio", unix))]
#[skuld::test(runtime = crate::tokio::test_runtime::paused)]
async fn a_tokio_kill_tree_timeout_that_runs_out_in_the_roots_wait_names_the_root() {
    use std::future::Future as _;
    use std::task::{Context, Poll, Waker};

    use crate::tokio::wait::armed_deadline_seam::{install, Armed};

    let timeout = Duration::from_secs(10);
    let root = root_looking([Answer::Running, Answer::Running]).held_until_woken();
    let (fake, sends) = FakeContains::new(Containment::Session, false);
    let child = tokio_child_with(&root, fake);
    let (tx, rx) = std::sync::mpsc::channel();
    let _seam = install(tx);
    let start = crate::tokio::wait::tokio_now();
    let mut call = std::pin::pin!(child.kill_tree_timeout(timeout));
    let mut cx = Context::from_waker(Waker::noop());

    assert!(call.as_mut().poll(&mut cx).is_pending(), "the held root is running");
    assert_eq!(
        rx.try_iter().collect::<Vec<_>>(),
        [Armed::At(start + timeout)],
        "the wait is parked on a timer at the deadline"
    );
    ::tokio::time::advance(timeout).await;
    let Poll::Ready(answer) = call.as_mut().poll(&mut cx) else {
        panic!("the timer ran out, and the call ends with one look");
    };

    let Err(Error::TimedOut { members, .. }) = &answer else {
        panic!("the root was running when the timeout ran out: {answer:?}");
    };
    assert_eq!(members, &child.id().into_iter().collect::<Vec<_>>());
    assert_eq!(sends.lock().unwrap().as_slice(), ["kill"]);
    assert_eq!(root.looks(), 2, "a look at the deadline");
}
