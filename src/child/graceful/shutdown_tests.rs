//! `run_ready`, the sync driver's one poll, and `graceful_status_of_reap`, the one answer of both cores for the reap.

use std::time::Duration;

use super::run_ready;
use crate::child::owned::ChildWaitOutcome;
use crate::child::RootSeen::MayRun;
use crate::error::Error;
use crate::os_process::child::ExitRecord;
use crate::os_process::fake::{Answer, ReapAnswer};
use crate::signal::{Sent, Sig};
use crate::test_child::over_fake::{child_over, killed_root, root_looking, the_root};
use crate::wait::block_probe;

/// Mutant: a future that is ready is polled again or its value dropped.
#[skuld::test]
fn a_ready_future_gives_its_output_through_every_await() {
    async fn ready(n: u32) -> u32 {
        n
    }
    assert_eq!(run_ready(async { ready(1).await + ready(2).await }), 3);
}

/// Mutant: a pending future is waited for instead of refused.
#[skuld::test]
#[should_panic(expected = "run_ready: the future is pending, but a blocking driver's waits are all ready")]
fn a_pending_future_is_a_broken_contract() {
    run_ready(std::future::pending::<()>());
}

/// A root reaped elsewhere, or whose pid names another process now, leaves no exit status: the answer is
/// `Unassessable` naming the call, with the `ECHILD` every wait answers as its `source()`, so a caller can
/// tell it from any other refusal. The same for both calls.
///
/// Mutant: the foreign verdict is folded into an `Io`, or its `ECHILD` is dropped.
#[cfg(unix)]
#[skuld::test]
fn a_root_reaped_elsewhere_answers_unassessable_with_its_echild_as_the_source() {
    use crate::error::Error;
    use crate::os_process::child::Foreign;

    for foreign in [Foreign::Gone, Foreign::Other] {
        for op in ["graceful_shutdown", "graceful_shutdown_tree"] {
            let answer = super::graceful_status_of_reap(4242, None, op, MayRun, Ok(ChildWaitOutcome::Foreign(foreign)))
                .expect_err("no exit status was collected");

            let Error::Unassessable { detail, .. } = &answer else {
                panic!("{answer:?}");
            };
            // Only what is true on every path: the status cannot be collected, and why. Nothing about what was
            // sent, which the record of the stop's send says and this answer does not know.
            assert_eq!(
                detail,
                &format!("pid 4242: {op}: the root's exit status cannot be collected: the root was reaped elsewhere")
            );
            assert_eq!(crate::error::first_os_code(&answer), Some(libc::ECHILD), "{answer:?}");
        }
    }
}

/// A reap that failed is the answer as it is, even with an `ECHILD` in it: only the reap's own foreign
/// verdict says the root was reaped elsewhere.
///
/// Mutant: any `ECHILD` below the failure counts.
#[cfg(unix)]
#[skuld::test]
fn a_failed_reap_stays_the_answer_whatever_it_holds() {
    use crate::error::Error;

    let failed = Error::Io(std::io::Error::from_raw_os_error(libc::ECHILD));
    let words = failed.to_string();

    let answer = super::graceful_status_of_reap(4242, None, "graceful_shutdown", MayRun, Err(failed))
        .expect_err("the reap failed");

    assert!(matches!(answer, Error::Io(_)), "{answer:?}");
    assert_eq!(answer.to_string(), words);
}

/// An exit record is the status.
///
/// Mutant: a record is answered as a foreign reap.
#[skuld::test]
fn an_exit_record_is_the_status() {
    use crate::os_process::child::ExitRecord;

    let status = std::process::ExitStatus::default();
    let answered = super::graceful_status_of_reap(
        4242,
        None,
        "graceful_shutdown",
        MayRun,
        Ok(ChildWaitOutcome::Exited(ExitRecord::Status(status))),
    );
    assert_eq!(answered.expect("an exit"), status);
}

/// A zombie launchd holds has no status to collect: the macOS refusal, for both calls, with no source
/// and no warn.
///
/// Mutant: it is answered as a root reaped elsewhere.
#[cfg(target_os = "macos")]
#[skuld::test]
fn a_zombie_launchd_holds_answers_the_unpinned_refusal_quietly() {
    use crate::error::Error;
    use crate::os_process::child::Foreign;

    crate::log_capture::install();
    let mark = crate::log_capture::mark();
    for op in ["graceful_shutdown", "graceful_shutdown_tree"] {
        let answer =
            super::graceful_status_of_reap(4242, None, op, MayRun, Ok(ChildWaitOutcome::Foreign(Foreign::Orphaned)))
                .expect_err("no exit status");

        let Error::Unassessable { detail, source: None } = &answer else {
            panic!("{answer:?}");
        };
        assert!(
            detail.starts_with(&format!("pid 4242: {op}: the root's exit status cannot be collected")),
            "{detail}"
        );
        assert!(!detail.contains("sent"), "{detail}");
        assert!(detail.contains("launchd"), "{detail}");
    }
    assert_eq!(crate::log_capture::warns_since(mark, ""), Vec::<String>::new());
}

/// A reap that ran into the call's deadline with the root running is `TimedOut` naming the root, with no
/// source, for both calls; with no identity to name, no member.
///
/// Mutants: the outcome is folded into an `Io` ("an unbounded wait ended with no exit"); the root is not named.
#[skuld::test]
fn a_reap_that_ran_into_the_deadline_is_a_timeout_naming_the_root() {
    use crate::identity::{Key, ProcessId};

    let id = ProcessId::from_parts_for_test(4242, Key::for_test(1));
    for op in ["graceful_shutdown", "graceful_shutdown_tree"] {
        for (named, members) in [(Some(id), vec![id]), (None, vec![])] {
            let answer = super::graceful_status_of_reap(4242, named, op, MayRun, Ok(ChildWaitOutcome::DeadlinePassed))
                .expect_err("the root had not exited");

            let Error::TimedOut {
                detail,
                members: left,
                source: None,
            } = &answer
            else {
                panic!("{answer:?}");
            };
            assert_eq!(left, &members, "{op}");
            assert!(detail.starts_with(&format!("pid 4242: {op}:")), "{detail}");
        }
    }
}

fn exited() -> ReapAnswer {
    ReapAnswer::Exited(ExitRecord::Status(std::process::ExitStatus::default()))
}

/// A timed shutdown whose grace saw the root exit and whose status cannot be collected by the deadline (a zombie its
/// tracer holds) does not say the root had not exited, and names no member. Both calls.
///
/// Mutant: what the grace saw is not passed to the reap's answer.
#[skuld::test]
fn a_timed_shutdown_that_saw_the_root_exit_and_cannot_collect_it_does_not_name_it() {
    use crate::containment::fake::FakeContains;
    use crate::containment::Containment;
    use crate::test_child::over_fake::child_with;

    type Call = fn(&crate::Child) -> Result<std::process::ExitStatus, Error>;
    let calls: [(&str, Call); 2] = [
        ("graceful_shutdown", |child| {
            child.graceful_shutdown_timeout(Duration::ZERO, Duration::ZERO)
        }),
        ("graceful_shutdown_tree", |child| {
            child.graceful_shutdown_tree_timeout(Duration::ZERO, Duration::ZERO)
        }),
    ];
    for (op, call) in calls {
        let root = root_looking([Answer::Exited]).reaps([ReapAnswer::Running]);
        let (fake, _) = FakeContains::new(Containment::ProcessGroup, false);
        let child = child_with(&root, fake);

        let error = call(&child).expect_err("the status was not collected");

        let Error::TimedOut {
            detail,
            members,
            source: None,
        } = &error
        else {
            panic!("{op}: {error:?}");
        };
        assert_eq!(
            detail,
            &format!(
                "pid {}: {op}: the root exited, and its exit status could not be collected in time",
                child.pid()
            )
        );
        assert_eq!(members, &[], "{op}");
    }
}

/// A lone shutdown whose timeout has passed when its grace would start still sends the kill: the grace is cut
/// to nothing (one look), the root is killed, and the reap, a wait that ends by the same deadline, looks once and
/// answers `TimedOut` naming the root, which the handle keeps.
///
/// Mutants: the call returns with no kill once the deadline has passed; the reap waits with no bound, so its
/// second look finds the root exited and the call answers `Ok`; the call answers `Ok` for a root it did not see
/// exit.
#[skuld::test]
fn a_timed_lone_shutdown_past_its_timeout_still_kills_and_names_the_root_it_did_not_see_exit() {
    let root = killed_root([Answer::Running]);
    let child = child_over(&root);

    let error = child
        .graceful_shutdown_timeout(Duration::from_secs(3600), Duration::ZERO)
        .expect_err("the root was not seen to exit");

    let Error::TimedOut { members, .. } = &error else {
        panic!("{error:?}");
    };
    assert_eq!(members, &the_root(&child));
    assert_eq!(
        root.signal_calls().last(),
        Some(&Sig::Kill),
        "the root was killed whatever the deadline"
    );
}

/// With a timeout far off the same shutdown answers the root's status: the reap waits for the exit, which a
/// deadline treated as passed would cut. The wait it arms is no longer than the time left before the timeout.
///
/// Mutants: a set deadline is treated as already passed (the reap answers `TimedOut`); the reap is armed past the
/// deadline.
#[skuld::test]
fn a_timed_lone_shutdown_with_time_left_answers_the_roots_status() {
    let timeout = Duration::from_secs(3600);
    let root = killed_root([Answer::Running]);
    let child = child_over(&root);
    block_probe::take();

    let status = child
        .graceful_shutdown_timeout(Duration::ZERO, timeout)
        .expect("the root exited");

    assert_eq!(status, std::process::ExitStatus::default());
    let armed = block_probe::take();
    assert!(!armed.is_empty(), "the reap waited");
    assert!(
        armed.iter().all(|armed| armed.is_some_and(|armed| armed <= timeout)),
        "every wait was armed within the timeout: {armed:?}"
    );
}

/// The grace is cut to the call's timeout, pinned through the wait the grace arms, on a frozen clock: a grace of an
/// hour under a timeout of 10 s arms its block for 10 s. The root exits at the second look, so no kill follows.
///
/// Mutants: the grace is not cut (the block is armed for the hour); the timeout replaces the grace instead of
/// cutting it (a grace shorter than the timeout arms the timeout).
#[skuld::test]
fn a_timed_lone_shutdown_arms_its_grace_wait_at_the_timeout_when_that_is_nearer() {
    use crate::wait::test_clock::FrozenClockGuard;

    let (_clock, _) = FrozenClockGuard::install();
    let root = root_looking([Answer::Running, Answer::Exited])
        .signals([Ok(Sent::Delivered)])
        .reaps([exited()]);
    let child = child_over(&root);
    block_probe::take();

    child
        .graceful_shutdown_timeout(Duration::from_secs(3600), Duration::from_secs(10))
        .expect("the root exited within the grace");
    assert_eq!(block_probe::take().first(), Some(&Some(Duration::from_secs(10))));

    let root = root_looking([Answer::Running, Answer::Exited])
        .signals([Ok(Sent::Delivered)])
        .reaps([exited()]);
    let child = child_over(&root);
    child
        .graceful_shutdown_timeout(Duration::from_secs(5), Duration::from_secs(3600))
        .expect("the root exited within the grace");
    assert_eq!(
        block_probe::take().first(),
        Some(&Some(Duration::from_secs(5))),
        "a grace shorter than the timeout is the grace"
    );
}

/// The error of a stop action whose own wait ran out: its own `TimedOut`, made long before any deadline of the call.
fn action_timed_out() -> Error {
    Error::TimedOut {
        detail: "the action's wait ran into the timeout".into(),
        members: Vec::new(),
        source: None,
    }
}

fn action_refused() -> Error {
    Error::Unsupported {
        op: "the action".into(),
        platform: "test",
        detail: "refused by the test".into(),
        source: None,
    }
}

/// `e` as the `source` of an error of the action's own, as `Command::graceful_stop`'s doc allows.
fn rewrapped(e: Error) -> Error {
    Error::Containment {
        detail: "the action's own error".into(),
        source: Some(std::sync::Arc::new(e)),
    }
}

/// A stop action whose `wait_exit` the call's deadline cut goes on to the kill, as a grace that is over does: the
/// call reaps the root and answers its status. The deadline is 10 s ahead when the action runs, on a frozen clock,
/// and the wait reaches it only through its own block (the hook moves the clock on by what the block is armed for),
/// so only the wait's own record says the deadline cut it. With no cut wait, an error of the action ends the call as
/// it does without a timeout: that error, nothing killed.
///
/// Mutants: the deadline is read before the action runs; `exit_answer` does not record the cut; the recorded
/// `TimedOut` ends the call; any error of the action goes on to the kill.
#[skuld::test]
fn a_lone_shutdown_goes_on_to_the_kill_after_an_action_whose_wait_the_deadline_cut_and_ends_after_any_other_error() {
    use crate::wait::block_probe::on_each_block;
    use crate::wait::test_clock::{advance, FrozenClockGuard};

    let (_clock, _) = FrozenClockGuard::install();
    let _blocks = on_each_block(|block| {
        if let Some(armed) = block.armed {
            advance(armed);
        }
    });
    let root = root_looking([Answer::Running, Answer::Running, Answer::Running, Answer::Running])
        .signals([Ok(Sent::Delivered)])
        .reaps([exited()]);
    let mut child = child_over(&root);
    child.stop = crate::stop::StopAction::sync(|target| target.wait_exit(Duration::from_secs(3600)).map(|_| ()));
    block_probe::take();

    let status = child
        .graceful_shutdown_timeout(Duration::ZERO, Duration::from_secs(10))
        .expect("the deadline cut the action's wait, and the kill followed");

    assert_eq!(status, std::process::ExitStatus::default());
    assert_eq!(
        block_probe::take().first(),
        Some(&Some(Duration::from_secs(10))),
        "the action's wait was armed for the 10 s that were left"
    );
    assert_eq!(
        root.signal_calls(),
        [Sig::Kill],
        "the action sent nothing, and the kill went out"
    );

    let root = killed_root([]);
    let mut child = child_over(&root);
    child.stop = crate::stop::StopAction::sync(move |_| Err(action_refused()));
    let error = child
        .graceful_shutdown_timeout(Duration::ZERO, Duration::ZERO)
        .expect_err("the action was refused");
    assert!(
        matches!(&error, Error::Unsupported { detail, .. } if detail == "refused by the test"),
        "{error:?}"
    );
    assert_eq!(root.signal_calls(), [], "nothing was killed");
}

/// An action's `TimedOut` that no wait of the call's deadline cut is the action's own and ends the call, as any
/// error of the action does, even when the deadline has passed by the time the action returns (the action moved
/// the clock past it). That error is the answer and nothing is killed. The untimed call and a timed one whose
/// deadline is far off are the same row: the action's own timeout records nothing.
///
/// Mutants: the deadline's passing is read off the clock after the action instead of the record of a cut wait
/// (the `TimedOut` goes on to the kill); every `TimedOut` of the action goes on to the kill.
#[skuld::test]
fn a_lone_shutdown_ends_with_an_action_timeout_the_deadline_did_not_cut() {
    use crate::wait::test_clock::{advance, FrozenClockGuard};

    let (_clock, _) = FrozenClockGuard::install();
    let root = killed_root([Answer::Running]);
    let mut child = child_over(&root);
    child.stop = crate::stop::StopAction::sync(|_| {
        advance(Duration::from_secs(20));
        Err(action_timed_out())
    });

    let error = child
        .graceful_shutdown_timeout(Duration::ZERO, Duration::from_secs(10))
        .expect_err("the action timed out of its own accord");

    assert!(
        matches!(&error, Error::TimedOut { detail, .. } if detail == "the action's wait ran into the timeout"),
        "{error:?}"
    );
    assert_eq!(root.signal_calls(), [], "nothing was killed");
}

/// Once the deadline has cut one of the action's waits, an error that only wraps the cut's `TimedOut` goes on to the
/// kill too, as does one of the action's own that drops the cut.
///
/// Mutants: `after_root_stop` asks for a `TimedOut` besides the record, as the error itself or anywhere in its source
/// chain (the call ends with the action's error, nothing killed).
#[skuld::test]
fn a_lone_shutdown_goes_on_to_the_kill_after_any_error_that_follows_a_wait_the_deadline_cut() {
    use crate::wait::block_probe::on_each_block;
    use crate::wait::test_clock::{advance, FrozenClockGuard};

    let (_clock, _) = FrozenClockGuard::install();
    let _blocks = on_each_block(|block| {
        if let Some(armed) = block.armed {
            advance(armed);
        }
    });
    let answers: [fn(Error) -> Error; 2] = [rewrapped, |_cut| action_refused()];
    for answer in answers {
        let root = root_looking([Answer::Running, Answer::Running, Answer::Running, Answer::Running])
            .signals([Ok(Sent::Delivered)])
            .reaps([exited()]);
        let mut child = child_over(&root);
        child.stop = crate::stop::StopAction::sync(move |target| {
            let cut = target
                .wait_exit(Duration::from_secs(3600))
                .expect_err("the deadline cut the wait");
            assert!(matches!(cut, Error::TimedOut { .. }), "{cut:?}");
            Err(answer(cut))
        });

        let status = child
            .graceful_shutdown_timeout(Duration::ZERO, Duration::from_secs(10))
            .expect("the deadline cut a wait of the action, so its error went on to the kill");

        assert_eq!(status, std::process::ExitStatus::default());
        assert_eq!(root.signal_calls(), [Sig::Kill], "the kill went out");
    }
}

/// A tree shutdown whose timeout has passed when its grace would start still sends the sweep: the member the kill
/// reached runs and so does the root, and the answer names both, the member first, the root last (each looked at
/// once, the wait blocking on neither). The kill is the mechanism's, sent. The member's wait would block if it
/// were not bounded, and the hook that ends the member there makes such a wait answer `Ok`.
///
/// Mutants: the call returns with no sweep once the deadline has passed; the wait for the members has no bound;
/// the root is left out of the answer; the call answers `Ok`.
#[skuld::test]
fn a_timed_tree_shutdown_past_its_timeout_still_sweeps_and_names_what_it_did_not_see_exit() {
    use std::cell::Cell;
    use std::rc::Rc;

    use crate::containment::fake::FakeContains;
    use crate::containment::Containment;
    use crate::identity::Liveness;
    use crate::test_child::over_fake::{child_with, live_member};

    let (member, writer, id) = live_member();
    let root = root_looking([Answer::Running, Answer::Running]).reaps([ReapAnswer::Running]);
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

    let error = child
        .graceful_shutdown_tree_timeout(Duration::from_secs(3600), Duration::ZERO)
        .expect_err("a member and the root were not seen to exit");

    assert!(!blocked.get(), "a wait blocked past the call's deadline");
    let Error::TimedOut { members, .. } = &error else {
        panic!("{error:?}");
    };
    let mut named = vec![id];
    named.extend(the_root(&child));
    assert_eq!(members, &named);
    assert!(sends.lock().unwrap().contains(&"kill"), "the sweep was sent");
    assert_eq!(id.is_alive(), Liveness::Alive, "the fake killed nothing");
    drop(writer.take());
    _ = member.wait();
}

/// A tree shutdown whose sweep ran out of time while its kill of the root was refused (so the sweep's wait does not
/// wait for the root) answers for the root by one look after the sweep. The sweep's `TimedOut` is the answer, with the
/// refusal below it. A root the look finds running joins `members`, once, after the member the kill reached, and
/// `detail` says the look found it. A root it sees exit is collected and not named. A look that fails names nothing,
/// and its failure is below the answer.
///
/// Mutants: the call answers before the look (the root is missing); the root is named when the look saw it exit;
/// the detail is not extended; the look's failure is logged and dropped.
#[skuld::test]
fn a_timed_tree_shutdown_whose_root_kill_was_refused_answers_for_the_root_by_one_look() {
    use crate::containment::fake::FakeContains;
    use crate::containment::Containment;
    use crate::test_child::over_fake::{child_with, live_member, ABSENT_PID};

    #[cfg(unix)]
    const REFUSED: i32 = libc::EPERM;
    #[cfg(windows)]
    const REFUSED: i32 = 5;

    for look in [
        ReapAnswer::Running,
        exited(),
        ReapAnswer::Err(std::io::ErrorKind::PermissionDenied),
    ] {
        let (member, writer, id) = live_member();
        let root = root_looking([Answer::Running, Answer::Running]).reaps([look]);
        // The kill reached the member, and its kill of the root was refused: the root is not known dead.
        let refused = crate::containment::dispatch::Unkilled::from(Error::MemberNotKilled {
            pid: ABSENT_PID,
            source: std::sync::Arc::new(Error::Io(std::io::Error::from_raw_os_error(REFUSED))),
        });
        let (fake, _) = FakeContains::new(Containment::Session, false);
        let child = child_with(
            &root,
            fake.reaching([id])
                .answering_kills([crate::containment::dispatch::TreeKillOutcome::Ran(Err(refused))]),
        );
        assert_eq!(child.pid(), ABSENT_PID);

        let error = child
            .graceful_shutdown_tree_timeout(Duration::from_secs(3600), Duration::ZERO)
            .expect_err("the member was not seen to exit");

        let Error::TimedOut { detail, members, .. } = &error else {
            panic!("{error:?}");
        };
        match look {
            ReapAnswer::Running => {
                let mut expected = vec![id];
                expected.extend(the_root(&child));
                assert_eq!(members, &expected);
                assert!(
                    detail.ends_with(&format!(
                        "; the root, pid {}, was running when the call looked at it after the sweep",
                        child.pid()
                    )),
                    "{detail}"
                );
                assert_eq!(
                    crate::error::first_os_code(&error),
                    Some(REFUSED),
                    "the refusal is below the answer: {error:?}"
                );
            }
            ReapAnswer::Err(_) => {
                assert_eq!(members, &[id]);
                assert!(
                    error
                        .failures_below()
                        .iter()
                        .any(|e| matches!(e, Error::Io(io) if io.kind() == std::io::ErrorKind::PermissionDenied)),
                    "the look's failure is below the answer: {error:?}"
                );
            }
            _ => assert_eq!(members, &[id]),
        }
        drop(writer);
        _ = member.wait();
    }
}

/// With a timeout far off the same call waits for the member (which ends at the block) and answers the root's
/// status.
///
/// Mutants: a set deadline is treated as already passed, so the wait does not block and the call answers
/// `TimedOut`; the wait is armed past the deadline.
#[skuld::test]
fn a_timed_tree_shutdown_with_time_left_waits_for_the_members_and_answers_the_roots_status() {
    use std::cell::Cell;
    use std::rc::Rc;

    use crate::containment::fake::FakeContains;
    use crate::containment::Containment;
    use crate::test_child::over_fake::{child_with, live_member};

    let timeout = Duration::from_secs(3600);
    let (member, writer, id) = live_member();
    let root = root_looking([Answer::Running, Answer::Exited]).reaps([exited()]);
    let (fake, _) = FakeContains::new(Containment::Session, false);
    let child = child_with(&root, fake.reaching([id]));
    let writer = Rc::new(Cell::new(Some(writer)));
    let armed = Rc::new(Cell::new(None));
    let _blocking = block_probe::on_blocking({
        let (writer, armed) = (writer.clone(), armed.clone());
        move || {
            armed.set(Some(()));
            drop(writer.take());
        }
    });
    block_probe::take();

    let status = child
        .graceful_shutdown_tree_timeout(Duration::ZERO, timeout)
        .expect("the member exited, and so did the root");

    assert_eq!(status, std::process::ExitStatus::default());
    assert!(armed.get().is_some(), "the wait for the member blocked");
    let armed = block_probe::take();
    assert!(
        armed.iter().all(|armed| armed.is_some_and(|armed| armed <= timeout)),
        "every wait was armed within the timeout: {armed:?}"
    );
    _ = member.wait();
}

/// The tree twin of the lone row: an action of a tree shutdown whose `wait_exit` the call's deadline cut, that sent
/// nothing and that answers an error of its own, wrapping the cut or dropping it, goes on to the sweep, as a grace
/// that is over does. With no cut wait, the error of an action that sent nothing ends the call with that error and no
/// sweep.
///
/// Mutants: the deadline is read before the action runs; `exit_answer` does not record the cut; the recorded
/// cut ends the call; `after_tree_stop` asks for a `TimedOut` besides the record, as the error itself or anywhere in
/// its source chain; any error of the action goes on to the sweep.
#[skuld::test]
fn a_tree_shutdown_goes_on_to_the_sweep_after_an_action_whose_wait_the_deadline_cut_and_ends_after_any_other_error() {
    use crate::containment::fake::FakeContains;
    use crate::containment::Containment;
    use crate::test_child::over_fake::child_with;
    use crate::wait::block_probe::on_each_block;
    use crate::wait::test_clock::{advance, FrozenClockGuard};

    let (_clock, _) = FrozenClockGuard::install();
    let _blocks = on_each_block(|block| {
        if let Some(armed) = block.armed {
            advance(armed);
        }
    });
    let answers: [fn(Error) -> Error; 2] = [rewrapped, |_cut| action_refused()];
    for answer in answers {
        let (fake, sends) = FakeContains::new(Containment::Session, false);
        let root = root_looking([Answer::Running, Answer::Running, Answer::Running, Answer::Exited]).reaps([exited()]);
        let mut child = child_with(&root, fake);
        child.stop = crate::stop::StopAction::sync(move |target| {
            target.wait_exit(Duration::from_secs(3600)).map(|_| ()).map_err(answer)
        });

        let status = child
            .graceful_shutdown_tree_timeout(Duration::ZERO, Duration::from_secs(10))
            .expect("the deadline cut the action's wait, and the sweep followed");

        assert_eq!(status, std::process::ExitStatus::default());
        assert!(sends.lock().unwrap().contains(&"kill"), "the sweep was sent");
    }

    let (fake, sends) = FakeContains::new(Containment::Session, false);
    let root = root_looking([]);
    let mut child = child_with(&root, fake);
    child.stop = crate::stop::StopAction::sync(|_| Err(action_refused()));
    let error = child
        .graceful_shutdown_tree_timeout(Duration::ZERO, Duration::ZERO)
        .expect_err("the action was refused");
    assert!(
        matches!(&error, Error::Unsupported { detail, .. } if detail == "refused by the test"),
        "{error:?}"
    );
    assert!(!sends.lock().unwrap().contains(&"kill"), "nothing was swept");
}

/// As for the lone call: an action's `TimedOut` that no wait of the call's deadline cut ends the tree call with
/// that error and sweeps nothing, though the deadline has passed by the time the action returns.
///
/// Mutants: the deadline's passing is read off the clock after the action instead of the record of a cut wait;
/// every `TimedOut` of the action goes on to the sweep.
#[skuld::test]
fn a_tree_shutdown_ends_with_an_action_timeout_the_deadline_did_not_cut() {
    use crate::containment::fake::FakeContains;
    use crate::containment::Containment;
    use crate::test_child::over_fake::child_with;
    use crate::wait::test_clock::{advance, FrozenClockGuard};

    let (_clock, _) = FrozenClockGuard::install();
    let (fake, sends) = FakeContains::new(Containment::Session, false);
    let root = root_looking([Answer::Running, Answer::Exited]).reaps([exited()]);
    let mut child = child_with(&root, fake);
    child.stop = crate::stop::StopAction::sync(|_| {
        advance(Duration::from_secs(20));
        Err(action_timed_out())
    });

    let error = child
        .graceful_shutdown_tree_timeout(Duration::ZERO, Duration::from_secs(10))
        .expect_err("the action timed out of its own accord");

    assert!(
        matches!(&error, Error::TimedOut { detail, .. } if detail == "the action's wait ran into the timeout"),
        "{error:?}"
    );
    assert!(!sends.lock().unwrap().contains(&"kill"), "nothing was swept");
}

/// A tree shutdown whose sweep did not reach the root (a process group's root that moved to another group) looks
/// at the root once instead of reaping it: a root still running is `Containment` naming it, with no wait, timed or
/// not, and stays with the handle; a root that had exited is collected and its status is the answer.
///
/// Mutants: the root is reaped with the call's deadline whatever the sweep reached (the reap waits out the running
/// look and answers the status, or with a timeout answers `TimedOut`); an unreached root is an error even when it had
/// exited.
#[skuld::test]
fn a_tree_shutdown_whose_sweep_did_not_reach_the_root_answers_by_one_look_at_it() {
    use crate::containment::fake::FakeContains;
    use crate::containment::Containment;
    use crate::test_child::over_fake::child_with;

    type Call = fn(&crate::Child) -> Result<std::process::ExitStatus, Error>;
    let calls: [(&str, Call); 2] = [
        ("graceful_shutdown_tree", |child| {
            child.graceful_shutdown_tree(Duration::ZERO)
        }),
        ("graceful_shutdown_tree_timeout", |child| {
            child.graceful_shutdown_tree_timeout(Duration::ZERO, Duration::from_secs(3600))
        }),
    ];
    for (name, call) in calls {
        // The look finds the root running; a reap that waited would find it exited next.
        let root = root_looking([Answer::Running]).reaps([ReapAnswer::Running, exited()]);
        let (fake, sends) = FakeContains::new(Containment::ProcessGroup, false);
        let child = child_with(&root, fake.missing_the_root());

        let error = call(&child).expect_err(name);

        assert!(
            matches!(&error, Error::Containment { detail, source: None }
            if *detail == format!(
                "pid {}: graceful_shutdown_tree: the kill did not find the root in the tree; its status is \
                 on the handle",
                child.pid()
            )),
            "{name}: {error:?}"
        );
        assert!(sends.lock().unwrap().contains(&"kill"), "{name}: the sweep was sent");
        assert_eq!(
            child.wait().expect("the root stays with the handle"),
            std::process::ExitStatus::default(),
            "{name}"
        );

        // A root that had exited by the look is collected, as the grace's signal may have made it.
        let root = root_looking([Answer::Running]).reaps([exited()]);
        let (fake, _) = FakeContains::new(Containment::ProcessGroup, false);
        let child = child_with(&root, fake.missing_the_root());

        assert_eq!(call(&child).expect(name), std::process::ExitStatus::default(), "{name}");
    }
}

/// A tree shutdown after a send-only kill that reached the root reaps the root: the send recorded it, so the call
/// does not answer that the kill missed it. On Unix it makes no `SIGTERM` walk of the killed tree.
///
/// Mutants: the send-only kill drops the mechanism's word that it reached the root; a killed tree is walked.
#[skuld::test]
fn a_tree_shutdown_after_a_send_only_kill_that_reached_the_root_reaps_it() {
    use crate::containment::fake::FakeContains;
    use crate::containment::Containment;
    use crate::test_child::over_fake::child_with;

    // A Job Object's send records the root as these do (`a_send_only_kill_tree_of_a_job_records_the_root_ended`).
    for kind in [Containment::ProcessGroup, Containment::Session, Containment::TreeWalk] {
        // The grace's look finds the root running, the sweep's wait for it sees it exit, and the reap collects it.
        let root = root_looking([Answer::Running, Answer::Exited]).reaps([exited()]);
        let (fake, sends) = FakeContains::new(kind, false);
        let child = child_with(&root, fake);

        child.send_kill_tree().expect("the mechanism's kill completed");
        let status = child
            .graceful_shutdown_tree(Duration::ZERO)
            .unwrap_or_else(|error| panic!("{kind:?}: {error:?}"));

        assert_eq!(status, std::process::ExitStatus::default(), "{kind:?}");
        let sent: &[&str] = if cfg!(unix) && kind == Containment::TreeWalk {
            &["kill"]
        } else {
            &["kill", "terminate"]
        };
        assert_eq!(
            *sends.lock().unwrap(),
            sent,
            "{kind:?}: the shutdown sent no second kill"
        );
    }
}

/// A `kill_tree` after a timed tree shutdown that ran out with a member the kill reached still running waits for that
/// member, and only then answers `Ok`; it sends no second kill. The member is ended at the block, so a call that does
/// not wait for it never blocks.
///
/// Mutant: a tree already killed waits for nothing its kill reached.
#[skuld::test]
fn a_kill_tree_after_a_timed_out_tree_shutdown_waits_for_the_members_its_kill_reached() {
    use std::cell::Cell;
    use std::rc::Rc;

    use crate::containment::fake::FakeContains;
    use crate::containment::Containment;
    use crate::identity::Liveness;
    use crate::test_child::over_fake::{child_with, live_member};

    for kind in [Containment::ProcessGroup, Containment::Session, Containment::TreeWalk] {
        let (member, writer, id) = live_member();
        let root = root_looking([Answer::Running, Answer::Running, Answer::Exited]).reaps([ReapAnswer::Running]);
        let (fake, sends) = FakeContains::new(kind, false);
        let child = child_with(&root, fake.reaching([id]));

        let error = child
            .graceful_shutdown_tree_timeout(Duration::from_secs(3600), Duration::ZERO)
            .expect_err("the member was not seen to exit");
        assert!(
            matches!(&error, Error::TimedOut { members, .. } if members.contains(&id)),
            "{kind:?}: {error:?}"
        );

        let writer = Rc::new(Cell::new(Some(writer)));
        let blocked = Rc::new(Cell::new(false));
        let _blocking = block_probe::on_blocking({
            let (writer, blocked) = (writer.clone(), blocked.clone());
            move || {
                blocked.set(true);
                drop(writer.take());
            }
        });
        child.kill_tree().expect("every member exited");

        assert!(blocked.get(), "{kind:?}: kill_tree did not wait for the member");
        assert_eq!(id.is_alive(), Liveness::Dead, "{kind:?}: the member has exited");
        assert_eq!(
            sends.lock().unwrap().iter().filter(|&&send| send == "kill").count(),
            1,
            "{kind:?}: no second kill"
        );
        drop(_blocking);
        _ = member.wait();
    }
}

/// A tree walk that cannot be made keeps the members the tree holds only where a walk from the root can follow.
/// A root the grace saw exit is followed by none: the call kills it through its handle and, whatever that kill
/// answers, does not look for its exit again (that look would fail here); it kills the held member and waits for it.
/// A grace that ended with the root running, or could not say, leaves the look to the sweep, and one that fails keeps
/// the member. The fake kills nothing and states that its settlement killed the member; the member ends when a wait
/// for it blocks.
///
/// The sweep's look, when it fails, is logged at `debug`.
///
/// Mutants: the exit the grace saw is not passed on; a root the grace did not see exit counts as exited; a grace that
/// failed counts as one that saw the exit; a root whose exit was seen joins the wait after the kill; the failed look is
/// dropped unlogged.
#[skuld::test]
fn a_tree_shutdown_over_a_walk_not_made_looks_at_the_root_again_only_if_the_grace_did_not_see_it_exit() {
    use std::cell::Cell;
    use std::rc::Rc;

    use crate::containment::fake::FakeContains;
    use crate::containment::treewalk::{Listing, Sighting};
    use crate::containment::Containment;
    use crate::test_child::over_fake::{child_with, live_member};

    let unread = || Answer::Err(std::io::ErrorKind::PermissionDenied);
    let refused = || Err(std::io::ErrorKind::PermissionDenied.into());
    // The grace's look, whether it settles that no walk follows, and what the root's own kill would answer.
    for (grace, seen, kill) in [
        (Answer::Exited, true, Ok(Sent::Gone)),
        (Answer::Exited, true, Ok(Sent::Delivered)),
        (Answer::Exited, true, refused()),
        (Answer::Running, false, Ok(Sent::Delivered)),
        (unread(), false, Ok(Sent::Delivered)),
    ] {
        let row = format!("{grace:?}, {kill:?}");
        crate::log_capture::install();
        let mark = crate::log_capture::mark();
        let (member, writer, id) = live_member();
        let after = if seen { exited() } else { ReapAnswer::Running };
        let root = root_looking([grace, unread()]).signals([kill]).reaps([after]);
        let (fake, sends) = FakeContains::new(Containment::TreeWalk, false);
        let child = child_with(&root, fake.unwalked().killing_again([id]));
        child.tree.hold_walked(
            Sighting::Listing(Listing {
                members: vec![id],
                unread: false,
                root_ran: true,
            }),
            None,
        );
        let writer = Rc::new(Cell::new(Some(writer)));
        let waited = Rc::new(Cell::new(false));
        let blocking = block_probe::on_blocking({
            let (writer, waited) = (writer.clone(), waited.clone());
            move || {
                waited.set(true);
                drop(writer.take());
            }
        });

        let error = child
            .graceful_shutdown_tree(Duration::ZERO)
            .expect_err("the walk was not made");

        drop(blocking);
        assert!(matches!(error, Error::Unassessable { .. }), "{row}: {error:?}");
        assert_eq!(*sends.lock().unwrap(), ["terminate", "kill"], "{row}");
        assert_eq!(waited.get(), seen, "{row}: the held member is killed and waited for");
        // The last look is the call's own, after its failed sweep.
        let looks = if seen { 2 } else { 3 };
        assert_eq!(root.looks(), looks, "{row}: the looks at the root");
        let root_kills: &[Sig] = if seen { &[Sig::Kill] } else { &[] };
        assert_eq!(root.signal_calls(), root_kills, "{row}");
        let logged: &[log::Level] = if seen { &[] } else { &[log::Level::Debug] };
        assert_eq!(
            crate::log_capture::levels_since(mark, "could not be looked at before its tree's kill"),
            logged,
            "{row}: the failed look before the kill"
        );
        drop(writer.take());
        _ = member.wait();
    }
}

/// An elevation front that nothing but its own handle reaches: the front rule needs to know that it exited before its
/// tree may be killed. For a front the grace saw exit, the tree's kill is sent though every later look fails. One the
/// grace saw running, or could not read, is looked at again; those looks fail, so the kill is refused.
///
/// Mutants: the rule is not told what the grace saw; a front the grace did not see exit counts as exited; a front whose
/// exit was seen joins the wait after the kill.
#[skuld::test]
fn a_tree_shutdown_of_a_front_kills_its_tree_without_another_look_only_if_the_grace_saw_it_exit() {
    use crate::containment::fake::FakeContains;
    use crate::containment::Containment;
    use crate::test_child::over_fake::front_with;

    let unread = std::io::ErrorKind::InvalidData;
    for (grace, seen) in [
        (Answer::Exited, true),
        (Answer::Running, false),
        (Answer::Err(unread), false),
    ] {
        let after = if seen { exited() } else { ReapAnswer::Running };
        let root = root_looking([grace, Answer::Err(unread)])
            .peeks([Err(unread.into()), Err(unread.into())])
            // The second answer ends the reap of a call that wrongly counts the front as exited.
            .reaps([after, exited()]);
        let (fake, sends) = FakeContains::new(Containment::Session, false);
        let child = front_with(&root, fake);

        let answer = child.graceful_shutdown_tree(Duration::ZERO);

        let sent: &[&str] = if seen { &["terminate", "kill"] } else { &["terminate"] };
        assert_eq!(*sends.lock().unwrap(), sent, "{grace:?}: {answer:?}");
        if seen {
            assert!(answer.is_ok(), "{grace:?}: {answer:?}");
        } else {
            let refused = matches!(
                &answer,
                Err(Error::Elevation {
                    kind: crate::error::ElevationErrorKind::Unkillable,
                    ..
                })
            );
            assert!(refused, "{grace:?}: {answer:?}");
        }
    }
}

/// A root that the tree's kill reached is waited for before the call reaps it, unless the grace saw it exit: its exit
/// is known, and a look at it, which would fail here, is not made. Both answer the root's status.
///
/// Mutants: the root joins the wait whatever the grace saw; it never joins.
#[skuld::test]
fn a_tree_shutdown_waits_for_the_root_its_kill_reached_only_if_the_grace_did_not_see_it_exit() {
    use crate::containment::fake::FakeContains;
    use crate::containment::Containment;
    use crate::test_child::over_fake::child_with;

    let unread = Answer::Err(std::io::ErrorKind::InvalidData);
    // The looks at the root: the grace's, the wait's, and the one that collects the status.
    for (exits, looks) in [
        (vec![Answer::Exited, unread], 1 + 1),
        (vec![Answer::Running, Answer::Running, Answer::Exited], 1 + 2 + 1),
    ] {
        let root = root_looking(exits.clone()).reaps([exited()]);
        let (fake, sends) = FakeContains::new(Containment::Session, false);
        let child = child_with(&root, fake);

        let answer = child.graceful_shutdown_tree(Duration::ZERO);

        assert_eq!(*sends.lock().unwrap(), ["terminate", "kill"], "{exits:?}");
        assert_eq!(answer.ok(), Some(std::process::ExitStatus::default()), "{exits:?}");
        assert_eq!(root.looks(), looks, "{exits:?}: the looks at the root");
    }
}

/// Unix: a root that is no front, whose kill in the sweep is refused (a zombie keeps its credentials) and whose look
/// after that fails. One the grace saw exit has exited: the call answers its status, and the tree is vouched for. One
/// the grace saw running, or could not read, is reported as left, and the tree is not vouched for.
///
/// Mutants: what the grace saw is not passed to the root's kill; it is passed for a front alone; a root the grace did
/// not see exit counts as exited; a root whose exit was seen joins the wait after the kill.
#[cfg(unix)]
#[skuld::test]
fn a_tree_shutdown_whose_root_refuses_its_kill_reports_the_root_unless_the_grace_saw_it_exit() {
    use std::cell::Cell;
    use std::rc::Rc;

    use crate::child::front_kill_tests::cat;
    use crate::containment::dispatch::TreeStatus;
    use crate::os_process::fake::failed_signal;

    let unread = Answer::Err(std::io::ErrorKind::InvalidData);
    for (grace, seen) in [(Answer::Exited, true), (Answer::Running, false), (unread, false)] {
        let mut cmd = cat();
        cmd.stdin(crate::Stdio::pipe_in()).expect("stdin pipe");
        cmd.contain_with(crate::ContainMode::TreeWalk);
        // The marker would kill the root by its identity, not through the handle the script is over.
        #[cfg(target_os = "macos")]
        cmd.suppress_fd_marker();
        let mut child = cmd.spawn().expect("spawn");
        // A wrong wait for the root would block: the hook then closes its stdin, ending it, and the asserts below fail.
        let stdin = Rc::new(Cell::new(Some(child.stdin().expect("stdin pipe"))));
        let blocking = block_probe::on_blocking({
            let stdin = stdin.clone();
            move || drop(stdin.take())
        });
        let after = if seen { exited() } else { ReapAnswer::Running };
        // The stop is stated delivered and not sent, so the walk still finds the root.
        let root = child.proc.script_over(|f| {
            f.exits([grace, unread])
                .signals([Ok(Sent::Delivered), failed_signal(libc::EPERM)])
                .reaps([after])
        });

        let answer = child.graceful_shutdown_tree(Duration::ZERO);

        drop(blocking);
        assert_eq!(root.signal_calls().last(), Some(&Sig::Kill), "{grace:?}");
        assert_eq!(root.signal_calls().len(), 2, "{grace:?}: the stop and one kill");
        assert_eq!(child.tree.state() == TreeStatus::Killed, seen, "{grace:?}: {answer:?}");
        let left: Vec<u32> = answer.as_ref().err().map_or_else(Vec::new, |error| {
            let pid = |member: &Error| match member {
                Error::MemberNotKilled { pid, .. } => Some(*pid),
                // The grace's own failed look is beside the member it left.
                _ => None,
            };
            error.left_members().into_iter().filter_map(pid).collect()
        });
        let expected = if seen { vec![] } else { vec![child.pid()] };
        assert_eq!(left, expected, "{grace:?}: {answer:?}");
        assert_eq!(answer.is_ok(), seen, "{grace:?}: {answer:?}");
        drop(stdin.take());
    }
}

/// A root the grace saw exit, which the sweep's kill did not find in the tree: the call reaps it and answers its status,
/// though a look at that moment does not show the exit yet (a zombie its tracer holds).
///
/// Mutant: the reap asks the root's record alone, so the call looks at the root and answers that it runs.
#[skuld::test]
fn a_tree_shutdown_that_saw_the_root_exit_reaps_it_though_its_kill_did_not_find_it() {
    use crate::containment::fake::FakeContains;
    use crate::containment::Containment;
    use crate::test_child::over_fake::child_with;

    let root = root_looking([Answer::Exited]).reaps([ReapAnswer::Running, exited()]);
    let (fake, sends) = FakeContains::new(Containment::ProcessGroup, false);
    let child = child_with(&root, fake.missing_the_root());

    let answer = child.graceful_shutdown_tree(Duration::ZERO);

    assert_eq!(*sends.lock().unwrap(), ["terminate", "kill"]);
    assert_eq!(answer.ok(), Some(std::process::ExitStatus::default()));
}

/// A sweep that ran out of time waiting for a member, over a root the grace saw exit and whose status cannot be collected
/// yet (a zombie its tracer holds): the answer names the member alone, and does not say the root was running.
///
/// Mutant: the look after a failed sweep names the root whatever the grace saw.
#[skuld::test]
fn a_timed_tree_shutdown_whose_sweep_ran_out_does_not_name_a_root_the_grace_saw_exit() {
    use crate::containment::fake::FakeContains;
    use crate::containment::Containment;
    use crate::test_child::over_fake::{child_with, live_member};

    let (member, writer, id) = live_member();
    let root = root_looking([Answer::Exited]).reaps([ReapAnswer::Running]);
    let (fake, _) = FakeContains::new(Containment::ProcessGroup, false);
    let child = child_with(&root, fake.missing_the_root().reaching([id]));

    let error = child
        .graceful_shutdown_tree_timeout(Duration::ZERO, Duration::ZERO)
        .expect_err("the member was not seen to exit");

    let Error::TimedOut { detail, members, .. } = &error else {
        panic!("{error:?}");
    };
    assert_eq!(members, &[id]);
    assert!(!detail.contains("the root"), "{detail}");
    drop(writer);
    _ = member.wait();
}

/// An elevation front that does not exit, at any of `looks` looks at its exit.
#[cfg(target_os = "linux")]
fn front_that_does_not_exit(looks: usize) -> crate::os_process::fake::FakeProcess {
    root_looking(vec![Answer::Running; looks])
        .peeks_always(|| Ok(crate::os_process::child::PeekOutcome::Running))
        .reaps([ReapAnswer::Running])
}

/// A tree shutdown of the front `child` with no time answers `TimedOut` naming `others`, then the front, once, over
/// one kill of the cgroup.
#[cfg(target_os = "linux")]
#[track_caller]
fn assert_a_timed_tree_shutdown_names(
    child: &crate::Child,
    others: &[crate::identity::ProcessId],
    sends: &crate::containment::fake::Sends,
) {
    let error = child
        .graceful_shutdown_tree_timeout(Duration::ZERO, Duration::ZERO)
        .expect_err("the front was not seen to exit");

    let Error::TimedOut { members, .. } = &error else {
        panic!("{error:?}");
    };
    let mut named = others.to_vec();
    named.extend(the_root(child));
    assert_eq!(members, &named, "{error:?}");
    let kills = sends.lock().unwrap().iter().filter(|&&send| send == "kill").count();
    assert_eq!(kills, 1, "the cgroup is killed once");
}

/// A `kill` reached an elevation front through its cgroup, and the front does not exit. A timed tree shutdown after it
/// runs out waiting for the tree to drain, and names the front. The tree's kill states that it did not reach the root,
/// as a leaf's does of a live front, so the record is the elevation rule's alone.
///
/// Mutant: the sweep leaves a front out of its wait.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_timed_tree_shutdown_after_a_kill_of_a_front_names_the_front() {
    use crate::containment::fake::{undrained_edge, FakeContains, EDGE_KIND};
    use crate::test_child::over_fake::front_with;

    // The sweep's wait for the front.
    let root = front_that_does_not_exit(1);
    let (_kept, edge, _empty) = undrained_edge();
    let (fake, sends) = FakeContains::new(EDGE_KIND, true);
    let child = front_with(&root, fake.with_edge(edge).missing_the_root());
    child.kill().expect("the cgroup's kill reached the front");

    assert_a_timed_tree_shutdown_names(&child, &[], &sends);
}

/// A timed tree shutdown whose own sweep reaches an elevation front through its cgroup, and which runs out waiting for
/// a member of the tree, names the front after the member. The tree's kill states of the root what it does in
/// `a_timed_tree_shutdown_after_a_kill_of_a_front_names_the_front`.
///
/// Mutant: the sweep leaves a front out of its wait.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_timed_tree_shutdown_that_kills_a_front_names_the_front() {
    use crate::containment::fake::{FakeContains, EDGE_KIND};
    use crate::test_child::over_fake::{front_with, live_member};

    let (member, writer, id) = live_member();
    // The grace, which has no drain edge to watch, and the sweep's wait for the front.
    let root = front_that_does_not_exit(1 + 1);
    let (fake, sends) = FakeContains::new(EDGE_KIND, true);
    let child = front_with(&root, fake.reaching([id]).missing_the_root());

    assert_a_timed_tree_shutdown_names(&child, &[id], &sends);
    drop(writer);
    _ = member.wait();
}
