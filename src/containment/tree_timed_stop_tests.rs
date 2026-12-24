//! A timed cooperative stop of a tree walk's tree that another thread's kill is sending to: the wait for the tree's
//! claim ends by the call's deadline. The kill is held inside a fake mechanism, so the claim cannot free itself.
//! Every wait the call arms is on record, and one that outlives the test's bound lets the kill go on, so that a
//! broken bound fails an assertion.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::tree_one_kill_tests::{kill_of, member, whole};
use crate::child::graceful::shutdown::shutdown_tests::rewrapped;
use crate::containment::dispatch::{TreeKillOutcome, Unkilled};
use crate::containment::fake::{FakeContains, SendGate};
use crate::containment::{Containment, Tree};
use crate::error::Error;
use crate::os_process::child::ExitRecord;
use crate::os_process::fake::{Answer, ReapAnswer};
use crate::stop::{SendOutcome, StopError};
use crate::test_child::over_fake::{child_with, root_looking, ABSENT_PID};

/// A timeout that a held claim outlasts.
const SHORT: Duration = Duration::from_millis(50);
const HOUR: Duration = Duration::from_secs(3600);

/// What a call did while another thread's kill of its tree was held.
struct Met<T> {
    answer: T,
    /// What each of its waits for the claim was armed for (`None`: for ever), in order.
    armed: Vec<Option<Duration>>,
    /// The kill's own answer.
    killed: Result<(), Error>,
}

/// `call`, on a thread of its own, while a kill of `tree` is held at `gate`. The kill goes on at the first wait for
/// the claim that `opens` accepts, else once `call` has returned.
fn during_a_held_kill<T: Send>(
    tree: &Tree,
    gate: &SendGate,
    opens: impl Fn(Option<Duration>) -> bool + Send + 'static,
    call: impl FnOnce() -> T + Send,
) -> Met<T> {
    use crate::wait::block_probe::{on_each_block, WaitObject};

    std::thread::scope(|scope| {
        let kill = scope.spawn(|| kill_of(tree, None));
        gate.wait_entered();
        let called = scope.spawn(|| {
            let armed = Arc::new(Mutex::new(Vec::new()));
            let _hook = on_each_block({
                let (gate, armed) = (gate.clone(), armed.clone());
                move |block| {
                    if matches!(block.on, WaitObject::Condvar) {
                        armed.lock().unwrap().push(block.armed);
                        if opens(block.armed) {
                            gate.open();
                        }
                    }
                }
            });
            let answer = call();
            let armed = armed.lock().unwrap().clone();
            (answer, armed)
        });
        let called = called.join();
        gate.open();
        let killed = kill.join().expect("the kill did not panic");
        let (answer, armed) = called.expect("the call did not panic");
        Met { answer, armed, killed }
    })
}

fn within(armed: Option<Duration>, timeout: Duration) -> bool {
    armed.is_some_and(|armed| armed <= timeout)
}

fn failed_kill() -> TreeKillOutcome {
    TreeKillOutcome::Ran(Err(Unkilled::from(Error::Containment {
        detail: "the stated kill failed".to_owned(),
        source: None,
    })))
}

/// Fails unless `answer` is the timeout of a stop that sent nothing and names no member.
#[track_caller]
fn assert_timed_out_unsent(answer: Result<(), StopError>) {
    let stopped = answer.expect_err("the tree was never this call's to send to");
    assert_eq!(stopped.outcome(), SendOutcome::NotSent, "{stopped:?}");
    match stopped.error() {
        Error::TimedOut {
            detail,
            members,
            source: None,
        } => {
            assert_eq!(*members, []);
            assert_eq!(
                *detail,
                format!(
                    "pid {ABSENT_PID}: the call's timeout ran out while another call was sending to the tree, so this \
                     call sent nothing"
                )
            );
        }
        other => panic!("{other:?}"),
    }
}

/// Mutants: the wait has no deadline; a stop whose deadline passed sends without the claim.
#[skuld::test]
fn a_timed_terminate_tree_during_a_kill_waits_until_its_timeout_and_sends_nothing() {
    let gate = SendGate::default();
    let root = root_looking([]);
    let (fake, sends) = FakeContains::new(Containment::TreeWalk, false);
    let child = child_with(&root, fake.held_at_first_kill(gate.clone()));

    let met = during_a_held_kill(
        &child.tree,
        &gate,
        |armed| !within(armed, SHORT),
        || child.terminate_tree_timeout(SHORT),
    );

    assert!(met.armed.iter().all(|&armed| within(armed, SHORT)), "{:?}", met.armed);
    assert_timed_out_unsent(met.answer);
    met.killed.expect("the kill's walk left nothing");
    assert_eq!(*sends.lock().unwrap(), ["kill"]);
}

/// A timeout already past does not block for a held claim, and takes a free one.
///
/// Mutants: the clock is read only after a block; a passed deadline refuses a free claim.
#[skuld::test]
fn a_terminate_tree_with_no_time_sends_only_if_no_other_call_is_sending() {
    let gate = SendGate::default();
    let root = root_looking([]);
    let (fake, sends) = FakeContains::new(Containment::TreeWalk, false);
    let child = child_with(&root, fake.held_at_first_kill(gate.clone()));

    let met = during_a_held_kill(
        &child.tree,
        &gate,
        |_| true,
        || child.terminate_tree_timeout(Duration::ZERO),
    );

    assert_eq!(met.armed, [], "the call blocked");
    assert_timed_out_unsent(met.answer);
    met.killed.expect("the kill's walk left nothing");
    assert_eq!(*sends.lock().unwrap(), ["kill"]);

    let (fake, sends) = FakeContains::new(Containment::TreeWalk, false);
    let child = child_with(&root, fake.seeing([whole(&[member(8)])]));

    child
        .terminate_tree_timeout(Duration::ZERO)
        .expect("nothing else was sending to the tree");

    assert_eq!(*sends.lock().unwrap(), ["terminate"]);
}

/// The kill fails while the stop waits, so the tree is the stop's to send to.
///
/// Mutant: a wait for the claim that ended counts as the timeout.
#[skuld::test]
fn a_timed_terminate_tree_sends_once_the_kill_it_waited_for_has_failed() {
    let gate = SendGate::default();
    let root = root_looking([]);
    let (fake, sends) = FakeContains::new(Containment::TreeWalk, false);
    let child = child_with(
        &root,
        fake.held_at_first_kill(gate.clone()).answering_kills([failed_kill()]),
    );

    let met = during_a_held_kill(&child.tree, &gate, |_| true, || child.terminate_tree_timeout(HOUR));

    assert!(!met.armed.is_empty(), "the stop did not wait for the kill");
    assert!(met.armed.iter().all(|&armed| within(armed, HOUR)), "{:?}", met.armed);
    met.killed.expect_err("the stated kill failed");
    met.answer.expect("the stop was sent");
    assert_eq!(*sends.lock().unwrap(), ["kill", "terminate"]);
}

/// A timed shutdown whose time runs out in that wait sends no stop, and still sends its kill: that one waits for the
/// other call's however long it takes. The action wraps the cut's `TimedOut` in an error of its own.
///
/// Mutants: the stop's error is not made by `StopTarget::timed_out`, so the call ends without its kill; the kill's own
/// wait for the claim gets the deadline; the `NotSent` record ends the call for an error that is no `TimedOut`.
#[skuld::test]
fn a_timed_tree_shutdown_during_a_kill_sends_no_stop_and_still_sends_its_kill() {
    let gate = SendGate::default();
    let status = std::process::ExitStatus::default();
    // The grace's look, and the sweep's at the root its kill reached.
    let root = root_looking([Answer::Running, Answer::Exited]).reaps([ReapAnswer::Exited(ExitRecord::Status(status))]);
    let (fake, sends) = FakeContains::new(Containment::TreeWalk, false);
    let mut child = child_with(
        &root,
        fake.held_at_first_kill(gate.clone()).answering_kills([failed_kill()]),
    );
    child.stop = crate::stop::StopAction::sync(|target| crate::stop::default(target).map_err(rewrapped));

    let met = during_a_held_kill(
        &child.tree,
        &gate,
        |armed| !within(armed, SHORT),
        || child.graceful_shutdown_tree_timeout(HOUR, SHORT),
    );

    let stop_waits = met.armed.iter().take_while(|&&armed| within(armed, SHORT)).count();
    let kill_waits = &met.armed[stop_waits..];
    assert!(
        !kill_waits.is_empty() && kill_waits.iter().all(Option::is_none),
        "{:?}",
        met.armed
    );
    met.killed.expect_err("the stated kill failed");
    assert_eq!(*sends.lock().unwrap(), ["kill", "kill"]);
    assert_eq!(met.answer.expect("the shutdown's kill ended the tree"), status);
}

/// The tokio call's deadline is on tokio's clock, here an hour ahead of the real one that the wait runs on.
///
/// Mutant: the instant on tokio's clock is used as one on the real clock.
#[cfg(feature = "tokio")]
#[skuld::test]
fn a_timed_tokio_terminate_tree_during_a_kill_waits_until_its_timeout_and_sends_nothing() {
    let gate = SendGate::default();
    let root = root_looking([]);
    let (fake, sends) = FakeContains::new(Containment::TreeWalk, false);
    let child = crate::test_child::over_fake::tokio_child_with(&root, fake.held_at_first_kill(gate.clone()));

    let met = during_a_held_kill(
        &child.inner.tree,
        &gate,
        |armed| !within(armed, SHORT),
        || {
            crate::tokio::test_runtime::paused().block_on(async {
                ::tokio::time::advance(HOUR).await;
                child.terminate_tree_timeout(SHORT).await
            })
        },
    );

    assert!(met.armed.iter().all(|&armed| within(armed, SHORT)), "{:?}", met.armed);
    assert_timed_out_unsent(met.answer);
    met.killed.expect("the kill's walk left nothing");
    assert_eq!(*sends.lock().unwrap(), ["kill"]);
}
