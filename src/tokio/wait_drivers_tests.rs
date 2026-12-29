//! What a public async call that can wait for a process does on Unix in a runtime built without a driver its
//! wait needs, and outside any runtime (`require_drivers`): it panics as tokio does at its first poll, reported
//! exit or not, before it signals, kills or takes anything. Each test fixes the exit's state: over a fake by its
//! looks, over a real process by holding it on stdin or waiting for its exit.

use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use crate::containment::fake::{FakeContains, Sends};
use crate::containment::{Containment, TreeDrain};
use crate::os_process::child::{ExitRecord, PeekOutcome};
use crate::os_process::fake::{Answer, FakeProcess, ReapAnswer};
use crate::stop::{Deadline, StopAction, StopTarget};
use crate::test_child::over_fake::{child_over, child_with, front_with, root_looking, unreaped_over};
#[cfg(target_os = "linux")]
use crate::test_groups::{cgroup, Group};
use crate::tokio::drive::drive_tests::poll_once;
use crate::tokio::test_runtime::{first_poll, Lacking, LACKING};
use crate::tokio::{Child, Process};

/// A deadline no test reaches.
const FAR: Duration = Duration::from_secs(3600);

/// Not zero, and over by the first look.
const INSTANT: Duration = Duration::from_nanos(1);

fn no_driver() -> ::tokio::runtime::Runtime {
    ::tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a runtime with no driver")
}

/// What the first poll of `call` answers.
#[track_caller]
fn answered<F: Future>(case: &str, call: F) -> F::Output {
    match first_poll(call) {
        Ok(Poll::Ready(answer)) => answer,
        Ok(Poll::Pending) => panic!("{case}: pending"),
        Err(said) => panic!("{case}: {said}"),
    }
}

/// A root whose exit is `reported`, or which runs for as long as the test lasts.
fn root(reported: bool) -> FakeProcess {
    if reported {
        root_looking([Answer::Exited]).reaps([ReapAnswer::Exited(ExitRecord::Status(Default::default()))])
    } else {
        root_looking([Answer::Running])
            .reaps([ReapAnswer::Running])
            .held_until_woken()
    }
}

/// The calls of any `child` that wait for its root.
#[track_caller]
fn assert_root_waits_refused(lacking: &Lacking, state: &str, child: &mut Child) {
    let case = |call: &str| format!("{call}, {state}");
    lacking.assert_refuses(&case("wait"), child.wait());
    lacking.assert_refuses(&case("communicate"), child.communicate(None));
    for grace in [FAR, Duration::ZERO] {
        lacking.assert_refuses(
            &case(&format!("graceful_shutdown({grace:?})")),
            child.graceful_shutdown(grace),
        );
        for timeout in [FAR, INSTANT] {
            lacking.assert_refuses(
                &case(&format!("graceful_shutdown_timeout({grace:?}, {timeout:?})")),
                child.graceful_shutdown_timeout(grace, timeout),
            );
        }
    }
    for (grace, timeout) in [(FAR, None), (INSTANT, None), (FAR, Some(FAR)), (FAR, Some(INSTANT))] {
        let target = StopTarget::from(&*child).with_deadline(timeout.and_then(Deadline::tokio));
        lacking.assert_refuses(
            &case(&format!("wait_exit({grace:?}) in a call of {timeout:?}")),
            crate::tokio::stop::wait_exit(&target, grace),
        );
    }
}

/// The calls of a contained `child` that kill its tree and wait for it.
#[track_caller]
fn assert_tree_kills_refused(lacking: &Lacking, state: &str, child: &mut Child) {
    let case = |call: &str| format!("{call}, {state}");
    lacking.assert_refuses(&case("kill_tree"), child.kill_tree());
    for timeout in [FAR, INSTANT] {
        lacking.assert_refuses(
            &case(&format!("kill_tree_timeout({timeout:?})")),
            child.kill_tree_timeout(timeout),
        );
    }
    for grace in [FAR, Duration::ZERO] {
        lacking.assert_refuses(
            &case(&format!("graceful_shutdown_tree({grace:?})")),
            child.graceful_shutdown_tree(grace),
        );
        for timeout in [FAR, INSTANT] {
            lacking.assert_refuses(
                &case(&format!("graceful_shutdown_tree_timeout({grace:?}, {timeout:?})")),
                child.graceful_shutdown_tree_timeout(grace, timeout),
            );
        }
    }
}

/// The calls that wait for the drain of a `child`'s tree.
#[track_caller]
fn assert_drain_waits_refused(lacking: &Lacking, state: &str, child: &Child) {
    lacking.assert_refuses(&format!("wait_tree, {state}"), child.wait_tree());
    for timeout in [FAR, INSTANT] {
        lacking.assert_refuses(
            &format!("wait_tree_timeout({timeout:?}), {state}"),
            child.wait_tree_timeout(timeout),
        );
    }
}

/// The calls of a `process` that wait.
#[track_caller]
fn assert_process_waits_refused(lacking: &Lacking, state: &str, process: &Process) {
    let case = |call: &str| format!("Process::{call}, {state}");
    lacking.assert_refuses(&case("wait"), process.wait());
    for timeout in [FAR, INSTANT] {
        lacking.assert_refuses(
            &case(&format!("wait_timeout({timeout:?})")),
            process.wait_timeout(timeout),
        );
    }
    lacking.assert_refuses(&case("kill_tree"), process.kill_tree());
    lacking.assert_refuses(&case("kill_tree_timeout"), process.kill_tree_timeout(FAR));
    lacking.assert_refuses(
        &case("graceful_shutdown_tree_timeout, no grace"),
        process.graceful_shutdown_tree_timeout(Duration::ZERO, FAR),
    );
    lacking.assert_refuses(&case("graceful_shutdown"), process.graceful_shutdown(FAR));
    for grace in [FAR, Duration::ZERO] {
        lacking.assert_refuses(
            &case(&format!("graceful_shutdown_tree({grace:?})")),
            process.graceful_shutdown_tree(grace),
        );
    }
}

/// A contained child over `root`, what its tree was asked to send, and whether its stop action ran.
fn watched_child(root: &FakeProcess) -> (Child, Sends, Arc<AtomicBool>) {
    let (tree, sends) = FakeContains::new(Containment::Session, false);
    let mut inner = child_with(root, tree);
    let stopped = Arc::new(AtomicBool::new(false));
    inner.stop = StopAction::asynchronous({
        let stopped = Arc::clone(&stopped);
        move |_| {
            stopped.store(true, Ordering::Relaxed);
            Box::pin(async { Ok(()) })
        }
    });
    (Child { inner }, sends, stopped)
}

/// Every call that waits for a child is refused before it sends anything: no signal to the root, no kill of
/// the tree, no run of the stop action. A root whose exit the handle has recorded is refused too.
///
/// Mutants, per call: it does not ask for the drivers; it asks after its stop action or its kill; a timed one
/// is exempt on a zero grace, or on the time left (at [`INSTANT`]). Also `require_drivers` asks for one driver
/// only.
#[skuld::test]
fn a_call_that_waits_for_a_child_is_refused_before_it_sends_anything() {
    for lacking in &LACKING {
        for (reported, recorded) in [(false, false), (true, false), (true, true)] {
            let root = root(reported);
            let (mut child, sends, stopped) = watched_child(&root);
            if recorded {
                child.inner.wait().expect("the exit is recorded");
            }
            let state = format!("reported: {reported}, recorded: {recorded}");

            assert_root_waits_refused(lacking, &state, &mut child);
            assert_tree_kills_refused(lacking, &state, &mut child);

            assert_eq!(root.signal_calls(), [], "{state}: the root was signalled");
            assert!(sends.lock().expect("the sends").is_empty(), "{state}: {sends:?}");
            assert!(!stopped.load(Ordering::Relaxed), "{state}: the stop action ran");
        }
    }
}

/// Mutant: `Unreaped::wait_async` does not ask for the drivers (the reported row answers).
#[skuld::test]
fn a_wait_for_an_unreaped_child_is_refused_whether_or_not_its_exit_is_reported() {
    for lacking in &LACKING {
        for reported in [true, false] {
            let unreaped = unreaped_over(&root(reported), None);
            lacking.assert_refuses(&format!("reported: {reported}"), unreaped.wait_async());
        }
    }
}

/// `status`, `output` and `read` ask at their own entry, before the stdio setup and the spawn, so on a runtime
/// that lacks a driver the program never starts. The first poll is the panic (a started program shows as a
/// pending poll), and the marker confirms nothing ran.
///
/// Mutant, per call: it does not ask, or asks after the spawn (the first poll is pending).
#[skuld::test]
fn status_output_and_read_are_refused_before_the_program_starts() {
    let dir = tempfile::tempdir().expect("tempdir");
    let marker = dir.path().join("ran");
    let marking = || crate::test_child::marking_command(&marker);
    // Outside a runtime they answer as `spawn` does (`command_tests`).
    for lacking in LACKING.iter().filter(|lacking| lacking.runtime) {
        lacking.assert_refuses("status", marking().status());
        lacking.assert_refuses("output", marking().output());
        lacking.assert_refuses("read", marking().read());
        assert!(!marker.exists(), "a program started on a runtime that lacks a driver");
    }
}

/// A refused `wait` or `communicate` has closed and taken no pipe.
///
/// Mutants: `wait` asks for the drivers after it closes stdin; `communicate` after it takes the pipes.
#[skuld::test]
fn a_refused_wait_leaves_the_pipes_in_place() {
    use crate::stdio::Fd;

    let mut command = crate::test_child::command(crate::test_child::Console::Hidden);
    command.args(crate::test_child::BLOCKER_ARGV.iter().copied());
    command.stdin(crate::Stdio::pipe()).expect("set stdin");
    command.stdout(crate::Stdio::pipe()).expect("set stdout");
    let mut child = Child {
        inner: command.spawn().expect("spawn"),
    };
    for lacking in &LACKING {
        lacking.assert_refuses("wait", child.wait());
        lacking.assert_refuses("communicate", child.communicate(None));
        assert!(
            child.inner.pipes.keys().eq(&[Fd::STDIN, Fd::STDOUT]),
            "{:?}",
            child.inner.pipes
        );
    }
}

/// A graceful shutdown of `held` whose whole call has no time answers at its first poll, and has ended a child
/// that had not `exited`. Whether its looks already see that exit is the OS's timing.
#[track_caller]
fn assert_shutdown_with_no_time_answers(
    held: (crate::Child, crate::PipeWriter),
    tree: bool,
    exited: bool,
    grace: Duration,
) {
    use std::os::unix::process::ExitStatusExt as _;

    let (inner, stdin) = held;
    // Held to the end, so only the call can end a child that runs.
    let _stdin = if exited {
        drop(stdin);
        crate::test_child::wait_until_zombie(inner.pid());
        None
    } else {
        Some(stdin)
    };
    let mut child = Child { inner };
    let case = format!("tree: {tree}, exited: {exited}, grace: {grace:?}");

    let ended = if tree {
        answered(&case, child.graceful_shutdown_tree_timeout(grace, Duration::ZERO))
    } else {
        answered(&case, child.graceful_shutdown_timeout(grace, Duration::ZERO))
    };

    assert!(
        matches!(ended, Ok(_) | Err(crate::error::Error::TimedOut { .. })),
        "{case}: {ended:?}"
    );
    let status = child.inner.wait().expect("the root's status");
    assert_eq!(status.signal().is_none(), exited, "{case}: {status:?}");
}

/// The timed graceful shutdowns of a child wait for nothing when the whole call has no time, whatever the grace:
/// they signal, kill and look once.
///
/// Mutant, per call: it asks for the drivers at a zero timeout.
#[skuld::test]
fn a_graceful_shutdown_with_no_time_needs_no_driver() {
    for runtime in [None, Some(no_driver())] {
        let _entered = runtime.as_ref().map(|runtime| runtime.enter());
        for exited in [false, true] {
            for grace in [FAR, Duration::ZERO] {
                let lone = crate::test_child::held_uncontained_blocker(true);
                assert_shutdown_with_no_time_answers(lone, false, exited, grace);
                let tree = crate::test_child::held_contained_blocker_without_cgroup(crate::Stdio::null());
                assert_shutdown_with_no_time_answers(tree, true, exited, grace);
            }
        }
    }
}

/// `kill_tree_timeout` of a child's tree with no time waits for nothing: it kills and looks once. Whether that
/// look already sees the exit is the OS's timing.
///
/// Mutant: it asks for the drivers at a zero timeout.
#[skuld::test]
fn a_tree_kill_of_a_child_with_no_time_needs_no_driver() {
    use std::os::unix::process::ExitStatusExt as _;

    for runtime in [None, Some(no_driver())] {
        let _entered = runtime.as_ref().map(|runtime| runtime.enter());
        let (inner, _stdin) = crate::test_child::held_contained_blocker_without_cgroup(crate::Stdio::null());
        let child = Child { inner };

        let ended = answered("kill_tree_timeout", child.kill_tree_timeout(Duration::ZERO));

        assert!(
            matches!(ended, Ok(()) | Err(crate::error::Error::TimedOut { .. })),
            "{ended:?}"
        );
        let status = child.inner.wait().expect("the root's status");
        assert!(status.signal().is_some(), "the root was killed: {status:?}");
    }
}

/// `kill_tree` over a live elevation front, which may not be signalled, is refused for the drivers: whether
/// the front still runs is a matter of timing. `send_kill_tree` waits for nothing and answers for the front.
///
/// Mutant: `kill_tree` asks for the drivers after the sweep (it answers for the front).
#[skuld::test]
fn kill_tree_over_a_live_front_is_refused_for_the_drivers() {
    use crate::error::{ElevationErrorKind, Error};

    let front = || {
        let running = [Ok(PeekOutcome::Running), Ok(PeekOutcome::Running)];
        let root = root_looking([Answer::Running]).peeks(running);
        let (tree, sends) = FakeContains::new(Containment::Session, false);
        let inner = front_with(&root, tree);
        (Child { inner }, root, sends)
    };
    for lacking in &LACKING {
        let (child, root, sends) = front();
        lacking.assert_refuses("kill_tree", child.kill_tree());
        assert_eq!(root.signal_calls(), []);
        assert!(sends.lock().expect("the sends").is_empty(), "{sends:?}");
    }

    let runtime = no_driver();
    let _entered = runtime.enter();
    let (child, ..) = front();
    let refused = child.send_kill_tree().expect_err("a live front is not killed");
    assert!(
        matches!(
            refused,
            Error::Elevation {
                kind: ElevationErrorKind::Unkillable,
                ..
            }
        ),
        "{refused:?}"
    );
}

/// A call the child's containment cannot carry waits for nothing: it keeps its answer.
///
/// Mutant, per call: the drivers are asked for before the containment or the drain edge.
#[skuld::test]
fn an_unsupported_call_needs_no_driver() {
    #[track_caller]
    fn unsupported<T: std::fmt::Debug>(call: &str, polled: Poll<Result<T, crate::error::Error>>) {
        assert!(
            matches!(polled, Poll::Ready(Err(crate::error::Error::Unsupported { .. }))),
            "{call}: {polled:?}"
        );
    }

    let runtime = no_driver();
    let _entered = runtime.enter();
    let mut uncontained = Child {
        inner: child_over(&root(false)),
    };
    unsupported("kill_tree", poll_once(uncontained.kill_tree()));
    unsupported("kill_tree_timeout", poll_once(uncontained.kill_tree_timeout(FAR)));
    unsupported(
        "graceful_shutdown_tree",
        poll_once(uncontained.graceful_shutdown_tree(FAR)),
    );
    unsupported(
        "graceful_shutdown_tree_timeout",
        poll_once(uncontained.graceful_shutdown_tree_timeout(FAR, FAR)),
    );
    let (no_edge, ..) = watched_child(&root(false));
    for child in [&uncontained, &no_edge] {
        unsupported("wait_tree", poll_once(child.wait_tree()));
        unsupported("wait_tree_timeout", poll_once(child.wait_tree_timeout(FAR)));
    }
}

/// A `wait_exit` of no grace is one look, which never waits, also inside a call with a deadline.
///
/// Mutant: `wait_exit` asks for the drivers at a zero grace.
#[skuld::test]
fn a_wait_exit_of_no_grace_needs_no_driver() {
    let runtime = no_driver();
    let _entered = runtime.enter();
    for reported in [true, false] {
        for timeout in [None, Some(FAR)] {
            let child = child_over(&root(reported));
            let target = StopTarget::from(&child).with_deadline(timeout.and_then(Deadline::tokio));
            let case = format!("reported: {reported}, in a call of {timeout:?}");
            let exited = answered(&case, crate::tokio::stop::wait_exit(&target, Duration::ZERO));
            assert_eq!(exited.expect("a look"), reported, "{case}");
        }
    }
}

/// A `wait_exit` of any grace is one look when the call that runs the action has no time.
///
/// Mutant: `wait_exit` asks for the drivers by its grace alone (the panic comes after the action's signal).
#[skuld::test]
fn a_wait_exit_in_a_call_with_no_time_needs_no_driver() {
    let runtime = no_driver();
    let _entered = runtime.enter();
    for reported in [true, false] {
        let child = child_over(&root(reported));
        let target = StopTarget::from(&child).with_deadline(Deadline::tokio(Duration::ZERO));
        let case = format!("reported: {reported}");

        let exited = answered(&case, crate::tokio::stop::wait_exit(&target, FAR));

        match exited {
            Ok(seen) => assert!(seen && reported, "{case}: {seen}"),
            Err(crate::error::Error::TimedOut { .. }) => assert!(!reported, "{case}"),
            Err(other) => panic!("{case}: {other:?}"),
        }
    }
}

/// `wait_tree` and `wait_tree_timeout` over a tree that has not drained, and over one that has, whose
/// root's exit report has or has not followed yet: no user space can hold the kernel between the two, so
/// the leaf is a directory and the root a fake. A zero timeout is one look at each and needs no driver.
///
/// Mutants, per call: it does not ask for the drivers; `wait_tree_timeout` asks at a zero timeout, or makes
/// its exemption on the time left (at [`INSTANT`]).
#[cfg(target_os = "linux")]
#[skuld::test]
fn wait_tree_over_a_leaf_is_refused_whether_or_not_the_roots_exit_is_reported() {
    use crate::containment::cgroup::{test_support::FakeLeaf, CgroupLeaf};
    use crate::containment::{Mechanism, Tree};

    /// Empties the leaf, whose teardown waits for its drain.
    struct Emptied<'a>(&'a FakeLeaf);
    impl Drop for Emptied<'_> {
        fn drop(&mut self) {
            FakeLeaf::set_populated(&self.0.events, false);
        }
    }

    for (drained, reported, at_once) in [
        (false, false, TreeDrain::MembersRemain),
        (true, false, TreeDrain::MembersRemain),
        (true, true, TreeDrain::AllMembersExited),
    ] {
        let leaf = FakeLeaf::new("cosca-wait-tree-drivers", !drained);
        let mut inner = child_over(&root(reported));
        inner.tree = Tree::contained(Mechanism::Cgroup(CgroupLeaf::for_test_at(leaf.leaf.clone())));
        // The drain then reads nothing of the root's place, which a fake has none of.
        inner.proc.exit().record_certain();
        let child = Child { inner };
        // Dropped before the child, also when an assertion fails.
        let _emptied = Emptied(&leaf);
        let state = format!("drained: {drained}, reported: {reported}");

        for lacking in &LACKING {
            assert_drain_waits_refused(lacking, &state, &child);
        }

        let runtime = no_driver();
        let _entered = runtime.enter();
        let answer = answered(&state, child.wait_tree_timeout(Duration::ZERO));
        assert_eq!(answer.expect("one look"), at_once, "{state}");
    }
}

/// The async `send_signal` to a tree that freezes asks for the time driver by the durations its call was
/// given, never by the time left: the timeout, and in a shutdown the grace cut to it; a zero one, or none in
/// `terminate_tree`, asks for nothing. The leaf is a drained directory, so a call that asks for nothing
/// answers at its first poll.
///
/// Mutants: the ask reads the clock (the [`INSTANT`] rows answer); it asks by the grace alone, or by the
/// timeout alone; it asks whatever the durations (the zero rows panic).
#[cfg(target_os = "linux")]
#[skuld::test]
fn send_signal_to_a_freezing_tree_asks_for_the_time_driver_by_the_calls_durations() {
    use crate::containment::cgroup::{test_support::FakeLeaf, CgroupLeaf};
    use crate::containment::treewalk::WalkToken;
    use crate::containment::{Mechanism, Tree};
    use crate::stop::TreeCall;

    let zero = Duration::ZERO;
    // (grace: `None` for terminate_tree, timeout, asks)
    let rows = [
        (None, None, false),
        (None, Some(zero), false),
        (None, Some(INSTANT), true),
        (None, Some(FAR), true),
        (Some(zero), None, false),
        (Some(INSTANT), None, true),
        (Some(FAR), None, true),
        (Some(zero), Some(FAR), false),
        (Some(FAR), Some(zero), false),
        (Some(INSTANT), Some(FAR), true),
        (Some(FAR), Some(INSTANT), true),
        (Some(INSTANT), Some(INSTANT), true),
    ];
    let leaf = FakeLeaf::new("cosca-send-signal-drivers", false);
    let mut inner = child_over(&root(true));
    inner.tree = Tree::contained(Mechanism::Cgroup(CgroupLeaf::for_test_at(leaf.leaf.clone())));
    inner.proc.exit().record_certain();
    let walk = WalkToken::new();
    for (grace, timeout, asks) in rows {
        let case = format!("grace: {grace:?}, timeout: {timeout:?}");
        let call = grace.map_or(TreeCall::SignalOnly, |grace| TreeCall::Shutdown { walk: &walk, grace });
        let target = || StopTarget::tree(&inner, call).with_deadline(timeout.and_then(Deadline::tokio));
        if asks {
            for lacking in LACKING.iter().filter(|lacking| !lacking.runtime || lacking.io) {
                let target = target();
                lacking.assert_refuses(&case, crate::tokio::stop::send_signal(&target, crate::Signal::Term));
            }
        } else {
            let runtime = no_driver();
            let _entered = runtime.enter();
            let target = target();
            drop(answered(
                &case,
                crate::tokio::stop::send_signal(&target, crate::Signal::Term),
            ));
        }
    }
}

/// The same over a real tree: one that runs, and one that has drained with its root's exit reported. The
/// root exits by itself: none of the refused calls reached it.
fn calls_over_a_real_tree_are_refused() {
    let (inner, stdin) = crate::test_child::held_contained_blocker(crate::Stdio::null());
    assert_eq!(inner.containment(), crate::test_child::drainable_gives());
    let mut child = Child { inner };
    let runtime = no_driver();
    let at_once = |child: &Child| {
        let _entered = runtime.enter();
        answered("a zero timeout", child.wait_tree_timeout(Duration::ZERO)).expect("one look")
    };

    for lacking in &LACKING {
        assert_drain_waits_refused(lacking, "running", &child);
        assert_tree_kills_refused(lacking, "running", &mut child);
    }
    assert_eq!(at_once(&child), TreeDrain::MembersRemain);

    drop(stdin);
    let drained = child
        .inner
        .wait_tree()
        .expect("the tree drains and the root's exit is reported");
    for lacking in &LACKING {
        assert_drain_waits_refused(lacking, "drained", &child);
        assert_tree_kills_refused(lacking, "drained", &mut child);
    }
    assert_eq!(at_once(&child), drained);
    let status = child.inner.wait().expect("reap the root");
    assert!(status.success(), "a refused call reached the root: {status:?}");

    let _entered = runtime.enter();
    for grace in [FAR, Duration::ZERO] {
        let held = crate::test_child::held_contained_blocker(crate::Stdio::null());
        assert_shutdown_with_no_time_answers(held, true, false, grace);
    }
}

/// Mutants: as for the fake tree.
#[cfg(target_os = "linux")]
#[skuld::test]
fn cgroup_calls_over_a_real_tree_are_refused_whether_or_not_it_has_drained(#[fixture(cgroup)] _group: &Group) {
    calls_over_a_real_tree_are_refused();
}

/// Mutants: as for the fake tree.
#[cfg(target_os = "macos")]
#[skuld::test]
fn marker_calls_over_a_real_tree_are_refused_whether_or_not_it_has_drained() {
    calls_over_a_real_tree_are_refused();
}

/// Every call of an open process that waits is refused before and after its exit is reported, and before it
/// signals anything: the process exits by itself. A `wait_timeout` of zero is one look and needs no driver.
///
/// Mutants, per call: it does not ask for the drivers; it asks after its `SIGTERM` or its walk;
/// `wait_timeout` asks at a zero timeout, or makes its exemption on the time left.
#[skuld::test]
fn a_call_that_waits_for_an_open_process_is_refused_before_it_sends_anything() {
    let (child, stdin) = crate::test_child::held_uncontained_blocker(false);
    let id = child.id().expect(crate::test_child::IDENTITY_READ);
    let process = Process::from(crate::test_child::open_live(id));
    let runtime = no_driver();
    let at_once = || {
        let _entered = runtime.enter();
        answered("a zero timeout", process.wait_timeout(Duration::ZERO)).expect("one look")
    };

    for lacking in &LACKING {
        assert_process_waits_refused(lacking, "running", &process);
    }
    assert!(!at_once());

    drop(stdin);
    crate::test_child::wait_until_zombie(child.pid());
    for lacking in &LACKING {
        assert_process_waits_refused(lacking, "exited", &process);
    }
    assert!(at_once());
    let status = child.wait().expect("reap the process");
    assert!(status.success(), "a refused call signalled the process: {status:?}");
}

/// `Process::graceful_shutdown` with no grace waits for nothing: it signals, looks once and kills.
///
/// Mutant: it asks for the drivers at a zero grace.
#[skuld::test]
fn a_graceful_shutdown_of_an_open_process_with_no_grace_needs_no_driver() {
    use std::os::unix::process::ExitStatusExt as _;

    let (child, _stdin) = crate::test_child::held_uncontained_blocker(true);
    let id = child.id().expect(crate::test_child::IDENTITY_READ);
    let process = Process::from(crate::test_child::open_live(id));
    let runtime = no_driver();
    let _entered = runtime.enter();

    answered("no grace", process.graceful_shutdown(Duration::ZERO)).expect("the shutdown");

    let status = child.wait().expect("reap the process");
    assert!(status.signal().is_some(), "{status:?}");
}

/// The timed tree kills of an open process wait for nothing when the whole call has no time: they kill and look
/// once. Whether that look already sees the exit is the OS's timing.
///
/// Mutant, per call: it asks for the drivers at a zero timeout.
#[skuld::test]
fn a_tree_kill_of_an_open_process_with_no_time_needs_no_driver() {
    use std::os::unix::process::ExitStatusExt as _;

    let runtime = no_driver();
    let _entered = runtime.enter();
    for graceful in [false, true] {
        let (child, _stdin) = crate::test_child::held_uncontained_blocker(true);
        let id = child.id().expect(crate::test_child::IDENTITY_READ);
        let process = Process::from(crate::test_child::open_live(id));

        let ended = if graceful {
            answered(
                "a graceful kill",
                process.graceful_shutdown_tree_timeout(FAR, Duration::ZERO),
            )
        } else {
            answered("a kill", process.kill_tree_timeout(Duration::ZERO))
        };

        assert!(
            matches!(ended, Ok(()) | Err(crate::error::Error::TimedOut { .. })),
            "graceful={graceful}: {ended:?}"
        );
        let status = child.wait().expect("reap the process");
        assert!(status.signal().is_some(), "graceful={graceful}: {status:?}");
    }
}
