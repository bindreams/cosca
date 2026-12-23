//! What a public async call that waits needs on Windows (`require_drivers`): a runtime for a Job's drain, whose
//! look at the members runs on the blocking pool, and for a stop that can start the console-event proxy, which is
//! spawned there; nothing for a process's exit or a child's pipes. What is missing is refused at the call's first
//! poll, before anything starts, is taken, is signalled or is killed.

use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use crate::containment::{Containment, TreeDrain};
use crate::error::Error;
use crate::os_process::child::ExitRecord;
use crate::os_process::fake::{Answer, FakeProcess, ReapAnswer};
use crate::stdio::{Direction, Fd};
use crate::stop::{StopAction, StopTarget};
use crate::test_child::over_fake::{child_over, root_looking, unreaped_over};
use crate::test_child::{held_blocker, held_contained_blocker, held_uncontained_blocker, marking_command, Console};
use crate::tokio::test_runtime::{first_poll, LACKING};
use crate::tokio::{Child, Process};

/// A deadline no test reaches.
const FAR: Duration = Duration::from_secs(3600);

/// Not zero, and over by the first look.
const INSTANT: Duration = Duration::from_nanos(1);

/// `status`, `output` and `read` need a runtime, for the spawn, and no driver: on a runtime that lacks one the
/// program runs to its end. Outside a runtime they answer as `spawn` does (`command_tests`).
///
/// Mutant, per call: it asks for a driver (tokio panics at the call).
#[skuld::test]
fn status_output_and_read_need_no_driver() {
    let dir = tempfile::tempdir().expect("tempdir");
    let marker = dir.path().join("ran");
    let marking = || marking_command(&marker);
    let remove_marker = || std::fs::remove_dir(&marker).expect("remove the marker");
    for lacking in LACKING.iter().filter(|lacking| lacking.runtime) {
        let status = first_poll(async { lacking.block_on(marking().status()) });
        assert!(
            matches!(&status, Ok(Poll::Ready(Ok(status))) if status.success()) && marker.exists(),
            "status, {lacking}: {status:?}"
        );
        remove_marker();
        let output = first_poll(async { lacking.block_on(marking().output()) });
        assert!(
            matches!(&output, Ok(Poll::Ready(Ok(output))) if output.status.success()) && marker.exists(),
            "output, {lacking}: {output:?}"
        );
        remove_marker();
        let read = first_poll(async { lacking.block_on(marking().read()) });
        assert!(
            matches!(&read, Ok(Poll::Ready(Ok(_)))) && marker.exists(),
            "read, {lacking}: {read:?}"
        );
        remove_marker();
    }
}

/// A root whose exit is reported.
fn exited_root() -> FakeProcess {
    root_looking([Answer::Exited]).reaps([ReapAnswer::Exited(ExitRecord::Status(Default::default()))])
}

/// `communicate` and `communicate_timeout` need no driver and no runtime: their pipes are waited on through the
/// OS, as the exit is. Each runs to its end with a pipe on 0, 1 or 2, whichever it is.
///
/// Mutant: a call asks for the IO driver when it takes a pipe.
#[skuld::test]
fn communicate_needs_no_runtime() {
    let exited = || Child {
        inner: child_over(&exited_root()),
    };
    for lacking in &LACKING {
        for fd in [Fd::STDIN, Fd::STDOUT, Fd::STDERR] {
            for timed in [false, true] {
                let dir = if fd == Fd::STDIN { Direction::In } else { Direction::Out };
                // The child's end is closed: the pipe is at its end.
                let (_, end) = crate::child::spawn::make_pipe(dir).expect("pipe");
                let mut child = exited();
                child.inner.pipes.insert(fd, end);
                let status = if timed {
                    match lacking.block_on(child.communicate_timeout(None, FAR)) {
                        Ok(crate::CommunicateOutcome::Finished(output)) => output.status,
                        answer => panic!("{lacking}, {fd}: {answer:?}"),
                    }
                } else {
                    let output = lacking.block_on(child.communicate(None));
                    output.unwrap_or_else(|e| panic!("{lacking}, {fd}: {e:?}")).status
                };
                assert!(status.success(), "{lacking}, {fd}, timed: {timed}: {status:?}");
                assert!(!child.inner.pipes.contains_key(&fd), "{lacking}: {fd} was not taken");
            }
        }
        let polled = first_poll(exited().communicate(Some(Vec::new())));
        assert!(
            matches!(&polled, Ok(Poll::Ready(Err(Error::Io(e)))) if e.kind() == std::io::ErrorKind::InvalidInput),
            "{lacking}: {polled:?}"
        );
    }
}

/// What `call` answers once `release` has run, which is after it was seen waiting.
async fn waited<F: Future>(call: F, release: impl FnOnce()) -> F::Output {
    let mut call = pin!(call);
    let waits = std::future::poll_fn(|cx| Poll::Ready(call.as_mut().poll(cx).is_pending())).await;
    assert!(waits, "the call answered before the exit");
    release();
    call.await
}

/// A wait for a process's exit needs no driver and no runtime.
///
/// Mutant, per call: it asks for a driver or a runtime.
#[skuld::test]
fn a_wait_for_an_exit_needs_no_runtime() {
    for lacking in &LACKING {
        let (inner, stdin) = held_uncontained_blocker(true);
        let mut child = Child { inner };
        let status = lacking
            .block_on(waited(child.wait(), || drop(stdin)))
            .expect("Child::wait");
        assert!(status.success(), "{lacking}: {status:?}");

        for call in ["wait", "wait_timeout", "wait_exit"] {
            let (child, stdin) = held_uncontained_blocker(true);
            let id = child.id().expect(crate::test_child::IDENTITY_READ);
            let process = Process::from(crate::test_child::open_live(id));
            let target = StopTarget::from(&child);
            let release = || drop(stdin);
            let exited = match call {
                "wait" => lacking.block_on(waited(process.wait(), release)).map(|()| true),
                "wait_timeout" => lacking.block_on(waited(process.wait_timeout(FAR), release)),
                _ => lacking.block_on(waited(crate::tokio::stop::wait_exit(&target, FAR), release)),
            };
            assert!(exited.expect("a wait"), "{call}, {lacking}");
        }

        lacking
            .block_on(unreaped_over(&exited_root(), None).wait_async())
            .expect("Unreaped::wait_async");
    }
}

/// So does a call that ends one process, or a tree with no drain edge, and waits for what it killed.
///
/// Mutants: `graceful_shutdown` or `Process::kill_tree` asks for a driver or a runtime; `Child::kill_tree` or
/// `graceful_shutdown_tree` asks for a runtime whatever the tree's mechanism.
#[skuld::test]
fn a_kill_that_waits_for_exits_alone_needs_no_runtime() {
    let quiet = || StopAction::asynchronous(|_| Box::pin(async { Ok(()) }));
    let walked = || {
        let (inner, stdin) = held_blocker(crate::Stdio::null(), Console::Hidden, |cmd| {
            cmd.contain_with(crate::ContainMode::TreeWalk);
        });
        assert_eq!(inner.containment(), Containment::TreeWalk);
        (Child { inner }, stdin)
    };
    for lacking in &LACKING {
        let (mut inner, _stdin) = held_uncontained_blocker(true);
        inner.stop = quiet();
        let mut child = Child { inner };
        let status = lacking
            .block_on(child.graceful_shutdown(Duration::ZERO))
            .expect("graceful_shutdown");
        assert!(!status.success(), "{lacking}: {status:?}");

        let (child, _stdin) = held_uncontained_blocker(true);
        let id = child.id().expect(crate::test_child::IDENTITY_READ);
        let process = Process::from(crate::test_child::open_live(id));
        lacking.block_on(process.kill_tree()).expect("Process::kill_tree");

        let (child, _stdin) = held_uncontained_blocker(true);
        let id = child.id().expect(crate::test_child::IDENTITY_READ);
        let process = Process::from(crate::test_child::open_live(id));
        lacking
            .block_on(process.kill_tree_timeout(FAR))
            .expect("Process::kill_tree_timeout");

        let (child, _stdin) = walked();
        lacking.block_on(child.kill_tree()).expect("kill_tree");
        let (mut child, _stdin) = walked();
        child.inner.stop = quiet();
        let status = lacking
            .block_on(child.graceful_shutdown_tree(Duration::ZERO))
            .expect("graceful_shutdown_tree");
        assert!(!status.success(), "{lacking}: {status:?}");
    }
}

/// A call that watches a Job drain needs a runtime, also for one look, and no driver. Outside one it is refused
/// whether or not the Job has drained, and before the stop action and the kill.
///
/// Mutants, per call: it does not ask (it waits, or ends in the failure of a snapshot that could not run); it
/// asks after the stop or the kill; `wait_tree_timeout`, `kill_tree_timeout` or `graceful_shutdown_tree_timeout`
/// does not ask at a zero timeout.
#[skuld::test]
fn a_call_that_watches_a_job_drain_outside_a_runtime_is_refused_before_it_sends_anything() {
    let (mut inner, stdin) = held_contained_blocker(crate::Stdio::null());
    assert_eq!(inner.containment(), crate::test_child::drainable_gives());
    let stopped = Arc::new(AtomicBool::new(false));
    inner.stop = StopAction::asynchronous({
        let stopped = Arc::clone(&stopped);
        move |_| {
            stopped.store(true, Ordering::Relaxed);
            Box::pin(async { Ok(()) })
        }
    });
    let mut child = Child { inner };
    let outside = LACKING.iter().find(|lacking| !lacking.runtime).expect("no runtime");
    let refused = |state: &str, child: &mut Child| {
        let case = |call: &str| format!("{call}, {state}");
        outside.assert_refuses(&case("kill_tree"), child.kill_tree());
        for timeout in [FAR, Duration::ZERO] {
            outside.assert_refuses(
                &case(&format!("kill_tree_timeout({timeout:?})")),
                child.kill_tree_timeout(timeout),
            );
        }
        for grace in [FAR, Duration::ZERO] {
            outside.assert_refuses(&case("graceful_shutdown_tree"), child.graceful_shutdown_tree(grace));
            outside.assert_refuses(
                &case("graceful_shutdown_tree_timeout"),
                child.graceful_shutdown_tree_timeout(grace, FAR),
            );
            outside.assert_refuses(
                &case("graceful_shutdown_tree_timeout, no time"),
                child.graceful_shutdown_tree_timeout(grace, Duration::ZERO),
            );
        }
        outside.assert_refuses(&case("wait_tree"), child.wait_tree());
        for timeout in [FAR, Duration::ZERO] {
            outside.assert_refuses(
                &case(&format!("wait_tree_timeout({timeout:?})")),
                child.wait_tree_timeout(timeout),
            );
        }
    };

    refused("running", &mut child);
    drop(stdin);
    let status = child.inner.wait().expect("wait for the root");
    assert!(status.success(), "a refused call reached the root: {status:?}");
    refused("exited", &mut child);
    assert!(!stopped.load(Ordering::Relaxed), "the stop action ran");

    for lacking in LACKING.iter().filter(|lacking| lacking.runtime) {
        let drain = lacking.block_on(child.wait_tree()).expect("wait_tree");
        assert_eq!(drain, TreeDrain::AllMembersExited, "{lacking}");
        let drain = lacking
            .block_on(child.wait_tree_timeout(FAR))
            .expect("wait_tree_timeout");
        assert_eq!(drain, TreeDrain::AllMembersExited, "{lacking}");
        let (inner, _stdin) = held_contained_blocker(crate::Stdio::null());
        lacking.block_on(Child { inner }.kill_tree()).expect("kill_tree");
    }
}

/// A child with a console of its own, which the default stop reaches through the proxy, and its stdin. The tree
/// walk has no drain edge, so a tree call of it needs a runtime for the proxy alone.
fn stopped_through_the_proxy() -> (Child, crate::PipeWriter) {
    let (inner, stdin) = held_blocker(crate::Stdio::null(), Console::Hidden, |cmd| {
        cmd.contain_with(crate::ContainMode::TreeWalk);
    });
    assert!(
        !StopTarget::from(&inner).created_on_our_console(),
        "the default stop is the proxy's"
    );
    (Child { inner }, stdin)
}

/// The proxy is started on the runtime, so a stop that can start one is refused outside a runtime, whether or not
/// the child has exited, before anything is sent or killed. No proxy starts here: the spawn is refused there too.
///
/// Mutants: `stop::default` or `send_console_event_via_proxy` does not ask (it answers `Io` for the running child
/// and `Ok` for the exited one), or asks after its look at the child (the exited one); the exemption of a call with
/// no time is made on the time left (at [`INSTANT`]).
#[skuld::test]
fn a_stop_through_the_proxy_outside_a_runtime_is_refused_before_it_looks() {
    let (mut child, stdin) = stopped_through_the_proxy();
    let outside = LACKING.iter().find(|lacking| !lacking.runtime).expect("no runtime");
    let refused = |state: &str, child: &mut Child| {
        let case = |call: &str| format!("{call}, {state}");
        {
            let target = StopTarget::from(&child.inner);
            outside.assert_refuses(&case("stop::default"), crate::tokio::stop::default(&target));
            outside.assert_refuses(
                &case("send_console_event_via_proxy"),
                crate::tokio::stop::send_console_event_via_proxy(&target, crate::CtrlEvent::CtrlBreak),
            );
        }
        outside.assert_refuses(&case("terminate"), child.terminate());
        outside.assert_refuses(&case("terminate_tree"), child.terminate_tree());
        for timeout in [FAR, INSTANT] {
            let case = |call: &str| case(&format!("{call}({timeout:?})"));
            outside.assert_refuses(&case("terminate_timeout"), child.terminate_timeout(timeout));
            outside.assert_refuses(&case("terminate_tree_timeout"), child.terminate_tree_timeout(timeout));
        }
        for grace in [FAR, Duration::ZERO] {
            outside.assert_refuses(&case("graceful_shutdown"), child.graceful_shutdown(grace));
            outside.assert_refuses(&case("graceful_shutdown_tree"), child.graceful_shutdown_tree(grace));
            for timeout in [FAR, INSTANT] {
                let case = |call: &str| case(&format!("{call}({grace:?}, {timeout:?})"));
                outside.assert_refuses(
                    &case("graceful_shutdown_timeout"),
                    child.graceful_shutdown_timeout(grace, timeout),
                );
                outside.assert_refuses(
                    &case("graceful_shutdown_tree_timeout"),
                    child.graceful_shutdown_tree_timeout(grace, timeout),
                );
            }
        }
    };

    refused("running", &mut child);
    drop(stdin);
    let id = child.id().expect(crate::test_child::IDENTITY_READ);
    crate::test_child::exited_through_open(id, None).expect("wait for the root");
    refused("exited", &mut child);
    let status = child.inner.wait().expect("the root's status");
    assert!(status.success(), "a refused call reached the root: {status:?}");
}

/// Inside a runtime a stop through the proxy needs no driver: the proxy has no pipe of cosca's, and its exit is
/// awaited through the OS. The proxy is a fixture, which answers that it sent and attaches to nothing.
///
/// Mutant: the proxy's ask is for the IO driver.
#[skuld::test]
fn a_stop_through_the_proxy_needs_no_driver() {
    use crate::stop::proxy::protocol::ProxyAnswer;
    use crate::stop::proxy::proxy_tests::Fixture;

    for lacking in LACKING.iter().filter(|lacking| lacking.runtime) {
        let fixture = Fixture::answering(ProxyAnswer::Sent.code());
        let (inner, _stdin) = held_blocker(crate::Stdio::null(), Console::Hidden, |cmd| {
            cmd.ctrl_proxy(fixture.setting());
        });
        let polled = first_poll(async { lacking.block_on(Child { inner }.terminate()) });
        assert!(matches!(polled, Ok(Poll::Ready(Ok(())))), "{lacking}: {polled:?}");
        assert!(fixture.ran().is_some(), "{lacking}: no proxy was started");
    }
}

/// A stop on the proxy route that can start no proxy needs no runtime: a call with no time, which is past its
/// deadline before the start, and a child whose handle says the proxy is refused.
///
/// Mutants: the ask ignores the call's timeout; it is made on the route alone.
#[skuld::test]
fn a_stop_that_can_start_no_proxy_needs_no_runtime() {
    let (child, _stdin) = stopped_through_the_proxy();
    for (call, polled) in [
        ("terminate_timeout", first_poll(child.terminate_timeout(Duration::ZERO))),
        (
            "terminate_tree_timeout",
            first_poll(child.terminate_tree_timeout(Duration::ZERO)),
        ),
    ] {
        assert!(
            matches!(&polled, Ok(Poll::Ready(Err(e))) if matches!(e.error(), Error::TimedOut { .. })),
            "{call}: {polled:?}"
        );
    }
    for tree in [false, true] {
        let (mut child, _stdin) = stopped_through_the_proxy();
        let polled = if tree {
            first_poll(child.graceful_shutdown_tree_timeout(FAR, Duration::ZERO))
        } else {
            first_poll(child.graceful_shutdown_timeout(FAR, Duration::ZERO))
        };
        // Whether the one look after the kill sees the exit is the OS's timing.
        assert!(
            matches!(polled, Ok(Poll::Ready(Ok(_) | Err(Error::TimedOut { .. })))),
            "tree: {tree}: {polled:?}"
        );
        let status = child.inner.wait().expect("the root's status");
        assert!(!status.success(), "tree: {tree}: the root was not killed: {status:?}");
    }

    for (exited, default) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut elevated = if exited {
            child_over(&exited_root())
        } else {
            crate::stop::proxy::proxy_tests::running_child_reading(Ok(false)).0
        };
        elevated.console = crate::containment::windows::ConsoleFacts::uac_elevated();
        let target = StopTarget::from(&elevated);
        let polled = if default {
            first_poll(crate::tokio::stop::default(&target))
        } else {
            first_poll(crate::tokio::stop::send_console_event_via_proxy(
                &target,
                crate::CtrlEvent::CtrlBreak,
            ))
        };
        let answered = match &polled {
            Ok(Poll::Ready(Ok(()))) => exited,
            Ok(Poll::Ready(Err(Error::Unsupported { .. }))) => !exited,
            _ => false,
        };
        assert!(answered, "exited: {exited}, default: {default}: {polled:?}");
    }
}
