//! What a public async call that waits needs on Windows (`require_drivers`): the IO driver for the child's
//! pipes, a runtime for a Job's drain, whose look at the members runs on the blocking pool, and nothing for a
//! process's exit. What is missing is refused at the call's first poll, before anything starts, is taken, is
//! signalled or is killed.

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

/// `output` and `read` need the IO driver for the program's pipes, and are refused before the program starts;
/// `status` has no pipe and needs neither driver. No call needs the time driver.
///
/// Mutants: `output` or `read` does not ask, or asks after the spawn (the first poll is pending); `status` asks
/// for the IO driver.
#[skuld::test]
fn output_and_read_without_io_are_refused_before_the_program_starts() {
    for lacking in LACKING.iter().filter(|lacking| lacking.runtime) {
        let dir = tempfile::tempdir().expect("tempdir");
        let marker = dir.path().join("ran");
        let marking = || marking_command(&marker);
        if !lacking.io {
            lacking.assert_refuses("output", marking().output());
            lacking.assert_refuses("read", marking().read());
            assert!(!marker.exists(), "{lacking}: a program started");
        } else {
            let output = lacking.block_on(marking().output()).expect("output");
            assert!(output.status.success() && marker.exists(), "{lacking}: {output:?}");
            std::fs::remove_dir(&marker).expect("remove the marker");
            lacking.block_on(marking().read()).expect("read");
            assert!(marker.exists(), "{lacking}: read ran nothing");
            std::fs::remove_dir(&marker).expect("remove the marker");
        }
        let status = lacking.block_on(marking().status()).expect("status");
        assert!(status.success() && marker.exists(), "{lacking}: {status:?}");
    }
}

/// A root whose exit is reported.
fn exited_root() -> FakeProcess {
    root_looking([Answer::Exited]).reaps([ReapAnswer::Exited(ExitRecord::Status(Default::default()))])
}

/// `communicate` needs the IO driver for a pipe on 0, 1 or 2, whichever it is, and a refused call has taken
/// none; with none of them it waits for the exit alone, and needs not even a runtime.
///
/// Mutants: it does not ask (the pipe is taken, and closed); it asks for one of the three only; it asks without
/// a pipe, or for a pipe on another descriptor, which it does not touch.
#[skuld::test]
fn communicate_needs_the_io_driver_for_the_pipes_it_takes() {
    let exited = || Child {
        inner: child_over(&exited_root()),
    };
    let other = Fd::from(3);
    for lacking in &LACKING {
        for fd in [Fd::STDIN, Fd::STDOUT, Fd::STDERR, other] {
            let dir = if fd == Fd::STDIN { Direction::In } else { Direction::Out };
            let (_child_end, end) = crate::child::spawn::make_pipe(dir).expect("pipe");
            let mut child = exited();
            child.inner.pipes.insert(fd, end);
            if fd == other {
                let polled = first_poll(child.communicate(None));
                assert!(matches!(polled, Ok(Poll::Ready(Ok(_)))), "{lacking}: {polled:?}");
            } else if !lacking.io {
                lacking.assert_refuses(&format!("communicate, {fd}"), child.communicate(None));
            } else {
                continue;
            }
            assert!(child.inner.pipes.contains_key(&fd), "{lacking}: {fd} was taken");
        }
        let polled = first_poll(exited().communicate(None));
        assert!(matches!(polled, Ok(Poll::Ready(Ok(_)))), "{lacking}: {polled:?}");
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
/// asks after the stop or the kill; `wait_tree_timeout` does not ask at a zero timeout.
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
        for grace in [FAR, Duration::ZERO] {
            outside.assert_refuses(&case("graceful_shutdown_tree"), child.graceful_shutdown_tree(grace));
            outside.assert_refuses(
                &case("graceful_shutdown_tree_timeout"),
                child.graceful_shutdown_tree_timeout(grace, FAR),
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
