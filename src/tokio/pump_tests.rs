//! What awaiting adds to [`communicate_timeout`](crate::Child::communicate_timeout): the waits for the pipes
//! and for the exit on a runtime, the drivers, and a dropped call. What moves, and what a deadline leaves, is
//! the sync call's, tested in [`pump_timeout_tests`](crate::child::pump::pump_timeout_tests), whose rig this
//! uses.

use std::future::Future;
use std::io::{ErrorKind, Read, Write};
use std::pin::pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use ::tokio::io::AsyncReadExt;

use crate::child::pump::pump_timeout_tests::{
    child_with_held_ends, finished, root_exiting_after, timed_out, HeldEnds, FAR,
};
use crate::os_process::fake::FakeProcess;
use crate::stdio::Fd;
use crate::test_pattern::pattern_bytes;
use crate::tokio::test_runtime::{counting_waker, first_poll};
use crate::tokio::Child;

fn piped(root: &FakeProcess) -> (Child, HeldEnds) {
    let (inner, held) = child_with_held_ends(root);
    (Child { inner }, held)
}

#[track_caller]
fn at_once<F: Future>(call: F) -> F::Output {
    match first_poll(call) {
        Ok(Poll::Ready(answer)) => answer,
        Ok(Poll::Pending) => panic!("pending"),
        Err(said) => panic!("{said}"),
    }
}

/// Zero is one poll, which needs no runtime: what is there is returned, the exit is looked at, and the next
/// call goes on.
///
/// Mutants: zero asks for a driver, or is pending; the ends are closed; the exit wait has no deadline.
#[skuld::test]
fn zero_answers_at_its_first_poll_outside_a_runtime() {
    let (mut child, mut held) = piped(&root_exiting_after(1));
    held.stdout.write_all(b"early").expect("write");
    let partial = timed_out(at_once(
        child.communicate_timeout(Some(b"abc".to_vec()), Duration::ZERO),
    ));
    assert_eq!(partial.stdout, b"early");
    assert_eq!((partial.written, partial.stdin_open), (3, false));

    held.stdout.write_all(b"late").expect("our end is still open");
    drop(held);
    let mut late = timed_out(at_once(child.communicate_timeout(None, Duration::ZERO))).stdout;
    // The end of stdout is found here, and the root, which runs for one look.
    late.extend(timed_out(at_once(child.communicate_timeout(None, Duration::ZERO))).stdout);
    assert_eq!(late, b"late");
    finished(at_once(child.communicate_timeout(None, Duration::ZERO)));
}

/// Any other timeout asks for its drivers at its entry, before a pipe is taken, however short it is. On Windows
/// it needs none (`wait_drivers_windows_tests::communicate_needs_no_runtime`).
///
/// Mutants: it does not ask; it asks after the pipes are taken.
#[cfg(unix)]
#[skuld::test]
fn a_call_with_time_to_wait_asks_for_its_drivers_first() {
    /// Not zero, and over by the first look.
    const INSTANT: Duration = Duration::from_nanos(1);
    for lacking in &crate::tokio::test_runtime::LACKING {
        for timeout in [FAR, INSTANT] {
            let (mut child, _held) = piped(&root_exiting_after(0));
            lacking.assert_refuses(
                &format!("communicate_timeout({timeout:?})"),
                child.communicate_timeout(None, timeout),
            );
            assert_eq!(child.inner.pipes.len(), 3, "{lacking}: a pipe was taken");
        }
    }
}

/// A waiting call wakes for the one stream it has, whichever it is, long before its deadline.
///
/// Mutant, per stream: it is not waited for (the call ends at its deadline, with a part).
#[skuld::test]
async fn a_waiting_call_wakes_for_its_stream() {
    /// How long a call that is not woken takes to fail.
    const UNWOKEN: Duration = Duration::from_secs(20);
    let input = pattern_bytes(1 << 20);
    for fd in [Fd::STDIN, Fd::STDOUT, Fd::STDERR] {
        let (mut child, held) = piped(&root_exiting_after(0));
        child.inner.pipes.retain(|piped, _| *piped == fd);
        let offered = (fd == Fd::STDIN).then(|| input.clone());
        let mut call = pin!(child.communicate_timeout(offered, UNWOKEN));
        // Nothing has come for an output yet, and the input is larger than its pipe.
        let waits = std::future::poll_fn(|cx| Poll::Ready(call.as_mut().poll(cx).is_pending())).await;
        assert!(waits, "{fd}: the call answered with its pipe open");
        let HeldEnds {
            mut stdin,
            mut stdout,
            mut stderr,
        } = held;
        let theirs = std::thread::spawn(move || {
            let mut got = Vec::new();
            match fd {
                Fd::STDIN => _ = stdin.read_to_end(&mut got).expect("read"),
                Fd::STDOUT => stdout.write_all(b"out").expect("write"),
                _ => stderr.write_all(b"err").expect("write"),
            }
            got
        });
        let output = finished(call.await);
        let got = theirs.join().expect("the child's side");
        match fd {
            Fd::STDIN => assert!(got == input, "the input arrived changed"),
            Fd::STDOUT => assert_eq!(output.stdout, b"out"),
            _ => assert_eq!(output.stderr, b"err"),
        }
    }
}

/// The deadline ends the wait, not before its time, and the ends given back are as they were: a later call in
/// the runtime can take them, and one outside it can serve them.
///
/// Mutants: the wait for the pipes has no deadline; an end stays registered.
#[skuld::test]
async fn the_ends_given_back_can_be_taken() {
    let (mut child, mut held) = piped(&root_exiting_after(0));
    let timeout = Duration::from_millis(20);
    let started = Instant::now();
    let partial = timed_out(child.communicate_timeout(None, timeout).await);
    assert!(started.elapsed() >= timeout, "{:?}", started.elapsed());
    assert!(partial.stdout.is_empty() && !partial.stdin_open);

    held.stderr.write_all(b"sync").expect("write");
    let partial = timed_out(child.inner.communicate_timeout(None, Duration::ZERO));
    assert_eq!(partial.stderr, b"sync");

    held.stdout.write_all(b"taken").expect("write");
    drop(held.stdout);
    let mut got = Vec::new();
    let mut stdout = child.stdout().expect("stdout");
    stdout.read_to_end(&mut got).await.expect("read");
    assert_eq!(got, b"taken");
}

/// A reactor that refuses a pipe fails the call with its error at once, while the child runs on, and the pipes
/// are closed. The refusal is real: epoll takes a descriptor once.
///
/// Mutants, per stream: the refusal is taken for a wake, or the stream for one at its end; the error waits for
/// the child's exit.
#[cfg(target_os = "linux")]
#[skuld::test]
async fn a_pipe_the_reactor_refuses_fails_the_call() {
    use std::os::fd::{AsFd, AsRawFd, BorrowedFd};

    let input = pattern_bytes(1 << 20);
    for fd in [Fd::STDIN, Fd::STDOUT, Fd::STDERR] {
        let root = root_exiting_after(1).held_until_woken();
        let (mut child, mut held) = piped(&root);
        let raw = match &child.inner.pipes[&fd] {
            crate::pipe::ParentEnd::Reader(end) => end.as_fd().as_raw_fd(),
            crate::pipe::ParentEnd::Writer(end) => end.as_fd().as_raw_fd(),
        };
        // SAFETY: only its number is used, for the registration, which is over before the number is reused.
        let number = unsafe { BorrowedFd::borrow_raw(raw) };
        let registered = ::tokio::io::unix::AsyncFd::with_interest(number, ::tokio::io::Interest::READABLE);
        // Larger than the pipe, so that the call waits on stdin. With no input it waits on the outputs at once.
        let offered = (fd == Fd::STDIN).then(|| input.clone());
        let answer = until_stalled(pin!(child.communicate(offered))).await;
        drop(registered);
        let Poll::Ready(answer) = answer else {
            panic!("{fd}: the error waits while the child runs")
        };
        let error = answer.expect_err("the pipe is refused");
        assert!(
            matches!(&error, crate::error::Error::Io(e) if e.kind() == ErrorKind::AlreadyExists),
            "{fd}: {error:?}"
        );
        let write = held.stdout.write(b"x").expect_err("our end is closed");
        assert_eq!(write.kind(), ErrorKind::BrokenPipe);
    }
}

/// A call whose pipes have ended waits for the exit until its deadline only, which is short. The root runs for
/// the first look and the one at the deadline. Unix only: there the deadline is on tokio's clock, which the
/// test pauses; Windows' registered wait measures the real clock.
///
/// Mutant: the exit wait's deadline is later than the call's (an hour later, on the paused clock).
#[cfg(unix)]
#[skuld::test(runtime = crate::tokio::test_runtime::paused)]
async fn the_exit_wait_ends_at_the_deadline() {
    let root = root_exiting_after(2).held_until_woken();
    let (mut child, held) = piped(&root);
    drop(held);
    let timeout = Duration::from_millis(20);
    let started = ::tokio::time::Instant::now();
    timed_out(child.communicate_timeout(None, timeout).await);
    let waited = started.elapsed();
    assert!(waited >= timeout && waited < FAR, "{waited:?}");
    root.wake();
    finished(child.communicate_timeout(None, FAR).await);
}

/// A turn that moved bytes yields to the runtime before the next, so a child that never stops writing does not
/// keep a current-thread runtime's thread.
///
/// Mutant: a served turn goes on to the next one (it then waits for the pipes, and nothing wakes it).
#[skuld::test]
async fn a_turn_that_moved_bytes_yields() {
    crate::tokio::test_runtime::assert_current_thread();
    let (mut child, mut held) = piped(&root_exiting_after(0));
    held.stdout.write_all(b"more to come").expect("write");
    let (waker, wakes) = counting_waker();
    let mut call = pin!(child.communicate_timeout(None, FAR));
    let first = call.as_mut().poll(&mut Context::from_waker(&waker));
    assert!(first.is_pending(), "the call answered with its pipes open");
    // tokio wakes a yielded task when the runtime next parks; this task's own yield lets it.
    ::tokio::task::yield_now().await;
    assert!(wakes.try_recv().is_ok(), "the call did not yield");
}

/// Polls `call` until it answers, or until nothing can wake it: a poll left it pending, and the runtime ran
/// without waking it. Pending means stalled.
#[cfg(target_os = "linux")]
async fn until_stalled<F: Future>(mut call: std::pin::Pin<&mut F>) -> Poll<F::Output> {
    let (waker, wakes) = counting_waker();
    loop {
        if let Poll::Ready(answer) = call.as_mut().poll(&mut Context::from_waker(&waker)) {
            return Poll::Ready(answer);
        }
        // A yielded task is woken when the runtime next parks; this task's own yield lets it.
        ::tokio::task::yield_now().await;
        if wakes.try_iter().count() == 0 {
            return Poll::Pending;
        }
    }
}

/// A call dropped while it waits closes the pipes it took and leaves the child running with its handle, whose
/// next wait has the exit.
///
/// Mutants: the drop kills the child (its status is the kill's); the ends stay open.
#[skuld::test]
async fn a_dropped_call_closes_the_pipes_and_leaves_the_child() {
    for timeout in [None, Some(FAR)] {
        let (stdin, release) = crate::test_child::held_writer_stdin();
        let mut command = crate::test_child::command(crate::test_child::Console::Hidden);
        command.args(crate::test_child::BLOCKER_ARGV.iter().copied());
        command.stdin(stdin).expect("stdin");
        let mut child = Child {
            inner: command.spawn().expect("spawn"),
        };
        let (theirs, ours) = {
            let _lock = crate::child::spawn::spawn_lock();
            crate::pipe::child_pipe(crate::stdio::Direction::Out).expect("pipe")
        };
        child.inner.pipes.insert(Fd::STDOUT, ours);
        {
            let borrowed = &mut child;
            let mut call: std::pin::Pin<Box<dyn Future<Output = bool> + Send + '_>> = match timeout {
                None => Box::pin(async move { borrowed.communicate(None).await.is_ok() }),
                Some(timeout) => Box::pin(async move { borrowed.communicate_timeout(None, timeout).await.is_ok() }),
            };
            let waits = std::future::poll_fn(|cx| Poll::Ready(call.as_mut().poll(cx).is_pending())).await;
            assert!(waits, "the call answered while the child ran");
        }
        assert!(child.stdout().is_none(), "the pipe came back");
        let write = std::fs::File::from(theirs).write(b"x").expect_err("our end is closed");
        assert_eq!(write.kind(), ErrorKind::BrokenPipe);
        assert!(child.try_wait().expect("try_wait").is_none(), "the child has ended");
        drop(release);
        assert!(child.wait().await.expect("wait").success());
    }
}
