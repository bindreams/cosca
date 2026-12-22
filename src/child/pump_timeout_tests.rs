//! `communicate_timeout`, with the test holding the child's ends of the pipes: what is in them, and who
//! closes them, is stated by the test, never raced for. The root is a fake whose looks are stated too.

use std::fs::File;
use std::io::{ErrorKind, Read, Write};
use std::time::{Duration, Instant};

use crate::error::Error;
use crate::os_process::child::ExitRecord;
use crate::os_process::fake::{FakeProcess, ReapAnswer};
use crate::stdio::{Direction, Fd};
use crate::test_child::over_fake::{child_over, root_looking};
use crate::test_pattern::pattern_bytes;
use crate::{Child, CommunicateOutcome, Output, PartialOutput};

/// A deadline no test reaches.
pub(crate) const FAR: Duration = Duration::from_secs(3600);

/// The child's ends of its three pipes, held by the test.
pub(crate) struct HeldEnds {
    pub(crate) stdin: File,
    pub(crate) stdout: File,
    pub(crate) stderr: File,
}

/// A child over `root` with its three standard streams piped, and the child's ends.
pub(crate) fn child_with_held_ends(root: &FakeProcess) -> (Child, HeldEnds) {
    let mut child = child_over(root);
    let _lock = crate::child::spawn::spawn_lock();
    let mut end = |fd, dir| {
        let (theirs, ours) = crate::pipe::child_pipe(dir).expect("pipe");
        child.pipes.insert(fd, ours);
        File::from(theirs)
    };
    let ends = HeldEnds {
        stdin: end(Fd::STDIN, Direction::In),
        stdout: end(Fd::STDOUT, Direction::Out),
        stderr: end(Fd::STDERR, Direction::Out),
    };
    (child, ends)
}

/// A root whose waiter's looks answer "running" `running` times, and then its exit.
pub(crate) fn root_exiting_after(running: usize) -> FakeProcess {
    root_looking([]).reaps(
        std::iter::repeat_n(ReapAnswer::Running, running)
            .chain([ReapAnswer::Exited(ExitRecord::Status(Default::default()))]),
    )
}

#[track_caller]
pub(crate) fn timed_out(answer: Result<CommunicateOutcome, Error>) -> PartialOutput {
    match answer.expect("communicate_timeout") {
        CommunicateOutcome::TimedOut(partial) => partial,
        CommunicateOutcome::Finished(output) => panic!("finished: {output:?}"),
    }
}

#[track_caller]
pub(crate) fn finished(answer: Result<CommunicateOutcome, Error>) -> Output {
    match answer.expect("communicate_timeout") {
        CommunicateOutcome::Finished(output) => output,
        CommunicateOutcome::TimedOut(partial) => panic!("timed out: {partial:?}"),
    }
}

/// Zero is one poll: what the pipes hold is returned, and the next call goes on from there to the end.
///
/// Mutants: zero does not look; the bytes read are dropped at expiry; the ends are closed at expiry.
#[skuld::test]
fn zero_takes_what_is_there_and_the_next_call_has_the_rest() {
    let (mut child, mut held) = child_with_held_ends(&root_exiting_after(0));
    held.stdout.write_all(b"early ").expect("write");
    held.stderr.write_all(b"warn ").expect("write");
    let partial = timed_out(child.communicate_timeout(None, Duration::ZERO));
    assert_eq!(partial.stdout, b"early ");
    assert_eq!(partial.stderr, b"warn ");

    held.stdout.write_all(b"late").expect("our end is still open");
    held.stderr.write_all(b"ing").expect("our end is still open");
    drop(held);
    let rest = finished(child.communicate_timeout(None, FAR));
    assert_eq!(rest.stdout, b"late");
    assert_eq!(rest.stderr, b"ing");
}

/// Zero answers `Finished` for a child that has exited and whose pipes are at their end.
///
/// Mutant: a deadline that has passed is `TimedOut` before the look.
#[skuld::test]
fn zero_finishes_when_everything_has_ended() {
    let (mut child, held) = child_with_held_ends(&root_exiting_after(0));
    drop(held);
    finished(child.communicate_timeout(None, Duration::ZERO));
}

/// A child that closes its pipes and goes on running is waited for until the deadline only. Its whole
/// output is in the answers, and the next call has the exit.
///
/// Mutants: the exit wait has no deadline (the fake's next look answers the exit: `Finished`); it is
/// skipped.
#[skuld::test]
fn a_child_that_closes_its_pipes_and_runs_on_times_out() {
    let (mut child, mut held) = child_with_held_ends(&root_exiting_after(1));
    held.stdout.write_all(b"all of it").expect("write");
    drop(held);
    // The first poll takes the bytes, the second finds the end of the stream and the root running.
    let first = timed_out(child.communicate_timeout(None, Duration::ZERO));
    let second = timed_out(child.communicate_timeout(None, Duration::ZERO));
    assert_eq!([first.stdout, second.stdout].concat(), b"all of it");
    let output = finished(child.communicate_timeout(None, FAR));
    assert!(output.status.success() && output.stdout.is_empty());
}

/// A pipe that a grandchild holds open past the child's exit keeps the call to its deadline; the exit is
/// there to be read, and the grandchild's later output is the next call's.
///
/// Mutant: the child's exit ends the call.
#[skuld::test]
fn a_pipe_held_open_after_the_exit_times_out() {
    let (mut child, mut held) = child_with_held_ends(&root_exiting_after(0));
    drop(held.stderr);
    held.stdout.write_all(b"child\n").expect("write");
    let partial = timed_out(child.communicate_timeout(None, Duration::ZERO));
    assert_eq!(partial.stdout, b"child\n");
    assert!(child.try_wait().expect("try_wait").is_some(), "the exit");

    held.stdout.write_all(b"grandchild\n").expect("write");
    drop(held.stdout);
    let rest = finished(child.communicate_timeout(None, FAR));
    assert_eq!(rest.stdout, b"grandchild\n");
}

/// Input larger than the pipe: `written` is exactly what the child can read, so a caller that goes on
/// with the rest delivers every byte once. The child reads one byte in between, which leaves the pipe
/// with less room than the next write asks for.
///
/// Mutants: `written` counts a write that was cancelled, or leaves out one that completed; stdin is
/// closed at expiry.
#[skuld::test]
fn the_rest_of_a_large_input_goes_on_where_the_deadline_cut_it() {
    let (mut child, mut held) = child_with_held_ends(&root_exiting_after(0));
    let input = pattern_bytes(1 << 20);
    let first = timed_out(child.communicate_timeout(Some(&input), Duration::ZERO));
    assert!(first.written > 0 && first.written < input.len(), "{}", first.written);
    assert!(first.stdin_open);

    let mut got = vec![0u8; 1];
    held.stdin.read_exact(&mut got).expect("read");
    let second = timed_out(child.communicate_timeout(Some(&input[first.written..]), Duration::ZERO));
    let written = first.written + second.written;

    let mut stdin = held.stdin;
    let reader = std::thread::spawn(move || {
        stdin.read_to_end(&mut got).expect("read");
        got
    });
    drop((held.stdout, held.stderr));
    finished(child.communicate_timeout(Some(&input[written..]), FAR));
    assert!(reader.join().expect("the reader") == input, "the input arrived changed");
}

/// Input that was all written closes stdin, as in `communicate`, and the answer says so.
///
/// Mutant: stdin is kept open past the last byte, or `stdin_open` says it is.
#[skuld::test]
fn all_input_written_closes_stdin_before_the_deadline() {
    let (mut child, mut held) = child_with_held_ends(&root_exiting_after(0));
    let partial = timed_out(child.communicate_timeout(Some(b"abc"), Duration::ZERO));
    assert_eq!((partial.written, partial.stdin_open), (3, false));
    assert!(child.stdin().is_none(), "stdin was given back");
    let mut got = Vec::new();
    held.stdin.read_to_end(&mut got).expect("the end of the input");
    assert_eq!(got, b"abc");
}

/// A child that stopped reading ends the input, and the answer says that stdin is closed, so that a
/// caller does not offer the rest again.
///
/// Mutant: `stdin_open` is true whenever input is left.
#[skuld::test]
fn a_child_that_stopped_reading_leaves_no_stdin_open() {
    let (mut child, held) = child_with_held_ends(&root_exiting_after(0));
    let HeldEnds {
        stdin,
        stdout: _stdout,
        stderr: _stderr,
    } = held;
    drop(stdin);
    let partial = timed_out(child.communicate_timeout(Some(b"abc"), Duration::ZERO));
    assert_eq!((partial.written, partial.stdin_open), (0, false));
}

/// An end given back blocks, as it did before the call, and on macOS stdin raises `SIGPIPE` again.
///
/// Mutants: the end stays `O_NONBLOCK`; stdin keeps `F_SETNOSIGPIPE`.
#[cfg(unix)]
#[skuld::test]
fn the_ends_given_back_are_blocking() {
    fn nonblocking(fd: &impl std::os::fd::AsFd) -> bool {
        rustix::fs::fcntl_getfl(fd)
            .expect("F_GETFL")
            .contains(rustix::fs::OFlags::NONBLOCK)
    }
    let (mut child, _held) = child_with_held_ends(&root_exiting_after(0));
    let input = pattern_bytes(1 << 20);
    timed_out(child.communicate_timeout(Some(&input), Duration::ZERO));
    let stdin = child.stdin().expect("stdin");
    assert!(!nonblocking(&stdin));
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        // SAFETY: `fcntl(F_GETNOSIGPIPE)` on a descriptor `stdin` keeps open.
        let nosigpipe = unsafe { libc::fcntl(stdin.as_raw_fd(), libc::F_GETNOSIGPIPE) };
        assert_eq!(nosigpipe, 0, "F_GETNOSIGPIPE");
    }
    assert!(!nonblocking(&child.stdout().expect("stdout")));
    assert!(!nonblocking(&child.stderr().expect("stderr")));
}

/// A stream that failed makes the answer an error, not a partial output, and the error keeps what the other
/// streams moved. The streams that did not fail keep their ends.
///
/// Mutants: the failure is dropped at expiry; the error is the failure alone, and what came is lost; the
/// other ends are closed.
#[skuld::test]
fn a_failed_stream_is_an_error_that_keeps_what_the_call_moved() {
    let (mut child, mut held) = child_with_held_ends(&root_exiting_after(0));
    let spare = {
        let _lock = crate::child::spawn::spawn_lock();
        match crate::pipe::child_pipe(Direction::In).expect("pipe").1 {
            crate::pipe::ParentEnd::Writer(writer) => writer,
            crate::pipe::ParentEnd::Reader(_) => unreachable!("an In pipe has a writer"),
        }
    };
    let (_spare, bad) = super::pump_common_tests::unreadable(Some(spare));
    child.pipes.insert(Fd::STDOUT, crate::pipe::ParentEnd::Reader(bad));
    held.stderr.write_all(b"warn").expect("write");
    let error = child
        .communicate_timeout(Some(b"abc"), Duration::ZERO)
        .expect_err("stdout failed");
    let Error::Communicate { partial, source } = error else {
        panic!("not Communicate: {error:?}")
    };
    assert!(matches!(*source, Error::Io(_)), "{source:?}");
    assert!(partial.stdout.is_empty());
    assert_eq!(partial.stderr, b"warn");
    assert_eq!((partial.written, partial.stdin_open), (3, false));
    held.stderr.write_all(b"x").expect("stderr's end is open");
    assert!(child.stderr().is_some());
    let mut got = Vec::new();
    held.stdin.read_to_end(&mut got).expect("the end of the input");
    assert_eq!(got, b"abc");
}

/// An output that failed after it moved bytes keeps them in the error's `partial`, whichever output it is.
/// It fails at the second block, which is also where the test's clock passes the deadline.
///
/// Mutant: the failed stream's error takes the place of its bytes.
#[skuld::test]
fn a_stream_that_fails_after_moving_bytes_keeps_them() {
    for failing in [Fd::STDOUT, Fd::STDERR] {
        let (mut child, mut held) = child_with_held_ends(&root_exiting_after(0));
        let (bad, fail) = super::pump_common_tests::fails_after(b"moved");
        child.pipes.insert(failing, crate::pipe::ParentEnd::Reader(bad));
        let other = if failing == Fd::STDOUT {
            &mut held.stderr
        } else {
            &mut held.stdout
        };
        other.write_all(b"other").expect("write");

        let (_frozen, _) = crate::wait::test_clock::FrozenClockGuard::install();
        let mut fail = Some(fail);
        let _failing = crate::wait::block_probe::on_each_block(move |block| {
            if block.n == Some(2) {
                fail.take().expect("one second block")();
                crate::wait::test_clock::advance(2 * FAR);
            }
        });
        let error = child
            .communicate_timeout(Some(b"abc"), FAR)
            .expect_err("a stream failed");

        let Error::Communicate { partial, .. } = error else {
            panic!("{failing}: not Communicate: {error:?}")
        };
        let (of_failing, of_other) = if failing == Fd::STDOUT {
            (partial.stdout, partial.stderr)
        } else {
            (partial.stderr, partial.stdout)
        };
        assert_eq!(of_failing, b"moved", "{failing}");
        assert_eq!(of_other, b"other", "{failing}");
        assert_eq!((partial.written, partial.stdin_open), (3, false), "{failing}");
    }
}

/// Input for a stdin that is not there is refused, as `communicate` refuses it, and takes nothing.
///
/// Mutant: the timed call drops the input.
#[skuld::test]
fn input_without_a_stdin_is_refused() {
    let (mut child, _held) = child_with_held_ends(&root_exiting_after(0));
    drop(child.stdin());
    let error = child
        .communicate_timeout(Some(b"x"), Duration::ZERO)
        .expect_err("no stdin");
    assert!(
        matches!(&error, Error::Io(e) if e.kind() == ErrorKind::InvalidInput),
        "{error:?}"
    );
    assert!(child.stdout().is_some() && child.stderr().is_some());
}

/// The deadline is never early, the call blocks for it (a poll armed with zero is no block), and every block is
/// armed within it.
///
/// Mutants: a round that found nothing ends the call; a block is armed with another time than is left; with
/// time left a block is armed with zero, which spins until the deadline.
#[skuld::test]
fn the_call_times_out_at_its_deadline_and_not_before() {
    let (mut child, _held) = child_with_held_ends(&root_exiting_after(0));
    let timeout = Duration::from_millis(20);
    crate::wait::block_probe::take();
    let started = Instant::now();
    timed_out(child.communicate_timeout(None, timeout));
    assert!(started.elapsed() >= timeout);
    let armed = crate::wait::block_probe::take();
    assert!(
        armed.iter().any(|armed| *armed != Some(Duration::ZERO)),
        "the call did not block: {} polls, each armed with zero",
        armed.len()
    );
    assert!(
        armed.iter().all(|armed| armed.is_some_and(|armed| armed <= timeout)),
        "{armed:?}"
    );
}

/// One deadline covers the pipes and the exit. The clock is the test's: it passes the deadline while the
/// pipes are served, so the exit wait has one look left.
///
/// Mutant: the exit wait starts a `timeout` of its own (the root's second look answers the exit).
#[skuld::test]
fn the_exit_wait_has_what_the_pipes_left() {
    let (mut child, held) = child_with_held_ends(&root_exiting_after(1));
    let (_frozen, _) = crate::wait::test_clock::FrozenClockGuard::install();
    let mut held = Some(held);
    let _closing = crate::wait::block_probe::on_each_block(move |_| {
        if held.take().is_some() {
            crate::wait::test_clock::advance(2 * FAR);
        }
    });
    timed_out(child.communicate_timeout(None, FAR));
}

/// A timeout too large for the clock is no deadline.
///
/// Mutant: the overflow panics, or is a deadline that has passed.
#[skuld::test]
fn a_timeout_past_the_clock_is_unbounded() {
    let (mut child, held) = child_with_held_ends(&root_exiting_after(1));
    drop(held);
    finished(child.communicate_timeout(None, Duration::MAX));
}

/// A deadline that passes leaves a real child running, whether the call was waiting for its pipe or, with
/// no pipe, for its exit. The test ends it through a stdin of its own, and the next call has the exit.
///
/// Mutant: the child is killed at the deadline (its status is the kill's).
#[skuld::test]
fn a_child_that_times_out_keeps_running() {
    for stdout in [crate::Stdio::pipe(), crate::Stdio::null()] {
        let (stdin, release) = crate::test_child::held_writer_stdin();
        let mut command = crate::test_child::command(crate::test_child::Console::Hidden);
        command.args(crate::test_child::BLOCKER_ARGV.iter().copied());
        command.stdin(stdin).expect("stdin");
        command.stdout(stdout).expect("stdout");
        let mut child = command.spawn().expect("spawn");
        timed_out(child.communicate_timeout(None, Duration::from_millis(1)));
        assert!(child.try_wait().expect("try_wait").is_none(), "the child has ended");
        drop(release);
        let output = finished(child.communicate_timeout(None, FAR));
        assert!(output.status.success(), "{:?}", output.status);
    }
}
