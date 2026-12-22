use std::fs::File;
use std::io::{ErrorKind, Read, Write};
use std::os::windows::io::AsHandle;

use windows::Win32::System::Threading::{WaitForSingleObject, INFINITE};

use super::{Drain, Op};
use crate::child::pump::pump_common_tests::as_result;
use crate::pipe::windows::child_pipe;
use crate::pipe::ParentEnd;
use crate::stdio::Direction;
use crate::{PipeReader, PipeWriter};

/// The pipe a child reads: our writer in an `Op`, and the child's end as a file.
fn writer_pipe() -> (Op<PipeWriter>, File) {
    let (theirs, ours) = child_pipe(Direction::In).expect("pipe");
    let ParentEnd::Writer(ours) = ours else {
        unreachable!("an In pipe has a writer")
    };
    (Op::new(ours).expect("op"), File::from(theirs))
}

/// The pipe a child writes: our reader in an `Op`, and the child's end as a file.
fn reader_pipe() -> (Op<PipeReader>, File) {
    let (theirs, ours) = child_pipe(Direction::Out).expect("pipe");
    let ParentEnd::Reader(ours) = ours else {
        unreachable!("an Out pipe has a reader")
    };
    (Op::new(ours).expect("op"), File::from(theirs))
}

/// Waits for the operation's event, which the test has arranged to fire.
fn wait_for<E: AsHandle>(op: &Op<E>) {
    // SAFETY: the event is the operation's own, live for the call.
    let waited = unsafe { WaitForSingleObject(op.event(), INFINITE) };
    assert_eq!(waited.0, 0, "the wait for the operation's event");
}

/// A read completes with the bytes the child wrote, in the operation's own buffer.
///
/// Mutant: the byte count of a completed read is not the one `GetOverlappedResult` reports.
#[skuld::test]
fn a_read_completes_with_the_bytes_the_child_wrote() {
    let (mut op, mut theirs) = reader_pipe();
    op.start_read().expect("start");
    theirs.write_all(b"hello").expect("write");
    wait_for(&op);
    let moved = op.complete().expect("not cancelled").expect("complete");
    assert_eq!(&op.buffer()[..moved], b"hello");
}

/// A write completes with the number of bytes the child can read.
///
/// Mutant: a write reports the length asked for, not the length moved.
#[skuld::test]
fn a_write_completes_with_its_byte_count() {
    let (mut op, mut theirs) = writer_pipe();
    // SAFETY: a literal outlives the operation.
    unsafe { op.start_write(b"abc") }.expect("start");
    wait_for(&op);
    assert_eq!(op.complete().expect("not cancelled").expect("complete"), 3);
    let mut got = [0u8; 3];
    theirs.read_exact(&mut got).expect("read");
    assert_eq!(&got, b"abc");
}

/// A read that succeeds with no bytes is not the end of the stream: only `ERROR_BROKEN_PIPE` is. The
/// stream stays open and the next read collects what the child wrote.
///
/// A zero-length `ReadFile` on a pipe completes with success and 0 bytes once data arrives; no child
/// can cause one (a 0-byte `WriteFile` to a byte-mode pipe wakes no reader, measured on Windows 11
/// 26100), so the row starts one itself.
///
/// Mutant: a successful empty read ends the stream.
#[skuld::test]
fn an_empty_read_is_not_the_end_of_the_stream() {
    let (theirs, ours) = child_pipe(Direction::Out).expect("pipe");
    let ParentEnd::Reader(ours) = ours else {
        unreachable!("an Out pipe has a reader")
    };
    let mut theirs = File::from(theirs);
    let mut drain = Drain::open(Some(ours), Op::new);

    let op = drain.pipe.as_mut().expect("open");
    let handle = op.handle();
    // SAFETY: the empty buffer needs no storage; the end is the op's own.
    unsafe { op.operation.read(handle, &mut []) }.expect("start");
    theirs.write_all(b"x").expect("write");
    wait_for(op);
    drain.complete();
    assert!(drain.pipe.is_some(), "an empty read ended the stream");

    drain.issue();
    wait_for(drain.pipe.as_ref().expect("open"));
    drain.complete();
    assert_eq!(as_result(drain.collected).expect("no error"), b"x");
}

/// An operation dropped while its read is pending is cancelled and waited out before its buffer is
/// freed: the drop returns, the process lives, and our end is closed (the child's write now fails).
///
/// Mutant: the drop does not cancel, so it waits for data that never comes; or it frees the buffer
/// with the read still in the kernel's hands.
#[skuld::test]
fn a_pending_read_dropped_is_cancelled_and_its_end_closed() {
    let (mut op, mut theirs) = reader_pipe();
    op.start_read().expect("start");
    drop(op);
    let error = theirs.write(b"x").expect_err("our end is closed");
    assert_eq!(error.kind(), ErrorKind::BrokenPipe);
}

/// The same for a pending write: the write is larger than the pipe's buffer, so it is still in
/// progress when the operation is dropped.
///
/// Mutant: as for the read.
#[skuld::test]
fn a_pending_write_dropped_is_cancelled_and_its_end_closed() {
    let (mut op, mut theirs) = writer_pipe();
    let bytes = vec![0u8; 1 << 20];
    // SAFETY: `bytes` outlives the operation, which the drop below ends.
    unsafe { op.start_write(&bytes) }.expect("start");
    drop(op);
    // Our end is closed: the child reads what the pipe held, then the end of the stream.
    let mut got = Vec::new();
    theirs.read_to_end(&mut got).expect("read to the end");
    assert!(got.len() < 1 << 20, "the write did not complete");
}

/// A read that completed before it could be cancelled gives its bytes: they have left the pipe, so nobody
/// else can read them. One that was cancelled took nothing.
///
/// Mutant: `stop` drops the result of an operation that completed, as the operation's drop does.
#[skuld::test]
fn stopping_a_read_that_completed_gives_its_bytes() {
    let (mut op, mut theirs) = reader_pipe();
    op.start_read().expect("start");
    theirs.write_all(b"late").expect("write");
    let moved = op.stop().expect("the read completed").expect("read");
    assert_eq!(&op.buffer()[..moved], b"late");

    op.start_read().expect("start");
    assert!(op.stop().is_none(), "nothing was there to read");
    assert!(op.stop().is_none(), "nothing is in flight");
    theirs.write_all(b"next").expect("the end is still open");
    op.start_read().expect("start");
    wait_for(&op);
    let moved = op.complete().expect("not cancelled").expect("read");
    assert_eq!(&op.buffer()[..moved], b"next");
}

/// What completes between the last turn and the deadline's end of the call belongs to it: the bytes of such a
/// read are in the output, and those of such a write are counted. The write is the byte that waits for room
/// in a full pipe, which the child has read.
///
/// Mutants: `settle` drops the result of a read, or of a write.
#[skuld::test]
fn an_operation_that_completes_at_the_deadline_is_counted() {
    let (theirs_in, ParentEnd::Writer(stdin)) = child_pipe(Direction::In).expect("pipe") else {
        unreachable!("an In pipe has a writer")
    };
    let (theirs_out, ParentEnd::Reader(stdout)) = child_pipe(Direction::Out).expect("pipe") else {
        unreachable!("an Out pipe has a reader")
    };
    let input = vec![b'i'; 2 * super::CHUNK];
    let mut pump = super::Pump::new(Some(stdin), &input, Some(stdout), None);
    let one_poll = Some(std::time::Duration::ZERO);
    // The first chunk fills the pipe; one byte waits for room, and the read for output.
    assert!(pump.turn(one_poll).expect("turn") == super::Turn::Served);
    assert!(pump.turn(one_poll).expect("turn") == super::Turn::Idle);
    File::from(theirs_in)
        .read_exact(&mut vec![0u8; super::CHUNK + 1])
        .expect("read");
    File::from(theirs_out).write_all(b"late").expect("write");

    let mut pipes = std::collections::BTreeMap::new();
    let finished = pump
        .end(Ok(crate::os_process::drive::RunOutcome::DeadlinePassed), &mut pipes)
        .finished;
    finished.stdin.expect("stdin");
    assert_eq!(finished.input.written, super::CHUNK + 1);
    assert_eq!(as_result(finished.stdout).expect("stdout"), b"late");
}

/// A deadline that cuts the input counts every byte the child can read, also when the pipe had less room than
/// a chunk: the writes are sized to the room, so none is pending, partly read, when the deadline cancels it.
///
/// Mutant: a write of a whole chunk, which waits for room and is cancelled with nothing counted.
#[skuld::test]
fn a_cut_input_counts_what_fit_in_a_partly_full_pipe() {
    use crate::child::pump::pump_timeout_tests::{child_with_held_ends, root_exiting_after, timed_out};

    let (mut child, mut held) = child_with_held_ends(&root_exiting_after(0));
    let prefill = vec![b'p'; 1000];
    let mut stdin = child.stdin().expect("stdin");
    stdin.write_all(&prefill).expect("prefill");
    child.pipes.insert(crate::stdio::Fd::STDIN, ParentEnd::Writer(stdin));
    let room = crate::pipe::windows::PIPE_BUFFER_CAPACITY as usize - prefill.len();

    let input = crate::test_pattern::pattern_bytes(2 * super::CHUNK);
    let partial = timed_out(child.communicate_timeout(Some(&input), std::time::Duration::ZERO));
    assert_eq!(partial.written, room);

    drop(child.stdin());
    let mut got = Vec::new();
    held.stdin.read_to_end(&mut got).expect("read");
    assert!(
        got == [&prefill[..], &input[..room]].concat(),
        "the child read {} bytes",
        got.len()
    );
}

/// Windows cancels what a thread has pending when the thread ends, and a runtime may poll a call on a thread
/// that ends before the call does. That loses nothing: the streams go on with new operations.
///
/// Mutant: the cancellation is the stream's error.
#[skuld::test]
fn the_end_of_the_thread_that_started_the_operations_loses_nothing() {
    let (theirs_in, ParentEnd::Writer(stdin)) = child_pipe(Direction::In).expect("pipe") else {
        unreachable!("an In pipe has a writer")
    };
    let (theirs_out, ParentEnd::Reader(stdout)) = child_pipe(Direction::Out).expect("pipe") else {
        unreachable!("an Out pipe has a reader")
    };
    let input = crate::test_pattern::pattern_bytes(2 * super::CHUNK);
    let mut pump = super::Pump::new(Some(stdin), &input, Some(stdout), None);
    std::thread::scope(|scope| {
        // `join` waits for the thread itself to end, and with it its operations; the scope's own wait does not.
        scope
            .spawn(|| {
                let one_poll = Some(std::time::Duration::ZERO);
                assert!(pump.turn(one_poll).expect("turn") == super::Turn::Served);
                assert!(pump.turn(one_poll).expect("turn") == super::Turn::Idle);
            })
            .join()
            .expect("the thread that started the operations");
    });
    File::from(theirs_out).write_all(b"late").expect("write");
    let reader = std::thread::spawn(move || {
        let mut got = Vec::new();
        File::from(theirs_in).read_to_end(&mut got).expect("read");
        got
    });
    _ = pump.run(None).expect("run");
    let finished = pump.finish();
    finished.stdin.expect("stdin");
    assert_eq!(finished.input.written, input.len());
    assert_eq!(as_result(finished.stdout).expect("stdout"), b"late");
    assert!(
        reader.join().expect("the child's side") == input,
        "the input arrived changed"
    );
}
