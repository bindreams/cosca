//! The gate, its message, and the wait for it, on real sockets.

use std::io;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};

use super::{await_move, gate_pair, send_part, wake_set, ExitEdge, GateReader, MoveFailed, MoveOutcome, Received};
use crate::child::spawn::fork_exec::{self, Failure, Progress, Status, StepFailure};
use crate::child::spawn::spawn_lock;
use crate::os_process::fork::CloneKind;
use crate::os_process::{Exit, WaitFor};

/// A unique id's length.
const ID: usize = 8;
/// A message as long as a unique id and one byte more.
const DATA: [u8; ID + 1] = [1, 2, 3, 4, 5, 6, 7, 8, 9];

const STDIO_CLOSED_MARKER: &str = "COSCA_TESTCFG_GATE_STDIO_CLOSED";
const STDIO_CLOSED_CASE: &str = "COSCA_TESTCFG_GATE_STDIO_CLOSED_CASE";
#[cfg(target_os = "linux")]
const POLL_REFUSED_MARKER: &str = "COSCA_TESTCFG_GATE_POLL_REFUSED";
#[cfg(target_os = "linux")]
const POLL_REFUSED_CASE: &str = "COSCA_TESTCFG_GATE_POLL_REFUSED_CASE";

/// A gate, made as a spawn makes it. The lock is free again afterwards: a read of the gate takes it on
/// macOS.
fn gate() -> (OwnedFd, OwnedFd) {
    let _lock = spawn_lock();
    gate_pair().expect("a gate")
}

/// Sends `data` with `channel` attached.
fn send_with(gate: &OwnedFd, channel: &impl AsRawFd, data: &[u8]) {
    // SAFETY: both descriptors are open for the call.
    let sent = unsafe { send_part(gate.as_raw_fd(), data, Some(channel.as_raw_fd())) };
    assert_eq!(sent, Ok(()), "send the channel");
}

/// Sends `data` alone.
fn send_alone(gate: &OwnedFd, data: &[u8]) {
    // SAFETY: the gate is open for the call.
    let sent = unsafe { send_part(gate.as_raw_fd(), data, None) };
    assert_eq!(sent, Ok(()), "send the data");
}

/// A status channel and its write end.
fn status_channel() -> (Status, OwnedFd) {
    let _lock = spawn_lock();
    fork_exec::channel(CloneKind::Plain, &[]).expect("a status channel")
}

/// The failure [`record_failure`] writes.
const FAILURE: StepFailure = StepFailure {
    kind: 4,
    value: libc::EMFILE as u16,
};

/// Writes [`FAILURE`]'s record to `channel`, as a child whose step failed does.
fn record_failure(channel: &OwnedFd) {
    let record = u32::from(FAILURE.kind) << 16 | u32::from(FAILURE.value);
    assert_eq!(rustix::io::write(channel, &record.to_ne_bytes()), Ok(4));
}

fn is_cloexec(fd: &OwnedFd) -> bool {
    rustix::io::fcntl_getfd(fd)
        .expect("F_GETFD")
        .contains(rustix::io::FdFlags::CLOEXEC)
}

/// A child whose exit shows once this pipe is readable.
struct Edge(io::PipeReader);

impl ExitEdge for Edge {
    fn look(&mut self) -> io::Result<Exit<'_>> {
        Ok(if crate::os_process::poll::is_readable(self.0.as_fd())? {
            Exit::Exited
        } else {
            Exit::Running(WaitFor::Readable(self.0.as_fd()))
        })
    }
}

/// A child whose exit cannot be looked at.
struct FailingEdge;

impl ExitEdge for FailingEdge {
    fn look(&mut self) -> io::Result<Exit<'_>> {
        Err(io::Error::from_raw_os_error(libc::EIO))
    }
}

/// A message that comes in two parts is the channel once its data is whole, though the descriptor came with
/// the first.
///
/// Mutants: a part is taken for the whole message; the descriptor of an earlier part is dropped.
#[skuld::test]
fn a_message_split_across_reads_gives_the_channel_once_whole() {
    let (gate, peer) = gate();
    let (channel, _write) = io::pipe().expect("a pipe");
    let mut reader = GateReader::new(gate.as_fd(), DATA.len());

    send_with(&peer, &channel, &DATA[..3]);
    let first = reader.read().expect("read the first part");
    assert!(matches!(first, Received::Nothing), "{first:?}");
    assert_eq!(reader.data(), &DATA[..3]);

    send_alone(&peer, &DATA[3..]);
    let whole = reader.read().expect("read the rest");
    assert!(matches!(whole, Received::Channel(_)), "{whole:?}");
    assert_eq!(reader.data(), DATA);
}

/// A peer that goes with its message unfinished gives the gate's end, and the data it did send.
///
/// Mutant: data that is not whole is withheld.
#[skuld::test]
fn an_end_before_the_data_is_whole_is_the_end() {
    let (gate, peer) = gate();
    let mut reader = GateReader::new(gate.as_fd(), DATA.len());
    send_alone(&peer, &DATA[..3]);
    drop(peer);
    let part = reader.read().expect("read the part");
    assert!(matches!(part, Received::Nothing), "{part:?}");
    let end = reader.read().expect("read the end");
    assert!(matches!(end, Received::End), "{end:?}");
    assert_eq!(reader.data(), &DATA[..3]);
}

/// A child that sends its id, and then fails before it has a channel to send, has settled, with its id in
/// hand: the id alone is no message that lost its descriptor. The failure is written once the wait blocks.
///
/// Mutant: the id alone is taken for the whole message (`Truncated`).
#[skuld::test]
fn a_failure_after_the_id_alone_settles_with_the_id() {
    let (gate, peer) = gate();
    let (mut status, old_write) = status_channel();
    let (edge, _edge_write) = io::pipe().expect("a pipe");
    send_alone(&peer, &DATA[..ID]);
    let blocks = std::rc::Rc::new(std::cell::Cell::new(0));
    let _hook = crate::wait::block_probe::on_each_block({
        let blocks = std::rc::Rc::clone(&blocks);
        move |_| {
            blocks.set(blocks.get() + 1);
            if blocks.get() == 1 {
                record_failure(&old_write);
            }
        }
    });

    let mut reader = GateReader::new(gate.as_fd(), DATA.len());
    let outcome = await_move(&mut reader, &mut status, &mut Edge(edge));
    assert!(matches!(outcome, MoveOutcome::Settled), "{outcome:?}");
    assert_eq!(reader.data(), &DATA[..ID]);
    assert_eq!(blocks.get(), 1, "the wait blocked once, for the failure");
    let progress = status.progress().expect("read the channel");
    assert_eq!(progress, Progress::Failed(Failure::Step(FAILURE)));
}

/// A child whose id and failure are both there before the wait has settled, with its id in hand.
///
/// Mutant: the failure settles the wait before the gate is read.
#[skuld::test]
fn a_failure_there_before_the_wait_settles_with_the_id() {
    let (gate, peer) = gate();
    let (mut status, old_write) = status_channel();
    let (edge, _edge_write) = io::pipe().expect("a pipe");
    send_alone(&peer, &DATA[..ID]);
    record_failure(&old_write);

    let mut reader = GateReader::new(gate.as_fd(), DATA.len());
    let outcome = await_move(&mut reader, &mut status, &mut Edge(edge));
    assert!(matches!(outcome, MoveOutcome::Settled), "{outcome:?}");
    assert_eq!(reader.data(), &DATA[..ID]);
}

/// A failed look at the child's exit does not cost the id it has sent.
///
/// Mutant: the look's error answers before the gate is read.
#[skuld::test]
fn a_failed_look_keeps_the_id_already_sent() {
    let (gate, peer) = gate();
    let (mut status, _old_write) = status_channel();
    send_alone(&peer, &DATA[..ID]);

    let mut reader = GateReader::new(gate.as_fd(), DATA.len());
    let outcome = await_move(&mut reader, &mut status, &mut FailingEdge);
    assert!(
        matches!(&outcome, MoveOutcome::Failed(MoveFailed::Unlooked(e)) if e.raw_os_error() == Some(libc::EIO)),
        "{outcome:?}"
    );
    assert_eq!(reader.data(), &DATA[..ID]);
}

/// A child whose whole message is there has moved, though its exit cannot be looked at.
///
/// Mutant: the look's error goes before the whole message.
#[skuld::test]
fn a_whole_message_is_a_move_though_the_look_failed() {
    let (gate, peer) = gate();
    let (moved, _moved_write) = io::pipe().expect("a pipe");
    let (mut status, _old_write) = status_channel();
    send_with(&peer, &moved, &DATA);

    let mut reader = GateReader::new(gate.as_fd(), DATA.len());
    let outcome = await_move(&mut reader, &mut status, &mut FailingEdge);
    assert!(matches!(outcome, MoveOutcome::Moved), "{outcome:?}");
    assert_eq!(reader.data(), DATA);
}

/// A block that fails does not cost an id sent just before it. Linux refuses a `poll` of more descriptors
/// than `RLIMIT_NOFILE` with `EINVAL`. Runs re-exec'd: it lowers this process's descriptor limit.
///
/// Mutant: a failed block ends the wait before the gate is read.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_failed_block_keeps_the_id_sent_before_it() {
    if !crate::test_child::is_marked_fixture_reexec(POLL_REFUSED_MARKER) {
        return crate::test_child::run_fixture_case(
            crate::test_child::fixture_path!(a_failed_block_keeps_the_id_sent_before_it),
            POLL_REFUSED_MARKER,
            POLL_REFUSED_CASE,
            "",
        );
    }
    let limit = |to: Option<libc::rlim_t>| {
        // SAFETY: all-zero is a valid `rlimit`, which both calls take for their own duration.
        unsafe {
            let mut limits = std::mem::zeroed::<libc::rlimit>();
            assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &mut limits), 0);
            limits.rlim_cur = to.unwrap_or(limits.rlim_max);
            assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &limits), 0);
        }
    };
    let (gate, peer) = gate();
    let (mut status, _old_write) = status_channel();
    let (edge, _edge_write) = io::pipe().expect("a pipe");
    let _hook = crate::wait::block_probe::on_each_block(move |_| {
        send_alone(&peer, &DATA[..ID]);
        limit(Some(0));
    });

    let mut reader = GateReader::new(gate.as_fd(), DATA.len());
    let outcome = await_move(&mut reader, &mut status, &mut Edge(edge));
    // A panic may open files.
    limit(None);
    assert!(
        matches!(&outcome, MoveOutcome::Failed(MoveFailed::Unlooked(e)) if e.raw_os_error() == Some(libc::EINVAL)),
        "{outcome:?}"
    );
    assert_eq!(reader.data(), &DATA[..ID]);
}

/// A child whose exit descriptor polls with an error: the write end of a pipe whose reader is gone reports
/// `POLLERR` on Linux. Looked at once: a second look follows only a wait that took no notice of the error.
#[cfg(target_os = "linux")]
struct ErringEdge {
    descriptor: io::PipeWriter,
    looked: bool,
}

#[cfg(target_os = "linux")]
impl ErringEdge {
    fn new() -> ErringEdge {
        let (reader, descriptor) = io::pipe().expect("a pipe");
        drop(reader);
        ErringEdge {
            descriptor,
            looked: false,
        }
    }
}

#[cfg(target_os = "linux")]
impl ExitEdge for ErringEdge {
    fn look(&mut self) -> io::Result<Exit<'_>> {
        assert!(
            !self.looked,
            "the wait went on after its descriptor polled with an error"
        );
        self.looked = true;
        Ok(Exit::Running(WaitFor::Readable(self.descriptor.as_fd())))
    }
}

/// An error `poll` reports for the exit's descriptor ends the wait as a failed look does: `poll` answers it
/// at once each time, so the wait would spin. Linux only: XNU answers `POLLHUP` for this descriptor.
///
/// Mutant: what `poll` reports of a descriptor is not read.
#[cfg(target_os = "linux")]
#[skuld::test]
fn an_exit_descriptor_that_polls_with_an_error_ends_the_wait_unlooked() {
    let (gate, _peer) = gate();
    let (mut status, _old_write) = status_channel();

    let mut reader = GateReader::new(gate.as_fd(), DATA.len());
    let outcome = await_move(&mut reader, &mut status, &mut ErringEdge::new());
    assert!(
        matches!(&outcome, MoveOutcome::Failed(MoveFailed::Unlooked(e)) if e.to_string().contains("POLLERR")),
        "{outcome:?}"
    );
}

/// A message that is there when the exit's descriptor polls with an error is still taken. It is sent as the
/// wait blocks, after the round's read of the gate.
///
/// Mutants: the error ends the wait before the gate is read again; what `poll` reports is not read.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_message_there_when_the_exit_descriptor_errs_is_a_move() {
    let (gate, peer) = gate();
    let (moved, _moved_write) = io::pipe().expect("a pipe");
    let (mut status, _old_write) = status_channel();
    let _hook = crate::wait::block_probe::on_each_block(move |_| send_with(&peer, &moved, &DATA));

    let mut reader = GateReader::new(gate.as_fd(), DATA.len());
    let outcome = await_move(&mut reader, &mut status, &mut ErringEdge::new());
    assert!(matches!(outcome, MoveOutcome::Moved), "{outcome:?}");
    assert_eq!(reader.data(), DATA);
}

/// What each [`MoveFailed`] says of the platform's child, in the order of the test's rows.
#[cfg(target_os = "linux")]
const FAILURES_SAY: [&str; 4] = [
    "the held child's status channel arrived without its descriptor (MSG_CTRUNC): this process is at \
     RLIMIT_NOFILE, or a security module refused it",
    "moving the held child's status channel above stdio",
    "reading the held child's gate or status channel",
    "looking at the held child's pidfd",
];
#[cfg(target_os = "macos")]
const FAILURES_SAY: [&str; 4] = [
    "the start-suspended child's status channel arrived without its descriptor: this process is at \
     RLIMIT_NOFILE, or a security module refused it",
    "moving the start-suspended child's status channel above stdio",
    "reading the start-suspended child's gate or status channel",
    "looking at the start-suspended child's exit",
];

/// Each way the wait for a move fails is an `Io` error that says what failed, with the errno if there is one.
///
/// Mutants: two failures share a text; the cause is dropped.
#[skuld::test]
fn each_failed_wait_for_a_move_says_what_failed() {
    let os = io::Error::from_raw_os_error;
    let rows = [
        (MoveFailed::Truncated, None),
        (MoveFailed::Unmovable(os(libc::EMFILE)), Some(libc::EMFILE)),
        (MoveFailed::Unknown(os(libc::EBADF)), Some(libc::EBADF)),
        (MoveFailed::Unlooked(os(libc::ENOMEM)), Some(libc::ENOMEM)),
    ];
    for ((failed, errno), says) in rows.into_iter().zip(FAILURES_SAY) {
        let row = format!("{failed:?}");
        let error = failed.error();
        assert!(matches!(error, crate::error::Error::Io(_)), "{row}: {error:?}");
        let said = crate::error::said(&error);
        assert!(said.contains(says), "{row}: {said}");
        assert_eq!(crate::error::first_os_code(&error), errno, "{row}: {error:?}");
    }
}

/// A child that sent its channel in two parts and exited has moved: the second part is read before the exit
/// and the old channel's end settle the wait.
///
/// Mutant: a wait that read one part answers the channel's end.
#[skuld::test]
fn a_message_in_two_parts_from_an_exited_child_is_a_move() {
    let (gate, peer) = gate();
    let (moved, _moved_write) = io::pipe().expect("a pipe");
    let (mut status, old_write) = status_channel();
    let (edge, edge_write) = io::pipe().expect("a pipe");
    send_with(&peer, &moved, &DATA[..3]);
    send_alone(&peer, &DATA[3..]);
    drop((peer, old_write, edge_write));

    let mut reader = GateReader::new(gate.as_fd(), DATA.len());
    let outcome = await_move(&mut reader, &mut status, &mut Edge(edge));
    assert!(matches!(outcome, MoveOutcome::Moved), "{outcome:?}");
    assert_eq!(reader.data(), DATA);
}

/// With the stdio slots free, neither end of a gate stays in one, and both are close-on-exec. Runs
/// re-exec'd: it closes this process's stdio.
///
/// Mutant: `gate_pair` does not move its ends.
#[skuld::test]
fn a_gate_made_with_stdio_closed_has_no_end_in_a_stdio_slot() {
    if !crate::test_child::is_marked_fixture_reexec(STDIO_CLOSED_MARKER) {
        return crate::test_child::run_fixture_case(
            crate::test_child::fixture_path!(a_gate_made_with_stdio_closed_has_no_end_in_a_stdio_slot),
            STDIO_CLOSED_MARKER,
            STDIO_CLOSED_CASE,
            "",
        );
    }
    let saved = crate::test_child::close_stdio_keeping_a_copy();
    let ends = gate();
    let seen = [&ends.0, &ends.1].map(|end| (end.as_raw_fd(), is_cloexec(end)));
    // Before stdio comes back: an end in a slot would be replaced there.
    drop(ends);
    drop(saved);
    for (number, cloexec) in seen {
        assert!(number >= 3, "an end sits in a stdio slot: {seen:?}");
        assert!(cloexec, "an end is not close-on-exec: {seen:?}");
    }
}

/// A program started later does not inherit a channel that came over the gate.
///
/// Mutant: the received descriptor is not made close-on-exec.
#[skuld::test]
fn a_received_channel_is_close_on_exec() {
    let (gate, peer) = gate();
    let (channel, _write) = io::pipe().expect("a pipe");
    send_with(&peer, &channel, &DATA);
    match GateReader::new(gate.as_fd(), DATA.len()).read() {
        Ok(Received::Channel(read)) => assert!(is_cloexec(&read), "the received channel is inheritable"),
        other => panic!("the message is whole: {other:?}"),
    }
}

/// The wait wakes on the child's exit, though neither the channel nor the gate has anything to say.
///
/// Mutant: the edge is left out of the set.
#[skuld::test]
fn the_wait_for_a_move_wakes_on_the_edge_alone() {
    let (gate, _peer) = gate();
    let (channel, _channel_write) = io::pipe().expect("a pipe");
    let (edge, mut edge_write) = io::pipe().expect("a pipe");
    io::Write::write_all(&mut edge_write, b"x").expect("write to the edge");

    let mut set = wake_set(Some(edge.as_fd()), channel.as_fd(), Some(gate.as_fd()));
    crate::wait::any_ready_now(&mut set).expect("a look");
    let ready: Vec<_> = set
        .iter()
        .filter(|polled| !polled.revents().is_empty())
        .map(|polled| polled.as_fd().as_raw_fd())
        .collect();
    assert_eq!(ready, [edge.as_raw_fd()]);
}

#[cfg(target_os = "macos")]
#[path = "moved_channel/macos_tests.rs"]
mod macos_tests;
