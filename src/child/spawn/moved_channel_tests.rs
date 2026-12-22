//! The gate, its message, and the wait for it, on real sockets.

use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};

use rustix::net::SendFlags;

use super::{await_move, gate_pair, send_channel, wake_set, ExitEdge, GateReader, MoveOutcome, Received};
use crate::child::spawn::{fork_exec, spawn_lock};
use crate::os_process::fork::CloneKind;

/// A message as long as a unique id.
const DATA: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];

const STDIO_CLOSED_MARKER: &str = "COSCA_TESTCFG_GATE_STDIO_CLOSED";
const STDIO_CLOSED_CASE: &str = "COSCA_TESTCFG_GATE_STDIO_CLOSED_CASE";

/// A gate, made as a spawn makes it. The lock is free again afterwards: a read of the gate takes it on
/// macOS.
fn gate() -> (OwnedFd, OwnedFd) {
    let _lock = spawn_lock();
    gate_pair().expect("a gate")
}

/// Sends `data` with `channel` attached.
fn send_with(gate: &OwnedFd, channel: &impl AsRawFd, data: &[u8]) {
    // SAFETY: both descriptors are open for the call.
    let sent = unsafe { send_channel(gate.as_raw_fd(), channel.as_raw_fd(), data) };
    assert_eq!(sent, Ok(()), "send the channel");
}

/// Sends `data` alone.
fn send_more(gate: &OwnedFd, data: &[u8]) {
    assert_eq!(rustix::net::send(gate, data, SendFlags::empty()), Ok(data.len()));
}

fn is_cloexec(fd: &OwnedFd) -> bool {
    rustix::io::fcntl_getfd(fd)
        .expect("F_GETFD")
        .contains(rustix::io::FdFlags::CLOEXEC)
}

/// A child whose exit shows once this pipe is readable.
struct Edge(io::PipeReader);

impl ExitEdge for Edge {
    fn exited(&self) -> io::Result<bool> {
        crate::os_process::poll::is_readable(self.0.as_fd())
    }

    fn as_fd(&self) -> BorrowedFd<'_> {
        AsFd::as_fd(&self.0)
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
    assert_eq!(reader.data(), None);

    send_more(&peer, &DATA[3..]);
    let whole = reader.read().expect("read the rest");
    assert!(matches!(whole, Received::Channel(_)), "{whole:?}");
    assert_eq!(reader.data(), Some(&DATA[..]));
}

/// A peer that goes with its message unfinished gives the gate's end, and no data.
///
/// Mutant: data that is not whole is handed out.
#[skuld::test]
fn an_end_before_the_data_is_whole_is_the_end() {
    let (gate, peer) = gate();
    let mut reader = GateReader::new(gate.as_fd(), DATA.len());
    send_more(&peer, &DATA[..3]);
    drop(peer);
    let part = reader.read().expect("read the part");
    assert!(matches!(part, Received::Nothing), "{part:?}");
    let end = reader.read().expect("read the end");
    assert!(matches!(end, Received::End), "{end:?}");
    assert_eq!(reader.data(), None);
}

/// A child that sent its channel in two parts and exited has moved: the second part is read before the exit
/// and the old channel's end settle the wait.
///
/// Mutant: a wait that read one part answers the channel's end.
#[skuld::test]
fn a_message_in_two_parts_from_an_exited_child_is_a_move() {
    let (gate, peer) = gate();
    let (moved, _moved_write) = io::pipe().expect("a pipe");
    let (mut status, old_write) = {
        let _lock = spawn_lock();
        fork_exec::channel(CloneKind::Plain, &[]).expect("a status channel")
    };
    let (edge, edge_write) = io::pipe().expect("a pipe");
    send_with(&peer, &moved, &DATA[..3]);
    send_more(&peer, &DATA[3..]);
    drop((peer, old_write, edge_write));

    let mut reader = GateReader::new(gate.as_fd(), DATA.len());
    let outcome = await_move(&mut reader, &mut status, &Edge(edge));
    assert!(matches!(outcome, MoveOutcome::Moved), "{outcome:?}");
    assert_eq!(reader.data(), Some(&DATA[..]));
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

    let mut set = wake_set(channel.as_fd(), edge.as_fd(), Some(gate.as_fd()));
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
