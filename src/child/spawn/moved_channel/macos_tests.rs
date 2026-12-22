//! What the gate does on macOS alone.

use std::io;
use std::os::fd::{AsFd as _, AsRawFd as _};

use super::super::{gate_pair, platform, send_channel, GateReader, Received};
use super::{gate, send_with, DATA};
use crate::child::spawn::spawn_lock;
use crate::os_process::fork::{CloneKind, Fork};
use crate::os_process::macos::fork::fork_libc;
use crate::test_support::exit_status;

const FULL_TABLE_MARKER: &str = "COSCA_TESTCFG_GATE_FULL_TABLE";
const FULL_TABLE_CASE: &str = "COSCA_TESTCFG_GATE_FULL_TABLE_CASE";

/// A child that sends its channel to a parent that is gone gets `EPIPE`, in a host that leaves `SIGPIPE` at
/// its default.
///
/// Mutant: the child's end has no `SO_NOSIGPIPE`.
#[skuld::test]
fn a_gate_send_to_a_gone_peer_leaves_the_child_alive() {
    let (channel, _write) = io::pipe().expect("a pipe");
    let lock = spawn_lock();
    let (parent_end, child_end) = gate_pair().expect("a gate");
    drop(parent_end);
    let (gate, read) = (child_end.as_raw_fd(), channel.as_raw_fd());
    // SAFETY: this thread holds `spawn_lock`; the child makes async-signal-safe calls only and ends in
    // `_exit`.
    let child = match unsafe { fork_libc(CloneKind::Plain) }.expect("a fork") {
        // SAFETY: as above, on descriptors the child holds.
        Fork::Child => unsafe {
            if libc::signal(libc::SIGPIPE, libc::SIG_DFL) == libc::SIG_ERR {
                libc::_exit(2);
            }
            libc::_exit(match send_channel(gate, read, &DATA) {
                Err(libc::EPIPE) => 0,
                _ => 1,
            })
        },
        Fork::Parent(child) => child,
    };
    drop(lock);
    assert_eq!(
        exit_status(&child),
        0,
        "1: the send did not answer EPIPE; 2: SIGPIPE could not be set to its default"
    );
}

/// A channel this process has no number for still leaves the message's data. Runs re-exec'd: it lowers this
/// process's descriptor limit.
#[skuld::test]
fn a_channel_that_finds_the_table_full_still_leaves_the_id() {
    if !crate::test_child::is_marked_fixture_reexec(FULL_TABLE_MARKER) {
        return crate::test_child::run_fixture_case(
            crate::test_child::fixture_path!(a_channel_that_finds_the_table_full_still_leaves_the_id),
            FULL_TABLE_MARKER,
            FULL_TABLE_CASE,
            "",
        );
    }
    let (channel, _write) = io::pipe().expect("a pipe");
    let (read_gate, read_peer) = gate();
    // The same message on a second gate, whose reads the failure message shows call by call.
    let (shown_gate, shown_peer) = gate();
    send_with(&read_peer, &channel, &DATA);
    send_with(&shown_peer, &channel, &DATA);

    let full = crate::test_child::refuse_new_descriptors();
    let answers = [(); 3].map(|()| {
        let mut data = [0u8; DATA.len()];
        let answer = platform::receive(shown_gate.as_fd(), &mut data);
        (answer, data)
    });
    let mut reader = GateReader::new(read_gate.as_fd(), DATA.len());
    let received = reader.read();
    let data = reader.data().map(<[u8]>::to_vec);
    // A panic may open files.
    drop(full);

    let recvmsg = format!("recvmsg's answers, read by read, each with its buffer: {answers:?}");
    assert!(
        matches!(received, Ok(Received::Truncated)),
        "the read answered {received:?} with the data {data:?}; {recvmsg}"
    );
    assert_eq!(data.as_deref(), Some(&DATA[..]), "{recvmsg}");
}
