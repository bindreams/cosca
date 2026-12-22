//! What the gate does on macOS alone.

use std::cell::{Cell, RefCell};
use std::io;
use std::os::fd::{AsFd as _, AsRawFd as _};
use std::rc::Rc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use super::super::{await_move, gate_pair, send_part, GateReader, MoveOutcome, Received};
use super::{gate, send_with, status_channel, DATA};
use crate::child::lifecycle::echild;
use crate::child::spawn::spawn_lock;
use crate::identity::{FakeKernel, UniqRead, LAUNCHD};
use crate::os_process::fork::{CloneKind, Fork};
use crate::os_process::macos::child::ChildKqueues;
use crate::os_process::macos::fork::fork_libc;
use crate::os_process::macos::kqueue::Subscription;
use crate::test_child::{blocker, wait_until_zombie};
use crate::test_support::exit_status;
use crate::wait::block_probe::{self, on_each_block, Block};
use crate::wait::exit_only::macos_tests::held_by_whom;

const FULL_TABLE_MARKER: &str = "COSCA_TESTCFG_GATE_FULL_TABLE";
const FULL_TABLE_CASE: &str = "COSCA_TESTCFG_GATE_FULL_TABLE_CASE";
const FULL_TABLE_NO_DATA_MARKER: &str = "COSCA_TESTCFG_GATE_FULL_TABLE_NO_DATA";
const FULL_TABLE_NO_DATA_CASE: &str = "COSCA_TESTCFG_GATE_FULL_TABLE_NO_DATA_CASE";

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
            libc::_exit(match send_part(gate, &DATA, Some(read)) {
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
///
/// At a full table XNU fails `recvmsg` with `EMFILE` and leaves the data queued (macOS 15 (Intel),
/// <https://github.com/bindreams/cosca/actions/runs/51107527283>).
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
    send_with(&read_peer, &channel, &DATA);

    let full = crate::test_child::refuse_new_descriptors();
    let mut reader = GateReader::new(read_gate.as_fd(), DATA.len());
    let received = reader.read();
    let data = reader.data().to_vec();
    // A panic may open files.
    drop(full);

    assert!(
        matches!(received, Ok(Received::Truncated)),
        "the read answered {received:?} with the data {data:?}"
    );
    assert_eq!(data, DATA);
}

/// At a full table, a channel sent with no data answers the `EMFILE`, not `Nothing` or `End`. An empty gate
/// does not: its read answers `EAGAIN` whatever the table holds. Runs re-exec'd: it lowers this process's
/// descriptor limit.
///
/// Mutant: the second read, which finds no data, answers `Nothing`.
#[skuld::test]
fn a_full_table_with_no_data_behind_the_channel_answers_emfile() {
    if !crate::test_child::is_marked_fixture_reexec(FULL_TABLE_NO_DATA_MARKER) {
        return crate::test_child::run_fixture_case(
            crate::test_child::fixture_path!(a_full_table_with_no_data_behind_the_channel_answers_emfile),
            FULL_TABLE_NO_DATA_MARKER,
            FULL_TABLE_NO_DATA_CASE,
            "",
        );
    }
    let (channel, _write) = io::pipe().expect("a pipe");
    let (read_gate, read_peer) = gate();
    send_with(&read_peer, &channel, &[]);

    let full = crate::test_child::refuse_new_descriptors();
    let received = GateReader::new(read_gate.as_fd(), DATA.len()).read();
    // A panic may open files.
    drop(full);

    let error = received.expect_err("the read answers the full table");
    assert_eq!(error.raw_os_error(), Some(libc::EMFILE), "{error}");
}

// The wait on a child a tracer holds =====

/// The wait for the move of the child `pid`, watched as a start does through `kernel`, while another process
/// holds the channel and the gate. `on_block` runs at each block, and says whether what the wait blocks for
/// can still come: if not, the channel is let go, so a wait that would never end settles instead.
fn await_move_held(
    kernel: FakeKernel<'static>,
    pid: u32,
    mut on_block: impl FnMut(&Block<'_>) -> bool + 'static,
) -> MoveOutcome {
    let (gate, _held_gate) = gate();
    let (mut status, held_channel) = status_channel();
    let kernel = Arc::new(kernel);
    let mut armed = ChildKqueues::new(&*kernel)
        .and_then(|kqueues| kqueues.arm(kernel, pid))
        .expect("watch the child");
    let held_channel = RefCell::new(Some(held_channel));
    let _hook = on_each_block(move |block| {
        if !on_block(block) {
            drop(held_channel.borrow_mut().take());
        }
    });
    block_probe::take();
    await_move(&mut GateReader::new(gate.as_fd(), DATA.len()), &mut status, &mut armed)
}

/// A child that launchd holds has ended: its tracer died while it was exiting, and no exit event of it
/// reaches this process. The wait ends without blocking. The child really runs; its `waitid` and its parents
/// are stated rows.
///
/// Mutant: the edge only looks at the exit watch.
#[skuld::test]
fn a_child_launchd_holds_has_exited_unmoved_without_a_block() {
    let child = blocker();
    let pid = child.id();
    let holder = Arc::new(AtomicU32::new(LAUNCHD));
    let kernel = held_by_whom(pid, &holder).on_every_peek(pid, || Err(echild()));
    let outcome = await_move_held(kernel, pid, |_| false);
    assert_eq!(block_probe::take(), [], "a child launchd holds is not waited for");
    assert!(matches!(outcome, MoveOutcome::ExitedUnmoved), "{outcome:?}");
}

/// A tracer that dies while the wait blocks wakes it, and the next look finds launchd holding the child. A
/// live `cat` stands in for the tracer, and is ended at the first block with no timeout, by which the wait
/// has registered it. It is also this process's child, which a real tracer need not be, so the `SIGCHLD` of
/// its exit is stated never to come.
///
/// Mutant: the wait does not watch the tracer.
#[skuld::test]
fn a_tracer_that_dies_during_the_wait_for_the_move_wakes_it() {
    let child = blocker();
    let pid = child.id();
    let mut tracer = blocker();
    let tracer_pid = tracer.id();
    let holder = Arc::new(AtomicU32::new(tracer_pid));
    let kernel = held_by_whom(pid, &holder)
        .on_every_peek(pid, || Err(echild()))
        .on_subscribe(Subscription::Signal(libc::SIGCHLD));
    let woken = Rc::new(Cell::new(None));
    let mut tracer_stdin = tracer.stdin.take();
    let outcome = await_move_held(kernel, pid, {
        let woken = Rc::clone(&woken);
        move |block| {
            if block.armed.is_some() {
                return true;
            }
            if let Some(stdin) = tracer_stdin.take() {
                drop(stdin);
                wait_until_zombie(tracer_pid);
                holder.store(LAUNCHD, Ordering::SeqCst);
                woken.set(block.ready());
            }
            woken.get() == Some(true)
        }
    });
    assert_eq!(woken.get(), Some(true), "the tracer's exit must wake the wait");
    assert!(matches!(outcome, MoveOutcome::ExitedUnmoved), "{outcome:?}");
}

/// A walk that finds the tracer gone has nothing that will wake the wait, so the wait looks again after its
/// backoff.
///
/// Mutant: a recheck blocks with no timeout.
#[skuld::test]
fn a_tracer_found_gone_arms_the_wait_for_the_move_with_its_backoff() {
    let child = blocker();
    let pid = child.id();
    let tracer = blocker();
    let holder = Arc::new(AtomicU32::new(tracer.id()));
    let kernel = held_by_whom(pid, &holder)
        .on_every_peek(pid, || Err(echild()))
        .on_unique_info(tracer.id(), UniqRead::Gone);
    let outcome = await_move_held(kernel, pid, |_| false);
    assert_eq!(block_probe::take(), [Some(Duration::from_millis(1))]);
    assert!(matches!(outcome, MoveOutcome::Settled), "{outcome:?}");
}
