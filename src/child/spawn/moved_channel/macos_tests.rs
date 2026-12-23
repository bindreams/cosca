//! What the gate does on macOS alone.

use std::cell::RefCell;
use std::io;
use std::os::fd::{AsFd as _, AsRawFd as _, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use super::super::{await_move, gate_pair, send_part, ArmedEdge, GateReader, MoveOutcome, Received};
use super::{gate, send_with, status_channel, DATA};
use crate::child::lifecycle::echild;
use crate::child::spawn::spawn_lock;
use crate::identity::{FakeKernel, HostKernel, ReadErr, UniqRead};
use crate::os_process::fork::{CloneKind, Fork};
use crate::os_process::macos::child::ChildKqueues;
use crate::os_process::macos::fork::fork_libc;
use crate::test_child::blocker;
use crate::test_support::exit_status;
use crate::wait::block_probe::{self, on_each_block, Block};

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

// The wait on a child `waitid` does not answer for =====

/// This process's unique id, as the tests below state it.
const OWN: u64 = 7;

/// The kernel of a parent whose `waitid` answers `ECHILD` for the child `pid`, as it does while a tracer
/// holds the child, and which may read neither who holds the child nor its id. `parent` answers each read of
/// the id of the process that forked it. The rest is the host's.
fn echild_and_unreadable(
    pid: u32,
    parent: impl Fn() -> Result<u64, ReadErr> + Send + Sync + 'static,
) -> Arc<FakeKernel<'static>> {
    Arc::new(
        FakeKernel::over(&HostKernel)
            .on_every_peek(pid, || Err(echild()))
            .on_every_live_parent_id(pid, parent)
            .on_every_unique_info(pid, || UniqRead::Refused(libc::EPERM))
            .on_every_short_bsd(pid, || Err(ReadErr::Refused(libc::EPERM)))
            .on_kinfo_refused(pid, libc::EPERM),
    )
}

/// The wait for the move of the child `pid`, watched as a start does through `kernel`, while another process
/// holds the channel. `on_block` runs at each block with the child's end of the gate, and says whether the
/// wait may still go on: if not, the channel is let go, so a wait that would never end settles instead.
fn await_move_held(
    kernel: Arc<FakeKernel<'static>>,
    pid: u32,
    mut on_block: impl FnMut(&Block<'_>, &OwnedFd) -> bool + 'static,
) -> MoveOutcome {
    let (gate, childs_gate) = gate();
    let (mut status, held_channel) = status_channel();
    let armed = ChildKqueues::new(&*kernel)
        .and_then(|kqueues| kqueues.arm(kernel, pid))
        .expect("watch the child");
    let held_channel = RefCell::new(Some(held_channel));
    let _hook = on_each_block(move |block| {
        if !on_block(block, &childs_gate) {
            drop(held_channel.borrow_mut().take());
        }
    });
    block_probe::take();
    await_move(
        &mut GateReader::new(gate.as_fd(), DATA.len()),
        &mut status,
        &mut ArmedEdge {
            armed: &armed,
            own: OWN,
        },
    )
}

/// A live child `waitid` answers `ECHILD` for, as one a debugger holds, is looked at again after the
/// backoff until it moves, also where this process may not read who forked it. Nobody asks who holds it.
///
/// Mutants: an `ECHILD` is an exit; a refused read is an exit; the look asks who holds the child.
#[skuld::test]
fn a_live_child_a_tracer_holds_is_waited_for_until_it_moves() {
    type Row = (&'static str, fn() -> Result<u64, ReadErr>);
    let rows: [Row; 2] = [
        ("our own id", || Ok(OWN)),
        ("a refused read", || Err(ReadErr::Refused(libc::EPERM))),
    ];
    for (row, parent) in rows {
        let child = blocker();
        let pid = child.id();
        let kernel = echild_and_unreadable(pid, parent);
        let (moved, _moved_write) = io::pipe().expect("a pipe");
        let mut sent = false;
        let outcome = await_move_held(Arc::clone(&kernel), pid, move |_, gate| {
            if sent {
                return false;
            }
            send_with(gate, &moved, &DATA);
            sent = true;
            true
        });
        assert!(matches!(outcome, MoveOutcome::Moved), "{row}: {outcome:?}");
        assert_eq!(block_probe::take(), [Some(Duration::from_millis(1))], "{row}");
        let reads = [
            kernel.kinfo_reads(pid),
            kernel.record_reads(pid),
            kernel.unique_info_reads(pid),
        ];
        assert_eq!(
            reads, [0; 3],
            "{row}: the look asked who holds the child, or for its id"
        );
    }
}

/// A child past its exit ends the wait at once, whoever holds it, though no exit event of it reached this
/// process. The child really runs; what the kernel answers for it is stated.
///
/// Mutant: every `ECHILD` is a recheck.
#[skuld::test]
fn a_child_past_its_exit_has_exited_unmoved_without_a_block() {
    let child = blocker();
    let pid = child.id();
    let kernel = echild_and_unreadable(pid, || Err(ReadErr::Gone));
    let outcome = await_move_held(kernel, pid, |_, _| false);
    assert!(matches!(outcome, MoveOutcome::ExitedUnmoved), "{outcome:?}");
    assert_eq!(block_probe::take(), [], "a child past its exit is not waited for");
}

/// A child that dies in its tracer's hands while the wait pauses ends it: no event says so, and the next look
/// finds it.
///
/// Mutant: a recheck blocks with no timeout.
#[skuld::test]
fn a_child_that_dies_in_its_tracers_hands_ends_the_wait() {
    let child = blocker();
    let pid = child.id();
    let live = Arc::new(AtomicBool::new(true));
    let kernel = echild_and_unreadable(pid, {
        let live = Arc::clone(&live);
        move || {
            if live.load(Ordering::SeqCst) {
                Ok(OWN)
            } else {
                Err(ReadErr::Gone)
            }
        }
    });
    let outcome = await_move_held(kernel, pid, move |block, _| {
        live.store(false, Ordering::SeqCst);
        block.armed.is_some()
    });
    assert!(matches!(outcome, MoveOutcome::ExitedUnmoved), "{outcome:?}");
    assert_eq!(block_probe::take(), [Some(Duration::from_millis(1))]);
}
