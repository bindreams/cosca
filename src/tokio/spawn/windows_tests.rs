//! A start on the caller's pseudoconsole whose future is dropped: taken back, or waited for.

use super::{withdrawable, State};

use std::cell::Cell;
use std::future::Future as _;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::channel;
use std::sync::Arc;
use std::task::{Context, Waker};
use std::time::Duration;

use crate::child::spawn::fault::{self, SpawnPoint};
use crate::error::Error;
use crate::identity::{Liveness, Resolved};
use crate::test_child::pseudoconsole::Pseudoconsole;
use crate::test_child::{command, tokio_command, Console, BLOCKER_ARGV};
use crate::tokio::spawn::on_pool;
use crate::tokio::test_runtime::{drop_unread, single_thread_pool_runtime, Unread};
use crate::wait::block_probe;

const WHAT: &str = "the start under test";

/// A command on a pseudoconsole that no test opened: never spawn it.
fn on_a_pseudoconsole() -> crate::Command {
    let mut cmd = command(Console::Asked);
    // SAFETY: the command is never spawned.
    unsafe { cmd.pseudoconsole(std::ptr::without_provenance_mut(0x1129)) };
    cmd
}

/// A start whose future is dropped while it is queued never runs, and the drop does not wait.
///
/// Mutant: the job runs a start that was taken back.
#[skuld::test]
fn a_start_dropped_while_it_is_queued_never_runs() {
    let ran = Arc::new(AtomicBool::new(false));
    let mut cmd = on_a_pseudoconsole();
    let _no_wait = block_probe::on_condvar_block(|| panic!("the drop of a queued start waits"));
    drop_unread(Unread::BeforeTheTask, || {
        let ran = Arc::clone(&ran);
        on_pool(&mut cmd, WHAT, move |_| {
            ran.store(true, Ordering::SeqCst);
            Ok::<(), Error>(())
        })
    });
    assert!(
        !ran.load(Ordering::SeqCst),
        "the start ran after its future was dropped"
    );
}

/// The drop of a future whose start runs returns once the start has ended, and warns once past its threshold.
/// The start is released from the wait that follows the warn.
///
/// Mutants: the drop does not wait; it does not warn.
#[skuld::test]
fn a_start_dropped_while_it_runs_has_ended_when_the_drop_returns() {
    crate::log_capture::install();
    let mark = crate::log_capture::mark();
    let _warn = crate::tokio::child::fault::warn_slow_teardowns_after(Duration::ZERO);
    let rt = single_thread_pool_runtime();
    let (starting, started) = channel();
    let (release, held) = channel::<()>();
    let ended = Arc::new(AtomicBool::new(false));
    let waited = Rc::new(Cell::new(false));
    let mut cmd = on_a_pseudoconsole();
    rt.block_on(async {
        let mut start = Box::pin(on_pool(&mut cmd, WHAT, {
            let ended = Arc::clone(&ended);
            move |_| {
                starting.send(()).expect("the test waits for the start");
                _ = held.recv();
                ended.store(true, Ordering::SeqCst);
                Ok::<(), Error>(())
            }
        }));
        assert!(start
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending());
        started.recv().expect("the start runs");
        // A failed assertion drops the hook, and with it the sender, which releases the start too.
        let _release = block_probe::on_each_block({
            let waited = Rc::clone(&waited);
            move |block| {
                if block.armed.is_none() {
                    waited.set(true);
                    _ = release.send(());
                }
            }
        });
        drop(start);
        assert!(waited.get(), "the drop did not wait for the start");
        assert!(ended.load(Ordering::SeqCst), "the drop returned before the start ended");
    });
    let warns = crate::log_capture::warns_since(mark, "pseudoconsole");
    assert!(matches!(&warns[..], [warn] if warn.contains(WHAT)), "{warns:?}");
}

/// A start that panics has ended, so the drop of its future does not wait for ever.
///
/// Mutant: only a start that returned has ended.
#[skuld::test]
fn a_start_that_panics_has_ended() {
    let mut cmd = on_a_pseudoconsole();
    let (future, run) = withdrawable(&cmd, WHAT, |_| -> () { panic!("the start panics") });
    let future = future.expect("the command names a pseudoconsole");
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(&mut cmd))).expect_err("the start's panic");
    let state = *future.start.state();
    // Its drop would wait for ever for a start that has not ended.
    std::mem::forget(future);
    assert_eq!(state, State::Ended);
}

/// The drop returns although this thread, the runtime's only one, is the one that would read the pseudoconsole's
/// output, and the pseudoconsole can be closed at once. The child is suspended: one that ran while its console
/// closed could show an error dialog.
///
/// Mutant: the drop does not wait (caught for certain only by
/// [`a_start_dropped_while_it_runs_has_ended_when_the_drop_returns`]).
#[skuld::test]
fn a_pseudoconsole_can_be_closed_once_the_future_of_a_running_start_is_dropped() {
    let rt = single_thread_pool_runtime();
    let (tx, ran) = channel();
    let mut cmd = tokio_command(Console::Asked);
    cmd.args(BLOCKER_ARGV.iter().copied());
    let child = rt.block_on(async {
        // `read` is dropped before `console`, whose close waits for the output's reader: a failed assertion does not
        // hang there.
        let (gate, reading) = channel();
        let console = Pseudoconsole::open_unread_until(reading);
        let read = gate;
        // SAFETY: the one future that starts a child is dropped before `console` closes.
        unsafe { cmd.pseudoconsole(console.raw()) };
        let mut start = Box::pin(cmd.spawn_suspended());
        // The first poll hands the probe to the start, so `ran` ends with the start.
        let probe = fault::install_ran(tx);
        assert!(start
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending());
        drop(probe);
        let created = ran.recv().expect("the start creates its child");
        drop(start);
        assert!(
            ran.try_iter().any(|at| at.point == SpawnPoint::BeforeAttach),
            "the drop returned before the start's last step"
        );
        read.send(()).expect("read the output");
        drop(console);
        created.id
    });
    // Waits for the pool, which drops the child.
    drop(rt);
    let Resolved::Found(child) = child else {
        panic!("the child was not identified: {child:?}")
    };
    assert_eq!(child.is_alive(), Liveness::Dead, "the child nobody took is killed");
}
