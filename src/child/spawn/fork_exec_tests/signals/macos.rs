//! macOS's half of the reset's tests: what they do by macOS's own calls.

use std::ffi::OsString;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;

use super::super::platform::{accept_until, LAST_SIGNAL};
use super::super::test_support::{reset, start_with};
use super::{block, change_mask, set_action};
use crate::os_process::fork::Fork;
use crate::os_process::macos::fork::{fork_libc, CloneKind, NewChild};
use crate::test_child::fixture_role::FixtureRole;
use crate::test_child::signal_state::{bit, signal_mask, state, thread_mask};
use crate::test_own_process::{own_process, test_path};
use crate::test_support::{exit_status, tool};

/// Every way the core forks a child.
pub(super) const KINDS: &[CloneKind] = &[CloneKind::Plain];

/// A program that does nothing and exits 0.
pub(super) const TRUE: &str = "/usr/bin/true";

/// Raises `signal` in the calling process, which the child of a fork, with its one thread, may call. The signal is
/// posted before the call returns.
pub(super) fn raise(signal: libc::c_int) {
    // SAFETY: async-signal-safe system calls.
    unsafe {
        libc::kill(libc::getpid(), signal);
    }
}

/// Sends `signal` to `child`, which nothing has reaped.
pub(super) fn send(child: &NewChild, signal: libc::c_int) {
    // SAFETY: a plain system call; the pid is this test's own unreaped child's.
    let sent = unsafe { libc::kill(child.pid, signal) };
    assert_eq!(sent, 0, "kill({signal}): {}", std::io::Error::last_os_error());
}

// A signal sent during the fork =====

/// A process whose main thread blocks `SIGUSR1` and whose one other thread accepts it and spawns. A role, as is
/// [`ON_MAIN`], since the main thread of a test process is the runner's.
pub(crate) const BESIDE_MAIN: FixtureRole =
    FixtureRole::new("--cosca-spawn-beside-a-blocking-main-thread", |_: &[OsString]| {
        block(libc::SIGUSR1);
        // A panic has been printed when the join returns.
        let passed = std::thread::spawn(|| _ = spawn_while_signalled()).join().is_ok();
        std::process::exit(i32::from(!passed))
    });

/// A process whose main thread is its only one, accepts `SIGUSR1` and spawns.
pub(crate) const ON_MAIN: FixtureRole = FixtureRole::new("--cosca-spawn-on-the-only-thread", |_: &[OsString]| {
    let handled_on = spawn_while_signalled();
    // SAFETY: reads a register of the calling thread.
    let main = unsafe { libc::pthread_self() };
    assert_eq!(handled_on, main, "the handler ran on another thread than the main one");
    std::process::exit(0)
});

/// The thread [`note_thread`] ran on last, or 0.
static HANDLED_ON: AtomicUsize = AtomicUsize::new(0);

extern "C" fn note_thread(_: libc::c_int) {
    // SAFETY: reads a register of the calling thread.
    HANDLED_ON.store(unsafe { libc::pthread_self() }, Ordering::Relaxed);
}

/// The fork, after another process has sent this one `SIGUSR1`: during the spawn's block.
///
/// # Safety
///
/// As [`ForkFn`](crate::os_process::fork::ForkFn)'s.
unsafe fn signalled_then_fork(kind: CloneKind) -> Result<Fork, i32> {
    // SAFETY: the caller's contract; the sender makes async-signal-safe calls only.
    unsafe {
        let this = libc::getpid();
        match fork_libc(CloneKind::Plain)? {
            Fork::Child => libc::_exit(i32::from(libc::kill(this, libc::SIGUSR1) != 0)),
            Fork::Parent(sender) => assert_eq!(exit_status(&sender), 0, "the other process sent no signal"),
        }
        fork_libc(kind)
    }
}

/// Spawns on this thread, which accepts `SIGUSR1`, while another process sends it. Returns the thread its handler had
/// run on when the spawn returned.
fn spawn_while_signalled() -> libc::pthread_t {
    set_action(libc::SIGUSR1, note_thread as *const () as libc::sighandler_t);
    change_mask(libc::SIG_UNBLOCK, libc::SIGUSR1);
    let spawned = start_with(reset(CloneKind::Plain), signalled_then_fork, &tool(TRUE), &|_| Ok(()))
        .unwrap_or_else(|e| panic!("the spawn failed: {e:?}"));
    let handled_on = HANDLED_ON.load(Ordering::Relaxed);
    assert_eq!(exit_status(&spawned.child), 0);
    assert_ne!(handled_on, 0, "the signal had not been handled when the spawn returned");
    handled_on
}

/// Runs `role`, which must pass.
#[track_caller]
fn assert_passes(role: &FixtureRole) {
    let status = crate::test_spawn::status(&mut role.command(&[])).expect("run the role");
    assert!(status.success(), "the role failed, as it says above: {status:?}");
}

/// A signal that only the calling thread accepts, sent to this process by another while the spawn has every signal
/// blocked there, has been handled when the spawn returns.
///
/// Mutants: no companion; the companion starts after the block, whose mask it inherits (the kernel gives the signal to
/// the main thread, for good).
#[skuld::test]
fn a_signal_that_only_the_calling_thread_accepts_is_handled_during_a_spawn() {
    assert_passes(&BESIDE_MAIN);
}

/// The same signal in a process with one thread is handled on that thread.
///
/// Mutant: the main thread gets a companion too.
#[skuld::test]
fn a_signal_sent_while_the_only_thread_spawns_is_handled_on_it() {
    assert_passes(&ON_MAIN);
}

/// A signal that the companion was given before it ends is handled there, and it ends with every signal blocked, so that
/// it is given no other. Its life is run on the test's own thread, which `pthread_kill` gives the signal while it is
/// blocked.
///
/// Mutant: the companion ends without looking for a signal.
#[skuld::test]
fn the_companion_handles_a_signal_it_was_given_before_it_ends() {
    let Some(_done) = own_process(
        test_path!(the_companion_handles_a_signal_it_was_given_before_it_ends),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    set_action(libc::SIGUSR1, note_thread as *const () as libc::sighandler_t);
    block(libc::SIGUSR1);
    // SAFETY: reads a register of the calling thread.
    let this = unsafe { libc::pthread_self() };
    // SAFETY: the calling thread is alive.
    assert_eq!(unsafe { libc::pthread_kill(this, libc::SIGUSR1) }, 0, "pthread_kill");
    let pending = || signal_mask(&state(), "SigPnd:");
    assert_ne!(pending() & bit(libc::SIGUSR1), 0, "the test needs the signal pending");
    let (until, ended) = mpsc::channel();
    drop(until);
    // SAFETY: an all-zero set is valid: the mask that accepts every signal.
    let accepts_every = unsafe { std::mem::zeroed() };

    accept_until(ended, accepts_every);

    assert_eq!(HANDLED_ON.load(Ordering::Relaxed), this, "the signal was not handled");
    assert_eq!(pending(), 0, "a signal is still pending");
    // No thread can block these two.
    let unblockable = bit(libc::SIGKILL) | bit(libc::SIGSTOP);
    let every: u64 = (1..=LAST_SIGNAL).map(bit).sum();
    assert_eq!(
        thread_mask(),
        every & !unblockable,
        "the companion ends while it accepts a signal"
    );
}
