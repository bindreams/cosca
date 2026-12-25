//! macOS's half of the reset's tests: what they do by macOS's own calls.

use std::ffi::{c_void, OsStr, OsString};
use std::os::fd::{AsRawFd as _, IntoRawFd as _, RawFd};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};
use std::sync::mpsc;

use super::super::platform::{accept_until, errno, LAST_SIGNAL};
use super::super::test_support::{reset, start_with};
use super::super::SpawnError;
use super::{block, change_mask, set_action, set_action_with, RAISE_FAILED};
use crate::child::spawn::spawn_lock;
use crate::os_process::fork::Fork;
use crate::os_process::macos::fork::{fork_libc, CloneKind, NewChild};
use crate::test_child::fixture_role::FixtureRole;
use crate::test_child::signal_state::{bit, signal_mask, state, thread_mask};
use crate::test_own_process::{own_process, test_path};
use crate::test_support::{exit_status, terminating_signal, tool};

/// Every way the core forks a child.
pub(super) const KINDS: &[CloneKind] = &[CloneKind::Plain];

/// A program that does nothing and exits 0.
pub(super) const TRUE: &str = "/usr/bin/true";

/// Raises `signal` in the calling process, which is the child of a fork and has one thread. The signal is posted before
/// the call returns; a refused one ends the child with [`RAISE_FAILED`].
pub(super) fn raise(signal: libc::c_int) {
    // SAFETY: async-signal-safe system calls.
    unsafe {
        if libc::kill(libc::getpid(), signal) != 0 {
            libc::_exit(RAISE_FAILED);
        }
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

#[track_caller]
fn assert_passes(mut role: std::process::Command) {
    let status = crate::test_spawn::status(&mut role).expect("run the role");
    assert!(status.success(), "the role failed, as it says above: {status:?}");
}

/// A signal that only the calling thread accepts, sent to this process by another while the spawn has every signal
/// blocked there, has been handled when the spawn returns.
///
/// Mutants: no companion; the companion starts after the block, whose mask it inherits (the kernel gives the signal to
/// the main thread, for good).
#[skuld::test]
fn a_signal_that_only_the_calling_thread_accepts_is_handled_during_a_spawn() {
    assert_passes(BESIDE_MAIN.command(&[]));
}

/// The same signal in a process with one thread is handled on that thread.
///
/// Mutant: the main thread gets a companion too.
#[skuld::test]
fn a_signal_sent_while_the_only_thread_spawns_is_handled_on_it() {
    assert_passes(ON_MAIN.command(&[]));
}

/// A signal that the companion was given before it ends is handled there, and it ends with every signal blocked, so
/// that it is given no other. Its life is run on the test's own thread, which `pthread_kill` gives the signal while it
/// is blocked.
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

// A storm of signals =====

/// A process whose main thread blocks `SIGUSR1` and whose one other thread, of the kind the argument names, accepts it
/// and spawns while another process sends it without a pause.
pub(crate) const STORM: FixtureRole = FixtureRole::new("--cosca-spawn-in-a-storm-of-signals", |args: &[OsString]| {
    block(libc::SIGUSR1);
    let passed = match args {
        [caller] if caller == PLAIN_THREAD => std::thread::spawn(spawn_in_a_storm).join().is_ok(),
        [caller] if caller == DISPATCH_WORKER => on_a_dispatch_worker(spawn_in_a_storm),
        _ => panic!("the storm takes the kind of its calling thread: {args:?}"),
    };
    let left = signal_mask(&state(), "SigPnd:") & bit(libc::SIGUSR1);
    assert_eq!(left, 0, "a signal went to the main thread, which never accepts it");
    std::process::exit(i32::from(!passed))
});

/// [`STORM`]'s argument for a thread of std's.
const PLAIN_THREAD: &str = "plain-thread";
/// [`STORM`]'s argument for a worker of Grand Central Dispatch.
const DISPATCH_WORKER: &str = "dispatch-worker";

/// The spawns of one storm. A mutant of its tests fails only if a signal comes at one moment of a spawn, which a single
/// spawn may not meet.
const STORM_SPAWNS: usize = 1000;

/// How many runs of [`count_and_answer`] have begun, and how many have ended.
static ENTERED: AtomicUsize = AtomicUsize::new(0);
static LEFT: AtomicUsize = AtomicUsize::new(0);
/// The write end [`answer`] writes to.
static ANSWERS: AtomicI32 = AtomicI32::new(-1);
/// Whether a run of [`count_and_answer`] left its answer to the next [`answer_then_fork`].
static OWED: AtomicBool = AtomicBool::new(false);

/// Lets the sender send the next signal.
fn answer() {
    // SAFETY: a one-byte `write` of a static.
    unsafe { libc::write(ANSWERS.load(Ordering::Relaxed), b"a".as_ptr().cast(), 1) };
}

/// Whether the calling thread has used less than half of its stack.
fn has_stack_left() -> bool {
    let here = 0u8;
    // SAFETY: plain calls about the calling thread. For a thread other than the main one, which never accepts the
    // storm's signal, both only read what the thread's creation stored, so a handler may make them.
    let (base, size) = unsafe {
        let this = libc::pthread_self();
        (
            libc::pthread_get_stackaddr_np(this),
            libc::pthread_get_stacksize_np(this),
        )
    };
    // The stack grows down from its base.
    base.addr() - (&raw const here).addr() < size / 2
}

/// The storm's handler: it lets the sender send the next signal while it still runs. That signal can interrupt it, and
/// so on, so one deep in the stack leaves the answer to the next spawn.
extern "C" fn count_and_answer(_: libc::c_int) {
    ENTERED.fetch_add(1, Ordering::SeqCst);
    if has_stack_left() {
        // SAFETY: the errno of the thread this interrupts, put back.
        unsafe {
            let interrupted = errno();
            answer();
            *libc::__error() = interrupted;
        }
    } else {
        OWED.store(true, Ordering::SeqCst);
    }
    LEFT.fetch_add(1, Ordering::SeqCst);
}

/// The fork, after the answer a handler has left, if one has. So every spawn meets the storm, while its calling thread
/// blocks the signal.
///
/// # Safety
///
/// As [`ForkFn`](crate::os_process::fork::ForkFn)'s.
unsafe fn answer_then_fork(kind: CloneKind) -> Result<Fork, i32> {
    if OWED.swap(false, Ordering::SeqCst) {
        answer();
    }
    // SAFETY: the caller's contract.
    unsafe { fork_libc(kind) }
}

/// Spawns [`STORM_SPAWNS`] times on this thread, which accepts `SIGUSR1`, in a storm of it. No handler is running when
/// a spawn returns: this thread's have returned, and so have the companion's.
fn spawn_in_a_storm() {
    // `SA_NODEFER`: else the kernel blocks the signal on the thread that handles it, and gives the next one, which no
    // thread accepts then, to the main thread.
    set_action_with(
        libc::SIGUSR1,
        count_and_answer as *const () as libc::sighandler_t,
        libc::SA_RESTART | libc::SA_NODEFER,
    );
    change_mask(libc::SIG_UNBLOCK, libc::SIGUSR1);
    let (sender, sent) = start_sender();
    let spawning = std::panic::catch_unwind(|| {
        for spawn in 0..STORM_SPAWNS {
            let spawned = start_with(reset(CloneKind::Plain), answer_then_fork, &tool(TRUE), &|_| Ok(()))
                .unwrap_or_else(|e| panic!("spawn {spawn} failed: {e:?}"));
            // In this order: a handler that runs between the two reads adds to the second alone.
            let entered = ENTERED.load(Ordering::SeqCst);
            let left = LEFT.load(Ordering::SeqCst);
            assert!(left >= entered, "spawn {spawn} returned while a handler was running");
            assert_eq!(exit_status(&spawned.child), 0);
        }
    });
    // Before this thread ends, after which no thread accepts the signal.
    send(&sender, libc::SIGKILL);
    assert_eq!(
        terminating_signal(&sender),
        Some(libc::SIGKILL),
        "the sender ended early"
    );
    if let Err(panic) = spawning {
        std::panic::resume_unwind(panic);
    }
    let (handled, sent) = (ENTERED.load(Ordering::SeqCst), sent.load(Ordering::SeqCst));
    assert_ne!(handled, 0, "no signal was handled");
    // One more may be handled than counted: the kill can come between a send and its count.
    assert!(handled >= sent, "{sent} signals were sent and {handled} handled");
}

/// Starts a process that sends this one `SIGUSR1`, again after each [`answer`]. Returns it with its count
/// of the signals it has sent.
fn start_sender() -> (NewChild, &'static AtomicUsize) {
    // SAFETY: a new mapping, shared with the child of the fork below and never unmapped. All zeros is a valid count.
    let sent: &'static AtomicUsize = unsafe {
        let page = libc::mmap(
            std::ptr::null_mut(),
            size_of::<AtomicUsize>(),
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED | libc::MAP_ANON,
            -1,
            0,
        );
        assert_ne!(page, libc::MAP_FAILED, "mmap: {}", std::io::Error::last_os_error());
        &*page.cast()
    };
    let (read, write) = std::io::pipe().expect("pipe");
    let (read_fd, write_fd) = (read.as_raw_fd(), write.as_raw_fd());
    // Open for the rest of the process, as `ANSWERS` needs it.
    ANSWERS.store(write.into_raw_fd(), Ordering::Relaxed);
    let _lock = spawn_lock();
    // SAFETY: this thread holds `spawn_lock`, and the child makes async-signal-safe calls only.
    unsafe {
        let storming = libc::getpid();
        match fork_libc(CloneKind::Plain).unwrap_or_else(|errno| panic!("fork the sender: errno {errno}")) {
            Fork::Child => send_for_each_answer(storming, sent, read_fd, write_fd),
            Fork::Parent(sender) => (sender, sent),
        }
    }
}

/// The sender's life, until it is killed or `to` has ended. It counts in `sent`.
///
/// # Safety
///
/// Called only in the child of a fork, with the two ends of the answers' pipe.
unsafe fn send_for_each_answer(to: libc::pid_t, sent: &AtomicUsize, answers: RawFd, write_end: RawFd) -> ! {
    let mut answer = 0u8;
    // SAFETY: async-signal-safe calls on descriptors this child owns, and a one-byte read into a valid buffer.
    unsafe {
        // So that the end of `to` ends the read.
        libc::close(write_end);
        while libc::kill(to, libc::SIGUSR1) == 0 {
            sent.fetch_add(1, Ordering::SeqCst);
            if libc::read(answers, (&raw mut answer).cast(), 1) != 1 {
                break;
            }
        }
        libc::_exit(0)
    }
}

unsafe extern "C" {
    /// libdispatch's, which the libc crate lacks. `identifier` 0 is the queue of default priority; `flags` is 0.
    fn dispatch_get_global_queue(identifier: isize, flags: usize) -> *mut c_void;
    /// libdispatch's: runs `work(context)` on a worker of `queue`.
    fn dispatch_async_f(queue: *mut c_void, context: *mut c_void, work: extern "C" fn(*mut c_void));
}

/// Runs `work` as one work item of a worker of Grand Central Dispatch, and returns whether it did not panic. `work`
/// unblocks the signals it accepts: a worker starts with them blocked.
fn on_a_dispatch_worker(work: fn()) -> bool {
    struct Item {
        work: fn(),
        passed: mpsc::Sender<bool>,
    }
    extern "C" fn run(item: *mut c_void) {
        // SAFETY: the pointer `on_a_dispatch_worker` made of its box, which it gave to this call alone.
        let item = unsafe { Box::from_raw(item.cast::<Item>()) };
        // A panic may not leave an `extern "C"` function.
        let passed = std::panic::catch_unwind(item.work).is_ok();
        item.passed.send(passed).expect("the main thread waits");
    }
    let (passed, answer) = mpsc::channel();
    let item = Box::into_raw(Box::new(Item { work, passed }));
    // SAFETY: a global queue is never released, and `run` takes the box over.
    unsafe { dispatch_async_f(dispatch_get_global_queue(0, 0), item.cast(), run) };
    answer.recv().expect("the work item answers")
}

/// In a storm of a signal that only the calling thread accepts, none is lost, and no handler still runs when a spawn
/// returns.
///
/// Mutants: no companion; the companion ends before the calling thread's mask is restored (for both, a signal goes to
/// the main thread, for good); the companion is not joined (a handler still runs when a spawn returns).
#[skuld::test]
fn no_signal_of_a_storm_is_lost_or_outlives_a_spawn() {
    assert_passes(STORM.command(&[OsStr::new(PLAIN_THREAD)]));
}

/// The same with a worker of Grand Central Dispatch as the calling thread, which the kernel passes over while the
/// companion accepts.
///
/// Mutants: as above.
#[skuld::test]
fn no_signal_of_a_storm_is_lost_or_outlives_a_spawn_of_a_dispatch_worker() {
    assert_passes(STORM.command(&[OsStr::new(DISPATCH_WORKER)]));
}

// A companion that cannot start =====

/// The variable std takes the stack size of a thread from that asks for none, as the companion does.
const STACK_SIZE: &str = "RUST_MIN_STACK";

/// A process in which no thread of std's default stack size can start, and whose one other thread spawns.
pub(crate) const NO_THREADS: FixtureRole = FixtureRole::new("--cosca-spawn-without-threads", |_: &[OsString]| {
    let spawning = std::thread::Builder::new()
        .stack_size(1 << 20)
        .spawn(|| {
            block(libc::SIGUSR1);
            let before = thread_mask();
            let refused = start_with(
                reset(CloneKind::Plain),
                |_| panic!("the spawn forked"),
                &tool(TRUE),
                &|_| Ok(()),
            )
            .err();
            assert!(
                matches!(&refused, Some(SpawnError::Thread(e)) if e.raw_os_error() == Some(libc::EAGAIN)),
                "{refused:?}"
            );
            assert_eq!(thread_mask(), before, "the spawn changed the calling thread's mask");
        })
        .expect("start the spawning thread, whose stack has a size of its own");
    std::process::exit(i32::from(spawning.join().is_err()))
});

/// A spawn whose companion cannot start makes no child, says so, and leaves the calling thread's mask as it was.
///
/// Mutants: the spawn goes on without a companion; the block comes before the companion's start, and is not undone.
#[skuld::test]
fn a_spawn_whose_companion_cannot_start_fails_before_the_fork() {
    let mut role = NO_THREADS.command(&[]);
    // More than the address space, and a multiple of the page size.
    role.env(STACK_SIZE, (1u64 << 60).to_string());
    assert_passes(role);
}
