//! The reset of [`Handlers::Reset`](super::Handlers::Reset). Handlers and dispositions are the
//! process's, so each test that sets one runs in its own process.

use std::os::fd::{IntoRawFd, OwnedFd};
use std::sync::atomic::{AtomicI32, Ordering};

use super::test_support::{held_until_released, nonblocking_pipe, reset, start_with, started_with, state_of_program};
use super::SpawnError;
use crate::os_process::fork::{fails_with, CloneKind, Fork, ForkFn};
use crate::test_child::signal_state::{bit, signal_mask, thread_mask};
use crate::test_own_process::{own_process, test_path};
use crate::test_support::fork_holder::platform_fork;
use crate::test_support::{exit_status, terminating_signal, tool};

#[cfg_attr(target_os = "linux", path = "signals/linux.rs")]
#[cfg_attr(target_os = "macos", path = "signals/macos.rs")]
pub(crate) mod platform;

use platform::{raise, send, KINDS, TRUE};

/// The write end [`write_own_pid`] writes to.
static CAUGHT: AtomicI32 = AtomicI32::new(-1);

/// This process's handler: the pid of the process it runs in, to [`CAUGHT`], so that a run of it in a
/// child shows in the pipe apart from a run in this process.
extern "C" fn write_own_pid(_: libc::c_int) {
    // SAFETY: `getpid`, uncached (so right in a raw-cloned child), and a `write` of a local, both async-signal-safe.
    unsafe {
        let pid = libc::getpid();
        libc::write(CAUGHT.load(Ordering::Relaxed), (&raw const pid).cast(), 4);
    }
}

/// Catches `signal` in this process with [`write_own_pid`], set by libc, and returns the read end, not
/// blocking, of the pipe it writes to. The write end stays open for the rest of the process.
pub(crate) fn catch(signal: libc::c_int) -> std::io::PipeReader {
    let (read, write) = nonblocking_pipe();
    CAUGHT.store(OwnedFd::from(write).into_raw_fd(), Ordering::Relaxed);
    set_action(signal, write_own_pid as *const () as libc::sighandler_t);
    read
}

/// Sets `signal`'s action in this process to `handler` (a function, `SIG_DFL` or `SIG_IGN`), by libc.
pub(crate) fn set_action(signal: libc::c_int, handler: libc::sighandler_t) {
    set_action_with(signal, handler, libc::SA_RESTART);
}

/// [`set_action`] with the flags `flags`.
fn set_action_with(signal: libc::c_int, handler: libc::sighandler_t, flags: libc::c_int) {
    // SAFETY: an all-zero `sigaction` is valid.
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = handler;
    action.sa_flags = flags;
    // SAFETY: `action` is valid for the call.
    let set = unsafe { libc::sigaction(signal, &action, std::ptr::null_mut()) };
    assert_eq!(set, 0, "sigaction({signal}): {}", std::io::Error::last_os_error());
}

/// Whether this process's handler ran in another process, by the pids it wrote: a run in this process
/// (a `SIGWINCH` from a terminal resize) is not a child's.
pub(crate) fn ran_in_a_child(caught: &std::io::PipeReader) -> bool {
    let own = std::process::id() as i32;
    let mut ran = false;
    loop {
        let mut pid = [0u8; 4];
        match rustix::io::read(caught, &mut pid) {
            Ok(4) => ran |= i32::from_ne_bytes(pid) != own,
            Err(rustix::io::Errno::AGAIN) => return ran,
            Err(rustix::io::Errno::INTR) => {}
            other => panic!("the handler's pipe: {other:?}"),
        }
    }
}

/// Blocks `signal` on this thread.
fn block(signal: libc::c_int) {
    change_mask(libc::SIG_BLOCK, signal);
}

/// Changes this thread's mask by `how` (`SIG_BLOCK` or `SIG_UNBLOCK`) with `signal`.
fn change_mask(how: libc::c_int, signal: libc::c_int) {
    // SAFETY: an all-zero set is valid, and `sigaddset` adds to it.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigaddset(&mut set, signal);
        assert_eq!(libc::pthread_sigmask(how, &set, std::ptr::null_mut()), 0);
    }
}

/// The exit code of a child that could not raise its signal: none that a test expects.
const RAISE_FAILED: i32 = 119;

/// A fork whose child raises `SIGNAL` as it enters the core: a signal that arrives between the fork and the
/// reset.
///
/// # Safety
///
/// As [`ForkFn`]'s.
pub(crate) unsafe fn fork_raising<const SIGNAL: libc::c_int>(kind: CloneKind) -> Result<Fork, i32> {
    // SAFETY: the caller's contract.
    let fork = unsafe { platform_fork(kind) }?;
    if matches!(fork, Fork::Child) {
        raise(SIGNAL);
    }
    Ok(fork)
}

/// Each signal whose default neither ends nor stops a process, with the fork whose child raises it before the
/// reset. Written out, not made from [`NOT_TERMINATING`](crate::signal::NOT_TERMINATING), so that a signal missing
/// there fails.
const RAISED_DEFAULT_IGNORED: &[(libc::c_int, ForkFn)] = &[
    (libc::SIGCHLD, fork_raising::<{ libc::SIGCHLD }>),
    (libc::SIGURG, fork_raising::<{ libc::SIGURG }>),
    (libc::SIGWINCH, fork_raising::<{ libc::SIGWINCH }>),
    (libc::SIGCONT, fork_raising::<{ libc::SIGCONT }>),
    #[cfg(target_os = "macos")]
    (libc::SIGIO, fork_raising::<{ libc::SIGIO }>),
    #[cfg(target_os = "macos")]
    (libc::SIGINFO, fork_raising::<{ libc::SIGINFO }>),
];

/// A terminating signal this process catches, sent to a held child whose handlers were reset, kills it
/// as it would kill the program, and runs no handler of this process.
///
/// Mutant: the reset leaves the handlers (the child runs the handler, then the program once released,
/// and exits 0).
#[skuld::test]
fn a_reset_child_dies_of_a_terminating_signal_this_process_catches() {
    let Some(_done) = own_process(
        test_path!(a_reset_child_dies_of_a_terminating_signal_this_process_catches),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let caught = catch(libc::SIGTERM);
    let (release_read, release_write) = std::io::pipe().unwrap();
    let held = held_until_released(&release_read, &release_write);
    let spawned = started_with(reset(CloneKind::Plain), &tool(TRUE), &|_| held());
    send(&spawned.child, libc::SIGTERM);
    drop(release_write);
    assert_eq!(terminating_signal(&spawned.child), Some(libc::SIGTERM));
    assert!(!ran_in_a_child(&caught), "the child ran this process's handler");
}

/// A signal whose default is to ignore it, caught by this process and pending for the child at the
/// reset (blocked, as the spawning thread blocks it), is still pending for the program: an exec keeps a
/// pending signal, and so does the reset.
///
/// Mutants: the reset sets a caught default-ignored signal to `SIG_DFL`, which discards the pending one; a signal
/// is missing from `NOT_TERMINATING`.
#[skuld::test]
fn a_reset_child_keeps_a_caught_default_ignored_signal_pending_for_the_program() {
    let Some(_done) = own_process(
        test_path!(a_reset_child_keeps_a_caught_default_ignored_signal_pending_for_the_program),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    for &(signal, raising) in RAISED_DEFAULT_IGNORED {
        let _caught = catch(signal);
        block(signal);
        for &kind in KINDS {
            let state = state_of_program(reset(kind), raising);
            for field in ["SigPnd:", "SigBlk:"] {
                assert_ne!(
                    signal_mask(&state, field) & bit(signal),
                    0,
                    "{kind:?}, signal {signal}, {field} {state}"
                );
            }
        }
    }
}

/// A signal whose default is to ignore it, caught by this process and not blocked, that arrives before the reset
/// runs no handler of this process and does not end the child: the program runs.
///
/// Mutant: the reset leaves this process's handler on the signals of `NOT_TERMINATING`.
#[skuld::test]
fn a_caught_default_ignored_signal_raised_before_the_reset_runs_no_handler_of_this_process() {
    let Some(_done) = own_process(
        test_path!(a_caught_default_ignored_signal_raised_before_the_reset_runs_no_handler_of_this_process),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    for &(signal, raising) in RAISED_DEFAULT_IGNORED {
        assert_eq!(
            thread_mask() & bit(signal),
            0,
            "the test needs signal {signal} unblocked"
        );
        let caught = catch(signal);
        for &kind in KINDS {
            let spawned = start_with(reset(kind), raising, &tool(TRUE), &|_| Ok(()))
                .unwrap_or_else(|e| panic!("the spawn of a {kind:?} child failed: {e:?}"));
            assert_eq!(exit_status(&spawned.child), 0, "{kind:?}, signal {signal}");
            assert!(
                !ran_in_a_child(&caught),
                "{kind:?}, signal {signal}: the child ran this process's handler"
            );
        }
    }
}

/// A signal this process ignores stays ignored in the program, as exec leaves it, a stop signal too.
///
/// Mutant: the reset sets ignored signals to `SIG_DFL`.
#[skuld::test]
fn an_ignored_signal_stays_ignored_in_the_program_of_a_reset_child() {
    let Some(_done) = own_process(
        test_path!(an_ignored_signal_stays_ignored_in_the_program_of_a_reset_child),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let ignored = [libc::SIGHUP, libc::SIGTSTP];
    for signal in ignored {
        set_action(signal, libc::SIG_IGN);
    }
    for &kind in KINDS {
        let dump = state_of_program(reset(kind), platform_fork);
        for signal in ignored {
            assert_ne!(
                signal_mask(&dump, "SigIgn:") & bit(signal),
                0,
                "{kind:?}, signal {signal}: {dump}"
            );
        }
    }
}

/// The program of a child whose handlers were reset runs with the spawning thread's mask, not the
/// every-signal mask the parent held across the clone.
///
/// Mutant: the child does not restore the mask (every signal but `SIGKILL` and `SIGSTOP` is blocked).
#[skuld::test]
fn a_reset_childs_program_gets_the_spawning_threads_mask() {
    let Some(_done) = own_process(
        test_path!(a_reset_childs_program_gets_the_spawning_threads_mask),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    block(libc::SIGUSR1);
    let mask = thread_mask();
    for &kind in KINDS {
        let dump = state_of_program(reset(kind), platform_fork);
        assert_eq!(signal_mask(&dump, "SigBlk:"), mask, "{kind:?}: {dump}");
    }
}

/// A spawn whose child resets its handlers leaves the calling thread's mask as it found it.
///
/// Mutant: the parent does not restore the mask after the clone.
#[skuld::test]
fn a_reset_spawn_leaves_the_calling_threads_mask_as_it_was() {
    let before = thread_mask();
    for &kind in KINDS {
        let spawned = started_with(reset(kind), &tool(TRUE), &|_| Ok(()));
        assert_eq!(thread_mask(), before, "{kind:?}");
        assert_eq!(exit_status(&spawned.child), 0, "{kind:?}");
    }
}

/// A reset spawn whose fork fails is the fork's error, and leaves the calling thread's mask as it
/// found it.
///
/// Mutant: the parent does not restore the mask after a failed fork.
#[skuld::test]
fn a_reset_spawn_whose_fork_fails_leaves_the_calling_threads_mask_as_it_was() {
    let before = thread_mask();
    for &kind in KINDS {
        let refused = start_with(reset(kind), |_| fails_with(libc::EAGAIN), &tool(TRUE), &|_| Ok(())).err();
        assert!(
            matches!(refused, Some(SpawnError::Fork(libc::EAGAIN))),
            "{kind:?}: {refused:?}"
        );
        assert_eq!(thread_mask(), before, "{kind:?}");
    }
}

/// A caught signal that this process does not block and that arrives between the clone and the reset
/// waits for the reset: it kills the child as it would kill the program, and runs no handler of this
/// process.
///
/// Mutant: the parent does not block every signal across the clone (the child runs the handler, then
/// the program, and exits 0).
#[skuld::test]
fn a_signal_that_arrives_before_the_reset_acts_after_it() {
    let Some(_done) = own_process(
        test_path!(a_signal_that_arrives_before_the_reset_acts_after_it),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    assert_eq!(
        thread_mask() & bit(libc::SIGTERM),
        0,
        "the test needs SIGTERM unblocked"
    );
    let caught = catch(libc::SIGTERM);
    for &kind in KINDS {
        let raising = fork_raising::<{ libc::SIGTERM }>;
        let spawned = start_with(reset(kind), raising, &tool(TRUE), &|_| Ok(()))
            .unwrap_or_else(|e| panic!("the spawn of a {kind:?} child failed: {e:?}"));
        assert_eq!(terminating_signal(&spawned.child), Some(libc::SIGTERM), "{kind:?}");
        assert!(
            !ran_in_a_child(&caught),
            "{kind:?}: the child ran this process's handler"
        );
    }
}
