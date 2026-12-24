//! The tests of a held child, and of what a vfork clone alone does with a signal.

use super::super::fork_spawn_tests::{program_of, start_held_of, start_ordinary};
use super::super::DIED_BEFORE_EXEC;
use super::{assert_a_stop_signal_before_the_reset, stops_a_child, RAISED_STOPS};
use crate::child::spawn::fork_exec::signal_tests::platform::taken;
use crate::child::spawn::fork_exec::signal_tests::{catch, fork_raising, ran_in_a_child, set_action};
use crate::child::spawn::fork_spawn::Started;
use crate::child::spawn::hold::hold_tests::{require_syscall_readable, POLLS};
use crate::child::spawn::in_child::exit_code;
use crate::child::spawn::program::Program;
use crate::os_process::linux::fork::{fork_with_pidfd, ForkFn};
use crate::test_own_process::{own_process, test_path};
use crate::test_support::blocked_in;

/// Leaves `signal` at its default in this process. The pipe is one no handler writes to.
fn at_its_default(signal: libc::c_int) -> std::io::PipeReader {
    let caught = catch(signal);
    set_action(signal, libc::SIG_DFL);
    caught
}

/// Starts `program` held through `fork`, and releases it.
fn start_held_and_release(fork: ForkFn, program: &Program) -> Started {
    let (started, hold) =
        start_held_of(fork, program).unwrap_or_else(|failure| panic!("the held spawn failed: {failure:?}"));
    hold.release().expect("the release");
    started
}

/// A stop signal this process catches does not stop a held child: the spawn returns it held, and its program
/// runs once released.
///
/// Mutant: the reset gives a caught stop signal `SIG_DFL`.
#[skuld::test]
fn a_caught_stop_signal_does_not_stop_a_held_child() {
    let Some(_done) = own_process(
        test_path!(a_caught_stop_signal_does_not_stop_a_held_child),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    assert_a_stop_signal_before_the_reset(catch, false, start_held_and_release);
}

/// A stop signal at its default stops a held child, as it would the program: a Ctrl-Z stops it with this
/// process. Once it is continued, the spawn returns it held, and its program runs.
///
/// Mutant: a stop signal at its default gets the child's own handler in a plain clone too.
#[skuld::test]
fn a_stop_signal_at_its_default_stops_a_held_child_until_it_is_continued() {
    let Some(_done) = own_process(
        test_path!(a_stop_signal_at_its_default_stops_a_held_child_until_it_is_continued),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    assert_a_stop_signal_before_the_reset(at_its_default, true, start_held_and_release);
}

/// A stop signal this process catches, sent to a child that waits in the hold, neither stops it nor ends the
/// hold, nor runs this process's handler in it: its program runs once released.
///
/// Mutant: the hold does not go on after an interrupted `poll`.
#[skuld::test]
fn a_caught_stop_signal_sent_to_a_child_in_the_hold_leaves_it_held() {
    let Some(_done) = own_process(
        test_path!(a_caught_stop_signal_sent_to_a_child_in_the_hold_leaves_it_held),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    require_syscall_readable();
    for (signal, _) in RAISED_STOPS {
        let caught = catch(signal);
        let mut exited = None;
        let stopped = stops_a_child(|| {
            let (started, hold) = start_held_of(fork_with_pidfd, &program_of("/bin/true", &["true"]))
                .unwrap_or_else(|failure| panic!("the held spawn failed: {failure:?}"));
            let pid = started.pid as libc::pid_t;
            // The signal must find the hold's `poll` under way, or there is nothing for it to interrupt.
            while !blocked_in(&format!("/proc/{pid}"), POLLS).expect("read the child's syscall") {
                std::thread::yield_now();
            }
            let pidfd = started.owned.pidfd().expect("a spawned child has a pidfd");
            crate::identity::pidfd_send_signal(pidfd, signal, 0).expect("send the signal");
            taken(pid, signal, POLLS);
            hold.release().expect("the release");
            exited = exit_code(&started);
        });
        assert!(!stopped, "signal {signal} stopped the held child");
        assert_eq!(exited, Some(0), "signal {signal}: the program did not run");
        assert!(
            !ran_in_a_child(&caught),
            "signal {signal}: the child ran this process's handler"
        );
    }
}

/// A stop signal at its default does not stop an ordinary spawn's child either: a stopped child would block
/// the spawn, and with it this process's own stop.
///
/// Mutant: the reset leaves a stop signal at `SIG_DFL` in a vfork clone.
#[skuld::test]
fn a_stop_signal_at_its_default_does_not_stop_an_ordinary_spawn() {
    let Some(_done) = own_process(
        test_path!(a_stop_signal_at_its_default_does_not_stop_an_ordinary_spawn),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    assert_a_stop_signal_before_the_reset(at_its_default, false, |fork, program| {
        start_ordinary(fork, program).unwrap_or_else(|failure| panic!("the spawn failed: {failure:?}"))
    });
}

/// A terminating signal this process catches, raised in an ordinary spawn's child before the program starts, ends
/// the child as it would the program, and runs no handler of this process: the spawn is the error that says the
/// program never ran.
///
/// Mutant: the ordinary spawn keeps this process's handlers (the child runs the handler, then the program).
#[skuld::test]
fn a_caught_terminating_signal_ends_an_ordinary_spawns_child_unrun() {
    let Some(_done) = own_process(
        test_path!(a_caught_terminating_signal_ends_an_ordinary_spawns_child_unrun),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let caught = catch(libc::SIGTERM);

    let spawned = start_ordinary(fork_raising::<{ libc::SIGTERM }>, &program_of("/bin/true", &["true"]));

    assert!(!ran_in_a_child(&caught), "the child ran this process's handler");
    let (cause, _fate) = match spawned {
        Ok(started) => panic!("the spawn succeeded: pid {}", started.pid),
        Err(failure) => failure.expect_not_started_with_child(),
    };
    let said = crate::error::Report(&cause).to_string();
    assert!(said.contains(DIED_BEFORE_EXEC), "{said}");
}
