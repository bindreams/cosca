//! A signal that arrives in the child of a Linux start before its `execve`. The actions are the process's,
//! so each test runs in its own process.

use rustix::process::{waitid, WaitId, WaitIdOptions};

use super::fork_spawn_tests::{program_of, start_held_of, start_of};
use super::platform::Started;
use super::DIED_BEFORE_EXEC;
use crate::child::spawn::fork_exec::fork_exec_tests::signals::{
    catch, fork_raising, ran_in_a_child, set_action, taken,
};
use crate::child::spawn::fork_exec::fork_exec_tests::{signal_mask, STATUS_DUMP_SCRIPT};
use crate::child::spawn::hold::hold_tests::{require_syscall_readable, POLLS};
use crate::child::spawn::program::Program;
use crate::containment::cgroup::test_support::prepared;
use crate::os_process::linux::fork::{fork_with_pidfd, ForkFn};
use crate::test_own_process::{own_process, test_path};
use crate::test_support::blocked_in;

/// Each stop signal a process can catch, with the clone whose child raises it before the reset.
const RAISED_STOPS: [(libc::c_int, ForkFn); 3] = [
    (libc::SIGTSTP, fork_raising::<{ libc::SIGTSTP }>),
    (libc::SIGTTIN, fork_raising::<{ libc::SIGTTIN }>),
    (libc::SIGTTOU, fork_raising::<{ libc::SIGTTOU }>),
];

/// Waits until a child of this process has stopped or ended, and continues one that stopped. Returns
/// whether it stopped. Reaps nothing, and needs a child nobody has reaped.
fn continue_a_stopped_child() -> bool {
    loop {
        // SAFETY: an all-zero `siginfo_t` is valid, and is the out-parameter of a `waitid` that consumes nothing.
        let (waited, info) = unsafe {
            let mut info: libc::siginfo_t = std::mem::zeroed();
            let options = libc::WSTOPPED | libc::WEXITED | libc::WNOWAIT;
            (libc::waitid(libc::P_ALL, 0, &mut info, options), info)
        };
        if waited != 0 {
            let e = std::io::Error::last_os_error();
            assert_eq!(e.raw_os_error(), Some(libc::EINTR), "waitid: {e}");
            continue;
        }
        if info.si_code != libc::CLD_STOPPED {
            return false;
        }
        // SAFETY: the child is stopped, so nothing has reaped it and the pid is its own.
        assert_eq!(unsafe { libc::kill(info.si_pid(), libc::SIGCONT) }, 0, "SIGCONT");
        return true;
    }
}

/// Runs `start`, which spawns a child and waits for its program's end, and returns whether the child stopped
/// on the way. A stopped child may block the thread that spawns it, so another thread looks, and continues it.
fn stops_a_child(start: impl FnOnce()) -> bool {
    // The kernel discards a stop signal in an orphaned process group. A group of this process's own is not
    // one: its parent is in another group of the same session.
    nix::unistd::setpgid(nix::unistd::Pid::from_raw(0), nix::unistd::Pid::from_raw(0)).expect("lead a process group");
    // Lives until `start` is done, so the look always has a child to wait for, and always ends.
    let mut cat = std::process::Command::new("/bin/cat");
    cat.stdin(std::process::Stdio::piped());
    let mut cat = crate::test_spawn::spawn(&mut cat).expect("spawn cat");
    let stdin = cat.stdin.take().expect("cat's stdin");
    let stopped = std::thread::scope(|scope| {
        let looking = scope.spawn(continue_a_stopped_child);
        // Moved in, so that a panic of `start` ends the look too, which the scope joins.
        let stdin = stdin;
        start();
        drop(stdin);
        looking.join().expect("the look")
    });
    assert!(cat.wait().expect("wait for cat").success());
    stopped
}

/// Waits for the end of `started`'s child: its exit status, `None` if a signal ended it.
fn exit_status(started: &Started) -> Option<i32> {
    let pidfd = started.owned.pidfd().expect("a spawned child has a pidfd");
    waitid(WaitId::PidFd(pidfd), WaitIdOptions::EXITED)
        .expect("waitid on the pidfd")
        .expect("a blocking wait returns a status")
        .exit_status()
}

/// What this process does with a stop signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ours {
    Caught,
    Default,
}

/// Each stop signal, with this process's action for it `ours` and raised in the child before the reset, stops
/// the child or not, as `stops` says, and runs no handler of this process in it. Either way the program runs
/// (a stopped child is continued), with the signal at its default. `run` starts the program through the clone
/// it is given, and returns it running.
fn assert_a_stop_signal_before_the_reset(ours: Ours, stops: bool, run: impl Fn(ForkFn, &Program) -> Started) {
    for (signal, fork) in RAISED_STOPS {
        let caught = catch(signal);
        if ours == Ours::Default {
            set_action(signal, libc::SIG_DFL);
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let out = dir.path().join("status");
        let script = format!("{STATUS_DUMP_SCRIPT} > \"$1\"");
        let program = program_of("/bin/sh", &["sh", "-c", &script, "sh", out.to_str().expect("UTF-8")]);

        let stopped = stops_a_child(|| assert_eq!(exit_status(&run(fork, &program)), Some(0)));

        let did = if stopped { "stopped" } else { "did not stop" };
        assert_eq!(stopped, stops, "signal {signal} {did} the child before its exec");
        assert!(
            !ran_in_a_child(&caught),
            "signal {signal}: the child ran this process's handler"
        );
        let dump = std::fs::read_to_string(&out).expect("the program's status");
        for field in ["SigIgn:", "SigCgt:", "SigPnd:", "ShdPnd:"] {
            assert_eq!(
                signal_mask(&dump, field) & (1 << (signal - 1)),
                0,
                "signal {signal}, {field} {dump}"
            );
        }
    }
}

/// Starts `program` held through `fork`, and releases it.
fn start_held_and_release(fork: ForkFn, program: &Program) -> Started {
    let (started, hold) =
        start_held_of(fork, program).unwrap_or_else(|failure| panic!("the held spawn failed: {failure:?}"));
    hold.release().expect("the release");
    started
}

/// Starts `program` as an ordinary spawn does, through `fork`.
fn start_ordinary(fork: ForkFn, program: &Program) -> Started {
    start_of(fork, program, &mut prepared(None, None)).unwrap_or_else(|failure| panic!("the spawn failed: {failure:?}"))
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
    assert_a_stop_signal_before_the_reset(Ours::Caught, false, start_held_and_release);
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
    assert_a_stop_signal_before_the_reset(Ours::Default, true, start_held_and_release);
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
            exited = exit_status(&started);
        });
        assert!(!stopped, "signal {signal} stopped the held child");
        assert_eq!(exited, Some(0), "signal {signal}: the program did not run");
        assert!(
            !ran_in_a_child(&caught),
            "signal {signal}: the child ran this process's handler"
        );
    }
}

/// A stop signal this process catches does not stop an ordinary spawn's child, which would block the spawn, and
/// every other one of this process, until something continues it.
///
/// Mutants: the reset gives a caught stop signal `SIG_DFL`; the ordinary spawn keeps this process's handlers.
#[skuld::test]
fn a_caught_stop_signal_does_not_stop_an_ordinary_spawn() {
    let Some(_done) = own_process(
        test_path!(a_caught_stop_signal_does_not_stop_an_ordinary_spawn),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    assert_a_stop_signal_before_the_reset(Ours::Caught, false, start_ordinary);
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
    assert_a_stop_signal_before_the_reset(Ours::Default, false, start_ordinary);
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

    let spawned = start_of(
        fork_raising::<{ libc::SIGTERM }>,
        &program_of("/bin/true", &["true"]),
        &mut prepared(None, None),
    );

    assert!(!ran_in_a_child(&caught), "the child ran this process's handler");
    let (cause, _fate) = match spawned {
        Ok(started) => panic!("the spawn succeeded: pid {}", started.pid),
        Err(failure) => failure.expect_not_started_with_child(),
    };
    let said = crate::error::Report(&cause).to_string();
    assert!(said.contains(DIED_BEFORE_EXEC), "{said}");
}
