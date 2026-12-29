//! A signal that arrives in the child of a start before its exec. The actions are the process's, so each test runs
//! in its own process.

#[cfg(target_os = "linux")]
use super::fork_spawn_tests::start_ordinary;
#[cfg(target_os = "macos")]
use super::macos_tests::start_ordinary;
use super::platform::Started;
use crate::child::spawn::fork_exec::signal_tests::{catch, fork_raising, ran_in_a_child, set_action};
use crate::child::spawn::in_child::exit_code;
use crate::child::spawn::program::Program;
use crate::os_process::fork::ForkFn;
use crate::test_child::signal_state::{self, bit, signal_mask};
use crate::test_own_process::{own_process, test_path};

#[cfg(target_os = "linux")]
#[path = "signal_tests/linux.rs"]
mod linux;
#[cfg(target_os = "macos")]
#[path = "signal_tests/macos.rs"]
mod macos;

/// Each stop signal a process can catch, with the clone whose child raises it before the reset.
const RAISED_STOPS: [(libc::c_int, ForkFn); 3] = [
    (libc::SIGTSTP, fork_raising::<{ libc::SIGTSTP }>),
    (libc::SIGTTIN, fork_raising::<{ libc::SIGTTIN }>),
    (libc::SIGTTOU, fork_raising::<{ libc::SIGTTOU }>),
];

/// Leaves `signal` at its default in this process. The pipe is one no handler writes to.
fn at_its_default(signal: libc::c_int) -> std::io::PipeReader {
    let caught = catch(signal);
    set_action(signal, libc::SIG_DFL);
    caught
}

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

/// Each stop signal, with the action `prepare` gives it in this process (it returns the read end of [`catch`]) and
/// raised in the child before the reset, stops the child or not, as `stops` says, and runs no handler of this process
/// in it. Either way the program runs (a stopped child is continued), with the signal at its default. `run` starts
/// the program through the clone it is given, and returns it running.
fn assert_a_stop_signal_before_the_reset(
    prepare: fn(libc::c_int) -> std::io::PipeReader,
    stops: bool,
    run: impl Fn(ForkFn, &Program) -> Started,
) {
    for (signal, fork) in RAISED_STOPS {
        let caught = prepare(signal);
        let dir = tempfile::tempdir().expect("tempdir");
        let out = dir.path().join("state");
        let program = signal_state::program(&out);

        let stopped = stops_a_child(|| assert_eq!(exit_code(&run(fork, &program)), Some(0)));

        let did = if stopped { "stopped" } else { "did not stop" };
        assert_eq!(stopped, stops, "signal {signal} {did} the child before its exec");
        assert!(
            !ran_in_a_child(&caught),
            "signal {signal}: the child ran this process's handler"
        );
        let state = std::fs::read_to_string(&out).expect("the program's signal state");
        for field in ["SigIgn:", "SigCgt:", "SigPnd:", "ShdPnd:"] {
            assert_eq!(
                signal_mask(&state, field) & bit(signal),
                0,
                "signal {signal}, {field} {state}"
            );
        }
    }
}

/// A stop signal this process catches does not stop an ordinary spawn's child, which would block the spawn, on Linux
/// with every other one of this process, until something continues it.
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
    assert_a_stop_signal_before_the_reset(catch, false, |fork, program| {
        start_ordinary(fork, program).unwrap_or_else(|failure| panic!("the spawn failed: {failure:?}"))
    });
}
