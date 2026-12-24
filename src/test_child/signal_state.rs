//! A program that says which signal state its starter left it: the lib's test binary re-run as [`ROLE`] with the path
//! of a file, to which it writes its state as lines of Linux's `/proc/<pid>/status`: `SigPnd:`, `ShdPnd:`,
//! `SigBlk:`, `SigIgn:` and `SigCgt:`, each a hexadecimal mask ([`signal_mask`]).
//!
//! It looks from its main thread, before the runner starts: on macOS a pending signal is a thread's, and an exec
//! leaves it on the one thread there is. Rust's runtime has run by then: it ignores `SIGPIPE` and catches
//! `SIGSEGV` and `SIGBUS`, so for these the state is not the starter's.

use std::ffi::OsString;
use std::path::Path;

use super::fixture_role::FixtureRole;
use crate::child::spawn::program::Program;

pub(crate) const ROLE: FixtureRole = FixtureRole::new("--cosca-signal-state", run);

/// The program that writes its signal state to `out`. Its environment is empty.
pub(crate) fn program(out: &Path) -> Program {
    let mut cmd = crate::Command::new();
    cmd.executable(std::env::current_exe().expect("the test binary's path"))
        .arg("signal-state")
        .args(ROLE.argv(&[out.as_os_str()]));
    crate::test_support::program(&cmd, &crate::Env::new())
}

fn run(args: &[OsString]) -> ! {
    let [out] = args else {
        panic!("signal_state takes a path: {args:?}")
    };
    std::fs::write(out, state()).expect("write the signal state");
    std::process::exit(0)
}

/// `signal`'s bit in a mask.
pub(crate) fn bit(signal: libc::c_int) -> u64 {
    1 << (signal - 1)
}

/// The mask `field` (such as `SigBlk:`) of a signal state.
pub(crate) fn signal_mask(state: &str, field: &str) -> u64 {
    let hex = state
        .lines()
        .find_map(|line| line.strip_prefix(field))
        .unwrap_or_else(|| panic!("no {field} line in the program's status"));
    u64::from_str_radix(hex.trim(), 16).expect("a hexadecimal mask")
}

#[cfg(target_os = "linux")]
fn state() -> String {
    std::fs::read_to_string("/proc/self/status").expect("read this process's status")
}

/// The signal mask of this thread.
#[cfg(target_os = "linux")]
pub(crate) fn thread_mask() -> u64 {
    let status = std::fs::read_to_string("/proc/thread-self/status").expect("read this thread's status");
    signal_mask(&status, "SigBlk:")
}

/// `ShdPnd:` is empty: XNU keeps no pending signals but the threads'.
#[cfg(target_os = "macos")]
fn state() -> String {
    // SAFETY: an all-zero set is valid, and is the out-parameter.
    let pending = unsafe {
        let mut pending: libc::sigset_t = std::mem::zeroed();
        assert_eq!(libc::sigpending(&mut pending), 0, "sigpending");
        pending
    };
    let (mut ignored, mut caught) = (0, 0);
    for signal in SIGNALS.filter(|&signal| signal != libc::SIGKILL && signal != libc::SIGSTOP) {
        // SAFETY: an all-zero `sigaction` is valid, and a null new action only reads.
        let handler = unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            assert_eq!(
                libc::sigaction(signal, std::ptr::null(), &mut action),
                0,
                "sigaction({signal})"
            );
            action.sa_sigaction
        };
        match handler {
            libc::SIG_DFL => {}
            libc::SIG_IGN => ignored |= bit(signal),
            _ => caught |= bit(signal),
        }
    }
    format!(
        "SigPnd:\t{:016x}\nShdPnd:\t{:016x}\nSigBlk:\t{:016x}\nSigIgn:\t{ignored:016x}\nSigCgt:\t{caught:016x}\n",
        bits(&pending),
        0,
        thread_mask(),
    )
}

/// The signal mask of this thread.
#[cfg(target_os = "macos")]
pub(crate) fn thread_mask() -> u64 {
    // SAFETY: an all-zero set is valid, and is the out-parameter; a null new set only reads.
    let blocked = unsafe {
        let mut blocked: libc::sigset_t = std::mem::zeroed();
        assert_eq!(
            libc::pthread_sigmask(libc::SIG_BLOCK, std::ptr::null(), &mut blocked),
            0
        );
        blocked
    };
    bits(&blocked)
}

/// Every signal of macOS.
#[cfg(target_os = "macos")]
const SIGNALS: std::ops::RangeInclusive<libc::c_int> = 1..=31;

#[cfg(target_os = "macos")]
fn bits(set: &libc::sigset_t) -> u64 {
    SIGNALS
        // SAFETY: `set` is a valid set, and the number a signal's.
        .filter(|&signal| unsafe { libc::sigismember(set, signal) } == 1)
        .map(bit)
        .sum()
}
