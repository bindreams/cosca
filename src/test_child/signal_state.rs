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

#[cfg_attr(target_os = "linux", path = "signal_state/linux.rs")]
#[cfg_attr(target_os = "macos", path = "signal_state/macos.rs")]
mod platform;

use platform::state;
pub(crate) use platform::thread_mask;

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
