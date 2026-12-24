//! macOS's half of the reset's tests: what they do by macOS's own calls.

use crate::os_process::macos::fork::{CloneKind, NewChild};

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
