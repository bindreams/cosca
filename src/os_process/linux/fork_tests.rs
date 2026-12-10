use std::os::fd::AsRawFd as _;

use super::{after_clone, fork_with_pidfd, CloneKind, Fork, NewChild};
use crate::child::spawn::spawn_lock;

/// Forks a child of `kind` that exits with `code` at once.
fn fork_exiting(kind: CloneKind, code: i32) -> NewChild {
    let _lock = spawn_lock();
    // SAFETY: the child calls only `_exit`, and this thread holds `spawn_lock`.
    match unsafe { fork_with_pidfd(kind) }.unwrap_or_else(|errno| panic!("fork_with_pidfd failed, errno {errno}")) {
        // SAFETY: a plain system call.
        Fork::Child => unsafe { libc::_exit(code) },
        Fork::Parent(child) => child,
    }
}

/// The pid and exit code `waitid` on `child`'s pidfd reports, reaping the child through it.
fn reaped_through_pidfd(child: &NewChild) -> (libc::pid_t, i32) {
    // SAFETY: an all-zero `siginfo_t` is a valid out-parameter.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    // SAFETY: the pidfd is open, and `info` is a valid, writable `siginfo_t`.
    let waited = unsafe {
        libc::waitid(
            libc::P_PIDFD,
            child.pidfd.as_raw_fd() as libc::id_t,
            &mut info,
            libc::WEXITED,
        )
    };
    assert_eq!(waited, 0, "waitid on the pidfd: {}", std::io::Error::last_os_error());
    // SAFETY: a `SIGCHLD` info, which a successful `waitid` fills in.
    unsafe { (info.si_pid(), info.si_status()) }
}

/// The child [`fork_with_pidfd`] makes, of either kind, is the one the parent's pidfd names: `waitid` on
/// the pidfd reports the pid the parent was given and the exit code the child chose, and the pidfd is
/// close-on-exec.
///
/// Mutants: the pidfd is the wrong descriptor; the pid is not the child's; the pidfd is inheritable;
/// a kind makes no child.
#[skuld::test]
fn the_pidfd_names_the_child_that_ran() {
    for kind in [CloneKind::Plain, CloneKind::Vfork] {
        let child = fork_exiting(kind, 7);
        // SAFETY: a plain system call on an open descriptor.
        let flags = unsafe { libc::fcntl(child.pidfd.as_raw_fd(), libc::F_GETFD) };
        assert!(
            flags >= 0 && flags & libc::FD_CLOEXEC != 0,
            "{kind:?}: the pidfd is close-on-exec: {flags:#x}"
        );
        assert_eq!(reaped_through_pidfd(&child), (child.pid, 7), "{kind:?}");
    }
}

/// A kernel before 5.2 ignores `CLONE_PIDFD`: the clone returns the child's pid and stores no
/// descriptor. That is `ENOSYS`, not a panic, and nothing is closed.
///
/// Mutant: the missing descriptor is wrapped as an `OwnedFd` (std's `from_raw_fd` panics on `-1`).
#[skuld::test]
fn a_clone_that_stored_no_pidfd_is_a_refusal() {
    // SAFETY: no descriptor is passed.
    let answer = unsafe { after_clone(4_000_000, -1) };
    assert_eq!(answer.err(), Some(libc::ENOSYS));
}
