#[cfg(target_os = "linux")]
use crate::test_groups::{unprivileged, Group};

/// `/bin/sh -c script`, with all three standard streams piped.
fn sh(script: &str) -> crate::Child {
    super::pump_common_tests::shell(script, "")
}

// No threads =====

/// `communicate` starts no thread: it returns the child's output under a process limit that
/// refuses every new thread. Runs in a re-exec'd child, since `RLIMIT_NPROC` is process-wide and
/// irreversible once lowered with its hard limit.
///
/// Mutant: stdin, stdout or stderr is drained on a thread of its own.
#[cfg(target_os = "linux")]
#[skuld::test]
fn communicate_starts_no_thread(#[fixture(unprivileged)] _group: &Group) {
    crate::test_child::run_fixture(crate::test_child::fixture_path!(
        fixture_communicate_under_a_nproc_limit
    ));
}

#[cfg(target_os = "linux")]
#[skuld::test]
fn fixture_communicate_under_a_nproc_limit() {
    if !crate::test_child::is_fixture_reexec() {
        return;
    }
    // The child is running before the limit exists, as in a caller that spawns and then drains.
    let mut child = sh("cat; echo done >&2");
    let limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: lowers this fixture process's own process limit, and nothing else.
    let set = unsafe { libc::setrlimit(libc::RLIMIT_NPROC, &limit) };
    assert_eq!(set, 0, "lower RLIMIT_NPROC: {}", std::io::Error::last_os_error());
    let refused = std::thread::Builder::new().spawn(|| {});
    assert!(
        refused.is_err(),
        "the precondition: RLIMIT_NPROC=0 must refuse a new thread; it does not bind uid 0 or \
         CAP_SYS_RESOURCE/CAP_SYS_ADMIN holders, so run as an unprivileged user, or set \
         COSCA_TEST_UNPRIVILEGED=0 to opt out"
    );
    let input = crate::test_pattern::pattern_bytes(1 << 20);
    let out = child.communicate(Some(&input)).expect("communicate");
    assert!(out.status.success());
    assert!(out.stdout == input, "stdout");
    assert_eq!(out.stderr, b"done\n");
}

// A failed poll =====

/// A wait for the streams that fails is the call's answer at once: the pipes are closed, and the exit is not
/// waited for. The failure is the kernel's: `poll` refuses more descriptors than `RLIMIT_NOFILE` allows.
/// Runs in a re-exec'd child, since the limit is process-wide.
///
/// Mutant: the exit is waited for after the failed poll (the root is looked at).
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_failed_poll_fails_the_call_without_waiting_for_the_exit() {
    crate::test_child::run_fixture(crate::test_child::fixture_path!(
        fixture_communicate_with_a_refused_poll
    ));
}

#[cfg(target_os = "linux")]
#[skuld::test]
fn fixture_communicate_with_a_refused_poll() {
    use std::io::Write as _;

    use super::pump_timeout_tests::{child_with_held_ends, root_exiting_after, FAR};

    if !crate::test_child::is_fixture_reexec() {
        return;
    }
    for timeout in [None, Some(FAR)] {
        let root = root_exiting_after(1);
        let (mut child, mut held) = child_with_held_ends(&root);
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: reads and lowers this fixture process's own soft descriptor limit.
        unsafe {
            assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit), 0, "read the limit");
            let none = libc::rlimit { rlim_cur: 0, ..limit };
            assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &none), 0, "lower the limit");
        }
        let answer = match timeout {
            None => child.communicate(None).map(drop),
            Some(timeout) => child.communicate_timeout(None, timeout).map(drop),
        };
        // SAFETY: restores the limit just read.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) }, 0, "restore");

        assert_eq!(root.looks(), 0, "{timeout:?}: the exit was waited for");
        let error = answer.expect_err("poll is refused");
        assert!(
            matches!(&error, crate::error::Error::Io(e) if e.raw_os_error() == Some(libc::EINVAL)),
            "{timeout:?}: {error:?}"
        );
        let write = held.stdout.write(b"x").expect_err("our end is closed");
        assert_eq!(write.kind(), std::io::ErrorKind::BrokenPipe);
    }
}

// SIGPIPE =====

/// A host whose `SIGPIPE` disposition is the default (a C host, a cdylib, `-Zon-broken-pipe=kill`)
/// is not killed when a child stops reading stdin: `communicate` returns `Ok`. Runs in a re-exec'd
/// child, since the disposition is process-wide.
///
/// Mutant: the stdin write can raise `SIGPIPE` unguarded (unblocked, or without `F_SETNOSIGPIPE` on
/// macOS).
#[skuld::test]
fn a_child_that_stops_reading_stdin_does_not_kill_a_default_sigpipe_host() {
    crate::test_child::run_fixture(crate::test_child::fixture_path!(
        fixture_communicate_with_default_sigpipe
    ));
}

#[skuld::test]
fn fixture_communicate_with_default_sigpipe() {
    if !crate::test_child::is_fixture_reexec() {
        return;
    }
    // SAFETY: sets this fixture process's own `SIGPIPE` disposition, and nothing else.
    let previous = unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
    assert_ne!(
        previous,
        libc::SIG_ERR,
        "reset SIGPIPE: {}",
        std::io::Error::last_os_error()
    );
    let mut child = sh("echo out; exit 3");
    let input = vec![b'x'; 1 << 20];
    let out = child.communicate(Some(&input)).expect("communicate");
    assert_eq!(out.status.code(), Some(3));
    assert_eq!(
        out.stdout,
        b"out
"
    );
}

/// A `SIGPIPE` the host already has pending is still pending after `communicate`: the one the
/// stdin write raised is consumed, the host's is not. Runs in a re-exec'd child, since it sets
/// `SIGPIPE`'s disposition to the default and blocks and raises it.
///
/// Mutant: `communicate` consumes a `SIGPIPE` that was pending before its write.
#[skuld::test]
fn a_sigpipe_pending_in_the_host_stays_pending() {
    crate::test_child::run_fixture(crate::test_child::fixture_path!(
        fixture_communicate_with_pending_sigpipe
    ));
}

#[skuld::test]
fn fixture_communicate_with_pending_sigpipe() {
    if !crate::test_child::is_fixture_reexec() {
        return;
    }
    // SAFETY: signal-mask and signal calls on this fixture's own thread and process, on sets
    // initialised by `sigemptyset`.
    unsafe {
        // Under Rust's ignored disposition macOS discards a raised SIGPIPE even while it is
        // blocked, so nothing would be pending to keep.
        assert_ne!(libc::signal(libc::SIGPIPE, libc::SIG_DFL), libc::SIG_ERR);
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGPIPE);
        assert_eq!(libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()), 0);
        assert_eq!(libc::raise(libc::SIGPIPE), 0);
        let mut raised: libc::sigset_t = std::mem::zeroed();
        assert_eq!(libc::sigpending(&mut raised), 0);
        assert_eq!(
            libc::sigismember(&raised, libc::SIGPIPE),
            1,
            "the raised SIGPIPE is pending"
        );

        let mut child = sh("echo out; exit 3");
        let input = vec![b'x'; 1 << 20];
        let out = child.communicate(Some(&input)).expect("communicate");
        assert_eq!(
            out.stdout,
            b"out
"
        );

        let mut pending: libc::sigset_t = std::mem::zeroed();
        assert_eq!(libc::sigpending(&mut pending), 0);
        assert_eq!(
            libc::sigismember(&pending, libc::SIGPIPE),
            1,
            "the host's SIGPIPE was consumed"
        );
    }
}
