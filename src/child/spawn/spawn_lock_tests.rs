use super::{spawn_lock, spawn_lock_held_by_this_thread};

fn panic_message(payload: &(dyn std::any::Any + Send)) -> &str {
    payload
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| payload.downcast_ref::<&str>().copied())
        .unwrap_or("<non-string panic payload>")
}

/// The mutex is not reentrant: a nested `spawn_lock()` on the holding thread must be a named
/// panic, not a hang. Platform-independent: the check is in `acquire_spawn_lock`.
#[skuld::test]
fn a_nested_spawn_lock_panics_naming_the_reentry() {
    let outer = spawn_lock();
    let unwound = std::panic::catch_unwind(|| {
        let _inner = spawn_lock();
    });
    drop(outer);
    let payload = unwound.expect_err("a nested spawn_lock must panic");
    assert!(
        panic_message(&*payload).contains("spawn_lock re-entered"),
        "the panic must name the re-entry, got: {}",
        panic_message(&*payload)
    );
}

/// Dropping the guard clears the held flag, so the next acquire on this thread succeeds.
#[skuld::test]
fn dropping_the_guard_clears_the_held_flag() {
    assert!(!spawn_lock_held_by_this_thread());
    let guard = spawn_lock();
    assert!(spawn_lock_held_by_this_thread());
    drop(guard);
    assert!(!spawn_lock_held_by_this_thread());
    drop(spawn_lock());
}

/// The flag is per thread: another thread waits for the lock rather than tripping the guard.
#[skuld::test]
fn another_thread_blocks_rather_than_panics() {
    let (held_tx, held_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let holder = std::thread::spawn(move || {
        let _guard = spawn_lock();
        held_tx.send(()).unwrap();
        release_rx.recv().unwrap();
    });
    held_rx.recv().unwrap();
    assert!(!spawn_lock_held_by_this_thread(), "another thread's hold is not ours");
    release_tx.send(()).unwrap();
    holder.join().unwrap();
    drop(spawn_lock());
}

/// A spawn that logs does so after it has released the lock: a logger is the application's code, and may
/// take the lock to start a program. On Linux the spawn fails at its `execve` and logs the teardown; on
/// macOS its marker cannot be installed, which it warns of.
///
/// Mutants: on Linux, `clone_child`'s release moved after `conclude`; on macOS, the warn made in `prepare`.
#[cfg(unix)]
#[skuld::test]
fn a_spawn_logs_nothing_while_it_holds_the_lock() {
    let mut cmd = crate::Command::new();
    #[cfg(target_os = "linux")]
    let expected = {
        cmd.raw_executable("/cosca-no-such-directory/program").arg("program");
        "teardown after a failed spawn"
    };
    #[cfg(target_os = "macos")]
    let expected = {
        cmd.raw_executable("/usr/bin/true").arg("true");
        cmd.contain_with(crate::ContainMode::Session);
        "falling back to the pre-existing containment channel"
    };
    crate::log_capture::install();
    // Another test's failed install logs the same text.
    #[cfg(target_os = "macos")]
    let _serialize = {
        use crate::containment::fdmarker::fault::{lock_for_log_assertion, set_fault, Fault};
        let serialize = lock_for_log_assertion();
        set_fault(Some(Fault::Pipe));
        serialize
    };
    let mark = crate::log_capture::mark();

    let spawned = cmd.spawn();

    #[cfg(target_os = "linux")]
    assert!(spawned.is_err(), "a program that does not exist was spawned");
    #[cfg(target_os = "macos")]
    spawned.expect("spawn").wait().expect("wait");
    assert!(
        crate::log_capture::contains_since(mark, expected),
        "the spawn logged no {expected:?}"
    );
    assert_eq!(
        crate::log_capture::logged_under_the_lock_since(mark),
        Vec::<String>::new(),
        "logged while the spawn held the lock"
    );
}

/// The warning of a marker that cannot be installed comes before any child, so a logger that panics leaves
/// none behind. The start here is refused its kqueue, which it makes before the fork: a spawn that warns only
/// once it has a child does not warn at all.
///
/// Mutant: the warning is logged right after the start returned the child.
#[cfg(target_os = "macos")]
#[skuld::test]
fn a_failed_marker_is_warned_of_before_a_child_is_made() {
    use crate::containment::fdmarker::fault::{lock_for_log_assertion, set_fault, Fault};
    use crate::identity::{FakeKernel, HostKernel};
    use crate::os_process::macos::kqueue::Subscription;
    use crate::test_own_process::{own_process, test_path};

    let Some(_done) = own_process(
        test_path!(a_failed_marker_is_warned_of_before_a_child_is_made),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    crate::log_capture::install();
    let _serialize = lock_for_log_assertion();
    set_fault(Some(Fault::Pipe));
    let mark = crate::log_capture::mark();
    let kernel = FakeKernel::over(&HostKernel).on_subscribe_refused(Subscription::Signal(libc::SIGCHLD), libc::ENOMEM);

    let mut cmd = crate::Command::new();
    cmd.raw_executable("/usr/bin/true").arg("true");
    cmd.contain_with(crate::ContainMode::Session);
    let refused = super::spawn_with(&mut cmd, kernel).expect_err("the start was refused its kqueue");

    let error = refused.expect_not_started();
    assert_eq!(crate::error::first_os_code(&error), Some(libc::ENOMEM), "{error:?}");
    crate::test_child::assert_no_child_of_this_thread("the start refused before its fork");
    assert!(
        crate::log_capture::contains_since(mark, "falling back to the pre-existing containment channel"),
        "the spawn had not warned before it could have a child"
    );
}

// `#[must_use]` lints -----

/// Discarding the guard releases the lock at once. `expect` makes clippy fail this file if either
/// lint stops firing, so the protection `MutexGuard` gave (rustc's `let_underscore_lock`) is kept.
#[skuld::test]
fn discarding_the_guard_is_linted() {
    #[expect(
        unused_must_use,
        reason = "the point of this test: discarding the guard must be flagged"
    )]
    spawn_lock();
    #[expect(
        clippy::let_underscore_must_use,
        reason = "the point of this test: `let _ =` on the guard must be flagged"
    )]
    let _ = spawn_lock();
}
