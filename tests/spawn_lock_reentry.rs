//! A cosca spawn on a thread that holds the guard of `cosca::spawn_lock()` panics, naming the re-entry,
//! before it does anything.
//!
//! Each command names a program that does not exist, through `executable()`, which is looked up before the
//! lock is taken: a spawn that misses the check fails with a not-found error, and neither hangs nor starts
//! anything.

/// A command whose program does not exist.
fn missing_program() -> cosca::Command {
    let mut cmd = common::command(common::Console::Hidden);
    let missing = format!("{}.missing", common::testbin());
    cmd.executable(&missing).arg("cosca-missing");
    cmd
}

/// Runs `spawn`, which spawns under the guard, and returns what is wrong unless it panics naming the re-entry.
fn without_the_panic<T>(what: &str, spawn: impl FnOnce() -> Result<T, cosca::error::Error>) -> Option<String> {
    let payload = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(spawn)) {
        Err(payload) => payload,
        Ok(Ok(_)) => return Some(format!("{what}: a program that does not exist was spawned")),
        Ok(Err(e)) => return Some(format!("{what}: the spawn under the guard went on and failed: {e:?}")),
    };
    let message = payload
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| payload.downcast_ref::<&str>().copied())
        .unwrap_or("<non-string panic payload>");
    (!message.contains("spawn_lock re-entered"))
        .then(|| format!("{what}: the panic must name the re-entry, got: {message}"))
}

/// Asserts that every row of `rows` (each from [`without_the_panic`]) panicked naming the re-entry.
#[track_caller]
fn assert_all_panicked<const N: usize>(rows: [Option<String>; N]) {
    let wrong: Vec<String> = rows.into_iter().flatten().collect();
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Mutants: the check removed from `spawn_over`; on Linux, from `child::spawn::spawn_held`.
#[skuld::test]
fn a_spawn_under_the_guard_panics_before_it_looks_for_the_program() {
    #[cfg(target_os = "linux")]
    let mode = cosca::SuspendMode::HoldBeforeExec;
    #[cfg(not(target_os = "linux"))]
    let mode = cosca::SuspendMode::StartSuspended;
    assert_all_panicked([
        without_the_panic("spawn", || {
            let _guard = cosca::spawn_lock();
            missing_program().spawn()
        }),
        without_the_panic("spawn_suspended_with", || {
            let _guard = cosca::spawn_lock();
            missing_program().spawn_suspended_with(mode)
        }),
        without_the_panic("status", || {
            let _guard = cosca::spawn_lock();
            missing_program().status()
        }),
        without_the_panic("output", || {
            let _guard = cosca::spawn_lock();
            missing_program().output()
        }),
        without_the_panic("read", || {
            let _guard = cosca::spawn_lock();
            missing_program().read()
        }),
    ]);
}

/// The spawn itself runs on a pool thread, which does not hold the guard.
///
/// Mutant: the check removed from `on_pool`.
#[cfg(feature = "tokio")]
#[skuld::test]
fn a_tokio_spawn_under_the_guard_panics_on_the_callers_thread() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let missing_program = || {
        let mut cmd = common::tokio_command(common::Console::Hidden);
        let missing = format!("{}.missing", common::testbin());
        cmd.executable(&missing).arg("cosca-missing");
        cmd
    };
    assert_all_panicked([
        without_the_panic("tokio spawn", || {
            runtime.block_on(async {
                let _guard = cosca::spawn_lock();
                missing_program().spawn().await
            })
        }),
        without_the_panic("tokio status", || {
            runtime.block_on(async {
                let _guard = cosca::spawn_lock();
                missing_program().status().await
            })
        }),
        without_the_panic("tokio output", || {
            runtime.block_on(async {
                let _guard = cosca::spawn_lock();
                missing_program().output().await
            })
        }),
        without_the_panic("tokio read", || {
            runtime.block_on(async {
                let _guard = cosca::spawn_lock();
                missing_program().read().await
            })
        }),
    ]);
}

#[path = "common/mod.rs"]
mod common;

#[path = "../src/test_harness.rs"]
mod test_harness;

fn main() {
    common::install_log_capture();
    common::temp_root::apply();
    let mut runner = skuld::TestRunner::new();
    runner.libtest_names();
    runner.require_known_labels();
    runner.run()
}
