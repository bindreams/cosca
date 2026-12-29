//! What the core's tests share on both systems.

use std::os::fd::AsRawFd;

use super::{platform, spawn, CloneOptions, Handlers, Reporter, SpawnError, Spawned, StepFailure};
use crate::child::spawn::program::Program;
use crate::child::spawn::spawn_lock;
use crate::os_process::fork::{CloneKind, ForkFn};
use crate::test_child::signal_state;
use crate::test_support::exit_status;
use crate::test_support::fork_holder::platform_fork;

/// The steps of a child, given its [`Reporter`].
pub(super) type ReporterSteps<'a> = &'a dyn Fn(Reporter) -> Result<(), StepFailure>;

/// The exit code of a child whose step failed, as these tests give it to `spawn`: not the 127 of a
/// failed `execve`.
pub(super) const STEP_EXIT: i32 = 117;

/// A spawn of `program` through `fork`, under `spawn_lock`, with no first step.
pub(super) fn start_with(
    options: CloneOptions,
    fork: ForkFn,
    program: &Program,
    steps: ReporterSteps<'_>,
) -> Result<Spawned, SpawnError> {
    let _lock = spawn_lock();
    // SAFETY: this thread holds `spawn_lock`, and every `steps` of these tests makes raw system calls
    // only.
    unsafe {
        spawn(
            options,
            fork,
            program,
            &[],
            None,
            &mut |reporter| steps(reporter),
            STEP_EXIT,
        )
    }
}

/// [`start_with`] through the platform's fork, which must make the child.
pub(super) fn started_with(options: CloneOptions, program: &Program, steps: ReporterSteps<'_>) -> Spawned {
    start_with(options, platform_fork, program, steps)
        .unwrap_or_else(|e| panic!("the spawn of a {options:?} child failed: {e:?}"))
}

/// A spawn's clone of `kind`, without a gate: on Linux the ordinary spawn's is `Vfork` and the held one's `Plain`.
pub(super) fn reset(kind: CloneKind) -> CloneOptions {
    CloneOptions {
        kind,
        handlers: Handlers::Reset,
        parent_end: None,
    }
}

/// A pipe whose read end does not block.
pub(super) fn nonblocking_pipe() -> (std::io::PipeReader, std::io::PipeWriter) {
    let (read, write) = std::io::pipe().unwrap();
    let flags = rustix::fs::fcntl_getfl(&read).unwrap() | rustix::fs::OFlags::NONBLOCK;
    rustix::fs::fcntl_setfl(&read, flags).unwrap();
    (read, write)
}

/// The step failure kind of a hold whose `read` failed: a handler without `SA_RESTART` interrupted it.
const HOLD_FAILED: u8 = 8;

/// A plain-cloned child holds at a read of `release` until the test drops the write end: its steps
/// close their copy of the write end first, so the drop is the end of the pipe. A `read` that fails
/// fails the step with [`HOLD_FAILED`] and the errno, so a hold that ends early shows.
pub(super) fn held_until_released(
    release_read: &std::io::PipeReader,
    release_write: &std::io::PipeWriter,
) -> impl Fn() -> Result<(), StepFailure> {
    let (r, w) = (release_read.as_raw_fd(), release_write.as_raw_fd());
    move || {
        // SAFETY: `close`, a one-byte `read` into a valid buffer, and the calling thread's errno.
        unsafe {
            libc::close(w);
            let mut byte = 0u8;
            if libc::read(r, (&mut byte as *mut u8).cast(), 1) == -1 {
                return Err(StepFailure {
                    kind: HOLD_FAILED,
                    value: platform::errno() as u16,
                });
            }
        }
        Ok(())
    }
}

/// The signal state the program of a child starts with, spawned with `options` by `fork`, as
/// [`signal_state`] prints it.
pub(super) fn state_of_program(options: CloneOptions, fork: ForkFn) -> String {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("state");
    let spawned = start_with(options, fork, &signal_state::program(&out), &|_| Ok(()))
        .unwrap_or_else(|e| panic!("the spawn of a {options:?} child failed: {e:?}"));
    assert_eq!(exit_status(&spawned.child), 0);
    std::fs::read_to_string(out).unwrap()
}
