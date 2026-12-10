//! macOS: the start-suspended spawn's wait for its child's stop, over stated rows of the kernel's
//! state reads.
//!
//! The window the wait closes lies inside the kernel's `exec` (the close-on-exec descriptors close
//! before the stop is set), which no test can open from user space; the rows say what each read
//! finds instead.

use std::cell::Cell;
use std::rc::Rc;
use std::sync::Arc;

use super::platform::{await_frozen, spawn_suspended_with_kernel};
use crate::child::spawn::fault::{self, SpawnPoint};
use crate::child::spawn::identity_macos_tests::is_reaped;
use crate::error::ChildFate;
use crate::identity::{short_info, FakeKernel, HostKernel, ReadErr};
use crate::test_child::Console;
use crate::SuspendMode;

/// The pid the pure tests' rows are about.
const PID: u32 = 4242;

/// A state read of a process whose state is `status`.
fn read(status: u32) -> Result<libc::proc_bsdshortinfo, ReadErr> {
    Ok(short_info(1, status))
}

/// A frozen spawn of a program that would exit at once if it ran.
fn command() -> crate::Command {
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.args(["/usr/bin/true"]);
    cmd
}

/// Mutants: the wait returns at its first read, or reads on past the stop (a fourth read finds no
/// row and panics).
#[skuld::test]
fn await_frozen_returns_only_after_a_stopped_read() {
    let kernel = FakeKernel::new()
        .on_short_bsd(PID, read(libc::SRUN))
        .on_short_bsd(PID, read(libc::SRUN))
        .on_short_bsd(PID, read(libc::SSTOP));

    await_frozen(&kernel, PID).expect("the third read shows the stop");

    assert!(kernel.all_rows_taken(), "the wait read until it saw the stop");
}

/// Mutant: a zombie is read as "not stopped yet", and the wait reads on (no row: a panic).
#[skuld::test]
fn await_frozen_of_a_zombie_is_an_error() {
    let kernel = FakeKernel::new()
        .on_short_bsd(PID, read(libc::SRUN))
        .on_short_bsd(PID, read(libc::SZOMB));

    await_frozen(&kernel, PID).expect_err("a child that exited never stops");

    assert!(kernel.all_rows_taken());
}

/// Mutant: a gone child is read as "not stopped yet", and the wait reads on (no row: a panic).
#[skuld::test]
fn await_frozen_of_a_gone_process_is_an_error() {
    let kernel = FakeKernel::new().on_short_bsd(PID, Err(ReadErr::Gone));

    await_frozen(&kernel, PID).expect_err("a child that is gone never stops");

    assert!(kernel.all_rows_taken());
}

/// The spawn reads the child's state until a read shows it stopped, and only then returns: the two
/// stated "running" reads are taken before it does, and the real reads after them see the stop.
///
/// Mutant: the spawn returns without the wait, leaving both rows.
#[skuld::test]
fn spawn_returns_only_after_the_child_is_seen_stopped() {
    let kernel = Arc::new(FakeKernel::over(&HostKernel));
    let _rows = fault::set_at(SpawnPoint::BeforeAttach, {
        let kernel = Arc::clone(&kernel);
        move || {
            let pid = fault::spawn_pid();
            kernel.state_short_bsd(pid, read(libc::SRUN));
            kernel.state_short_bsd(pid, read(libc::SRUN));
        }
    });

    let frozen = spawn_suspended_with_kernel(&mut command(), SuspendMode::StartSuspended, Arc::clone(&kernel))
        .expect("spawn start-suspended");

    assert!(
        kernel.all_rows_taken(),
        "the spawn read the child's state until it saw the stop, before it returned"
    );
    drop(frozen);
}

/// A child seen exited before it was seen stopped (something else killed it) fails the spawn as one
/// that may have started, and the spawn tears it down: killed and reaped.
///
/// Mutants: the wait's error is ignored and the spawn returns the child; the spawn fails without the
/// teardown, leaving the child unreaped.
#[skuld::test]
fn spawn_of_a_child_seen_exited_before_its_stop_fails_as_may_have_started() {
    let kernel = Arc::new(FakeKernel::over(&HostKernel));
    let pid = Rc::new(Cell::new(None));
    let _rows = fault::set_at(SpawnPoint::BeforeAttach, {
        let (kernel, pid) = (Arc::clone(&kernel), Rc::clone(&pid));
        move || {
            pid.set(Some(fault::spawn_pid()));
            kernel.state_short_bsd(fault::spawn_pid(), read(libc::SZOMB));
        }
    });

    let error = spawn_suspended_with_kernel(&mut command(), SuspendMode::StartSuspended, Arc::clone(&kernel))
        .expect_err("a child seen exited fails the spawn");

    assert!(kernel.all_rows_taken(), "the spawn read the child's state");
    let (_cause, fate) = crate::child::spawn::failure::expect_may_have_started_with(error);
    assert_eq!(fate, ChildFate::Reaped, "the teardown killed and reaped the child");
    let pid = pid.get().expect("the hook saw the child");
    assert!(is_reaped(pid), "the child {pid} was reaped");
}
