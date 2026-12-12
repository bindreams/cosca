//! Linux: the held spawn and its `resume`, on real held children, through the public calls. The program
//! of most is `/usr/bin/touch <marker>`: the marker exists once it has run, and never before.

use std::os::fd::{AsFd as _, OwnedFd};
use std::path::{Path, PathBuf};

use rustix::process::{pidfd_open, waitid, Pid, PidfdFlags, WaitId, WaitIdOptions};

use super::spawn_suspended_with_kernel;
use crate::child::spawn::fork_exec::fork_exec_tests::signals::{catch_in_children, ran_in_a_child, set_action};
use crate::child::spawn::hold::hold_tests::until;
use crate::error::{Error, Report};
use crate::identity::{FakeKernel, HostKernel};
use crate::test_child::Console;
use crate::test_own_process::{own_process, test_path};
use crate::test_support::descriptors_of;
use crate::{Command, SuspendMode, SuspendedChild};

/// A spawn of `/usr/bin/touch marker`.
fn touch(marker: &Path) -> Command {
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.args([Path::new("/usr/bin/touch"), marker]);
    cmd
}

/// A temporary directory, and the path of the marker [`touch`] makes in it.
fn marker() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let marker = dir.path().join("ran");
    (dir, marker)
}

/// A pidfd of the held child, opened while it is unreaped.
fn pidfd_of(held: &SuspendedChild) -> OwnedFd {
    pidfd_open(
        Pid::from_raw(held.pid() as i32).expect("a positive pid"),
        PidfdFlags::empty(),
    )
    .expect("pidfd_open of the held child")
}

/// Blocks until the process of `pidfd` has exited, reaping nothing.
fn await_exit(pidfd: &OwnedFd) {
    let mut fds = [rustix::event::PollFd::new(pidfd, rustix::event::PollFlags::IN)];
    crate::wait::poll_ready(&mut fds).expect("poll the held child's pidfd");
}

/// The resume of a held child that ended before it: the error `spawn` gives for a child that died
/// before its `execve`, bare (not `MayHaveStarted`).
#[track_caller]
fn assert_died_before_exec(resumed: Result<crate::Child, Error>) {
    let err = resumed.expect_err("a held child that ended does not start");
    assert!(
        matches!(&err, Error::Io(_)) && Report(&err).to_string().contains("died before exec"),
        "{err:?}"
    );
}

/// A held child holds none of this process's close-on-exec descriptors, so another spawn's pipe sees its
/// end once this process closes its own end, and that spawn's output finishes.
///
/// Mutant: the hold does not close the close-on-exec descriptors (the held child keeps a copy of `cat`'s
/// stdin writer).
#[skuld::test]
fn another_spawns_output_finishes_while_a_child_is_held() {
    let mut cat = crate::test_child::command(Console::Hidden);
    cat.args(["/bin/cat"]);
    cat.stdin(crate::Stdio::pipe()).expect("stdin pipe");
    cat.stdout(crate::Stdio::pipe()).expect("stdout pipe");
    let mut cat = cat.spawn().expect("spawn cat");
    let writer = cat.stdin().expect("cat's stdin");
    let writer_pipe = format!("pipe:[{}]", rustix::fs::fstat(&writer).expect("fstat").st_ino);

    let (_dir, marker) = marker();
    let held = touch(&marker).spawn_suspended().expect("the held spawn");

    let named = descriptors_of(held.pid() as libc::pid_t);
    assert!(
        !named.values().any(|name| *name == writer_pipe),
        "the held child holds cat's stdin ({writer_pipe}): {named:?}"
    );
    drop(writer);
    let out = cat.communicate(None).expect("cat's output");
    assert!(out.status.success(), "{:?}", out.status);
    drop(held);
    assert!(!marker.exists(), "the dropped held child never ran its program");
}

/// A held child sent a signal whose default ends a process, which this process catches, dies of it as
/// the program would, and runs no handler of this process: its program never runs, and `resume` fails
/// as for a child that ended before its `execve`.
///
/// Mutant: the held spawn keeps this process's handlers (the held child runs the handler and stays held).
#[skuld::test]
fn a_held_child_sent_a_sigterm_this_process_catches_dies_of_it_unrun() {
    let Some(_done) = own_process(
        test_path!(a_held_child_sent_a_sigterm_this_process_catches_dies_of_it_unrun),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let caught = catch_in_children(libc::SIGTERM);
    let (_dir, marker) = marker();
    let held = touch(&marker).spawn_suspended().expect("the held spawn");
    let pidfd = pidfd_of(&held);
    let process = crate::Process::open(held.id().expect("the held child's identity"))
        .expect("open the held child")
        .expect("the held child runs");

    process.terminate().expect("send SIGTERM");

    // The child ends, or runs this process's handler, which writes to `caught`: whichever comes first.
    let mut fds = [
        rustix::event::PollFd::new(&pidfd, rustix::event::PollFlags::IN),
        rustix::event::PollFd::new(&caught, rustix::event::PollFlags::IN),
    ];
    crate::wait::poll_ready(&mut fds).expect("poll the pidfd and the handler's pipe");
    assert!(!ran_in_a_child(&caught), "the held child ran this process's handler");
    let ended = waitid(
        WaitId::PidFd(pidfd.as_fd()),
        WaitIdOptions::EXITED | WaitIdOptions::NOWAIT,
    )
    .expect("waitid on the held child")
    .expect("an ended child");
    assert_eq!(
        ended.terminating_signal(),
        Some(libc::SIGTERM),
        "the held child died of the SIGTERM"
    );
    assert_died_before_exec(held.resume());
    assert!(!marker.exists(), "the program never ran");
}

/// A held child outlives the thread that spawned it: `PR_SET_PDEATHSIG` would end it when that thread
/// exits, which a tokio blocking-pool thread does when idle. The test waits until the thread is gone from
/// `/proc/self/task`, which comes after the kernel sends a parent-death signal.
///
/// Mutant: the hold sets `PR_SET_PDEATHSIG` (`SIGKILL`), which ends the child before `resume`.
#[skuld::test]
fn a_child_held_by_a_thread_that_exited_runs_on_resume() {
    let (_dir, marker) = marker();
    let mut cmd = touch(&marker);
    let (held, tid) = std::thread::spawn(move || {
        let held = cmd.spawn_suspended().expect("the held spawn");
        (held, rustix::thread::gettid().as_raw_nonzero().get())
    })
    .join()
    .expect("the spawning thread");
    let task = format!("/proc/self/task/{tid}");
    until(|| (!Path::new(&task).exists()).then_some(()));

    let child = held.resume().expect("resume");
    assert!(child.wait().expect("wait").success());
    assert!(marker.exists(), "the program ran after resume");
}

/// An application that sets `SIGCHLD` to `SIG_IGN` has its children reaped by the kernel: a held child
/// killed before `resume` leaves no exit record. `resume` still fails as for a child that ended before
/// its `execve`, and does not wait for ever.
///
/// Mutant: the wait after the release reads a channel that ended with no ready record as started.
#[skuld::test]
fn resume_of_a_held_child_killed_under_an_ignored_sigchld_fails() {
    let Some(_done) = own_process(
        test_path!(resume_of_a_held_child_killed_under_an_ignored_sigchld_fails),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    set_action(libc::SIGCHLD, libc::SIG_IGN);
    let (_dir, marker) = marker();
    let held = touch(&marker).spawn_suspended().expect("the held spawn");
    let pidfd = pidfd_of(&held);
    crate::identity::pidfd_send_signal(pidfd.as_fd(), libc::SIGKILL, 0).expect("SIGKILL the held child");
    await_exit(&pidfd);

    assert_died_before_exec(held.resume());
    assert!(!marker.exists(), "the program never ran");
}

/// A held spawn whose `/proc` cannot be opened fails before any child is made: not started, naming
/// `/proc`, with no child left.
///
/// Mutant: the `/proc` failure is wrapped as one that may have started.
#[skuld::test]
fn a_held_spawn_whose_proc_cannot_be_opened_fails_not_started_naming_proc() {
    let (_dir, marker) = marker();
    let kernel = FakeKernel::over(&HostKernel).open_proc_fails(rustix::io::Errno::NOENT);
    let err = spawn_suspended_with_kernel(&mut touch(&marker), SuspendMode::HoldBeforeExec, kernel)
        .expect_err("no /proc, no held spawn");
    assert!(
        matches!(&err, Error::Io(_)) && Report(&err).to_string().contains("/proc"),
        "{err:?}"
    );
    assert_eq!(err.fate(), None, "{err:?}");
    crate::test_child::assert_no_child_of_this_thread("a held spawn with no /proc");
    assert!(!marker.exists(), "the program never ran");
}
