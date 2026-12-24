//! Linux: the held spawn and its `resume`, on real held children, through the public calls. The program
//! of most is `/usr/bin/touch <marker>`: the marker exists once it has run, and never before.

use std::os::fd::{AsFd as _, OwnedFd};
use std::path::{Path, PathBuf};

use rustix::process::{pidfd_open, waitid, Pid, PidfdFlags, WaitId, WaitIdOptions};

use super::spawn_suspended_with_kernel;
use crate::child::spawn::fork_exec::signal_tests::platform::{catch_in_children, install, refusing};
use crate::child::spawn::fork_exec::signal_tests::{ran_in_a_child, set_action};
use crate::child::spawn::hold::hold_tests::{require_syscall_readable, until, POLLS};
use crate::error::{Error, Report};
use crate::identity::{FakeKernel, HostKernel};
use crate::test_child::Console;
use crate::test_groups::{cgroup, Group};
use crate::test_own_process::{own_process, test_path};
use crate::test_support::descriptors_of;
use crate::{Command, SuspendMode, SuspendedChild};

fn touch(marker: &Path) -> Command {
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.args([Path::new("/usr/bin/touch"), marker]);
    cmd
}

fn marker() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let marker = dir.path().join("ran");
    (dir, marker)
}

fn pidfd_of(held: &SuspendedChild) -> OwnedFd {
    pidfd_open(
        Pid::from_raw(held.pid() as i32).expect("a positive pid"),
        PidfdFlags::empty(),
    )
    .expect("pidfd_open of the held child")
}

/// Waits for exit without reaping.
fn await_exit(pidfd: &OwnedFd) {
    let mut fds = [rustix::event::PollFd::new(pidfd, rustix::event::PollFlags::IN)];
    crate::wait::poll_ready(&mut fds).expect("poll the held child's pidfd");
}

/// Panics unless the process of `pidfd` was reaped.
#[track_caller]
fn assert_reaped(pidfd: &OwnedFd) {
    assert!(
        crate::os_process::poll::is_readable(pidfd.as_fd()).expect("look at the child's pidfd"),
        "the child has ended"
    );
    assert_eq!(
        waitid(
            WaitId::PidFd(pidfd.as_fd()),
            WaitIdOptions::EXITED | WaitIdOptions::NOHANG
        )
        .err(),
        Some(rustix::io::Errno::CHILD),
        "the child was reaped"
    );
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
/// end once this process closes its own end, and that spawn's output finishes. Dropped, the held child
/// is killed and reaped, unrun.
///
/// Mutants: the hold does not close the close-on-exec descriptors (the held child keeps a copy of `cat`'s
/// stdin writer); the held spawn does not force `kill_on_drop` (the drop leaves the child to end
/// unreaped).
#[skuld::test]
fn another_spawns_output_finishes_while_a_child_is_held() {
    require_syscall_readable();
    let mut cat = crate::test_child::command(Console::Hidden);
    cat.args(["/bin/cat"]);
    cat.stdin(crate::Stdio::pipe()).expect("stdin pipe");
    cat.stdout(crate::Stdio::pipe()).expect("stdout pipe");
    let mut cat = cat.spawn().expect("spawn cat");
    let writer = cat.stdin().expect("cat's stdin");
    let writer_pipe = format!("pipe:[{}]", rustix::fs::fstat(&writer).expect("fstat").st_ino);

    let (_dir, marker) = marker();
    let held = touch(&marker).spawn_suspended().expect("the held spawn");

    // The child closes its copy of the channel it sent only after its "held" message: list its
    // descriptors once it waits in the hold's `poll`.
    let pidfd = pidfd_of(&held);
    let polling = until(|| {
        if crate::os_process::poll::is_readable(pidfd.as_fd()).expect("look at the held child's pidfd") {
            return Some(false);
        }
        match crate::test_support::blocked_in(&format!("/proc/{}", held.pid()), POLLS) {
            Ok(true) => Some(true),
            Ok(false) => None,
            // A child that began to exit after the look: the next look sees its pidfd readable.
            Err(e) if e.raw_os_error() == Some(libc::EACCES) => None,
            Err(e) => panic!("read the held child's syscall: {e}"),
        }
    });
    assert!(polling, "the held child ended before its hold");
    let named = descriptors_of(held.pid() as libc::pid_t);
    assert!(
        !named.values().any(|name| *name == writer_pipe),
        "the held child holds cat's stdin ({writer_pipe}): {named:?}"
    );
    drop(writer);
    let out = cat.communicate(None).expect("cat's output");
    assert!(out.status.success(), "{:?}", out.status);
    drop(held);
    assert_reaped(&pidfd);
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

/// A held child whose program is removed before `resume` fails it as `spawn` fails a removed program:
/// the `execve`'s `ENOENT`, not started, and the child is reaped.
///
/// Mutant: the wait after the release reads a failed `execve` as started.
#[skuld::test]
fn resume_of_a_held_child_whose_program_was_removed_fails_not_started() {
    let (dir, marker) = marker();
    let tool = dir.path().join("tool");
    std::fs::copy("/usr/bin/touch", &tool).expect("copy touch");
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.args([tool.as_path(), marker.as_path()]);
    let held = cmd.spawn_suspended().expect("the held spawn");
    let pidfd = pidfd_of(&held);
    std::fs::remove_file(&tool).expect("remove the program");

    let err = held.resume().expect_err("a removed program does not start");
    assert!(matches!(&err, Error::Io(_)), "{err:?}");
    assert_eq!(crate::error::first_os_code(&err), Some(libc::ENOENT), "{err:?}");
    assert_reaped(&pidfd);
    assert!(!marker.exists(), "the program never ran");
}

/// A held spawn does not look at a program named with a `/`: a missing one is `resume`'s error, the
/// `execve`'s `ENOENT`, not started, and the child is reaped.
///
/// Mutant: the parent looks the name up, and the spawn fails.
#[skuld::test]
fn resume_of_a_held_child_whose_located_program_is_missing_fails_not_started() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.args(["./missing"]).current_dir(dir.path());
    let held = cmd.spawn_suspended().expect("the held spawn looks at no program");
    let pidfd = pidfd_of(&held);

    let err = held.resume().expect_err("a missing program does not start");
    assert!(matches!(&err, Error::Io(_)), "{err:?}");
    assert_eq!(crate::error::first_os_code(&err), Some(libc::ENOENT), "{err:?}");
    assert_reaped(&pidfd);
}

/// A release this process cannot send (a seccomp filter on the resuming thread refuses its `sendto`)
/// never reached the child, which never ran: `resume` fails not started, with the send's error, and the
/// child is reaped. No other errno of the send is reachable: the child's end gone is the wait's answer.
///
/// Mutants: a send that fails for any reason is taken as the child's end gone; a failed send is one
/// whose program may have started.
#[skuld::test]
fn resume_whose_release_cannot_be_sent_fails_not_started() {
    // Its own process: the filter stays on the resuming thread.
    let Some(_done) = own_process(
        test_path!(resume_whose_release_cannot_be_sent_fails_not_started),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let (_dir, marker) = marker();
    let held = touch(&marker).spawn_suspended().expect("the held spawn");
    let pidfd = pidfd_of(&held);
    let mut filter = refusing(libc::SYS_sendto, &[]);
    let program = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_mut_ptr(),
    };
    // SAFETY: a valid program, which the kernel copies.
    assert_eq!(unsafe { install(&program) }, Ok(()), "install the refusal of sendto");

    let err =
        crate::child::spawn::failure::expect_not_started(held.resume().expect_err("an unsent release does not resume"));
    assert!(
        matches!(&err, Error::Io(_)) && Report(&err).to_string().contains(super::platform::RELEASE),
        "{err:?}"
    );
    assert_eq!(crate::error::first_os_code(&err), Some(libc::EPERM), "{err:?}");
    assert_reaped(&pidfd);
    assert!(!marker.exists(), "the program never ran");
}

/// A held spawn whose identity read fails never released its child: not started, the child reaped, and
/// the program never ran.
///
/// Mutant: the held identity-read failure is one whose program may have started.
#[skuld::test]
fn a_held_spawn_whose_identity_read_fails_is_not_started() {
    assert_a_failed_held_spawn_is_not_started(crate::child::spawn::fault::set_force_identity_vanished);
}

/// A held spawn whose attach fails never released its child: not started, the child reaped, and the
/// program never ran.
///
/// Mutant: the held attach failure is one whose program may have started.
#[skuld::test]
fn a_held_spawn_whose_attach_fails_is_not_started() {
    assert_a_failed_held_spawn_is_not_started(crate::child::spawn::fault::set_force_attach_failure);
}

/// A held spawn whose attach fails while the kill of its child is refused (as a seccomp filter refuses it,
/// with an errno of its own) is not started: its one warn names the child it leaves, and its return closes
/// the gate, on which the child ends by itself, unrun.
///
/// Mutants: the failed spawn leaves the gate open; a pidfd says its kill is refused for permission alone;
/// a refused kill of a child that never ran is asserted against.
#[skuld::test]
fn a_held_spawn_whose_attach_fails_and_whose_kill_is_refused_leaves_a_child_that_ends_unrun() {
    let own_sockets = || -> Vec<(i32, String)> {
        descriptors_of(std::process::id() as libc::pid_t)
            .into_iter()
            .filter(|(_, name)| name.starts_with("socket:"))
            .collect()
    };
    crate::log_capture::install();
    let (_dir, marker) = marker();
    let sockets_before = own_sockets();
    let mark = crate::log_capture::mark();
    let refused = crate::signal::seams::fail_kills_with(libc::ENOSYS);
    crate::child::spawn::fault::set_force_attach_failure(true);
    let spawned = touch(&marker).spawn_suspended();
    crate::child::spawn::fault::set_force_attach_failure(false);
    drop(refused);

    let err =
        crate::child::spawn::failure::expect_not_started(spawned.expect_err("the forced failure fails the spawn"));
    assert!(matches!(&err, Error::Containment { .. }), "the attach's error: {err:?}");
    let Some(crate::identity::Resolved::Found(id)) = crate::child::spawn::fault::take_captured() else {
        panic!("the seam captured no identity of the child");
    };
    let warns = crate::log_capture::warns_since(mark, "");
    assert_eq!(warns.len(), 1, "one warn for the failed spawn: {warns:?}");
    let errno = std::io::Error::from_raw_os_error(libc::ENOSYS).to_string();
    assert!(
        warns[0].contains(&id.pid().to_string()) && warns[0].contains(&errno),
        "the warn names the child and the refusal: {warns:?}"
    );
    // The gate is a socket pair. Checked before the wait, which an open gate would hold for ever.
    assert_eq!(own_sockets(), sockets_before, "the failed spawn closed the gate");

    let pid = Pid::from_raw(id.pid() as i32).expect("a positive pid");
    let ended = waitid(WaitId::Pid(pid), WaitIdOptions::EXITED)
        .expect("the child is left for this process to reap")
        .expect("a blocking waitid returns an ended child");
    assert_eq!(
        ended.exit_status(),
        Some(crate::child::spawn::fork_spawn::STEP_EXIT),
        "the child ended by itself, in its hold: {ended:?}"
    );
    assert!(!marker.exists(), "the program never ran");
}

/// The held spawn of `touch` with the failure `force` arms forced: not started, the child reaped, and no
/// marker.
#[track_caller]
fn assert_a_failed_held_spawn_is_not_started(force: fn(bool)) {
    let (_dir, marker) = marker();
    force(true);
    let spawned = touch(&marker).spawn_suspended();
    force(false);
    crate::child::spawn::failure::expect_not_started(spawned.expect_err("the forced failure fails the spawn"));
    crate::child::spawn::fault::assert_child_reaped(
        crate::child::spawn::fault::take_captured().expect("the seam captured the child's identity"),
    );
    assert!(!marker.exists(), "the program never ran");
}

/// `kill_on_drop(false)`, set before the held spawn, is the resumed child's: dropping it leaves the
/// child running.
///
/// Mutant: `resume` leaves the held spawn's forced `kill_on_drop` on.
#[skuld::test]
fn a_resumed_childs_drop_with_kill_on_drop_off_leaves_it_running() {
    use std::io::{BufRead as _, Write as _};

    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.args(["/bin/cat"]).kill_on_drop(false);
    cmd.stdin(crate::Stdio::pipe()).expect("stdin pipe");
    cmd.stdout(crate::Stdio::pipe()).expect("stdout pipe");
    let mut child = cmd.spawn_suspended().expect("the held spawn").resume().expect("resume");
    let pidfd = rustix::process::pidfd_open(
        Pid::from_raw(child.pid() as i32).expect("a positive pid"),
        PidfdFlags::empty(),
    )
    .expect("pidfd_open of the child");
    let mut stdin = child.stdin().expect("piped stdin");
    let mut stdout = std::io::BufReader::new(child.stdout().expect("piped stdout"));

    drop(child);

    // A write to a dead child fails; the read then says so.
    _ = stdin.write_all(b"alive\n");
    let mut line = String::new();
    _ = stdout.read_line(&mut line);
    assert_eq!(line, "alive\n", "the child runs after the drop");
    crate::identity::pidfd_send_signal(pidfd.as_fd(), libc::SIGKILL, 0).expect("SIGKILL the child");
    waitid(WaitId::PidFd(pidfd.as_fd()), WaitIdOptions::EXITED).expect("reap the child");
}

/// The held spawn of `touch`, contained by `mode`, whose placement report the spawn could not read, so its
/// attach fails: what the spawn returned.
fn held_spawn_of_unread_placement(marker: &Path, mode: crate::ContainMode) -> Result<SuspendedChild, Error> {
    let mut cmd = touch(marker);
    cmd.contain_with(mode);
    crate::containment::cgroup::fault::set_force_unread_report(libc::EIO);
    let spawned = cmd.spawn_suspended();
    assert_eq!(
        crate::containment::cgroup::fault::take_force_unread_report(),
        None,
        "the spawn recorded the unread report"
    );
    spawned
}

/// A held spawn whose attach fails and whose attach's cleanup fails too (its process group's kill, which
/// only a `BestEffort` attach sends beside its leaf's, is refused) is not started, and says the cleanup's
/// failure in the spawn's one warn, not a line of its own.
///
/// Mutant: the cleanup's failures are logged one warn each, beside the spawn's.
#[skuld::test]
fn a_held_spawn_whose_attach_cleanup_fails_says_it_in_its_one_warn(#[fixture(cgroup)] _group: &Group) {
    crate::log_capture::install();
    let (_dir, marker) = marker();
    let mark = crate::log_capture::mark();
    let refused = crate::containment::unix::fault::refuse_group_sends();
    let spawned = held_spawn_of_unread_placement(&marker, crate::ContainMode::BestEffort);
    drop(refused);

    crate::child::spawn::failure::expect_not_started(spawned.expect_err("an unread placement fails the attach"));
    let warns = crate::log_capture::warns_since(mark, "");
    assert_eq!(warns.len(), 1, "one warn for the failed spawn: {warns:?}");
    assert!(
        warns[0].contains("killing the process group") && warns[0].contains("teardown after a failed spawn"),
        "the spawn's one warn says the refused group kill: {warns:?}"
    );
    crate::test_child::assert_no_child_of_this_thread("a held spawn whose attach failed");
    assert!(!marker.exists(), "the program never ran");
}

/// A held `Strongest` spawn that fails after its clone and whose leaf's `cgroup.kill` is refused is not started,
/// and says the refusal in the spawn's one warn and in no other: the leaf's own warn is of the leaf left behind.
/// So for a failed attach, and for an identity read that finds the child gone.
///
/// Mutants: the refusal is only in the leaf's warn; it is in both.
#[skuld::test]
fn a_held_spawn_whose_leafs_kill_is_refused_says_it_in_its_one_warn(#[fixture(cgroup)] _group: &Group) {
    fn unread_placement(marker: &Path) -> Result<SuspendedChild, Error> {
        held_spawn_of_unread_placement(marker, crate::ContainMode::Strongest)
    }
    fn vanished_identity(marker: &Path) -> Result<SuspendedChild, Error> {
        let mut cmd = touch(marker);
        cmd.contain_with(crate::ContainMode::Strongest);
        crate::child::spawn::fault::set_force_identity_vanished(true);
        let spawned = cmd.spawn_suspended();
        crate::child::spawn::fault::set_force_identity_vanished(false);
        spawned
    }

    crate::log_capture::install();
    for (what, spawn) in [
        ("a failed attach", unread_placement as fn(&Path) -> _),
        ("a vanished identity", vanished_identity),
    ] {
        let (_dir, marker) = marker();
        let mark = crate::log_capture::mark();
        let refused = crate::containment::cgroup::fault::fail_next_kill_write();
        let spawned = spawn(&marker);
        drop(refused);
        // The subject leaves it: a refused kill's leaf is left behind.
        remove_leaves_reported_left(mark, "the kill through it failed");

        crate::child::spawn::failure::expect_not_started(spawned.expect_err("the forced failure fails the spawn"));
        let warns = crate::log_capture::warns_since(mark, "");
        assert_eq!(warns.len(), 2, "{what}: the spawn's and the leaf's: {warns:?}");
        let refusal = std::io::Error::from_raw_os_error(libc::EIO).to_string();
        let refusals: Vec<_> = warns
            .iter()
            .filter(|warn| warn.contains("the kernel refused the write of"))
            .collect();
        assert_eq!(refusals.len(), 1, "{what}: the refusal is said once: {warns:?}");
        assert!(
            refusals[0].contains(&refusal) && refusals[0].contains("teardown after a failed spawn"),
            "{what}: the spawn's one warn says it: {warns:?}"
        );
        crate::test_child::assert_no_child_of_this_thread(what);
        assert!(!marker.exists(), "{what}: the program never ran");
    }
}

/// A held spawn whose attach fails after a look at the child's pidfd failed (a seccomp filter on the
/// spawning thread refuses its polls from the placement's check on) is not started, and its teardown,
/// whose wait on the pidfd fails too, does not take the failed wait as a broken contract.
///
/// Mutant: the teardown asserts that the wait on a pidfd does not fail.
#[skuld::test]
fn a_held_spawn_whose_attach_cannot_look_at_its_pidfd_is_not_started(#[fixture(cgroup)] _group: &Group) {
    // Its own process: the filter stays on the spawning thread.
    let Some(_done) = own_process(
        test_path!(a_held_spawn_whose_attach_cannot_look_at_its_pidfd_is_not_started),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    crate::log_capture::install();
    let (_dir, marker) = marker();
    let mark = crate::log_capture::mark();
    let _refuse = crate::containment::cgroup::fault::set_on_take_placement(|| {
        #[cfg(target_arch = "x86_64")]
        let calls = [libc::SYS_ppoll, libc::SYS_poll];
        #[cfg(not(target_arch = "x86_64"))]
        let calls = [libc::SYS_ppoll];
        for call in calls {
            let mut filter = refusing(call, &[]);
            let program = libc::sock_fprog {
                len: filter.len() as u16,
                filter: filter.as_mut_ptr(),
            };
            // SAFETY: a valid program, which the kernel copies.
            assert_eq!(unsafe { install(&program) }, Ok(()), "install the refusal of {call}");
        }
    });
    let spawned = held_spawn_of_unread_placement(&marker, crate::ContainMode::Strongest);

    crate::child::spawn::failure::expect_not_started(spawned.expect_err("an unread placement fails the attach"));
    // The teardown may have left the killed child uncollected: it ends, killed through its leaf.
    // SAFETY: a blocking `waitpid` of any child of this process, with no status buffer.
    let waited = unsafe { libc::waitpid(-1, std::ptr::null_mut(), 0) };
    assert!(
        waited > 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD),
        "reap the held child: {}",
        std::io::Error::last_os_error()
    );
    crate::test_child::assert_no_child_of_this_thread("a held spawn whose attach failed");
    assert!(!marker.exists(), "the program never ran");
    remove_leaves_reported_left(mark, "its drain could not be watched");
}

/// Removes the leaves reported left behind since `mark` for `reason`, which the test forced. One left for another
/// reason, or with no report, is `StrayLeaves`'.
fn remove_leaves_reported_left(mark: usize, reason: &str) {
    let warns = crate::log_capture::warns_since(mark, reason);
    let own = crate::test_groups::cgroup_leaf::own_cgroup().expect("this process's cgroup");
    for entry in std::fs::read_dir(&own).expect("list the own cgroup") {
        let leaf = entry.expect("list the own cgroup").path();
        let report = format!("{} was not removed", leaf.display());
        if warns.iter().any(|warn| warn.contains(&report)) {
            // Waits without `poll` or `ppoll`, which a test's filter may refuse on this thread.
            crate::test_groups::cgroup_leaf::drain_and_remove_leaf(&leaf);
        }
    }
}
