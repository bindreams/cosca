//! Tests for `open_verified_with`. On >= 6.16 the real syscall answers `ESRCH` for a reaped
//! process-group leader and never reaches the `EINVAL`/`ENOENT` arm, so each real-syscall test has a
//! twin that states the `pidfd_open` answer on a `FakeKernel`. The real live non-leader tid case lives
//! in `tests/linux_pidfd_wait.rs`.

use std::os::fd::AsRawFd as _;

use rustix::io::Errno;
use rustix::process::{getpid, pidfd_open, Pid, PidfdFlags};

use super::open_verified_error_with;
use crate::error::Error;
use crate::identity::stat_parse::stat_fixture_with_threads;
use crate::identity::{Existence, FakeKernel, HostKernel, Key, ProcessId, UNREADABLE_STATUS_REASON};

/// A pid that no live process is expected to hold; only its `pidfd_open` row exists.
const FABRICATED: u32 = 4242;

fn fabricated_id() -> ProcessId {
    ProcessId::from_parts_for_test(FABRICATED, Key::for_test(1))
}

#[path = "open_tests/fixture.rs"]
mod fixture;

use fixture::{
    build_reaped_pgid_leader, force_l_close_range_failure, force_panic_after_fixture, try_build_reaped_pgid_leader,
    ChildStep,
};

/// A tid that is live but not a thread-group leader, for as long as this value lives.
pub(super) struct LiveNonLeaderTid {
    pub(super) id: ProcessId,
    stop_tx: Option<std::sync::mpsc::Sender<()>>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl LiveNonLeaderTid {
    pub(super) fn spawn() -> Self {
        let (tid_tx, tid_rx) = std::sync::mpsc::channel();
        let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
        let worker = std::thread::spawn(move || {
            // SAFETY: SYS_gettid takes no arguments and always succeeds.
            let tid = unsafe { libc::syscall(libc::SYS_gettid) } as libc::pid_t;
            tid_tx.send(tid).expect("send tid to the test thread");
            _ = stop_rx.recv();
        });
        let tid = tid_rx.recv().expect("recv tid from the worker thread");
        // The `/proc` path: the rows that use it state a host before Linux 6.9, where a thread's
        // identity is its `starttime`.
        let id = crate::identity::ticks_id(tid as u32);
        assert_ne!(
            id.pid(),
            std::process::id(),
            "the tid must not be this process's own thread-group leader pid"
        );
        LiveNonLeaderTid {
            id,
            stop_tx: Some(stop_tx),
            worker: Some(worker),
        }
    }
}

impl Drop for LiveNonLeaderTid {
    fn drop(&mut self) {
        drop(self.stop_tx.take());
        if let Some(worker) = self.worker.take() {
            _ = worker.join();
        }
    }
}

/// A reaped process-group leader whose group lives on reports exited. Real syscall: `EINVAL` on
/// < 6.16, `ESRCH` on >= 6.16 (the arm is then not reached; see the forced twin).
#[skuld::test]
fn exited_through_open_reports_exited_for_a_reaped_pgid_leader() {
    let (l_id, fixture) = build_reaped_pgid_leader();
    assert_eq!(
        l_id.exists(),
        Existence::Gone,
        "a reaped leader must read Gone even while its pid number stays a live PGID"
    );

    let result = crate::test_child::exited_through_open(l_id, None);
    assert!(
        matches!(result, Ok(true)),
        "exited_through_open on a reaped group leader whose group lives on must report exited \
         (Ok(true)), not {result:?}"
    );

    fixture.release_and_confirm_m_exited();
}

/// Twin of the test above with `pidfd_open` stated to answer `EINVAL`, so the `INVAL`/`NOENT` arm
/// runs on any kernel.
#[skuld::test]
fn open_verified_is_gone_for_a_reaped_pgid_leader_when_pidfd_open_says_einval() {
    let (l_id, fixture) = build_reaped_pgid_leader();
    assert_eq!(
        l_id.exists(),
        Existence::Gone,
        "a reaped leader must read Gone even while its pid number stays a live PGID"
    );

    let kernel = FakeKernel::over(&HostKernel).on_pidfd_open(l_id.pid(), Err(Errno::INVAL));
    let result = open_verified_error_with(&kernel, l_id);
    assert!(
        matches!(result, Ok(None)),
        "an EINVAL on a reaped group leader whose group lives on must be gone (Ok(None)), not {result:?}"
    );

    fixture.release_and_confirm_m_exited();
}

/// A reaped leader is gone whatever `/proc` view this process has: `kill(pid, 0)` answering `ESRCH`
/// needs no `/proc`.
#[skuld::test]
fn open_verified_is_gone_for_a_reaped_pgid_leader_whatever_the_proc_view() {
    let (l_id, fixture) = build_reaped_pgid_leader();
    let refused = || FakeKernel::over(&HostKernel).on_pidfd_open(l_id.pid(), Err(Errno::INVAL));
    for (view, kernel) in [
        ("diverged", refused().diverged_view()),
        ("unreadable", refused().unreadable_view()),
    ] {
        let result = open_verified_error_with(&kernel, l_id);
        assert!(
            matches!(result, Ok(None)),
            "a reaped leader is gone under a {view} view, got {result:?}"
        );
    }

    fixture.release_and_confirm_m_exited();
}

/// A live non-leader tid whose `pidfd_open` answers `EINVAL` (< 6.16) or `ENOENT` (>= 6.16) is
/// `NotThreadGroupLeader` carrying the pid and the errno, not gone.
#[skuld::test]
fn open_verified_on_a_live_non_leader_tid_is_not_thread_group_leader_whichever_errno() {
    let worker = LiveNonLeaderTid::spawn();
    let id = worker.id;

    for errno in [Errno::INVAL, Errno::NOENT] {
        let kernel = FakeKernel::over(&HostKernel).on_pidfd_open(id.pid(), Err(errno));
        match open_verified_error_with(&kernel, id) {
            Err(Error::NotThreadGroupLeader { pid, source, .. }) => {
                assert_eq!(pid, id.pid());
                assert_eq!(crate::error::first_os_code(&*source), Some(errno.raw_os_error()));
            }
            other => panic!("{errno} on a live non-leader tid must be NotThreadGroupLeader, got {other:?}"),
        }
    }
}

/// The start of every `Unassessable` message.
const UNASSESSABLE: &str = "identity could not be confirmed";

/// `Unassessable` carrying `needles` in its message, with an OS error as `source()` iff
/// `expect_source`, and logged nothing on this thread (`marker` would find the record): the caller
/// that returns the error passes it on, and one that drops it warns.
fn assert_unassessable_with_cause(
    result: Result<bool, crate::error::Error>,
    needles: &[&str],
    expect_source: bool,
    marker: &str,
    mark: usize,
) -> crate::error::Error {
    use std::error::Error as _;

    let err = match result {
        Err(e @ crate::error::Error::Unassessable { .. }) => e,
        other => panic!("expected Unassessable, got {other:?}"),
    };
    let text = err.to_string();
    for needle in needles {
        assert!(text.contains(needle), "{needle:?} missing from the message: {text}");
    }
    assert_eq!(
        err.source().is_some(),
        expect_source,
        "source() must be the OS error behind the cause, when there is one: {text}"
    );
    let levels: Vec<_> = crate::log_capture::records_since_on_current_thread(mark, marker)
        .into_iter()
        .map(|(level, _)| level)
        .collect();
    assert_eq!(levels, Vec::<log::Level>::new(), "the open must log nothing: {text}");
    err
}

/// A live non-leader tid under a DIVERGED view: `Unassessable` naming the view and the
/// `pidfd_open` errno, never a raw errno (a bare `NotFound` from `ENOENT` on 6.16+ reads as "gone").
#[skuld::test]
fn open_verified_on_a_live_non_leader_tid_is_unassessable_when_the_proc_view_is_diverged() {
    crate::log_capture::install();
    let worker = LiveNonLeaderTid::spawn();
    let marker = format!("pid {} identity could not be confirmed", worker.id.pid());
    let mark = crate::log_capture::mark();
    let kernel = FakeKernel::over(&HostKernel)
        .on_pidfd_open(worker.id.pid(), Err(Errno::NOENT))
        .diverged_view();
    let result = open_verified_error_with(&kernel, worker.id).map(|fd| fd.is_some());
    let err = assert_unassessable_with_cause(result, &["outer pid namespace"], true, &marker, mark);
    assert_eq!(crate::error::first_os_code(&err), Some(libc::ENOENT), "{err:?}");
    assert!(!err.to_string().contains("pidfd_open"), "{err}");
    let report = crate::error::said(&err);
    assert!(report.contains("pidfd_open"), "{report}");
}

/// Twin for a view that could not be established: the reason is in the message, and the view's
/// errno and the `pidfd_open` errno are both below it, as the members of a `Several`, the view's
/// first. Mutant: the `pidfd_open` errno is a note in the message, or is dropped.
#[skuld::test]
fn open_verified_on_a_live_non_leader_tid_is_unassessable_when_the_proc_view_is_unreadable() {
    crate::log_capture::install();
    let worker = LiveNonLeaderTid::spawn();
    let marker = format!("pid {} identity could not be confirmed", worker.id.pid());
    let mark = crate::log_capture::mark();
    let kernel = FakeKernel::over(&HostKernel)
        .on_pidfd_open(worker.id.pid(), Err(Errno::INVAL))
        .unreadable_view();
    let result = open_verified_error_with(&kernel, worker.id).map(|fd| fd.is_some());
    let err = assert_unassessable_with_cause(result, &[UNREADABLE_STATUS_REASON], true, &marker, mark);
    assert_eq!(crate::error::first_os_code(&err), Some(libc::EIO), "{err:?}");
    assert!(!err.to_string().contains("pidfd_open"), "{err}");
    let Some(crate::error::Error::Unassessable {
        source: Some(source), ..
    }) = Some(&err)
    else {
        unreachable!("asserted above");
    };
    let crate::error::Error::Several(causes) = &**source else {
        panic!("expected Several, got {source:?}");
    };
    let codes: Vec<_> = causes.iter().map(|c| crate::error::first_os_code(&**c)).collect();
    assert_eq!(codes, [Some(libc::EIO), Some(libc::EINVAL)]);
}

/// A non-leader tid that has exited but is not yet reaped (a ptraced zombie thread) reads
/// `Present` but `Dead`: gone, not an error. Its `stat` is stated here; the real ptrace fixture is
/// in `tests/linux_pidfd_wait.rs`.
#[skuld::test]
fn open_verified_on_a_dead_non_leader_tid_is_gone() {
    let worker = LiveNonLeaderTid::spawn();
    let id = worker.id;

    let kernel = FakeKernel::over(&HostKernel)
        .on_pidfd_open(id.pid(), Err(Errno::NOENT))
        .on_read(
            &format!("{}/stat", id.pid()),
            Ok(&stat_fixture_with_threads("Z", id.key().ticks(), 2)),
        );
    let result = open_verified_error_with(&kernel, id);
    assert!(
        matches!(result, Ok(None)),
        "a Present but Dead non-leader tid must be gone (Ok(None)), not {result:?}"
    );
}

/// The `Unknown` branch of the `INVAL`/`NOENT` arm can't be produced for real, so the errno and the
/// refused `stat` are stated. Unknown must be `Unassessable` carrying the errno, never gone.
#[skuld::test]
fn open_verified_is_unassessable_when_the_einval_arms_exists_is_unknown() {
    crate::log_capture::install();
    let mark = crate::log_capture::mark();
    let own = crate::identity::ticks_id(std::process::id());
    let kernel = FakeKernel::over(&HostKernel)
        .same_view()
        .on_pidfd_open(own.pid(), Err(Errno::INVAL))
        .on_read(&format!("{}/stat", own.pid()), Err(libc::EACCES));
    let result = open_verified_error_with(&kernel, own);
    let err = assert_unassessable_with_cause(
        result.map(|fd| fd.is_some()),
        &["existence query"],
        true,
        UNASSESSABLE,
        mark,
    );
    let report = crate::error::said(&err);
    assert!(report.contains("pidfd_open"), "{report}");
}

/// A panic between building the fixture and releasing it must still tear down `L` and `M`.
/// `catch_unwind`, not a subprocess: the fixture's `Drop` runs on this thread's unwind, the path a
/// real assertion failure takes.
#[skuld::test]
fn a_panic_before_release_still_tears_down_l_and_m() {
    let probe: std::cell::RefCell<Option<rustix::fd::OwnedFd>> = std::cell::RefCell::new(None);
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let (_l_id, fixture) = build_reaped_pgid_leader();
        let m_pid = rustix::process::Pid::from_raw(fixture.m_pid).expect("M's pid is positive");
        *probe.borrow_mut() = Some(
            rustix::process::pidfd_open(m_pid, rustix::process::PidfdFlags::empty()).expect("open a probe pidfd on M"),
        );
        panic!("forced panic between building the fixture and releasing it");
    }));
    assert!(unwound.is_err(), "the forced panic must actually unwind");

    // M is not this process's child, so its exit is observable only through the pidfd. Wait for
    // that event (no timeout: teardown has completed, M's exit is in flight), then require the
    // probe to be readable without blocking.
    let probe = probe.into_inner().expect("the probe pidfd was opened before the panic");
    let mut fds = [rustix::event::PollFd::new(&probe, rustix::event::PollFlags::IN)];
    crate::wait::poll_ready(&mut fds).expect("wait for M's exit");
    assert!(
        crate::wait::any_ready_now(&mut fds).expect("poll the probe pidfd"),
        "M must have exited once the panicking fixture unwound and dropped"
    );
    assert!(fds[0].revents().contains(rustix::event::PollFlags::IN));
}

/// A panic inside `build_reaped_pgid_leader` while `L` is still blocked must tear `L` down:
/// afterwards `L` is reaped, so `waitpid(L)` answers `ECHILD`.
#[skuld::test]
fn a_panic_mid_handshake_before_release_reaps_l() {
    let forced = force_panic_after_fixture();
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(build_reaped_pgid_leader));
    assert!(unwound.is_err(), "the forced panic must actually unwind");
    let l_pid = forced.fired_l_pid().expect("the forced panic fired inside the build");

    let mut status = 0;
    // SAFETY: `status` is a valid out-param. If L was not reaped this waits for it, which exits on
    // the EOF the unwound fixture's fds gave it.
    let r = unsafe { libc::waitpid(l_pid, &mut status, 0) };
    assert_eq!(
        (r, std::io::Error::last_os_error().raw_os_error()),
        (-1, Some(libc::ECHILD)),
        "L must already have been reaped by the unwound fixture"
    );
}

/// `L` failing its `close_range` step (Linux < 5.9) is reported as that step, not as an opaque
/// short read.
#[skuld::test]
fn a_failed_close_range_in_l_is_reported_as_that_step() {
    let forced = force_l_close_range_failure();
    let result = try_build_reaped_pgid_leader();
    drop(forced);
    match result {
        Err(e) => assert_eq!(e.l_step(), Some(ChildStep::CloseRange), "{e}"),
        Ok(_) => panic!("the forced close_range failure must fail the build"),
    }
}

/// Every step has its own exit code, and the code maps back to the step.
#[skuld::test]
fn child_step_exit_codes_round_trip_and_are_distinct() {
    for (i, a) in ChildStep::ALL.into_iter().enumerate() {
        assert_eq!(ChildStep::from_exit_code(a.exit_code()), Some(a));
        for b in ChildStep::ALL[i + 1..].iter() {
            assert_ne!(a.exit_code(), b.exit_code(), "{a:?} vs {b:?}");
        }
    }
}

// The proof of an opened pidfd before Linux 6.9 =====

/// This process on a host before Linux 6.9, whose `pidfd_open` gives its own pidfd.
pub(super) fn own_before_pidfs() -> FakeKernel<'static> {
    let pidfd = pidfd_open(getpid(), PidfdFlags::empty()).expect("pidfd_open of this process");
    FakeKernel::over(&HostKernel).live_without_pidfs(std::process::id(), pidfd)
}

/// A live process opens, on the real `/proc`.
///
/// Mutant: every opened pidfd is `Unassessable`.
#[skuld::test]
fn open_verified_accepts_a_live_target() {
    let own = crate::identity::ticks_id(std::process::id());
    let real = open_verified_error_with(&HostKernel, own);
    assert!(matches!(real, Ok(Some(_))), "got {real:?}");
}

/// The caller's own `fdinfo` proves nothing and is not read: with every read of it refused, as before Linux
/// 5.14 to a caller that is not dumpable, a live process opens by its id and by its pid.
///
/// Mutant: either open reads the pidfd's `fdinfo`.
#[skuld::test]
fn an_open_before_pidfs_reads_no_fdinfo() {
    /// Above every descriptor number of this test's process.
    const NUMBERS: i32 = 256;

    let own = std::process::id();
    let id = crate::identity::ticks_id(own);
    let mut kernel = own_before_pidfs();
    for fd in 0..NUMBERS {
        kernel = kernel.on_read(&format!("thread-self/fdinfo/{fd}"), Err(libc::EACCES));
    }
    let by_id = open_verified_error_with(&kernel, id);
    let by_pid = super::open_pid_with(&kernel, own).map(|opened| opened.map(|(_, fd)| fd));
    let (Ok(Some(by_id)), Ok(Some(by_pid))) = (&by_id, &by_pid) else {
        panic!("by id: {by_id:?}, by pid: {by_pid:?}");
    };
    for pidfd in [by_id, by_pid] {
        assert!(pidfd.as_raw_fd() < NUMBERS, "a row states this pidfd's fdinfo");
    }
}

/// The running kernel's major and minor version.
fn kernel_version() -> (u32, u32) {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").expect("the kernel release");
    let mut parts = release
        .split(|c: char| !c.is_ascii_digit())
        .map(|part| part.parse().ok());
    match (parts.next().flatten(), parts.next().flatten()) {
        (Some(major), Some(minor)) => (major, minor),
        _ => panic!("a release that starts with no version: {release}"),
    }
}

/// A caller that is not dumpable (a daemon that dropped its uid with no `exec`) opens another process and kills
/// it. Before Linux 5.14 it may not read its own `fdinfo` without a capability. nextest runs each test in a process
/// of its own, so the flag stays in this one.
///
/// Mutant: either open reads the pidfd's `fdinfo` (caught on a kernel before 5.14).
#[skuld::test]
fn a_caller_that_is_not_dumpable_opens_and_kills_a_process() {
    use std::os::unix::process::ExitStatusExt as _;

    let (mut child, id) = crate::test_child::live_exiting_member();
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable).expect("PR_SET_DUMPABLE 0");
    let own = pidfd_open(getpid(), PidfdFlags::empty()).expect("pidfd_open of this process");
    let fdinfo = std::fs::read_to_string(format!("/proc/thread-self/fdinfo/{}", own.as_raw_fd()));
    let held = rustix::thread::capabilities(None).expect("capget").effective;
    if kernel_version() < (5, 14) && held.is_empty() {
        let refused = fdinfo.expect_err("a process that is not dumpable reads its own fdinfo");
        assert_eq!(refused.raw_os_error(), Some(libc::EACCES), "{refused:?}");
    }

    let by_pid = crate::Process::open_pid(id.pid())
        .expect("the open by pid is not an error")
        .expect("the live child opens by its pid");
    assert_eq!(by_pid.id(), id);
    let by_id = crate::Process::open(id)
        .expect("the open by id is not an error")
        .expect("the live child opens by its id");
    by_id.kill().expect("the kill is delivered");

    let status = child.wait().expect("reap the killed child");
    assert_eq!(status.signal(), Some(libc::SIGKILL), "{status:?}");
}

/// A `/proc` of an outer pid namespace says nothing of the pid, though its `stat` shows the id's own start time.
///
/// Mutant: the view is not asked (the open succeeds).
#[skuld::test]
fn open_verified_is_unassessable_through_an_outer_namespaces_proc_whatever_its_stat_shows() {
    crate::log_capture::install();
    let mark = crate::log_capture::mark();
    let own = crate::identity::ticks_id(std::process::id());
    let result = open_verified_error_with(&own_before_pidfs().diverged_view(), own);
    assert_unassessable_with_cause(
        result.map(|fd| fd.is_some()),
        &["outer pid namespace"],
        false,
        UNASSESSABLE,
        mark,
    );
}

/// A refused `openat2` of the view's `self/status` is `Unsupported` with the refusing errno as its cause, as a
/// refused `/proc` open is.
///
/// Mutant: a view that could not be read is always `Unassessable`.
#[skuld::test]
fn open_verified_is_unsupported_when_the_views_status_read_is_refused() {
    let own = crate::identity::ticks_id(std::process::id());
    for errno in [libc::ENOSYS, libc::EPERM, libc::ENODEV] {
        let kernel = own_before_pidfs().on_read("self/status", Err(errno));
        match open_verified_error_with(&kernel, own) {
            Err(ref e @ Error::Unsupported { .. }) => {
                assert_eq!(crate::error::first_os_code(e), Some(errno), "{e:?}")
            }
            other => panic!("{errno}: expected Unsupported, got {other:?}"),
        }
    }
}

/// Where `/proc` does not say who holds the pid (a hidden `stat`, no view), the opened pidfd says whether the
/// process it names has exited, and then the id's has too: gone. While that runs, the open is `Unassessable`: it
/// may be another process. The pidfd is a pipe, which reads as an exited process's once its writer is gone.
///
/// Mutants: the pidfd is not polled (`Unassessable` for an exited one); every failure is gone (`None` for a running
/// one).
#[skuld::test]
fn an_opened_pid_that_proc_does_not_show_is_gone_once_its_process_has_exited() {
    let id = fabricated_id();
    let pid = id.pid();
    let target = Pid::from_raw(pid as i32).expect("a positive pid");
    for (unread, exited) in [("stat", true), ("stat", false), ("view", true), ("view", false)] {
        let (pidfd, writer) = std::io::pipe().expect("a pipe");
        let _running = (!exited).then_some(writer);
        let kernel = FakeKernel::over(&HostKernel)
            .live_without_pidfs(pid, pidfd.into())
            .on_signal_probe(target, Ok(()));
        let kernel = match unread {
            "stat" => kernel.same_view().on_read(&format!("{pid}/stat"), Err(libc::ENOENT)),
            _ => kernel.unreadable_view(),
        };
        let result = open_verified_error_with(&kernel, id);
        if exited {
            assert!(matches!(result, Ok(None)), "{unread} unread, exited: {result:?}");
        } else {
            assert!(
                matches!(result, Err(Error::Unassessable { .. })),
                "{unread} unread, running: {result:?}"
            );
        }
    }
}

/// Where `/proc` does not say who holds the pid and the `poll` of the opened pidfd fails too, the open by id and
/// the one by pid are `Unassessable` with both failures, the `/proc` one first. The write end of a pipe with no reader
/// polls `POLLERR`.
///
/// Mutants: a failed poll is gone (`None`); it is dropped (no `POLLERR` in the error).
#[skuld::test]
fn an_open_whose_proc_read_and_poll_both_fail_names_both() {
    let id = fabricated_id();
    let pid = id.pid();
    let target = Pid::from_raw(pid as i32).expect("a positive pid");
    let kernel = |unread: &str| {
        let (_, unpollable) = std::io::pipe().expect("a pipe");
        let kernel = FakeKernel::over(&HostKernel)
            .live_without_pidfs(pid, unpollable.into())
            .on_signal_probe(target, Ok(()));
        match unread {
            "stat" => kernel.same_view().on_read(&format!("{pid}/stat"), Err(libc::EIO)),
            _ => kernel.unreadable_view(),
        }
    };
    for unread in ["stat", "view"] {
        let by_id = open_verified_error_with(&kernel(unread), id).map(|fd| fd.is_some());
        let by_pid = super::open_pid_with(&kernel(unread), pid)
            .map(|opened| opened.is_some())
            .map_err(crate::os_process::OpenFailure::into_open_error);
        for (by, result) in [("id", by_id), ("pid", by_pid)] {
            let Err(error @ Error::Unassessable { .. }) = result else {
                panic!("{unread} unread, by {by}: {result:?}");
            };
            let failures: Vec<String> = error
                .failures_below()
                .into_iter()
                .map(|e| crate::error::said(e))
                .collect();
            assert!(
                failures.last().is_some_and(|last| last.contains("POLLERR")),
                "{unread} unread, by {by}: {failures:?}"
            );
            if unread == "stat" {
                assert_eq!(
                    crate::error::first_os_code(&error),
                    Some(libc::EIO),
                    "by {by}: {error:?}"
                );
            }
        }
    }
}

/// An `Unassessable` verdict ends with what the open left undone.
///
/// Mutants: the consequence is dropped from the message; the open says that no signal was sent.
#[skuld::test]
fn an_unassessable_verdict_ends_with_what_the_open_left_undone() {
    crate::log_capture::install();
    let own = crate::identity::ticks_id(std::process::id());
    match open_verified_error_with(&own_before_pidfs().diverged_view(), own) {
        Err(e @ Error::Unassessable { .. }) => assert!(e.to_string().ends_with("; it was not opened"), "{e}"),
        other => panic!("expected Unassessable, got {other:?}"),
    }
}

/// The real race: the target is reaped after `pidfd_open` succeeded and before its `stat` is read.
#[skuld::test]
fn verify_pidfd_target_reports_gone_for_a_target_reaped_after_pidfd_open() {
    let mut child = crate::test_spawn::spawn(&mut std::process::Command::new("true")).expect("spawn true");
    let pid = rustix::process::Pid::from_raw(child.id() as i32).expect("child pid is nonzero");
    let pidfd = rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty()).expect("pidfd_open");
    let id = crate::identity::ticks_id(child.id());
    child.wait().expect("reap the child");
    let result = super::verify_pidfd_target(&HostKernel, id, pidfd);
    assert!(matches!(result, Ok(None)), "got {result:?}");
}

/// The success path's own `Existence::Unknown` (the OS refused the stat read) is `Unassessable`,
/// never `Gone`.
#[skuld::test]
fn open_verified_is_unassessable_when_the_success_paths_exists_is_unknown() {
    crate::log_capture::install();
    let mark = crate::log_capture::mark();
    let own = crate::identity::ticks_id(std::process::id());
    let kernel = own_before_pidfs().on_read(&format!("{}/stat", own.pid()), Err(libc::EACCES));
    let result = open_verified_error_with(&kernel, own);
    assert_unassessable_with_cause(
        result.map(|fd| fd.is_some()),
        &["existence query"],
        false,
        UNASSESSABLE,
        mark,
    );
}

/// A process whose pid another process took while its `stat` was read (`ESRCH` while `kill(pid, 0)`
/// finds a task) is gone, whether `pidfd_open` took the pid or refused it.
///
/// Mutant: a replaced holder is `Unknown` to a reader that knows the process (`Unassessable`).
#[skuld::test]
fn open_of_a_process_whose_pid_was_taken_during_the_read_is_none() {
    let id = fabricated_id();
    let pid = id.pid();
    let pidfd = pidfd_open(getpid(), PidfdFlags::empty()).expect("pidfd_open of this process");
    let replaced = || {
        FakeKernel::over(&HostKernel)
            .same_view()
            .on_read(&format!("{pid}/stat"), Err(libc::ESRCH))
            .on_signal_probe(Pid::from_raw(pid as i32).expect("a positive pid"), Ok(()))
    };
    let took = replaced().on_pidfd_open(pid, Ok(pidfd));
    let refused = replaced().on_pidfd_open(pid, Err(Errno::INVAL));
    for (name, kernel) in [("took", took), ("refused", refused)] {
        let result = open_verified_error_with(&kernel, id);
        assert!(matches!(result, Ok(None)), "pidfd_open {name}: got {result:?}");
    }
}

/// The success path's existence read that fails with a cause (`EIO`) carries it: the error's chain
/// holds the errno, as the `EINVAL` arm's does. Mutant: the cause dropped on the success path.
#[skuld::test]
fn open_verified_carries_the_success_paths_existence_cause() {
    let own = crate::identity::ticks_id(std::process::id());
    let kernel = own_before_pidfs().on_read(&format!("{}/stat", own.pid()), Err(libc::EIO));
    match open_verified_error_with(&kernel, own) {
        Err(e @ crate::error::Error::Unassessable { .. }) => {
            assert_eq!(crate::error::first_os_code(&e), Some(libc::EIO), "{e:?}");
        }
        other => panic!("expected Unassessable, got {other:?}"),
    }
}

// `pidfd_open` answers =====
//
// A fake with only a `pidfd_open` row, and a fabricated id: an answer that decides the open on its
// own reads nothing else, and a fake with no other row panics if it does.

/// `ESRCH` is the answer for a reaped process (6.16 and later also for a reaped process-group
/// leader): gone, with nothing else read.
#[skuld::test]
fn open_verified_is_gone_when_pidfd_open_says_esrch() {
    let id = fabricated_id();
    let kernel = FakeKernel::new().on_pidfd_open(id.pid(), Err(Errno::SRCH));
    let result = open_verified_error_with(&kernel, id);
    assert!(matches!(result, Ok(None)), "got {result:?}");
}

/// An open by number in a group answers the pidfd while the number is in the group, nothing where the number is free,
/// held by a thread, or in another group, and an error where either call failed otherwise.
///
/// Mutants: the group is not asked; a failed ask is another group; an `EINVAL` or `ENOENT` open is an error.
#[skuld::test]
fn open_in_group_opens_a_number_only_while_it_is_in_the_group() {
    use super::open_in_group;
    use crate::os_process::OpenFailure;

    const GROUP: i32 = 1234;
    let open = |opened: Result<(), Errno>, group: Result<i32, Errno>| {
        let (reader, _writer) = std::io::pipe().expect("a pipe");
        let kernel = FakeKernel::new()
            .on_pidfd_open(FABRICATED, opened.map(|()| reader.into()))
            .on_process_group(FABRICATED, group);
        open_in_group(&kernel, FABRICATED, GROUP).map_err(OpenFailure::into_open_error)
    };

    let held = open(Ok(()), Ok(GROUP));
    assert!(matches!(held, Ok(Some(_))), "in the group: {held:?}");
    for (opened, group) in [
        (Err(Errno::SRCH), Ok(GROUP)),
        (Err(Errno::INVAL), Ok(GROUP)),
        (Err(Errno::NOENT), Ok(GROUP)),
        (Ok(()), Ok(99)),
        (Ok(()), Err(Errno::SRCH)),
    ] {
        let none = open(opened, group);
        assert!(matches!(none, Ok(None)), "{opened:?}, {group:?}: {none:?}");
    }
    for (opened, group, call, code) in [
        (Err(Errno::MFILE), Ok(GROUP), "pidfd_open", libc::EMFILE),
        (Ok(()), Err(Errno::ACCESS), "getpgid", libc::EACCES),
    ] {
        let failed = open(opened, group).expect_err(call);
        assert_eq!(crate::error::first_os_code(&failed), Some(code), "{failed:?}");
        assert!(crate::error::said(&failed).contains(call), "{failed:?}");
    }
}

/// The error `open_verified_with` answers when `pidfd_open` answers `errno`.
fn refused_with(errno: Errno) -> Error {
    let id = fabricated_id();
    let kernel = FakeKernel::new().on_pidfd_open(id.pid(), Err(errno));
    match open_verified_error_with(&kernel, id) {
        Err(e) => e,
        Ok(_) => panic!("a pidfd_open answering {errno} must fail the open, but it succeeded"),
    }
}

/// Every refusal is `Unsupported` in the policy's message shape.
///
/// Mutants: `EACCES` (or any other) missing from `FailedCall::refusal`; the detail carries a guessed
/// cause; a different `Errno` name.
#[skuld::test]
fn a_refused_pidfd_open_is_unsupported_in_the_policys_message_shape() {
    for (errno, name) in [
        (Errno::NOSYS, "ENOSYS"),
        (Errno::PERM, "EPERM"),
        (Errno::ACCESS, "EACCES"),
        (Errno::NODEV, "ENODEV"),
    ] {
        let err = refused_with(errno);
        assert!(matches!(&err, Error::Unsupported { platform: "linux", .. }), "{err:?}");
        assert_eq!(
            err.to_string(),
            format!(
                "process open is not supported on linux: cosca requires pidfd_open (Linux \u{2265} 5.3), \
                 refused here: pidfd_open answered {name}"
            )
        );
    }
}

/// The open names itself as the operation: every act by id goes through it, so none keeps a name
/// of its own (`tests/linux_pidfd_refused.rs` drives the acts).
///
/// Mutant: the open names another operation.
#[skuld::test]
fn an_unsupported_open_names_process_open() {
    match refused_with(Errno::PERM) {
        Error::Unsupported { op, .. } => assert_eq!(op, "process open"),
        other => panic!("a refused pidfd_open must be Unsupported, got {other:?}"),
    }
}

/// A transient or resource errno is not a refusal: `Io`, naming the syscall, keeping the OS
/// error as its source.
///
/// Mutants: every errno is `Unsupported`; the `pidfd_open:` context is dropped.
#[skuld::test]
fn a_transient_pidfd_open_failure_stays_io_naming_the_syscall() {
    for (errno, text, code) in [
        (Errno::MFILE, "Too many open files", libc::EMFILE),
        (Errno::NFILE, "Too many open files in system", libc::ENFILE),
        (Errno::NOMEM, "Cannot allocate memory", libc::ENOMEM),
    ] {
        match refused_with(errno) {
            Error::Io(e) => {
                assert_eq!(e.to_string(), "pidfd_open");
                assert_eq!(crate::error::said(&e), format!("pidfd_open: {text} (os error {code})"));
                let source = std::error::Error::source(&e).expect("the OS error is kept as the source");
                let source = source.downcast_ref::<std::io::Error>().expect("an io::Error source");
                assert_eq!(source.raw_os_error(), Some(code));
            }
            other => panic!("{errno} must stay Io, got {other:?}"),
        }
    }
}
