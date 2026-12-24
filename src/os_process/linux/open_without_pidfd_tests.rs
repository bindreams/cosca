//! Tests for `verify_without_pidfd`, the `EINVAL`/`ENOENT` arm of `open_verified_with` for a `Ticks`
//! id: one read of `{pid}/stat` decides, and `kill(pid, 0)` is asked once where that read fails or
//! there is no `stat` to read.

use rustix::io::Errno;
use rustix::process::Pid;

use super::{open_verified_error_with, open_verified_with};
use crate::error::Error;
use crate::identity::stat_parse::{stat_fixture, stat_fixture_with_threads};
use crate::identity::{FakeKernel, HostKernel, Key, ProcessId, UNREADABLE_STATUS_REASON};
use crate::os_process::OpenFailure;

const PID: u32 = 4242;
const TICKS: u64 = 777;

fn id() -> ProcessId {
    ProcessId::from_parts_for_test(PID, Key::for_test(TICKS))
}

fn stat_path() -> String {
    format!("{PID}/stat")
}

/// A kernel whose `pidfd_open` of the pid refuses with `errno`, whose `/proc` is this namespace's own,
/// and whose `kill(pid, 0)` answers `probe`.
fn kernel(errno: Errno, probe: Result<(), Errno>) -> FakeKernel<'static> {
    FakeKernel::over(&HostKernel)
        .same_view()
        .on_pidfd_open(PID, Err(errno))
        .on_signal_probe(Pid::from_raw(PID as i32).expect("a positive pid"), probe)
}

/// What opening the id answered, and how often the fake was asked.
struct Asked {
    answer: Result<bool, Error>,
    stat_reads: usize,
    probes: usize,
}

fn open(kernel: &FakeKernel<'_>) -> Asked {
    let answer = open_verified_error_with(kernel, id()).map(|fd| fd.is_some());
    Asked {
        answer,
        stat_reads: kernel.reads_of(&stat_path()),
        probes: kernel.signal_probes_made(),
    }
}

/// `Unassessable` whose detail has `needle` and which carries the `pidfd_open` errno.
fn assert_unassessable(answer: &Result<bool, Error>, needle: &str) {
    match answer {
        Err(e @ Error::Unassessable { detail, .. }) => {
            assert!(detail.contains(needle), "{needle:?} missing from: {detail}");
            let report = crate::error::said(e);
            assert!(report.contains("pidfd_open"), "{report}");
        }
        other => panic!("expected Unassessable naming {needle:?}, got {other:?}"),
    }
}

/// A `stat` of another start time: the pid has a new holder, so the process is gone.
#[skuld::test]
fn a_stat_of_another_start_time_is_gone_from_one_read_and_no_probe() {
    let kernel = kernel(Errno::INVAL, Ok(())).on_read(&stat_path(), Ok(&stat_fixture("S", TICKS + 1)));
    let asked = open(&kernel);
    assert!(matches!(asked.answer, Ok(false)), "{:?}", asked.answer);
    assert_eq!((asked.stat_reads, asked.probes), (1, 0));
}

/// A `stat` that cannot be read while `kill(pid, 0)` says `ESRCH`: gone, from the one probe that
/// read's failure asks.
#[skuld::test]
fn a_failed_read_with_esrch_is_gone_from_one_read_and_one_probe() {
    let kernel = kernel(Errno::INVAL, Err(Errno::SRCH)).on_read(&stat_path(), Err(libc::ENOENT));
    let asked = open(&kernel);
    assert!(matches!(asked.answer, Ok(false)), "{:?}", asked.answer);
    assert_eq!((asked.stat_reads, asked.probes), (1, 1));
}

/// A non-leader thread that has exited (a ptraced zombie): gone, and its liveness comes from the
/// read that found it. Its `num_threads` is the group's count, 2 or more while the tracer has not
/// reaped it, so the count is no evidence that it runs.
#[skuld::test]
fn an_exited_non_leader_is_gone_from_one_read_and_no_probe() {
    for errno in [Errno::INVAL, Errno::NOENT] {
        let kernel = kernel(errno, Ok(())).on_read(&stat_path(), Ok(&stat_fixture_with_threads("Z", TICKS, 2)));
        let asked = open(&kernel);
        assert!(matches!(asked.answer, Ok(false)), "{errno}: {:?}", asked.answer);
        assert_eq!((asked.stat_reads, asked.probes), (1, 0), "{errno}");
    }
}

/// A non-leader thread that runs: `NotThreadGroupLeader` with the pid and the errno.
#[skuld::test]
fn a_live_non_leader_is_not_thread_group_leader_from_one_read_and_no_probe() {
    for errno in [Errno::INVAL, Errno::NOENT] {
        let kernel = kernel(errno, Ok(())).on_read(&stat_path(), Ok(&stat_fixture("S", TICKS)));
        let asked = open(&kernel);
        match asked.answer {
            Err(Error::NotThreadGroupLeader { pid, ref source, .. }) => {
                assert_eq!(pid, PID);
                assert_eq!(crate::error::first_os_code(&**source), Some(errno.raw_os_error()));
            }
            ref other => panic!("{errno}: expected NotThreadGroupLeader, got {other:?}"),
        }
        assert_eq!((asked.stat_reads, asked.probes), (1, 0), "{errno}");
    }
}

/// A `stat` with no start time to compare (a record cut short): `Unassessable`, never gone, and the
/// message does not say the OS refused anything.
#[skuld::test]
fn a_stat_with_no_start_time_is_unassessable_from_one_read_and_no_probe() {
    let kernel = kernel(Errno::INVAL, Ok(())).on_read(&stat_path(), Ok(b"4242 (cut) S 1 1"));
    let asked = open(&kernel);
    assert_unassessable(&asked.answer, "existence query");
    if let Err(Error::Unassessable { detail, .. }) = &asked.answer {
        assert!(!detail.contains("refused"), "{detail}");
    }
    assert_eq!((asked.stat_reads, asked.probes), (1, 0));
}

/// A `stat` read that fails (`EIO`) while `kill(pid, 0)` finds the pid: `Unassessable` naming the
/// existence query and carrying the read's errno.
#[skuld::test]
fn a_failed_stat_read_is_unassessable_from_one_read_and_one_probe() {
    let kernel = kernel(Errno::INVAL, Ok(())).on_read(&stat_path(), Err(libc::EIO));
    let asked = open(&kernel);
    assert_unassessable(&asked.answer, "existence query");
    match &asked.answer {
        Err(e) => assert_eq!(crate::error::first_os_code(e), Some(libc::EIO), "{e:?}"),
        Ok(_) => unreachable!("asserted above"),
    }
    assert_eq!((asked.stat_reads, asked.probes), (1, 1));
}

/// A `stat` that cannot be read while `kill(pid, 0)` answers neither `ESRCH` nor success (`EPERM`):
/// the pid is not provably gone, so `Unassessable`.
#[skuld::test]
fn a_failed_read_with_an_unsaying_probe_is_unassessable_from_one_read_and_one_probe() {
    let kernel = kernel(Errno::INVAL, Err(Errno::PERM)).on_read(&stat_path(), Err(libc::ENOENT));
    let asked = open(&kernel);
    assert_unassessable(&asked.answer, "existence query");
    assert_eq!((asked.stat_reads, asked.probes), (1, 1));
}

/// Under a view that is not this namespace's, or cannot be established, no `stat` is read and
/// `kill(pid, 0)` is asked once: `ESRCH` is gone whatever `/proc` shows.
#[skuld::test]
fn a_view_that_cannot_be_read_through_is_gone_on_esrch_from_one_probe() {
    for (view, kernel) in [
        ("diverged", kernel(Errno::INVAL, Err(Errno::SRCH)).diverged_view()),
        ("unreadable", kernel(Errno::INVAL, Err(Errno::SRCH)).unreadable_view()),
    ] {
        let asked = open(&kernel);
        assert!(matches!(asked.answer, Ok(false)), "{view}: {:?}", asked.answer);
        assert_eq!((asked.stat_reads, asked.probes), (0, 1), "{view}");
    }
}

/// The same views with a pid `kill(pid, 0)` finds: `Unassessable`, from the one probe.
#[skuld::test]
fn a_view_that_cannot_be_read_through_is_unassessable_otherwise_from_one_probe() {
    for (view, needle, kernel) in [
        (
            "diverged",
            "outer pid namespace",
            kernel(Errno::INVAL, Ok(())).diverged_view(),
        ),
        (
            "unreadable",
            UNREADABLE_STATUS_REASON,
            kernel(Errno::INVAL, Ok(())).unreadable_view(),
        ),
    ] {
        let asked = open(&kernel);
        assert_unassessable(&asked.answer, needle);
        assert_eq!((asked.stat_reads, asked.probes), (0, 1), "{view}");
    }
}

/// A hidden `stat` of a pid that something holds: the failure says that the holder is hidden, as it does where the
/// pidfd opened. A `stat` that failed otherwise says only that it was not read.
///
/// Mutants: a hidden `stat` is a failure like any other; any unread `stat` is a hidden holder.
#[skuld::test]
fn a_hidden_stat_is_a_hidden_holder_and_no_other_unread_one_is() {
    for errno in [Errno::INVAL, Errno::NOENT] {
        for (stat, hidden) in [
            (Err(libc::EACCES), true),
            (Err(libc::ENOENT), true),
            (Err(libc::EIO), false),
            (Ok(&b"garbled"[..]), false),
        ] {
            let kernel = kernel(errno, Ok(())).on_read(&stat_path(), stat);

            let opened = open_verified_with(&kernel, id());

            assert!(
                match &opened {
                    Err(OpenFailure::HolderHidden(Error::Unassessable { .. })) => hidden,
                    Err(OpenFailure::Finished(Error::Unassessable { .. })) => !hidden,
                    _ => false,
                },
                "{errno}, stat {stat:?}: {opened:?}"
            );
        }
    }
}
