//! Tests for `open_pid_with`: the process holding a pid is opened through the pidfd its identity read
//! opens, and a read that the pid's next holder overtakes is made again.

use std::os::fd::OwnedFd;

use rustix::io::Errno;
use rustix::process::{pidfd_open, Pid, PidfdFlags};

use super::open_tests::own_before_pidfs;
use crate::error::Error;
use crate::identity::stat_parse::{stat_fixture, stat_fixture_with_threads};
use crate::identity::{FakeKernel, HolderChange, HostKernel, Key, ProcessId};
use crate::os_process::OpenFailure;
use crate::Process;

/// `pid`'s pidfd.
fn real_pidfd(pid: u32) -> OwnedFd {
    pidfd_open(Pid::from_raw(pid as i32).expect("a live pid"), PidfdFlags::empty()).expect("the live pid's pidfd")
}

/// [`super::open_pid_with`] of `pid` through `kernel`: the id, or the error `Process::open_pid`
/// returns.
fn open_pid(kernel: &FakeKernel<'_>, pid: u32) -> Result<Option<ProcessId>, Error> {
    super::open_pid_with(kernel, pid)
        .map(|opened| opened.map(|(id, _)| id))
        .map_err(OpenFailure::into_open_error)
}

/// `result` is `Unassessable` with every one of `needles` in its message.
fn assert_unassessable(result: Result<Option<ProcessId>, Error>, needles: &[&str]) {
    match result {
        Err(Error::Unassessable { detail, .. }) => {
            for needle in needles {
                assert!(detail.contains(needle), "{needle:?} missing from: {detail}");
            }
        }
        other => panic!("expected Unassessable naming {needles:?}, got {other:?}"),
    }
}

/// The pidfd the open takes of the pid is the process it opens: a pid whose later pidfds have
/// another inode (its holder was reaped and the number reused) opens as the holder the first pidfd
/// names. Mutant: "`open_pid` reads the id through one pidfd and opens another": the second pidfd's
/// inode is not the id's, and the open is `Ok(None)` while a process holds the pid.
#[skuld::test]
fn open_pid_opens_the_holder_its_one_pidfd_names() {
    const PID: u32 = 4242;
    let (stand_in, _writer) = std::io::pipe().expect("a pipe");
    let kernel = FakeKernel::new()
        .on_pidfd_open(PID, Ok(stand_in.into()))
        .on_pidfs_ino(PID, Ok(Some(77)))
        .on_pidfs_ino_after_opens(PID, 1, Ok(Some(78)));
    let opened = Process::open_pid_with(kernel, PID)
        .expect("the open is not an error")
        .expect("a process holds the pid");
    assert_eq!(opened.id().pidfs_ino(), Some(77));
}

/// The handle the open answers is the pidfd its identity read opened: the open takes one pidfd in
/// all. Mutant: "the read's pidfd is dropped and the pid opened afresh": two.
#[skuld::test]
fn open_pid_answers_the_pidfd_its_identity_read_opened() {
    const PID: u32 = 4242;
    let (stand_in, _writer) = std::io::pipe().expect("a pipe");
    let kernel = FakeKernel::new()
        .on_pidfd_open(PID, Ok(stand_in.into()))
        .on_pidfs_ino(PID, Ok(Some(77)));
    let opened = open_pid(&kernel, PID)
        .expect("the open is not an error")
        .expect("a process holds the pid");
    assert_eq!(opened.pidfs_ino(), Some(77));
    assert_eq!(kernel.pidfds_opened(), 1, "the open takes one pidfd of the pid");
}

/// A pidfd that only `PIDFD_THREAD` opens names a thread, which is no answer for the pid once a group
/// leader holds it (the thread's number freed and reused between the two opens): the open asks the pid
/// again, and a plain open that takes it has another inode, so the read is made again and opens the
/// leader. Mutant: "the thread route's pidfd is the answer without the second open": the open is
/// `NotThreadGroupLeader` while a process holds the pid.
#[skuld::test]
fn open_pid_opens_the_leader_that_took_the_pid_after_its_thread_route() {
    let (thread, _thread_writer) = std::io::pipe().expect("a pipe");
    let (leader, _leader_writer) = std::io::pipe().expect("a pipe");
    let kernel = FakeKernel::new()
        .on_pidfd_open_flags(PID, PidfdFlags::empty(), Err(Errno::INVAL))
        .on_pidfd_open_flags(PID, crate::identity::PIDFD_THREAD, Ok(thread.into()))
        .on_pidfs_ino(PID, Ok(Some(77)))
        .on_pidfd_open_flags_after_opens(PID, PidfdFlags::empty(), 1, Ok(leader.into()))
        .on_pidfs_ino_after_opens(PID, 1, Ok(Some(88)));
    let opened = open_pid(&kernel, PID)
        .expect("the open is not an error")
        .expect("a process holds the pid");
    assert_eq!(opened.pidfs_ino(), Some(88));
}

/// A group leader that took the pid after the plain open refused it as a thread is opened by the
/// `PIDFD_THREAD` retry, and the plain open that settles it takes the same process: the open answers
/// that process, a leader, whether it runs or has exited, through the pidfd of the plain open. The two
/// opens' pidfds are two pipes (a pipe reads as a pidfd does once its writer is gone), and the answer
/// is the plain open's. Mutants: "the thread route's errno stays the answer after the plain open took
/// the pid": `NotThreadGroupLeader` for the running leader, `None` for the exited one; "the answer is
/// built from the retry's pidfd": its pipe, not the plain open's.
#[skuld::test]
fn open_pid_opens_the_leader_the_thread_route_opened() {
    for exited in [false, true] {
        let (retry, retry_writer) = std::io::pipe().expect("a pipe");
        let (plain, plain_writer) = std::io::pipe().expect("a pipe");
        let _writers = if exited {
            drop((retry_writer, plain_writer));
            None
        } else {
            Some((retry_writer, plain_writer))
        };
        let (retry, plain): (OwnedFd, OwnedFd) = (retry.into(), plain.into());
        let plain_pipe = rustix::fs::fstat(&plain).expect("fstat of a pipe").st_ino;
        let kernel = FakeKernel::new()
            .on_pidfd_open_flags(PID, PidfdFlags::empty(), Err(Errno::INVAL))
            .on_pidfd_open_flags(PID, crate::identity::PIDFD_THREAD, Ok(retry))
            .on_pidfd_open_flags_after_opens(PID, PidfdFlags::empty(), 1, Ok(plain))
            .on_pidfs_ino(PID, Ok(Some(77)));
        let opened = super::open_pid_with(&kernel, PID).map_err(OpenFailure::into_open_error);
        match opened {
            Ok(Some((id, fd))) => {
                assert_eq!(id.pidfs_ino(), Some(77), "exited {exited}");
                let answered = rustix::fs::fstat(&fd).expect("fstat of a pipe").st_ino;
                assert_eq!(answered, plain_pipe, "exited {exited}: the plain open's pidfd answers");
            }
            other => panic!("exited {exited}: {other:?}"),
        }
    }
}

/// A thread whose pidfd the thread route opened may exit and leave its number to another thread that
/// leads no group, which the plain open refuses as a thread too: the pid's inode is no longer the
/// first pidfd's, so the read is made again and answers the thread that holds the pid, which runs.
/// Mutant: "a refusal as a thread keeps the first thread's pidfd": the exited first thread's pidfd
/// answers `Ok(None)` while a thread that leads no group holds the pid.
#[skuld::test]
fn open_pid_reads_again_when_another_thread_took_the_pid_from_the_first() {
    let (exited, exited_writer) = std::io::pipe().expect("a pipe");
    drop(exited_writer);
    let (running, _running_writer) = std::io::pipe().expect("a pipe");
    let kernel = FakeKernel::new()
        .on_pidfd_open_flags(PID, PidfdFlags::empty(), Err(Errno::INVAL))
        .on_pidfd_open_flags(PID, crate::identity::PIDFD_THREAD, Ok(exited.into()))
        .on_pidfs_ino(PID, Ok(Some(77)))
        .on_pidfd_open_flags_after_opens(PID, crate::identity::PIDFD_THREAD, 1, Ok(running.into()))
        .on_pidfs_ino_after_opens(PID, 1, Ok(Some(99)));
    let result = open_pid(&kernel, PID);
    assert!(
        matches!(result, Err(Error::NotThreadGroupLeader { .. })),
        "got {result:?}"
    );
}

/// What the pid opened again answers after the thread route opened it, and the pid's answer: the same
/// thread refused as a thread again keeps its answer (`NotThreadGroupLeader` while it runs, `Ok(None)`
/// once it has exited, a ptraced zombie that still holds the pid), a pid no one holds is read again,
/// and a failure of the call is its own. Mutants: "a refusal as a thread is the holder changing"
/// (`Restart` for the first three rows); "an exited thread is the holder changing" (`Restart` for the
/// third row); "the open's failure is dropped" (`NotLeader` for the last row).
#[skuld::test]
fn open_pid_keeps_the_thread_answer_when_the_plain_open_refuses_it_again() {
    let rows = [
        (Errno::INVAL, false, Answer::NotLeader),
        (Errno::NOENT, false, Answer::NotLeader),
        (Errno::INVAL, true, Answer::Gone),
        (Errno::SRCH, true, Answer::Restart(HolderChange::ThreadReplaced)),
        (Errno::MFILE, false, Answer::Io),
    ];
    for (again, exited, expected) in rows {
        let (thread, writer) = std::io::pipe().expect("a pipe");
        if exited {
            drop(writer);
        }
        let kernel = FakeKernel::new()
            .on_pidfd_open_flags(PID, PidfdFlags::empty(), Err(Errno::INVAL))
            .on_pidfd_open_flags(PID, crate::identity::PIDFD_THREAD, Ok(thread.into()))
            .on_pidfs_ino(PID, Ok(Some(77)))
            .on_pidfd_open_flags_after_opens(PID, PidfdFlags::empty(), 1, Err(again));
        assert_eq!(one_read(&kernel), expected, "the plain open answers {again}");
    }
}

/// A pid that the plain open takes after the thread route opened it, whose pidfd's inode cannot be
/// read, is that call's failure (`EIO`: not a refusal, so `Io`), not another holder and not the
/// thread's answer. Mutants: "an unreadable inode is the holder changing" (`Restart`); "it keeps the
/// thread's answer" (`NotLeader`).
#[skuld::test]
fn open_pid_answers_the_failed_inode_read_of_the_pid_opened_again_after_the_thread_route() {
    let (thread, _thread_writer) = std::io::pipe().expect("a pipe");
    let (again, _again_writer) = std::io::pipe().expect("a pipe");
    let kernel = FakeKernel::new()
        .on_pidfd_open_flags(PID, PidfdFlags::empty(), Err(Errno::INVAL))
        .on_pidfd_open_flags(PID, crate::identity::PIDFD_THREAD, Ok(thread.into()))
        .on_pidfs_ino(PID, Ok(Some(77)))
        .on_pidfd_open_flags_after_opens(PID, PidfdFlags::empty(), 1, Ok(again.into()))
        .on_pidfs_ino_after_opens(PID, 1, Err(Errno::IO));
    assert_eq!(one_read(&kernel), Answer::Io);
}

/// Before Linux 6.9, a pid whose two `stat` reads around the open show two start times changed holder during the
/// read, so the read is made again and opens the new holder.
///
/// Mutant: the two start times are not compared (one read answers, after two `stat` reads and not four).
#[skuld::test]
fn open_pid_before_pidfs_opens_the_next_holder_when_the_start_time_changes_during_the_read() {
    let (child, id) = crate::test_child::live_exiting_member();
    let pid = id.pid();
    let stat = format!("{pid}/stat");
    let next = ProcessId::from_parts_for_test(pid, Key::Ticks(crate::identity::ticks_id(pid).key().ticks() + 1));
    let kernel = FakeKernel::over(&HostKernel)
        .live_without_pidfs(pid, real_pidfd(pid))
        .on_read_after(&stat, 1, Ok(&crate::test_child::stat_of_a_new_owner(pid)));
    let opened = open_pid(&kernel, pid).expect("the open is not an error");
    assert_eq!(opened, Some(next));
    assert_eq!(kernel.reads_of(&stat), 4, "the read was made again");
    crate::test_child::release_unsignalled(child);
}

/// Before Linux 6.9 the pidfd the open answers is the one opened between its two `stat` reads: only that one is
/// shown to be of the process they are of. Each open's pidfd is a pipe of its own.
///
/// Mutant: the first open's pidfd is answered.
#[skuld::test]
fn open_pid_before_pidfs_answers_the_pidfd_opened_between_its_stat_reads() {
    let (first, _first_writer) = std::io::pipe().expect("a pipe");
    let (second, _second_writer) = std::io::pipe().expect("a pipe");
    let second: OwnedFd = second.into();
    let second_pipe = rustix::fs::fstat(&second).expect("fstat of a pipe").st_ino;
    let kernel = FakeKernel::over(&HostKernel)
        .same_view()
        .live_without_pidfs(PID, first.into())
        .on_pidfd_open_after_reads(PID, STAT, 1, Ok(second))
        .on_read(STAT, Ok(&stat_fixture("S", TICKS)));
    let (id, fd) = super::open_pid_with(&kernel, PID)
        .map_err(OpenFailure::into_open_error)
        .expect("the open is not an error")
        .expect("a process holds the pid");
    assert_eq!(id, ProcessId::from_parts_for_test(PID, Key::Ticks(TICKS)));
    assert_eq!(rustix::fs::fstat(&fd).expect("fstat of a pipe").st_ino, second_pipe);
}

/// Before Linux 6.9, a `/proc` of an outer pid namespace leaves the open `Unassessable` naming it, though its
/// `stat` reads show one start time.
///
/// Mutant: the view is not asked (the open answers this process).
#[skuld::test]
fn open_pid_before_pidfs_is_unassessable_through_an_outer_namespaces_proc() {
    let kernel = own_before_pidfs().diverged_view();
    assert_unassessable(open_pid(&kernel, std::process::id()), &["outer pid namespace"]);
}

/// Before Linux 6.9, a `/proc` that cannot be opened leaves a live process's open `Unassessable`.
/// Mutant: "an unopenable `/proc` is `Gone`": `Ok(None)`.
#[skuld::test]
fn open_pid_before_pidfs_of_a_live_process_through_an_unopenable_proc_is_an_error() {
    let kernel = own_before_pidfs().open_proc_fails(Errno::MFILE);
    assert_unassessable(open_pid(&kernel, std::process::id()), &["/proc could not be opened"]);
}

/// Before Linux 6.9, a `/proc` that cannot be opened while `kill(pid, 0)` answers `ESRCH` leaves no
/// process at the pid: `Ok(None)`. Mutant: "the open answers the unopenable `/proc`'s cause": an
/// error.
#[skuld::test]
fn open_pid_before_pidfs_through_an_unopenable_proc_of_a_pid_kill_finds_free_is_gone() {
    let own = std::process::id();
    let kernel = own_before_pidfs()
        .open_proc_fails(Errno::MFILE)
        .on_signal_probe(Pid::from_raw(own as i32).expect("a live pid"), Err(Errno::SRCH));
    let result = open_pid(&kernel, own);
    assert!(matches!(result, Ok(None)), "got {result:?}");
}

/// Each read the open makes again is one `debug` line that names the pid and what the read saw.
/// Mutant: the loop drops the observation.
#[skuld::test]
fn open_pid_logs_each_read_it_makes_again() {
    crate::log_capture::install();
    let (thread, _thread_writer) = std::io::pipe().expect("a pipe");
    let (leader, _leader_writer) = std::io::pipe().expect("a pipe");
    let kernel = FakeKernel::new()
        .on_pidfd_open_flags(PID, PidfdFlags::empty(), Err(Errno::INVAL))
        .on_pidfd_open_flags(PID, crate::identity::PIDFD_THREAD, Ok(thread.into()))
        .on_pidfs_ino(PID, Ok(Some(77)))
        .on_pidfd_open_flags_after_opens(PID, PidfdFlags::empty(), 1, Ok(leader.into()))
        .on_pidfs_ino_after_opens(PID, 1, Ok(Some(88)));
    let mark = crate::log_capture::mark();

    let opened = open_pid(&kernel, PID).expect("the open is not an error");

    assert!(opened.is_some(), "the second read holds");
    let records = crate::log_capture::records_since_on_current_thread(mark, &format!("pid {PID} changed holder"));
    let [(level, line)] = &records[..] else {
        panic!("one read was made again: {records:?}");
    };
    assert_eq!(*level, log::Level::Debug);
    assert!(line.contains(&HolderChange::ThreadReplaced.to_string()), "{line}");
}

/// What a `pidfd_open` of the pid answers in a row of the table.
#[derive(Clone, Copy, Debug)]
enum Open {
    /// The pidfd of a running process, which has no inode of its own (before Linux 6.9).
    Took,
    /// [`Took`](Open::Took), of a process that has exited. For the second open alone: no answer is of the first
    /// one's pidfd.
    Exited,
    /// `EINVAL` before Linux 6.9: a thread leading no group holds the pid.
    Einval,
    /// `EINVAL` on a host with pidfs: no task holds the pid.
    EinvalOnPidfs,
    /// `ESRCH`: no process holds the pid.
    Esrch,
    /// `EMFILE`, which says nothing of the pid.
    Emfile,
}

/// What a read of the pid's `stat` answers in a row of the table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stat {
    /// A running task that started at `TICKS`.
    Task,
    /// A running task with another start time.
    Other,
    /// A task that started at `TICKS` and has exited (state `Z`): a zombie, or a ptraced zombie thread.
    Dead,
    /// `ESRCH`: the task the read found was released.
    Exited,
    /// Hidden by `hidepid`: the row runs once each with `ENOENT` (`hidepid=invisible`), `EACCES` and
    /// `EPERM` (`hidepid=noaccess`).
    Hidden,
    /// `EPERM`, with `self/stat` refused too: the checked `/proc` refuses the read.
    Refused,
    /// A `stat` with no parseable start time.
    Garbled,
    /// No `stat` is read: the `/proc` view is not established (`self/status` is unreadable).
    NoView,
}

/// What `kill(pid, 0)` answers after a read that found no task.
#[derive(Clone, Copy, Debug)]
enum Kill {
    /// `ESRCH`.
    Released,
    /// `0`.
    Held,
}

/// What `open_pid` makes of one identity read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Answer {
    /// `Ok(Some(pidfd))`.
    Opened,
    /// The read is made again, for this change of holder.
    Restart(HolderChange),
    /// `Ok(None)`.
    Gone,
    /// [`Error::NotThreadGroupLeader`].
    NotLeader,
    /// [`Error::Unassessable`].
    Unassessable,
    /// [`Error::Unsupported`].
    Unsupported,
    /// [`Error::Io`]: the `pidfd_open` error.
    Io,
}

/// One identity read: the first open, the first `stat` read and the `kill` after it, the second open,
/// the second read and its `kill`, and the answer. `None`: the read makes no such call.
type Row = (
    Open,
    Option<Stat>,
    Option<Kill>,
    Option<Open>,
    Option<Stat>,
    Option<Kill>,
    Answer,
);

const PID: u32 = 4242;
const STAT: &str = "4242/stat";
const TICKS: u64 = 100;

/// A pipe to stand for a pidfd, and its writer: it reads as a running process's until the writer is gone.
fn stand_in() -> (OwnedFd, std::io::PipeWriter) {
    let (pidfd, writer) = std::io::pipe().expect("a pipe");
    (pidfd.into(), writer)
}

/// What `stat` reads as, a hidden read failing with `hidden`.
fn stat_answer(stat: Stat, hidden: i32) -> Result<Vec<u8>, i32> {
    match stat {
        Stat::Task => Ok(stat_fixture("S", TICKS)),
        Stat::Other => Ok(stat_fixture("S", TICKS + 1)),
        Stat::Dead => Ok(stat_fixture_with_threads("Z", TICKS, 2)),
        Stat::Exited => Err(libc::ESRCH),
        Stat::Hidden => Err(hidden),
        Stat::Refused => Err(libc::EPERM),
        Stat::Garbled => Ok(b"4242 (x) S".to_vec()),
        Stat::NoView => panic!("a read with no view reads no stat"),
    }
}

fn kill_answer(kill: Kill) -> Result<(), Errno> {
    match kill {
        Kill::Released => Err(Errno::SRCH),
        Kill::Held => Ok(()),
    }
}

/// The kernel of `row` before Linux 6.9, its hidden reads failing with `hidden`, and the writers that keep the
/// pidfds of its running processes so.
fn row_kernel(row: &Row, hidden: i32) -> (FakeKernel<'static>, Vec<std::io::PipeWriter>) {
    let (open, first, kill, reopen, second, second_kill, _) = *row;
    let target = Pid::from_raw(PID as i32).expect("a positive pid");
    let mut running = Vec::new();
    let mut took = || {
        let (pidfd, writer) = stand_in();
        running.push(writer);
        pidfd
    };
    let mut kernel = crate::identity::ticks_host(std::process::id());
    kernel = match first {
        Some(Stat::NoView) => kernel.unreadable_view(),
        _ => kernel.same_view(),
    };
    kernel = match open {
        Open::Took => kernel.on_pidfd_open(PID, Ok(took())).on_pidfs_ino(PID, Ok(None)),
        Open::Exited => panic!("no answer is of the first open's pidfd"),
        Open::Einval => kernel.on_pidfd_open(PID, Err(Errno::INVAL)),
        Open::EinvalOnPidfs => kernel.on_pidfd_open(PID, Err(Errno::INVAL)).on_pidfs_kept(Some(true)),
        Open::Esrch => kernel.on_pidfd_open(PID, Err(Errno::SRCH)),
        Open::Emfile => kernel.on_pidfd_open(PID, Err(Errno::MFILE)),
    };
    // The second open follows the view's one read of `self/status`.
    let reopened = reopen.map(|reopen| match reopen {
        Open::Took => Ok(took()),
        Open::Exited => Ok(stand_in().0),
        Open::Einval => Err(Errno::INVAL),
        Open::Esrch => Err(Errno::SRCH),
        Open::Emfile => Err(Errno::MFILE),
        Open::EinvalOnPidfs => panic!("a host does not gain pidfs between two opens"),
    });
    if let Some(answer) = reopened {
        kernel = kernel.on_pidfd_open_after_reads(PID, "self/status", 1, answer);
    }
    for (earlier, stat) in [first, second].into_iter().enumerate() {
        if let Some(stat) = stat.filter(|stat| *stat != Stat::NoView) {
            let answer = stat_answer(stat, hidden);
            kernel = kernel.on_read_after(STAT, earlier, answer.as_deref().map_err(|errno| *errno));
        }
    }
    if [first, second].contains(&Some(Stat::Refused)) {
        kernel = kernel.on_read("self/stat", Err(libc::ENOSYS));
    }
    kernel = kernel.on_signal_probe(target, kill_answer(kill.unwrap_or(Kill::Held)));
    if let Some(kill) = second_kill {
        kernel = kernel.on_signal_probe_after_reads(target, STAT, 2, kill_answer(kill));
    }
    (kernel, running)
}

/// What `open_pid` makes of one identity read of `PID` through `kernel`.
fn one_read(kernel: &FakeKernel<'_>) -> Answer {
    match super::answer_of(PID, ProcessId::of_opened_with(kernel, PID)) {
        Err(change) => Answer::Restart(change),
        Ok(Ok(Some(_))) => Answer::Opened,
        Ok(Ok(None)) => Answer::Gone,
        Ok(Err(failure)) => match failure.into_open_error() {
            Error::NotThreadGroupLeader { .. } => Answer::NotLeader,
            Error::Unassessable { .. } => Answer::Unassessable,
            Error::Unsupported { .. } => Answer::Unsupported,
            Error::Io(_) => Answer::Io,
            other => panic!("open_pid answers no {other:?}"),
        },
    }
}

/// Before Linux 6.9, one identity read of a pid answers every combination of its opens, `stat` reads
/// and `kill(pid, 0)` probes by one rule: it is made again only on a change of holder it observes (an
/// `Exited` read while `kill` finds a task, two opens of which one takes the pid and the other refuses
/// it, two start times); a read that finds nothing while `kill` says released is `Gone`; a read that
/// cannot tell still makes the second open, and is `Gone` when the process that open's pidfd names has exited;
/// anything else is the answer. Combinations the table
/// leaves out are unreachable:
/// - an open that neither takes the pid nor refuses it with `EINVAL` before 6.9 is followed by nothing;
/// - `kill` is asked only after a read that found nothing, never after `Task`, `Other`, `Dead` or
///   `Garbled`;
/// - an `Exited` read, and any read whose `kill` says released, is followed by nothing;
/// - a second open that does not answer as the first is followed by nothing;
/// - a first read that cannot tell, then a second open that answers as the first, is followed by nothing:
///   no second read could show a change against it;
/// - the second read goes through the first one's view, so it is never `NoView`.
///
/// Mutants: "a hidden first read is the answer" restarts no row whose second open answers otherwise
/// than the first after a cannot-tell read; "an `ENOENT` read finds no task" restarts a task then a
/// hidden `ENOENT` read;
/// "an `Exited` read while `kill` finds a task is no task" answers `Unassessable` for both `Exited`
/// rows whose `kill` says held; two changes of holder swapped; the second open's pidfd is not polled after a first
/// read that cannot tell, or after such a second one.
#[skuld::test]
fn open_pid_before_pidfs_answers_each_combination_of_opens_stat_reads_and_kills() {
    use Answer as A;
    use HolderChange as H;
    use Kill as K;
    use Open as O;
    use Stat as S;

    #[rustfmt::skip]
    let rows: &[Row] = &[
        // The first open answers.
        (O::Esrch,         None,              None,              None,            None,              None,              A::Gone),
        (O::Emfile,        None,              None,              None,            None,              None,              A::Io),
        (O::EinvalOnPidfs, None,              None,              None,            None,              None,              A::Gone),
        // Took the pid, then a task.
        (O::Took,          Some(S::Task),     None,              Some(O::Einval), None,              None,              A::Restart(H::Kind)),
        (O::Took,          Some(S::Task),     None,              Some(O::Esrch),  None,              None,              A::Gone),
        (O::Took,          Some(S::Task),     None,              Some(O::Emfile), None,              None,              A::Io),
        (O::Took,          Some(S::Task),     None,              Some(O::Took),   Some(S::Task),     None,              A::Opened),
        (O::Took,          Some(S::Task),     None,              Some(O::Took),   Some(S::Dead),     None,              A::Opened),
        (O::Took,          Some(S::Task),     None,              Some(O::Exited), Some(S::Dead),     None,              A::Opened),
        (O::Took,          Some(S::Dead),     None,              Some(O::Took),   Some(S::Dead),     None,              A::Opened),
        (O::Took,          Some(S::Task),     None,              Some(O::Took),   Some(S::Other),    None,              A::Restart(H::StartTime)),
        (O::Took,          Some(S::Task),     None,              Some(O::Exited), Some(S::Other),    None,              A::Restart(H::StartTime)),
        (O::Took,          Some(S::Task),     None,              Some(O::Took),   Some(S::Exited),   Some(K::Released), A::Gone),
        (O::Took,          Some(S::Task),     None,              Some(O::Took),   Some(S::Exited),   Some(K::Held),     A::Restart(H::StatReplaced)),
        (O::Took,          Some(S::Task),     None,              Some(O::Exited), Some(S::Exited),   Some(K::Held),     A::Restart(H::StatReplaced)),
        (O::Took,          Some(S::Task),     None,              Some(O::Took),   Some(S::Hidden),   Some(K::Released), A::Gone),
        (O::Took,          Some(S::Task),     None,              Some(O::Took),   Some(S::Hidden),   Some(K::Held),     A::Unassessable),
        (O::Took,          Some(S::Task),     None,              Some(O::Exited), Some(S::Hidden),   Some(K::Held),     A::Gone),
        (O::Took,          Some(S::Task),     None,              Some(O::Took),   Some(S::Refused),  Some(K::Released), A::Gone),
        (O::Took,          Some(S::Task),     None,              Some(O::Took),   Some(S::Refused),  Some(K::Held),     A::Unsupported),
        (O::Took,          Some(S::Task),     None,              Some(O::Exited), Some(S::Refused),  Some(K::Held),     A::Gone),
        (O::Took,          Some(S::Task),     None,              Some(O::Took),   Some(S::Garbled),  None,              A::Unassessable),
        (O::Took,          Some(S::Task),     None,              Some(O::Exited), Some(S::Garbled),  None,              A::Gone),
        // Took the pid, then no task.
        (O::Took,          Some(S::Exited),   Some(K::Released), None,            None,              None,              A::Gone),
        (O::Took,          Some(S::Exited),   Some(K::Held),     None,            None,              None,              A::Restart(H::StatReplaced)),
        // Took the pid, then a read that cannot tell.
        (O::Took,          Some(S::Hidden),   Some(K::Released), None,            None,              None,              A::Gone),
        (O::Took,          Some(S::Hidden),   Some(K::Held),     Some(O::Einval), None,              None,              A::Restart(H::Kind)),
        (O::Took,          Some(S::Hidden),   Some(K::Held),     Some(O::Esrch),  None,              None,              A::Gone),
        (O::Took,          Some(S::Hidden),   Some(K::Held),     Some(O::Emfile), None,              None,              A::Io),
        (O::Took,          Some(S::Hidden),   Some(K::Held),     Some(O::Took),   None,              None,              A::Unassessable),
        (O::Took,          Some(S::Hidden),   Some(K::Held),     Some(O::Exited), None,              None,              A::Gone),
        (O::Took,          Some(S::Refused),  Some(K::Released), None,            None,              None,              A::Gone),
        (O::Took,          Some(S::Refused),  Some(K::Held),     Some(O::Einval), None,              None,              A::Restart(H::Kind)),
        (O::Took,          Some(S::Refused),  Some(K::Held),     Some(O::Esrch),  None,              None,              A::Gone),
        (O::Took,          Some(S::Refused),  Some(K::Held),     Some(O::Emfile), None,              None,              A::Io),
        (O::Took,          Some(S::Refused),  Some(K::Held),     Some(O::Took),   None,              None,              A::Unsupported),
        (O::Took,          Some(S::Refused),  Some(K::Held),     Some(O::Exited), None,              None,              A::Gone),
        (O::Took,          Some(S::Garbled),  None,              Some(O::Einval), None,              None,              A::Restart(H::Kind)),
        (O::Took,          Some(S::Garbled),  None,              Some(O::Esrch),  None,              None,              A::Gone),
        (O::Took,          Some(S::Garbled),  None,              Some(O::Emfile), None,              None,              A::Io),
        (O::Took,          Some(S::Garbled),  None,              Some(O::Took),   None,              None,              A::Unassessable),
        (O::Took,          Some(S::Garbled),  None,              Some(O::Exited), None,              None,              A::Gone),
        (O::Took,          Some(S::NoView),   Some(K::Released), None,            None,              None,              A::Gone),
        (O::Took,          Some(S::NoView),   Some(K::Held),     Some(O::Einval), None,              None,              A::Restart(H::Kind)),
        (O::Took,          Some(S::NoView),   Some(K::Held),     Some(O::Esrch),  None,              None,              A::Gone),
        (O::Took,          Some(S::NoView),   Some(K::Held),     Some(O::Emfile), None,              None,              A::Io),
        (O::Took,          Some(S::NoView),   Some(K::Held),     Some(O::Took),   None,              None,              A::Unassessable),
        (O::Took,          Some(S::NoView),   Some(K::Held),     Some(O::Exited), None,              None,              A::Gone),
        // Refused, then a task.
        (O::Einval,        Some(S::Task),     None,              Some(O::Took),   None,              None,              A::Restart(H::Kind)),
        (O::Einval,        Some(S::Task),     None,              Some(O::Esrch),  None,              None,              A::Gone),
        (O::Einval,        Some(S::Task),     None,              Some(O::Emfile), None,              None,              A::Io),
        (O::Einval,        Some(S::Task),     None,              Some(O::Einval), Some(S::Task),     None,              A::NotLeader),
        (O::Einval,        Some(S::Task),     None,              Some(O::Einval), Some(S::Dead),     None,              A::Gone),
        (O::Einval,        Some(S::Dead),     None,              Some(O::Einval), Some(S::Dead),     None,              A::Gone),
        (O::Einval,        Some(S::Task),     None,              Some(O::Einval), Some(S::Other),    None,              A::Restart(H::StartTime)),
        (O::Einval,        Some(S::Task),     None,              Some(O::Einval), Some(S::Exited),   Some(K::Released), A::Gone),
        (O::Einval,        Some(S::Task),     None,              Some(O::Einval), Some(S::Exited),   Some(K::Held),     A::Restart(H::StatReplaced)),
        (O::Einval,        Some(S::Task),     None,              Some(O::Einval), Some(S::Hidden),   Some(K::Released), A::Gone),
        (O::Einval,        Some(S::Task),     None,              Some(O::Einval), Some(S::Hidden),   Some(K::Held),     A::Unassessable),
        (O::Einval,        Some(S::Task),     None,              Some(O::Einval), Some(S::Refused),  Some(K::Released), A::Gone),
        (O::Einval,        Some(S::Task),     None,              Some(O::Einval), Some(S::Refused),  Some(K::Held),     A::Unsupported),
        (O::Einval,        Some(S::Task),     None,              Some(O::Einval), Some(S::Garbled),  None,              A::Unassessable),
        // Refused, then no task.
        (O::Einval,        Some(S::Exited),   Some(K::Released), None,            None,              None,              A::Gone),
        (O::Einval,        Some(S::Exited),   Some(K::Held),     None,            None,              None,              A::Restart(H::StatReplaced)),
        // Refused, then a read that cannot tell.
        (O::Einval,        Some(S::Hidden),   Some(K::Released), None,            None,              None,              A::Gone),
        (O::Einval,        Some(S::Hidden),   Some(K::Held),     Some(O::Took),   None,              None,              A::Restart(H::Kind)),
        (O::Einval,        Some(S::Hidden),   Some(K::Held),     Some(O::Esrch),  None,              None,              A::Gone),
        (O::Einval,        Some(S::Hidden),   Some(K::Held),     Some(O::Emfile), None,              None,              A::Io),
        (O::Einval,        Some(S::Hidden),   Some(K::Held),     Some(O::Einval), None,              None,              A::Unassessable),
        (O::Einval,        Some(S::Refused),  Some(K::Released), None,            None,              None,              A::Gone),
        (O::Einval,        Some(S::Refused),  Some(K::Held),     Some(O::Took),   None,              None,              A::Restart(H::Kind)),
        (O::Einval,        Some(S::Refused),  Some(K::Held),     Some(O::Esrch),  None,              None,              A::Gone),
        (O::Einval,        Some(S::Refused),  Some(K::Held),     Some(O::Emfile), None,              None,              A::Io),
        (O::Einval,        Some(S::Refused),  Some(K::Held),     Some(O::Einval), None,              None,              A::Unsupported),
        (O::Einval,        Some(S::Garbled),  None,              Some(O::Took),   None,              None,              A::Restart(H::Kind)),
        (O::Einval,        Some(S::Garbled),  None,              Some(O::Esrch),  None,              None,              A::Gone),
        (O::Einval,        Some(S::Garbled),  None,              Some(O::Emfile), None,              None,              A::Io),
        (O::Einval,        Some(S::Garbled),  None,              Some(O::Einval), None,              None,              A::Unassessable),
        (O::Einval,        Some(S::NoView),   Some(K::Released), None,            None,              None,              A::Gone),
        (O::Einval,        Some(S::NoView),   Some(K::Held),     Some(O::Took),   None,              None,              A::Restart(H::Kind)),
        (O::Einval,        Some(S::NoView),   Some(K::Held),     Some(O::Esrch),  None,              None,              A::Gone),
        (O::Einval,        Some(S::NoView),   Some(K::Held),     Some(O::Emfile), None,              None,              A::Io),
        (O::Einval,        Some(S::NoView),   Some(K::Held),     Some(O::Einval), None,              None,              A::Unassessable),
    ];
    let mut wrong = Vec::new();
    for row in rows {
        let hidden: &[i32] = if [row.1, row.4].contains(&Some(S::Hidden)) {
            &[libc::ENOENT, libc::EACCES, libc::EPERM]
        } else {
            &[libc::EIO]
        };
        for &errno in hidden {
            let (kernel, _running) = row_kernel(row, errno);
            let got = one_read(&kernel);
            if got != row.6 {
                wrong.push(format!("{row:?} (hidden as errno {errno}): {got:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "rows answered otherwise:\n{}", wrong.join("\n"));
}
