//! `ProcessId::of_with` and `of_stat_with` on a pid whose pidfd opens in each way the kernel
//! answers. The rows state the answers; a `FakeKernel::new()` panics on a `/proc` read it has no row
//! for, so a row that must not read `/proc` fails when it does.

use std::os::fd::{AsFd as _, OwnedFd};

use rustix::io::Errno;
use rustix::process::{Pid, PidfdFlags};

use super::kernel::{Kernel as _, PIDFD_THREAD};
use super::HolderChange;
use crate::error::Error;
use crate::identity::stat_parse::{stat_fixture, stat_fixture_with_threads, Task};
use crate::identity::{ticks_host, FakeKernel, HostKernel, Key, Liveness, ProcessId, Resolved, UnknownCause};

const PID: u32 = 4242;
const STAT: &str = "4242/stat";

/// This process's number: the pid whose pidfd tells which kind of key the host's processes have,
/// when the host has kept no answer.
fn own() -> u32 {
    std::process::id()
}

/// A descriptor to stand for a pidfd the kernel hands out.
fn stand_in() -> OwnedFd {
    OwnedFd::from(std::fs::File::open("/dev/null").expect("/dev/null opens"))
}

/// A kernel that keeps that its pidfds are pidfs.
fn pidfs_host() -> FakeKernel<'static> {
    FakeKernel::new().on_pidfs_kept(Some(true))
}

/// A kernel that keeps that its pidfds are not pidfs, on which `PID` shows `stat` in `/proc`.
fn ticks_host_showing(stat: &[u8]) -> FakeKernel<'static> {
    showing(FakeKernel::over(&HostKernel), stat).on_pidfs_kept(Some(false))
}

/// `kernel`, on which `PID` shows `stat` in this namespace's `/proc`.
fn showing<'a>(kernel: FakeKernel<'a>, stat: &[u8]) -> FakeKernel<'a> {
    kernel.same_view().on_read(STAT, Ok(stat))
}

/// A kernel that has kept no answer, on which asking this process's own pidfd whether it is on pidfs
/// answers `pidfs`. Reading that pidfd's inode is refused: the kind is decided without it.
fn unkept_with_own(pidfs: Result<bool, Errno>) -> FakeKernel<'static> {
    FakeKernel::over(&HostKernel)
        .on_pidfs_kept(None)
        .on_pidfd_open(own(), Ok(stand_in()))
        .on_host_pidfs(pidfs)
        .on_pidfs_ino(own(), Err(Errno::IO))
}

/// `PID` is refused `first` and then, with `PIDFD_THREAD`, `retry`.
fn refused_twice(kernel: FakeKernel<'static>, first: Errno, retry: Errno) -> FakeKernel<'static> {
    kernel
        .on_pidfd_open_flags(PID, PidfdFlags::empty(), Err(first))
        .on_pidfd_open_flags(PID, PIDFD_THREAD, Err(retry))
}

/// `of_with` and `of_stat_with`, which share the open.
fn both(kernel: &FakeKernel<'_>) -> [(&'static str, Resolved<ProcessId>, UnknownCause); 2] {
    let (id, id_cause) = ProcessId::of_with(kernel, PID);
    let (with_stat, stat_cause) = ProcessId::of_stat_with(kernel, PID, None);
    [
        ("of_with", id, id_cause),
        ("of_stat_with", with_stat.map(|(id, _)| id), stat_cause),
    ]
}

/// Mutants: "`(EINVAL, EINVAL)` is ticks on every host", and "`/proc` is read for every
/// `(EINVAL, EINVAL)`" (a process that takes the number meanwhile would be misread as ticks).
#[skuld::test]
fn a_pid_both_opens_refuse_with_einval_is_gone_on_pidfs_with_no_proc_read() {
    for (name, got, _) in both(&refused_twice(pidfs_host(), Errno::INVAL, Errno::INVAL)) {
        assert!(matches!(got, Resolved::Gone), "{name}: got {got:?}");
    }
}

/// Mutant: "`(EINVAL, EINVAL)` is `Gone` on every host": a ticks host's thread that leads no group
/// refuses both opens, and is told by `/proc`.
#[skuld::test]
fn a_pid_both_opens_refuse_with_einval_takes_the_ticks_path_on_a_ticks_host() {
    let kernel = refused_twice(ticks_host_showing(&stat_fixture("S", 777)), Errno::INVAL, Errno::INVAL);
    for (name, got, _) in both(&kernel) {
        match got {
            Resolved::Found(id) => assert_eq!(id.key(), Key::ThreadTicks(777), "{name}"),
            other => panic!("{name}: got {other:?}"),
        }
    }
}

/// An id says which task it names, so that it reads the task's liveness as that task: a zombie that
/// led no group is dead whatever the thread count of its group, and a zombie group leader whose group
/// has another thread is alive. The thread is the pid both opens refuse with `EINVAL`; the leader is
/// the pid whose pidfd opens and has no inode (before 6.9).
///
/// Mutant: "the id of a thread that leads no group reads as a group leader's": the thread row is
/// `Alive`.
#[skuld::test]
fn an_id_reads_the_liveness_of_the_task_it_names_whatever_its_groups_thread_count() {
    let zombie_of_two = stat_fixture_with_threads("Z", 777, 2);
    let thread = refused_twice(ticks_host_showing(&zombie_of_two), Errno::INVAL, Errno::INVAL);
    let leader = showing(FakeKernel::over(&HostKernel), &zombie_of_two)
        .on_pidfd_open(PID, Ok(stand_in()))
        .on_pidfs_ino(PID, Ok(None));
    for (name, kernel, expected) in [
        ("a thread that leads no group", thread, Liveness::Dead),
        ("a group leader", leader, Liveness::Alive),
    ] {
        let (id, _) = ProcessId::of_with(&kernel, PID);
        let Resolved::Found(id) = id else {
            panic!("{name}: got {id:?}");
        };
        assert_eq!(id.is_alive_with(&kernel), expected, "{name}");
    }
}

/// A ticks host on which `PID` shows one `stat` throughout, except that its first read fails with
/// `unread` when that is given, while `kill(pid, 0)` finds a task.
fn ticks_host_first_failing(unread: Option<i32>) -> FakeKernel<'static> {
    let stat = stat_fixture("S", 777);
    ticks_host_showing(&stat)
        .on_read(STAT, unread.map_or(Ok(&stat[..]), Err))
        .on_read_after(STAT, 1, Ok(&stat))
        .on_signal_probe(Pid::from_raw(PID as i32).expect("a positive pid"), Ok(()))
}

/// [`ticks_host_first_failing`]. The opens before the `stat` is read answer `before`: a leader when the
/// plain open succeeds (its pidfd has no inode), a thread that leads no group when both opens refuse
/// with `EINVAL`. Every open after the read answers `after`.
fn changing_kind_after_the_stat_read(before: Task, after: Task, unread: Option<i32>) -> FakeKernel<'static> {
    let kernel = ticks_host_first_failing(unread).on_pidfs_ino(PID, Ok(None));
    match (before, after) {
        (Task::Thread, Task::GroupLeader) => {
            refused_twice(kernel, Errno::INVAL, Errno::INVAL).on_pidfd_open_after_reads(PID, STAT, 1, Ok(stand_in()))
        }
        (Task::GroupLeader, Task::Thread) => kernel
            .on_pidfd_open_flags(PID, PidfdFlags::empty(), Ok(stand_in()))
            .on_pidfd_open_after_reads(PID, STAT, 1, Err(Errno::INVAL)),
        _ => unreachable!("a row changes the kind"),
    }
}

/// A thread that leads no group, on [`ticks_host_first_failing`], whose open after the `stat` read
/// answers `after`.
fn thread_then(unread: Option<i32>, after: Result<OwnedFd, Errno>) -> FakeKernel<'static> {
    refused_twice(ticks_host_first_failing(unread), Errno::INVAL, Errno::INVAL)
        .on_pidfd_open_after_reads(PID, STAT, 1, after)
}

/// The two reads that build an id from an open and a `stat`, each on a kernel of its own.
fn each_on_its_own(
    kernel: impl Fn() -> FakeKernel<'static>,
) -> [(&'static str, FakeKernel<'static>, Resolved<ProcessId>, UnknownCause); 2] {
    let (of, of_stat) = (kernel(), kernel());
    let (id, id_cause) = ProcessId::of_with(&of, PID);
    let (with_stat, stat_cause) = ProcessId::of_stat_with(&of_stat, PID, None);
    [
        ("of_with", of, id, id_cause),
        ("of_stat_with", of_stat, with_stat.map(|(id, _)| id), stat_cause),
    ]
}

/// Since `mark`, `of_with` and `of_stat_with` each logged at `debug` that they read `PID` again
/// because of `change`.
fn assert_each_logged_reading_again(mark: usize, change: HolderChange) {
    let records = crate::log_capture::records_since_on_current_thread(mark, &format!("pid {PID} changed holder"));
    assert_eq!(records.len(), 2, "{records:?}");
    for (level, line) in &records {
        assert_eq!(*level, log::Level::Debug, "{line}");
        assert!(line.contains(&change.to_string()), "{line}");
    }
}

/// The label of an id (a thread's or a leader's) is of the task whose `stat` its ticks are. A pid that
/// the first open called one kind of task and the open after the `stat` read another changed hands
/// between them, so that `stat`, or its failure, may be the other task's: the pid is read again from its
/// open, and the id is of the second pair.
///
/// Mutants: "the label of the open before the read is the id's, the open after is not made": the id
/// is `ThreadTicks` for a leader's `stat` (and the reverse), after one read; the open after is made only
/// for a `stat` that was read; a loop that drops what the read saw logs nothing.
#[skuld::test]
fn a_pid_whose_kind_changes_between_the_open_and_the_stat_read_is_read_again() {
    crate::log_capture::install();
    for (before, after, expected) in [
        (Task::Thread, Task::GroupLeader, Key::Ticks(777)),
        (Task::GroupLeader, Task::Thread, Key::ThreadTicks(777)),
    ] {
        for unread in [None, Some(libc::ENOENT), Some(libc::EIO)] {
            let row = format!("{before:?} then {after:?}, first read {unread:?}");
            let mark = crate::log_capture::mark();
            let reads = each_on_its_own(|| changing_kind_after_the_stat_read(before, after, unread));
            for (name, kernel, got, _) in reads {
                match got {
                    Resolved::Found(id) => assert_eq!(id.key(), expected, "{row}, {name}"),
                    other => panic!("{row}, {name}: got {other:?}"),
                }
                assert_eq!(kernel.reads_of(STAT), 2, "{row}, {name}: the stat is read again");
            }
            assert_each_logged_reading_again(mark, HolderChange::Kind);
        }
    }
}

/// What `kill(pid, 0)` answers of a pid that another process took: that one is this user's, or another's.
const HELD: [Result<(), Errno>; 2] = [Ok(()), Err(Errno::PERM)];

/// A ticks host on which `PID` is taken by another process while its `stat` is first read: that read
/// fails with `ESRCH` while `kill(pid, 0)` finds a task and answers `kill`, one of [`HELD`]. Each later
/// read shows the new holder's.
fn replaced_during_the_first_stat_read(kill: Result<(), Errno>) -> FakeKernel<'static> {
    ticks_host(PID)
        .same_view()
        .on_read(STAT, Err(libc::ESRCH))
        .on_read_after(STAT, 1, Ok(&stat_fixture("S", 778)))
        .on_signal_probe(Pid::from_raw(PID as i32).expect("a positive pid"), kill)
}

/// A `stat` read that saw the pid change holder says nothing of who holds the pid now, so the pid is
/// read again from its open, and the id is the new holder's.
///
/// Mutants: `labelled_stat` answers a replaced holder as `Unknown`; `kill`'s `EPERM` is no holder; a
/// loop drops what the read saw.
#[skuld::test]
fn a_pid_whose_holder_is_replaced_during_the_stat_read_is_read_again() {
    crate::log_capture::install();
    for kill in HELD {
        let mark = crate::log_capture::mark();
        let reads = each_on_its_own(|| replaced_during_the_first_stat_read(kill));
        for (name, kernel, got, _) in reads {
            match got {
                Resolved::Found(id) => assert_eq!(id.key(), Key::Ticks(778), "kill {kill:?}, {name}"),
                other => panic!("kill {kill:?}, {name}: got {other:?}"),
            }
            assert_eq!(
                kernel.reads_of(STAT),
                2,
                "kill {kill:?}, {name}: the stat is read again"
            );
        }
        assert_each_logged_reading_again(mark, HolderChange::StatReplaced);
    }
}

/// The process a held pidfd names had the pid before the read, so a pid that changed holder during it
/// is the process's `Gone`, from the one read.
///
/// Mutant: a replaced holder is `Unknown` to a reader that knows the process.
#[skuld::test]
fn a_held_pidfds_process_whose_pid_was_taken_is_gone() {
    for kill in HELD {
        let kernel = replaced_during_the_first_stat_read(kill);
        let target = Pid::from_raw(PID as i32).expect("a positive pid");
        let held = kernel
            .pidfd_open(target, PidfdFlags::empty())
            .expect("the stand-in pidfd");
        let (got, _) = ProcessId::of_held_with(&kernel, PID, held.as_fd());
        assert!(matches!(got, Resolved::Gone), "kill {kill:?}: got {got:?}");
        assert_eq!(kernel.reads_of(STAT), 1, "kill {kill:?}");
    }
}

/// A caller that named a `Ticks` process is told it is gone by the read that saw the pid taken, for each
/// change such a read can see. A second look would fail here, and the answer would be `Unknown`.
///
/// Mutant: a read that names the process is made again, after any one of the changes.
#[skuld::test]
fn a_named_ticks_process_whose_pid_was_taken_during_the_stat_read_is_gone_with_no_second_look() {
    let mut rows = Vec::new();
    for kill in HELD {
        let kernel =
            replaced_during_the_first_stat_read(kill).on_pidfd_open_after_reads(PID, STAT, 1, Err(Errno::MFILE));
        rows.push((
            format!("the stat's task replaced, kill {kill:?}"),
            Key::Ticks(777),
            kernel,
        ));
    }
    for unread in [None, Some(libc::ENOENT)] {
        // `earlier_opens` counts the opens that succeed: here the first of them is the one after the read.
        let leader = changing_kind_after_the_stat_read(Task::Thread, Task::GroupLeader, unread)
            .on_pidfd_open_flags_after_opens(PID, PidfdFlags::empty(), 1, Err(Errno::MFILE));
        rows.push((
            format!("a leader took it, first read {unread:?}"),
            Key::ThreadTicks(777),
            leader,
        ));
        // No open succeeds after the read, so no row can fail the second look's open alone: its `stat` fails.
        let thread = changing_kind_after_the_stat_read(Task::GroupLeader, Task::Thread, unread).on_read_after(
            STAT,
            1,
            Err(libc::EIO),
        );
        rows.push((
            format!("a thread took it, first read {unread:?}"),
            Key::Ticks(777),
            thread,
        ));
    }
    for (row, key, kernel) in rows {
        let (read, _) = ProcessId::of_stat_with(&kernel, PID, Some(key));
        assert!(matches!(read, Resolved::Gone), "{row}: got {read:?}");
        assert_eq!(kernel.reads_of(STAT), 1, "{row}");
    }
}

/// A `Ticks` key is known only from the `stat` and the open, and a read that names one answers about no
/// other: a holder with another start time, or of the other kind of task, is `Gone`.
///
/// Mutants: `of_stat` does not compare the key it read with the one named; it compares the start times
/// alone.
#[skuld::test]
fn a_holder_with_another_ticks_key_than_the_named_processs_is_gone() {
    let leader = |ticks| ticks_host(PID).same_view().on_read(STAT, Ok(&stat_fixture("S", ticks)));
    let thread = refused_twice(ticks_host_showing(&stat_fixture("S", 777)), Errno::INVAL, Errno::INVAL);
    for (row, named, kernel) in [
        ("another start time", Key::Ticks(777), leader(778)),
        ("a thread holds it", Key::Ticks(777), thread),
        ("a leader holds it", Key::ThreadTicks(777), leader(777)),
    ] {
        let (read, _) = ProcessId::of_stat_with(&kernel, PID, Some(named));
        assert!(matches!(read, Resolved::Gone), "{row}: got {read:?}");
    }
}

/// The key `of_process_with` reads for `PID`, or `None` when it is `Gone`.
fn process_key(kernel: &FakeKernel<'_>) -> Option<Key> {
    match ProcessId::of_process_with(kernel, PID).0 {
        Resolved::Found(id) => Some(id.key()),
        Resolved::Gone => None,
        Resolved::Unknown => panic!("the read is answered"),
    }
}

/// A process whose number a thread has now is gone, on each kind of host, and also when the thread took the
/// number while the `stat` was read.
///
/// Mutants: a thread that `PIDFD_THREAD` opened is a process; a thread that nothing opens is.
#[skuld::test]
fn a_process_whose_number_a_thread_has_is_gone() {
    let pidfs = || {
        FakeKernel::new()
            .on_pidfd_open(PID, Ok(stand_in()))
            .on_pidfs_ino(PID, Ok(Some(9)))
    };
    let ticks = || ticks_host_showing(&stat_fixture("S", 777)).on_pidfs_ino(PID, Ok(None));

    let leader = ticks().on_pidfd_open(PID, Ok(stand_in()));
    assert_eq!(process_key(&pidfs()), Some(Key::Pidfs(9)));
    assert_eq!(process_key(&leader), Some(Key::Ticks(777)));

    for refusal in [Errno::INVAL, Errno::NOENT] {
        let thread = pidfs().on_pidfd_open_flags(PID, PidfdFlags::empty(), Err(refusal));
        assert_eq!(process_key(&thread), None, "{refusal}");
    }
    let thread = refused_twice(ticks(), Errno::INVAL, Errno::INVAL);
    assert_eq!(process_key(&thread), None);
    let taken = changing_kind_after_the_stat_read(Task::GroupLeader, Task::Thread, None);
    assert_eq!(process_key(&taken), None);
}

/// A pid that the open after the `stat` read finds free is gone, whether or not the `stat` was read.
///
/// Mutants: "the open after the read is not made", or is made only for a `stat` that was read.
#[skuld::test]
fn a_pid_the_open_after_the_stat_read_finds_free_is_gone() {
    for unread in [None, Some(libc::ENOENT), Some(libc::EIO)] {
        for (name, kernel, got, _) in each_on_its_own(|| thread_then(unread, Err(Errno::SRCH))) {
            assert!(
                matches!(got, Resolved::Gone),
                "first read {unread:?}, {name}: got {got:?}"
            );
            assert_eq!(kernel.reads_of(STAT), 1, "first read {unread:?}, {name}");
        }
    }
}

/// A `stat` read that cannot tell, of a pid that the open after it does not show taken, keeps its own
/// answer and cause: `hidepid` hides a live task too, and an open that fails says nothing of the `stat`.
///
/// Mutants: a failed read is read again whatever the open finds; the open's errno is the cause.
#[skuld::test]
fn a_ticks_stat_read_that_cannot_tell_keeps_its_cause_unless_the_pid_was_taken() {
    for (errno, cause_code) in [(libc::ENOENT, None), (libc::EIO, Some(libc::EIO))] {
        for after in [Errno::INVAL, Errno::MFILE] {
            for (name, kernel, got, cause) in each_on_its_own(|| thread_then(Some(errno), Err(after))) {
                let row = format!("stat errno {errno}, then {after}, {name}");
                assert!(matches!(got, Resolved::Unknown), "{row}: got {got:?}");
                let error = cause.into_error("pid 4242");
                let code = error.as_ref().and_then(|e| crate::error::first_os_code(e));
                assert_eq!(code, cause_code, "{row}: {error:?}");
                assert_eq!(kernel.reads_of(STAT), 1, "{row}");
            }
        }
    }
}

/// An open after the `stat` read that fails is that call's `Unknown`, with its errno.
///
/// Mutant: "the open after the read is made and its failure dropped" (the id is built from the
/// unchecked pair).
#[skuld::test]
fn a_failing_open_after_the_stat_read_is_unknown_with_the_errno() {
    for (name, _, got, cause) in each_on_its_own(|| thread_then(None, Err(Errno::MFILE))) {
        assert_unknown_with(Errno::MFILE, "pidfd_open", (name, got, cause));
    }
}

/// The kept answer decides a pid both opens refuse with `EINVAL`, and this process's own pidfd is not
/// opened: here it would say the other kind.
///
/// Mutant: the own pidfd is read whatever is kept.
#[skuld::test]
fn a_kept_answer_decides_a_pid_both_opens_refuse_with_einval_without_opening_this_process() {
    for kept in [true, false] {
        let kernel = refused_twice(
            showing(FakeKernel::over(&HostKernel), &stat_fixture("S", 777))
                .on_pidfs_kept(Some(kept))
                .on_pidfd_open(own(), Ok(stand_in()))
                .on_host_pidfs(Ok(!kept)),
            Errno::INVAL,
            Errno::INVAL,
        );
        for (name, got, _) in both(&kernel) {
            match (kept, got) {
                (true, Resolved::Gone) => {}
                (false, Resolved::Found(id)) => assert_eq!(id.key(), Key::ThreadTicks(777), "{name}"),
                (kept, got) => panic!("kept {kept}, {name}: got {got:?}"),
            }
        }
        assert_eq!(kernel.pidfds_opened(), 0, "kept {kept}: no pidfd is opened");
    }
}

/// With nothing kept, whether this process's own pidfd is on pidfs decides a pid both opens refuse
/// with `EINVAL`: pidfs is `Gone`, otherwise ticks. The own pidfd's inode is not read (here it would
/// fail).
///
/// Mutants: with nothing kept, the arm answers one kind or `Unknown`; the arm reads the own pidfd's
/// inode for the kind.
#[skuld::test]
fn with_nothing_kept_this_processs_own_pidfd_kind_decides_a_pid_both_opens_refuse_with_einval() {
    for pidfs in [true, false] {
        let kernel = refused_twice(
            showing(unkept_with_own(Ok(pidfs)), &stat_fixture("S", 777)),
            Errno::INVAL,
            Errno::INVAL,
        );
        for (name, got, _) in both(&kernel) {
            match (pidfs, got) {
                (true, Resolved::Gone) => {}
                (false, Resolved::Found(id)) => assert_eq!(id.key(), Key::ThreadTicks(777), "{name}"),
                (pidfs, got) => panic!("pidfs {pidfs}, {name}: got {got:?}"),
            }
        }
    }
}

/// The arm's read of this process's own pidfd keeps the host's answer, through `HostKernel`: the
/// kernel is the real one under `FakeKernel::over`, and states nothing of the kind.
///
/// Mutant: the arm reads the kind around the keep (`fstatfs` straight, or no keep).
#[skuld::test]
fn the_arms_read_of_this_processs_own_pidfd_keeps_the_answer() {
    assert_eq!(HostKernel.pidfs_kept(), None, "nothing is kept before the arm reads");
    let kernel = refused_twice(
        showing(FakeKernel::over(&HostKernel), &stat_fixture("S", 777)),
        Errno::INVAL,
        Errno::INVAL,
    );
    let (got, _) = ProcessId::of_with(&kernel, PID);
    let kept = HostKernel
        .pidfs_kept()
        .expect("the arm's own-pidfd read kept the answer");
    match (kept, got) {
        (true, Resolved::Gone) => {}
        (false, Resolved::Found(id)) => assert_eq!(id.key(), Key::ThreadTicks(777)),
        (kept, got) => panic!("kept {kept}: got {got:?}"),
    }
}

/// Mutant: "`ESRCH` falls to the catch-all", which is `Unknown`.
#[skuld::test]
fn a_pid_the_open_answers_esrch_is_gone() {
    let kernel = FakeKernel::new().on_pidfd_open_flags(PID, PidfdFlags::empty(), Err(Errno::SRCH));
    // A row for `PIDFD_THREAD` is absent: a retry would panic.
    for (name, got, _) in both(&kernel) {
        assert!(matches!(got, Resolved::Gone), "{name}: got {got:?}");
    }
}

/// `prove` answers `Lost` for an `ENOENT` retry, so `look` answers `Gone`. Mutant: "`ENOENT` falls
/// to the catch-all".
#[skuld::test]
fn a_pid_the_thread_retry_answers_enoent_is_gone() {
    for first in [Errno::INVAL, Errno::NOENT] {
        for (name, got, _) in both(&refused_twice(FakeKernel::new(), first, Errno::NOENT)) {
            assert!(matches!(got, Resolved::Gone), "{first}, {name}: got {got:?}");
        }
    }
}

/// The errno of a failed call is the `Unknown`'s cause.
fn assert_unknown_with(errno: Errno, row: &str, (name, got, cause): (&str, Resolved<ProcessId>, UnknownCause)) {
    assert!(matches!(got, Resolved::Unknown), "{row}, {name}: got {got:?}");
    let call = cause.call().expect("a failed call is the cause").name();
    assert!(row.ends_with(call), "{row}, {name}: the call that failed was {call}");
    let err = cause.into_error("pid 4242").expect("the errno is the cause");
    assert!(matches!(err, Error::Unassessable { .. }), "{row}, {name}: {err:?}");
    assert_eq!(
        crate::error::first_os_code(&err),
        Some(errno.raw_os_error()),
        "{row}, {name}: the errno is in the chain"
    );
}

/// Mutant: "any open errno is `Gone`", or "is retried with `PIDFD_THREAD`" (the row for it is absent,
/// and a retry would panic).
#[skuld::test]
fn a_pid_the_open_cannot_take_for_want_of_descriptors_is_unknown_with_the_errno() {
    let kernel = FakeKernel::new().on_pidfd_open_flags(PID, PidfdFlags::empty(), Err(Errno::MFILE));
    for got in both(&kernel) {
        assert_unknown_with(Errno::MFILE, "pidfd_open", got);
    }
}

/// With nothing kept, a failed open of this process's own pidfd is that call's `Unknown`, with its
/// errno.
///
/// Mutant: "the own pidfd's failure is `Gone`, or a guess at ticks".
#[skuld::test]
fn a_failing_own_pidfd_open_is_unknown_with_the_errno() {
    let kernel = refused_twice(
        FakeKernel::new()
            .on_pidfs_kept(None)
            .on_pidfd_open(own(), Err(Errno::MFILE)),
        Errno::INVAL,
        Errno::INVAL,
    );
    for got in both(&kernel) {
        assert_unknown_with(Errno::MFILE, "own pidfd_open", got);
    }
}

#[skuld::test]
fn a_failing_own_pidfd_kind_read_is_unknown_with_the_errno() {
    let kernel = refused_twice(
        FakeKernel::new()
            .on_pidfs_kept(None)
            .on_pidfd_open(own(), Ok(stand_in()))
            .on_host_pidfs(Err(Errno::BADF)),
        Errno::INVAL,
        Errno::INVAL,
    );
    for got in both(&kernel) {
        assert_unknown_with(Errno::BADF, "own pidfs_ino", got);
    }
}

/// Mutant: "the pidfd's failing inode read is dropped".
#[skuld::test]
fn a_failing_pidfs_ino_of_the_pid_is_unknown_with_the_errno() {
    let kernel = FakeKernel::new()
        .on_pidfd_open(PID, Ok(stand_in()))
        .on_pidfs_ino(PID, Err(Errno::BADF));
    for got in both(&kernel) {
        assert_unknown_with(Errno::BADF, "pidfs_ino", got);
    }
}
