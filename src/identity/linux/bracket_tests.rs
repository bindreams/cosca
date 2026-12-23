//! A `Pidfs` id's start time is read from `/proc`, bracketed: the `stat` is read, then the id is
//! proved again. The process that the proof finds holding the pid has held it throughout, so the
//! `stat` is its own and a reuser's is never taken for it.

use std::os::fd::OwnedFd;

use rustix::io::Errno;
use rustix::process::{Pid, PidfdFlags};

use super::HolderChange;
use crate::identity::stat_parse::stat_fixture;
use crate::identity::{ticks_host, Candidate, FakeKernel, GroupRead, HostKernel, Key, ProcessId, Resolved};

const PID: u32 = 4242;
const STAT: &str = "4242/stat";

fn id(ino: u64) -> ProcessId {
    ProcessId::from_parts_for_test(PID, Key::Pidfs(ino))
}

/// A descriptor to stand for the pidfd, and the writer that keeps it from polling readable.
fn pidfd() -> (OwnedFd, std::io::PipeWriter) {
    let (reader, writer) = std::io::pipe().expect("a pipe");
    (reader.into(), writer)
}

/// A kernel in which pid `PID` holds the process with inode `ino` and shows `stat`.
fn kernel_showing(stat: &[u8], ino: u64) -> (FakeKernel<'static>, std::io::PipeWriter) {
    let (fd, writer) = pidfd();
    let kernel = FakeKernel::over(&HostKernel)
        .same_view()
        .on_read(STAT, Ok(stat))
        .on_pidfd_open(PID, Ok(fd))
        .on_pidfs_ino(PID, Ok(Some(ino)));
    (kernel, writer)
}

/// The read of the `Pidfs` id `id(100)`'s pid with no parent named: its identity when it is found.
fn read_of(kernel: &FakeKernel<'_>) -> Resolved<ProcessId> {
    ProcessId::of_ordered_with(kernel, PID, None, Some(id(100).key()), None)
        .0
        .map(|(read, _)| read)
}

/// A zombie keeps its `stat`, and it is read. Mutant: "a zombie's read is `Unknown` or `Gone`".
#[skuld::test]
fn a_zombies_stat_is_read() {
    let (kernel, _writer) = kernel_showing(&stat_fixture("Z", 777), 100);
    assert_eq!(read_of(&kernel), Resolved::Found(id(100)));
}

/// Mutant: "the id is proved before the `stat` is read": a pid that a reuser takes after the proof
/// and before the read gives the reuser's `stat` to the id. The kernel states that the pid opens
/// to another inode once the `stat` has been read.
#[skuld::test]
fn a_stat_read_before_the_pid_changed_hands_is_not_the_ids() {
    let (fd, _writer) = pidfd();
    let kernel = FakeKernel::over(&HostKernel)
        .same_view()
        .on_read(STAT, Ok(&stat_fixture("S", 777)))
        .on_pidfd_open(PID, Ok(fd))
        .on_pidfs_ino(PID, Ok(Some(100)))
        .on_pidfs_ino_after_read(PID, STAT, Ok(Some(101)));
    assert_eq!(read_of(&kernel), Resolved::Gone);
}

#[skuld::test]
fn a_stat_that_cannot_be_read_is_gone_only_when_kill_says_esrch() {
    let cases: [(Result<(), Errno>, Resolved<ProcessId>); 2] =
        [(Err(Errno::SRCH), Resolved::Gone), (Ok(()), Resolved::Unknown)];
    for (probe, expected) in cases {
        let (fd, _writer) = pidfd();
        let kernel = FakeKernel::over(&HostKernel)
            .same_view()
            .on_read(STAT, Err(libc::ENOENT))
            .on_pidfd_open(PID, Ok(fd))
            .on_pidfs_ino(PID, Ok(Some(100)))
            .on_signal_probe(Pid::from_raw(PID as i32).unwrap(), probe);
        assert_eq!(read_of(&kernel), expected, "kill {probe:?}");
    }
}

/// One way a read of `PID` shows that inode 101 took the pid from inode 100 while its `stat` was first
/// read.
#[derive(Debug, Clone, Copy)]
struct Way {
    /// The errno of that first read. `None`: it gives the old holder's `stat`.
    unread: Option<i32>,
    /// What `kill(pid, 0)` answers: the new holder is this user's, or another's.
    kill: Result<(), Errno>,
    /// What the read saw.
    change: HolderChange,
}

/// Every [`Way`]. A read that fails with anything but `ESRCH` cannot tell by itself: `hidepid` hides
/// the new holder, or the number was free when the read looked it up.
fn ways() -> impl Iterator<Item = Way> {
    [
        (Some(libc::ESRCH), HolderChange::StatReplaced),
        (None, HolderChange::InodeReplaced),
        (Some(libc::ENOENT), HolderChange::InodeReplaced),
        (Some(libc::EACCES), HolderChange::InodeReplaced),
        (Some(libc::EIO), HolderChange::InodeReplaced),
    ]
    .into_iter()
    .flat_map(|(unread, change)| [Ok(()), Err(Errno::PERM)].map(|kill| Way { unread, kill, change }))
}

/// The `stat` of a child of `ppid` in group `pgid`.
fn stat_of(ppid: u32, pgid: u32) -> Vec<u8> {
    format!("{PID} (x) S {ppid} {pgid} {pgid} 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 777 0 0").into_bytes()
}

/// A kernel on which inode 101 takes `PID` from inode 100 while its `stat` is first read, which shows
/// as `way`. The old holder is a child of 1 in group 1. The pid opens as inode 101 after that read, and
/// each later read gives `stat`, the new holder's.
fn taken_during_the_stat_read(way: Way, stat: &[u8]) -> (FakeKernel<'static>, std::io::PipeWriter) {
    let old = stat_of(1, 1);
    let first = way.unread.map_or(Ok(&old[..]), Err);
    let (fd, writer) = pidfd();
    let kernel = FakeKernel::over(&HostKernel)
        .same_view()
        .on_read(STAT, first)
        .on_read_after(STAT, 1, Ok(stat))
        .on_pidfd_open(PID, Ok(fd))
        .on_pidfs_ino(PID, Ok(Some(100)))
        .on_pidfs_ino_after_read(PID, STAT, Ok(Some(101)))
        .on_signal_probe(Pid::from_raw(PID as i32).unwrap(), way.kill);
    (kernel, writer)
}

/// A lookup by pid names no process, so a pid taken during its `stat` read is read again: the answer is
/// the new holder with its own `stat`, and the reread logs what it saw.
///
/// Mutants: a change answers `Gone`; a failed read is not followed by the proof; `kill`'s `EPERM` is no
/// holder.
#[skuld::test]
fn a_pid_taken_during_a_pidfs_stat_read_is_read_again() {
    crate::log_capture::install();
    let new = stat_of(7, 9);
    for way in ways() {
        let (kernel, _writer) = taken_during_the_stat_read(way, &new);
        let mark = crate::log_capture::mark();
        let (read, _) = ProcessId::of_stat_with(&kernel, PID, None);
        assert_eq!(read, Resolved::Found((id(101), new.clone())), "{way:?}");
        assert_eq!(kernel.reads_of(STAT), 2, "{way:?}");
        let records = crate::log_capture::records_since_on_current_thread(mark, &format!("pid {PID} changed holder"));
        assert!(
            matches!(&records[..], [(log::Level::Debug, line)] if line.contains(&way.change.to_string())),
            "{way:?}: {records:?}"
        );
    }
}

/// A new child of the accepted parent that takes a listed pid during the read is found, so a tree walk
/// keeps it and its subtree.
///
/// Mutants: either way the change shows answers `Gone`.
#[skuld::test]
fn a_child_that_takes_the_pid_during_the_read_is_found_under_its_parent() {
    let parent = ProcessId::from_parts_for_test(7, Key::Pidfs(9));
    for way in ways() {
        let (kernel, _writer) = taken_during_the_stat_read(way, &stat_of(7, 9));
        let (parent_fd, _parent_writer) = pidfd();
        let kernel = kernel.on_pidfd_open(7, Ok(parent_fd)).on_pidfs_ino(7, Ok(Some(9)));
        let (read, _) = ProcessId::of_ordered_with(&kernel, PID, Some(parent), None, None);
        assert_eq!(read, Resolved::Found((id(101), None)), "{way:?}");
    }
}

/// Mutants: either way the change shows answers `Gone`.
#[skuld::test]
fn a_group_member_that_takes_the_pid_during_the_read_is_a_member() {
    for way in ways() {
        let (kernel, _writer) = taken_during_the_stat_read(way, &stat_of(7, 9));
        let read = super::group_member(&kernel, Candidate::HolderOf(PID), 9);
        assert!(
            matches!(read, GroupRead::Member { id: found, .. } if found == id(101)),
            "{way:?}: {read:?}"
        );
    }
}

/// A pid that nobody holds after its `stat` was read is gone, from the look that follows.
///
/// Mutant: a proof that finds nobody is `Unknown`.
#[skuld::test]
fn a_pid_freed_after_its_pidfs_stat_read_is_gone() {
    let (kernel, _writer) = kernel_showing(&stat_of(7, 9), 100);
    let kernel = kernel.on_pidfd_open_after_reads(PID, STAT, 1, Err(Errno::SRCH));
    let (read, _) = ProcessId::of_stat_with(&kernel, PID, None);
    assert!(matches!(read, Resolved::Gone), "{read:?}");
    assert_eq!(kernel.reads_of(STAT), 1);
}

/// A caller that named the process is told it is gone by the read that saw the pid taken. Who holds the
/// pid now is not asked: here that open would fail, and the answer would be `Unknown`.
///
/// `look_tests` has the rows for a `Ticks` key.
///
/// Mutant: a read that names the process is made again, after any one of the changes.
#[skuld::test]
fn a_named_pidfs_process_whose_pid_was_taken_during_the_stat_read_is_gone_with_no_second_look() {
    for way in ways() {
        let (kernel, _writer) = taken_during_the_stat_read(way, &stat_of(7, 9));
        // The opens the read makes: the look, and the proof unless the `stat` read itself saw the change.
        let opens = if way.change == HolderChange::StatReplaced { 1 } else { 2 };
        let kernel = kernel.on_pidfd_open_flags_after_opens(PID, PidfdFlags::empty(), opens, Err(Errno::MFILE));
        assert_eq!(read_of(&kernel), Resolved::Gone, "{way:?}");
    }
}

/// A `stat` read that cannot tell, of a pid that the proof does not show taken, keeps its own answer and
/// cause: `hidepid` hides a live process too, and a proof that fails says nothing of the `stat`.
///
/// Mutants: a failed read is `Gone` or read again whatever the proof finds; the proof's errno is the cause.
#[skuld::test]
fn a_pidfs_stat_read_that_cannot_tell_keeps_its_cause_unless_the_pid_was_taken() {
    for (errno, cause_code) in [(libc::ENOENT, None), (libc::EIO, Some(libc::EIO))] {
        for proof in [None, Some(Errno::MFILE)] {
            for expected in [None, Some(Key::Pidfs(100))] {
                let (kernel, _writer) = kernel_showing(b"", 100);
                let mut kernel = kernel
                    .on_read(STAT, Err(errno))
                    .on_signal_probe(Pid::from_raw(PID as i32).unwrap(), Ok(()));
                if let Some(failure) = proof {
                    kernel = kernel.on_pidfd_open_after_reads(PID, STAT, 1, Err(failure));
                }
                let row = format!("stat errno {errno}, proof {proof:?}, expected {expected:?}");
                let (read, cause) = ProcessId::of_stat_with(&kernel, PID, expected);
                assert!(matches!(read, Resolved::Unknown), "{row}: {read:?}");
                let error = cause.into_error("pid 4242");
                let code = error.as_ref().and_then(|e| crate::error::first_os_code(e));
                assert_eq!(code, cause_code, "{row}: {error:?}");
                assert_eq!(kernel.reads_of(STAT), 1, "{row}");
            }
        }
    }
}

/// `created_at` is asked of the process the id names, so one whose pid was taken during the `stat` read
/// has none.
///
/// Mutant: the start time the pid shows now is the id's.
#[skuld::test]
fn a_pidfs_id_whose_pid_was_taken_during_the_stat_read_has_no_creation_time() {
    for way in ways() {
        let (kernel, _writer) = taken_during_the_stat_read(way, &stat_of(7, 9));
        assert_eq!(id(100).created_at_with(&kernel), None, "{way:?}");
        assert_eq!(kernel.reads_of(STAT), 1, "{way:?}");
    }
}

/// A `Pidfs` id is the pidfd's inode: nothing off Windows orders by the start time, so a `stat`
/// without one still gives the process, and its ppid. A `Ticks` id is the start time, which a `stat`
/// without one does not give: `Unknown`, not a start of zero.
///
/// Mutant: the `Pidfs` read requires the start time (`Unknown`); the `Ticks` read takes zero for it.
#[skuld::test]
fn a_stat_without_a_start_time_is_a_pidfs_id_but_no_ticks_id() {
    let (kernel, _writer) = kernel_showing(b"4242 (x) S 1", 100);
    assert_eq!(read_of(&kernel), Resolved::Found(id(100)));

    let kernel = ticks_host(PID).on_read(STAT, Ok(b"4242 (x) S 1"));
    assert_eq!(
        ProcessId::of_ordered_with(&kernel, PID, None, None, None).0,
        Resolved::Unknown
    );
}

/// How Linux's `ordered_read` reports the ppid of a `stat`, through `of_ordered_with` against a named
/// parent: the number shown is another parent's (`Gone`, the pid changed hands), or none can be read
/// from it (`Unknown`). What the shared step does with each is the row in `identity_tests`.
///
/// Mutant: "an unreadable ppid is read as a number".
#[skuld::test]
fn a_stat_with_no_readable_ppid_is_unknown_not_another_parent() {
    let parent = ProcessId::from_parts_for_test(7, Key::Pidfs(9));
    let with_ppid = |ppid: &str| {
        let stat = String::from_utf8(stat_fixture("S", 777))
            .expect("a fixture is text")
            .replacen(" S 1 ", &format!(" S {ppid} "), 1);
        kernel_showing(stat.as_bytes(), 100)
    };

    let (another, _writer) = with_ppid("8");
    assert!(matches!(
        ProcessId::of_ordered_with(&another, PID, Some(parent), None, None).0,
        Resolved::Gone
    ));
    // The parent is held, so the candidate's own failure stands.
    let (unreadable, _writer) = with_ppid("x");
    let (parent_fd, _parent_writer) = pidfd();
    let unreadable = unreadable.on_pidfd_open(7, Ok(parent_fd)).on_pidfs_ino(7, Ok(Some(9)));
    assert!(matches!(
        ProcessId::of_ordered_with(&unreadable, PID, Some(parent), None, None).0,
        Resolved::Unknown
    ));
}

/// A candidate whose own read failed under a parent whose proof fails too is one error that holds
/// both: the parent's proof, which decided the answer, is its variant, and the candidate's own read
/// is a peer below it, after the proof's own cause.
///
/// Mutant: the parent's verdict replaces the candidate's failure, which is then in no error.
#[skuld::test]
fn a_candidate_that_failed_under_an_unprovable_parent_keeps_its_own_cause() {
    let parent = ProcessId::from_parts_for_test(7, Key::Pidfs(9));
    let kernel = FakeKernel::over(&HostKernel)
        .same_view()
        .on_pidfd_open(PID, Err(Errno::MFILE))
        .on_pidfd_open(7, Err(Errno::NFILE));

    let read = ProcessId::of_ordered_with(&kernel, PID, Some(parent), None, None);
    let error = crate::identity::resolution_of("pid", PID, read).expect_err("neither read could be made");

    let crate::error::Error::Unassessable {
        detail,
        source: Some(source),
    } = &error
    else {
        panic!("{error:?}");
    };
    assert!(
        detail.starts_with("ppid 7") && detail.contains("reading pid 4242"),
        "{detail}"
    );
    let crate::error::Error::Several(causes) = &**source else {
        panic!("expected Several, got {source:?}");
    };
    let codes: Vec<_> = causes.iter().map(|c| crate::error::first_os_code(&**c)).collect();
    assert_eq!(codes, [Some(libc::ENFILE), Some(libc::EMFILE)], "{error:?}");
}

/// A `stat` that cannot be read at all, for a candidate under a parent that is gone, is `Gone`: the
/// read is `Unknown` blaming the candidate only once the parent is held.
///
/// Mutant: Linux's `ordered_read` does not say it asked for the parent number when the `stat` is
/// missing.
#[skuld::test]
fn a_gone_parent_is_gone_before_a_refused_stat_is_unknown() {
    let parent = ProcessId::from_parts_for_test(7, Key::Pidfs(9));
    let (fd, _writer) = pidfd();
    let gone = FakeKernel::over(&HostKernel)
        .same_view()
        .on_read(STAT, Err(libc::EACCES))
        .on_pidfd_open(PID, Ok(fd))
        .on_pidfs_ino(PID, Ok(Some(100)))
        .on_pidfd_open(7, Err(Errno::SRCH));
    let (read, _) = ProcessId::of_ordered_with(&gone, PID, Some(parent), None, None);
    assert!(matches!(read, Resolved::Gone), "{read:?}");
}

/// A `Pidfs` candidate that names another parent is `Gone` though its `stat` shows no start time:
/// none is read. The named parent is held, so only the other parent's number can make it `Gone`.
///
/// Mutant: a missing start time hides the other parent's number.
#[skuld::test]
fn another_parent_is_gone_even_when_the_start_time_is_missing() {
    let parent = ProcessId::from_parts_for_test(7, Key::Pidfs(9));
    let (kernel, _writer) = kernel_showing(b"4242 (x) S 8", 100);
    let (parent_fd, _parent_writer) = pidfd();
    let kernel = kernel.on_pidfd_open(7, Ok(parent_fd)).on_pidfs_ino(7, Ok(Some(9)));
    assert!(matches!(
        ProcessId::of_ordered_with(&kernel, PID, Some(parent), None, None).0,
        Resolved::Gone
    ));
}

/// `created_at` of a `Pidfs` id reads the same bracketed start time, and says `None` once the
/// process is gone.
#[skuld::test]
fn a_pidfs_ids_creation_time_comes_from_its_start_time() {
    let (kernel, _writer) = kernel_showing(&stat_fixture("S", 777), 100);
    let ticks = ProcessId::from_parts_for_test(PID, Key::Ticks(777));
    let created = id(100).created_at_with(&kernel);
    assert!(created.is_some(), "the process started after boot");
    assert_eq!(created, ticks.created_at_with(&FakeKernel::new()));

    let gone = FakeKernel::over(&HostKernel)
        .same_view()
        .on_read(STAT, Err(libc::ENOENT))
        .on_signal_probe(Pid::from_raw(PID as i32).unwrap(), Err(Errno::SRCH));
    assert_eq!(id(100).created_at_with(&gone), None);
}
