//! What the Linux backend decides from the kernel's answers: stated rows for one process, [`PID`], and a
//! stated target.

use std::path::Path;

use rustix::io::Errno;

use super::{Question, Shown, Target};
use crate::error::{first_os_code, Error};
use crate::holders::{of_with, Holder, Look};
use crate::identity::stat_parse::{stat_fixture, stat_fixture_with_threads, PF_EXITING, PF_KTHREAD};
use crate::identity::{FakeKernel, FileId, HostKernel, Kernel as _};

const PID: u32 = 41;
const TID: u32 = 42;
const TABLE: &str = "41/task/41/fd";
const OTHER_TABLE: &str = "41/task/42/fd";

const FILE: FileId = FileId { dev: (8, 1), ino: 7 };
const OTHER_FILE: FileId = FileId { dev: (8, 1), ino: 8 };
/// The `fdinfo` of a descriptor of [`FILE`].
const FDINFO: &[u8] = b"pos:\t0\nflags:\t0100000\nmnt_id:\t30\nino:\t7\n";

fn target() -> Target {
    Target {
        id: FILE,
        shown: Shown {
            mount: Some(30),
            ino: Some(7),
        },
        device: Some((8, 1)),
        _file: dev_null(),
    }
}

fn dev_null() -> std::fs::File {
    std::fs::File::open("/dev/null").expect("/dev/null opens")
}

fn look(kernel: &FakeKernel) -> Look {
    let question = Question {
        kernel,
        dir: HostKernel.open_proc().expect("/proc opens"),
        pids: Vec::new(),
        target: target(),
    };
    question.look(PID)
}

#[track_caller]
fn assert_named(look: Look) -> Holder {
    let Look::Uses(holder) = look else {
        panic!("the process is named: {look:?}");
    };
    holder
}

#[track_caller]
fn assert_counted(look: Look) {
    assert!(matches!(look, Look::Refused), "the process is counted: {look:?}");
}

#[track_caller]
fn assert_left_out(look: Look) {
    assert!(
        matches!(look, Look::NotUsing),
        "the process is neither named nor counted: {look:?}"
    );
}

/// The process [`PID`], with these threads.
fn process(tids: &[u32]) -> FakeKernel<'static> {
    FakeKernel::new()
        .on_pidfd_open(PID, Ok(dev_null().into()))
        .on_pidfs_ino(PID, Ok(Some(1)))
        .on_tids(PID, Ok(tids))
        .on_read("41/stat", Ok(&stat_fixture_with_threads("S", 5, tids.len() as u64)))
}

/// [`process`] with its main thread alone, which has these descriptors.
fn one_thread(fds: &[u32]) -> FakeKernel<'static> {
    process(&[PID]).on_descriptors(TABLE, Ok(fds))
}

// Descriptors =====

/// Mutants: the inode numbers are not compared; the mounts' ids are compared in place of their devices; a
/// mount that is not listed is taken for another file system's.
#[skuld::test]
fn only_a_descriptor_shown_to_be_another_file_is_ruled_out() {
    /// What reading the device of the descriptor's mount gives.
    #[derive(Debug, Clone, Copy)]
    enum Device {
        NotRead,
        Read(Option<(u32, u32)>),
    }
    use Device::{NotRead, Read};

    let target = target();
    for (mount, ino, device, expected) in [
        (Some(30), Some(7), NotRead, true),
        (Some(30), Some(8), NotRead, false),
        (Some(30), None, NotRead, true),
        (Some(41), Some(7), Read(Some((8, 1))), true),
        (Some(41), Some(7), Read(Some((0, 50))), false),
        (Some(41), None, Read(Some((0, 50))), false),
        (Some(41), Some(7), Read(None), true),
        (None, None, NotRead, true),
    ] {
        let shown = Shown { mount, ino };
        let may_be = target.may_be(&shown, || match device {
            NotRead => panic!("{shown:?}: the device is read"),
            Read(device) => device,
        });
        assert_eq!(may_be, expected, "{shown:?}, {device:?}");
    }
}

/// The question to a file system whose server is gone does not return.
///
/// Mutant: ask first. The kernel has no row for the question, so it fails the test.
#[skuld::test]
fn a_descriptor_of_another_file_is_never_asked() {
    let kernel = one_thread(&[3]).on_read("41/task/41/fdinfo/3", Ok(b"mnt_id:\t30\nino:\t8\n"));
    assert_left_out(look(&kernel));
}

/// Mutant: the mounts are read for each descriptor.
#[skuld::test]
fn a_threads_mounts_are_read_once() {
    let kernel = one_thread(&[3, 4])
        .on_read("41/task/41/fdinfo/3", Ok(b"mnt_id:\t50\n"))
        .on_read("41/task/41/fdinfo/4", Ok(b"mnt_id:\t50\n"))
        .on_read("41/task/41/mountinfo", Ok(b"50 1 0:50 / /net rw - nfs4 host:/ rw\n"));
    assert_left_out(look(&kernel));
    assert_eq!(kernel.reads_of("41/task/41/mountinfo"), 1);
}

/// Either read of it.
///
/// Mutant: every error is a refusal.
#[skuld::test]
fn a_descriptor_closed_since_the_listing_is_not_a_refusal() {
    for errno in [libc::ENOENT, libc::ESRCH] {
        assert_left_out(look(&one_thread(&[3]).on_read("41/task/41/fdinfo/3", Err(errno))));
        let shown = one_thread(&[3]).on_read("41/task/41/fdinfo/3", Ok(FDINFO));
        assert_left_out(look(&shown.on_descriptor_file(TABLE, 3, Err(errno))));
    }
}

/// Either read of it.
///
/// Mutant: every error is a closed descriptor.
#[skuld::test]
fn a_descriptor_that_does_not_answer_counts_the_process() {
    assert_counted(look(&one_thread(&[3]).on_read("41/task/41/fdinfo/3", Err(libc::EIO))));
    let shown = one_thread(&[3]).on_read("41/task/41/fdinfo/3", Ok(FDINFO));
    assert_counted(look(&shown.on_descriptor_file(TABLE, 3, Err(libc::EIO))));
}

/// Mutant: return at the first error.
#[skuld::test]
fn a_match_outweighs_a_refused_descriptor() {
    let kernel = one_thread(&[3, 4])
        .on_read("41/task/41/fdinfo/3", Ok(FDINFO))
        .on_descriptor_file(TABLE, 3, Err(libc::EACCES))
        .on_read("41/task/41/fdinfo/4", Ok(FDINFO))
        .on_descriptor_file(TABLE, 4, Ok(FILE))
        .on_read("41/task/41/exe", Ok(b"/bin/holder"));

    let holder = assert_named(look(&kernel));

    assert!(holder.id().is_some());
    assert_eq!(holder.image(), Some(Path::new("/bin/holder")));
}

// The process =====

/// Gone before the look, and between its two identity reads.
///
/// Mutant: the table's `ENOENT` is a refusal whatever the second read says.
#[skuld::test]
fn a_process_that_is_gone_is_neither_named_nor_counted() {
    assert_left_out(look(&FakeKernel::new().on_pidfd_open(PID, Err(Errno::SRCH))));

    let kernel = process(&[PID])
        .on_descriptors(TABLE, Err(libc::ENOENT))
        .on_pidfd_open_after_reads(PID, "41/stat", 1, Err(Errno::SRCH));
    assert_left_out(look(&kernel));
}

/// The pid holds another process at the second read: the one looked at is gone.
///
/// Mutant: only a pid nobody holds is gone.
#[skuld::test]
fn a_process_whose_pid_was_taken_during_the_look_is_not_counted() {
    let kernel = process(&[PID])
        .on_descriptors(TABLE, Err(libc::ENOENT))
        .on_pidfs_ino_after_opens(PID, 1, Ok(Some(2)));
    assert_left_out(look(&kernel));
}

/// `hidepid` hides another user's process.
///
/// Mutant: a hidden process is counted.
#[skuld::test]
fn a_process_whose_threads_are_hidden_is_neither_named_nor_counted() {
    for errno in [libc::ENOENT, libc::ESRCH, libc::EACCES] {
        assert_left_out(look(&process(&[PID]).on_tids(PID, Err(errno))));
    }
    assert_counted(look(&process(&[PID]).on_tids(PID, Err(libc::EMFILE))));
}

/// Mutant: skip the second read.
#[skuld::test]
fn a_pid_that_changed_holder_during_the_look_has_no_identity() {
    let kernel = one_thread(&[3])
        .on_read("41/task/41/fdinfo/3", Ok(FDINFO))
        .on_descriptor_file(TABLE, 3, Ok(FILE))
        .on_read("41/task/41/exe", Ok(b"/bin/holder"))
        .on_pidfs_ino_after_opens(PID, 1, Ok(Some(2)));

    let holder = assert_named(look(&kernel));

    assert_eq!((holder.pid(), holder.id(), holder.image()), (PID, None, None));
}

// Threads =====

/// Two threads, the main one without a descriptor.
fn two_threads() -> FakeKernel<'static> {
    process(&[PID, TID]).on_descriptors(TABLE, Ok(&[]))
}

/// The thread [`TID`] has the file open, and its own program link.
fn opened_by_the_other(kernel: FakeKernel<'static>) -> FakeKernel<'static> {
    kernel
        .on_descriptors(OTHER_TABLE, Ok(&[3]))
        .on_read("41/task/42/fdinfo/3", Ok(FDINFO))
        .on_descriptor_file(OTHER_TABLE, 3, Ok(FILE))
        .on_read("41/task/42/exe", Ok(b"/bin/holder"))
}

/// Mutants: read the main thread's table only; read the program of the main thread, whose link has no row.
#[skuld::test]
fn a_file_open_only_in_another_threads_table_is_found() {
    let kernel = opened_by_the_other(two_threads().on_share_descriptors(PID, TID, Ok(false)));
    assert_eq!(assert_named(look(&kernel)).image(), Some(Path::new("/bin/holder")));
}

/// Mutant: never skip. The thread's table has no row, so reading it fails the test.
#[skuld::test]
fn a_thread_that_shares_the_main_table_is_not_read() {
    assert_left_out(look(&two_threads().on_share_descriptors(PID, TID, Ok(true))));
}

/// Mutant: a refusal counts as shared.
#[skuld::test]
fn a_comparison_that_is_refused_reads_the_table() {
    for errno in [Errno::PERM, Errno::NOSYS] {
        let kernel = two_threads().on_share_descriptors(PID, TID, Err(errno));
        assert_named(look(&opened_by_the_other(kernel)));
    }
}

/// The listing missed a thread, a thread listed is gone, or its table is.
///
/// Mutants: skip the count; ignore the comparison's `ESRCH`; ignore the table's `ENOENT`.
#[skuld::test]
fn a_process_whose_threads_changed_is_counted() {
    let uncounted = one_thread(&[]).on_read("41/stat", Ok(&stat_fixture_with_threads("S", 5, 2)));
    assert_counted(look(&uncounted));

    assert_counted(look(&two_threads().on_share_descriptors(PID, TID, Err(Errno::SRCH))));

    let without_table = two_threads()
        .on_share_descriptors(PID, TID, Ok(false))
        .on_descriptors(OTHER_TABLE, Err(libc::ENOENT));
    assert_counted(look(&without_table));
}

/// Mutant: `EACCES` treated as `ENOENT` of a process that is gone.
#[skuld::test]
fn a_table_that_may_not_be_listed_counts_the_process() {
    let kernel = process(&[PID])
        .on_descriptors(TABLE, Err(libc::EACCES))
        .on_read("41/task/41/stat", Ok(&stat_fixture("S", 5)));
    assert_counted(look(&kernel));
}

/// The kernel answers `EACCES` for the table of an ended thread, to its own user too.
///
/// Mutants: drop the check of the state; drop the check of the flag; check `PF_EXITING`.
#[skuld::test]
fn an_ended_thread_or_a_kernel_thread_is_no_refusal() {
    let refused = |state: &str, flags: u32| {
        let stat = String::from_utf8(stat_fixture(state, 5)).expect("UTF-8");
        let stat = stat.replace(" 4194560 ", &format!(" {flags} "));
        look(
            &process(&[PID])
                .on_descriptors(TABLE, Err(libc::EACCES))
                .on_read("41/task/41/stat", Ok(stat.as_bytes())),
        )
    };

    assert_left_out(refused("Z", 0));
    assert_left_out(refused("X", 0));
    assert_left_out(refused("I", PF_KTHREAD));
    assert_counted(refused("S", 0));
    assert_counted(refused("S", PF_EXITING));
}

// The question =====

/// Mutant: a `/proc` that cannot be read is a host without processes.
#[skuld::test]
fn a_proc_that_cannot_be_read_fails_the_question() {
    let ask = |kernel: FakeKernel| {
        let file = tempfile::NamedTempFile::new().expect("a temporary file");
        of_with(&kernel, file.path()).expect_err("nothing was looked at")
    };
    let host = || FakeKernel::over(&HostKernel);

    let refused = ask(host().open_proc_fails(Errno::NOSYS));
    assert!(matches!(refused, Error::Unsupported { .. }), "{refused:?}");

    let outer = ask(host().diverged_view());
    assert!(matches!(outer, Error::Unassessable { .. }), "{outer:?}");

    for unread in [
        host().on_pids(Err(libc::EIO)),
        host().on_read("thread-self/mountinfo", Err(libc::EIO)),
    ] {
        let failed = ask(unread);
        assert!(matches!(failed, Error::Unassessable { .. }), "{failed:?}");
        assert_eq!(first_os_code(&failed), Some(libc::EIO));
    }
}

/// Mutant: the refused look is dropped.
#[skuld::test]
fn the_report_says_how_many_processes_could_not_be_looked_at() {
    let file = tempfile::NamedTempFile::new().expect("a temporary file");
    let kernel = FakeKernel::over(&HostKernel)
        .on_pids(Ok(&[PID]))
        .on_pidfd_open(PID, Ok(dev_null().into()))
        .on_pidfs_ino(PID, Ok(Some(1)))
        .on_tids(PID, Err(libc::EMFILE));

    let report = of_with(&kernel, file.path()).expect("the question is answered");

    assert_eq!((report.holders().len(), report.refused()), (0, 1));
}

/// [`OTHER_FILE`] passes the text, as a btrfs subvolume's file with the same number does.
///
/// Mutant: a descriptor the text cannot rule out is taken for the file.
#[skuld::test]
fn the_file_system_has_the_last_word() {
    let kernel = one_thread(&[3])
        .on_read("41/task/41/fdinfo/3", Ok(FDINFO))
        .on_descriptor_file(TABLE, 3, Ok(OTHER_FILE));
    assert_left_out(look(&kernel));
}
