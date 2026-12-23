//! What the Linux backend decides from the kernel's answers: stated rows for one process, [`PID`], and a
//! stated target.

use std::path::Path;

use rustix::io::Errno;
use rustix::process::{Pid, PidfdFlags};

use super::{Question, Shown, Target};
use crate::error::{first_os_code, Error};
use crate::holders::{of_with, Holder, Look};
use crate::identity::stat_parse::{stat_fixture_with_threads, PF_EXITING, PF_KTHREAD};
use crate::identity::{FakeKernel, FileId, HostKernel, Kernel as _, OpenFile, PIDFD_THREAD};
use crate::test_groups::{uid_switch, unprivileged, Group};

const PID: u32 = 41;
const TID: u32 = 42;
const TABLE: &str = "41/task/41/fd";
const OTHER_TABLE: &str = "41/task/42/fd";

const FILE: FileId = FileId { dev: (8, 1), ino: 7 };
const OTHER_FILE: FileId = FileId { dev: (8, 1), ino: 8 };
/// What `statx` says of a descriptor of [`FILE`] before Linux 5.8, with no mount.
const OPEN: OpenFile = OpenFile { id: FILE, mount: None };
const OTHER_OPEN: OpenFile = OpenFile {
    id: OTHER_FILE,
    mount: None,
};
/// The `fdinfo` of a descriptor of [`FILE`].
const FDINFO: &[u8] = b"pos:\t0\nflags:\t0100000\nmnt_id:\t30\nino:\t7\n";

fn target() -> Target {
    Target {
        id: FILE,
        shown: Shown {
            path_only: false,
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
    look_at(kernel).expect("the question is answered")
}

/// [`look`], with the error that ends the question, which is the failure's only report.
///
/// Mutant: the scan warns of the failure or the refusal it returns.
fn look_at(kernel: &FakeKernel) -> Result<Look, Error> {
    crate::log_capture::install();
    let mark = crate::log_capture::mark();
    let question = Question {
        kernel,
        dir: HostKernel.open_proc().expect("/proc opens"),
        pids: Vec::new(),
        target: target(),
    };
    let looked = question.look(PID);
    assert_eq!(crate::log_capture::warns_since(mark, ""), Vec::<String>::new());
    looked
}

/// [`process`] whose checked `/proc` reads `self/stat`, so that an `EPERM` is `hidepid`'s.
fn hidepid(tids: &[u32]) -> FakeKernel<'static> {
    process(tids).on_read("self/stat", Ok(b""))
}

#[track_caller]
fn assert_named(look: Look) -> Holder {
    let Look::Uses(holder) = look else {
        panic!("the process is named: {look:?}");
    };
    holder
}

#[track_caller]
fn assert_refused(look: Look) {
    assert!(
        matches!(look, Look::Refused),
        "the process is counted as refused: {look:?}"
    );
}

#[track_caller]
fn assert_changed(look: Look) {
    assert!(
        matches!(look, Look::Changed),
        "the process is counted as changed: {look:?}"
    );
}

#[track_caller]
fn assert_left_out(look: Look) {
    assert!(
        matches!(look, Look::NotUsing),
        "the process is neither named nor counted: {look:?}"
    );
}

/// The `stat` of a thread in `state`, with these `PF_*` flags, of a process of `threads` threads.
fn stat(state: &str, flags: u32, threads: u64) -> Vec<u8> {
    let stat = String::from_utf8(stat_fixture_with_threads(state, 5, threads)).expect("UTF-8");
    stat.replace(" 4194560 ", &format!(" {flags} ")).into_bytes()
}

/// The process [`PID`], with these threads, each running. The process is known by pidfs inode 1, and each
/// other thread by its number.
fn process(tids: &[u32]) -> FakeKernel<'static> {
    process_in(FakeKernel::new(), tids)
}

/// [`process`], stated in `kernel`.
fn process_in(kernel: FakeKernel<'static>, tids: &[u32]) -> FakeKernel<'static> {
    let running = stat("S", 0, tids.len() as u64);
    let mut kernel = kernel
        .on_pidfd_open(PID, Ok(dev_null().into()))
        .on_pidfs_ino(PID, Ok(Some(1)))
        .on_tids(PID, Ok(tids))
        .on_read("41/stat", Ok(&running));
    for &tid in tids {
        kernel = kernel.on_read(&format!("41/task/{tid}/stat"), Ok(&running));
        if tid != PID {
            kernel = kernel
                .on_pidfd_open(tid, Ok(dev_null().into()))
                .on_pidfs_ino(tid, Ok(Some(u64::from(tid))));
        }
    }
    kernel
}

/// [`process`] with its main thread alone, which has these descriptors.
fn one_thread(fds: &[u32]) -> FakeKernel<'static> {
    process(&[PID]).on_descriptors(TABLE, Ok(fds))
}

// The file asked about =====

/// The `mountinfo` of this process: the file asked about is on mount 30, of device 8:1; mount 50 is another
/// file system's.
const OWN_MOUNTINFO: &[u8] = b"30 1 8:1 / / rw - ext4 /dev/root rw\n50 30 0:50 / /net rw - nfs4 host:/ rw\n";

/// The file asked about, an open `/dev/null` with this descriptor's `fdinfo` and `statx`, read by
/// [`Target::of`] through `kernel`'s rows for it.
fn target_over(
    kernel: FakeKernel<'static>,
    fdinfo: Result<&[u8], i32>,
    statx: Result<OpenFile, i32>,
) -> Result<Target, Error> {
    let file = dev_null();
    let fd = std::os::fd::AsRawFd::as_raw_fd(&file).unsigned_abs();
    let kernel = kernel
        .on_read(&format!("thread-self/fdinfo/{fd}"), fdinfo)
        .on_read("thread-self/mountinfo", Ok(OWN_MOUNTINFO))
        .on_descriptor_file("thread-self/fd", fd, statx);
    Target::of(&kernel, &HostKernel.open_proc().expect("/proc opens"), file)
}

/// The file asked about is read as a candidate's descriptor is, so a descriptor whose text shows another inode,
/// or a mount of another device, is ruled out. Each candidate's `statx` would name the file, were it asked.
///
/// Mutants: the target's inode or mount is not read from its `fdinfo`; its device is not read from its
/// `mountinfo`.
#[skuld::test]
fn the_file_asked_about_is_read_as_a_descriptor_is() {
    let other_inode = b"pos:\t0\nflags:\t0100000\nmnt_id:\t30\nino:\t8\n".as_slice();
    let other_device = b"pos:\t0\nflags:\t0100000\nmnt_id:\t50\n".as_slice();
    for fdinfo in [other_inode, other_device] {
        let kernel = one_thread(&[3])
            .on_read("41/task/41/fdinfo/3", Ok(fdinfo))
            .on_read("41/task/41/mountinfo", Ok(OWN_MOUNTINFO))
            .on_descriptor_file(TABLE, 3, Ok(OPEN))
            .on_read("41/task/41/exe", Ok(b"/bin/holder"));
        let question = Question {
            kernel: &kernel,
            dir: HostKernel.open_proc().expect("/proc opens"),
            pids: Vec::new(),
            target: target_over(FakeKernel::new(), Ok(FDINFO), Ok(OPEN)).expect("the file asked about is read"),
        };
        assert_left_out(question.look(PID).expect("the question is answered"));
    }
}

/// A caller that is not dumpable may not read its own `fdinfo` before Linux 5.14. The question goes on with
/// nothing shown of the file asked about, its mount taken from `statx` where that says it (5.8 on): a
/// descriptor on another device is then ruled out, and without the mount it is asked about.
///
/// Mutants: the question fails on `EACCES`; `statx`'s mount is ignored.
#[skuld::test]
fn a_caller_that_cannot_read_its_own_fdinfo_still_asks() {
    let on_another_device = || {
        one_thread(&[3])
            .on_read("41/task/41/fdinfo/3", Ok(b"pos:\t0\nflags:\t0100000\nmnt_id:\t50\n"))
            .on_read("41/task/41/mountinfo", Ok(OWN_MOUNTINFO))
            .on_descriptor_file(TABLE, 3, Ok(OPEN))
            .on_read("41/task/41/exe", Ok(b"/bin/holder"))
    };
    for (statx, ruled_out) in [(Some(30), true), (None, false)] {
        let target = target_over(
            FakeKernel::new(),
            Err(libc::EACCES),
            Ok(OpenFile { id: FILE, mount: statx }),
        )
        .expect("the question goes on");
        let kernel = on_another_device();
        let question = Question {
            kernel: &kernel,
            dir: HostKernel.open_proc().expect("/proc opens"),
            pids: Vec::new(),
            target,
        };
        let look = question.look(PID).expect("the question is answered");
        if ruled_out {
            assert_left_out(look);
        } else {
            assert_named(look);
        }
    }
}

/// A `statx` that a filter refuses is the kernel's refusal; any other failure of it is not about a process.
///
/// Mutants: every failed `statx` is a refusal; none is.
#[skuld::test]
fn a_statx_of_the_file_asked_about_that_fails_fails_the_question() {
    for (errno, refused) in [(libc::ENOSYS, true), (libc::EPERM, true), (libc::EIO, false)] {
        let failed = target_over(FakeKernel::new(), Ok(FDINFO), Err(errno))
            .err()
            .expect("the question fails");
        assert_eq!(
            matches!(failed, Error::Unsupported { .. }),
            refused,
            "{errno}: {failed:?}"
        );
        assert_eq!(
            matches!(failed, Error::Unassessable { .. }),
            !refused,
            "{errno}: {failed:?}"
        );
        assert_eq!(first_os_code(&failed), Some(errno), "{failed:?}");
    }
}

// Descriptors =====

/// The target's own mount may be unlisted too (detached, or outside the root directory).
///
/// Mutants: the inode numbers are not compared; the mounts' ids are compared in place of their devices; a
/// mount that is not listed is taken for another file system's, the descriptor's or the target's.
#[skuld::test]
fn only_a_descriptor_shown_to_be_another_file_is_ruled_out() {
    /// What reading the device of the descriptor's mount gives.
    #[derive(Debug, Clone, Copy)]
    enum Device {
        NotRead,
        Read(Option<(u32, u32)>),
    }
    use Device::{NotRead, Read};

    let listed = target();
    let unlisted = Target {
        device: None,
        ..target()
    };
    for (target, mount, ino, device, expected) in [
        (&listed, Some(30), Some(7), NotRead, true),
        (&listed, Some(30), Some(8), NotRead, false),
        (&listed, Some(30), None, NotRead, true),
        (&listed, Some(41), Some(7), Read(Some((8, 1))), true),
        (&listed, Some(41), Some(7), Read(Some((0, 50))), false),
        (&listed, Some(41), None, Read(Some((0, 50))), false),
        (&listed, Some(41), Some(7), Read(None), true),
        (&listed, None, None, NotRead, true),
        (&unlisted, Some(41), Some(7), Read(Some((0, 50))), true),
        (&unlisted, Some(41), None, Read(None), true),
        // A descriptor on a listed mount is asked about too, unless its inode number is another (Linux 5.14).
        (&unlisted, Some(41), None, Read(Some((0, 50))), true),
        (&unlisted, Some(41), Some(8), NotRead, false),
    ] {
        let shown = Shown {
            path_only: false,
            mount,
            ino,
        };
        let may_be = target.may_be(&shown, || match device {
            NotRead => panic!("{shown:?}: the device is read"),
            Read(device) => Ok::<_, std::convert::Infallible>(device),
        });
        let target_device = target.device;
        assert_eq!(
            may_be,
            Ok(expected),
            "{shown:?}, {device:?}, the target's {target_device:?}"
        );
    }
}

/// The question to a file system whose server is gone does not return.
///
/// Mutant: ask first. The kernel has no row for the question, so it fails the test.
#[skuld::test]
fn a_descriptor_of_another_file_is_never_asked() {
    let kernel = one_thread(&[3]).on_read(
        "41/task/41/fdinfo/3",
        Ok(b"pos:\t0\nflags:\t0100000\nmnt_id:\t30\nino:\t8\n"),
    );
    assert_left_out(look(&kernel));
}

/// Mutant: the mounts are read for each descriptor.
#[skuld::test]
fn a_threads_mounts_are_read_once() {
    let kernel = one_thread(&[3, 4])
        .on_read("41/task/41/fdinfo/3", Ok(b"pos:\t0\nflags:\t0100000\nmnt_id:\t50\n"))
        .on_read("41/task/41/fdinfo/4", Ok(b"pos:\t0\nflags:\t0100000\nmnt_id:\t50\n"))
        .on_read("41/task/41/mountinfo", Ok(b"50 1 0:50 / /net rw - nfs4 host:/ rw\n"));
    assert_left_out(look(&kernel));
    assert_eq!(kernel.reads_of("41/task/41/mountinfo"), 1);
}

/// The second thread has a table of its own, and a descriptor on a mount that only its own `mountinfo` lists
/// (a mount namespace of its own), on another device.
///
/// Mutant: every thread's mounts are read from the main thread's `mountinfo`.
#[skuld::test]
fn a_descriptor_is_ruled_out_by_its_own_threads_mounts() {
    let kernel = opened_by_the_other(two_threads().on_share_descriptors(PID, TID, Ok(false)))
        .on_read("41/task/42/fdinfo/3", Ok(b"pos:\t0\nflags:\t0100000\nmnt_id:\t50\n"))
        .on_read("41/task/42/mountinfo", Ok(b"50 1 0:50 / /net rw - nfs4 host:/ rw\n"))
        .on_read("41/task/41/mountinfo", Ok(b"30 1 8:1 / / rw - ext4 /dev/root rw\n"));
    assert_left_out(look(&kernel));
}

/// A descriptor gone since the listing may have been closed or moved to a number already passed, and a moved
/// file looks like a closed one: the process changed. A descriptor `/proc` does not show, or whose file answers
/// an error, is the OS's refusal.
///
/// Mutants: a descriptor that is gone is skipped; every error is a refusal; every error is a change.
#[skuld::test]
fn a_descriptor_that_does_not_answer_counts_the_process() {
    for (errno, counted) in [
        (libc::EACCES, assert_refused as fn(Look)),
        (libc::ENOENT, assert_changed),
        (libc::ESRCH, assert_changed),
    ] {
        counted(look(&one_thread(&[3]).on_read("41/task/41/fdinfo/3", Err(errno))));
    }
    for (errno, counted) in [
        (libc::EIO, assert_refused as fn(Look)),
        (libc::EACCES, assert_refused),
        (libc::ENOENT, assert_changed),
        (libc::ESRCH, assert_changed),
    ] {
        let shown = one_thread(&[3]).on_read("41/task/41/fdinfo/3", Ok(FDINFO));
        counted(look(&shown.on_descriptor_file(TABLE, 3, Err(errno))));
    }
}

/// Whichever descriptor failed first or last.
///
/// Mutants: the last failure wins; the first failure wins.
#[skuld::test]
fn a_refusal_outweighs_a_change() {
    for (first, second) in [(libc::EACCES, libc::ENOENT), (libc::ENOENT, libc::EACCES)] {
        let kernel = one_thread(&[3, 4])
            .on_read("41/task/41/fdinfo/3", Err(first))
            .on_read("41/task/41/fdinfo/4", Err(second));
        assert_refused(look(&kernel));
    }
}

/// Mutant: return at the first error.
#[skuld::test]
fn a_match_outweighs_a_refused_descriptor() {
    let kernel = one_thread(&[3, 4])
        .on_read("41/task/41/fdinfo/3", Ok(FDINFO))
        .on_descriptor_file(TABLE, 3, Err(libc::EACCES))
        .on_read("41/task/41/fdinfo/4", Ok(FDINFO))
        .on_descriptor_file(TABLE, 4, Ok(OPEN))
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

/// The OS hides processes that run, and while its pid is held a process whose threads are gone has not ended.
///
/// Mutant: a hidden process is left out.
#[skuld::test]
fn a_process_whose_threads_cannot_be_listed_is_counted() {
    for (errno, counted) in [
        (libc::EACCES, assert_refused as fn(Look)),
        (libc::EPERM, assert_refused),
        (libc::ENOENT, assert_changed),
        (libc::ESRCH, assert_changed),
    ] {
        counted(look(&hidepid(&[PID]).on_tids(PID, Err(errno))));
    }
}

/// Mutant: a holder whose program cannot be read is counted, not named.
#[skuld::test]
fn a_holder_whose_program_cannot_be_read_is_named_without_it() {
    let kernel = one_thread(&[3])
        .on_read("41/task/41/fdinfo/3", Ok(FDINFO))
        .on_descriptor_file(TABLE, 3, Ok(OPEN))
        .on_read("41/task/41/exe", Err(libc::EACCES));
    let holder = assert_named(look(&kernel));
    assert!(holder.id().is_some(), "{holder:?}");
    assert_eq!(holder.image(), None);
}

/// The process [`PID`], stated in `kernel`, with the file open.
fn a_holder_in(kernel: FakeKernel<'static>) -> FakeKernel<'static> {
    process_in(kernel, &[PID])
        .on_descriptors(TABLE, Ok(&[3]))
        .on_read("41/task/41/fdinfo/3", Ok(FDINFO))
        .on_descriptor_file(TABLE, 3, Ok(OPEN))
        .on_read("41/task/41/exe", Ok(b"/bin/holder"))
}

/// Another process has the pid once the file was found, and may never have used it.
///
/// Mutants: skip the second read; count a changed pid.
#[skuld::test]
fn a_pid_that_changed_holder_during_the_look_is_not_named() {
    let kernel = a_holder_in(FakeKernel::new()).on_pidfs_ino_after_opens(PID, 1, Ok(Some(2)));
    assert_left_out(look(&kernel));
}

/// The identity is not known at the look's start, at its end or at both, and nothing says why (`hidepid`): the
/// process that had the file may be another.
///
/// Mutants: a pid known at one end only is named, at the end or at the start; a pid known at neither is named.
#[skuld::test]
fn a_holder_whose_identity_cannot_be_read_is_refused() {
    // Before Linux 6.9: the process is known by its `stat`, read through the host's `/proc`, which hides it,
    // and `kill` finds the pid held.
    let unknown = || {
        a_holder_in(FakeKernel::over(&HostKernel))
            .same_view()
            .on_read("41/stat", Err(libc::EACCES))
            .on_signal_probe(Pid::from_raw(PID as i32).expect("a pid"), Ok(()))
    };
    let start = unknown()
        .on_pidfs_ino(PID, Ok(None))
        .on_pidfs_ino_after_read(PID, "41/task/41/exe", Ok(Some(1)));
    let end = unknown().on_pidfs_ino_after_read(PID, "41/task/41/exe", Ok(None));
    let both = unknown().on_pidfs_ino(PID, Ok(None));
    for (unknown_at, kernel) in [("the start", start), ("the end", end), ("both ends", both)] {
        let look = look(&kernel);
        assert!(
            matches!(look, Look::Refused),
            "unknown at {unknown_at}: the process is counted as refused: {look:?}"
        );
    }
}

/// The listed process ended, and a thread that leads no group took its number, before the look or during it.
/// `/proc` then lists that thread's whole process under the number, and the file is found there.
///
/// Mutants: a number that a thread has is a process's, at the look's start or at its end.
#[skuld::test]
fn a_number_that_a_thread_took_names_no_process() {
    // From Linux 6.9 `PIDFD_THREAD` opens the thread, which has an inode of its own.
    for earlier_opens in [0, 1] {
        let kernel = a_holder_in(FakeKernel::new())
            .on_pidfd_open_flags_after_opens(PID, PidfdFlags::empty(), earlier_opens, Err(Errno::INVAL))
            .on_pidfs_ino_after_opens(PID, earlier_opens, Ok(Some(2)));
        assert_left_out(look(&kernel));
    }
    // The thread ended too once the file was found, and another process has the number.
    let kernel = a_holder_in(FakeKernel::new())
        .on_pidfd_open_flags(PID, PidfdFlags::empty(), Err(Errno::INVAL))
        .on_pidfd_open_after_reads(PID, "41/task/41/exe", 1, Ok(dev_null().into()))
        .on_pidfs_ino_after_read(PID, "41/task/41/exe", Ok(Some(3)));
    assert_left_out(look(&kernel));
    // Before, nothing opens it. An identity takes two opens there, around the read of `stat`.
    for earlier_opens in [0, 2] {
        let host = FakeKernel::over(&HostKernel).same_view().on_pidfs_kept(Some(false));
        let kernel = a_holder_in(host)
            .on_pidfs_ino(PID, Ok(None))
            .on_pidfd_open_flags_after_opens(PID, PidfdFlags::empty(), earlier_opens, Err(Errno::INVAL))
            .on_pidfd_open_flags_after_opens(PID, PIDFD_THREAD, earlier_opens, Err(Errno::INVAL));
        assert_left_out(look(&kernel));
    }
}

/// Mutant: a process that is gone once the file was found is named.
#[skuld::test]
fn a_holder_that_is_gone_at_the_end_of_the_look_is_not_named() {
    let kernel = a_holder_in(FakeKernel::new()).on_pidfd_open_after_reads(PID, "41/task/41/exe", 1, Err(Errno::SRCH));
    assert_left_out(look(&kernel));
}

/// The real `/proc` shows this process's descriptors, the file among them, under the number of each of its
/// threads.
///
/// Mutant: a number that a thread has is a process's.
#[skuld::test]
fn the_kernel_tells_a_threads_number_from_a_processs() {
    let file = tempfile::NamedTempFile::new().expect("a temporary file");
    let looked = std::thread::scope(|scope| {
        let thread = scope.spawn(|| {
            let tid = rustix::thread::gettid().as_raw_nonzero().get().unsigned_abs();
            let question = Question::ask(&HostKernel, file.path()).expect("ask who uses the file");
            question.look(tid)
        });
        thread.join().expect("the thread looks at its own number")
    });
    assert_left_out(looked.expect("the question is answered"));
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
        .on_descriptor_file(OTHER_TABLE, 3, Ok(OPEN))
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

/// The main thread's table is read first, whatever the listing's order: a thread is skipped for sharing a
/// table only once that table has been read.
///
/// Mutant: the threads are searched in the listing's order.
#[skuld::test]
fn the_main_threads_table_is_read_first() {
    let kernel = process(&[TID, PID])
        .on_descriptors(TABLE, Ok(&[3]))
        .on_read("41/task/41/fdinfo/3", Ok(FDINFO))
        .on_descriptor_file(TABLE, 3, Ok(OPEN))
        .on_read("41/task/41/exe", Ok(b"/bin/holder"))
        .on_share_descriptors(PID, TID, Ok(false))
        .on_descriptors(OTHER_TABLE, Ok(&[]));
    assert_named(look(&kernel));
    assert_eq!(kernel.reads_of(OTHER_TABLE), 0, "the other thread's table is not read");
}

/// Mutant: a refusal counts as shared.
#[skuld::test]
fn a_comparison_that_is_refused_reads_the_table() {
    for errno in [Errno::PERM, Errno::NOSYS] {
        let kernel = two_threads().on_share_descriptors(PID, TID, Err(errno));
        assert_named(look(&opened_by_the_other(kernel)));
    }
}

/// Neither has a table, which compares as one shared table.
///
/// Mutant: a thread that shares is skipped without its `stat`.
#[skuld::test]
fn two_threads_without_a_table_do_not_share_one() {
    let kernel = two_threads()
        .on_share_descriptors(PID, TID, Ok(true))
        .on_read("41/stat", Ok(&stat("Z", PF_EXITING, 2)))
        .on_read("41/task/41/stat", Ok(&stat("Z", PF_EXITING, 2)))
        .on_read("41/task/42/stat", Ok(&stat("R", PF_EXITING, 2)));
    assert_changed(look(&kernel));
}

/// A thread whose table was gone when it was looked at.
///
/// Mutant: a table that is gone holds nothing.
#[skuld::test]
fn a_process_whose_threads_changed_is_counted() {
    let gone_when_looked_at = two_threads()
        .on_share_descriptors(PID, TID, Err(Errno::SRCH))
        .on_descriptors(OTHER_TABLE, Err(libc::ENOENT))
        .on_read("41/task/42/stat", Err(libc::ENOENT));
    assert_changed(look(&gone_when_looked_at));
}

/// The second listing has a thread the first had not, whose table was not read.
///
/// Mutant: a thread only in the second listing is ignored.
#[skuld::test]
fn a_thread_new_since_the_first_listing_counts_the_process() {
    let kernel = one_thread(&[]).on_tids_after(PID, 1, Ok(&[PID, TID]));
    assert_changed(look(&kernel));
}

/// Thread [`TID`] is listed both times, but is another thread once its table has been listed: the one whose
/// table was read ended, and its number was taken by a thread whose table was not.
///
/// Mutants: the listings' numbers are compared alone; the thread's identity is read after its table.
#[skuld::test]
fn a_thread_whose_number_changed_hands_counts_the_process() {
    let kernel = two_threads()
        .on_share_descriptors(PID, TID, Ok(false))
        .on_descriptors(OTHER_TABLE, Ok(&[]))
        .on_pidfs_ino_after_read(TID, OTHER_TABLE, Ok(Some(43)));
    assert_changed(look(&kernel));
}

/// Thread [`TID`] ended between the listings, and nothing else changed: its table was read, and a thread that
/// ended holds nothing.
///
/// Mutant: a thread that is only in the first listing is a change.
#[skuld::test]
fn a_thread_that_ended_during_the_look_does_not_count_the_process() {
    let kernel = two_threads()
        .on_share_descriptors(PID, TID, Ok(false))
        .on_descriptors(OTHER_TABLE, Ok(&[]))
        .on_tids_after(PID, 1, Ok(&[PID]));
    assert_left_out(look(&kernel));
}

/// Thread [`TID`]'s identity is not known, before its table or after the second listing, and nothing says
/// why (`hidepid`).
///
/// Mutants: an unknown identity is a change; it is proof of the same thread.
#[skuld::test]
fn a_thread_whose_identity_cannot_be_read_is_refused() {
    // Before Linux 6.9: the thread is known by its `stat`, read through the host's `/proc`, which hides it,
    // and `kill` finds the pid held.
    let unknown = |kernel: FakeKernel<'static>| {
        kernel
            .same_view()
            .on_read("42/stat", Err(libc::EACCES))
            .on_signal_probe(Pid::from_raw(TID as i32).expect("a pid"), Ok(()))
    };
    let tables = || {
        process_in(FakeKernel::over(&HostKernel), &[PID, TID])
            .on_descriptors(TABLE, Ok(&[]))
            .on_share_descriptors(PID, TID, Ok(false))
            .on_descriptors(OTHER_TABLE, Ok(&[]))
    };
    let before = tables()
        .on_pidfs_ino(TID, Ok(None))
        .on_pidfs_ino_after_read(TID, OTHER_TABLE, Ok(Some(42)));
    let after = tables().on_pidfs_ino_after_read(TID, OTHER_TABLE, Ok(None));
    for kernel in [unknown(before), unknown(after)] {
        assert_refused(look(&kernel));
    }
}

/// Mutant: `EACCES` treated as `ENOENT` of a process that is gone.
#[skuld::test]
fn a_table_that_may_not_be_listed_counts_the_process() {
    let kernel = process(&[PID]).on_descriptors(TABLE, Err(libc::EACCES));
    assert_refused(look(&kernel));
}

/// A failure that says nothing of the process, such as this process's descriptor table being full, ends the
/// question: a count would say that more rights can help.
///
/// Mutant: such a failure is a refusal.
#[skuld::test]
fn a_read_that_fails_for_another_reason_fails_the_question() {
    for errno in [libc::EMFILE, libc::EIO] {
        for kernel in [
            process(&[PID]).on_tids(PID, Err(errno)),
            process(&[PID]).on_descriptors(TABLE, Err(errno)),
            one_thread(&[3]).on_read("41/task/41/fdinfo/3", Err(errno)),
            one_thread(&[]).on_read("41/task/41/stat", Err(errno)),
        ] {
            let failed = look_at(&kernel).expect_err("the question fails");
            assert!(matches!(failed, Error::Unassessable { .. }), "{failed:?}");
            assert_eq!(first_os_code(&failed), Some(errno), "{failed:?}");
        }
    }
}

/// Mutant: a refusal is counted.
#[skuld::test]
fn a_refused_read_fails_the_question() {
    let other_mount = |kernel: FakeKernel<'static>| {
        kernel.on_read("41/task/41/fdinfo/3", Ok(b"pos:\t0\nflags:\t0100000\nmnt_id:\t50\n"))
    };
    for kernel in [
        process(&[PID]).on_tids(PID, Err(libc::ENOSYS)),
        process(&[PID]).on_descriptors(TABLE, Err(libc::ENOSYS)),
        // A filter that refuses every `openat2` refuses the re-check of an `EPERM` too.
        process(&[PID])
            .on_tids(PID, Err(libc::EPERM))
            .on_read("self/stat", Err(libc::EPERM)),
        // The descriptor is the file, so mounts that rule nothing out would name the process.
        other_mount(one_thread(&[3]))
            .on_read("41/task/41/mountinfo", Err(libc::ENOSYS))
            .on_descriptor_file(TABLE, 3, Ok(OPEN))
            .on_read("41/task/41/exe", Ok(b"/bin/holder")),
    ] {
        let refused = look_at(&kernel).expect_err("the question fails");
        assert!(matches!(refused, Error::Unsupported { .. }), "{refused:?}");
    }
}

/// Mutant: mounts that cannot be read rule every other mount out.
#[skuld::test]
fn mounts_that_cannot_be_read_rule_out_no_descriptor() {
    for errno in [libc::EIO, libc::EACCES, libc::EINVAL] {
        let kernel = one_thread(&[3])
            .on_read("41/task/41/fdinfo/3", Ok(b"pos:\t0\nflags:\t0100000\nmnt_id:\t50\n"))
            .on_read("41/task/41/mountinfo", Err(errno))
            .on_descriptor_file(TABLE, 3, Ok(OPEN))
            .on_read("41/task/41/exe", Ok(b"/bin/holder"));
        assert_named(look(&kernel));
    }
}

/// An exiting thread's table is gone before its files are closed, and then lists as empty or fails. What that is
/// worth is in the thread's `stat`.
///
/// Mutants: ask only when a read failed; an exiting thread has ended, or is running; a `stat` that cannot be read
/// means ended; drop the kernel-thread check.
#[skuld::test]
fn a_table_is_judged_by_its_threads_stat() {
    #[derive(Debug, Clone, Copy)]
    enum Table {
        Empty,
        ListingRefused,
        TextGone,
        FileGone,
    }
    use Table::{Empty, FileGone, ListingRefused, TextGone};

    /// Where the process lands.
    #[derive(Debug, PartialEq)]
    enum Counted {
        Not,
        Changed,
        Refused,
    }
    use Counted::{Changed, Not, Refused};

    for (table, of_a_running_thread) in [
        (Empty, Not),
        (ListingRefused, Refused),
        (TextGone, Changed),
        (FileGone, Changed),
    ] {
        for (row, expected) in [
            (Ok(stat("S", 0, 1)), of_a_running_thread),
            (Ok(stat("Z", PF_EXITING, 1)), Not),
            (Ok(stat("X", PF_EXITING, 1)), Not),
            (Ok(stat("R", PF_KTHREAD, 1)), Not),
            (Ok(stat("R", PF_EXITING, 1)), Changed),
            (Ok(b"41 (holder)".to_vec()), Refused),
            (Err(libc::EACCES), Refused),
            (Err(libc::ENOENT), Changed),
        ] {
            let kernel = match table {
                Empty => one_thread(&[]),
                ListingRefused => process(&[PID]).on_descriptors(TABLE, Err(libc::EACCES)),
                TextGone => one_thread(&[3]).on_read("41/task/41/fdinfo/3", Err(libc::ENOENT)),
                FileGone => one_thread(&[3])
                    .on_read("41/task/41/fdinfo/3", Ok(FDINFO))
                    .on_descriptor_file(TABLE, 3, Err(libc::ENOENT)),
            };
            let answer = row.as_deref().map_err(|errno| *errno);
            let counted = match look(&kernel.on_read("41/task/41/stat", answer)) {
                Look::NotUsing => Not,
                Look::Changed => Changed,
                Look::Refused => Refused,
                Look::Uses(holder) => panic!("{table:?}: named: {holder:?}"),
            };
            let shown = row.as_deref().map(String::from_utf8_lossy);
            assert_eq!(counted, expected, "{table:?}, {shown:?}");
        }
    }
}

/// The process ended during the look: its main thread has ended, and no other thread is left. One released
/// already shows no thread count, and then the identity says whether the pid is still held.
///
/// Mutants: no such check; ignore the count; ignore the state; a `stat` that cannot be read means ended; ask the
/// identity first.
#[skuld::test]
fn a_process_that_ended_during_the_look_is_neither_named_nor_counted() {
    let changed = || {
        two_threads()
            .on_share_descriptors(PID, TID, Ok(true))
            .on_tids_after(PID, 1, Ok(&[PID, TID, 43]))
    };
    for state in ["Z", "X"] {
        assert_left_out(look(&changed().on_read("41/stat", Ok(&stat(state, PF_EXITING, 1)))));
    }
    for (state, threads) in [("Z", 2), ("X", 2), ("X", 0), ("S", 1)] {
        assert_changed(look(&changed().on_read("41/stat", Ok(&stat(state, 0, threads)))));
    }
    for errno in [libc::EACCES, libc::ENOENT] {
        assert_changed(look(&changed().on_read("41/stat", Err(errno))));
    }

    let released = changed()
        .on_read("41/stat", Ok(&stat("X", PF_EXITING, 0)))
        .on_pidfd_open_after_reads(PID, "41/stat", 1, Err(Errno::SRCH));
    assert_left_out(look(&released));
}

/// Without `pidfd_open` no process or thread can be told from one that took its number, so its refusal
/// ends the question, as does an identity read that fails for a reason that is not the process.
///
/// Mutant: an identity that cannot be read is `Unknown`, and the look goes on.
#[skuld::test]
fn an_identity_that_cannot_be_read_fails_the_question() {
    // The rest of the look is stated, so a look that went on would answer.
    for errno in [Errno::PERM, Errno::NOSYS] {
        let refused = look_at(&one_thread(&[]).on_pidfd_open(PID, Err(errno))).expect_err("the question fails");
        assert!(matches!(refused, Error::Unsupported { .. }), "{errno}: {refused:?}");
    }
    let failed = look_at(&one_thread(&[]).on_pidfd_open(PID, Err(Errno::MFILE))).expect_err("the question fails");
    assert!(matches!(failed, Error::Unassessable { .. }), "{failed:?}");
    assert_eq!(first_os_code(&failed), Some(libc::EMFILE), "{failed:?}");
}

/// Every table was read and none has the file, then the threads cannot be listed again.
///
/// Mutants: a second listing that fails says nothing; it is always a change; it is always a refusal.
#[skuld::test]
fn a_second_listing_of_the_threads_that_fails_counts_the_process() {
    let listed_again = |errno| {
        hidepid(&[PID])
            .on_descriptors(TABLE, Ok(&[]))
            .on_tids_after(PID, 1, Err(errno))
    };
    for errno in [libc::EACCES, libc::EPERM] {
        assert_refused(look(&listed_again(errno)));
    }
    for errno in [libc::ENOENT, libc::ESRCH] {
        assert_changed(look(&listed_again(errno)));

        let gone = listed_again(errno)
            .on_read("41/stat", Err(errno))
            .on_pidfd_open_after_reads(PID, "41/stat", 1, Err(Errno::SRCH));
        assert_left_out(look(&gone));
    }
}

/// What the real kernel shows of a process that exited and has not been reaped, and of this one, which runs.
///
/// Mutant: read another field.
#[skuld::test]
fn the_kernel_shows_that_a_process_has_ended() {
    let mut child = crate::test_spawn::spawn(&mut std::process::Command::new("true")).expect("spawn `true`");
    let pid = child.id();
    crate::test_child::wait_until_zombie(pid);
    let question = Question {
        kernel: &HostKernel,
        dir: HostKernel.open_proc().expect("/proc opens"),
        pids: Vec::new(),
        target: target(),
    };

    let ended = question.has_ended(pid).expect("its stat is read");
    let looked_at = question.look(pid).expect("the question is answered");
    let running = question.has_ended(std::process::id()).expect("its stat is read");

    child.wait().expect("reap `true`");
    assert_eq!((ended, running), (true, false));
    assert_left_out(looked_at);
}

// The question =====

/// Mutants: a `/proc` that cannot be read is a host without processes; the scan warns of the failure it
/// returns.
#[skuld::test]
fn a_proc_that_cannot_be_read_fails_the_question() {
    crate::log_capture::install();
    let ask = |kernel: FakeKernel| {
        let file = tempfile::NamedTempFile::new().expect("a temporary file");
        let mark = crate::log_capture::mark();
        let failed = of_with(&kernel, file.path()).expect_err("nothing was looked at");
        assert_eq!(crate::log_capture::warns_since(mark, ""), Vec::<String>::new());
        failed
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

/// Mutants: either look is dropped; both are counted together.
#[skuld::test]
fn the_report_says_how_many_processes_could_not_be_looked_at() {
    let file = tempfile::NamedTempFile::new().expect("a temporary file");
    let host = || {
        FakeKernel::over(&HostKernel)
            .on_pids(Ok(&[PID]))
            .on_pidfd_open(PID, Ok(dev_null().into()))
            .on_pidfs_ino(PID, Ok(Some(1)))
            .on_read("41/stat", Ok(&stat("S", 0, 1)))
    };
    let counts = |kernel: FakeKernel| {
        let report = of_with(&kernel, file.path()).expect("the question is answered");
        (report.holders().len(), report.refused(), report.changed())
    };

    assert_eq!(counts(host().on_tids(PID, Err(libc::EACCES))), (0, 1, 0));

    let changed = host()
        .on_tids(PID, Ok(&[PID]))
        .on_tids_after(PID, 1, Ok(&[PID, TID]))
        .on_read("41/task/41/stat", Ok(&stat("S", 0, 1)))
        .on_descriptors(TABLE, Ok(&[]));
    assert_eq!(counts(changed), (0, 0, 1));
}

/// [`OTHER_FILE`] passes the text, as a btrfs subvolume's file with the same number does.
///
/// Mutant: a descriptor the text cannot rule out is taken for the file.
#[skuld::test]
fn the_file_system_has_the_last_word() {
    let kernel = one_thread(&[3])
        .on_read("41/task/41/fdinfo/3", Ok(FDINFO))
        .on_descriptor_file(TABLE, 3, Ok(OTHER_OPEN));
    assert_left_out(look(&kernel));
}

// On the host =====

/// The env var that names the file [`fixture_hold_a_file_undumpable`] holds.
const HELD_ENV: &str = "COSCA_TESTCFG_HOLDERS_HELD";
/// The line [`fixture_hold_a_file_undumpable`] writes to stderr once it holds the file and is not dumpable.
const HOLDING_LINE: &str = "COSCA_HOLDERS_HOLDING";

/// Opens the file [`HELD_ENV`] names, stops being dumpable, says so, and holds it until its stdin closes.
#[skuld::test]
fn fixture_hold_a_file_undumpable() {
    if !crate::test_child::is_fixture_reexec() {
        return;
    }
    let path = std::env::var_os(HELD_ENV).expect("the file to hold is named");
    let _held = std::fs::File::open(path).expect("open the file");
    // SAFETY: `prctl(PR_SET_DUMPABLE)` takes integers and changes only this process's flag.
    let set = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
    assert_eq!(set, 0, "PR_SET_DUMPABLE: {}", std::io::Error::last_os_error());
    eprintln!("{HOLDING_LINE}");
    let mut byte = [0_u8; 1];
    // The driver writes nothing: the read ends when it closes the pipe.
    std::io::Read::read(&mut std::io::stdin(), &mut byte).expect("read stdin until it closes");
}

/// A process of this user that is not dumpable has its descriptor table owned by root: the kernel's own
/// `EACCES`, where `stat` is still readable, is a refusal.
///
/// Mutants: a hidden table means the process does not use the file; it means the process changed.
#[skuld::test]
fn a_holder_the_caller_may_not_look_at_is_refused(#[fixture(unprivileged)] _group: &Group) {
    use std::io::BufRead as _;

    let file = tempfile::NamedTempFile::new().expect("a temporary file");
    let mut cmd = crate::test_child::fixture_command(crate::test_child::fixture_path!(fixture_hold_a_file_undumpable));
    cmd.env(HELD_ENV, file.path()).stdin(std::process::Stdio::piped());
    let mut child = crate::test_spawn::spawn(&mut cmd).expect("spawn the holder");
    let mut lines = std::io::BufReader::new(child.stderr.take().expect("its stderr is piped")).lines();
    let holding = lines.by_ref().map_while(Result::ok).any(|line| line == HOLDING_LINE);

    let looked = holding.then(|| {
        let question = Question::ask(&HostKernel, file.path()).expect("ask who uses the file");
        question.look(child.id())
    });
    drop(child.stdin.take());
    let status = child.wait().expect("wait for the holder");

    let looked = looked.unwrap_or_else(|| panic!("the holder ended before it held the file: {status}"));
    let look = looked.expect("the question is answered");
    assert_refused(look);
    assert!(status.success(), "the holder: {status}");
}

/// Root reads what another user's process has open, its `mountinfo` and its threads, and every kernel
/// thread's entries, so one answer it alone gets that ends the question is a failure only root sees.
/// Needs a root with `CAP_SYS_PTRACE` that can switch to uid 65534.
///
/// Mutant: any read root alone can make fails the question.
#[skuld::test]
fn a_root_caller_names_another_users_holder(#[fixture(uid_switch)] _group: &Group) {
    use std::os::unix::process::CommandExt as _;

    let file = tempfile::NamedTempFile::new().expect("a temporary file");
    let mut cmd = std::process::Command::new("sleep");
    cmd.arg("infinity")
        .stdin(std::fs::File::open(file.path()).expect("open the file"))
        .uid(65534)
        .gid(65534);
    // The descriptor is in place before `exec`, and `spawn` returns after it.
    let mut child = crate::test_spawn::spawn(&mut cmd).expect("spawn the holder");
    let id = crate::identity::ProcessId::of_with(&HostKernel, child.id()).0.found();

    let report = crate::holders::of(file.path());
    child.kill().expect("kill the holder");
    child.wait().expect("reap the holder");

    let report = report.expect("the question is answered");
    let holder = report
        .holders()
        .iter()
        .find(|holder| holder.pid() == child.id())
        .unwrap_or_else(|| panic!("the holder is named: {report:?}"));
    assert_eq!(
        holder.id(),
        Some(id.expect("the holder's identity is read")),
        "{holder:?}"
    );
    let image = holder.image().expect("its program is read");
    assert_eq!(image.file_name(), Some(std::ffi::OsStr::new("sleep")), "{image:?}");
}
