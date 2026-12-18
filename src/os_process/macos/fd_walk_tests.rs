use std::io::Read as _;
use std::os::fd::{AsRawFd as _, RawFd};
use std::os::unix::fs::OpenOptionsExt as _;

use super::{mark_listed, visit_records, FdListing, NAME};

/// One `direntry` record: header fields at their offsets, the name after them, zero padding up to
/// `total` bytes (at least as long as the name needs).
fn record(reclen: usize, namlen: usize, name: &str, total: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; total.max(NAME + name.len())];
    bytes[16..18].copy_from_slice(&(reclen as u16).to_ne_bytes());
    bytes[18..20].copy_from_slice(&(namlen as u16).to_ne_bytes());
    bytes[NAME..NAME + name.len()].copy_from_slice(name.as_bytes());
    bytes
}

/// The numbers `visit_records` visits for `records` with `dir` 9, or its error.
fn visited(records: &[u8]) -> Result<Vec<i32>, i32> {
    let mut seen = Vec::new();
    visit_records(records, 9, |fd| {
        seen.push(fd);
        Ok(())
    })?;
    Ok(seen)
}

/// The parser reads a batch of well-formed records, each as long as its `reclen`, and visits the
/// numbers from 3 up but `dir`.
///
/// Mutants: a record is not advanced by its `reclen`; `fd < 3` or `dir` is visited.
#[skuld::test]
fn the_record_parser_visits_the_numbers_from_3_up_but_dir() {
    let mut batch = record(24, 1, "7", 24);
    batch.extend(record(32, 1, "2", 32));
    batch.extend(record(24, 1, "9", 24));
    batch.extend(record(24, 2, "12", 24));
    assert_eq!(visited(&batch), Ok(vec![7, 12]));
}

/// A record the kernel would never write answers `EIO` before anything is visited, and neither
/// panics nor loops: the parser runs between `fork` and `execve`. Every case below is within a
/// buffer of the length given, so each fails by one check alone. The visitor fails with `-1`, so a
/// check that lets a record through shows as `Err(-1)` and not as a hang.
///
/// Mutants (each check removed): `reclen` of 0 (`NAME + namlen > reclen`); a name longer than its
/// record but inside the buffer (same check); a record running past the buffer (`reclen >
/// record.len()`); a non-digit, an empty name, a number past `c_int` (the name check).
#[skuld::test]
fn the_record_parser_answers_eio_to_a_record_that_is_not_well_formed() {
    let mut tail_shorter_than_header = record(24, 1, "1", 24);
    tail_shorter_than_header.extend([0u8; 10]);
    let cases: [(&str, Vec<u8>); 9] = [
        ("reclen 0", record(0, 1, "5", 32)),
        ("namlen past its record", record(NAME + 1, 3, "123", 32)),
        ("namlen past the buffer", record(32, 200, "5", 32)),
        ("truncated tail", record(32, 1, "5", 24)),
        ("tail shorter than a header", tail_shorter_than_header),
        ("non-digit name", record(24, 2, "1x", 24)),
        ("empty name", record(24, 0, "", 24)),
        ("name of 11 digits", record(32, 11, "99999999999", 32)),
        ("number past c_int", record(32, 10, "2147483648", 32)),
    ];
    for (what, bytes) in cases {
        let answer = visit_records(&bytes, 9, |_| Err(-1));
        assert_eq!(answer, Err(libc::EIO), "{what}");
    }
}

/// What the marking child reports: every check held, a check failed, or the walk failed.
const MARKED: u8 = 1;
const MARK_CHECK_FAILED: u8 = 2;
const MARK_FAILED: u8 = 3;

/// A marking walk of a child's `/dev/fd`, opened by its parent before the fork, sets `FD_CLOEXEC` on
/// every descriptor from 3 up and closes none, leaves 0 to 2 as they are, and leaves `dir` open. The
/// child clears the flag on 200 files first, which outgrow one `getdirentries64` batch (the kernel
/// packs at most 96 entries into one), and on 0 to 2. It judges only descriptors this test made.
///
/// Mutants: only the first batch is marked (a later file lacks the flag); the walk closes instead of
/// marks (a file is gone); `dir` is closed; 0 to 2 are marked; nothing is marked; the walk starts at
/// the directory's offset and not at 0 (the parent's read leaves it past the end).
#[skuld::test]
fn a_mark_walk_of_dev_fd_sets_close_on_exec_from_3_and_closes_nothing() {
    let files: Vec<_> = (0..200)
        .map(|_| std::fs::File::open("/dev/null").expect("open /dev/null"))
        .collect();
    let numbers: Vec<RawFd> = files.iter().map(|file| file.as_raw_fd()).collect();
    let dir = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open("/dev/fd")
        .expect("open /dev/fd");
    let dir_fd = dir.as_raw_fd();
    // A read to the end through `dir` leaves its offset there, which the child's copy shares.
    let mut buf = [0u64; 512];
    let mut base: libc::off_t = 0;
    // SAFETY: `buf` is 4096 bytes and 8-aligned, `dir_fd` is open.
    while unsafe { super::__getdirentries64(dir_fd, buf.as_mut_ptr().cast(), 4096, &mut base) } > 0 {}
    let (mut report_r, report_w) = std::io::pipe().expect("the report pipe");
    let report_fd = report_w.as_raw_fd();

    let pid = {
        let _lock = crate::child::spawn::spawn_lock();
        // SAFETY: this thread holds `spawn_lock`, and the child makes only async-signal-safe calls
        // and ends in `_exit`.
        match unsafe { libc::fork() } {
            -1 => panic!("fork: {}", std::io::Error::last_os_error()),
            // SAFETY: this is the forked child; every call is async-signal-safe.
            0 => unsafe {
                for fd in numbers.iter().copied().chain(0..3) {
                    libc::fcntl(fd, libc::F_SETFD, 0);
                }
                let report = match mark_listed(dir_fd) {
                    Err(_) => MARK_FAILED,
                    Ok(()) => {
                        let marked = numbers.iter().all(|&fd| {
                            let flags = libc::fcntl(fd, libc::F_GETFD);
                            flags >= 0 && flags & libc::FD_CLOEXEC != 0
                        });
                        let untouched = (0..3).all(|fd| {
                            let flags = libc::fcntl(fd, libc::F_GETFD);
                            flags >= 0 && flags & libc::FD_CLOEXEC == 0
                        });
                        let open = libc::fcntl(dir_fd, libc::F_GETFD) >= 0;
                        if marked && untouched && open {
                            MARKED
                        } else {
                            MARK_CHECK_FAILED
                        }
                    }
                };
                libc::write(report_fd, (&raw const report).cast(), 1);
                libc::_exit(0)
            },
            pid => pid,
        }
    };
    drop(report_w);

    let mut report = [0u8; 1];
    let read = report_r.read_exact(&mut report);
    // SAFETY: `pid` is this test's own child.
    let reaped = unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) };
    assert_eq!(reaped, pid, "reap the child");
    read.expect("read the child's report");
    assert_eq!(
        report[0], MARKED,
        "the child reports its checks ({MARK_FAILED}: the walk failed, {MARK_CHECK_FAILED}: a descriptor was closed or left unmarked, 0 to 2 was marked, or `dir` was closed)"
    );
}

/// A walk that fails in the child (its listing is a regular file, which `getdirentries64` refuses) fails
/// the spawn, and the program never runs.
///
/// Mutant: a failed walk is taken for a finished one.
#[skuld::test]
fn a_walk_that_fails_in_the_child_fails_the_spawn() {
    let dir = tempfile::tempdir().expect("tempdir");
    let marker = dir.path().join("ran");
    let listing = FdListing {
        dev_fd: tempfile::tempfile().expect("tempfile").into(),
    };
    let mut cmd = std::process::Command::new("/usr/bin/touch");
    cmd.arg(&marker);
    crate::child::spawn::in_child::register_alone(&mut cmd, |steps| steps.close_inherited(listing));
    let spawned = crate::test_spawn::spawn(&mut cmd);
    let failed = spawned.is_err();
    if let Ok(mut child) = spawned {
        child.wait().expect("reap touch");
    }
    assert!(failed, "the walk of a regular file fails the spawn");
    assert!(!marker.exists(), "the program never ran");
}
