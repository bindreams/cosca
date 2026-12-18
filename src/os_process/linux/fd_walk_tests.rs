use std::collections::BTreeSet;
use std::io::Read as _;
use std::os::fd::{AsFd as _, AsRawFd as _, RawFd};

use super::{close_listed, mark_listed, Closing};
use crate::containment::cgroup::test_support::alone;
use crate::os_process::linux::fork::{fork_with_pidfd, CloneKind, Fork};
use crate::test_support::descriptors_of;

/// What the walk's child writes on its report pipe: it walked, or which step failed.
const WALKED: u8 = 1;
const NO_FD_DIR: u8 = 2;
const WALK_FAILED: u8 = 3;

/// This process's descriptors without `FD_CLOEXEC`, which a close-on-exec walk in its child keeps.
fn own_inheritable() -> BTreeSet<RawFd> {
    descriptors_of(std::process::id() as libc::pid_t)
        .into_keys()
        .filter(|&fd| {
            // SAFETY: `F_GETFD` reads a flag; a number closed since the listing (its own directory)
            // fails.
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            flags >= 0 && flags & libc::FD_CLOEXEC == 0
        })
        .collect()
}

/// A close-on-exec walk of a child's own `/proc/self/fd` closes exactly its close-on-exec
/// descriptors, but the kept ones and its directory: the child is left with what this process held
/// without `FD_CLOEXEC` at the clone, the three of its 100 files it cleared `FD_CLOEXEC` on, and the
/// two kept pipe ends (close-on-exec both). The 100 files outgrow one `getdents64` batch. Run
/// [`alone`]: the expected set is this process's descriptor table, which another test's thread
/// changes.
///
/// Mutants: the filter is ignored (the cleared three and the inherited ones close); `keep` is ignored
/// (the child cannot report, and the read sees the pipe's end); the walk stops after its first batch
/// (later files stay open); `dir` is left open.
#[skuld::test]
fn a_close_on_exec_walk_closes_only_close_on_exec_descriptors_but_the_kept() {
    if !alone("os_process::linux::fd_walk::fd_walk_tests::a_close_on_exec_walk_closes_only_close_on_exec_descriptors_but_the_kept") {
        return;
    }
    let files: Vec<_> = (0..100)
        .map(|_| std::fs::File::open("/dev/null").expect("open /dev/null"))
        .collect();
    let cleared: [RawFd; 3] = [files[0].as_raw_fd(), files[50].as_raw_fd(), files[99].as_raw_fd()];
    let (mut report_r, report_w) = std::io::pipe().expect("the report pipe");
    let (release_r, release_w) = std::io::pipe().expect("the release pipe");
    let kept: [RawFd; 2] = [report_w.as_raw_fd(), release_r.as_raw_fd()];
    let proc = crate::identity::ProcDir::open().expect("/proc opens");

    let (inherited, new) = {
        let _lock = crate::child::spawn::spawn_lock();
        let inherited = own_inheritable();
        // SAFETY: this thread holds `spawn_lock`, and the child makes only raw system calls and ends
        // in `_exit`.
        match unsafe { fork_with_pidfd(CloneKind::Plain) }.expect("fork") {
            // SAFETY: this is the forked child; every call is async-signal-safe.
            Fork::Child => unsafe {
                for fd in cleared {
                    libc::fcntl(fd, libc::F_SETFD, 0);
                }
                let report = match proc.open_own_fd_dir() {
                    Err(_) => NO_FD_DIR,
                    Ok(dir) => {
                        use std::os::fd::IntoRawFd as _;
                        match close_listed(dir.into_raw_fd(), &kept, Closing::CloseOnExec) {
                            Ok(()) => WALKED,
                            Err(_) => WALK_FAILED,
                        }
                    }
                };
                libc::write(kept[0], (&raw const report).cast(), 1);
                let mut byte = 0u8;
                libc::read(kept[1], (&raw mut byte).cast(), 1);
                libc::_exit(0)
            },
            Fork::Parent(new) => (inherited, new),
        }
    };
    drop(report_w);
    drop(release_r);

    let mut report = [0u8; 1];
    let read = report_r.read(&mut report);
    let held: BTreeSet<RawFd> = match read {
        Ok(1) if report[0] == WALKED => descriptors_of(new.pid).into_keys().collect(),
        _ => BTreeSet::new(),
    };
    // Killed, not released: a walk that left this process's end of the release pipe open in the
    // child would never see the pipe end.
    _ = rustix::process::pidfd_send_signal(new.pidfd.as_fd(), rustix::process::Signal::KILL);
    rustix::process::waitid(
        rustix::process::WaitId::PidFd(new.pidfd.as_fd()),
        rustix::process::WaitIdOptions::EXITED,
    )
    .expect("reap the child");
    drop(release_w);

    assert_eq!(
        (read.expect("read the child's report"), report[0]),
        (1, WALKED),
        "the child reports its walk ({NO_FD_DIR}: no fd directory, {WALK_FAILED}: the walk failed)"
    );
    let expected: BTreeSet<RawFd> = inherited.iter().chain(&cleared).chain(&kept).copied().collect();
    assert_eq!(
        held, expected,
        "the child holds what is not close-on-exec, and the kept"
    );
}

/// A walk of a descriptor that is no directory is `getdents64`'s `ENOTDIR`, and the descriptor is
/// closed all the same. Mutants: the failed walk leaves `dir` open; its errno is dropped.
#[skuld::test]
fn a_walk_of_a_non_directory_is_its_errno_and_closes_it() {
    let null = std::fs::File::open("/dev/null").expect("open /dev/null");
    let not_dir = null.as_raw_fd();
    let (mut report_r, report_w) = std::io::pipe().expect("the report pipe");
    let report_fd = report_w.as_raw_fd();

    let new = {
        let _lock = crate::child::spawn::spawn_lock();
        // SAFETY: this thread holds `spawn_lock`, and the child makes only raw system calls and ends
        // in `_exit`.
        match unsafe { fork_with_pidfd(CloneKind::Plain) }.expect("fork") {
            // SAFETY: this is the forked child; every call is async-signal-safe.
            Fork::Child => unsafe {
                let errno = match close_listed(not_dir, &[report_fd], Closing::Every) {
                    Ok(()) => 0,
                    Err(failed) => failed.errno,
                };
                let mut report = [0u8; 5];
                report[..4].copy_from_slice(&errno.to_ne_bytes());
                report[4] = u8::from(libc::fcntl(not_dir, libc::F_GETFD) >= 0);
                libc::write(report_fd, report.as_ptr().cast(), report.len());
                libc::_exit(0)
            },
            Fork::Parent(new) => new,
        }
    };
    drop(report_w);

    let mut report = [0u8; 5];
    let read = report_r.read_exact(&mut report);
    rustix::process::waitid(
        rustix::process::WaitId::PidFd(new.pidfd.as_fd()),
        rustix::process::WaitIdOptions::EXITED,
    )
    .expect("reap the child");
    read.expect("read the child's report");
    let errno = i32::from_ne_bytes([report[0], report[1], report[2], report[3]]);
    assert_eq!(
        (errno, report[4]),
        (libc::ENOTDIR, 0),
        "the walk's errno, and whether the descriptor was left open"
    );
}

/// What the marking child reports: every check held, a check failed, or which step failed.
const MARKED: u8 = 1;
const MARK_CHECK_FAILED: u8 = 4;
const MARK_FAILED: u8 = 5;

/// A marking walk of a child's own `/proc/self/fd` sets `FD_CLOEXEC` on every descriptor from 3 up
/// and closes none, and leaves 0 to 2 as they are. The child clears the flag on 100 files first, which
/// outgrow one `getdents64` batch, and on 0 to 2. It judges only descriptors this test made, so no
/// [`alone`].
///
/// Mutants: only the first batch is marked (a later file lacks the flag); the walk closes instead of
/// marks (a file is gone); 0 to 2 are marked; nothing is marked.
#[skuld::test]
fn a_mark_walk_sets_close_on_exec_from_3_and_closes_nothing() {
    let files: Vec<_> = (0..100)
        .map(|_| std::fs::File::open("/dev/null").expect("open /dev/null"))
        .collect();
    let numbers: Vec<RawFd> = files.iter().map(|file| file.as_raw_fd()).collect();
    let (mut report_r, report_w) = std::io::pipe().expect("the report pipe");
    let report_fd = report_w.as_raw_fd();
    let proc = crate::identity::ProcDir::open().expect("/proc opens");

    let new = {
        let _lock = crate::child::spawn::spawn_lock();
        // SAFETY: this thread holds `spawn_lock`, and the child makes only raw system calls and ends
        // in `_exit`.
        match unsafe { fork_with_pidfd(CloneKind::Plain) }.expect("fork") {
            // SAFETY: this is the forked child; every call is async-signal-safe.
            Fork::Child => unsafe {
                for fd in numbers.iter().copied().chain(0..3) {
                    libc::fcntl(fd, libc::F_SETFD, 0);
                }
                let report = match proc.open_own_fd_dir() {
                    Err(_) => NO_FD_DIR,
                    Ok(dir) => {
                        use std::os::fd::IntoRawFd as _;
                        match mark_listed(dir.into_raw_fd()) {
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
                                if marked && untouched {
                                    MARKED
                                } else {
                                    MARK_CHECK_FAILED
                                }
                            }
                        }
                    }
                };
                libc::write(report_fd, (&raw const report).cast(), 1);
                libc::_exit(0)
            },
            Fork::Parent(new) => new,
        }
    };
    drop(report_w);

    let mut report = [0u8; 1];
    let read = report_r.read_exact(&mut report);
    rustix::process::waitid(
        rustix::process::WaitId::PidFd(new.pidfd.as_fd()),
        rustix::process::WaitIdOptions::EXITED,
    )
    .expect("reap the child");
    read.expect("read the child's report");
    assert_eq!(
        report[0], MARKED,
        "the child reports its checks ({NO_FD_DIR}: no fd directory, {MARK_FAILED}: the walk failed, {MARK_CHECK_FAILED}: a descriptor was closed or left unmarked, or 0 to 2 was marked)"
    );
}
