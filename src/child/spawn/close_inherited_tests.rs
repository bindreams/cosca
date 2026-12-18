//! `Command::close_fds` on real children. Each reads the table of a shell child past its startup (an
//! echo round trip), while this process holds 200 inheritable descriptors of its own making.

use std::collections::BTreeSet;
use std::io::{Read as _, Write as _};
use std::os::fd::{AsRawFd as _, OwnedFd, RawFd};

use crate::test_child::{command, Console};
#[cfg(target_os = "linux")]
use crate::test_groups::{pidfd_group_signal, Group};
use crate::test_own_process::{own_process, test_path};
use crate::test_support::descriptors_of;
use crate::{Command, Stdio};

/// How many inheritable descriptors [`strays`] makes: more than one batch of either walk (Linux reads
/// 1024 bytes of `getdents64` at a time, macOS 4096 of `__getdirentries64`).
const STRAYS: usize = 200;

/// The descriptor a mapping row puts its file on.
const MAPPED: RawFd = 5;

/// Inheritable descriptors this test made, `FD_CLOEXEC` cleared: files and one pipe's write end.
struct Strays {
    fds: Vec<OwnedFd>,
    _read: std::io::PipeReader,
}

impl Strays {
    fn numbers(&self) -> BTreeSet<RawFd> {
        self.fds.iter().map(|fd| fd.as_raw_fd()).collect()
    }
}

/// Clears `FD_CLOEXEC` on `fd`, so a child inherits it.
fn inheritable(fd: OwnedFd) -> OwnedFd {
    rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::empty()).expect("clear FD_CLOEXEC");
    fd
}

fn strays() -> Strays {
    let (read, write) = std::io::pipe().expect("pipe");
    let mut fds: Vec<OwnedFd> = (1..STRAYS)
        .map(|_| inheritable(std::fs::File::open("/dev/null").expect("open /dev/null").into()))
        .collect();
    fds.push(inheritable(write.into()));
    Strays { fds, _read: read }
}

/// What a row adds to the command beside the opt-in.
#[derive(Debug, Clone, Copy)]
enum Mapping {
    None,
    /// A file on [`MAPPED`].
    FileOn5,
}

impl Mapping {
    fn apply(self, cmd: &mut Command) {
        if let Mapping::FileOn5 = self {
            let file = tempfile::tempfile().expect("tempfile");
            cmd.fd(MAPPED, Stdio::from_file(file)).expect("map the file");
        }
    }

    /// What an opted-in child holds: stdio and this row's mapping.
    fn kept(self) -> BTreeSet<RawFd> {
        match self {
            Mapping::None => BTreeSet::from([0, 1, 2]),
            Mapping::FileOn5 => BTreeSet::from([0, 1, 2, MAPPED]),
        }
    }
}

/// Echoes one line, then waits for the end of its stdin. It opens no descriptor of its own, as uutils'
/// `cat` (Ubuntu 26.04) does.
const ECHO_ARGV: [&str; 3] = ["/bin/sh", "-c", r#"read -r line; echo "$line"; read -r line"#];

/// An [`ECHO_ARGV`] command with piped stdin and stdout, with `mapping`, and opted in if `close` is set.
fn blocker(mapping: Mapping, close: bool) -> Command {
    let mut cmd = command(Console::Hidden);
    cmd.args(ECHO_ARGV);
    cmd.stdin(Stdio::pipe_in()).expect("stdin");
    cmd.stdout(Stdio::pipe_out()).expect("stdout");
    mapping.apply(&mut cmd);
    if close {
        cmd.close_fds();
    }
    cmd
}

/// The numbers `child` holds once an echo round trip shows it past its startup; then it is ended by
/// the end of its stdin and reaped.
fn held_numbers(mut child: crate::Child) -> BTreeSet<RawFd> {
    let mut stdin = child.stdin().expect("stdin");
    let mut stdout = child.stdout().expect("stdout");
    stdin.write_all(b"x\n").expect("write to the child");
    let mut echo = [0u8; 2];
    stdout.read_exact(&mut echo).expect("the child's echo");
    assert_eq!(&echo, b"x\n");
    let held = descriptors_of(child.pid() as libc::pid_t).into_keys().collect();
    drop(stdin);
    child.wait().expect("reap the child");
    held
}

/// The numbers a child spawned from `cmd` holds past its startup.
fn spawned_numbers(cmd: &mut Command) -> BTreeSet<RawFd> {
    held_numbers(cmd.spawn().expect("spawn the child"))
}

/// An opted-in child holds its stdio and its mappings, and none of the 200 descriptors this process
/// let it inherit. Rows: no mapping; a file on 5.
///
/// Mutants: the setter is not wired to the spawn; the mark runs after the fd map (5 is lost); macOS,
/// `is_empty` does not count the step (the "no mapping" row keeps the strays).
#[skuld::test]
fn an_opted_in_child_holds_only_stdio_and_its_mappings() {
    let _strays = strays();
    for mapping in [Mapping::None, Mapping::FileOn5] {
        assert_eq!(
            spawned_numbers(&mut blocker(mapping, true)),
            mapping.kept(),
            "{mapping:?}"
        );
    }
}

/// Without the opt-in, an inheritable descriptor reaches the child, as POSIX has it.
///
/// Mutant: the step runs whether or not the setter was called.
#[skuld::test]
fn a_default_child_inherits_an_inheritable_descriptor() {
    let strays = strays();
    let held = spawned_numbers(&mut blocker(Mapping::None, false));
    assert!(
        strays.numbers().is_subset(&held),
        "the child holds {held:?}, without every stray of {:?}",
        strays.numbers()
    );
}

/// The async `Command` forwards the opt-in.
///
/// Mutant: the mirror does not forward.
#[cfg(feature = "tokio")]
#[skuld::test]
async fn an_opted_in_tokio_child_holds_only_stdio() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let _strays = strays();
    let mut cmd = crate::test_child::tokio_command(Console::Hidden);
    cmd.args(ECHO_ARGV);
    cmd.stdin(Stdio::pipe_in()).expect("stdin");
    cmd.stdout(Stdio::pipe_out()).expect("stdout");
    cmd.close_fds();
    let mut child = cmd.spawn().await.expect("spawn the child");
    let mut stdin = child.stdin().expect("stdin");
    let mut stdout = child.stdout().expect("stdout");
    stdin.write_all(b"x\n").await.expect("write to the child");
    let mut echo = [0u8; 2];
    stdout.read_exact(&mut echo).await.expect("the child's echo");
    let held: BTreeSet<RawFd> = descriptors_of(child.pid() as libc::pid_t).into_keys().collect();
    drop(stdin);
    child.wait().await.expect("reap the child");
    assert_eq!(held, Mapping::None.kept());
}

/// A descriptor above a soft `RLIMIT_NOFILE` lowered after it was opened is still found: the
/// enumeration lists the table, not the numbers below the limit. On Linux, by `close_range` and by
/// the walk where `close_range` is refused.
///
/// Mutant: the enumeration is a loop up to the soft limit.
#[skuld::test]
fn an_opted_in_child_loses_a_descriptor_above_a_lowered_limit() {
    let Some(done) = own_process(
        test_path!(an_opted_in_child_loses_a_descriptor_above_a_lowered_limit),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let file = std::fs::File::open("/dev/null").expect("open /dev/null");
    // SAFETY: `dup2` onto 200, which this process of its own has not opened, gives a descriptor it owns.
    let high = unsafe { <OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(libc::dup2(file.as_raw_fd(), 200)) };
    let high = inheritable(high);
    assert_eq!(high.as_raw_fd(), 200);
    let _limit = crate::test_child::lower_fd_limit(&done, 100);

    assert_eq!(spawned_numbers(&mut blocker(Mapping::None, true)), Mapping::None.kept());
    #[cfg(target_os = "linux")]
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                crate::test_seccomp::deny_close_range_on_this_thread(libc::ENOSYS, None);
                assert_eq!(
                    spawned_numbers(&mut blocker(Mapping::None, true)),
                    Mapping::None.kept(),
                    "the walk"
                );
            })
            .join()
            .expect("the filtered thread");
    });
}

/// Runs `body` on a thread of its own, on which `close_range` answers each refusal a host gives:
/// `ENOSYS` before Linux 5.9, `EINVAL` for `CLOSE_RANGE_CLOEXEC` before 5.11, `EPERM` under a filter.
#[cfg(target_os = "linux")]
fn for_each_close_range_refusal(body: impl Fn(i32) + Sync) {
    for errno in [libc::ENOSYS, libc::EINVAL, libc::EPERM] {
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    crate::test_seccomp::deny_close_range_on_this_thread(errno, None);
                    body(errno);
                })
                .join()
                .expect("the filtered thread")
        });
    }
}

/// Where `close_range` is refused, the walk of `/proc/self/fd` leaves the child its stdio and mappings
/// alone.
///
/// Mutants: no walk where `close_range` is refused; the walk marks only its first batch.
#[cfg(target_os = "linux")]
#[skuld::test]
fn with_close_range_refused_the_walk_leaves_only_stdio_and_mappings() {
    let _strays = strays();
    for_each_close_range_refusal(|errno| {
        for mapping in [Mapping::None, Mapping::FileOn5] {
            assert_eq!(
                spawned_numbers(&mut blocker(mapping, true)),
                mapping.kept(),
                "close_range refused with {errno}, {mapping:?}"
            );
        }
    });
}

/// Where `/proc` cannot be opened (`openat2` refused), `close_range` alone marks the descriptors, and
/// the spawn succeeds. Needs pidfs, where the spawn's identity read does not use `/proc`.
///
/// Mutant: a `/proc` that cannot be opened fails the spawn.
#[cfg(target_os = "linux")]
#[skuld::test]
fn with_proc_refused_close_range_alone_leaves_only_stdio_and_mappings(#[fixture(pidfd_group_signal)] _group: &Group) {
    let _strays = strays();
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                crate::test_seccomp::deny_openat2_on_this_thread(libc::ENOSYS);
                for mapping in [Mapping::None, Mapping::FileOn5] {
                    assert_eq!(
                        spawned_numbers(&mut blocker(mapping, true)),
                        mapping.kept(),
                        "{mapping:?}"
                    );
                }
            })
            .join()
            .expect("the filtered thread")
    });
}

/// The failure of an opted-in spawn of `touch` on this thread, checked to have left no child and not to
/// have run the program.
#[cfg(target_os = "linux")]
fn failed_spawn() -> crate::error::Error {
    let dir = tempfile::tempdir().expect("tempdir");
    let marker = dir.path().join("ran");
    let mut cmd = command(Console::Hidden);
    cmd.args([std::path::Path::new("/usr/bin/touch"), marker.as_path()])
        .close_fds();
    let err = cmd.spawn().expect_err("the close_fds step fails");
    crate::test_child::assert_no_child_of_this_thread("a spawn whose close_fds step fails");
    assert!(!marker.exists(), "the program never ran");
    err
}

/// Where both `close_range` and `/proc` are refused, the spawn fails `Unsupported`, naming both, with
/// `close_range`'s errno, and the program never ran.
///
/// Mutants: the step answers `Ok` without marking (the spawn succeeds and `touch` runs); the `/proc`
/// refusal is not in the detail.
#[cfg(target_os = "linux")]
#[skuld::test]
fn with_close_range_and_proc_refused_the_spawn_fails_naming_both(#[fixture(pidfd_group_signal)] _group: &Group) {
    for_each_close_range_refusal(|errno| {
        crate::test_seccomp::deny_openat2_on_this_thread(libc::ENOSYS);
        let err = failed_spawn();
        match &err {
            crate::error::Error::Unsupported { op, detail, .. } => {
                assert_eq!(op, "Command::close_fds");
                for said in ["close_range", "/proc could not be opened", "openat2"] {
                    assert!(detail.contains(said), "{said:?} in {detail}");
                }
            }
            other => panic!("expected Unsupported, got {other:?}"),
        }
        assert_eq!(crate::error::first_os_code(&err), Some(errno), "{err:?}");
    });
}

/// Where `close_range` is refused and `/proc` opens but cannot be checked (`fstatfs` refused), the spawn
/// fails with `Error::Io`, not `Unsupported`: it names both causes and has the `/proc` failure's errno.
///
/// Mutant: every unusable `/proc` is a host limit (`Unsupported`, "could not be opened").
#[cfg(target_os = "linux")]
#[skuld::test]
fn with_close_range_refused_and_proc_unchecked_the_spawn_fails_io_naming_both() {
    for_each_close_range_refusal(|_| {
        crate::test_seccomp::deny_fstatfs_on_this_thread(libc::EACCES);
        let err = failed_spawn();
        assert!(matches!(err, crate::error::Error::Io(_)), "{err:?}");
        let text = crate::error::Report(&err).to_string();
        for said in ["Command::close_fds", "close_range", "/proc could not be checked"] {
            assert!(text.contains(said), "{said:?} in {text}");
        }
        assert_eq!(crate::error::first_os_code(&err), Some(libc::EACCES), "{err:?}");
    });
}

/// A walk that fails in the child, after its `/proc/self/fd` opened (`getdents64` refused), fails the
/// spawn: the error names the `close_fds` step and the call, with the call's errno, and the program never
/// ran.
///
/// Mutants: the failed walk is taken for a finished one (the spawn succeeds); its record does not say the
/// call.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_walk_that_fails_in_the_child_fails_the_spawn_naming_the_step_and_the_call() {
    for_each_close_range_refusal(|_| {
        crate::test_seccomp::deny_getdents64_on_this_thread(libc::EIO);
        let err = failed_spawn();
        assert!(matches!(err, crate::error::Error::Io(_)), "{err:?}");
        let text = crate::error::Report(&err).to_string();
        for said in ["Command::close_fds", "getdents64"] {
            assert!(text.contains(said), "{said:?} in {text}");
        }
        assert_eq!(crate::error::first_os_code(&err), Some(libc::EIO), "{err:?}");
    });
}

#[cfg(target_os = "linux")]
const MARKED: u8 = 1;
#[cfg(target_os = "linux")]
const UNMARKED: u8 = 2;
#[cfg(target_os = "linux")]
const MARK_FAILED: u8 = 3;
#[cfg(target_os = "linux")]
const NO_LIMIT: u8 = 4;

/// The size of the table [`fill_table`] fills, or less where the soft limit is lower.
#[cfg(target_os = "linux")]
const FULL_TABLE: RawFd = 1024;

/// Takes every free number below [`FULL_TABLE`] with copies of `fd`, and lowers the soft
/// `RLIMIT_NOFILE` to it; where the limit is lower, takes every number below the limit. `false` if
/// the limit could not be set. In a forked child: async-signal-safe calls only.
///
/// # Safety
///
/// Called only in a forked child, with `fd` open.
#[cfg(target_os = "linux")]
unsafe fn fill_table(fd: RawFd) -> bool {
    // SAFETY: async-signal-safe calls in the forked child, by the caller's contract.
    unsafe {
        loop {
            let copy = libc::fcntl(fd, libc::F_DUPFD, 0);
            if copy < 0 {
                // EMFILE: the table is full.
                return true;
            }
            if copy >= FULL_TABLE {
                libc::close(copy);
                let mut limit: libc::rlimit = std::mem::zeroed();
                if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) != 0 {
                    return false;
                }
                limit.rlim_cur = FULL_TABLE as libc::rlim_t;
                return libc::setrlimit(libc::RLIMIT_NOFILE, &limit) == 0;
            }
        }
    }
}

/// A child whose every number below its descriptor limit is taken still lists its descriptors, where
/// `close_range` is refused: the listing's reserved number is freed for the walk's directory. The child
/// fills its own table and lowers its own limit ([`fill_table`]), so this process keeps its own.
///
/// Mutant: the child does not close the placeholder before its open (`EMFILE`).
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_listing_marks_in_a_child_whose_table_is_full() {
    use std::os::fd::AsFd as _;

    use crate::os_process::linux::fd_walk::FdListing;
    use crate::os_process::linux::fork::{fork_with_pidfd, CloneKind, Fork};

    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                crate::test_seccomp::deny_close_range_on_this_thread(libc::ENOSYS, None);
                let listing = FdListing::open(&crate::identity::HostKernel, &[]).expect("the listing");
                let stray = inheritable(std::fs::File::open("/dev/null").expect("open /dev/null").into());
                let stray = stray.as_raw_fd();
                let (mut report_r, report_w) = std::io::pipe().expect("the report pipe");
                let report_fd = report_w.as_raw_fd();
                let new = {
                    let _lock = crate::child::spawn::spawn_lock();
                    // SAFETY: this thread holds `spawn_lock`, and the child makes only raw system calls
                    // and ends in `_exit`.
                    match unsafe { fork_with_pidfd(CloneKind::Plain) }.expect("fork") {
                        // SAFETY: this is the forked child; every call is async-signal-safe.
                        Fork::Child => unsafe {
                            let report = if fill_table(report_fd) {
                                match listing.mark_inherited() {
                                    Err(_) => MARK_FAILED,
                                    Ok(()) => {
                                        let flags = libc::fcntl(stray, libc::F_GETFD);
                                        if flags >= 0 && flags & libc::FD_CLOEXEC != 0 {
                                            MARKED
                                        } else {
                                            UNMARKED
                                        }
                                    }
                                }
                            } else {
                                NO_LIMIT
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
                    "{UNMARKED}: the stray was left unmarked, {MARK_FAILED}: the mark failed, {NO_LIMIT}: the child could not fill its table"
                );
            })
            .join()
            .expect("the filtered thread")
    });
}

/// A held opted-in child, released, holds its stdio and mappings alone: none of the hold's own
/// descriptors (its gate, this process's pidfd, the moved channel) and none this process holds. The
/// hold and the mark share the spawn's one `/proc`.
///
/// Mutant: the mark is left out when the spawn holds.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_held_opted_in_child_holds_only_stdio_and_its_mappings_after_release() {
    let _strays = strays();
    let held = |mapping: Mapping| {
        let mut cmd = blocker(mapping, true);
        let suspended = cmd.spawn_suspended().expect("the held spawn");
        held_numbers(suspended.resume().expect("resume"))
    };
    for mapping in [Mapping::None, Mapping::FileOn5] {
        assert_eq!(held(mapping), mapping.kept(), "{mapping:?}");
    }
    for_each_close_range_refusal(|errno| {
        assert_eq!(
            held(Mapping::FileOn5),
            Mapping::FileOn5.kept(),
            "close_range refused with {errno}"
        );
    });
}

/// The `/proc` that a held opted-in spawn's mark and hold share is on none of the mapped numbers: the
/// hold lists through it after the fd map's `dup2`s. The spawn's copies of the 32 files take the lowest
/// free numbers, and `/proc` would get one of the next 32, which are the mapped ones.
///
/// Mutant: the listing opens `/proc` with no number to keep off (the map replaces it, and the hold's
/// `openat2` fails the spawn).
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_held_opted_in_spawn_keeps_its_proc_off_the_mapped_numbers() {
    const FILES: usize = 32;
    let files: Vec<_> = (0..FILES).map(|_| tempfile::tempfile().expect("tempfile")).collect();
    let lowest = std::fs::File::open("/dev/null").expect("open /dev/null").as_raw_fd();
    let mut cmd = blocker(Mapping::None, true);
    let mut kept = Mapping::None.kept();
    for (number, file) in (lowest + FILES as RawFd..).zip(files) {
        cmd.fd(number, Stdio::from_file(file)).expect("map the file");
        kept.insert(number);
    }
    let suspended = cmd.spawn_suspended().expect("the held spawn");
    assert_eq!(held_numbers(suspended.resume().expect("resume")), kept);
}

/// A macOS spawn that cannot open `/dev/fd` (no descriptor to spare) fails naming it, and the program
/// never runs.
///
/// Mutant: a failed open leaves the step out (the failure does not name `/dev/fd`).
#[cfg(target_os = "macos")]
#[skuld::test]
fn a_spawn_that_cannot_open_dev_fd_fails_naming_it() {
    let Some(done) = own_process(
        test_path!(a_spawn_that_cannot_open_dev_fd_fails_naming_it),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let dir = tempfile::tempdir().expect("tempdir");
    let marker = dir.path().join("ran");
    let mut cmd = command(Console::Hidden);
    cmd.args([std::path::Path::new("/usr/bin/touch"), marker.as_path()])
        .close_fds();
    let limit = crate::test_child::exhaust_fds(&done);
    let spawned = cmd.spawn();
    drop(limit);
    let err = spawned.expect_err("no descriptor for /dev/fd");
    assert!(matches!(err, crate::error::Error::Io(_)), "{err:?}");
    let text = crate::error::Report(&err).to_string();
    assert!(text.contains("/dev/fd"), "{text}");
    assert_eq!(crate::error::first_os_code(&err), Some(libc::EMFILE), "{err:?}");
    assert!(!marker.exists(), "the program never ran");
}
