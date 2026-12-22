//! `pid_file::read` decides a failed read from the call that failed and its errno alone: a scan
//! covers all of `/proc`, and a `kill(pid, 0)` probe of a foreign uid's process fails under `hidepid`.

use super::{read, read_descriptor_file, read_descriptors, read_link, read_task, read_tasks, ReadOutcome, Unreadable};
use crate::identity::{FakeKernel, HostKernel, Kernel};

/// The call a row's errno answers for.
#[derive(Debug, Clone, Copy)]
enum Call {
    Open,
    Read,
}

/// What the `self/stat` re-check of an `EPERM` finds. No re-check row means none is asked: a
/// `FakeKernel` with no row for `self/stat` panics on the read.
#[derive(Debug, Clone, Copy)]
enum Recheck {
    Answers,
    Fails(Call, i32),
}

#[derive(Debug)]
enum Want {
    /// The pid exited.
    Exited,
    /// The entry is not there.
    Missing,
    /// The pid is not shown to us.
    Hidden,
    /// A refusal whose refusing errno is this.
    Refused(i32),
    /// An `Unreadable` whose words contain this.
    Unreadable(&'static str),
    /// An `Unreadable` of a failed re-check, whatever its errno: the re-check's error (this errno) is
    /// its source and the pid's own `EPERM` its peer.
    RecheckFailed(i32),
}

/// What a failed read of `4242/stat` is, by (call that failed, errno, re-check).
///
/// Mutant: a `read(2)` errno is read as the `openat2`'s (`EPERM` asks the re-check, `ENOSYS` is a
/// refusal, `EXDEV` is beyond a mount); `read(2)`'s `ESRCH` is no exit; an exit is read as `Hidden` or
/// the reverse; a missing entry is read as a hidden one; a failed re-check is a skip or a refusal, or its error is sent back through the same
/// classification (an `ESRCH` or `ENOENT` of it skips a live pid); a skip's error is not the pid's own.
#[skuld::test]
fn a_failed_read_is_what_its_call_and_errno_say() {
    use Call::{Open, Read};
    use Recheck::{Answers, Fails};

    let dir = HostKernel.open_proc().expect("/proc opens");
    let rows = [
        // The pid is not there for us.
        (Open, libc::ENOENT, None, Want::Missing),
        (Open, libc::EACCES, None, Want::Hidden),
        (Open, libc::EPERM, Some(Answers), Want::Hidden),
        // The pid exited, before the open or between the open and the read.
        (Open, libc::ESRCH, None, Want::Exited),
        (Read, libc::ESRCH, None, Want::Exited),
        // An `openat2` refusal, by the pid's own errno or by the directory's.
        (Open, libc::ENOSYS, None, Want::Refused(libc::ENOSYS)),
        (Open, libc::ENODEV, None, Want::Refused(libc::ENODEV)),
        (
            Open,
            libc::EPERM,
            Some(Fails(Open, libc::EPERM)),
            Want::Refused(libc::EPERM),
        ),
        (
            Open,
            libc::EPERM,
            Some(Fails(Open, libc::ENOSYS)),
            Want::Refused(libc::ENOSYS),
        ),
        (
            Open,
            libc::EPERM,
            Some(Fails(Open, libc::ENODEV)),
            Want::Refused(libc::ENODEV),
        ),
        // The checked directory would not cross a mount.
        (Open, libc::EXDEV, None, Want::Unreadable("lies beyond a mount")),
        (Open, libc::ELOOP, None, Want::Unreadable("lies beyond a mount")),
        // Nothing is known about the pid.
        (Open, libc::EIO, None, Want::Unreadable("could not be read")),
        (Open, libc::EMFILE, None, Want::Unreadable("could not be read")),
        // A failed re-check is no evidence of `hidepid`, and a `read(2)` failure is no refusal. The
        // re-check's own errno does not matter: `ESRCH`, `ENOENT` and `EACCES` of it are no exit or
        // hiding of the pid.
        (
            Open,
            libc::EPERM,
            Some(Fails(Open, libc::EMFILE)),
            Want::RecheckFailed(libc::EMFILE),
        ),
        (
            Open,
            libc::EPERM,
            Some(Fails(Open, libc::ESRCH)),
            Want::RecheckFailed(libc::ESRCH),
        ),
        (
            Open,
            libc::EPERM,
            Some(Fails(Open, libc::ENOENT)),
            Want::RecheckFailed(libc::ENOENT),
        ),
        (
            Open,
            libc::EPERM,
            Some(Fails(Open, libc::EACCES)),
            Want::RecheckFailed(libc::EACCES),
        ),
        (
            Open,
            libc::EPERM,
            Some(Fails(Read, libc::ENOSYS)),
            Want::RecheckFailed(libc::ENOSYS),
        ),
        (
            Open,
            libc::EPERM,
            Some(Fails(Read, libc::ESRCH)),
            Want::RecheckFailed(libc::ESRCH),
        ),
        (Read, libc::EPERM, None, Want::Unreadable("could not be read")),
        (Read, libc::ENOSYS, None, Want::Unreadable("could not be read")),
        (Read, libc::ENOENT, None, Want::Unreadable("could not be read")),
        (Read, libc::EXDEV, None, Want::Unreadable("could not be read")),
        (Read, libc::EIO, None, Want::Unreadable("could not be read")),
    ];
    for (call, errno, recheck, want) in rows {
        fn row<'a>(kernel: FakeKernel<'a>, path: &str, call: Call, errno: i32) -> FakeKernel<'a> {
            match call {
                Open => kernel.on_read(path, Err(errno)),
                Read => kernel.on_read_failing_after_open(path, errno),
            }
        }
        let mut kernel = row(FakeKernel::new(), "4242/stat", call, errno);
        kernel = match recheck {
            None => kernel,
            Some(Answers) => kernel.on_read("self/stat", Ok(b"")),
            Some(Fails(call, errno)) => row(kernel, "self/stat", call, errno),
        };
        let name = format!("{call:?} {errno}, re-check {recheck:?}");
        match (read(&kernel, &dir, 4242, "stat"), want) {
            (Ok(ReadOutcome::Exited(why)), Want::Exited)
            | (Ok(ReadOutcome::Missing(why)), Want::Missing)
            | (Ok(ReadOutcome::Hidden(why)), Want::Hidden) => {
                assert_eq!(why.raw_os_error(), Some(errno), "{name}: the pid's own error is why");
            }
            (Ok(ReadOutcome::Refused(refusal)), Want::Refused(refusing)) => {
                assert_eq!(crate::error::first_os_code(&refusal.cause()), Some(refusing), "{name}");
                assert!(refusal.requirement().contains("requires openat2"), "{name}");
            }
            (Err(unreadable), Want::Unreadable(words)) => {
                assert!(unreadable.to_string().contains(words), "{name}: {unreadable}");
            }
            (Err(mut unreadable), Want::RecheckFailed(recheck)) => {
                assert!(
                    unreadable.to_string().contains("re-check of self/stat failed"),
                    "{name}: {unreadable}"
                );
                assert_eq!(crate::error::first_os_code(&unreadable), Some(recheck), "{name}");
                let peer = unreadable.take_peer().and_then(|e| e.raw_os_error());
                assert_eq!(peer, Some(libc::EPERM), "{name}: the pid's EPERM is the peer");
            }
            (got, want) => panic!("{name}: expected {want:?}, got {got:?}"),
        }
    }
}

/// What a failed read of the link `4242/ns/pid` is, by call and errno. The `openat2` is classed as a
/// file's is. The `readlinkat` answers `EACCES` when the reader may not ptrace the task or the task is
/// gone (Linux's `proc_ns_readlink`; gVisor's `checkTaskState` for a zombie), so `Hidden`; `ENOENT`
/// when the task no longer has the namespace (`ns_get_name`), so `Exited`; and `ESRCH` for a dead task
/// (gVisor's `checkTaskState`), so `Exited`. Every other errno says nothing about the pid.
///
/// Mutant: a link's `readlinkat` is classed as a file's `read(2)`: its `EACCES` or `ENOENT` is
/// "could not be read"; its `ESRCH` is not an exit.
#[skuld::test]
fn a_failed_link_read_is_what_its_call_and_errno_say() {
    use Call::{Open, Read};

    let rows = [
        (Open, libc::ESRCH, Want::Exited),
        (Open, libc::ENOENT, Want::Missing),
        (Read, libc::EACCES, Want::Hidden),
        (Read, libc::ENOENT, Want::Exited),
        (Read, libc::ESRCH, Want::Exited),
        (Read, libc::EPERM, Want::Unreadable("could not be read")),
        (Read, libc::EIO, Want::Unreadable("could not be read")),
    ];
    let dir = HostKernel.open_proc().expect("/proc opens");
    for (call, errno, want) in rows {
        let kernel = match call {
            Open => FakeKernel::new().on_read("4242/ns/pid", Err(errno)),
            Read => FakeKernel::new().on_read_failing_after_open("4242/ns/pid", errno),
        };
        let name = format!("{call:?} {errno}");
        match (read_link(&kernel, &dir, 4242, "ns/pid"), want) {
            (Ok(ReadOutcome::Exited(why)), Want::Exited)
            | (Ok(ReadOutcome::Missing(why)), Want::Missing)
            | (Ok(ReadOutcome::Hidden(why)), Want::Hidden) => {
                assert_eq!(
                    crate::error::first_os_code(&why),
                    Some(errno),
                    "{name}: the pid's own error is why"
                );
            }
            (Err(unreadable), Want::Unreadable(words)) => {
                assert!(unreadable.to_string().contains(words), "{name}: {unreadable}");
            }
            (got, want) => panic!("{name}: expected {want:?}, got {got:?}"),
        }
    }
}

/// What a failed read of a thread's entries is, where its kind has a rule of its own: a listing whose
/// `getdents` answers `ENOENT` lost its task after the open; an `fdinfo` whose `read(2)` answers
/// `ENOENT` lost its descriptor; a `mountinfo` whose open answers `EINVAL` lost its namespaces. The
/// same errno of a `stat` says nothing of the pid. The `statx` behind a descriptor is the file's own
/// answer.
///
/// Mutants: a listing, an `fdinfo` or a `mountinfo` is classed as a `stat`; the `statx`'s errno is
/// classed as the table's.
#[skuld::test]
fn a_threads_entry_has_the_rule_of_its_kind() {
    use Call::{Open, Read};

    /// Which read of the thread 4243 of 4242.
    #[derive(Debug, Clone, Copy)]
    enum Entry {
        Threads,
        Table,
        /// The thread's file of this name.
        File(&'static str),
    }
    use Entry::{File, Table, Threads};

    let rows = [
        (Threads, Read, libc::ENOENT, Want::Exited),
        (Table, Read, libc::ENOENT, Want::Exited),
        (Table, Open, libc::ENOENT, Want::Missing),
        (File("stat"), Read, libc::ENOENT, Want::Unreadable("could not be read")),
        (File("fdinfo/3"), Read, libc::ENOENT, Want::Missing),
        (File("fdinfo/3"), Open, libc::EACCES, Want::Hidden),
        (File("mountinfo"), Open, libc::EINVAL, Want::Exited),
        (File("stat"), Open, libc::EINVAL, Want::Unreadable("could not be read")),
    ];
    let dir = HostKernel.open_proc().expect("/proc opens");
    for (entry, call, errno, want) in rows {
        let name = format!("{entry:?}, {call:?} {errno}");
        let kernel = FakeKernel::new();
        let path = |file: &str| format!("4242/task/4243/{file}");
        let read_file = |kernel: FakeKernel<'static>, file: &str| match call {
            Open => kernel.on_read(&path(file), Err(errno)),
            Read => kernel.on_read_failing_after_open(&path(file), errno),
        };
        let read = match entry {
            Threads => {
                let kernel = match call {
                    Open => kernel.on_tids(4242, Err(errno)),
                    Read => kernel.on_tids_failing_after_open(4242, errno),
                };
                without_value(read_tasks(&kernel, &dir, 4242))
            }
            Table => {
                let kernel = match call {
                    Open => kernel.on_descriptors(&path("fd"), Err(errno)),
                    Read => kernel.on_descriptors_failing_after_open(&path("fd"), errno),
                };
                without_value(read_descriptors(&kernel, &dir, 4242, 4243))
            }
            File(file) => without_value(read_task(&read_file(kernel, file), &dir, 4242, 4243, file)),
        };
        match (read, want) {
            (Ok(ReadOutcome::Exited(why)), Want::Exited)
            | (Ok(ReadOutcome::Missing(why)), Want::Missing)
            | (Ok(ReadOutcome::Hidden(why)), Want::Hidden) => {
                assert_eq!(why.raw_os_error(), Some(errno), "{name}: the entry's own error is why");
            }
            (Err(unreadable), Want::Unreadable(words)) => {
                assert!(unreadable.to_string().contains(words), "{name}: {unreadable}");
            }
            (got, want) => panic!("{name}: expected {want:?}, got {got:?}"),
        }
    }

    let file = crate::identity::OpenFile {
        id: crate::identity::FileId { dev: (8, 1), ino: 7 },
        mount: None,
    };
    let kernel = FakeKernel::new()
        .on_descriptor_file("4242/task/4243/fd", 3, Err(libc::ENOENT))
        .on_descriptor_file("4242/task/4243/fd", 4, Ok(file));
    let statx = read_descriptor_file(&kernel, &dir, 4242, 4243, 3);
    assert!(
        matches!(&statx, Ok(ReadOutcome::Read(Err(e))) if e.raw_os_error() == Some(libc::ENOENT)),
        "the file's own answer: {statx:?}"
    );
    let found = read_descriptor_file(&kernel, &dir, 4242, 4243, 4);
    assert!(
        matches!(found, Ok(ReadOutcome::Read(Ok(id))) if id == file),
        "{found:?}"
    );
}

/// `read` without the value it read, for a table of reads of several types.
fn without_value<T>(read: Result<ReadOutcome<T>, Unreadable>) -> Result<ReadOutcome<()>, Unreadable> {
    read.map(|outcome| match outcome {
        ReadOutcome::Read(_) => ReadOutcome::Read(()),
        ReadOutcome::Exited(e) => ReadOutcome::Exited(e),
        ReadOutcome::Missing(e) => ReadOutcome::Missing(e),
        ReadOutcome::Hidden(e) => ReadOutcome::Hidden(e),
        ReadOutcome::Refused(refusal) => ReadOutcome::Refused(refusal),
    })
}

/// A file that is not `stat` is read the same way, and named in the failure.
#[skuld::test]
fn a_pids_cgroup_file_is_read_like_its_stat_and_named_in_the_failure() {
    let dir = HostKernel.open_proc().expect("/proc opens");
    let kernel = FakeKernel::new()
        .on_read("4242/cgroup", Ok(b"0::/\n"))
        .on_read("4243/cgroup", Err(libc::EIO));

    assert!(matches!(
        read(&kernel, &dir, 4242, "cgroup"),
        Ok(ReadOutcome::Read(bytes)) if bytes == b"0::/\n"
    ));
    let Err(unreadable) = read(&kernel, &dir, 4243, "cgroup") else {
        panic!("EIO is no skip");
    };
    assert!(unreadable.to_string().contains("4243/cgroup"), "{unreadable}");
}

/// The `stat` read's own error is the unreadable pid's `source()`.
#[skuld::test]
fn an_unreadable_pid_has_the_reads_error_as_its_source() {
    let dir = HostKernel.open_proc().expect("/proc opens");
    let kernel = FakeKernel::new().on_read("4242/stat", Err(libc::EIO));
    let Err(unreadable) = read(&kernel, &dir, 4242, "stat") else {
        panic!("EIO is no skip");
    };
    let source = std::error::Error::source(&unreadable).expect("an unreadable pid has a source");
    let io = source
        .downcast_ref::<std::io::Error>()
        .expect("the immediate source is the read's io::Error");
    assert_eq!(io.raw_os_error(), Some(libc::EIO));
}

/// An unreadable pid says which `stat` failed and not the OS error, which is its `source()`.
#[skuld::test]
fn an_unreadable_pid_says_what_failed_and_not_the_os_error() {
    let dir = HostKernel.open_proc().expect("/proc opens");
    let os_error = std::io::Error::from_raw_os_error(libc::EIO).to_string();
    let kernel = FakeKernel::new().on_read("4242/stat", Err(libc::EIO));
    let Err(unreadable) = read(&kernel, &dir, 4242, "stat") else {
        panic!("EIO is no skip");
    };
    assert!(!unreadable.to_string().contains(&os_error), "{unreadable}");
    assert!(unreadable.to_string().contains("4242/stat"), "{unreadable}");

    let beyond = FakeKernel::new().on_read("4242/stat", Err(libc::EXDEV));
    let Err(unreadable) = read(&beyond, &dir, 4242, "stat") else {
        panic!("EXDEV is no skip");
    };
    let os_error = std::io::Error::from_raw_os_error(libc::EXDEV).to_string();
    assert!(!unreadable.to_string().contains(&os_error), "{unreadable}");
}

/// The pid's own failure is kept beside a refusal the checked directory made: the refusal's second
/// cause, naming the pid, with the pid's `EPERM` below it. A lone refusal has no second cause.
///
/// Mutant: the second failure is named in the words only, or dropped.
#[skuld::test]
fn the_other_failure_of_a_refused_pid_is_kept_beside_the_refusal() {
    use crate::error::Error;

    let dir = HostKernel.open_proc().expect("/proc opens");
    for recheck in [libc::EPERM, libc::ENOSYS, libc::ENODEV] {
        let kernel = FakeKernel::new()
            .on_read("4242/stat", Err(libc::EPERM))
            .on_read("self/stat", Err(recheck));
        let Ok(ReadOutcome::Refused(refusal)) = read(&kernel, &dir, 4242, "stat") else {
            panic!("{recheck}: a refusing directory is a refusal");
        };

        let cause = refusal.cause();

        let Error::Several(causes) = &cause else {
            panic!("{recheck}: expected Several, got {cause:?}");
        };
        let codes: Vec<_> = causes.iter().map(|c| crate::error::first_os_code(&**c)).collect();
        assert_eq!(codes, [Some(recheck), Some(libc::EPERM)], "{recheck}");
        let second = &**causes.iter().nth(1).expect("a second cause");
        let words = crate::error::Report(second).to_string();
        assert!(
            words.contains("4242/stat was refused, and the checked /proc refused self/stat too"),
            "{recheck}: {words}"
        );
        assert_eq!(
            crate::error::first_os_code(second),
            Some(libc::EPERM),
            "{recheck}: {words}"
        );
    }
    let kernel = FakeKernel::new().on_read("4242/stat", Err(libc::ENOSYS));
    let Ok(ReadOutcome::Refused(refusal)) = read(&kernel, &dir, 4242, "stat") else {
        panic!("ENOSYS is a refusal");
    };
    assert!(
        matches!(refusal.cause(), Error::Io(_)),
        "a lone refusal has no second cause"
    );
}

/// The pid's `EPERM` is kept beside a re-check that failed without refusing: it is the peer the
/// scan's error holds as a second cause, and the re-check's error is the source.
///
/// Mutant: the second failure is named in the words only, or dropped.
#[skuld::test]
fn the_pids_eperm_is_kept_as_the_peer_of_a_failed_recheck() {
    let dir = HostKernel.open_proc().expect("/proc opens");
    let kernel = FakeKernel::new()
        .on_read("4242/stat", Err(libc::EPERM))
        .on_read("self/stat", Err(libc::EMFILE));
    let Err(mut unreadable) = read(&kernel, &dir, 4242, "stat") else {
        panic!("a failed directory is no skip");
    };

    let kept = unreadable.take_peer().and_then(|e| e.raw_os_error());

    assert_eq!(kept, Some(libc::EPERM));
    assert_eq!(crate::error::first_os_code(&unreadable), Some(libc::EMFILE));
    assert_eq!(
        unreadable.take_peer().and_then(|e| e.raw_os_error()),
        None,
        "taken once"
    );
    let beyond = FakeKernel::new().on_read("4242/stat", Err(libc::EIO));
    let Err(mut unreadable) = read(&beyond, &dir, 4242, "stat") else {
        panic!("EIO is no skip");
    };
    assert!(unreadable.take_peer().is_none(), "a plain failure has no peer");
}

/// A `self/stat` re-check that fails for another reason (`EMFILE`, `ENOMEM`, `EIO`) is no refusal:
/// the text says the pid's `stat` was refused and the re-check failed, and the `source()` is the
/// re-check's own error, the operative cause.
///
/// Mutant: a failed re-check is a `Refused`, so the result is not an `Err(Unreadable)`.
#[skuld::test]
fn a_recheck_that_fails_without_refusing_is_its_own_error_and_the_source() {
    let dir = HostKernel.open_proc().expect("/proc opens");
    for recheck in [libc::EMFILE, libc::ENOMEM, libc::EIO] {
        let kernel = FakeKernel::new()
            .on_read("4242/stat", Err(libc::EPERM))
            .on_read("self/stat", Err(recheck));
        let unreadable = match read(&kernel, &dir, 4242, "stat") {
            Err(unreadable) => unreadable,
            other => panic!("{recheck}: a failed re-check is neither a skip nor a refusal: {other:?}"),
        };

        let text = unreadable.to_string();

        assert!(text.starts_with("4242/stat was refused"), "{recheck}: {text}");
        assert!(text.contains("re-check of self/stat failed"), "{recheck}: {text}");
        let os_text = std::io::Error::from_raw_os_error(recheck).to_string();
        assert!(
            !text.contains(&os_text),
            "the cause is the source, not in the words: {text}"
        );
        assert_eq!(
            crate::error::first_os_code(&unreadable),
            Some(recheck),
            "{recheck}: {text}"
        );
    }
}
