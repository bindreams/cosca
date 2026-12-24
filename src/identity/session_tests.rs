//! Which stored sessions the current one admits, and what the current one is read from.

use super::{Session, SESSION_VERSION};
use crate::error::{Error, SessionErrorKind};
use crate::identity::Key;
#[cfg(target_os = "linux")]
use crate::test_groups::{namespaces, Group};

const BOOT_ID: &str = "36c39237-f06e-4e88-a74d-ea99d42b817c";
const OTHER_BOOT_ID: &str = "00000000-0000-0000-0000-000000000000";

/// A Linux session, each field of its own.
pub(in crate::identity) fn linux_session() -> Session {
    Session {
        version: SESSION_VERSION,
        platform: "linux".into(),
        boot: Some(BOOT_ID.into()),
        mounted_boot: None,
        pid_ns: Some(4_026_531_836),
        time_ns: Some(4_026_531_834),
    }
}

/// [`linux_session`] with one field changed.
fn but(change: impl FnOnce(&mut Session)) -> Session {
    let mut session = linux_session();
    change(&mut session);
    session
}

/// [`linux_session`] with the boot id `id` in a file mounted over the kernel's.
pub(in crate::identity) fn mounted(id: &str) -> Session {
    but(|s| {
        s.boot = None;
        s.mounted_boot = Some(id.into());
    })
}

/// The kind `stored.check()` refuses with while `live` is current. Its error names both sessions.
pub(in crate::identity) fn refused_kind(stored: &Session, live: &Session) -> SessionErrorKind {
    kind_of_refusal(stored.check_against(Ok(live.clone())), stored, live)
}

/// The kind in `answer`, a refusal of `stored` while `live` is current. Its error names both sessions.
fn kind_of_refusal(answer: Result<(), Error>, stored: &Session, live: &Session) -> SessionErrorKind {
    let e = answer.expect_err("the sessions differ");
    let Error::Session {
        kind,
        detail,
        source: None,
    } = &e
    else {
        panic!("got {e:?}");
    };
    assert!(detail.contains(&format!("{stored:?}")), "the stored one: {detail}");
    assert!(detail.contains(&format!("{live:?}")), "the current one: {detail}");
    *kind
}

#[skuld::test]
fn an_equal_session_is_admitted() {
    assert_eq!(linux_session().admits(&linux_session(), Key::for_test(1)), Ok(()));
}

/// Mutants: `admits` or `check` does not compare a field; a stored session that lacks a field is admitted; a
/// missing boot is `ForeignBootSession`; a missing pid namespace is `ForeignPidNamespace`; the boot is compared
/// before completeness; a mounted boot id counts as the kernel's; only the boot id's text is compared; the pid
/// namespace is compared before the boot; a blank boot id is another boot; of two boot ids, one is taken.
#[skuld::test]
fn a_session_that_differs_in_one_field_or_lacks_it_is_refused_for_that_field() {
    let rows = [
        (but(|s| s.version = 3), SessionErrorKind::UnknownVersion),
        (but(|s| s.version = 5), SessionErrorKind::UnknownVersion),
        (but(|s| s.platform = "macos".into()), SessionErrorKind::ForeignPlatform),
        (
            but(|s| s.platform = "freebsd".into()),
            SessionErrorKind::ForeignPlatform,
        ),
        (
            but(|s| s.boot = Some(OTHER_BOOT_ID.into())),
            SessionErrorKind::ForeignBootSession,
        ),
        (mounted(OTHER_BOOT_ID), SessionErrorKind::IncomparableBootSession),
        // The same text under another source is not the same boot id.
        (mounted(BOOT_ID), SessionErrorKind::IncomparableBootSession),
        (
            Session {
                pid_ns: Some(4_026_532_417),
                ..mounted(OTHER_BOOT_ID)
            },
            SessionErrorKind::IncomparableBootSession,
        ),
        (but(|s| s.boot = None), SessionErrorKind::Incomplete),
        // cosca writes no blank boot id.
        (but(|s| s.boot = Some(String::new())), SessionErrorKind::Incomplete),
        (mounted(""), SessionErrorKind::Incomplete),
        (but(|s| s.boot = Some(" \n".into())), SessionErrorKind::Incomplete),
        // A container's session merged into the host's, of an earlier boot and of this one.
        (
            Session {
                boot: Some(OTHER_BOOT_ID.into()),
                ..mounted(BOOT_ID)
            },
            SessionErrorKind::Incomplete,
        ),
        (
            Session {
                boot: Some(BOOT_ID.into()),
                ..mounted(OTHER_BOOT_ID)
            },
            SessionErrorKind::Incomplete,
        ),
        (
            but(|s| s.pid_ns = Some(4_026_532_417)),
            SessionErrorKind::ForeignPidNamespace,
        ),
        (but(|s| s.pid_ns = None), SessionErrorKind::Incomplete),
        // An incomplete session cannot say that its boot is another.
        (
            but(|s| {
                s.boot = Some(OTHER_BOOT_ID.into());
                s.pid_ns = None;
            }),
            SessionErrorKind::Incomplete,
        ),
    ];
    for (stored, kind) in rows {
        assert_eq!(
            stored.admits(&linux_session(), Key::for_test(1)),
            Err(kind),
            "{stored:?}"
        );
        assert_eq!(refused_kind(&stored, &linux_session()), kind, "{stored:?}");
    }
}

/// A mounted boot id names one start of a container, so two that differ can be of one boot.
///
/// Mutants: only the stored side's source is looked at; every mounted boot id is refused.
#[skuld::test]
fn a_mounted_boot_id_cannot_show_another_boot() {
    let live = mounted(BOOT_ID);
    for stored in [but(|s| s.boot = Some(OTHER_BOOT_ID.into())), mounted(OTHER_BOOT_ID)] {
        assert_eq!(
            stored.admits(&live, Key::for_test(1)),
            Err(SessionErrorKind::IncomparableBootSession),
            "{stored:?}"
        );
    }
    assert_eq!(live.clone().admits(&live, Key::for_test(1)), Ok(()));
}

/// A time namespace shifts only start times, so it is each id's `check` that compares it.
///
/// Mutants: `Session::check` compares the time namespace; a missing time namespace is `Incomplete`.
#[skuld::test]
fn a_session_of_another_time_namespace_passes_check() {
    for stored in [but(|s| s.time_ns = Some(4_026_532_500)), but(|s| s.time_ns = None)] {
        let answer = stored.check_against(Ok(linux_session()));
        assert!(answer.is_ok(), "{stored:?}: got {answer:?}");
    }
}

/// Mutant: a stored session passes while the current one cannot be read.
#[skuld::test]
fn check_returns_why_the_current_session_cannot_be_read() {
    let unreadable = super::unreadable("a file", std::io::ErrorKind::PermissionDenied.into());
    let answer = linux_session().check_against(Err(unreadable));
    assert!(
        matches!(
            &answer,
            Err(Error::Session { kind: SessionErrorKind::Unreadable, detail, source: Some(_) }) if detail.contains("a file")
        ),
        "got {answer:?}"
    );
}

/// Another format may give any other field another meaning, and the platform says which fields there are.
///
/// Mutant: two of the comparisons are swapped.
#[skuld::test]
fn the_comparisons_go_in_order_version_platform_completeness_boot_pid_namespace_time_namespace() {
    let mut stored = Session {
        version: 5,
        platform: "macos".into(),
        boot: None,
        mounted_boot: None,
        pid_ns: None,
        time_ns: None,
    };
    let live = linux_session();
    let key = Key::for_test(1);
    assert_eq!(stored.admits(&live, key), Err(SessionErrorKind::UnknownVersion));
    stored.version = live.version;
    assert_eq!(stored.admits(&live, key), Err(SessionErrorKind::ForeignPlatform));
    stored.platform.clone_from(&live.platform);
    assert_eq!(stored.admits(&live, key), Err(SessionErrorKind::Incomplete));
    stored.mounted_boot = Some(OTHER_BOOT_ID.into());
    stored.pid_ns = Some(4_026_532_417);
    assert_eq!(
        stored.admits(&live, key),
        Err(SessionErrorKind::IncomparableBootSession)
    );
    stored.mounted_boot = None;
    stored.boot = Some(OTHER_BOOT_ID.into());
    assert_eq!(stored.admits(&live, key), Err(SessionErrorKind::ForeignBootSession));
    stored.boot.clone_from(&live.boot);
    assert_eq!(stored.admits(&live, key), Err(SessionErrorKind::ForeignPidNamespace));
    stored.pid_ns = live.pid_ns;
    #[cfg(target_os = "linux")]
    assert_eq!(stored.admits(&live, key), Err(SessionErrorKind::ForeignTimeNamespace));
    stored.time_ns = live.time_ns;
    assert_eq!(stored.admits(&live, key), Ok(()));
}

/// A time namespace shifts the start time that `/proc` shows, and no pidfd's inode.
///
/// Mutants: the time namespace is not compared; it is compared for every kind of key.
#[cfg(target_os = "linux")]
#[skuld::test]
fn another_time_namespace_refuses_the_ids_keyed_by_start_time_only() {
    for stored in [but(|s| s.time_ns = Some(4_026_532_500)), but(|s| s.time_ns = None)] {
        for (key, admitted) in [
            (Key::Ticks(7), Err(SessionErrorKind::ForeignTimeNamespace)),
            (Key::ThreadTicks(7), Err(SessionErrorKind::ForeignTimeNamespace)),
            (Key::Pidfs(7), Ok(())),
        ] {
            assert_eq!(stored.admits(&linux_session(), key), admitted, "{key:?} of {stored:?}");
        }
    }
}

// The current session =====

/// Each value is read a second way, not by the code under test.
///
/// Mutants: a field is left out; the boot id keeps its newline.
#[skuld::test]
fn the_current_session_is_this_hosts() {
    let session = Session::current().expect("this host says which session it is");
    assert_eq!(session.version, 4, "a bump is a decision about the stored format");
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt as _;
        let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").expect("read boot_id");
        let pid_ns = std::fs::metadata("/proc/self/ns/pid").expect("stat ns/pid").ino();
        assert_eq!(session.platform, "linux");
        // Mounted over the kernel's in an LXC or nspawn container.
        assert_eq!(session.boot.or(session.mounted_boot).as_deref(), Some(boot.trim()));
        assert_eq!(session.pid_ns, Some(pid_ns));
        // Absent on a kernel without time namespaces.
        let time_ns = std::fs::metadata("/proc/self/ns/time").ok().map(|file| file.ino());
        assert_eq!(session.time_ns, time_ns);
    }
    #[cfg(target_os = "macos")]
    {
        let mut cmd = std::process::Command::new("/usr/sbin/sysctl");
        cmd.args(["-n", "kern.bootsessionuuid"]);
        let out = crate::test_spawn::output_captured(&mut cmd).expect("run /usr/sbin/sysctl");
        assert!(out.status.success(), "sysctl -n kern.bootsessionuuid: {out:?}");
        let boot = String::from_utf8(out.stdout).expect("the boot session is UTF-8");
        assert_eq!(session.platform, "macos");
        assert_eq!(session.boot, Some(boot.trim().into()));
        assert_eq!(session.pid_ns, None);
    }
    #[cfg(windows)]
    {
        assert_eq!(session.platform, "windows");
        // `KUSER_SHARED_DATA.BootId`: the kernel's own copy, in the page it maps into every process.
        // SAFETY: the page is mapped at this address in every process, readable, and the field is a `u32`.
        let boot = unsafe { std::ptr::read_volatile((0x7FFE_0000_usize + 0x2C4) as *const u32) };
        assert_eq!(session.boot, Some(boot.to_string()));
        assert_eq!(session.pid_ns, None);
    }
}

/// Mutants: `check` always refuses; the pid namespace is required on every platform.
#[skuld::test]
fn the_current_session_passes_its_own_check() {
    let session = Session::current().expect("this session");
    session.check().expect("it was just read here");
}

/// The public `check` compares with the session this process runs in.
///
/// Mutants: `check` always returns `Ok`; it compares the session with itself.
#[skuld::test]
fn check_refuses_a_session_that_is_not_the_current_one() {
    let live = Session::current().expect("this session");
    // Not the boot: a container's own boot id gives another kind.
    let stored = Session {
        platform: "another platform".into(),
        ..live.clone()
    };
    assert_eq!(
        kind_of_refusal(stored.check(), &stored, &live),
        SessionErrorKind::ForeignPlatform
    );
}

#[skuld::test]
fn two_reads_of_the_current_session_are_equal() {
    assert_eq!(
        Session::current().expect("read"),
        Session::current().expect("read again")
    );
}

/// A session that could not be read says which file and why. A blank boot id is one too, and one that changes at each
/// read.
///
/// Mutants: a blank boot id is kept; the file is read once; the cause is dropped.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_session_with_an_unreadable_file_names_the_file_and_the_cause() {
    use crate::identity::backend::{session_at, BOOT_ID_PATH, PID_NS_PATH, TIME_NS_PATH};
    use std::io::ErrorKind;
    use std::path::Path;

    let dir = tempfile::tempdir().expect("tempdir");
    let blank = dir.path().join("blank");
    std::fs::write(&blank, "\n").expect("write");
    let missing = dir.path().join("missing");
    let below_a_file = blank.join("time");
    // Another id at each read, as when it is mounted over `boot_id`.
    let changing = Path::new("/proc/sys/kernel/random/uuid").to_path_buf();
    let (boot_id, pid_ns) = (Path::new(BOOT_ID_PATH), Path::new(PID_NS_PATH));
    let time_ns = Path::new(TIME_NS_PATH);
    let rows = [
        (session_at(&missing, pid_ns, time_ns), &missing, ErrorKind::NotFound),
        (session_at(&blank, pid_ns, time_ns), &blank, ErrorKind::InvalidData),
        (
            session_at(&changing, pid_ns, time_ns),
            &changing,
            ErrorKind::InvalidData,
        ),
        (session_at(boot_id, &missing, time_ns), &missing, ErrorKind::NotFound),
        (
            session_at(boot_id, pid_ns, &below_a_file),
            &below_a_file,
            ErrorKind::NotADirectory,
        ),
    ];
    for (session, path, cause) in rows {
        let Err(Error::Session { kind, detail, source }) = &session else {
            panic!("{path:?}: got {session:?}");
        };
        assert_eq!(*kind, SessionErrorKind::Unreadable);
        assert!(detail.contains(path.to_str().expect("UTF-8")), "{detail}");
        assert!(
            matches!(source.as_deref(), Some(Error::Io(e)) if e.kind() == cause),
            "{path:?}: got {source:?}"
        );
    }
}

/// Only a file on procfs is the kernel's own. A file mounted over it is on the filesystem it came from.
///
/// Mutants: every boot id is the kernel's; none is; `/proc` is asked, not the opened file; a refused `fstatfs` is
/// taken for the kernel's.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_boot_id_is_the_kernels_only_on_procfs() {
    use crate::identity::backend::{session_at, PID_NS_PATH, TIME_NS_PATH};
    use std::path::Path;

    let read = |boot_id: &Path| session_at(boot_id, PID_NS_PATH.as_ref(), TIME_NS_PATH.as_ref());
    let dir = tempfile::tempdir().expect("tempdir");
    let file = dir.path().join("boot_id");
    std::fs::write(&file, format!("{BOOT_ID}\n")).expect("write");
    let mounted = read(&file).expect("a session");
    assert_eq!((mounted.boot, mounted.mounted_boot), (None, Some(BOOT_ID.into())));
    // Any file of procfs shows it; `boot_id` itself is a mounted one in LXC.
    let procfs = read("/proc/sys/kernel/ostype".as_ref()).expect("a session");
    assert!(procfs.boot.is_some() && procfs.mounted_boot.is_none(), "got {procfs:?}");

    let refused = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                crate::test_seccomp::deny_fstatfs_on_this_thread(libc::EPERM);
                read(&file)
            })
            .join()
            .expect("the filtered thread")
    });
    let Err(Error::Session { kind, detail, source }) = &refused else {
        panic!("got {refused:?}");
    };
    assert_eq!(*kind, SessionErrorKind::Unreadable);
    assert!(detail.contains(file.to_str().expect("UTF-8")), "{detail}");
    assert!(
        matches!(source.as_deref(), Some(Error::Io(e)) if e.raw_os_error() == Some(libc::EPERM)),
        "got {source:?}"
    );
}

/// A kernel without time namespaces has no such file, and every clock is the same.
///
/// Mutant: the missing file is an error.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_session_without_a_time_namespace_file_has_none() {
    use crate::identity::backend::{session_at, BOOT_ID_PATH, PID_NS_PATH};
    let dir = tempfile::tempdir().expect("tempdir");
    let session = session_at(BOOT_ID_PATH.as_ref(), PID_NS_PATH.as_ref(), &dir.path().join("time"));
    assert_eq!(session.expect("a session").time_ns, None);
}

/// The session of the process that started the fixture: its boot id and the two namespaces, by spaces.
#[cfg(target_os = "linux")]
const OUTER_SESSION: &str = "COSCA_TESTCFG_OUTER_SESSION";

/// A process in a new time namespace has the boot and the pid namespace of its parent, so only the time
/// namespace tells its session apart, and only for ids keyed by start time. The parent, which unshared the
/// namespace for its children, stays in its own.
///
/// Mutants: the session reads `ns/time_for_children`; `Session::check` compares the time namespace.
#[cfg(target_os = "linux")]
#[skuld::test]
fn namespaces_a_child_in_a_new_time_namespace_has_another_session(#[fixture(namespaces)] _group: &Group) {
    crate::test_child::namespaces::run(crate::test_child::fixture_path!(fixture_new_time_ns_outer));
}

#[cfg(target_os = "linux")]
#[skuld::test]
fn fixture_new_time_ns_outer() {
    use std::os::unix::fs::MetadataExt as _;
    if !crate::test_child::namespaces::is_child() {
        return;
    }
    let before = Session::current().expect("this session");
    crate::test_child::namespaces::enter_new_time_ns_for_children();
    let inode = |path| std::fs::metadata(path).expect("stat a namespace").ino();
    assert_ne!(
        inode("/proc/thread-self/ns/time"),
        inode("/proc/thread-self/ns/time_for_children"),
        "precondition: the children's namespace is a new one"
    );
    // The unshare was this thread's, and it moved its children only.
    assert_eq!(Session::current().expect("this session"), before);

    let inner = crate::test_child::fixture_path!(fixture_new_time_ns_inner);
    let mut cmd = crate::test_child::fixture_command(inner);
    let boot = before.boot.or(before.mounted_boot).unwrap();
    let (pid_ns, time_ns) = (before.pid_ns.unwrap(), before.time_ns.unwrap());
    cmd.env(OUTER_SESSION, format!("{boot} {pid_ns} {time_ns}"));
    crate::test_child::run_fixture_command(inner, cmd);
}

#[cfg(target_os = "linux")]
#[skuld::test]
fn fixture_new_time_ns_inner() {
    if !crate::test_child::namespaces::is_child() {
        return;
    }
    let outer = std::env::var(OUTER_SESSION).expect("the outer fixture's session");
    let [boot, pid_ns, time_ns] = outer.split(' ').collect::<Vec<_>>()[..] else {
        panic!("got {outer:?}");
    };
    let live = Session::current().expect("this session");
    assert_eq!(
        live.boot.as_ref().or(live.mounted_boot.as_ref()).map(String::as_str),
        Some(boot)
    );
    let outer = Session {
        pid_ns: Some(pid_ns.parse().expect("an inode")),
        time_ns: Some(time_ns.parse().expect("an inode")),
        ..live.clone()
    };
    assert_eq!(live.pid_ns, outer.pid_ns);
    assert_ne!(live.time_ns, outer.time_ns);
    outer.check().expect("a time namespace is for an id's check to refuse");
    assert_eq!(
        outer.admits(&live, Key::Ticks(7)),
        Err(SessionErrorKind::ForeignTimeNamespace)
    );
    assert_eq!(outer.admits(&live, Key::Pidfs(7)), Ok(()));
}
