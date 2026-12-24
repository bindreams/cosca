//! Which stored sessions the current one admits, and what the current one is read from.

use super::{Session, SESSION_VERSION};
use crate::error::SessionErrorKind;

/// A Linux session, each field of its own.
pub(in crate::identity) fn linux_session() -> Session {
    Session {
        version: SESSION_VERSION,
        platform: "linux".into(),
        boot: Some("36c39237-f06e-4e88-a74d-ea99d42b817c".into()),
        pid_ns: Some(4_026_531_836),
    }
}

/// [`linux_session`] with one field changed.
fn but(change: impl FnOnce(&mut Session)) -> Session {
    let mut session = linux_session();
    change(&mut session);
    session
}

#[skuld::test]
fn an_equal_session_is_admitted() {
    assert_eq!(linux_session().admits(&linux_session()), Ok(()));
}

/// Mutants: a field is not compared; a stored session that lacks a field is admitted.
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
            but(|s| s.boot = Some("00000000-0000-0000-0000-000000000000".into())),
            SessionErrorKind::ForeignBootSession,
        ),
        (but(|s| s.boot = None), SessionErrorKind::ForeignBootSession),
        (
            but(|s| s.pid_ns = Some(4_026_532_417)),
            SessionErrorKind::ForeignPidNamespace,
        ),
        (but(|s| s.pid_ns = None), SessionErrorKind::ForeignPidNamespace),
    ];
    for (stored, kind) in rows {
        assert_eq!(stored.admits(&linux_session()), Err(kind), "{stored:?}");
    }
}

/// Another format may give any other field another meaning, and the platform says which fields there are.
///
/// Mutant: two of the comparisons are swapped.
#[skuld::test]
fn the_fields_are_compared_in_order_version_platform_boot_pid_namespace() {
    let mut stored = Session {
        version: 5,
        platform: "macos".into(),
        boot: None,
        pid_ns: None,
    };
    let live = linux_session();
    assert_eq!(stored.admits(&live), Err(SessionErrorKind::UnknownVersion));
    stored.version = live.version;
    assert_eq!(stored.admits(&live), Err(SessionErrorKind::ForeignPlatform));
    stored.platform.clone_from(&live.platform);
    assert_eq!(stored.admits(&live), Err(SessionErrorKind::ForeignBootSession));
    stored.boot.clone_from(&live.boot);
    assert_eq!(stored.admits(&live), Err(SessionErrorKind::ForeignPidNamespace));
    stored.pid_ns = live.pid_ns;
    assert_eq!(stored.admits(&live), Ok(()));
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
        assert_eq!(session.boot.as_deref(), Some(boot.trim()));
        assert_eq!(session.pid_ns, Some(pid_ns));
    }
    #[cfg(target_os = "macos")]
    {
        let mut cmd = std::process::Command::new("/usr/sbin/sysctl");
        cmd.args(["-n", "kern.bootsessionuuid"]);
        let out = crate::test_spawn::output_captured(&mut cmd).expect("run /usr/sbin/sysctl");
        assert!(out.status.success(), "sysctl -n kern.bootsessionuuid: {out:?}");
        let boot = String::from_utf8(out.stdout).expect("the boot session is UTF-8");
        assert_eq!(session.platform, "macos");
        assert_eq!(session.boot.as_deref(), Some(boot.trim()));
        assert_eq!(session.pid_ns, None);
    }
    #[cfg(windows)]
    {
        assert_eq!(session.platform, "windows");
        assert_eq!(session.boot, None);
        assert_eq!(session.pid_ns, None);
    }
}

#[skuld::test]
fn two_reads_of_the_current_session_are_equal() {
    assert_eq!(
        Session::current().expect("read"),
        Session::current().expect("read again")
    );
}

/// A session that could not be read says which file and why. A blank boot id is one too: a container runtime
/// that binds `/dev/null` over the file makes the read succeed, and an empty id would equal that of the next boot.
///
/// Mutants: a blank boot id is kept; the cause is dropped.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_session_with_an_unreadable_file_names_the_file_and_the_cause() {
    use crate::error::Error;
    use crate::identity::backend::{session_at, BOOT_ID_PATH, PID_NS_PATH};
    use std::io::ErrorKind;
    use std::path::Path;

    let dir = tempfile::tempdir().expect("tempdir");
    let blank = dir.path().join("blank");
    std::fs::write(&blank, "\n").expect("write");
    let missing = dir.path().join("missing");
    let (boot_id, pid_ns) = (Path::new(BOOT_ID_PATH), Path::new(PID_NS_PATH));
    let rows = [
        (session_at(&missing, pid_ns), &missing, ErrorKind::NotFound),
        (session_at(&blank, pid_ns), &blank, ErrorKind::InvalidData),
        (session_at(boot_id, &missing), &missing, ErrorKind::NotFound),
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
