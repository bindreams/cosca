//! What the two exits of a stored id answer.

use super::UncheckedProcessId;
use crate::error::{Error, SessionErrorKind};
use crate::identity::{Existence, Key, Liveness, ProcessId, Session};
#[cfg(target_os = "linux")]
use crate::test_groups::{namespaces, Group};

fn stored(id: ProcessId) -> UncheckedProcessId {
    UncheckedProcessId::new(id.pid(), id.key()).expect("a live process has a pid")
}

/// Mutant: `check` always refuses.
#[skuld::test]
fn an_id_of_this_session_comes_back_through_both_exits_as_a_working_id() {
    let me = ProcessId::current();
    let session = Session::current().expect("this session");
    let checked = stored(me).check(&session).expect("written in this session");
    assert_eq!(checked, me);
    assert_eq!(stored(me).assume_current_session(), me);
    assert_eq!(checked.exists(), Existence::Present);
    assert_eq!(checked.is_alive(), Liveness::Alive);
}

/// Mutant: `check` refuses an id whose process has exited.
#[skuld::test]
fn check_says_nothing_about_whether_the_process_still_runs() {
    let mut child = crate::test_child::spawn_a_process_that_exits();
    let id = ProcessId::of(child.id())
        .found()
        .expect("a just-spawned child resolves");
    let session = Session::current().expect("this session");
    child.wait().expect("wait");
    let checked = stored(id).check(&session).expect("the session is the same");
    assert_eq!(checked, id);
    // Not `exists`: on Windows the handle `child` holds keeps the process object.
    assert_eq!(checked.is_alive(), Liveness::Dead);
}

/// Mutants: `check` does not compare the sessions; the error names one session only.
#[skuld::test]
fn an_id_of_another_session_is_refused_with_both_sessions_in_the_error() {
    let live = Session::current().expect("this session");
    let mut other = live.clone();
    // Not the boot: a container's own boot id gives another kind.
    other.platform = "another platform".into();
    let e = stored(ProcessId::current())
        .check(&other)
        .expect_err("another platform's id");
    let Error::Session { kind, detail, source } = &e else {
        panic!("got {e:?}");
    };
    assert_eq!(*kind, SessionErrorKind::ForeignPlatform);
    assert!(source.is_none(), "{source:?}");
    assert!(detail.contains(&format!("{other:?}")), "the stored one: {detail}");
    assert!(detail.contains(&format!("{live:?}")), "the current one: {detail}");
    assert!(detail.contains(&std::process::id().to_string()), "the pid: {detail}");
}

/// Mutant: `check` compares the sessions without asking which kind of key the id has.
#[cfg(target_os = "linux")]
#[skuld::test]
fn an_id_keyed_by_start_time_is_refused_in_another_time_namespace_and_a_pidfs_id_is_not() {
    let live = Session::current().expect("this session");
    let mut other = live.clone();
    other.time_ns = Some(live.time_ns.unwrap_or(0) + 1);
    let answer = |key| {
        UncheckedProcessId::new(4242, key)
            .expect("a pid")
            .check_against(&other, Ok(live.clone()))
    };
    for key in [Key::Ticks(7), Key::ThreadTicks(7)] {
        let refused = answer(key);
        assert!(
            matches!(
                &refused,
                Err(Error::Session {
                    kind: SessionErrorKind::ForeignTimeNamespace,
                    ..
                })
            ),
            "{key:?}: got {refused:?}"
        );
    }
    assert_eq!(answer(Key::Pidfs(7)).expect("not keyed by a clock").pid(), 4242);
}

/// Mutant: an id is admitted when the current session cannot be read.
#[skuld::test]
fn check_returns_the_error_of_a_current_session_that_cannot_be_read() {
    let session = Session::current().expect("this session");
    let unreadable = crate::identity::session::unreadable("a file", std::io::ErrorKind::PermissionDenied.into());
    let answer = stored(ProcessId::current()).check_against(&session, Err(unreadable));
    assert!(
        matches!(
            &answer,
            Err(Error::Session { kind: SessionErrorKind::Unreadable, detail, source: Some(_) }) if detail.contains("a file")
        ),
        "got {answer:?}"
    );
}

/// Pid 0 is a process an id can name on macOS only, where it is `kernel_task`. Above `i32::MAX` a pid turns
/// negative in a Unix C call.
///
/// Mutants: the pid is not checked; 0 is admitted on Linux or Windows; 0 is refused on macOS.
#[skuld::test]
fn a_pid_this_platform_cannot_hold_makes_no_id() {
    let key = Key::for_test(7);
    assert_eq!(UncheckedProcessId::new(0, key).is_ok(), cfg!(target_os = "macos"));
    assert!(UncheckedProcessId::new(1, key).is_ok());
    // A Windows pid is a whole `DWORD`.
    for above in [i32::MAX as u32 + 1, u32::MAX] {
        assert_eq!(UncheckedProcessId::new(above, key).is_ok(), cfg!(windows), "{above}");
    }
}

/// Neither the session nor either exit opens a pidfd, so a process that `pidfd_open` is refused to can store
/// and read back ids.
///
/// Mutant: the session reads this process's own pidfd.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_session_is_read_and_an_id_checked_where_pidfd_open_is_refused() {
    let me = ProcessId::current();
    let checked = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                crate::test_seccomp::deny_pidfd_open_on_this_thread(libc::EPERM);
                Session::current().and_then(|session| stored(me).check(&session))
            })
            .join()
            .expect("the filtered thread")
    });
    assert!(matches!(checked, Ok(id) if id == me), "got {checked:?}");
}

/// With no `/proc` the session cannot be read: `check` says so, and `assume_current_session`, which reads
/// nothing, answers.
///
/// Mutant: `assume_current_session` calls `check`.
#[cfg(target_os = "linux")]
#[skuld::test]
fn namespaces_without_proc_assume_current_session_answers_and_check_does_not(#[fixture(namespaces)] _group: &Group) {
    crate::test_child::namespaces::run(crate::test_child::fixture_path!(fixture_no_proc));
}

#[cfg(target_os = "linux")]
#[skuld::test]
fn fixture_no_proc() {
    use crate::test_child::namespaces as ns;
    if !ns::is_child() {
        return;
    }
    let me = ProcessId::current();
    let session = Session::current().expect("this session");
    ns::enter_private_mount_ns();
    ns::mount_tmpfs(std::path::Path::new("/proc"));
    let checked = stored(me).check(&session);
    assert!(
        matches!(
            &checked,
            Err(Error::Session {
                kind: SessionErrorKind::Unreadable,
                ..
            })
        ),
        "got {checked:?}"
    );
    assert_eq!(stored(me).assume_current_session(), me);
}
