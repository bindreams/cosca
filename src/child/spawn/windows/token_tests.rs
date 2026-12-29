//! Children started with a token of the command's: a copy of this process's own without its privileges, which
//! needs no account and no privilege. The refusal with `elevate()` is in `elevation/windows_tests.rs`.

use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};

use windows::Win32::Foundation::{SetHandleInformation, ERROR_INVALID_HANDLE, HANDLE, HANDLE_FLAG_INHERIT};

use crate::stdio::Stdio;
use crate::test_child::pseudoconsole::{mark, prepare, start, Pseudoconsole, Questions, Report};
use crate::test_child::token::{own_privileges, without_privileges};
use crate::test_child::{command, expect_io, mark_with, Console, IDENTITY_READ};
use crate::test_own_process::{own_process, test_path};

/// What a child with [`without_privileges`] reports: `SeChangeNotifyPrivilege` alone.
const NO_PRIVILEGES: &str = "23";

/// A command that starts a reporting child with [`without_privileges`], and where the child reports to.
fn unprivileged(questions: &Questions) -> (crate::Command, TcpListener) {
    assert_ne!(
        own_privileges(),
        NO_PRIVILEGES,
        "this process's own token must differ from the copy"
    );
    let mut cmd = command(Console::Hidden);
    let listener = prepare(&mut cmd, questions);
    cmd.token(without_privileges());
    (cmd, listener)
}

/// Spawns `cmd` with an empty stdin, and answers the privileges its child reports.
fn spawned_privileges(cmd: &mut crate::Command, listener: &TcpListener) -> String {
    let child = cmd.stdin(Stdio::null()).expect("null stdin").spawn().expect("spawn");
    reported_privileges(child, listener)
}

/// The privileges `child`, started with an empty stdin, reports; then lets it end.
fn reported_privileges(child: crate::Child, listener: &TcpListener) -> String {
    let report = Report::of(listener, child.id().expect(IDENTITY_READ));
    // Before the wait for the line, which a child on another stdin would not end.
    assert!(report.streams.starts_with("other "), "stdin: {}", report.streams);
    let privileges = report.privileges.clone();
    assert_eq!(report.release(), "read \n");
    assert!(child.wait().expect("reap").success());
    privileges
}

/// Mutant: the token is stored, and `CreateProcessW` still makes the child.
#[skuld::test]
fn a_child_starts_with_the_commands_token() {
    let (mut cmd, listener) = unprivileged(&Questions::default());
    assert_eq!(spawned_privileges(&mut cmd, &listener), NO_PRIVILEGES);
}

/// Mutant: the first spawn takes the token out of the command.
#[skuld::test]
fn every_spawn_of_a_command_starts_with_its_token() {
    let (mut cmd, listener) = unprivileged(&Questions::default());
    for spawn in ["first", "second"] {
        assert_eq!(spawned_privileges(&mut cmd, &listener), NO_PRIVILEGES, "{spawn}");
    }
}

/// Mutant: the suspended create makes the child without the token.
#[skuld::test]
fn a_suspended_child_with_a_token_has_it_after_resume() {
    let (mut cmd, listener) = unprivileged(&Questions::default());
    cmd.stdin(Stdio::null()).expect("null stdin");
    let child = cmd
        .spawn_suspended()
        .expect("spawn suspended")
        .resume()
        .expect("resume");
    assert_eq!(reported_privileges(child, &listener), NO_PRIVILEGES);
}

/// The child is in the job, its three streams are the command's pipes, and it gets no inheritable handle that the
/// command did not name.
///
/// Mutant: the call with a token leaves the attribute list out.
#[skuld::test]
fn a_contained_child_with_a_token_is_in_the_job_and_answers_on_its_pipes() {
    // Alone: a spawn of another thread could inherit the stray handle.
    let Some(_done) = own_process(
        test_path!(a_contained_child_with_a_token_is_in_the_job_and_answers_on_its_pipes),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let stray = tempfile::Builder::new()
        .prefix("cosca-stray-")
        .tempfile()
        .expect("tempfile");
    // SAFETY: a live handle this test owns.
    unsafe {
        SetHandleInformation(
            HANDLE(stray.as_file().as_raw_handle()),
            HANDLE_FLAG_INHERIT.0,
            HANDLE_FLAG_INHERIT,
        )
    }
    .expect("make the stray handle inheritable");
    let (mut cmd, listener) = unprivileged(&Questions {
        read_fd3: false,
        stray: Some(stray.as_file().as_raw_handle()),
    });
    cmd.contain();
    cmd.stdin(Stdio::pipe()).expect("pipe stdin");
    cmd.stdout(Stdio::pipe()).expect("pipe stdout");
    cmd.stderr(Stdio::pipe()).expect("pipe stderr");

    let mut child = cmd.spawn().expect("spawn");
    let mut report = Report::of(&listener, child.id().expect(IDENTITY_READ));
    assert_eq!(report.privileges, NO_PRIVILEGES);
    assert_eq!(report.streams, "other other other");
    assert!(child.test_job_handle_contains_self(), "the child is not in its job");
    assert!(!report.stray.contains("cosca-stray-"), "{}", report.stray);

    let mut stdin = child.stdin().expect("the piped stdin");
    stdin.write_all(b"typed\n").expect("write to the child");
    assert_eq!(report.next(), "read typed");
    assert_eq!(report.release(), "");
    let (mut out, mut err) = (String::new(), String::new());
    let mut stdout = child.stdout().expect("the piped stdout");
    stdout.read_to_string(&mut out).expect("read stdout");
    let mut stderr = child.stderr().expect("the piped stderr");
    stderr.read_to_string(&mut err).expect("read stderr");
    assert!(out.contains(&mark(child.pid())), "{out:?}");
    assert!(err.contains(&mark(child.pid())), "{err:?}");
    assert!(child.wait().expect("reap").success());
}

/// Mutant: the call with a token leaves the pseudoconsole attribute out.
#[skuld::test]
fn a_child_with_a_token_is_on_the_pseudoconsole() {
    let mut console = Pseudoconsole::open();
    let (child, mut report) = start(&console, &Questions::default(), |cmd| {
        cmd.contain().token(without_privileges());
    });
    assert_eq!(report.privileges, NO_PRIVILEGES);
    assert_eq!(report.streams, "console console console");
    console.wait_for_output(&mark(child.pid()));
    console.type_in("typed\r");
    assert_eq!(report.next(), "read typed");
    assert_eq!(report.release(), "");
    assert!(child.wait().expect("reap").success());
}

/// A handle that is no token is Windows' refusal, by its Win32 code, and no child starts without the token.
///
/// Mutant: a refused token call is followed by `CreateProcessW`.
#[skuld::test]
fn a_refused_token_fails_the_spawn() {
    let (mut cmd, _listener) = unprivileged(&Questions::default());
    cmd.stdin(Stdio::null()).expect("null stdin");
    cmd.token(tempfile::tempfile().expect("tempfile"));
    let refused = cmd.spawn();
    let Err(crate::error::Error::Io(e)) = &refused else {
        panic!("a file as the token: {refused:?}");
    };
    assert_eq!(e.raw_os_error(), Some(ERROR_INVALID_HANDLE.0 as i32), "{e:?}");
}

/// `CreateProcessAsUserW` takes a null token for none, and would start the program with this process's own. So a
/// null token is refused, and no program runs.
///
/// Mutant: the refusal removed.
#[skuld::test]
fn a_null_token_fails_the_spawn_before_the_program_runs() {
    let dir = tempfile::tempdir().expect("tempdir");
    let marker = dir.path().join("ran");
    let mut cmd = command(Console::Hidden);
    mark_with(&mut cmd, &marker);
    // SAFETY: a null handle, which an `OwnedHandle` may hold: it owns nothing, and closing it does nothing.
    cmd.token(unsafe { OwnedHandle::from_raw_handle(std::ptr::null_mut()) });
    for suspended in [false, true] {
        let spawned = if suspended {
            cmd.spawn_suspended().and_then(|held| held.resume())
        } else {
            cmd.spawn()
        };
        // Waits for a child that did start, so that the marker says whether its program ran.
        let spawned = spawned.map(|child| child.wait().expect("reap"));
        let what = if suspended { "spawn_suspended" } else { "spawn" };
        assert!(!marker.exists(), "{what}: the program ran: {spawned:?}");
        let refused = spawned.expect_err(what);
        let e = expect_io(&refused, std::io::ErrorKind::InvalidInput, what);
        assert!(e.to_string().contains("token's handle is null"), "{what}: {e}");
    }
}

/// Mutant: the async setter does not pass the token on.
#[cfg(feature = "tokio")]
#[skuld::test]
async fn an_async_child_starts_with_the_commands_token() {
    let mut cmd = crate::test_child::tokio_command(Console::Hidden);
    let listener = prepare(cmd.as_sync_mut(), &Questions::default());
    cmd.token(without_privileges());
    cmd.stdin(Stdio::null()).expect("null stdin");
    let mut child = cmd.spawn().await.expect("spawn");
    let report = Report::of(&listener, child.id().expect(IDENTITY_READ));
    assert_eq!(report.privileges, NO_PRIVILEGES);
    assert!(report.streams.starts_with("other "), "stdin: {}", report.streams);
    assert_eq!(report.release(), "read \n");
    assert!(child.wait().await.expect("reap").success());
}
