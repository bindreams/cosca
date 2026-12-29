//! Each async `get_*` answers what the async setter recorded. Mutant in each: a getter does not answer from
//! the wrapped command.

use std::ffi::{OsStr, OsString};
use std::path::Path;

use crate::command::{Arguments, ExecutableSpec};
use crate::containment::Nesting;
use crate::elevation::{Auth, AuthKind, Backend, EnvSanitizer};
use crate::lookup::ErrorPolicy;
use crate::stdio::{Stdio, StdioKind};
use crate::test_child::Console;
use crate::tokio::Command;
use crate::Fd;

/// A command with nothing configured: [`Console::Asked`] adds no `no_window()`.
fn unconfigured() -> Command {
    crate::test_child::tokio_command(Console::Asked)
}

#[skuld::test]
fn program_getters_answer_what_was_set() {
    let mut cmd = unconfigured();
    assert_eq!(cmd.get_arguments(), &Arguments::Empty);
    assert_eq!(cmd.get_executable(), None);
    cmd.args(["a", "b"]).executable("searched");
    assert_eq!(cmd.get_arguments(), &Arguments::Argv(vec!["a".into(), "b".into()]));
    assert_eq!(cmd.get_executable(), Some(&ExecutableSpec::Search("searched".into())));
    cmd.commandline("c d").raw_executable("exact");
    assert_eq!(cmd.get_arguments(), &Arguments::CommandLine(OsString::from("c d")));
    assert_eq!(cmd.get_executable(), Some(&ExecutableSpec::Exact("exact".into())));
}

/// Mutant also: a getter answers another stream.
#[skuld::test]
fn stdio_getters_answer_what_was_set() {
    let mut cmd = unconfigured();
    cmd.stdin(Stdio::null()).unwrap();
    cmd.stdout(Stdio::pipe()).unwrap();
    cmd.stderr(Stdio::inherit()).unwrap();
    cmd.fd(3, Stdio::pipe_in()).unwrap();
    assert_eq!(cmd.get_stdin(), Some(StdioKind::Null));
    assert_eq!(cmd.get_stdout(), Some(StdioKind::PipeOut));
    assert_eq!(cmd.get_stderr(), Some(StdioKind::Inherit));
    assert_eq!(cmd.get_fds().last(), Some((Fd::from(3), StdioKind::PipeIn)));
}

#[skuld::test]
fn setting_getters_answer_what_was_set() {
    let mut cmd = unconfigured();
    assert!(!cmd.get_close_fds());
    assert!(cmd.get_kill_on_drop());
    assert!(!cmd.get_no_window());
    assert_eq!(cmd.get_envs().count(), 0);
    cmd.env("A", "1").env_remove("B");
    let envs: Vec<_> = cmd.get_envs().collect();
    let want = [(OsStr::new("A"), Some(OsStr::new("1"))), (OsStr::new("B"), None)];
    assert_eq!(envs, want);
    assert!(!cmd.get_env_clear());
    cmd.env_clear();
    assert!(cmd.get_env_clear());
    cmd.current_dir("dir")
        .close_fds()
        .kill_on_drop(false)
        .on_lookup_error(ErrorPolicy::PASS_OVER_ANY)
        .nesting(Nesting::Opaque)
        .no_window();
    assert_eq!(cmd.get_current_dir(), Some(Path::new("dir")));
    assert!(cmd.get_close_fds());
    assert!(!cmd.get_kill_on_drop());
    assert_eq!(cmd.get_on_lookup_error(), &ErrorPolicy::PASS_OVER_ANY);
    assert_eq!(cmd.get_nesting(), Nesting::Opaque);
    assert!(cmd.get_no_window());
}

#[cfg(windows)]
#[skuld::test]
fn windows_getters_answer_what_was_set() {
    use crate::CtrlProxy;
    use std::os::windows::io::{AsRawHandle as _, OwnedHandle};
    let mut cmd = unconfigured();
    assert!(!cmd.get_detached());
    assert!(!cmd.get_new_console());
    assert!(!cmd.get_breakaway_from_job());
    assert_eq!(cmd.get_pseudoconsole(), None);
    let console: crate::RawPseudoConsole = std::ptr::without_provenance_mut(0x1129);
    // SAFETY: the command is never spawned.
    unsafe { cmd.pseudoconsole(console) };
    assert_eq!(cmd.get_pseudoconsole(), Some(console));
    assert!(cmd.get_token().is_none());
    // Any handle: the command is never spawned.
    let handle = OwnedHandle::from(tempfile::tempfile().expect("tempfile"));
    let raw = handle.as_raw_handle();
    cmd.token(handle);
    assert_eq!(cmd.get_token().map(|token| token.as_raw_handle()), Some(raw));
    cmd.detached()
        .new_console()
        .breakaway_from_job()
        .new_process_group(false)
        .creation_flags(0x0000_0040)
        .ctrl_proxy(CtrlProxy::Executable("proxy.exe".into()));
    assert!(cmd.get_detached());
    assert!(cmd.get_new_console());
    assert!(cmd.get_breakaway_from_job());
    assert_eq!(cmd.get_new_process_group(), Some(false));
    assert_eq!(cmd.get_creation_flags(), 0x0000_0040);
    assert_eq!(cmd.get_ctrl_proxy(), &CtrlProxy::Executable("proxy.exe".into()));
}

#[skuld::test]
fn elevation_getters_answer_what_was_set() {
    let mut cmd = unconfigured();
    assert!(!cmd.get_elevate());
    cmd.elevation_backend(Backend::Sudo)
        .elevation_auth(Auth::NonInteractive)
        .sanitize_env(EnvSanitizer::none());
    assert!(cmd.get_elevate());
    assert_eq!(cmd.get_elevation_backend(), Backend::Sudo);
    assert_eq!(cmd.get_elevation_auth(), AuthKind::NonInteractive);
    assert!(
        cmd.get_sanitize_env().keeps(OsStr::new("LD_PRELOAD"), OsStr::new("x")),
        "`none` keeps what the default would drop"
    );
}
