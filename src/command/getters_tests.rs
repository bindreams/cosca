use std::ffi::{OsStr, OsString};
use std::path::Path;

use crate::command::{Arguments, ExecutableSpec};
use crate::containment::Nesting;
use crate::elevation::{Auth, AuthKind, Backend, EnvSanitizer};
use crate::lookup::ErrorPolicy;
use crate::stdio::{Stdio, StdioKind};
use crate::test_child::Console;
use crate::{Command, Fd, Secret};

/// A command with nothing configured: [`Console::Asked`] adds no `no_window()`.
fn unconfigured() -> Command {
    crate::test_child::command(Console::Asked)
}

fn words<const N: usize>(words: [&str; N]) -> Vec<OsString> {
    words.map(OsString::from).into()
}

/// Mutants: a removal is left out; what came before `env_clear` is listed; the calls are listed last first;
/// `get_env_clear` looks at the last call only.
#[skuld::test]
fn get_envs_lists_the_calls_since_the_last_clear() {
    let listed = |cmd: &Command| -> Vec<(String, Option<String>)> {
        let text = |s: &OsStr| s.to_str().unwrap().to_owned();
        cmd.get_envs()
            .map(|(name, value)| (text(name), value.map(text)))
            .collect()
    };
    let item = |name: &str, value: Option<&str>| (name.to_owned(), value.map(str::to_owned));
    let mut cmd = unconfigured();
    assert_eq!(listed(&cmd), []);
    cmd.env("Z", "1").envs([("A", "2"), ("Z", "3")]).env_remove("GONE");
    let calls = [
        item("Z", Some("1")),
        item("A", Some("2")),
        item("Z", Some("3")),
        item("GONE", None),
    ];
    assert_eq!(listed(&cmd), calls);
    assert!(!cmd.get_env_clear());
    cmd.env_clear();
    assert_eq!(listed(&cmd), []);
    assert!(cmd.get_env_clear());
    cmd.env_remove("B").env("B", "4");
    assert_eq!(listed(&cmd), [item("B", None), item("B", Some("4"))]);
    assert!(cmd.get_env_clear(), "a later call keeps the clear");
}

/// Mutant: the getter answers what an earlier setter recorded, or leaves `argv[0]` out.
#[skuld::test]
fn get_arguments_answers_the_setter_called_last() {
    let mut cmd = unconfigured();
    assert_eq!(cmd.get_arguments(), &Arguments::Empty);
    cmd.args(["git", "status"]).arg("--short");
    assert_eq!(
        cmd.get_arguments(),
        &Arguments::Argv(words(["git", "status", "--short"]))
    );
    cmd.commandline(r#"git "status""#);
    assert_eq!(cmd.get_arguments(), &Arguments::CommandLine(r#"git "status""#.into()));
    cmd.arg("b");
    assert_eq!(cmd.get_arguments(), &Arguments::Argv(words(["b"])));
}

/// Mutant: an empty argv reads as no arguments.
#[skuld::test]
fn get_arguments_tells_an_empty_argv_from_none() {
    let mut cmd = unconfigured();
    cmd.args(std::iter::empty::<OsString>());
    assert_eq!(cmd.get_arguments(), &Arguments::Argv(Vec::new()));
}

/// Mutant: the getter answers what an earlier setter recorded.
#[skuld::test]
fn get_executable_answers_the_setter_called_last() {
    let mut cmd = unconfigured();
    assert_eq!(cmd.get_executable(), None);
    cmd.executable("searched");
    assert_eq!(cmd.get_executable(), Some(&ExecutableSpec::Search("searched".into())));
    cmd.raw_executable("exact");
    assert_eq!(cmd.get_executable(), Some(&ExecutableSpec::Exact("exact".into())));
    cmd.executable("again");
    assert_eq!(cmd.get_executable(), Some(&ExecutableSpec::Search("again".into())));
}

/// Mutant: a kind reads as another, a configured descriptor is left out, or the order is not the descriptors'.
#[skuld::test]
fn get_fds_lists_every_configured_descriptor_with_its_kind() {
    let mut cmd = unconfigured();
    assert_eq!(cmd.get_fds().next(), None);
    let file = tempfile::tempfile().expect("a temporary file");
    cmd.fd(5, Stdio::pipe_out()).unwrap();
    cmd.fd(4, Stdio::pipe_in()).unwrap();
    cmd.fd(3, Stdio::from_file(file)).unwrap();
    cmd.stderr(Stdio::merge(Fd::STDOUT)).unwrap();
    cmd.stdout(Stdio::null()).unwrap();
    cmd.stdin(Stdio::inherit()).unwrap();
    let listed: Vec<(Fd, StdioKind)> = cmd.get_fds().collect();
    assert_eq!(
        listed,
        [
            (Fd::STDIN, StdioKind::Inherit),
            (Fd::STDOUT, StdioKind::Null),
            (Fd::STDERR, StdioKind::Merge(Fd::STDOUT)),
            (Fd::from(3), StdioKind::File),
            (Fd::from(4), StdioKind::PipeIn),
            (Fd::from(5), StdioKind::PipeOut),
        ]
    );
}

/// Mutant: a getter reads another stream's descriptor.
#[skuld::test]
fn get_stdin_get_stdout_and_get_stderr_each_answer_their_own_stream() {
    let mut cmd = unconfigured();
    let streams = |cmd: &Command| (cmd.get_stdin(), cmd.get_stdout(), cmd.get_stderr());
    assert_eq!(streams(&cmd), (None, None, None));
    cmd.stdin(Stdio::pipe()).unwrap();
    assert_eq!(streams(&cmd), (Some(StdioKind::PipeIn), None, None));
    cmd.stdout(Stdio::pipe()).unwrap();
    assert_eq!(streams(&cmd), (Some(StdioKind::PipeIn), Some(StdioKind::PipeOut), None));
    cmd.stderr(Stdio::null()).unwrap();
    assert_eq!(
        streams(&cmd),
        (Some(StdioKind::PipeIn), Some(StdioKind::PipeOut), Some(StdioKind::Null))
    );
}

/// Mutant: the getter answers `None`.
#[skuld::test]
fn get_current_dir_answers_the_directory_as_written() {
    let mut cmd = unconfigured();
    assert_eq!(cmd.get_current_dir(), None);
    cmd.current_dir("relative/dir");
    assert_eq!(cmd.get_current_dir(), Some(Path::new("relative/dir")));
}

/// Mutant: the getter answers a constant.
#[skuld::test]
fn get_close_fds_answers_whether_close_fds_was_called() {
    let mut cmd = unconfigured();
    assert!(!cmd.get_close_fds());
    cmd.close_fds();
    assert!(cmd.get_close_fds());
}

/// Mutant: the getter answers a constant.
#[skuld::test]
fn get_kill_on_drop_answers_the_setting() {
    let mut cmd = unconfigured();
    assert!(cmd.get_kill_on_drop());
    cmd.kill_on_drop(false);
    assert!(!cmd.get_kill_on_drop());
}

/// Mutant: the getter answers the default policy.
#[skuld::test]
fn get_on_lookup_error_answers_the_policy() {
    let mut cmd = unconfigured();
    assert_eq!(cmd.get_on_lookup_error(), &ErrorPolicy::STOP);
    cmd.on_lookup_error(ErrorPolicy::PASS_OVER_ANY);
    assert_eq!(cmd.get_on_lookup_error(), &ErrorPolicy::PASS_OVER_ANY);
}

/// Mutant: the getter answers the default.
#[skuld::test]
fn get_nesting_answers_the_setting() {
    let mut cmd = unconfigured();
    assert_eq!(cmd.get_nesting(), Nesting::Mark);
    cmd.nesting(Nesting::Opaque);
    assert_eq!(cmd.get_nesting(), Nesting::Opaque);
}

/// Mutant: the getter answers a constant.
#[skuld::test]
fn get_no_window_answers_whether_no_window_was_called() {
    let mut cmd = unconfigured();
    assert!(!cmd.get_no_window());
    cmd.no_window();
    assert!(cmd.get_no_window());
}

/// Mutant: a getter answers a constant, or another flag's.
#[cfg(windows)]
#[skuld::test]
fn get_detached_get_new_console_and_get_breakaway_from_job_each_answer_their_own_setter() {
    let flags = |cmd: &Command| (cmd.get_detached(), cmd.get_new_console(), cmd.get_breakaway_from_job());
    assert_eq!(flags(&unconfigured()), (false, false, false));
    let mut cmd = unconfigured();
    cmd.detached();
    assert_eq!(flags(&cmd), (true, false, false));
    let mut cmd = unconfigured();
    cmd.new_console();
    assert_eq!(flags(&cmd), (false, true, false));
    let mut cmd = unconfigured();
    cmd.breakaway_from_job();
    assert_eq!(flags(&cmd), (false, false, true));
}

/// Mutant: the getter answers `None`, or a null value.
#[cfg(windows)]
#[skuld::test]
fn get_pseudoconsole_answers_the_value_that_was_set() {
    let mut cmd = unconfigured();
    assert_eq!(cmd.get_pseudoconsole(), None);
    let console: crate::RawPseudoConsole = std::ptr::without_provenance_mut(0x1129);
    // SAFETY: the command is never spawned.
    unsafe { cmd.pseudoconsole(console) };
    assert_eq!(cmd.get_pseudoconsole(), Some(console));
}

/// Mutant: the getter answers `None`.
#[cfg(windows)]
#[skuld::test]
fn get_token_answers_the_handle_that_was_set() {
    use std::os::windows::io::{AsRawHandle as _, OwnedHandle};
    let mut cmd = unconfigured();
    assert!(cmd.get_token().is_none());
    // Any handle: the command is never spawned.
    let handle = OwnedHandle::from(tempfile::tempfile().expect("tempfile"));
    let raw = handle.as_raw_handle();
    cmd.token(handle);
    assert_eq!(cmd.get_token().map(|token| token.as_raw_handle()), Some(raw));
}

/// Mutant: "not set" reads as `Some(false)`, or the value is not the one set.
#[cfg(windows)]
#[skuld::test]
fn get_new_process_group_tells_unset_from_false() {
    let mut cmd = unconfigured();
    assert_eq!(cmd.get_new_process_group(), None);
    cmd.new_process_group(false);
    assert_eq!(cmd.get_new_process_group(), Some(false));
    cmd.new_process_group(true);
    assert_eq!(cmd.get_new_process_group(), Some(true));
}

/// Mutant: the getter answers `0`, or the word the spawn composes (which `no_window` adds to).
#[cfg(windows)]
#[skuld::test]
fn get_creation_flags_answers_the_word_as_set() {
    let mut cmd = unconfigured();
    cmd.no_window();
    assert_eq!(cmd.get_creation_flags(), 0);
    cmd.creation_flags(0x0000_0040);
    assert_eq!(cmd.get_creation_flags(), 0x0000_0040);
}

/// Mutant: the getter answers the default.
#[cfg(windows)]
#[skuld::test]
fn get_ctrl_proxy_answers_the_setting() {
    use crate::CtrlProxy;
    let mut cmd = unconfigured();
    assert_eq!(cmd.get_ctrl_proxy(), &CtrlProxy::HostExecutable);
    cmd.ctrl_proxy(CtrlProxy::Executable("proxy.exe".into()));
    assert_eq!(cmd.get_ctrl_proxy(), &CtrlProxy::Executable("proxy.exe".into()));
}

/// Mutant: the getter answers a constant, or one of the four setters leaves the command unelevated.
#[skuld::test]
fn get_elevate_answers_whether_the_command_asks_to_be_elevated() {
    assert!(!unconfigured().get_elevate());
    type Setter = fn(&mut Command);
    let setters: [(&str, Setter); 4] = [
        ("elevate", |c| {
            c.elevate();
        }),
        ("elevation_backend", |c| {
            c.elevation_backend(Backend::Auto);
        }),
        ("elevation_auth", |c| {
            c.elevation_auth(Auth::Interactive);
        }),
        ("sanitize_env", |c| {
            c.sanitize_env(EnvSanitizer::default());
        }),
    ];
    for (name, set) in setters {
        let mut cmd = unconfigured();
        set(&mut cmd);
        assert!(cmd.get_elevate(), "{name}");
    }
}

/// Mutant: the getter answers `Auto`.
#[skuld::test]
fn get_elevation_backend_answers_the_backend() {
    let mut cmd = unconfigured();
    assert_eq!(cmd.get_elevation_backend(), Backend::Auto);
    cmd.elevation_backend(Backend::Doas);
    assert_eq!(cmd.get_elevation_backend(), Backend::Doas);
}

/// Mutant: a strategy reads as another, or the askpass program is not the one set.
#[skuld::test]
fn get_elevation_auth_answers_the_kind_of_strategy() {
    let mut cmd = unconfigured();
    assert_eq!(cmd.get_elevation_auth(), AuthKind::Interactive);
    cmd.elevation_auth(Auth::NonInteractive);
    assert_eq!(cmd.get_elevation_auth(), AuthKind::NonInteractive);
    cmd.elevation_auth(Auth::Askpass("askpass".into()));
    assert_eq!(cmd.get_elevation_auth(), AuthKind::Askpass(Path::new("askpass")));
    cmd.elevation_auth(Auth::Stdin(Secret::new("hunter2")));
    assert_eq!(cmd.get_elevation_auth(), AuthKind::Stdin);
    cmd.elevation_auth(Auth::Gui);
    assert_eq!(cmd.get_elevation_auth(), AuthKind::Gui);
    cmd.elevation_auth(Auth::Interactive);
    assert_eq!(cmd.get_elevation_auth(), AuthKind::Interactive);
}

/// Mutant: the getter answers the default sanitizer.
#[skuld::test]
fn get_sanitize_env_answers_the_sanitizer_that_was_set() {
    let keeps = |cmd: &Command, name: &str| cmd.get_sanitize_env().keeps(OsStr::new(name), OsStr::new("1"));
    let mut cmd = unconfigured();
    assert!(
        keeps(&cmd, "KEPT") && keeps(&cmd, "OTHER"),
        "the default denies neither"
    );
    assert!(!keeps(&cmd, "LD_PRELOAD"), "the default strips it");
    cmd.sanitize_env(EnvSanitizer::allowlist(["KEPT"]));
    assert!(keeps(&cmd, "KEPT"));
    assert!(!keeps(&cmd, "OTHER"));
}
