//! What the test binaries share: the start of a binary's suite, and the labels skuld selects by.

#[path = "../cosca-path/src/test_temp_root.rs"]
pub mod temp_root;

/// Ends a test binary's `main`: applies the temp root, then runs the binary's tests. Call it before any
/// thread exists and before any temp file is made.
pub fn run_suite() -> ! {
    temp_root::apply();
    let mut runner = skuld::TestRunner::new();
    runner.libtest_names();
    runner.require_known_labels();
    runner.run()
}

/// Marks a test run under a label selection, to check that selection does not leak into re-exec'd children.
#[skuld::label]
pub const REEXEC_SELFCHECK: skuld::Label;

/// Selects the root lanes' tests: the `ROOT` group, and the modules whose tests those lanes run whole.
#[skuld::label]
pub const ROOT: skuld::Label;

/// Selects the tests that unshare namespaces and mounts (the `NAMESPACES` group).
#[skuld::label]
pub const NAMESPACES: skuld::Label;

/// Selects the test that maps a drive letter for the whole logon session.
#[skuld::label]
pub const DRIVE_MAPPING: skuld::Label;

/// Selects the `SETUID` group's tests.
#[skuld::label]
pub const SETUID: skuld::Label;

/// Selects the setuid test that is also run as root (the `setuid-root` lane).
#[skuld::label]
pub const SETUID_ROOT: skuld::Label;

/// Selects the path-resolution canaries and surveys (the `PATH_PROBES` group).
#[skuld::label]
pub const PATH_PROBES: skuld::Label;

/// Selects the probes that elevate through `ShellExecuteEx` (the `SHELL_EXECUTE` group).
#[skuld::label]
pub const SHELL_EXECUTE: skuld::Label;

/// Selects the probes that execute batch files through `ShellExecuteEx` (the `SHELL_PROBES` group).
#[skuld::label]
pub const SHELL_PROBES: skuld::Label;

/// Selects the token and logon probes (the `ELEVATION_ROUTES` group).
#[skuld::label]
pub const ELEVATION_ROUTES: skuld::Label;

/// Isolated `SHELL_PROBES` probe: a trailing dot on an existing extensionless file.
#[skuld::label]
pub const ISOLATED_TRAILING_DOT: skuld::Label;

/// Isolated `SHELL_PROBES` probe: `PATHEXT` against an existing extensionless file.
#[skuld::label]
pub const ISOLATED_PATHEXT_PRECEDENCE: skuld::Label;

/// Isolated `SHELL_PROBES` probe: whether an existing extensionless file ever launches.
#[skuld::label]
pub const ISOLATED_EXISTING_EXTENSIONLESS: skuld::Label;

/// Selects the `CGROUP` group's tests, and keeps in the cgroup lane the other tests its old `test(/cgroup/)` name
/// filter selected (most use fake leaves and also run in the main lanes).
#[skuld::label]
pub const CGROUP: skuld::Label;

/// Selects the `TRACER` group's tests: those that attach a tracer to a child, as a debugger would.
#[skuld::label]
pub const TRACER: skuld::Label;

/// Selects the `UID_SWITCH` group's test: it runs as real root and switches to other real uids.
#[skuld::label]
pub const UID_SWITCH: skuld::Label;

/// Selects the tests that gain real administrator or root privileges (the `ELEVATION` group).
#[skuld::label]
pub const ELEVATION: skuld::Label;

/// Selects the `PIDFD_GROUP_SIGNAL` group's tests: those that need Linux 6.9+, whose
/// `pidfd_send_signal` signals a whole process group through its leader's pidfd.
#[skuld::label]
pub const PIDFD_GROUP_SIGNAL: skuld::Label;

/// Selects the `PIDFD_GET_INFO` group's tests: those that need Linux 6.13+, whose pidfds answer
/// `PIDFD_GET_INFO` with a task's cgroup id.
#[skuld::label]
pub const PIDFD_GET_INFO: skuld::Label;

/// Selects the `X64_EMULATION` group's tests: those that run an x64 program on ARM64 Windows.
#[skuld::label]
pub const X64_EMULATION: skuld::Label;

/// Selects the `STRAY_SIGNAL` group's tests: those whose failure may signal an unrelated process.
#[skuld::label]
pub const STRAY_SIGNAL: skuld::Label;

/// Selects the `CTRL_PROXY` group's tests: those that run the console-event proxy, which sends
/// Ctrl+C or Ctrl+Break to every process on a console.
#[skuld::label]
pub const CTRL_PROXY: skuld::Label;

/// Selects the `WM_CLOSE` group's tests: those that post `WM_CLOSE` to the top-level windows of a desktop,
/// open windows and a console of their own, create desktops and a window station, and start a process on one of
/// them.
#[skuld::label]
pub const WM_CLOSE: skuld::Label;

/// Selects the `UNPRIVILEGED` group's tests: those that mean something only when the process holds no
/// privilege (for one, `RLIMIT_NPROC` does not bind root).
#[skuld::label]
pub const UNPRIVILEGED: skuld::Label;

/// Selects the `DEFAULT_TERMINAL` group's tests: those whose new console Windows may hand to the user's default
/// terminal, which may show it on their desktop.
#[skuld::label]
pub const DEFAULT_TERMINAL: skuld::Label;
