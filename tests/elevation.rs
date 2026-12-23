//! Live elevation tier: the `ELEVATION` group (`src/test_groups.rs`, principle 10). It is on unless
//! `COSCA_TEST_ELEVATION=0`, it needs `COSCA_TEST_ELEVATION_CONSENT=1`, and `SKULD_LABELS=elevation`
//! selects it. Run where elevation cannot work, a test fails; none returns early.
//!
//! The ELEVATION lanes in `ci.yaml` set the machine up: `sudo` (passwords from
//! `COSCA_TESTCFG_ELEVATION_PASSWORD`), `pkexec` and, on macOS, `osascript`, through
//! `.github/scripts/unattended-gui-elevation.py`, which approves the graphical tiers
//! (`gui_elevated_child_*`, `pkexec_gui_auth_reaches_root`) without a person; `doas` on Linux; and
//! on Windows an unelevated administrator, with `COSCA_TESTCFG_ELEVATION_MARKER_DIR` a directory only an
//! administrator can write. The pure tiers cover all logic unconditionally; only the privilege gain runs here.
//!
//! Outside the group: the `group` module, whose tests carry no label, so the elevation lanes deselect them.
//! They run in the main Test lanes, where they re-exec this binary on one live test under chosen variables and
//! never run its body.

use std::path::PathBuf;

#[path = "common/mod.rs"]
mod common;

use common::test_groups::{elevation, Group};

/// The sudo password the `Auth::Stdin` and `Auth::Askpass` live tests feed `sudo`.
#[cfg(unix)]
const PASSWORD_ENV: &str = "COSCA_TESTCFG_ELEVATION_PASSWORD";
/// A directory only an administrator can write, where the Windows elevated child leaves its marker.
#[cfg(windows)]
const MARKER_DIR_ENV: &str = "COSCA_TESTCFG_ELEVATION_MARKER_DIR";
/// Pins the lane's `kill()` outcome, `ok` or `unkillable`; unset allows either.
#[cfg(windows)]
const EXPECT_KILL_ENV: &str = "COSCA_TESTCFG_ELEVATION_EXPECT_KILL";

fn testbin() -> PathBuf {
    let mut p = std::env::current_exe().unwrap();
    p.pop();
    if p.ends_with("deps") {
        p.pop();
    }
    p.push(if cfg!(windows) {
        "cosca_testbin.exe"
    } else {
        "cosca_testbin"
    });
    p
}

/// The precondition of every test that elevates: the test process itself is not. Run as root, elevation
/// short-circuits to "already elevated" and the test would pass without elevating anything.
fn require_unelevated() {
    assert!(
        !cosca::elevation::is_elevated(),
        "this test must run unelevated: as an already-elevated caller it would pass without elevating"
    );
}

#[cfg(unix)]
#[skuld::test]
fn posix_elevated_child_runs_as_root_and_captures_uid(#[fixture(elevation)] _group: &Group) {
    require_unelevated();
    let mut c = common::command(common::Console::Hidden);
    c.args(["id", "-u"])
        .elevation_auth(cosca::elevation::Auth::NonInteractive);
    let out = c.output().expect("elevated output");
    assert!(out.status.success(), "elevated `id -u` failed: {out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "0",
        "elevated child was not root"
    );
}

#[cfg(unix)]
#[skuld::test]
fn posix_child_self_detects_elevation(#[fixture(elevation)] _group: &Group) {
    require_unelevated();
    let exe = testbin();
    let exe_str = exe.clone().into_os_string();
    let mut c = common::command(common::Console::Hidden);
    // The program is argv[0] alone: an elevated spawn refuses executable().
    c.args([exe_str, "is-elevated-report".into()])
        .elevation_auth(cosca::elevation::Auth::NonInteractive);
    let s = c.read().expect("read");
    assert_eq!(s.trim(), "1", "elevated testbin did not self-detect elevation");
}

// Auth::Stdin feeds the real password to `sudo -S`; the elevated child is root. It runs `whoami`, the one
// command the lane makes `sudo` ask a password for.
#[cfg(unix)]
#[skuld::test]
fn posix_stdin_auth_reaches_root(#[fixture(elevation)] _group: &Group) {
    require_unelevated();
    let pw = std::env::var(PASSWORD_ENV)
        .unwrap_or_else(|_| panic!("{PASSWORD_ENV} must hold the sudo password for the Auth::Stdin live test"));
    let mut c = common::command(common::Console::Hidden);
    c.args(["whoami"])
        .elevation_backend(cosca::elevation::Backend::Sudo)
        .elevation_auth(cosca::elevation::Auth::Stdin(cosca::Secret::new(pw)));
    let out = c.output().expect("stdin-auth elevated output");
    assert!(out.status.success(), "sudo -S whoami failed: {out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "root",
        "Auth::Stdin child was not root"
    );
}

/// A directory that holds a secret and is removed when dropped, a failing test included. A removal that fails fails
/// the test, or is printed if the test is already panicking.
#[cfg(unix)]
struct SecretDir(Option<tempfile::TempDir>);

#[cfg(unix)]
impl SecretDir {
    fn new() -> SecretDir {
        let dir = tempfile::Builder::new()
            .prefix("askpass-")
            .tempdir()
            .expect("a directory for the askpass script");
        SecretDir(Some(dir))
    }

    fn path(&self) -> &std::path::Path {
        self.0.as_ref().expect("the directory is removed only on drop").path()
    }
}

#[cfg(unix)]
impl Drop for SecretDir {
    fn drop(&mut self) {
        let Some(dir) = self.0.take() else { return };
        let path = dir.path().to_path_buf();
        if let Err(e) = dir.close() {
            common::test_groups::fail_unless_panicking(format!("could not remove {}: {e}", path.display()));
        }
    }
}

// Auth::Askpass delivers the password via a trivial SUDO_ASKPASS helper script.
#[cfg(unix)]
#[skuld::test]
fn posix_askpass_auth_reaches_root(#[fixture(elevation)] _group: &Group) {
    require_unelevated();
    let pw = std::env::var(PASSWORD_ENV)
        .unwrap_or_else(|_| panic!("{PASSWORD_ENV} must hold the sudo password for the Auth::Askpass live test"));
    // A minimal askpass script that echoes the password. Its directory is removed on every exit: the script holds
    // the password.
    let dir = SecretDir::new();
    let script = dir.path().join("askpass.sh");
    std::fs::write(&script, format!("#!/bin/sh\nprintf '%s\\n' '{pw}'\n")).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let mut c = common::command(common::Console::Hidden);
    c.args(["whoami"])
        .elevation_backend(cosca::elevation::Backend::Sudo)
        .elevation_auth(cosca::elevation::Auth::Askpass(script.clone()));
    let out = c.output().expect("askpass elevated output");
    assert!(out.status.success(), "sudo -A whoami failed: {out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "root",
        "Auth::Askpass child was not root"
    );
}

/// Runs `cosca_testbin elevate-without-terminal <backend> <program…>` with `stdin` on its stdin and returns its
/// stdout and stderr. Its stdout is the program's, then `exit=<the tool's exit code>` and `stdin=<what the tool
/// left unread>`. The testbin starts a session of its own, has no controlling terminal (it fails if `/dev/tty`
/// opens), and runs the program elevated with `Auth::Interactive` and its stdio inherited.
#[cfg(unix)]
fn elevate_without_terminal(backend: &str, program: &[&str], stdin: &[u8]) -> (String, String) {
    let mut argv = vec![
        testbin().into_os_string(),
        "elevate-without-terminal".into(),
        backend.into(),
    ];
    argv.extend(program.iter().map(std::ffi::OsString::from));
    let mut c = common::command(common::Console::Hidden);
    c.args(argv);
    c.stdin(cosca::Stdio::pipe()).unwrap();
    c.stdout(cosca::Stdio::pipe()).unwrap();
    c.stderr(cosca::Stdio::pipe()).unwrap();
    let mut child = c.spawn().expect("spawn cosca_testbin elevate-without-terminal");
    let out = child.communicate(Some(stdin)).expect("communicate");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        out.status.success(),
        "elevate-without-terminal failed ({:?}):\nstdout:\n{stdout}stderr:\n{stderr}",
        out.status
    );
    (stdout, stderr)
}

/// With no terminal, `Auth::Interactive` leaves the decision to `sudo`: a `NOPASSWD` rule (the lane's, for `id`)
/// runs the program.
#[cfg(unix)]
#[skuld::test]
fn posix_interactive_without_a_terminal_runs_a_nopasswd_rule(#[fixture(elevation)] _group: &Group) {
    require_unelevated();
    let (stdout, stderr) = elevate_without_terminal("sudo", &["id", "-u"], b"");
    assert_eq!(stdout, "0\nexit=0\nstdin=\"\"\n", "stderr:\n{stderr}");
}

/// With no terminal, `sudo` under `Auth::Interactive` cannot ask for the password the lane's rule for `whoami`
/// needs: it exits non-zero with its own message, does not run the program, and leaves the caller's stdin unread.
#[cfg(unix)]
#[skuld::test]
fn posix_interactive_without_a_terminal_fails_as_the_tool_and_leaves_stdin(#[fixture(elevation)] _group: &Group) {
    require_unelevated();
    let input = "data for the elevated program\n";
    let (stdout, stderr) = elevate_without_terminal("sudo", &["whoami"], input.as_bytes());
    let lines: Vec<&str> = stdout.lines().collect();
    let [exit, left] = lines[..] else {
        panic!("expected only the exit and stdin lines (no program output):\n{stdout}stderr:\n{stderr}");
    };
    assert_ne!(exit, "exit=0", "sudo ran `whoami` with no password:\n{stderr}");
    assert_eq!(left, format!("stdin={input:?}"), "sudo read the caller's stdin");
    // Classic sudo: "a terminal is required to read the password"; sudo-rs: "A terminal is required to authenticate".
    assert!(
        stderr.to_lowercase().contains("terminal is required"),
        "not sudo's own no-terminal refusal:\n{stderr}"
    );
}

/// With no terminal, `Auth::Interactive` leaves the decision to `doas`: the lane's `nopass` rule runs the program.
#[cfg(target_os = "linux")]
#[skuld::test]
fn doas_interactive_without_a_terminal_runs_a_nopass_rule(#[fixture(elevation)] _group: &Group) {
    require_unelevated();
    let (stdout, stderr) = elevate_without_terminal("doas", &["id", "-u"], b"");
    assert_eq!(stdout, "0\nexit=0\nstdin=\"\"\n", "stderr:\n{stderr}");
}

/// With no terminal, `doas` under `Auth::Interactive` cannot ask for the password the lane's rule for `whoami`
/// needs: it exits non-zero with its own message, does not run the program, and leaves the caller's stdin unread.
#[cfg(target_os = "linux")]
#[skuld::test]
fn doas_interactive_without_a_terminal_fails_as_the_tool_and_leaves_stdin(#[fixture(elevation)] _group: &Group) {
    require_unelevated();
    let input = "data for the elevated program\n";
    let (stdout, stderr) = elevate_without_terminal("doas", &["whoami"], input.as_bytes());
    let lines: Vec<&str> = stdout.lines().collect();
    let [exit, left] = lines[..] else {
        panic!("expected only the exit and stdin lines (no program output):\n{stdout}stderr:\n{stderr}");
    };
    assert_ne!(exit, "exit=0", "doas ran `whoami` with no password:\n{stderr}");
    assert_eq!(left, format!("stdin={input:?}"), "doas read the caller's stdin");
    // OpenDoas built with PAM (Ubuntu's) fails its password conversation with no terminal; `-n` would say
    // "Authentication required" instead.
    assert!(
        stderr.contains("doas: Authentication failed"),
        "not doas's own failure to ask:\n{stderr}"
    );
}

// (POSIX) kill() on a non-contained elevated long-lived child is the typed Unkillable, with
// the payload still alive, and dropping the child RETURNS (no hang).
//
// Waiting for the payload's readiness line means the program runs. Dropping the socket at the end
// releases the payload without needing a privileged kill.
#[cfg(unix)]
#[skuld::test]
fn posix_uncontained_elevated_child_is_unkillable_and_drop_does_not_hang(#[fixture(elevation)] _group: &Group) {
    require_unelevated();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind readiness listener");
    let addr = listener.local_addr().expect("local_addr").to_string();
    let nonce = common::payload::fresh_nonce();
    let exe = testbin();
    let mut c = common::command(common::Console::Hidden);
    c.args([
        exe.clone().into_os_string(),
        "block-on-socket".into(),
        addr.into(),
        nonce.clone().into(),
    ])
    .elevation_auth(cosca::elevation::Auth::NonInteractive);
    let child = c.spawn().expect("elevated block-on-socket");
    // Watched by pid, not through `child`: this test owns the only `Child`, so the `drop` below
    // is the `Drop` under test and not a reference count going down.
    let mut payload =
        common::payload::accept_live_payload(listener, &nonce, common::payload::ExitWatch::Process(child.pid()));

    // sudo and doas leave this process tracking a front: sudo itself, which outlives the root
    // program it launched (a kill would orphan it), or, with direct exec, the root program, whose
    // kill is refused. Either way kill() sends nothing and answers the typed `Unkillable`; an `Ok`
    // here is a false kill. The payload is checked first, so a false `Ok` reads as one.
    let killed = child.kill();
    payload.assert_blocked();
    assert!(
        matches!(
            killed,
            Err(cosca::error::Error::Elevation {
                kind: cosca::error::ElevationErrorKind::Unkillable,
                ..
            })
        ),
        "kill() of an uncontained wrapper-elevated child must be the typed Unkillable, got {killed:?}"
    );
    // The payload is alive and `kill()` could not reap it, so a `Drop` that waited for the child
    // would block here until the test ended.
    drop(child);
    payload.release();
}

// The allowed (already-elevated) spawn path reports elevation() honestly. The spawn under test is made
// by an elevated testbin, so it holds whoever runs this test.
#[cfg(unix)]
#[skuld::test]
fn already_elevated_inherit_spawn_reports_already_elevated(#[fixture(elevation)] _group: &Group) {
    require_unelevated();
    let exe = testbin();
    let mut c = common::command(common::Console::Hidden);
    c.args([exe.clone().into_os_string(), "elevated-spawn-report".into()])
        .elevation_auth(cosca::elevation::Auth::NonInteractive);
    let reported = c.read().expect("read the elevated testbin's report");
    assert_eq!(reported.trim(), "AlreadyElevated");
}

#[cfg(windows)]
#[skuld::test]
fn windows_elevated_child_writes_admin_marker(#[fixture(elevation)] _group: &Group) {
    require_unelevated();
    let dir = std::env::var_os(MARKER_DIR_ENV)
        .map(PathBuf::from)
        .unwrap_or_else(|| panic!("{MARKER_DIR_ENV} must point at an admin-only writable dir"));
    let marker = dir.join(format!("elev-{}.marker", std::process::id()));
    let exe = testbin();
    let mut c = common::command(common::Console::Hidden);
    c.args([
        exe.clone().into_os_string(),
        "write-marker".into(),
        marker.clone().into_os_string(),
    ]);
    c.elevate();
    let child = c.spawn().expect("runas spawn");
    // Honest report: WindowsUac + OwnConsole (never a faked shared stream).
    let report = child.elevation().unwrap();
    assert_eq!(report.via, cosca::elevation::ElevatedVia::WindowsUac);
    assert_eq!(report.stdio, cosca::elevation::ElevatedStdio::OwnConsole);
    let status = child.wait().expect("wait");
    assert!(status.success(), "elevated marker write failed: {status:?}");
    assert!(marker.exists(), "elevated child did not create the admin-only marker");
    let _ = std::fs::remove_file(&marker);
}

#[cfg(all(unix, feature = "tokio"))]
#[skuld::test]
async fn async_posix_elevated_child_runs_as_root(#[fixture(elevation)] _group: &Group) {
    require_unelevated();
    let mut c = common::tokio_command(common::Console::Hidden);
    c.args(["id", "-u"])
        .elevation_auth(cosca::elevation::Auth::NonInteractive);
    let out = c.output().await.expect("async elevated output");
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "0");
}

// `Backend::Pkexec` with `Auth::Gui`: the lane's polkit rule authorizes the user, so no agent is needed.
// The shell prints its own pid. `pkexec` execs the program, so that is the pid the spawn tracks.
#[cfg(target_os = "linux")]
#[skuld::test]
fn pkexec_gui_auth_reaches_root(#[fixture(elevation)] _group: &Group) {
    require_unelevated();
    let mut c = common::command(common::Console::Hidden);
    c.args(["/bin/sh", "-c", "id -u; echo $$"])
        .elevation_backend(cosca::elevation::Backend::Pkexec)
        .elevation_auth(cosca::elevation::Auth::Gui);
    c.stdin(cosca::Stdio::null()).unwrap();
    c.stdout(cosca::Stdio::pipe()).unwrap();
    c.stderr(cosca::Stdio::pipe()).unwrap();
    let mut child = c.spawn().expect("pkexec elevated spawn");
    let out = child.communicate(None).expect("pkexec elevated output");
    assert!(out.status.success(), "the pkexec shell failed: {out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).lines().collect::<Vec<_>>(),
        ["0", &child.pid().to_string()],
        "expected uid 0 and the tracked process's pid: {out:?}"
    );
}

// `Backend::Doas`: the lane's `doas.conf` lets the user run anything but `whoami` as root without a password.
#[cfg(target_os = "linux")]
#[skuld::test]
fn doas_non_interactive_auth_reaches_root(#[fixture(elevation)] _group: &Group) {
    require_unelevated();
    let mut c = common::command(common::Console::Hidden);
    c.args(["id", "-u"])
        .elevation_backend(cosca::elevation::Backend::Doas)
        .elevation_auth(cosca::elevation::Auth::NonInteractive);
    let out = c.output().expect("doas elevated output");
    assert!(out.status.success(), "doas id -u failed: {out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "0",
        "the doas child was not root"
    );
}

/// A `runas` child's `kill()` against what happened to its payload. Where the caller may terminate the child (the
/// CI lane's account owns its elevated child; measured: `kill()` is `Ok` and the payload is gone), `Ok` is the truth and
/// the payload must be dead, seen as EOF or a reset on its socket. Where it may not, the answer is the typed
/// `Unkillable` and the payload is still alive. `Ok` with a live payload is a false kill. The 20 s is the failure bound
/// on the OS ending a process: shorter than nextest's suite bound on the whole test, so a false kill is this panic.
///
/// `COSCA_TESTCFG_ELEVATION_EXPECT_KILL` pins the lane's outcome, `ok` or `unkillable`, so a regression to the other one
/// fails; without it either truthful outcome passes.
#[cfg(windows)]
fn assert_kill_matches_payload(killed: &Result<(), cosca::error::Error>, payload: &mut common::payload::Payload) {
    use std::io::Read as _;
    let expected = std::env::var(EXPECT_KILL_ENV).ok();
    match (killed, expected.as_deref()) {
        (
            Err(cosca::error::Error::Elevation {
                kind: cosca::error::ElevationErrorKind::Unkillable,
                ..
            }),
            None | Some("unkillable"),
        ) => payload.assert_blocked(),
        (Ok(()), None | Some("ok")) => {
            payload
                .sock
                .set_read_timeout(Some(std::time::Duration::from_secs(20)))
                .expect("set read timeout");
            let mut sink = [0u8; 1];
            match payload.sock.read(&mut sink) {
                Ok(0) => {}
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
                other => panic!(
                    "kill() returned Ok but the payload (pid {}) is still alive: {other:?}",
                    payload.pid
                ),
            }
        }
        (other, expected) => panic!(
            "kill() answered {other:?}, which {EXPECT_KILL_ENV}={expected:?} does not allow (unset: `Ok` with a dead payload, or the typed Unkillable)"
        ),
    }
}

// (Windows) `kill()` on a non-contained runas child reports what happened to it (see
// `assert_kill_matches_payload`), and Drop does not hang.
#[cfg(windows)]
#[skuld::test]
fn windows_kill_of_an_elevated_child_reports_what_happened(#[fixture(elevation)] _group: &Group) {
    require_unelevated();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind readiness listener");
    let addr = listener.local_addr().expect("local_addr").to_string();
    let nonce = common::payload::fresh_nonce();
    let exe = testbin();
    let mut c = common::command(common::Console::Hidden);
    c.args([
        exe.clone().into_os_string(),
        "block-on-socket".into(),
        addr.into(),
        nonce.clone().into(),
    ])
    .elevate();
    let child = c.spawn().expect("runas spawn");
    // A medium-integrity parent cannot open the UAC-elevated child by pid, and `Child` exposes no
    // handle to wait on, so its early exit cannot be watched; the `drop` below is the only owner.
    let mut payload = common::payload::accept_live_payload(listener, &nonce, common::payload::ExitWatch::Unobservable);
    let killed = child.kill();
    assert_kill_matches_payload(&killed, &mut payload);
    // On the lane `kill()` succeeded and the payload is gone.
    drop(child);
    payload.release();
}

/// How an environment block holds one of the two M10 markers.
#[cfg(windows)]
#[derive(Debug, PartialEq, Eq)]
enum Marker {
    /// The entry, key and value.
    Exact,
    /// An entry with the marker's key (case-insensitive) and another value.
    OtherValue,
    Absent,
}

/// The entries of a raw `GetEnvironmentStringsW` dump (UTF-16LE, through the closing empty entry). A
/// dump that is truncated or not valid UTF-16 fails here, so it never reads as "both markers absent".
#[cfg(windows)]
fn decode_block(dump: &[u8]) -> Vec<String> {
    let (pairs, rest) = dump.as_chunks::<2>();
    assert!(rest.is_empty(), "the dump has an odd length ({} bytes)", dump.len());
    let units: Vec<u16> = pairs.iter().map(|b| u16::from_le_bytes(*b)).collect();
    assert!(
        units.ends_with(&[0, 0]),
        "the dump does not end in the block's closing empty entry: truncated?"
    );
    units
        .split(|&u| u == 0)
        .take_while(|e| !e.is_empty())
        .map(|e| String::from_utf16(e).expect("the dump holds valid UTF-16"))
        .collect()
}

/// `path` in canonical form, so case and short names do not decide a comparison.
#[cfg(windows)]
fn canonical(path: &std::path::Path) -> PathBuf {
    path.canonicalize()
        .unwrap_or_else(|e| panic!("canonicalize {}: {e}", path.display()))
}

/// The name of an environment entry. A leading `=` belongs to the name (`=Q:`).
#[cfg(windows)]
fn entry_name(entry: &str) -> &str {
    let from = usize::from(entry.starts_with('='));
    entry[from..].find('=').map_or(entry, |i| &entry[..from + i])
}

#[cfg(windows)]
fn marker_in(block: &[String], marker: &str) -> Marker {
    if block.iter().any(|e| e == marker) {
        return Marker::Exact;
    }
    let name = entry_name(marker);
    if block.iter().any(|e| entry_name(e).eq_ignore_ascii_case(name)) {
        Marker::OtherValue
    } else {
        Marker::Absent
    }
}

/// M10, a measurement: the consent route's child runs in the `current_dir` given, which reaches it as
/// `lpDirectory`, and its environment block is recorded next to the one its launcher had.
///
/// The elevated child has its own console, so it reports to files. The test records only variable names,
/// the markers and entry counts, because values go to a public job log. The directory is fresh, so it is
/// neither the test's cwd nor `System32`.
#[cfg(windows)]
#[skuld::test]
fn m10_the_consent_route_child_runs_in_lp_directory(#[fixture(elevation)] _group: &Group) {
    require_unelevated();
    let dir = tempfile::tempdir().expect("the child's directory");
    let own_cwd = std::env::current_dir().expect("this test's cwd");
    let system32 = PathBuf::from(std::env::var_os("SystemRoot").expect("SystemRoot")).join("System32");
    let lp_directory = canonical(dir.path());
    for other in [&own_cwd, &system32] {
        assert_ne!(
            lp_directory,
            canonical(other),
            "the child's directory {} must differ from {}, or a route that ignored lpDirectory would pass",
            dir.path().display(),
            other.display()
        );
    }

    let records = tempfile::tempdir().expect("a directory for the child's reports");
    let report = records.path().join("report.txt");
    let env_dump = records.path().join("env.bin");
    let own_dump = records.path().join("own-env.bin");
    let q_dir = tempfile::tempdir().expect("the `=Q:` marker's directory");
    let nonce = format!("COSCA_M10_NONCE={}", common::payload::fresh_nonce());
    let q_entry = format!("=Q:={}", q_dir.path().display());
    let mut entries: Vec<String> = std::env::vars_os()
        .filter(|(k, _)| !k.eq_ignore_ascii_case("=Q:"))
        .map(|(k, v)| {
            let mut entry = k;
            entry.push("=");
            entry.push(v);
            entry.into_string().expect("a UTF-16-valid environment")
        })
        .collect();
    entries.push(q_entry.clone());
    entries.push(nonce.clone());
    let block_file = records.path().join("block.txt");
    std::fs::write(
        &block_file,
        entries.iter().map(|e| format!("{e}\0")).collect::<String>(),
    )
    .unwrap();

    let mut cmd = std::process::Command::new(testbin());
    cmd.arg("spawn-consent-with-block").args([
        report.as_os_str(),
        env_dump.as_os_str(),
        own_dump.as_os_str(),
        dir.path().as_os_str(),
        block_file.as_os_str(),
    ]);
    let out = common::output_locked(&mut cmd).expect("run spawn-consent-with-block");
    assert!(out.status.success(), "spawn-consent-with-block failed: {out:?}");

    let report = std::fs::read_to_string(&report).expect("the child's report");
    let own_entries = decode_block(&std::fs::read(&own_dump).expect("consent-spawn's environment dump"));
    let child_entries = decode_block(&std::fs::read(&env_dump).expect("the child's environment dump"));
    let own = (marker_in(&own_entries, &q_entry), marker_in(&own_entries, &nonce));
    let child = (marker_in(&child_entries, &q_entry), marker_in(&child_entries, &nonce));
    println!("M10 report:\n{report}");
    for (what, block) in [("consent-spawn", &own_entries), ("child", &child_entries)] {
        println!("M10 {what} block: {} entries; names:", block.len());
        block.iter().for_each(|e| println!("  {}", entry_name(e)));
    }
    println!("M10 launcher block: {} entries", entries.len());
    println!("M10 markers (=Q:, nonce): consent-spawn {own:?}, child {child:?}");

    assert_eq!(
        own,
        (Marker::Exact, Marker::Exact),
        "consent-spawn did not receive both markers, so the child's block says nothing about the consent route"
    );
    assert!(
        report.lines().any(|l| l == "elevated=1"),
        "the child did not run elevated:\n{report}"
    );
    let child_cwd = report
        .lines()
        .find_map(|l| l.strip_prefix("cwd="))
        .unwrap_or_else(|| panic!("the child's report has no cwd line:\n{report}"));
    assert_eq!(
        canonical(std::path::Path::new(child_cwd)),
        lp_directory,
        "the child's cwd is not the lpDirectory given ({}):\n{report}",
        dir.path().display()
    );
    assert_eq!(
        child,
        (Marker::Absent, Marker::Absent),
        "the consent route's child no longer gets a fresh environment (Exact: inherited as given; OtherValue: the name is there with another value)"
    );
}

/// M10's directory, completed: a relative, a drive-relative and a verbatim `current_dir` reach the
/// consent route's child as the directory cosca completed them to, in `lpDirectory`. The launcher
/// (`consent-spawn`) runs in a fresh directory, with its own `=Q:` naming another, so neither is the
/// test's cwd.
#[cfg(windows)]
#[skuld::test]
fn m10_the_consent_route_child_runs_in_the_completed_current_dir(#[fixture(elevation)] _group: &Group) {
    require_unelevated();
    let base = tempfile::tempdir().expect("the launcher's directory");
    let q_dir = tempfile::tempdir().expect("the launcher's `=Q:` directory");
    let drive = if base.path().to_str().unwrap()[..2].eq_ignore_ascii_case("Q:") {
        "R:"
    } else {
        "Q:"
    };
    for dir in [base.path(), q_dir.path()] {
        std::fs::create_dir(dir.join("sub")).expect("a sub directory");
    }
    let verbatim = format!(r"\\?\{}\sub", base.path().display());
    for (written, want) in [
        ("sub".to_owned(), base.path().join("sub")),
        (format!("{drive}sub"), q_dir.path().join("sub")),
        (verbatim, base.path().join("sub")),
    ] {
        let records = tempfile::tempdir().expect("a directory for the child's reports");
        let report = records.path().join("report.txt");
        let mut cmd = std::process::Command::new(testbin());
        cmd.arg("consent-spawn")
            .args([
                report.as_os_str(),
                records.path().join("env.bin").as_os_str(),
                records.path().join("own-env.bin").as_os_str(),
                std::ffi::OsStr::new(&written),
            ])
            .env(format!("={drive}"), q_dir.path())
            .current_dir(base.path());
        let out = common::output_locked(&mut cmd).expect("run consent-spawn");
        assert!(out.status.success(), "{written:?}: consent-spawn failed: {out:?}");
        let report = std::fs::read_to_string(&report).expect("the child's report");
        let child_cwd = report
            .lines()
            .find_map(|l| l.strip_prefix("cwd="))
            .unwrap_or_else(|| panic!("{written:?}: the child's report has no cwd line:\n{report}"));
        assert_eq!(
            canonical(std::path::Path::new(child_cwd)),
            canonical(&want),
            "{written:?}: the child did not run where cosca completed it:\n{report}"
        );
    }
}

// The async twin of the Windows marker test.
#[cfg(all(windows, feature = "tokio"))]
#[skuld::test]
async fn async_windows_elevated_child_writes_admin_marker(#[fixture(elevation)] _group: &Group) {
    require_unelevated();
    let dir = std::env::var_os(MARKER_DIR_ENV)
        .map(PathBuf::from)
        .unwrap_or_else(|| panic!("{MARKER_DIR_ENV} must point at an admin-only writable dir"));
    let marker = dir.join(format!("elev-async-{}.marker", std::process::id()));
    let exe = testbin();
    let mut c = common::tokio_command(common::Console::Hidden);
    c.args([
        exe.clone().into_os_string(),
        "write-marker".into(),
        marker.clone().into_os_string(),
    ]);
    c.elevate();
    let mut child = c.spawn().await.expect("async runas spawn");
    let report = child.elevation().unwrap();
    assert_eq!(report.via, cosca::elevation::ElevatedVia::WindowsUac);
    assert_eq!(report.stdio, cosca::elevation::ElevatedStdio::OwnConsole);
    let status = child.wait().await.expect("wait");
    assert!(status.success(), "async elevated marker write failed: {status:?}");
    assert!(
        marker.exists(),
        "async elevated child did not create the admin-only marker"
    );
    let _ = std::fs::remove_file(&marker);
}

// (Windows, tokio) the async twin of the sync kill test: the same outcomes from kill(), and async Drop must
// not block, locking the sync/async parity of the runas-aware kill path.
#[cfg(all(windows, feature = "tokio"))]
#[skuld::test]
async fn async_windows_kill_of_an_elevated_child_reports_what_happened(#[fixture(elevation)] _group: &Group) {
    require_unelevated();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind readiness listener");
    let addr = listener.local_addr().expect("local_addr").to_string();
    let nonce = common::payload::fresh_nonce();
    let exe = testbin();
    let mut c = common::tokio_command(common::Console::Hidden);
    c.args([
        exe.clone().into_os_string(),
        "block-on-socket".into(),
        addr.into(),
        nonce.clone().into(),
    ])
    .elevate();
    let mut child = c.spawn().await.expect("async runas spawn");

    // `Child::wait` is async and `&mut`, so the race is `select!` here and the helper's exit
    // arm just parks until this test stops watching.
    let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
    let (done_tx, done_rx) = tokio::sync::oneshot::channel();
    std::thread::spawn({
        let nonce = nonce.clone();
        move || {
            let payload = common::payload::accept_live_payload(
                listener,
                &nonce,
                common::payload::ExitWatch::custom(move || {
                    let _ = stop_rx.recv();
                    "the test stopped watching".into()
                }),
            );
            let _ = done_tx.send(payload);
        }
    });
    let mut payload = tokio::select! {
        payload = done_rx => payload.expect("accept thread ended without a payload"),
        status = child.wait() => panic!("the client exited ({status:?}) before its payload reported ready"),
    };
    drop(stop_tx);
    let killed = child.kill();
    assert_kill_matches_payload(&killed, &mut payload);
    drop(child); // must return promptly; the unterminable case is a unit test (see the sync twin)
    payload.release();
}

// The graphical tier: the tests that raise the authentication dialog. They run only where
// `.github/scripts/unattended-gui-elevation.py` has set the admin right to `allow`; elsewhere osascript
// hangs on the dialog (measured on a hosted runner). Like the others they fail without consent and list
// as ignored under `COSCA_TEST_ELEVATION=0`.
#[cfg(target_os = "macos")]
#[skuld::test]
fn gui_elevated_child_runs_as_root(#[fixture(elevation)] _group: &Group) {
    require_unelevated();
    let mut c = common::command(common::Console::Hidden);
    c.args(["/usr/bin/id", "-u"])
        .elevation_auth(cosca::elevation::Auth::Gui);
    c.stdin(cosca::Stdio::null()).unwrap();
    c.stdout(cosca::Stdio::pipe()).unwrap();
    let mut child = c.spawn().expect("gui-elevated spawn");
    let report = child.elevation().expect("an elevation report");
    assert_eq!(report.via, cosca::ElevatedVia::MacosOsascript);
    assert_eq!(report.stdio, cosca::ElevatedStdio::OsascriptRelay);
    // NOT dropped or killed before this returns: killing the front-end early would
    // leave the root payload running and its outcome unobservable.
    let out = child.communicate(None).expect("communicate");
    assert!(out.status.success(), "the elevated `id -u` failed: {out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "0",
        "the relayed stdout must show the elevated child ran as root"
    );
}

/// The elevated program runs in a `current_dir` that only root can enter.
///
/// Mutant: osascript itself is started in `current_dir`, so the spawn fails with `Error::Io` before the prompt.
#[cfg(target_os = "macos")]
#[skuld::test]
fn gui_elevated_child_runs_in_a_directory_only_root_can_enter(#[fixture(elevation)] _group: &Group) {
    require_unelevated();
    // Root's home, which macOS closes to every other user.
    let dir = std::path::Path::new("/private/var/root");
    let entered = std::fs::metadata(dir.join("."));
    assert!(
        matches!(&entered, Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied),
        "this user must not be able to enter {dir:?}: {entered:?}"
    );
    let mut c = common::command(common::Console::Hidden);
    c.args(["/bin/pwd", "-P"])
        .current_dir(dir)
        .elevation_auth(cosca::elevation::Auth::Gui);
    c.stdin(cosca::Stdio::null()).unwrap();
    c.stdout(cosca::Stdio::pipe()).unwrap();
    let mut child = c.spawn().expect("gui-elevated spawn");
    let out = child.communicate(None).expect("communicate");
    assert!(out.status.success(), "the elevated `pwd -P` failed: {out:?}");
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "/private/var/root");
}

// The group rules, as the live tests above see them: a re-exec of this binary on one live test,
// under chosen group variables. That test's body never runs in any of these, so they are safe on any
// host. They carry no label: the main Test lanes run them (the elevation lanes select by label and skip them).
mod group {
    use super::common::test_reexec::{command, suite_outcome, with_json_events, SuiteOutcome, NOCAPTURE};

    #[cfg(unix)]
    const LIVE_TEST: &str = "posix_elevated_child_runs_as_root_and_captures_uid";
    #[cfg(windows)]
    const LIVE_TEST: &str = "windows_elevated_child_writes_admin_marker";

    /// Re-execs this binary on exactly [`LIVE_TEST`] with the group's variables set as given (`None` removes them).
    fn run_live_test(
        extra: &[&str],
        group: Option<&str>,
        consent: Option<&str>,
        labels: Option<&str>,
    ) -> (SuiteOutcome, bool, String) {
        let mut cmd = command(std::env::current_exe().expect("current_exe"));
        cmd.args(["--test-threads=1", "--exact", LIVE_TEST, NOCAPTURE]);
        cmd.args(extra);
        with_json_events(&mut cmd);
        for (var, value) in [
            ("COSCA_TEST_ELEVATION", group),
            ("COSCA_TEST_ELEVATION_CONSENT", consent),
            ("SKULD_LABELS", labels),
        ] {
            match value {
                Some(value) => cmd.env(var, value),
                None => cmd.env_remove(var),
            };
        }
        let output = super::common::output_locked(&mut cmd).expect("re-exec this test binary");
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let outcome = suite_outcome(&output.stdout).expect("the child reports its suite");
        (outcome, output.status.success(), stdout)
    }

    /// The `failed` event of [`LIVE_TEST`] itself: only it carries the fixture's refusal (the whole output
    /// cannot tell, as skuld prints the unavailable-test list after every run).
    fn failure_message(stdout: &str) -> String {
        let failure = stdout
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .find(|event| event["type"] == "test" && event["event"] == "failed" && event["name"] == LIVE_TEST)
            .unwrap_or_else(|| panic!("no `failed` event for the test: {stdout}"));
        failure["stdout"].as_str().unwrap_or_default().to_owned()
    }

    /// Mutant: the group's `requires` never fails, so `=0` runs the test.
    #[skuld::test]
    fn group_zero_reports_ignored() {
        let (outcome, success, stdout) = run_live_test(&[], Some("0"), None, None);
        let expected = SuiteOutcome {
            test_count: 1,
            passed: 0,
            failed: 0,
            ignored: 1,
        };
        assert_eq!(outcome, expected, "{stdout}");
        assert!(success, "{stdout}");
    }

    /// Mutant: the live test returns early again, or the setup does not check consent.
    #[skuld::test]
    fn unset_consent_fails() {
        let (outcome, success, stdout) = run_live_test(&[], None, None, None);
        assert_eq!((outcome.test_count, outcome.failed), (1, 1), "{stdout}");
        assert_eq!(outcome.passed + outcome.ignored, 0, "{stdout}");
        assert!(!success, "{stdout}");
        assert!(
            failure_message(&stdout).contains("COSCA_TEST_ELEVATION_CONSENT=1"),
            "{stdout}"
        );
    }

    /// Mutant: any non-empty consent counts.
    #[skuld::test]
    fn consent_other_than_1_fails() {
        let (outcome, success, stdout) = run_live_test(&[], None, Some("yes"), None);
        assert_eq!((outcome.test_count, outcome.failed), (1, 1), "{stdout}");
        assert_eq!(outcome.passed + outcome.ignored, 0, "{stdout}");
        assert!(!success, "{stdout}");
        assert!(
            failure_message(&stdout).contains("COSCA_TEST_ELEVATION_CONSENT=1"),
            "{stdout}"
        );
    }

    /// Mutant: the setup grants a group that is off, so `--ignored` runs the body.
    #[skuld::test]
    fn group_zero_never_runs_the_body_under_run_ignored() {
        let (outcome, success, stdout) = run_live_test(&["--ignored"], Some("0"), None, None);
        assert_eq!((outcome.test_count, outcome.failed), (1, 1), "{stdout}");
        assert_eq!((outcome.passed, outcome.ignored), (0, 0), "{stdout}");
        assert!(!success, "{stdout}");
        // A body that ran would fail too (unprivileged, or not consented), so `failed` alone proves nothing.
        assert!(
            failure_message(&stdout).contains("setup failed: COSCA_TEST_ELEVATION=0"),
            "{stdout}"
        );
    }

    /// Mutant: the group's fixture carries no label, so `SKULD_LABELS=elevation` selects none of its tests.
    #[skuld::test]
    fn the_group_label_selects_its_tests() {
        let (outcome, _, stdout) = run_live_test(&[], Some("0"), None, Some("elevation"));
        assert_eq!(outcome.test_count, 1, "{stdout}");
        let (outcome, _, stdout) = run_live_test(&[], Some("0"), None, Some("!elevation"));
        assert_eq!(outcome.test_count, 0, "{stdout}");
    }
}

#[path = "../src/test_harness.rs"]
mod test_harness;

fn main() {
    common::install_log_capture();
    test_harness::run_suite()
}
