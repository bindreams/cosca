//! `launch_runas` hands `is_elevated()` to `Host::detect` in one inline call, and the host is
//! then only planned over, so a test could see the value only by elevating. That wiring is not
//! covered here: `detect_reports_the_elevation_it_is_given` pins that `detect` honours what it is given.

use crate::elevation::elevation_tests::facts;
use crate::elevation::{Auth, Backend};

#[skuld::test]
fn detect_reports_windows_os() {
    let h = crate::elevation::plan::Host::detect(
        &facts(Backend::Auto, Auth::Interactive),
        None,
        &crate::lookup::ErrorPolicy::STOP,
        false,
    );
    assert_eq!(h.os, crate::elevation::plan::Os::Windows);
}

/// Detection reports the privilege it is handed, not this process's.
#[skuld::test]
fn detect_reports_the_elevation_it_is_given() {
    for elevated in [true, false] {
        let h = crate::elevation::plan::Host::detect(
            &facts(Backend::Auto, Auth::Interactive),
            None,
            &crate::lookup::ErrorPolicy::STOP,
            elevated,
        );
        assert_eq!(h.elevated, elevated);
    }
}

/// Windows has no backend to find: a `path_var` holding programs leaves every front of `available` absent.
#[skuld::test]
fn detect_ignores_the_path_it_is_given() {
    let h = crate::elevation::plan::Host::detect(
        &facts(Backend::Auto, Auth::Interactive),
        Some(std::ffi::OsStr::new(r"C:\Windows\System32")),
        &crate::lookup::ErrorPolicy::STOP,
        false,
    );
    let a = &h.available;
    for front in [&a.sudo, &a.doas, &a.osascript] {
        assert!(matches!(front, crate::elevation::plan::FrontState::Absent), "{front:?}");
    }
    assert!(
        matches!(a.pkexec, crate::elevation::plan::FrontState::Absent),
        "{:?}",
        a.pkexec
    );
}

#[skuld::test]
fn integrity_level_is_always_answerable() {
    // Every Windows process has a mandatory integrity label; a `None` here means the
    // aligned two-call token read is broken, not that the runner lacks an answer. Fail
    // loud rather than let the cross-check below go vacuous.
    assert!(
        super::integrity_level().is_some(),
        "integrity_level() must resolve on any Windows runner"
    );
}

#[skuld::test]
fn is_elevated_agrees_with_integrity_level() {
    // Privilege-independent invariant (never assume ambient privilege): a full
    // (elevated) token runs at High+ integrity; a filtered token is Medium. This
    // cross-checks TokenElevation against the independent TokenIntegrityLevel class.
    use windows::Win32::System::SystemServices::SECURITY_MANDATORY_HIGH_RID;
    let elevated = super::is_elevated();
    let rid = super::integrity_level().expect("integrity level must be readable");
    let high = rid >= SECURITY_MANDATORY_HIGH_RID as u32;
    assert_eq!(
        elevated, high,
        "TokenElevation ({elevated}) disagrees with integrity RID {rid:#x} vs High"
    );
}

use crate::command::Command;
use crate::error::Error;
use crate::stdio::Stdio;
use crate::test_child::Console;

fn is_unsupported<T>(r: Result<T, Error>) -> bool {
    matches!(r, Err(Error::Unsupported { .. }))
}

/// `Io(InvalidInput)` naming `PATHEXT`: [`crate::lookup::windows::reject_unloadable_image`]'s refusal.
fn is_pathext_refusal<T>(r: Result<T, Error>) -> bool {
    matches!(r, Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::InvalidInput && e.to_string().contains("PATHEXT"))
}

/// The refusal's `detail`, for the tests that assert on the message and not only the variant.
fn unsupported_detail<T: std::fmt::Debug>(r: Result<T, Error>) -> String {
    match r {
        Err(Error::Unsupported { detail, .. }) => detail,
        other => panic!("expected Unsupported, got {other:?}"),
    }
}

#[skuld::test]
fn piped_stdio_is_unsupported() {
    let mut c = crate::test_child::command(Console::Hidden);
    c.args([r"C:\Windows\System32\whoami.exe"]).elevate();
    c.stdout(Stdio::pipe()).unwrap();
    assert!(is_unsupported(super::reject_unsupported_config(&c)));
}

#[skuld::test]
fn null_and_merge_stdio_are_unsupported() {
    let mut c = crate::test_child::command(Console::Hidden);
    c.args([r"C:\Windows\System32\whoami.exe"]).elevate();
    c.stdin(Stdio::null()).unwrap();
    assert!(is_unsupported(super::reject_unsupported_config(&c)));

    let mut c2 = crate::test_child::command(Console::Hidden);
    c2.args([r"C:\Windows\System32\whoami.exe"]).elevate();
    c2.stderr(Stdio::merge(crate::stdio::Fd::STDOUT)).unwrap();
    assert!(is_unsupported(super::reject_unsupported_config(&c2)));
}

#[skuld::test]
fn high_fd_is_unsupported() {
    let mut c = crate::test_child::command(Console::Hidden);
    c.args([r"C:\Windows\System32\whoami.exe"]).elevate();
    c.fd(3, Stdio::pipe_out()).unwrap();
    assert!(is_unsupported(super::reject_unsupported_config(&c)));
}

#[skuld::test]
fn env_and_contain_are_unsupported() {
    let mut c = crate::test_child::command(Console::Hidden);
    c.args([r"C:\Windows\System32\whoami.exe"]).elevate().env("FOO", "bar");
    assert!(is_unsupported(super::reject_unsupported_config(&c)));

    let mut c2 = crate::test_child::command(Console::Hidden);
    c2.args([r"C:\Windows\System32\whoami.exe"]).elevate().contain();
    assert!(is_unsupported(super::reject_unsupported_config(&c2)));
}

#[skuld::test]
fn inherit_only_is_accepted() {
    let mut c = crate::test_child::command(Console::Hidden);
    c.args([r"C:\Windows\System32\whoami.exe"]).elevate();
    c.stdout(Stdio::inherit()).unwrap();
    assert!(super::reject_unsupported_config(&c).is_ok());
}

/// A Windows-shaped host for the pure seam. Tests below drive [`super::plan_runas`] and never
/// `launch_runas_with_host`: on an `elevated: false` host the latter's fall-through is a real
/// `ShellExecuteExW(runas)`, so a probe that slipped past a check under test would raise a UAC
/// prompt and elevate the probe program under the test runner.
fn win_host(elevated: bool) -> crate::elevation::plan::Host {
    crate::elevation::plan::Host {
        elevated,
        available: crate::elevation::plan::BackendSet::default(),
        os: crate::elevation::plan::Os::Windows,
        arg_max: None,
    }
}

/// [`super::plan_runas`] for `c`, over the reading a spawn of `c` makes before its routes split
/// ([`spawn_env`](crate::child::spawn::windows_raw::spawn_env)).
fn plan(c: &crate::Command, host: &crate::elevation::plan::Host) -> Result<super::RunasStep, Error> {
    let env = crate::child::spawn::windows_raw::spawn_env(c)?;
    super::plan_runas(c, &env, host)
}

/// `prefix` + an interior NUL + `suffix` — the shape Win32 silently truncates at the NUL.
fn nul_between(prefix: &str, suffix: &str) -> std::ffi::OsString {
    use std::os::windows::ffi::OsStringExt;
    std::ffi::OsString::from_wide(
        &prefix
            .encode_utf16()
            .chain([0])
            .chain(suffix.encode_utf16())
            .collect::<Vec<u16>>(),
    )
}

#[skuld::test]
fn launch_runas_rejects_bad_config_before_the_short_circuit_regardless_of_privilege() {
    // Piped stdio must fail with Unsupported and never prompt — the gate runs BEFORE the
    // already-elevated short-circuit, so the verdict is identical for elevated=false/true.
    for elevated in [false, true] {
        let mut c = crate::test_child::command(Console::Hidden);
        c.args([r"C:\Windows\System32\whoami.exe"]).elevate();
        c.stdout(Stdio::pipe()).unwrap();
        assert!(
            is_unsupported(plan(&c, &win_host(elevated))),
            "piped elevated config must reject with elevated={elevated}"
        );
    }
}

#[skuld::test]
fn commandline_elevated_is_unsupported_on_windows_regardless_of_privilege() {
    for elevated in [false, true] {
        let mut c = crate::test_child::command(Console::Hidden);
        c.commandline("whoami").elevate();
        assert!(is_unsupported(plan(&c, &win_host(elevated))));
    }
}

/// An argv-less command is not a `commandline()` one. Both of these are reachable from the public
/// builder and neither calls `.commandline()`, so naming it sends the caller to audit a line of
/// their code that does not exist — and says nothing about the program they actually failed to
/// set. `executable()` alone is refused for the setter, the gate's first rule.
#[skuld::test]
fn an_argv_less_command_is_not_reported_as_a_commandline_command() {
    let mut by_executable = crate::test_child::command(Console::Hidden);
    by_executable.executable("x.exe").elevate();
    assert_eq!(
        unsupported_detail(plan(&by_executable, &win_host(false)).map(|_| ())),
        super::ARGV_REFUSALS.setter,
        "executable() only"
    );

    let mut bare = crate::test_child::command(Console::Hidden);
    bare.elevate();
    match plan(&bare, &win_host(false)) {
        Err(e @ Error::Unsupported { .. }) => {
            let msg = e.to_string();
            assert!(!msg.contains("commandline"), "none was set, got {msg}");
            assert!(
                msg.contains("empty command"),
                "the refusal must name the missing program, got {msg}"
            );
        }
        other => panic!("an argv-less elevate() must be refused, got {:?}", other.map(|_| "Ok")),
    }
}

/// The affirmative leg. Every other `plan_runas` test asserts a REFUSAL, so all of them would
/// still pass against a seam that refused everything — and "no consent prompt ever happens" is not
/// the property this file is pinning. A clean inherit-only request on an UNELEVATED host must
/// reach `Launch`, with every `SHELLEXECUTEINFOW` string built and NUL-terminated.
#[skuld::test]
fn a_clean_unelevated_request_plans_a_launch() {
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    // `Asked`: the plan's show command is the subject, and `no_window` would make it `SW_HIDE`.
    let mut c = crate::test_child::command(Console::Asked);
    c.args([r"C:\Windows\System32\whoami.exe", "/all"]).elevate();
    let launch = match plan(&c, &win_host(false)) {
        Ok(super::RunasStep::Launch(launch)) => launch,
        Ok(super::RunasStep::AlreadyElevated) => panic!("an unelevated host must not short-circuit"),
        Err(e) => panic!("a clean inherit-only request must not be refused: {e:?}"),
    };
    assert_eq!(
        launch.class_w,
        "exefile\0".encode_utf16().collect::<Vec<u16>>(),
        "the launch skips shell32's lookup by class"
    );
    for (field, w) in [
        ("lpVerb", &launch.verb_w),
        ("lpFile", &launch.file_w),
        ("lpParameters", &launch.params_w),
    ] {
        assert_eq!(w.last(), Some(&0), "{field} must be NUL-terminated: {w:?}");
        assert!(w.len() > 1, "{field} must carry the value, not just its terminator");
    }
    assert_eq!(
        launch.dir_w, None,
        "no current_dir() was set, so lpDirectory stays null"
    );
    assert_eq!(launch.show, SW_SHOWNORMAL);
}

/// A drive-relative `current_dir()` reaches `lpDirectory` completed, as on the unelevated routes:
/// with no `=Q:` (an elevated command forwards no environment, and this process has none), the
/// drive's root.
///
/// Mutant: `lpDirectory` is `Q:sub` as written, left for the consent launch to complete.
#[skuld::test]
fn a_drive_relative_current_dir_is_completed_for_the_launch() {
    assert_eq!(
        crate::Env::from_process().unwrap().get("=Q:"),
        None,
        "precondition: this process has no =Q:"
    );
    let mut c = crate::test_child::command(Console::Hidden);
    c.args([r"C:\Windows\System32\whoami.exe"])
        .current_dir("Q:sub")
        .elevate();
    let launch = match plan(&c, &win_host(false)) {
        Ok(super::RunasStep::Launch(launch)) => launch,
        Ok(super::RunasStep::AlreadyElevated) => panic!("an unelevated host must not short-circuit"),
        Err(e) => panic!("a drive-relative current_dir() must not be refused: {e:?}"),
    };
    assert_eq!(
        launch.dir_w.map(|w| String::from_utf16(&w).unwrap()),
        Some("Q:\\sub\0".to_owned())
    );
}

/// A plain relative `current_dir()` reaches `lpDirectory` completed against the cwd the spawn read.
///
/// Mutant: `lpDirectory` is `work` as written, left for the consent launch to complete.
#[skuld::test]
fn a_relative_current_dir_is_completed_for_the_launch() {
    let mut c = crate::test_child::command(Console::Hidden);
    c.args([r"C:\Windows\System32\whoami.exe"])
        .current_dir("work")
        .elevate();
    let env =
        crate::child::spawn::windows_raw::spawn_env_with(&c, || Ok(std::path::PathBuf::from(r"C:\stated"))).unwrap();
    let launch = match super::plan_runas(&c, &env, &win_host(false)) {
        Ok(super::RunasStep::Launch(launch)) => launch,
        Ok(super::RunasStep::AlreadyElevated) => panic!("an unelevated host must not short-circuit"),
        Err(e) => panic!("a relative current_dir() must not be refused: {e:?}"),
    };
    assert_eq!(
        launch.dir_w.map(|w| String::from_utf16(&w).unwrap()),
        Some("C:\\stated\\work\0".to_owned())
    );
}

/// `current_dir("")` with `elevate()` is `InvalidFilename`, whatever the caller's privilege.
///
/// Mutant: the elevated route answers another kind, or plans a launch with an empty `lpDirectory`.
#[skuld::test]
fn an_empty_current_dir_is_refused_on_the_elevated_route() {
    for elevated in [false, true] {
        let mut c = crate::test_child::command(Console::Hidden);
        c.args([r"C:\Windows\System32\whoami.exe"]).current_dir("").elevate();
        match plan(&c, &win_host(elevated)) {
            Err(Error::Io(e)) => assert_eq!(
                e.kind(),
                std::io::ErrorKind::InvalidFilename,
                "elevated={elevated}: {e}"
            ),
            other => panic!(
                "elevated={elevated}: expected Io(InvalidFilename), got {:?}",
                other.map(|_| "Ok")
            ),
        }
    }
}

/// A `%` in `current_dir()` is refused, whatever the caller's privilege: whether the consent
/// launch expands it in `lpDirectory` is unmeasured.
#[skuld::test]
fn a_percent_in_current_dir_is_refused() {
    for elevated in [false, true] {
        let mut c = crate::test_child::command(Console::Hidden);
        c.args([r"C:\Windows\System32\whoami.exe"])
            .current_dir(r"C:\work\%TEMP%")
            .elevate();
        match plan(&c, &win_host(elevated)) {
            Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::InvalidInput => {}
            other => panic!(
                "elevated={elevated}: expected Io(InvalidInput), got {:?}",
                other.map(|_| "Ok")
            ),
        }
    }
}

/// The `%` check judges the directory `lpDirectory` carries, the completed one: a relative or
/// drive-relative `current_dir()` is refused when this process's cwd holds a `%`, though the value
/// as written holds none, and the error names the value as written, the directory it completed to
/// and where the completion took that directory from. A fully qualified value reads no directory,
/// so its error names none. The process's cwd is read through `spawn_env_with`, so no test changes
/// it.
///
/// Mutant: the gate judges `cmd.get_current_dir()` as written, or the error names a source the completion did
/// not read.
#[skuld::test]
fn a_percent_in_the_completed_current_dir_is_refused() {
    const CWD: &str = "this process's current directory";
    for (written, process_cwd, completed, source) in [
        ("sub", r"C:\100%done", r"C:\100%done\sub", CWD),
        ("Q:sub", r"Q:\100%done", r"Q:\100%done\sub", CWD),
        (r"C:\work\..\100%", r"D:\clean", r"C:\100%", "normalised"),
    ] {
        let mut c = crate::test_child::command(Console::Hidden);
        c.args([r"C:\Windows\System32\whoami.exe"])
            .current_dir(written)
            .elevate();
        let env =
            crate::child::spawn::windows_raw::spawn_env_with(&c, || Ok(std::path::PathBuf::from(process_cwd))).unwrap();
        for elevated in [false, true] {
            let message = percent_refusal(super::plan_runas(&c, &env, &win_host(elevated)), written);
            for part in [format!("{written:?}"), format!("{completed:?}"), source.to_owned()] {
                assert!(message.contains(&part), "{written:?}: {message:?} lacks {part}");
            }
            if source != CWD {
                assert!(!message.contains(CWD), "{written:?}: {message:?}");
            }
        }
    }
}

/// The message of a `plan_runas` refusal with `InvalidInput`; panics on anything else.
fn percent_refusal(got: Result<super::RunasStep, Error>, written: &str) -> String {
    match got {
        Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::InvalidInput => e.to_string(),
        other => panic!("{written:?}: expected Io(InvalidInput), got {:?}", other.map(|_| "Ok")),
    }
}

/// The affirmative leg with a `current_dir()`: `lpDirectory` carries it, wide and NUL-terminated.
#[skuld::test]
fn a_clean_request_with_a_current_dir_plans_a_launch_in_it() {
    let mut c = crate::test_child::command(Console::Hidden);
    c.args([r"C:\Windows\System32\whoami.exe"])
        .current_dir(r"C:\Windows\Temp")
        .elevate();
    let launch = match plan(&c, &win_host(false)) {
        Ok(super::RunasStep::Launch(launch)) => launch,
        Ok(super::RunasStep::AlreadyElevated) => panic!("an unelevated host must not short-circuit"),
        Err(e) => panic!("a clean request with a current_dir() must not be refused: {e:?}"),
    };
    assert_eq!(
        launch.dir_w,
        Some(r"C:\Windows\Temp".encode_utf16().chain([0]).collect::<Vec<u16>>()),
        "lpDirectory is current_dir(), wide and NUL-terminated"
    );
}

#[skuld::test]
fn already_elevated_inherit_only_is_run_as_is() {
    // The RunAsIs branch: an inherit-only elevated request on an already-elevated host
    // passes the gate and short-circuits (no ShellExecuteEx).
    let mut c = crate::test_child::command(Console::Hidden);
    c.args([r"C:\Windows\System32\whoami.exe"]).elevate();
    assert!(matches!(
        plan(&c, &win_host(true)),
        Ok(super::RunasStep::AlreadyElevated)
    ));
}

/// `set` names each program on a command whose argv[0] is that program too, root or not, and with
/// whatever else the argv gate, the NUL checks and the batch gate would refuse; each must be
/// refused in the runas words. Only `reject_unsupported_config` comes first.
fn assert_setter_refused(setter: &str, set: fn(&mut Command, &str), programs: &[&str]) {
    let words = &super::ARGV_REFUSALS;
    for elevated in [false, true] {
        for &program in programs {
            let mut plain = crate::test_child::command(Console::Hidden);
            plain.args([program, "/all"]);
            let mut line = crate::test_child::command(Console::Hidden);
            line.commandline("whoami /all");
            let mut nul_arg = crate::test_child::command(Console::Hidden);
            nul_arg.args([std::ffi::OsString::from(program), nul_between("a", "b")]);
            let mut nul_cwd = crate::test_child::command(Console::Hidden);
            nul_cwd.args([program]).current_dir(nul_between(r"C:\w", "x"));
            for (what, mut c) in [
                ("a plain argv", plain),
                ("commandline()", line),
                ("no input", crate::test_child::command(Console::Hidden)),
                ("a NUL in an argument", nul_arg),
                ("a NUL in current_dir()", nul_cwd),
            ] {
                set(&mut c, program);
                c.elevate();
                let at = format!("elevated={elevated}, {setter}({program:?}), {what}");
                match plan(&c, &win_host(elevated)) {
                    Err(Error::Unsupported {
                        op, platform, detail, ..
                    }) => {
                        assert_eq!(platform, "windows", "{at}");
                        assert_eq!(op, format!("elevation of a program set by {setter}()"), "{at}");
                        assert_eq!(detail, words.setter, "{at}");
                    }
                    other => panic!("{at}: expected the setter refusal, got {:?}", other.map(|_| "Ok")),
                }
            }
            // `reject_unsupported_config` is the one gate ahead of it.
            let mut env = crate::test_child::command(Console::Hidden);
            env.args([program]).env("A", "1");
            set(&mut env, program);
            env.elevate();
            let detail = unsupported_detail(plan(&env, &win_host(elevated)).map(|_| ()));
            assert!(
                detail.contains("environment"),
                "elevated={elevated}, {setter}({program:?}): {detail}"
            );
        }
    }
}

/// Mutant: the gate's setter rule matches `raw_executable()` alone.
#[skuld::test]
fn an_elevated_executable_is_refused() {
    assert_setter_refused(
        "executable",
        |c, p| {
            c.executable(p);
        },
        &[r"C:\Windows\System32\whoami.exe", "whoami", r"C:\t\setup.bat"],
    );
}

/// Mutant: the gate's setter rule matches `executable()` alone.
#[skuld::test]
fn an_elevated_raw_executable_is_refused() {
    assert_setter_refused(
        "raw_executable",
        |c, p| {
            c.raw_executable(p);
        },
        &[r"C:\Windows\System32\whoami.exe", "tool.exe", r"C:\t\setup.bat"],
    );
}

/// The consent path applies [`crate::lookup::windows::reject_unloadable_image`] to argv[0]: an absolute
/// extensionless `lpFile` may still be PATHEXT-completed by `ShellExecuteEx` (measured without a
/// class, unmeasured for the `exefile` consent launch).
#[skuld::test]
fn an_extensionless_absolute_argv0_program_is_refused_on_the_consent_path() {
    for n in [r"C:\tools\setup", r"C:\tools\setup.bat.exe.lnk"] {
        let mut c = crate::test_child::command(Console::Hidden);
        c.args([n]).elevate();
        match plan(&c, &win_host(false)) {
            Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::InvalidInput => {
                assert!(
                    e.to_string().contains("PATHEXT"),
                    "{n:?}: the reason must be named: {e}"
                );
            }
            other => panic!("{n:?}: expected Io(InvalidInput), got {:?}", other.map(|_| "Ok")),
        }
    }
}

/// The allowlist is part of `shell_file::reject_elevated_program`, which runs above the
/// short-circuit, so an already-elevated caller gets the same refusal though it re-spawns through
/// `CreateProcessW`, which assumes no default extension.
#[skuld::test]
fn an_extensionless_absolute_argv0_program_is_refused_when_already_elevated_too() {
    let mut c = crate::test_child::command(Console::Hidden);
    c.args([r"C:\tools\setup"]).elevate();
    assert!(is_pathext_refusal(plan(&c, &win_host(true)).map(|_| ())));
}

/// Negative control: a loadable image name still plans a launch.
#[skuld::test]
fn an_absolute_argv0_exe_or_com_program_plans_a_launch() {
    for n in [r"C:\tools\setup.exe", r"C:\tools\SETUP.COM"] {
        let mut c = crate::test_child::command(Console::Hidden);
        c.args([n]).elevate();
        assert!(
            matches!(plan(&c, &win_host(false)), Ok(super::RunasStep::Launch(_))),
            "{n:?} must plan a launch"
        );
    }
}

/// argv[0] is passed to `ShellExecuteEx` as written, so an extensionless one could be
/// PATHEXT-completed. The bare `whoami` is not fully qualified either; the allowlist refuses it
/// first.
#[skuld::test]
fn an_extensionless_search_program_is_refused_on_the_consent_path() {
    for (via, c) in search_commands(&[r"C:\tools\setup", "whoami"]) {
        match plan(&c, &win_host(false)) {
            Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::InvalidInput => {
                assert!(
                    e.to_string().contains("PATHEXT"),
                    "{via}: the reason must be named: {e}"
                );
            }
            other => panic!("{via}: expected Io(InvalidInput), got {:?}", other.map(|_| "Ok")),
        }
    }
}

/// Negative control for argv[0]. Fully qualified: a bare `whoami.exe` is
/// refused (see `launch_runas_refuses_a_program_that_is_not_fully_qualified`).
#[skuld::test]
fn a_search_exe_or_com_program_plans_a_launch() {
    for (via, c) in search_commands(&[r"C:\tools\setup.exe", r"C:\Windows\System32\WHOAMI.COM"]) {
        assert!(
            matches!(plan(&c, &win_host(false)), Ok(super::RunasStep::Launch(_))),
            "{via} must plan a launch"
        );
    }
}

/// The batch gate applies to every arm, before the planner, and judges the name Win32 normalises
/// the token to — a stream piece included, on a token ending in `.exe`/`.com`.
#[skuld::test]
fn a_search_batch_reached_through_normalisation_is_refused_regardless_of_privilege() {
    let probes = [
        r"C:\t\setup.bat.",
        r"C:\t\setup.bat ",
        r"C:\t\.bat",
        r"C:\t\setup.bat:.exe",
    ];
    for elevated in [false, true] {
        for (via, c) in search_commands(&probes) {
            let detail = unsupported_detail(plan(&c, &win_host(elevated)).map(|_| ()));
            assert!(
                detail.contains("CVE-2024-24576"),
                "elevated={elevated}, {via}: {detail}"
            );
        }
    }
}

/// Each name as a bare argv[0], the one way a token reaches `lpFile`.
fn search_commands(names: &[&str]) -> Vec<(String, Command)> {
    let mut out = Vec::new();
    for &n in names {
        let mut argv = crate::test_child::command(Console::Hidden);
        argv.args([n]).elevate();
        out.push((format!("args([{n:?}])"), argv));
    }
    out
}

// ===== creation-flag intents on the consent-prompt path =====

/// `ShellExecuteEx` takes a show-command and no creation-flag word, so this is the only knob the
/// consent launch has for the window-suppression intent. Two inputs, two values: a constant
/// implementation fails one of the pair.
#[skuld::test]
fn runas_hides_the_window_when_no_window_is_requested() {
    use crate::command::flags::FlagsRequest;
    use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;
    let flags = FlagsRequest {
        no_window: true,
        ..Default::default()
    };
    assert_eq!(super::runas_show_command(&flags), SW_HIDE);
}

#[skuld::test]
fn runas_shows_the_window_by_default() {
    use crate::command::flags::FlagsRequest;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    assert_eq!(super::runas_show_command(&FlagsRequest::default()), SW_SHOWNORMAL);
}

/// The consent launch accepts no creation flags at all, so a raw word is refused rather than
/// silently dropped. Stated over the RECORDED state, not "a method was called": `creation_flags(0)`
/// requests nothing, so there is nothing to refuse.
#[skuld::test]
fn elevation_rejects_raw_creation_flags() {
    let mut c = crate::test_child::command(Console::Hidden);
    c.args([r"C:\Windows\System32\whoami.exe"])
        .elevate()
        .creation_flags(0x0000_0040);
    let detail = unsupported_detail(super::reject_unsupported_config(&c));
    crate::error::assert_detail_is_not_hard_wrapped(&detail);
}

#[skuld::test]
fn elevation_accepts_a_zero_creation_flags_word() {
    let mut c = crate::test_child::command(Console::Hidden);
    c.args([r"C:\Windows\System32\whoami.exe"]).elevate().creation_flags(0);
    assert!(super::reject_unsupported_config(&c).is_ok());
}

#[skuld::test]
fn elevation_rejects_detached() {
    let mut c = crate::test_child::command(Console::Hidden);
    c.args([r"C:\Windows\System32\whoami.exe"]).elevate().detached();
    let detail = unsupported_detail(super::reject_unsupported_config(&c));
    crate::error::assert_detail_is_not_hard_wrapped(&detail);
}

/// A visible console of its own is a creation flag, and the consent launch takes none.
#[skuld::test]
fn elevation_rejects_new_console() {
    let mut c = crate::test_child::command(Console::Asked);
    c.args([r"C:\Windows\System32\whoami.exe"]).elevate().new_console();
    let detail = unsupported_detail(super::reject_unsupported_config(&c));
    assert!(detail.contains("new_console"), "{detail}");
    crate::error::assert_detail_is_not_hard_wrapped(&detail);
}

/// An explicit process-group request, either value, is refused whoever the caller is: the consent
/// launch cannot carry it, and the verdict is a property of the request. Unset requests nothing.
#[skuld::test]
fn elevation_rejects_an_explicit_process_group_request() {
    for group in [true, false] {
        let mut c = crate::test_child::command(Console::Hidden);
        c.args([r"C:\Windows\System32\whoami.exe"])
            .elevate()
            .new_process_group(group);
        let detail = unsupported_detail(super::reject_unsupported_config(&c));
        assert!(detail.contains("new_process_group"), "{detail}");
        crate::error::assert_detail_is_not_hard_wrapped(&detail);
    }
}

#[skuld::test]
fn elevation_accepts_an_unset_process_group() {
    let mut c = crate::test_child::command(Console::Hidden);
    c.args([r"C:\Windows\System32\whoami.exe"]).elevate();
    assert!(super::reject_unsupported_config(&c).is_ok());
}

#[skuld::test]
fn elevation_rejects_breakaway() {
    let mut c = crate::test_child::command(Console::Hidden);
    c.args([r"C:\Windows\System32\whoami.exe"])
        .elevate()
        .breakaway_from_job();
    let detail = unsupported_detail(super::reject_unsupported_config(&c));
    crate::error::assert_detail_is_not_hard_wrapped(&detail);
}

/// The one flag intent that survives the gate — which is the whole of the elevated half of the
/// window-suppression feature. Without this leg, a future tightening could take it away again in
/// silence, and the three rejections above would all still pass.
#[skuld::test]
fn elevation_accepts_no_window() {
    let mut c = crate::test_child::command(Console::Hidden);
    c.args([r"C:\Windows\System32\whoami.exe"]).elevate().no_window();
    assert!(super::reject_unsupported_config(&c).is_ok());
}

// ===== interior NULs must be refused, not silently truncated =====

/// `PCWSTR` stops at the first NUL, so every `SHELLEXECUTEINFOW` string field is TRUNCATED rather
/// than rejected when it contains one. Each truncation changes what an ELEVATED process does:
/// a different image loads, a different working directory applies, or the argument line is cut
/// short. The raw `CreateProcessW` backend already refuses all three via its own NUL checks, so
/// leaving them unchecked here would make THIS divergence depend on whether `.elevate()` was
/// called. A separate, still-open divergence — `ShellExecuteEx` resolving a program
/// `CreateProcessW` would refuse, whether by PATHEXT-completing an extension-less token or by
/// another registered `runas` association (`.lnk`, `.vbs`, `.msc`, …) — is not closed here.
///
/// Tested directly on the builder rather than through `ShellExecuteExW`, so it needs no UAC
/// prompt and no elevated child.
#[skuld::test]
fn wide_nul_refuses_an_interior_nul_in_any_value() {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;

    // A value whose FIRST unit is NUL, and one where the NUL hides in the middle — the second is
    // the dangerous shape, because it looks like a perfectly ordinary path until Win32 cuts it.
    for units in [
        vec![0u16],
        "C:\\a\\b.exe\0junk".encode_utf16().collect::<Vec<u16>>(),
        "D:\\work\0junk".encode_utf16().collect::<Vec<u16>>(),
    ] {
        let value = OsString::from_wide(&units);
        let got = super::wide_nul("probe field", &value);
        assert!(
            got.is_err(),
            "an interior NUL must be refused, not truncated to {:?}",
            value.to_string_lossy().split('\0').next().unwrap()
        );
        match got.unwrap_err() {
            Error::Io(e) => {
                assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput, "{e:?}");
                assert!(
                    e.to_string().contains("probe field"),
                    "refusal must name the field: {e}"
                );
            }
            other => panic!("expected Io(InvalidInput), got {other:?}"),
        }
    }
}

/// The ordinary case still works, so the guard above is gating NULs rather than rejecting
/// everything — and the result really is NUL-TERMINATED, which is what `PCWSTR` requires.
#[skuld::test]
fn wide_nul_accepts_an_ordinary_value_and_terminates_it() {
    let w = super::wide_nul("program path", std::ffi::OsStr::new("C:\\tools\\app.exe")).unwrap();
    assert_eq!(w.last(), Some(&0), "the buffer must be NUL-terminated: {w:?}");
    assert!(!w[..w.len() - 1].contains(&0), "no interior NUL in a clean value");
}

/// That `plan_runas` refuses a truncating NUL in each caller-supplied field and names that field.
///
/// A call site that ESCAPED the check comes back `Ok(Launch)`, which the fall-through arm below
/// panics on. That is the whole reason this drives the pure seam: on `launch_runas_with_host` the
/// same escape would hand the probe to `ShellExecuteExW` and raise a UAC prompt under the test
/// runner.
///
/// One leg per field a caller can poison — `lpFile`, `lpParameters`, `lpDirectory`. A single-argv,
/// no-cwd probe only reaches `lpFile`: with an empty joined parameter line and `cmd.get_current_dir() == None`,
/// dropping either of the other two checks leaves every test green, which is exactly the gap this
/// test exists to close. Each leg also asserts the detail names ITS field, not just `InvalidInput`
/// — a swap that trips the right error kind but blames the wrong field would otherwise still pass.
///
/// The `lpFile` leg lands on the batch gate and the `lpParameters` leg on the per-element check.
/// `verb_w` is the literal `"runas"`, so it has no leg.
///
/// Run for both privilege levels because the check now sits above the short-circuit: an
/// already-elevated caller must get the same refusal, not a silent `AlreadyElevated`.
#[skuld::test]
fn launch_runas_refuses_a_truncating_nul_regardless_of_privilege() {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;

    let nul_path = OsString::from_wide(
        &r"Z:\cosca-nonexistent\x.exe"
            .encode_utf16()
            .chain([0])
            .chain("junk".encode_utf16())
            .collect::<Vec<u16>>(),
    );

    let clean = OsString::from(r"Z:\cosca-nonexistent\x.exe");
    for elevated in [false, true] {
        // lpFile, lpParameters, lpDirectory — one probe each, every other field clean so the
        // refusal can only have come from the field under test.
        let mut by_program = crate::test_child::command(Console::Hidden);
        by_program.args([nul_path.clone()]).elevate();

        let mut by_argument = crate::test_child::command(Console::Hidden);
        by_argument.args([clean.clone(), nul_path.clone()]).elevate();

        let mut by_cwd = crate::test_child::command(Console::Hidden);
        by_cwd.args([clean.clone()]).current_dir(&nul_path).elevate();

        for (field, needle, c) in [
            ("lpFile", "program path", &by_program),
            ("lpParameters", "argument 1", &by_argument),
            ("lpDirectory", "working directory", &by_cwd),
        ] {
            match plan(c, &win_host(elevated)) {
                Err(Error::Io(e)) => {
                    assert_eq!(
                        e.kind(),
                        std::io::ErrorKind::InvalidInput,
                        "elevated={elevated} {field}: expected the NUL refusal, got {e:?}"
                    );
                    assert!(
                        e.to_string().contains(needle),
                        "elevated={elevated} {field}: refusal must name the field ({needle:?}), got {e}"
                    );
                }
                other => panic!(
                    "elevated={elevated} {field}: a truncating NUL must be refused at the call \
                     site, got {:?}",
                    other.map(|_| "Ok")
                ),
            }
        }
    }
}

/// A `.bat`/`.cmd` SPELLED IN THE TOKEN must be refused here as on every other backend.
/// `ShellExecuteEx`'s `runas` resolves the `batfile` association through `cmd.exe` and substitutes
/// `lpParameters` into `%*` unescaped, while `join_wide` quotes only for whitespace — so an
/// argument like `a&calc` is command injection into an ELEVATED shell (CVE-2024-24576).
///
/// Scope, so this test is not read as proving more than it does: the gate keys on the caller's
/// string, and `ShellExecuteEx` resolves the file. An extension-less `args(["setup", "a&calc"])`
/// passes it; `shell_file::reject_elevated_program` refuses that one, which is neither an
/// `.exe`/`.com` nor fully qualified.
///
/// Privilege-independent for the same reason as the config gate: the already-elevated caller
/// falls through to a backend that refuses this, so refusing it here keeps the verdict a property
/// of the request rather than of the host.
#[skuld::test]
fn launch_runas_refuses_a_batch_program_regardless_of_privilege() {
    for elevated in [false, true] {
        for probe in ["setup.bat", "setup.cmd", "SETUP.BAT"] {
            let mut c = crate::test_child::command(Console::Hidden);
            c.args([probe, "a&calc"]).elevate();
            assert!(
                is_unsupported(plan(&c, &win_host(elevated)).map(|_| ())),
                "elevated={elevated}: {probe:?} must be refused before ShellExecuteEx hands it to cmd.exe"
            );
        }
    }
}

/// An absolute argv[0] batch file reached only through Win32 normalisation is refused as the batch
/// file it is, before the planner, so the verdict does not depend on privilege.
#[skuld::test]
fn launch_runas_refuses_an_absolute_argv0_batch_reached_through_normalisation_regardless_of_privilege() {
    for elevated in [false, true] {
        // Trailing dot; one trailing space; a file named `.bat`.
        for probe in [r"C:\t\setup.bat.", r"C:\t\setup.bat ", r"C:\t\.bat"] {
            let mut c = crate::test_child::command(Console::Hidden);
            c.args([probe, "a&calc"]).elevate();
            let detail = unsupported_detail(plan(&c, &win_host(elevated)).map(|_| ()));
            assert!(
                detail.contains("CVE-2024-24576"),
                "elevated={elevated}, {probe:?}: {detail}"
            );
        }
    }
}

/// A stream suffix whose last piece ends `.exe`/`.com` behind a batch-named piece passes
/// `shell_file`, which reads the whole string's suffix, and is refused by the batch gate alone,
/// which reads every stream piece. Why the elevated route keeps both gates.
#[skuld::test]
fn a_batch_behind_a_stream_suffix_is_refused_by_the_batch_gate_the_allowlist_passes() {
    let probes = [
        r"C:\x.bat:y.exe",
        r"C:\x.bat.:y.exe",
        // One space before the `:`.
        r"C:\x.bat :y.exe",
        r"C:\x.exe:p.bat:y.exe",
        r"C:\x.cmd:y.com",
        r"\\srv\sh\x.bat:y.exe",
        r"C:\t\setup.bat:.exe",
        r"\\?\C:\x.bat:y.exe",
        r"\\?\UNC\srv\sh\x.bat:y.exe",
        r"\\.\C:\x.bat:y.exe",
    ];
    for probe in probes {
        assert!(
            super::shell_file::reject_elevated_program(std::path::Path::new(probe)).is_ok(),
            "premise: the allowlist passes {probe:?}"
        );
        for elevated in [false, true] {
            let mut c = crate::test_child::command(Console::Hidden);
            c.args([probe, "a&calc"]).elevate();
            let detail = unsupported_detail(plan(&c, &win_host(elevated)).map(|_| ()));
            assert!(
                detail.contains("CVE-2024-24576"),
                "elevated={elevated}, {probe:?}: {detail}"
            );
        }
    }
}

/// A token ShellExecuteEx would complete by lookup is refused: an extension-less one can become
/// `setup.bat` (`PathResolveW` with `PRF_TRYPROGRAMEXTENSIONS`), and any other extension runs
/// through its association.
#[skuld::test]
fn launch_runas_refuses_a_program_not_ending_in_exe_or_com() {
    for elevated in [false, true] {
        for probe in [
            r"C:\tools\setup",
            "setup",
            "setup.lnk",
            "setup.msc",
            r"C:\tools\setup.exe.",
        ] {
            let mut c = crate::test_child::command(Console::Hidden);
            c.args([probe, "a&calc"]).elevate();
            assert!(
                is_pathext_refusal(plan(&c, &win_host(elevated)).map(|_| ())),
                "elevated={elevated}: {probe:?} may be completed or dispatched by ShellExecuteEx"
            );
        }
    }
}

/// An elevated program that is not fully qualified is refused: a relative or bare token leaves
/// ShellExecuteEx a lookup to make, App Paths included, which is unmeasured for the consent launch.
#[skuld::test]
fn launch_runas_refuses_a_program_that_is_not_fully_qualified() {
    for elevated in [false, true] {
        for probe in ["whoami.exe", r"tools\setup.exe", r"\tools\setup.exe", "C:setup.exe"] {
            let mut c = crate::test_child::command(Console::Hidden);
            c.args([probe]).elevate();
            assert!(
                is_unsupported(plan(&c, &win_host(elevated)).map(|_| ())),
                "elevated={elevated}: {probe:?} is not fully qualified"
            );
        }
    }
}

/// A token ShellExecuteEx rewrites before it opens it is refused, whatever it rewrites to: a
/// quoted batch path and a percent-encoded `file:` URL both open `setup.bat`. The quote is refused
/// as a quote; the rest end in no `.exe`/`.com`.
#[skuld::test]
fn launch_runas_refuses_a_token_shell_execute_rewrites() {
    for elevated in [false, true] {
        let mut c = crate::test_child::command(Console::Hidden);
        c.args([r#""C:\tools\setup.bat""#, "a&calc"]).elevate();
        assert!(
            is_unsupported(plan(&c, &win_host(elevated)).map(|_| ())),
            "elevated={elevated}: a quote is refused"
        );
        for probe in ["file:///C:/tools/setup%2Ebat", "shell:startup", r"C:\tools\%X%"] {
            let mut c = crate::test_child::command(Console::Hidden);
            c.args([probe, "a&calc"]).elevate();
            assert!(
                is_pathext_refusal(plan(&c, &win_host(elevated)).map(|_| ())),
                "elevated={elevated}: {probe:?} is not a fully qualified image path without a quote"
            );
        }
    }
}

/// A NUL-truncated path that only LOOKS like a batch file (`C:\tools\setup` + NUL + `.bat`): Win32
/// launches `C:\tools\setup`, a different program than the caller named and no batch file at all.
/// Whichever gate refuses it must therefore say NUL and not CVE-2024-24576, or the caller is sent
/// to audit a vector they do not carry while the wrong image still runs elevated.
#[skuld::test]
fn nul_bearing_batch_looking_path_is_diagnosed_as_a_nul_not_a_batch_refusal() {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;

    let nul_bat = OsString::from_wide(
        &r"C:\tools\setup"
            .encode_utf16()
            .chain([0])
            .chain(".bat".encode_utf16())
            .collect::<Vec<u16>>(),
    );
    // `\0` is not a path separator, so `extension()` reads `bat` straight through it — the reason
    // the gate refuses the NUL ahead of its batch rule. Derived in `reject_batch_path_on`'s doc.
    assert_eq!(
        std::path::Path::new(&nul_bat).extension().map(|e| e.to_string_lossy()),
        Some("bat".into()),
        "premise: the token's extension is misleading"
    );
    assert!(
        matches!(
            crate::child::spawn::reject_batch_path(std::path::Path::new(&nul_bat)),
            Err(Error::Io(ref e)) if e.kind() == std::io::ErrorKind::InvalidInput
        ),
        "premise: the shared gate refuses this as a NUL too, never as a batch file"
    );
    for elevated in [false, true] {
        let mut c = crate::test_child::command(Console::Hidden);
        c.args([nul_bat.clone()]).elevate();
        match plan(&c, &win_host(elevated)) {
            Err(Error::Io(e)) => {
                assert_eq!(
                    e.kind(),
                    std::io::ErrorKind::InvalidInput,
                    "elevated={elevated}: expected the NUL refusal, got {e:?}"
                );
                // The kind alone lets "right kind, blamed the wrong field" pass — which is the
                // misattribution this test exists to catch, one level down.
                assert!(
                    e.to_string().contains("program path"),
                    "elevated={elevated}: the refusal must blame the program path, got {e}"
                );
            }
            other => panic!(
                "elevated={elevated}: a NUL-bearing batch-looking path must be diagnosed as a NUL, \
                 got {:?}",
                other.map(|_| "Ok")
            ),
        }
    }
}

/// The mirror shape: `setup.bat` + NUL + `junk`, which Win32 truncates back to the real batch file
/// `setup.bat`. Its extension is the one the batch rule could plausibly claim, so this pins that
/// the caller is still told about the NUL — their actual defect — and not about batch escaping.
#[skuld::test]
fn a_nul_after_a_batch_extension_is_blamed_on_the_nul_not_the_batch_gate() {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;

    let bat_nul = OsString::from_wide(
        &r"C:\tools\setup.bat"
            .encode_utf16()
            .chain([0])
            .chain("junk".encode_utf16())
            .collect::<Vec<u16>>(),
    );
    // Premise: the shared gate refuses this token too, as a NUL — so an `Unsupported` arriving
    // below could only be the batch rule jumping the NUL it is ordered behind.
    assert!(
        matches!(
            crate::child::spawn::reject_batch_path(std::path::Path::new(&bat_nul)),
            Err(Error::Io(ref e)) if e.kind() == std::io::ErrorKind::InvalidInput
        ),
        "premise: the shared gate refuses this as a NUL"
    );
    for elevated in [false, true] {
        let mut c = crate::test_child::command(Console::Hidden);
        c.args([bat_nul.clone(), OsString::from("a&calc")]).elevate();
        match plan(&c, &win_host(elevated)) {
            Err(Error::Io(e)) => {
                assert_eq!(
                    e.kind(),
                    std::io::ErrorKind::InvalidInput,
                    "elevated={elevated}: expected the NUL refusal, got {e:?}"
                );
                assert!(
                    e.to_string().contains("program path"),
                    "elevated={elevated}: the refusal must blame the program path, got {e}"
                );
            }
            other => panic!(
                "elevated={elevated}: a NUL that truncates back to a real batch file must be \
                 blamed on the NUL, got {:?}",
                other.map(|_| "Ok")
            ),
        }
    }
}

/// WHICH field a MULTI-poisoned request names. Every leg above poisons exactly one, so none of
/// them pins the order. The program is judged first, as on the raw backend, so a poisoned program
/// path is named ahead of a poisoned argument or directory.
#[skuld::test]
fn a_poisoned_program_path_is_named_before_a_poisoned_argument_or_directory() {
    for elevated in [false, true] {
        let mut by_argument = crate::test_child::command(Console::Hidden);
        by_argument
            .args([nul_between(r"C:\tools\setup.bat", "junk"), nul_between("x", "y")])
            .current_dir(nul_between(r"C:\work", "junk"))
            .elevate();
        let mut by_cwd = crate::test_child::command(Console::Hidden);
        by_cwd
            .args([nul_between(r"C:\tools\setup.bat", "junk")])
            .current_dir(nul_between(r"C:\work", "junk"))
            .elevate();
        for (other_field, c) in [("argument 1", &by_argument), ("working directory", &by_cwd)] {
            match plan(c, &win_host(elevated)) {
                Err(Error::Io(e)) => {
                    assert_eq!(
                        e.kind(),
                        std::io::ErrorKind::InvalidInput,
                        "elevated={elevated}: expected the NUL refusal, got {e:?}"
                    );
                    assert!(
                        e.to_string().contains("program path"),
                        "elevated={elevated}: the program path outranks the {other_field}, got {e}"
                    );
                }
                other => panic!(
                    "elevated={elevated}: a truncating NUL must be refused, got {:?}",
                    other.map(|_| "Ok")
                ),
            }
        }
    }
}

/// The program is judged first, as on the raw backend.
#[skuld::test]
fn the_batch_gate_is_named_before_a_poisoned_working_directory() {
    for elevated in [false, true] {
        let mut c = crate::test_child::command(Console::Hidden);
        c.args([std::ffi::OsString::from(r"C:\tools\setup.bat")])
            .current_dir(nul_between(r"C:\work", "junk"))
            .elevate();
        let detail = unsupported_detail(plan(&c, &win_host(elevated)).map(|_| ()));
        assert!(detail.contains("CVE-2024-24576"), "elevated={elevated}: {detail}");
    }
}

/// The program is judged first, as on the raw backend.
#[skuld::test]
fn the_batch_gate_is_named_before_a_poisoned_argument() {
    for elevated in [false, true] {
        let mut c = crate::test_child::command(Console::Hidden);
        c.args([std::ffi::OsString::from(r"C:\tools\setup.bat"), nul_between("x", "y")])
            .elevate();
        let detail = unsupported_detail(plan(&c, &win_host(elevated)).map(|_| ()));
        assert!(detail.contains("CVE-2024-24576"), "elevated={elevated}: {detail}");
    }
}

/// Every non-empty subset of the fields both backends check for a NUL (program, working directory,
/// argument) poisoned at once: the elevated launch and the raw `CreateProcessW` backend give the
/// same refusal, so they check the fields in one order and word each refusal alike: a wording
/// difference reads to a caller as two different defects.
///
/// The raw request names the program a second time, in `executable()`, to take the raw route; the
/// elevated launch refuses that setter, so its request omits it. A clean program is this test
/// binary: the raw lookup refuses a missing one before the arguments. Every row carries a NUL, so
/// the raw spawn is refused before `CreateProcessW`.
#[skuld::test]
fn every_poisoned_subset_of_the_shared_fields_gets_one_refusal_on_the_elevated_and_raw_backends() {
    let exe = std::env::current_exe().expect("current_exe");
    let poisoned_program = nul_between(&exe.to_string_lossy(), "junk");
    let poisoned_dir = nul_between(r"C:\work", "junk");
    let poisoned_argument = nul_between("x", "y");
    for row in 1..8u8 {
        let (program, dir, argument) = (row & 1 != 0, row & 2 != 0, row & 4 != 0);
        let label = format!("program={program} directory={dir} argument={argument}");
        let program = if program {
            poisoned_program.clone()
        } else {
            exe.clone().into_os_string()
        };
        let argument = if argument {
            poisoned_argument.clone()
        } else {
            "x".into()
        };

        let mut elevated = crate::test_child::command(Console::Hidden);
        elevated.args([&program, &argument]).elevate();
        let mut raw = crate::test_child::command(Console::Hidden);
        raw.executable(&program).args([&program, &argument]);
        if dir {
            elevated.current_dir(&poisoned_dir);
            raw.current_dir(&poisoned_dir);
        }

        let elevated = match plan(&elevated, &win_host(false)) {
            Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::InvalidInput => e.to_string(),
            other => panic!(
                "{label}: elevated: expected the NUL refusal, got {:?}",
                other.map(|_| "Ok")
            ),
        };
        let raw = match crate::child::spawn::failure::expect_not_started(raw.spawn().expect_err(&label)) {
            Error::Io(e) if e.kind() == std::io::ErrorKind::InvalidInput => e.to_string(),
            other => panic!("{label}: raw: expected the NUL refusal, got {other:?}"),
        };
        assert_eq!(elevated, raw, "{label}: the backends name different fields");
    }
}

/// A program refused on its shape is named before a poisoned working directory or argument, by the
/// elevated launch, by the std route, and by the raw backend through either setter and through
/// neither. Every row carries a NUL, so no spawn reaches `CreateProcessW` even if it admits the
/// program.
///
/// Mutants: `plan_runas` reads the directory or the arguments before `reject_elevated_program`;
/// `exact_in` reads the directory before the program; `Name::new` admits a verbatim share-less UNC
/// name; the std route leaves the program to std; `target` reads the directory before the program
/// with neither setter.
#[skuld::test]
fn a_shape_refused_program_is_named_before_the_directory_and_the_arguments_on_both_backends() {
    use std::ffi::OsString;

    for program in [
        r"C:\t\",
        r"C:\t\.",
        r"\\?\C:\t\",
        r"\\tool.exe",
        r"\\srv\\x.exe",
        r"\\?\UNC\\x\t.exe",
        r"\\.\UNC\\x\t.exe",
        "//?/UNC//x/t.exe",
    ] {
        for (bad_dir, bad_argument) in [(true, false), (false, true), (true, true)] {
            let argument = if bad_argument {
                nul_between("x", "y")
            } else {
                OsString::from("x")
            };
            let request = |setter: fn(&mut crate::Command, &str)| {
                let mut c = crate::test_child::command(Console::Hidden);
                c.args([OsString::from(program), argument.clone()]);
                if bad_dir {
                    c.current_dir(nul_between(r"C:\work", "junk"));
                }
                setter(&mut c, program);
                c
            };
            let elevated = request(|c, _| _ = c.elevate());
            let mut argv_only = request(|_, _| {});
            let mut closing = request(|c, _| _ = c.close_fds());
            let mut searched = request(|c, program| _ = c.executable(program));
            let mut exact = request(|c, program| _ = c.raw_executable(program));
            let raw = |c: &mut crate::Command| {
                crate::child::spawn::failure::expect_not_started(c.spawn().expect_err("a refused program"))
            };
            for (route, refusal) in [
                (
                    "elevated",
                    plan(&elevated, &win_host(false))
                        .map(|_| ())
                        .expect_err("a refused program"),
                ),
                ("std", raw(&mut argv_only)),
                ("close_fds", raw(&mut closing)),
                ("executable", raw(&mut searched)),
                ("raw_executable", raw(&mut exact)),
            ] {
                let row = format!("{route} {program:?}, bad directory {bad_dir}, bad argument {bad_argument}");
                assert!(
                    matches!(&refusal, Error::Io(e) if e.kind() == std::io::ErrorKind::InvalidInput)
                        || matches!(refusal, Error::Unsupported { .. }),
                    "{row}: {refusal:?}"
                );
                let said = crate::error::said(&refusal);
                assert!(
                    !said.contains("working directory") && !said.contains("argument") && !said.contains("nul byte"),
                    "{row}: {said}"
                );
            }
        }
    }
}

/// The launch is handed the program in the form `CreateProcessW` loads it: a `raw_executable()`
/// program's completion, so that no run of separators is left for the shell to read. A program
/// written verbatim is handed over as written.
///
/// Mutant: `lpFile` is `argv[0]` as written.
#[skuld::test]
fn an_elevated_program_reaches_the_launch_completed() {
    for (written, launched) in [
        (r"C:\tools\tool.exe", r"C:\tools\tool.exe"),
        (r"\\srv\\shr\tool.exe", r"\\srv\shr\tool.exe"),
        ("//?/UNC//srv/shr/tool.exe", r"\\?\UNC\srv\shr\tool.exe"),
        (r"C:/tools//sub\..\tool.exe", r"C:\tools\tool.exe"),
        (r"\\?\C:\tools\tool.exe.\x.exe", r"\\?\C:\tools\tool.exe.\x.exe"),
    ] {
        let mut c = crate::test_child::command(Console::Hidden);
        c.args([written]).elevate();
        let launch = match plan(&c, &win_host(false)) {
            Ok(super::RunasStep::Launch(launch)) => launch,
            Ok(super::RunasStep::AlreadyElevated) => panic!("an unelevated host must not short-circuit"),
            Err(e) => panic!("{written:?}: {e:?}"),
        };
        assert_eq!(
            String::from_utf16(&launch.file_w).unwrap(),
            format!("{launched}\0"),
            "{written:?}"
        );
    }
}

/// A program only its completion leaves with no file is refused as `raw_executable()` refuses it,
/// before the working directory, whatever the caller's privilege.
///
/// Mutants: the program is completed only for a launch; it is completed after the directory is read.
#[skuld::test]
fn an_elevated_program_that_completes_to_no_file_is_refused_first() {
    for elevated in [false, true] {
        let mut c = crate::test_child::command(Console::Hidden);
        c.args([r"\\.\dev\..\x.exe"])
            .current_dir(nul_between(r"C:\work", "junk"))
            .elevate();
        match plan(&c, &win_host(elevated)) {
            Err(Error::Io(e)) => {
                assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput, "elevated={elevated}: {e}");
                let said = e.to_string();
                assert!(said.contains("names no file"), "elevated={elevated}: {said}");
                assert!(!said.contains("raw_executable()"), "elevated={elevated}: {said}");
            }
            other => panic!("elevated={elevated}: must be refused, got {:?}", other.map(|_| "Ok")),
        }
    }
}

/// The working directory is judged before the arguments, its `%` included.
///
/// Mutant: `plan_runas` reads the arguments before the directory's `%`.
#[skuld::test]
fn a_percent_in_current_dir_is_named_before_a_poisoned_argument() {
    for elevated in [false, true] {
        let mut c = crate::test_child::command(Console::Hidden);
        c.args([std::ffi::OsString::from(r"C:\tools\setup.exe"), nul_between("x", "y")])
            .current_dir(r"C:\%work%")
            .elevate();
        match plan(&c, &win_host(elevated)) {
            Err(Error::Io(e)) => {
                assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput, "elevated={elevated}: {e}");
                assert!(e.to_string().contains("working directory"), "elevated={elevated}: {e}");
            }
            other => panic!(
                "elevated={elevated}: a % in current_dir must be refused, got {:?}",
                other.map(|_| "Ok")
            ),
        }
    }
}

/// A failed `CloseHandle` of an owned token is logged and asserted, as `identity::windows::close`
/// does for a process handle. `0x3` is a handle that cannot be one: the kernel ignores a handle's
/// low two bits, so this closes handle 0, which fails `ERROR_INVALID_HANDLE` without touching any
/// real handle — and `is_invalid()` screens only 0 and -1.
#[skuld::test]
fn a_failed_token_close_is_logged() {
    crate::log_capture::install();
    let mark = crate::log_capture::mark();
    let outcome = std::panic::catch_unwind(|| drop(super::OwnedToken(windows::Win32::Foundation::HANDLE(0x3 as _))));
    assert_eq!(
        outcome.is_err(),
        cfg!(debug_assertions),
        "the debug_assert fires in exactly the builds that keep it"
    );
    assert!(
        crate::log_capture::contains_since(mark, "CloseHandle of an owned token failed"),
        "a failed token close must be logged"
    );
}

/// The launch maps each classification of a failed `ShellExecuteEx(runas)` (see
/// `runas_failure_tests`) to its answer: a declined prompt and an error before the launch did not
/// start the program, and anything else may have, with no handle to say what became of it.
///
/// Mutant: the launch drops the classification's answer.
#[skuld::test]
fn a_shell_execute_failure_takes_its_answer_from_the_classification() {
    use windows::core::HRESULT;
    use windows::Win32::Foundation::{ERROR_CANCELLED, ERROR_DDE_FAIL, ERROR_FILE_NOT_FOUND};

    use crate::child::spawn::SpawnFailure;
    use crate::error::{ChildFate, ElevationErrorKind, Error};

    assert!(matches!(
        super::shell_execute_failure(HRESULT::from_win32(ERROR_CANCELLED.0), 0),
        SpawnFailure::NotStarted(Error::Elevation {
            kind: ElevationErrorKind::AuthDeclined,
            ..
        })
    ));
    assert!(matches!(
        super::shell_execute_failure(HRESULT::from_win32(ERROR_FILE_NOT_FOUND.0), 2),
        SpawnFailure::NotStarted(Error::Elevation {
            kind: ElevationErrorKind::LaunchFailed,
            ..
        })
    ));
    assert!(matches!(
        super::shell_execute_failure(HRESULT::from_win32(ERROR_DDE_FAIL.0), 0),
        SpawnFailure::MayHaveStarted {
            ref cause,
            fate: ChildFate::Unknown,
            wrapper_elevated: false,
            ..
        } if matches!(
            **cause,
            Error::Elevation {
                kind: ElevationErrorKind::LaunchFailed,
                ..
            }
        )
    ));
}

/// A `CoInitializeEx` the OS refused is a `LaunchFailed` with the HRESULT as its cause.
///
/// Mutant: the failure takes another kind, or drops the HRESULT.
#[skuld::test]
fn a_refused_com_init_is_a_failed_launch_with_the_hresult_as_its_cause() {
    use windows::Win32::Foundation::E_OUTOFMEMORY;

    use crate::error::{ElevationErrorKind, Error};

    let error = super::com_init_failure(E_OUTOFMEMORY);
    // `E_OUTOFMEMORY` is the HRESULT of Win32 `ERROR_OUTOFMEMORY` (14).
    assert_eq!(crate::error::first_os_code(&error), Some(14), "{error:?}");
    match error {
        Error::Elevation {
            kind: ElevationErrorKind::LaunchFailed,
            detail,
            ..
        } => assert_eq!(detail, "CoInitializeEx failed before ShellExecuteEx"),
        other => panic!("expected LaunchFailed, got {other:?}"),
    }
}

/// A launch that returned no process handle is `Untracked`, not a failed launch.
///
/// Mutant: the no-handle failure keeps `LaunchFailed`.
#[skuld::test]
fn a_launch_with_no_process_handle_is_untracked() {
    use crate::child::spawn::SpawnFailure;
    use crate::error::{ChildFate, ElevationErrorKind, Error};

    assert!(matches!(
        super::no_process_handle(),
        SpawnFailure::MayHaveStarted {
            ref cause,
            fate: ChildFate::Unknown,
            unreaped: None,
            ..
        } if matches!(
            **cause,
            Error::Elevation {
                kind: ElevationErrorKind::Untracked,
                ..
            }
        )
    ));
}

#[skuld::test]
fn a_failed_shell_execute_has_the_windows_error_as_its_cause() {
    use windows::core::HRESULT;
    use windows::Win32::Foundation::{ERROR_DDE_FAIL, ERROR_FILE_NOT_FOUND};

    use crate::child::spawn::SpawnFailure;
    use crate::error::{ElevationErrorKind, Error};

    for (code, inst_app) in [(ERROR_FILE_NOT_FOUND.0, 2), (ERROR_DDE_FAIL.0, 0)] {
        let error = match super::shell_execute_failure(HRESULT::from_win32(code), inst_app) {
            SpawnFailure::NotStarted(error) => error,
            SpawnFailure::MayHaveStarted { cause, .. } => *cause,
            failure @ SpawnFailure::NotStartedWithChild { .. } => panic!("a launch holds no child: {failure:?}"),
        };
        assert_eq!(crate::error::first_os_code(&error), Some(code as i32), "{error:?}");
        match error {
            Error::Elevation {
                kind: ElevationErrorKind::LaunchFailed,
                detail,
                ..
            } => assert_eq!(detail, "ShellExecuteEx(runas) failed"),
            other => panic!("expected LaunchFailed, got {other:?}"),
        }
    }
}

#[skuld::test]
fn an_hresult_cause_keeps_its_hex_unless_it_is_a_win32_code() {
    use windows::core::HRESULT;

    let win32 = super::hresult_cause(HRESULT(0x8007_0005_u32 as i32));
    assert_eq!(crate::error::first_os_code(&*win32), Some(5));
    assert!(!crate::error::said(&*win32).contains("HRESULT"), "{win32}");

    let other = super::hresult_cause(HRESULT(0x8000_4005_u32 as i32));
    let text = crate::error::said(&*other);
    assert!(text.contains("HRESULT 0x80004005"), "{text}");
}

/// `untracked_failure` is the failure of the arm of `adopt_launched` that ends a child whose pid
/// could not be read; its wording and the placement of each failure are tested here, from the
/// teardown's [`Torn`]. How the child is ended is tested by
/// `a_uac_child_whose_pid_cannot_be_read_is_waited_for_and_a_refused_kill_hands_it_back`.
///
/// Mutants: a reaped child worded as running, or a refused one as killed; a pid shown in the
/// detail; a failure's text in the detail; the teardown's failure or the failed read missing from
/// where it goes (the teardown's is the `cleanup`, the read the `source`).
#[skuld::test]
fn an_untracked_childs_failure_follows_how_its_teardown_ended() {
    use super::untracked_failure;
    use crate::child::drop_teardown::Torn;
    use crate::child::spawn::SpawnFailure;
    use crate::error::{ChildFate, Error, Failures};
    use windows::core::{Error as WinError, HRESULT};

    let win = |code| WinError::from_hresult(HRESULT::from_win32(code));
    let torn = |fate, cleanup: Option<Failures>| Torn {
        fate,
        unreaped: None,
        cleanup,
    };
    // The detail, the cause and the cleanup of a failure that says the program may have started.
    let taken = |failure: SpawnFailure| match failure {
        SpawnFailure::MayHaveStarted {
            cause,
            fate,
            detail,
            cleanup,
            ..
        } => {
            assert!(detail.is_none(), "the detail is in the error: {detail:?}");
            let Error::Elevation { detail, source, .. } = *cause else {
                panic!("an untracked child is an elevation error")
            };
            (detail, source, cleanup, fate)
        }
        other => panic!("expected `may have started`, got {other:?}"),
    };
    let refusal = || {
        Failures::collect([Error::io_cause(crate::error::io_context(
            "terminating the elevated child",
            crate::error::win32_io_error(win(5)),
        ))])
    };

    let (detail, source, cleanup, fate) = taken(untracked_failure(win(6), torn(ChildFate::Reaped, None)));
    assert_eq!(fate, ChildFate::Reaped);
    assert!(cleanup.is_none(), "{cleanup:?}");
    assert!(detail.contains("pid could not be read (GetProcessId)"), "{detail}");
    assert!(
        detail.ends_with("it was terminated or had exited, and its exit was collected"),
        "{detail}"
    );
    assert_eq!(
        crate::error::first_os_code(&*source.expect("the failed read is the cause")),
        Some(6)
    );

    let (detail, _, cleanup, fate) = taken(untracked_failure(win(6), torn(ChildFate::Killed, None)));
    assert_eq!(fate, ChildFate::Killed);
    assert!(cleanup.is_none(), "{cleanup:?}");
    assert!(
        detail.ends_with("it was terminated or exited, and its exit could not be collected"),
        "{detail}"
    );

    let (detail, source, cleanup, fate) = taken(untracked_failure(
        win(6),
        torn(ChildFate::Running { id: None }, refusal()),
    ));
    assert_eq!(fate, ChildFate::Running { id: None });
    assert!(!detail.contains("pid 0"), "{detail}");
    assert!(
        detail.ends_with("and could not be terminated; it may still be running"),
        "{detail}"
    );
    assert!(
        !detail.contains(&win(6).message()) && !detail.contains(&win(5).message()),
        "a failure's text is in the detail: {detail}"
    );
    assert_eq!(
        crate::error::first_os_code(&*source.expect("the failed read is the cause")),
        Some(6)
    );
    let cleanup = cleanup.expect("the teardown's failure is the cleanup");
    assert_eq!(cleanup.iter().len(), 1, "{cleanup:?}");
    assert_eq!(crate::error::first_os_code(&**cleanup.first()), Some(5), "{cleanup:?}");
    assert!(
        crate::error::said(&**cleanup.first()).starts_with(&crate::error::io_said("terminating the elevated child: ")),
        "the refusal names its step: {cleanup:?}"
    );
}

/// A spawn that finds the parent already elevated gives its child the `AlreadyElevated` report and
/// leaves the caller's command with none, which would stay on the builder after the spawn.
///
/// Mutants: the report is written to the caller's command; the child carries none.
#[skuld::test]
fn an_already_elevated_spawn_leaves_the_callers_command_without_a_report() {
    let mut cmd = crate::test_child::command(crate::test_child::Console::Hidden);
    cmd.args(["cmd", "/c", "exit", "0"]);
    let env = crate::child::spawn::windows_raw::spawn_env(&cmd).unwrap();
    let child = super::spawn_already_elevated(
        &mut cmd,
        &env,
        true,
        crate::child::spawn::policy::SpawnPolicy::SYNC,
        crate::identity::spawn_kernel(crate::identity::HostKernel),
    )
    .expect("an ordinary spawn");
    assert!(cmd.elevation_report().is_none(), "{:?}", cmd.elevation_report());
    assert_eq!(
        child.elevation().map(|report| report.via),
        Some(super::ElevatedVia::AlreadyElevated)
    );
    assert!(child.wait().expect("the child exits").success());
}

/// An already-elevated spawn of a `close_fds()` command is an ordinary spawn on cosca's own route: its
/// child carries the `AlreadyElevated` report, and an inheritable handle it was not handed does not reach
/// it. The child writes a byte to that handle's value, as in `tests/raw_windows.rs`.
///
/// Mutants: the continuation panics on the raw route (an `unreachable!` for any report); the raw
/// route drops the report; the derived command loses `close_fds()` (the byte arrives).
#[skuld::test]
fn an_already_elevated_close_fds_spawn_runs_and_reports_itself_elevated() {
    let mut cmd = crate::test_child::command(crate::test_child::Console::Hidden);
    let (mut reader, writer) = std::io::pipe().expect("create a pipe");
    let handle = std::os::windows::io::AsRawHandle::as_raw_handle(&writer);
    // SAFETY: `writer` owns the handle for the call.
    unsafe {
        use windows::Win32::Foundation::{SetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT};
        SetHandleInformation(HANDLE(handle), HANDLE_FLAG_INHERIT.0, HANDLE_FLAG_INHERIT)
    }
    .expect("mark the write end inheritable");
    let value = handle as usize;
    cmd.args([
        crate::test_child::testbin("cosca_testbin").into_os_string(),
        "write-handle".into(),
    ])
    .arg(format!("{value:x}"))
    .close_fds();
    let env = crate::child::spawn::windows_raw::spawn_env(&cmd).unwrap();
    let child = super::spawn_already_elevated(
        &mut cmd,
        &env,
        true,
        crate::child::spawn::policy::SpawnPolicy::SYNC,
        crate::identity::spawn_kernel(crate::identity::HostKernel),
    )
    .expect("an ordinary spawn");
    assert_eq!(
        child.elevation().map(|report| report.via),
        Some(super::ElevatedVia::AlreadyElevated)
    );
    drop(writer);
    let mut got = Vec::new();
    std::io::Read::read_to_end(&mut reader, &mut got).expect("read the pipe");
    child.wait().expect("the child exits");
    assert_eq!(got, b"", "the child inherited the unlisted handle {value:x}");
}

/// The already-elevated route runs its child in `current_dir` as the spawn completed it, from the
/// spawn's one read of this process's cwd: here a directory the test states, not the real cwd. The
/// child writes its directory to a file there (`cd>where.txt`).
///
/// Mutant: the route hands `current_dir` on as written, so it is read against the real cwd.
#[skuld::test]
fn an_already_elevated_spawn_runs_in_the_completed_current_dir() {
    use std::ffi::OsStr;
    let process_cwd = tempfile::tempdir().unwrap();
    let sub = process_cwd.path().join("sub");
    std::fs::create_dir(&sub).unwrap();
    let shell = crate::lookup::windows::windows_system_dirs().unwrap()[0].join("cmd.exe");
    let mut cmd = crate::test_child::command(crate::test_child::Console::Hidden);
    cmd.args([
        shell.as_os_str(),
        OsStr::new("/d"),
        OsStr::new("/c"),
        OsStr::new("cd>where.txt"),
    ])
    .current_dir("sub");
    let env = crate::child::spawn::windows_raw::spawn_env_with(&cmd, || Ok(process_cwd.path().to_path_buf())).unwrap();
    let child = super::spawn_already_elevated(
        &mut cmd,
        &env,
        true,
        crate::child::spawn::policy::SpawnPolicy::SYNC,
        crate::identity::spawn_kernel(crate::identity::HostKernel),
    )
    .expect("an ordinary spawn");
    assert!(child.wait().expect("the child exits").success());
    let wrote = std::fs::read_to_string(sub.join("where.txt")).expect("the child ran in the completed directory");
    assert_eq!(wrote.trim_end(), sub.display().to_string());
}

/// A drive-relative `current_dir()` on another drive than this process's cwd is completed from that
/// drive's `=X:`, so a `%` there is refused too, and the error names the variable. It runs in a
/// re-executed copy of this binary whose own `=Q:` names a directory holding a `%`, since an elevated
/// command takes no env ops.
///
/// Mutant: the error names this process's current directory as the source.
#[skuld::test]
fn a_percent_in_a_drives_variable_is_refused_naming_it() {
    let base = tempfile::tempdir().unwrap();
    let drive = if base.path().to_str().unwrap()[..2].eq_ignore_ascii_case("Q:") {
        "R:"
    } else {
        "Q:"
    };
    let var = format!("={drive}");
    assert_eq!(
        crate::Env::from_process().unwrap().get(&var),
        None,
        "precondition: this process has no {var}"
    );
    let percent = base.path().join("100%q");
    std::fs::create_dir(&percent).unwrap();
    let fixture = crate::test_child::fixture_path!(fixture_a_percent_in_a_drives_variable_is_refused_naming_it);
    let mut cmd = crate::test_child::fixture_command(fixture);
    cmd.env(FIXTURE_PERCENT_MARKER, base.path())
        .env(FIXTURE_PERCENT_DRIVE, drive)
        .env(&var, &percent)
        .current_dir(base.path());
    crate::test_child::run_fixture_command(fixture, cmd);
}

const FIXTURE_PERCENT_MARKER: &str = "COSCA_FIXTURE_PERCENT_IN_A_DRIVES_VARIABLE";
const FIXTURE_PERCENT_DRIVE: &str = "COSCA_FIXTURE_PERCENT_IN_A_DRIVES_VARIABLE_DRIVE";

/// The child half of [`a_percent_in_a_drives_variable_is_refused_naming_it`].
#[skuld::test]
fn fixture_a_percent_in_a_drives_variable_is_refused_naming_it() {
    let Some(base) = crate::test_child::expected_cwd(FIXTURE_PERCENT_MARKER) else {
        return; // picked up by an ordinary suite run: deliberately inert
    };
    let drive = std::env::var(FIXTURE_PERCENT_DRIVE).unwrap();
    assert!(
        !base.to_str().unwrap()[..2].eq_ignore_ascii_case(&drive),
        "precondition: this process's cwd {base:?} is not on {drive}"
    );
    let written = format!("{drive}sub");
    let completed = base.join("100%q").join("sub");
    let mut c = crate::test_child::command(Console::Hidden);
    c.args([r"C:\Windows\System32\whoami.exe"])
        .current_dir(&written)
        .elevate();
    let env = crate::child::spawn::windows_raw::spawn_env(&c).unwrap();
    for elevated in [false, true] {
        let message = percent_refusal(super::plan_runas(&c, &env, &win_host(elevated)), &written);
        for part in [
            format!("{written:?}"),
            format!("{:?}", completed.display().to_string()),
            format!("\"={drive}\""),
        ] {
            assert!(message.contains(&part), "{message:?} lacks {part}");
        }
        assert!(!message.contains("current directory"), "{message:?}");
    }
}
