use super::{Auth, Backend, ElevatedStdio, ElevatedVia, ElevationReport, Privilege};

/// A request for `backend` and `auth` that forwards no variable.
pub(crate) fn facts(backend: Backend, auth: Auth) -> super::plan::RequestFacts {
    super::plan::RequestFacts {
        backend,
        auth,
        forwards_env: false,
    }
}

/// A request for `backend` and `auth` whose `.env()` keeps a variable.
pub(crate) fn forwarding(backend: Backend, auth: Auth) -> super::plan::RequestFacts {
    super::plan::RequestFacts {
        forwards_env: true,
        ..facts(backend, auth)
    }
}

/// What polkit 121's `pkexec --version` says.
pub(crate) fn polkit_121() -> super::pkexec::PkexecVersion {
    super::pkexec::PkexecVersion::Parsed {
        version: "121".into(),
        release: Some(121),
    }
}

/// A pkexec found at `/usr/bin/pkexec` whose `--version` said `version`, pinned on a temporary file.
pub(crate) fn found_pkexec(version: super::pkexec::PkexecVersion) -> super::plan::FrontState<super::pkexec::Pkexec> {
    super::plan::FrontState::Found(super::pkexec::Pkexec {
        real: "/usr/bin/pkexec".into(),
        pin: std::sync::Arc::new(tempfile::tempfile().expect("a temporary file to pin")),
        version,
    })
}

/// The report of a child launched as `via`: nothing stripped, stdio passed through.
pub(crate) fn report(via: ElevatedVia) -> ElevationReport {
    ElevationReport {
        via,
        stripped_env: Vec::new(),
        stdio: ElevatedStdio::Passthrough,
    }
}

/// The `BackendUnavailable` a plan is: its detail, the OS code of its cause, and the whole error as
/// [`Report`](crate::error::Report) prints it. Panics on any other plan.
pub(crate) fn unavailable(plan: super::plan::Transition) -> (String, Option<i32>, String) {
    use crate::error::{ElevationErrorKind, Error};
    match plan {
        super::plan::Transition::Reject { error } => match &error {
            Error::Elevation {
                kind: ElevationErrorKind::BackendUnavailable,
                detail,
                source,
            } => (
                detail.clone(),
                source.as_ref().and_then(|s| crate::error::first_os_code(&**s)),
                crate::error::Report(&error).to_string(),
            ),
            other => panic!("expected BackendUnavailable, got {other:?}"),
        },
        other => panic!("expected BackendUnavailable, got {other:?}"),
    }
}

/// The launches that leave no front: pkexec execs the program, and UAC and an already-elevated
/// parent track it. A child reported as one fails or hands back as a plain child, never as a front.
pub(crate) const VIAS_WITHOUT_A_FRONT: [ElevatedVia; 3] = [
    ElevatedVia::Wrapped(Backend::Pkexec),
    ElevatedVia::AlreadyElevated,
    ElevatedVia::WindowsUac,
];

#[skuld::test]
fn backend_defaults_to_auto() {
    assert_eq!(Backend::default(), Backend::Auto);
}

#[skuld::test]
fn auth_defaults_to_interactive() {
    assert!(matches!(Auth::default(), Auth::Interactive));
}

#[skuld::test]
fn privilege_variants_are_distinct() {
    assert_ne!(Privilege::Unprivileged, Privilege::Elevated);
}

#[skuld::test]
fn elevated_via_distinguishes_windows_uac_from_wrapped() {
    assert_ne!(ElevatedVia::WindowsUac, ElevatedVia::Wrapped(Backend::Sudo));
    assert_ne!(ElevatedVia::WindowsUac, ElevatedVia::AlreadyElevated);
}

#[skuld::test]
fn elevation_report_holds_achieved_state() {
    let r = ElevationReport {
        stripped_env: vec!["LD_PRELOAD".into()],
        ..report(ElevatedVia::Wrapped(Backend::Sudo))
    };
    assert_eq!(r.via, ElevatedVia::Wrapped(Backend::Sudo));
    assert_eq!(r.stripped_env, vec![std::ffi::OsString::from("LD_PRELOAD")]);
    assert_eq!(r.stdio, ElevatedStdio::Passthrough);
}

#[skuld::test]
fn already_elevated_report_is_single_sourced() {
    let r = super::already_elevated_report(ElevatedStdio::Passthrough);
    assert_eq!(r.via, ElevatedVia::AlreadyElevated);
    assert!(r.stripped_env.is_empty());
    assert_eq!(r.stdio, ElevatedStdio::Passthrough);
}

#[skuld::test]
fn remap_backend_missing_is_backend_unavailable_with_cause() {
    use crate::error::{ElevationErrorKind, Error};
    let io = std::io::Error::new(std::io::ErrorKind::NotFound, "no such file");
    let e = super::remap_derived_spawn_error(Error::Io(io), std::path::Path::new("/nonexistent/sudo"));
    match e {
        Error::Elevation {
            kind: ElevationErrorKind::BackendUnavailable,
            detail,
            source,
        } => {
            assert!(
                detail.contains("/nonexistent/sudo"),
                "detail must name the backend path: {detail}"
            );
            assert!(
                !detail.contains("no such file"),
                "the cause is the source, not the detail: {detail}"
            );
            let source = source.expect("the cause is the source");
            assert_eq!(crate::error::said(&*source), crate::error::io_said("no such file"));
        }
        other => panic!("expected BackendUnavailable, got {other:?}"),
    }
}

/// A permission refusal (`ERROR_ACCESS_DENIED`, `EACCES`), the kind the mapper acts on.
pub(crate) const OS_CODE: i32 = if cfg!(windows) { 5 } else { 13 };

#[skuld::test]
fn a_backend_unavailable_error_has_the_failed_exec_as_its_cause() {
    use crate::error::Error;
    let e = super::remap_derived_spawn_error(
        Error::Io(std::io::Error::from_raw_os_error(OS_CODE)),
        std::path::Path::new("/nonexistent/sudo"),
    );
    assert!(matches!(e, Error::Elevation { .. }), "{e:?}");
    assert_eq!(crate::error::first_os_code(&e), Some(OS_CODE), "{e:?}");
}

/// A backend path that goes through a file fails in the child with `NotADirectory`: the backend is to blame.
///
/// Mutant: `NotADirectory` is not a kind the mapper acts on.
#[skuld::test]
fn remap_backend_under_a_file_is_backend_unavailable() {
    use crate::error::{ElevationErrorKind, Error};
    let file = tempfile::NamedTempFile::new().unwrap();
    let io = std::io::Error::from(std::io::ErrorKind::NotADirectory);
    let e = super::remap_derived_spawn_error(Error::Io(io), &file.path().join("sudo"));
    assert!(
        matches!(
            e,
            Error::Elevation {
                kind: ElevationErrorKind::BackendUnavailable,
                ..
            }
        ),
        "{e:?}"
    );
}

#[skuld::test]
fn remap_preserves_a_non_backend_io_error() {
    use crate::error::Error;
    // The backend path exists (this test binary), so the error is NOT the backend's —
    // it is attributable elsewhere (e.g. a bad current_dir()). The original Io survives.
    let exe = std::env::current_exe().unwrap();
    for kind in [std::io::ErrorKind::NotFound, std::io::ErrorKind::NotADirectory] {
        let io = std::io::Error::new(kind, "a bad cwd");
        let e = super::remap_derived_spawn_error(Error::Io(io), &exe);
        assert!(
            matches!(&e, Error::Io(io) if io.kind() == kind),
            "a non-backend {kind:?} must not be remapped: {e:?}"
        );
    }
}

#[skuld::test]
fn remap_passes_through_unrelated_errors() {
    use crate::error::Error;
    let e = super::remap_derived_spawn_error(
        Error::Unsupported {
            op: "x".into(),
            platform: "unix",
            detail: "y".into(),
            source: None,
        },
        std::path::Path::new("/nonexistent/sudo"),
    );
    assert!(matches!(e, Error::Unsupported { .. }));
}

#[cfg(unix)]
#[skuld::test]
fn remap_backend_exists_but_not_executable_is_backend_unavailable() {
    use crate::error::{ElevationErrorKind, Error};
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let backend_path = dir.path().join("fake-sudo");
    std::fs::write(&backend_path, b"#!/bin/sh\n").unwrap();
    std::fs::set_permissions(&backend_path, std::fs::Permissions::from_mode(0o644)).unwrap();

    // A real exec attempt on a non-executable file yields PermissionDenied.
    let io = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "permission denied");
    let e = super::remap_derived_spawn_error(Error::Io(io), &backend_path);
    match e {
        Error::Elevation {
            kind: ElevationErrorKind::BackendUnavailable,
            detail,
            ..
        } => {
            assert!(
                detail.contains(backend_path.to_str().unwrap()),
                "detail must name the backend path: {detail}"
            );
        }
        other => panic!("expected BackendUnavailable for an existing-but-non-executable backend, got {other:?}"),
    }
}

#[skuld::test]
fn elevated_stdio_stdin_consumed_variant_exists() {
    // POSIX Auth::Stdin binds fd0 to the elevation password channel; reporting
    // Passthrough would be a lie. This variant must exist and be distinct.
    assert_ne!(ElevatedStdio::StdinConsumed, ElevatedStdio::Passthrough);
    assert_ne!(ElevatedStdio::StdinConsumed, ElevatedStdio::OwnConsole);
}

#[cfg(unix)]
#[skuld::test]
fn is_elevated_matches_effective_uid_ground_truth() {
    // Never assume ambient privilege; compare against an independent syscall.
    // SAFETY: geteuid has no preconditions and never fails.
    let euid0 = unsafe { libc::geteuid() } == 0;
    assert_eq!(super::is_elevated(), euid0, "is_elevated disagreed with geteuid()==0");
}

/// Detection looks for the backends on the `PATH` it is handed, not on this process's.
#[cfg(unix)]
#[skuld::test]
fn detect_finds_backends_on_the_path_it_is_given() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().expect("tempdir");
    let sudo = dir.path().join("sudo");
    std::fs::write(&sudo, "#!/bin/sh\n").expect("write the fake sudo");
    std::fs::set_permissions(&sudo, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let h = super::plan::Host::detect(
        &facts(Backend::Auto, Auth::Interactive),
        Some(dir.path().as_os_str()),
        &crate::lookup::ErrorPolicy::STOP,
        false,
    );
    assert!(matches!(&h.available.sudo, super::plan::FrontState::Found(p) if *p == sudo));
}

/// Detection reports the privilege it is handed, not this process's.
#[cfg(unix)]
#[skuld::test]
fn detect_reports_the_elevation_it_is_given() {
    for elevated in [true, false] {
        let h = super::plan::Host::detect(
            &facts(Backend::Auto, Auth::Interactive),
            None,
            &crate::lookup::ErrorPolicy::STOP,
            elevated,
        );
        assert_eq!(h.elevated, elevated);
    }
}

/// `path_var: None` finds no backend, even when this process's own `PATH` holds all three.
///
/// Runs in a copy of this test binary whose `PATH` is a directory of fake `sudo`, `doas` and `pkexec`,
/// so no `set_var` races a sibling test.
#[cfg(unix)]
#[skuld::test]
fn detect_without_a_path_finds_no_backend_on_the_process_path() {
    use std::os::unix::fs::PermissionsExt;

    const NAME: &str = "elevation::elevation_tests::detect_without_a_path_finds_no_backend_on_the_process_path";
    const INNER: &str = "COSCA_TESTCFG_DETECT_NONE_PATH";
    if std::env::var_os(INNER).is_none() {
        let dir = tempfile::tempdir().expect("tempdir");
        for program in ["sudo", "doas", "pkexec"] {
            let fake = dir.path().join(program);
            std::fs::write(&fake, "#!/bin/sh\n").expect("write a fake backend");
            std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        }
        let out = crate::test_spawn::output_captured(
            crate::test_reexec::with_json_events(
                crate::test_reexec::command(std::env::current_exe().expect("this test binary")).args([
                    NAME,
                    "--exact",
                    crate::test_reexec::NOCAPTURE,
                    "--test-threads=1",
                ]),
            )
            .env(INNER, "1")
            .env("PATH", dir.path()),
        )
        .expect("run the case alone");
        if let Err(why) = crate::test_reexec::suite_passed_exactly_one(&out) {
            panic!(
                "{why}\n{}\n--- stdout ---\n{}\n--- stderr ---\n{}",
                out.status,
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
        return;
    }

    let process_path = std::env::var_os("PATH").expect("the outer test sets PATH");
    let mut env = crate::Env::new();
    env.set("PATH", &process_path);
    for program in ["sudo", "doas", "pkexec"] {
        let found = crate::lookup::find(program.as_ref(), None, &env, &crate::lookup::ErrorPolicy::STOP);
        assert!(
            matches!(found, Ok(Some(_))),
            "the process PATH must hold a {program}, or this test proves nothing: {found:?}"
        );
    }
    // `Pkexec` + `Gui`, so that pkexec is looked for.
    for (backend, auth) in [(Backend::Auto, Auth::Interactive), (Backend::Pkexec, Auth::Gui)] {
        let h = super::plan::Host::detect(&facts(backend, auth), None, &crate::lookup::ErrorPolicy::STOP, false);
        for front in [&h.available.sudo, &h.available.doas] {
            assert!(
                matches!(front, super::plan::FrontState::Absent),
                "{backend:?}: {front:?}"
            );
        }
        let pkexec = &h.available.pkexec;
        assert!(
            matches!(pkexec, super::plan::FrontState::Absent),
            "{backend:?}: {pkexec:?}"
        );
    }
}

#[cfg(target_os = "linux")]
#[skuld::test]
fn detect_reports_linux() {
    let h = super::plan::Host::detect(
        &facts(Backend::Auto, Auth::Interactive),
        None,
        &crate::lookup::ErrorPolicy::STOP,
        false,
    );
    assert_eq!(h.os, super::plan::Os::Linux);
}

#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
#[skuld::test]
fn detect_reports_unix_os() {
    let h = super::plan::Host::detect(
        &facts(Backend::Auto, Auth::Interactive),
        None,
        &crate::lookup::ErrorPolicy::STOP,
        false,
    );
    assert_eq!(h.os, super::plan::Os::Unix);
}

/// macOS must NOT report `Os::Unix`: the whole point of the split is that the
/// planner can tell it apart, and detection is the only place that decision is made.
#[cfg(target_os = "macos")]
#[skuld::test]
fn detect_reports_macos() {
    let h = super::plan::Host::detect(
        &facts(Backend::Auto, Auth::Interactive),
        None,
        &crate::lookup::ErrorPolicy::STOP,
        false,
    );
    assert_eq!(h.os, super::plan::Os::MacOs);
    assert!(
        matches!(h.available.osascript, super::plan::FrontState::Found(_)),
        "a macOS host must resolve /usr/bin/osascript: {:?}",
        h.available.osascript
    );
    assert!(h.arg_max.is_some(), "kern.argmax must be readable on macOS");
}

/// Every backend's argv gate is this one function; only the words differ. A program set by
/// `executable()` or `raw_executable()` is its first rule, so it is refused whatever else is wrong.
///
/// Mutant: the setter rule moved below the empty-command or `commandline()` rule.
#[skuld::test]
fn the_shared_argv_gate_refuses_each_rule_with_the_backends_words() {
    use crate::command::Command;
    use crate::error::Error;
    use crate::test_child::Console;
    const WORDS: super::ArgvRefusals = super::ArgvRefusals {
        platform: "test",
        op_prefix: "test elevation",
        commandline: "no command lines here",
        setter: "argv[0] only here",
    };
    let refusal = |c: &Command| match super::elevation_argv(c, &WORDS) {
        Err(Error::Unsupported {
            op, platform, detail, ..
        }) => {
            assert_eq!(platform, "test");
            format!("{op} / {detail}")
        }
        other => panic!("expected Unsupported, got {other:?}"),
    };
    type Set = fn(&mut Command, &str);
    let setters: [(&str, Set); 2] = [
        ("executable", |c, p| {
            c.executable(p);
        }),
        ("raw_executable", |c, p| {
            c.raw_executable(p);
        }),
    ];
    for (name, set) in setters {
        let mut matching = crate::test_child::command(Console::Hidden);
        matching.args(["/usr/bin/id", "-u"]);
        let mut distinct = crate::test_child::command(Console::Hidden);
        distinct.args(["not-id"]);
        let mut line = crate::test_child::command(Console::Hidden);
        line.commandline("id -u");
        let mut empty_argv = crate::test_child::command(Console::Hidden);
        empty_argv.args::<[&str; 0], &str>([]);
        for (what, mut c) in [
            ("argv[0] == program", matching),
            ("argv[0] != program", distinct),
            ("commandline()", line),
            ("an empty argv", empty_argv),
            ("no input", crate::test_child::command(Console::Hidden)),
        ] {
            set(&mut c, "/usr/bin/id");
            assert_eq!(
                refusal(&c),
                format!("test elevation of a program set by {name}() / argv[0] only here"),
                "{name}() with {what}"
            );
        }
    }
    let mut empty_argv = crate::test_child::command(Console::Hidden);
    empty_argv.args::<[&str; 0], &str>([]);
    for no_program in [crate::test_child::command(Console::Hidden), empty_argv] {
        assert_eq!(
            refusal(&no_program),
            "test elevation of an empty command / set a program via .args([...]) before .elevate()"
        );
    }
    let mut line = crate::test_child::command(Console::Hidden);
    line.commandline("id -u");
    assert_eq!(
        refusal(&line),
        "test elevation of a commandline() command / no command lines here"
    );
    let mut ok = crate::test_child::command(Console::Hidden);
    ok.args(["/usr/bin/id", "-u"]);
    assert_eq!(super::elevation_argv(&ok, &WORDS).expect("accepted").len(), 2);
}
