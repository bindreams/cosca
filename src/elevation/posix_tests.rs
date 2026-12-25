use super::build_argv;
use crate::elevation::{Auth, Backend};
use std::ffi::{OsStr, OsString};

fn s(v: &[&str]) -> Vec<OsString> {
    v.iter().map(|x| OsString::from(*x)).collect()
}
fn env(pairs: &[(&str, &str)]) -> Vec<(OsString, OsString)> {
    pairs
        .iter()
        .map(|(k, v)| (OsString::from(*k), OsString::from(*v)))
        .collect()
}

#[skuld::test]
fn sudo_noninteractive_names_env_in_preserve_env_with_terminator() {
    let argv = build_argv(
        Backend::Sudo,
        OsStr::new("/usr/bin/sudo"),
        &Auth::NonInteractive,
        OsStr::new("/usr/bin/systemctl"),
        &s(&["restart", "nginx"]),
        &env(&[("FOO", "bar")]),
    );
    assert_eq!(
        argv,
        s(&[
            "/usr/bin/sudo",
            "-n",
            "--preserve-env=FOO",
            "--",
            "/usr/bin/systemctl",
            "restart",
            "nginx"
        ])
    );
    // The VALUE never appears in argv (it is set in sudo's own env by the rewrite).
    assert!(!argv.iter().any(|a| a.to_string_lossy().contains("bar")));
}

#[skuld::test]
fn sudo_preserve_env_joins_multiple_names() {
    let argv = build_argv(
        Backend::Sudo,
        OsStr::new("/usr/bin/sudo"),
        &Auth::NonInteractive,
        OsStr::new("id"),
        &[],
        &env(&[("A", "1"), ("B", "2")]),
    );
    assert_eq!(argv, s(&["/usr/bin/sudo", "-n", "--preserve-env=A,B", "--", "id"]));
}

#[skuld::test]
fn sudo_interactive_no_env_has_no_flags() {
    let argv = build_argv(
        Backend::Sudo,
        OsStr::new("/usr/bin/sudo"),
        &Auth::Interactive,
        OsStr::new("id"),
        &s(&["-u"]),
        &[],
    );
    assert_eq!(argv, s(&["/usr/bin/sudo", "--", "id", "-u"]));
}

#[skuld::test]
fn sudo_stdin_uses_dash_s() {
    let argv = build_argv(
        Backend::Sudo,
        OsStr::new("/usr/bin/sudo"),
        &Auth::Stdin(crate::Secret::new("pw")),
        OsStr::new("id"),
        &[],
        &[],
    );
    assert_eq!(argv, s(&["/usr/bin/sudo", "-S", "--", "id"]));
}

#[skuld::test]
fn sudo_askpass_uses_dash_a() {
    let argv = build_argv(
        Backend::Sudo,
        OsStr::new("/usr/bin/sudo"),
        &Auth::Askpass("/usr/bin/ssh-askpass".into()),
        OsStr::new("id"),
        &[],
        &[],
    );
    assert_eq!(argv, s(&["/usr/bin/sudo", "-A", "--", "id"]));
}

#[skuld::test]
fn doas_noninteractive_no_env_emits_dash_n() {
    let argv = build_argv(
        Backend::Doas,
        OsStr::new("/usr/bin/doas"),
        &Auth::NonInteractive,
        OsStr::new("id"),
        &s(&["-u"]),
        &[],
    );
    assert_eq!(argv, s(&["/usr/bin/doas", "-n", "--", "id", "-u"]));
}

#[skuld::test]
fn pkexec_gui_disables_internal_agent_and_uses_no_terminator() {
    // No `--` for pkexec (its option loop mis-parses it); --disable-internal-agent pins
    // the graphical-only contract.
    let argv = build_argv(
        Backend::Pkexec,
        OsStr::new("/usr/bin/pkexec"),
        &Auth::Gui,
        OsStr::new("id"),
        &[],
        &[],
    );
    assert_eq!(
        argv,
        s(&["/usr/bin/pkexec", "--disable-internal-agent", "--keep-cwd", "id"])
    );
    assert!(
        !argv.iter().any(|a| a == &OsString::from("--")),
        "pkexec must not emit a -- terminator"
    );
}

/// An `=` in the program path is safe under pkexec, which parses no assignments. (A leading
/// `-` is refused before the argv is built: `cwd::pkexec_refuses_a_leading_dash_program`.)
#[skuld::test]
fn pkexec_takes_a_program_with_equals_as_written() {
    let ok = build_argv(
        Backend::Pkexec,
        OsStr::new("/usr/bin/pkexec"),
        &Auth::Gui,
        OsStr::new("/opt/we=ird"),
        &[],
        &[],
    );
    assert_eq!(
        ok,
        s(&[
            "/usr/bin/pkexec",
            "--disable-internal-agent",
            "--keep-cwd",
            "/opt/we=ird"
        ])
    );
}

#[skuld::test]
fn terminator_protects_a_program_with_equals_or_leading_dash() {
    let eq = build_argv(
        Backend::Sudo,
        OsStr::new("/usr/bin/sudo"),
        &Auth::NonInteractive,
        OsStr::new("/opt/we=ird"),
        &[],
        &[],
    );
    assert_eq!(eq, s(&["/usr/bin/sudo", "-n", "--", "/opt/we=ird"]));
    let dash = build_argv(
        Backend::Doas,
        OsStr::new("/usr/bin/doas"),
        &Auth::Interactive,
        OsStr::new("-prog"),
        &[],
        &[],
    );
    assert_eq!(dash, s(&["/usr/bin/doas", "--", "-prog"]));
}

#[path = "posix_tests/detect.rs"]
mod detect;
#[path = "posix_tests/exec_failed.rs"]
mod exec_failed;
#[path = "posix_tests/pkexec_probe.rs"]
mod pkexec_probe;
#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
#[path = "posix_tests/probe_teardown.rs"]
mod probe_teardown;
#[path = "posix_tests/shim_argv.rs"]
mod shim_argv;

#[cfg(unix)]
mod rewrite_tests {
    use super::super::{password_line, rewrite_with, PendingPassword, PosixRewrite};
    use crate::command::{Command, EnvOp};
    use crate::elevation::elevation_tests::{found_pkexec, polkit_121};
    use crate::elevation::pkexec::PkexecVersion;
    use crate::elevation::plan::{BackendSet, FrontState, Host, Os};
    use crate::elevation::{Auth, Backend, ElevatedStdio, ElevatedVia};
    use crate::error::Error;
    use crate::stdio::{Stdio, StdioKind};
    use crate::test_child::Console;
    use std::ffi::OsString;
    use std::path::PathBuf;

    pub(super) fn sudo_host() -> Host {
        Host {
            elevated: false,
            available: BackendSet {
                sudo: FrontState::Found(PathBuf::from("/usr/bin/sudo")),
                doas: FrontState::Found(PathBuf::from("/usr/bin/doas")),
                pkexec: FrontState::Absent,
                osascript: FrontState::Absent,
            },
            os: Os::Unix,
            arg_max: None,
        }
    }

    /// [`rewrite_asking`] a pkexec that is polkit 121.
    pub(super) fn rewrite_on(c: &mut Command, host: &Host) -> Result<PosixRewrite, Error> {
        rewrite_asking(c, host, |_| polkit_121())
    }

    /// [`rewrite_with`] on `host`'s OS, detecting `host`, whose pkexec answers the version probe with `says`.
    pub(super) fn rewrite_asking(
        c: &mut Command,
        host: &Host,
        says: impl FnOnce(Command) -> PkexecVersion,
    ) -> Result<PosixRewrite, Error> {
        rewrite_with(c, host.os, |_| host.clone(), |probe, _| Ok(says(probe)))
    }

    pub(super) fn derived_argv(rw: &PosixRewrite) -> Vec<OsString> {
        let crate::command::Arguments::Argv(argv) = rw.derived.get_arguments() else {
            panic!("an argv, not {:?}", rw.derived.get_arguments());
        };
        argv.clone()
    }

    #[skuld::test]
    fn rewrite_is_nondestructive_and_reports_wrapped_backend() {
        let mut c = crate::test_child::command(Console::Hidden);
        c.args(["id", "-u"])
            .env("LD_PRELOAD", "/evil.so")
            .env("FOO", "bar")
            .elevation_backend(Backend::Sudo)
            .elevation_auth(Auth::NonInteractive);
        let rw = rewrite_on(&mut c, &sudo_host()).expect("rewrite");
        let report = rw.derived.elevation_report().expect("report");
        assert_eq!(report.via, ElevatedVia::Wrapped(Backend::Sudo));
        assert_eq!(report.stripped_env, vec![OsString::from("LD_PRELOAD")]);
        assert_eq!(report.stdio, ElevatedStdio::Passthrough);
        let a = derived_argv(&rw);
        assert_eq!(a[0], OsString::from("/usr/bin/sudo"));
        assert!(a.contains(&OsString::from("--preserve-env=FOO")));
        // Value is set in sudo's own env, never in argv; LD_PRELOAD is stripped everywhere.
        assert!(!a.iter().any(|x| x.to_string_lossy().contains("bar")));
        assert!(!a.iter().any(|x| x.to_string_lossy().contains("LD_PRELOAD")));
        let derived = &rw.derived;
        assert!(derived
            .env_ops()
            .iter()
            .any(|o| matches!(o, EnvOp::Set(k, v) if k == "FOO" && v == "bar")));
        assert!(!derived
            .env_ops()
            .iter()
            .any(|o| matches!(o, EnvOp::Set(k, _) if k == "LD_PRELOAD")));
        // The caller's Command is untouched (no double-wrap on reuse).
        assert_eq!(
            c.get_arguments(),
            &crate::command::Arguments::Argv(vec!["id".into(), "-u".into()])
        );
        assert_eq!(c.env_ops().len(), 2, "caller env ops must be intact");
    }

    /// A name set twice is forwarded once, with its last value.
    ///
    /// Mutant: the first value is kept.
    #[skuld::test]
    fn a_name_set_twice_is_forwarded_with_its_last_value() {
        let mut c = crate::test_child::command(Console::Hidden);
        c.args(["id"])
            .env("FOO", "first")
            .env("BAR", "1")
            .env("FOO", "last")
            .elevation_backend(Backend::Sudo)
            .elevation_auth(Auth::NonInteractive);
        let rw = rewrite_on(&mut c, &sudo_host()).expect("rewrite");
        assert!(derived_argv(&rw).contains(&OsString::from("--preserve-env=BAR,FOO")));
        let envs: Vec<_> = rw.derived.get_envs().collect();
        let want = [("BAR", "1"), ("FOO", "last")].map(|(k, v)| (k.as_ref(), Some(v.as_ref())));
        assert_eq!(envs, want);
    }

    #[skuld::test]
    fn rewrite_twice_yields_identical_derived_argv() {
        let mut c = crate::test_child::command(Console::Hidden);
        c.args(["id"])
            .elevation_backend(Backend::Sudo)
            .elevation_auth(Auth::NonInteractive);
        let a1 = derived_argv(&rewrite_on(&mut c, &sudo_host()).unwrap());
        let a2 = derived_argv(&rewrite_on(&mut c, &sudo_host()).unwrap());
        assert_eq!(a1, a2, "reusing an elevated Command must not double-wrap");
    }

    #[skuld::test]
    fn env_remove_or_clear_plus_elevate_is_unsupported() {
        let mut c = crate::test_child::command(Console::Hidden);
        c.args(["id"])
            .env_clear()
            .env("KEEP", "1")
            .elevation_backend(Backend::Sudo)
            .elevation_auth(Auth::NonInteractive);
        assert!(matches!(
            rewrite_on(&mut c, &sudo_host()),
            Err(Error::Unsupported { .. })
        ));
        let mut c2 = crate::test_child::command(Console::Hidden);
        c2.args(["id"])
            .env("A", "1")
            .env_remove("A")
            .elevation_backend(Backend::Sudo)
            .elevation_auth(Auth::NonInteractive);
        assert!(matches!(
            rewrite_on(&mut c2, &sudo_host()),
            Err(Error::Unsupported { .. })
        ));
    }

    #[skuld::test]
    fn askpass_path_is_carried_in_the_backend_env() {
        let mut c = crate::test_child::command(Console::Hidden);
        c.args(["id"])
            .elevation_backend(Backend::Sudo)
            .elevation_auth(Auth::Askpass(PathBuf::from("/usr/bin/ssh-askpass")));
        let rw = rewrite_on(&mut c, &sudo_host()).expect("rewrite");
        assert!(rw
            .derived
            .env_ops()
            .iter()
            .any(|o| matches!(o, EnvOp::Set(k, v) if k == "SUDO_ASKPASS" && v == "/usr/bin/ssh-askpass")));
    }

    #[skuld::test]
    fn stdin_auth_wires_fd0_to_a_file_and_defers_the_write() {
        let mut c = crate::test_child::command(Console::Hidden);
        c.args(["id"])
            .elevation_backend(Backend::Sudo)
            .elevation_auth(Auth::Stdin(crate::Secret::new("pw")));
        let rw = rewrite_on(&mut c, &sudo_host()).expect("rewrite");
        // The password channel is a file (the pipe's read end).
        assert_eq!(rw.derived.get_stdin(), Some(StdioKind::File));
        assert!(
            rw.password_write.is_some(),
            "the password write is deferred to after spawn"
        );
        // fd0 is the password channel, not the caller's stdin — reported honestly.
        assert_eq!(
            rw.derived.elevation_report().unwrap().stdio,
            ElevatedStdio::StdinConsumed
        );
    }

    #[skuld::test]
    fn stdin_auth_with_caller_configured_fd0_is_unsupported() {
        let mut c = crate::test_child::command(Console::Hidden);
        c.args(["id"])
            .elevation_backend(Backend::Sudo)
            .elevation_auth(Auth::Stdin(crate::Secret::new("pw")));
        c.stdin(Stdio::pipe()).unwrap();
        assert!(matches!(
            rewrite_on(&mut c, &sudo_host()),
            Err(Error::Unsupported { .. })
        ));
    }

    #[skuld::test]
    fn fd_ge_3_elevated_is_unsupported() {
        let mut c = crate::test_child::command(Console::Hidden);
        c.args(["id"])
            .elevation_backend(Backend::Sudo)
            .elevation_auth(Auth::NonInteractive);
        c.fd(3, Stdio::pipe_out()).unwrap();
        assert!(matches!(
            rewrite_on(&mut c, &sudo_host()),
            Err(Error::Unsupported { .. })
        ));
    }

    #[skuld::test]
    fn commandline_elevated_is_unsupported() {
        let mut c = crate::test_child::command(Console::Hidden);
        c.commandline("id -u")
            .elevation_backend(Backend::Sudo)
            .elevation_auth(Auth::NonInteractive);
        assert!(matches!(
            rewrite_on(&mut c, &sudo_host()),
            Err(Error::Unsupported { .. })
        ));
    }

    pub(super) fn elevated_sudo_host() -> Host {
        Host {
            elevated: true,
            ..sudo_host()
        }
    }

    #[skuld::test]
    fn already_elevated_requested_sanitizes_into_a_derived_with_no_backend() {
        // The RunAsIs (requested but already elevated) branch: no wrapper, but the
        // sanitizer STILL runs — a dangerous forwarded var must never reach the root
        // child, and the report carries the real stripped list.
        let mut c = crate::test_child::command(Console::Hidden);
        c.args(["id", "-u"])
            .env("LD_PRELOAD", "/evil.so")
            .elevation_backend(Backend::Sudo)
            .elevation_auth(Auth::NonInteractive);
        let rw = rewrite_on(&mut c, &elevated_sudo_host()).expect("rewrite");
        // No backend wrapper: the derived command is the sanitized original.
        let derived = rw.derived;
        assert!(rw.backend_path.is_none());
        assert!(rw.password_write.is_none());
        let report = derived.elevation_report().unwrap();
        assert_eq!(report.via, ElevatedVia::AlreadyElevated);
        assert_eq!(report.stripped_env, vec![OsString::from("LD_PRELOAD")]);
        // The derived program is the ORIGINAL command, not a backend.
        assert_eq!(
            derived.get_arguments(),
            &crate::command::Arguments::Argv(vec!["id".into(), "-u".into()])
        );
        // The dangerous var is gone from the derived env even under root.
        assert!(!derived
            .env_ops()
            .iter()
            .any(|o| matches!(o, EnvOp::Set(k, _) if k == "LD_PRELOAD")));
        // The caller's Command is left untouched.
        assert_eq!(c.env_ops().len(), 1, "caller env ops must be intact");
    }

    /// A request refused for its shape answers that refusal without being detected or planned.
    ///
    /// Mutant: `rewrite_with` does not refuse it before detecting, or sanitizes first.
    #[skuld::test]
    fn a_request_refused_for_its_shape_is_neither_detected_nor_planned() {
        let mut c = crate::test_child::command(Console::Hidden);
        c.args(["id"])
            .env("my.key", "1")
            .elevation_backend(Backend::Sudo)
            .elevation_auth(Auth::NonInteractive);
        c.fd(3, Stdio::pipe_out()).unwrap();
        let mut detected = false;
        let result = rewrite_with(
            &mut c,
            Os::Unix,
            |_| {
                detected = true;
                sudo_host()
            },
            |_, _| panic!("asked a pkexec its version"),
        );
        match result {
            Err(Error::Unsupported { op, .. }) => assert!(op.contains("fd >= 3"), "{op}"),
            Err(other) => panic!("expected the fd >= 3 refusal, got {other:?}"),
            Ok(_) => panic!("expected the fd >= 3 refusal, got a rewrite"),
        }
        assert!(!detected, "a request refused for its shape was detected");
    }

    #[skuld::test]
    fn structural_config_gates_are_privilege_independent() {
        // Same structurally-invalid requests must be rejected whether or not the caller
        // is already elevated (Config gates run before the RunAsIs short-circuit).
        for host in [sudo_host(), elevated_sudo_host()] {
            let mut a = crate::test_child::command(Console::Hidden);
            a.args(["id"])
                .elevation_backend(Backend::Sudo)
                .elevation_auth(Auth::NonInteractive);
            a.fd(3, Stdio::pipe_out()).unwrap();
            assert!(
                matches!(rewrite_on(&mut a, &host), Err(Error::Unsupported { .. })),
                "fd>=3 must reject with elevated={}",
                host.elevated
            );

            let mut b = crate::test_child::command(Console::Hidden);
            b.args(["id"])
                .env("A", "1")
                .elevation_backend(Backend::Doas)
                .elevation_auth(Auth::NonInteractive);
            let doas_host = Host {
                available: BackendSet {
                    sudo: FrontState::Absent,
                    doas: FrontState::Found(PathBuf::from("/usr/bin/doas")),
                    pkexec: FrontState::Absent,
                    osascript: FrontState::Absent,
                },
                ..host.clone()
            };
            assert!(
                matches!(rewrite_on(&mut b, &doas_host), Err(Error::Unsupported { .. })),
                ".env()+doas must reject with elevated={}",
                host.elevated
            );

            let mut d = crate::test_child::command(Console::Hidden);
            d.commandline("id -u")
                .elevation_backend(Backend::Sudo)
                .elevation_auth(Auth::NonInteractive);
            assert!(
                matches!(rewrite_on(&mut d, &host), Err(Error::Unsupported { .. })),
                "commandline() must reject with elevated={}",
                host.elevated
            );
        }
    }

    /// A kept variable needs `sudo` for every caller: `Auto` naming `doas` refuses it as a named `Doas`
    /// or `Pkexec` does. A variable the sanitizer strips crosses nothing, so all three run and report it
    /// stripped.
    ///
    /// Mutants: `Auto`'s table leaves out a forwarded variable (a root caller runs it); the refusal reads
    /// the `.env()` as given, not as sanitized (the stripped-only request is refused); the refusal of
    /// a named `Pkexec` waits for a found pkexec (the kept variable is not on `PATH`, or runs as root).
    #[skuld::test]
    fn a_kept_variable_needs_sudo_and_a_stripped_one_does_not_for_every_caller() {
        for elevated in [false, true] {
            // Linux, for pkexec, with the pkexec detection leaves for each request: found only for the
            // one that launches it, a stripped-only `Pkexec` request from a caller that is not root.
            let host = |pkexec| Host {
                elevated,
                available: BackendSet {
                    sudo: FrontState::Absent,
                    pkexec,
                    ..sudo_host().available
                },
                os: Os::Linux,
                ..sudo_host()
            };
            for (backend, auth) in [
                (Backend::Auto, Auth::NonInteractive),
                (Backend::Doas, Auth::NonInteractive),
                (Backend::Pkexec, Auth::Gui),
            ] {
                let case = format!("{backend:?}, elevated {elevated}");
                let mut kept = crate::test_child::command(Console::Hidden);
                kept.args(["id"])
                    .env("FOO", "bar")
                    .elevation_backend(backend)
                    .elevation_auth(auth.clone());
                match rewrite_on(&mut kept, &host(FrontState::Absent)) {
                    Err(Error::Unsupported { op, detail, .. }) => {
                        assert!(op.contains(".env()"), "{case}: {op}");
                        assert!(detail.contains("only through sudo"), "{case}: {detail}");
                    }
                    Err(other) => panic!("{case}: expected Unsupported, got {other:?}"),
                    Ok(_) => panic!("{case}: expected Unsupported, got a rewrite"),
                }

                let mut stripped = crate::test_child::command(Console::Hidden);
                stripped
                    .args(["id"])
                    .env("LD_PRELOAD", "/evil.so")
                    .elevation_backend(backend)
                    .elevation_auth(auth);
                let pkexec = if !elevated && backend == Backend::Pkexec {
                    found_pkexec()
                } else {
                    FrontState::Absent
                };
                let rw = rewrite_on(&mut stripped, &host(pkexec)).unwrap_or_else(|e| panic!("{case}: {e:?}"));
                let report = rw.derived.elevation_report().expect("report");
                let via = match (elevated, backend) {
                    (true, _) => ElevatedVia::AlreadyElevated,
                    (false, Backend::Pkexec) => ElevatedVia::Wrapped(Backend::Pkexec),
                    (false, _) => ElevatedVia::Wrapped(Backend::Doas),
                };
                assert_eq!(report.via, via, "{case}");
                assert_eq!(report.stripped_env, vec![OsString::from("LD_PRELOAD")], "{case}");
                assert!(rw.derived.env_ops().is_empty(), "{case}: {:?}", rw.derived.env_ops());
            }
        }
    }

    /// A kept name outside `[A-Za-z_][A-Za-z0-9_]*` is `Unsupported` for every caller, naming it.
    ///
    /// Mutant: only the sudo argv checks the name, so a root caller runs it.
    #[skuld::test]
    fn a_kept_name_that_cannot_be_forwarded_is_refused_for_every_caller() {
        for host in [sudo_host(), elevated_sudo_host()] {
            for bad in ["my.key", "A,B", "A=C", "PÄTH", "", "1BAD"] {
                let case = format!("{bad:?}, elevated {}", host.elevated);
                let mut c = crate::test_child::command(Console::Hidden);
                c.args(["id"])
                    .env(bad, "1")
                    .elevation_backend(Backend::Sudo)
                    .elevation_auth(Auth::NonInteractive);
                match rewrite_on(&mut c, &host) {
                    Err(Error::Unsupported { detail, .. }) => {
                        assert!(detail.contains(&format!("{bad:?}")), "{case}: {detail}")
                    }
                    Err(other) => panic!("{case}: expected Unsupported, got {other:?}"),
                    Ok(_) => panic!("{case}: expected Unsupported, got a rewrite"),
                }
            }
        }
    }

    #[skuld::test]
    fn password_line_is_presized_and_appends_a_newline() {
        // A realloc while appending '\n' would leave an un-zeroized plaintext copy in the
        // freed buffer. `with_capacity(len+1)` guarantees AT LEAST len+1 so the push never
        // reallocates; assert the invariant (capacity >= len), not an exact capacity.
        let secret = b"hunter2";
        let line = password_line(secret);
        assert_eq!(line, b"hunter2\n");
        assert!(
            line.capacity() >= line.len(),
            "buffer must be pre-sized so the push never reallocates"
        );
    }

    #[skuld::test]
    fn write_after_spawn_writes_password_and_newline_then_eof() {
        use std::io::Read;
        let (mut reader, writer) = std::io::pipe().unwrap();
        let pp = PendingPassword {
            writer,
            secret: crate::Secret::new("pw"),
        };
        pp.write_after_spawn().expect("password delivered");
        let mut buf = Vec::new();
        reader.read_to_end(&mut buf).unwrap();
        assert_eq!(buf, b"pw\n", "the secret plus a trailing newline, then EOF");
    }

    #[skuld::test]
    fn write_after_spawn_is_ok_when_the_backend_never_reads_fd0() {
        // A cached-credential / NOPASSWD sudo closes fd0 without reading: not a PasswordNotDelivered.
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let pp = PendingPassword {
            writer,
            secret: crate::Secret::new("pw"),
        };
        assert!(
            pp.write_after_spawn().is_ok(),
            "reader-gone with zero bytes written is not a failure"
        );
    }

    #[skuld::test]
    fn write_after_spawn_delivers_a_password_larger_than_the_pipe_buffer() {
        // Forces the partial-write path: the buffer fills, `write` returns WouldBlock after
        // a partial write, and the writer must poll for writability (a real fd event, no
        // timer) and finish — never truncate and report a false success.
        use std::io::Read;
        let (mut reader, writer) = std::io::pipe().unwrap();
        let secret_bytes = vec![b'x'; 1 << 20]; // 1 MiB, far exceeds the ~64 KiB pipe buffer
        let pp = PendingPassword {
            writer,
            secret: crate::Secret::new(secret_bytes.clone()),
        };
        let drain = std::thread::spawn(move || {
            let mut buf = Vec::new();
            reader.read_to_end(&mut buf).unwrap();
            buf
        });
        pp.write_after_spawn().expect("large password delivered in full");
        let got = drain.join().unwrap();
        assert_eq!(got.len(), secret_bytes.len() + 1);
        assert_eq!(&got[..secret_bytes.len()], &secret_bytes[..]);
        assert_eq!(got[secret_bytes.len()], b'\n');
    }

    /// The BrokenPipe-after-a-partial-write and poll-failure sites hand `password_not_delivered` the OS error;
    /// neither can be made to happen on demand (the first needs the reader to close between two
    /// `write(2)` calls, the second a failing `poll(2)`), so the shared constructor is the row.
    #[skuld::test]
    fn a_password_not_delivered_by_a_broken_pipe_or_a_failed_poll_has_the_error_as_its_cause() {
        use crate::error::ElevationErrorKind;
        for code in [libc::EPIPE, libc::EINVAL] {
            let error = super::super::password_not_delivered(
                "password delivery failed",
                Some(std::io::Error::from_raw_os_error(code)),
            );
            assert_eq!(crate::error::first_os_code(&error), Some(code), "{error:?}");
            assert!(
                matches!(
                    error,
                    Error::Elevation {
                        kind: ElevationErrorKind::PasswordNotDelivered,
                        ..
                    }
                ),
                "{error:?}"
            );
        }
    }

    /// A password write the OS refuses is a `PasswordNotDelivered` with the refusal as its source.
    #[skuld::test]
    fn a_refused_password_write_has_the_refusal_as_its_cause() {
        use crate::error::ElevationErrorKind;
        // write(2) on a read-only descriptor fails with EBADF.
        let read_only = std::fs::File::open("/dev/null").unwrap();
        let mut writer = std::io::PipeWriter::from(std::os::fd::OwnedFd::from(read_only));
        let error = super::super::write_password_bytes(&mut writer, b"pw").expect_err("the write is refused");
        assert_eq!(crate::error::first_os_code(&error), Some(libc::EBADF), "{error:?}");
        match error {
            Error::Elevation {
                kind: ElevationErrorKind::PasswordNotDelivered,
                detail,
                ..
            } => assert_eq!(detail, "could not deliver the sudo -S password"),
            other => panic!("expected PasswordNotDelivered, got {other:?}"),
        }
    }

    // ===== macOS graphical elevation, planned on ANY unix host =====

    pub(super) fn macos_gui_host(elevated: bool) -> Host {
        Host {
            elevated,
            available: BackendSet {
                sudo: FrontState::Found(PathBuf::from("/usr/bin/sudo")),
                doas: FrontState::Absent,
                pkexec: FrontState::Absent,
                osascript: FrontState::Found(PathBuf::from("/usr/bin/osascript")),
            },
            os: Os::MacOs,
            arg_max: Some(1_048_576),
        }
    }

    #[skuld::test]
    fn macos_gui_rewrites_to_osascript() {
        let mut c = crate::test_child::command(Console::Hidden);
        c.args(["/usr/bin/id", "-u"]).elevation_auth(Auth::Gui);
        let rw = rewrite_on(&mut c, &macos_gui_host(false)).expect("macos gui rewrite");
        let derived = rw.derived;
        let crate::command::Arguments::Argv(argv) = derived.get_arguments() else {
            panic!("argv expected")
        };
        assert_eq!(argv[0], OsString::from("/usr/bin/osascript"));
        assert_eq!(argv[1], OsString::from("-e"));
        assert!(argv[2].to_str().unwrap().contains("with administrator privileges"));
        assert_eq!(rw.backend_path, Some(PathBuf::from("/usr/bin/osascript")));
        assert!(rw.password_write.is_none());
        let report = derived.elevation_report().expect("a report");
        assert_eq!(report.via, ElevatedVia::MacosOsascript);
        assert_eq!(report.stdio, ElevatedStdio::OsascriptRelay);
    }

    #[skuld::test]
    fn macos_gui_uses_the_macos_gate_not_the_posix_one() {
        // .contain() is legal under sudo and illegal under osascript; the gate
        // choice is what makes the difference, so assert the macOS message.
        let mut c = crate::test_child::command(Console::Hidden);
        c.args(["/usr/bin/id"]).contain().elevation_auth(Auth::Gui);
        // `PosixRewrite` has no `Debug`, so the error is named rather than the whole
        // Result — the same reason the sibling arms below spell `Ok(_)` out.
        match rewrite_on(&mut c, &macos_gui_host(false)) {
            Err(Error::Unsupported { platform, .. }) => assert_eq!(platform, "macos"),
            Err(other) => panic!("expected a macos Unsupported, got {other}"),
            Ok(_) => panic!("expected a macos Unsupported, got a successful rewrite"),
        }
    }

    #[skuld::test]
    fn the_macos_gui_gate_is_privilege_independent() {
        // The crate's stated invariant: a structural verdict is a property of the
        // REQUEST, never of ambient privilege. If this flipped, a developer testing
        // as root would see .contain() accepted and ship it, and every unprivileged
        // user would hit a hard Unsupported at runtime.
        for elevated in [false, true] {
            let mut c = crate::test_child::command(Console::Hidden);
            c.args(["/usr/bin/id"]).contain().elevation_auth(Auth::Gui);
            match rewrite_on(&mut c, &macos_gui_host(elevated)) {
                Err(Error::Unsupported { platform, .. }) => assert_eq!(platform, "macos"),
                Err(other) => panic!("expected a macos Unsupported (elevated={elevated}), got {other}"),
                Ok(_) => panic!("the verdict must not flip on ambient privilege (elevated={elevated})"),
            }
        }
    }

    #[skuld::test]
    fn an_already_root_macos_gui_caller_runs_unwrapped() {
        // With a clean config the short-circuit still applies: no osascript.
        let mut c = crate::test_child::command(Console::Hidden);
        c.args(["/usr/bin/id"]).elevation_auth(Auth::Gui);
        let rw = rewrite_on(&mut c, &macos_gui_host(true)).expect("already-root rewrite");
        assert_eq!(
            rw.derived.elevation_report().expect("a report").via,
            ElevatedVia::AlreadyElevated
        );
        assert!(rw.backend_path.is_none(), "no wrapper runs when already elevated");
    }

    #[skuld::test]
    fn a_forced_backend_with_gui_gets_the_planners_verdict_not_the_trampolines() {
        // Backend::Sudo + Auth::Gui never reaches osascript, so the message must be
        // about the backend pairing, not about the authorization trampoline.
        let mut c = crate::test_child::command(Console::Hidden);
        c.args(["/usr/bin/id"])
            .elevation_backend(Backend::Sudo)
            .elevation_auth(Auth::Gui);
        match rewrite_on(&mut c, &macos_gui_host(false)) {
            Err(Error::Unsupported { detail, .. }) => {
                assert!(detail.contains("Backend::Auto"), "{detail}");
                assert!(!detail.contains("trampoline"), "{detail}");
            }
            Err(other) => panic!("expected Unsupported, got {other}"),
            Ok(_) => panic!("Backend::Sudo + Auth::Gui must not resolve on macOS"),
        }
    }

    #[skuld::test]
    fn a_missing_osascript_keeps_the_honest_backend_verdict_through_the_dispatch() {
        // The gate is chosen from the REQUEST, so a missing osascript still takes
        // the macOS gate; it passes on this clean config, and the planner's honest
        // BackendUnavailable then reaches the caller verbatim rather than being
        // pre-empted by a structural complaint.
        let mut host = macos_gui_host(false);
        host.available.osascript = FrontState::Absent;
        let mut c = crate::test_child::command(Console::Hidden);
        c.args(["/usr/bin/id"]).elevation_auth(Auth::Gui);
        match rewrite_on(&mut c, &host) {
            Err(Error::Elevation { kind, detail, .. }) => {
                assert_eq!(kind, crate::error::ElevationErrorKind::BackendUnavailable);
                assert!(detail.contains("osascript"), "{detail}");
            }
            Err(other) => panic!("expected BackendUnavailable, got {other}"),
            Ok(_) => panic!("a missing osascript must not resolve to a rewrite"),
        }
    }

    #[skuld::test]
    fn macos_non_gui_auth_still_takes_the_posix_path() {
        let mut c = crate::test_child::command(Console::Hidden);
        c.args(["/usr/bin/id"]).elevation_auth(Auth::NonInteractive);
        let rw = rewrite_on(&mut c, &macos_gui_host(false)).expect("sudo rewrite");
        assert_eq!(rw.backend_path, Some(PathBuf::from("/usr/bin/sudo")));
    }

    /// The rewrite must carry the marker suppression onto the derived command, or the derived `sudo …`
    /// spawn would install a marker its own wrapper immediately destroys. Test it through the real
    /// rewrite, not just the setter/getter pair.
    #[skuld::test]
    fn rewrite_suppresses_the_fd_marker_on_the_derived_command_while_keeping_containment() {
        let mut c = crate::test_child::command(Console::Hidden);
        c.args(["id", "-u"])
            .contain_with(crate::ContainMode::Strongest)
            .elevation_backend(Backend::Sudo)
            .elevation_auth(Auth::NonInteractive);
        let rw = rewrite_on(&mut c, &sudo_host()).expect("rewrite");
        let derived = &rw.derived;
        assert!(
            derived.fd_marker_suppressed(),
            "the sudo arm must suppress the fd marker on the derived command, or \
             an elevated contained spawn would claim a guarantee sudo's closefrom destroys"
        );
        assert_eq!(
            derived.get_contain_mode(),
            Some(crate::ContainMode::Strongest),
            "the caller's containment REQUEST must still cross the rewrite unchanged — only the \
             fd marker specifically is suppressed, not containment as a whole"
        );
    }

    /// `RunAsIs`'s derived command spawns the ORIGINAL program directly — no `sudo`/`doas`/
    /// `pkexec` wrapper, hence no `closefrom` to destroy the marker. Suppressing it there
    /// would falsely claim a guarantee that already holds; a root process spawning a
    /// contained child on this path must still get the marker.
    #[skuld::test]
    fn already_elevated_requested_does_not_suppress_the_fd_marker() {
        let mut c = crate::test_child::command(Console::Hidden);
        c.args(["id", "-u"])
            .contain_with(crate::ContainMode::Strongest)
            .elevation_backend(Backend::Sudo)
            .elevation_auth(Auth::NonInteractive);
        let rw = rewrite_on(&mut c, &elevated_sudo_host()).expect("rewrite");
        let derived = &rw.derived;
        assert!(
            !derived.fd_marker_suppressed(),
            "RunAsIs spawns the original program with no wrapper; suppressing the marker here \
             is a false justification and loses setsid-proof containment for no reason"
        );
    }
}

#[cfg(unix)]
#[path = "posix_tests/cwd.rs"]
mod cwd;

#[cfg(unix)]
#[path = "posix_tests/front.rs"]
mod front;

#[cfg(unix)]
#[path = "posix_tests/setter.rs"]
mod setter;
