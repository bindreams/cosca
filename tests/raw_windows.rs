//! Smoke tests for the testbin helper modes the raw-`CreateProcessW` backend tests rely on
//! (`read-fd` / `write-fd` / `argv0-report` / `isatty-fd`). Windows-only: the raw backend and
//! its fd/argv[0]/CRT-device proofs are a Windows concern.
//! These prove the four modes EXIST and emit their documented output over std pipes; the
//! executable-vs-argv[0] independence itself is proven later via the crate's own `Command`.

#[cfg(windows)]
use std::io::Write;
#[cfg(windows)]
use std::process::{Command, Stdio};

#[cfg(windows)]
#[path = "common/mod.rs"]
mod common;

#[cfg(windows)]
/// `argv0-report` emits both an `argv0=` and an `image=` line. Spawned via a RAW
/// `std::process::Command`, so argv[0] is the exe path and the mode is `args[0]` — do NOT
/// prepend "cosca_testbin" (that convention is the crate's own `Command`). This asserts
/// only that the mode works; the argv[0]≠exe behavior is proven later via `cosca::Command`.
#[skuld::test]
fn testbin_argv0_report_emits_argv0_and_image() {
    let mut cmd = Command::new(common::testbin());
    cmd.args(["argv0-report"]);
    let out = common::output_locked(&mut cmd).expect("spawn");
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("argv0=") && s.contains("image="), "got: {s}");
}

#[cfg(windows)]
/// `write-fd <n> <text>` writes `text` straight to CRT fd `n`. Targeting fd 1 (stdout) with a
/// piped stdout proves the fd→`File` path reaches the intended handle.
#[skuld::test]
fn testbin_write_fd_writes_to_the_target_fd() {
    let mut cmd = Command::new(common::testbin());
    cmd.args(["write-fd", "1", "hello-fd1"]);
    let out = common::output_locked(&mut cmd).expect("spawn");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "hello-fd1");
}

#[cfg(windows)]
/// `read-fd <n>` copies CRT fd `n` to stdout. Feeding a piped stdin (fd 0) and reading it back
/// on stdout proves the read direction of the fd→`File` path. The child sees EOF when the write
/// end drops — a real close event, not a timer.
#[skuld::test]
fn testbin_read_fd_copies_the_source_fd_to_stdout() {
    // The lock is held for the spawn only: the window it closes (std marking its child-side pipe
    // handles inheritable and calling CreateProcessW with bInheritHandles=TRUE, while a concurrent
    // cosca raw-backend spawn has its own child ends marked inheritable; see `spawn_lock`'s doc)
    // ends inside `spawn()`, which closes std's child-side copies before returning.
    let mut child = common::spawn_locked(
        Command::new(common::testbin())
            .args(["read-fd", "0"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped()),
    )
    .expect("spawn");
    child
        .stdin
        .take()
        .expect("stdin piped")
        .write_all(b"payload-fd0")
        .expect("write stdin");
    // stdin dropped above → child reads to EOF, copies, exits.
    let out = child.wait_with_output().expect("wait");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "payload-fd0");
}

#[cfg(windows)]
/// `isatty-fd <n>` reports `isatty=<0|1>` via `libc::isatty`. A piped fd is not a console, so a
/// piped stdout (fd 1) must classify as `isatty=0`.
#[skuld::test]
fn testbin_isatty_fd_reports_zero_for_a_pipe() {
    let mut cmd = Command::new(common::testbin());
    cmd.args(["isatty-fd", "1"]);
    let out = common::output_locked(&mut cmd).expect("spawn");
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("isatty=0"), "got: {s}");
}

// Raw `CreateProcessW` backend, sync path (Plan 12 Task 4) =====

#[cfg(windows)]
/// The raw backend loads `executable()` while the child's argv[0] is the command line's first
/// token — the independence std cannot express on Windows. `argv0-report` echoes both, proving
/// the loaded image (`testbin`) differs from the reported argv[0] (`pretend-name`).
#[skuld::test]
fn executable_independent_of_argv0_on_windows() {
    let exe = common::testbin();
    let mut c = common::command(common::Console::Hidden);
    c.executable(exe)
        .commandline("pretend-name argv0-report")
        .stdout(cosca::Stdio::pipe())
        .unwrap();
    let mut child = c.spawn().expect("raw spawn");
    let mut s = String::new();
    std::io::Read::read_to_string(&mut child.stdout().unwrap(), &mut s).unwrap();
    child.wait().unwrap();
    assert!(
        s.contains("argv0=pretend-name") && s.to_lowercase().contains("testbin"),
        "{s}"
    );
}

#[cfg(windows)]
/// An embedded NUL in the command line cannot reach `CreateProcessW` (it would truncate the
/// wide buffer); the raw backend rejects it up front as an `Io` error.
#[skuld::test]
fn embedded_nul_in_commandline_is_rejected() {
    let e = common::command(common::Console::Hidden)
        .executable(common::testbin())
        .commandline("a\u{0}b")
        .spawn()
        .unwrap_err();
    let cosca::error::Error::Io(io) = &e else {
        panic!("expected an Io error, got {e:?}");
    };
    // The refusal must name the command line. One NUL checker serves every wide string the backend
    // builds, so a message fixed to the environment would send the caller to audit `env()`.
    assert!(io.to_string().contains("command line"), "{io}");
}

#[cfg(windows)]
/// A NUL in an argument or in `commandline()` is named by its field on every shape of command, before
/// anything starts.
///
/// Mutant: a command with no `executable()` is handed to `std::process::Command`, whose refusal names no
/// field.
#[skuld::test]
fn a_nul_in_an_argument_or_the_command_line_is_named_on_every_command() {
    type Shape = fn(&mut cosca::Command);
    let shapes: [(&str, Shape); 6] = [
        ("no executable()", |_| {}),
        ("contain()", |c| _ = c.contain()),
        ("close_fds()", |c| _ = c.close_fds()),
        ("fd 3", |c| _ = c.fd(3, cosca::Stdio::null()).unwrap()),
        ("executable()", |c| _ = c.executable(common::testbin())),
        ("raw_executable()", |c| _ = c.raw_executable(common::testbin())),
    ];
    let args: Shape = |c| _ = c.args([common::testbin(), "exit", "0\u{0}1"]);
    let line: Shape = |c| _ = c.commandline(format!("\"{}\" exit 0\u{0}1", common::testbin()));
    for (what, shape) in shapes {
        for (input, field) in [(args, "argument 2"), (line, "command line")] {
            let mut c = common::command(common::Console::Hidden);
            input(&mut c);
            shape(&mut c);
            let cosca::error::Error::Io(e) = c.spawn().expect_err(field) else {
                panic!("{what}, {field}: expected an Io error");
            };
            assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput, "{what}, {field}: {e}");
            assert!(e.to_string().contains(field), "{what}, {field}: {e}");
        }
    }
}

#[cfg(windows)]
/// An embedded NUL in the working directory is rejected the same way (it would truncate the
/// wide `lpCurrentDirectory`).
#[skuld::test]
fn embedded_nul_in_cwd_is_rejected() {
    let mut c = common::command(common::Console::Hidden);
    c.executable(common::testbin())
        .commandline("x argv0-report")
        .current_dir(std::path::PathBuf::from("a\u{0}b"));
    let e = c.spawn().unwrap_err();
    let cosca::error::Error::Io(io) = &e else {
        panic!("expected an Io error, got {e:?}");
    };
    assert!(io.to_string().contains("working directory"), "{io}");
}

#[cfg(windows)]
/// `current_dir("")` is refused as `InvalidFilename`, however the program is named.
#[skuld::test]
fn an_empty_current_dir_is_an_invalid_filename() {
    let mut exe = common::command(common::Console::Hidden);
    exe.executable(common::testbin())
        .commandline("x exit 0")
        .current_dir("");
    let mut raw_exe = common::command(common::Console::Hidden);
    raw_exe
        .raw_executable(common::testbin())
        .commandline("x exit 0")
        .current_dir("");
    let mut argv = common::command(common::Console::Hidden);
    argv.args([common::testbin(), "exit", "0"]).current_dir("");
    let kind = |mut cmd: cosca::Command| match cmd.spawn() {
        Err(cosca::error::Error::Io(e)) => e.kind(),
        Err(other) => panic!("expected Io, got {other:?}"),
        Ok(_) => panic!("an empty current_dir must fail"),
    };
    assert_eq!(kind(exe), std::io::ErrorKind::InvalidFilename, "executable()");
    assert_eq!(kind(raw_exe), std::io::ErrorKind::InvalidFilename, "raw_executable()");
    assert_eq!(kind(argv), std::io::ErrorKind::InvalidFilename, "args()");
}

#[cfg(windows)]
/// A `.bat`/`.cmd` reached via `executable()` is rejected BEFORE resolution (CVE-2024-24576): a
/// batch program has cmd.exe escaping semantics the raw quoter does not implement.
#[skuld::test]
fn batch_script_via_executable_is_unsupported() {
    let dir = tempfile::tempdir().unwrap();
    let bat = dir.path().join("x.bat");
    std::fs::write(&bat, b"@echo off\n").unwrap();
    let e = common::command(common::Console::Hidden)
        .executable(&bat)
        .commandline("x.bat")
        .spawn()
        .unwrap_err();
    assert!(matches!(e, cosca::error::Error::Unsupported { .. }), "{e:?}");
}

#[cfg(windows)]
/// `token` with a descriptor 3, via `executable()`, `argv[0]` and `commandline()`.
fn with_fd_3(token: &std::path::Path) -> [(&'static str, cosca::Command); 3] {
    let mut exe = common::command(common::Console::Hidden);
    exe.executable(token).args(["x", "write-fd", "3", "ok"]);
    let mut argv0 = common::command(common::Console::Hidden);
    argv0.args([token.as_os_str(), "write-fd".as_ref(), "3".as_ref(), "ok".as_ref()]);
    let mut line = common::command(common::Console::Hidden);
    line.commandline(format!("\"{}\" write-fd 3 ok", token.display()));
    for c in [&mut exe, &mut argv0, &mut line] {
        c.fd(3, cosca::Stdio::null()).unwrap();
    }
    [("executable()", exe), ("argv[0]", argv0), ("commandline()", line)]
}

#[cfg(windows)]
/// A batch file that only Win32's normalisation exposes resolves (the file exists) and must still
/// be refused: `Path::extension()` reads `""`, `"bat "` and `None` for these three.
///
/// Mutant: the gate passes over a `commandline()`.
#[skuld::test]
fn a_batch_reached_through_normalisation_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    for f in ["x.bat", ".bat"] {
        std::fs::write(dir.path().join(f), b"@echo off\n").unwrap();
    }
    // Trailing dot; one trailing space; a file named `.bat`.
    for name in ["x.bat.", "x.bat ", ".bat"] {
        let token = dir.path().join(name);
        for (via, mut c) in with_fd_3(&token) {
            match c.spawn() {
                Err(e @ cosca::error::Error::Unsupported { .. }) => {
                    assert!(e.to_string().contains("CVE-2024-24576"), "{via} {name:?}: {e}");
                }
                other => panic!(
                    "{via} {name:?}: expected Unsupported, got {:?}",
                    other.map(|_| "a child")
                ),
            }
        }
    }
}

#[cfg(windows)]
/// Controls: a `.exe` whose stem merely contains `.bat` runs, as does a plain one.
///
/// Mutant: a step after the gate refuses a name with `.bat` in it.
#[skuld::test]
fn an_exe_named_like_a_batch_still_runs() {
    let dir = tempfile::tempdir().unwrap();
    for name in ["x.bat.exe", "tool.exe"] {
        let token = dir.path().join(name);
        std::fs::copy(common::testbin(), &token).unwrap();
        for (via, mut c) in with_fd_3(&token) {
            let child = c.spawn().unwrap_or_else(|e| panic!("{via} {name:?}: {e}"));
            assert!(child.wait().unwrap().success(), "{via} {name:?}");
        }
    }
}

#[cfg(windows)]
/// `cosca::lookup::find` names the file a spawn of the same name, base and environment runs.
#[skuld::test]
fn public_find_matches_spawn() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::copy(common::testbin(), dir.path().join("cosca-find-probe.exe")).unwrap();
    let mut env = cosca::Env::new();
    env.set("PATH", dir.path());
    let found = cosca::lookup::find(
        std::ffi::OsStr::new("cosca-find-probe"),
        None,
        &env,
        &Default::default(),
    )
    .unwrap()
    .expect("the probe is on PATH");

    let mut c = common::command(common::Console::Hidden);
    c.executable("cosca-find-probe")
        .commandline("x argv0-report")
        .env_clear()
        .env("PATH", dir.path())
        .stdout(cosca::Stdio::pipe())
        .unwrap();
    let mut child = c.spawn().expect("the probe spawns");
    let mut out = String::new();
    std::io::Read::read_to_string(&mut child.stdout().unwrap(), &mut out).unwrap();
    assert!(child.wait().unwrap().success(), "{out}");
    let image = out.lines().find_map(|l| l.strip_prefix("image=")).expect(&out);
    assert_eq!(
        std::path::Path::new(image).canonicalize().unwrap(),
        found.file.canonicalize().unwrap()
    );
}

#[cfg(windows)]
/// A drive-relative `executable("X:tool")` on the working directory's own drive loads
/// `<cwd>\tool.exe` and the child runs it; a name whose completed file is absent is `NotFound`, the
/// filesystem's answer. The working directory is the command's `current_dir`, so no process state
/// is changed.
#[skuld::test]
fn a_drive_relative_executable_is_completed_against_the_working_directory() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::copy(common::testbin(), dir.path().join("tool.exe")).unwrap();
    let drive = dir.path().to_str().unwrap()[..2].to_owned();

    let mut c = common::command(common::Console::Hidden);
    c.executable(format!("{drive}tool"))
        .commandline("pretend-name argv0-report")
        .current_dir(dir.path())
        .stdout(cosca::Stdio::pipe())
        .unwrap();
    let mut child = c.spawn().expect("a drive-relative name is completed, not refused");
    let mut out = String::new();
    std::io::Read::read_to_string(&mut child.stdout().unwrap(), &mut out).unwrap();
    child.wait().unwrap();
    let image = dir.path().join("tool.exe").to_string_lossy().to_lowercase();
    assert!(out.to_lowercase().contains(&format!("image={image}")), "{out}");

    let e = common::command(common::Console::Hidden)
        .executable(format!("{drive}missing"))
        .commandline("x")
        .current_dir(dir.path())
        .spawn()
        .unwrap_err();
    match e {
        cosca::error::Error::Io(ref io) => assert_eq!(io.kind(), std::io::ErrorKind::NotFound, "{e:?}"),
        other => panic!("an absent completed file is NotFound, got {other:?}"),
    }
}

#[cfg(windows)]
/// End-to-end proof of the gate's ORDERING, through `spawn()` rather than the gate alone. A token
/// carrying an interior NUL must come back as the NUL whichever side of the batch rule it falls:
///
/// - `x` + NUL + `.bat` has `extension() == "bat"`, so without the NUL-first ordering the batch gate
///   claims it — CVE-2024-24576 for a prefix that is not a batch file.
/// - `x.bat` + NUL + `junk` has `extension() == "bat\0junk"`, so the batch gate is blind and,
///   without the NUL check, the refusal degrades to resolution's `NotFound`.
///
/// Both refusals precede resolution, so nothing is spawned and no batch file need exist.
#[skuld::test]
fn a_nul_bearing_program_token_is_refused_as_a_nul_on_either_side_of_the_batch_rule() {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;

    let nul_token = |prefix: &str, suffix: &str| {
        OsString::from_wide(
            &prefix
                .encode_utf16()
                .chain([0])
                .chain(suffix.encode_utf16())
                .collect::<Vec<u16>>(),
        )
    };

    for token in [nul_token(r"C:\tools\x", ".bat"), nul_token(r"C:\tools\x.bat", "junk")] {
        let e = common::command(common::Console::Hidden)
            .executable(&token)
            .commandline("x")
            .spawn()
            .unwrap_err();
        match e {
            cosca::error::Error::Io(ref io) => {
                assert_eq!(io.kind(), std::io::ErrorKind::InvalidInput, "{e:?}");
                assert!(io.to_string().contains("program path"), "{e}");
            }
            other => panic!("a NUL-bearing program token must be refused as a NUL, got {other:?}"),
        }
    }
}

// Raw backend, sync fd >= 3 via the MSVCRT lpReserved2 table (Plan 12 Task 5) =====

#[cfg(windows)]
/// A child-writes pipe on fd 3 delivers the child's bytes to the parent's read end — proving the
/// fd-table wired fd 3 into the child's CRT and the parent kept the read end. EOF (from the child
/// closing fd 3 on exit) bounds the read; no timer.
#[skuld::test]
fn fd3_pipe_out_delivers_child_bytes() {
    let mut c = common::command(common::Console::Hidden);
    c.executable(common::testbin())
        .args(["cosca_testbin", "write-fd", "3", "hi-fd3"])
        .fd(3, cosca::Stdio::pipe_out())
        .unwrap();
    let mut child = c.spawn().expect("raw spawn");
    let mut s = String::new();
    std::io::Read::read_to_string(&mut child.fd_read_end(cosca::Fd::from(3)).unwrap(), &mut s).unwrap();
    child.wait().unwrap();
    assert_eq!(s, "hi-fd3");
}

#[cfg(windows)]
/// A parent-writes pipe on fd 3 feeds the child: the child copies fd 3 to stdout, so dropping the
/// parent's write end (EOF) makes the child echo exactly what was written. EOF bounds both reads.
#[skuld::test]
fn fd3_pipe_in_feeds_child() {
    let mut c = common::command(common::Console::Hidden);
    c.executable(common::testbin())
        .args(["cosca_testbin", "read-fd", "3"])
        .fd(3, cosca::Stdio::pipe_in())
        .unwrap()
        .stdout(cosca::Stdio::pipe())
        .unwrap();
    let mut child = c.spawn().expect("raw spawn");
    let mut w = child.fd_write_end(cosca::Fd::from(3)).unwrap();
    std::io::Write::write_all(&mut w, b"ping3").unwrap();
    drop(w); // child reads to EOF, copies, exits
    let mut s = String::new();
    std::io::Read::read_to_string(&mut child.stdout().unwrap(), &mut s).unwrap();
    child.wait().unwrap();
    assert_eq!(s, "ping3");
}

#[cfg(windows)]
/// `Stdio::inherit()` on fd >= 3 has no defined parent stream to dup — the raw path rejects it via
/// the hardened `inherit_end` arm.
#[skuld::test]
fn inherit_on_fd3_is_unsupported() {
    let e = common::command(common::Console::Hidden)
        .executable(common::testbin())
        .args(["cosca_testbin", "exit", "0"])
        .fd(3, cosca::Stdio::inherit())
        .unwrap()
        .spawn()
        .unwrap_err();
    assert!(matches!(e, cosca::error::Error::Unsupported { .. }), "{e:?}");
}

#[cfg(windows)]
/// A regular file on fd 3 classifies as a disk file (`FILE_TYPE_DISK` -> no `FDEV`), so the child's
/// `_isatty(3)` reports 0. Deterministic device-class coverage with no console needed.
#[skuld::test]
fn fd3_file_is_not_a_tty() {
    let f = tempfile::tempfile().expect("tempfile");
    let mut c = common::command(common::Console::Hidden);
    c.executable(common::testbin())
        .args(["cosca_testbin", "isatty-fd", "3"])
        .fd(3, cosca::Stdio::from_file(f))
        .unwrap()
        .stdout(cosca::Stdio::pipe())
        .unwrap();
    let mut child = c.spawn().expect("raw spawn");
    let mut s = String::new();
    std::io::Read::read_to_string(&mut child.stdout().unwrap(), &mut s).unwrap();
    child.wait().unwrap();
    assert!(s.contains("isatty=0"), "file on fd3 is not a tty: {s}");
}

#[cfg(windows)]
/// NUL is `FILE_TYPE_CHAR` -> `classify` = `CharDev` -> `FDEV`, so the child's `_isatty(3)` is
/// nonzero (MSVCRT returns the raw `FDEV` bit, `0x40`, not a normalized 1 — the file/pipe case
/// still returns 0). Deterministic `CharDev` coverage without allocating a real console.
#[skuld::test]
fn fd3_nul_is_a_char_device() {
    let mut c = common::command(common::Console::Hidden);
    c.executable(common::testbin())
        .args(["cosca_testbin", "isatty-fd", "3"])
        .fd(3, cosca::Stdio::null())
        .unwrap()
        .stdout(cosca::Stdio::pipe())
        .unwrap();
    let mut child = c.spawn().expect("raw spawn");
    let mut s = String::new();
    std::io::Read::read_to_string(&mut child.stdout().unwrap(), &mut s).unwrap();
    child.wait().unwrap();
    let val: i32 = s
        .trim()
        .strip_prefix("isatty=")
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| panic!("unexpected isatty output: {s}"));
    assert_ne!(val, 0, "NUL on fd3 is a char device (tty), got {s}");
}

#[cfg(windows)]
/// A descriptor whose dense fd table would exceed the `WORD`-sized `cbReserved2` field is rejected
/// up front (before any allocation), as `Unsupported`.
#[skuld::test]
fn oversized_fd_is_unsupported() {
    let e = common::command(common::Console::Hidden)
        .executable(common::testbin())
        .args(["cosca_testbin", "exit", "0"])
        .fd(70_000, cosca::Stdio::null())
        .unwrap()
        .spawn()
        .unwrap_err();
    assert!(matches!(e, cosca::error::Error::Unsupported { .. }), "{e:?}");
}

#[cfg(windows)]
/// A command whose program is only its argv gets a descriptor from 3 up.
#[skuld::test]
fn an_argv_only_child_gets_fd_3() {
    let mut c = common::command(common::Console::Hidden);
    c.args([common::testbin(), "write-fd", "3", "argv-only-fd3"])
        .fd(3, cosca::Stdio::pipe_out())
        .unwrap();
    let mut child = c.spawn().expect("spawn");
    let mut s = String::new();
    std::io::Read::read_to_string(&mut child.fd_read_end(cosca::Fd::from(3)).unwrap(), &mut s).unwrap();
    assert!(child.wait().unwrap().success());
    assert_eq!(s, "argv-only-fd3");
}

#[cfg(windows)]
/// The same with a `commandline()`, whose program token `program_token` reads with
/// `first_token_wide`.
#[skuld::test]
fn a_commandline_only_child_gets_fd_3() {
    let line = common::commandline_from(&[common::testbin(), "write-fd", "3", "commandline-only-fd3"]);

    let mut c = common::command(common::Console::Hidden);
    c.commandline(line).fd(3, cosca::Stdio::pipe_out()).unwrap();
    let mut child = c.spawn().expect("spawn");
    let mut s = String::new();
    std::io::Read::read_to_string(&mut child.fd_read_end(cosca::Fd::from(3)).unwrap(), &mut s).unwrap();
    assert!(child.wait().unwrap().success());
    assert_eq!(s, "commandline-only-fd3");
}

// Containment over the raw backend (Plan 12 Task 6) =====

#[cfg(windows)]
/// A CONTAINED child with fd >= 3 lands in OUR Job Object:
/// `test_job_handle_contains_self()` confirms membership (immutable once assigned, so it is
/// deterministic for a handle-pinned child regardless of run state), fd 3 delivers the child's
/// bytes. The child exits by itself once it has written, so EOF (child closing fd 3 on exit)
/// bounds the read and the final `wait` returns; no timer.
#[skuld::test]
fn contained_raw_child_is_in_our_job() {
    let mut c = common::command(common::Console::Hidden);
    c.executable(common::testbin())
        .args(["cosca_testbin", "write-fd", "3", "x"])
        .fd(3, cosca::Stdio::pipe_out())
        .unwrap()
        .contain();
    let mut child = c.spawn().expect("contained raw spawn");
    // Fixed at spawn (run-state-independent): the achieved mechanism is the Job Object.
    assert_eq!(child.containment(), cosca::Containment::JobObject);
    assert!(child.test_job_handle_contains_self(), "child must be inside OUR job");
    let mut s = String::new();
    std::io::Read::read_to_string(&mut child.fd_read_end(cosca::Fd::from(3)).unwrap(), &mut s).unwrap();
    assert_eq!(s, "x");
    child.wait().expect("reap the child that exited by itself");
}

#[cfg(windows)]
/// `kill_tree` on a CONTAINED raw-backend child (`executable()`) ends it. The child blocks on a
/// piped stdin the test holds and releases right after the kill, so a `kill_tree` that sends
/// nothing lets it exit 0 (`more.com` leaves on EOF) and fails the exit-code assertion; it is
/// proved by the exit event (`wait`) and the kill's exit code `1`.
///
/// Mutant: `kill_tree` is a no-op.
#[skuld::test]
fn contained_raw_child_is_killed_by_kill_tree() {
    let mut c = common::command(common::Console::Hidden);
    c.executable(common::stdin_blocker_program())
        .args(["more"])
        .stdin(cosca::Stdio::pipe())
        .unwrap()
        .stdout(cosca::Stdio::null())
        .unwrap()
        .contain();
    let mut child = c.spawn().expect("contained raw spawn");
    assert_eq!(child.containment(), cosca::Containment::JobObject);
    assert!(child.test_job_handle_contains_self(), "child must be inside OUR job");
    let stdin = child.stdin().expect("piped stdin");

    child.kill_tree().expect("kill_tree");
    drop(stdin);

    assert_eq!(
        child.wait().expect("reap").code(),
        Some(1),
        "kill_tree must kill the raw-backend child (exit code 1), not leave it to exit on EOF"
    );
}

#[cfg(windows)]
/// An UNCONTAINED executable spawn (no `.contain()`) reports `Containment::None` — the raw backend
/// wires containment only when requested; without it the child is a lone process.
#[skuld::test]
fn uncontained_raw_child_has_no_containment() {
    let mut c = common::command(common::Console::Hidden);
    c.executable(common::testbin())
        .commandline("x argv0-report")
        .stdout(cosca::Stdio::pipe())
        .unwrap();
    assert!(matches!(c.spawn().unwrap().containment(), cosca::Containment::None));
}

#[cfg(windows)]
/// A command with no `executable()` is not handed to `CreateProcessW` with a NULL
/// `lpApplicationName`, which would make it perform its OWN image search. That search's step 2 (per its
/// documented order) is the CALLING PROCESS's current directory — never the child's
/// `lpCurrentDirectory`/`Command::get_current_dir()`. So the decoy must be planted in a process's REAL cwd at
/// the moment of the vulnerable/fixed spawn call — a decoy dropped merely in the CHILD's
/// `Command::get_current_dir()` sits outside that search path either way and cannot tell the pre-fix and
/// post-fix code apart (both fail `NotFound`, for different reasons).
///
/// That process cannot be THIS test process, though: it cannot mutate its own cwd under
/// `cosca::spawn_lock()` while it also calls `cosca::Command::spawn()`, because that spawn
/// takes the exact same non-reentrant mutex internally — holding the guard across the call panics.
/// Instead, this test plants the decoy in a tempdir and spawns the `cosca_testbin` helper's
/// `report-bare-argv0-cwd-spawn` mode via one ordinary, single-level `cosca::Command::spawn()` call,
/// passing the decoy directory as an argument. THAT
/// helper process — a fresh, isolated process with its own cwd and no lock contention with this
/// one — does the chdir and the vulnerable/fixed spawn itself, and reports the outcome on stdout.
///
/// With the bug, the helper's inner spawn would find and load the planted decoy from its own
/// current directory — the CWE-426/427 binary-planting hole — and report "loaded". Fixed, the
/// bare argv[0] is resolved through the crate's own resolver (`lpApplicationName` is never NULL),
/// which for a bare name visits the system directories (`System32`, the Windows directory) and
/// then `PATH` — never the app directory, and never any cwd — so the planted copy is never loaded
/// and the helper reports "notfound".
///
/// The decoy is planted under a FABRICATED name, never the literal "cosca_testbin": on a real
/// build runner that literal name can legitimately resolve via the ACTUAL `PATH` (e.g. Cargo
/// prepends a deps search directory on Windows for DLL resolution, and that directory can itself
/// hold a same-named copy of this very binary) — measured on CI, where the fixed backend's
/// legitimate PATH search silently found a real `cosca_testbin` and made the (undiscriminating)
/// first version of this test report "loaded" for a reason having nothing to do with the bug.
/// A name that exists nowhere but the planted decoy removes that ambiguity: any successful
/// resolution of it can only have come from the vulnerable cwd search — and, since the decoy
/// lives ONLY in this tempdir cwd, never `System32` or the Windows directory either, the
/// resolver's system-directory search step cannot accidentally find it and mask a cwd-search
/// regression this test would otherwise catch.
#[skuld::test]
fn a_bare_argv0_does_not_load_a_binary_planted_in_the_process_cwd() {
    let dir = tempfile::tempdir().unwrap();
    let decoy_program = "cosca_testbin_b2_cwd_decoy";
    std::fs::copy(common::testbin(), dir.path().join(format!("{decoy_program}.exe"))).unwrap();

    let mut c = common::command(common::Console::Hidden);
    c.executable(common::testbin())
        .args([
            "cosca_testbin",
            "report-bare-argv0-cwd-spawn",
            dir.path().to_str().expect("tempdir path is valid UTF-8"),
            decoy_program,
        ])
        .stdout(cosca::Stdio::pipe())
        .unwrap();
    let mut child = c.spawn().expect("spawn the probe helper");
    let mut s = String::new();
    std::io::Read::read_to_string(&mut child.stdout().unwrap(), &mut s).unwrap();
    child.wait().unwrap();
    assert_eq!(s.trim(), "notfound", "helper report: {s}");
}

#[cfg(windows)]
/// A program that is not there is `NotFound`, named in the message, with `ERROR_FILE_NOT_FOUND` down the
/// chain.
///
/// Mutant: the error holds no source.
#[skuld::test]
fn a_missing_program_is_named_and_carries_the_os_code() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cosca-missing.exe").to_str().unwrap().to_owned();
    for name in ["cosca-missing", &path] {
        let mut argv = common::command(common::Console::Hidden);
        argv.args([name]);
        let mut exe = common::command(common::Console::Hidden);
        exe.executable(name).args(["x"]);
        for (what, mut c) in [("argv", argv), ("executable()", exe)] {
            let e = c.spawn().map(drop).expect_err(what);
            assert_eq!(cosca::error::first_os_code(&e), Some(2), "{what}, {name}: {e:?}");
            let cosca::error::Error::Io(io) = &e else {
                panic!("{what}, {name}: expected an Io error, got {e:?}");
            };
            assert_eq!(io.kind(), std::io::ErrorKind::NotFound, "{what}, {name}");
            assert_eq!(
                io.raw_os_error(),
                None,
                "{what}, {name}: a code alone would drop the name"
            );
            assert!(io.to_string().contains(name), "{what}, {name}: {io}");
        }
    }
}

#[cfg(windows)]
/// A program that names a directory is there, and Windows refuses to start it.
///
/// Mutant: a directory is a miss, so the spawn says that nothing is there.
#[skuld::test]
fn a_program_that_names_a_directory_is_refused_by_windows() {
    let dir = tempfile::tempdir().unwrap();
    let program = dir.path().join("tool");
    std::fs::create_dir(&program).unwrap();
    let mut argv = common::command(common::Console::Hidden);
    argv.args([&program]);
    let mut exe = common::command(common::Console::Hidden);
    exe.executable(&program).args(["x"]);
    for (what, mut c) in [("argv", argv), ("executable()", exe)] {
        match c.spawn().map(drop) {
            Err(cosca::error::Error::Io(e)) => {
                assert_eq!(
                    (e.kind(), e.raw_os_error()),
                    (std::io::ErrorKind::PermissionDenied, Some(5)),
                    "{what}: {e:?}"
                );
            }
            other => panic!("{what}: expected an Io error, got {other:?}"),
        }
    }
}

/// A file removed when the test ends, however it ends.
#[cfg(windows)]
struct Planted(std::path::PathBuf);

#[cfg(windows)]
impl Drop for Planted {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_file(&self.0) {
            eprintln!("remove {:?}: {e}", self.0);
        }
    }
}

#[cfg(windows)]
/// A bare program that is only beside this process's own image is not found, by a spawn or by
/// `cosca::lookup::find`.
///
/// Mutant: a command with no `executable()` is handed to `std::process::Command`, which searches that
/// directory.
#[skuld::test]
fn an_argv_only_program_beside_the_host_executable_is_not_found() {
    let name = format!("cosca-beside-the-host-{}", std::process::id());
    let host = std::env::current_exe().unwrap();
    let planted = Planted(host.with_file_name(format!("{name}.exe")));
    std::fs::copy(env!("CARGO_BIN_EXE_cosca_testbin_image"), &planted.0).unwrap();

    let mut argv = common::command(common::Console::Hidden);
    argv.args([&name]);
    let mut line = common::command(common::Console::Hidden);
    line.commandline(format!("{name} x"));
    for (what, mut c) in [("args", argv), ("commandline", line)] {
        match c.env("PATH", "").output() {
            Err(cosca::error::Error::Io(e)) => assert_eq!(e.kind(), std::io::ErrorKind::NotFound, "{what}: {e}"),
            other => panic!("{what}: expected NotFound, got {other:?}"),
        }
    }

    let mut env = cosca::Env::new();
    env.set("PATH", "");
    let found = cosca::lookup::find(name.as_ref(), None, &env, &Default::default()).unwrap();
    assert!(found.is_none(), "{found:?}");
}

#[cfg(windows)]
/// A bare program with no `executable()` is found in the system directories before the child's `PATH`,
/// whatever the command does to its environment. The `whoami.exe` planted on that `PATH` is no program,
/// so a spawn that takes it fails.
///
/// Mutant: such a command is handed to `std::process::Command`, which searches a `PATH` the command
/// changes, or a contained child's, first.
#[skuld::test]
fn an_argv_only_program_is_found_in_the_system_directories_before_the_childs_path() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("whoami.exe"), b"").unwrap();
    let path = dir.path();
    type Change<'a> = &'a dyn Fn(&mut cosca::Command);
    let rows: [(&str, Change); 3] = [
        ("env", &|c| _ = c.env("PATH", path)),
        ("env_clear", &|c| {
            let root = std::env::var_os("SystemRoot").expect("SystemRoot");
            c.env_clear().env("SystemRoot", root).env("PATH", path);
        }),
        ("contain", &|c| _ = c.env("PATH", path).contain()),
    ];
    for (what, change) in rows {
        let mut c = common::command(common::Console::Hidden);
        c.args(["whoami"]);
        change(&mut c);
        let out = c.output().unwrap_or_else(|e| panic!("{what}: {e}"));
        assert!(out.status.success(), "{what}: {out:?}");
    }
}

#[cfg(windows)]
/// `dir` as Windows reports it, without the `\\?\` of a canonical path.
fn plain_canonical(dir: &std::path::Path) -> std::path::PathBuf {
    let full = dir.canonicalize().unwrap().into_os_string().into_string().unwrap();
    full.strip_prefix(r"\\?\").expect("a verbatim canonical path").into()
}

#[cfg(windows)]
/// The `<key>=` line a `cosca_testbin_image` child of `cmd` printed.
fn image_report(what: &str, cmd: &mut cosca::Command, key: &str) -> String {
    let out = cmd.output().unwrap_or_else(|e| panic!("{what}: {e}"));
    let text = String::from_utf8(out.stdout).unwrap();
    text.lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix('='))
        .unwrap_or_else(|| panic!("{what}: no {key}= in {text:?}"))
        .to_owned()
}

#[cfg(windows)]
/// A program whose path is past `MAX_PATH` runs, named by its path or found on `PATH`, from this process,
/// which is not long-path aware: its child's own name for itself is then the `\\?\` one.
///
/// Mutant: the path the lookup answered is handed to `CreateProcessW` as it is.
#[skuld::test]
fn a_long_image_loads_in_an_unaware_process() {
    let tmp = tempfile::tempdir().unwrap();
    let base = plain_canonical(tmp.path());
    let short = base.join("short");
    let mut long = base.join("long");
    while long.as_os_str().len() < 300 {
        long.push("cosca-long-image-component-0123456789");
    }
    for dir in [&short, &long] {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::copy(
            env!("CARGO_BIN_EXE_cosca_testbin_image"),
            dir.join("cosca-long-probe.exe"),
        )
        .unwrap();
    }
    let path = std::env::join_paths([&long, &short]).unwrap();
    let want = long.join("cosca-long-probe.exe");
    type Name<'a> = &'a dyn Fn(&mut cosca::Command);
    let rows: [(&str, Name); 4] = [
        ("argv, bare", &|c| _ = c.args(["cosca-long-probe"])),
        ("executable(), bare", &|c| {
            _ = c.executable("cosca-long-probe").args(["x"])
        }),
        ("argv, the path", &|c| _ = c.args([&want])),
        ("raw_executable(), the path", &|c| {
            _ = c.raw_executable(&want).args(["x"])
        }),
    ];
    for (what, name) in rows {
        let run = |key: &str| {
            let mut c = common::command(common::Console::Hidden);
            name(&mut c);
            image_report(what, c.env("PATH", &path), key)
        };
        let image = run("image");
        assert_eq!(
            std::path::Path::new(image.strip_prefix(r"\\?\").unwrap_or(&image)),
            want,
            "{what}"
        );
        assert_eq!(run("module"), format!(r"\\?\{}", want.display()), "{what}");
    }
}

#[cfg(windows)]
/// A program and a `current_dir` given as `\\?\`, the form `fs::canonicalize` returns, reach the child in
/// their plain spelling. `cmd` started in a `\\?\` directory would run in the Windows directory instead.
///
/// Mutants: the program is handed over as given; the directory is.
#[skuld::test]
fn a_verbatim_program_and_directory_reach_the_child_plain() {
    let tmp = tempfile::tempdir().unwrap();
    let (vdir, dir) = (tmp.path().canonicalize().unwrap(), plain_canonical(tmp.path()));
    let (vprogram, program) = (vdir.join("tool.exe"), dir.join("tool.exe"));
    std::fs::copy(env!("CARGO_BIN_EXE_cosca_testbin_image"), &program).unwrap();
    type Name<'a> = &'a dyn Fn(&mut cosca::Command);
    let rows: [(&str, Name); 3] = [
        ("argv", &|c| _ = c.args([&vprogram])),
        ("executable()", &|c| _ = c.executable(&vprogram).args(["x"])),
        ("raw_executable()", &|c| _ = c.raw_executable(&vprogram).args(["x"])),
    ];
    for (what, name) in rows {
        for (key, want) in [("module", &program), ("cwd", &dir)] {
            let mut c = common::command(common::Console::Hidden);
            name(&mut c);
            let got = image_report(what, c.current_dir(&vdir), key);
            assert_eq!(std::path::Path::new(&got), want, "{what}: {key}");
        }
    }

    let mut cmd = common::command(common::Console::Hidden);
    let out = cmd.args(["cmd", "/d", "/c", "cd"]).current_dir(&vdir).output().unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim_end(),
        dir.to_str().unwrap(),
        "cmd"
    );
}

#[cfg(windows)]
/// An inheritable write end given to the child through no `Stdio` does not reach it: the child
/// inherits the handles `cosca` lists, and no others ([Raymond Chen, 2011]). The child writes a
/// byte to that exact handle value; the parent closes its own copy, so the read returns EOF with
/// no byte if the child did not inherit it. Mutant: no `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`
/// (`bInheritHandles` TRUE, `lpAttributeList` null).
///
/// [Raymond Chen, 2011]: https://devblogs.microsoft.com/oldnewthing/20111216-00/?p=8873
#[skuld::test]
fn an_unlisted_inheritable_handle_does_not_reach_the_child() {
    let (mut reader, writer) = common::inheritable_pipe();
    let value = std::os::windows::io::AsRawHandle::as_raw_handle(&writer) as usize;
    let mut c = common::command(common::Console::Hidden);
    c.executable(common::testbin())
        .args(["cosca_testbin", "write-handle", &format!("{value:x}")]);
    let child = c.spawn().expect("raw spawn");
    drop(writer);
    let mut got = Vec::new();
    std::io::Read::read_to_end(&mut reader, &mut got).expect("read the pipe");
    child.wait().unwrap();
    assert_eq!(got, b"", "the child inherited the unlisted handle {value:x}");
}

#[cfg(windows)]
/// The same for a command with no `executable()`, by the same probe.
///
/// Mutant: such a command is handed to `std::process::Command`, whose child inherits every inheritable
/// handle.
#[skuld::test]
fn an_unlisted_inheritable_handle_does_not_reach_the_child_of_an_argv_only_command() {
    let (mut reader, writer) = common::inheritable_pipe();
    let value = std::os::windows::io::AsRawHandle::as_raw_handle(&writer) as usize;
    let mut c = common::command(common::Console::Hidden);
    c.args([common::testbin(), "write-handle", &format!("{value:x}")]);
    let child = c.spawn().expect("spawn");
    drop(writer);
    let mut got = Vec::new();
    std::io::Read::read_to_end(&mut reader, &mut got).expect("read the pipe");
    child.wait().unwrap();
    assert_eq!(got, b"", "the child inherited the unlisted handle {value:x}");
}

/// A `requires` precondition: this process holds an elevated token, so an `elevate()` spawn is
/// already-elevated and raises no UAC prompt. An unelevated process leaves the test ignored; skuld runs its
/// body all the same when ignored tests are included, so the body checks this again before it spawns.
#[cfg(windows)]
fn elevated_token() -> Result<(), String> {
    cosca::elevation::is_elevated()
        .then_some(())
        .ok_or_else(|| "this process holds no elevated token".into())
}

#[cfg(windows)]
/// An `elevate()` spawn from an elevated process is an ordinary spawn: its child reports
/// `AlreadyElevated` and holds no unlisted handle (the probe of
/// `an_unlisted_inheritable_handle_does_not_reach_the_child`).
/// Mutant: the elevated route builds its child without the report.
#[skuld::test(requires = [elevated_token])]
fn an_unlisted_inheritable_handle_does_not_reach_an_already_elevated_child() {
    elevated_token().expect("this test must run elevated: from an unelevated caller it would raise a UAC prompt");
    let (mut reader, writer) = common::inheritable_pipe();
    let value = std::os::windows::io::AsRawHandle::as_raw_handle(&writer) as usize;
    let mut c = common::command(common::Console::Hidden);
    c.args([common::testbin(), "write-handle", &format!("{value:x}")])
        .elevate();
    let child = c.spawn().expect("spawn");
    assert_eq!(
        child.elevation().map(|report| report.via),
        Some(cosca::elevation::ElevatedVia::AlreadyElevated)
    );
    drop(writer);
    let mut got = Vec::new();
    std::io::Read::read_to_end(&mut reader, &mut got).expect("read the pipe");
    child.wait().unwrap();
    assert_eq!(got, b"", "the child inherited the unlisted handle {value:x}");
}

#[cfg(windows)]
/// A child end left inheritable after a spawn would reach any spawner in this process that passes
/// `bInheritHandles` TRUE with no list. After one spawn per kind of child end
/// (`child_end_kinds`), this process holds no inheritable handle it did not hold before, with the
/// child's `Child` still open.
/// Mutant: `drop(child_ends)` in `spawn_raw` replaced by `std::mem::forget(child_ends)`.
#[skuld::test]
fn no_inheritable_handle_outlives_a_raw_spawn() {
    for (kind, targets) in common::inheritable::child_end_kinds() {
        let before = common::inheritable::snapshot();
        let mut c = common::command(common::Console::Hidden);
        c.executable(common::testbin()).args(["cosca_testbin", "exit", "0"]);
        for (slot, target) in targets {
            c.fd(slot, target).unwrap();
        }
        let child = c.spawn().unwrap_or_else(|e| panic!("{kind}: raw spawn: {e}"));
        let leaked: Vec<_> = common::inheritable::snapshot().difference(&before).copied().collect();
        child.wait().unwrap();
        assert!(leaked.is_empty(), "{kind}: inheritable handles left open: {leaked:x?}");
    }
}

#[cfg(windows)]
/// As `no_inheritable_handle_outlives_a_raw_spawn`, for a spawn that fails after its child ends
/// exist: `CreateProcessW` is refused for a nonexistent `raw_executable()` (`executable()` fails in
/// resolution, before any child end exists). Mutant: `drop(child_ends)` in `spawn_raw` runs only
/// when the spawn succeeded.
#[skuld::test]
fn no_inheritable_handle_outlives_a_failed_raw_spawn() {
    let missing = format!("{}.missing", common::testbin());
    for (kind, targets) in common::inheritable::child_end_kinds() {
        let before = common::inheritable::snapshot();
        let mut c = common::command(common::Console::Hidden);
        c.raw_executable(&missing).args(["cosca_testbin", "exit", "0"]);
        for (slot, target) in targets {
            c.fd(slot, target).unwrap();
        }
        assert!(
            c.spawn().is_err(),
            "{kind}: spawning a nonexistent executable succeeded"
        );
        let leaked: Vec<_> = common::inheritable::snapshot().difference(&before).copied().collect();
        assert!(leaked.is_empty(), "{kind}: inheritable handles left open: {leaked:x?}");
    }
}

#[cfg(windows)]
/// All three parent std handles null (a GUI or service): the child gets null handles, no
/// `STARTF_USESTDHANDLES`, and no unlisted handle; where the caller configures a child end (a pipe,
/// the null device, fd 3), the child gets it. Mutants: `GetFileType(NULL)` (fails with 6);
/// `STARTF_USESTDHANDLES` always set; `bInheritHandles` TRUE without a HANDLE_LIST; the flag set
/// only when this process holds a live std handle (`pipe_out`, `null_io`, `pipe_fd3`).
#[skuld::test]
fn raw_spawn_with_null_parent_std_handles_gives_the_child_null() {
    common::null_std::assert_every_route("sync", "all");
}

#[cfg(windows)]
/// Only one parent std handle null: the child gets that one null and the others inherited, and a
/// live slot merged from the null one is null too. Mutants: `STARTF_USESTDHANDLES` set only when
/// some child end is non-null (`merge_live`); `GetFileType(NULL)`.
#[skuld::test]
fn raw_spawn_with_one_null_parent_std_handle_gives_the_child_that_one_null() {
    for nulled in ["stdin", "stdout", "stderr"] {
        common::null_std::assert_every_route("sync", nulled);
    }
}

#[cfg(windows)]
/// Two parent std handles null, one live: `STARTF_USESTDHANDLES` is still set, the null slots
/// are gaps, and a live slot merged from a null one is null too, with a NUL device as the whole
/// HANDLE_LIST. Mutants: the flag set only when some child end is non-null (`merge_live` and
/// `exe_merge` with `stdin+stdout` nulled); the flag keyed on one parent slot only (each set).
#[skuld::test]
fn raw_spawn_with_two_null_parent_std_handles_gives_the_child_two_null() {
    for nulled in ["stdin+stdout", "stdin+stderr", "stdout+stderr"] {
        common::null_std::assert_every_route("sync", nulled);
    }
}

#[cfg(windows)]
/// A parent whose std handles are `INVALID_HANDLE_VALUE` (what a parent with none hands down) is
/// treated as one whose are null, as `std` treats it: the child of the raw backend gets null where
/// it would get this process's handle, and no handle of this process leaks. `std`'s own route hands
/// down the -1 itself, which is the same absence of a handle.
#[skuld::test]
fn raw_spawn_with_invalid_parent_std_handles_gives_the_child_null() {
    for set in ["invalid:all", "invalid:stdout"] {
        common::null_std::assert_every_route("sync", set);
    }
}

#[path = "../src/test_harness.rs"]
mod test_harness;

fn main() {
    #[cfg(windows)]
    common::install_log_capture();
    test_harness::run_suite()
}
