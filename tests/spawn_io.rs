use std::io::{Read, Write};

use cosca::{CommunicateOutcome, Fd, Stdio};

#[path = "common/mod.rs"]
mod common;
#[cfg(target_os = "linux")]
use common::test_groups::{cgroup, Group};

fn testbin() -> &'static str {
    env!("CARGO_BIN_EXE_cosca_testbin")
}

/// Route the library's `log` records to this test binary's stderr.
///
/// Without a logger installed, `log` drops every record on the floor — so a containment
/// degrade explains itself into nothing and a failing `assert_eq!(…, CgroupV2)` is as
/// undiagnosable from CI output as it was before the reason existed. nextest prints a failing
/// test's stderr with the failure, so with this installed the reason lands directly above the
/// assertion.
///
/// Unix-gated, not Linux-gated: BOTH Unix containment mechanisms that can degrade explain
/// themselves through `log` — Linux's cgroup leaf (`cgroup::log_degrade`) and macOS's fd marker
/// (the fallback `containment::prepare` logs for a failed install) — so routing only the Linux
/// one leaves the macOS reasons on the floor on the host that has them.
///
/// A thin alias for [`common::install_log_capture`], not a logger of its own — see that
/// function's doc for why only one logger may exist in this test binary. It already echoes
/// every record to stderr, in the same `[LEVEL] text` format this module used to print itself.
#[cfg(unix)]
mod stderr_log {
    pub fn install() {
        crate::common::install_log_capture();
    }
}

// Basics =====

#[skuld::test]
fn spawn_and_status_exit_code() {
    let mut cmd = common::command(common::Console::Hidden);
    cmd.executable(testbin()).args(["cosca_testbin", "exit", "7"]);
    let child = cmd.spawn().expect("spawn");
    let status = child.wait().expect("wait");
    assert_eq!(status.code(), Some(7));
}

#[skuld::test]
fn spawned_child_has_live_identity() {
    let mut cmd = common::command(common::Console::Hidden);
    cmd.executable(testbin()).args(["cosca_testbin", "exit", "0"]);
    let child = cmd.spawn().expect("spawn");
    // id() is stable across two calls, and pid() is its number.
    assert_eq!(child.id(), child.id());
    assert_eq!(Some(child.pid()), child.id().map(|id| id.pid()));
    let _ = child.wait();
}

#[skuld::test]
fn try_wait_returns_none_before_exit_and_some_after() {
    let mut cmd = common::command(common::Console::Hidden);
    // tee-both blocks on stdin — the child won't exit until stdin is closed.
    // Null stdout/stderr: nothing reads them, and tee-both's outputs need no pump.
    cmd.executable(testbin())
        .args(["cosca_testbin", "tee-both"])
        .stdin(Stdio::pipe())
        .expect("stdin pipe")
        .stdout(Stdio::null())
        .expect("null stdout")
        .stderr(Stdio::null())
        .expect("null stderr");
    let mut child = cmd.spawn().expect("spawn");
    let _stdin = child.stdin(); // take the write end

    // Before closing stdin, child is still alive.
    let status_before = child.try_wait().expect("try_wait before");
    assert!(status_before.is_none(), "expected None before child exits");

    // Drop _stdin (write end closed) → child gets EOF and exits.
    drop(_stdin);
    let status = child.wait().expect("wait");
    assert_eq!(status.code(), Some(0));

    // After exit, try_wait returns Some.
    let status_after = child.try_wait().expect("try_wait after");
    assert!(status_after.is_some(), "expected Some after child exits");
}

#[skuld::test]
fn kill_terminates_running_child() {
    let mut cmd = common::command(common::Console::Hidden);
    // tee-both blocks indefinitely on stdin.
    cmd.executable(testbin())
        .args(["cosca_testbin", "tee-both"])
        .stdin(Stdio::pipe())
        .expect("stdin pipe");
    let mut child = cmd.spawn().expect("spawn");
    let stdin = child.stdin();

    child.kill().expect("kill");
    // Close stdin after the kill: `tee-both` exits 0 on EOF, so an unsent kill shows.
    drop(stdin);
    common::assert_killed("tee-both", child.wait().expect("wait after kill"));
}

// Pipe I/O =====

#[skuld::test]
fn stdout_pipe_captures_output() {
    let mut cmd = common::command(common::Console::Hidden);
    cmd.executable(testbin())
        .args(["cosca_testbin", "emit", "5", "0"])
        .stdout(Stdio::pipe())
        .expect("stdout pipe");
    let mut child = cmd.spawn().expect("spawn");
    let mut reader = child.stdout().expect("stdout reader");

    let mut buf = Vec::new();
    reader.read_to_end(&mut buf).expect("read stdout");
    drop(reader);
    let _ = child.wait();

    assert_eq!(buf, b"ooooo");
}

#[skuld::test]
fn stderr_pipe_captures_output() {
    let mut cmd = common::command(common::Console::Hidden);
    cmd.executable(testbin())
        .args(["cosca_testbin", "emit", "0", "3"])
        .stderr(Stdio::pipe())
        .expect("stderr pipe");
    let mut child = cmd.spawn().expect("spawn");
    let mut reader = child.stderr().expect("stderr reader");

    let mut buf = Vec::new();
    reader.read_to_end(&mut buf).expect("read stderr");
    drop(reader);
    let _ = child.wait();

    assert_eq!(buf, b"eee");
}

#[skuld::test]
fn stdin_pipe_is_writable() {
    let mut cmd = common::command(common::Console::Hidden);
    // tee-both reads stdin and copies to stdout+stderr; we just need to confirm
    // the write end is usable. Stdout goes to null: nothing reads it, and no pump is needed.
    cmd.executable(testbin())
        .args(["cosca_testbin", "tee-both"])
        .stdin(Stdio::pipe())
        .expect("stdin pipe")
        .stdout(Stdio::null())
        .expect("null stdout")
        .stderr(Stdio::null())
        .expect("null stderr");
    let mut child = cmd.spawn().expect("spawn");
    let mut writer = child.stdin().expect("stdin writer");
    writer.write_all(b"hello").expect("write to stdin");
    drop(writer); // close write end → child gets EOF → exits
    let status = child.wait().expect("wait");
    assert_eq!(status.code(), Some(0));
}

// Merge (2>&1) =====

#[skuld::test]
fn merge_stderr_onto_stdout_combines_output() {
    let mut cmd = common::command(common::Console::Hidden);
    // emit 3 bytes to stdout, 2 to stderr; merge stderr→stdout so both come
    // through the single stdout pipe.
    cmd.executable(testbin())
        .args(["cosca_testbin", "emit", "3", "2"])
        .stdout(Stdio::pipe())
        .expect("stdout pipe")
        .stderr(Stdio::merge(cosca::Fd::STDOUT))
        .expect("stderr merge");
    let mut child = cmd.spawn().expect("spawn");
    let mut reader = child.stdout().expect("stdout reader");

    let mut buf = Vec::new();
    reader.read_to_end(&mut buf).expect("read merged");
    drop(reader);
    let _ = child.wait();

    // All 5 bytes arrive; order between stdout/stderr is unspecified.
    assert_eq!(buf.len(), 5, "expected 5 bytes (3 stdout + 2 stderr merged)");
    assert!(buf.iter().all(|&b| b == b'o' || b == b'e'));
}

// Null =====

#[skuld::test]
fn null_stdout_discards_output() {
    let mut cmd = common::command(common::Console::Hidden);
    cmd.executable(testbin())
        .args(["cosca_testbin", "emit", "100", "0"])
        .stdout(Stdio::null())
        .expect("null stdout");
    let child = cmd.spawn().expect("spawn");
    // No stdout reader — output goes to null; child exits cleanly.
    let status = child.wait().expect("wait");
    assert_eq!(status.code(), Some(0));
}

// Rejections =====

#[skuld::test]
fn merge_to_merge_is_rejected() {
    // stdout -> merge(stderr), stderr -> merge(stdout): chained merge.
    let mut cmd = common::command(common::Console::Hidden);
    cmd.executable(testbin()).args(["cosca_testbin", "exit", "0"]);
    cmd.stderr(Stdio::merge(cosca::Fd::STDOUT)).expect("stderr merge");
    cmd.stdout(Stdio::merge(cosca::Fd::STDERR)).expect("stdout merge");
    let err = cmd.spawn().expect_err("should reject merge-to-merge");
    assert!(
        matches!(err, cosca::error::Error::Unsupported { .. }),
        "expected Unsupported for chained merge, got {err:?}"
    );
}

// Environment and cwd =====

#[skuld::test]
fn env_variable_reaches_child() {
    const VAR: &str = "COSCA_TESTCFG_VAR";
    let mut cmd = common::command(common::Console::Hidden);
    cmd.executable(testbin())
        .args(["cosca_testbin", "env", VAR])
        .env(VAR, "hello123")
        .stdout(Stdio::pipe())
        .expect("stdout pipe");
    let mut child = cmd.spawn().expect("spawn");
    let mut reader = child.stdout().expect("stdout reader");
    let mut out = String::new();
    reader.read_to_string(&mut out).expect("read");
    drop(reader);
    let _ = child.wait();
    assert_eq!(out.trim(), format!("{VAR}=hello123"));
}

#[skuld::test]
fn current_dir_sets_working_directory() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut cmd = common::command(common::Console::Hidden);
    cmd.executable(testbin())
        .args(["cosca_testbin", "cwd"])
        .current_dir(dir.path())
        .stdout(Stdio::pipe())
        .expect("stdout pipe");
    let mut child = cmd.spawn().expect("spawn with cwd");
    let mut out = String::new();
    child
        .stdout()
        .expect("stdout reader")
        .read_to_string(&mut out)
        .expect("read");
    assert_eq!(child.wait().expect("wait").code(), Some(0));
    assert_eq!(
        std::fs::canonicalize(out.trim()).expect("the child's cwd exists"),
        std::fs::canonicalize(dir.path()).expect("canonicalize"),
    );
}

// Windows commandline path =====

#[skuld::test]
#[cfg(windows)]
fn commandline_mode_c1_fix_no_duplicate_program_token() {
    // This tests the C1 fix: when spawning via commandline(), the program token
    // must NOT appear twice in the child's argv. Prior to the fix, passing the
    // whole command line to raw_arg duplicated the program in argv[0]+argv[1].
    let tb = testbin();
    let line = format!("{tb} echo-argv argA argB");
    let mut cmd = common::command(common::Console::Hidden);
    cmd.commandline(&line).stdout(Stdio::pipe()).expect("stdout pipe");
    let mut child = cmd.spawn().expect("spawn commandline");
    let mut reader = child.stdout().expect("stdout reader");
    let mut out = String::new();
    reader.read_to_string(&mut out).expect("read");
    drop(reader);
    let _ = child.wait();
    let lines: Vec<&str> = out.lines().collect();
    // echo-argv prints args[2..], so we expect exactly ["argA", "argB"].
    assert_eq!(
        lines,
        ["argA", "argB"],
        "expected [argA, argB] but got {lines:?} — possible duplicate program token"
    );
}

// POSIX argv0 preservation =====

#[cfg(unix)]
#[skuld::test]
fn posix_executable_override_preserves_argv0() {
    let mut cmd = common::command(common::Console::Hidden);
    cmd.executable(testbin()).args(["custom-name", "argv0"]);
    let s = cmd.read().expect("read");
    assert_eq!(s, "custom-name\n"); // child's argv[0] is the user's, not the testbin path
}

// Pump / communicate =====

#[skuld::test]
fn communicate_does_not_deadlock_on_large_bidirectional_io() {
    // > a pipe buffer (~64 KiB) in every direction: child copies stdin to BOTH
    // stdout and stderr while the parent writes stdin and reads both outputs.
    // A non-concurrent pump would deadlock here.
    let input = common::test_pattern::pattern_bytes(512 * 1024);
    let mut cmd = common::command(common::Console::Hidden);
    cmd.executable(testbin()).args(["cosca_testbin", "tee-both"]);
    cmd.stdin(Stdio::pipe()).unwrap();
    cmd.stdout(Stdio::pipe()).unwrap();
    cmd.stderr(Stdio::pipe()).unwrap();
    let mut child = cmd.spawn().expect("spawn");
    let out = child.communicate(Some(&input)).expect("communicate");
    assert!(out.status.success());
    assert!(out.stdout == input, "stdout");
    assert!(out.stderr == input, "stderr");
}

/// The input is closed the moment its last byte is written, not when the output ends: `tee-both`
/// copies stdin until it reads EOF and exits only then, so `communicate` returns only if the pump
/// closed stdin while it was still draining.
///
/// Mutant: stdin's end is held open until the pump finishes.
#[skuld::test]
fn communicate_closes_stdin_once_the_input_is_written() {
    let mut cmd = common::command(common::Console::Hidden);
    cmd.executable(testbin()).args(["cosca_testbin", "tee-both"]);
    cmd.stdin(Stdio::pipe()).unwrap();
    cmd.stdout(Stdio::pipe()).unwrap();
    cmd.stderr(Stdio::pipe()).unwrap();
    let mut child = cmd.spawn().expect("spawn");
    let out = child.communicate(Some(b"b\nb\n")).expect("communicate");
    assert!(out.status.success());
    assert_eq!(out.stdout, b"b\nb\n");
    assert_eq!(out.stderr, b"b\nb\n");
}

/// A `cosca_testbin` child running `mode`, with all three standard streams piped.
fn testbin_child(mode: &[&str]) -> cosca::Child {
    let mut cmd = common::command(common::Console::Hidden);
    // `args` is the whole argv, program name included.
    cmd.executable(testbin())
        .args(["cosca_testbin"])
        .args(mode.iter().copied());
    cmd.stdin(Stdio::pipe()).unwrap();
    cmd.stdout(Stdio::pipe()).unwrap();
    cmd.stderr(Stdio::pipe()).unwrap();
    cmd.spawn().expect("spawn")
}

/// A child that closes its stdin ends the input but not the output: everything it goes on to
/// print is still collected, though input was left unwritten.
///
/// Mutant: a broken pipe on stdin ends the draining of stdout and stderr; the `stdout` assertion
/// fails on the cut-short output, the status assertion alone would pass.
#[skuld::test]
fn a_child_that_closes_stdin_is_still_drained() {
    let mut child = testbin_child(&["close-std", "stdin", "1000000"]);
    let input = common::test_pattern::pattern_bytes(1 << 20);
    let out = child.communicate(Some(&input)).expect("communicate");
    assert!(out.status.success());
    assert!(out.stdout == common::test_pattern::pattern_bytes(1_000_000), "stdout");
    assert!(out.stderr.is_empty());
}

/// A stream that reaches EOF early does not end the others: a child that closes stdout and keeps
/// writing stderr has all of it collected.
///
/// Mutant: the first EOF ends the loop, so the rest of stderr is lost.
#[skuld::test]
fn a_stream_at_eof_does_not_end_the_others() {
    let mut child = testbin_child(&["close-std", "stdout", "1000000"]);
    let out = child.communicate(None).expect("communicate");
    assert!(out.status.success());
    assert!(out.stdout.is_empty());
    assert!(out.stderr == common::test_pattern::pattern_bytes(1_000_000), "stderr");
}

/// A grandchild that inherited stdout and outlives the child keeps `communicate` waiting until it
/// closes it: everything it prints is collected. The grandchild prints only once its stdin, whose
/// only writer is the child, reaches EOF, so after the child has exited and after its own line.
///
/// Mutant: `communicate` returns once the child has exited.
#[skuld::test]
fn a_grandchild_holding_stdout_keeps_communicate_waiting() {
    let mut child = testbin_child(&["print-then-leave-grandchild"]);
    let out = child.communicate(None).expect("communicate");
    assert!(out.status.success());
    assert_eq!(out.stdout, b"early\nlate\n");
}

/// `communicate` to the end, in calls of zero and then of 1 ms: each goes on where the last one stopped. Also
/// how many of them timed out.
fn communicate_in_short_calls(mut child: cosca::Child, input: &[u8]) -> (cosca::Output, usize) {
    let (mut rest, mut stdin_open) = (input, true);
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let mut cuts = 0;
    loop {
        let timeout = std::time::Duration::from_millis(if cuts == 0 { 0 } else { 1 });
        match child
            .communicate_timeout(stdin_open.then_some(rest), timeout)
            .expect("communicate_timeout")
        {
            CommunicateOutcome::Finished(last) => {
                stdout.extend(last.stdout);
                stderr.extend(last.stderr);
                let output = cosca::Output {
                    status: last.status,
                    stdout,
                    stderr,
                };
                return (output, cuts);
            }
            CommunicateOutcome::TimedOut(partial) => {
                cuts += 1;
                stdout.extend(partial.stdout);
                stderr.extend(partial.stderr);
                rest = &rest[partial.written..];
                stdin_open = partial.stdin_open;
            }
        }
    }
}

/// However often the deadline cuts the call, every byte goes in once and comes out once, in order. Where
/// the cuts fall differs from run to run, and the outcome does not depend on it. The first call is a zero
/// poll, and the input is larger than the pipes, so one cut at least is certain.
///
/// Mutants: a cut loses or repeats bytes, or closes a pipe; the deadline is ignored.
#[skuld::test]
fn calls_cut_short_lose_and_repeat_nothing() {
    let input = common::test_pattern::pattern_bytes(4 << 20);
    let (out, cuts) = communicate_in_short_calls(testbin_child(&["tee-both"]), &input);
    assert!(cuts > 0, "no call was cut");
    assert!(out.status.success());
    assert!(out.stdout == input, "stdout");
    assert!(out.stderr == input, "stderr");
}

#[skuld::test]
fn output_captures_stdout_and_stderr_with_sizes() {
    let mut cmd = common::command(common::Console::Hidden);
    cmd.executable(testbin()).args(["cosca_testbin", "emit", "5", "3"]);
    let out = cmd.output().expect("output");
    assert!(out.status.success());
    assert_eq!(out.stdout, b"ooooo");
    assert_eq!(out.stderr, b"eee");
}

#[skuld::test]
fn read_returns_verbatim_utf8() {
    let mut cmd = common::command(common::Console::Hidden);
    cmd.executable(testbin()).args(["cosca_testbin", "echo-argv", "hello"]);
    let s = cmd.read().expect("read");
    assert_eq!(s, "hello\n"); // verbatim: trailing newline preserved
}

#[skuld::test]
fn commandline_round_trips_through_split_or_passthrough() {
    // Exercises the .commandline()/run_line path on BOTH OSes: POSIX splits via
    // the shlex; Windows passes the line through and derives the program from
    // the first token (the args-only raw_arg fix — a duplicated program token
    // would make the child print the wrong argv or error).
    let line = format!(r#""{}" echo-argv hello"#, testbin());
    // The free function under test builds the command, so the factory cannot: no window by hand.
    let s = cosca::run_line(line).no_window().read().expect("read");
    assert_eq!(s, "hello\n");
}

#[skuld::test]
fn merge_stderr_into_stdout() {
    let mut cmd = common::command(common::Console::Hidden);
    cmd.executable(testbin()).args(["cosca_testbin", "emit", "4", "4"]);
    cmd.stdout(Stdio::pipe()).unwrap();
    cmd.stderr(Stdio::merge(Fd::STDOUT)).unwrap();
    let mut child = cmd.spawn().expect("spawn");
    let out = child.communicate(None).expect("communicate");
    // Both streams land on the single stdout pipe (order between them is not
    // guaranteed, but all 8 bytes are present and stderr capture is empty).
    assert_eq!(out.stdout.len(), 8);
    assert!(out.stdout.iter().all(|&b| b == b'o' || b == b'e'));
    assert!(out.stderr.is_empty());
}

#[skuld::test]
fn null_stdout_discards() {
    let mut cmd = common::command(common::Console::Hidden);
    cmd.executable(testbin()).args(["cosca_testbin", "emit", "100", "0"]);
    cmd.stdout(Stdio::null()).unwrap();
    let status = cmd.status().expect("status");
    assert!(status.success());
}

// Arbitrary fd (n>=3) — Unix only, wired via fd_map =====

/// Prove that a child fd 3 configured as a pipe is reachable from the child:
/// the testbin's `fd3-echo` mode reads fd 3 and copies it to stdout. We write
/// a known payload into the parent write-end, close it, then read stdout to
/// EOF — no timers, no polling, fully deterministic.
#[cfg(unix)]
#[skuld::test]
fn unix_fd3_pipe_round_trips() {
    let mut cmd = common::command(common::Console::Hidden);
    cmd.executable(testbin())
        .args(["cosca_testbin", "fd3-echo"])
        .stdout(Stdio::pipe())
        .expect("stdout pipe")
        // pipe_in: child reads, parent holds the write end.
        .fd(3, Stdio::pipe_in())
        .expect("fd 3 pipe_in");
    let mut child = cmd.spawn().expect("spawn with fd 3");
    let mut stdout = child.stdout().expect("stdout reader");
    let mut fd3_writer = child.fd_write_end(Fd::from(3)).expect("fd 3 writer");

    fd3_writer.write_all(b"hello fd3").expect("write to fd 3");
    drop(fd3_writer); // EOF on the child's fd 3 read end

    let mut buf = Vec::new();
    stdout.read_to_end(&mut buf).expect("read stdout");
    drop(stdout);
    let _ = child.wait();

    assert_eq!(buf, b"hello fd3");
}

/// Prove that fd 3 with Stdio::null() is accepted and spawns successfully.
/// The child reads from fd 3 (which is /dev/null) and gets immediate EOF,
/// producing no stdout output. Confirms the null path reaches fd_map.
#[cfg(unix)]
#[skuld::test]
fn unix_fd3_null_is_accepted() {
    let mut cmd = common::command(common::Console::Hidden);
    cmd.executable(testbin())
        .args(["cosca_testbin", "fd3-echo"])
        .stdout(Stdio::pipe())
        .expect("stdout pipe")
        .fd(3, Stdio::null())
        .expect("fd 3 null");
    let mut child = cmd.spawn().expect("spawn with fd 3 null");
    let mut stdout = child.stdout().expect("stdout reader");

    let mut buf = Vec::new();
    stdout.read_to_end(&mut buf).expect("read stdout");
    drop(stdout);
    let status = child.wait().expect("wait");

    assert!(status.success());
    assert!(buf.is_empty(), "null fd 3 should produce no output");
}

/// Prove that Stdio::inherit() on fd 3 is rejected with Unsupported (no defined
/// parent stream to dup for n>=3) — a retained design limit on every path.
#[cfg(unix)]
#[skuld::test]
fn unix_fd3_inherit_is_rejected() {
    let mut cmd = common::command(common::Console::Hidden);
    cmd.executable(testbin())
        .args(["cosca_testbin", "exit", "0"])
        .fd(3, Stdio::inherit())
        .expect("fd attach ok");
    let err = cmd.spawn().expect_err("inherit on fd 3 should be rejected");
    assert!(
        matches!(err, cosca::error::Error::Unsupported { .. }),
        "expected Unsupported, got {err:?}"
    );
}

/// An out-of-range but syscall-representable child fd (far beyond any real process' open-file
/// limit) must fail the SPAWN with an ordinary `Err` — never `Ok` followed by the child dying of
/// SIGABRT.
///
/// Deliberately NOT `i32::MAX` (that's `unix_fd_i32_max_fails_spawn_cleanly_not_abort`, the
/// pathological edge that used to overflow `command-fds`' own arithmetic): this test's own
/// `child_fd`, 100_000, only fails because `RestoreRlimitNofile` deterministically lowers this
/// process' `RLIMIT_NOFILE` first. On Linux a soft limit above 1,000,000 is entirely ordinary
/// (`ulimit -n 1048576` or higher), so without the guard this fd number's validity would depend
/// on the runner's own ambient ulimit.
#[cfg(unix)]
#[skuld::test]
fn unix_fd_out_of_range_fails_spawn_cleanly_not_abort() {
    let Some(done) = common::test_own_process::own_process(
        common::test_own_process::test_path!(unix_fd_out_of_range_fails_spawn_cleanly_not_abort),
        common::spawn_locked,
    ) else {
        return;
    };
    let _rlimit_guard = common::RestoreRlimitNofile::lower_to(&done, 256);

    let mut cmd = common::command(common::Console::Hidden);
    cmd.executable(testbin())
        .args(["cosca_testbin", "exit", "0"])
        .fd(100_000, Stdio::null())
        .expect("fd() itself accepts an out-of-range but representable number");
    let err = cmd
        .spawn()
        .expect_err("dup2 onto an unachievable fd number must fail the spawn with Err, not abort");
    let cosca::error::Error::Io(io_err) = err else {
        panic!("expected a plain Io error (propagated via the child's error pipe), got {err:?}");
    };
    assert_eq!(
        io_err.raw_os_error(),
        Some(libc::EBADF),
        "dup2 onto an out-of-range target must fail with EBADF specifically, got {io_err:?}"
    );
}

/// `fd(i32::MAX, ...)` must fail — never abort the child — with an ordinary
/// `Err` from `spawn()`. `Command::fd()` itself accepts `i32::MAX`; the failure happens
/// post-fork, at `dup2`, exactly like any other out-of-range child fd (`EBADF`).
///
/// Unit coverage for the same behavior lives in `child::spawn::fd_map::fd_map_tests`.
#[cfg(unix)]
#[skuld::test]
fn unix_fd_i32_max_fails_spawn_cleanly_not_abort() {
    let mut cmd = common::command(common::Console::Hidden);
    cmd.executable(testbin())
        .args(["cosca_testbin", "exit", "0"])
        .fd(i32::MAX, Stdio::null())
        .expect("fd() itself accepts i32::MAX — install() does too");
    let err = cmd
        .spawn()
        .expect_err("dup2 onto i32::MAX must fail the spawn with Err, not abort");
    let cosca::error::Error::Io(io_err) = err else {
        panic!("expected a plain Io error (propagated via the child's error pipe), got {err:?}");
    };
    assert_eq!(
        io_err.raw_os_error(),
        Some(libc::EBADF),
        "dup2 onto i32::MAX must fail with EBADF specifically, got {io_err:?}"
    );
}

/// Through the public `Command` API: with this process' own fd 2 closed and freed,
/// `.stderr(Stdio::from_file(...))`'s `try_clone` lands its dup'd target at 3 or above (this
/// process' own fd 2 is still free at that point), leaving fd 2 itself free for the `fd(3,
/// null)` mapping's null source to land on. `install()` must relocate that low-numbered source
/// out of fd 2 before the fork — otherwise std's own child-side dup2 (which runs before any
/// `pre_exec` hook) clobbers exactly it, and the mapping ends up reading whatever std put there
/// instead. `sh -c 'echo LEAK >&3'` writes to the child's fd 3; the stderr file must stay empty.
#[cfg(unix)]
#[skuld::test]
fn a_mapped_fd_does_not_leak_into_a_stderr_pipe_when_fd2_is_closed() {
    use std::io::{Seek, SeekFrom};

    let Some(done) = common::test_own_process::own_process(
        common::test_own_process::test_path!(a_mapped_fd_does_not_leak_into_a_stderr_pipe_when_fd2_is_closed),
        common::spawn_locked,
    ) else {
        return;
    };

    let mut err_f = tempfile::tempfile().expect("tempfile for stderr target");

    let _restore = common::test_stdio::RestoreStdio::close(&done, &[2]);

    let mut cmd = common::command(common::Console::Hidden);
    cmd.executable("/bin/sh").args(["sh", "-c", "echo LEAK >&3"]);
    cmd.stderr(Stdio::from_file(err_f.try_clone().expect("clone stderr target")))
        .expect("stderr from_file");
    cmd.fd(3, Stdio::null()).expect("fd 3 null");
    let child = cmd.spawn().expect("spawn");
    let _ = child.wait();

    let mut buf = Vec::new();
    err_f.seek(SeekFrom::Start(0)).expect("seek stderr target");
    err_f.read_to_end(&mut buf).expect("read stderr target");

    assert!(
        buf.is_empty(),
        "the stderr target file must not receive fd 3's bytes ('LEAK'), got {buf:?}"
    );
}

/// Through the public `Command` API: with this process' own fd 1 and fd 2 closed,
/// `.stdout(Stdio::from_file(...))` and `.stderr(Stdio::from_file(...))`'s `try_clone`s land
/// their dup'd targets at 3 or above (the from_file source files are already open at some
/// higher number before `spawn()` even starts resolving anything). What lands at fd 1 and fd 2
/// instead are the `fd(5, null)` and `fd(6, null)` mappings' own null sources — the lowest
/// numbers free at the point each is opened — followed by an always-invalid `fd(i32::MAX,
/// null)` mapping (`i32::MAX` exceeds Linux's `nr_open` ceiling, so it fails `dup2` regardless
/// of the runner's own `ulimit -n`; the exact numeric value isn't otherwise significant here —
/// only that it reliably fails). Relocating a low mapping source out of `install()` must not
/// free that exact number back to the OS before `std_cmd.spawn()`'s own internal fd allocation
/// (its child-to-parent error-reporting pipe) is done with it — see `fd_map::install`'s module
/// docs. The spawn must fail cleanly (`Err`), and the stderr file must receive nothing (no
/// leaked exec-error-pipe bytes).
#[cfg(unix)]
#[skuld::test]
fn relocating_a_low_parent_fd_keeps_spawn_errors_reported() {
    use std::io::{Seek, SeekFrom};

    let Some(done) = common::test_own_process::own_process(
        common::test_own_process::test_path!(relocating_a_low_parent_fd_keeps_spawn_errors_reported),
        common::spawn_locked,
    ) else {
        return;
    };

    let out_f = tempfile::tempfile().expect("tempfile for stdout target");
    let mut err_f = tempfile::tempfile().expect("tempfile for stderr target");

    let _restore = common::test_stdio::RestoreStdio::close(&done, &[1, 2]);

    let mut cmd = common::command(common::Console::Hidden);
    cmd.executable("/bin/sh").args(["sh", "-c", "true"]);
    cmd.stdout(Stdio::from_file(out_f.try_clone().expect("clone stdout target")))
        .expect("stdout from_file");
    cmd.stderr(Stdio::from_file(err_f.try_clone().expect("clone stderr target")))
        .expect("stderr from_file");
    cmd.fd(5, Stdio::null()).expect("fd 5 null");
    cmd.fd(6, Stdio::null()).expect("fd 6 null");
    cmd.fd(i32::MAX, Stdio::null()).expect("fd i32::MAX null");

    let err = cmd
        .spawn()
        .expect_err("a relocated low parent fd must fail the spawn cleanly, not corrupt it into Ok");

    let mut buf = Vec::new();
    err_f.seek(SeekFrom::Start(0)).expect("seek stderr target");
    err_f.read_to_end(&mut buf).expect("read stderr target");

    assert!(
        matches!(err, cosca::error::Error::Io(_)),
        "expected a plain Io error, got {err:?}"
    );
    assert!(
        buf.is_empty(),
        "the stderr target file must receive nothing — no leaked exec-error-pipe bytes, got {buf:?}"
    );
}

/// Prove that fd 3 configured as a file is passed through to the child:
/// the child reads fd 3 and echoes it to stdout; we compare the payload.
#[cfg(unix)]
#[skuld::test]
fn unix_fd3_file_round_trips() {
    use std::io::{Seek, Write};

    // Write a payload to a unique temp file, then rewind for the child to read.
    // `tempfile()` gives a process-unique, auto-cleaned file so two concurrent
    // test runs cannot collide on a shared fixed name.
    let mut tmp = tempfile::tempfile().expect("create tmpfile");
    tmp.write_all(b"from file via fd3").expect("write tmpfile");
    tmp.seek(std::io::SeekFrom::Start(0)).expect("seek");

    let mut cmd = common::command(common::Console::Hidden);
    cmd.executable(testbin())
        .args(["cosca_testbin", "fd3-echo"])
        .stdout(Stdio::pipe())
        .expect("stdout pipe")
        .fd(3, Stdio::from_file(tmp.try_clone().expect("clone file")))
        .expect("fd 3 from file");
    let mut child = cmd.spawn().expect("spawn with fd 3 file");
    let mut stdout = child.stdout().expect("stdout reader");

    let mut buf = Vec::new();
    stdout.read_to_end(&mut buf).expect("read stdout");
    drop(stdout);
    let _ = child.wait();

    assert_eq!(buf, b"from file via fd3");
}

/// Spawn a child that writes a token to fd 3, contained as `contain` asks, and return the
/// containment it achieved and what fd 3 carried. Read to EOF; no timers.
#[cfg(target_os = "linux")]
fn contain_with_fd3(contain: impl FnOnce(&mut cosca::Command)) -> (cosca::Containment, Vec<u8>) {
    let mut cmd = common::command(common::Console::Hidden);
    cmd.executable(testbin())
        .args(["cosca_testbin", "fd3-write", "FD3PAYLOAD"])
        // pipe_out: child writes, parent holds the read end.
        .fd(3, Stdio::pipe_out())
        .expect("fd 3 pipe_out");
    contain(&mut cmd);
    let mut child = cmd.spawn().expect("spawn contained child with fd 3");
    let containment = child.containment();
    let mut fd3_reader = child.fd_read_end(Fd::from(3)).expect("fd 3 reader");
    let mut buf = Vec::new();
    fd3_reader.read_to_end(&mut buf).expect("read fd 3");
    drop(fd3_reader);
    let _ = child.wait();
    (containment, buf)
}

/// A contained session (no cgroup) + `.fd(3, pipe_out())` on Linux: the child's fd 3 carries exactly
/// its own token, and the session is established.
#[cfg(target_os = "linux")]
#[skuld::test]
fn linux_contain_with_fd3_delivers_the_exact_payload() {
    stderr_log::install();
    let (containment, buf) = contain_with_fd3(|cmd| _ = common::contain_without_cgroup(cmd));
    assert_eq!(
        containment,
        common::contain_without_cgroup_gives(),
        "contain + fd(3) must still establish containment"
    );
    assert_eq!(buf, b"FD3PAYLOAD", "fd 3 stream corrupted");
}

/// Under a delegated cgroup, `.fd(3, ..)` must still leave the spawn in a cgroup (`CgroupV2`). The
/// child's one `pre_exec` hook writes "0" to a pre-opened `cgroup.procs` fd, then dup2's the user's
/// fd onto child fd 3; if they collided, the "0" would land in the stream or the pipe would break.
#[cfg(target_os = "linux")]
#[skuld::test]
fn linux_cgroup_v2_contain_with_fd3_does_not_clobber_cgroup_procs_fd(#[fixture(cgroup)] _group: &Group) {
    stderr_log::install();
    let (containment, buf) = contain_with_fd3(|cmd| _ = cmd.contain());
    assert_eq!(
        containment,
        cosca::Containment::CgroupV2,
        "the cgroup write must not be clobbered by fd_map's dup2"
    );
    assert_eq!(buf, b"FD3PAYLOAD", "fd 3 stream corrupted");
}

// A failed exec =====

/// A program no `PATH` holds fails the spawn before it could start: the error says so and carries
/// the OS's own.
#[skuld::test]
fn a_spawn_of_a_missing_program_reports_that_nothing_started() {
    let mut cmd = common::command(common::Console::Hidden);
    cmd.args(["cosca-no-such-program-964"]);
    let err = cmd.spawn().expect_err("a missing program fails the spawn");
    assert_eq!(err.fate(), None, "the program never ran: {err:?}");
    let cosca::error::Error::Io(io_err) = &err else {
        panic!("expected the OS's own error, got {err:?}");
    };
    assert_eq!(io_err.kind(), std::io::ErrorKind::NotFound, "{io_err:?}");
    #[cfg(unix)]
    assert_eq!(io_err.raw_os_error(), Some(libc::ENOENT), "{io_err:?}");
}

/// A file without the execute bit fails the spawn before it could start, with `EACCES`.
#[cfg(unix)]
#[skuld::test]
fn a_spawn_of_a_non_executable_file_reports_that_nothing_started() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().expect("scratch directory");
    let file = dir.path().join("not-executable");
    std::fs::write(&file, b"not a program").expect("write the file");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).expect("drop the execute bits");
    let mut cmd = common::command(common::Console::Hidden);
    cmd.executable(&file).args(["not-executable"]);
    let err = cmd.spawn().expect_err("a file without the execute bit fails the spawn");
    assert_eq!(err.fate(), None, "the program never ran: {err:?}");
    let cosca::error::Error::Io(io_err) = &err else {
        panic!("expected the OS's own error, got {err:?}");
    };
    assert_eq!(io_err.raw_os_error(), Some(libc::EACCES), "{io_err:?}");
}

#[skuld::test]
fn run_free_fn_builds_command_from_args() {
    let s = cosca::run([testbin(), "echo-argv", "world"])
        .no_window()
        .read()
        .expect("read");
    assert_eq!(s, "world\n");
}

#[skuld::test]
fn read_errors_on_invalid_utf8() {
    let mut cmd = common::command(common::Console::Hidden);
    // 0xff is not valid UTF-8.
    cmd.executable(testbin()).args(["cosca_testbin", "emit-raw", "ff"]);
    let err = cmd.read().expect_err("should fail on invalid UTF-8");
    let cosca::error::Error::MayHaveStarted { source, fate, .. } = &err else {
        panic!("expected MayHaveStarted, got {err:?}");
    };
    assert_eq!(*fate, cosca::error::ChildFate::Reaped, "`read` collected the exit");
    assert!(
        matches!(**source, cosca::error::Error::Io(ref e) if e.kind() == std::io::ErrorKind::InvalidData),
        "expected Io(InvalidData), got {err:?}"
    );
}

// Drop policy =====

#[skuld::test]
fn detach_leaves_the_child_running() {
    let mut cmd = common::command(common::Console::Hidden);
    cmd.executable(testbin()).args(["cosca_testbin", "tee-both"]);
    cmd.stdin(Stdio::pipe()).unwrap();
    // The orphan exits after this test returns; it must not hold nextest's stdout/stderr.
    cmd.stdout(Stdio::null()).unwrap();
    cmd.stderr(Stdio::null()).unwrap();
    let mut child = cmd.spawn().expect("spawn");
    let id = child.id().expect("the spawn read the child's identity");
    // Take the stdin writer BEFORE detaching, so we can end the orphan cleanly
    // (EOF) afterward without needing a wait handle (kill-by-foreign-id is Plan 6).
    let writer = child.stdin().expect("stdin pipe writer");
    assert_eq!(
        id.is_alive(),
        cosca::identity::Liveness::Alive,
        "child runs while its stdin stays open"
    );

    child.detach().expect("detach"); // consumes Child; with kill_on_drop=false, Drop neither kills nor reaps

    // The key assertion: detach did NOT kill the process — it is still blocked
    // reading its (still-open) stdin.
    assert_eq!(
        id.is_alive(),
        cosca::identity::Liveness::Alive,
        "detached child must keep running"
    );

    // Cleanup (not an assertion): closing stdin gives the child EOF so it exits
    // on its own. We do NOT assert it became dead — observing a detached
    // process's exit needs the Plan-6 foreign-wait primitive. The OS reaps the
    // orphan when this test process exits. No sleep, no poll, no timeout.
    drop(writer);
}

// Containment =====

#[skuld::test]
fn uncontained_child_reports_containment_none() {
    let mut cmd = common::command(common::Console::Hidden);
    cmd.executable(testbin()).args(["cosca_testbin", "exit", "0"]);
    let child = cmd.spawn().expect("spawn");
    assert_eq!(child.containment(), cosca::Containment::None);
    let _ = child.wait();
}

/// Spawn a contained `spawn-grandchild` and return (child, grandchild_stream).
/// The grandchild's connected socket is proof it is alive; reading it to EOF
/// later is the deterministic proof it died. `contain` is the mechanism the caller asks for:
/// [`common::contain_without_cgroup`], or `cosca::Command::contain` for a test that takes the
/// `cgroup` fixture.
#[cfg_attr(
    not(any(unix, windows)),
    allow(
        dead_code,
        reason = "every caller is `#[cfg(unix)]` or `#[cfg(windows)]`, so a target that is neither leaves this unused"
    )
)]
fn spawn_contained_tree(contain: impl FnOnce(&mut cosca::Command)) -> (cosca::Child, std::net::TcpStream) {
    // A degrading mechanism (the Linux cgroup leaf, the macOS fd marker) explains itself through
    // `log`; see the `stderr_log` module doc.
    #[cfg(unix)]
    stderr_log::install();
    // Both connections being accepted is proof the grandchild is alive. The root's socket is
    // dropped on return, which ends the root.
    let (child, socks) = common::spawn_tree_with("spawn-grandchild", false, |cmd| {
        cmd.env(common::ECHO_HELD_ENV, "1");
        contain(cmd);
    });
    let [_root, grand]: [_; 2] = socks.try_into().expect("a root and a grandchild socket");
    (child, grand)
}

/// A contained `spawn-grandchild-echo` tree, with BOTH members' live control sockets.
///
/// Unlike [`spawn_contained_tree`], each member round-trips a byte instead of merely holding
/// its socket open, so a test can prove a member is POSITIVELY alive. `control-block`'s EOF is
/// proof of death and no evidence at all of life: a peer that was killed and a peer that is
/// still running both fail to produce a byte, and the write that precedes the read succeeds
/// against a dead peer too (the first write into a socket whose peer is gone is buffered, not
/// refused). See `spawn-grandchild-echo` in `testbin/main.rs`.
#[cfg_attr(
    not(any(windows, target_os = "linux")),
    allow(dead_code, reason = "used only by the windows and linux tests")
)]
struct EchoTree {
    child: cosca::Child,
    root: std::net::TcpStream,
    grand: std::net::TcpStream,
    /// The grandchild's own pid, for reading the tree's cgroup back out of `/proc`.
    #[cfg(target_os = "linux")]
    grand_pid: u32,
}

fn spawn_contained_echo_tree(contain: impl FnOnce(&mut cosca::Command), kill_on_drop: bool) -> EchoTree {
    use std::net::TcpListener;
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind control listener");
    let addr = listener.local_addr().unwrap().to_string();
    let mut cmd = common::command(common::Console::Hidden);
    cmd.env(common::ACK_ENV, "1");
    cmd.executable(testbin())
        .args(["cosca_testbin", "spawn-grandchild-echo", &addr]);
    common::silence(&mut cmd);
    contain(&mut cmd);
    cmd.kill_on_drop(kill_on_drop);
    // As in `spawn_contained_tree`.
    #[cfg(unix)]
    stderr_log::install();
    let (report, report_addr) = common::bind_report();
    cmd.env(common::GC_PID_ADDR_ENV, &report_addr);
    let mut child = cmd.spawn().expect("spawn");
    // Accept order is not guaranteed, so demux by tag. Both connections being accepted is
    // itself proof both members are alive — no is_alive() race.
    let mut demux = Vec::new();
    let socks = common::accept_tree(listener, report, &mut child, |s| {
        let member = common::read_tag_and_pid(s);
        let is_grandchild = member.0 == b'G';
        demux.push(member);
        is_grandchild
    });
    let (mut root, mut grand) = (None, None);
    for ((tag, pid), s) in demux.into_iter().zip(socks) {
        match tag {
            b'R' => root = Some((s, pid)),
            b'G' => grand = Some((s, pid)),
            other => panic!("unexpected tree tag {:?}", other as char),
        }
    }
    let (root, _root_pid) = root.expect("root R connected");
    let (grand, _grand_pid) = grand.expect("grandchild G connected");
    EchoTree {
        child,
        root,
        grand,
        #[cfg(target_os = "linux")]
        grand_pid: _grand_pid,
    }
}

/// Fails with `why` unless the echo grandchild behind `grand` is dead. A dead peer's socket answers
/// end of file or a reset, and a live one echoes the byte, so only those answers count; any other
/// error, or an echo, fails.
#[cfg(unix)]
fn assert_echo_grandchild_dead(grand: &mut std::net::TcpStream, why: &str) {
    use std::io::ErrorKind::{BrokenPipe, ConnectionReset};
    match grand.write_all(b"x") {
        Ok(()) => {}
        Err(e) if matches!(e.kind(), BrokenPipe | ConnectionReset) => {}
        Err(e) => panic!("unexpected error writing to the grandchild's socket: {e}"),
    }
    let mut buf = [0u8; 1];
    match grand.read(&mut buf) {
        Ok(0) => {}
        Err(e) if matches!(e.kind(), BrokenPipe | ConnectionReset) => {}
        Ok(n) => panic!("{why}: the grandchild echoed {n} bytes"),
        Err(e) => panic!("unexpected error reading the grandchild's socket: {e}"),
    }
}

#[cfg(unix)]
#[skuld::test]
fn unix_kill_tree_reaps_the_grandchild() {
    let (child, mut gc_stream) = spawn_contained_tree(|cmd| _ = common::contain_without_cgroup(cmd));
    assert_eq!(child.containment(), common::contain_without_cgroup_gives());

    let grand = common::last_reported_grandchild_id().expect("the grandchild's identity");

    child.kill_tree().expect("kill_tree");
    // `kill_tree` waits for the members it killed: the grandchild has exited when it returns.
    common::assert_exited(grand, "the grandchild");
    let _ = child.wait(); // reap the root

    // Deterministic proof the grandchild died: its control socket gives EOF (the OS closed it on
    // the process's death) and a live grandchild would echo. No timer, no immediate-is_alive race
    // against the async group teardown.
    common::assert_dead(&mut gc_stream, "the grandchild after kill_tree");
}

/// The echo grandchild has no SIGTERM handler, so the default action kills it, and a fatal signal
/// ends a process before it runs again: once `terminate_tree` returns, a grandchild that answers
/// the test's byte did not get its SIGTERM. A failure leaves the tree to the handle's drop, so a
/// missing SIGTERM fails the assertion rather than hanging a wait.
#[cfg(unix)]
#[skuld::test]
fn unix_terminate_tree_reaps_the_grandchild() {
    let EchoTree {
        child, root, mut grand, ..
    } = spawn_contained_echo_tree(|cmd| _ = common::contain_without_cgroup(cmd), true);
    assert_eq!(child.containment(), common::contain_without_cgroup_gives());

    child.terminate_tree().expect("terminate_tree");

    assert_echo_grandchild_dead(
        &mut grand,
        "terminate_tree must SIGTERM the grandchild, not just the root",
    );
    drop(root);
    let _ = child.wait(); // reap the root
}

// unix_nested_contained_spawn_reports_process_group was removed: it used
// std::env::set_var (thread-unsafe, deprecated in Rust 1.81+) to simulate a
// nested spawn.  The nesting logic is now tested at the unit level via
// `dispatch::is_nested` in `src/containment/dispatch_tests.rs`, which covers
// both branches (marker absent → root, marker present → nested) without
// touching process-global state.

// Windows Job Object containment =====

#[cfg(windows)]
#[skuld::test]
fn windows_kill_tree_reaps_the_grandchild() {
    let (child, gc_stream) = spawn_contained_tree(|cmd| _ = common::contain_without_cgroup(cmd));
    assert_eq!(child.containment(), common::contain_without_cgroup_gives());
    let grand = common::Member::new(
        gc_stream,
        common::last_reported_grandchild().expect("the grandchild's pid"),
    );

    let grand_id = common::last_reported_grandchild_id().expect("the grandchild's identity");

    child.kill_tree().expect("kill_tree");
    // `TerminateJobObject` only starts the termination, and `kill_tree` waits for it: the grandchild
    // has exited when the call returns. Its exit event and kill exit code prove the kill, with its
    // socket released so a missing kill ends the wait too.
    common::assert_exited(grand_id, "the grandchild");
    common::assert_members_killed(vec![(grand, "the grandchild")]);
    let _ = child.wait(); // reap the root
}

/// Probe that our child is inside OUR job object (not just any job).
/// Uses the test-only `Child::test_job_handle_contains_self()` accessor so `IsProcessInJob`
/// asks about the handle we created, not an inherited one.
#[cfg(windows)]
#[skuld::test]
fn windows_child_is_inside_our_job_after_spawn() {
    let (child, _gc_stream) = spawn_contained_tree(|cmd| _ = common::contain_without_cgroup(cmd));
    assert_eq!(child.containment(), common::contain_without_cgroup_gives());

    // test_job_handle_contains_self() is cfg(all(windows,test)) — confirms the job we hold.
    let in_job = child.test_job_handle_contains_self();
    assert!(in_job, "child must be inside our job object after spawn");
}

/// `detach()` must NOT kill the tree: `KILL_ON_JOB_CLOSE` has to be cleared before the job
/// handle is released. Proof is a real byte round trip through BOTH members (see `EchoTree`),
/// taken AFTER the detach.
#[cfg(windows)]
#[skuld::test]
fn windows_detach_leaves_the_tree_running() {
    let EchoTree {
        child,
        mut root,
        mut grand,
        ..
    } = spawn_contained_echo_tree(|cmd| _ = common::contain_without_cgroup(cmd), true);
    assert_eq!(child.containment(), common::contain_without_cgroup_gives());

    child.detach().expect("detach");

    common::assert_echoes(&mut root, "the detached root");
    common::assert_echoes(&mut grand, "the detached grandchild");

    // Release both: each read returns Ok(0) and the member exits on its own.
    drop(root);
    drop(grand);
}

/// `kill_on_drop(false)` must leave a contained tree running, exactly as `detach()` does (see
/// `Tree::honor_kill_on_drop`).
#[cfg(windows)]
#[skuld::test]
fn windows_kill_on_drop_false_leaves_the_tree_running() {
    let EchoTree {
        child,
        mut root,
        mut grand,
        ..
    } = spawn_contained_echo_tree(|cmd| _ = common::contain_without_cgroup(cmd), false);
    assert_eq!(child.containment(), common::contain_without_cgroup_gives());

    drop(child);

    common::assert_echoes(&mut root, "the opted-out root");
    common::assert_echoes(&mut grand, "the opted-out grandchild");

    drop(root);
    drop(grand);
}

// Unix session containment =====

#[cfg(unix)]
#[skuld::test]
fn unix_session_containment_reports_session() {
    let (child, mut gc_stream) = spawn_contained_tree(|cmd| _ = cmd.contain_with(cosca::ContainMode::Session));
    assert_eq!(child.containment(), common::session_gives());

    child.kill_tree().expect("kill_tree");
    let _ = child.wait();

    // Deterministic proof: grandchild's control socket EOFs on its death.
    common::assert_dead(&mut gc_stream, "the grandchild after a session kill_tree");
}

/// Prove that `ContainMode::Session` actually calls `setsid`: the child must
/// report a session id that differs from the parent's (it became a session
/// leader in a new session). This distinguishes real `setsid` from a plain
/// `process_group(0)` which would share the parent's session.
#[cfg(unix)]
#[skuld::test]
fn unix_session_child_is_own_session_leader() {
    let parent_sid = unsafe { libc::getsid(0) };

    let mut cmd = common::command(common::Console::Hidden);
    cmd.executable(testbin())
        .args(["cosca_testbin", "sid-report"])
        .stdout(Stdio::pipe())
        .expect("stdout pipe")
        .contain_with(cosca::ContainMode::Session);
    let mut child = cmd.spawn().expect("spawn sid-report");
    assert_eq!(child.containment(), common::session_gives());

    let mut reader = child.stdout().expect("stdout reader");
    let mut out = String::new();
    reader.read_to_string(&mut out).expect("read sid");
    drop(reader);
    let _ = child.wait();

    let child_sid: libc::pid_t = out.trim().parse().expect("parse sid");
    // A setsid child's sid == its own pid; crucially it must differ from the
    // parent's session id, proving a new session was created.
    assert_ne!(
        child_sid, parent_sid,
        "child sid {child_sid} must differ from parent sid {parent_sid}: setsid must have run"
    );
}

/// macOS: a `Strongest` child leads a process group of its own, which its tree's kill reaches, and an
/// uncontained one stays in this process's group. Each child blocks on its stdin, unreaped, so its pid
/// is its own while it is looked at.
///
/// Mutant: `containment::prepare` asks for no process group.
#[cfg(target_os = "macos")]
#[skuld::test]
fn a_contained_child_leads_a_process_group_of_its_own() {
    let pgid_of = |contain: bool| {
        let mut cmd = common::command(common::Console::Hidden);
        cmd.executable(testbin())
            .args(["cosca_testbin", "tee-both"])
            .stdin(Stdio::pipe())
            .expect("stdin pipe")
            .stdout(Stdio::null())
            .expect("null stdout")
            .stderr(Stdio::null())
            .expect("null stderr");
        if contain {
            cmd.contain_with(cosca::ContainMode::Strongest);
        }
        let mut child = cmd.spawn().expect("spawn tee-both");
        let pid = child.pid() as libc::pid_t;
        // SAFETY: `getpgid` reads only its argument.
        let pgid = unsafe { libc::getpgid(pid) };
        drop(child.stdin());
        assert_eq!(child.wait().expect("wait").code(), Some(0));
        (pid, pgid)
    };
    let (pid, pgid) = pgid_of(true);
    assert_eq!(pgid, pid, "a contained child leads its own process group");
    // SAFETY: `getpgid(0)` reads this process's group.
    let own = unsafe { libc::getpgid(0) };
    let (_, pgid) = pgid_of(false);
    assert_eq!(pgid, own, "an uncontained child stays in this process's group");
}

// TreeWalk containment =====

/// `ContainMode::TreeWalk` kills the whole tree by identity. Deterministic
/// because on Linux/macOS nothing orders a child against its parent, so a child that
/// starts in the root's own tick is a member; on Windows the strict-`>` rule still
/// catches the grandchild (it is created after the root). Proof of death is the
/// grandchild's control socket EOFing / ConnectionReset — never an is_alive() race
/// or a timer.
#[cfg(any(unix, windows))]
#[skuld::test]
fn treewalk_kill_tree_reaps_the_grandchild() {
    // Hold `root_stream` until the kill: it keeps the root alive so TreeWalk
    // enumerates the grandchild as a live descendant (not a reparented orphan).
    let (child, socks) = common::spawn_tree_with("spawn-grandchild", false, |cmd| {
        cmd.env(common::ECHO_HELD_ENV, "1");
        cmd.contain_with(cosca::ContainMode::TreeWalk);
    });
    let [root_stream, gc_stream]: [_; 2] = socks.try_into().expect("a root and a grandchild socket");
    let grand = common::Member::new(
        gc_stream,
        common::last_reported_grandchild().expect("the grandchild's pid"),
    );
    let root = common::Member::new(root_stream, child.pid());
    let grand_id = common::last_reported_grandchild_id().expect("the grandchild's identity");
    assert_eq!(child.containment(), common::tree_walk_gives());

    child.kill_tree().expect("kill_tree");
    // `kill_tree` waits for the members it killed: the grandchild has exited when it returns.
    common::assert_exited(grand_id, "the grandchild");
    // The root still holds its socket, so a kill that did not come would leave it alive: prove
    // both members dead before the wait that only their death ends.
    common::assert_members_killed(vec![(root, "the root"), (grand, "the grandchild")]);
    let _ = child.wait(); // reap the root
}

/// `terminate_tree` under TreeWalk reaps the whole tree. Unix: TreeWalk's
/// terminate SIGTERMs each genuine identity (root then descendants); the
/// control-block grandchild has no SIGTERM handler so the default action kills
/// it. A live member would echo, so a `terminate_tree` that sent nothing fails by
/// assertion. The Windows leg, whose break lands asynchronously, is in
/// `src/child/ctrl_break_tests.rs`.
#[cfg(unix)]
#[skuld::test]
fn treewalk_terminate_tree_reaps_the_grandchild() {
    // Hold `root_stream` until the signal: it keeps the root alive so TreeWalk enumerates a live
    // root's descendants.
    let (child, socks) = common::spawn_tree_with("spawn-grandchild", false, |cmd| {
        cmd.env(common::ECHO_HELD_ENV, "1");
        cmd.contain_with(cosca::ContainMode::TreeWalk);
    });
    let [root_stream, gc_stream]: [_; 2] = socks.try_into().expect("a root and a grandchild socket");
    let mut grand = common::Member::new(
        gc_stream,
        common::last_reported_grandchild().expect("the grandchild's pid"),
    );
    let mut root = common::Member::new(root_stream, child.pid());
    assert_eq!(child.containment(), common::tree_walk_gives());

    child.terminate_tree().expect("terminate_tree");
    root.assert_dead("the root");
    grand.assert_dead("the grandchild");
    let _ = child.wait(); // reap the root
}

/// Prove TreeWalk's distinguishing capability: it kills a child that has
/// `setsid`'d out of any process group/session — which a `killpg`-based teardown
/// aimed at the original pgid would miss. The intermediate child escapes via
/// `setsid` BEFORE spawning the grandchild, then both are torn down by identity.
/// Unix-only (the escape uses `setsid`); EOF on the grandchild's control socket
/// is the deterministic proof of death.
#[cfg(unix)]
#[skuld::test]
fn treewalk_kills_process_group_escapee() {
    use std::net::TcpListener;
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind control listener");
    let addr = listener.local_addr().unwrap().to_string();
    let mut cmd = common::command(common::Console::Hidden);
    cmd.env(common::ACK_ENV, "1");
    cmd.env(common::ECHO_HELD_ENV, "1");
    cmd.executable(testbin())
        .args(["cosca_testbin", "spawn-grandchild-escapee", &addr]);
    cmd.contain_with(cosca::ContainMode::TreeWalk);
    let (report, report_addr) = common::bind_report();
    cmd.env(common::GC_PID_ADDR_ENV, &report_addr);
    let mut child = cmd.spawn().expect("spawn tree-walk escapee tree");
    assert_eq!(child.containment(), common::tree_walk_gives());

    let mut tags = Vec::new();
    let socks = common::accept_tree(listener, report, &mut child, |s| {
        let mut tag = [0u8; 1];
        s.read_exact(&mut tag).expect("read tag");
        tags.push(tag[0]);
        tag[0] == b'G'
    });
    let mut gc = None;
    let mut root = None;
    for (tag, s) in tags.into_iter().zip(socks) {
        match tag {
            b'G' => gc = Some(s),
            _ => root = Some(s), // keep the root alive: TreeWalk enumerates a live root's descendants
        }
    }
    let mut gc_stream = gc.expect("grandchild connected");
    // Hold the root's socket open so the escapee root stays alive until kill_tree;
    // otherwise it exits, the grandchild is reparented, and TreeWalk can't reach it.
    let mut root_stream = root.expect("root connected");

    child.kill_tree().expect("kill_tree");
    // The escapee left its process group; only identity-based teardown reaches it and its
    // grandchild. A kill that did not come would leave the root alive, which no wait here could end.
    common::assert_dead(&mut root_stream, "the escapee root after kill_tree");
    common::assert_dead(&mut gc_stream, "the grandchild after kill_tree");
    let _ = child.wait();
}

// cgroup v2 integration tests =====
// Linux only; each test takes the `cgroup` fixture.
#[cfg(target_os = "linux")]
#[skuld::test]
fn linux_cgroup_v2_kill_tree_reaps_the_grandchild(#[fixture(cgroup)] _group: &Group) {
    stderr_log::install();
    // A usable delegated cgroup must exist. Where the host offers none, `.contain()` gives a
    // ProcessGroup and the assert below fails loudly — that's intentional.
    let (child, mut gc_stream) = spawn_contained_tree(|cmd| _ = cmd.contain());
    assert_eq!(
        child.containment(),
        cosca::Containment::CgroupV2,
        "expected CgroupV2 containment but got {:?}; \
         is a delegated cgroup v2 slice available?",
        child.containment()
    );
    let grand = common::last_reported_grandchild_id().expect("the grandchild's identity");

    child.kill_tree().expect("kill_tree");
    // `kill_tree` waits for the members `cgroup.procs` listed before the kill, and then the leaf's
    // drain: the grandchild has exited when it returns.
    common::assert_exited(grand, "the grandchild");
    let _ = child.wait(); // reap the root

    // Deterministic proof: the grandchild's control socket EOFs on its death.
    common::assert_dead(&mut gc_stream, "the grandchild after cgroup.kill");
}

/// `terminate_tree` under cgroup v2 containment: `CgroupLeaf::terminate` SIGTERMs every member of
/// the leaf. The echo grandchild has no SIGTERM handler, so the default action kills it, and a
/// fatal signal ends a process before it runs again: once `terminate_tree` returns, a grandchild
/// that answers the test's byte did not get its SIGTERM.
#[cfg(target_os = "linux")]
#[skuld::test]
fn linux_cgroup_v2_terminate_tree_reaps_the_grandchild(#[fixture(cgroup)] _group: &Group) {
    stderr_log::install();
    let EchoTree {
        child, root, mut grand, ..
    } = spawn_contained_echo_tree(|cmd| _ = cmd.contain(), true);
    assert_eq!(
        child.containment(),
        cosca::Containment::CgroupV2,
        "expected CgroupV2 containment but got {:?}; \
         is a delegated cgroup v2 slice available?",
        child.containment()
    );

    child.terminate_tree().expect("terminate_tree");

    assert_echo_grandchild_dead(
        &mut grand,
        "cgroup terminate must SIGTERM the grandchild, not just the root",
    );
    drop(root);
    let _ = child.wait(); // reap the root
}

/// `detach()` must NOT kill a cgroup-contained tree. `CgroupLeaf::drop` runs whatever
/// `kill_on_drop` says, and its first `rmdir` fails `EBUSY` over a live detached tree — so
/// without a disarm it fires `cgroup.kill` and both members below are already dead.
///
/// Same proof as `windows_detach_leaves_the_tree_running` (see there for why a write alone
/// isn't enough).
#[cfg(target_os = "linux")]
#[skuld::test]
fn linux_cgroup_v2_detach_leaves_the_tree_running(#[fixture(cgroup)] _group: &Group) {
    stderr_log::install();
    assert_opted_out_tree_survives(
        || spawn_contained_echo_tree(|cmd| _ = cmd.contain(), true),
        |child| child.detach().expect("detach"),
    );
}

/// `kill_on_drop(false)` must leave a cgroup-contained tree running, exactly as `detach()`
/// does — `Command::kill_on_drop` documents the two as the same opt-out, and the leaf drops
/// with the handle whatever the flag says.
#[cfg(target_os = "linux")]
#[skuld::test]
fn linux_cgroup_v2_kill_on_drop_false_leaves_the_tree_running(#[fixture(cgroup)] _group: &Group) {
    stderr_log::install();
    assert_opted_out_tree_survives(|| spawn_contained_echo_tree(|cmd| _ = cmd.contain(), false), drop);
}

/// An opted-out handle still removes the leaf of a tree that has fully exited, as
/// `Command::kill_on_drop` says: `kill_tree` then `wait_tree` before the drop leaves nothing.
#[cfg(target_os = "linux")]
#[skuld::test]
fn linux_cgroup_v2_kill_on_drop_false_removes_the_leaf_of_a_drained_tree(#[fixture(cgroup)] _group: &Group) {
    stderr_log::install();
    let EchoTree {
        child,
        mut root,
        mut grand,
        grand_pid,
    } = spawn_contained_echo_tree(|cmd| _ = cmd.contain(), false);
    assert_eq!(child.containment(), cosca::Containment::CgroupV2);
    let leaf = common::cgroup::cgroup_of(grand_pid);
    let _leaf_cleanup = common::cgroup::LeafGuard::new(leaf.clone());

    child.kill_tree().expect("kill_tree");
    common::assert_dead(&mut root, "the root after kill_tree");
    common::assert_dead(&mut grand, "the grandchild after kill_tree");
    let _ = child.wait();
    child.wait_tree().expect("wait_tree");
    drop(child);

    assert!(
        !leaf.exists(),
        "an opted-out handle must still remove the leaf of a drained tree: {}",
        leaf.display()
    );
    drop((root, grand));
}

/// After `kill_on_drop(false)`, an explicit `send_kill_tree()` must still make `Drop` wait for
/// the leaf to drain before its `rmdir` — exactly as the `kill_on_drop` (armed) path already
/// does. `cgroup.kill` is asynchronous: writing it returns before the kernel has finished
/// reaping the tree and clearing `populated`, so a `Drop` that tries its `rmdir` once, without
/// waiting, can race that, fail `EBUSY`, and leak the leaf while logging that it was left behind.
///
/// Unlike `linux_cgroup_v2_kill_on_drop_false_removes_the_leaf_of_a_drained_tree`, this test does
/// NOT call `wait_tree()` before dropping: an explicit wait would force the drain itself and mask
/// exactly the race under test. Between `send_kill_tree()` and `drop(child)` it only probes that both
/// members are dead; the probes return a little before the kernel finishes the drain. It is
/// `send_kill_tree` that is called, not `kill_tree`, which waits for the drain itself and leaves the
/// `Drop` nothing to wait for.
///
/// This is a real-kernel regression check, not the deterministic proof of the fix: the leaf being
/// gone when `drop` returns is also what the pre-fix single, unwaited `rmdir` would produce if the
/// drain happens to finish first — which `let _ = child.wait()` reaping the root just above makes
/// likely, since the kernel has to reap every member before that call returns. The unit test
/// `a_disarmed_leaf_whose_tree_was_killed_removes_itself_only_after_it_drains` (`leaf_tests.rs`)
/// is what deterministically forces the race and proves `Drop` itself waits — no sleeps, no
/// polling from the test.
#[cfg(target_os = "linux")]
#[skuld::test]
fn linux_cgroup_v2_kill_on_drop_false_send_kill_tree_still_waits_for_the_leaf_to_drain(
    #[fixture(cgroup)] _group: &Group,
) {
    common::install_log_capture();
    let EchoTree {
        child,
        mut root,
        mut grand,
        grand_pid,
    } = spawn_contained_echo_tree(|cmd| _ = cmd.contain(), false);
    assert_eq!(child.containment(), cosca::Containment::CgroupV2);
    let leaf = common::cgroup::cgroup_of(grand_pid);
    let _leaf_cleanup = common::cgroup::LeafGuard::new(leaf.clone());

    let mark = common::log_mark();
    child.send_kill_tree().expect("send_kill_tree");
    common::assert_dead(&mut root, "the root after send_kill_tree");
    common::assert_dead(&mut grand, "the grandchild after send_kill_tree");
    let _ = child.wait(); // reap the root
    drop(child); // no wait_tree(): Drop alone must wait for the drain before its rmdir

    assert!(
        !leaf.exists(),
        "an explicit send_kill_tree(), even through a handle that opted out of kill_on_drop, must \
         wait for the leaf to drain before Drop's rmdir: {}",
        leaf.display()
    );
    assert!(
        !common::contains_since(mark, &format!("{} was not removed", leaf.display())),
        "Drop must not report this leaf left behind once it waited for the drain"
    );
    drop((root, grand));
}

/// Shared body of the two cgroup opt-out tests: spawn a contained echo tree, note the leaf it
/// was placed in, release the handle through `opt_out`, and prove BOTH members are still alive
/// by a byte round trip. Then release the tree and remove the leaf it kept.
#[cfg(target_os = "linux")]
fn assert_opted_out_tree_survives(spawn: impl FnOnce() -> EchoTree, opt_out: impl FnOnce(cosca::Child)) {
    let EchoTree {
        child,
        mut root,
        mut grand,
        grand_pid,
    } = spawn();
    assert_eq!(
        child.containment(),
        cosca::Containment::CgroupV2,
        "expected CgroupV2 containment but got {:?}; \
         is a delegated cgroup v2 slice available?",
        child.containment()
    );
    let leaf = common::cgroup::cgroup_of(grand_pid);
    let _leaf_cleanup = common::cgroup::LeafGuard::new(leaf.clone());
    assert!(
        leaf.file_name()
            .is_some_and(|n| n.to_string_lossy().starts_with("cosca-")),
        "the tree must be in a cosca leaf, got {}",
        leaf.display()
    );

    opt_out(child);

    common::assert_echoes(&mut root, "the opted-out root");
    common::assert_echoes(&mut grand, "the opted-out grandchild");

    // Release both: each read returns Ok(0) and the member exits on its own.
    drop(root);
    drop(grand);
    common::cgroup::drain_and_remove_leaf(&leaf);
}

/// A test that panics with a live member in its leaf still leaves no leaf: the guard kills the member and
/// removes the leaf. Mutant: an empty `Drop`.
#[cfg(target_os = "linux")]
#[skuld::test]
fn cgroup_leaf_guard_removes_a_leaf_with_a_live_member_when_the_test_panics(#[fixture(cgroup)] _group: &Group) {
    use std::os::unix::process::ExitStatusExt as _;

    let leaf = common::cgroup::cgroup_of(std::process::id()).join(format!("cosca-{}-leaf-guard", std::process::id()));
    std::fs::create_dir(&leaf).expect("make the leaf");
    // Dropped in reverse: the member is killed and reaped first, then the leaf removed, so a failing assertion leaks
    // neither.
    let _outer_cleanup = common::cgroup::LeafGuard::new(leaf.clone());
    // Blocked on a piped stdin it holds: `wait` closes that stdin, so a guard that killed nothing
    // ends the member by itself (status 0), which the assertion below fails, instead of hanging.
    let mut member = common::KillOnDrop::new(
        common::spawn_locked(
            std::process::Command::new(common::stdin_blocker_program())
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::null()),
        )
        .expect("spawn a member"),
    );
    std::fs::write(leaf.join("cgroup.procs"), member.id().to_string()).expect("place the member in the leaf");

    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _cleanup = common::cgroup::LeafGuard::new(leaf.clone());
        panic!("the test fails here");
    }));

    assert!(outcome.is_err());
    assert!(!leaf.exists(), "the guard left {}", leaf.display());
    assert_eq!(
        member.wait().expect("reap the member").signal(),
        Some(libc::SIGKILL),
        "the guard must kill what is still in the leaf"
    );
}

/// Run `f` with the calling thread pinned to one CPU, then restore its affinity. A child forked
/// inside `f` inherits the pin, so parent and child share that CPU.
#[cfg(target_os = "linux")]
fn on_one_cpu<T>(f: impl FnOnce() -> T) -> T {
    // SAFETY: `cpu_set_t` is plain data; zeroed is a valid (empty) set.
    let mut original: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::cpu_set_t>();
    // SAFETY: pid 0 is the calling thread; `original` is a valid, writable set of `size` bytes.
    assert_eq!(
        unsafe { libc::sched_getaffinity(0, size, &mut original) },
        0,
        "read affinity"
    );
    let cpu = (0..libc::CPU_SETSIZE as usize)
        // SAFETY: `cpu` is below CPU_SETSIZE, so it indexes inside the set.
        .find(|&cpu| unsafe { libc::CPU_ISSET(cpu, &original) })
        .expect("this thread may run on at least one CPU");
    // SAFETY: as above.
    let mut pinned: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    // SAFETY: `cpu` is below CPU_SETSIZE.
    unsafe { libc::CPU_SET(cpu, &mut pinned) };
    // SAFETY: pid 0 is the calling thread; `pinned` is a valid set of `size` bytes.
    assert_eq!(
        unsafe { libc::sched_setaffinity(0, size, &pinned) },
        0,
        "pin to one CPU"
    );
    let result = f();
    // SAFETY: as above, restoring the set read at entry.
    assert_eq!(
        unsafe { libc::sched_setaffinity(0, size, &original) },
        0,
        "restore affinity"
    );
    result
}

/// A contained `sh -c 'worker & exit 0'` keeps its worker, and the worker is in the leaf.
///
/// The root can exit before cosca looks at the leaf, and `cgroup.procs` lists only live tasks,
/// so the root is then absent from it although the kernel accepted its placement. Parent and
/// child share one CPU here, which makes that the common outcome rather than a rare one.
///
/// A pump that never broadcasts hangs this test;
/// `containment::cgroup::leaf::leaf_tests::a_changed_batch_notifies_a_listener_that_was_there_before_it` (a unit
/// test of the library) fails it by assertion.
#[cfg(target_os = "linux")]
#[skuld::test]
fn linux_cgroup_v2_keeps_the_worker_of_a_root_that_already_exited(#[fixture(cgroup)] _group: &Group) {
    use std::io::BufRead;

    stderr_log::install();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind control listener");
    let addr = listener.local_addr().unwrap().to_string();
    // `sh` backgrounds the worker without waiting for its exec, so the root exits at once.
    let mut cmd = common::command(common::Console::Hidden);
    cmd.env(common::ACK_ENV, "1");
    cmd.executable("/bin/sh")
        .args(["sh", "-c", r#""$0" control-echo-pid "$1" G & exit 0"#, testbin(), &addr]);
    cmd.contain();
    // The pin makes the race this guards likely — the root exiting before cosca looks at the
    // leaf — but orders nothing: the assertions below hold whichever side wins it.
    let child = on_one_cpu(|| cmd.spawn()).expect("spawn");
    assert_eq!(
        child.containment(),
        cosca::Containment::CgroupV2,
        "a root whose placement the kernel accepted is cgroup-contained, whether or not it is \
         still alive to be listed"
    );

    // Not `common::accept_or_die`: the root exits at once by design (it backgrounds the worker),
    // so watching its pid would misreport that exit. The leaf draining bounds the wait instead:
    // see `accept_or_signalled`.
    // The watcher is detached, so the test returns its assertion or a failed kill even if the tree
    // never drains.
    let child = std::sync::Arc::new(child);
    let drained = std::sync::Arc::new(common::DrainSignal::new());
    let watcher = {
        let (child, drained) = (child.clone(), drained.clone());
        std::thread::spawn(move || drained.watch(|| child.wait_tree()))
    };
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let worker = common::accept_or_signalled(&listener, &drained);
        let mut worker = std::io::BufReader::new(worker);
        let mut hello = String::new();
        worker.read_line(&mut hello).expect("read the worker's hello");
        assert!(hello.starts_with('G'), "expected the worker's tag, got {hello:?}");
        let worker_pid: u32 = hello[1..].trim().parse().expect("the worker's pid");
        let leaf = common::cgroup::cgroup_of(worker_pid);
        // Proof of life, after the spawn returned: a round trip only a live worker completes.
        worker.get_mut().write_all(b"x").expect("write to the worker");
        let mut echo = [0u8; 1];
        worker
            .read_exact(&mut echo)
            .expect("the worker must still be alive to echo — cosca killed it at spawn time");
        assert_eq!(&echo, b"x");

        // The leaf owns the worker: its kill reaches it.
        child.kill_tree().expect("kill_tree");
        (leaf, worker)
    }));
    let (leaf, mut worker) = match outcome {
        Ok(v) => v,
        Err(payload) => {
            if let Err(e) = child.kill_tree() {
                panic!(
                    "cleanup kill_tree failed ({e}); unwinding from: {}",
                    common::panic_message(payload)
                );
            }
            std::panic::resume_unwind(payload)
        }
    };
    child.wait().expect("reap the root");
    common::assert_dead(
        worker.get_mut(),
        "the worker the exited root left behind, after cgroup.kill",
    );

    // The worker is dead, so the leaf drains and the watcher ends; `Drop` then removes the leaf.
    watcher.join().expect("the drain watcher");
    let child = std::sync::Arc::try_unwrap(child).unwrap_or_else(|_| panic!("the watcher released its handle"));
    drop(child);
    assert!(
        !leaf.exists(),
        "Drop must remove the leaf once it drains: {}",
        leaf.display()
    );
}

/// `accept_or_signalled` must fail once the leaf drains with nothing having connected, not wait
/// forever. The contained `sh` exits at once and leaves no descendant.
///
/// A pump that never broadcasts hangs this test;
/// `containment::cgroup::leaf::leaf_tests::a_changed_batch_notifies_a_listener_that_was_there_before_it` (a unit
/// test of the library) fails it by assertion.
#[cfg(target_os = "linux")]
#[skuld::test]
fn death_watch_linux_cgroup_v2_accept_or_signalled_panics_when_the_leaf_drains_before_anything_connects(
    #[fixture(cgroup)] _group: &Group,
) {
    stderr_log::install();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind control listener");
    let mut cmd = common::command(common::Console::Hidden);
    cmd.executable("/bin/sh").args(["sh", "-c", "exit 0"]);
    cmd.contain();
    let child = cmd.spawn().expect("spawn");
    // The other tests of this group assert the mechanism: without a cgroup the tree would be
    // reported drained for the wrong reason, or `wait_tree` would be unsupported.
    assert_eq!(child.containment(), cosca::Containment::CgroupV2);
    let drained = common::DrainSignal::new();
    let result = std::thread::scope(|scope| {
        scope.spawn(|| drained.watch(|| child.wait_tree()));
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            common::accept_or_signalled(&listener, &drained)
        }))
    });
    let message = common::panic_message(result.expect_err("a drained leaf with no connection must panic"));
    assert!(
        message.starts_with("the leaf drained (") && message.ends_with(") before anything connected"),
        "got: {message:?}"
    );
    child.wait().expect("reap the root");
}

/// The unified-hierarchy path in the contents of a `/proc/<pid>/cgroup` file.
#[cfg(target_os = "linux")]
fn unified_cgroup(proc_cgroup: &str) -> &str {
    proc_cgroup
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .expect("a cgroup v2 `0::` line")
}

/// Closed descriptors among 0, 1 and 2 can neither capture the child's placement write nor
/// hide its placement report.
///
/// A descriptor the supervisor opens takes the lowest free number, and `std` `dup2`s the child's
/// stdio onto 0/1/2 before any `pre_exec` runs. So with slots closed at spawn time:
/// - a `cgroup.procs` fd opened in a gap would be replaced by the child's stdio, and the placement
///   write would land in the user's file and report a placement that never happened;
/// - with two or more closed, a status channel at the lowest free numbers would land on one of them
///   and the child's stdio would close it. The spawn's channel and pidfd are moved above stdio
///   (`above_stdio`), and the clone suspends the parent until the child has placed itself, so the
///   report is read after the placement.
///
/// A `Stdio::from_file` end is a dup numbered 3 or above, so it does not fill a gap first.
///
/// Every case also runs with the clone that gives the pidfd denied by a seccomp filter. Linux needs a
/// pidfd for every child, so the spawn must fail with `Unsupported` and leave no leaf behind.
///
/// Each case runs in a fresh copy of this test binary running only this test
/// (`test_own_process::run`): a closed 0, 1 or 2 is process-wide, so in a binary with other tests
/// running it would hand their next `open` the slot, and with 2 closed a failing assertion's
/// message would go nowhere.
#[cfg(target_os = "linux")]
#[skuld::test]
fn linux_cgroup_v2_closed_stdio_slots_cannot_misplace_or_misreport_the_child(#[fixture(cgroup)] _group: &Group) {
    use common::test_own_process::{child_completion, run, test_filter, test_path};

    let path = test_path!(linux_cgroup_v2_closed_stdio_slots_cannot_misplace_or_misreport_the_child);

    stderr_log::install();
    if let Some(done) = child_completion(path) {
        let slots = std::env::var(CLOSED_SLOTS_ENV).unwrap_or_else(|e| panic!("{CLOSED_SLOTS_ENV}: {e}"));
        let deny_pidfd = std::env::var_os(DENY_PIDFD_ENV).is_some();
        return spawn_with_slots_closed(&done, &parse_closed_slots(&slots), deny_pidfd);
    }
    // "" is the control: the same spawn with every slot open.
    let slot_cases = ["", "0", "1", "2", "1,2", "0,1", "0,2", "0,1,2"];
    let failures: Vec<String> = [false, true]
        .into_iter()
        .flat_map(|deny| slot_cases.map(|slots| (slots, deny)))
        .filter_map(|(slots, deny)| {
            let mut env = vec![(CLOSED_SLOTS_ENV, slots)];
            if deny {
                env.push((DENY_PIDFD_ENV, "1"));
            }
            run(test_filter(path), &env, common::spawn_locked)
                .err()
                .map(|failure| format!("slots [{slots}], pidfd denied: {deny}: {failure}"))
        })
        .collect();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Selects the slots one case of
/// [`linux_cgroup_v2_closed_stdio_slots_cannot_misplace_or_misreport_the_child`] closes:
/// comma-separated, empty for none.
#[cfg(target_os = "linux")]
const CLOSED_SLOTS_ENV: &str = "COSCA_TESTCFG_CLOSED_SLOTS";

/// Set to deny the pidfd's clone in one case of
/// [`linux_cgroup_v2_closed_stdio_slots_cannot_misplace_or_misreport_the_child`].
#[cfg(target_os = "linux")]
const DENY_PIDFD_ENV: &str = "COSCA_TESTCFG_DENY_PIDFD";

/// Make a clone that asks for a pidfd fail with `EPERM` on the calling thread and every process it
/// forks, as a seccomp-filtered container does.
#[cfg(target_os = "linux")]
fn deny_pidfd_clones_on_this_thread() {
    common::seccomp::deny_pidfd_clones_on_this_thread(libc::EPERM);
}

#[cfg(target_os = "linux")]
fn parse_closed_slots(slots: &str) -> Vec<i32> {
    slots
        .split(',')
        .filter(|slot| !slot.is_empty())
        .map(|slot| {
            let slot: i32 = slot.parse().unwrap_or_else(|_| panic!("bad slot {slot:?}"));
            assert!((0..=2).contains(&slot), "slot {slot} is not a std slot");
            slot
        })
        .collect()
}

/// Spawn `cmd` with `slots` closed in this process across the spawn, and restore them.
#[cfg(target_os = "linux")]
fn spawn_with_std_slots_closed(
    _own_process: &common::test_own_process::Completion,
    cmd: &mut cosca::Command,
    slots: &[i32],
) -> Result<cosca::Child, cosca::error::Error> {
    // Everything this process needs open is opened already, so nothing fills the gaps but the
    // spawn. Every slot is saved above 2 before any is closed: a plain `dup` would take a gap.
    // SAFETY: each slot is one of this process's own std descriptors; it is closed only across
    // the spawn and restored from its saved copy before anything else runs.
    let saved: Vec<(i32, i32)> = slots
        .iter()
        .map(|&slot| {
            // SAFETY: `slot` is one of this process's std descriptors, open until restored below.
            let saved = rustix::io::fcntl_dupfd_cloexec(unsafe { rustix::fd::BorrowedFd::borrow_raw(slot) }, 3)
                .unwrap_or_else(|e| panic!("dup({slot}): {e}"));
            (slot, std::os::fd::IntoRawFd::into_raw_fd(saved))
        })
        .collect();
    for &(slot, _) in &saved {
        // SAFETY: as above.
        assert_eq!(unsafe { libc::close(slot) }, 0, "close({slot})");
    }
    // One CPU for parent and child makes it likely that `spawn` returns before the child has
    // reported — the case a report read at `spawn`'s return would get wrong. It orders nothing:
    // the verdict below compares cosca's answer with where the child really is, and holds
    // whichever side runs first.
    let spawned = on_one_cpu(|| cmd.spawn());
    for &(slot, saved) in &saved {
        // SAFETY: `saved` is this process's own open descriptor, duplicated above.
        unsafe {
            assert_eq!(libc::dup2(saved, slot), slot, "restore fd {slot}");
            libc::close(saved);
        }
    }
    spawned
}

/// One case of [`linux_cgroup_v2_closed_stdio_slots_cannot_misplace_or_misreport_the_child`]:
/// spawn a contained `sh` with `slots` closed in this process and each wired to a file in the
/// child, then check what cosca reports against where the child really is.
#[cfg(target_os = "linux")]
fn spawn_with_slots_closed(done: &common::test_own_process::Completion, slots: &[i32], deny_pidfd: bool) {
    use std::io::{BufRead, Seek};

    const CONTENTS: &[u8] = b"untouched\n";

    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind control listener");
    let addr = listener.local_addr().unwrap().to_string();
    let own = std::fs::read_to_string("/proc/self/cgroup").expect("read /proc/self/cgroup");
    let own = unified_cgroup(&own).to_string();
    let mut file = tempfile::tempfile().expect("tempfile");
    file.write_all(CONTENTS).expect("fill the file");
    file.rewind().expect("rewind the file");

    let mut cmd = common::command(common::Console::Hidden);
    cmd.env(common::ACK_ENV, "1");
    // The root stays alive in `wait` for as long as the worker does.
    cmd.executable("/bin/sh")
        .args(["sh", "-c", r#""$0" control-echo-pid "$1" G & wait"#, testbin(), &addr]);
    for &slot in slots {
        cmd.fd(slot, Stdio::from_file(file.try_clone().expect("clone the file")))
            .expect("wire the slot to the file");
    }
    cmd.contain();

    // The spawn runs on a thread of its own: a seccomp filter is per thread, so this one keeps
    // the clone it needs to start the helpers below.
    let spawned = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                if deny_pidfd {
                    deny_pidfd_clones_on_this_thread();
                }
                spawn_with_std_slots_closed(done, &mut cmd, slots)
            })
            .join()
            .expect("the spawning thread")
    });
    if deny_pidfd {
        match spawned.expect_err("a spawn without a pidfd must fail") {
            cosca::error::Error::Unsupported { op, .. } => assert_eq!(op, "spawn"),
            other => panic!("slots {slots:?}: expected Unsupported, got {other:?}"),
        }
        let own_dir = std::path::Path::new("/sys/fs/cgroup").join(own.trim_start_matches('/'));
        let prefix = format!("cosca-{}-", std::process::id());
        let left: Vec<String> = std::fs::read_dir(&own_dir)
            .expect("list this process's cgroup")
            .map(|entry| entry.expect("entry").file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(&prefix))
            .collect();
        assert!(
            left.is_empty(),
            "slots {slots:?}: {left:?} left behind by the failed spawn"
        );
        return;
    }
    let mut child = spawned.expect("spawn");
    let containment = child.containment();
    // Printed once 0, 1 and 2 are back, for a caller counting outcomes across runs.
    println!("closed-slots outcome: {containment:?}");

    let worker = common::accept_or_die(&listener, &mut child);
    let mut worker = std::io::BufReader::new(worker);
    let mut hello = String::new();
    worker.read_line(&mut hello).expect("read the worker's hello");
    let worker_pid: u32 = hello
        .trim()
        .strip_prefix('G')
        .and_then(|pid| pid.parse().ok())
        .unwrap_or_else(|| panic!("expected the worker's tagged pid, got {hello:?}"));

    // The worker is `sh`'s own fork, made after `sh` exec'd, so the root's placement — whichever
    // way it went — is settled. The root is alive in `wait`, so its cgroup is readable.
    let root_cgroup = std::fs::read_to_string(format!("/proc/{}/cgroup", child.pid())).expect("root cgroup");
    let root_cgroup = unified_cgroup(&root_cgroup).to_string();
    let leaf_prefix = format!("{own}/cosca-{}-", std::process::id());
    // A leaf is `cosca-<pid>-<seq>-<random>`.
    let in_leaf = root_cgroup
        .strip_prefix(&leaf_prefix)
        .and_then(|rest| rest.split_once('-'))
        .is_some_and(|(seq, random)| {
            !seq.is_empty()
                && seq.bytes().all(|b| b.is_ascii_digit())
                && random.len() == 16
                && random.bytes().all(|b| b.is_ascii_hexdigit())
        });
    let expected = (cosca::Containment::CgroupV2, true);
    assert_eq!(
        (containment, in_leaf),
        expected,
        "slots {slots:?}, pidfd denied: {deny_pidfd}: cosca reports {containment:?}, and the \
         child is in {root_cgroup} (its leaf would be {leaf_prefix}<seq>-<random>)"
    );
    let worker_cgroup = std::fs::read_to_string(format!("/proc/{worker_pid}/cgroup")).expect("worker cgroup");
    assert_eq!(
        unified_cgroup(&worker_cgroup),
        root_cgroup,
        "the worker is in the root's cgroup"
    );

    let mut written = Vec::new();
    file.rewind().expect("rewind the file");
    file.read_to_end(&mut written).expect("read the file back");
    assert_eq!(
        String::from_utf8_lossy(&written),
        String::from_utf8_lossy(CONTENTS),
        "slots {slots:?}: the placement write landed in the child's stdio file"
    );

    // Proof of life before the kill: a round trip only a live worker completes.
    worker.get_mut().write_all(b"x").expect("write to the worker");
    let mut echo = [0u8; 1];
    worker.read_exact(&mut echo).expect("the worker echoes while alive");
    assert_eq!(&echo, b"x");

    child.kill_tree().expect("kill_tree");
    // The root waits for the worker, so a kill that did not come leaves both alive and the reap
    // below unbounded: prove the worker dead first.
    common::assert_dead(worker.get_mut(), "the worker after cgroup.kill");
    child.wait().expect("reap the root");

    // The leaf is removed with the child: nothing is left behind once its members have exited.
    let own_dir = std::path::Path::new("/sys/fs/cgroup").join(own.trim_start_matches('/'));
    if in_leaf {
        common::cgroup::wait_drained(&own_dir.join(root_cgroup.rsplit('/').next().expect("a leaf name")));
    }
    drop(child);
    let prefix = format!("cosca-{}-", std::process::id());
    let left: Vec<String> = std::fs::read_dir(&own_dir)
        .expect("list this process's cgroup")
        .map(|entry| entry.expect("entry").file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with(&prefix))
        .collect();
    assert!(left.is_empty(), "slots {slots:?}: {left:?} left behind");
}

/// Once a spawn has returned, the supervisor holds no descriptor for the child's leaf
/// `cgroup.procs`: it is needed only for the child's own placement write, and one held per
/// live child would spend the supervisor's fd limit on children it no longer needs it for.
#[cfg(target_os = "linux")]
#[skuld::test]
fn linux_cgroup_v2_a_live_child_holds_no_cgroup_procs_fd_in_the_supervisor(#[fixture(cgroup)] _group: &Group) {
    stderr_log::install();
    let (child, mut gc_stream) = spawn_contained_tree(|cmd| _ = cmd.contain());
    assert_eq!(child.containment(), cosca::Containment::CgroupV2);

    // The root is alive (it holds its control socket), so its cgroup is readable.
    let cgroup = std::fs::read_to_string(format!("/proc/{}/cgroup", child.pid())).expect("root cgroup");
    let procs = format!("{}/cgroup.procs", unified_cgroup(&cgroup));
    let held: Vec<String> = std::fs::read_dir("/proc/self/fd")
        .expect("list this process's fds")
        .filter_map(|entry| std::fs::read_link(entry.ok()?.path()).ok())
        .map(|target| target.to_string_lossy().into_owned())
        .filter(|target| target.ends_with(&procs))
        .collect();
    assert!(held.is_empty(), "the supervisor still holds {held:?}");

    child.kill_tree().expect("kill_tree");
    let _ = child.wait();
    common::assert_dead(&mut gc_stream, "the grandchild after kill_tree");
}

// The process-global-state guards =====

#[cfg(unix)]
#[skuld::test]
fn restore_rlimit_nofile_lowers_the_soft_limit_and_drop_restores_it() {
    let Some(done) = common::test_own_process::own_process(
        common::test_own_process::test_path!(restore_rlimit_nofile_lowers_the_soft_limit_and_drop_restores_it),
        common::spawn_locked,
    ) else {
        return;
    };
    fn soft() -> libc::rlim_t {
        // SAFETY: getrlimit with a valid out-parameter.
        let mut limit: libc::rlimit = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) }, 0);
        limit.rlim_cur
    }
    let before = soft();
    assert!(before > 100, "the runner's soft limit {before} leaves nothing to lower");
    let guard = common::RestoreRlimitNofile::lower_to(&done, 100);
    assert_eq!(soft(), 100, "lower_to must lower the soft limit");
    drop(guard);
    assert_eq!(soft(), before, "drop must restore it");
}

#[path = "../src/test_harness.rs"]
mod test_harness;

fn main() {
    test_harness::run_suite()
}
