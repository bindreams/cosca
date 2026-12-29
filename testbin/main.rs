//! Test-only helper spawned by the crate's integration tests. std-only, with
//! exceptions that use the `cosca` crate: the `report-nested-kill-tree` mode, to exercise
//! the real nested-member `kill_tree` path, the `nested-chain*` modes, to exercise the marker below a
//! nested spawn, `spawn-dump-env-block` and `spawn-with-null-std`, to see what a Windows child is handed,
//! the frozen-spawn modes of `frozen.rs`, and the measurement modes (`handles-probe`, `std-loads`,
//! `std-loads-dup`). Behavior is selected by [`TESTBIN_MODE_ENV`] when set, else by argv[1]; the variable
//! keeps the mode when a test shifts argv (`dump-argv`).

#[cfg(target_os = "macos")]
use std::io::BufRead;
use std::io::{Read, Write};
use std::process::exit;

/// Quiet-on-broken-pipe output; declared first so its macros reach every module below.
#[macro_use]
#[path = "quiet_io.rs"]
mod quiet_io;

/// The accept handshake (see the module doc). On Windows `accept` below includes it, so it is
/// declared once, there.
#[cfg(not(windows))]
#[path = "ack.rs"]
mod ack;
#[cfg(windows)]
use accept::ack;

/// The env vars this binary reads that tests set, shared with `tests/common`.
#[path = "env_names.rs"]
mod env_names;
#[cfg(unix)]
use env_names::DROP_TO_ENV;
use env_names::{GC_PID_ADDR_ENV, TESTBIN_MODE_ENV};

/// The `report-console-identity` mode, shared verbatim with the GUI-subsystem fixture.
#[cfg(windows)]
#[path = "console_identity.rs"]
mod console_identity;

/// Read by `console_identity`.
#[cfg(windows)]
#[path = "ctrl_c_ignored.rs"]
mod ctrl_c_ignored;

/// The death-watched accept shared with `tests/`: a plain `accept()` on a child's ack socket would
/// hang forever if that child died before connecting.
#[cfg(windows)]
#[allow(
    dead_code,
    unused_imports,
    reason = "shared with tests/, which uses the parts this binary does not"
)]
#[path = "../tests/common/accept.rs"]
mod accept;

/// The kernel handle snapshot shared with `tests/`.
#[cfg(windows)]
#[path = "../tests/common/handle_snapshot.rs"]
mod handle_snapshot;

#[cfg(target_os = "linux")]
#[path = "hold_file.rs"]
mod hold_file;

#[cfg(unix)]
#[path = "shim_hooks.rs"]
mod shim_hooks;

#[cfg(windows)]
#[path = "proxy_fixture.rs"]
mod proxy_fixture;

#[cfg(unix)]
#[path = "setuid_stdin_block.rs"]
mod setuid_stdin_block;

/// The `report-breakaway` mode: job-object shapes and the three spawn vehicles.
#[cfg(windows)]
#[path = "breakaway.rs"]
mod breakaway;

/// The `spawn-console-child` mode: a child run with `new_console()`, or without.
#[cfg(windows)]
#[path = "new_console.rs"]
mod new_console;

/// The frozen-spawn helper modes (`spawn-frozen-report`, `spawn-frozen-report-async`, `spawn-breakaway-report`, `spawn-breakaway-child`,
/// `spawn-measured-child`, `spawn-report-pid` and `report-pid`).
#[cfg(windows)]
#[path = "frozen.rs"]
mod frozen;

#[path = "mode_command.rs"]
mod mode_command;

#[path = "nested_chain.rs"]
mod nested_chain;

#[cfg(windows)]
#[path = "env_block.rs"]
mod env_block;

#[cfg(windows)]
#[path = "handles.rs"]
mod handles;

#[cfg(windows)]
#[path = "consent_spawn.rs"]
mod consent_spawn;

#[cfg(windows)]
#[path = "full_path.rs"]
mod full_path;

#[cfg(windows)]
#[path = "long_image.rs"]
mod long_image;

#[cfg(windows)]
#[allow(dead_code, reason = "shared with cosca_testbin_cwd, which uses other parts")]
#[path = "measure.rs"]
mod measure;

#[cfg(windows)]
#[path = "std_loads.rs"]
mod std_loads;

#[cfg(windows)]
#[path = "null_std.rs"]
mod null_std;

/// The byte stream the `close-std` mode writes, shared with the tests that compare it.
#[path = "../src/test_pattern.rs"]
mod test_pattern;

/// `tests/elevation_pkexec_version.rs`'s fake pkexec: this binary, copied to `real/pkexec-impl`.
/// Appends one line to `../pkexec.log` (next to `real/`): `argv[0]`, the file running (so the
/// test sees which inode was exec'd), the arguments, and, for a launch, whether its program
/// exists (`F_OK`, all pkexec checks of an absolute program), whether this caller could run it
/// (`X_OK`), and the directory it runs in; then it execs the program, as pkexec does, but elevates
/// nothing. `--version` prints `real/version`.
#[cfg(target_os = "linux")]
fn fake_pkexec(args: &[String]) {
    let exe = std::fs::read_link("/proc/self/exe").expect("/proc/self/exe");
    let real_dir = exe.parent().expect("real/");
    let mut line = format!("argv0={} exe={} args={}", args[0], exe.display(), args[1..].join(" "));
    if args.get(1).map(String::as_str) == Some("--version") {
        out!(
            "{}",
            std::fs::read_to_string(real_dir.join("version")).expect("real/version")
        );
    } else {
        let program = std::ffi::CString::new(args.last().expect("a program").as_str()).expect("no NUL");
        // SAFETY: a valid NUL-terminated path; read-only permission queries.
        let (f_ok, x_ok) = unsafe {
            (
                libc::access(program.as_ptr(), libc::F_OK) == 0,
                libc::access(program.as_ptr(), libc::X_OK) == 0,
            )
        };
        let cwd = std::fs::read_link("/proc/self/cwd").expect("/proc/self/cwd");
        line.push_str(&format!(" f_ok={f_ok} x_ok={x_ok} cwd={}", cwd.display()));
    }
    let log = real_dir.parent().expect("the temp root").join("pkexec.log");
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(&log)
        .expect("open the log");
    writeln!(f, "{line}").expect("append to the log");
    if args.get(1).map(String::as_str) != Some("--version") {
        let program = args.last().expect("a program");
        let refused = std::os::unix::process::CommandExt::exec(&mut std::process::Command::new(program));
        panic!("exec {program}: {refused}");
    }
}

/// If root, become the `uid:gid` the test names in [`DROP_TO_ENV`]: one the test checked this
/// user namespace maps. `setgroups` is skipped where the namespace denies it
/// (`/proc/self/setgroups` reads `deny`), leaving the supplementary groups root had. Runs
/// single-threaded, before anything else in the mode.
#[cfg(unix)]
fn drop_root() {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let target = std::env::var(DROP_TO_ENV).unwrap_or_else(|_| panic!("a root testbin needs {DROP_TO_ENV}=uid:gid"));
    let (uid, gid) = target
        .split_once(':')
        .unwrap_or_else(|| panic!("{DROP_TO_ENV} is uid:gid"));
    let uid: libc::uid_t = uid.parse().expect("uid");
    let gid: libc::gid_t = gid.parse().expect("gid");
    let setgroups_denied = std::fs::read_to_string("/proc/self/setgroups").is_ok_and(|s| s.trim() == "deny");
    // SAFETY: plain credential syscalls on this single-threaded process; each result is checked.
    unsafe {
        if !setgroups_denied {
            assert_eq!(
                libc::setgroups(0, std::ptr::null()),
                0,
                "setgroups: {}",
                std::io::Error::last_os_error()
            );
        }
        assert_eq!(
            libc::setgid(gid),
            0,
            "setgid({gid}): {}",
            std::io::Error::last_os_error()
        );
        assert_eq!(
            libc::setuid(uid),
            0,
            "setuid({uid}): {}",
            std::io::Error::last_os_error()
        );
        assert_ne!(libc::geteuid(), 0, "still root after setuid");
    }
}

/// Borrow a std stream's raw descriptor as an UNBUFFERED `File`. `ManuallyDrop` keeps the
/// real descriptor open (a plain `File` drop would close it — double-close on exit).
/// Callers must pass one of this process's std descriptors, which live for the whole run.
#[cfg(unix)]
fn borrow_std_file(fd: std::os::fd::RawFd) -> std::mem::ManuallyDrop<std::fs::File> {
    use std::os::fd::FromRawFd;
    // SAFETY: the fd is live per the contract above; ManuallyDrop prevents the close.
    std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(fd) })
}
#[cfg(windows)]
fn borrow_std_file(handle: std::os::windows::io::RawHandle) -> std::mem::ManuallyDrop<std::fs::File> {
    use std::os::windows::io::FromRawHandle;
    // SAFETY: the handle is live per the contract above; ManuallyDrop prevents the close.
    std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_handle(handle) })
}

/// Closes this process's own standard stream `which` (`stdin` or `stdout`), which is not used again.
fn close_std(which: &str) {
    #[cfg(unix)]
    {
        use std::os::fd::{FromRawFd, OwnedFd};
        let fd = match which {
            "stdin" => 0,
            "stdout" => 1,
            other => panic!("close_std: not stdin or stdout: {other}"),
        };
        // SAFETY: the descriptor is open, and nothing here uses it after the drop closes it.
        drop(unsafe { OwnedFd::from_raw_fd(fd) });
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
        let handle = match which {
            "stdin" => std::io::stdin().as_raw_handle(),
            "stdout" => std::io::stdout().as_raw_handle(),
            other => panic!("close_std: not stdin or stdout: {other}"),
        };
        // SAFETY: the handle is open, and nothing here uses it after the drop closes it.
        drop(unsafe { OwnedHandle::from_raw_handle(handle) });
    }
}

/// Wrap CRT fd `fd` as a `File` for the `read-fd`/`write-fd` relay modes. Callers must
/// `std::mem::forget` the result after use so the drop does not close a descriptor this
/// process still owns (double-close on exit). On Windows the CRT fd is translated to its OS
/// handle via `get_osfhandle`; on unix the fd is used directly.
#[cfg(windows)]
fn file_from_fd(fd: i32) -> std::fs::File {
    use std::os::windows::io::{FromRawHandle, RawHandle};
    // SAFETY: get_osfhandle only reads the CRT fd table; it has no preconditions.
    let h = unsafe { libc::get_osfhandle(fd) };
    assert!(h != -1, "fd {fd} not wired into the CRT fd table");
    // SAFETY: `h` is a live OS handle for this open fd; the caller forgets the File so the
    // handle is not closed out from under the fd.
    unsafe { std::fs::File::from_raw_handle(h as RawHandle) }
}
#[cfg(unix)]
fn file_from_fd(fd: i32) -> std::fs::File {
    use std::os::fd::{FromRawFd, RawFd};
    // SAFETY: `fd` is an open descriptor passed in by the test; the caller forgets the File so
    // the descriptor is not closed out from under the fd.
    unsafe { std::fs::File::from_raw_fd(fd as RawFd) }
}

/// `set_current_dir`s THIS process — never a spawned child — to `dir`. The one legitimate call
/// site `clippy.toml`'s `disallowed-methods` exempts here: `cosca_testbin` is a freshly spawned,
/// single-purpose PROCESS per invocation, never the shared multithreaded `cargo test` binary, so
/// mutating its own cwd races nothing. Both `report-bare-argv0-cwd-spawn*` arms route through
/// this one function so the `#[expect]` lives in exactly one place.
#[cfg(windows)]
#[expect(
    clippy::disallowed_methods,
    reason = "testbin is a dedicated single-purpose process per invocation; mutating its own cwd races no concurrent test — see this function's doc"
)]
fn chdir_this_process(dir: impl AsRef<std::path::Path>) {
    std::env::set_current_dir(dir).expect("chdir to the decoy directory");
}

/// Shared body of `control-echo-pid` and the grandchild arm of `spawn-orphan-escapee`'s
/// relay: publish `<tag><pid>\n`, then echo each byte received. `Ok(0)`/`Interrupted` are the
/// only expected outcomes besides a live echo; anything else is a genuine test-harness bug.
fn run_control_echo_pid(addr: &str, tag: &str) -> ! {
    let mut sock = crate::ack::connect_control(addr).unwrap();
    writeln!(sock, "{tag}{}", std::process::id()).unwrap();
    sock.flush().unwrap();
    let mut b = [0u8; 1];
    loop {
        match sock.read(&mut b) {
            Ok(0) => std::process::exit(released_exit_code()), // the test dropped the socket
            Ok(_) => sock.write_all(&b).unwrap(),
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => panic!("control socket read failed: {e}"),
        }
    }
}

#[path = "echo_held.rs"]
mod echo_held;
use echo_held::{ECHO_HELD_ENV, RELEASED_EXIT_ENV};

/// The exit code of a member the test released: `0`, or [`RELEASED_EXIT_ENV`] when set.
fn released_exit_code() -> i32 {
    std::env::var(RELEASED_EXIT_ENV).map_or(0, |v| v.parse().expect("an integer exit code"))
}

/// Block on `sock` until the test closes it, or writes a byte. With [`ECHO_HELD_ENV`] set the member
/// echoes every byte and leaves only when the test closes the socket, so a test that releases the
/// tree can tell a member that was killed (no echo) from one that is merely alive.
fn hold(sock: &mut std::net::TcpStream) {
    let echo = std::env::var_os(ECHO_HELD_ENV).is_some();
    let mut b = [0u8; 1];
    loop {
        match sock.read(&mut b) {
            Ok(0) => break,
            Ok(_) if !echo => break,
            Ok(_) => sock.write_all(&b).unwrap(),
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => panic!("control socket read failed: {e}"),
        }
    }
}

/// Spawn `exe args` as a grandchild and, when the harness asked for it via [`GC_PID_ADDR_ENV`],
/// report its pid there as one `<pid>\n` line on a throwaway connection, then wait for the
/// harness's release (the second ack) before returning. The harness resolves the grandchild's
/// identity while this root is held here, alive and still its parent, so the pid names the
/// grandchild for certain. It then watches that identity alongside this root's, so a grandchild
/// that dies before it connects fails the harness instead of leaving it waiting on a live root
/// forever. Unset, nothing is reported and other consumers of the `spawn-grandchild*` modes see no
/// extra connection.
///
/// The report connection is made before the grandchild exists, so a reporter that cannot connect
/// dies without leaving one behind. A report that fails after the spawn kills and reaps the
/// grandchild before panicking, for the same reason.
///
/// Returns the `Child` wrapped, which the caller must keep alive: on Windows dropping it closes the handle
/// that keeps the grandchild's pid from being reissued, and on Unix the grandchild stays an
/// unreaped zombie (its pid stable) because nothing here ever waits on it.
fn spawn_reported_grandchild(exe: &std::path::Path, args: &[&str]) -> KeptGrandchild {
    // `connect_control` waits for the first ack: the harness has accepted this connection.
    let report =
        std::env::var_os(GC_PID_ADDR_ENV).map(|addr| crate::ack::connect_control(addr.to_str().unwrap()).unwrap());
    #[allow(
        clippy::disallowed_methods,
        reason = "no other thread of this process forks: this mode starts none, and the crate's helper threads only wait"
    )]
    let mut gc = std::process::Command::new(exe).args(args).spawn().unwrap();
    if let Some(mut sock) = report {
        let reported = writeln!(sock, "{}", gc.id())
            .and_then(|()| sock.flush())
            // The second ack: the grandchild's identity is captured.
            .and_then(|()| crate::ack::try_wait_for_ack(&mut sock));
        if let Err(e) = reported {
            let killed = gc.kill();
            let waited = gc.wait();
            panic!(
                "reporting the grandchild's pid failed: {e}; killed the grandchild: {killed:?}, then waited for it: {waited:?}"
            );
        }
    }
    KeptGrandchild(gc)
}

/// Holds a grandchild's `Child` for the rest of the arm (see [`spawn_reported_grandchild`]); never
/// waited on, on purpose.
#[allow(
    dead_code,
    reason = "the field is only held, never read: keeping the `Child` alive keeps its pid from being reissued"
)]
struct KeptGrandchild(std::process::Child);

fn main() {
    // The elevation shim, when this process was started as one; its test seams come from the environment.
    #[cfg(unix)]
    shim_hooks::init();
    // Before `init_helpers()`, so a copy named for the fixture never plays the real proxy.
    #[cfg(windows)]
    proxy_fixture::run_if_named();
    // The console-event proxy, which a test may start as a copy of this binary.
    #[cfg(windows)]
    cosca::init_helpers();
    let args: Vec<String> = std::env::args().collect();
    #[cfg(target_os = "linux")]
    if std::fs::read_link("/proc/self/exe").is_ok_and(|exe| exe.file_name() == Some("pkexec-impl".as_ref())) {
        fake_pkexec(&args);
        return;
    }
    let mode_var = std::env::var_os(TESTBIN_MODE_ENV).map(|v| {
        v.into_string()
            .unwrap_or_else(|v| panic!("{TESTBIN_MODE_ENV} is not Unicode: {v:?}"))
    });
    let mode = mode_var
        .as_deref()
        .unwrap_or_else(|| args.get(1).map(String::as_str).unwrap_or(""));
    match mode {
        // Every argument, argv[0] included: `argc=`, then `arg<i>=` lines.
        "dump-argv" => {
            let argv: Vec<String> = std::env::args_os().map(|a| a.to_string_lossy().into_owned()).collect();
            println!("argc={}", argv.len());
            for (i, arg) in argv.iter().enumerate() {
                println!("arg{i}={arg}");
            }
        }
        // `std-spawn-bare <name> <plain|pre_exec>`: runs `<name>` as a bare name through std with this
        // process's `PATH`, which std keeps to its `posix_spawnp` route where it has one, and prints
        // `ok,<status>` or `err=<errno>,<kind>`. `pre_exec` forces the fork route.
        #[cfg(unix)]
        "std-spawn-bare" => {
            use std::os::unix::process::CommandExt;
            let mut cmd = std::process::Command::new(&args[2]);
            if args[3] == "pre_exec" {
                // SAFETY: the closure does nothing, so it is async-signal-safe.
                unsafe { cmd.pre_exec(|| Ok(())) };
            }
            #[allow(
                clippy::disallowed_methods,
                reason = "no other thread of this process forks: this mode starts none"
            )]
            let status = cmd.status();
            match status {
                Ok(status) => println!("ok,{status}"),
                Err(e) => println!("err={},{:?}", e.raw_os_error().unwrap_or(-1), e.kind()),
            }
        }
        "argv0" => {
            // Print this process's argv[0] so callers can verify it.
            let argv0 = std::env::args().next().unwrap_or_default();
            outln!("{argv0}");
        }
        "argv0-report" => {
            // Report argv[0] and the resolved image path on separate lines, so the spawn
            // tests can prove argv[0] is independent of the executable that actually ran.
            let argv0 = std::env::args().next().unwrap_or_default();
            let image = std::env::current_exe().expect("current_exe");
            outln!("argv0={argv0}");
            outln!("image={}", image.display());
        }
        "read-fd" => {
            // Copy the given CRT fd to stdout (proves an inherited fd reached the child).
            let fd: i32 = args[2].parse().unwrap();
            let mut f = file_from_fd(fd);
            quiet_io::copy(
                &mut f,
                &mut std::io::stdout().lock(),
                "read-fd: read the fd",
                "read-fd: write stdout",
            );
            std::mem::forget(f); // keep the inherited fd open; do not close on exit
        }
        "write-fd" => {
            // Write the given text straight to the given CRT fd (proves the child can drive an
            // inherited fd back to the parent).
            let fd: i32 = args[2].parse().unwrap();
            let mut f = file_from_fd(fd);
            f.write_all(args[3].as_bytes()).unwrap();
            f.flush().unwrap();
            std::mem::forget(f); // keep the inherited fd open; do not close on exit
        }
        #[cfg(windows)]
        "write-handle" => {
            // Write one byte to the handle whose hex value is `args[2]`. The test reads the other
            // end of that pipe: a byte arrives only if the child inherited that exact handle.
            use std::os::windows::io::FromRawHandle;
            let value = usize::from_str_radix(&args[2], 16).expect("a hex handle value");
            // SAFETY: the value names a handle of the parent's, or nothing or an unrelated handle
            // here, in which case the write fails or goes elsewhere. It is not closed: the process
            // exits next.
            let mut f = std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_handle(value as *mut _) });
            if let Err(e) = f.write_all(b"X").and_then(|()| f.flush()) {
                eprintln!("write-handle {}: {e}", args[2]);
                exit(1);
            }
        }
        "isatty-fd" => {
            // Report whether the given CRT fd is a character device (console) vs a pipe/file, so
            // the spawn tests can classify inherited stdio.
            let fd: i32 = args[2].parse().unwrap();
            // SAFETY: isatty only queries the fd; it has no preconditions.
            let tty = unsafe { libc::isatty(fd) };
            outln!("isatty={tty}");
        }
        "echo-argv" => {
            for a in &args[2..] {
                outln!("{a}");
            }
        }
        "env" => {
            for name in &args[2..] {
                let val = std::env::var(name).unwrap_or_default();
                outln!("{name}={val}");
            }
        }
        "cwd" => outln!("{}", std::env::current_dir().unwrap().display()),
        // Opens the relative `cosca-marker` (a file in the directory the parent meant as cwd): proves
        // the cwd, which a printed path does not.
        "cwd-marker" => {
            match std::env::current_dir() {
                Ok(p) => outln!("cwd={}", p.display()),
                Err(e) => outln!("cwd-error={e}"),
            }
            match std::fs::File::open("cosca-marker") {
                Ok(_) => outln!("marker=ok"),
                Err(e) => outln!("marker=err={}", e.raw_os_error().unwrap_or(-1)),
            }
        }
        "emit" => {
            let n_out: usize = args[2].parse().unwrap();
            let n_err: usize = args[3].parse().unwrap();
            // Each stream is independent: a closed stdout must not skip the stderr bytes. `put`
            // flushes, which these bytes need: with no trailing newline the line-buffered Stdout
            // would otherwise hold them until process exit.
            quiet_io::put_stdout(&vec![b'o'; n_out], "emit: write stdout");
            quiet_io::put(&mut std::io::stderr().lock(), &vec![b'e'; n_err], "emit: write stderr");
        }
        "tee-both" => {
            // Copy stdin to BOTH stdout and stderr in a loop, so a parent that
            // does not pump concurrently will deadlock once a pipe buffer fills.
            // Each stream is independent: one whose reader hung up is dropped, the other keeps
            // its copy, and stdin is drained until EOF or until both are gone.
            let mut stdin = std::io::stdin().lock();
            let mut stdout = std::io::stdout().lock();
            let mut stderr = std::io::stderr().lock();
            let (mut stdout_open, mut stderr_open) = (true, true);
            let mut buf = [0u8; 8192];
            while stdout_open || stderr_open {
                let n = stdin
                    .read(&mut buf)
                    .unwrap_or_else(|e| panic!("tee-both: read stdin: {e}"));
                if n == 0 {
                    break;
                }
                stdout_open = stdout_open && quiet_io::put(&mut stdout, &buf[..n], "tee-both: write stdout");
                stderr_open = stderr_open && quiet_io::put(&mut stderr, &buf[..n], "tee-both: write stderr");
            }
        }
        "stdin-split-echo" => {
            // Prove the In-direction merge dup: fd 0 and fd 2 are dups of ONE pipe, so
            // reading EXACTLY n bytes from fd 0 and then fd 2 to EOF splits a single
            // ordered stream. "<head>|<tail>" on stdout is only produced if fd 2 is a
            // LIVE dup. fd 0 must be read UNBUFFERED — std::io::stdin()'s BufReader
            // would over-read into its buffer, stealing the bytes destined for fd 2.
            let n: usize = args[2].parse().unwrap();
            #[cfg(unix)]
            let (mut fd0, mut fd2) = (borrow_std_file(0), borrow_std_file(2));
            #[cfg(windows)]
            let (mut fd0, mut fd2) = {
                use std::os::windows::io::AsRawHandle;
                (
                    borrow_std_file(std::io::stdin().as_raw_handle()),
                    borrow_std_file(std::io::stderr().as_raw_handle()),
                )
            };
            let mut head = vec![0u8; n];
            fd0.read_exact(&mut head).expect("stdin-split-echo: read fd 0");
            let mut tail = Vec::new();
            fd2.read_to_end(&mut tail).expect("stdin-split-echo: read fd 2");
            let mut out = head;
            out.push(b'|');
            out.extend_from_slice(&tail);
            quiet_io::put_stdout(&out, "stdin-split-echo: write stdout");
        }
        "emit-raw" => {
            // Write raw bytes (as hex pairs) to stdout; used to test invalid-UTF-8 handling.
            // Each arg after "emit-raw" is a 2-hex-digit byte value.
            let bytes: Vec<u8> = args[2..]
                .iter()
                .map(|hex| u8::from_str_radix(hex, 16).unwrap())
                .collect();
            quiet_io::put_stdout(&bytes, "emit-raw: write stdout");
        }
        "close-std" => {
            // `close-std <stdin|stdout> <n>`: closes that standard stream of its own, then writes
            // `n` bytes of the test pattern to stdout (stdin closed) or to stderr (stdout closed).
            let closed = args[2].as_str();
            let n: usize = args[3].parse().unwrap();
            close_std(closed);
            let pattern = test_pattern::pattern_bytes(n);
            match closed {
                "stdin" => quiet_io::put_stdout(&pattern, "close-std: write stdout"),
                "stdout" => quiet_io::put(&mut std::io::stderr().lock(), &pattern, "close-std: write stderr"),
                other => panic!("close-std: not stdin or stdout: {other}"),
            };
        }
        "print-then-leave-grandchild" => {
            // Prints a line, starts a grandchild that shares stdout and stderr and prints a second
            // line only once its stdin reaches EOF, then exits with the write end of that stdin
            // still open: the EOF comes with this process's exit, so the second line follows it.
            quiet_io::put_stdout(b"early\n", "print-then-leave-grandchild: write stdout");
            let exe = std::env::current_exe().unwrap();
            let mut cmd = std::process::Command::new(exe);
            cmd.arg("print-after-stdin-eof").stdin(std::process::Stdio::piped());
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                // Without it the grandchild opens a console window of its own.
                const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                cmd.creation_flags(CREATE_NO_WINDOW);
            }
            #[allow(
                clippy::disallowed_methods,
                reason = "no other thread of this process forks: this mode starts none"
            )]
            let grandchild = cmd.spawn().unwrap();
            // Dropping it would close the grandchild's stdin now.
            std::mem::forget(grandchild);
        }
        #[cfg(windows)]
        "print-grandchild-pid" => {
            // Starts a grandchild that shares stdin, stdout and stderr and prints a line only once
            // stdin reaches EOF, prints the grandchild's pid, and waits for it.
            use std::os::windows::process::CommandExt;
            // Without it the grandchild opens a console window of its own.
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            let exe = std::env::current_exe().unwrap();
            let mut cmd = std::process::Command::new(exe);
            cmd.arg("print-after-stdin-eof").creation_flags(CREATE_NO_WINDOW);
            #[allow(
                clippy::disallowed_methods,
                reason = "no other thread of this process forks: this mode starts none"
            )]
            let mut grandchild = cmd.spawn().unwrap();
            let line = format!("{}\n", grandchild.id());
            quiet_io::put_stdout(line.as_bytes(), "print-grandchild-pid: write stdout");
            grandchild.wait().unwrap();
        }
        "print-after-stdin-eof" => {
            // The grandchild of `print-then-leave-grandchild` and of `print-grandchild-pid`.
            let mut buf = [0u8; 64];
            let mut stdin = std::io::stdin().lock();
            while stdin.read(&mut buf).unwrap() > 0 {}
            quiet_io::put_stdout(b"late\n", "print-after-stdin-eof: write stdout");
        }
        "exit" => {
            let code: i32 = args[2].parse().unwrap();
            exit(code);
        }
        "control-block" => {
            // Connect to the test's control listener, send a 1-byte tag, then
            // block holding the socket open. On our death the OS closes it,
            // EOF-ing the test's read — a real exit event, never a timer.
            let addr = &args[2];
            let tag = args.get(3).map(String::as_str).unwrap_or("?");
            let mut sock = crate::ack::connect_control(addr).unwrap();
            sock.write_all(tag.as_bytes()).unwrap();
            sock.flush().unwrap();
            hold(&mut sock);
        }
        #[cfg(target_os = "linux")]
        "hold-file" => {
            // control-block that has `args[4]` (a file or a directory) open for reading before it sends its
            // tag. A word after it changes how: `read-write`, which opens a FIFO without waiting for another
            // end; `path-only`, the open is `O_PATH`; and those of `hold_file.rs`.
            let how = args.get(5).map(String::as_str);
            let (addr, tag) = (args[2].clone(), args[3].clone());
            let report_and_hold = move || {
                let mut sock = crate::ack::connect_control(&addr).unwrap();
                sock.write_all(tag.as_bytes()).unwrap();
                sock.flush().unwrap();
                hold(&mut sock);
            };
            if how == Some("own-table") {
                hold_file::open_in_a_thread_with_its_own_table(&args[4]);
                return report_and_hold();
            }
            let mut options = std::fs::OpenOptions::new();
            options.read(true).write(how == Some("read-write"));
            if how == Some("path-only") {
                use std::os::unix::fs::OpenOptionsExt as _;
                options.custom_flags(libc::O_PATH);
            }
            let _file = options.open(&args[4]).unwrap();
            if how == Some("leader-exits") {
                hold_file::end_the_main_thread(report_and_hold);
            }
            report_and_hold();
        }
        #[cfg(target_os = "linux")]
        "report-tid-block-stdin" => {
            // Report the tid of a parked worker thread (live, and not the thread-group leader) as
            // `<tid>\n`, then block on stdin.
            let addr = &args[2];
            let (tx, rx) = std::sync::mpsc::channel();
            let _worker = std::thread::spawn(move || {
                // SAFETY: SYS_gettid takes no arguments and always succeeds.
                let tid = unsafe { libc::syscall(libc::SYS_gettid) };
                tx.send(tid as libc::pid_t).expect("send tid to the main thread");
                loop {
                    std::thread::park();
                }
            });
            let tid = rx.recv().expect("recv tid from the worker thread");
            let mut sock = crate::ack::connect_control(addr).unwrap();
            writeln!(sock, "{tid}").unwrap();
            sock.flush().unwrap();
            let mut buf = [0u8; 1];
            let _ = std::io::stdin().read(&mut buf); // blocks until stdin EOFs / a byte arrives
        }
        #[cfg(target_os = "linux")]
        "traced-worker" => {
            // Lets a ptracing parent attach before the worker exists. On a first stdin byte, spawn
            // a worker thread and report its tid as `<tid>\n`; on a second, let it exit; then
            // block on stdin, so the leader outlives the worker.
            let addr = &args[2];
            let mut stdin = std::io::stdin();
            let mut byte = [0u8; 1];
            stdin.read_exact(&mut byte).unwrap();
            let (tx, rx) = std::sync::mpsc::channel();
            let (exit_tx, exit_rx) = std::sync::mpsc::channel::<()>();
            let _worker = std::thread::spawn(move || {
                // SAFETY: SYS_gettid takes no arguments and always succeeds.
                let tid = unsafe { libc::syscall(libc::SYS_gettid) };
                tx.send(tid as libc::pid_t).expect("send tid to the main thread");
                let _ = exit_rx.recv();
            });
            let tid = rx.recv().expect("recv tid from the worker thread");
            let mut sock = crate::ack::connect_control(addr).unwrap();
            writeln!(sock, "{tid}").unwrap();
            sock.flush().unwrap();
            stdin.read_exact(&mut byte).unwrap();
            exit_tx.send(()).unwrap();
            let _ = stdin.read(&mut byte); // blocks until stdin EOFs
        }
        "control-once" => {
            // Like control-block, but exits immediately after the tag instead of blocking: the
            // shape of a target that connects and dies before the harness accepts. Run without
            // the accept handshake (the harness sets no `COSCA_TESTCFG_ACCEPT_ACK`), this is a
            // target that does not wait for the ack, which the harness reports as dead.
            let addr = &args[2];
            let tag = args.get(3).map(String::as_str).unwrap_or("?");
            let mut sock = crate::ack::connect_control(addr).unwrap();
            sock.write_all(tag.as_bytes()).unwrap();
            sock.flush().unwrap();
        }
        #[cfg(target_os = "macos")]
        "control-block-mixed-cloexec-marker" => {
            // Like control-block, but first `F_DUPFD_CLOEXEC`s a second copy of the inherited
            // fd-marker descriptor, so this pid holds BOTH a CLOEXEC copy and the original
            // non-CLOEXEC one — exercising `holders()`'s AND-fold coverage gap (#59).
            //
            // The marker's fd number is NOT discovered here: an earlier version scanned this
            // process's own open fds for "the one nobody else explains", which passed locally
            // but was flaky on CI, where the runner hands the process extra inherited
            // descriptors indistinguishable from the marker by that scan alone. The test
            // process already knows the real number (`Child::test_fdmarker_fd`, its own
            // bookkeeping from installing the marker) and sends it over the control socket
            // after the tag handshake below — this mode is simply told, never guesses.
            let addr = &args[2];
            let tag = args.get(3).map(String::as_str).unwrap_or("?");
            let mut sock = crate::ack::connect_control(addr).unwrap();
            sock.write_all(tag.as_bytes()).unwrap();
            sock.flush().unwrap();

            let mut reader = std::io::BufReader::new(sock.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).expect("read marker fd from the test");
            let marker_fd: i32 = line.trim().parse().expect("marker fd must be a plain decimal number");
            // SAFETY: F_GETFD has no preconditions beyond a valid fd number; -1 means closed.
            assert!(
                unsafe { libc::fcntl(marker_fd, libc::F_GETFD) } != -1,
                "the test told us fd {marker_fd} carries the marker, but it is not open here"
            );

            // SAFETY: `marker_fd` was just confirmed open above; F_DUPFD_CLOEXEC duplicates it,
            // setting FD_CLOEXEC on the NEW copy only — the original descriptor is untouched
            // (still open, still non-CLOEXEC).
            let dup = std::os::fd::IntoRawFd::into_raw_fd(
                rustix::io::fcntl_dupfd_cloexec(unsafe { rustix::fd::BorrowedFd::borrow_raw(marker_fd) }, 0)
                    .unwrap_or_else(|e| panic!("F_DUPFD_CLOEXEC({marker_fd}) failed: {e}")),
            );
            assert!(
                dup < marker_fd,
                "the CLOEXEC dup (fd {dup}) must land below the marker's own high fd \
                 ({marker_fd}) for this test to exercise the ordering its coverage depends on"
            );

            let mut buf = [0u8; 1];
            let _ = sock.read(&mut buf); // blocks until the socket closes (our death) / test writes
        }
        "control-echo-pid" => {
            // Like control-block, but publishes its own pid on the wire: `<tag><pid>\n`. Then
            // echoes each byte it receives, so a test can prove a member is ALIVE (a real
            // 1-byte round trip) as well as dead (EOF) — without a timer in either direction.
            let addr = args[2].clone();
            let tag = args.get(3).map(String::as_str).unwrap_or("?");
            run_control_echo_pid(&addr, tag);
        }
        "spawn-grandchild" => {
            // Spawn a grandchild that holds its own control connection (tag "G"),
            // then hold ours (tag "R"). Both die together iff containment works.
            let addr = args[2].clone();
            let exe = std::env::current_exe().unwrap();
            let _gc = spawn_reported_grandchild(&exe, &["control-block", &addr, "G"]);
            // Become a control-block ourselves (no test-owned stdin → no EOF confound).
            let mut sock = crate::ack::connect_control(&addr).unwrap();
            sock.write_all(b"R").unwrap();
            sock.flush().unwrap();
            hold(&mut sock);
        }
        "spawn-grandchild-dies" => {
            // spawn-grandchild whose grandchild dies at once (an unknown mode exits immediately)
            // while this root lives and connects: the harness must fail, not wait for a "G" that
            // will never come.
            let addr = args[2].clone();
            let exe = std::env::current_exe().unwrap();
            let _gc = spawn_reported_grandchild(&exe, &["--not-a-real-mode"]);
            let mut sock = crate::ack::connect_control(&addr).unwrap();
            sock.write_all(b"R").unwrap();
            sock.flush().unwrap();
            let mut buf = [0u8; 1];
            let _ = sock.read(&mut buf);
        }
        "spawn-grandchild-report-then-exit" => {
            // Reports a live grandchild's pid, then exits without ever connecting to the main
            // address: the report accept succeeds and the main accepts must fail on the root.
            let addr = args[2].clone();
            let exe = std::env::current_exe().unwrap();
            let _gc = spawn_reported_grandchild(&exe, &["control-block", &addr, "G"]);
        }
        "spawn-grandchild-report-eof" => {
            // Connects to the pid report address, then exits without reporting anything.
            let addr = std::env::var(GC_PID_ADDR_ENV).expect(GC_PID_ADDR_ENV);
            let _sock = crate::ack::connect_control(addr).unwrap();
        }
        "hold-until-stdin-eof" => {
            // Alive and silent until the test closes our stdin, then exits 0: an exit the test
            // triggers at a moment of its choosing, with no network involved.
            let mut buf = [0u8; 64];
            let mut stdin = std::io::stdin().lock();
            while stdin.read(&mut buf).unwrap() > 0 {}
        }
        "spawn-grandchild-echo-dies" => {
            // spawn-grandchild-echo with a grandchild that dies at once, as in spawn-grandchild-dies.
            let addr = args[2].clone();
            let exe = std::env::current_exe().unwrap();
            let _gc = spawn_reported_grandchild(&exe, &["--not-a-real-mode"]);
            run_control_echo_pid(&addr, "R");
        }
        "spawn-grandchild-echo" => {
            // Like spawn-grandchild, but both levels round-trip a byte (`control-echo-pid`)
            // instead of merely holding the socket open. `control-block`'s EOF-on-death is
            // proof of death, never proof of life (a still-alive peer produces no EOF either
            // way); a test that must prove a descendant is POSITIVELY alive — e.g. that
            // `disarm()` left the tree running rather than merely "hasn't been reaped yet" —
            // needs the real round trip this mode gives both members.
            let addr = args[2].clone();
            let exe = std::env::current_exe().unwrap();
            let _gc = spawn_reported_grandchild(&exe, &["control-echo-pid", &addr, "G"]);
            run_control_echo_pid(&addr, "R");
        }
        #[cfg(unix)]
        "spawn-grandchild-setuid" => {
            // Like spawn-grandchild, but the grandchild is a SEPARATE, pre-provisioned
            // setuid-root binary (argv[3]) rather than this same executable — proving issue
            // #61's fix against a mixed real process group: an ordinary member (us, the
            // group leader) plus one the caller genuinely cannot signal. The grandchild
            // inherits OUR process group (no setpgid call), so `killpg`/`kill_group` on our
            // pgid addresses both.
            let addr = args[2].clone();
            let setuid_helper = args[3].clone();
            let _gc = spawn_reported_grandchild(
                std::path::Path::new(&setuid_helper),
                &["setuid-control-block", &addr, "P"],
            );
            // Become a control-block ourselves (no test-owned stdin → no EOF confound).
            let mut sock = crate::ack::connect_control(&addr).unwrap();
            sock.write_all(b"R\n").unwrap();
            sock.flush().unwrap();
            let mut buf = [0u8; 1];
            let _ = sock.read(&mut buf);
        }
        #[cfg(unix)]
        "setuid-stdin-block" => setuid_stdin_block::run(&args),
        #[cfg(unix)]
        "setuid-control-block" => {
            // Only ever exec'd from a SEPARATE, pre-provisioned copy of this binary that CI
            // chowns root:root and chmods u+s (see `COSCA_TESTCFG_SETUID_HELPER` in
            // tests/group_teardown_setuid.rs). Reports readiness (or a provisioning
            // failure) as ONE line, then blocks like control-block. A single connect: every
            // outcome — success or failure — is reported over the SAME socket, so the
            // harness always gets a definite answer instead of an ambiguous connect-refused.
            let addr = &args[2];
            let tag = args.get(3).map(String::as_str).unwrap_or("?");
            let mut sock = crate::ack::connect_control(addr).unwrap();

            // The shared provisioning check: the setuid-root bit must already have made us
            // effective-root at exec time (else the copy has the wrong owner/mode or sits on a
            // `nosuid` mount), and we then collapse every uid to 0. That the REAL uid is 0 too is
            // what makes us unsignalable by the original unprivileged caller IN FACT: the kernel's
            // `kill_ok_by_cred` accepts a matching REAL uid on its own. A failure is reported over
            // the socket, never as a silently killable "ready" process.
            if let Err(reason) = setuid_stdin_block::provision("root") {
                sock.write_all(format!("F {reason}\n").as_bytes()).unwrap();
                sock.flush().unwrap();
                exit(3);
            }
            // Success: report OUR pid so the harness can independently probe kill(pid, 0)
            // from the ORIGINAL caller's uid — an oracle outside this crate's own code path.
            sock.write_all(format!("{tag} {}\n", std::process::id()).as_bytes())
                .unwrap();
            sock.flush().unwrap();
            let mut buf = [0u8; 1];
            let _ = sock.read(&mut buf);
        }
        #[cfg(unix)]
        "spawn-grandchild-escapee" => {
            // Like spawn-grandchild, but FIRST escape any process group / session
            // the parent put us in by calling setsid(2). A killpg-based teardown
            // aimed at our original pgid would then miss us and the grandchild;
            // only the identity-aware TreeWalk catches us. We become a new session
            // leader, THEN spawn the grandchild (it inherits the new session), THEN
            // hold our own control connection.
            let addr = args[2].clone();
            // Safety: setsid() has no preconditions here (we are not already a
            // process-group leader in the common spawn path) and is always safe to
            // call; on EPERM we proceed anyway (best-effort escape for the test).
            unsafe {
                let _ = libc::setsid();
            }
            let exe = std::env::current_exe().unwrap();
            let _gc = spawn_reported_grandchild(&exe, &["control-block", &addr, "G"]);
            let mut sock = crate::ack::connect_control(&addr).unwrap();
            sock.write_all(b"R").unwrap();
            sock.flush().unwrap();
            hold(&mut sock);
        }
        // The shape both current macOS mechanisms lose: a grandchild that leaves the session,
        // is reparented to launchd when its parent exits, and execs. The relay does the setsid
        // and exits at once; the grandchild it spawned reparents to pid 1 with its own pgid.
        #[cfg(unix)]
        "spawn-orphan-escapee" => {
            let addr = args[2].clone();
            let exe = std::env::current_exe().unwrap();
            let mut relay = std::process::Command::new(&exe);
            relay.args(["orphan-relay", &addr]);
            // SAFETY: pre_exec runs post-fork, pre-exec; libc::setsid is async-signal-safe.
            unsafe {
                use std::os::unix::process::CommandExt;
                relay.pre_exec(|| {
                    libc::setsid(); // best-effort: EPERM only if already a leader
                    Ok(())
                });
            }
            #[allow(
                clippy::disallowed_methods,
                reason = "no other thread of this process forks: this mode starts none, and the crate's helper threads only wait"
            )]
            let mut relay = relay.spawn().unwrap();
            // Its exit is the reparenting event. A relay that failed (it reports the grandchild)
            // takes this root down too: the harness's report accept watches the root, not the relay.
            if !relay.wait().unwrap().success() {
                std::process::exit(1);
            }
            // Same wire format as the grandchild, so the test parses one shape.
            run_control_echo_pid(&addr, "R");
        }
        #[cfg(unix)]
        "orphan-relay" => {
            let addr = args[2].clone();
            let exe = std::env::current_exe().unwrap();
            // The relay is the orphan's parent until it exits: it holds the orphan unreaped while
            // the harness captures its identity (the report), then exits to orphan it.
            let _gc = spawn_reported_grandchild(&exe, &["control-echo-pid", &addr, "G"]);
            std::process::exit(0);
        }
        #[cfg(unix)]
        "spawn-grandchild-ignore-term" => {
            // spawn-grandchild where BOTH members ignore SIGTERM: the group's soft signal
            // provably kills neither, so only a tree escalation's hard sweep tears them down.
            // SAFETY: installing SIG_IGN for SIGTERM has no preconditions and is always safe.
            unsafe {
                let _ = libc::signal(libc::SIGTERM, libc::SIG_IGN);
            }
            let addr = args[2].clone();
            let exe = std::env::current_exe().unwrap();
            let _gc = spawn_reported_grandchild(&exe, &["control-block-ignore-term", &addr, "G"]);
            let mut sock = crate::ack::connect_control(&addr).unwrap();
            sock.write_all(b"R").unwrap();
            sock.flush().unwrap();
            hold(&mut sock);
        }
        #[cfg(unix)]
        "control-block-ack-term" => {
            // Like control-block-ignore-term, but the SIGTERM handler ACKS by writing "T" to
            // the control socket and returns — the process stays alive, so SIGKILL remains
            // its only terminating signal AND signal delivery is observable as a real event.
            use std::os::fd::AsRawFd;
            static SOCK_FD: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);
            extern "C" fn ack(_sig: libc::c_int) {
                let fd = SOCK_FD.load(std::sync::atomic::Ordering::Relaxed);
                if fd >= 0 {
                    // SAFETY: write(2) is async-signal-safe; the fd outlives the handler.
                    unsafe { libc::write(fd, b"T".as_ptr().cast(), 1) };
                }
            }
            let addr = &args[2];
            let tag = args.get(3).map(String::as_str).unwrap_or("?");
            let mut sock = crate::ack::connect_control(addr).unwrap();
            SOCK_FD.store(sock.as_raw_fd(), std::sync::atomic::Ordering::Relaxed);
            // SAFETY: the handler only calls async-signal-safe write(2).
            unsafe {
                let _ = libc::signal(libc::SIGTERM, ack as *const () as libc::sighandler_t);
            }
            sock.write_all(tag.as_bytes()).unwrap();
            sock.flush().unwrap();
            // `hold` retries EINTR, which the SIGTERM causes on platforms without SA_RESTART. With
            // `ECHO_HELD_ENV` set it echoes each byte, after the ack of a SIGTERM sent before the
            // byte was written, so a test can tell "no SIGTERM came" from "not yet" without a timer.
            hold(&mut sock);
        }
        #[cfg(windows)]
        "control-block-ignore-break" => {
            // Ignore CTRL_BREAK, then behave exactly like control-block — only a hard kill ends us.
            console_identity::install_ignore_break();
            let addr = &args[2];
            let tag = args.get(3).map(String::as_str).unwrap_or("?");
            let mut sock = crate::ack::connect_control(addr).unwrap();
            sock.write_all(tag.as_bytes()).unwrap();
            sock.flush().unwrap();
            hold(&mut sock);
        }
        #[cfg(windows)]
        "spawn-grandchild-ignore-break" => {
            // spawn-grandchild where BOTH members ignore CTRL_BREAK: whether or not the soft
            // group signal reaches this console group, only the hard sweep tears them down.
            console_identity::install_ignore_break();
            let addr = args[2].clone();
            let exe = std::env::current_exe().unwrap();
            let _gc = spawn_reported_grandchild(&exe, &["control-block-ignore-break", &addr, "G"]);
            let mut sock = crate::ack::connect_control(&addr).unwrap();
            sock.write_all(b"R").unwrap();
            sock.flush().unwrap();
            hold(&mut sock);
        }
        #[cfg(windows)]
        "report-bare-argv0-cwd-spawn" => {
            // Set OUR OWN cwd to the decoy directory given as argv[2], then attempt — from
            // inside this fully isolated process — the exact vulnerable/fixed spawn shape B2
            // covers: a bare argv[0] with no `.executable()`/`.current_dir()`. `CreateProcessW`'s own NULL-`lpApplicationName` search
            // visits, at step 2 of its documented order, the CALLING process's own cwd (this process,
            // right here), never the child's `lpCurrentDirectory`.
            //
            // A fresh process, so no parent cwd is mutated and no spawn runs under `spawn_lock()` (a
            // spawn under it panics).
            //
            // argv[3] is the BARE program name to attempt — the caller's decoy filename stem.
            // Deliberately NOT the literal "cosca_testbin": that name can legitimately resolve
            // via the REAL `PATH` on a build runner (e.g. Cargo prepends a deps search directory
            // on Windows for DLL resolution, which can itself contain a same-named copy of this
            // very binary), so a `spawn()` success would prove nothing about the cwd-planting bug
            // either way — it could just as well be an unrelated, legitimate PATH hit. The caller
            // instead plants the decoy under a fabricated name that cannot exist anywhere else,
            // so any successful resolution of it can only have come from the vulnerable search.
            //
            // Reports on stdout: "loaded" if the spawn found and ran a program from our cwd (the
            // pre-B2-fix vulnerability — CWE-426/427), "notfound" if it failed to find any
            // program at all (the fixed, correct behavior), or "othererr=<display>" for anything
            // else, so a caller sees the real cause instead of a silent miscount.
            let dir = &args[2];
            let program = args[3].as_str();
            chdir_this_process(dir);

            let mut c = cosca::Command::new();
            c.args([program, "exit", "0"]).fd(3, cosca::Stdio::pipe_out()).unwrap();
            match c.spawn() {
                Ok(child) => {
                    let _ = child.wait();
                    outln!("loaded");
                }
                Err(cosca::error::Error::Io(io)) if io.kind() == std::io::ErrorKind::NotFound => {
                    outln!("notfound");
                }
                Err(e) => {
                    outln!("othererr={}", cosca::error::Report::new(&e));
                }
            }
        }
        #[cfg(all(windows, feature = "tokio"))]
        "report-bare-argv0-cwd-spawn-async" => {
            // Async twin of `report-bare-argv0-cwd-spawn` — see there for the full rationale,
            // including why argv[3] (the bare program name to attempt) must be a fabricated
            // decoy-only name rather than the literal "cosca_testbin" (which can legitimately
            // resolve via the real `PATH` on a build runner, proving nothing either way).
            // `Command::spawn` needs an IO-enabled Tokio runtime (its own docs), so this
            // process builds one just for this probe.
            let dir = &args[2];
            let program = args[3].clone();
            chdir_this_process(dir);

            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build a current-thread tokio runtime for the async spawn probe");
            rt.block_on(async {
                let mut c = cosca::tokio::Command::new();
                c.args([program.as_str(), "exit", "0"])
                    .fd(3, cosca::Stdio::pipe_out())
                    .unwrap();
                match c.spawn().await {
                    Ok(mut child) => {
                        let _ = child.wait().await;
                        outln!("loaded");
                    }
                    Err(cosca::error::Error::Io(io)) if io.kind() == std::io::ErrorKind::NotFound => {
                        outln!("notfound");
                    }
                    Err(e) => {
                        outln!("othererr={}", cosca::error::Report::new(&e));
                    }
                }
            });
        }
        #[cfg(windows)]
        "spawn-with-null-std" => null_std::spawn(&args[2], &args[3], &args[4]),
        #[cfg(windows)]
        "report-std-handles" => null_std::report(&args[2], &args[3]),
        #[cfg(windows)]
        "dump-env-block" => env_block::dump(),
        #[cfg(windows)]
        "spawn-dump-env-block" => env_block::spawn(&args[2..]),
        #[cfg(windows)]
        "spawn-with-env-block" => env_block::spawn_with_block(&args[2], &args[3..]),
        #[cfg(windows)]
        "try-env-block" => env_block::try_block(&args[2..]),
        #[cfg(windows)]
        "try-cwd" => env_block::try_cwd(&args[2]),
        #[cfg(windows)]
        "spawn-consent-with-block" => env_block::spawn_consent_with_block(&args[2..]),
        #[cfg(windows)]
        "consent-spawn" => consent_spawn::run(&args[2], &args[3], &args[4], &args[5]),
        #[cfg(windows)]
        "with-env-block" => env_block::with_block(&args[2..]),
        #[cfg(windows)]
        "full-path" => full_path::run(&args[2]),
        #[cfg(windows)]
        "spawn-frozen-report" => frozen::spawn_frozen_report(&args[2]),
        #[cfg(all(windows, feature = "tokio"))]
        "spawn-frozen-report-async" => frozen::spawn_frozen_report_async(&args[2]),
        #[cfg(windows)]
        "spawn-breakaway-report" => frozen::spawn_breakaway_report(&args[2]),
        #[cfg(windows)]
        "spawn-breakaway-child" => {
            frozen::spawn_breakaway_child(&args[2], &args[3], &args[4], &args[5]);
        }
        #[cfg(windows)]
        "spawn-measured-child" => {
            frozen::spawn_measured_child(&args[2], &args[3], &args[4], &args[5]);
        }
        #[cfg(windows)]
        "spawn-report-pid" => frozen::spawn_report_pid(&args[2]),
        #[cfg(windows)]
        "report-pid" => frozen::report_pid(&args[2]),
        #[cfg(windows)]
        "env-set-probe" => env_block::set_probe(&args[2..]),
        #[cfg(windows)]
        "handles-probe" => handles::probe(&args[2], &args[3]),
        #[cfg(windows)]
        "report-handles" => handles::report(&args[2], args.get(3).map(String::as_str)),
        #[cfg(windows)]
        "std-loads" => std_loads::run(&args[2], &args[3]),
        #[cfg(windows)]
        "std-loads-dup" => std_loads::run_dup(&args[2], &args[3]),
        #[cfg(windows)]
        "long-image" => long_image::run(&args[2], &args[3]),
        #[cfg(windows)]
        "report-breakaway" => {
            breakaway::run(&args[2], &args[3], &args[4]);
        }
        // Exits with its process error mode in the low 16 bits and its main thread's in the high 16:
        // the mode a parent's spawn handed down, for the tests of the spawn's own error-mode guard.
        #[cfg(windows)]
        "error-mode" => {
            use windows::Win32::System::Diagnostics::Debug::{GetErrorMode, GetThreadErrorMode};
            // SAFETY: plain process- and thread-state reads.
            let (process, thread) = unsafe { (GetErrorMode(), GetThreadErrorMode()) };
            exit(((thread << 16) | process) as i32);
        }
        // Prints the signals its main thread blocks, one name a line: the mask its parent's spawn handed down.
        #[cfg(target_os = "macos")]
        "signal-mask" => {
            let mask = nix::sys::signal::SigSet::thread_get_mask().expect("read the signal mask");
            for signal in mask.iter() {
                println!("{signal}");
            }
        }
        #[cfg(windows)]
        "spawn-console-child" => new_console::run(&args[2], &args[3], &args[4], &args[5..]),
        #[cfg(windows)]
        "report-console-identity" => {
            let caller_pid: u32 = args[3].parse().expect("argv[3]: the spawning process's pid");
            console_identity::run(&args[2], caller_pid);
        }
        #[cfg(unix)]
        "sid-report" => {
            // Print our session id (getsid(0)) to stdout so the test can verify
            // setsid() actually ran and the child is its own session leader.
            // Safety: getsid(0) has no preconditions and always succeeds for pid 0.
            let sid = unsafe { libc::getsid(0) };
            outln!("{sid}");
        }
        #[cfg(unix)]
        "fd3-echo" => {
            // Read all bytes from fd 3 and echo them to stdout. Used by the
            // arbitrary-fd tests to prove the child received its fd 3 mapping.
            // Safety: fd 3 is passed in by the test (via fd_map); this is
            // the only caller and it always provides a valid, open fd 3.
            use std::os::fd::FromRawFd;
            let mut f = unsafe { std::fs::File::from_raw_fd(3) };
            quiet_io::copy(
                &mut f,
                &mut std::io::stdout().lock(),
                "fd3-echo: read fd 3",
                "fd3-echo: write stdout",
            );
        }
        #[cfg(unix)]
        "fd3-write" => {
            // Write the token bytes to fd 3 and flush. Used by the cgroup-clobber
            // test: if fd_map's dup2 ran before the cgroup self-placement, a
            // stray "0" would corrupt this fd's stream; an exact match proves no
            // clobber. Safety: fd 3 is passed in by the test (via fd_map);
            // this is the only caller and it always provides a valid, open fd 3.
            use std::os::fd::FromRawFd;
            let token = &args[2];
            let mut f = unsafe { std::fs::File::from_raw_fd(3) };
            f.write_all(token.as_bytes()).unwrap();
            f.flush().unwrap();
        }
        "nested-chain" => nested_chain::root(&args[2], &args[3], &args[4]),
        "nested-chain-middle" => nested_chain::middle(&args[2], &args[3], &args[4]),
        "report-nested-kill-tree" => {
            // This process is itself spawned CONTAINED (so NESTED_ENV is set). A crate
            // spawn here is a nested member (Tree::Delegated), whose kill_tree() must
            // be Unsupported. Report 'D' (Delegated + Unsupported) or 'O' (other).
            let addr = &args[2];
            let exe = std::env::current_exe().unwrap();
            let mut gc = cosca::Command::new();
            gc.executable(&exe).args(["cosca_testbin", "exit", "0"]).contain();
            let child = gc.spawn().unwrap();
            // A nested member must report Containment::Delegated AND reject kill_tree as
            // Unsupported. Transmitting both discriminates the Delegated path from an
            // uncontained None (which also yields Unsupported) — so a marker-propagation
            // regression (nested -> None) is caught, not silently passed.
            let is_delegated = child.containment() == cosca::Containment::Delegated;
            let unsupported = matches!(child.kill_tree(), Err(cosca::error::Error::Unsupported { .. }));
            let _ = child.wait();
            let mut sock = crate::ack::connect_control(addr).unwrap();
            sock.write_all(if is_delegated && unsupported { b"D" } else { b"O" })
                .unwrap();
            sock.flush().unwrap();
        }
        #[cfg(unix)]
        "control-block-ignore-term" => {
            // Ignore SIGTERM, then behave exactly like control-block.
            // SAFETY: installing SIG_IGN for SIGTERM has no preconditions and is always safe.
            unsafe {
                let _ = libc::signal(libc::SIGTERM, libc::SIG_IGN);
            }
            let addr = &args[2];
            let tag = args.get(3).map(String::as_str).unwrap_or("?");
            let mut sock = crate::ack::connect_control(addr).unwrap();
            sock.write_all(tag.as_bytes()).unwrap();
            sock.flush().unwrap();
            hold(&mut sock);
        }
        "is-elevated-report" => {
            outln!("{}", if cosca::elevation::is_elevated() { "1" } else { "0" });
        }
        // `tests/elevation.rs`: spawn `true` with elevation requested and report how the spawn was
        // elevated (`ElevatedVia`'s name).
        #[cfg(unix)]
        "elevated-spawn-report" => {
            let mut c = cosca::Command::new();
            c.args(["true"]).elevation_auth(cosca::elevation::Auth::NonInteractive);
            let child = c.spawn().expect("spawn");
            outln!("{:?}", child.elevation().expect("elevation requested").via);
            let status = child.wait().expect("wait for `true`");
            assert!(status.success(), "the elevated `true` failed: {status:?}");
        }
        // `tests/elevation.rs`: `elevate-without-terminal <sudo|doas> <program…>` starts a session of its own, which
        // has no controlling terminal, and runs the program elevated through that tool with `Auth::Interactive` and
        // this process's stdio. Prints `exit=<the tool's exit code>`, then `stdin=<the rest of its stdin, {:?}>`.
        // The new session leaves nextest's process group: if the tool blocks, the test fails at its timeout and this
        // process outlives it, until the lane's container or VM goes.
        #[cfg(unix)]
        "elevate-without-terminal" => {
            // SAFETY: setsid has no preconditions; it fails only in a process group leader.
            assert!(
                unsafe { libc::setsid() } != -1,
                "setsid: {}",
                std::io::Error::last_os_error()
            );
            assert!(
                std::fs::File::open("/dev/tty").is_err(),
                "precondition: /dev/tty opens after setsid, so this session has a terminal"
            );
            let backend = match args[2].as_str() {
                "sudo" => cosca::elevation::Backend::Sudo,
                "doas" => cosca::elevation::Backend::Doas,
                other => panic!("elevate-without-terminal: expected sudo or doas, got {other:?}"),
            };
            let mut c = cosca::Command::new();
            c.args(&args[3..])
                .elevation_backend(backend)
                .elevation_auth(cosca::elevation::Auth::Interactive);
            let status = c.status().expect("the elevated spawn");
            outln!(
                "exit={}",
                status.code().expect("the tool exited, not killed by a signal")
            );
            let mut rest = Vec::new();
            std::io::stdin().read_to_end(&mut rest).expect("read stdin");
            outln!("stdin={:?}", String::from_utf8_lossy(&rest));
        }
        // `tests/elevation_pkexec_version.rs`: a `Backend::Pkexec` + `Auth::Gui` spawn of the
        // program, from a non-root uid, reported as `OK stripped_env=[…]`, `DROPPED answer=…` or
        // `UNSUPPORTED <detail>`. The test gives this process a `PATH` holding only a fake pkexec.
        #[cfg(unix)]
        "elevate-pkexec-report" => {
            drop_root();
            // `elevate-pkexec-report <argv0|raw|drop-kills|drop-leaves> <program> [NAME=VALUE…]`: the
            // program as argv[0] only, or also as `raw_executable()`, with each `NAME=VALUE` given to
            // `.env()`. The `drop-` launches set `kill_on_drop` on or off, drop the child, and only then
            // write to its stdin: the answer is what it echoes.
            let mut c = cosca::Command::new();
            c.args([&args[3]]);
            let dropped = match args[2].as_str() {
                "argv0" => None,
                "raw" => {
                    c.raw_executable(&args[3]);
                    None
                }
                "drop-kills" => Some(true),
                "drop-leaves" => Some(false),
                other => panic!("elevate-pkexec-report: unknown launch {other:?}"),
            };
            if let Some(kill_on_drop) = dropped {
                c.kill_on_drop(kill_on_drop);
                c.stdin(cosca::Stdio::pipe()).expect("stdin pipe");
                c.stdout(cosca::Stdio::pipe()).expect("stdout pipe");
            }
            for pair in &args[4..] {
                let (k, v) = pair.split_once('=').expect("NAME=VALUE");
                c.env(k, v);
            }
            c.elevation_backend(cosca::elevation::Backend::Pkexec)
                .elevation_auth(cosca::elevation::Auth::Gui);
            match c.spawn() {
                Ok(mut child) if dropped.is_some() => {
                    let mut stdin = child.stdin().expect("stdin pipe");
                    let mut stdout = child.stdout().expect("stdout pipe");
                    drop(child);
                    match stdin.write_all(b"still running") {
                        Ok(()) => {}
                        // The drop killed the child: the answer is then empty.
                        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
                        Err(e) => panic!("elevate-pkexec-report: write to the child's stdin: {e}"),
                    }
                    drop(stdin);
                    let mut answer = String::new();
                    stdout.read_to_string(&mut answer).expect("read the child's stdout");
                    outln!("DROPPED answer={answer:?}");
                }
                Ok(child) => {
                    let stripped = child.elevation().expect("elevation requested").stripped_env;
                    let status = child.wait().expect("wait for the fake pkexec");
                    if status.success() {
                        outln!("OK stripped_env={stripped:?}");
                    } else {
                        outln!("EXIT {status:?}");
                    }
                }
                Err(cosca::error::Error::Unsupported { detail, .. }) => outln!("UNSUPPORTED {detail}"),
                Err(e) => outln!("ERROR {}", cosca::error::Report::new(&e)),
            }
        }
        "write-marker" => {
            let path = &args[2];
            std::fs::write(path, b"1").expect("write marker");
        }
        // A payload that lives until the caller lets go of its socket. Connects to `args[2]`,
        // sends `<nonce> <pid>\n` (`args[3]` is the caller's per-run nonce; the pid is for
        // messages only), then echoes each byte the caller sends until it hangs up (EOF).
        // Loopback TCP is the channel because an elevated payload inherits nothing but stdio and
        // can still dial out: pipes, pidfiles and extra fds do not cross sudo/doas/`runas`.
        // Its death is observable to the caller as EOF on its end of the socket.
        "block-on-socket" => {
            let mut sock = std::net::TcpStream::connect(&args[2]).expect("connect readiness socket");
            sock.write_all(format!("{} {}\n", args[3], std::process::id()).as_bytes())
                .expect("write readiness line");
            // Echo every byte back until the caller hangs up. The caller writes a byte and waits
            // for the echo before it trusts this process to be alive and blocked: a payload that
            // has already exited answers with EOF or a reset instead.
            let mut byte = [0u8; 1];
            while matches!(sock.read(&mut byte), Ok(1)) {
                if sock.write_all(&byte).is_err() {
                    break;
                }
            }
        }
        other => {
            errln!("cosca_testbin: unknown mode {other:?}");
            exit(2);
        }
    }
}
