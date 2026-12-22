use std::collections::BTreeMap;
use std::io::Read;
#[cfg(not(target_os = "linux"))]
use std::io::{BufRead, BufReader};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
#[cfg(not(target_os = "linux"))]
use std::process::{Command, Stdio};

use super::InChild;
use crate::child::spawn::fd_map;

/// One line from `pipe`, without its newline. A pipe whose every write end is closed gives `""`.
#[cfg(not(target_os = "linux"))]
fn line_from(pipe: impl Read) -> String {
    let mut line = String::new();
    BufReader::new(pipe).read_line(&mut line).expect("read a line");
    line.trim_end_matches('\n').to_owned()
}

/// Every step the hook carries takes effect in the one child it registers on. The steps are added
/// in the reverse of the order they run in, so a hook that runs them in the order they were added
/// fails too. Rows: the directory the child enters, its own session, the marker descriptor it keeps
/// open across `exec`, and its fd mapping. A second child takes the process group step, which a
/// session leader cannot.
///
/// The other pairs of steps are not observable from outside the child, so no row pins them: the
/// session leaves the directory alone, and a map that ran before `preserve` would leave the same
/// descriptors behind, since `dup2` clears `FD_CLOEXEC` itself.
///
/// Mutant: the process group step is skipped.
#[cfg(not(target_os = "linux"))]
#[skuld::test]
fn every_in_child_step_takes_effect() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut steps = InChild::default();

    #[cfg(target_os = "macos")]
    let (marker_read, marker_write) = std::io::pipe().expect("pipe");
    #[cfg(target_os = "macos")]
    let marker_fd = marker_write.as_raw_fd();

    let (mapped_read, mapped_write) = std::io::pipe().expect("pipe");
    // A number above every descriptor open here (std's own pipes for this spawn take the next few), so
    // the map cannot replace the marker, whose number the pipe's allocation decides.
    let mapped_fd = {
        let highest = mapped_read.as_raw_fd();
        #[cfg(target_os = "macos")]
        let highest = highest.max(marker_fd);
        highest + 8
    };
    fd_map::install(&mut steps, BTreeMap::from([(mapped_fd, OwnedFd::from(mapped_write))]))
        .expect("install the mapping");
    #[cfg(target_os = "macos")]
    steps.preserve(OwnedFd::from(marker_write));
    steps.session();
    steps.enter(std::ffi::CString::new(dir.path().as_os_str().as_bytes()).expect("no NUL"));

    #[cfg(target_os = "macos")]
    let marker_line = format!("echo marker > /dev/fd/{marker_fd}; ");
    #[cfg(not(target_os = "macos"))]
    let marker_line = String::new();
    let mut cmd = Command::new("/bin/sh");
    cmd.arg("-c")
        .arg(format!(
            "pwd -P; echo mapped > /dev/fd/{mapped_fd}; {marker_line}read _ || true"
        ))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
    steps.register(&mut cmd);
    let mut child = crate::test_child::StdChild::spawn(&mut cmd);
    // The parent's copies: each pipe reads EOF once the child is done with its own.
    drop(cmd);

    let stdout = child.stdout.take().expect("stdout");
    let mut stdout = BufReader::new(stdout);
    let mut cwd = String::new();
    stdout.read_line(&mut cwd).expect("read the cwd");
    assert_eq!(
        std::path::Path::new(cwd.trim_end_matches('\n')),
        dir.path().canonicalize().expect("canonicalize"),
        "the child runs in the directory the enter step chose"
    );
    assert_eq!(
        line_from(mapped_read),
        "mapped",
        "the fd map lands the pipe on fd {mapped_fd}"
    );
    #[cfg(target_os = "macos")]
    assert_eq!(
        line_from(marker_read),
        "marker",
        "the marker survives exec at its own number"
    );

    // The child is blocked on stdin, unreaped, so its pid is still its own.
    let pid = child.id() as libc::pid_t;
    // SAFETY: `getsid` reads only its argument.
    assert_eq!(
        unsafe { libc::getsid(pid) },
        pid,
        "the session step makes the child a session leader"
    );

    drop(child.stdin.take());
    assert!(child.wait().expect("wait").success());

    // The process group cannot share the child above: `setsid` refuses a group leader.
    let mut steps = InChild::default();
    steps.process_group();
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", "read _ || true"]).stdin(Stdio::piped());
    steps.register(&mut cmd);
    let mut child = crate::test_child::StdChild::spawn(&mut cmd);
    drop(cmd);
    let pid = child.id() as libc::pid_t;
    // SAFETY: `getpgid` reads only its argument; the child is unreaped, so `pid` is still its own.
    assert_eq!(
        unsafe { libc::getpgid(pid) },
        pid,
        "the process group step makes the child lead a group of its own"
    );
    drop(child.stdin.take());
    assert!(child.wait().expect("wait").success());
}

/// Every step the spawn's child carries takes effect, through the ordinary spawn's entry. The steps are
/// added in the reverse of the order they run in, so a child that ran them in the order they were
/// added fails too: the fd map targets the descriptor the placement step writes to, and a map that ran
/// first would take the "0" and leave `cgroup.procs` empty. Rows: the directory the child enters, its
/// own session, its cgroup placement (a pipe stands in for `cgroup.procs`), its stdout, and its fd
/// mapping.
///
/// The other pairs of steps are not observable from outside the child, so no row pins them: the
/// session leaves the directory and the placement write alone.
#[cfg(target_os = "linux")]
#[skuld::test]
fn every_in_child_step_takes_effect() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut steps = InChild::default();
    let leaf_path = dir.path().join("leaf");
    std::fs::create_dir(&leaf_path).expect("create the leaf");
    let mut leaf = crate::containment::cgroup::CgroupLeaf::for_test_at(leaf_path);
    let (mut procs_read, procs_write) = std::io::pipe().expect("pipe");
    let (mut mapped_read, mapped_write) = std::io::pipe().expect("pipe");
    let (mut stdout_read, stdout_write) = std::io::pipe().expect("pipe");
    // The map targets the descriptor the placement step writes to.
    let mapped_fd = procs_write.as_raw_fd();

    steps.map_stdio(fd_map::Plan::stdio(BTreeMap::from([(1, OwnedFd::from(stdout_write))])));
    fd_map::install(&mut steps, BTreeMap::from([(mapped_fd, OwnedFd::from(mapped_write))]))
        .expect("install the mapping");
    // SAFETY: `procs_write` stays open until the spawn has returned.
    unsafe { steps.place(procs_write.as_raw_fd(), false) };
    steps.session();
    steps.enter(std::ffi::CString::new(dir.path().as_os_str().as_bytes()).expect("no NUL"));

    let started = super::spawn_sh_placed(
        &format!("pwd -P; echo mapped > /dev/fd/{mapped_fd}"),
        steps,
        Some(&mut leaf),
    )
    .expect("spawn");
    // The parent's copy: the pipe reads EOF once the child is done with its own.
    drop(procs_write);

    let mut written = String::new();
    procs_read.read_to_string(&mut written).expect("read the placement");
    assert_eq!(written, "0", "the placement step writes \"0\" to its cgroup.procs fd");
    // The spawn recorded the child's report on the leaf: a verdict of a placed child is `Ok`.
    leaf.take_placement(crate::containment::ChildHandle {
        pid: started.pid,
        pidfd: started.owned.pidfd().expect("a pidfd box"),
    })
    .expect("the placement step reports its write");

    let mut stdout = String::new();
    stdout_read.read_to_string(&mut stdout).expect("read the stdout");
    assert_eq!(
        std::path::Path::new(stdout.trim_end_matches('\n')),
        dir.path().canonicalize().expect("canonicalize"),
        "the child runs in the directory the enter step chose, and its stdout is the pipe's"
    );
    let mut mapped = String::new();
    mapped_read.read_to_string(&mut mapped).expect("read the mapped pipe");
    assert_eq!(mapped, "mapped\n", "the fd map lands the pipe on fd {mapped_fd}");

    // The child has not been waited for, so its pid is still its own.
    let pid = started.pid as libc::pid_t;
    // SAFETY: `getsid` reads only its argument.
    assert_eq!(
        unsafe { libc::getsid(pid) },
        pid,
        "the session step makes the child a session leader"
    );
    assert_eq!(super::exit_code(&started), Some(0));
}

/// A failing `enter` stops the child before the placement step (a pipe stands in for `cgroup.procs`), so
/// a spawn that fails there leaves the child's placement unwritten. The pipe reads empty; a child that
/// ran the placement before `enter` would leave a "0" in it.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_failing_enter_step_stops_the_child_before_placement() {
    let dir = tempfile::tempdir().expect("tempdir");
    let missing = dir.path().join("missing");

    let (mut procs_read, procs_write) = std::io::pipe().expect("pipe");
    let mut steps = InChild::default();
    // SAFETY: `procs_write` stays open until the spawn has returned.
    unsafe { steps.place(procs_write.as_raw_fd(), false) };
    steps.enter(std::ffi::CString::new(missing.as_os_str().as_bytes()).expect("no NUL"));

    let err = match super::spawn_sh("true", steps) {
        Err(err) => err,
        Ok(started) => panic!("the child entered a missing directory (pid {})", started.pid),
    };
    assert_eq!(err.raw_os_error(), Some(libc::ENOENT), "{err}");

    // The parent's copy: the pipe reads EOF once the failed child's own is closed.
    drop(procs_write);
    let mut written = String::new();
    procs_read.read_to_string(&mut written).expect("read the placement");
    assert_eq!(written, "", "the placement step ran although the enter step failed");
}

/// `register` adds no hook for a command with no step, so each step must count in `is_empty`: a
/// step it forgets is dropped from a command that has nothing else.
#[cfg(not(target_os = "linux"))]
#[skuld::test]
fn is_empty_counts_every_step() {
    assert!(InChild::default().is_empty(), "no step");

    let mut steps = InChild::default();
    steps.enter(std::ffi::CString::new("/").expect("no NUL"));
    assert!(!steps.is_empty(), "is_empty ignores the enter step");

    let mut steps = InChild::default();
    steps.session();
    assert!(!steps.is_empty(), "is_empty ignores the session step");

    let mut steps = InChild::default();
    steps.process_group();
    assert!(!steps.is_empty(), "is_empty ignores the process group step");

    #[cfg(target_os = "macos")]
    {
        let (_read, write) = std::io::pipe().expect("pipe");
        let mut steps = InChild::default();
        steps.preserve(OwnedFd::from(write));
        assert!(!steps.is_empty(), "is_empty ignores the preserve step");
    }

    let (_read, write) = std::io::pipe().expect("pipe");
    let mut steps = InChild::default();
    fd_map::install(&mut steps, BTreeMap::from([(9, OwnedFd::from(write))])).expect("install the mapping");
    assert!(!steps.is_empty(), "is_empty ignores the fd map step");

    #[cfg(target_os = "macos")]
    {
        let mut steps = InChild::default();
        steps.close_inherited(crate::os_process::macos::fd_walk::FdListing::open().expect("open /dev/fd"));
        assert!(!steps.is_empty(), "is_empty ignores the close-inherited step");
    }

    #[cfg(target_os = "macos")]
    {
        let mut cmd = crate::Command::new();
        cmd.args(["/usr/bin/true"]);
        let exec = crate::child::spawn::invocation(&cmd)
            .and_then(|invocation| invocation.find(&[], cmd.lookup_policy()))
            .expect("an absolute name is found without a PATH");
        let exec = super::SuspendedExec::of(&exec, &BTreeMap::new()).expect("no NUL");
        let mut steps = InChild::default();
        steps.exec_suspended(exec);
        assert!(!steps.is_empty(), "is_empty ignores the exec step");
    }
}

/// The `KEY=value` strings of a null-terminated `envp`.
#[cfg(target_os = "macos")]
fn envp_strings(envp: &[*const libc::c_char]) -> Vec<Vec<u8>> {
    envp.iter()
        .take_while(|entry| !entry.is_null())
        // SAFETY: each entry before the null is a NUL-terminated string the `Program` owns.
        .map(|&entry| unsafe { std::ffi::CStr::from_ptr(entry) }.to_bytes().to_vec())
        .collect()
}

/// A start-suspended macOS child, through its exec and through the `/bin/sh` retry, gets the environment
/// std gives an ordinary child of the same command, for a reading that carries a name twice with nothing
/// changing it.
///
/// Mutant: the exec is given the reading as the list it is (it gets both entries of `B`, in the reading's
/// order).
#[cfg(target_os = "macos")]
#[skuld::test]
fn a_start_suspended_child_gets_the_environment_an_ordinary_one_gets() {
    let env: Vec<(std::ffi::OsString, std::ffi::OsString)> = [("B", "first"), ("A", "a"), ("B", "second")]
        .into_iter()
        .map(|(key, value)| (key.into(), value.into()))
        .collect();
    let mut cmd = crate::test_child::command(crate::test_child::Console::Hidden);
    cmd.args(["/bin/sh"]);
    cmd.set_suspended(Some(crate::Suspension::StartSuspended));
    let mut steps = InChild::default();
    let (std_cmd, ()) = crate::child::spawn::build_std_command_with(&cmd, &mut steps, &env, |_| ()).expect("build");

    // After `env_clear`, the envp std builds is these, in this order.
    let ordinary: Vec<Vec<u8>> = std_cmd
        .get_envs()
        .map(|(key, value)| [key.as_bytes(), b"=", value.expect("set, not removed").as_bytes()].concat())
        .collect();
    assert_eq!(
        ordinary,
        [b"A=a".to_vec(), b"B=first".to_vec()],
        "precondition: std keeps one entry per name"
    );
    let exec = steps
        .exec
        .as_ref()
        .expect("a start-suspended spawn ends in its own exec");
    assert_eq!(envp_strings(&exec.program.envp), ordinary, "the program's exec");
    assert_eq!(envp_strings(&exec.shell.envp), ordinary, "the /bin/sh retry");
}

/// A held child runs every other step before its hold, which closes the close-on-exec descriptors: the fd
/// map's descriptor reaches the program.
///
/// Mutant: the hold runs before the fd map (its walk closes the map's source, and the map's step fails).
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_held_child_runs_every_step_before_its_hold() {
    use std::os::fd::AsFd;

    use crate::child::spawn::fork_exec::{self, CloneOptions, Handlers, StepFailure};
    use crate::child::spawn::hold::{Hold, PidfdEdge, HELD_LEN};
    use crate::child::spawn::moved_channel::{await_move, Execed, GateReader, MoveOutcome};
    use crate::os_process::linux::fork::{fork_with_pidfd, CloneKind};

    let mut steps = InChild::default();
    let (mut mapped_read, mapped_write) = std::io::pipe().expect("pipe");
    // A number above every descriptor open here.
    let mapped_fd = mapped_read.as_raw_fd() + 8;
    fd_map::install(&mut steps, BTreeMap::from([(mapped_fd, OwnedFd::from(mapped_write))]))
        .expect("install the mapping");
    let script = format!("echo mapped > /dev/fd/{mapped_fd}");
    let program = fork_exec::fork_exec_tests::program("/bin/sh", &["sh", "-c", &script], &[]);
    let gate =
        super::super::fork_spawn::prepare_hold(&crate::identity::HostKernel, &mut steps, &program).expect("the hold");
    let keep_off = steps.mapped_fds();
    let lock = super::super::spawn_lock();
    // SAFETY: this thread holds `spawn_lock`; the steps are `InChild`'s.
    let spawned = unsafe {
        fork_exec::spawn(
            CloneOptions {
                kind: CloneKind::Plain,
                handlers: Handlers::Reset,
                parent_end: Some(gate.as_raw_fd()),
            },
            fork_with_pidfd,
            &program,
            &keep_off,
            &mut |reporter| {
                steps.run(reporter).map_err(|failed| StepFailure {
                    kind: 1,
                    value: failed.error.raw_os_error().unwrap_or(libc::EINVAL) as u16,
                })
            },
            126,
        )
    }
    .unwrap_or_else(|e| panic!("the held spawn failed: {e:?}"));
    // The parent's copies, the hold's among them.
    drop(steps);
    drop(lock);
    let fork_exec::Spawned { child, mut status } = spawned;
    let outcome = await_move(
        &mut GateReader::new(gate.as_fd(), HELD_LEN),
        &mut status,
        &PidfdEdge(child.pidfd.as_fd()),
    );
    assert!(matches!(outcome, MoveOutcome::Moved), "{outcome:?}");
    let mut wait = Hold::new(gate, status, child.pid as u32)
        .release()
        .expect("the release");
    let execed = crate::os_process::drive::run_until_done(&mut wait)
        .expect("the wait")
        .expect("the program started");
    assert!(matches!(execed, Execed::Started), "{execed:?}");
    let mut mapped = String::new();
    mapped_read.read_to_string(&mut mapped).expect("read the mapped pipe");
    assert_eq!(mapped, "mapped\n", "the fd map lands the pipe on fd {mapped_fd}");
    assert_eq!(crate::test_support::exit_status(&child), 0);
}

/// A mapping whose source already sits on its target number keeps its descriptor across the mark: the
/// map clears the flag the mark set, in place.
///
/// Mutant: the mark runs after the fd map (the mapped descriptor closes at `exec`).
#[skuld::test]
fn a_mapping_on_its_own_number_survives_the_mark() {
    #[cfg(target_os = "linux")]
    use crate::os_process::linux::fd_walk::FdListing;
    #[cfg(target_os = "macos")]
    use crate::os_process::macos::fd_walk::FdListing;

    let (mut mapped_read, mapped_write) = std::io::pipe().expect("pipe");
    let mapped_fd = mapped_write.as_raw_fd();
    let script = format!("echo mapped >&{mapped_fd}");
    let add = |steps: &mut InChild| {
        fd_map::install(steps, BTreeMap::from([(mapped_fd, OwnedFd::from(mapped_write))]))
            .expect("install the mapping");
        #[cfg(target_os = "linux")]
        let listing = FdListing::open(&crate::identity::HostKernel, &[]);
        #[cfg(target_os = "macos")]
        let listing = FdListing::open();
        steps.close_inherited(listing.expect("the listing"));
    };
    #[cfg(target_os = "linux")]
    {
        let mut steps = InChild::default();
        add(&mut steps);
        // The spawn closes the parent's copy: the pipe reads EOF once the child is done with its own.
        let started = super::spawn_sh(&script, steps).expect("spawn");
        assert_eq!(super::exit_code(&started), Some(0));
    }
    #[cfg(target_os = "macos")]
    {
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c").arg(&script);
        super::register_alone(&mut cmd, add);
        let mut child = crate::test_child::StdChild::spawn(&mut cmd);
        let status = child.wait().expect("wait");
        drop(cmd);
        assert!(status.success(), "{status:?}");
    }
    let mut mapped = String::new();
    mapped_read.read_to_string(&mut mapped).expect("read the mapped pipe");
    assert_eq!(mapped, "mapped\n", "the mapping on fd {mapped_fd} reaches the program");
}
