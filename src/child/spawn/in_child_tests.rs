use std::collections::BTreeMap;
#[cfg(target_os = "linux")]
use std::io::Read as _;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;

use super::InChild;
use crate::child::spawn::fd_map;

/// One line from `pipe`, without its newline. A pipe whose every write end is closed gives `""`.
fn line_from(pipe: std::io::PipeReader) -> String {
    use std::io::BufRead as _;

    let mut line = String::new();
    std::io::BufReader::new(pipe).read_line(&mut line).expect("read a line");
    line.trim_end_matches('\n').to_owned()
}

/// Every step the spawn's child carries takes effect, through the ordinary spawn's entry. The steps are
/// added in the reverse of the order they run in, so a child that ran them in the order they were added
/// fails too: on Linux the fd map targets the descriptor the placement step writes to, and a map that ran
/// first would take the "0" and leave `cgroup.procs` empty. Rows: the directory the child enters, its own
/// session, its stdout and its fd mapping; on Linux its cgroup placement (a pipe stands in for
/// `cgroup.procs`), on macOS the marker descriptor it keeps open across `exec`. A second child takes the
/// process group step, which a session leader cannot.
///
/// The other pairs of steps are not observable from outside the child, so no row pins them: the session
/// leaves the directory and the placement write alone, and a map that ran before `preserve` would leave the
/// same descriptors behind, since `dup2` clears `FD_CLOEXEC` itself.
///
/// Mutant: the process group step is skipped.
#[skuld::test]
fn every_in_child_step_takes_effect() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut steps = InChild::default();
    let (stdin_read, stdin_write) = std::io::pipe().expect("pipe");
    let (stdout_read, stdout_write) = std::io::pipe().expect("pipe");
    #[cfg(target_os = "linux")]
    let mut leaf = {
        let leaf_path = dir.path().join("leaf");
        std::fs::create_dir(&leaf_path).expect("create the leaf");
        crate::containment::cgroup::CgroupLeaf::for_test_at(leaf_path)
    };
    #[cfg(target_os = "linux")]
    let (mut procs_read, procs_write) = std::io::pipe().expect("pipe");
    #[cfg(target_os = "macos")]
    let (marker_read, marker_write) = std::io::pipe().expect("pipe");
    let (mapped_read, mapped_write) = std::io::pipe().expect("pipe");
    // The descriptor the placement step writes to.
    #[cfg(target_os = "linux")]
    let mapped_fd = procs_write.as_raw_fd();
    // A number above every descriptor open here, so the map cannot replace the marker, whose number the
    // pipe's allocation decides.
    #[cfg(target_os = "macos")]
    let mapped_fd = mapped_read.as_raw_fd().max(marker_write.as_raw_fd()) + 8;

    steps.map_stdio(fd_map::Plan::stdio(BTreeMap::from([
        (0, OwnedFd::from(stdin_read)),
        (1, OwnedFd::from(stdout_write)),
    ])));
    fd_map::install(&mut steps, BTreeMap::from([(mapped_fd, OwnedFd::from(mapped_write))]))
        .expect("install the mapping");
    let script = format!("pwd -P; echo mapped > /dev/fd/{mapped_fd}");
    #[cfg(target_os = "macos")]
    let script = format!("{script}; echo marker > /dev/fd/{}", marker_write.as_raw_fd());
    let script = format!("{script}; read _ignored || true");
    #[cfg(target_os = "macos")]
    steps.preserve(OwnedFd::from(marker_write));
    #[cfg(target_os = "linux")]
    // SAFETY: `procs_write` stays open until the spawn has returned.
    unsafe {
        steps.place(procs_write.as_raw_fd(), false)
    };
    steps.session();
    steps.enter(std::ffi::CString::new(dir.path().as_os_str().as_bytes()).expect("no NUL"));

    #[cfg(target_os = "linux")]
    let started = super::spawn_sh_placed(&script, steps, &mut leaf).expect("spawn");
    #[cfg(target_os = "macos")]
    let started = super::spawn_sh(&script, steps).expect("spawn");

    #[cfg(target_os = "linux")]
    {
        // The parent's copy: the pipe reads EOF once the child's own is gone.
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
    }
    assert_eq!(
        std::path::Path::new(&line_from(stdout_read)),
        dir.path().canonicalize().expect("canonicalize"),
        "the child runs in the directory the enter step chose, and its stdout is the pipe's"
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
    let pid = started.pid as libc::pid_t;
    // SAFETY: `getsid` reads only its argument.
    assert_eq!(
        unsafe { libc::getsid(pid) },
        pid,
        "the session step makes the child a session leader"
    );
    drop(stdin_write);
    assert_eq!(super::exit_code(&started), Some(0));

    // The process group cannot share the child above: `setsid` refuses a group leader.
    let (stdin_read, stdin_write) = std::io::pipe().expect("pipe");
    let mut steps = InChild::default();
    steps.map_stdio(fd_map::Plan::stdio(BTreeMap::from([(0, OwnedFd::from(stdin_read))])));
    steps.process_group();
    let started = super::spawn_sh("read _ignored || true", steps).expect("spawn");
    let pid = started.pid as libc::pid_t;
    // SAFETY: `getpgid` reads only its argument; the child is unreaped, so `pid` is still its own.
    assert_eq!(
        unsafe { libc::getpgid(pid) },
        pid,
        "the process group step makes the child lead a group of its own"
    );
    drop(stdin_write);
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
        let (_read, write) = std::io::pipe().expect("pipe");
        let mut steps = InChild::default();
        steps.map_stdio(fd_map::Plan::stdio(BTreeMap::from([(1, OwnedFd::from(write))])));
        assert!(!steps.is_empty(), "is_empty ignores the stdio plan");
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

/// A start-suspended macOS child gets the environment std gives an ordinary child of the same command, for a
/// reading that carries a name twice with nothing changing it.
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
    let (std_cmd, ()) =
        crate::child::spawn::build_std_command_with(&cmd, &mut InChild::default(), &env, |_| ()).expect("build");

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
    let exec = crate::child::spawn::invocation(&cmd)
        .and_then(|invocation| invocation.find(&env, cmd.get_on_lookup_error()))
        .expect("an absolute name is found");
    let program = crate::child::spawn::suspended_program(&exec, &env).expect("no NUL");
    assert_eq!(envp_strings(&program.envp), ordinary, "the program's exec");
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
        &mut PidfdEdge(child.pidfd.as_fd()),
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

    let (mapped_read, mapped_write) = std::io::pipe().expect("pipe");
    let mapped_fd = mapped_write.as_raw_fd();
    let mut steps = InChild::default();
    fd_map::install(&mut steps, BTreeMap::from([(mapped_fd, OwnedFd::from(mapped_write))]))
        .expect("install the mapping");
    #[cfg(target_os = "linux")]
    let listing = FdListing::open(&crate::identity::HostKernel, &[]);
    #[cfg(target_os = "macos")]
    let listing = FdListing::open();
    steps.close_inherited(listing.expect("the listing"));
    // The spawn closes the parent's copy: the pipe reads EOF once the child is done with its own.
    let started = super::spawn_sh(&format!("echo mapped >&{mapped_fd}"), steps).expect("spawn");
    assert_eq!(super::exit_code(&started), Some(0));
    assert_eq!(
        line_from(mapped_read),
        "mapped",
        "the mapping on fd {mapped_fd} reaches the program"
    );
}
