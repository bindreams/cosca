//! macOS: `Command::spawn_suspended_with(SuspendMode::StartSuspended)`, on real children.
//!
//! The program of most tests is `/usr/bin/touch <marker>`: the marker exists once the program has
//! run, and never before. The lib's own tests (`src/child/suspended_macos_tests.rs`) state the
//! kernel's reads for the spawn's wait for the stop.
//!
//! The parent-death tests re-exec this binary as the parent (`frozen_parent_main`): it spawns the
//! frozen child, reports its pid, and is killed with `SIGKILL`. A child left frozen is killed by the
//! test, by the pid the parent reported.

#[cfg(target_os = "macos")]
use std::io::{BufRead, BufReader, Read};
#[cfg(target_os = "macos")]
use std::path::{Path, PathBuf};

#[cfg(target_os = "macos")]
#[path = "common/mod.rs"]
mod common;

#[cfg(target_os = "macos")]
use cosca::{ContainMode, SuspendMode, Suspension};

/// Set on the re-exec'd parent to `<parent pid>:<row>:<marker path>`; `main` then runs
/// [`frozen_parent_main`] instead of skuld.
#[cfg(target_os = "macos")]
const FROZEN_PARENT_ENV: &str = "COSCA_TESTCFG_FROZEN_PARENT";

/// A frozen spawn of `/usr/bin/touch marker`.
#[cfg(target_os = "macos")]
fn touch(marker: &Path) -> cosca::Command {
    let mut cmd = common::command(common::Console::Hidden);
    cmd.args([Path::new("/usr/bin/touch"), marker]);
    cmd
}

/// A temporary directory, and the path of the marker [`touch`] makes in it.
#[cfg(target_os = "macos")]
fn marker() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let marker = dir.path().join("ran");
    (dir, marker)
}

/// Whether `pid` is stopped (`SSTOP`), by one `proc_pidinfo` read.
#[cfg(target_os = "macos")]
fn is_stopped(pid: u32) -> bool {
    // SAFETY: all-zero is a valid `proc_bsdshortinfo`.
    let mut info: libc::proc_bsdshortinfo = unsafe { std::mem::zeroed() };
    let size = libc::c_int::try_from(std::mem::size_of::<libc::proc_bsdshortinfo>()).expect("fits");
    // SAFETY: `info` is writable for `size` bytes.
    let wrote = unsafe {
        libc::proc_pidinfo(
            libc::c_int::try_from(pid).expect("a pid fits"),
            libc::PROC_PIDT_SHORTBSDINFO,
            0,
            std::ptr::addr_of_mut!(info).cast(),
            size,
        )
    };
    assert_eq!(
        wrote,
        size,
        "read pid {pid}'s state: {}",
        std::io::Error::last_os_error()
    );
    info.pbsi_status == libc::SSTOP
}

// The spawn and resume =====

#[cfg(target_os = "macos")]
#[skuld::test]
fn start_suspended_program_runs_only_after_resume() {
    let (_dir, marker) = marker();
    let frozen = touch(&marker)
        .spawn_suspended_with(SuspendMode::StartSuspended)
        .expect("spawn start-suspended");

    assert!(is_stopped(frozen.pid()), "the child is stopped when the spawn returns");
    assert!(!marker.exists(), "the program has not run before resume");

    let status = frozen.resume().expect("resume").wait().expect("wait");
    assert!(status.success(), "{status:?}");
    assert!(marker.exists(), "the program ran after resume");
}

#[cfg(target_os = "macos")]
#[skuld::test]
fn start_suspended_reports_id_and_containment_before_resume() {
    let (_dir, marker) = marker();
    let mut cmd = touch(&marker);
    cmd.contain();
    let frozen = cmd
        .spawn_suspended_with(SuspendMode::StartSuspended)
        .expect("spawn start-suspended");

    let id = frozen.id().expect("the frozen child's identity");
    assert_eq!(frozen.containment(), common::contain_without_cgroup_gives());
    assert!(!marker.exists(), "the program has not run before resume");

    let child = frozen.resume().expect("resume");
    assert_eq!(child.id(), Some(id), "the resumed child is the frozen one");
    assert!(child.wait().expect("wait").success());
}

#[cfg(target_os = "macos")]
#[skuld::test]
fn start_suspended_reports_start_suspended() {
    let (_dir, marker) = marker();
    let frozen = touch(&marker)
        .spawn_suspended_with(SuspendMode::StartSuspended)
        .expect("spawn start-suspended");

    assert_eq!(frozen.suspension(), Suspension::StartSuspended);
}

/// A resume right after the spawn returns runs the child. A smoke test only: the window the spawn's
/// wait for the stop closes lies inside the kernel's `exec`, so one run of this shows little; the
/// lib's `spawn_returns_only_after_the_child_is_seen_stopped` proves the wait.
#[cfg(target_os = "macos")]
#[skuld::test]
fn start_suspended_resume_right_after_spawn_runs() {
    let (_dir, marker) = marker();
    let child = touch(&marker)
        .spawn_suspended_with(SuspendMode::StartSuspended)
        .expect("spawn start-suspended")
        .resume()
        .expect("resume");

    assert!(child.wait().expect("wait").success());
    assert!(marker.exists(), "the program ran");
}

/// The program prints its argv, its directory, its environment and its open descriptors, and
/// writes `mapped` to descriptor 5.
#[cfg(target_os = "macos")]
const SHOW: &str =
    "#!/bin/sh\nprintf '%s\\n' \"$0\" \"$@\"\npwd -P\n/usr/bin/env | /usr/bin/sort\n/bin/ls /dev/fd\necho mapped >&5\n";

/// A `./show a 'b c'` in `dir` contained under `mode` (so the nesting marker is added, and the fd
/// marker inherited), with only `ONLY=1` in its environment, its stdout piped and descriptor 5
/// mapped to `mapped`.
#[cfg(target_os = "macos")]
fn show(dir: &Path, mode: ContainMode, mapped: &Path) -> cosca::Command {
    let mut cmd = common::command(common::Console::Hidden);
    cmd.args(["./show", "a", "b c"])
        .current_dir(dir)
        .env_clear()
        .env("ONLY", "1")
        .contain_with(mode);
    cmd.stdout(cosca::Stdio::pipe()).expect("stdout pipe");
    let file = std::fs::File::create(mapped).expect("create the mapped file");
    cmd.fd(5, cosca::Stdio::from_file(file)).expect("map descriptor 5");
    cmd
}

/// What the program reads of its argv, environment, directory and open descriptors is what
/// [`spawn`] gives it, for a relative program found against `current_dir`, a cleared environment
/// with one variable, the nesting marker and a mapped descriptor, under `Strongest` and under
/// `TreeWalk` (whose only mechanism on macOS is the inherited fd marker).
///
/// [`spawn`]: cosca::Command::spawn
#[cfg(target_os = "macos")]
#[skuld::test]
fn start_suspended_gives_the_argv_environment_directory_and_descriptors_spawn_gives() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().expect("tempdir");
    let script = dir.path().join("show");
    std::fs::write(&script, SHOW).expect("write the program");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let mapped = dir.path().join("mapped");

    for mode in [ContainMode::Strongest, ContainMode::TreeWalk] {
        let spawned = show(dir.path(), mode, &mapped).output().expect("spawn");
        assert!(spawned.status.success(), "{mode:?}: {spawned:?}");
        assert_eq!(
            std::fs::read_to_string(&mapped).expect("read"),
            "mapped\n",
            "{mode:?}: spawn"
        );

        let mut child = show(dir.path(), mode, &mapped)
            .spawn_suspended_with(SuspendMode::StartSuspended)
            .expect("spawn start-suspended")
            .resume()
            .expect("resume");
        let mut held = Vec::new();
        child
            .stdout()
            .expect("piped stdout")
            .read_to_end(&mut held)
            .expect("read the program's output");
        assert!(child.wait().expect("wait").success(), "{mode:?}");

        let text = String::from_utf8_lossy(&held);
        assert!(text.contains("ONLY=1"), "{mode:?}: {text}");
        assert_eq!(
            std::fs::read_to_string(&mapped).expect("read"),
            "mapped\n",
            "{mode:?}: start-suspended"
        );
        assert_eq!(
            text,
            String::from_utf8_lossy(&spawned.stdout),
            "{mode:?}: start-suspended against spawn"
        );
    }
}

/// A file with no `#!` and no Mach-O header, which `exec` refuses with `ENOEXEC`, runs through
/// `/bin/sh`, as `spawn` runs it.
#[cfg(target_os = "macos")]
#[skuld::test]
fn start_suspended_runs_a_file_without_shebang_through_sh() {
    use std::os::unix::fs::PermissionsExt as _;

    let (dir, marker) = marker();
    let script = dir.path().join("plain");
    std::fs::write(&script, format!("/usr/bin/touch '{}'\n", marker.display())).expect("write the file");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("chmod");

    let mut cmd = common::command(common::Console::Hidden);
    cmd.args([&script]);
    let status = cmd
        .spawn_suspended_with(SuspendMode::StartSuspended)
        .expect("spawn start-suspended")
        .resume()
        .expect("resume")
        .wait()
        .expect("wait");

    assert!(status.success(), "{status:?}");
    assert!(marker.exists(), "the file ran through /bin/sh");
}

/// A file with no `#!` given arguments, one with a space, gets through `/bin/sh` the `$0` and `$@`
/// that `spawn` gives it.
#[cfg(target_os = "macos")]
#[skuld::test]
fn start_suspended_gives_a_file_without_shebang_the_argv_spawn_gives() {
    use std::ffi::OsStr;
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().expect("tempdir");
    let script = dir.path().join("plain");
    std::fs::write(&script, "printf '%s\\n' \"$0\" \"$@\"\n").expect("write the file");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let command = || {
        let mut cmd = common::command(common::Console::Hidden);
        cmd.args([script.as_os_str(), OsStr::new("a"), OsStr::new("b c")]);
        cmd.stdout(cosca::Stdio::pipe()).expect("stdout pipe");
        cmd
    };

    let spawned = command().output().expect("spawn");
    assert!(spawned.status.success(), "{spawned:?}");
    let mut child = command()
        .spawn_suspended_with(SuspendMode::StartSuspended)
        .expect("spawn start-suspended")
        .resume()
        .expect("resume");
    let mut held = String::new();
    child
        .stdout()
        .expect("piped stdout")
        .read_to_string(&mut held)
        .expect("read the program's output");
    assert!(child.wait().expect("wait").success(), "{held}");

    assert_eq!(held.lines().skip(1).collect::<Vec<_>>(), ["a", "b c"], "{held}");
    assert_eq!(
        held,
        String::from_utf8_lossy(&spawned.stdout),
        "start-suspended against spawn"
    );
}

/// A file whose `#!` names an interpreter that does not exist fails the frozen spawn as it fails
/// `spawn`: with the same OS error, and not started.
///
/// Mutant: the frozen exec retries through `/bin/sh` on any failure, which runs the file.
#[cfg(target_os = "macos")]
#[skuld::test]
fn start_suspended_of_a_file_whose_interpreter_is_missing_fails_as_spawn_fails() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().expect("tempdir");
    let script = dir.path().join("orphan");
    std::fs::write(&script, "#!/cosca-no-such-interpreter\n").expect("write the file");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let command = || {
        let mut cmd = common::command(common::Console::Hidden);
        cmd.args([&script]);
        cmd
    };

    let Err(spawned) = command().spawn() else {
        panic!("spawn ran a file whose interpreter is missing");
    };
    let Err(frozen) = command().spawn_suspended_with(SuspendMode::StartSuspended) else {
        panic!("the frozen spawn made a child of a file whose interpreter is missing");
    };

    assert_eq!(spawned.fate(), None, "spawn: not started: {spawned:?}");
    assert_eq!(frozen.fate(), None, "start-suspended: not started: {frozen:?}");
    let code = cosca::error::first_os_code(&spawned);
    assert!(code.is_some(), "spawn's error carries the OS error: {spawned:?}");
    assert_eq!(
        cosca::error::first_os_code(&frozen),
        code,
        "start-suspended against spawn: {frozen:?}"
    );
}

/// A bare name runs the file the parent finds on the child's `PATH`, with `argv[0]` as written.
#[cfg(target_os = "macos")]
#[skuld::test]
fn start_suspended_runs_a_bare_name_found_on_path() {
    const NAME: &str = "cosca-suspended-tool";
    let dir = tempfile::tempdir().expect("tempdir");
    let tool = dir.path().join(NAME);
    std::fs::copy(common::testbin(), &tool).expect("copy the testbin");

    let mut cmd = common::command(common::Console::Hidden);
    cmd.args([NAME, "argv0-report"]).env("PATH", dir.path());
    cmd.stdout(cosca::Stdio::pipe()).expect("stdout pipe");
    let mut child = cmd
        .spawn_suspended_with(SuspendMode::StartSuspended)
        .expect("spawn start-suspended")
        .resume()
        .expect("resume");
    let mut out = String::new();
    child
        .stdout()
        .expect("piped stdout")
        .read_to_string(&mut out)
        .expect("read the program's output");
    assert!(child.wait().expect("wait").success(), "{out}");

    assert_eq!(out.lines().next(), Some(format!("argv0={NAME}").as_str()), "{out}");
    let image = out
        .lines()
        .find_map(|line| line.strip_prefix("image="))
        .unwrap_or_else(|| panic!("no image line: {out}"));
    assert_eq!(
        std::fs::canonicalize(image).expect("canonicalize the image"),
        std::fs::canonicalize(&tool).expect("canonicalize the copy"),
        "the file found on PATH ran"
    );
}

/// Every containment a frozen spawn takes, and none.
#[cfg(target_os = "macos")]
const MODES: [Option<ContainMode>; 5] = [
    Some(ContainMode::Strongest),
    Some(ContainMode::BestEffort),
    Some(ContainMode::Session),
    Some(ContainMode::TreeWalk),
    None,
];

/// A frozen child dropped before `resume` is killed and reaped, under every containment and
/// whatever its command's `kill_on_drop`, and its program never runs.
///
/// Mutant: the frozen spawn keeps the command's `kill_on_drop(false)` instead of forcing it on.
#[cfg(target_os = "macos")]
#[skuld::test]
fn unresumed_drop_kills_and_reaps() {
    for mode in MODES {
        for kill_on_drop in [true, false] {
            let (_dir, marker) = marker();
            let mut cmd = touch(&marker);
            cmd.kill_on_drop(kill_on_drop);
            if let Some(mode) = mode {
                cmd.contain_with(mode);
            }
            let frozen = cmd
                .spawn_suspended_with(SuspendMode::StartSuspended)
                .expect("spawn start-suspended");
            let id = frozen.id().expect("the frozen child's identity");

            drop(frozen);

            assert_eq!(
                id.exists(),
                cosca::identity::Existence::Gone,
                "{mode:?}, kill_on_drop({kill_on_drop}): the drop killed and reaped the child"
            );
            assert!(
                !marker.exists(),
                "{mode:?}, kill_on_drop({kill_on_drop}): the program never ran"
            );
        }
    }
}

/// A resumed child whose command had `kill_on_drop(false)` is left running by its drop, under
/// every containment: it still echoes what it is sent. The test then kills and reaps it.
///
/// Mutant: `resume` leaves the frozen spawn's forced `kill_on_drop` on.
#[cfg(target_os = "macos")]
#[skuld::test]
fn resumed_drop_with_kill_on_drop_off_leaves_the_child_running() {
    use std::io::Write as _;

    for mode in MODES {
        let mut cmd = common::command(common::Console::Hidden);
        cmd.args(["/bin/cat"]).kill_on_drop(false);
        if let Some(mode) = mode {
            cmd.contain_with(mode);
        }
        cmd.stdin(cosca::Stdio::pipe()).expect("stdin pipe");
        cmd.stdout(cosca::Stdio::pipe()).expect("stdout pipe");
        let mut child = cmd
            .spawn_suspended_with(SuspendMode::StartSuspended)
            .expect("spawn start-suspended")
            .resume()
            .expect("resume");
        let pid = child.pid();
        let mut stdin = child.stdin().expect("piped stdin");
        let mut stdout = BufReader::new(child.stdout().expect("piped stdout"));

        drop(child);

        stdin.write_all(b"alive\n").expect("write to the child");
        let mut line = String::new();
        stdout.read_line(&mut line).expect("read from the child");
        assert_eq!(line, "alive\n", "{mode:?}: the child runs after the drop");

        // SAFETY: `pid` is this test's own unreaped child.
        let killed = unsafe { libc::kill(libc::pid_t::try_from(pid).expect("a pid fits"), libc::SIGKILL) };
        assert_eq!(killed, 0, "{mode:?}: kill: {}", std::io::Error::last_os_error());
        let mut status = 0;
        // SAFETY: as above; this blocks until the killed child exits.
        let reaped = unsafe { libc::waitpid(libc::pid_t::try_from(pid).expect("a pid fits"), &mut status, 0) };
        assert_eq!(
            u32::try_from(reaped).ok(),
            Some(pid),
            "{mode:?}: waitpid: {}",
            std::io::Error::last_os_error()
        );
    }
}

// Parent death =====

/// How the re-exec'd parent spawns its frozen child.
#[cfg(target_os = "macos")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Row {
    Strongest,
    BestEffort,
    /// `Strongest`, from a parent that ignores `SIGHUP`, which the child inherits.
    StrongestHupIgnored,
    Session,
    TreeWalk,
    Uncontained,
    /// No containment, from a parent that leads its own process group, which the child shares: as
    /// a job an interactive shell starts.
    UncontainedFromGroupLeader,
}

#[cfg(target_os = "macos")]
impl Row {
    const ALL: [Row; 7] = [
        Row::Strongest,
        Row::BestEffort,
        Row::StrongestHupIgnored,
        Row::Session,
        Row::TreeWalk,
        Row::Uncontained,
        Row::UncontainedFromGroupLeader,
    ];

    fn name(self) -> &'static str {
        match self {
            Row::Strongest => "strongest",
            Row::BestEffort => "best-effort",
            Row::StrongestHupIgnored => "strongest-hup-ignored",
            Row::Session => "session",
            Row::TreeWalk => "tree-walk",
            Row::Uncontained => "uncontained",
            Row::UncontainedFromGroupLeader => "uncontained-from-group-leader",
        }
    }

    fn mode(self) -> Option<ContainMode> {
        match self {
            Row::Strongest | Row::StrongestHupIgnored => Some(ContainMode::Strongest),
            Row::BestEffort => Some(ContainMode::BestEffort),
            Row::Session => Some(ContainMode::Session),
            Row::TreeWalk => Some(ContainMode::TreeWalk),
            Row::Uncontained | Row::UncontainedFromGroupLeader => None,
        }
    }

    fn ignores_hup(self) -> bool {
        match self {
            Row::StrongestHupIgnored => true,
            Row::Strongest
            | Row::BestEffort
            | Row::Session
            | Row::TreeWalk
            | Row::Uncontained
            | Row::UncontainedFromGroupLeader => false,
        }
    }

    fn leads_group(self) -> bool {
        match self {
            Row::UncontainedFromGroupLeader => true,
            Row::Strongest
            | Row::BestEffort
            | Row::StrongestHupIgnored
            | Row::Session
            | Row::TreeWalk
            | Row::Uncontained => false,
        }
    }

    /// The leader of the child's process group, for a row whose group the parent's death orphans.
    fn orphaned_group_leader(self, child: u32, parent: u32) -> Option<u32> {
        match self {
            Row::Strongest | Row::BestEffort | Row::StrongestHupIgnored => Some(child),
            Row::UncontainedFromGroupLeader => Some(parent),
            Row::Session | Row::TreeWalk | Row::Uncontained => None,
        }
    }

    fn named(name: &str) -> Row {
        Row::ALL
            .into_iter()
            .find(|row| row.name() == name)
            .unwrap_or_else(|| panic!("no row is named {name:?}"))
    }
}

/// The frozen child of a parent that is gone. Killed by its pid when dropped, so no test leaves it.
#[cfg(target_os = "macos")]
struct Orphan {
    process: cosca::Process,
    pid: u32,
}

#[cfg(target_os = "macos")]
impl Drop for Orphan {
    fn drop(&mut self) {
        if let Err(e) = self.process.kill() {
            eprintln!("could not kill the frozen child {}: {e}", self.pid);
        }
    }
}

/// A process killed when dropped.
#[cfg(target_os = "macos")]
struct Killed(std::process::Child);

#[cfg(target_os = "macos")]
impl Drop for Killed {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Re-exec this binary as a parent that spawns `touch` frozen as `row` says, then `SIGKILL` it.
/// Returns the frozen child, opened while the parent held it, and the marker. A row whose group the
/// parent's death orphans is checked to have that group's leader, before the kill: a child left in
/// a group that is not orphaned would stay frozen, and the wait for its end would never return.
#[cfg(target_os = "macos")]
fn parent_dies_while_frozen(row: Row) -> (Orphan, tempfile::TempDir, PathBuf) {
    let (dir, marker) = marker();
    let mut cmd = common::test_reexec::command(std::env::current_exe().expect("this test binary"));
    cmd.env(
        FROZEN_PARENT_ENV,
        format!("{}:{}:{}", std::process::id(), row.name(), marker.display()),
    )
    .stdin(std::process::Stdio::null())
    .stdout(std::process::Stdio::piped());
    let mut parent = Killed(common::spawn_locked(&mut cmd).expect("spawn the parent"));

    let mut line = String::new();
    BufReader::new(parent.0.stdout.take().expect("piped stdout"))
        .read_line(&mut line)
        .expect("read the parent's report");
    let pid: u32 = line
        .trim()
        .strip_prefix("pid=")
        .and_then(|pid| pid.parse().ok())
        .unwrap_or_else(|| panic!("{row:?}: the parent reported {line:?}"));
    let process = cosca::Process::open_pid(pid)
        .expect("open the frozen child")
        .expect("the frozen child exists");
    let orphan = Orphan { process, pid };
    if let Some(leader) = row.orphaned_group_leader(pid, parent.0.id()) {
        // SAFETY: `getpgid` has no preconditions.
        let group = unsafe { libc::getpgid(libc::pid_t::try_from(pid).expect("a pid fits")) };
        assert_eq!(
            group,
            libc::pid_t::try_from(leader).expect("a pid fits"),
            "{row:?}: the child's group is led by {leader}"
        );
    }

    parent.0.kill().expect("kill the parent");
    let status = parent.0.wait().expect("reap the parent");
    {
        use std::os::unix::process::ExitStatusExt as _;
        assert_eq!(status.signal(), Some(libc::SIGKILL), "{row:?}: {status:?}");
    }
    (orphan, dir, marker)
}

/// The parent's death orphans the child's process group, and the kernel sends the group `SIGHUP`
/// and `SIGCONT`: the child dies of the `SIGHUP` before its first instruction.
#[cfg(target_os = "macos")]
fn assert_killed_and_never_ran(row: Row) {
    let (orphan, _dir, marker) = parent_dies_while_frozen(row);
    orphan.process.wait().expect("wait for the child's end");
    assert!(!marker.exists(), "{row:?}: the program never ran");
}

/// Nothing signals the child when its parent dies: it stays frozen until the test kills it.
#[cfg(target_os = "macos")]
fn assert_left_frozen(row: Row) {
    let (orphan, _dir, marker) = parent_dies_while_frozen(row);
    assert!(is_stopped(orphan.pid), "{row:?}: the child stays frozen");
    assert!(!marker.exists(), "{row:?}: the program never ran");
}

#[cfg(target_os = "macos")]
#[skuld::test]
fn parent_death_kills_a_strongest_frozen_child() {
    assert_killed_and_never_ran(Row::Strongest);
}

#[cfg(target_os = "macos")]
#[skuld::test]
fn parent_death_kills_a_best_effort_frozen_child() {
    assert_killed_and_never_ran(Row::BestEffort);
}

/// The documented corner: a child that inherited `SIGHUP` ignored survives the orphaned group's
/// `SIGHUP`, and its `SIGCONT` starts the program.
#[cfg(target_os = "macos")]
#[skuld::test]
fn parent_death_with_sighup_ignored_lets_the_program_run() {
    let (orphan, _dir, marker) = parent_dies_while_frozen(Row::StrongestHupIgnored);
    orphan.process.wait().expect("wait for the program's end");
    assert!(marker.exists(), "the program ran");
}

#[cfg(target_os = "macos")]
#[skuld::test]
fn parent_death_leaves_a_session_frozen_child_frozen() {
    assert_left_frozen(Row::Session);
}

#[cfg(target_os = "macos")]
#[skuld::test]
fn parent_death_leaves_a_tree_walk_frozen_child_frozen() {
    assert_left_frozen(Row::TreeWalk);
}

#[cfg(target_os = "macos")]
#[skuld::test]
fn parent_death_leaves_an_uncontained_frozen_child_frozen() {
    assert_left_frozen(Row::Uncontained);
}

/// An uncontained child shares its parent's group, which the death of a parent that leads it
/// orphans.
#[cfg(target_os = "macos")]
#[skuld::test]
fn parent_death_kills_an_uncontained_frozen_child_of_a_group_leader() {
    assert_killed_and_never_ran(Row::UncontainedFromGroupLeader);
}

/// The re-exec'd parent: spawns `touch marker` frozen as `row` says, prints `pid=<pid>`, and blocks
/// until it is killed, holding the frozen child.
#[cfg(target_os = "macos")]
fn frozen_parent_main(row: Row, marker: &str) -> ! {
    use std::io::Write as _;

    if row.ignores_hup() {
        // SAFETY: setting a disposition that is not a handler; this process is the parent alone.
        assert_ne!(unsafe { libc::signal(libc::SIGHUP, libc::SIG_IGN) }, libc::SIG_ERR);
    }
    if row.leads_group() {
        // SAFETY: `setpgid` has no preconditions; this moves the parent out of the test's group.
        assert_eq!(unsafe { libc::setpgid(0, 0) }, 0, "{}", std::io::Error::last_os_error());
    }
    let mut cmd = touch(Path::new(marker));
    cmd.env_remove(FROZEN_PARENT_ENV);
    cmd.stdout(cosca::Stdio::null()).expect("null stdout");
    if let Some(mode) = row.mode() {
        cmd.contain_with(mode);
    }
    let frozen = cmd
        .spawn_suspended_with(SuspendMode::StartSuspended)
        .expect("spawn the frozen child");
    let mut stdout = std::io::stdout();
    writeln!(stdout, "pid={}", frozen.pid()).expect("report");
    stdout.flush().expect("flush");
    // `frozen` is never dropped: the test kills this process.
    loop {
        std::thread::park();
    }
}

/// The row and marker if this process is the re-exec'd parent. A value whose parent pid is not this
/// process's parent was inherited, and is an error.
#[cfg(target_os = "macos")]
fn frozen_parent_role() -> Option<(Row, String)> {
    let value = std::env::var(FROZEN_PARENT_ENV).ok()?;
    // SAFETY: `getppid` has no preconditions.
    let parent = unsafe { libc::getppid() };
    let mut parts = value.splitn(3, ':');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(pid), Some(row), Some(marker)) if pid == parent.to_string() => Some((Row::named(row), marker.to_owned())),
        _ => panic!("{FROZEN_PARENT_ENV}={value:?} was inherited (this process's parent is {parent}); unset it"),
    }
}

#[path = "../src/test_harness.rs"]
mod test_harness;

fn main() {
    #[cfg(target_os = "macos")]
    if let Some((row, marker)) = frozen_parent_role() {
        frozen_parent_main(row, &marker);
    }
    #[cfg(target_os = "macos")]
    common::temp_root::apply();
    let mut runner = skuld::TestRunner::new();
    runner.libtest_names();
    runner.require_known_labels();
    runner.run()
}
