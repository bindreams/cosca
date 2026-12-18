//! `Command::spawn_suspended_with` on real children: macOS `StartSuspended`, Linux `HoldBeforeExec`.
//!
//! The program of most tests is `/usr/bin/touch <marker>`: the marker exists once the program has
//! run, and never before.
//!
//! The parent-death tests re-exec this binary twice: a session leader (`session_main`), and under it
//! the parent (`frozen_parent_main`), which spawns the suspended child, reports its pid and its
//! child's, and is killed with `SIGKILL`. The session leader keeps the parent's death from depending on
//! who reaps the orphan: the kernel sends an orphaned process group `SIGHUP` and `SIGCONT` only when
//! no member is left whose parent is in another group of the same session, and every possible reaper
//! (an ancestor that is a subreaper, a container's init, the system's init) is outside that session.
//! A child left suspended is killed by the test, through a handle it opened while the parent held the
//! child.

#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::io::{BufRead, BufReader, Read};
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::path::{Path, PathBuf};

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[path = "common/mod.rs"]
mod common;

#[cfg(target_os = "linux")]
use common::test_groups::{cgroup, Group};
#[cfg(any(target_os = "macos", target_os = "linux"))]
use cosca::{ContainMode, SuspendMode, Suspension};

/// The mode every test spawns with: the one this platform offers.
#[cfg(target_os = "macos")]
const MODE: SuspendMode = SuspendMode::StartSuspended;
#[cfg(target_os = "linux")]
const MODE: SuspendMode = SuspendMode::HoldBeforeExec;

/// Set on the re-exec'd session leader to `<its parent's pid>:<row>:<action>:<marker path>`; `main`
/// then runs [`session_main`].
#[cfg(any(target_os = "macos", target_os = "linux"))]
const FROZEN_SESSION_ENV: &str = "COSCA_TESTCFG_FROZEN_SESSION";

/// Set on the re-exec'd parent to `<its parent's pid>:<row>:<action>:<marker path>`; `main` then runs
/// [`frozen_parent_main`].
#[cfg(any(target_os = "macos", target_os = "linux"))]
const FROZEN_PARENT_ENV: &str = "COSCA_TESTCFG_FROZEN_PARENT";

/// A spawn of `/usr/bin/touch marker`.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn touch(marker: &Path) -> cosca::Command {
    let mut cmd = common::command(common::Console::Hidden);
    cmd.args([Path::new("/usr/bin/touch"), marker]);
    cmd
}

/// A temporary directory, and the path of the marker [`touch`] makes in it.
#[cfg(any(target_os = "macos", target_os = "linux"))]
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

/// The error of a suspended spawn of `cmd` whose program cannot start. macOS execs at the spawn,
/// which fails.
#[cfg(target_os = "macos")]
fn cannot_start(cmd: &mut cosca::Command) -> cosca::error::Error {
    match cmd.spawn_suspended_with(MODE) {
        Err(e) => e,
        Ok(_) => panic!("the suspended spawn made a child whose program cannot start"),
    }
}

/// The error of a suspended spawn of `cmd` whose program cannot start. The Linux held child execs at
/// `resume`, which fails.
#[cfg(target_os = "linux")]
fn cannot_start(cmd: &mut cosca::Command) -> cosca::error::Error {
    cmd.spawn_suspended_with(MODE)
        .expect("the held spawn")
        .resume()
        .expect_err("the resume of a program that cannot start")
}

// The spawn and resume =====

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[skuld::test]
fn suspended_program_runs_only_after_resume() {
    let (_dir, marker) = marker();
    let frozen = touch(&marker).spawn_suspended_with(MODE).expect("spawn suspended");

    #[cfg(target_os = "macos")]
    assert!(is_stopped(frozen.pid()), "the child is stopped when the spawn returns");
    assert!(!marker.exists(), "the program has not run before resume");

    let status = frozen.resume().expect("resume").wait().expect("wait");
    assert!(status.success(), "{status:?}");
    assert!(marker.exists(), "the program ran after resume");
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[skuld::test]
fn suspended_reports_id_and_containment_before_resume() {
    let (_dir, marker) = marker();
    let mut cmd = touch(&marker);
    common::contain_without_cgroup(&mut cmd);
    let frozen = cmd.spawn_suspended_with(MODE).expect("spawn suspended");

    let id = frozen.id().expect("the suspended child's identity");
    assert_eq!(frozen.containment(), common::contain_without_cgroup_gives());
    assert!(!marker.exists(), "the program has not run before resume");

    let child = frozen.resume().expect("resume");
    assert_eq!(child.id(), Some(id), "the resumed child is the suspended one");
    assert!(child.wait().expect("wait").success());
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[skuld::test]
fn suspended_reports_the_platforms_suspension() {
    let (_dir, marker) = marker();
    let frozen = touch(&marker).spawn_suspended_with(MODE).expect("spawn suspended");

    #[cfg(target_os = "macos")]
    assert_eq!(frozen.suspension(), Suspension::StartSuspended);
    #[cfg(target_os = "linux")]
    assert_eq!(frozen.suspension(), Suspension::HoldBeforeExec);
}

/// A resume right after the spawn returns runs the child.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[skuld::test]
fn suspended_resume_right_after_spawn_runs() {
    let (_dir, marker) = marker();
    let child = touch(&marker)
        .spawn_suspended_with(MODE)
        .expect("spawn suspended")
        .resume()
        .expect("resume");

    assert!(child.wait().expect("wait").success());
    assert!(marker.exists(), "the program ran");
}

/// The program prints its argv, its directory, its environment and its open descriptors, and
/// writes `mapped` to descriptor 5.
#[cfg(any(target_os = "macos", target_os = "linux"))]
const SHOW: &str =
    "#!/bin/sh\nprintf '%s\\n' \"$0\" \"$@\"\npwd -P\n/usr/bin/env | /usr/bin/sort\n/bin/ls /dev/fd\necho mapped >&5\n";

/// Containments the parity test spawns under: those that need no cgroup on Linux; on macOS, `Strongest` and
/// `TreeWalk` (fd marker only). The cgroup lane's test takes `Strongest` and `BestEffort` on Linux.
#[cfg(target_os = "macos")]
const PARITY_MODES: [ContainMode; 2] = [ContainMode::Strongest, ContainMode::TreeWalk];
#[cfg(target_os = "linux")]
const PARITY_MODES: [ContainMode; 2] = [ContainMode::Session, ContainMode::TreeWalk];

/// A `./show a 'b c'` in `dir` contained under `mode` (so the nesting marker is added, and on macOS
/// the fd marker inherited), with only `ONLY=1` in its environment, its stdout piped and descriptor 5
/// mapped to `mapped`.
#[cfg(any(target_os = "macos", target_os = "linux"))]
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
/// with one variable, the nesting marker and a mapped descriptor, under each of `modes`.
///
/// [`spawn`]: cosca::Command::spawn
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn assert_parity(modes: &[ContainMode]) {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().expect("tempdir");
    let script = dir.path().join("show");
    std::fs::write(&script, SHOW).expect("write the program");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let mapped = dir.path().join("mapped");

    for &mode in modes {
        let spawned = show(dir.path(), mode, &mapped).output().expect("spawn");
        assert!(spawned.status.success(), "{mode:?}: {spawned:?}");
        assert_eq!(
            std::fs::read_to_string(&mapped).expect("read"),
            "mapped\n",
            "{mode:?}: spawn"
        );

        let mut child = show(dir.path(), mode, &mapped)
            .spawn_suspended_with(MODE)
            .expect("spawn suspended")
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
            "{mode:?}: suspended"
        );
        assert_eq!(
            text,
            String::from_utf8_lossy(&spawned.stdout),
            "{mode:?}: suspended against spawn"
        );
    }
}

/// [`assert_parity`] under [`PARITY_MODES`]: on macOS `Strongest` and `TreeWalk`, on Linux `Session`
/// and `TreeWalk`.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[skuld::test]
fn suspended_gives_the_argv_environment_directory_and_descriptors_spawn_gives() {
    assert_parity(&PARITY_MODES);
}

/// [`assert_parity`] under the containments that make a cgroup on Linux.
///
/// Mutant: the held child closes a mapped descriptor before its `execve`.
#[cfg(target_os = "linux")]
#[skuld::test]
fn linux_cgroup_suspended_gives_the_argv_environment_directory_and_descriptors_spawn_gives(
    #[fixture(cgroup)] _group: &Group,
) {
    assert_parity(&[ContainMode::Strongest, ContainMode::BestEffort]);
}

/// A file with no `#!` and no Mach-O header, which `exec` refuses with `ENOEXEC`, runs through
/// `/bin/sh`, as `spawn` runs it.
#[cfg(target_os = "macos")]
#[skuld::test]
fn suspended_runs_a_file_without_shebang_through_sh() {
    use std::os::unix::fs::PermissionsExt as _;

    let (dir, marker) = marker();
    let script = dir.path().join("plain");
    std::fs::write(&script, format!("/usr/bin/touch '{}'\n", marker.display())).expect("write the file");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("chmod");

    let mut cmd = common::command(common::Console::Hidden);
    cmd.args([&script]);
    let status = cmd
        .spawn_suspended_with(MODE)
        .expect("spawn suspended")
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
fn suspended_gives_a_file_without_shebang_the_argv_spawn_gives() {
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
        .spawn_suspended_with(MODE)
        .expect("spawn suspended")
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
        "suspended against spawn"
    );
}

/// A file with no `#!` and no ELF header fails at `resume` with the `ENOEXEC` that `spawn` gives:
/// Linux has no `/bin/sh` retry. The program never runs.
///
/// Mutant: the held child's failed `execve` after the release is read as started.
#[cfg(target_os = "linux")]
#[skuld::test]
fn suspended_of_a_file_without_shebang_fails_as_spawn_fails() {
    use std::os::unix::fs::PermissionsExt as _;

    let (dir, marker) = marker();
    let script = dir.path().join("plain");
    std::fs::write(&script, format!("/usr/bin/touch '{}'\n", marker.display())).expect("write the file");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let command = || {
        let mut cmd = common::command(common::Console::Hidden);
        cmd.args([&script]);
        cmd
    };

    let Err(spawned) = command().spawn() else {
        panic!("spawn ran a file with no #! and no ELF header");
    };
    let held = cannot_start(&mut command());

    assert_eq!(
        cosca::error::first_os_code(&spawned),
        Some(libc::ENOEXEC),
        "spawn: {spawned:?}"
    );
    assert_eq!(
        cosca::error::first_os_code(&held),
        Some(libc::ENOEXEC),
        "suspended against spawn: {held:?}"
    );
    assert_eq!(held.fate(), None, "not started: {held:?}");
    assert!(!marker.exists(), "the file never ran");
}

/// A file whose `#!` names an interpreter that does not exist fails as it fails `spawn`: with the
/// same OS error, and not started. macOS fails the spawn; Linux, whose held child execs at `resume`,
/// fails the resume.
///
/// Mutant (macOS): the frozen exec retries through `/bin/sh` on any failure, which runs the file.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[skuld::test]
fn suspended_of_a_file_whose_interpreter_is_missing_fails_as_spawn_fails() {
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
    let frozen = cannot_start(&mut command());

    assert_eq!(spawned.fate(), None, "spawn: not started: {spawned:?}");
    assert_eq!(frozen.fate(), None, "suspended: not started: {frozen:?}");
    let code = cosca::error::first_os_code(&spawned);
    assert!(code.is_some(), "spawn's error carries the OS error: {spawned:?}");
    assert_eq!(
        cosca::error::first_os_code(&frozen),
        code,
        "suspended against spawn: {frozen:?}"
    );
}

/// A held program made unexecutable before `resume` fails it as `spawn` fails the same file: the
/// `execve`'s `EACCES`, not started, and the child is reaped.
///
/// Mutant: the held child's failed `execve` after the release is read as started.
#[cfg(target_os = "linux")]
#[skuld::test]
fn resume_of_a_file_made_unexecutable_is_the_error_spawn_gives() {
    use std::os::fd::AsFd as _;
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().expect("tempdir");
    let tool = dir.path().join("tool");
    std::fs::copy("/bin/true", &tool).expect("copy /bin/true");
    let command = || {
        let mut cmd = common::command(common::Console::Hidden);
        cmd.args([&tool]);
        cmd
    };
    let held = command().spawn_suspended_with(MODE).expect("the held spawn");
    let pidfd = pidfd_of(held.pid());
    std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o644)).expect("chmod");

    let err = held.resume().expect_err("an unexecutable program does not start");
    let Err(spawned) = command().spawn() else {
        panic!("spawn ran an unexecutable file");
    };

    assert!(matches!(&err, cosca::error::Error::Io(_)), "{err:?}");
    assert_eq!(cosca::error::first_os_code(&err), Some(libc::EACCES), "{err:?}");
    assert_eq!(
        cosca::error::first_os_code(&err),
        cosca::error::first_os_code(&spawned),
        "resume against spawn: {spawned:?}"
    );
    assert_eq!(err.fate(), None, "not started: {err:?}");
    assert_eq!(
        rustix::process::waitid(
            rustix::process::WaitId::PidFd(pidfd.as_fd()),
            rustix::process::WaitIdOptions::EXITED | rustix::process::WaitIdOptions::NOHANG,
        )
        .err(),
        Some(rustix::io::Errno::CHILD),
        "the child was reaped"
    );
}

/// A bare name runs the file the parent finds on the child's `PATH`, with `argv[0]` as written.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[skuld::test]
fn suspended_runs_a_bare_name_found_on_path() {
    const NAME: &str = "cosca-suspended-tool";
    let dir = tempfile::tempdir().expect("tempdir");
    let tool = dir.path().join(NAME);
    std::fs::copy(common::testbin(), &tool).expect("copy the testbin");

    let mut cmd = common::command(common::Console::Hidden);
    cmd.args([NAME, "argv0-report"]).env("PATH", dir.path());
    cmd.stdout(cosca::Stdio::pipe()).expect("stdout pipe");
    let mut child = cmd
        .spawn_suspended_with(MODE)
        .expect("spawn suspended")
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

/// Every containment a suspended spawn takes that needs no cgroup, and none. On Linux, `Strongest` and
/// `BestEffort` make a cgroup where the host offers one, so they run in the cgroup lane.
#[cfg(target_os = "macos")]
const MODES: [Option<ContainMode>; 5] = [
    Some(ContainMode::Strongest),
    Some(ContainMode::BestEffort),
    Some(ContainMode::Session),
    Some(ContainMode::TreeWalk),
    None,
];
#[cfg(target_os = "linux")]
const MODES: [Option<ContainMode>; 3] = [Some(ContainMode::Session), Some(ContainMode::TreeWalk), None];

/// A suspended child dropped before `resume` is killed and reaped, under each of `modes` and
/// whatever its command's `kill_on_drop`, and its program never runs.
///
/// Mutant: the suspended spawn keeps the command's `kill_on_drop(false)` instead of forcing it on.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn assert_unresumed_drop_kills_and_reaps(modes: &[Option<ContainMode>]) {
    for &mode in modes {
        for kill_on_drop in [true, false] {
            let (_dir, marker) = marker();
            let mut cmd = touch(&marker);
            cmd.kill_on_drop(kill_on_drop);
            if let Some(mode) = mode {
                cmd.contain_with(mode);
            }
            let frozen = cmd.spawn_suspended_with(MODE).expect("spawn suspended");
            let id = frozen.id().expect("the suspended child's identity");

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

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[skuld::test]
fn unresumed_drop_kills_and_reaps() {
    assert_unresumed_drop_kills_and_reaps(&MODES);
}

#[cfg(target_os = "linux")]
#[skuld::test]
fn linux_cgroup_unresumed_drop_kills_and_reaps(#[fixture(cgroup)] _group: &Group) {
    assert_unresumed_drop_kills_and_reaps(&[Some(ContainMode::Strongest), Some(ContainMode::BestEffort)]);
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
            .spawn_suspended_with(MODE)
            .expect("spawn suspended")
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

/// How the re-exec'd parent spawns its suspended child.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Row {
    Strongest,
    BestEffort,
    /// `Strongest`, from a parent that ignores `SIGHUP`, which the child inherits.
    StrongestHupIgnored,
    Session,
    TreeWalk,
    /// `TreeWalk`, from a parent that leads its own process group, which the child shares.
    TreeWalkFromGroupLeader,
    Uncontained,
    /// No containment, from a parent that leads its own process group, which the child shares: as
    /// a job an interactive shell starts.
    UncontainedFromGroupLeader,
    /// No containment, in a group the parent shares with another process (the tie), whose parent,
    /// the session leader, is in another group of the same session: the tie keeps the group tied to
    /// its session after the parent's death.
    UncontainedInTiedGroup,
}

/// What becomes of a suspended child after its parent's death.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fate {
    /// It ends, and its program never runs.
    Ended,
    /// Its program runs.
    #[cfg_attr(
        target_os = "linux",
        allow(dead_code, reason = "no Linux held child runs after its parent's death")
    )]
    Ran,
    /// It stays stopped, its program unrun, until someone kills or continues it.
    LeftStopped,
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
impl Row {
    const ALL: [Row; 9] = [
        Row::Strongest,
        Row::BestEffort,
        Row::StrongestHupIgnored,
        Row::Session,
        Row::TreeWalk,
        Row::TreeWalkFromGroupLeader,
        Row::Uncontained,
        Row::UncontainedFromGroupLeader,
        Row::UncontainedInTiedGroup,
    ];

    fn name(self) -> &'static str {
        match self {
            Row::Strongest => "strongest",
            Row::BestEffort => "best-effort",
            Row::StrongestHupIgnored => "strongest-hup-ignored",
            Row::Session => "session",
            Row::TreeWalk => "tree-walk",
            Row::TreeWalkFromGroupLeader => "tree-walk-from-group-leader",
            Row::Uncontained => "uncontained",
            Row::UncontainedFromGroupLeader => "uncontained-from-group-leader",
            Row::UncontainedInTiedGroup => "uncontained-in-tied-group",
        }
    }

    fn mode(self) -> Option<ContainMode> {
        match self {
            Row::Strongest | Row::StrongestHupIgnored => Some(ContainMode::Strongest),
            Row::BestEffort => Some(ContainMode::BestEffort),
            Row::Session => Some(ContainMode::Session),
            Row::TreeWalk | Row::TreeWalkFromGroupLeader => Some(ContainMode::TreeWalk),
            Row::Uncontained | Row::UncontainedFromGroupLeader | Row::UncontainedInTiedGroup => None,
        }
    }

    fn ignores_hup(self) -> bool {
        match self {
            Row::StrongestHupIgnored => true,
            Row::Strongest
            | Row::BestEffort
            | Row::Session
            | Row::TreeWalk
            | Row::TreeWalkFromGroupLeader
            | Row::Uncontained
            | Row::UncontainedFromGroupLeader
            | Row::UncontainedInTiedGroup => false,
        }
    }

    fn leads_group(self) -> bool {
        match self {
            Row::TreeWalkFromGroupLeader | Row::UncontainedFromGroupLeader => true,
            Row::Strongest
            | Row::BestEffort
            | Row::StrongestHupIgnored
            | Row::Session
            | Row::TreeWalk
            | Row::Uncontained
            | Row::UncontainedInTiedGroup => false,
        }
    }

    /// Whether the session leader starts the tie and the parent in the tie's group.
    fn tied(self) -> bool {
        match self {
            Row::UncontainedInTiedGroup => true,
            Row::Strongest
            | Row::BestEffort
            | Row::StrongestHupIgnored
            | Row::Session
            | Row::TreeWalk
            | Row::TreeWalkFromGroupLeader
            | Row::Uncontained
            | Row::UncontainedFromGroupLeader => false,
        }
    }

    /// The leader of the child's process group, for a row whose fate rests on that group: one the
    /// parent's death orphans, or the tied one.
    fn group_leader(self, child: u32, parent: u32, tie: Option<u32>) -> Option<u32> {
        match self {
            Row::Strongest | Row::BestEffort | Row::StrongestHupIgnored => Some(child),
            Row::TreeWalkFromGroupLeader | Row::UncontainedFromGroupLeader => Some(parent),
            Row::UncontainedInTiedGroup => tie,
            Row::Session | Row::TreeWalk | Row::Uncontained => None,
        }
    }

    /// macOS: a group the death orphans is sent `SIGHUP` and `SIGCONT`, which kill the frozen child,
    /// or only continue it when it ignores `SIGHUP`; any other is sent nothing.
    #[cfg(target_os = "macos")]
    fn after_parent_death(self) -> Fate {
        match self {
            Row::Strongest | Row::BestEffort | Row::TreeWalkFromGroupLeader | Row::UncontainedFromGroupLeader => {
                Fate::Ended
            }
            Row::StrongestHupIgnored => Fate::Ran,
            Row::Session | Row::TreeWalk | Row::Uncontained | Row::UncontainedInTiedGroup => Fate::LeftStopped,
        }
    }

    /// Linux: the held child sees its parent's end and exits before `exec`.
    ///
    /// Mutant: the hold execs when it sees its parent's end.
    #[cfg(target_os = "linux")]
    fn after_parent_death(self) -> Fate {
        match self {
            Row::Strongest
            | Row::BestEffort
            | Row::StrongestHupIgnored
            | Row::Session
            | Row::TreeWalk
            | Row::TreeWalkFromGroupLeader
            | Row::Uncontained
            | Row::UncontainedFromGroupLeader
            | Row::UncontainedInTiedGroup => Fate::Ended,
        }
    }

    /// Linux, a held child stopped (`SIGSTOP`) when its parent dies: a group the
    /// death orphans is sent `SIGHUP` and `SIGCONT`, and the child dies of the `SIGHUP`, or, ignoring
    /// it, is continued and exits before `exec`. Any other is sent nothing and stays stopped.
    #[cfg(target_os = "linux")]
    fn stopped_fate(self) -> Fate {
        match self {
            Row::Strongest
            | Row::BestEffort
            | Row::StrongestHupIgnored
            | Row::TreeWalkFromGroupLeader
            | Row::UncontainedFromGroupLeader => Fate::Ended,
            Row::Session | Row::TreeWalk | Row::Uncontained | Row::UncontainedInTiedGroup => Fate::LeftStopped,
        }
    }

    fn named(name: &str) -> Row {
        Row::ALL
            .into_iter()
            .find(|row| row.name() == name)
            .unwrap_or_else(|| panic!("no row is named {name:?}"))
    }
}

/// What the re-exec'd parent does once it has reported.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
    /// Spawns one suspended `touch marker` and blocks until it is killed.
    Park,
    /// Spawns two, `touch marker` and `touch marker.2`, and blocks until it is killed.
    Two,
    /// Spawns `sh -c 'read x; touch marker'` suspended with `kill_on_drop(false)`, its stdin this
    /// process's, resumes it, drops it and exits.
    ResumeAndExit,
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
impl Action {
    const ALL: [Action; 3] = [Action::Park, Action::Two, Action::ResumeAndExit];

    fn name(self) -> &'static str {
        match self {
            Action::Park => "park",
            Action::Two => "two",
            Action::ResumeAndExit => "resume-and-exit",
        }
    }

    fn children(self) -> usize {
        match self {
            Action::Park | Action::ResumeAndExit => 1,
            Action::Two => 2,
        }
    }

    fn named(name: &str) -> Action {
        Action::ALL
            .into_iter()
            .find(|action| action.name() == name)
            .unwrap_or_else(|| panic!("no action is named {name:?}"))
    }
}

/// A process of the fixture the test opened by its pid: the parent, or a suspended child. Killed when
/// dropped, so no test leaves it, even one that panics.
#[cfg(any(target_os = "macos", target_os = "linux"))]
struct Opened {
    process: cosca::Process,
    pid: u32,
    /// For the signals the test sends, and for reading its end.
    #[cfg(target_os = "linux")]
    pidfd: std::os::fd::OwnedFd,
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
impl Opened {
    /// Opens the live process `pid`, which the test names `what`.
    fn open(pid: u32, what: &str) -> Opened {
        Opened {
            process: cosca::Process::open_pid(pid)
                .unwrap_or_else(|e| panic!("open {what} {pid}: {e}"))
                .unwrap_or_else(|| panic!("{what} {pid} exists")),
            pid,
            #[cfg(target_os = "linux")]
            pidfd: pidfd_of(pid),
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
impl Drop for Opened {
    fn drop(&mut self) {
        if let Err(e) = self.process.kill() {
            eprintln!("could not kill {}: {e}", self.pid);
        }
    }
}

/// A process killed and reaped when dropped.
#[cfg(any(target_os = "macos", target_os = "linux"))]
struct Killed(std::process::Child);

#[cfg(any(target_os = "macos", target_os = "linux"))]
impl Drop for Killed {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The re-exec'd session leader, the parent under it, and the parent's suspended children, opened
/// while the parent held them. Dropped in that field order: the children first.
#[cfg(any(target_os = "macos", target_os = "linux"))]
struct Fixture {
    children: Vec<Opened>,
    parent: Opened,
    /// The parent's stdin, which its children inherit, for [`Action::ResumeAndExit`].
    #[cfg_attr(
        target_os = "macos",
        allow(dead_code, reason = "only a Linux test resumes in the parent")
    )]
    stdin: Option<std::process::ChildStdin>,
    _session: Killed,
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
impl Fixture {
    /// Re-execs this binary as a session leader whose child, the parent, spawns as `row` says and
    /// does `action` with `marker`. A row whose fate rests on the child's group is checked to have
    /// that group's leader ([`Row::group_leader`]): in another group, the row would measure that one.
    fn start(row: Row, action: Action, marker: &Path) -> Fixture {
        let mut cmd = common::test_reexec::command(std::env::current_exe().expect("this test binary"));
        cmd.env(
            FROZEN_SESSION_ENV,
            format!(
                "{}:{}:{}:{}",
                std::process::id(),
                row.name(),
                action.name(),
                marker.display()
            ),
        )
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped());
        let mut session = Killed(common::spawn_locked(&mut cmd).expect("spawn the session leader"));
        let stdin = session.0.stdin.take();
        let mut lines = BufReader::new(session.0.stdout.take().expect("piped stdout")).lines();
        let mut field = |key: &str| -> u32 {
            let line = lines
                .next()
                .expect("a line from the session leader or the parent")
                .expect("read the report");
            line.strip_prefix(key)
                .and_then(|pid| pid.parse().ok())
                .unwrap_or_else(|| panic!("{row:?}: the report is {line:?}, not {key}<pid>"))
        };
        let tie = row.tied().then(|| field("tie="));
        // The parent is the session leader's child, which never reaps it: its pid stays its own. Each
        // process is opened as soon as its pid is read, so a later panic kills it; the children drop
        // first.
        let parent = Opened::open(field("parent="), "the parent");
        let children = (0..action.children())
            .map(|_| Opened::open(field("pid="), "the suspended child"))
            .collect::<Vec<_>>();
        for child in &children {
            if let Some(leader) = row.group_leader(child.pid, parent.pid, tie) {
                // SAFETY: `getpgid` has no preconditions.
                let group = unsafe { libc::getpgid(libc::pid_t::try_from(child.pid).expect("a pid fits")) };
                assert_eq!(
                    group,
                    libc::pid_t::try_from(leader).expect("a pid fits"),
                    "{row:?}: the child's group is led by {leader}"
                );
            }
        }
        Fixture {
            children,
            parent,
            stdin,
            _session: session,
        }
    }

    /// `SIGKILL`s the parent and waits for its end, after which the kernel has sent an orphaned
    /// group its signals.
    fn kill_parent(&self) {
        self.parent.process.kill().expect("kill the parent");
        self.parent.process.wait().expect("wait for the parent's end");
    }
}

/// The cgroup leaf of the child `pid` of a row that makes one, removed when dropped: the parent that
/// made it is killed before its handle could remove it. The guard kills the leaf's members, so a
/// child still in this process's cgroup or above it fails the test instead of killing the run.
#[cfg(target_os = "linux")]
fn leaf_of(row: Row, pid: u32) -> Option<common::cgroup::LeafGuard> {
    match row.mode() {
        Some(ContainMode::Strongest | ContainMode::BestEffort) => {
            let leaf = common::cgroup::cgroup_of(pid);
            let own = common::cgroup::own_cgroup().expect("this process's cgroup");
            assert!(
                !own.starts_with(&leaf),
                "{row:?}: the child's cgroup {leaf:?} is this process's own {own:?}, or one above it, \
                 so its containment placed it in no leaf of its own"
            );
            Some(common::cgroup::LeafGuard::new(leaf))
        }
        _ => None,
    }
}

/// Asserts that `child`'s fate after its parent's death is `fate`, and that its program ran only if
/// that fate says so.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn assert_fate(row: Row, child: &Opened, marker: &Path, fate: Fate) {
    match fate {
        Fate::Ended => {
            child.process.wait().expect("wait for the child's end");
            assert!(!marker.exists(), "{row:?}: the program never ran");
        }
        Fate::Ran => {
            child.process.wait().expect("wait for the program's end");
            assert!(marker.exists(), "{row:?}: the program ran");
        }
        Fate::LeftStopped => {
            assert!(stopped(child), "{row:?}: the child stays stopped");
            assert!(!marker.exists(), "{row:?}: the program never ran");
        }
    }
}

/// The parent dies while its child is suspended, as `row` says: what follows is the row's
/// `after_parent_death`.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn assert_parent_death_while_suspended(row: Row) {
    let (_dir, marker) = marker();
    let fixture = Fixture::start(row, Action::Park, &marker);
    #[cfg(target_os = "linux")]
    let _leaf = leaf_of(row, fixture.children[0].pid);

    fixture.kill_parent();

    assert_fate(row, &fixture.children[0], &marker, row.after_parent_death());
}

#[cfg(target_os = "macos")]
#[skuld::test]
fn parent_death_while_suspended_strongest() {
    assert_parent_death_while_suspended(Row::Strongest);
}

#[cfg(target_os = "macos")]
#[skuld::test]
fn parent_death_while_suspended_best_effort() {
    assert_parent_death_while_suspended(Row::BestEffort);
}

/// The documented macOS corner: a child that inherited `SIGHUP` ignored survives the orphaned
/// group's `SIGHUP`, and its `SIGCONT` starts the program.
#[cfg(target_os = "macos")]
#[skuld::test]
fn parent_death_while_suspended_strongest_hup_ignored() {
    assert_parent_death_while_suspended(Row::StrongestHupIgnored);
}

#[cfg(target_os = "linux")]
#[skuld::test]
fn linux_cgroup_parent_death_while_suspended_strongest(#[fixture(cgroup)] _group: &Group) {
    assert_parent_death_while_suspended(Row::Strongest);
}

#[cfg(target_os = "linux")]
#[skuld::test]
fn linux_cgroup_parent_death_while_suspended_best_effort(#[fixture(cgroup)] _group: &Group) {
    assert_parent_death_while_suspended(Row::BestEffort);
}

/// On Linux the held child exits before `exec` whatever its `SIGHUP` disposition.
#[cfg(target_os = "linux")]
#[skuld::test]
fn linux_cgroup_parent_death_while_suspended_strongest_hup_ignored(#[fixture(cgroup)] _group: &Group) {
    assert_parent_death_while_suspended(Row::StrongestHupIgnored);
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[skuld::test]
fn parent_death_while_suspended_session() {
    assert_parent_death_while_suspended(Row::Session);
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[skuld::test]
fn parent_death_while_suspended_tree_walk() {
    assert_parent_death_while_suspended(Row::TreeWalk);
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[skuld::test]
fn parent_death_while_suspended_uncontained() {
    assert_parent_death_while_suspended(Row::Uncontained);
}

/// An uncontained child shares its parent's group, which the death of a parent that leads it
/// orphans.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[skuld::test]
fn parent_death_while_suspended_uncontained_from_group_leader() {
    assert_parent_death_while_suspended(Row::UncontainedFromGroupLeader);
}

/// A `TreeWalk` root shares its parent's group, which the death of a parent that leads it orphans.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[skuld::test]
fn parent_death_while_suspended_tree_walk_from_group_leader() {
    assert_parent_death_while_suspended(Row::TreeWalkFromGroupLeader);
}

/// The child's group keeps another member tied to its session, so the death orphans nothing.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[skuld::test]
fn parent_death_while_suspended_uncontained_in_tied_group() {
    assert_parent_death_while_suspended(Row::UncontainedInTiedGroup);
}

/// Both held children of a parent that dies end, and neither program runs.
#[cfg(target_os = "linux")]
#[skuld::test]
fn parent_death_ends_two_held_children() {
    let (_dir, marker) = marker();
    let second = marker.with_extension("2");
    let fixture = Fixture::start(Row::Uncontained, Action::Two, &marker);

    fixture.kill_parent();

    for child in &fixture.children {
        child.process.wait().expect("wait for the child's end");
    }
    assert!(!marker.exists(), "the first program never ran");
    assert!(!second.exists(), "the second program never ran");
}

/// A held child its parent resumed with `kill_on_drop(false)`, then dropped, runs on after the parent
/// exits: it is still blocked reading the test's pipe, and once that ends, it runs to its end.
///
/// Mutant: `resume` leaves the held spawn's forced `kill_on_drop` on, so the parent's drop kills it.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_released_child_runs_on_after_its_parent_exits() {
    let (_dir, marker) = marker();
    let mut fixture = Fixture::start(Row::Uncontained, Action::ResumeAndExit, &marker);

    fixture.parent.process.wait().expect("wait for the parent's exit");
    let child = &fixture.children[0];
    assert_ne!(state(child), State::Ended, "the released child outlives its parent");
    drop(fixture.stdin.take());

    child.process.wait().expect("wait for the child's end");
    assert!(marker.exists(), "the program ran to its end");
}

/// A held child stopped (`SIGSTOP`) when its parent dies, as `row` says: what follows is the row's
/// `stopped_fate`. One left stopped exits before `exec` once continued.
#[cfg(target_os = "linux")]
fn assert_parent_death_while_stopped(row: Row) {
    use rustix::process::{pidfd_send_signal, Signal};

    let (_dir, marker) = marker();
    let fixture = Fixture::start(row, Action::Park, &marker);
    let child = &fixture.children[0];
    let _leaf = leaf_of(row, child.pid);
    pidfd_send_signal(&child.pidfd, Signal::STOP).expect("SIGSTOP the held child");
    // The stop lands when the child next runs.
    loop {
        match state(child) {
            State::Stopped => break,
            State::Running => std::thread::sleep(std::time::Duration::from_millis(1)),
            State::Ended => panic!("{row:?}: the held child ended when stopped"),
        }
    }

    fixture.kill_parent();

    let fate = row.stopped_fate();
    let after = state(child);
    // The kernel sent an orphaned group's signals before the parent's end showed: the child is no
    // longer stopped, or is still, as the row says, before any wait.
    match fate {
        Fate::LeftStopped => assert_eq!(after, State::Stopped, "{row:?}: the child stays stopped"),
        Fate::Ended | Fate::Ran => assert_ne!(after, State::Stopped, "{row:?}: the child was continued"),
    }
    assert_fate(row, child, &marker, fate);
    if fate == Fate::LeftStopped {
        pidfd_send_signal(&child.pidfd, Signal::CONT).expect("SIGCONT the held child");
        child.process.wait().expect("wait for the continued child's end");
        assert!(!marker.exists(), "{row:?}: the continued child never ran its program");
    }
}

#[cfg(target_os = "linux")]
#[skuld::test]
fn parent_death_while_stopped_session() {
    assert_parent_death_while_stopped(Row::Session);
}

#[cfg(target_os = "linux")]
#[skuld::test]
fn parent_death_while_stopped_tree_walk() {
    assert_parent_death_while_stopped(Row::TreeWalk);
}

#[cfg(target_os = "linux")]
#[skuld::test]
fn parent_death_while_stopped_uncontained() {
    assert_parent_death_while_stopped(Row::Uncontained);
}

#[cfg(target_os = "linux")]
#[skuld::test]
fn parent_death_while_stopped_uncontained_from_group_leader() {
    assert_parent_death_while_stopped(Row::UncontainedFromGroupLeader);
}

/// Mutant: a `TreeWalk` root leads its own process group.
#[cfg(target_os = "linux")]
#[skuld::test]
fn parent_death_while_stopped_tree_walk_from_group_leader() {
    assert_parent_death_while_stopped(Row::TreeWalkFromGroupLeader);
}

#[cfg(target_os = "linux")]
#[skuld::test]
fn parent_death_while_stopped_uncontained_in_tied_group() {
    assert_parent_death_while_stopped(Row::UncontainedInTiedGroup);
}

/// Mutant: the root of a cgroup does not lead its own process group, which the death would not
/// orphan.
#[cfg(target_os = "linux")]
#[skuld::test]
fn linux_cgroup_parent_death_while_stopped_strongest(#[fixture(cgroup)] _group: &Group) {
    assert_parent_death_while_stopped(Row::Strongest);
}

#[cfg(target_os = "linux")]
#[skuld::test]
fn linux_cgroup_parent_death_while_stopped_best_effort(#[fixture(cgroup)] _group: &Group) {
    assert_parent_death_while_stopped(Row::BestEffort);
}

/// The orphaned group's `SIGCONT` continues a child that ignores `SIGHUP`, and it exits before `exec`.
#[cfg(target_os = "linux")]
#[skuld::test]
fn linux_cgroup_parent_death_while_stopped_strongest_hup_ignored(#[fixture(cgroup)] _group: &Group) {
    assert_parent_death_while_stopped(Row::StrongestHupIgnored);
}

#[cfg(target_os = "macos")]
fn stopped(child: &Opened) -> bool {
    is_stopped(child.pid)
}

#[cfg(target_os = "linux")]
fn stopped(child: &Opened) -> bool {
    state(child) == State::Stopped
}

/// A Linux process's state, as far as these tests tell them apart.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// It has exited.
    Ended,
    Stopped,
    Running,
}

/// `child`'s state: its `/proc/<pid>/stat`, read while its pidfd shows it has not exited, so the pid
/// was still its own.
#[cfg(target_os = "linux")]
fn state(child: &Opened) -> State {
    let stat = std::fs::read_to_string(format!("/proc/{}/stat", child.pid));
    let mut fds = [rustix::event::PollFd::new(&child.pidfd, rustix::event::PollFlags::IN)];
    let zero = rustix::event::Timespec { tv_sec: 0, tv_nsec: 0 };
    if rustix::event::poll(&mut fds, Some(&zero)).expect("look at the child's pidfd") == 1 {
        return State::Ended;
    }
    let stat = stat.unwrap_or_else(|e| panic!("read the state of the live child {}: {e}", child.pid));
    let code = stat
        .rsplit_once(')')
        .and_then(|(_, rest)| rest.trim_start().chars().next())
        .unwrap_or_else(|| panic!("no state in {stat:?}"));
    if code == 'T' {
        State::Stopped
    } else {
        State::Running
    }
}

/// A pidfd of the process `pid`.
#[cfg(target_os = "linux")]
fn pidfd_of(pid: u32) -> std::os::fd::OwnedFd {
    rustix::process::pidfd_open(
        rustix::process::Pid::from_raw(i32::try_from(pid).expect("a pid fits")).expect("a positive pid"),
        rustix::process::PidfdFlags::empty(),
    )
    .expect("pidfd_open")
}

// The re-exec'd processes =====

/// The re-exec'd session leader: a session of its own, and in it the parent, which reports to this
/// process's stdout and takes its stdin. It never reaps the parent, and blocks until it is killed.
/// For a [`Row::tied`] row it first starts the tie, a `cat` leading its own group that ends with this
/// process (its stdin is a pipe only this process writes), reports `tie=<pid>`, and starts the parent
/// in the tie's group.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn session_main(rest: &str) -> ! {
    use std::io::Write as _;
    use std::os::unix::process::CommandExt as _;

    // SAFETY: `setsid` has no preconditions; this process, a fresh re-exec, leads no group.
    assert_ne!(unsafe { libc::setsid() }, -1, "{}", std::io::Error::last_os_error());
    let (row, _, _) = parent_role(rest);
    let mut cmd = common::test_reexec::command(std::env::current_exe().expect("this test binary"));
    cmd.env_remove(FROZEN_SESSION_ENV)
        .env(FROZEN_PARENT_ENV, format!("{}:{rest}", std::process::id()));
    // Kept until this process is killed: the tie reads it until then.
    #[allow(clippy::zombie_processes, reason = "the tie ends with this process, which is killed")]
    let _tie = row.tied().then(|| {
        let mut tie = std::process::Command::new("/bin/cat");
        tie.stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .process_group(0);
        let tie = common::spawn_locked(&mut tie).expect("spawn the tie");
        let mut stdout = std::io::stdout();
        writeln!(stdout, "tie={}", tie.id()).expect("report");
        stdout.flush().expect("flush");
        cmd.process_group(i32::try_from(tie.id()).expect("a pid fits"));
        tie
    });
    // Never waited for: the parent's pid stays its own until this process ends.
    #[allow(clippy::zombie_processes, reason = "the unreaped parent keeps its pid for the test")]
    let _parent = common::spawn_locked(&mut cmd).expect("spawn the parent");
    loop {
        std::thread::park();
    }
}

/// The re-exec'd parent: reports `parent=<its pid>`, then does `action` with `touch marker` spawned
/// suspended as `row` says, reporting `pid=<pid>` for each child.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn frozen_parent_main(row: Row, action: Action, marker: &str) -> ! {
    use std::io::Write as _;

    if row.ignores_hup() {
        // SAFETY: setting a disposition that is not a handler; this process is the parent alone.
        assert_ne!(unsafe { libc::signal(libc::SIGHUP, libc::SIG_IGN) }, libc::SIG_ERR);
    }
    if row.leads_group() {
        // SAFETY: `setpgid` has no preconditions; this moves the parent out of the session leader's
        // group.
        assert_eq!(unsafe { libc::setpgid(0, 0) }, 0, "{}", std::io::Error::last_os_error());
    }
    let mut stdout = std::io::stdout();
    let suspended = |cmd: &mut cosca::Command| {
        cmd.env_remove(FROZEN_PARENT_ENV);
        cmd.stdout(cosca::Stdio::null()).expect("null stdout");
        if let Some(mode) = row.mode() {
            cmd.contain_with(mode);
        }
        cmd.spawn_suspended_with(MODE).expect("spawn the suspended child")
    };
    writeln!(stdout, "parent={}", std::process::id()).expect("report");
    let held = match action {
        Action::Park => vec![suspended(&mut touch(Path::new(marker)))],
        Action::Two => vec![
            suspended(&mut touch(Path::new(marker))),
            suspended(&mut touch(&Path::new(marker).with_extension("2"))),
        ],
        Action::ResumeAndExit => {
            let mut cmd = common::command(common::Console::Hidden);
            cmd.args(["/bin/sh", "-c", "read x; touch \"$1\"", "sh", marker])
                .kill_on_drop(false);
            let child = suspended(&mut cmd).resume().expect("resume");
            writeln!(stdout, "pid={}", child.pid()).expect("report");
            stdout.flush().expect("flush");
            drop(child);
            std::process::exit(0);
        }
    };
    for child in &held {
        writeln!(stdout, "pid={}", child.pid()).expect("report");
    }
    stdout.flush().expect("flush");
    // `held` is never dropped: the test kills this process.
    loop {
        std::thread::park();
    }
}

/// The rest of `var`'s value after its leading `<parent pid>:`, if it is set. A value whose parent
/// pid is not this process's parent was inherited, and is an error.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn role(var: &str) -> Option<String> {
    let value = std::env::var(var).ok()?;
    // SAFETY: `getppid` has no preconditions.
    let parent = unsafe { libc::getppid() };
    match value.split_once(':') {
        Some((pid, rest)) if pid == parent.to_string() => Some(rest.to_owned()),
        _ => panic!("{var}={value:?} was inherited (this process's parent is {parent}); unset it"),
    }
}

/// The row, action and marker of a `<row>:<action>:<marker>` role value.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn parent_role(rest: &str) -> (Row, Action, &str) {
    let mut parts = rest.splitn(3, ':');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(row), Some(action), Some(marker)) => (Row::named(row), Action::named(action), marker),
        _ => panic!("{FROZEN_PARENT_ENV}: {rest:?} is not <row>:<action>:<marker>"),
    }
}

#[path = "../src/test_harness.rs"]
mod test_harness;

fn main() {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        if let Some(rest) = role(FROZEN_SESSION_ENV) {
            session_main(&rest);
        }
        if let Some(rest) = role(FROZEN_PARENT_ENV) {
            let (row, action, marker) = parent_role(&rest);
            frozen_parent_main(row, action, marker);
        }
        common::temp_root::apply();
    }
    let mut runner = skuld::TestRunner::new();
    runner.libtest_names();
    runner.require_known_labels();
    runner.run()
}
