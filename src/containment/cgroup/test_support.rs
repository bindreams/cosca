//! Helpers the cgroup module's tests share.

#[cfg(target_os = "linux")]
use crate::os_process::linux::fork::{fork_with_pidfd, CloneKind, Fork};

/// Fork a child that runs `body` and `_exit(0)`s; `body` must be async-signal-safe (this process
/// has other threads). The child never `exec`s, so an unreaped orphan keeps this binary's
/// inherited fds (stdout) open. The returned [`KillOnDrop`] SIGKILLs and reaps it on drop unless
/// [`defused`](KillOnDrop::defuse).
///
/// Forks under [`spawn_lock`], so the never-exec child cannot inherit an fd another spawn holds
/// transiently non-`CLOEXEC` inside its own `spawn_lock` section. Held across the fork until the
/// guard exists.
///
/// The child closes every descriptor above 2 but `keep`, the ones `body` uses, first thing: a
/// concurrent test's pipe end, made outside `spawn_lock`, is in the fork's copy and would stay open
/// as long as the child. That needs `close_range(2)`, Linux 5.9 (the crate supports 5.6): on an older
/// kernel the child exits with [`CLOSE_RANGE_FAILED_EXIT`], which [`KillOnDrop`]'s drop reports as a
/// failure.
#[cfg(target_os = "linux")]
pub(crate) fn fork_running(keep: &[std::os::fd::RawFd], body: impl FnOnce()) -> KillOnDrop {
    let guard = crate::child::spawn::spawn_lock();
    fork_running_held(Held::Owned(guard), Some(keep), body)
}

/// [`fork_running`] under a `spawn_lock` the caller already holds: forks without re-acquiring
/// it (the mutex is not reentrant) and leaves it held on return. For a caller whose own fds must
/// stay unpinned by other forks for longer than this fork. Closes no descriptor: `body` does, as it
/// needs.
#[cfg(target_os = "linux")]
pub(crate) fn fork_running_locked(guard: &crate::child::spawn::SpawnLockGuard, body: impl FnOnce()) -> KillOnDrop {
    debug_assert!(
        crate::child::spawn::spawn_lock_held_by_this_thread(),
        "fork_running_locked: the guard must be this thread's spawn_lock"
    );
    fork_running_held(Held::Borrowed(guard), None, body)
}

/// The `spawn_lock` a fork runs under: taken by [`fork_running`], or the caller's.
#[cfg(target_os = "linux")]
#[allow(
    dead_code,
    reason = "held only for their Drop / as proof the lock is held; never read"
)]
enum Held<'a> {
    Owned(crate::child::spawn::SpawnLockGuard),
    Borrowed(&'a crate::child::spawn::SpawnLockGuard),
}

#[cfg(target_os = "linux")]
impl Held<'_> {
    /// Unlock if this fork took the lock itself; a caller's guard stays held.
    fn release(self) {
        drop(self);
    }
}

#[cfg(target_os = "linux")]
fn fork_running_held(held: Held<'_>, keep: Option<&[std::os::fd::RawFd]>, body: impl FnOnce()) -> KillOnDrop {
    // Built before the fork: the child allocates nothing.
    let kept: Option<Vec<std::os::fd::RawFd>> = keep.map(|keep| {
        let mut kept: Vec<_> = (0..=2).chain(keep.iter().copied()).collect();
        kept.sort_unstable();
        kept.dedup();
        kept
    });
    // SAFETY: `held` is this thread's `spawn_lock`; the child runs only `body`, async-signal-safe by
    // the caller's contract, then `_exit`s without unwinding or running destructors.
    let forked = unsafe { fork_with_pidfd(CloneKind::Plain) };
    match forked {
        Err(errno) => panic!("fork: {}", std::io::Error::from_raw_os_error(errno)),
        Ok(Fork::Child) => {
            if let Some(kept) = &kept {
                if !close_range_except(kept) {
                    // SAFETY: async-signal-safe.
                    unsafe { libc::_exit(CLOSE_RANGE_FAILED_EXIT) };
                }
            }
            // Never dropped here: `MutexGuard::drop`'s unlock (an atomic swap, a `FUTEX_WAKE`
            // when contended) is not async-signal-safe, and this process's own copy of the lock
            // state dies with it regardless — only the parent's release is real.
            std::mem::forget(held);
            body();
            // SAFETY: async-signal-safe.
            unsafe { libc::_exit(0) }
        }
        Ok(Fork::Parent(new)) => {
            let kod = KillOnDrop {
                pid: new.pid as u32,
                pidfd: Some(new.pidfd),
                closes_fds: keep.is_some(),
            };
            held.release();
            kod
        }
    }
}

/// Exit code of a [`fork_running`] child whose `close_range(2)` failed.
#[cfg(target_os = "linux")]
pub(crate) const CLOSE_RANGE_FAILED_EXIT: i32 = 114;

/// What a reaped [`fork_running`] child that exited with [`CLOSE_RANGE_FAILED_EXIT`] means.
#[cfg(target_os = "linux")]
const CLOSE_RANGE_FAILED_MESSAGE: &str = "the forked child exited 114: if it came from fork_running, its close_range \
                                          failed (it needs Linux 5.9, and a seccomp profile that allows it)";

/// Closes every descriptor but those in `keep` (sorted ascending, duplicate-free), one
/// `close_range(2)` per gap. `false` if a call failed. Async-signal-safe: for a child just forked
/// from this multithreaded process, whose copy holds the descriptors of every concurrent test.
#[cfg(target_os = "linux")]
pub(crate) fn close_range_except(keep: &[std::os::fd::RawFd]) -> bool {
    let close_gap = |first: std::os::fd::RawFd, last: std::os::fd::RawFd| {
        if first > last {
            return true;
        }
        // SAFETY: close_range(2) with no flags; both bounds are non-negative. rustix has no wrapper.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_close_range,
                first as libc::c_long,
                last as libc::c_long,
                0 as libc::c_long,
            )
        };
        rc == 0
    };
    let mut prev_end: std::os::fd::RawFd = -1;
    for &fd in keep {
        if !close_gap(prev_end + 1, fd - 1) {
            return false;
        }
        prev_end = fd;
    }
    close_gap(prev_end + 1, std::os::fd::RawFd::MAX)
}

/// SIGKILLs and reaps a forked child on drop unless [`defuse`](Self::defuse)d. Uses a pidfd, not
/// the pid, which the kernel may recycle after a reap.
#[cfg(target_os = "linux")]
#[must_use = "dropping this immediately kills and reaps the child; bind it for as long as the child must live"]
pub(crate) struct KillOnDrop {
    pid: u32,
    pidfd: Option<std::os::fd::OwnedFd>,
    /// The child runs `close_range` first ([`fork_running`]), so its exit 114 means that failed.
    closes_fds: bool,
}

#[cfg(target_os = "linux")]
impl KillOnDrop {
    /// The guarded pid, without disarming the guard. Don't reap through this pid: it would race
    /// the guard's `Drop`. [`defuse`](Self::defuse) first to take over.
    pub(crate) fn pid(&self) -> u32 {
        self.pid
    }

    /// Disarm the guard and return the pid; the caller must now reap it.
    #[must_use = "the pid still needs reaping by some other means; dropping it here leaks the child"]
    pub(crate) fn defuse(mut self) -> u32 {
        self.pidfd = None;
        self.pid
    }
}

#[cfg(target_os = "linux")]
impl Drop for KillOnDrop {
    fn drop(&mut self) {
        use std::io::Write;
        use std::os::fd::AsFd;

        let Some(pidfd) = self.pidfd.take() else {
            return;
        };
        let panicking = std::thread::panicking();
        // Mid-unwind a panic would abort, so failures are reported to stderr, not asserted
        // (`writeln!` because `eprintln!` panics on a closed stderr). After a failed kill, return
        // without waiting: the child may still be alive.
        let killed = rustix::process::pidfd_send_signal(pidfd.as_fd(), rustix::process::Signal::KILL);
        if killed.is_err() {
            _ = writeln!(std::io::stderr(), "KillOnDrop: pidfd_send_signal: {killed:?}");
            if !panicking {
                debug_assert!(killed.is_ok(), "pidfd_send_signal: {killed:?}");
            }
            return;
        }

        let reaped = rustix::io::retry_on_intr(|| {
            rustix::process::waitid(
                rustix::process::WaitId::PidFd(pidfd.as_fd()),
                rustix::process::WaitIdOptions::EXITED,
            )
        });
        if reaped.is_err() {
            if panicking {
                _ = writeln!(std::io::stderr(), "KillOnDrop: waitid: {reaped:?}");
            } else {
                debug_assert!(reaped.is_ok(), "waitid: {reaped:?}");
            }
        } else if self.closes_fds
            && reaped
                .is_ok_and(|status| status.is_some_and(|status| status.exit_status() == Some(CLOSE_RANGE_FAILED_EXIT)))
        {
            if panicking {
                _ = writeln!(std::io::stderr(), "KillOnDrop: {CLOSE_RANGE_FAILED_MESSAGE}");
            } else {
                panic!("{CLOSE_RANGE_FAILED_MESSAGE}");
            }
        }
    }
}

/// A forked child that fails inside [`block_on`] cannot say why — no formatted panic, no
/// allocation — so this number is the only diagnostic a hang left blocked on that read gets.
#[cfg(target_os = "linux")]
const BLOCK_ON_READ_FAILED_EXIT: i32 = 111;

/// Block on `gate` until a byte arrives. Async-signal-safe: may run in a forked, pre-exec child.
#[cfg(target_os = "linux")]
pub(crate) fn block_on(gate: std::os::fd::RawFd) {
    let mut byte = 0u8;
    let n = loop {
        // SAFETY: `gate` is an open read end; `byte` is a valid one-byte buffer.
        let n = unsafe { libc::read(gate, (&raw mut byte).cast(), 1) };
        if n == -1 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            // A real read failure leaves nothing to retry, and this may run pre-exec in a forked
            // child: no formatted panic (allocates), a distinct exit instead.
            // SAFETY: async-signal-safe.
            unsafe { libc::_exit(BLOCK_ON_READ_FAILED_EXIT) };
        }
        break n;
    };
    debug_assert_eq!(n, 1, "read");
}

/// A `pre_exec` closure's placement of a std child into the leaf whose `cgroup.procs` is `procs_fd`:
/// std's `spawn` returns only after the `exec`, so a spawn that returned placed its child, and one whose
/// write failed fails with the write's errno. Pair it with `CgroupLeaf::record_placement` for the
/// leaf's verdict.
///
/// # Safety
/// As [`place_self_in_cgroup`](crate::containment::cgroup::place_self_in_cgroup), in a `pre_exec` closure.
#[cfg(target_os = "linux")]
pub(crate) unsafe fn place_in_pre_exec(procs_fd: std::os::fd::RawFd) -> std::io::Result<()> {
    // SAFETY: the caller's contract.
    match unsafe { crate::containment::cgroup::place_self_in_cgroup(procs_fd) } {
        0 => Ok(()),
        errno => Err(std::io::Error::from_raw_os_error(i32::from(errno))),
    }
}

/// A real leaf whose one member, a `cat` blocked on a piped stdin, entered it. For the lane tests.
///
/// The member's stdin is its `Child`'s own: its only job is to keep the leaf populated until a
/// signal under test ends it. `member.wait()` closes a piped stdin before waiting, an EOF that ends
/// the member without any signal, so every caller either releases it from a seam that fires after
/// the signal under test (`leaf_tests::drop_under_a_mount`, which takes the stdin out), or asserts the exit
/// status carries the signal it expects, or asserts none. Declare the member after the leaf, so it
/// is killed and reaped before the leaf is removed.
#[cfg(target_os = "linux")]
pub(crate) fn entered_real_leaf() -> (crate::containment::cgroup::CgroupLeaf, crate::test_child::StdChild) {
    entered_real_leaf_of(None)
}

/// [`entered_real_leaf`] with `command` as the member (it must have a piped stdin) when given.
#[cfg(target_os = "linux")]
pub(crate) fn entered_real_leaf_of(
    command: Option<std::process::Command>,
) -> (crate::containment::cgroup::CgroupLeaf, crate::test_child::StdChild) {
    use std::os::unix::process::CommandExt;

    let mut leaf =
        crate::containment::cgroup::try_create_leaf(&crate::identity::spawn_kernel(crate::identity::HostKernel), None)
            .expect("create a real leaf");
    let procs_fd = leaf.procs_fd();
    let place = move |cmd: &mut std::process::Command| {
        // SAFETY: as `cgroup_wait_drained_tracks_two_real_members_through_exit`'s member spawn: the
        // closure runs between fork and exec, and `leaf` outlives the spawn.
        unsafe {
            cmd.pre_exec(move || crate::containment::cgroup::test_support::place_in_pre_exec(procs_fd));
        }
    };
    let member = match command {
        None => crate::test_child::blocker_with(place),
        Some(mut cmd) => {
            place(&mut cmd);
            crate::test_child::StdChild::spawn(&mut cmd)
        }
    };
    // std's spawn returned after the `exec`: the member placed itself.
    leaf.record_placement(crate::containment::cgroup::PlacementReport::Placed);
    leaf.take_placement(handle_of(member.id(), &pidfd_of(member.id())))
        .expect("the member entered the leaf");
    (leaf, member)
}

/// A running [`fuse_server`](crate::test_child::fuse_server) with its mount point: a FUSE file system
/// whose writes wait until [`answer_writes`](Self::answer_writes). Killed and reaped when dropped,
/// which fails every write still waiting; drop it before a leaf whose member waits on it.
#[cfg(target_os = "linux")]
pub(crate) struct FuseServer {
    server: crate::test_child::StdChild,
    notes: std::process::ChildStdout,
    mount_point: tempfile::TempDir,
}

#[cfg(target_os = "linux")]
impl FuseServer {
    /// Start the server and return once its file system is mounted and answers.
    pub(crate) fn start() -> FuseServer {
        let mount_point = tempfile::tempdir().expect("make the mount point");
        let mut command = crate::test_child::fuse_server::ROLE.command(&[mount_point.path().as_os_str()]);
        command
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped());
        let mut server = crate::test_child::StdChild::spawn(&mut command);
        let notes = server.stdout.take().expect("piped stdout");
        let mut started = FuseServer {
            server,
            notes,
            mount_point,
        };
        started.await_note(b'R');
        started
    }

    /// The server's pid, for a test that moves it into a leaf.
    pub(crate) fn pid(&self) -> u32 {
        self.server.id()
    }

    /// A command that appends a line to the file system's one file, its write held by the server,
    /// then waits on its stdin, which is piped.
    pub(crate) fn writer(&self) -> std::process::Command {
        let mut command = std::process::Command::new("nsenter");
        command
            .arg(format!("--mount=/proc/{}/ns/mnt", self.server.id()))
            .args(["--", "sh", "-c", r#"echo x >> "$0/f"; exec cat"#])
            .arg(self.mount_point.path())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null());
        command
    }

    /// Wait until the server has taken in a write: its writer now waits for the answer.
    pub(crate) fn await_write(&mut self) {
        self.await_note(b'W');
    }

    /// Answer every write held, and every later one.
    pub(crate) fn answer_writes(&mut self) {
        use std::io::Write as _;
        let stdin = self.server.stdin.as_mut().expect("piped stdin");
        stdin.write_all(b"r").expect("tell the server to answer");
        stdin.flush().expect("tell the server to answer");
    }

    fn await_note(&mut self, want: u8) {
        use std::io::Read as _;
        let mut note = [0u8];
        loop {
            self.notes.read_exact(&mut note).expect("the server's next note");
            if note[0] == want {
                return;
            }
        }
    }
}

/// Run the test `name` (its full path) alone, in a copy of this test binary, and assert it passed.
/// `true` in the copy, which runs the test's body; `false` in the caller, which returns.
///
/// For a test that closes the parent's end of a channel and needs the child to see that close: any
/// process another test forks meanwhile holds a copy of that end until its own `exec`, and keeps
/// the socket open past the close.
#[cfg(target_os = "linux")]
pub(crate) fn alone(name: &str) -> bool {
    const ALONE: &str = "COSCA_TESTCFG_ALONE";
    if std::env::var_os(ALONE).is_some_and(|alone| alone == name) {
        return true;
    }
    let out = crate::test_spawn::output_captured(
        crate::test_reexec::with_json_events(
            crate::test_reexec::command(std::env::current_exe().expect("this test binary")).args([
                name,
                "--exact",
                crate::test_reexec::NOCAPTURE,
                "--test-threads=1",
            ]),
        )
        .env(ALONE, name),
    )
    .expect("run the test alone");
    let stdout = String::from_utf8_lossy(&out.stdout);
    if let Err(why) = crate::test_reexec::suite_passed_exactly_one(&out) {
        panic!(
            "{why}\n{}\n--- stdout ---\n{stdout}\n--- stderr ---\n{}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    }
    false
}

/// A pidfd for `pid`, an unreaped child of this process, or this process itself.
#[cfg(target_os = "linux")]
pub(crate) fn pidfd_of(pid: u32) -> std::os::fd::OwnedFd {
    rustix::process::pidfd_open(
        rustix::process::Pid::from_raw(pid as i32).expect("a positive pid"),
        rustix::process::PidfdFlags::empty(),
    )
    .expect("open a pidfd")
}

/// `pid` as a spawn holds its child, with `pidfd` its pidfd.
#[cfg(target_os = "linux")]
pub(crate) fn handle_of(pid: u32, pidfd: &std::os::fd::OwnedFd) -> crate::containment::ChildHandle<'_> {
    crate::containment::ChildHandle {
        pid,
        pidfd: std::os::fd::AsFd::as_fd(pidfd),
    }
}

/// A test leaf at `leaf_path` whose verdict is taken, with the child reported `Placed`: an
/// attached leaf whose `Drop` may kill.
#[cfg(target_os = "linux")]
pub(crate) fn entered_leaf_at(leaf_path: std::path::PathBuf) -> crate::containment::cgroup::CgroupLeaf {
    let mut leaf = crate::containment::cgroup::CgroupLeaf::for_test_at(leaf_path);
    leaf.record_placement(crate::containment::cgroup::PlacementReport::Placed);
    // The verdict needs a live pid: this process's own stands in for the child.
    leaf.take_placement(handle_of(std::process::id(), &pidfd_of(std::process::id())))
        .expect("the child reported Placed");
    leaf
}

/// A temp-directory stand-in for a cgroup leaf, `<tempdir>/<name>`.
///
/// Its `cgroup.events` is a symlink to a file outside the leaf, so removing the leaf leaves that
/// file, and every fd and watch on it, untouched: as removing a real leaf neither modifies its
/// `cgroup.events` nor delivers any event on it. [`rmdir`](FakeLeaf::rmdir) answers as cgroupfs
/// does, through [`fault::set_rmdir_hook`](super::fault::set_rmdir_hook). Its `cgroup.procs` lists
/// nothing until a test writes it: a leaf without one is a removed leaf.
#[cfg(target_os = "linux")]
pub(crate) struct FakeLeaf {
    _dir: tempfile::TempDir,
    pub(crate) leaf: std::path::PathBuf,
    /// The file the leaf's `cgroup.events` resolves to.
    pub(crate) events: std::path::PathBuf,
    /// The file the leaf's `cgroup.kill` resolves to. It outlives the leaf's removal, so a test
    /// reads what was written after the leaf is gone.
    pub(crate) kill: std::path::PathBuf,
}

#[cfg(target_os = "linux")]
impl FakeLeaf {
    pub(crate) fn new(name: &str, populated: bool) -> FakeLeaf {
        let dir = tempfile::tempdir().expect("tempdir");
        let leaf = dir.path().join(name);
        std::fs::create_dir(&leaf).expect("create the leaf");
        let events = dir.path().join(format!("{name}.events"));
        std::fs::write(&events, format!("populated {}\nfrozen 0\n", u8::from(populated))).expect("write cgroup.events");
        std::os::unix::fs::symlink(&events, leaf.join("cgroup.events")).expect("link cgroup.events");
        std::fs::write(leaf.join("cgroup.procs"), "").expect("write cgroup.procs");
        let kill = dir.path().join(format!("{name}.kill"));
        std::fs::write(&kill, b"").expect("create cgroup.kill");
        std::os::unix::fs::symlink(&kill, leaf.join("cgroup.kill")).expect("link cgroup.kill");
        FakeLeaf {
            _dir: dir,
            leaf,
            events,
            kill,
        }
    }

    /// What `cgroup.kill` has been written with since the last [`clear_kill`](FakeLeaf::clear_kill).
    pub(crate) fn kill_written(&self) -> Vec<u8> {
        std::fs::read(&self.kill).expect("read cgroup.kill")
    }

    /// Forget earlier `cgroup.kill` writes, so a later write is the only one to show.
    pub(crate) fn clear_kill(&self) {
        std::fs::write(&self.kill, b"").expect("clear cgroup.kill");
    }

    /// Flip `populated` by rewriting its one digit in place: a truncating rewrite could be read
    /// half-done, as an empty file.
    pub(crate) fn set_populated(events: &std::path::Path, populated: bool) {
        use std::os::unix::fs::FileExt as _;
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(events)
            .expect("open cgroup.events");
        file.write_all_at(if populated { b"1" } else { b"0" }, "populated ".len() as u64)
            .expect("flip populated");
    }

    /// Make the leaf's state unreadable: a `cgroup.events` with no `populated` field.
    pub(crate) fn set_unreadable(events: &std::path::Path) {
        std::fs::write(events, "frozen 0\n").expect("write a cgroup.events with no populated field");
    }

    pub(crate) fn is_populated(events: &std::path::Path) -> bool {
        let contents = std::fs::read_to_string(events).expect("read cgroup.events");
        contents.lines().any(|l| l.trim() == "populated 1")
    }

    /// What a third party's `rmdir` of the leaf does: the leaf is gone, its `cgroup.events` file
    /// is untouched.
    pub(crate) fn remove(leaf: &std::path::Path) {
        for entry in std::fs::read_dir(leaf).expect("list the leaf") {
            let entry = entry.expect("leaf entry");
            // A test may have put a directory where a control file is.
            if entry.file_type().expect("the entry's type").is_dir() {
                std::fs::remove_dir_all(entry.path()).expect("remove a leaf directory");
            } else {
                std::fs::remove_file(entry.path()).expect("remove a leaf file");
            }
        }
        std::fs::remove_dir(leaf).expect("remove the leaf");
    }

    /// cgroupfs's `rmdir`: `ENOENT` once gone, `EBUSY` while populated, else the leaf goes.
    pub(crate) fn rmdir(leaf: &std::path::Path, events: &std::path::Path) -> std::io::Result<()> {
        if !leaf.exists() {
            return Err(std::io::Error::from_raw_os_error(libc::ENOENT));
        }
        if FakeLeaf::is_populated(events) {
            return Err(std::io::Error::from_raw_os_error(libc::EBUSY));
        }
        FakeLeaf::remove(leaf);
        Ok(())
    }
}

/// The containment `prepare` makes of a root spawned as `mode` says, with `leaf` as its cgroup leaf. `None` is an
/// uncontained spawn's.
#[cfg(target_os = "linux")]
pub(crate) fn prepared(
    mode: Option<crate::ContainMode>,
    leaf: Option<crate::containment::cgroup::CgroupLeaf>,
) -> crate::containment::Prepared {
    crate::containment::Prepared {
        mode,
        is_root: mode.is_some(),
        cgroup_leaf: leaf,
        unplaceable: None,
        front: false,
        kernel: crate::identity::spawn_kernel(crate::identity::HostKernel),
    }
}

/// Writes another party's freeze to `leaf`, and returns once every member is frozen.
#[cfg(target_os = "linux")]
pub(crate) fn freeze_as_another_party(leaf: &crate::containment::cgroup::CgroupLeaf) {
    std::fs::write(leaf.path().join("cgroup.freeze"), "1").expect("freeze the leaf as another party");
    let held = leaf.freeze().expect("hold the other party's freeze");
    assert_eq!(
        held.wait(None).expect("wait for frozen 1"),
        crate::containment::FreezeOutcome::Frozen
    );
}

/// Remove a real leaf once it drains: one the test's subject keeps, or whose removal the test stages. Blocks on the
/// leaf's own drain watch.
#[cfg(target_os = "linux")]
pub(crate) fn remove_drained_leaf(leaf_path: &std::path::Path) {
    let leaf = crate::containment::cgroup::CgroupLeaf::for_test_at(leaf_path.to_path_buf());
    leaf.wait_drained(None).expect("wait for the drain");
    match std::fs::remove_dir(leaf_path) {
        Ok(()) => {}
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {}
        Err(e) => panic!("remove the leaf: {e}"),
    }
}

/// Send on `tx` at each drain wait of a cgroup leaf on this thread, just before it blocks or its
/// task awaits, until the guard drops: the watch is armed and `populated` last read 1. A send with
/// no live receiver is a contract violation by the test, which keeps the receiver until the guard
/// drops: a wait can legally re-block (`populated` is re-read before the pump's own broadcast lands).
#[cfg(target_os = "linux")]
pub(crate) fn signal_when_drain_blocks(tx: std::sync::mpsc::Sender<()>) -> crate::wait::block_probe::Armed {
    crate::wait::block_probe::on_each_drain_block(move || {
        tx.send(()).expect("the receiver outlives the armed hook");
    })
}

/// Uninstalls the drain-wait seams on drop, also on panic.
#[cfg(target_os = "linux")]
struct WaitObserverGuard {
    _signal: crate::wait::block_probe::Armed,
}

#[cfg(target_os = "linux")]
impl Drop for WaitObserverGuard {
    fn drop(&mut self) {
        crate::containment::cgroup::fault::take_wait_site_park_notifier();
        crate::containment::cgroup::fault::take_drain_zero_remaining_notifier();
    }
}

#[cfg(target_os = "linux")]
pub(crate) struct WaitObserver;

#[cfg(target_os = "linux")]
impl WaitObserver {
    /// Run `f` with the seams installed, and return its own result alongside what they saw: each
    /// time the wait site's own wait call returned (see `WaitSitePark`'s own doc for what that
    /// does and doesn't prove), how many times `drain_step` announced it was about to block, and
    /// how many times the zero-remaining shortcut fired.
    pub(crate) fn run<T>(
        f: impl FnOnce() -> T,
    ) -> (T, Vec<crate::containment::cgroup::fault::WaitSitePark>, usize, usize) {
        let (block_tx, block_rx) = std::sync::mpsc::channel();
        let (result, parks, zero_remainings) = Self::run_with_block_sender(block_tx, f);
        (result, parks, block_rx.try_iter().count(), zero_remainings)
    }

    /// Like `run`, but the caller supplies the [`signal_when_drain_blocks`] sender itself — so it (or a
    /// receiver on another thread, paired with this same sender) can react to the signal while
    /// the wait is still in progress, before this call returns. The caller owns the count of
    /// whatever it receives on the matching receiver; this returns only the parks and the
    /// zero-remaining count.
    pub(crate) fn run_with_block_sender<T>(
        block_tx: std::sync::mpsc::Sender<()>,
        f: impl FnOnce() -> T,
    ) -> (T, Vec<crate::containment::cgroup::fault::WaitSitePark>, usize) {
        use crate::containment::cgroup::fault;
        let (park_tx, park_rx) = std::sync::mpsc::channel();
        let (zero_tx, zero_rx) = std::sync::mpsc::channel();
        fault::set_wait_site_park_notifier(park_tx);
        fault::set_drain_zero_remaining_notifier(zero_tx);
        let _guard = WaitObserverGuard {
            _signal: signal_when_drain_blocks(block_tx),
        };
        let result = f();
        (result, park_rx.try_iter().collect(), zero_rx.try_iter().count())
    }
}

/// Installs `set_wait_deadline_arg_notifier` on construction, uninstalling it on drop —
/// panic-safe, same pattern as `WaitObserverGuard`. Separate from `WaitObserver` itself: this
/// seam is for the one property `WaitSitePark`'s own `deadline` field can't prove (that a
/// bounded park was armed with the caller's own requested instant, not merely returns it back
/// unread), not something every sync-wait test needs.
#[cfg(target_os = "linux")]
#[must_use]
pub(crate) struct WaitDeadlineArgGuard;

#[cfg(target_os = "linux")]
impl WaitDeadlineArgGuard {
    pub(crate) fn install() -> (Self, std::sync::mpsc::Receiver<std::time::Instant>) {
        let (tx, rx) = std::sync::mpsc::channel();
        crate::containment::cgroup::fault::set_wait_deadline_arg_notifier(tx);
        (Self, rx)
    }
}

#[cfg(target_os = "linux")]
impl Drop for WaitDeadlineArgGuard {
    fn drop(&mut self) {
        crate::containment::cgroup::fault::take_wait_deadline_arg_notifier();
    }
}

/// A bounded call concludes exactly once via the zero-remaining shortcut, and every announced
/// block must show up as a wait-site return (see `WaitSitePark`'s own doc for what that does and
/// doesn't prove — on its own, it does not prove a real park happened; pair this with a real
/// pump-batch count for that). At most one wait-site return times out (event_listener reports
/// "not woken" only at/after its deadline), and it must be last. Earlier ones may be
/// `woken: true` (cgroup.events writes don't imply a membership change). Zero is legitimate: the
/// first check may already find the deadline spent.
#[cfg(target_os = "linux")]
pub(crate) fn assert_bounded_conclusion(
    parks: &[crate::containment::cgroup::fault::WaitSitePark],
    blocks: usize,
    zero_remainings: usize,
    expected_deadline: std::time::Instant,
) {
    assert_eq!(
        zero_remainings, 1,
        "a bounded call that finds a member still alive must conclude exactly once through \
         the zero-remaining shortcut, got {zero_remainings}"
    );
    assert_eq!(
        blocks,
        parks.len(),
        "drain_step announced blocking {blocks} times, but the wait site's own wait call \
         returned {} times — every announced block must show up as a wait-site return",
        parks.len()
    );
    // Structural: elapsed time proves only "not early", not "armed with the right instant".
    assert!(
        parks.iter().all(|p| p.deadline == Some(expected_deadline)),
        "every park in a bounded call must report the caller's own requested deadline instant \
         exactly, got {parks:?}"
    );
    let timed_out = parks.iter().filter(|p| !p.woken).count();
    assert!(
        timed_out <= 1,
        "at most one park can genuinely time out before the call concludes, got {parks:?}"
    );
    if let Some(pos) = parks.iter().rposition(|p| !p.woken) {
        assert_eq!(pos, parks.len() - 1, "a timed-out park must be the last, got {parks:?}");
    }
}

/// A leaf's kill record in which a `cgroup.kill` write has landed (`landed`), or none was made.
#[cfg(target_os = "linux")]
pub(crate) fn kill_record(landed: bool) -> std::sync::Arc<crate::containment::cgroup::KillRecord> {
    let record = crate::containment::cgroup::KillRecord::default();
    if landed {
        record.record(Ok(()));
    }
    std::sync::Arc::new(record)
}
