//! Forced kills of a front in a cgroup: the cgroup lane (the `cgroup` group, as root). The front is
//! an ordinary child reported as launched by `sudo`.
//!
//! A cgroup kill reaches a member whatever its credentials, and nothing is signalled after it: with
//! direct exec the tracked process is the root program, which refuses the caller's signal. That case
//! is real here. The front runs as `nobody`, and the test thread drops `CAP_KILL` from its
//! effective set, so a signal to the front fails with `EPERM` while the `cgroup.kill` write, a file
//! write, still succeeds.

use std::cell::{Cell, RefCell};

use crate::test_child::Console;
use std::io::Read as _;

use crate::{PipeReader, PipeWriter};
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::process::ExitStatusExt as _;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use crate::child::front_kill_tests::{
    assert_ends_unsignalled, assert_reaped_unsignalled, assert_refused_by, assert_unkillable_front, cat, spawn_as,
    spawn_as_over, sudo_report,
};
use crate::child::owned::owned_tests::teardown::slow_warns_during;
use crate::child::owned::seams::record_root_teardowns;
use crate::child::spawn::policy::SpawnPolicy;
use crate::command::Command;
use crate::elevation::{Backend, ElevatedVia};
use crate::identity::{FakeKernel, HostKernel};
use crate::os_process::fake::ReapAnswer;
use crate::test_groups::{cgroup, pidfd_get_info, Group};
use crate::{ContainMode, Containment, Stdio};

pub(crate) const SUDO: ElevatedVia = ElevatedVia::Wrapped(Backend::Sudo);

/// A forced kill of a child: `kill` or `kill_tree`.
type Kill = fn(&crate::Child) -> Result<(), crate::error::Error>;

/// `cmd`, contained in a cgroup.
pub(crate) fn in_cgroup(mut cmd: Command) -> Command {
    cmd.contain_with(ContainMode::Strongest);
    cmd
}

/// A `cat` that runs as `nobody` in a cgroup, reported as launched by `sudo`: a front whose signal a
/// thread without `CAP_KILL` is refused. Returns once it runs as `nobody`.
pub(crate) fn nobody_cat() -> Command {
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.args([
        "setpriv",
        "--reuid=65534",
        "--regid=65534",
        "--clear-groups",
        "sh",
        "-c",
        "echo ready; exec cat",
    ]);
    cmd.stdout(Stdio::pipe_out()).expect("stdout pipe");
    in_cgroup(cmd)
}

/// Spawns [`nobody_cat`] as a `sudo` front, and waits for its `ready`.
fn spawn_nobody_front() -> (crate::Child, PipeWriter) {
    let (mut child, stdin) = spawn_as(nobody_cat(), SUDO);
    assert_eq!(child.containment(), Containment::CgroupV2);
    let mut ready = [0u8; 6];
    child
        .stdout()
        .expect("stdout pipe")
        .read_exact(&mut ready)
        .expect("read `ready`");
    assert_eq!(&ready, b"ready\n");
    (child, stdin)
}

/// While it lives, this thread lacks one capability in its effective set. Capabilities are per thread,
/// so the test's own thread is the only one affected; the guard puts the capability back.
#[must_use = "the capability returns as soon as the guard is dropped"]
pub(crate) struct WithoutCap(rustix::thread::CapabilitySets);

impl WithoutCap {
    /// Drops `cap`, which the thread must hold.
    pub(crate) fn dropping(cap: rustix::thread::CapabilitySet) -> WithoutCap {
        use rustix::thread::{capabilities, set_capabilities};
        let saved = capabilities(None).expect("capget");
        assert!(
            saved.effective.contains(cap),
            "the cgroup lane runs as root, with {cap:?}: {saved:?}"
        );
        let mut without = saved;
        without.effective.remove(cap);
        set_capabilities(None, without).expect("capset without the capability");
        WithoutCap(saved)
    }

    /// Drops `CAP_KILL`, and asserts a signal to `pid`, another user's process, is now refused.
    pub(crate) fn refusing(pid: u32) -> WithoutCap {
        let guard = WithoutCap::dropping(rustix::thread::CapabilitySet::KILL);
        let target = rustix::process::Pid::from_raw(pid as i32).expect("a positive pid");
        assert_eq!(
            rustix::process::test_kill_process(target),
            Err(rustix::io::Errno::PERM),
            "the front {pid} must refuse this thread's signal"
        );
        guard
    }
}

impl Drop for WithoutCap {
    fn drop(&mut self) {
        rustix::thread::set_capabilities(None, self.0).expect("capset to restore the capability");
    }
}

/// A pidfd for `pid`, an unreaped child of this process, to read its end without reaping it.
pub(crate) fn pidfd_of(pid: u32) -> OwnedFd {
    let pid = rustix::process::Pid::from_raw(pid as i32).expect("a positive pid");
    rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty()).expect("pidfd_open")
}

/// Whether the child `pidfd` names has been reaped, by anyone. Consumes nothing.
pub(crate) fn reaped(pidfd: &OwnedFd) -> bool {
    loop {
        match rustix::process::waitid(
            rustix::process::WaitId::PidFd(pidfd.as_fd()),
            rustix::process::WaitIdOptions::EXITED
                | rustix::process::WaitIdOptions::NOHANG
                | rustix::process::WaitIdOptions::NOWAIT,
        ) {
            Ok(_) => return false,
            Err(rustix::io::Errno::CHILD) => return true,
            Err(rustix::io::Errno::INTR) => {}
            Err(e) => panic!("waitid on a pidfd: {e}"),
        }
    }
}

/// The signal that ended the child `pidfd` names, or `None` if it exited by itself, read without
/// reaping it. Blocks until it has ended, so only for a child whose end is certain: one that has
/// just been released.
fn end_signal(pidfd: &OwnedFd) -> Option<i32> {
    loop {
        match rustix::process::waitid(
            rustix::process::WaitId::PidFd(pidfd.as_fd()),
            rustix::process::WaitIdOptions::EXITED | rustix::process::WaitIdOptions::NOWAIT,
        ) {
            Ok(Some(status)) => return status.terminating_signal(),
            Ok(None) => unreachable!("a blocking waitid returns a status"),
            Err(rustix::io::Errno::INTR) => {}
            Err(e) => panic!("waitid on the pidfd of a child nothing has reaped: {e}"),
        }
    }
}

/// An observed child's pid and the signal that ended it, if one did.
type EndedBy = (u32, Option<i32>);

/// What the release saw: whether it ran as a `cgroup.kill` write returned (and not at a wait), and
/// how each observed child ended.
type Released = (bool, Vec<EndedBy>);

/// The release, until it runs.
type Once = Box<dyn FnOnce()>;

/// Releases `held` at the first of: a successful `cgroup.kill` write returning on this thread, the
/// drain wait about to block, or the child wait after a kill taken as delivered
/// (`set_between_kill_and_wait`). A kill that sent nothing then makes the fixture end by itself, so
/// the test fails by assertion. The children [`observe`](Self::observe)d are then waited for
/// unreaped and their ends recorded for [`assert_killed`](Self::assert_killed). A delivered
/// `SIGKILL` is already pending, so it beats the release.
///
/// The wait seam is one-shot, so a test that needs it for anything else gives that to
/// [`release_by_cgroup_kill_and_at_wait`] instead of arming it beside this.
///
/// A child that the teardown reaps cannot have its status read afterwards, so it must be observed.
/// Only a child that ends once `held` is dropped may be: the hook waits for it.
#[must_use = "dropping this disarms the release"]
pub(crate) struct KillRelease {
    _after_write: crate::oneshot_hook::Armed,
    _before_drain: crate::wait::block_probe::Armed,
    _before_wait: crate::oneshot_hook::Armed,
    observed: Rc<RefCell<Vec<(u32, OwnedFd)>>>,
    ended: Rc<RefCell<Option<Released>>>,
}

/// Arms a [`KillRelease`] of `held`.
pub(crate) fn release_after_cgroup_kill(held: impl Sized + 'static) -> KillRelease {
    release_by_cgroup_kill(move || drop(held))
}

/// Arms a [`KillRelease`] that runs `release`.
pub(crate) fn release_by_cgroup_kill(release: impl FnOnce() + 'static) -> KillRelease {
    release_by_cgroup_kill_and_at_wait(release, || {})
}

/// Arms a [`KillRelease`] that runs `release`, and runs `at_wait` as well when the teardown is about to
/// block on its child: for a test whose teardown must not wait there, and releases what such a wait
/// would then end, so that a wait fails the test instead of hanging it.
pub(crate) fn release_by_cgroup_kill_and_at_wait(
    release: impl FnOnce() + 'static,
    at_wait: impl FnOnce() + 'static,
) -> KillRelease {
    let observed: Rc<RefCell<Vec<(u32, OwnedFd)>>> = Rc::default();
    let ended = Rc::new(RefCell::new(None));
    let release: Rc<Cell<Option<Once>>> = Rc::new(Cell::new(Some(Box::new(release))));
    // The three points share one release: whichever is reached first runs it, and the others find it gone.
    let fire: Rc<dyn Fn(bool)> = {
        let (observed, ended) = (Rc::clone(&observed), Rc::clone(&ended));
        Rc::new(move |by_write| {
            let Some(release) = release.take() else {
                return;
            };
            release();
            let how = observed
                .borrow()
                .iter()
                .map(|(pid, pidfd)| (*pid, end_signal(pidfd)))
                .collect();
            *ended.borrow_mut() = Some((by_write, how));
        })
    };
    let after_write = crate::containment::cgroup::fault::set_after_kill_write({
        let fire = Rc::clone(&fire);
        move || fire(true)
    });
    let before_drain = crate::wait::block_probe::on_drain_block({
        let fire = Rc::clone(&fire);
        move || fire(false)
    });
    let before_wait = crate::child::spawn::fault::set_between_kill_and_wait({
        let fire = Rc::clone(&fire);
        move || {
            at_wait();
            fire(false);
        }
    });
    KillRelease {
        _after_write: after_write,
        _before_drain: before_drain,
        _before_wait: before_wait,
        observed,
        ended,
    }
}

impl KillRelease {
    /// Watches the child `pid`, which must not be reaped before the release.
    pub(crate) fn observe(&self, pid: u32) {
        self.observed.borrow_mut().push((pid, pidfd_of(pid)));
    }

    /// The kill was written before the teardown's waits, and each child observed died of
    /// `SIGKILL`, not by itself once released. With no child observed it proves only the first,
    /// so the test also checks what the tree's other members did.
    #[track_caller]
    pub(crate) fn assert_killed(&self) {
        let ended = self.ended.borrow();
        let (by_write, ended) = ended
            .as_ref()
            .expect("the teardown released its holder, at the cgroup kill or before its drain wait");
        assert!(*by_write, "cgroup.kill was written before the teardown's waits");
        for (pid, signal) in ended {
            assert_eq!(
                *signal,
                Some(libc::SIGKILL),
                "pid {pid} must die of the cgroup kill, not exit by itself once released"
            );
        }
    }
}

/// Moves `pid` out of its leaf into this process's own cgroup, as pam_systemd moves sudo into a
/// session scope. The lane's cgroup enables no controllers, so it may hold processes.
pub(crate) fn move_out_of_its_leaf(pid: u32) {
    let own = std::fs::read_to_string("/proc/self/cgroup").expect("read /proc/self/cgroup");
    let path = own
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .expect("a cgroup v2 `0::` line");
    let procs = format!("/sys/fs/cgroup{path}/cgroup.procs");
    std::fs::write(&procs, pid.to_string()).unwrap_or_else(|e| panic!("move {pid} into {procs}: {e}"));
}

/// The cgroup directory `pid` is in.
pub(crate) fn cgroup_dir_of(pid: u32) -> String {
    let own = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).expect("read the cgroup");
    let path = own
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .expect("a cgroup v2 `0::` line");
    format!("/sys/fs/cgroup{path}")
}

/// Moves `pid` from its leaf into a new cgroup beside it, named as the leaf with ` (deleted)` after
/// it, as `/proc` prints the leaf once it is removed.
pub(crate) fn move_into_a_namesake_of_its_leaf(pid: u32) {
    let own = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).expect("read the front's cgroup");
    let leaf = own
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .expect("a cgroup v2 `0::` line");
    let namesake = format!("/sys/fs/cgroup{leaf} (deleted)");
    std::fs::create_dir(&namesake).unwrap_or_else(|e| panic!("make {namesake}: {e}"));
    std::fs::write(format!("{namesake}/cgroup.procs"), pid.to_string())
        .unwrap_or_else(|e| panic!("move {pid} into {namesake}: {e}"));
}

/// Moves `pid` from its leaf into a cgroup two levels under it, `a/b`, as a program may make one,
/// and returns that cgroup's directory.
pub(crate) fn move_under_its_leaf(pid: u32) -> String {
    let own = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).expect("read the front's cgroup");
    let leaf = own
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .expect("a cgroup v2 `0::` line");
    let nested = format!("/sys/fs/cgroup{leaf}/a/b");
    std::fs::create_dir_all(&nested).unwrap_or_else(|e| panic!("make {nested}: {e}"));
    std::fs::write(format!("{nested}/cgroup.procs"), pid.to_string())
        .unwrap_or_else(|e| panic!("move {pid} into {nested}: {e}"));
    nested
}

/// The kill goes through `cgroup.kill`, and sends the front nothing after it.
#[skuld::test]
fn cgroup_kill_of_a_front_goes_through_the_cgroup_alone(#[fixture(cgroup)] _group: &Group) {
    let (child, stdin) = spawn_as(in_cgroup(cat()), SUDO);
    assert_eq!(child.containment(), Containment::CgroupV2);
    let sent = crate::send_log::Capture::start();
    child.kill().expect("the cgroup kill reaches the program");
    assert_eq!(sent.entries(), [], "nothing is signalled after it");
    drop(sent);
    assert!(child.tree.is_killed(), "the kill must go through the cgroup");
    // Closed first: a front nothing killed then exits 0, and the assertion fails.
    drop(stdin);
    assert_eq!(child.wait().expect("wait").signal(), Some(libc::SIGKILL));
}

/// `kill_tree` likewise.
#[skuld::test]
fn cgroup_kill_tree_of_a_front_goes_through_the_cgroup_alone(#[fixture(cgroup)] _group: &Group) {
    let (child, stdin) = spawn_as(in_cgroup(cat()), SUDO);
    let sent = crate::send_log::Capture::start();
    child.kill_tree().expect("the cgroup kill reaches the program");
    assert_eq!(sent.entries(), [], "nothing is signalled after it");
    drop(sent);
    assert!(child.tree.is_killed());
    // Closed first: a front nothing killed then exits 0, and the assertion fails.
    drop(stdin);
    assert_eq!(child.wait().expect("wait").signal(), Some(libc::SIGKILL));
}

/// The drop kills the front through the cgroup and reaps it, sending it nothing.
#[skuld::test]
fn cgroup_drop_of_a_front_kills_it_through_the_cgroup_and_reaps_it(#[fixture(cgroup)] _group: &Group) {
    crate::log_capture::install();
    let teardowns = record_root_teardowns();
    let (child, stdin) = spawn_as(in_cgroup(cat()), SUDO);
    let pid = child.pid();
    let pidfd = pidfd_of(pid);
    // Released as the kill returns; see [`KillRelease`].
    let release = release_after_cgroup_kill(stdin);
    release.observe(pid);
    let mark = crate::log_capture::mark();
    drop(child);
    release.assert_killed();
    assert_eq!(teardowns.count(), 0, "the drop sends the front no kill of its own");
    assert!(reaped(&pidfd), "the drop reaps the front its cgroup kill ended");
    let said = crate::log_capture::records_since_on_current_thread(mark, "Child::drop");
    assert_said_reaped_at_debug(&said, pid, "a front the cgroup killed is not left behind");
}

/// A drop's records about the front `pid` it reaped with its status: none above `debug`, and the
/// reap itself said once, at `debug`, led by the drop's name ("after the kill" only if the look found
/// the front still running and waited for it, which the first look does not always find).
#[track_caller]
fn assert_said_reaped_at_debug(said: &[(log::Level, String)], pid: u32, what: &str) {
    let reaped = format!("Child::drop: elevation front pid {pid}: reaped it");
    let reaped_after_the_kill = format!("{reaped} after the kill");
    assert!(
        said.iter().all(|(level, _)| *level >= log::Level::Debug),
        "{what}: a record above debug: {said:?}"
    );
    let reaps: Vec<_> = said
        .iter()
        .filter(|(_, text)| *text == reaped || *text == reaped_after_the_kill)
        .collect();
    assert_eq!(reaps.len(), 1, "{what}: the reap is said once: {said:?}");
}

/// A failed cgroup kill may leave the program running, so the front is not signalled either.
#[skuld::test]
fn cgroup_a_failed_kill_of_a_front_leaves_the_front_alone(#[fixture(cgroup)] _group: &Group) {
    let (child, stdin) = spawn_as(in_cgroup(cat()), SUDO);
    {
        let _failing = crate::containment::cgroup::fault::fail_kill_writes();
        crate::child::front_kill_tests::assert_refused_by(child.kill(), "its cgroup kill failed");
        crate::child::front_kill_tests::assert_refused_by(child.kill_tree(), "its cgroup kill failed");
    }
    assert_ends_unsignalled(&child, stdin);
}

/// The drop, too, leaves a front alone when its cgroup kill fails. Its one warn says the failure once, as the tree's,
/// and then that the front, by its pid, is left running, its cgroup not killed, and that a kill of the front would
/// orphan the elevated program.
///
/// Mutants: the drop kills or reaps the front; the warn words the whole refusal in place of its reason; the front's
/// clause repeats the failure.
#[skuld::test]
fn cgroup_a_failed_drop_kill_of_a_front_leaves_the_front_alone(#[fixture(cgroup)] _group: &Group) {
    crate::log_capture::install();
    let teardowns = record_root_teardowns();
    let (child, stdin) = spawn_as(in_cgroup(cat()), SUDO);
    let leaf = leaf_of(&child).path().to_path_buf();
    let pid = child.pid();
    let mark = crate::log_capture::mark();
    let stdin = Rc::new(std::cell::Cell::new(Some(stdin)));
    {
        let _failing = crate::containment::cgroup::fault::fail_kill_writes_releasing_on_unwritten_kill({
            let stdin = Rc::clone(&stdin);
            move || drop(stdin.take())
        });
        drop(child);
    }
    let stdin = stdin.take().expect("released only before a failure");
    let warns = crate::log_capture::warns_since(mark, "Child::drop");
    assert_eq!(warns.len(), 1, "one warn for the one event: {warns:?}");
    let front = format!(
        "; elevation front pid {pid} is left running and unreaped: its cgroup was not killed, and a kill of the front \
         would orphan the elevated program"
    );
    let tree = warns[0]
        .strip_suffix(&front)
        .unwrap_or_else(|| panic!("the warn ends with the front's clause: {warns:?}"));
    assert!(
        tree.starts_with("Child::drop: contained-tree teardown did not fully succeed: ")
            && tree.matches("cgroup.kill").count() == 1,
        "the failure is the tree's, said once: {warns:?}"
    );
    assert_eq!(teardowns.count(), 0, "the drop must not kill or reap the front");
    drop(stdin);
    assert_reaped_unsignalled(pid);
    // The failed kill left the leaf behind; it is empty now.
    std::fs::remove_dir(&leaf).unwrap_or_else(|e| panic!("remove the leaf {}: {e}", leaf.display()));
}

/// The shell of a [`spawn_front_with_member`] tree: a member that reads the pipe on its fd 2, and
/// prints `eof` if that ends it, then the front. A member a kill ended prints nothing.
pub(crate) const FRONT_WITH_MEMBER_SH: &str = "{ cat <&2 2>&- && echo eof; } & echo $!; exec cat";

/// A `cat` front contained and reported as launched by `sudo`, plus a leaf member: a shell running a
/// `cat` on its own pipe that prints `eof` if the `cat` ends by itself (a killed one prints nothing).
/// See [`assert_nothing_ended_by_itself`].
pub(crate) struct FrontWithMember {
    pub(crate) child: crate::Child,
    pub(crate) stdin: PipeWriter,
    pub(crate) member_stdin: PipeWriter,
    /// A pidfd of the member's shell, not a child of this process.
    pub(crate) member: OwnedFd,
    /// The tree's stdout, past the member's pid; every member of the tree holds its write end.
    pub(crate) stdout: PipeReader,
}

/// Spawns a [`FrontWithMember`] over `kernel`, the one the spawn and its boxes ask, once the member
/// has said its pid.
pub(crate) fn spawn_front_with_member(kernel: impl crate::identity::Kernel + Send + 'static) -> FrontWithMember {
    let (member_reader, member_stdin) = std::io::pipe().expect("pipe");
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.args(["sh", "-c", FRONT_WITH_MEMBER_SH]);
    cmd.stdout(Stdio::pipe_out()).expect("stdout pipe");
    cmd.stderr(Stdio::from_file(std::fs::File::from(OwnedFd::from(member_reader))))
        .expect("stderr");
    let (mut child, stdin) = spawn_as_over(in_cgroup(cmd), SUDO, kernel);
    let mut line = Vec::new();
    let mut stdout = child.stdout().expect("stdout pipe");
    let mut byte = [0u8; 1];
    while stdout.read_exact(&mut byte).is_ok() && byte[0] != b'\n' {
        line.push(byte[0]);
    }
    let member: u32 = String::from_utf8(line)
        .expect("utf8")
        .trim()
        .parse()
        .expect("the member's pid");
    FrontWithMember {
        child,
        stdin,
        member_stdin: member_stdin.into(),
        member: pidfd_of(member),
        stdout,
    }
}

/// The tree's `stdout` has ended, every member gone, and no member said `eof`: each was killed
/// by a signal, not by itself.
#[track_caller]
pub(crate) fn assert_nothing_ended_by_itself(rest: &[u8]) {
    assert!(
        rest.is_empty(),
        "a member ended by itself, so the kill did not reach it: {}",
        String::from_utf8_lossy(rest)
    );
}

/// Blocks until the process `pidfd` names (it need not be a child) has exited. Only for a process
/// that is certain to exit: its kill has been shown to have been written, or it ends by itself.
pub(crate) fn wait_until_exited(pidfd: &OwnedFd) {
    let mut fds = [rustix::event::PollFd::from_borrowed_fd(
        pidfd.as_fd(),
        rustix::event::PollFlags::IN,
    )];
    crate::wait::poll_ready(&mut fds).expect("poll the pidfd");
}

/// What the drop's looks do once the leaf's kill was written.
#[derive(Clone, Copy)]
enum AtTheLook {
    /// Await the front's end. Before Linux 6.19 a task leaves its cgroup before it can be
    /// collected, so a front the leaf's kill ended may still read as running at the look; this look
    /// awaits its end, but only once the kill was written. A failed kill would otherwise hang the
    /// look; the assertions fail on the missing write instead.
    AwaitsTheFront,
    /// End the fault that makes the place read fail ([`Unreadable`]), and await nothing: the front
    /// is waited for by the drop's own wait alone.
    ReadsThePlaceAgain,
}

/// The fault that makes the front's place read fail, once armed, parked so that
/// [`AtTheLook::ReadsThePlaceAgain`] can end it.
type Unreadable = crate::test_child::Parked;

/// What differs between the drops [`assert_drop_kills_the_leaf_and_reaps_the_front`] makes.
struct FrontDrop {
    /// The spawn's policy, which the drop's waits carry.
    policy: SpawnPolicy,
    /// The scripted answers to the drop's reaps, before the real front's own.
    reaps: Vec<ReapAnswer>,
    /// How many of the drop's first peeks of the front read it running, whatever the kill did to it
    /// (a front just killed may or may not have exited by its reads): the box's stated peek rows.
    reads_running: usize,
    at_the_look: AtTheLook,
}

impl FrontDrop {
    /// Under the sync spawn's policy, every look awaiting the front.
    fn awaiting_the_front() -> FrontDrop {
        FrontDrop {
            policy: SpawnPolicy::SYNC,
            reaps: Vec::new(),
            reads_running: 0,
            at_the_look: AtTheLook::AwaitsTheFront,
        }
    }
}

/// How many of a drop's first peeks of a front [`fail_the_place_read_from_the_kill`] needs read as
/// running, for the rule's check of whether the leaf's kill reached it to find it neither exited nor
/// placed: the rule's own first read, the look at the root that precedes the kill, and the check's two
/// exit reads (the second after its place read failed).
const PEEKS_TO_THE_REACH_CHECK: usize = 4;

/// The failure of the front `front`'s place read from the leaf's kill write on, for a drop that
/// cannot tell from it whether the kill reached the front: the ask of `PIDFD_GET_INFO` through a
/// pidfd of the front answers `ESRCH`, the task's exit, which a place read returns as its error and
/// does not place by `/proc` after. The reads of the leaf's other members are not made to fail: a
/// member the kill ended a moment before is placed by its id whether or not it has exited yet, so no
/// read answers by that timing. Nothing else is made to fail, so what the leaf records of the
/// front's place before its `rmdir`, by `/proc`, survives for the look that follows. The front reads
/// as running ([`FrontDrop::reads_running`]).
fn fail_the_place_read_from_the_kill(unreadable: &Unreadable, front: u32) -> Box<dyn std::any::Any> {
    use crate::containment::cgroup::fault;

    Box::new(fault::set_before_kill_write({
        let unreadable = unreadable.clone();
        move || unreadable.hold(fault::fail_pidfd_info_of(front, libc::ESRCH))
    }))
}

/// What a drop that keeps its leaf armed does with a front in the leaf: the leaf's kill ends the
/// front and every other member, the drop reaps the front (a later `waitid` on its pidfd finds
/// nothing to wait for), says so at `debug` with how it died, and never says the front is left
/// running. `fault` arms, given the front's pid, whatever made the drop's own look at the front
/// fail. Returns how many slow-teardown warns the drop made.
#[track_caller]
fn assert_drop_kills_the_leaf_and_reaps_the_front(
    drop_of: FrontDrop,
    fault: impl FnOnce(&Unreadable, u32) -> Box<dyn std::any::Any>,
) -> usize {
    crate::log_capture::install();
    let FrontWithMember {
        mut child,
        stdin,
        member_stdin,
        member,
        mut stdout,
    } = spawn_front_with_member(HostKernel);
    child.policy = drop_of.policy;
    let front = pidfd_of(child.pid());
    let pid = child.pid();
    // Released as the kill returns; see [`KillRelease`].
    let release = release_after_cgroup_kill((stdin, member_stdin));
    release.observe(pid);
    let awaited = Arc::new(AtomicBool::new(false));
    let unreadable = Unreadable::default();
    crate::containment::cgroup::fault::record_leaf_steps();
    let fake = child.proc.script_over(|fake| {
        fake.reaps(drop_of.reaps)
            .peeks((0..drop_of.reads_running).map(|_| Ok(crate::os_process::child::PeekOutcome::Running)))
    });
    fake.on_look({
        let awaited = Arc::clone(&awaited);
        let unreadable = unreadable.clone();
        let at_the_look = drop_of.at_the_look;
        move |_| {
            if !crate::containment::cgroup::fault::peek_leaf_steps()
                .iter()
                .any(|step| step == "kill")
            {
                return;
            }
            match at_the_look {
                AtTheLook::AwaitsTheFront => {
                    crate::test_child::wait_until_zombie(pid);
                    awaited.store(true, Ordering::SeqCst);
                }
                AtTheLook::ReadsThePlaceAgain => unreadable.release(),
            }
        }
    });
    let mark = crate::log_capture::mark();
    let warns = slow_warns_during(|| {
        let _fault = fault(&unreadable, pid);
        drop(child);
        unreadable.release();
    });
    fake.assert_peeks_exhausted();
    let steps = crate::containment::cgroup::fault::take_leaf_steps();
    release.assert_killed();
    if matches!(drop_of.at_the_look, AtTheLook::AwaitsTheFront) {
        assert!(
            awaited.load(Ordering::SeqCst),
            "some look came after the leaf's kill was written, and awaited the front's end"
        );
    }
    let said =
        crate::log_capture::records_since_on_current_thread(mark, &format!("Child::drop: elevation front pid {pid}"));
    assert_said_reaped_at_debug(&said, pid, "a front reaped with its status needs no warn");
    assert!(reaped(&front), "the drop reaps the front its leaf's kill ended");
    assert!(steps.iter().any(|s| s == "kill"), "{steps:?}");
    wait_until_exited(&member);
    let mut rest = Vec::new();
    stdout.read_to_end(&mut rest).expect("every member of the tree is gone");
    assert_nothing_ended_by_itself(&rest);
    warns
}

/// A drop whose placement read fails (so it cannot tell the front is in its leaf) still lets the
/// armed leaf kill the leaf, front included, and reaps the front after the leaf's drain. Mutants:
/// "the drop disarms the leaf" (the front survives), "the drop does not reap".
#[skuld::test]
fn cgroup_a_drop_whose_placement_read_fails_kills_the_leaf_and_reaps_the_front(#[fixture(cgroup)] _group: &Group) {
    assert_drop_kills_the_leaf_and_reaps_the_front(FrontDrop::awaiting_the_front(), |_, front| {
        Box::new(crate::containment::cgroup::fault::fail_pidfd_info_of(
            front,
            libc::ESRCH,
        ))
    });
}

/// A drop whose kill landed but whose reach cannot be read: the front is looked at once the leaf
/// has drained, found exited, and reaped. Mutant: "the drop warns the front is not reached without
/// looking".
#[skuld::test]
fn cgroup_a_drop_whose_post_kill_read_fails_reaps_the_front_the_kill_ended(#[fixture(cgroup)] _group: &Group) {
    assert_drop_kills_the_leaf_and_reaps_the_front(
        FrontDrop {
            reads_running: PEEKS_TO_THE_REACH_CHECK,
            ..FrontDrop::awaiting_the_front()
        },
        fail_the_place_read_from_the_kill,
    );
}

/// What a drop does with a front its leaf's kill ended, when the look at its exit still reads it as
/// running, as on a kernel before 6.19, where a killed task leaves its cgroup (ending the leaf's
/// drain) before it can be collected: its place says it is dying, so it is waited for and reaped,
/// and never called running. Neither the drain nor the look's hook waits for it. Mutant: "the look
/// trusts the exit alone" (the warning then says it is left running, and nothing reaps it).
///
/// The one `cgroup.kill` write lands, but the drop cannot read whether it reached the front (the
/// place read fails from the write on), so the front is looked at after the leaf's teardown, as the
/// first look finds the place readable again.
#[skuld::test]
fn cgroup_a_drop_places_a_front_that_reads_as_running_and_reaps_it(#[fixture(cgroup)] _group: &Group) {
    // The look reads the front as running, as on a kernel before 6.19. A look after the kill finds
    // the place readable again; one before it (none is known) would find it as it was.
    assert_drop_kills_the_leaf_and_reaps_the_front(
        FrontDrop {
            policy: SpawnPolicy::SYNC,
            reaps: vec![ReapAnswer::Running],
            reads_running: PEEKS_TO_THE_REACH_CHECK,
            at_the_look: AtTheLook::ReadsThePlaceAgain,
        },
        fail_the_place_read_from_the_kill,
    );
}

/// The drop of a front its leaf's kill ended, with nothing left to look at, reaps it through the
/// wait the cgroup kill bounds, which warns past the threshold of the spawn's policy, once. The
/// first two answers to the reap are scripted `Running` (the wait is still running when it starts,
/// then blocks); the real front's exit follows.
///
/// Mutant: `drop_unix`'s cgroup-only reap hands the wait no threshold.
#[skuld::test]
fn cgroup_a_drops_reap_of_a_front_its_leaf_killed_warns_past_its_spawns_threshold(#[fixture(cgroup)] _group: &Group) {
    crate::log_capture::install();
    let (mut child, stdin) = spawn_as(in_cgroup(cat()), SUDO);
    child.policy = SpawnPolicy::WARNS_AT_ONCE;
    let pid = child.pid();
    let front = pidfd_of(pid);
    child
        .proc
        .script_over(|fake| fake.reaps([ReapAnswer::Running, ReapAnswer::Running]));
    // Released as the kill returns; see [`KillRelease`].
    let release = release_after_cgroup_kill(stdin);
    release.observe(pid);

    let warns = slow_warns_during(|| drop(child));

    release.assert_killed();
    assert_eq!(warns, 1);
    assert!(reaped(&front), "the drop reaps the front its cgroup kill ended");
}

/// The look a drop takes at a front it cannot be sure its leaf's kill reached waits for one the
/// kill ended, warning past the threshold of the spawn's policy, once. As for
/// `cgroup_a_drop_places_a_front_that_reads_as_running_and_reaps_it`, plus the wait's bounded try,
/// answered `Running`.
///
/// Mutant: `look_at_front`'s wait is given no threshold by the drop.
#[skuld::test]
fn cgroup_a_drops_look_at_a_front_its_leaf_killed_warns_past_its_spawns_threshold(#[fixture(cgroup)] _group: &Group) {
    let warns = assert_drop_kills_the_leaf_and_reaps_the_front(
        FrontDrop {
            policy: SpawnPolicy::WARNS_AT_ONCE,
            reaps: vec![ReapAnswer::Running, ReapAnswer::Running],
            reads_running: PEEKS_TO_THE_REACH_CHECK,
            at_the_look: AtTheLook::ReadsThePlaceAgain,
        },
        fail_the_place_read_from_the_kill,
    );

    assert_eq!(warns, 1);
}

/// The same front whose place cannot be read (its pidfd's cgroup id fails, and so does the `/proc`
/// read that places it where that ask is refused) is not called running, nor waited for: one warning
/// says where it is cannot be read. Mutant: "an unreadable place is taken for running".
#[skuld::test]
fn cgroup_a_drop_that_cannot_place_a_front_does_not_call_it_running(#[fixture(cgroup)] _group: &Group) {
    crate::log_capture::install();
    let kernel = Arc::new(FakeKernel::over(&HostKernel));
    let FrontWithMember {
        mut child,
        stdin,
        member_stdin,
        member,
        mut stdout,
    } = spawn_front_with_member(Arc::clone(&kernel));
    let pid = child.pid();
    let release = release_after_cgroup_kill((stdin, member_stdin));
    release.observe(pid);
    // The look reads the front as running, as on a kernel before 6.19.
    child.proc.script_over(|fake| fake.reaps([ReapAnswer::Running]));
    let mark = crate::log_capture::mark();
    {
        let _hidden = kernel.hide_every_pid_cgroup();
        let _unreadable = crate::containment::cgroup::fault::fail_pidfd_info();
        drop(child);
    }
    release.assert_killed();
    let said =
        crate::log_capture::records_since_on_current_thread(mark, &format!("Child::drop: elevation front pid {pid}"));
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(said[0].0, log::Level::Warn, "{said:?}");
    assert!(said[0].1.contains("cannot be read"), "{said:?}");
    assert!(!said[0].1.contains("left running"), "{said:?}");
    // The leaf's kill ended it, and the drop left it unreaped.
    crate::child::front_kill_tests::reap(pid);
    wait_until_exited(&member);
    let mut rest = Vec::new();
    stdout.read_to_end(&mut rest).expect("every member of the tree is gone");
    assert_nothing_ended_by_itself(&rest);
}

/// A front outside its leaf (moved out) is left running, with the warning true: the look finds it
/// running. The rest of the leaf is killed all the same, since the leaf stays armed. Mutants: "the
/// drop disarms the leaf" (the member survives), "the drop never looks" (no warning).
#[skuld::test]
fn cgroup_drop_of_a_front_outside_its_leaf_leaves_it_running_and_kills_the_rest(#[fixture(cgroup)] _group: &Group) {
    crate::log_capture::install();
    let FrontWithMember {
        child,
        stdin,
        member_stdin,
        member,
        mut stdout,
    } = spawn_front_with_member(HostKernel);
    let pid = child.pid();
    move_out_of_its_leaf(pid);
    // The member is released as the kill returns (see [`KillRelease`]), the front at the wait a drop
    // makes for a front it places in its leaf, which this one is not in: a drop that waited for it
    // would end it and fail the warning below.
    let stdin = Rc::new(std::cell::Cell::new(Some(stdin)));
    let release = release_by_cgroup_kill_and_at_wait(move || drop(member_stdin), {
        let stdin = Rc::clone(&stdin);
        move || drop(stdin.take())
    });
    crate::containment::cgroup::fault::record_leaf_steps();
    let mark = crate::log_capture::mark();
    drop(child);
    let steps = crate::containment::cgroup::fault::take_leaf_steps();
    let said =
        crate::log_capture::records_since_on_current_thread(mark, &format!("Child::drop: elevation front pid {pid}"));
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(said[0].0, log::Level::Warn);
    assert!(said[0].1.contains("is left running and unreaped"), "{said:?}");
    assert!(steps.iter().any(|s| s == "kill"), "the leaf was killed: {steps:?}");
    release.assert_killed();
    wait_until_exited(&member);
    drop(stdin.take().expect("the drop must not wait for the front"));
    assert_reaped_unsignalled(pid);
    let mut rest = Vec::new();
    stdout.read_to_end(&mut rest).expect("every member of the tree is gone");
    assert_nothing_ended_by_itself(&rest);
}

/// A front whose signal is refused (direct exec: the root program) is still killed, through the
/// cgroup, and `kill`/`kill_tree` answer `Ok`.
#[skuld::test]
fn cgroup_kill_of_a_front_that_refuses_signals_is_ok(#[fixture(cgroup)] _group: &Group) {
    let (child, stdin) = spawn_nobody_front();
    {
        let _refusing = WithoutCap::refusing(child.pid());
        child.kill().expect("the cgroup kill ends the front");
        child.kill_tree().expect("the cgroup kill ends the front");
    }
    // Closed first: a front nothing killed then exits 0, and the assertion fails.
    drop(stdin);
    assert_eq!(child.wait().expect("wait").signal(), Some(libc::SIGKILL));
}

/// The drop of such a front kills it through the cgroup and reaps it, warning of nothing.
#[skuld::test]
fn cgroup_drop_of_a_front_that_refuses_signals_reaps_it(#[fixture(cgroup)] _group: &Group) {
    crate::log_capture::install();
    let (child, stdin) = spawn_nobody_front();
    let pidfd = pidfd_of(child.pid());
    let release = release_after_cgroup_kill(stdin);
    release.observe(child.pid());
    let mark = crate::log_capture::mark();
    {
        let _refusing = WithoutCap::refusing(child.pid());
        drop(child);
    }
    release.assert_killed();
    assert!(reaped(&pidfd), "the drop reaps the front its cgroup kill ended");
    let warns = crate::log_capture::records_since_on_current_thread(mark, "could not be terminated");
    assert_eq!(warns, [], "nothing was refused");
}

/// A failed password write's teardown of such a front says it was terminated.
#[skuld::test]
fn cgroup_a_failed_password_write_terminates_a_front_that_refuses_signals(#[fixture(cgroup)] _group: &Group) {
    let (child, stdin) = spawn_nobody_front();
    let pid = child.pid();
    let _refusing = WithoutCap::refusing(pid);
    let reaps = crate::child::spawn::fault::record_teardown_reaps();
    // Closed at the teardown's wait: a front nothing killed then exits 0, and the status below fails.
    let stdin = std::rc::Rc::new(std::cell::Cell::new(Some(stdin)));
    let _released = crate::child::spawn::fault::set_between_kill_and_wait({
        let stdin = std::rc::Rc::clone(&stdin);
        move || drop(stdin.take())
    });
    let err = crate::child::spawn::finish_elevated(
        child,
        Err(crate::error::Error::Elevation {
            kind: crate::error::ElevationErrorKind::PasswordNotDelivered,
            detail: "forced password-write failure".into(),
            source: None,
        }),
    )
    .expect_err("a failed write fails the spawn");
    let err = crate::error::Error::from(err);
    let rendered = crate::test_child::detail_of(&err);
    let (_, fate) = crate::child::spawn::failure::expect_may_have_started_with(err);
    assert_eq!(
        fate,
        crate::error::ChildFate::Reaped,
        "the cgroup kill ended the front and the teardown reaped it"
    );
    assert!(rendered.contains("the elevated child was terminated"), "{rendered}");
    let (_, status) = reaps
        .recorded()
        .into_iter()
        .find(|(reaped, _)| *reaped == pid)
        .expect("the teardown reaped the front");
    assert_eq!(
        status.signal(),
        Some(libc::SIGKILL),
        "the front ended by the cgroup kill"
    );
}

/// A failed password write whose cgroup kill fails refuses the front's kill as `kill` does,
/// naming the failure, and sends the front nothing. The front is handed back, ends on its stdin,
/// unsignalled, and the leaf the failed kill left behind is removed.
#[skuld::test]
fn cgroup_a_failed_password_write_whose_cgroup_kill_fails_refuses_as_kill_does(#[fixture(cgroup)] _group: &Group) {
    let (child, stdin) = spawn_as(in_cgroup(cat()), SUDO);
    let id = child.id().expect(crate::test_child::IDENTITY_READ);
    let pid = id.pid();
    let leaf = leaf_of(&child).path().to_path_buf();
    let stdin = Rc::new(std::cell::Cell::new(Some(stdin)));
    let err = {
        let _failing = crate::containment::cgroup::fault::fail_kill_writes_releasing_on_unwritten_kill({
            let stdin = Rc::clone(&stdin);
            move || drop(stdin.take())
        });
        crate::child::spawn::finish_elevated(
            child,
            Err(crate::error::Error::Elevation {
                kind: crate::error::ElevationErrorKind::PasswordNotDelivered,
                detail: "forced password-write failure".into(),
                source: None,
            }),
        )
        .expect_err("a failed write fails the spawn")
    };
    let release = stdin.take().expect("the teardown must not release the front");
    let err = crate::error::Error::from(err);
    let cleanup = crate::test_child::cleanup_of(&err);
    let detail = crate::test_child::detail_of(&err);
    // Each failure is printed once: the failed cgroup kill is the cleanup's first entry (and, as the
    // early tree kill fails the same way, its third), and the refusal beside it does not repeat it.
    let report = crate::error::said(&err);
    let failed_kill = crate::error::said(&**cleanup.first());
    let kills = cleanup
        .iter()
        .filter(|failure| crate::error::said(&***failure) == failed_kill)
        .count();
    assert_eq!(report.matches(&failed_kill).count(), kills, "{report}");
    let (_, fate, handed_back) = crate::test_child::expect_may_have_started_parts(err, release);
    assert_eq!(
        fate,
        crate::error::ChildFate::Running { id: Some(id) },
        "a front its cgroup kill did not end may be running"
    );
    assert_front_refused_by_its_cgroup_kill(&detail, &cleanup, pid);
    handed_back.unreaped();
    let status = handed_back.wait();
    assert!(status.success(), "the front was signalled: {status:?}");
    std::fs::remove_dir(&leaf).unwrap_or_else(|e| panic!("remove the leaf {}: {e}", leaf.display()));
}

/// `text`, the `detail` of a failed password write's error, says its front could not be terminated,
/// and its `cleanup` holds, in the order they happened, the failed cgroup kill, then the refusal of
/// `kill` of a front whose cgroup was not killed, naming `pid`.
#[track_caller]
pub(crate) fn assert_front_refused_by_its_cgroup_kill(text: &str, cleanup: &crate::error::Failures, pid: u32) {
    assert!(text.contains("the elevated child could not be terminated"), "{text}");
    assert!(
        !text.contains("is what sudo left"),
        "the refusal is in the detail: {text}"
    );
    assert!(
        matches!(&**cleanup.first(), crate::error::Error::Containment { .. }),
        "the failed cgroup kill came first: {cleanup:?}"
    );
    let refusal = cleanup
        .iter()
        .nth(1)
        .unwrap_or_else(|| panic!("the refusal follows the failed cgroup kill: {cleanup:?}"))
        .to_string();
    assert!(refusal.contains(&format!("pid {pid} is what sudo left")), "{refusal}");
    assert!(refusal.contains("no kill was sent"), "{refusal}");
    assert!(refusal.contains("(its cgroup was not killed)"), "{refusal}");
}

/// A front that has left its leaf is out of the cgroup kill's reach: sent nothing, and refused.
#[skuld::test]
fn cgroup_a_front_that_left_its_leaf_is_unkillable_and_sent_nothing(#[fixture(cgroup)] _group: &Group) {
    let teardowns = record_root_teardowns();
    let (child, stdin) = spawn_as(in_cgroup(cat()), SUDO);
    let pid = child.pid();
    move_out_of_its_leaf(pid);
    assert_unkillable_front(child.kill(), pid);
    assert_unkillable_front(child.kill_tree(), pid);
    assert!(!child.tree.is_killed(), "no cgroup kill ran");
    drop(child);
    assert_eq!(teardowns.count(), 0, "the drop must not kill or reap the front");
    drop(stdin);
    assert_reaped_unsignalled(pid);
}

/// An exited front has nothing left to orphan, so its kill is `Ok` even though the signal to it, a
/// zombie that keeps its credentials, is refused.
#[skuld::test]
fn cgroup_kill_of_an_exited_front_that_refuses_signals_is_ok(#[fixture(cgroup)] _group: &Group) {
    let (child, stdin) = spawn_nobody_front();
    let pid = child.pid();
    drop(stdin);
    crate::test_child::wait_until_zombie(pid);
    {
        let _refusing = WithoutCap::refusing(pid);
        child.kill().expect("an exited front is killed like any exited child");
        child
            .kill_tree()
            .expect("an exited front is killed like any exited child");
    }
    assert!(child.wait().expect("wait").success());
}

/// A front that a session manager moves out of its leaf between the rule's read and the `cgroup.kill`
/// write was not killed: the kill answers `Unkillable`, read after the write, and the front is sent
/// nothing.
#[skuld::test]
fn cgroup_a_front_moved_out_during_its_kill_is_unkillable(#[fixture(cgroup)] _group: &Group) {
    let kills: [Kill; 2] = [crate::Child::kill, crate::Child::kill_tree];
    for kill in kills {
        let (child, stdin) = spawn_as(in_cgroup(cat()), SUDO);
        let pid = child.pid();
        let _moving = crate::containment::cgroup::fault::set_before_kill_write(move || move_out_of_its_leaf(pid));
        assert_refused_by(kill(&child), "left the cgroup before its kill");
        assert_ends_unsignalled(&child, stdin);
    }
}

/// The drop of such a front leaves it running and unreaped, and never waits for it. The front's
/// stdin is closed only by a wait's hook, so a drop that waits ends it and reaps it, which the test
/// sees, rather than hanging.
#[skuld::test]
fn cgroup_drop_of_a_front_moved_out_during_its_kill_leaves_it_unreaped(#[fixture(cgroup)] _group: &Group) {
    crate::log_capture::install();
    let (child, stdin) = spawn_as(in_cgroup(cat()), SUDO);
    let pid = child.pid();
    let stdin = std::rc::Rc::new(std::cell::Cell::new(Some(stdin)));
    let _moving = crate::containment::cgroup::fault::set_before_kill_write(move || move_out_of_its_leaf(pid));
    let _released = crate::child::spawn::fault::set_between_kill_and_wait({
        let stdin = std::rc::Rc::clone(&stdin);
        move || drop(stdin.take())
    });
    let mark = crate::log_capture::mark();
    drop(child);
    let warns = crate::log_capture::records_since_on_current_thread(mark, "is left running and unreaped");
    assert_eq!(warns.len(), 1, "{warns:?}");
    drop(stdin.take().expect("the drop must not wait for the front"));
    assert_reaped_unsignalled(pid);
}

/// A front the rule reads running at every read, whatever the kill did to it: its answer to a kill
/// is the rule's read of where it is, never of whether it exited.
fn read_running_at_every_read(child: &mut crate::Child) {
    child
        .proc
        .script_over(|fake| fake.peeks_always(|| Ok(crate::os_process::child::PeekOutcome::Running)));
}

/// `kill_tree` of a front in its cgroup is accepted: after the cgroup kill a killed front can read
/// as neither exited nor in its cgroup, and that is not a refusal. The front reads running at every
/// read, so the kill is accepted on the front's place and not on its exit winning the race with the
/// rule's read.
///
/// Mutant: the rule accepts a killed front only when it reads it exited, and ignores where it is.
#[skuld::test]
fn cgroup_kill_tree_of_a_front_in_its_cgroup_is_accepted(#[fixture(cgroup)] _group: &Group) {
    let (mut child, _stdin) = spawn_as(in_cgroup(cat()), SUDO);
    read_running_at_every_read(&mut child);
    child.kill_tree().expect("kill_tree is accepted");
}

/// A failed password write's teardown kills a front in its cgroup through the cgroup and reaps it,
/// for the same reason, and the front reads running at every read as above. The handle opts out of
/// the drop, whose own teardown would kill again.
#[skuld::test]
fn cgroup_a_failed_password_write_kills_a_front_through_its_cgroup(#[fixture(cgroup)] _group: &Group) {
    let mut cmd = in_cgroup(cat());
    cmd.kill_on_drop(false);
    let (mut child, stdin) = spawn_as(cmd, SUDO);
    read_running_at_every_read(&mut child);
    let release = release_after_cgroup_kill(stdin);
    release.observe(child.pid());
    let err = crate::child::spawn::finish_elevated(
        child,
        Err(crate::error::Error::Elevation {
            kind: crate::error::ElevationErrorKind::PasswordNotDelivered,
            detail: "forced password-write failure".into(),
            source: None,
        }),
    )
    .expect_err("a failed write fails the spawn");
    let err = crate::error::Error::from(err);
    let detail = crate::test_child::detail_of(&err);
    let (_, fate) = crate::child::spawn::failure::expect_may_have_started_with(err);
    assert_eq!(
        fate,
        crate::error::ChildFate::Reaped,
        "the cgroup kill ended the front and the teardown reaped it"
    );
    assert!(detail.contains("the elevated child was terminated"), "{detail}");
    release.assert_killed();
}

/// How a failed spawn's leaf meets its front (see [`failed_held_front_spawns`]).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum LeafKill {
    /// The leaf's kill lands on the front.
    Lands,
    /// The leaf's `cgroup.kill` write fails.
    Fails,
    /// The front is moved out of its leaf before the leaf's kill, as pam_systemd moves sudo.
    MissesMovedFront,
    /// The front is moved into a cgroup nested under its leaf, which the leaf's kill reaches, and
    /// `/proc` hides it (`hidepid`): the spawn runs over a kernel that hides every task's cgroup.
    LandsNestedHidden,
    /// The leaf's kill lands on the front, whose place is read through `/proc` alone (no
    /// `PIDFD_GET_INFO`): once the leaf is removed, `/proc` names it with ` (deleted)`.
    LandsReadThroughProc,
    /// The front is moved into a live cgroup beside its leaf named as `/proc` prints the removed
    /// leaf, and its place is read through `/proc` alone.
    MissesIntoNamesake,
}

/// A failed front spawn: its error, the front's pid, and the front's stdin, which the test holds
/// so that only a kill ends the front. A teardown's wait on the front releases it first (see
/// `set_between_kill_and_wait`), so a wait on a front no kill reached ends it with status 0 instead
/// of hanging.
pub(crate) struct HeldFailure {
    pub(crate) err: crate::error::Error,
    pub(crate) pid: u32,
    /// The identity the spawn had read when it failed: the attach's, and not the identity check's.
    pub(crate) read_id: Option<crate::identity::ProcessId>,
    pub(crate) stdin: std::rc::Rc<std::cell::RefCell<Option<PipeWriter>>>,
}

/// Spawns of a contained `cat` marked as a `sudo` front that fail after their fork: once in the
/// attach, once in the identity check, with the leaf's kill meeting the front as `kill` says. The
/// spawn is over a hidden `/proc` ([`spawn_under_hidepid`]) exactly when `kill` says the front is
/// hidden.
pub(crate) fn failed_held_front_spawns(kill: LeafKill) -> [HeldFailure; 2] {
    use std::cell::RefCell;
    use std::rc::Rc;

    use crate::child::spawn::fault;
    let arms: [fn(bool); 2] = [fault::set_force_attach_failure, fault::set_force_identity_vanished];
    let mut arm = 0;
    arms.map(|force_arm| {
        arm += 1;
        let (reader, writer) = std::io::pipe().expect("pipe");
        let stdin = Rc::new(RefCell::new(Some(writer.into())));
        let mut cmd = in_cgroup(cat());
        cmd.stdin(Stdio::from_file(std::fs::File::from(OwnedFd::from(reader))))
            .expect("stdin");
        cmd.set_elevation_report(sudo_report());
        // Releases the front: a teardown's wait on a front no kill reached ends it with status 0,
        // instead of hanging. The seam is one-shot, so each case gives this to the one guard that
        // arms it.
        let release_front = || {
            let stdin = Rc::clone(&stdin);
            move || drop(stdin.borrow_mut().take())
        };
        // A leaf's kill that lands on the front also releases it, and the front's end is read there:
        // a write that sent nothing, or none, ends the front by itself, and `assert_killed` fails,
        // instead of the teardown waiting for the leaf's drain forever. A kill that misses the front
        // must leave it held.
        let lands = matches!(
            kill,
            LeafKill::Lands | LeafKill::LandsNestedHidden | LeafKill::LandsReadThroughProc
        );
        let released_by_the_leaf = lands.then(|| Rc::new(release_by_cgroup_kill(release_front())));
        let _released = (kill == LeafKill::MissesMovedFront).then(|| fault::set_between_kill_and_wait(release_front()));
        // The spawn has returned from std, so the front has run its placement: it is in its leaf.
        // Both failures come after this point.
        // A namesake front leaves the leaf empty, and an empty leaf is removed without a kill: a
        // filler kept in it makes its kill land, so only the record answers for the front. The
        // filler is released as that kill returns.
        let (filler, filler_release) = if kill == LeafKill::MissesIntoNamesake {
            let (filler, filler_stdin) = spawn_as(cat(), SUDO);
            let release = release_by_cgroup_kill_and_at_wait(move || drop(filler_stdin), release_front());
            release.observe(filler.pid());
            (Some(Rc::new(filler)), Some(release))
        } else {
            (None, None)
        };
        // The front is observed before its identity is read, while the spawn still holds it unreaped.
        let _before_identity = fault::set_at(fault::SpawnPoint::BeforeIdentity, {
            let filler = filler.clone();
            let released = released_by_the_leaf.clone();
            move || {
                let pid = fault::spawn_pid();
                if let Some(released) = &released {
                    released.observe(pid);
                }
                match kill {
                    LeafKill::MissesMovedFront => move_out_of_its_leaf(pid),
                    LeafKill::LandsNestedHidden => {
                        move_under_its_leaf(pid);
                    }
                    LeafKill::MissesIntoNamesake => {
                        let leaf = cgroup_dir_of(pid);
                        let filler = filler.as_ref().expect("a filler for the namesake case").pid();
                        std::fs::write(format!("{leaf}/cgroup.procs"), filler.to_string())
                            .unwrap_or_else(|e| panic!("move the filler into {leaf}: {e}"));
                        move_into_a_namesake_of_its_leaf(pid);
                    }
                    LeafKill::Lands | LeafKill::Fails | LeafKill::LandsReadThroughProc => {}
                }
            }
        });
        let _failing = (kill == LeafKill::Fails)
            .then(|| crate::containment::cgroup::fault::fail_kill_writes_releasing_at_wait(release_front()));
        force_arm(true);
        let result = match kill {
            LeafKill::LandsNestedHidden => spawn_under_hidepid(&mut cmd),
            LeafKill::LandsReadThroughProc | LeafKill::MissesIntoNamesake => {
                spawn_without_pidfd_info(&mut cmd).map(drop)
            }
            LeafKill::Lands | LeafKill::Fails | LeafKill::MissesMovedFront => cmd.spawn().map(drop),
        };
        force_arm(false);
        if let Some(released) = &released_by_the_leaf {
            released.assert_killed();
        }
        // The filler kept the leaf busy, so the leaf's removal killed through it: the kill landed.
        if let Some((filler, release)) = filler.as_ref().zip(filler_release.as_ref()) {
            release.assert_killed();
            assert_eq!(
                filler.wait().expect("wait").signal(),
                Some(libc::SIGKILL),
                "the leaf's kill"
            );
        }
        let err = result.expect_err("the forced arm fails the spawn");
        let crate::identity::Resolved::Found(id) = fault::take_captured().expect("the seam captured the child") else {
            panic!("the seam must capture a resolved identity");
        };
        HeldFailure {
            err,
            pid: id.pid(),
            // The attach arm comes first, and fails after the identity was read.
            read_id: (arm == 1).then_some(id),
            stdin,
        }
    })
}

/// Each failure notes its front was killed by its leaf and reaped. The front is gone from the test's
/// reach: the teardown's look or wait reaped it, and records no reap of its own;
/// `failed_held_front_spawns` has already seen the leaf's kill end it. Which of the two reaps it is the
/// kernel's timing; `owned_tests::teardown_look::a_running_front_the_kill_reached_is_waited_for_and_reaped`
/// pins the wait.
#[track_caller]
pub(crate) fn assert_killed_by_the_leaf(failures: &[HeldFailure; 2]) {
    for HeldFailure { err, pid, .. } in failures {
        let text = crate::error::said(err);
        assert_eq!(err.fate(), Some(crate::error::ChildFate::Reaped), "{text}");
        assert!(text.contains(&format!("pid {pid} is what sudo left")), "{text}");
        assert!(text.contains("its cgroup's kill ended it, and it was reaped"), "{text}");
        assert_eq!(
            crate::child::front_kill_tests::reap(*pid),
            None,
            "the teardown reaped front {pid}"
        );
    }
}

/// Each failure notes its front was handed back (`handed_back`: the sync spawn) or left unreaped
/// (the async spawn), and the teardown never waited on it: its stdin is still held. Then ends each
/// front by closing its stdin, reaps it, unsignalled, and removes the leaf a failed kill left behind
/// with it.
#[track_caller]
pub(crate) fn assert_left_running(kill: LeafKill, failures: [HeldFailure; 2], handed_back: bool) {
    for HeldFailure {
        err,
        pid,
        read_id,
        stdin,
    } in failures
    {
        let text = crate::error::said(&err);
        assert_eq!(
            err.fate(),
            Some(crate::error::ChildFate::Running { id: read_id }),
            "{text}"
        );
        assert!(text.contains(&format!("pid {pid} is what sudo left")), "{text}");
        let left = if handed_back {
            "handed back to the caller in the error"
        } else {
            "left unreaped"
        };
        assert!(
            text.contains(&format!("the elevated program may be running; {left}")),
            "{text}"
        );
        assert!(
            stdin.borrow().is_some(),
            "the teardown waited on front {pid}, which no kill reached"
        );
        // The front's stdin is held by the test (`stdin`), not by the helper.
        let (_, _, held) = crate::test_child::expect_may_have_started_parts(err, ());
        assert_eq!(!held.is_none(), handed_back, "{text}");
        let own = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).expect("read the front's cgroup");
        let path = own
            .lines()
            .find_map(|line| line.strip_prefix("0::"))
            .expect("a cgroup v2 `0::` line")
            .to_owned();
        drop(stdin.borrow_mut().take());
        let status = if held.is_none() {
            crate::child::front_kill_tests::reap(pid).expect("the front was left unreaped")
        } else {
            held.wait()
        };
        assert!(status.success(), "front {pid} was signalled: {status:?}");
        // The cgroup the front was left in, if the test made it or a failed kill left it behind.
        if matches!(kill, LeafKill::Fails | LeafKill::MissesIntoNamesake) {
            let left = format!("/sys/fs/cgroup{path}");
            std::fs::remove_dir(&left).unwrap_or_else(|e| panic!("remove {left}: {e}"));
        }
    }
}

/// A failed spawn's teardown drops a contained front's leaf first, whose kill ends it, then looks at
/// it, waits for it through its pidfd if it is still dying, reaps it and says so, on the error it
/// would have returned anyway. The front's stdin stays open, so only the kill ends it.
#[skuld::test]
fn cgroup_a_failed_spawn_kills_a_contained_front_and_reaps_it(#[fixture(cgroup)] _group: &Group) {
    let failures = failed_held_front_spawns(LeafKill::Lands);
    assert_killed_by_the_leaf(&failures);
}

/// A failed spawn's front, its place read through `/proc` alone, is killed by its leaf and reaped:
/// once the leaf is removed `/proc` names it with ` (deleted)`, which the place recorded before the
/// removal answers.
#[skuld::test]
fn cgroup_a_failed_spawn_kills_a_front_read_through_proc_and_reaps_it(#[fixture(cgroup)] _group: &Group) {
    let failures = failed_held_front_spawns(LeafKill::LandsReadThroughProc);
    assert_killed_by_the_leaf(&failures);
}

/// A failed spawn whose front was moved into a live cgroup named as `/proc` prints the removed leaf
/// hands it back, running. A filler kept in the leaf makes the leaf's kill land, so nothing but the
/// record tells the front from one the kill reached: before the leaf's removal, with the leaf live,
/// the front read the leaf's path with ` (deleted)` after it, so it was recorded outside, and the
/// record answers once the leaf is gone.
#[skuld::test]
fn cgroup_a_failed_spawn_hands_back_a_front_in_a_namesake_of_its_leaf(#[fixture(cgroup)] _group: &Group) {
    let kill = LeafKill::MissesIntoNamesake;
    assert_left_running(kill, failed_held_front_spawns(kill), true);
}

/// A failed spawn whose leaf's kill fails hands back its front, running: in its leaf, but reached by
/// nothing, so it is not waited for.
#[skuld::test]
fn cgroup_a_failed_spawn_whose_leaf_kill_fails_hands_back_the_front(#[fixture(cgroup)] _group: &Group) {
    let kill = LeafKill::Fails;
    assert_left_running(kill, failed_held_front_spawns(kill), true);
}

/// A failed spawn whose front was moved out of its leaf hands it back, running: the leaf's kill did
/// not reach it, so it is not waited for.
#[skuld::test]
fn cgroup_a_failed_spawn_hands_back_a_front_moved_out_of_its_leaf(#[fixture(cgroup)] _group: &Group) {
    let kill = LeafKill::MissesMovedFront;
    assert_left_running(kill, failed_held_front_spawns(kill), true);
}

/// A contained front that outlives the grace is killed through its cgroup alone. Its `cat` ignores
/// `SIGTERM`, so the escalation runs.
#[skuld::test]
fn cgroup_graceful_shutdown_of_a_front_escalates_through_the_cgroup(#[fixture(cgroup)] _group: &Group) {
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.args(["sh", "-c", "trap '' TERM; echo ready; exec cat"]);
    cmd.stdout(Stdio::pipe_out()).expect("stdout pipe");
    let (mut child, stdin) = spawn_as(in_cgroup(cmd), SUDO);
    let mut ready = [0u8; 6];
    child
        .stdout()
        .expect("stdout pipe")
        .read_exact(&mut ready)
        .expect("read `ready`");
    // Released once the escalation is over, before the reap inside the call: a kill that sent
    // nothing lets the front end by itself, and the status below fails, instead of the reap hanging.
    let _release = crate::graceful_hooks::release_at(crate::graceful_hooks::HookPoint::BeforeReap, stdin);
    let status = child
        .graceful_shutdown(std::time::Duration::ZERO)
        .expect("the cgroup kill ends the front");
    assert!(child.tree.is_killed(), "the escalation must go through the cgroup");
    assert_eq!(status.signal(), Some(libc::SIGKILL));
}

/// A contained front's escalation whose cgroup kill fails is refused as `Unkillable`, naming the
/// failure, and sends the front nothing. Its `cat` ignores `SIGTERM`, so the escalation runs.
#[skuld::test]
fn cgroup_a_failed_escalation_of_a_front_is_unkillable(#[fixture(cgroup)] _group: &Group) {
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.args(["sh", "-c", "trap '' TERM; echo ready; exec cat"]);
    cmd.stdout(Stdio::pipe_out()).expect("stdout pipe");
    let (mut child, stdin) = spawn_as(in_cgroup(cmd), SUDO);
    let mut ready = [0u8; 6];
    child
        .stdout()
        .expect("stdout pipe")
        .read_exact(&mut ready)
        .expect("read `ready`");
    // Released at the wait that follows the escalation, which a swallowed failure would reach: the
    // front then ends by itself, and the refusal below fails, instead of the wait hanging.
    let release = crate::graceful_hooks::release_at(crate::graceful_hooks::HookPoint::BeforeReap, stdin);
    {
        let _failing = crate::containment::cgroup::fault::fail_kill_writes();
        assert_refused_by(
            child.graceful_shutdown(std::time::Duration::ZERO),
            "its cgroup kill failed",
        );
    }
    // Closes the front's stdin: it ends unsignalled.
    drop(release);
    let status = child.wait().expect("wait");
    assert!(status.success(), "the front was signalled: {status:?}");
}

/// A [`Reach`] over the real `tree` that runs `hook` at its `hook_at`th read of where the front is,
/// and answers that read with what the hook returns: what the rule's reads of the front have between
/// them, and the place read of a front that is gone. A test states it as the `reach` it gives
/// [`kill_root`](crate::child::owned::OwnedChild::kill_root). Every other read is the tree's own.
struct ReachWithHook<'a> {
    tree: &'a crate::containment::Tree,
    hook_at: usize,
    reads: Cell<usize>,
    hook: RefCell<Option<Hook<'a>>>,
}

/// What a [`ReachWithHook`] runs at its read, and the read's answer.
type Hook<'a> = Box<dyn FnOnce() -> Result<bool, crate::error::Error> + 'a>;

impl<'a> ReachWithHook<'a> {
    fn new(
        tree: &'a crate::containment::Tree,
        hook_at: usize,
        hook: impl FnOnce() -> Result<bool, crate::error::Error> + 'a,
    ) -> Self {
        ReachWithHook {
            tree,
            hook_at,
            reads: Cell::new(0),
            hook: RefCell::new(Some(Box::new(hook))),
        }
    }
}

impl crate::child::owned::teardown::Reach for ReachWithHook<'_> {
    fn reached(&self, _child: &crate::child::owned::OwnedChild) -> Result<bool, crate::error::Error> {
        panic!("the rule reads where the front is, not whether a kill landed");
    }

    fn would_reach(&self, child: &crate::child::owned::OwnedChild) -> Result<bool, crate::error::Error> {
        self.reads.set(self.reads.get() + 1);
        if self.reads.get() == self.hook_at {
            if let Some(hook) = self.hook.borrow_mut().take() {
                return hook();
            }
        }
        crate::child::owned::teardown::Reach::would_reach(self.tree, child)
    }
}

/// The failure of a read of where a front is, once it has been reaped: its task has no cgroup left to
/// read.
fn reaped_front_has_no_place() -> Result<bool, crate::error::Error> {
    Err(crate::error::Error::Io(std::io::Error::from_raw_os_error(libc::ESRCH)))
}

/// A front that exits, and that another thread's `wait` reaps, between the rule's read of whether it
/// runs and its read of its cgroup, has exited: the kill sends nothing and is `Ok`. The hook between
/// the reads closes the front's stdin, then lets the waiter reap it.
#[skuld::test]
fn cgroup_a_front_reaped_by_a_concurrent_wait_inside_the_gate_has_exited(#[fixture(cgroup)] _group: &Group) {
    use crate::elevation::front::{AloneStep, KillNeed, KillRootOutcome, RootStep};

    let (child, stdin) = spawn_as(in_cgroup(cat()), SUDO);
    let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
    let (reaped_tx, reaped_rx) = std::sync::mpsc::channel();
    let fired = Cell::new(false);
    std::thread::scope(|scope| {
        let child = &child;
        scope.spawn(move || {
            if go_rx.recv().is_ok() {
                reaped_tx
                    .send(child.wait().map_err(|e| e.to_string()))
                    .expect("report the reap");
            }
        });
        let reach = ReachWithHook::new(&child.tree, 1, || {
            fired.set(true);
            drop(stdin);
            go_tx.send(()).expect("start the waiter");
            let status = reaped_rx.recv().expect("the waiter reaps").expect("wait");
            assert!(status.success(), "the front ended on its stdin: {status:?}");
            reaped_front_has_no_place()
        });
        let sent = crate::send_log::Capture::start();
        let killed = child.proc.kill_root(
            Some(&reach),
            |_| -> AloneStep<(), ()> { panic!("the rule found the front exited, not in a cgroup") },
            |need| {
                assert_eq!(need, KillNeed::Exited, "the rule found the front exited");
                RootStep::<(), ()>::ThenRoot(())
            },
        );
        assert!(
            matches!(
                killed,
                KillRootOutcome::Root {
                    sent: Ok(crate::signal::Sent::Gone),
                    ..
                }
            ),
            "a front that exited is not refused"
        );
        assert_eq!(sent.entries(), [], "nothing is signalled to a reaped front");
        drop(sent);
    });
    assert!(fired.get(), "the hook between the rule's reads ran");
}

/// A front its cgroup kill ended, and that another thread's `wait` reaped before its cgroup is
/// read, was reached: the kill is `Ok`. The hook between the check's reads lets the waiter reap it.
#[skuld::test]
fn cgroup_a_front_reaped_by_a_concurrent_wait_after_its_kill_was_reached(#[fixture(cgroup)] _group: &Group) {
    use crate::elevation::front::{AloneStep, KillRootOutcome, RootStep};

    let (mut child, stdin) = spawn_as(in_cgroup(cat()), SUDO);
    // The rule's first read, and the check's first, find the front running, whether or not the kill
    // has ended it by then, so the hook below always runs between the check's reads.
    let fake = child.proc.script_over(|fake| {
        fake.peeks([
            Ok(crate::os_process::child::PeekOutcome::Running),
            Ok(crate::os_process::child::PeekOutcome::Running),
        ])
    });
    let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
    let (reaped_tx, reaped_rx) = std::sync::mpsc::channel();
    let fired = Cell::new(false);
    std::thread::scope(|scope| {
        let child = &child;
        scope.spawn(move || {
            if go_rx.recv().is_ok() {
                reaped_tx
                    .send(child.wait().map_err(|e| e.to_string()))
                    .expect("report the reap");
            }
        });
        // The first read of where the front is is the rule's, before the kill; the second is the check's.
        let reach = ReachWithHook::new(&child.tree, 2, || {
            fired.set(true);
            // The kill was written, so the front dies of it; one the kill missed exits 0 here.
            drop(stdin);
            go_tx.send(()).expect("start the waiter");
            let status = reaped_rx.recv().expect("the waiter reaps").expect("wait");
            assert_eq!(status.signal(), Some(libc::SIGKILL), "the cgroup kill ended the front");
            reaped_front_has_no_place()
        });
        let killed = child.proc.kill_root(
            Some(&reach),
            |_| AloneStep::<(), ()>::Killed {
                result: child
                    .tree
                    .kill(
                        None,
                        crate::containment::Call {
                            walk: None,
                            walk_follows: &|| true,
                        },
                        crate::containment::KillTree::SendOnly,
                    )
                    .answer,
                carry: (),
            },
            |_| -> RootStep<(), ()> { panic!("the rule left the front to its cgroup") },
        );
        assert!(
            matches!(killed, KillRootOutcome::Contained { reached: Ok(()), .. }),
            "a front its kill ended is reached, whoever reaped it"
        );
    });
    assert!(fired.get(), "the hook between the check's reads ran");
    fake.assert_peeks_exhausted();
}

/// The leaf `child` is contained in.
fn leaf_of(child: &crate::Child) -> &crate::containment::cgroup::CgroupLeaf {
    child
        .tree
        .cgroup_leaf_for_test()
        .unwrap_or_else(|| panic!("expected a cgroup leaf, got {:?}", child.tree))
}

/// A front killed through its leaf stays in it, by its pidfd's cgroup id, until it is freed: as a
/// zombie too, and with `/proc` unreadable (`hidepid`).
#[skuld::test]
fn cgroup_a_killed_front_is_placed_in_its_leaf_by_its_pidfd(
    #[fixture(cgroup)] _group: &Group,
    #[fixture(pidfd_get_info)] _info: &Group,
) {
    let kernel = Arc::new(FakeKernel::over(&HostKernel));
    let (child, stdin) = spawn_as_over(in_cgroup(cat()), SUDO, Arc::clone(&kernel));
    let pid = child.pid();
    let release = release_after_cgroup_kill(stdin);
    release.observe(pid);
    child
        .tree
        .kill_unsettled(None)
        .outcome()
        .into_result()
        .expect("cgroup.kill");
    release.assert_killed();
    crate::test_child::wait_until_zombie(pid);
    let _hidden = kernel.hide_every_pid_cgroup();
    let names = child.tree.would_reach(pid, child.proc.pidfd());
    assert!(
        names.expect("PIDFD_GET_INFO reads the place with /proc hidden"),
        "a killed front stays in its leaf"
    );
}

/// Without `PIDFD_GET_INFO` (before 6.13) the place is read through `/proc`, with the same answers.
#[skuld::test]
fn cgroup_without_pidfd_info_a_front_is_placed_through_proc(#[fixture(cgroup)] _group: &Group) {
    let without_pidfd_info = || FakeKernel::over(&HostKernel).on_pidfd_info(crate::identity::Support::Absent);
    let (killed, stdin) = spawn_as_over(in_cgroup(cat()), SUDO, without_pidfd_info());
    let pid = killed.pid();
    let release = release_after_cgroup_kill(stdin);
    release.observe(pid);
    killed
        .tree
        .kill_unsettled(None)
        .outcome()
        .into_result()
        .expect("cgroup.kill");
    release.assert_killed();
    crate::test_child::wait_until_zombie(pid);
    assert!(killed
        .tree
        .would_reach(pid, killed.proc.pidfd())
        .expect("/proc is readable here"));
    let (moved, _stdin) = spawn_as_over(in_cgroup(cat()), SUDO, without_pidfd_info());
    move_out_of_its_leaf(moved.pid());
    assert!(!moved
        .tree
        .would_reach(moved.pid(), moved.proc.pidfd())
        .expect("/proc is readable here"));
}

/// A leaf that holds the child reaches it only through a kill that landed: the leaf names the child
/// before any kill, and the tree's `Reach` still says no.
///
/// Mutant: `Reach for Tree` answers where the child is, without asking whether a kill landed.
#[skuld::test]
fn cgroup_a_leaf_holding_the_child_reaches_it_only_once_a_kill_landed(#[fixture(cgroup)] _group: &Group) {
    use crate::child::owned::teardown::Reach;

    let (child, stdin) = spawn_as(in_cgroup(cat()), SUDO);
    let pid = child.pid();
    assert!(
        child
            .tree
            .would_reach(pid, child.proc.pidfd())
            .expect("the front's place is readable"),
        "the leaf holds the child"
    );
    assert!(
        !child.tree.reached(&child.proc).expect("the child is placed"),
        "no kill landed yet"
    );
    child
        .tree
        .kill_unsettled(None)
        .outcome()
        .into_result()
        .expect("cgroup.kill");
    assert!(
        child.tree.reached(&child.proc).expect("the child is placed"),
        "the kill landed on a child the leaf holds"
    );
    drop(stdin);
}

/// A front moved out of its leaf is outside it, by its pidfd's cgroup id.
#[skuld::test]
fn cgroup_a_moved_front_is_placed_outside_its_leaf_by_its_pidfd(
    #[fixture(cgroup)] _group: &Group,
    #[fixture(pidfd_get_info)] _info: &Group,
) {
    let kernel = Arc::new(FakeKernel::over(&HostKernel));
    let (child, _stdin) = spawn_as_over(in_cgroup(cat()), SUDO, Arc::clone(&kernel));
    let pid = child.pid();
    move_out_of_its_leaf(pid);
    let _hidden = kernel.hide_every_pid_cgroup();
    let names = child.tree.would_reach(pid, child.proc.pidfd());
    assert!(
        !names.expect("PIDFD_GET_INFO reads the place with /proc hidden"),
        "a moved front is outside its leaf"
    );
}

/// With `PIDFD_GET_INFO` missing, a front nested under its leaf is placed by its path, and a hidden `/proc` places
/// nothing (such a host refuses the spawn, see `front_placement`).
#[skuld::test]
fn cgroup_a_front_under_its_leaf_is_placed_by_its_path_and_unplaced_when_proc_hides_it(
    #[fixture(cgroup)] _group: &Group,
) {
    // So that on a kernel with `PIDFD_GET_INFO` too the place is read through `/proc`.
    let kernel = Arc::new(FakeKernel::over(&HostKernel).on_pidfd_info(crate::identity::Support::Absent));
    let (child, _stdin) = spawn_as_over(in_cgroup(cat()), SUDO, Arc::clone(&kernel));
    let pid = child.pid();
    move_under_its_leaf(pid);
    let names = || child.tree.would_reach(pid, child.proc.pidfd());
    assert!(names().expect("/proc is readable here"));
    let _hidden = kernel.hide_every_pid_cgroup();
    names().expect_err("a hidden path places nothing");
    // The child's drop kills the leaf, then removes `a/b`, `a` and the leaf.
}

/// A front moved into a cgroup nested under its leaf is in the leaf's subtree by the walk of the leaf's
/// descendants with `PIDFD_GET_INFO`, whatever `/proc` hides.
#[skuld::test]
fn cgroup_a_front_under_its_leaf_is_placed_by_the_walk(
    #[fixture(cgroup)] _group: &Group,
    #[fixture(pidfd_get_info)] _info: &Group,
) {
    let kernel = Arc::new(FakeKernel::over(&HostKernel));
    let (child, _stdin) = spawn_as_over(in_cgroup(cat()), SUDO, Arc::clone(&kernel));
    let pid = child.pid();
    move_under_its_leaf(pid);
    let _hidden = kernel.hide_every_pid_cgroup();
    assert!(
        child
            .tree
            .would_reach(pid, child.proc.pidfd())
            .expect("the walk by cgroup id reads with /proc hidden"),
        "found by the walk"
    );
    // The child's drop kills the leaf, then removes `a/b`, `a` and the leaf.
}

/// A front in a cgroup nested under its leaf, on a host whose `/proc` hides it: its kill goes
/// through the leaf, which reaches it, and is `Ok`, and the front dies of it.
#[skuld::test]
fn cgroup_a_front_nested_under_its_leaf_is_killed_under_hidepid(
    #[fixture(cgroup)] _group: &Group,
    #[fixture(pidfd_get_info)] _info: &Group,
) {
    let kernel = Arc::new(FakeKernel::over(&HostKernel));
    let (child, stdin) = spawn_as_over(in_cgroup(cat()), SUDO, Arc::clone(&kernel));
    move_under_its_leaf(child.pid());
    {
        let _hidden = kernel.hide_every_pid_cgroup();
        child.kill().expect("the leaf's kill reaches a front nested under it");
    }
    // Closed first: a front nothing killed then exits 0, and the assertion fails.
    drop(stdin);
    let status = child.wait().expect("wait");
    assert_eq!(
        status.signal(),
        Some(libc::SIGKILL),
        "the front dies of its leaf's kill"
    );
}

/// A failed spawn whose front is nested under its leaf, on a host whose `/proc` hides it: the
/// leaf's kill reaches it, and its sweep removes the nested cgroups before the teardown asks, so the
/// sweep's record places it; the teardown waits for it and reaps it.
#[skuld::test]
fn cgroup_a_failed_spawn_kills_a_front_nested_under_its_leaf_under_hidepid(
    #[fixture(cgroup)] _group: &Group,
    #[fixture(pidfd_get_info)] _info: &Group,
) {
    let failures = failed_held_front_spawns(LeafKill::LandsNestedHidden);
    assert_killed_by_the_leaf(&failures);
}

/// A front in a cgroup under its leaf behind a mount, which the walk cannot list: its place is
/// read through `/proc` instead, and its kill, which reaches it, is `Ok`. The spawning thread has
/// its own mount namespace, the mount's, in which the spawn holds the leaf; the mount is gone with
/// the thread.
#[skuld::test]
fn cgroup_a_front_behind_a_mount_under_its_leaf_is_placed_through_proc(#[fixture(cgroup)] _group: &Group) {
    use crate::containment::cgroup::dir_walk_tests::{enter_private_mount_ns, TmpfsOver};
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                enter_private_mount_ns();
                let (child, stdin) = spawn_as(in_cgroup(cat()), SUDO);
                let nested = std::path::PathBuf::from(move_under_its_leaf(child.pid()));
                let mounted_on = nested.parent().expect("`a`, under the leaf");
                let killed = {
                    let _mounted = TmpfsOver::new(mounted_on);
                    child.kill()
                };
                killed.expect("a front /proc places under its leaf was reached");
                // Closed first: a front nothing killed then exits 0, and the assertion fails.
                drop(stdin);
                let status = child.wait().expect("wait");
                assert_eq!(
                    status.signal(),
                    Some(libc::SIGKILL),
                    "the front dies of its leaf's kill"
                );
            })
            .join()
            .expect("the spawning thread");
    });
}

/// Where a front is when its leaf records its place, before the leaf's removal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecordCase {
    /// In a live cgroup beside the leaf named as `/proc` prints the removed leaf.
    Namesake,
    /// In the leaf itself, which the leaf's drop kills.
    Leaf,
    /// In the namesake, with the read of whether the leaf is live failing (`EMFILE`).
    NamesakeLivenessUnread,
    /// In the leaf, killed through it, and the leaf removed by someone else before its drop, so the
    /// front's zombie reads the leaf's path with ` (deleted)` after it.
    LeafRemovedFirst,
}

/// A leaf records its watched front's place just before its removal: outside for a front in a
/// live namesake of the removed leaf, read while the leaf is live; inside for a front in the leaf.
/// Nothing is recorded where the path is undecidable: the leaf's liveness cannot be read, or the
/// leaf is already gone.
#[skuld::test]
fn cgroup_a_leaf_records_its_fronts_place_before_its_removal(#[fixture(cgroup)] _group: &Group) {
    use crate::containment::cgroup::dir_walk_tests::Scratch;
    crate::log_capture::install();
    let scratch = Scratch::new("record");
    let cgroup_of = |path: &std::path::Path| {
        format!(
            "/{}",
            path.strip_prefix("/sys/fs/cgroup")
                .expect("under the cgroup root")
                .display()
        )
    };
    for (n, case) in [
        RecordCase::Namesake,
        RecordCase::Leaf,
        RecordCase::NamesakeLivenessUnread,
        RecordCase::LeafRemovedFirst,
    ]
    .into_iter()
    .enumerate()
    {
        let leaf_path = scratch.make(&format!("leaf-{n}"));
        let mut leaf = crate::containment::cgroup::test_support::entered_leaf_at(leaf_path.clone());
        leaf.set_cgroup_path_for_test(cgroup_of(&leaf_path));
        let placed = leaf.placed_for_test();
        let (front, stdin) = spawn_as(cat(), SUDO);
        let pid = front.pid();
        leaf.watch_front(pid);
        // A front in the leaf is released as the leaf's drop kills it; see [`KillRelease`].
        let (stdin, release) = if case == RecordCase::Leaf {
            let release = release_after_cgroup_kill(stdin);
            release.observe(pid);
            (None, Some(release))
        } else {
            (Some(stdin), None)
        };
        let namesake = leaf_path.with_file_name(format!("leaf-{n} (deleted)"));
        let in_leaf = matches!(case, RecordCase::Leaf | RecordCase::LeafRemovedFirst);
        if in_leaf {
            std::fs::write(leaf_path.join("cgroup.procs"), pid.to_string()).expect("move the front into the leaf");
        } else {
            std::fs::create_dir(&namesake).expect("make the namesake");
            std::fs::write(namesake.join("cgroup.procs"), pid.to_string()).expect("move the front into the namesake");
        }
        if case == RecordCase::LeafRemovedFirst {
            std::fs::write(leaf_path.join("cgroup.kill"), "1").expect("kill through the leaf");
            // `rmdir` needs `populated 0`, which a waitable zombie does not imply: wait on the
            // leaf's own drain watch (inotify on `cgroup.events`, no timeout) for it.
            assert_eq!(
                leaf.wait_drained(None).expect("wait for the leaf to drain"),
                crate::containment::TreeDrain::AllMembersExited
            );
            std::fs::remove_dir(&leaf_path).expect("remove the drained leaf, as a cgroup manager may");
        }
        let unread = (case == RecordCase::NamesakeLivenessUnread)
            .then(|| crate::containment::cgroup::fault::fail_liveness_read(libc::EMFILE));
        let mark = crate::log_capture::mark();
        // The leaf's drop kills what is in it, and removes it.
        drop(leaf);
        drop(unread);
        if let Some(release) = &release {
            release.assert_killed();
        }
        // An undecided path is the leaf's own path with ` (deleted)` after it, left unrecorded:
        // that, and no other failure of the read, is what leaves no record.
        let unrecorded =
            crate::log_capture::records_since_on_current_thread(mark, "before its leaf's removal cannot be read");
        if matches!(case, RecordCase::NamesakeLivenessUnread | RecordCase::LeafRemovedFirst) {
            assert!(
                unrecorded
                    .iter()
                    .any(|(_, text)| text.contains("is either the removed leaf or a live cgroup of that name")),
                "{case:?}: {unrecorded:?}"
            );
        }
        let expected = match case {
            RecordCase::Namesake => Some(false),
            RecordCase::Leaf => Some(true),
            RecordCase::NamesakeLivenessUnread | RecordCase::LeafRemovedFirst => None,
        };
        assert_eq!(placed.of(pid), expected, "{case:?}");
        drop(stdin);
        let status = front.wait().expect("wait");
        assert_eq!(
            status.signal(),
            in_leaf.then_some(libc::SIGKILL),
            "{case:?}: {status:?}"
        );
        if !in_leaf {
            std::fs::remove_dir(&namesake).expect("remove the namesake");
        }
    }
}

/// Spawns `cmd`, marked as an elevation-derived `sudo` front, through `spawn`, and returns its
/// result with the pid it forked, if it reached its attach.
pub(crate) fn spawn_front_noting_fork<T>(
    mut cmd: Command,
    spawn: impl FnOnce(&mut Command) -> Result<T, crate::error::Error>,
) -> (Result<T, crate::error::Error>, Option<u32>) {
    use crate::child::spawn::fault::{set_at, spawn_pid, SpawnPoint};
    cmd.set_elevation_report(sudo_report());
    let pid = std::rc::Rc::new(std::cell::Cell::new(None));
    let _seen = set_at(SpawnPoint::BeforeAttach, {
        let pid = std::rc::Rc::clone(&pid);
        move || pid.set(Some(spawn_pid()))
    });
    let result = spawn(&mut cmd);
    (result, pid.get())
}

/// [`FakeKernel::hidepid`], showing this process its own cgroup, as a `hidepid` `/proc` does: a host
/// that offers a leaf.
fn hidepid_showing_this_process() -> FakeKernel<'static> {
    let own = format!("{}/cgroup", std::process::id());
    let read = std::fs::read(format!("/proc/{own}")).expect("this process's cgroup");
    FakeKernel::hidepid(&HostKernel).on_read(&own, Ok(&read))
}

fn spawn_under_hidepid(cmd: &mut Command) -> Result<(), crate::error::Error> {
    Ok(crate::child::spawn::spawn_with(cmd, hidepid_showing_this_process()).map(drop)?)
}

/// [`spawn_under_hidepid`] on a kernel with no `PIDFD_GET_INFO`.
fn spawn_under_hidepid_without_pidfd_info(cmd: &mut Command) -> Result<(), crate::error::Error> {
    let kernel = hidepid_showing_this_process().on_pidfd_info(crate::identity::Support::Absent);
    Ok(crate::child::spawn::spawn_with(cmd, kernel).map(drop)?)
}

/// Spawns `cmd` over a kernel with no `PIDFD_GET_INFO`, as before 6.13: a front is placed through
/// `/proc`.
fn spawn_without_pidfd_info(cmd: &mut Command) -> Result<crate::Child, crate::error::Error> {
    let kernel = FakeKernel::over(&HostKernel).on_pidfd_info(crate::identity::Support::Absent);
    Ok(crate::child::spawn::spawn_with(cmd, kernel)?)
}

/// `result` is the refusal of a host that cannot place a front, naming `hidepid`, and nothing was
/// forked for it: no front exists to kill, wait for or leave.
#[track_caller]
pub(crate) fn assert_refused_unforked<T: std::fmt::Debug>(result: Result<T, crate::error::Error>, forked: Option<u32>) {
    assert_refused_unforked_naming(result, forked, "hidepid");
}

/// [`assert_refused_unforked`], for a refusal that names `cause`, in its detail or its sources.
#[track_caller]
pub(crate) fn assert_refused_unforked_naming<T: std::fmt::Debug>(
    result: Result<T, crate::error::Error>,
    forked: Option<u32>,
    cause: &str,
) {
    match result {
        Err(err @ crate::error::Error::Unsupported { .. }) => {
            let said = crate::error::said(&err);
            assert!(said.contains(cause), "{said}");
            let crate::error::Error::Unsupported { detail, .. } = err else {
                unreachable!()
            };
            assert!(detail.contains("before anything is spawned"), "{detail}");
        }
        other => panic!("expected Unsupported, got {other:?}"),
    }
    assert_eq!(forked, None, "a refused spawn forks nothing");
}

/// Before 6.13 a host whose `/proc` hides a process this one may not trace cannot place a front
/// after a cgroup kill, so an elevated, cgroup-contained spawn is refused there before anything is
/// forked: whatever a kill on drop, a failing `cgroup.kill` or a front moved out would do to a
/// front, there is none.
#[skuld::test]
fn cgroup_an_unplaceable_front_is_refused_before_its_fork(#[fixture(cgroup)] _group: &Group) {
    let _failing = crate::containment::cgroup::fault::fail_kill_writes();
    let mut cmd = in_cgroup(cat());
    cmd.kill_on_drop(true);
    cmd.stdin(Stdio::pipe_in()).expect("stdin pipe");
    let (result, forked) = spawn_front_noting_fork(cmd, spawn_under_hidepid_without_pidfd_info);
    assert_refused_unforked(result, forked);
}

/// A host whose leaves give no cgroup id (`name_to_handle_at` answers `ENOSYS` on a kernel without
/// `CONFIG_FHANDLE`) cannot place a front after a cgroup kill: an elevated, cgroup-contained spawn
/// is refused before anything is forked, though the leaf's own check is the one that finds it.
///
/// Mutant: the leaf's check offers no leaf, and the front runs in its process group.
#[skuld::test]
fn cgroup_a_front_whose_leaf_gives_no_id_is_refused_before_its_fork(#[fixture(cgroup)] _group: &Group) {
    let _no_id = crate::containment::cgroup::fault::fail_cgroup_id(libc::ENOSYS);
    let mut cmd = in_cgroup(cat());
    cmd.stdin(Stdio::pipe_in()).expect("stdin pipe");
    let (result, forked) = spawn_front_noting_fork(cmd, |cmd| cmd.spawn().map(drop));
    assert_refused_unforked_naming(result, forked, "name_to_handle_at");
}

/// A host where neither `PIDFD_GET_INFO` (absent) nor `/proc` (an outer pid namespace's) places a task
/// refuses an elevated, cgroup-contained spawn before anything is forked. The leaf's own check finds
/// it first, where a spawn that is not elevated gets a process group.
///
/// Mutant: the leaf's check offers no leaf, and the front runs in its process group.
#[skuld::test]
fn cgroup_a_front_on_a_host_that_places_no_task_is_refused_before_its_fork(#[fixture(cgroup)] _group: &Group) {
    let mut cmd = in_cgroup(cat());
    cmd.stdin(Stdio::pipe_in()).expect("stdin pipe");
    let kernel = FakeKernel::over(&HostKernel)
        .on_pidfd_info(crate::identity::Support::Absent)
        .diverged_view();
    let (result, forked) =
        spawn_front_noting_fork(cmd, |cmd| Ok(crate::child::spawn::spawn_with(cmd, kernel).map(drop)?));
    assert_refused_unforked_naming(result, forked, "an outer pid namespace's");
}

/// The refusal is decided before the fork with fds 0 and 1 closed too, where std's spawn returns
/// before the child's `exec`. Runs in a process of its own: closing 0 and 1 is process-wide.
#[skuld::test]
fn cgroup_an_unplaceable_front_is_refused_before_its_fork_with_fds_0_and_1_closed(#[fixture(cgroup)] _group: &Group) {
    use crate::test_own_process::{own_process, test_path};
    use crate::test_spawn::spawn;
    use crate::test_stdio::RestoreStdio;

    let Some(done) = own_process(
        test_path!(cgroup_an_unplaceable_front_is_refused_before_its_fork_with_fds_0_and_1_closed),
        spawn,
    ) else {
        return;
    };
    let mut cmd = in_cgroup(cat());
    cmd.stdin(Stdio::pipe_in()).expect("stdin pipe");
    let restore = RestoreStdio::close(&done, &[0, 1]);
    let (result, forked) = spawn_front_noting_fork(cmd, spawn_under_hidepid_without_pidfd_info);
    drop(restore);
    assert_refused_unforked(result, forked);
}

/// A host whose `/proc` shows a process this one may not trace can place a front without
/// `PIDFD_GET_INFO`: the spawn goes on. The cgroup group declares the precondition: the lane runs
/// as root, whose `CAP_SYS_PTRACE` reads a non-dumpable child's cgroup through any `/proc`, even a
/// `hidepid` one.
#[skuld::test]
fn cgroup_a_front_placeable_through_proc_is_not_refused(#[fixture(cgroup)] _group: &Group) {
    let mut cmd = in_cgroup(cat());
    cmd.stdin(Stdio::pipe_in()).expect("stdin pipe");
    let (result, forked) = spawn_front_noting_fork(cmd, spawn_without_pidfd_info);
    let mut child = result.expect("a front /proc shows is placeable");
    assert!(forked.is_some());
    // Released as the kill returns; see [`KillRelease`].
    let release = release_after_cgroup_kill(child.stdin().expect("stdin pipe"));
    release.observe(child.pid());
    drop(child);
    release.assert_killed();
}

/// A `cat` front spawned for a cgroup leaf that does not take it (its placement write is made to
/// fail, so a `BestEffort` attach falls back to its process group), with its stdin a pipe the
/// caller owns.
pub(crate) fn front_its_leaf_did_not_take() -> (Command, PipeWriter) {
    let (reader, writer) = std::io::pipe().expect("pipe");
    let mut cmd = cat();
    cmd.contain_with(ContainMode::BestEffort);
    cmd.stdin(Stdio::from_file(std::fs::File::from(OwnedFd::from(reader))))
        .expect("stdin");
    cmd.set_elevation_report(sudo_report());
    crate::containment::cgroup::fault::set_force_placement_write_result(
        crate::containment::cgroup::fault::ForcedWrite::Returns0,
    );
    (cmd, writer.into())
}

/// Spawns `cmd`, a front, through `spawn` with its identity check failing (`Gone`), and returns the
/// error's `detail` (what it did with the front) with the child's pid and the front it handed back,
/// if it did, with `release` (the front's stdin). The front is still running, and no identity was
/// read for it.
pub(crate) fn fail_the_identity_check<R>(
    cmd: &mut Command,
    spawn: impl FnOnce(&mut Command) -> Result<(), crate::error::Error>,
    release: R,
) -> (String, u32, crate::test_child::HandedBack<R>) {
    use crate::child::spawn::fault;
    fault::set_force_identity_vanished(true);
    let result = spawn(cmd);
    fault::set_force_identity_vanished(false);
    let error = result.expect_err("the forced identity failure fails the spawn");
    let detail = crate::test_child::detail_of(&error);
    let (err, fate, handed_back) = crate::test_child::expect_may_have_started_parts(error, release);
    assert_eq!(fate, crate::error::ChildFate::Running { id: None }, "{err:?}");
    let crate::identity::Resolved::Found(id) = fault::take_captured().expect("the seam captured the child") else {
        panic!("the seam must capture a resolved identity");
    };
    (detail, id.pid(), handed_back)
}

/// `detail` notes that the front `pid` is handed back (`handed_back` holds it: the sync spawn) or left
/// unreaped (it holds none: the async spawn), and releasing the front then ends it unsignalled.
#[track_caller]
pub(crate) fn assert_left_unsignalled<R>(text: &str, pid: u32, handed_back: crate::test_child::HandedBack<R>) {
    assert!(text.contains(&format!("pid {pid} is what sudo left")), "{text}");
    let left = if handed_back.is_none() {
        "left unreaped"
    } else {
        "handed back to the caller in the error"
    };
    assert!(
        text.contains(&format!("the elevated program may be running; {left}")),
        "{text}"
    );
    if handed_back.is_none() {
        drop(handed_back);
        assert_reaped_unsignalled(pid);
    } else {
        let status = handed_back.wait();
        assert!(status.success(), "the front was signalled: {status:?}");
    }
}

/// A front whose leaf did not take it is uncontained: a failed identity check sends it nothing,
/// hands it back, and says so.
#[skuld::test]
fn cgroup_a_front_its_leaf_did_not_take_is_handed_back_by_a_failed_identity_check(#[fixture(cgroup)] _group: &Group) {
    let (mut cmd, stdin) = front_its_leaf_did_not_take();
    let (detail, pid, handed_back) = fail_the_identity_check(&mut cmd, |cmd| cmd.spawn().map(drop), stdin);
    assert!(!handed_back.is_none(), "a sync spawn hands the front back");
    assert_left_unsignalled(&detail, pid, handed_back);
}

/// An elevated `Strongest` spawn whose placement is refused answers not started, as a child that is
/// not a front does: the front never ran `sudo`, so it is killed and reaped, with no front detail
/// and nothing handed back.
///
/// Mutant: a not-started attach failure of a front is torn down as a front and answers
/// `MayHaveStarted`.
#[skuld::test]
fn cgroup_a_front_whose_placement_is_refused_answers_not_started(#[fixture(cgroup)] _group: &Group) {
    let mut cmd = in_cgroup(cat());
    cmd.stdin(Stdio::pipe_in()).expect("stdin pipe");
    cmd.set_elevation_report(sudo_report());
    crate::containment::cgroup::fault::set_force_placement_write_result(
        crate::containment::cgroup::fault::ForcedWrite::Returns0,
    );

    let pid = std::rc::Rc::new(std::cell::Cell::new(None));
    let _seen = crate::child::spawn::fault::set_at(crate::child::spawn::fault::SpawnPoint::BeforeAttach, {
        let pid = std::rc::Rc::clone(&pid);
        move || pid.set(Some(crate::child::spawn::fault::spawn_pid()))
    });
    let spawned = crate::child::spawn::spawn(&mut cmd);
    // The forked child took its own copy; this thread's stays armed for the next test.
    crate::containment::cgroup::fault::take_force_placement_write_result();

    let Err(failure) = spawned else {
        panic!("a refused placement must fail a Strongest spawn");
    };
    let (error, fate) = failure.expect_not_started_with_child();
    assert!(matches!(error, crate::error::Error::Containment { .. }), "{error:?}");
    assert_eq!(fate, crate::error::ChildFate::Reaped, "the front was killed and reaped");
    // No front detail: the front never ran `sudo`, so the error does not say the elevated program
    // may be running.
    let said = crate::error::Report(&error).to_string();
    assert!(!said.contains("what sudo left"), "{said}");
    // Reaped by the spawn: this process has no such child left to wait for.
    let pid = pid.get().expect("the spawn forked a front");
    let mut status = 0;
    // SAFETY: `status` is a valid out-parameter; WNOHANG never blocks.
    let waited = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, libc::WNOHANG) };
    assert_eq!(
        (waited, std::io::Error::last_os_error().raw_os_error()),
        (-1, Some(libc::ECHILD)),
        "the front's pid is gone"
    );
}

/// A front spawn that cannot capture its leaf's subtree (the cgroup id read fails) says so at
/// `debug`, with the cause: a failed spawn's teardown could not place the front. Mutant: "the
/// error is dropped".
#[skuld::test]
fn cgroup_a_front_spawn_that_cannot_read_its_leaf_subtree_says_why(#[fixture(cgroup)] _group: &Group) {
    crate::log_capture::install();
    let mark = crate::log_capture::mark();
    let (child, stdin) = {
        let _failing = crate::containment::cgroup::fault::fail_subtree(libc::EIO);
        spawn_as(in_cgroup(cat()), SUDO)
    };
    let logs = crate::log_capture::records_since_on_current_thread(mark, "leaf subtree cannot be read");
    assert_eq!(logs.len(), 1, "{logs:?}");
    assert_eq!(logs[0].0, log::Level::Debug);
    assert!(logs[0].1.contains("Input/output error"), "{logs:?}");
    drop(stdin);
    drop(child);
}

/// A failed spawn's settled verdict for a child its leaf did not take says why at `debug`, with
/// the leaf's diagnosis. Mutant: "the diagnosis is dropped".
#[skuld::test]
fn cgroup_a_failed_spawn_says_why_its_leaf_did_not_take_the_child(#[fixture(cgroup)] _group: &Group) {
    crate::log_capture::install();
    let (mut cmd, stdin) = front_its_leaf_did_not_take();
    let mark = crate::log_capture::mark();
    let (detail, pid, handed_back) = fail_the_identity_check(&mut cmd, |cmd| cmd.spawn().map(drop), stdin);
    let logs = crate::log_capture::records_since_on_current_thread(mark, "not placed in its leaf");
    assert_eq!(logs.len(), 1, "{logs:?}");
    assert_eq!(logs[0].0, log::Level::Debug);
    assert!(
        logs[0].1.contains(&format!("child {pid} is not in the leaf cgroup")),
        "{logs:?}"
    );
    assert_left_unsignalled(&detail, pid, handed_back);
}
