//! The start on the core: what each way its child can go makes of it. The program is start-suspended where a
//! test does not need it to run.
//!
//! The stand-ins for the fork below first fork a holder that never execs (`holder_then_fork`), after every
//! descriptor of the spawn exists, as another thread's fork-without-exec would. Where a test says no block is
//! allowed, the stand-in's parent branch returns only once the child has done its part, so any block at all
//! is the defect: the hook records it and kills the holder, which ends a wait on the old channel or the gate.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::os::fd::{AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd, RawFd};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::Arc;

use super::failed;
use super::platform::{ended, own_id, start_via, NoContext, OnFailure, StartCall, Started};
use crate::child::front_kill_tests::sudo_report;
use crate::child::spawn::fd_map::Plan;
use crate::child::spawn::fork_exec::signal_tests::{catch, fork_raising, ran_in_a_child};
use crate::child::spawn::fork_exec::{Failure, Progress, StepFailure};
use crate::child::spawn::identity_macos_tests::{end_unsignalled_and_reap, is_reaped, reap_by_pid};
use crate::child::spawn::in_child::{exit_code, InChild};
use crate::child::spawn::moved_channel::send_part;
use crate::child::spawn::policy::SpawnPolicy;
use crate::child::spawn::program::Program;
use crate::child::spawn::{spawn_lock, SpawnFailure};
use crate::containment::{ContainMode, ContainRequest, Nesting, Prepared};
use crate::elevation::front::TrackedKind;
use crate::elevation::ElevationReport;
use crate::error::{ChildFate, Error};
use crate::identity::{spawn_kernel, FakeKernel, HostKernel, Kernel as _, RawPid, SpawnKernel, UniqRead};
use crate::os_process::fork::{CloneKind, Fork, ForkFn};
use crate::os_process::macos::fork::fork_libc;
use crate::os_process::macos::kqueue::Subscription;
use crate::test_child::{has_not_exited, wait_until_zombie};
use crate::test_own_process::{own_process, test_path};
use crate::test_support::fork_holder::{holder_pid, holder_then_fork, Holder};
use crate::test_support::program_at;
use crate::wait::block_probe::{on_each_block, WaitObject};

thread_local! {
    /// The pid of the child the last stand-in on this thread forked.
    static CHILD: Cell<Option<libc::pid_t>> = const { Cell::new(None) };
    /// The descriptors a stand-in found to be sockets, before its fork.
    static SOCKETS: RefCell<Vec<RawFd>> = const { RefCell::new(Vec::new()) };
    /// The child's end of the start's gate, found by a stand-in before its fork.
    static CHILDS_GATE: Cell<RawFd> = const { Cell::new(-1) };
    /// `/dev/null`, opened by a stand-in before its fork.
    static NULL: Cell<RawFd> = const { Cell::new(-1) };
    /// Copies of the sockets a stand-in replaced, kept until the test ends.
    static KEPT: RefCell<Vec<(RawFd, OwnedFd)>> = const { RefCell::new(Vec::new()) };
    /// Whether [`refused_fork`] was called.
    static FORKED: Cell<bool> = const { Cell::new(false) };
    /// The kernel of the start, for a stand-in that states rows about the child it forked.
    static STATED: RefCell<Option<Arc<FakeKernel<'static>>>> = const { RefCell::new(None) };
    /// The read end of the pipe a child's program writes to once it runs, for [`sends_and_runs`].
    static RUNS: Cell<RawFd> = const { Cell::new(-1) };
    /// The descriptor limit a stand-in lowered, to put back.
    static LIMIT: Cell<Option<libc::rlimit>> = const { Cell::new(None) };
}

/// The read end the child of [`blocks_then_exits`] reads before it exits.
static RELEASE: AtomicI32 = AtomicI32::new(-1);
/// The pid of the child of [`stops_before_sending`], for the contention hook, which runs on any thread.
static STOPPED: AtomicI32 = AtomicI32::new(0);

/// The child the last stand-in forked.
fn child_pid() -> u32 {
    CHILD.with(Cell::get).expect("a stand-in forked a child").unsigned_abs()
}

/// The fork after a holder, recording the child's pid.
///
/// # Safety
///
/// As [`ForkFn`]'s.
unsafe fn forked(kind: CloneKind) -> Result<Fork, i32> {
    // SAFETY: the caller's contract.
    let fork = unsafe { holder_then_fork(kind) }?;
    if let Fork::Parent(child) = &fork {
        CHILD.with(|c| c.set(Some(child.pid)));
    }
    Ok(fork)
}

/// The fork alone, recording the child's pid.
///
/// # Safety
///
/// As [`ForkFn`]'s.
unsafe fn forked_alone(kind: CloneKind) -> Result<Fork, i32> {
    // SAFETY: the caller's contract.
    let fork = unsafe { fork_libc(kind) }?;
    if let Fork::Parent(child) = &fork {
        CHILD.with(|c| c.set(Some(child.pid)));
    }
    Ok(fork)
}

/// The start of `program` after `steps` through `fork`, with a `Prepared` for `mode`, launched as `elevation`
/// says: an elevation front is started with no marker.
fn start(
    fork: ForkFn,
    program: &Program,
    steps: InChild,
    mode: Option<ContainMode>,
    elevation: Option<ElevationReport>,
) -> Result<(Started, Prepared), SpawnFailure> {
    start_over(spawn_kernel(HostKernel), fork, program, steps, mode, elevation)
}

/// Starts `program` as an ordinary spawn does, through `fork`, with no containment.
pub(super) fn start_ordinary(fork: ForkFn, program: &Program) -> Result<Started, SpawnFailure> {
    start(fork, program, InChild::default(), None, None).map(|(started, _)| started)
}

/// [`start`], asking `kernel`.
fn start_over(
    kernel: SpawnKernel,
    fork: ForkFn,
    program: &Program,
    mut steps: InChild,
    mode: Option<ContainMode>,
    elevation: Option<ElevationReport>,
) -> Result<(Started, Prepared), SpawnFailure> {
    let own = own_id(&*kernel).expect("own id");
    let is_front = TrackedKind::of(elevation.as_ref()).front().is_some();
    let lock = spawn_lock();
    let prepared = crate::containment::prepare(
        &mut steps,
        &ContainRequest {
            mode,
            nesting: Nesting::Mark,
        },
        false,
        &[],
        is_front,
        None,
        &kernel,
    )
    .expect("prepare");
    assert_eq!(
        prepared.marker.is_some(),
        mode.is_some() && !is_front,
        "precondition: a contained root that is no front, and only one, has a marker"
    );
    let on_failure = OnFailure {
        policy: SpawnPolicy::SYNC,
        elevation,
    };
    start_via(fork, program, steps, prepared, kernel, own, on_failure, lock)
}

/// `path` with its own name as its argv, start-suspended.
fn suspended(path: &str) -> Program {
    program_at(path, &[path], &[])
        .start_suspended()
        .expect("the attributes")
}

/// `cat`, which runs until its stdin, a pipe, closes: the program, its steps, and the pipe's write end.
fn cat() -> (Program, InChild, std::io::PipeWriter) {
    let (stdin_read, stdin_write) = std::io::pipe().expect("a pipe");
    let mut steps = InChild::default();
    steps.map_stdio(Plan::stdio(BTreeMap::from([(0, OwnedFd::from(stdin_read))])));
    (program_at("/bin/cat", &["cat"], &[]), steps, stdin_write)
}

/// Kills the unreaped child `pid` by its pid.
fn kill_by_pid(pid: u32) {
    // SAFETY: a plain system call; `pid` is this test's own unreaped child.
    assert_eq!(
        unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) },
        0,
        "kill {pid}"
    );
}

/// Kills a started child by its pid, since the box of an elevation front sends it nothing, and reaps it
/// through its box.
fn end(started: Started) {
    kill_by_pid(started.pid);
    started.owned.wait(None).expect("reap the child");
}

/// A hook at every block that records the descriptor and kills the holder. Returns the records.
fn no_block_allowed() -> (crate::wait::block_probe::Armed, Rc<RefCell<Vec<RawFd>>>) {
    let blocked = Rc::new(RefCell::new(Vec::new()));
    let hook = on_each_block({
        let blocked = Rc::clone(&blocked);
        move |block| {
            blocked.borrow_mut().push(match block.on {
                WaitObject::Fd(fd) => fd.as_raw_fd(),
                _ => -1,
            });
            if let Some(holder) = holder_pid() {
                // SAFETY: the holder is this thread's own unreaped child.
                unsafe { libc::kill(holder, libc::SIGKILL) };
            }
        }
    });
    (hook, blocked)
}

/// The holder this thread made is alive.
fn assert_holder_alive() {
    let holder = holder_pid().expect("a holder was forked");
    assert!(
        has_not_exited(holder.unsigned_abs()),
        "the holder was killed: the start blocked"
    );
}

/// The failure of a start that must fail.
#[track_caller]
fn failed_start(started: Result<(Started, Prepared), SpawnFailure>) -> SpawnFailure {
    match started {
        Err(failure) => failure,
        Ok((started, _)) => {
            let pid = started.pid;
            end(started);
            panic!("the child {pid} started");
        }
    }
}

/// The error of a start that did not start, with no child kept.
#[track_caller]
fn not_started(started: Result<(Started, Prepared), SpawnFailure>) -> Error {
    match failed_start(started) {
        SpawnFailure::NotStarted(e) => e,
        other => panic!("expected `not started`, got {other:?}"),
    }
}

/// `error` says the child died before its exec, with no OS code: no call of the spawn failed.
#[track_caller]
fn assert_died_before_exec(error: &Error) {
    let said = crate::error::said(error);
    assert!(said.contains(super::DIED_BEFORE_EXEC), "{said}");
    assert_eq!(crate::error::first_os_code(error), None, "{error:?}");
}

/// This process's sockets.
fn sockets() -> Vec<RawFd> {
    crate::test_support::descriptors_of(std::process::id() as libc::pid_t)
        .into_iter()
        .filter_map(|(fd, kind)| (kind == "socket").then_some(fd))
        .collect()
}

/// Finds the child's end of the start's gate, for [`send_from_child`]: the one socket this process made that
/// raises no `SIGPIPE`. Only for a test that runs in a process of its own: what that process inherited, such
/// as a CI runner's sockets, came through its exec, so it is not close-on-exec.
fn note_childs_gate() {
    let ends: Vec<RawFd> = sockets()
        .into_iter()
        .filter(|&fd| {
            // SAFETY: open: it was just listed, and this process has no other thread that closes it.
            let socket = unsafe { BorrowedFd::borrow_raw(fd) };
            rustix::io::fcntl_getfd(socket)
                .expect("read FD_CLOEXEC")
                .contains(rustix::io::FdFlags::CLOEXEC)
                && rustix::net::sockopt::socket_nosigpipe(socket).expect("read SO_NOSIGPIPE")
        })
        .collect();
    let [end] = ends[..] else {
        panic!("one gate is open, found {ends:?}");
    };
    CHILDS_GATE.with(|gate| gate.set(end));
}

/// Sends `data`, with no descriptor, over the end [`note_childs_gate`] found.
///
/// # Safety
///
/// Called only in the child of a stand-in's fork. Async-signal-safe.
unsafe fn send_from_child(data: &[u8]) {
    // SAFETY: the child's own copy of the end is open.
    if unsafe { send_part(CHILDS_GATE.with(Cell::get), data, None) }.is_err() {
        // SAFETY: async-signal-safe.
        unsafe { libc::_exit(5) };
    }
}

/// Lets every signal act on the child of a stand-in that never gets as far as the core's reset.
///
/// # Safety
///
/// Called only in the child of a stand-in's fork. Async-signal-safe.
unsafe fn unblock_every_signal() {
    // SAFETY: an all-zero set is valid, and `sigemptyset` empties it.
    unsafe {
        let mut none: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut none);
        libc::sigprocmask(libc::SIG_SETMASK, &none, std::ptr::null_mut());
    }
}

// The child's way through its move =====

/// # Safety
///
/// As [`ForkFn`]'s.
unsafe fn exits_before_sending(kind: CloneKind) -> Result<Fork, i32> {
    // SAFETY: the caller's contract.
    match unsafe { forked(kind) }? {
        // SAFETY: async-signal-safe.
        Fork::Child => unsafe { libc::_exit(3) },
        parent => {
            wait_until_zombie(child_pid());
            Ok(parent)
        }
    }
}

/// A child that exits before it sends its channel does not start, and the start returns at its exit,
/// though a fork holds the old channel and the gate.
///
/// Mutants: the wait for the move ignores the child's exit (it blocks, and the hook fails it); the error of a
/// child that left no record names an errno.
#[skuld::test]
fn a_child_that_exits_before_sending_is_not_started_at_its_exit() {
    let _holder = Holder;
    let (_hook, blocked) = no_block_allowed();
    let started = start(
        exits_before_sending,
        &suspended("/usr/bin/true"),
        InChild::default(),
        None,
        None,
    );
    assert_eq!(*blocked.borrow(), Vec::<RawFd>::new(), "the start blocked");
    assert_holder_alive();
    assert_died_before_exec(&not_started(started));
    reap_by_pid(child_pid());
}

/// # Safety
///
/// As [`ForkFn`]'s.
unsafe fn killed_before_sending(kind: CloneKind) -> Result<Fork, i32> {
    // SAFETY: the caller's contract.
    match unsafe { forked(kind) }? {
        // SAFETY: async-signal-safe.
        Fork::Child => unsafe {
            libc::kill(libc::getpid(), libc::SIGKILL);
            libc::_exit(4)
        },
        parent => {
            wait_until_zombie(child_pid());
            Ok(parent)
        }
    }
}

/// A child killed before it sends its channel does not start, and the start returns at its death.
///
/// Mutants: the wait for the move ignores the child's exit; the error of a child that left no record names an
/// errno.
#[skuld::test]
fn a_child_killed_before_sending_is_not_started_at_its_exit() {
    let _holder = Holder;
    let (_hook, blocked) = no_block_allowed();
    let started = start(
        killed_before_sending,
        &suspended("/usr/bin/true"),
        InChild::default(),
        None,
        None,
    );
    assert_eq!(*blocked.borrow(), Vec::<RawFd>::new(), "the start blocked");
    assert_holder_alive();
    assert_died_before_exec(&not_started(started));
    reap_by_pid(child_pid());
}

/// # Safety
///
/// As [`ForkFn`]'s.
unsafe fn sends_its_id_then_exits(kind: CloneKind) -> Result<Fork, i32> {
    note_childs_gate();
    // SAFETY: the caller's contract.
    match unsafe { forked(kind) }? {
        // SAFETY: async-signal-safe, in the child.
        Fork::Child => unsafe {
            if let Ok(id) = crate::identity::own_unique_id() {
                send_from_child(&id.to_ne_bytes());
            }
            libc::_exit(3)
        },
        parent => {
            wait_until_zombie(child_pid());
            Ok(parent)
        }
    }
}

/// A child that exits once it has sent its id, before its channel, does not start and is reaped through its
/// box, though a fork holds the old channel and the gate.
///
/// Mutant: the id is ignored when the child's exit ends the wait.
#[skuld::test]
fn a_child_that_exits_after_its_id_is_reaped() {
    let Some(_done) = own_process(
        test_path!(a_child_that_exits_after_its_id_is_reaped),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let _holder = Holder;
    let (hook, blocked) = no_block_allowed();
    let started = start(
        sends_its_id_then_exits,
        &suspended("/usr/bin/true"),
        InChild::default(),
        None,
        None,
    );
    drop(hook);
    assert_eq!(*blocked.borrow(), Vec::<RawFd>::new(), "the start blocked");
    assert_holder_alive();
    let (cause, fate) = failed_start(started).expect_not_started_with_child();
    assert_eq!(fate, ChildFate::Reaped, "{cause:?}");
    let pid = child_pid();
    assert!(is_reaped(pid), "the child {pid} was reaped");
}

/// # Safety
///
/// As [`ForkFn`]'s.
unsafe fn sends_and_execs(kind: CloneKind) -> Result<Fork, i32> {
    // SAFETY: the caller's contract.
    match unsafe { forked(kind) }? {
        Fork::Child => Ok(Fork::Child),
        parent => {
            stopped_at_exec(child_pid());
            Ok(parent)
        }
    }
}

/// Re-reads `pid`'s state until its exec has stopped it.
fn stopped_at_exec(pid: u32) {
    loop {
        let info = HostKernel
            .short_bsd(pid as crate::identity::RawPid)
            .expect("read the child's state");
        assert_ne!(info.pbsi_status, libc::SZOMB, "the child died before its exec");
        if info.pbsi_status == libc::SSTOP && info.pbsi_flags & crate::child::suspended::platform::PROC_FLAG_EXEC != 0 {
            return;
        }
        std::thread::yield_now();
    }
}

/// A child that sends its channel and execs is started, in a box of its own unique id, stopped at the start of
/// its program, and the start returns at its exec though a fork holds the old channel.
///
/// Mutant: the wait after the move reads the old channel (the holder keeps it open: it blocks).
#[skuld::test]
fn a_child_that_sends_and_execs_is_started_with_its_id() {
    let _holder = Holder;
    let (hook, blocked) = no_block_allowed();
    let started = start(
        sends_and_execs,
        &suspended("/usr/bin/true"),
        InChild::default(),
        None,
        None,
    );
    drop(hook);
    assert_eq!(*blocked.borrow(), Vec::<RawFd>::new(), "the start blocked");
    assert_holder_alive();
    let (started, _) = started.unwrap_or_else(|failure| panic!("the start failed: {failure:?}"));
    let read = crate::os_process::macos::read_for_open(&HostKernel, started.pid, "it is read")
        .expect("read the child's unique id")
        .expect("an unreaped child holds its pid");
    assert_eq!(started.unique, read.unique_id, "the box's id is the child's");
    let frozen = crate::child::suspended::platform::await_frozen(&started.owned);
    end(started);
    frozen.expect("the child is stopped at the start of its program");
}

/// The fork, whose parent returns once the child's program has written to [`RUNS`]. Panics if the child ends
/// instead.
///
/// # Safety
///
/// As [`ForkFn`]'s.
unsafe fn sends_and_runs(kind: CloneKind) -> Result<Fork, i32> {
    // SAFETY: the caller's contract.
    match unsafe { forked(kind) }? {
        Fork::Child => Ok(Fork::Child),
        parent => {
            // SAFETY: the test holds the pipe open.
            let runs = unsafe { BorrowedFd::borrow_raw(RUNS.with(Cell::get)) };
            while !crate::os_process::poll::is_readable(runs).expect("look at the program's pipe") {
                assert!(has_not_exited(child_pid()), "the child died before its program ran");
                std::thread::yield_now();
            }
            Ok(parent)
        }
    }
}

/// An ordinary child is started at its exec, and its program runs, though a fork holds the old channel: the
/// start does not wait for that process to end.
///
/// Mutant: the wait after the move reads the old channel (the holder keeps it open: it blocks).
#[skuld::test]
fn an_ordinary_child_is_started_at_its_exec_though_a_fork_holds_the_old_channel() {
    let _holder = Holder;
    let (stdin_read, _stdin_write) = std::io::pipe().expect("a pipe");
    let (runs_read, runs_write) = std::io::pipe().expect("a pipe");
    RUNS.with(|runs| runs.set(runs_read.as_raw_fd()));
    let mut steps = InChild::default();
    steps.map_stdio(Plan::stdio(BTreeMap::from([
        (0, OwnedFd::from(stdin_read)),
        (1, OwnedFd::from(runs_write)),
    ])));
    let program = program_at("/bin/sh", &["sh", "-c", "printf r; read _ignored"], &[]);
    let (hook, blocked) = no_block_allowed();
    let started = start(sends_and_runs, &program, steps, None, None);
    drop(hook);
    assert_eq!(*blocked.borrow(), Vec::<RawFd>::new(), "the start blocked");
    assert_holder_alive();
    let (started, _) = started.unwrap_or_else(|failure| panic!("the start failed: {failure:?}"));
    let runs = has_not_exited(started.pid);
    end(started);
    assert!(runs, "the program had ended");
}

/// A started child's box holds the spawn's elevation report, so the child is known as a front.
///
/// Mutant: the box is built without the report.
#[skuld::test]
fn a_started_childs_box_holds_its_elevation_report() {
    let (program, steps, _stdin) = cat();
    let started = start(forked_alone, &program, steps, None, sudo_report());
    let (started, _) = started.unwrap_or_else(|failure| panic!("the start failed: {failure:?}"));
    let front = started.owned.tracked_kind().front();
    end(started);
    assert!(front.is_some(), "the box does not know its child as sudo's front");
}

/// # Safety
///
/// As [`ForkFn`]'s.
unsafe fn sends_and_fails_its_exec(kind: CloneKind) -> Result<Fork, i32> {
    // SAFETY: the caller's contract.
    match unsafe { forked(kind) }? {
        Fork::Child => Ok(Fork::Child),
        parent => {
            wait_until_zombie(child_pid());
            Ok(parent)
        }
    }
}

/// A program that does not exist, exactly named, so that no search refuses it before the exec.
fn missing() -> Program {
    let mut cmd = crate::Command::new();
    cmd.raw_executable("/nonexistent/cosca-core").arg("cosca-core");
    crate::test_support::program(&cmd, &crate::Env::new())
}

/// A child that sends its channel and fails its exec does not start, with the exec's errno, and is torn down
/// through its box.
///
/// Mutants: the wait after the move reads the old channel; the child is not torn down.
#[skuld::test]
fn a_child_that_sends_and_fails_its_exec_is_not_started() {
    assert_a_failed_exec_is_not_started(&missing().start_suspended().expect("the attributes"));
}

/// The same for an ordinary child, whose exec is another call.
///
/// Mutant: a failure record after the move is taken for a start.
#[skuld::test]
fn an_ordinary_child_that_fails_its_exec_is_not_started() {
    assert_a_failed_exec_is_not_started(&missing());
}

/// The start of `program`, which is [`missing`], fails with `ENOENT` and its child reaped, without a block
/// though a fork holds the old channel.
#[track_caller]
fn assert_a_failed_exec_is_not_started(program: &Program) {
    let _holder = Holder;
    let (_hook, blocked) = no_block_allowed();
    let started = start(sends_and_fails_its_exec, program, InChild::default(), None, None);
    assert_eq!(*blocked.borrow(), Vec::<RawFd>::new(), "the start blocked");
    assert_holder_alive();
    let failure = match started {
        Err(failure) => failure,
        Ok((started, _)) => {
            end(started);
            panic!("a program that does not exist started");
        }
    };
    let (cause, fate) = failure.expect_not_started_with_child();
    assert_eq!(crate::error::first_os_code(&cause), Some(libc::ENOENT), "{cause:?}");
    assert_eq!(fate, ChildFate::Reaped, "{cause:?}");
    let pid = child_pid();
    assert!(is_reaped(pid), "the child {pid} was reaped");
}

/// # Safety
///
/// As [`ForkFn`]'s.
unsafe fn blocks_then_exits(kind: CloneKind) -> Result<Fork, i32> {
    // SAFETY: the caller's contract.
    match unsafe { forked(kind) }? {
        // SAFETY: a one-byte read into a valid buffer, then `_exit`.
        Fork::Child => unsafe {
            let mut byte = 0u8;
            libc::read(RELEASE.load(Ordering::Relaxed), (&raw mut byte).cast(), 1);
            libc::_exit(3)
        },
        parent => Ok(parent),
    }
}

/// A child that exits while the start waits for its move does not start, and the wait ends at its exit,
/// though a fork holds the old channel and the gate. Its mutants (an edge that gets no `NOTE_EXIT`, an edge
/// left out of the wake set) hang here: they fail by assertion in
/// `an_armed_watch_turns_readable_at_the_childs_exit` and `the_wait_for_a_move_wakes_on_the_edge_alone`.
#[skuld::test]
fn a_child_that_exits_while_the_spawn_waits_is_not_started_at_its_exit() {
    let _holder = Holder;
    let (release_read, release_write) = std::io::pipe().expect("a pipe");
    RELEASE.store(release_read.as_raw_fd(), Ordering::Relaxed);
    let release = RefCell::new(Some(release_write));
    let blocks = Rc::new(Cell::new(0));
    let _hook = on_each_block({
        let blocks = Rc::clone(&blocks);
        move |_| {
            blocks.set(blocks.get() + 1);
            if let Some(mut write) = release.borrow_mut().take() {
                std::io::Write::write_all(&mut write, &[1]).expect("release the child");
            }
        }
    });
    let started = start(
        blocks_then_exits,
        &suspended("/usr/bin/true"),
        InChild::default(),
        None,
        None,
    );
    assert!(blocks.get() >= 1, "the start never waited for the child");
    assert_holder_alive();
    not_started(started);
    reap_by_pid(child_pid());
}

// The child's calls =====

/// # Safety
///
/// As [`ForkFn`]'s.
unsafe fn without_sockets(kind: CloneKind) -> Result<Fork, i32> {
    SOCKETS.with(|s| *s.borrow_mut() = sockets());
    // SAFETY: a plain system call on a NUL-terminated path.
    NULL.with(|null| null.set(unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) }));
    // SAFETY: the caller's contract.
    match unsafe { forked_alone(kind) }? {
        Fork::Child => {
            let null = NULL.with(Cell::get);
            SOCKETS.with(|sockets| {
                for &socket in sockets.borrow().iter() {
                    // SAFETY: async-signal-safe; the numbers stay taken, so the moved channel's pipe takes none.
                    unsafe { libc::dup2(null, socket) };
                }
            });
            Ok(Fork::Child)
        }
        parent => {
            // SAFETY: the descriptor this stand-in opened.
            drop(unsafe { OwnedFd::from_raw_fd(NULL.with(Cell::get)) });
            Ok(parent)
        }
    }
}

/// A child that cannot send its unique id over the gate does not start, and the error names the send. No
/// box can be built without the id, so its zombie stays, and one warn names its pid.
///
/// Mutants: `Settled` taken as may-have-started; two calls' kinds swapped; the warn goes.
#[skuld::test]
fn a_child_whose_send_of_its_id_fails_is_not_started_naming_the_call() {
    crate::log_capture::install();
    let mark = crate::log_capture::mark();
    let error = not_started(start(
        without_sockets,
        &suspended("/usr/bin/true"),
        InChild::default(),
        None,
        None,
    ));
    reap_by_pid(child_pid());
    assert_eq!(crate::error::first_os_code(&error), Some(libc::ENOTSOCK), "{error:?}");
    let said = crate::error::said(&error);
    assert!(said.contains("sendmsg of its unique id"), "{said}");
    let warns = crate::log_capture::warns_since(mark, "");
    assert!(
        matches!(&warns[..], [warn] if warn.contains(&format!("child {} died before exec", child_pid()))),
        "{warns:?}"
    );
}

/// # Safety
///
/// As [`ForkFn`]'s.
unsafe fn without_free_descriptors(kind: CloneKind) -> Result<Fork, i32> {
    // SAFETY: the caller's contract.
    match unsafe { forked_alone(kind) }? {
        // SAFETY: async-signal-safe calls on valid arguments.
        Fork::Child => unsafe {
            let lowest = libc::fcntl(0, libc::F_DUPFD, 0);
            libc::close(lowest);
            let mut limit: libc::rlimit = std::mem::zeroed();
            libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit);
            limit.rlim_cur = lowest as libc::rlim_t;
            libc::setrlimit(libc::RLIMIT_NOFILE, &limit);
            Ok(Fork::Child)
        },
        parent => Ok(parent),
    }
}

/// A child that cannot make the moved channel's pipe does not start, the error names the call, and the
/// child, whose id came first, is reaped through its box.
///
/// Mutant: the id is ignored when the channel settles the wait.
#[skuld::test]
fn a_child_that_cannot_make_the_moved_pipe_is_reaped_naming_the_call() {
    let failure = failed_start(start(
        without_free_descriptors,
        &suspended("/usr/bin/true"),
        InChild::default(),
        None,
        None,
    ));
    let (error, fate) = failure.expect_not_started_with_child();
    assert_eq!(fate, ChildFate::Reaped, "{error:?}");
    let pid = child_pid();
    assert!(is_reaped(pid), "the child {pid} was reaped");
    assert_eq!(crate::error::first_os_code(&error), Some(libc::EMFILE), "{error:?}");
    let said = crate::error::said(&error);
    assert!(said.contains("pipe"), "{said}");
}

/// A child whose own step fails has sent its id by then: the move is its first step. So the failed start reaps
/// it through its box.
///
/// Mutant: the move comes after the other steps (the failure comes with no id, and the zombie is left).
#[skuld::test]
fn a_child_whose_own_step_fails_has_sent_its_id_first() {
    let Some(_done) = own_process(
        test_path!(a_child_whose_own_step_fails_has_sent_its_id_first),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let mut steps = InChild::default();
    steps.enter(c"/nonexistent/cosca-core".to_owned());
    let program = program_at("/usr/bin/true", &["true"], &[]);
    let failure = failed_start(start(forked_alone, &program, steps, None, None));
    let (error, fate) = failure.expect_not_started_with_child();
    assert_eq!(crate::error::first_os_code(&error), Some(libc::ENOENT), "{error:?}");
    assert_eq!(fate, ChildFate::Reaped, "{error:?}");
    crate::test_child::assert_no_child_of_this_thread("the child whose step failed");
}

/// A signal this process catches that is pending in the child from the fork ends it only once its id has come: the
/// child sends that with every signal still blocked. So the failed start reaps it through its box, and no handler of
/// this process ran in it.
///
/// Mutant: the reset comes before the first step (the child dies with no id sent, and its zombie is left).
#[skuld::test]
fn a_caught_signal_pending_at_the_fork_ends_a_child_whose_id_has_come() {
    let Some(_done) = own_process(
        test_path!(a_caught_signal_pending_at_the_fork_ends_a_child_whose_id_has_come),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let caught = catch(libc::SIGINT);
    let started = start_ordinary(
        fork_raising::<{ libc::SIGINT }>,
        &program_at("/usr/bin/true", &["true"], &[]),
    );
    assert!(!ran_in_a_child(&caught), "the child ran this process's handler");
    crate::test_child::assert_no_child_of_this_thread("the child a signal ended");
    let failure = match started {
        Err(failure) => failure,
        Ok(started) => panic!("the child {} started", started.pid),
    };
    let (error, fate) = failure.expect_not_started_with_child();
    assert_died_before_exec(&error);
    assert_eq!(fate, ChildFate::Reaped, "{error:?}");
}

/// A start whose own process is refused its unique id fails before the fork: a child that shares its
/// credentials would be refused too, and could not be reaped.
///
/// Mutant: the id is not read before the fork.
#[skuld::test]
fn a_process_refused_its_own_unique_id_starts_no_child() {
    let Some(_done) = own_process(
        test_path!(a_process_refused_its_own_unique_id_starts_no_child),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let partial = UniqRead::Partial { wrote: 8, expected: 56 };
    for (answer, says) in [
        (
            UniqRead::Refused(libc::EPERM),
            std::io::Error::from_raw_os_error(libc::EPERM).to_string(),
        ),
        (partial, "8 of 56 bytes".to_owned()),
    ] {
        let kernel = Arc::new(FakeKernel::over(&HostKernel).on_unique_info(std::process::id() as RawPid, answer));
        let mut cmd = crate::Command::new();
        cmd.raw_executable("/usr/bin/true").arg("true");
        let started = crate::child::suspended::spawn_suspended_with_kernel(
            &mut cmd,
            crate::SuspendMode::StartSuspended,
            Arc::clone(&kernel),
        );
        let error = crate::child::spawn::failure::expect_not_started(started.expect_err("the start read no unique id"));
        assert!(matches!(error, Error::Unassessable { .. }), "{error:?}");
        let said = crate::error::said(&error);
        assert!(said.contains(&says), "{says}: {said}");
        assert!(kernel.all_rows_taken(), "the start read its own id");
        crate::test_child::assert_no_child_of_this_thread("the start that was refused");
    }
}

/// Each call of the move is found by its kind, with its own error: a refused id read is unassessable, and any
/// other call an IO error.
///
/// Mutant: the refused id read is an IO error with the same text.
#[skuld::test]
fn every_start_call_is_found_by_its_kind() {
    let rows = [
        (StartCall::UniqueId, 3, libc::EPERM, "could not read its own unique id"),
        (StartCall::Pipe, 4, libc::EMFILE, "the child's pipe"),
        (
            StartCall::Sendmsg,
            5,
            libc::EBADF,
            "the child's sendmsg of its status channel",
        ),
        (StartCall::Dup2, 6, libc::EBADF, "the child's dup2"),
        (
            StartCall::SendId,
            7,
            libc::EPIPE,
            "the child's sendmsg of its unique id",
        ),
    ];
    for (call, kind, errno, text) in rows {
        assert_eq!(call.kind(), kind, "{call:?}");
        let error = Error::from(failed(
            1,
            Failure::Step(StepFailure {
                kind,
                value: errno as u16,
            }),
            NoContext,
        ));
        let variant = match call {
            StartCall::UniqueId => matches!(error, Error::Unassessable { .. }),
            StartCall::Pipe | StartCall::Sendmsg | StartCall::Dup2 | StartCall::SendId => {
                matches!(error, Error::Io(_))
            }
        };
        assert!(variant, "{call:?}: {error:?}");
        assert_eq!(crate::error::first_os_code(&error), Some(errno), "{call:?}: {error:?}");
        let said = crate::error::said(&error);
        assert!(said.contains(text), "{call:?}: {said}");
    }
}

/// The error of a child that ended before its move is what its channel says: its failure record, no record, or
/// that the channel, which may hold one, could not be read.
///
/// Mutant: a channel that cannot be read is taken for one with no record.
#[skuld::test]
fn a_child_that_ended_before_its_move_fails_with_what_its_channel_says() {
    let pid = 1;
    let ended = |progress| Error::from(ended(pid, progress));
    let failed = ended(Ok(Progress::Failed(Failure::Exec(libc::ENOENT))));
    assert_eq!(crate::error::first_os_code(&failed), Some(libc::ENOENT), "{failed:?}");
    let silent = crate::error::said(&ended(Ok(Progress::Pending)));
    assert!(silent.contains(super::DIED_BEFORE_EXEC), "{silent}");
    let unreadable = ended(Err(std::io::Error::from_raw_os_error(libc::EIO)));
    assert_eq!(
        crate::error::first_os_code(&unreadable),
        Some(libc::EIO),
        "{unreadable:?}"
    );
    let said = crate::error::said(&unreadable);
    assert!(said.contains("reading the child's gate or status channel"), "{said}");
}

/// A fork the kernel refuses fails the start as not started, with the fork's errno: there is no child.
///
/// Mutant: a refused fork taken as may-have-started.
#[skuld::test]
fn a_refused_fork_is_not_started_with_its_errno() {
    let refused = start(
        |_| crate::os_process::fork::fails_with(libc::EAGAIN),
        &suspended("/usr/bin/true"),
        InChild::default(),
        None,
        None,
    );
    let Err(failure) = refused else {
        panic!("a refused fork made a child");
    };
    let error = failure.expect_not_started();
    assert_eq!(crate::error::first_os_code(&error), Some(libc::EAGAIN), "{error:?}");
}

/// A fork that makes no child, and records that it was called.
///
/// # Safety
///
/// None: it makes no system call.
unsafe fn refused_fork(_: CloneKind) -> Result<Fork, i32> {
    FORKED.with(|forked| forked.set(true));
    crate::os_process::fork::fails_with(libc::EAGAIN)
}

/// A start refused a kqueue of its child's box fails before the fork, with the refusal's errno: a child with no
/// box could not be reaped.
///
/// Mutant: the kqueues are made after the fork.
#[skuld::test]
fn a_start_whose_box_is_refused_its_kqueue_makes_no_child() {
    let kernel =
        Arc::new(FakeKernel::over(&HostKernel).on_subscribe_refused(Subscription::Signal(libc::SIGCHLD), libc::ENOMEM));
    let started = start_over(
        spawn_kernel(Arc::clone(&kernel)),
        refused_fork,
        &suspended("/usr/bin/true"),
        InChild::default(),
        None,
        None,
    );
    let error = not_started(started);
    assert!(!FORKED.with(Cell::get), "the start forked before it had its kqueues");
    assert_eq!(crate::error::first_os_code(&error), Some(libc::ENOMEM), "{error:?}");
    assert!(kernel.all_rows_taken(), "the start subscribed to SIGCHLD");
}

// A directory of the calling thread's own =====

unsafe extern "C" {
    /// libpthread's, which the libc crate lacks: makes `path` the calling thread's own directory.
    fn pthread_chdir_np(path: *const libc::c_char) -> libc::c_int;
}

/// The child of a thread that has a directory of its own starts in it: it is a copy of that thread.
///
/// Mutant: the fork is made on another thread (the child starts in the process's directory).
#[skuld::test]
fn a_child_of_a_thread_with_its_own_directory_starts_in_it() {
    use std::os::unix::ffi::OsStrExt as _;

    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("here"), "").expect("make the file");
    let path = std::ffi::CString::new(dir.path().as_os_str().as_bytes()).expect("a path has no NUL");
    let program = program_at("/bin/test", &["test", "-e", "here"], &[]);
    let code = std::thread::scope(|scope| {
        let calling = scope.spawn(|| {
            // SAFETY: a valid C string.
            let entered = unsafe { pthread_chdir_np(path.as_ptr()) };
            assert_eq!(entered, 0, "pthread_chdir_np: {}", std::io::Error::last_os_error());
            let started = start_ordinary(fork_libc, &program);
            exit_code(&started.unwrap_or_else(|failure| panic!("the start failed: {failure:?}")))
        });
        calling.join().unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    });
    assert_eq!(
        code,
        Some(0),
        "the child did not start in the calling thread's directory"
    );
}

// A full table, and a gate that cannot be read =====

const FULL_TABLE_MARKER: &str = "COSCA_TESTCFG_START_FULL_TABLE";
const FULL_TABLE_CASE: &str = "COSCA_TESTCFG_START_FULL_TABLE_CASE";

/// The fork, then a soft descriptor limit of 3 in the parent.
///
/// A real full table holds no descriptor at or above its limit; this one does. XNU's `poll` adds a knote per
/// descriptor, and growing the process's knote list to a number at or above the soft limit fails, which `poll`
/// answers with `POLLNVAL` on an open descriptor (`kq_add_knote`, `poll_nocancel`). So the list is first grown
/// to cover the highest descriptor open: no new one can be made under the lowered limit, so it covers every
/// descriptor the start polls.
///
/// # Safety
///
/// As [`ForkFn`]'s.
unsafe fn then_a_full_table(kind: CloneKind) -> Result<Fork, i32> {
    // SAFETY: the caller's contract.
    let fork = unsafe { forked_alone(kind) }?;
    if let Fork::Parent(_) = &fork {
        let highest = *crate::test_support::descriptors_of(std::process::id() as libc::pid_t)
            .keys()
            .next_back()
            .expect("a descriptor is open");
        let mut fds = libc::pollfd {
            fd: highest,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid `pollfd`, and a zero timeout.
        let polled = unsafe { libc::poll(&mut fds, 1, 0) };
        assert!(polled >= 0, "poll {highest}: {}", std::io::Error::last_os_error());
        assert_eq!(fds.revents & libc::POLLNVAL, 0, "poll {highest}: not open");
        // SAFETY: valid `rlimit`s.
        unsafe {
            let mut saved: libc::rlimit = std::mem::zeroed();
            assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &mut saved), 0);
            let lowered = libc::rlimit {
                rlim_cur: 3,
                rlim_max: saved.rlim_max,
            };
            assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &lowered), 0);
            LIMIT.with(|limit| limit.set(Some(saved)));
        }
    }
    Ok(fork)
}

/// A contained start whose table is full once the child has forked gets the gate's message without its
/// descriptor, with the id: the child is torn down through its box, killed and reaped, with nothing said of a
/// child with no id. All the error says is that its process group was sent nothing: the marker's sweep reaches
/// only the marker's holders. The table stays full through the teardown, which needs no descriptor beyond the box's:
/// the marker's holders, the child among them, are waited for once it is reaped, so no kqueue is made for
/// it. Runs re-exec'd: it lowers this process's descriptor limit.
///
/// Mutants: the id is dropped with the descriptor (the failure takes the no-id arm); the holders are waited
/// for before the child is reaped (`cleanup` holds the refused kqueue).
#[skuld::test]
fn a_start_whose_table_is_full_after_the_fork_is_torn_down_through_its_box() {
    if !crate::test_child::is_marked_fixture_reexec(FULL_TABLE_MARKER) {
        return crate::test_child::run_fixture_case(
            crate::test_child::fixture_path!(a_start_whose_table_is_full_after_the_fork_is_torn_down_through_its_box),
            FULL_TABLE_MARKER,
            FULL_TABLE_CASE,
            "",
        );
    }
    crate::log_capture::install();
    let mark = crate::log_capture::mark();
    let started = start(
        then_a_full_table,
        &suspended("/usr/bin/true"),
        InChild::default(),
        Some(ContainMode::Strongest),
        None,
    );
    if let Some(saved) = LIMIT.with(Cell::take) {
        // SAFETY: a valid `rlimit`.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &saved) }, 0);
    }
    let failure = match started {
        Err(failure) => failure,
        Ok((started, _)) => {
            end(started);
            panic!("a start whose gate message came without its descriptor started");
        }
    };
    let SpawnFailure::MayHaveStarted {
        detail: Some(detail), ..
    } = &failure
    else {
        panic!("the group that is sent nothing is not said to be left: {failure:?}");
    };
    // One clause, which is the group's: a child with an id is not said to have none.
    assert!(
        detail.starts_with("members of the process group of pid ")
            && detail.ends_with(
                " may be left running: macOS has no exact kill of a process group, so the group is sent nothing"
            )
            && !detail.contains(';'),
        "{detail}"
    );
    assert_reaped_with_no_cleanup(failure);
    assert_eq!(
        crate::log_capture::warns_since(mark, "cannot be shown to be ours"),
        Vec::<String>::new()
    );
    crate::test_child::assert_no_child_of_this_thread("the torn-down child");
}

/// `failure` may have started its program, its child is reaped, and nothing of the teardown failed.
#[track_caller]
fn assert_reaped_with_no_cleanup(failure: SpawnFailure) {
    let Error::MayHaveStarted {
        fate, cleanup, source, ..
    } = Error::from(failure)
    else {
        panic!("the start answered that its program did not start");
    };
    assert_eq!(fate, ChildFate::Reaped, "{source:?}");
    assert!(cleanup.is_none(), "{cleanup:?}");
}

/// # Safety
///
/// As [`ForkFn`]'s.
unsafe fn sends_no_channel_then_waits(kind: CloneKind) -> Result<Fork, i32> {
    note_childs_gate();
    // SAFETY: the caller's contract.
    match unsafe { forked(kind) }? {
        // SAFETY: async-signal-safe, in the child.
        Fork::Child => unsafe {
            if let Ok(id) = crate::identity::own_unique_id() {
                send_from_child(&id.to_ne_bytes());
                send_from_child(&[0]);
            }
            unblock_every_signal();
            loop {
                libc::pause();
            }
        },
        parent => Ok(parent),
    }
}

/// A contained start that fails with its child's id in hand kills every holder of its marker, not the child
/// alone: a process the program started may hold it. The child is reaped through its box, and the start
/// returns once the holder is dead.
///
/// Mutant: the arm does not sweep the marker's holders.
#[skuld::test]
fn a_contained_start_that_fails_with_its_id_kills_the_markers_holders() {
    let Some(_done) = own_process(
        test_path!(a_contained_start_that_fails_with_its_id_kills_the_markers_holders),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let _holder = Holder;
    let started = start(
        sends_no_channel_then_waits,
        &suspended("/usr/bin/true"),
        InChild::default(),
        Some(ContainMode::Strongest),
        None,
    );
    assert_reaped_with_no_cleanup(failed_start(started));
    let holder = holder_pid().expect("a holder was forked").unsigned_abs();
    assert!(!has_not_exited(holder), "the holder {holder} is still running");
    let pid = child_pid();
    assert!(is_reaped(pid), "the child {pid} was reaped");
}

/// A contained front whose start loses its channel, with its id in hand, may have started its program. It is
/// sent nothing and handed back. It is a tree walk's root, whose tree could be killed with no marker.
///
/// Mutants: the box is built without the report; a front's tree is swept.
#[skuld::test]
fn a_contained_front_that_lost_its_channel_is_sent_nothing_and_handed_back() {
    use std::os::unix::process::ExitStatusExt as _;

    let Some(_done) = own_process(
        test_path!(a_contained_front_that_lost_its_channel_is_sent_nothing_and_handed_back),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let _holder = Holder;
    let started = start(
        sends_no_channel_then_waits,
        &program_at("/usr/bin/true", &["true"], &[]),
        InChild::default(),
        Some(ContainMode::TreeWalk),
        sudo_report(),
    );
    let (cause, fate, front) = crate::test_child::expect_handed_back(failed_start(started).into(), ());
    let pid = child_pid();
    // As `end_unsignalled_and_reap`: a kill sent before this one would be the status.
    // SAFETY: a plain system call; the front is this test's own unreaped child.
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGUSR1) }, 0);
    let status = front.wait();
    assert_eq!(
        status.signal(),
        Some(libc::SIGUSR1),
        "the front was signalled: {status:?}"
    );
    assert_eq!(fate, ChildFate::Running { id: None }, "{cause:?}");
}

/// # Safety
///
/// As [`ForkFn`]'s.
unsafe fn sends_its_id_then_cannot_be_looked_at(kind: CloneKind) -> Result<Fork, i32> {
    note_childs_gate();
    // SAFETY: the caller's contract.
    match unsafe { forked_alone(kind) }? {
        // SAFETY: async-signal-safe, in the child.
        Fork::Child => unsafe {
            if let Ok(id) = crate::identity::own_unique_id() {
                send_from_child(&id.to_ne_bytes());
            }
            libc::kill(libc::getpid(), libc::SIGSTOP);
            libc::_exit(3)
        },
        parent => {
            let pid = child_pid();
            wait_until_stopped(pid);
            STATED.with(|kernel| {
                let kernel = kernel.borrow();
                let kernel = kernel.as_ref().expect("the test stated its kernel");
                // The round that reads the id decides nothing, so the wait looks a second time.
                for _ in 0..2 {
                    kernel.state_peek(pid, Err(std::io::Error::from_raw_os_error(libc::EIO)));
                }
            });
            Ok(parent)
        }
    }
}

/// A start that cannot look at its child's exit, with the child's id in hand, tears the child down through its
/// box, and the error names the look.
///
/// Mutant: the id is dropped with a failed look.
#[skuld::test]
fn a_start_that_cannot_look_at_its_child_reaps_it_by_its_id() {
    let Some(_done) = own_process(
        test_path!(a_start_that_cannot_look_at_its_child_reaps_it_by_its_id),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let kernel = Arc::new(FakeKernel::over(&HostKernel));
    STATED.with(|stated| *stated.borrow_mut() = Some(Arc::clone(&kernel)));
    let started = start_over(
        spawn_kernel(Arc::clone(&kernel)),
        sends_its_id_then_cannot_be_looked_at,
        &suspended("/usr/bin/true"),
        InChild::default(),
        None,
        None,
    );
    let (cause, fate) = failed_start(started).expect_may_have_started_with();
    assert_eq!(fate, ChildFate::Reaped, "{cause:?}");
    assert!(kernel.all_rows_taken(), "the wait looked twice");
    assert_eq!(crate::error::first_os_code(&cause), Some(libc::EIO), "{cause:?}");
    let said = crate::error::said(&cause);
    assert!(said.contains("looking at the child's exit"), "{said}");
    let pid = child_pid();
    assert!(is_reaped(pid), "the child {pid} was reaped");
}

/// The fork, then `/dev/null` in place of every socket of the parent, the gate's end among them. Only for a test
/// that runs in a process of its own.
///
/// # Safety
///
/// As [`ForkFn`]'s.
unsafe fn then_no_gate(kind: CloneKind) -> Result<Fork, i32> {
    // SAFETY: the caller's contract.
    let fork = unsafe { forked_alone(kind) }?;
    if let Fork::Parent(_) = &fork {
        let null = std::fs::File::open("/dev/null").expect("open /dev/null");
        for (fd, kind) in crate::test_support::descriptors_of(std::process::id() as libc::pid_t) {
            if kind != "socket" {
                continue;
            }
            // SAFETY: `fd` is open here; the copy keeps the socket, so the child's send finds its peer.
            let kept = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
            assert!(kept >= 3, "dup: {}", std::io::Error::last_os_error());
            // SAFETY: both are open.
            assert_eq!(unsafe { libc::dup2(null.as_raw_fd(), fd) }, fd);
            // SAFETY: `kept` is this call's own.
            KEPT.with(|k| k.borrow_mut().push((fd, unsafe { OwnedFd::from_raw_fd(kept) })));
        }
    }
    Ok(fork)
}

/// Closes the copies [`then_no_gate`] kept. The sockets it replaced stay replaced: their numbers may have been
/// closed and taken since.
fn drop_kept_sockets() {
    drop(KEPT.with(|k| std::mem::take(&mut *k.borrow_mut())));
}

/// A contained start whose gate cannot be read gets no id, so its child is given up, with its marker's
/// holders swept: the child, among them, is killed, and only its zombie is left.
///
/// Mutant: no holders are swept.
#[skuld::test]
fn a_contained_start_with_no_id_leaves_no_live_child() {
    let Some(_done) = own_process(
        test_path!(a_contained_start_with_no_id_leaves_no_live_child),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    crate::log_capture::install();
    let started = start(
        then_no_gate,
        &suspended("/usr/bin/true"),
        InChild::default(),
        Some(ContainMode::Strongest),
        None,
    );
    let failure = match started {
        Err(failure) => failure,
        Ok((started, _)) => {
            end(started);
            panic!("a start whose gate could not be read started");
        }
    };
    let (cause, fate) = failure.expect_may_have_started_with();
    assert_eq!(fate, ChildFate::Killed, "{cause:?}");
    assert!(!has_not_exited(child_pid()), "the child is still running");
    reap_by_pid(child_pid());
    drop_kept_sockets();
}

/// An uncontained start whose gate cannot be read gets no id, so its child is left as it is, and the error
/// names it and says why it has no id and that nothing was sent to it by pid. Nothing is warned of.
///
/// Mutants: the `detail` omits the pid; the start warns too.
#[skuld::test]
fn an_uncontained_start_with_no_id_is_left_and_says_so() {
    let Some(_done) = own_process(
        test_path!(an_uncontained_start_with_no_id_is_left_and_says_so),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    crate::log_capture::install();
    let mark = crate::log_capture::mark();
    let started = start(
        then_no_gate,
        &suspended("/usr/bin/true"),
        InChild::default(),
        None,
        None,
    );
    let failure = match started {
        Err(failure) => failure,
        Ok((started, _)) => {
            end(started);
            panic!("a start whose gate could not be read started");
        }
    };
    let pid = child_pid();
    let error = Error::from(failure);
    let detail = crate::test_child::detail_of(&error);
    let (cause, fate) = crate::child::spawn::failure::expect_may_have_started_with(error);
    assert_eq!(fate, ChildFate::Running { id: None }, "{cause:?}");
    let named = format!("child {pid} ");
    assert_eq!(crate::log_capture::warns_since(mark, &named), Vec::<String>::new());
    for says in [
        named.as_str(),
        "its unique id never reached this process",
        "nothing signalled or waited on by pid",
    ] {
        assert!(detail.contains(says), "{says}: {detail}");
    }
    let cause = crate::error::said(&cause);
    assert!(cause.contains("reading the child's gate or status channel"), "{cause}");
    kill_by_pid(pid);
    reap_by_pid(pid);
    drop_kept_sockets();
}

/// A contained front whose id never came is left: nothing is sent to it, and the error names it as what `sudo`
/// left.
///
/// Mutant: the arm does not ask for a front.
#[skuld::test]
fn a_contained_front_with_no_id_is_left_and_named() {
    let Some(_done) = own_process(
        test_path!(a_contained_front_with_no_id_is_left_and_named),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let (program, steps, _stdin) = cat();
    let started = start(
        then_no_gate,
        &program,
        steps,
        Some(ContainMode::Strongest),
        sudo_report(),
    );
    let error = Error::from(failed_start(started));
    let pid = child_pid();
    end_unsignalled_and_reap(pid);
    drop_kept_sockets();
    let detail = crate::test_child::detail_of(&error);
    assert!(
        detail.contains(&format!("child {pid} cannot be shown to be ours"))
            && detail.contains("it is left unreaped")
            && detail.ends_with("; the elevated program may be running")
            && detail.matches("it is what sudo left").count() == 1,
        "{detail}"
    );
    let (cause, fate) = crate::child::spawn::failure::expect_may_have_started_with(error);
    assert_eq!(fate, ChildFate::Running { id: None }, "{cause:?}");
}

// Other spawns, stdio, and the marker's warn =====

/// # Safety
///
/// As [`ForkFn`]'s.
unsafe fn stops_before_sending(kind: CloneKind) -> Result<Fork, i32> {
    // SAFETY: the caller's contract.
    match unsafe { forked_alone(kind) }? {
        // SAFETY: async-signal-safe.
        Fork::Child => unsafe {
            libc::kill(libc::getpid(), libc::SIGSTOP);
            Ok(Fork::Child)
        },
        parent => {
            STOPPED.store(child_pid() as i32, Ordering::Relaxed);
            Ok(parent)
        }
    }
}

/// Blocks until `pid` is stopped, without taking its state.
fn wait_until_stopped(pid: u32) {
    loop {
        // SAFETY: an all-zero `siginfo_t` is valid, and `waitid` writes only into it.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        // SAFETY: `pid` is this test's own child; `WNOWAIT` consumes nothing.
        let rc = unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut info,
                libc::WSTOPPED | libc::WNOWAIT,
            )
        };
        if rc == 0 {
            return;
        }
        let e = std::io::Error::last_os_error();
        assert_eq!(e.raw_os_error(), Some(libc::EINTR), "waitid: {e}");
    }
}

/// A child stopped before its move does not hold up another spawn: the start waits for it with
/// `spawn_lock` released.
///
/// Mutant: the start waits for the move under the lock.
#[skuld::test]
fn a_stopped_child_does_not_hold_up_another_spawn() {
    let Some(_done) = own_process(
        test_path!(a_stopped_child_does_not_hold_up_another_spawn),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    static CONTENDED: AtomicBool = AtomicBool::new(false);
    let _contended = crate::child::spawn::fault::on_spawn_lock_contended(|| {
        CONTENDED.store(true, Ordering::SeqCst);
        // SAFETY: a plain system call; the child is this test's own.
        unsafe { libc::kill(STOPPED.load(Ordering::SeqCst), libc::SIGCONT) };
    });
    let other = Rc::new(Cell::new(false));
    let _hook = on_each_block({
        let other = Rc::clone(&other);
        move |block| {
            if block.n != Some(1) {
                return;
            }
            let spawned = std::thread::spawn(|| {
                let mut cmd = crate::Command::new();
                cmd.raw_executable("/usr/bin/true").arg("true");
                cmd.spawn().expect("the other spawn").wait().expect("wait").success()
            })
            .join()
            .expect("the other spawn's thread");
            other.set(spawned);
            let pid = STOPPED.load(Ordering::SeqCst);
            wait_until_stopped(pid.unsigned_abs());
            // SAFETY: a plain system call; the child is this test's own.
            assert_eq!(unsafe { libc::kill(pid, libc::SIGCONT) }, 0);
        }
    });
    let started = start(
        stops_before_sending,
        &suspended("/usr/bin/true"),
        InChild::default(),
        None,
        None,
    );
    assert!(other.get(), "the other spawn did not finish");
    assert!(!CONTENDED.load(Ordering::SeqCst), "the other spawn waited for the lock");
    let (started, _) = started.unwrap_or_else(|failure| panic!("the start failed: {failure:?}"));
    end(started);
}

/// A start-suspended spawn in a process with fds 0 to 2 closed runs its program: no descriptor of the spawn
/// sits in a stdio slot another thread could `dup2` over. Runs in a process of its own, since closing fds is
/// process-wide.
#[skuld::test]
fn a_start_suspended_spawn_with_stdio_closed_runs_its_program() {
    use crate::test_support::marked_tree::null_stdio;

    let Some(done) = own_process(
        test_path!(a_start_suspended_spawn_with_stdio_closed_runs_its_program),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let mut cmd = crate::Command::new();
    cmd.raw_executable("/usr/bin/true").arg("true");
    cmd.stdin(null_stdio()).expect("set stdin");
    cmd.stdout(null_stdio()).expect("set stdout");
    cmd.stderr(null_stdio()).expect("set stderr");
    let restore = crate::test_stdio::RestoreStdio::close(&done, &[0, 1, 2]);
    let status = cmd
        .spawn_suspended_with(crate::SuspendMode::StartSuspended)
        .and_then(|frozen| frozen.resume())
        .and_then(|child| child.wait());
    drop(restore);
    assert!(status.expect("spawn, resume and wait").success());
}

/// A start-suspended program has `SIGPIPE` at its default, as `spawn`'s has, though this process ignores it. A
/// shell that inherited it ignored would outlive the signal it sends itself.
///
/// Mutant: `map_stdio` does not set it back.
#[skuld::test]
fn a_start_suspended_program_has_sigpipe_at_its_default() {
    use std::os::unix::process::ExitStatusExt as _;

    assert!(
        crate::test_support::is_ignored(libc::SIGPIPE),
        "this process ignores SIGPIPE, as a Rust program's runtime does"
    );
    let mut cmd = crate::Command::new();
    cmd.raw_executable("/bin/sh")
        .args(["sh", "-c", "kill -PIPE $$; exit 3"]);
    let status = cmd
        .spawn_suspended_with(crate::SuspendMode::StartSuspended)
        .and_then(|frozen| frozen.resume())
        .and_then(|child| child.wait())
        .expect("spawn, resume and wait");
    assert_eq!(status.signal(), Some(libc::SIGPIPE), "{status:?}");
}

/// A start whose marker could not be installed warns of it with `spawn_lock` released, and starts.
///
/// Mutant: the warn is made under the lock.
#[skuld::test]
fn a_start_that_could_not_mark_itself_warns_with_the_lock_free() {
    use crate::containment::fdmarker::fault::{lock_for_log_assertion, set_fault, Fault};

    crate::log_capture::install();
    let _serialize = lock_for_log_assertion();
    set_fault(Some(Fault::Pipe));
    let mark = crate::log_capture::mark();
    let mut cmd = crate::Command::new();
    cmd.raw_executable("/usr/bin/true").arg("true");
    cmd.contain_with(ContainMode::Session);
    let status = cmd
        .spawn_suspended_with(crate::SuspendMode::StartSuspended)
        .and_then(|frozen| frozen.resume())
        .and_then(|child| child.wait());
    assert!(status.expect("spawn, resume and wait").success());
    assert!(
        crate::log_capture::contains_since(mark, "falling back to the pre-existing containment channel"),
        "the start did not warn"
    );
    assert_eq!(
        crate::log_capture::logged_under_the_lock_since(mark),
        Vec::<String>::new(),
        "logged while the start held the lock"
    );
}
