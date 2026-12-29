//! The hold on the core: each test drives `fork_exec::spawn` with the held spawn's clone and steps that
//! end in [`hold`].

use std::io::{BufRead as _, Read as _};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::path::Path;
use std::process::Stdio;

use rustix::process::{pidfd_open, pidfd_send_signal, waitid, Pid, PidfdFlags, Signal, WaitId, WaitIdOptions};

use super::platform::{exec_through, open, PidfdEdge, HELD_LEN};
use super::{hold, Call, Hold, HoldStep};
use crate::child::spawn::fork_exec::fork_exec_tests::{program, tool};
use crate::child::spawn::fork_exec::signal_tests::platform::{install, refusing};
use crate::child::spawn::fork_exec::{
    spawn, CloneOptions, Failure, Handlers, Progress, Reporter, Spawned, StepFailure,
};
use crate::child::spawn::fork_spawn::{self, hold_kind, KIND_STEP, STEP_EXIT};
use crate::child::spawn::moved_channel::{
    await_move, gate_pair, wake_set, ExecWait, Execed, GateReader, MoveFailed, MoveOutcome,
};
use crate::child::spawn::program::Program;
use crate::child::spawn::spawn_lock;
use crate::child::suspended::{exec_outcome, platform, ResumeFailure};
use crate::error::Error;
use crate::identity::HostKernel;
use crate::os_process::drive::{self, Step, Waitable};
use crate::os_process::linux::fork::{fork_with_pidfd, CloneKind, Fork, ForkFn, NewChild};
use crate::test_child::held_parent;
use crate::test_support::fork_holder::{holder_then_fork, Holder};
use crate::test_support::{blocked_in, exit_status};

/// The system calls a thread blocked in `poll(2)` shows: glibc's `poll` is `ppoll` where there is no
/// `poll` call.
#[cfg(target_arch = "x86_64")]
pub(crate) const POLLS: &[libc::c_long] = &[libc::SYS_poll, libc::SYS_ppoll];
#[cfg(not(target_arch = "x86_64"))]
pub(crate) const POLLS: &[libc::c_long] = &[libc::SYS_ppoll];

type Before<'a> = &'a dyn Fn(Reporter) -> Result<(), StepFailure>;
type After<'a> = &'a dyn Fn() -> Result<(), StepFailure>;

/// The hold of `program`'s spawn, opened as the spawn opens it, with no fd map.
fn opened(program: &Program) -> (OwnedFd, HoldStep) {
    open(
        &HostKernel,
        crate::os_process::linux::fd_walk::open_spawn_proc(&HostKernel, &[]).expect("move /proc"),
        &[],
        program,
        hold_kind(Call::Ready(super::platform::Call::Dup3)),
    )
    .expect("open the hold")
}

/// The held spawn of `program` through `fork`, under `spawn_lock`: `before`, the hold, then `after`.
/// Returns this process's end of the gate and the spawned child.
fn start_held(fork: ForkFn, program: &Program, before: Before<'_>, after: After<'_>) -> (OwnedFd, Spawned) {
    start_held_with(fork, program, opened(program), before, after)
}

/// [`start_held`] with the hold `opened`, whose step's descriptors are closed here once the clone has
/// returned.
fn start_held_with(
    fork: ForkFn,
    program: &Program,
    (gate, step): (OwnedFd, HoldStep),
    before: Before<'_>,
    after: After<'_>,
) -> (OwnedFd, Spawned) {
    let lock = spawn_lock();
    // SAFETY: this thread holds `spawn_lock`, and every step of these tests makes raw system calls only.
    let spawned = unsafe {
        spawn(
            CloneOptions {
                kind: CloneKind::Plain,
                handlers: Handlers::Reset,
                parent_end: Some(gate.as_raw_fd()),
            },
            fork,
            program,
            &[],
            None,
            &mut |reporter| {
                before(reporter)?;
                hold(&step, reporter).map_err(|failed| StepFailure {
                    kind: hold_kind(failed.call),
                    value: failed.errno as u16,
                })?;
                after()
            },
            STEP_EXIT,
        )
    }
    .unwrap_or_else(|e| panic!("the held spawn failed: {e:?}"));
    drop(step);
    drop(lock);
    (gate, spawned)
}

fn nothing(_: Reporter) -> Result<(), StepFailure> {
    Ok(())
}

fn then_nothing() -> Result<(), StepFailure> {
    Ok(())
}

fn held(gate: &OwnedFd, spawned: &mut Spawned) -> MoveOutcome {
    await_move(
        &mut GateReader::new(gate.as_fd(), HELD_LEN),
        &mut spawned.status,
        &mut PidfdEdge(spawned.child.pidfd.as_fd()),
    )
}

/// `touch <marker>`.
fn touch(marker: &Path) -> Program {
    program(
        "/usr/bin/touch",
        &["touch", marker.to_str().expect("a UTF-8 path")],
        &[],
    )
}

/// What the start of the child `pid`'s program gives `resume`, as `resume` reads it.
fn resumed(wait: ExecWait, pid: u32) -> Result<(), ResumeFailure> {
    exec_outcome(drive::run_until_done(&mut platform::ExecWait::new(wait, pid)))
}

/// A wait that looks with its closure until it answers, re-checking on the drive's backoff, with no cap.
struct Until<F>(F);

impl<T, F: FnMut() -> Option<T>> Waitable for Until<F> {
    type Output = T;

    fn look(&mut self) -> Result<Step<'_, T>, Error> {
        Ok((self.0)().map_or(Step::Recheck, Step::Done))
    }
}

pub(crate) fn until<T>(look: impl FnMut() -> Option<T>) -> T {
    drive::run_until_done(&mut Until(look)).expect("a look that cannot fail")
}

/// Panics unless this process may read its children's `/proc/<pid>/syscall`.
pub(crate) fn require_syscall_readable() {
    let cat = crate::test_child::blocker();
    if let Err(e) = blocked_in(&format!("/proc/{}", cat.id()), POLLS) {
        panic!(
            "precondition: this process reads its children's /proc/<pid>/syscall (Yama's \
             kernel.yama.ptrace_scope at most 1, or CAP_SYS_PTRACE): {e}"
        );
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Seen {
    Polling,
    Ended,
}

/// Waits until `child` is blocked in `poll` (the hold) or has ended.
fn polling_or_ended(child: &NewChild) -> Seen {
    until(|| {
        if crate::os_process::poll::is_readable(child.pidfd.as_fd()).expect("look at the child's pidfd") {
            return Some(Seen::Ended);
        }
        match blocked_in(&format!("/proc/{}", child.pid), POLLS) {
            Ok(true) => Some(Seen::Polling),
            Ok(false) => None,
            // A child that began to exit after the look: the next look sees its pidfd readable.
            Err(e) if e.raw_os_error() == Some(libc::EACCES) => None,
            Err(e) => panic!("read the child's syscall: {e}"),
        }
    })
}

/// A held child runs none of the program until its release, and then runs it, and the wait after the
/// release answers once the program's `execve` happened.
///
/// Mutant: the hold returns without waiting for the gate (the child execs and ends before its release).
#[skuld::test]
fn a_held_child_runs_nothing_until_released_then_execs() {
    require_syscall_readable();
    let dir = tempfile::tempdir().expect("tempdir");
    let marker = dir.path().join("ran");
    let (gate, mut spawned) = start_held(fork_with_pidfd, &touch(&marker), &nothing, &then_nothing);
    let outcome = held(&gate, &mut spawned);
    assert!(matches!(outcome, MoveOutcome::Moved), "{outcome:?}");
    assert_eq!(
        polling_or_ended(&spawned.child),
        Seen::Polling,
        "the held child ran on before its release"
    );
    assert!(!marker.exists(), "the program ran before the release");

    let Spawned { child, status } = spawned;
    let wait = Hold::new(gate, status, child.pid as u32)
        .release()
        .expect("the release");
    let started = resumed(wait, child.pid as u32);
    assert!(started.is_ok(), "{started:?}");
    assert_eq!(exit_status(&child), 0);
    assert!(marker.exists(), "the released program ran");
}

/// The records a step writes before the hold are read once the child is held, though the channel moved.
///
/// Mutant: the move starts the status afresh on the new pipe, losing what it read of the old one. (A move
/// that skips the drain survives here, when the wait read the report before the message came:
/// `fork_exec_tests::a_moved_channel_keeps_the_old_records_and_reads_on_from_the_new_pipe` pins it.)
#[skuld::test]
fn the_reports_written_before_the_hold_are_read_when_it_is_held() {
    let report = |reporter: Reporter| {
        // SAFETY: called in the child, by a step.
        unsafe { reporter.report(7) }.map_err(|errno| StepFailure {
            kind: KIND_STEP,
            value: errno as u16,
        })
    };
    let (gate, mut spawned) = start_held(fork_with_pidfd, &tool("/bin/true"), &report, &then_nothing);
    let outcome = held(&gate, &mut spawned);
    assert!(matches!(outcome, MoveOutcome::Moved), "{outcome:?}");
    assert_eq!(spawned.status.reported(), Some(7));
    drop(gate);
    assert_eq!(exit_status(&spawned.child), STEP_EXIT);
}

/// A child whose step fails before its hold is settled by its failure record, which the channel keeps.
///
/// Mutant: the wait does not settle on a failure record (it answers `ExitedUnmoved` once the child exits).
#[skuld::test]
fn a_step_that_fails_before_the_hold_is_settled_not_held() {
    let failing = |_: Reporter| Err(StepFailure { kind: 9, value: 3 });
    let (gate, mut spawned) = start_held(fork_with_pidfd, &tool("/bin/true"), &failing, &then_nothing);
    let outcome = held(&gate, &mut spawned);
    assert!(matches!(outcome, MoveOutcome::Settled), "{outcome:?}");
    assert_eq!(
        spawned.status.progress().unwrap(),
        Progress::Failed(Failure::Step(StepFailure { kind: 9, value: 3 }))
    );
    assert_eq!(exit_status(&spawned.child), STEP_EXIT);
}

/// A child that exits before its hold, while a fork that never execs holds the old channel and the gate's
/// child end open, is seen through its pidfd: neither the channel nor the gate ends.
///
/// Mutant: a readable pidfd is not the answer, so the wait polls again at once (the hook fails it).
/// `the_wait_wakes_on_an_exited_childs_pidfd` pins the pidfd in the poll set.
#[skuld::test]
fn a_child_that_exits_before_its_hold_while_a_fork_holds_the_channel_is_exited_unmoved() {
    let _holder = Holder;
    let exits = |_: Reporter| {
        // SAFETY: a plain system call in the child.
        unsafe { libc::_exit(5) }
    };
    let (gate, mut spawned) = start_held(holder_then_fork, &tool("/bin/true"), &exits, &then_nothing);
    let _hook = crate::wait::block_probe::on_each_block(|block| {
        assert!(block.n < Some(2), "waited again after the child exited");
    });
    let outcome = held(&gate, &mut spawned);
    assert!(matches!(outcome, MoveOutcome::ExitedUnmoved), "{outcome:?}");
    assert_eq!(exit_status(&spawned.child), 5);
}

/// The wait wakes on the child's exit, though neither the gate nor the channel has anything to say.
///
/// Mutant: the poll set leaves the child's pidfd out.
#[skuld::test]
fn the_wait_wakes_on_an_exited_childs_pidfd() {
    let (channel, _channel_write) = std::io::pipe().expect("a pipe");
    let (gate, _child_end) = gate_pair().expect("a gate");
    let this_process = pidfd_open(rustix::process::getpid(), PidfdFlags::empty()).expect("a pidfd of this process");
    let exited = exited_child();
    let ready = |child| {
        let mut set = wake_set(Some(child), channel.as_fd(), Some(gate.as_fd()));
        crate::wait::any_ready_now(&mut set).expect("a look")
    };
    assert!(!ready(this_process.as_fd()), "nothing has happened yet");
    assert!(ready(exited.pidfd.as_fd()), "the child's exit");
    assert_eq!(exit_status(&exited), 0);
}

/// A child that has exited and is not reaped.
fn exited_child() -> NewChild {
    let lock = spawn_lock();
    // SAFETY: this thread holds `spawn_lock`; the child only exits.
    let child = match unsafe { fork_with_pidfd(CloneKind::Plain) }.expect("a fork") {
        // SAFETY: a plain system call in the child.
        Fork::Child => unsafe { libc::_exit(0) },
        Fork::Parent(child) => child,
    };
    drop(lock);
    waitid(
        WaitId::PidFd(child.pidfd.as_fd()),
        WaitIdOptions::EXITED | WaitIdOptions::NOWAIT,
    )
    .expect("waitid");
    child
}

/// Once the gate has ended, before the child does, the wait polls the channel and the child alone: a
/// gate at its end stays readable, and polling it would spin.
///
/// Mutant: the gate is polled after its end (the wait blocks a second time before the child moves; the
/// hook fails it).
#[skuld::test]
fn a_gate_that_ended_before_the_child_did_is_not_polled_again() {
    let program = tool("/bin/true");
    let (gate, step) = opened(&program);
    let child_gate = step.gate.as_raw_fd();
    let (mut witness_read, witness_write) = std::io::pipe().expect("a pipe");
    let (release_read, release_write) = std::io::pipe().expect("a pipe");
    let (w, r, release) = (
        witness_write.as_raw_fd(),
        release_read.as_raw_fd(),
        release_write.as_raw_fd(),
    );
    let ends_the_gate = move |_: Reporter| {
        // SAFETY: `close`, and one-byte `write` and `read` of valid buffers, in the child.
        unsafe {
            // Its copy of the release's write end, so the test's drop ends the read.
            libc::close(release);
            libc::close(child_gate);
            libc::write(w, b"x".as_ptr().cast(), 1);
            let mut byte = 0u8;
            libc::read(r, (&raw mut byte).cast(), 1);
        }
        Ok(())
    };
    let (gate, mut spawned) = start_held_with(fork_with_pidfd, &program, (gate, step), &ends_the_gate, &then_nothing);
    drop((witness_write, release_read));
    // The child has closed its end of the gate, the only one left.
    witness_read.read_exact(&mut [0u8]).expect("the child's witness");

    let tid = rustix::thread::gettid().as_raw_nonzero().get();
    let (first_block, blocked) = std::sync::mpsc::channel::<()>();
    let releaser = std::thread::spawn(move || {
        blocked.recv().expect("the wait's first block");
        until(|| {
            blocked_in(&format!("/proc/self/task/{tid}"), POLLS)
                .expect("read the waiting thread's syscall")
                .then_some(())
        });
        drop(release_write);
    });
    let _hook = crate::wait::block_probe::on_each_block(move |block| match block.n {
        Some(1) => first_block.send(()).expect("the releaser waits"),
        Some(_) => panic!("the wait polled again with nothing new: the gate at its end was polled"),
        None => {}
    });
    let outcome = held(&gate, &mut spawned);
    assert!(matches!(outcome, MoveOutcome::Settled), "{outcome:?}");
    // The hold's send fails on the closed gate.
    let progress = spawned.status.progress().unwrap();
    assert!(
        matches!(
            progress,
            Progress::Failed(Failure::Step(StepFailure { kind, .. }))
                if kind == hold_kind(Call::Ready(super::platform::Call::Sendmsg))
        ),
        "{progress:?}"
    );
    releaser.join().expect("the releaser");
    assert_eq!(exit_status(&spawned.child), STEP_EXIT);
}

/// A fork that never execs, holding the old channel's write end, does not hold the wait for the `execve`:
/// the moved channel's only write end is the child's.
///
/// Mutant: the wait reads on from the old pipe (the holder's copy keeps it open, and the look says to
/// wait).
#[skuld::test]
fn a_held_child_whose_fork_holds_the_old_channel_still_shows_its_exec() {
    let _holder = Holder;
    let (gate, mut spawned) = start_held(holder_then_fork, &tool("/bin/true"), &nothing, &then_nothing);
    let outcome = held(&gate, &mut spawned);
    assert!(matches!(outcome, MoveOutcome::Moved), "{outcome:?}");
    let Spawned { child, status } = spawned;
    let mut wait = Hold::new(gate, status, child.pid as u32)
        .release()
        .expect("the release");
    assert_eq!(exit_status(&child), 0);
    match wait.look().expect("a look") {
        Step::Done(Ok(Execed::Started)) => {}
        Step::Done(Ok(Execed::Garbled(e))) => panic!("the channel is unreadable: {e}"),
        Step::Done(Err(e)) => panic!("the program started, and the look says it did not: {e:?}"),
        Step::Wait(_) | Step::Recheck => panic!("the program started, and the look waits"),
    }
}

/// An `execve` that fails after the release is the error a spawn gives for it, and the program did not
/// start.
///
/// Mutant: an `execve` failure record after the release is read as started.
#[skuld::test]
fn a_failed_exec_after_release_is_the_error_spawn_gives() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("true");
    std::fs::copy("/bin/true", &path).expect("copy /bin/true");
    let program = tool(path.to_str().expect("a UTF-8 path"));
    let (gate, mut spawned) = start_held(fork_with_pidfd, &program, &nothing, &then_nothing);
    let outcome = held(&gate, &mut spawned);
    assert!(matches!(outcome, MoveOutcome::Moved), "{outcome:?}");
    std::fs::remove_file(&path).expect("remove the program");

    let Spawned { child, status } = spawned;
    let pid = child.pid as u32;
    let wait = Hold::new(gate, status, pid).release().expect("the release");
    let cause = match resumed(wait, child.pid as u32) {
        Err(ResumeFailure::NotStarted(cause)) => cause,
        other => panic!("the program did not start: {other:?}"),
    };
    let spawn_gives = Error::from(fork_spawn::failed(pid, Failure::Exec(libc::ENOENT), None));
    match (&cause, &spawn_gives) {
        (Error::Io(cause), Error::Io(spawn_gives)) => {
            assert_eq!(cause.raw_os_error(), Some(libc::ENOENT), "{cause}");
            assert_eq!(cause.kind(), spawn_gives.kind());
            assert_eq!(cause.raw_os_error(), spawn_gives.raw_os_error());
        }
        _ => panic!("{cause:?} is not the error a spawn gives: {spawn_gives:?}"),
    }
    assert_eq!(exit_status(&child), 127);
}

/// A child killed after its release and before its ready record did not start its program, and the wait
/// says so with the error a spawn gives for a child that died before its `execve`.
///
/// Mutant: an end with no ready record is read as started.
#[skuld::test]
fn a_held_child_killed_after_release_before_ready_did_not_start() {
    let (mut witness_read, witness_write) = std::io::pipe().expect("a pipe");
    let (release_read, release_write) = std::io::pipe().expect("a pipe");
    let (w, r) = (witness_write.as_raw_fd(), release_read.as_raw_fd());
    // The hold closes close-on-exec descriptors: the pipes the step after it uses are kept open.
    let keep = move |_: Reporter| {
        for fd in [w, r] {
            // SAFETY: `fcntl` of a descriptor the child holds, and the calling thread's errno.
            if unsafe { libc::fcntl(fd, libc::F_SETFD, 0) } == -1 {
                return Err(StepFailure {
                    kind: KIND_STEP,
                    // SAFETY: the calling thread's errno.
                    value: unsafe { *libc::__errno_location() } as u16,
                });
            }
        }
        Ok(())
    };
    let stalls = move || {
        // SAFETY: one-byte `write` and `read` of valid buffers, in the child.
        unsafe {
            libc::write(w, b"x".as_ptr().cast(), 1);
            let mut byte = 0u8;
            libc::read(r, (&raw mut byte).cast(), 1);
        }
        Ok(())
    };
    let (gate, mut spawned) = start_held(fork_with_pidfd, &tool("/bin/true"), &keep, &stalls);
    let outcome = held(&gate, &mut spawned);
    assert!(matches!(outcome, MoveOutcome::Moved), "{outcome:?}");

    let Spawned { child, status } = spawned;
    let pid = child.pid as u32;
    let wait = Hold::new(gate, status, pid).release().expect("the release");
    witness_read.read_exact(&mut [0u8]).expect("the child's witness");
    pidfd_send_signal(&child.pidfd, Signal::KILL).expect("kill the child");
    let reaped = waitid(WaitId::PidFd(child.pidfd.as_fd()), WaitIdOptions::EXITED)
        .expect("waitid")
        .expect("a status");
    assert_eq!(reaped.terminating_signal(), Some(libc::SIGKILL));

    let cause = match resumed(wait, child.pid as u32) {
        Err(ResumeFailure::NotStarted(cause)) => cause,
        other => panic!("the program did not start: {other:?}"),
    };
    let spawn_gives = Error::from(fork_spawn::died_before_exec(pid));
    match (&cause, &spawn_gives) {
        (Error::Io(cause), Error::Io(spawn_gives)) => {
            assert_eq!(cause.kind(), spawn_gives.kind());
            assert_eq!(cause.to_string(), spawn_gives.to_string());
        }
        _ => panic!("{cause:?} is not the error a spawn gives: {spawn_gives:?}"),
    }
    drop(release_write);
}

/// A message whose descriptor this process has no number for arrives truncated, and is not a hold.
///
/// Mutant: a message without its descriptor is taken as held.
#[skuld::test]
fn a_full_descriptor_table_at_the_gate_message_is_truncated() {
    let Some(done) = crate::test_own_process::own_process(
        crate::test_own_process::test_path!(a_full_descriptor_table_at_the_gate_message_is_truncated),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let dir = tempfile::tempdir().expect("tempdir");
    let marker = dir.path().join("ran");
    let (gate, mut spawned) = start_held(fork_with_pidfd, &touch(&marker), &nothing, &then_nothing);
    let restore = crate::test_child::exhaust_fds(&done);
    let outcome = held(&gate, &mut spawned);
    drop(restore);
    assert!(
        matches!(outcome, MoveOutcome::Failed(MoveFailed::Truncated)),
        "{outcome:?}"
    );
    drop(gate);
    assert_eq!(exit_status(&spawned.child), STEP_EXIT);
    assert!(!marker.exists(), "the program ran");
}

/// A held child whose parent died before its hold ends without running the program. Its hold's send fails
/// on the gate, which nothing holds any longer.
///
/// Pair: [`the_parent_gone_before_the_hold_ends_the_child_unrun_while_a_fork_holds_the_gate`] pins the
/// poll.
#[skuld::test]
fn the_parent_gone_before_the_hold_ends_the_child_unrun() {
    let Some(_done) = crate::test_own_process::own_process(
        crate::test_own_process::test_path!(the_parent_gone_before_the_hold_ends_the_child_unrun),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    parent_gone_before_the_hold(held_parent::Fork::Plain);
}

/// As [`the_parent_gone_before_the_hold_ends_the_child_unrun`], while a fork that never execs holds the
/// dead parent's end of the gate: the gate does not end, and the child sees its parent's end through the
/// parent's pidfd.
///
/// Mutant: the hold polls the gate alone (the child stays in its `poll`, and the wait says so).
#[skuld::test]
fn the_parent_gone_before_the_hold_ends_the_child_unrun_while_a_fork_holds_the_gate() {
    let Some(_done) = crate::test_own_process::own_process(
        crate::test_own_process::test_path!(
            the_parent_gone_before_the_hold_ends_the_child_unrun_while_a_fork_holds_the_gate
        ),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    parent_gone_before_the_hold(held_parent::Fork::Holder);
}

/// Kills [`held_parent`] before its child's hold and checks the orphan ends with the step code, unrun.
/// Becomes a child subreaper first, so the orphans are this process's children.
fn parent_gone_before_the_hold(fork: held_parent::Fork) {
    // SAFETY: `prctl` of this process, which runs this test alone.
    assert_eq!(
        unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) },
        0,
        "PR_SET_CHILD_SUBREAPER"
    );
    require_syscall_readable();
    let dir = tempfile::tempdir().expect("tempdir");
    let marker = dir.path().join("ran");
    let mut fixture = crate::test_child::StdChild::spawn(
        held_parent::ROLE
            .command(&[marker.as_os_str(), fork.arg()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped()),
    )
    .into_inner();
    let stdin = fixture.stdin.take().expect("piped stdin");
    let mut line = String::new();
    std::io::BufReader::new(fixture.stdout.take().expect("piped stdout"))
        .read_line(&mut line)
        .expect("the fixture's report");
    let (pid, holder) = parse_report(&line);
    // Opened while the fixture lives: neither pid can have been reused.
    let open = |pid: i32| pidfd_open(Pid::from_raw(pid).expect("a pid"), PidfdFlags::empty()).expect("pidfd_open");
    let child = open(pid);
    let holder = holder.map(open);

    fixture.kill().expect("kill the fixture");
    fixture.wait().expect("reap the fixture");
    drop(stdin);
    let fate = until(|| {
        let waited = waitid(
            WaitId::PidFd(child.as_fd()),
            WaitIdOptions::EXITED | WaitIdOptions::NOHANG,
        )
        .expect("waitid of the orphan");
        if let Some(status) = waited {
            return Some(Ok(status.exit_status()));
        }
        let stat = std::fs::read(format!("/proc/{pid}/stat")).expect("the orphan's stat");
        let sleeping = crate::identity::stat_parse::parse_state(&stat) == Some(b'S');
        let polling = match blocked_in(&format!("/proc/{pid}"), POLLS) {
            Ok(polling) => polling,
            // A child that began to exit after the look: the next look reaps it.
            Err(e) if e.raw_os_error() == Some(libc::EACCES) => false,
            Err(e) => panic!("read the orphan's syscall: {e}"),
        };
        (sleeping && polling).then_some(Err("held with its parent gone"))
    });
    if let Some(holder) = holder {
        pidfd_send_signal(&holder, Signal::KILL).expect("kill the holder");
        waitid(WaitId::PidFd(holder.as_fd()), WaitIdOptions::EXITED).expect("reap the holder");
    }
    assert_eq!(fate, Ok(Some(STEP_EXIT)));
    assert!(!marker.exists(), "the program ran");
}

/// The child's pid and the holder's, if any, from `pid=<child> holder=<pid|->`.
fn parse_report(line: &str) -> (i32, Option<i32>) {
    let mut fields = line.split_whitespace();
    let mut field = |name: &str| {
        let field = fields.next().unwrap_or_else(|| panic!("no {name} in {line:?}"));
        field
            .strip_prefix(name)
            .and_then(|f| f.strip_prefix('='))
            .unwrap_or_else(|| panic!("no {name} in {line:?}"))
            .to_owned()
    };
    let pid = field("pid").parse().expect("the child's pid");
    let holder = field("holder");
    (pid, (holder != "-").then(|| holder.parse().expect("the holder's pid")))
}

/// A release on the gate is read before this process's end: a child that finds both is released. (Which
/// of the two one `poll` reports cannot be forced, so this pins the rule: the gate is read first.)
///
/// Mutant: a readable pidfd of this process ends the hold before the gate is read.
#[skuld::test]
fn a_release_sent_before_this_process_ended_is_read_first() {
    let dir = tempfile::tempdir().expect("tempdir");
    let marker = dir.path().join("ran");
    let program = touch(&marker);
    let (gate, mut step) = opened(&program);
    // This process's end, as the child sees it: a pidfd that is readable already.
    let ended = exited_child();
    step.platform.this_process = ended.pidfd.try_clone().expect("a copy of the pidfd");
    let sent = rustix::net::send(&gate, &[super::RELEASE], rustix::net::SendFlags::NOSIGNAL);
    assert_eq!(sent, Ok(1), "the release");
    let (gate, mut spawned) = start_held_with(fork_with_pidfd, &program, (gate, step), &nothing, &then_nothing);
    let outcome = held(&gate, &mut spawned);
    assert!(matches!(outcome, MoveOutcome::Moved), "{outcome:?}");
    let Spawned { child, status } = spawned;
    let pid = child.pid as u32;
    let started = resumed(ExecWait::new(status, pid), pid);
    assert!(started.is_ok(), "the released child ended unrun: {started:?}");
    assert_eq!(exit_status(&child), 0);
    assert!(marker.exists(), "the released program ran");
    assert_eq!(exit_status(&ended), 0);
}

/// The held spawn of `/bin/true`, whose first step installs a seccomp filter that refuses each of `calls`
/// with `EPERM`; the child is held.
fn held_refusing(calls: &[libc::c_long]) -> (OwnedFd, Spawned) {
    let mut filters: Vec<_> = calls.iter().map(|&nr| refusing(nr, &[])).collect();
    let programs: Vec<libc::sock_fprog> = filters
        .iter_mut()
        .map(|filter| libc::sock_fprog {
            len: filter.len() as u16,
            filter: filter.as_mut_ptr(),
        })
        .collect();
    let refuse = |_: Reporter| {
        for program in &programs {
            // SAFETY: a program `programs` and `filters` keep alive across the clone; raw `prctl`s.
            unsafe { install(program) }.map_err(|errno| StepFailure {
                kind: KIND_STEP,
                value: errno as u16,
            })?;
        }
        Ok(())
    };
    let (gate, mut spawned) = start_held(fork_with_pidfd, &tool("/bin/true"), &refuse, &then_nothing);
    let outcome = held(&gate, &mut spawned);
    assert!(matches!(outcome, MoveOutcome::Moved), "{outcome:?}");
    (gate, spawned)
}

/// Checks that `wait` gives `resume` the error a spawn gives for the hold's `call` in the child `pid`
/// refused with `EPERM`.
fn assert_refused(wait: ExecWait, pid: u32, call: Call) {
    let cause = match resumed(wait, pid) {
        Err(ResumeFailure::NotStarted(cause)) => cause,
        other => panic!("the program did not start: {other:?}"),
    };
    let refused = Failure::Step(StepFailure {
        kind: hold_kind(call),
        value: libc::EPERM as u16,
    });
    let spawn_gives = Error::from(fork_spawn::failed(pid, refused, None));
    assert_eq!(
        crate::error::Report(&cause).to_string(),
        crate::error::Report(&spawn_gives).to_string()
    );
    assert_eq!(crate::error::first_os_code(&cause), Some(libc::EPERM), "{cause:?}");
    assert!(matches!(cause, Error::Io(_)), "{cause:?}");
}

/// A read of the gate that fails once the child is held is the hold's failure: a record on the moved
/// channel, which the wait after the release reads.
///
/// Mutant: the failed read ends the child with no record.
#[skuld::test]
fn a_failed_read_of_the_gate_after_the_move_is_the_holds_failure() {
    let (gate, Spawned { child, status }) = held_refusing(&[libc::SYS_recvfrom]);
    let pid = child.pid as u32;
    // The release wakes the child's `poll`, and its read of the gate is refused.
    let wait = Hold::new(gate, status, pid).release().expect("the release");
    assert_refused(wait, pid, Call::Recv);
    assert_eq!(exit_status(&child), STEP_EXIT);
}

/// A `poll` that fails once the child is held is the hold's failure, on the moved channel; the release,
/// sent once the child has ended, gives the wait, which reads it.
///
/// Mutants: the failed `poll` ends the child with no record; a release that finds the child's end of the
/// gate gone is an error.
#[skuld::test]
fn a_failed_poll_after_the_move_is_the_holds_failure_and_the_release_reads_it() {
    let (gate, Spawned { child, status }) = held_refusing(POLLS);
    let pid = child.pid as u32;
    waitid(
        WaitId::PidFd(child.pidfd.as_fd()),
        WaitIdOptions::EXITED | WaitIdOptions::NOWAIT,
    )
    .expect("waitid");
    let wait = match Hold::new(gate, status, pid).release() {
        Ok(wait) => wait,
        Err(e) => panic!("the release of an ended child is its wait, not an error: {e}"),
    };
    assert_refused(wait, pid, Call::Poll);
    assert_eq!(exit_status(&child), STEP_EXIT);
}

/// The hold closes the close-on-exec descriptors the child inherited, as the `execve` would: a pipe this
/// process made before the clone ends while the child is held.
///
/// Mutant: the hold closes nothing.
#[skuld::test]
fn a_held_child_has_closed_its_close_on_exec_descriptors() {
    let (read, write) = std::io::pipe().expect("a pipe");
    crate::pipe::set_nonblocking(&read).expect("a non-blocking read end");
    let (gate, mut spawned) = start_held(fork_with_pidfd, &tool("/bin/true"), &nothing, &then_nothing);
    drop(write);
    let outcome = held(&gate, &mut spawned);
    assert!(matches!(outcome, MoveOutcome::Moved), "{outcome:?}");
    assert_eq!(
        rustix::io::read(&read, &mut [0u8; 1][..]),
        Ok(0),
        "the held child keeps the pipe's write end open"
    );
    drop(gate);
    assert_eq!(exit_status(&spawned.child), STEP_EXIT);
}

/// A program given as `/proc/self/fd/N` of a close-on-exec descriptor runs once released.
///
/// Mutant: the hold keeps no descriptor for the program's path.
#[skuld::test]
fn a_held_program_given_through_proc_self_fd_runs() {
    runs_through("/proc/self/fd/");
}

/// As [`a_held_program_given_through_proc_self_fd_runs`], as `/dev/fd/N`.
#[skuld::test]
fn a_held_program_given_through_dev_fd_runs() {
    runs_through("/dev/fd/");
}

/// Spawns `/bin/true` held, as `<form>N` of a close-on-exec descriptor `N` of it, releases it, and checks
/// that it ran.
fn runs_through(form: &str) {
    let file = std::fs::File::open("/bin/true").expect("open /bin/true");
    let program = tool(&format!("{form}{}", file.as_raw_fd()));
    let (gate, mut spawned) = start_held(fork_with_pidfd, &program, &nothing, &then_nothing);
    let outcome = held(&gate, &mut spawned);
    assert!(matches!(outcome, MoveOutcome::Moved), "{outcome:?}");
    let Spawned { child, status } = spawned;
    let wait = Hold::new(gate, status, child.pid as u32)
        .release()
        .expect("the release");
    let started = resumed(wait, child.pid as u32);
    assert!(started.is_ok(), "{started:?}");
    assert_eq!(exit_status(&child), 0);
}

/// The descriptor a program's path names, by the path's form.
#[skuld::test]
fn the_descriptor_a_programs_path_names() {
    for (path, fd) in [
        ("/proc/self/fd/7", Some(7)),
        ("/proc/thread-self/fd/7", Some(7)),
        ("/dev/fd/7", Some(7)),
        ("/proc/self/fd/7/bin/tool", Some(7)),
        ("//proc/self/fd/7", Some(7)),
        ("/proc/self/./fd/7", Some(7)),
        ("/proc/self/fd/7/", Some(7)),
        ("/proc/self/fd/7/../tool", None),
        ("/proc/self/../self/fd/7", None),
        ("/proc/1/fd/7", None),
        ("proc/self/fd/7", None),
        ("./dev/fd/7", None),
        ("/proc/self/fd/07", None),
        ("/proc/self/fd/+7", None),
        ("/proc/self/fd/99999999999", None),
        ("/proc/self/fd", None),
        ("/proc/self/fdinfo/7", None),
        ("/bin/true", None),
    ] {
        assert_eq!(exec_through(Path::new(path)), fd, "{path}");
    }
}

/// A child that ends before its hold, with no record and no other copy of the channel, is settled by the
/// channel's end.
///
/// Mutant: the channel's end is not the answer (the wait answers `ExitedUnmoved` once the exit shows).
#[skuld::test]
fn a_child_that_ends_before_its_hold_is_settled_by_the_channels_end() {
    let exits = |_: Reporter| {
        // SAFETY: a plain system call in the child.
        unsafe { libc::_exit(5) }
    };
    let (gate, mut spawned) = start_held(fork_with_pidfd, &tool("/bin/true"), &exits, &then_nothing);
    let outcome = held(&gate, &mut spawned);
    assert!(matches!(outcome, MoveOutcome::Settled), "{outcome:?}");
    assert_eq!(spawned.status.progress().unwrap(), Progress::Ended { ready: false });
    assert_eq!(exit_status(&spawned.child), 5);
}

/// A child already held when the wait begins is held: the wait reads its message before the end of the
/// old channel, which the move closed.
///
/// Mutant: the channel's end is the answer before the gate is read.
#[skuld::test]
fn a_child_held_before_the_wait_begins_is_held() {
    require_syscall_readable();
    let (gate, mut spawned) = start_held(fork_with_pidfd, &tool("/bin/true"), &nothing, &then_nothing);
    assert_eq!(polling_or_ended(&spawned.child), Seen::Polling);
    let outcome = held(&gate, &mut spawned);
    assert!(matches!(outcome, MoveOutcome::Moved), "{outcome:?}");
    drop(gate);
    assert_eq!(exit_status(&spawned.child), STEP_EXIT);
}

/// A channel that arrives in a stdio slot, with no number above stdio free to move it to, is
/// `Unmovable`, and the child stays unrun.
///
/// Mutant: an unmovable channel is `Unknown`.
#[skuld::test]
fn a_channel_with_no_number_above_stdio_is_unmovable() {
    let Some(done) = crate::test_own_process::own_process(
        crate::test_own_process::test_path!(a_channel_with_no_number_above_stdio_is_unmovable),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    require_syscall_readable();
    let dir = tempfile::tempdir().expect("tempdir");
    let marker = dir.path().join("ran");
    let (gate, mut spawned) = start_held(fork_with_pidfd, &touch(&marker), &nothing, &then_nothing);
    // The message is on the gate before the numbers run out.
    assert_eq!(polling_or_ended(&spawned.child), Seen::Polling);
    let stdio = crate::test_child::close_stdio_keeping_a_copy();
    let lowest_free = rustix::io::fcntl_dupfd_cloexec(&gate, 3).expect("a number above stdio");
    let limit = crate::test_child::lower_fd_limit(&done, lowest_free.as_raw_fd() as libc::rlim_t);
    drop(lowest_free);
    let outcome = held(&gate, &mut spawned);
    drop(limit);
    drop(stdio);
    assert!(
        matches!(outcome, MoveOutcome::Failed(MoveFailed::Unmovable(_))),
        "{outcome:?}"
    );
    drop(gate);
    assert_eq!(exit_status(&spawned.child), STEP_EXIT);
    assert!(!marker.exists(), "the program ran");
}
