use std::cell::RefCell;
use std::ffi::{CStr, CString, OsString};
use std::os::fd::{AsFd, AsRawFd, IntoRawFd, OwnedFd};
use std::sync::atomic::{AtomicI32, AtomicPtr, Ordering};

use rustix::process::{pidfd_send_signal, waitid, Signal, WaitId, WaitIdOptions};

use super::{
    channel, kernel_sigaction, set_thread_mask, spawn, CloneOptions, Failure, Handlers, KernelSigAction, Progress,
    Record, RefusalKind, Reporter, SpawnError, Spawned, Status, StepFailure,
};
use crate::child::spawn::program::Program;
use crate::child::spawn::spawn_lock;
use crate::os_process::linux::fork::{fails_with, fork_with_pidfd, CloneKind, Fork, ForkFn, NewChild};
use crate::test_own_process::{own_process, test_path};
use crate::test_support::{close_every_descriptor_above_stdio, exit_status, settled};
use crate::Command;

type Steps<'a> = &'a dyn Fn() -> Result<(), StepFailure>;
type ReportingSteps<'a> = &'a dyn Fn(Reporter) -> Result<(), StepFailure>;

/// The exec of the file `path`, found as a spawn finds it, with `argv` and exactly the environment `env`.
fn program(path: &str, argv: &[&str], env: &[(&str, &str)]) -> Program {
    let mut cmd = Command::new();
    cmd.executable(path).args(argv);
    let env = env.iter().map(|(k, v)| (OsString::from(k), OsString::from(v)));
    crate::test_support::program(&cmd, env.collect())
}

fn tool(path: &str) -> Program {
    program(path, &[path], &[])
}

/// The exit code of a child whose step failed, as these tests give it to `spawn`: not the 127 of a
/// failed `execve`.
const STEP_EXIT: i32 = 117;

/// A spawn of `program` through `fork`, under `spawn_lock`.
fn start(kind: CloneKind, fork: ForkFn, program: &Program, steps: Steps<'_>) -> Result<Spawned, SpawnError> {
    start_reporting(kind, fork, program, &|_| steps())
}

/// [`start`] for steps that report: they are given the child's [`Reporter`].
fn start_reporting(
    kind: CloneKind,
    fork: ForkFn,
    program: &Program,
    steps: ReportingSteps<'_>,
) -> Result<Spawned, SpawnError> {
    start_with(kept(kind), fork, program, steps)
}

/// [`start_reporting`] with the clone's `options`.
fn start_with(
    options: CloneOptions,
    fork: ForkFn,
    program: &Program,
    steps: ReportingSteps<'_>,
) -> Result<Spawned, SpawnError> {
    let _lock = spawn_lock();
    // SAFETY: this thread holds `spawn_lock`, and every `steps` of these tests makes raw system calls
    // only.
    unsafe { spawn(options, fork, program, &[], &mut |reporter| steps(reporter), STEP_EXIT) }
}

/// The clone that keeps this process's handlers and closes nothing of the parent's.
fn kept(kind: CloneKind) -> CloneOptions {
    CloneOptions {
        kind,
        handlers: Handlers::Kept,
        parent_end: None,
    }
}

/// The held spawn's clone.
fn reset() -> CloneOptions {
    CloneOptions {
        kind: CloneKind::Plain,
        handlers: Handlers::Reset,
        parent_end: None,
    }
}

fn started(kind: CloneKind, program: &Program, steps: Steps<'_>) -> Spawned {
    start(kind, fork_with_pidfd, program, steps)
        .unwrap_or_else(|e| panic!("the spawn of a {kind:?} child failed: {e:?}"))
}

fn started_reporting(kind: CloneKind, program: &Program, steps: ReportingSteps<'_>) -> Spawned {
    start_reporting(kind, fork_with_pidfd, program, steps)
        .unwrap_or_else(|e| panic!("the spawn of a {kind:?} child failed: {e:?}"))
}

fn started_with(options: CloneOptions, program: &Program, steps: ReportingSteps<'_>) -> Spawned {
    start_with(options, fork_with_pidfd, program, steps)
        .unwrap_or_else(|e| panic!("the spawn of a {options:?} child failed: {e:?}"))
}

/// The signal the child died of, reaped through its pidfd.
fn terminating_signal(child: &NewChild) -> Option<i32> {
    let done = waitid(WaitId::PidFd(child.pidfd.as_fd()), WaitIdOptions::EXITED)
        .expect("waitid on the pidfd")
        .expect("a blocking wait returns a status");
    done.terminating_signal()
}

// Status ---------------------------------------------------------------------------------------

fn write_record(writer: &OwnedFd, record: Record) {
    let written = rustix::io::write(writer, &record.encode()).expect("write a record");
    assert_eq!(written, 4);
}

/// The status read end must not block, so that a read of a pipe with nothing in it answers at once. A
/// blocking one would wait for a record, or for the end, which another thread's fork-without-exec can
/// keep from coming; this fails first, before any read can hang.
fn assert_nonblocking(status: &Status) {
    let flags = rustix::fs::fcntl_getfl(status.as_fd()).unwrap();
    assert!(
        flags.contains(rustix::fs::OFlags::NONBLOCK),
        "the status read end must not block"
    );
}

/// The records come out in the order they went in, a failure ends the reading and stays the answer,
/// and the pipe's end says whether a ready record came first.
///
/// Mutants: a record is decoded as another; a failure is forgotten by the next read; the end ignores
/// the ready record; the read end blocks.
#[skuld::test]
fn the_status_reads_records_in_order_and_a_failure_sticks() {
    let (mut status, writer) = channel(CloneKind::Plain, &[]).expect("a channel");
    assert_nonblocking(&status);
    assert_eq!(status.progress().unwrap(), Progress::Pending);
    write_record(&writer, Record::Ready);
    assert_eq!(status.progress().unwrap(), Progress::Ready);
    assert_eq!(status.progress().unwrap(), Progress::Ready);
    write_record(&writer, Record::Exec(libc::ENOENT as u16));
    let failed = Progress::Failed(Failure::Exec(libc::ENOENT));
    assert_eq!(status.progress().unwrap(), failed);
    assert_eq!(status.progress().unwrap(), failed, "a failure is the answer for good");

    let (mut status, writer) = channel(CloneKind::Plain, &[]).expect("a channel");
    write_record(&writer, Record::Ready);
    write_record(
        &writer,
        Record::Step(StepFailure {
            kind: 3,
            value: libc::EACCES as u16,
        }),
    );
    assert_eq!(
        status.progress().unwrap(),
        Progress::Failed(Failure::Step(StepFailure {
            kind: 3,
            value: libc::EACCES as u16
        })),
        "both records are in the pipe: the failure is the answer"
    );

    let (mut status, writer) = channel(CloneKind::Plain, &[]).expect("a channel");
    drop(writer);
    assert_eq!(status.progress().unwrap(), Progress::Ended { ready: false });
    let (mut status, writer) = channel(CloneKind::Plain, &[]).expect("a channel");
    write_record(&writer, Record::Ready);
    drop(writer);
    assert_eq!(status.progress().unwrap(), Progress::Ended { ready: true });
}

/// `garbage` written to a channel is a bug in debug builds and an error without them, and the channel
/// is unusable for good: a whole record written after it is not decoded.
fn assert_garbage_ends_the_channel(garbage: &[u8]) {
    let (mut status, writer) = channel(CloneKind::Plain, &[]).expect("a channel");
    rustix::io::write(&writer, garbage).unwrap();
    let first = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| status.progress()));
    if cfg!(debug_assertions) {
        assert!(first.is_err(), "{garbage:?} is a bug in debug builds");
    } else {
        assert_eq!(first.unwrap().unwrap_err().kind(), std::io::ErrorKind::InvalidData);
    }
    write_record(&writer, Record::Ready);
    assert_eq!(
        status.progress().unwrap_err().kind(),
        std::io::ErrorKind::InvalidData,
        "a whole record after {garbage:?} is not decoded"
    );
    assert!(status.could_have_started().is_err());
}

/// The child writes each record in one write of four bytes, which a pipe keeps whole, so a short read
/// means something else wrote to the channel, and the bytes after it cannot be told from a record.
///
/// Mutant: a read after a short one decodes what follows it.
#[skuld::test]
fn a_short_status_read_ends_the_channel_as_an_error() {
    assert_garbage_ends_the_channel(&[1, 2]);
}

/// A record whose kind is neither one the core reserves nor a step kind (a `u8`) is not the child's
/// either: it ends the channel as an error, not as a failure of some kind.
///
/// Mutant: an out-of-range kind is decoded as a step failure, its kind cut to eight bits.
#[skuld::test]
fn a_record_of_no_kind_ends_the_channel_as_an_error() {
    assert_garbage_ends_the_channel(&(0x0100u32 << 16 | 7).to_ne_bytes());
}

// Spawn ----------------------------------------------------------------------------------------

/// A program that does not exist ends in an exec failure record carrying the errno, whichever the
/// kind, and the child is gone with exit status 127. For the vfork kind the record is in the pipe when
/// the spawn returns.
///
/// Mutants: the errno is not the exec's; the failure is not written; the record is read before the
/// child has written it (vfork: not suspended, see the next test).
#[skuld::test]
fn an_exec_that_fails_gives_its_errno_record() {
    // Exactly named, so that no search refuses it before the exec.
    let mut cmd = Command::new();
    cmd.raw_executable("/nonexistent/cosca-b5-core").arg("cosca-b5-core");
    let missing = crate::test_support::program(&cmd, Vec::new());
    for kind in [CloneKind::Vfork, CloneKind::Plain] {
        let mut spawned = started(kind, &missing, &|| Ok(()));
        let progress = if kind == CloneKind::Vfork {
            spawned.status.progress().unwrap()
        } else {
            settled(&mut spawned.status)
        };
        assert_eq!(progress, Progress::Failed(Failure::Exec(libc::ENOENT)), "{kind:?}");
        assert!(!spawned.status.could_have_started().unwrap(), "{kind:?}");
        assert_eq!(exit_status(&spawned.child), 127, "{kind:?}");
    }
}

/// Every record decodes to what was encoded, kind by kind: the wire carries nothing a record holds beyond
/// its kind and its 16 bits.
///
/// Mutants: a kind is decoded as another; a record is encoded under another's kind.
#[skuld::test]
fn every_record_decodes_to_what_was_encoded() {
    let step = StepFailure {
        kind: 3,
        value: libc::EACCES as u16,
    };
    for record in [
        Record::Ready,
        Record::Reported(9),
        Record::Step(step),
        Record::Exec(libc::ENOENT as u16),
        Record::Reset(libc::EPERM as u16),
    ] {
        assert_eq!(Record::decode(record.encode()), Ok(record), "{record:?}");
    }
}

/// A step that fails ends the child before the program, with its own record and the exit code the
/// caller gave, which is not an exec failure's 127.
///
/// Mutants: the step's failure is written as an exec failure; the exec runs after a failed step; the
/// child exits 127 after a failed step.
#[skuld::test]
fn a_step_that_fails_gives_its_record_and_the_program_never_runs() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("ran");
    let ran = program(
        "/bin/sh",
        &["sh", "-c", "echo > \"$1\"", "sh", marker.to_str().unwrap()],
        &[],
    );
    let failure = StepFailure {
        kind: 9,
        value: libc::EACCES as u16,
    };
    for kind in [CloneKind::Vfork, CloneKind::Plain] {
        let mut spawned = started(kind, &ran, &|| Err(failure));
        assert_eq!(
            settled(&mut spawned.status),
            Progress::Failed(Failure::Step(failure)),
            "{kind:?}"
        );
        assert_eq!(
            exit_status(&spawned.child),
            STEP_EXIT,
            "{kind:?}: a failed step ends the child with the caller's code, not an exec failure's 127"
        );
        assert!(!marker.exists(), "{kind:?}: the program ran");
    }
}

/// A child that ends before its ready record did not start the program. For the vfork kind the spawn
/// has returned by then, and the pipe may or may not have closed yet: either way it is "not started".
///
/// Mutant: the absence of a ready record reads as "started".
#[skuld::test]
fn a_child_that_dies_before_ready_is_not_started() {
    let program = tool("/bin/true");
    let mut spawned = started(CloneKind::Vfork, &program, &|| {
        // SAFETY: a plain system call.
        unsafe { libc::_exit(5) }
    });
    let progress = spawned.status.progress().unwrap();
    assert!(
        matches!(progress, Progress::Pending | Progress::Ended { ready: false }),
        "{progress:?}"
    );
    assert!(!spawned.status.could_have_started().unwrap(), "{progress:?}");
    assert_eq!(exit_status(&spawned.child), 5);
    assert_eq!(settled(&mut spawned.status), Progress::Ended { ready: false });
}

/// A child that wrote its ready record and execed is started, and the program ran: it exits with its
/// own status, which the pipe's end does not carry.
///
/// Mutants: the ready record is not written; the exec is not attempted.
#[skuld::test]
fn a_child_that_was_ready_and_execed_is_started() {
    let exits_3 = program("/bin/sh", &["sh", "-c", "exit 3"], &[]);
    for kind in [CloneKind::Vfork, CloneKind::Plain] {
        let mut spawned = started(kind, &exits_3, &|| Ok(()));
        let progress = settled(&mut spawned.status);
        assert_eq!(progress, Progress::Ended { ready: true }, "{kind:?}");
        assert!(spawned.status.could_have_started().unwrap(), "{kind:?}");
        assert_eq!(exit_status(&spawned.child), 3, "{kind:?}");
    }
}

/// The vfork kind returns only after the child has run its steps and execed, so what the steps wrote
/// is already there: no wait, no timing. The kernel suspends the parent until the child's exec. The
/// plain kind does not: its parent returns while the child is held in its steps, before it wrote.
///
/// Mutants: the vfork kind clones without `CLONE_VFORK` (the byte is missing at return in nearly every
/// run), or with `CLONE_VM` (the child runs on the parent's stack, and the test process dies of
/// `SIGSEGV`). The plain kind cloned with `CLONE_VFORK` never returns: the child is held for a release
/// only the returned parent gives.
#[skuld::test]
fn the_vfork_kind_returns_only_after_the_child_ran_its_steps() {
    let program = tool("/bin/true");
    let (witness_read, witness_write) = nonblocking_pipe();
    let w = witness_write.as_raw_fd();
    let spawned = start(CloneKind::Vfork, fork_with_pidfd, &program, &move || {
        // SAFETY: a one-byte write of a valid buffer.
        unsafe { libc::write(w, b"x".as_ptr().cast(), 1) };
        Ok(())
    })
    .unwrap_or_else(|e| panic!("the vfork spawn failed: {e:?}"));
    let mut byte = [0u8; 1];
    assert_eq!(
        rustix::io::read(&witness_read, &mut byte),
        Ok(1),
        "the spawn returned before the child ran its steps"
    );
    exit_status(&spawned.child);

    let (witness_read, witness_write) = nonblocking_pipe();
    let w = witness_write.as_raw_fd();
    let (release_read, release_write) = std::io::pipe().unwrap();
    let held = held_until_released(&release_read, &release_write);
    let spawned = start(CloneKind::Plain, fork_with_pidfd, &program, &move || {
        held()?;
        // SAFETY: a one-byte write of a valid buffer.
        unsafe { libc::write(w, b"x".as_ptr().cast(), 1) };
        Ok(())
    })
    .unwrap_or_else(|e| panic!("the plain spawn failed: {e:?}"));
    assert_eq!(
        rustix::io::read(&witness_read, &mut byte),
        Err(rustix::io::Errno::AGAIN),
        "the plain child ran its steps past the hold before the parent released it"
    );
    drop(release_write);
    assert_eq!(exit_status(&spawned.child), 0);
    assert_eq!(rustix::io::read(&witness_read, &mut byte), Ok(1));
}

/// A pipe whose read end does not block.
fn nonblocking_pipe() -> (std::io::PipeReader, std::io::PipeWriter) {
    let (read, write) = std::io::pipe().unwrap();
    let flags = rustix::fs::fcntl_getfl(&read).unwrap() | rustix::fs::OFlags::NONBLOCK;
    rustix::fs::fcntl_setfl(&read, flags).unwrap();
    (read, write)
}

thread_local! {
    static HOLDER: RefCell<Option<NewChild>> = const { RefCell::new(None) };
}

/// A fork that first makes a child which never execs and holds a copy of every descriptor the spawn
/// has made so far, the status pipe's write end among them: another thread's fork-without-exec.
unsafe fn holder_then_fork(kind: CloneKind) -> Result<Fork, i32> {
    // SAFETY: the caller's contract; the holder pauses for ever, which is async-signal-safe.
    match unsafe { fork_with_pidfd(CloneKind::Plain) }? {
        Fork::Child => loop {
            // SAFETY: a plain system call.
            unsafe { libc::pause() };
        },
        Fork::Parent(holder) => HOLDER.with(|h| *h.borrow_mut() = Some(holder)),
    }
    // SAFETY: the caller's contract.
    unsafe { fork_with_pidfd(kind) }
}

/// Ends the holder when the test does.
struct Holder;

impl Drop for Holder {
    fn drop(&mut self) {
        if let Some(holder) = HOLDER.with(|h| h.borrow_mut().take()) {
            pidfd_send_signal(&holder.pidfd, Signal::KILL).expect("kill the holder");
            exit_status_or_signal(&holder);
        }
    }
}

fn exit_status_or_signal(child: &NewChild) {
    waitid(WaitId::PidFd(child.pidfd.as_fd()), WaitIdOptions::EXITED)
        .expect("waitid on the pidfd")
        .expect("a blocking wait returns a status");
}

/// A copy of the status pipe's write end in a process that never execs keeps the pipe from ending, so
/// the spawn does not wait for the end: it reads what is there, without blocking. The ready record is
/// there, and that is "started".
///
/// Mutants: the status read end is blocking (this fails by assertion before it can hang); the ready
/// record is not written. A read that waits for the pipe's end would hang here, and no assertion can
/// say that: the non-blocking read end is what the test pins.
#[skuld::test]
fn a_fork_without_exec_holding_the_channel_does_not_hold_the_return() {
    let _holder = Holder;
    let program = tool("/bin/true");
    let mut spawned = start(CloneKind::Vfork, holder_then_fork, &program, &|| Ok(())).expect("the vfork spawn returns");
    assert_nonblocking(&spawned.status);
    let progress = spawned.status.progress().unwrap();
    assert_eq!(
        progress,
        Progress::Ready,
        "the pipe has a second writer, so it has not ended"
    );
    assert!(spawned.status.could_have_started().unwrap());
    exit_status(&spawned.child);
}

/// A clone refused with `ENOSYS` or `EPERM` means the kernel or its filter cannot make a child with a
/// pidfd: `Unsupported`. Any other errno is the fork's own.
///
/// Mutants: a refusal is `Fork`; every errno is `Unsupported`.
#[skuld::test]
fn a_refused_clone_is_unsupported() {
    let program = tool("/bin/true");
    for kind in [CloneKind::Vfork, CloneKind::Plain] {
        let enosys = start(kind, |_| fails_with(libc::ENOSYS), &program, &|| Ok(())).err();
        assert!(
            matches!(enosys, Some(SpawnError::Unsupported(RefusalKind::Enosys))),
            "{kind:?}: {enosys:?}"
        );
        let eperm = start(kind, |_| fails_with(libc::EPERM), &program, &|| Ok(())).err();
        assert!(
            matches!(eperm, Some(SpawnError::Unsupported(RefusalKind::Eperm))),
            "{kind:?}: {eperm:?}"
        );
        let other = start(kind, |_| fails_with(libc::EAGAIN), &program, &|| Ok(())).err();
        assert!(
            matches!(other, Some(SpawnError::Fork(libc::EAGAIN))),
            "{kind:?}: {other:?}"
        );
    }
}

/// The child's environment is exactly the block the parent built: what the child reads from
/// `/proc/<pid>/environ` is that block, with none of the parent's variables.
///
/// Mutants: the child inherits the parent's environment; a variable is dropped or reordered.
#[skuld::test]
fn the_child_gets_exactly_the_env_block_built_in_the_parent() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("environ");
    let dump = program(
        "/bin/sh",
        &["sh", "-c", "cat /proc/$$/environ > \"$1\"", "sh", out.to_str().unwrap()],
        &[("COSCA_B5_ONE", "1"), ("COSCA_B5_TWO", "two words")],
    );
    let spawned = started(CloneKind::Vfork, &dump, &|| Ok(()));
    assert_eq!(exit_status(&spawned.child), 0);
    assert_eq!(
        std::fs::read(&out).unwrap(),
        b"COSCA_B5_ONE=1\0COSCA_B5_TWO=two words\0"
    );
}

/// With no descriptor to spare the channel cannot be made, and that is its own answer: no child
/// exists, and the errno is the pipe's.
///
/// Mutant: the pipe's failure is reported as a fork failure.
#[skuld::test]
fn a_full_fd_table_is_a_pipe_error() {
    let Some(done) = crate::test_own_process::own_process(
        crate::test_own_process::test_path!(a_full_fd_table_is_a_pipe_error),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let program = tool("/bin/true");
    let _restore = crate::test_child::exhaust_fds(&done);
    let refused = start(CloneKind::Plain, fork_with_pidfd, &program, &|| Ok(())).err();
    assert!(matches!(refused, Some(SpawnError::Pipe(libc::EMFILE))), "{refused:?}");
}

/// The signal a program died of reaches the pidfd's `waitid`, not the status pipe: a program killed
/// after its exec has a ready record and an end, and no failure.
///
/// Mutant: a child's death by signal is reported as a failure record.
#[skuld::test]
fn a_program_killed_after_its_exec_is_started_and_not_failed() {
    let suicidal = program("/bin/sh", &["sh", "-c", "kill -KILL $$"], &[]);
    let mut spawned = started(CloneKind::Plain, &suicidal, &|| Ok(()));
    assert_eq!(settled(&mut spawned.status), Progress::Ended { ready: true });
    assert_eq!(terminating_signal(&spawned.child), Some(libc::SIGKILL));
}

/// The step failure kind of a hold whose `read` failed: a handler without `SA_RESTART` interrupted it.
const HOLD_FAILED: u8 = 8;

/// A plain-cloned child holds at a read of `release` until the test drops the write end: its steps
/// close their copy of the write end first, so the drop is the end of the pipe. A `read` that fails
/// fails the step with [`HOLD_FAILED`] and the errno, so a hold that ends early shows.
fn held_until_released(
    release_read: &std::io::PipeReader,
    release_write: &std::io::PipeWriter,
) -> impl Fn() -> Result<(), StepFailure> {
    let (r, w) = (release_read.as_raw_fd(), release_write.as_raw_fd());
    move || {
        // SAFETY: `close`, a one-byte `read` into a valid buffer, and the calling thread's errno.
        unsafe {
            libc::close(w);
            let mut byte = 0u8;
            if libc::read(r, (&mut byte as *mut u8).cast(), 1) == -1 {
                return Err(StepFailure {
                    kind: HOLD_FAILED,
                    value: *libc::__errno_location() as u16,
                });
            }
        }
        Ok(())
    }
}

/// After a plain clone the child runs beside the parent, so a channel with nothing in it shows nothing
/// yet: the program could still start, and "not started" would be wrong. After a vfork clone the same
/// channel is "not started" (`a_child_that_dies_before_ready_is_not_started`).
///
/// Mutant: an empty channel is "not started" whatever the clone.
#[skuld::test]
fn after_a_plain_clone_an_empty_channel_could_still_start() {
    let (release_read, release_write) = std::io::pipe().unwrap();
    let steps = held_until_released(&release_read, &release_write);
    let mut spawned = started(CloneKind::Plain, &tool("/bin/true"), &steps);
    assert_eq!(spawned.status.progress().unwrap(), Progress::Pending);
    assert!(spawned.status.could_have_started().unwrap());
    drop(release_write);
    assert_eq!(settled(&mut spawned.status), Progress::Ended { ready: true });
    assert_eq!(exit_status(&spawned.child), 0);
}

/// `SIGPIPE`'s bit in the masks of `/proc/<pid>/status`.
const SIGPIPE_BIT: u64 = 1 << (libc::SIGPIPE - 1);

/// A program that writes its own `/proc/<pid>/status` to its stdout, which shows the signals pending
/// for it and blocked in it as the child left them at its `execve`. It is the shell reading the file
/// with its `read` builtin, not `cat`: where `/bin/cat` is a Rust program (uutils, the default on
/// Ubuntu 26.04) its runtime sets `SIGPIPE` to ignored at startup, and that discards a blocked
/// `SIGPIPE` pending for it, which is the very signal these tests look for. The shell reads its own
/// status through `$$`, because a child process would be a different process.
fn status_dump() -> Program {
    program(
        "/bin/sh",
        &[
            "sh",
            "-c",
            "while IFS= read -r line; do printf '%s\\n' \"$line\"; done < /proc/$$/status",
        ],
        &[],
    )
}

/// The mask `field` (`SigPnd:`, `SigBlk:` or `SigIgn:`) of a `/proc/<pid>/status` dump.
fn signal_mask(dump: &str, field: &str) -> u64 {
    let hex = dump
        .lines()
        .find_map(|line| line.strip_prefix(field))
        .unwrap_or_else(|| panic!("no {field} line in the program's status"));
    u64::from_str_radix(hex.trim(), 16).expect("a hexadecimal mask")
}

/// Runs a plain-cloned child through `steps` and then the record writes with the status read end
/// already dropped (the write of each record is a broken pipe), and returns the program's
/// `/proc/<pid>/status`. The child holds before its record writes until the read end is gone.
fn status_of_a_program_whose_parent_stopped_reading(steps: impl Fn(Reporter) + 'static) -> String {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("status");
    let out_c = CString::new(out.to_str().unwrap()).unwrap();
    let dump = status_dump();
    let (release_read, release_write) = std::io::pipe().unwrap();
    let hold = held_until_released(&release_read, &release_write);
    let Spawned { child, status } = started_reporting(CloneKind::Plain, &dump, &move |reporter| {
        redirect_stdout(&out_c);
        steps(reporter);
        hold()
    });
    // The child closed its copy of the read end before its steps, so this is the last one.
    drop(status);
    drop(release_write);
    assert_eq!(exit_status(&child), 0);
    std::fs::read_to_string(out).unwrap()
}

/// A child step that opens `path` as its stdout.
fn redirect_stdout(path: &CStr) {
    // SAFETY: `open`, `dup2` and `close` on a prebuilt path and a descriptor it returned.
    unsafe {
        let file = libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CREAT, 0o644);
        libc::dup2(file, 1);
        libc::close(file);
    }
}

/// The `/proc/<pid>/status` of [`status_dump`]'s program, spawned with `options` by `fork`.
fn status_of_program(options: CloneOptions, fork: ForkFn) -> String {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("status");
    let out_c = CString::new(out.to_str().unwrap()).unwrap();
    let spawned = start_with(options, fork, &status_dump(), &|_| {
        redirect_stdout(&out_c);
        Ok(())
    })
    .unwrap_or_else(|e| panic!("the spawn of a {options:?} child failed: {e:?}"));
    assert_eq!(exit_status(&spawned.child), 0);
    std::fs::read_to_string(out).unwrap()
}

/// A child step that sets `SIGPIPE` to its default disposition, as a host that did not ignore it (Rust's
/// runtime does) leaves it, and blocks it.
fn block_sigpipe() {
    // SAFETY: `sigaction` and `sigprocmask` on valid, zeroed records.
    unsafe {
        let mut default: libc::sigaction = std::mem::zeroed();
        default.sa_sigaction = libc::SIG_DFL;
        libc::sigaction(libc::SIGPIPE, &default, std::ptr::null_mut());
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigaddset(&mut set, libc::SIGPIPE);
        libc::sigprocmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
    }
}

/// A parent that dropped the read end must not cost the child its `execve`, and the child's record
/// writes leave the program's signal state as the child inherited it: no `SIGPIPE` pending and none
/// blocked that the child did not block.
///
/// Mutants: the record writes run with `SIGPIPE` as inherited, and the child dies of it before its
/// `execve`; the mask is not put back.
#[skuld::test]
fn a_child_whose_parent_stopped_reading_still_execs_with_its_signals_as_inherited() {
    let dump = status_of_a_program_whose_parent_stopped_reading(|_| {
        // SAFETY: `sigaction` on a valid, zeroed record.
        unsafe {
            let mut default: libc::sigaction = std::mem::zeroed();
            default.sa_sigaction = libc::SIG_DFL;
            libc::sigaction(libc::SIGPIPE, &default, std::ptr::null_mut());
        }
    });
    assert_eq!(signal_mask(&dump, "SigPnd:") & SIGPIPE_BIT, 0, "{dump}");
    assert_eq!(signal_mask(&dump, "SigBlk:") & SIGPIPE_BIT, 0, "{dump}");
}

/// A child whose mask blocks `SIGPIPE` hands its program the same mask, and the `SIGPIPE` its record
/// write raised is not left pending: the program that unblocks `SIGPIPE` is not killed by a write the
/// child made.
///
/// Mutant: the record writes ignore `SIGPIPE` for their duration, which a blocked signal is not
/// discarded by: it is queued, and survives the `execve`.
#[skuld::test]
fn a_blocked_sigpipe_raised_by_a_record_write_is_not_left_pending_for_the_program() {
    let dump = status_of_a_program_whose_parent_stopped_reading(|_| block_sigpipe());
    assert_eq!(signal_mask(&dump, "SigPnd:") & SIGPIPE_BIT, 0, "{dump}");
    assert_ne!(
        signal_mask(&dump, "SigBlk:") & SIGPIPE_BIT,
        0,
        "the mask the child inherited is back: {dump}"
    );
}

/// A `SIGPIPE` pending for the child before its record write is the program's to receive: the write's
/// own is consumed, that one is not.
///
/// Mutant: a broken pipe consumes the `SIGPIPE` pending whether the write raised it or not.
#[skuld::test]
fn a_sigpipe_pending_before_the_record_writes_still_reaches_the_program() {
    let dump = status_of_a_program_whose_parent_stopped_reading(|_| {
        block_sigpipe();
        // SAFETY: raw system calls: this thread's own `tgkill`.
        unsafe {
            let pid = libc::syscall(libc::SYS_getpid);
            let tid = libc::syscall(libc::SYS_gettid);
            libc::syscall(libc::SYS_tgkill, pid, tid, libc::SIGPIPE);
        }
    });
    assert_ne!(
        signal_mask(&dump, "SigPnd:") & SIGPIPE_BIT,
        0,
        "the signal pending before the writes is gone: {dump}"
    );
    assert_ne!(signal_mask(&dump, "SigBlk:") & SIGPIPE_BIT, 0, "{dump}");
}

/// A child whose ready record could not be written for a reason other than a broken pipe does not exec:
/// with no ready record the program must not have started, and a program that ran would contradict it.
/// The child ends with the caller's step code. (The steps here close every descriptor, the channel's
/// write end among them, which the contract forbids a real caller; the write is then `EBADF`.)
///
/// Mutants: a failed ready write is ignored and the program runs; the child exits 127.
#[skuld::test]
fn a_ready_record_that_cannot_be_written_stops_the_child_before_its_exec() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("ran");
    let ran = program(
        "/bin/sh",
        &["sh", "-c", "echo > \"$1\"", "sh", marker.to_str().unwrap()],
        &[],
    );
    let mut spawned = started(CloneKind::Plain, &ran, &|| {
        close_every_descriptor_above_stdio();
        Ok(())
    });
    assert_eq!(exit_status(&spawned.child), STEP_EXIT);
    assert_eq!(settled(&mut spawned.status), Progress::Ended { ready: false });
    assert!(!marker.exists(), "the program ran with no ready record written");
}

// Reports ---------------------------------------------------------------------------------------

/// A step's report as a failure of that step, for the steps below that report and go on.
fn report_failed(errno: i32) -> StepFailure {
    StepFailure {
        kind: 6,
        value: errno as u16,
    }
}

/// The status keeps the first report beside the ready record and a failure: a report is neither.
///
/// Mutants: a report is read as the ready record; a later report replaces the first; a failure forgets
/// the report.
#[skuld::test]
fn the_status_keeps_the_first_report_beside_the_other_records() {
    let (mut status, writer) = channel(CloneKind::Plain, &[]).expect("a channel");
    assert_eq!(status.reported(), None);
    write_record(&writer, Record::Reported(0));
    assert_eq!(
        status.progress().unwrap(),
        Progress::Pending,
        "a report is not the ready record"
    );
    assert_eq!(status.reported(), Some(0));
    write_record(&writer, Record::Reported(9));
    write_record(&writer, Record::Ready);
    assert_eq!(status.progress().unwrap(), Progress::Ready);
    assert_eq!(status.reported(), Some(0), "the first report stays");
    write_record(&writer, Record::Exec(libc::ENOENT as u16));
    assert_eq!(
        status.progress().unwrap(),
        Progress::Failed(Failure::Exec(libc::ENOENT))
    );
    assert_eq!(status.reported(), Some(0));
}

/// A report a step wrote is in the channel when the spawn returns, before the ready record, and the
/// child goes on to its program.
///
/// Mutants: the child does not write the report; the report is written as the ready record.
#[skuld::test]
fn a_steps_report_is_read_by_the_parent_and_the_program_runs() {
    let exits_3 = program("/bin/sh", &["sh", "-c", "exit 3"], &[]);
    for kind in [CloneKind::Vfork, CloneKind::Plain] {
        let mut spawned = started_reporting(kind, &exits_3, &|reporter| {
            // SAFETY: in the child, which is where steps run.
            unsafe { reporter.report(0) }.map_err(report_failed)?;
            // SAFETY: as above.
            unsafe { reporter.report(7) }.map_err(report_failed)
        });
        assert_eq!(
            settled(&mut spawned.status),
            Progress::Ended { ready: true },
            "{kind:?}"
        );
        assert_eq!(spawned.status.reported(), Some(0), "{kind:?}: the first report");
        assert_eq!(exit_status(&spawned.child), 3, "{kind:?}");
    }
}

/// A report written before a step failed is readable beside the failure, and the program never runs.
///
/// Mutant: a failed step's record is written without the report before it (or the report is dropped
/// on a failure).
#[skuld::test]
fn a_report_before_a_failed_step_is_readable_beside_the_failure() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("ran");
    let ran = program(
        "/bin/sh",
        &["sh", "-c", "echo > \"$1\"", "sh", marker.to_str().unwrap()],
        &[],
    );
    let failure = report_failed(libc::EPERM);
    for kind in [CloneKind::Vfork, CloneKind::Plain] {
        let mut spawned = started_reporting(kind, &ran, &|reporter| {
            // SAFETY: in the child, which is where steps run.
            unsafe { reporter.report(libc::EPERM as u16) }.map_err(report_failed)?;
            Err(failure)
        });
        assert_eq!(
            settled(&mut spawned.status),
            Progress::Failed(Failure::Step(failure)),
            "{kind:?}"
        );
        assert_eq!(spawned.status.reported(), Some(libc::EPERM as u16), "{kind:?}");
        assert_eq!(exit_status(&spawned.child), STEP_EXIT, "{kind:?}");
        assert!(!marker.exists(), "{kind:?}: the program ran");
    }
}

/// A report that cannot be written for a reason other than a broken pipe is that errno, for the step to
/// fail on: the program of a child whose report is lost must not start.
///
/// Mutant: the errno is swallowed (`Ok`), or reported as another.
#[skuld::test]
fn a_report_that_cannot_be_written_is_its_errno() {
    let mut spawned = started_reporting(CloneKind::Plain, &tool("/bin/true"), &|reporter| {
        close_every_descriptor_above_stdio();
        // SAFETY: in the child, which is where steps run.
        let written = unsafe { reporter.report(1) };
        // SAFETY: a plain system call.
        unsafe { libc::_exit(if written == Err(libc::EBADF) { 41 } else { 42 }) }
    });
    assert_eq!(exit_status(&spawned.child), 41);
    assert_eq!(settled(&mut spawned.status), Progress::Ended { ready: false });
}

/// A report to a parent that stopped reading is not an error (nobody reads: the program runs, as with
/// the ready record), and, like the ready record, raises no `SIGPIPE` the program is left with.
///
/// Mutants: the broken pipe is the report's error and the child never execs; the `SIGPIPE` the write
/// raised stays pending.
#[skuld::test]
fn a_report_to_a_parent_that_stopped_reading_is_no_error_and_leaves_no_sigpipe() {
    let dump = status_of_a_program_whose_parent_stopped_reading(|reporter| {
        block_sigpipe();
        // SAFETY: in the child, which is where steps run.
        if unsafe { reporter.report(1) }.is_err() {
            // SAFETY: a plain system call.
            unsafe { libc::_exit(43) }
        }
    });
    assert_eq!(signal_mask(&dump, "SigPnd:") & SIGPIPE_BIT, 0, "{dump}");
    assert_ne!(
        signal_mask(&dump, "SigBlk:") & SIGPIPE_BIT,
        0,
        "the mask the child inherited is back: {dump}"
    );
}

// Signals ---------------------------------------------------------------------------------------
// Handlers and dispositions are the process's, so each test that sets one runs in its own process.

/// The write end [`write_own_pid`] writes to.
static CAUGHT: AtomicI32 = AtomicI32::new(-1);

/// This process's handler: the pid of the process it runs in, to [`CAUGHT`], so that a run of it in a
/// child shows in the pipe apart from a run in this process.
extern "C" fn write_own_pid(_: libc::c_int) {
    // SAFETY: a raw `getpid` and a `write` of a local, both async-signal-safe.
    unsafe {
        let pid = libc::syscall(libc::SYS_getpid) as i32;
        libc::write(CAUGHT.load(Ordering::Relaxed), (&raw const pid).cast(), 4);
    }
}

/// Catches `signal` in this process with [`write_own_pid`], set by libc, and returns the read end, not
/// blocking, of the pipe it writes to. The write end stays open for the rest of the process.
fn catch(signal: libc::c_int) -> std::io::PipeReader {
    let (read, write) = nonblocking_pipe();
    CAUGHT.store(OwnedFd::from(write).into_raw_fd(), Ordering::Relaxed);
    set_action(signal, write_own_pid as *const () as libc::sighandler_t);
    read
}

/// Sets `signal`'s action in this process to `handler` (a function, `SIG_DFL` or `SIG_IGN`), by libc.
fn set_action(signal: libc::c_int, handler: libc::sighandler_t) {
    // SAFETY: an all-zero `sigaction` is valid.
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = handler;
    action.sa_flags = libc::SA_RESTART;
    // SAFETY: `action` is valid for the call.
    let set = unsafe { libc::sigaction(signal, &action, std::ptr::null_mut()) };
    assert_eq!(set, 0, "sigaction({signal}): {}", std::io::Error::last_os_error());
}

/// [`catch`] for a signal libc's `sigaction` refuses: the action libc sets for `SIGUSR2` (with the
/// restorer it adds) is copied to `signal` by a raw `rt_sigaction`.
fn catch_past_libc(signal: libc::c_int) -> std::io::PipeReader {
    let caught = catch(libc::SIGUSR2);
    let mut record: KernelSigAction = [0; 4];
    // SAFETY: a read into a valid record, and a set from it.
    let copied = unsafe {
        kernel_sigaction(libc::SIGUSR2, std::ptr::null(), &mut record)
            .and_then(|()| kernel_sigaction(signal, &record, std::ptr::null_mut()))
    };
    assert_eq!(copied, Ok(()), "copying SIGUSR2's action to {signal}");
    caught
}

/// Whether this process's handler ran in another process, by the pids it wrote: a run in this process
/// (a `SIGWINCH` from a terminal resize) is not a child's.
fn ran_in_a_child(caught: &std::io::PipeReader) -> bool {
    let own = std::process::id() as i32;
    let mut ran = false;
    loop {
        let mut pid = [0u8; 4];
        match rustix::io::read(caught, &mut pid) {
            Ok(4) => ran |= i32::from_ne_bytes(pid) != own,
            Err(rustix::io::Errno::AGAIN) => return ran,
            Err(rustix::io::Errno::INTR) => {}
            other => panic!("the handler's pipe: {other:?}"),
        }
    }
}

/// Blocks `signal` on this thread.
fn block(signal: libc::c_int) {
    // SAFETY: an all-zero set is valid, and `sigaddset` adds to it.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigaddset(&mut set, signal);
        assert_eq!(libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()), 0);
    }
}

/// The signal mask of this thread, as `/proc` shows it.
fn thread_mask() -> u64 {
    signal_mask(&std::fs::read_to_string("/proc/thread-self/status").unwrap(), "SigBlk:")
}

/// `signal`'s bit in the masks of `/proc/<pid>/status`.
fn bit(signal: libc::c_int) -> u64 {
    1 << (signal - 1)
}

/// Sends `signal` to `child` through its pidfd, by number: rustix's `Signal` names none of libc's own.
fn send(child: &NewChild, signal: libc::c_int) {
    crate::containment::unix::pidfd_send_syscall(child.pidfd.as_fd(), signal, 0)
        .unwrap_or_else(|e| panic!("pidfd_send_signal({signal}): {e}"));
}

/// A fork whose child raises `SIGNAL` on its own thread as it enters the core: a signal that arrives
/// between the clone and the reset.
unsafe fn fork_raising<const SIGNAL: libc::c_int>(kind: CloneKind) -> Result<Fork, i32> {
    // SAFETY: the caller's contract.
    let fork = unsafe { fork_with_pidfd(kind) }?;
    if matches!(fork, Fork::Child) {
        // SAFETY: raw system calls: this thread's own `tgkill`.
        unsafe {
            let pid = libc::syscall(libc::SYS_getpid);
            let tid = libc::syscall(libc::SYS_gettid);
            libc::syscall(libc::SYS_tgkill, pid, tid, SIGNAL);
        }
    }
    Ok(fork)
}

/// The seccomp filter [`fork_refusing`]'s child installs. The test that stores it keeps it alive
/// across its spawns.
static REFUSAL: AtomicPtr<libc::sock_fprog> = AtomicPtr::new(std::ptr::null_mut());

/// The exit code of a child whose filter could not be installed.
const FILTER_FAILED: i32 = 118;

/// A fork whose child installs the filter of [`REFUSAL`] as it enters the core, or exits with
/// [`FILTER_FAILED`].
unsafe fn fork_refusing(kind: CloneKind) -> Result<Fork, i32> {
    // SAFETY: the caller's contract.
    let fork = unsafe { fork_with_pidfd(kind) }?;
    if matches!(fork, Fork::Child) {
        // SAFETY: raw `prctl`s on a filter the parent keeps alive; the child's own state.
        unsafe {
            let filter = REFUSAL.load(Ordering::Relaxed);
            if libc::syscall(libc::SYS_prctl, libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                || libc::syscall(libc::SYS_prctl, libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, filter) != 0
            {
                libc::_exit(FILTER_FAILED);
            }
        }
    }
    Ok(fork)
}

/// A seccomp filter that fails with `EPERM` the system call `nr` made with every `(index, value)` of
/// `args`, and lets every other call through.
fn refusing(nr: libc::c_long, args: &[(u32, u64)]) -> Vec<libc::sock_filter> {
    // `struct seccomp_data`: the call's number at 0, its arguments from 16, eight bytes each.
    let (low, high) = if cfg!(target_endian = "little") { (0, 4) } else { (4, 0) };
    let mut words = vec![(0, nr as u32)];
    for &(index, value) in args {
        let at = 16 + 8 * index;
        words.push((at + low, value as u32));
        words.push((at + high, (value >> 32) as u32));
    }
    let instruction = |code: u32, k: u32, jf: usize| libc::sock_filter {
        code: code as u16,
        jt: 0,
        jf: u8::try_from(jf).expect("a short filter"),
        k,
    };
    let mut filter = Vec::new();
    for (i, &(at, value)) in words.iter().enumerate() {
        filter.push(instruction(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, at, 0));
        // A mismatch skips the later words' two instructions each and the refusal, to the allow.
        let to_allow = 2 * (words.len() - i - 1) + 1;
        filter.push(instruction(
            libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
            value,
            to_allow,
        ));
    }
    filter.push(instruction(
        libc::BPF_RET | libc::BPF_K,
        libc::SECCOMP_RET_ERRNO | libc::EPERM as u32,
        0,
    ));
    filter.push(instruction(libc::BPF_RET | libc::BPF_K, libc::SECCOMP_RET_ALLOW, 0));
    filter
}

/// A terminating signal this process catches, sent to a held child whose handlers were reset, kills it
/// as it would kill the program, and runs no handler of this process.
///
/// Mutant: the reset leaves the handlers (the child runs the handler, then `/bin/true` once released,
/// and exits 0).
#[skuld::test]
fn a_reset_child_dies_of_a_terminating_signal_this_process_catches() {
    let Some(_done) = own_process(
        test_path!(a_reset_child_dies_of_a_terminating_signal_this_process_catches),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let caught = catch(libc::SIGTERM);
    let (release_read, release_write) = std::io::pipe().unwrap();
    let held = held_until_released(&release_read, &release_write);
    let spawned = started_with(reset(), &tool("/bin/true"), &|_| held());
    send(&spawned.child, libc::SIGTERM);
    drop(release_write);
    assert_eq!(terminating_signal(&spawned.child), Some(libc::SIGTERM));
    assert!(!ran_in_a_child(&caught), "the child ran this process's handler");
}

/// A signal whose default is to ignore it, caught by this process and pending for the child at the
/// reset (blocked, as the spawning thread blocks it), is still pending for the program: `execve` keeps a
/// pending signal, and so does the reset.
///
/// Mutant: the reset sets a caught default-ignored signal to `SIG_DFL`, which discards the pending one.
#[skuld::test]
fn a_reset_child_keeps_a_caught_default_ignored_signal_pending_for_the_program() {
    let Some(_done) = own_process(
        test_path!(a_reset_child_keeps_a_caught_default_ignored_signal_pending_for_the_program),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let _caught = catch(libc::SIGWINCH);
    block(libc::SIGWINCH);
    let dump = status_of_program(reset(), fork_raising::<{ libc::SIGWINCH }>);
    assert_ne!(signal_mask(&dump, "SigPnd:") & bit(libc::SIGWINCH), 0, "{dump}");
    assert_ne!(signal_mask(&dump, "SigBlk:") & bit(libc::SIGWINCH), 0, "{dump}");
}

/// A signal whose default is to ignore it, caught by this process and sent to a held child whose
/// handlers were reset, neither runs this process's handler nor ends the child: the program runs once
/// released.
///
/// Mutants: the reset's own handler is set without libc's restorer (the child dies of `SIGSEGV` on
/// x86_64); the reset keeps this process's handler; the reset's own handler does not restart the hold's
/// `read`.
#[skuld::test]
fn a_caught_default_ignored_signal_sent_to_a_reset_child_runs_no_handler_of_this_process() {
    let Some(_done) = own_process(
        test_path!(a_caught_default_ignored_signal_sent_to_a_reset_child_runs_no_handler_of_this_process),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let caught = catch(libc::SIGWINCH);
    let (release_read, release_write) = std::io::pipe().unwrap();
    let held = held_until_released(&release_read, &release_write);
    let mut spawned = started_with(reset(), &tool("/bin/true"), &|_| held());
    send(&spawned.child, libc::SIGWINCH);
    drop(release_write);
    assert_eq!(
        settled(&mut spawned.status),
        Progress::Ended { ready: true },
        "the signal interrupted the hold"
    );
    assert_eq!(exit_status(&spawned.child), 0);
    assert!(!ran_in_a_child(&caught), "the child ran this process's handler");
}

/// A signal libc keeps for itself (glibc's 32), caught in this process, kills a held child it is sent
/// to, as it would kill the program: libc's `sigaction` refuses the signal, and the reset still leaves
/// it at `SIG_DFL`.
///
/// Mutant: the reset reads and sets each action through libc's `sigaction`, which refuses signal 32 and
/// leaves this process's handler (the child runs it and goes on to `/bin/true`).
#[skuld::test]
fn a_signal_libc_refuses_kills_a_reset_child() {
    const LIBCS_OWN: libc::c_int = 32;
    let Some(_done) = own_process(
        test_path!(a_signal_libc_refuses_kills_a_reset_child),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    // SAFETY: an all-zero `sigaction` is valid, and a null `act` only reads.
    let refused = unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        libc::sigaction(LIBCS_OWN, std::ptr::null(), &mut action) == -1
    };
    assert!(
        refused && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL),
        "this libc's sigaction accepts signal {LIBCS_OWN}: the test needs one it refuses"
    );
    let caught = catch_past_libc(LIBCS_OWN);
    let (release_read, release_write) = std::io::pipe().unwrap();
    let held = held_until_released(&release_read, &release_write);
    let spawned = started_with(reset(), &tool("/bin/true"), &|_| held());
    send(&spawned.child, LIBCS_OWN);
    drop(release_write);
    assert_eq!(terminating_signal(&spawned.child), Some(LIBCS_OWN));
    assert!(!ran_in_a_child(&caught), "the child ran this process's handler");
}

/// A signal this process ignores stays ignored in the program, as `execve` leaves it.
///
/// Mutant: the reset sets ignored signals to `SIG_DFL`.
#[skuld::test]
fn an_ignored_signal_stays_ignored_in_the_program_of_a_reset_child() {
    let Some(_done) = own_process(
        test_path!(an_ignored_signal_stays_ignored_in_the_program_of_a_reset_child),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    set_action(libc::SIGHUP, libc::SIG_IGN);
    let dump = status_of_program(reset(), fork_with_pidfd);
    assert_ne!(signal_mask(&dump, "SigIgn:") & bit(libc::SIGHUP), 0, "{dump}");
}

/// The program of a child whose handlers were reset runs with the spawning thread's mask, not the
/// every-signal mask the parent held across the clone.
///
/// Mutant: the child does not restore the mask (every signal but `SIGKILL` and `SIGSTOP` is blocked).
#[skuld::test]
fn a_reset_childs_program_gets_the_spawning_threads_mask() {
    let Some(_done) = own_process(
        test_path!(a_reset_childs_program_gets_the_spawning_threads_mask),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    block(libc::SIGUSR1);
    let mask = thread_mask();
    let dump = status_of_program(reset(), fork_with_pidfd);
    assert_eq!(signal_mask(&dump, "SigBlk:"), mask, "{dump}");
}

/// A spawn whose child resets its handlers leaves the calling thread's mask as it found it.
///
/// Mutant: the parent does not restore the mask after the clone.
#[skuld::test]
fn a_reset_spawn_leaves_the_calling_threads_mask_as_it_was() {
    let before = thread_mask();
    let spawned = started_with(reset(), &tool("/bin/true"), &|_| Ok(()));
    assert_eq!(thread_mask(), before);
    assert_eq!(exit_status(&spawned.child), 0);
}

/// A reset spawn whose fork fails is the fork's error, and leaves the calling thread's mask as it
/// found it.
///
/// Mutant: the parent does not restore the mask after a failed fork.
#[skuld::test]
fn a_reset_spawn_whose_fork_fails_leaves_the_calling_threads_mask_as_it_was() {
    let before = thread_mask();
    let refused = start_with(reset(), |_| fails_with(libc::EAGAIN), &tool("/bin/true"), &|_| Ok(())).err();
    assert!(matches!(refused, Some(SpawnError::Fork(libc::EAGAIN))), "{refused:?}");
    assert_eq!(thread_mask(), before);
}

/// The steps of a child whose handlers were reset run with them reset and with the spawning thread's
/// mask: a signal sent to the held child acts as it would on the program.
///
/// Mutant: the reset and the mask's restore run after the steps.
#[skuld::test]
fn a_reset_childs_steps_run_with_the_handlers_reset_and_the_spawning_threads_mask() {
    let Some(_done) = own_process(
        test_path!(a_reset_childs_steps_run_with_the_handlers_reset_and_the_spawning_threads_mask),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let _caught = catch(libc::SIGTERM);
    block(libc::SIGUSR1);
    let mask = thread_mask();
    let mut spawned = started_with(reset(), &tool("/bin/true"), &|reporter| {
        // SAFETY: an all-zero `sigaction` is valid, and a null `act` only reads.
        let default = unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            libc::sigaction(libc::SIGTERM, std::ptr::null(), &mut action);
            action.sa_sigaction == libc::SIG_DFL
        };
        let spawning = set_thread_mask(libc::SIG_BLOCK, 0) == Ok(mask);
        // SAFETY: in the child, which is where steps run.
        unsafe { reporter.report(u16::from(default) | u16::from(spawning) << 1) }.map_err(report_failed)
    });
    assert_eq!(settled(&mut spawned.status), Progress::Ended { ready: true });
    assert_eq!(
        spawned.status.reported(),
        Some(0b11),
        "bit 0: SIGTERM is at SIG_DFL in the steps; bit 1: they have the spawning thread's mask"
    );
    assert_eq!(exit_status(&spawned.child), 0);
}

/// A caught signal that this process does not block and that arrives between the clone and the reset
/// waits for the reset: it kills the child as it would kill the program, and runs no handler of this
/// process.
///
/// Mutant: the parent does not block every signal across the clone (the child runs the handler, then
/// `/bin/true`, and exits 0).
#[skuld::test]
fn a_signal_that_arrives_before_the_reset_acts_after_it() {
    let Some(_done) = own_process(
        test_path!(a_signal_that_arrives_before_the_reset_acts_after_it),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    assert_eq!(
        thread_mask() & bit(libc::SIGTERM),
        0,
        "the test needs SIGTERM unblocked"
    );
    let caught = catch(libc::SIGTERM);
    let spawned = start_with(reset(), fork_raising::<{ libc::SIGTERM }>, &tool("/bin/true"), &|_| {
        Ok(())
    })
    .unwrap_or_else(|e| panic!("the reset spawn failed: {e:?}"));
    assert_eq!(terminating_signal(&spawned.child), Some(libc::SIGTERM));
    assert!(!ran_in_a_child(&caught), "the child ran this process's handler");
}

/// A call of the reset that fails is the child's failure record, and the program never runs: no
/// handler of this process survives a refused call into the program. Each row refuses one call by a
/// seccomp filter in the child.
///
/// Mutants: the reset discards the result of the read of an action, of a set to `SIG_DFL`, of libc's
/// `sigaction` setting the child's own handler, or of the mask's restore.
#[skuld::test]
fn a_refused_reset_is_the_childs_failure_and_the_program_never_runs() {
    let Some(_done) = own_process(
        test_path!(a_refused_reset_is_the_childs_failure_and_the_program_never_runs),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let null = 0;
    let rows: [(&str, Vec<libc::sock_filter>); 4] = [
        (
            "the read of SIGTERM's action",
            refusing(libc::SYS_rt_sigaction, &[(0, libc::SIGTERM as u64), (1, null)]),
        ),
        (
            "SIGTERM's SIG_DFL",
            refusing(libc::SYS_rt_sigaction, &[(0, libc::SIGTERM as u64), (2, null)]),
        ),
        (
            "SIGWINCH's handler of the child's own",
            refusing(libc::SYS_rt_sigaction, &[(0, libc::SIGWINCH as u64), (2, null)]),
        ),
        (
            "the mask's restore",
            refusing(libc::SYS_rt_sigprocmask, &[(0, libc::SIG_SETMASK as u64)]),
        ),
    ];
    let _term = catch(libc::SIGTERM);
    let _winch = catch(libc::SIGWINCH);
    for (refused, mut filter) in rows {
        let program = libc::sock_fprog {
            len: filter.len() as u16,
            filter: filter.as_mut_ptr(),
        };
        REFUSAL.store((&raw const program).cast_mut(), Ordering::Relaxed);
        let mut spawned = start_with(reset(), fork_refusing, &tool("/bin/true"), &|_| Ok(()))
            .unwrap_or_else(|e| panic!("{refused}: the reset spawn failed: {e:?}"));
        assert_eq!(exit_status(&spawned.child), STEP_EXIT, "{refused}");
        assert_eq!(
            settled(&mut spawned.status),
            Progress::Failed(Failure::Reset(libc::EPERM)),
            "{refused}"
        );
    }
}

/// A child cloned with its handlers kept, as the ordinary spawn's is, runs with this process's.
///
/// Mutant: the reset runs whatever the option.
#[skuld::test]
fn a_kept_vfork_child_runs_with_this_processs_handlers() {
    let Some(_done) = own_process(
        test_path!(a_kept_vfork_child_runs_with_this_processs_handlers),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let _caught = catch(libc::SIGTERM);
    let mut spawned = started_with(kept(CloneKind::Vfork), &tool("/bin/true"), &|reporter| {
        // SAFETY: an all-zero `sigaction` is valid, and a null `act` only reads.
        let ours = unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            libc::sigaction(libc::SIGTERM, std::ptr::null(), &mut action);
            action.sa_sigaction == write_own_pid as *const () as libc::sighandler_t
        };
        // SAFETY: in the child, which is where steps run.
        unsafe { reporter.report(u16::from(ours)) }.map_err(report_failed)
    });
    assert_eq!(settled(&mut spawned.status), Progress::Ended { ready: true });
    assert_eq!(
        spawned.status.reported(),
        Some(1),
        "the child's SIGTERM action is not this process's"
    );
    assert_eq!(exit_status(&spawned.child), 0);
}

/// The parent's descriptor the options name is closed in the child before its steps run.
///
/// Mutant: `parent_end` is not closed.
#[skuld::test]
fn the_parent_end_is_closed_in_the_child_before_its_steps() {
    let (_read, write) = std::io::pipe().unwrap();
    let fd = write.as_raw_fd();
    let options = CloneOptions {
        parent_end: Some(fd),
        ..kept(CloneKind::Plain)
    };
    let mut spawned = started_with(options, &tool("/bin/true"), &|reporter| {
        // SAFETY: `fcntl` of a descriptor number, and the calling thread's errno.
        let closed = unsafe { libc::fcntl(fd, libc::F_GETFD) == -1 && *libc::__errno_location() == libc::EBADF };
        // SAFETY: in the child, which is where steps run.
        unsafe { reporter.report(u16::from(closed)) }.map_err(report_failed)
    });
    assert_eq!(settled(&mut spawned.status), Progress::Ended { ready: true });
    assert_eq!(
        spawned.status.reported(),
        Some(1),
        "the child's steps found the parent's end open"
    );
    assert_eq!(exit_status(&spawned.child), 0);
}
