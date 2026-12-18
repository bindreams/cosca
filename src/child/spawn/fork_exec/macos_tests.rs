//! The core on macOS's libc fork: the records, and the moved channel.

use std::io::{IoSlice, IoSliceMut, Read as _, Write as _};
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;

use rustix::net::{
    recvmsg, sendmsg, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer, SendAncillaryMessage,
    SendFlags,
};

use super::platform::errno;
use super::{spawn, CloneOptions, Failure, Handlers, MoveFailure, Progress, Reporter, Spawned, StepFailure};
use crate::child::spawn::program::Program;
use crate::child::spawn::spawn_lock;
use crate::os_process::fork::{CloneKind, ForkFn};
use crate::os_process::macos::fork::fork_libc;
use crate::test_support::fork_holder::{holder_then_fork, Holder};
use crate::test_support::{exit_status, program_at, settled, tool};
use crate::Command;

/// The exit code of a child whose step failed: not the 127 of a failed exec.
const STEP_EXIT: i32 = 117;
/// The step failure kind of a step whose own system call failed.
const STEP_CALL: u8 = 1;
/// The step failure kind of a failed move.
const MOVE: u8 = 2;

type Steps<'a> = &'a dyn Fn(Reporter) -> Result<(), StepFailure>;

/// A spawn of `program` through `fork`, under `spawn_lock`.
fn started(fork: ForkFn, program: &Program, steps: Steps<'_>) -> Spawned {
    let options = CloneOptions {
        kind: CloneKind::Plain,
        handlers: Handlers::Kept,
        parent_end: None,
    };
    let _lock = spawn_lock();
    // SAFETY: this thread holds `spawn_lock`, and every `steps` of these tests makes raw system calls
    // only.
    unsafe { spawn(options, fork, program, &[], &mut |reporter| steps(reporter), STEP_EXIT) }
        .unwrap_or_else(|e| panic!("the spawn failed: {e:?}"))
}

/// A step's failure with this thread's errno.
fn call_failed() -> StepFailure {
    StepFailure {
        kind: STEP_CALL,
        // SAFETY: the calling thread's errno.
        value: unsafe { errno() } as u16,
    }
}

/// `SIGPIPE` at its default, as a C host leaves it (Rust's runtime ignores it).
fn default_sigpipe() -> Result<(), StepFailure> {
    // SAFETY: `signal` of a disposition that is not a handler is async-signal-safe.
    if unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) } == libc::SIG_ERR {
        return Err(call_failed());
    }
    Ok(())
}

/// `dup2`s `fd` onto the stdio slot `slot`.
fn onto(fd: RawFd, slot: RawFd) -> Result<(), StepFailure> {
    // SAFETY: a plain system call.
    if unsafe { libc::dup2(fd, slot) } == -1 {
        return Err(call_failed());
    }
    Ok(())
}

/// Moves the channel, sending its new read end over `gate`.
fn move_over(reporter: Reporter, gate: RawFd) -> Result<(), StepFailure> {
    // SAFETY: in the child, which is where steps run.
    unsafe { reporter.move_channel(MOVE, &mut |read| send_descriptor(gate, read)) }.map_err(move_failed)
}

fn move_failed(failed: MoveFailure) -> StepFailure {
    let (MoveFailure::Pipe(errno) | MoveFailure::Send(errno)) = failed;
    StepFailure {
        kind: MOVE,
        value: errno as u16,
    }
}

/// Sends `fd` over `gate` with one byte. Allocates nothing.
fn send_descriptor(gate: RawFd, fd: RawFd) -> Result<(), i32> {
    // SAFETY: both are open in the child for the call.
    let (gate, fd) = unsafe { (BorrowedFd::borrow_raw(gate), BorrowedFd::borrow_raw(fd)) };
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    let fds = [fd];
    if !control.push(SendAncillaryMessage::ScmRights(&fds)) {
        return Err(libc::EINVAL);
    }
    match sendmsg(gate, &[IoSlice::new(&[0])], &mut control, SendFlags::empty()) {
        Ok(_) => Ok(()),
        Err(e) => Err(e.raw_os_error()),
    }
}

/// The descriptor an exited child sent over `gate`. Does not block: the message is there or never comes.
fn sent_descriptor(gate: &UnixStream) -> OwnedFd {
    let mut byte = [0u8];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    recvmsg(
        gate,
        &mut [IoSliceMut::new(&mut byte)],
        &mut control,
        RecvFlags::DONTWAIT,
    )
    .expect("the child's message is on the gate");
    let sent = control.drain().find_map(|message| match message {
        RecvAncillaryMessage::ScmRights(mut fds) => fds.next(),
        _ => None,
    });
    sent.expect("the message carries a descriptor")
}

/// A program that does not exist ends in an exec failure record carrying the errno, and the child exits 127.
///
/// Mutant: the errno is not the exec's.
#[skuld::test]
fn an_exec_that_fails_gives_its_errno_record() {
    // Exactly named, so that no search refuses it before the exec.
    let mut cmd = Command::new();
    cmd.raw_executable("/nonexistent/cosca-core").arg("cosca-core");
    let missing = crate::test_support::program(&cmd, Vec::new());
    let mut spawned = started(fork_libc, &missing, &|_| Ok(()));
    assert_eq!(
        settled(&mut spawned.status),
        Progress::Failed(Failure::Exec(libc::ENOENT))
    );
    assert_eq!(exit_status(&spawned.child), 127);
}

/// A step that fails ends the child before the program, with its own record and the caller's exit code.
///
/// Mutants: the exec runs after a failed step; the child exits 127 after one.
#[skuld::test]
fn a_step_that_fails_gives_its_record_and_the_program_never_runs() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("ran");
    let ran = program_at("/usr/bin/touch", &["touch", marker.to_str().unwrap()], &[]);
    let failure = StepFailure {
        kind: 1,
        value: libc::EACCES as u16,
    };
    let mut spawned = started(fork_libc, &ran, &|_| Err(failure));
    assert_eq!(settled(&mut spawned.status), Progress::Failed(Failure::Step(failure)));
    assert_eq!(exit_status(&spawned.child), STEP_EXIT);
    assert!(!marker.exists(), "the program ran");
}

/// A child that wrote its ready record and execed is started, and its exec closed the channel.
///
/// Mutants: the ready record is not written; the exec is not attempted.
#[skuld::test]
fn a_child_that_was_ready_and_execed_is_started() {
    let mut spawned = started(fork_libc, &tool("/usr/bin/true"), &|_| Ok(()));
    assert_eq!(exit_status(&spawned.child), 0);
    assert_eq!(spawned.status.progress().unwrap(), Progress::Ended { ready: true });
}

/// The child's environment is exactly the block the parent built, with none of the parent's variables.
///
/// Mutant: the child inherits the parent's environment.
#[skuld::test]
fn the_child_gets_exactly_the_env_block_built_in_the_parent() {
    let dump = program_at(
        "/usr/bin/env",
        &["env"],
        &[("COSCA_CORE_ONE", "1"), ("COSCA_CORE_TWO", "two words")],
    );
    let (mut read, write) = std::io::pipe().unwrap();
    let stdout = write.as_raw_fd();
    let spawned = started(fork_libc, &dump, &|_| onto(stdout, 1));
    drop(write);
    let mut environment = String::new();
    read.read_to_string(&mut environment).unwrap();
    assert_eq!(exit_status(&spawned.child), 0);
    assert_eq!(environment, "COSCA_CORE_ONE=1\nCOSCA_CORE_TWO=two words\n");
}

/// A parent that dropped the read end does not cost the child its exec, in a host that leaves `SIGPIPE` at
/// its default.
///
/// Mutant: `prepare_write_end` does nothing (the ready record's write kills the child with `SIGPIPE`).
#[skuld::test]
fn a_record_write_to_a_gone_reader_leaves_the_child_alive() {
    let (release_read, mut release_write) = std::io::pipe().unwrap();
    let release = release_read.as_raw_fd();
    let Spawned { child, status } = started(fork_libc, &tool("/usr/bin/true"), &|_| {
        default_sigpipe()?;
        let mut byte = 0u8;
        // SAFETY: a one-byte read into a valid buffer.
        if unsafe { libc::read(release, (&raw mut byte).cast(), 1) } != 1 {
            return Err(call_failed());
        }
        Ok(())
    });
    // The child closed its copy of the read end before its steps, so this is the last one.
    drop(status);
    release_write.write_all(&[1]).expect("release the child");
    assert_eq!(exit_status(&child), 0);
}

/// After a move, the ready record is on the new pipe, and the exec ends it although a fork that never execs
/// still holds the old one's write end.
///
/// Mutant: the records go on to the old pipe (the new one ends with no ready record).
#[skuld::test]
fn records_after_a_move_reach_the_moved_pipe_and_it_ends_at_exec() {
    let _holder = Holder;
    let (gate, childs_gate) = UnixStream::pair().unwrap();
    let send_on = childs_gate.as_raw_fd();
    let mut spawned = started(holder_then_fork, &tool("/usr/bin/true"), &|reporter| {
        move_over(reporter, send_on)
    });
    assert_eq!(exit_status(&spawned.child), 0);
    assert_eq!(
        spawned.status.progress().unwrap(),
        Progress::Pending,
        "the holder keeps the old pipe open, and no record is on it"
    );
    spawned.status.move_to(sent_descriptor(&gate)).expect("the move");
    assert_eq!(spawned.status.progress().unwrap(), Progress::Ended { ready: true });
}

/// The program does not inherit the moved write end, which is on the number the channel had.
///
/// Mutant: `put_on` does not set `FD_CLOEXEC`.
#[skuld::test]
fn the_moved_write_end_is_closed_by_the_exec() {
    let (_gate, childs_gate) = UnixStream::pair().unwrap();
    let send_on = childs_gate.as_raw_fd();
    let (number_read, number_write) = std::io::pipe().unwrap();
    let (number_out, number_in) = (number_read.as_raw_fd(), number_write.as_raw_fd());
    let looks = program_at("/bin/sh", &["sh", "-c", "read n && test ! -e /dev/fd/$n"], &[]);
    let spawned = started(fork_libc, &looks, &|reporter| {
        write_decimal_line(number_in, reporter.fd())?;
        move_over(reporter, send_on)?;
        onto(number_out, 0)
    });
    assert_eq!(
        exit_status(&spawned.child),
        0,
        "the program has the channel's write end open"
    );
}

/// `number` in decimal and a newline, written to `to`. Allocates nothing.
fn write_decimal_line(to: RawFd, number: RawFd) -> Result<(), StepFailure> {
    let mut line = [0u8; 12];
    let mut start = line.len() - 1;
    line[start] = b'\n';
    let mut rest = number as u32;
    loop {
        start -= 1;
        line[start] = b'0' + (rest % 10) as u8;
        rest /= 10;
        if rest == 0 {
            break;
        }
    }
    let line = &line[start..];
    // SAFETY: `line` is valid for its length.
    if unsafe { libc::write(to, line.as_ptr().cast(), line.len()) } != line.len() as isize {
        return Err(call_failed());
    }
    Ok(())
}

/// [`a_record_write_to_a_gone_reader_leaves_the_child_alive`] for the moved pipe. The send keeps no copy of
/// the new read end, so it is gone before the first record.
///
/// Mutant: `moved_pipe` does not set `F_SETNOSIGPIPE`.
#[skuld::test]
fn a_record_write_to_a_gone_moved_reader_leaves_the_child_alive() {
    let spawned = started(fork_libc, &tool("/usr/bin/true"), &|reporter| {
        default_sigpipe()?;
        // SAFETY: in the child, which is where steps run.
        unsafe { reporter.move_channel(MOVE, &mut |_| Ok(())) }.map_err(move_failed)
    });
    assert_eq!(exit_status(&spawned.child), 0);
}
