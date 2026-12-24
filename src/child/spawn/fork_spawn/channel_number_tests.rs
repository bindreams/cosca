//! A child fd mapped onto the number of the spawn's status channel, through the public `Command`.

use std::os::fd::{AsRawFd, OwnedFd, RawFd};

use crate::error::Error;
use crate::os_process::fork::CloneKind;
use crate::test_own_process::{own_process, test_path, Completion};
use crate::Stdio;

/// A program that does not exist: the exec of one that no search looks for fails with `ENOENT`.
pub(super) const MISSING: &str = "/nonexistent/cosca-fork-spawn-tests";

#[track_caller]
pub(super) fn assert_not_found<T>(spawned: Result<T, Error>, what: &str) {
    match spawned {
        Err(Error::Io(e)) => assert_eq!(e.kind(), std::io::ErrorKind::NotFound, "{what}: {e:?}"),
        Err(other) => panic!("{what}: expected the exec's ENOENT, got {other:?}"),
        Ok(_) => panic!("{what}: the spawn of a program that does not exist succeeded"),
    }
}

/// Fills every free descriptor number below the soft `RLIMIT_NOFILE` with a duplicate of fd 0, and
/// returns them: the table is then full.
fn fill_to_the_limit() -> Vec<OwnedFd> {
    let stdin = rustix::stdio::stdin();
    let mut filled = Vec::new();
    loop {
        match rustix::io::fcntl_dupfd_cloexec(stdin, 3) {
            Ok(fd) => filled.push(fd),
            Err(rustix::io::Errno::MFILE) => return filled,
            Err(e) => panic!("dup fd 0 above stdio: {e}"),
        }
    }
}

/// The number of the write end of a status channel that is kept off no number, made as a start makes it:
/// after the descriptors the start itself opens before it (macOS: the box's two kqueues and the gate).
fn channel_number() -> RawFd {
    let _lock = crate::child::spawn::spawn_lock();
    #[cfg(target_os = "macos")]
    let _before = (
        crate::os_process::macos::child::ChildKqueues::new(&crate::identity::HostKernel).expect("the box's kqueues"),
        crate::child::spawn::moved_channel::gate_pair().expect("a gate"),
    );
    let (_status, write) = crate::child::spawn::fork_exec::channel(CloneKind::Plain, &[]).expect("a status channel");
    write.as_raw_fd()
}

/// `spawn` answers the exec's own error for a program that does not exist, when the command maps a child fd
/// onto the number the status channel took.
///
/// The descriptor limit is lowered to 256 and every free number below it is filled, then a block of
/// `BLOCK_LEN` is released: the spawn's descriptors can only take the block's numbers. The command maps a
/// child fd onto each of a run of numbers that covers every one the spawn's channel can take after its stdio
/// ends and its mapping sources. A channel that took one of them would be replaced by the mapping in the
/// child, and the failed exec's record would go to the mapped file: the spawn would not learn of it.
///
/// The block is the first run of free numbers the process has, so the test needs no number to be free that
/// the host's own descriptors might hold. A status channel made with the same descriptors open before it
/// takes a number in the mapped run (the premise the mutant depends on).
#[track_caller]
fn assert_a_failed_exec_is_reported<T>(done: &Completion, spawn: fn(&mut crate::Command) -> Result<T, Error>) {
    const BLOCK_LEN: RawFd = 80;
    const SOURCES: RawFd = 24;
    const LIMIT: libc::rlim_t = 256;
    let _limit = crate::test_child::lower_fd_limit(done, LIMIT);
    let filled = fill_to_the_limit();
    let free: std::collections::BTreeSet<RawFd> = filled.iter().map(AsRawFd::as_raw_fd).collect();
    let start = free
        .iter()
        .copied()
        .find(|&n| (n..n + BLOCK_LEN).all(|m| free.contains(&m)))
        .expect("a run of free numbers below the limit for the block");
    let block = start..start + BLOCK_LEN;
    // The three std ends of the spawn and the mappings' sources take the first of the block; whatever the spawn
    // opens next starts after them.
    let first_free = block.start + 3 + SOURCES;
    let targets = first_free..first_free + SOURCES;
    let (_kept, holes): (Vec<_>, Vec<_>) = filled.into_iter().partition(|fd| !block.contains(&fd.as_raw_fd()));
    assert_eq!(holes.len(), block.len(), "the block is made of free numbers");
    drop(holes);

    // The premise: with that many descriptors open, the channel's write end takes a number the command maps.
    {
        let stand_ins: Vec<OwnedFd> = (0..first_free - block.start)
            .map(|_| rustix::io::fcntl_dupfd_cloexec(rustix::stdio::stdin(), 3).expect("a stand-in for a source"))
            .collect();
        assert_eq!(stand_ins.last().map(AsRawFd::as_raw_fd), Some(first_free - 1));
        let number = channel_number();
        assert!(
            targets.contains(&number),
            "the channel's write end {number} is not among the mapped numbers {targets:?}"
        );
    }

    let mut cmd = crate::test_child::command(crate::test_child::Console::Hidden);
    // Exactly named, so that no search refuses it before the exec.
    cmd.raw_executable(MISSING).arg("missing");
    for target in targets {
        cmd.fd(target, Stdio::null()).expect("map a child fd");
    }
    assert_not_found(spawn(&mut cmd), "a child fd on every number the channel can take");
}

/// A child fd on the number the status channel took must not hide a failed exec.
///
/// Mutant: the channel's write end is not kept off the fd map's numbers.
#[skuld::test]
fn a_child_fd_on_the_status_channels_number_does_not_hide_a_failed_exec() {
    let Some(done) = own_process(
        test_path!(a_child_fd_on_the_status_channels_number_does_not_hide_a_failed_exec),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    assert_a_failed_exec_is_reported(&done, |cmd| cmd.spawn());
}

/// The same for a start-suspended spawn, whose exec is another call.
///
/// Mutant: the channel's write end is not kept off the fd map's numbers.
#[cfg(target_os = "macos")]
#[skuld::test]
fn a_child_fd_on_the_status_channels_number_does_not_hide_a_failed_start_suspended_exec() {
    let Some(done) = own_process(
        test_path!(a_child_fd_on_the_status_channels_number_does_not_hide_a_failed_start_suspended_exec),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    assert_a_failed_exec_is_reported(&done, |cmd| {
        cmd.spawn_suspended_with(crate::SuspendMode::StartSuspended)
    });
}
