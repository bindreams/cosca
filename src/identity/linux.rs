//! Linux process-identity backend. A process's [`Key`] is the inode of its pidfd on pidfs (6.9+),
//! else the raw field-22 `starttime` (jiffies) from `/proc/<pid>/stat`. Opening the pid ([`prove`])
//! gives a proven key. Reading the pidfd the caller holds gives a key that the caller's later peek
//! through that pidfd checks. `is_running` polls the pidfd, or reads the process state before 6.9;
//! `created_at` reads the `starttime` (bracketed for a pidfs id) and uses `/proc/stat` `btime` and
//! `_SC_CLK_TCK`. [`exit`] reads whether a process's exit has begun, from the `PF_EXITING` flag of
//! every thread's `stat`.

#[path = "linux/exit.rs"]
pub(crate) mod exit;
#[path = "linux/kernel.rs"]
pub(crate) mod kernel;
#[path = "linux/pid_file.rs"]
pub(crate) mod pid_file;
#[path = "linux/proc_read.rs"]
pub(crate) mod proc_read;
#[path = "linux/proc_scan.rs"]
pub(crate) mod proc_scan;
#[path = "linux/proc_view.rs"]
pub(crate) mod proc_view;
#[path = "linux/prove.rs"]
pub(crate) mod prove;
#[path = "linux/refusal.rs"]
pub(crate) mod refusal;

#[cfg(test)]
#[path = "linux/bracket_tests.rs"]
mod bracket_tests;

#[cfg(test)]
#[path = "linux/look_tests.rs"]
mod look_tests;

#[cfg(test)]
#[path = "linux/read_tests.rs"]
mod read_tests;

#[cfg(test)]
#[path = "linux/read_namespace_tests.rs"]
mod read_namespace_tests;

use std::os::fd::AsFd as _;
use std::time::{Duration, SystemTime};

use rustix::io::Errno;
use rustix::process::{Pid, PidfdFlags};

use self::kernel::Kernel;
use self::proc_read::ProcDir;
use self::prove::Proof;
use self::refusal::FailedCall;
use super::probe::{classify_unreadable, SignalProbe};
use super::stat_parse::{parse_pgrp, parse_ppid, parse_starttime_jiffies, running_from_stat, Task};
use super::{Existence, GroupRead, Liveness, OrderedRead, ParentRead, RawPid, Resolved, TokenKind, UnknownCause};
use crate::error::Error;

/// `kill(pid, 0)` — existence/permission check only, no signal delivered. The target
/// validation lives in the pure `probe` module so it is executed on every host.
fn signal_probe(kernel: &dyn Kernel, pid: RawPid) -> SignalProbe {
    let Some(target) = super::probe::signal_target(pid).and_then(Pid::from_raw) else {
        return SignalProbe::NotAPid;
    };
    match kernel.signal_probe(target) {
        Ok(()) => SignalProbe::Signalable,
        Err(Errno::SRCH) => SignalProbe::NoSuchProcess,
        Err(_) => SignalProbe::Denied,
    }
}

/// What one read of a pid's `stat` says of the pid.
enum StatOutcome {
    Found(Vec<u8>),
    /// No process holds the pid.
    Gone,
    /// The pid changed holder since the read looked it up: `ESRCH` while `kill(pid, 0)` finds a task.
    /// `ESRCH` says the `struct pid` the read looked up has lost its task, and no `struct pid` gains one
    /// after (Linux v6.12: `proc_single_show`, `__change_pid`); `kill`'s answer is the task of the
    /// `struct pid` that holds the number now, so another one.
    Replaced,
    /// The read could not tell, for this cause.
    Unknown(UnknownCause),
}

impl StatOutcome {
    /// The answer about a process that held the pid before the read. [`Replaced`](Self::Replaced) is its
    /// `Gone`: had it still held the pid, the read would have found its task.
    fn of_earlier_holder(self) -> (Resolved<Vec<u8>>, UnknownCause) {
        match self {
            StatOutcome::Found(stat) => (Resolved::Found(stat), UnknownCause::default()),
            StatOutcome::Gone | StatOutcome::Replaced => (Resolved::Gone, UnknownCause::default()),
            StatOutcome::Unknown(cause) => (Resolved::Unknown, cause),
        }
    }
}

/// [`read_in`] through a `/proc` that is shown to describe this process's own pid namespace. Any
/// other `/proc` leaves the read `Unknown`, and the unusable view is its cause: an outer
/// namespace's `/proc/<pid>` names another process, so what it says is no answer about `pid`.
fn read_stat(kernel: &dyn Kernel, pid: RawPid) -> StatOutcome {
    match proc_view::proc_view_with(kernel).into_dir() {
        Ok(dir) => read_in(kernel, &dir, pid),
        Err(why) => unviewable(kernel, pid, why),
    }
}

/// What `pid`'s `stat` is when the `/proc` it would be read through is not shown to number pids as
/// this process does (`why`): `Gone` only when `kill(pid, 0)` says so ([`resolve_unreadable`]), else
/// `Unknown`, and the view is the cause. Never `Replaced`: no `stat` was read.
fn unviewable(kernel: &dyn Kernel, pid: RawPid, why: proc_view::ViewUnreadable) -> StatOutcome {
    let report = format!(
        "the /proc view could not be established: {report}",
        report = crate::error::Report(&why)
    );
    resolve_unreadable(kernel, pid, report, UnknownCause::of_view(Some(why)))
}

/// The one by-pid read of `pid`'s `stat`, via `openat` on `dir`, not a `/proc` path lookup, as
/// [`resolve_read`] resolves it.
fn read_in(kernel: &dyn Kernel, dir: &ProcDir, pid: RawPid) -> StatOutcome {
    resolve_read(kernel, pid, pid_file::read(kernel, dir, pid, "stat"))
}

/// `read`, a read of `pid`'s `stat`. A failed read is `Gone` only when `kill(pid, 0)` says so. Otherwise
/// a read whose task exited is `Replaced`, and any other is `Unknown` with what the read knows: a refusal
/// or an unreadable `stat`, as [`pid_file::read`] classes it, and no cause for an absence (`hidepid`, a
/// racing exit). A whole-table scan has the other policy for `Gone`: it never asks `kill(pid, 0)`.
fn resolve_read(
    kernel: &dyn Kernel,
    pid: RawPid,
    read: Result<pid_file::ReadOutcome, pid_file::Unreadable>,
) -> StatOutcome {
    use pid_file::ReadOutcome;

    match read {
        Ok(ReadOutcome::Read(bytes)) => StatOutcome::Found(bytes),
        Ok(ReadOutcome::Exited(_)) => match classify_unreadable(signal_probe(kernel, pid)) {
            Resolved::Gone => StatOutcome::Gone,
            _ => StatOutcome::Replaced,
        },
        Ok(ReadOutcome::Missing(e) | ReadOutcome::Hidden(e)) => {
            resolve_unreadable(kernel, pid, crate::error::Report(&e), UnknownCause::default())
        }
        Ok(ReadOutcome::Refused(refusal)) => {
            let requirement = refusal.requirement().to_owned();
            resolve_unreadable(kernel, pid, requirement, UnknownCause::of_refusal(refusal))
        }
        Err(unreadable) => {
            let report = crate::error::Report(&unreadable).to_string();
            resolve_unreadable(kernel, pid, report, UnknownCause::of_unreadable(unreadable))
        }
    }
}

/// What `pid`'s `stat` being unavailable (`why`) says about it: `Gone` only if `kill(pid, 0)`
/// says `ESRCH`, else `Unknown` for `cause`. `ErrorKind` alone is not enough: under a `hidepid` mount
/// another user's `/proc/<pid>` is invisible, so a LIVE process yields `ENOENT`.
fn resolve_unreadable(
    kernel: &dyn Kernel,
    pid: RawPid,
    why: impl std::fmt::Display,
    cause: UnknownCause,
) -> StatOutcome {
    match classify_unreadable(signal_probe(kernel, pid)) {
        Resolved::Gone => StatOutcome::Gone,
        _ => {
            // `debug`, not `warn`: this is a per-pid probe the tree-walk calls once per
            // process per sweep. The decision made from it warns.
            log::debug!("/proc/{pid}/stat not read ({why}) but the pid is not provably gone");
            StatOutcome::Unknown(cause)
        }
    }
}

/// Whether `kill(pid, 0)` answers `ESRCH`. It resolves `pid` in THIS process's pid namespace,
/// which is the one a caller's pid lives in, so unlike a `/proc` read this answer does not
/// depend on which namespace `/proc` describes.
pub(super) fn signal_says_no_such_process(kernel: &dyn Kernel, pid: RawPid) -> bool {
    signal_probe(kernel, pid) == SignalProbe::NoSuchProcess
}

/// What makes a Linux process: `pidfs`, the inode of its pidfd, or, below Linux 6.9 where pidfds
/// have no inode of their own, the `starttime` ticks `/proc` shows, and which task they are of. Two ids
/// of different kinds never compare equal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Key {
    Pidfs(u64),
    /// The `starttime` ticks of a thread group's leader.
    Ticks(u64),
    /// The `starttime` ticks of a thread that leads no group, which `pidfd_open` refused.
    ThreadTicks(u64),
}

impl Key {
    /// The value, whichever the kind.
    pub(super) fn raw(self) -> u64 {
        match self {
            Key::Pidfs(v) | Key::Ticks(v) | Key::ThreadTicks(v) => v,
        }
    }

    /// The `Ticks` key of `ticks`, the start time of a `task`.
    fn of_task(task: Task, ticks: u64) -> Key {
        match task {
            Task::GroupLeader => Key::Ticks(ticks),
            Task::Thread => Key::ThreadTicks(ticks),
        }
    }

    /// A key restored from a record's `token` of the kind the record names, which validation has
    /// shown to be a kind this build knows. A record whose kind disagrees with its boot gives a key
    /// of the other kind, which [`of_stat`]'s arms read as `Gone`.
    pub(super) fn restored(token: u64, kind: Option<&TokenKind>) -> Key {
        debug_assert!(
            matches!(kind, Some(TokenKind::Pidfs | TokenKind::Ticks | TokenKind::ThreadTicks)),
            "a validated record names a kind of token this build knows, not {kind:?}"
        );
        match kind {
            Some(TokenKind::Pidfs) => Key::Pidfs(token),
            Some(TokenKind::ThreadTicks) => Key::ThreadTicks(token),
            _ => Key::Ticks(token),
        }
    }

    /// The kind a record names for this key.
    pub(super) fn wire_kind(self) -> Option<TokenKind> {
        Some(match self {
            Key::Pidfs(_) => TokenKind::Pidfs,
            Key::Ticks(_) => TokenKind::Ticks,
            Key::ThreadTicks(_) => TokenKind::ThreadTicks,
        })
    }

    /// The `Ticks` key of `v`: this backend's default kind, for tests that run on every platform.
    #[cfg(test)]
    pub(crate) fn for_test(v: u64) -> Key {
        Key::Ticks(v)
    }

    /// The ticks of a `Ticks` key, for a test that states them in a `stat` it fakes.
    #[cfg(test)]
    pub(crate) fn ticks(self) -> u64 {
        match self {
            Key::Ticks(v) | Key::ThreadTicks(v) => v,
            Key::Pidfs(_) => panic!("{self:?} has no ticks"),
        }
    }

    /// The same kind with another value.
    #[cfg(test)]
    pub(super) fn other_value(self) -> Key {
        match self {
            Key::Pidfs(v) => Key::Pidfs(v.wrapping_add(1)),
            Key::Ticks(v) => Key::Ticks(v.wrapping_add(1)),
            Key::ThreadTicks(v) => Key::ThreadTicks(v.wrapping_add(1)),
        }
    }
}

/// What a pidfd opened for a pid says about which kind of [`Key`] it has.
enum Look {
    /// The process's pidfd has this inode on pidfs.
    Pidfs(u64),
    /// This host's pidfds have no inode of their own (before Linux 6.9): `/proc` says, and the pid
    /// holds this task.
    Ticks(Task),
    /// No process holds the pid.
    Gone,
    /// The open or the inode read failed in a way that says nothing about the pid.
    Unknown(UnknownCause),
}

/// What a pid that gave no pidfd says about which kind of [`Key`] its process has.
enum NoPidfd {
    /// This host's pidfds have no inode of their own (before Linux 6.9), and the pid refused both
    /// opens with `EINVAL`: a thread that leads no group holds it, and `/proc` says the rest.
    Thread,
    /// No process holds the pid.
    Gone,
    /// The open failed in a way that says nothing about the pid.
    Unknown(UnknownCause),
}

impl From<NoPidfd> for Look {
    fn from(refused: NoPidfd) -> Look {
        match refused {
            NoPidfd::Thread => Look::Ticks(Task::Thread),
            NoPidfd::Gone => Look::Gone,
            NoPidfd::Unknown(cause) => Look::Unknown(cause),
        }
    }
}

/// A pid that neither open takes with `EINVAL` is a reaped group leader whose number lives on as a
/// process-group id (6.12), or a kernel with no `PIDFD_THREAD` (before 6.9). Which one is whether
/// this host's pidfds are pidfs ([`host_is_pidfs`]). On pidfs the pid is no task (`Gone`, and
/// `/proc` is not read, so a process that takes the number meanwhile is not misread as ticks);
/// elsewhere the pid is [`NoPidfd::Thread`], a thread that leads no group, and `/proc` says the rest.
fn open(kernel: &dyn Kernel, pid: RawPid) -> Result<prove::Opened, NoPidfd> {
    let Some(target) = prove::target(pid) else {
        return Err(NoPidfd::Gone);
    };
    Err(match prove::open(kernel, target) {
        Ok(opened) => return Ok(opened),
        // `ENOENT` is the retry's: `open` retries only after `INVAL` or `ENOENT`, and `prove` takes
        // it as `Lost` too.
        Err(Errno::SRCH | Errno::NOENT) => NoPidfd::Gone,
        Err(Errno::INVAL) => match host_is_pidfs(kernel) {
            Ok(true) => NoPidfd::Gone,
            Ok(false) => NoPidfd::Thread,
            Err(failed) => NoPidfd::Unknown(UnknownCause::of_call(failed)),
        },
        Err(e) => NoPidfd::Unknown(UnknownCause::of_call(FailedCall::pidfd_open(e))),
    })
}

/// Whether this host's pidfds are pidfs: the kept answer, else this process's own pidfd's.
fn host_is_pidfs(kernel: &dyn Kernel) -> Result<bool, FailedCall> {
    if let Some(kept) = kernel.pidfs_kept() {
        return Ok(kept);
    }
    let pidfd = own_pidfd(kernel)?;
    kernel.host_pidfs(pidfd.as_fd()).map_err(FailedCall::pidfs_ino)
}

/// Opens `pid` and asks its pidfd which kind of key the process has.
fn look(kernel: &dyn Kernel, pid: RawPid) -> Look {
    match open(kernel, pid) {
        Ok(opened) => look_at(kernel, opened.fd.as_fd()),
        Err(refused) => refused.into(),
    }
}

/// What the pidfd `fd` says about which kind of key its process has.
fn look_at(kernel: &dyn Kernel, fd: std::os::fd::BorrowedFd<'_>) -> Look {
    match kernel.pidfs_ino(fd) {
        Ok(Some(ino)) => Look::Pidfs(ino),
        Ok(None) => Look::Ticks(Task::GroupLeader),
        Err(e) => Look::Unknown(UnknownCause::of_call(FailedCall::pidfs_ino(e))),
    }
}

/// What showed a read of a pid that the pid changed holder while it was read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HolderChange {
    /// The pidfd opened for the pid shows its target reaped.
    Reaped,
    /// `pidfd_open` took the pid after it had refused it.
    Opened,
    /// A `PIDFD_THREAD`-only pidfd's pid opens again as another holder or none (see [`held_pidfs`]).
    ThreadReplaced,
    /// A `stat` read failed with `ESRCH` while `kill(pid, 0)` finds a task ([`StatOutcome::Replaced`]).
    StatReplaced,
    /// The pid opens after a `stat` read as another inode than before it, or as none ([`Proof::Lost`]).
    InodeReplaced,
    /// Two `stat` reads show two start times.
    StartTime,
    /// The opens before and after a `stat` read find two kinds of task.
    Kind,
}

impl std::fmt::Display for HolderChange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            HolderChange::Reaped => "the process its pidfd names was reaped",
            HolderChange::Opened => "pidfd_open took the pid after refusing it",
            HolderChange::ThreadReplaced => "the thread its pidfd names no longer holds the pid",
            HolderChange::StatReplaced => "the task whose stat was read is gone and another holds the pid",
            HolderChange::InodeReplaced => "the process that held the pid before its stat read no longer holds it",
            HolderChange::StartTime => "two stat reads show two start times",
            HolderChange::Kind => "the opens before and after its stat read found two kinds of task",
        })
    }
}

/// Logs that a read of `pid` is made again because of `change`. Every such read logs.
pub(crate) fn log_read_again(pid: RawPid, change: HolderChange) {
    log::debug!("identity: pid {pid} changed holder during a read ({change}), so it is read again");
}

/// The identity of `pid`: its pidfd's inode on pidfs, else its `starttime` ticks, of the task
/// [`labelled_stat`] shows the `stat` is of; and what made it `Unknown`, when the read knows.
pub(super) fn of(kernel: &dyn Kernel, pid: RawPid) -> (Resolved<Key>, UnknownCause) {
    of_looked(kernel, pid, look)
}

/// [`of`] for the process that has, or had, the number `pid`: `Gone` also once a thread that leads no
/// group has it. Which it is comes from the open the key is of, so it needs no read of its own.
pub(super) fn of_process(kernel: &dyn Kernel, pid: RawPid) -> (Resolved<Key>, UnknownCause) {
    of_looked(kernel, pid, |kernel, pid| match open(kernel, pid) {
        // The first open found no group leader, so no process had the number then, whatever the retry opened.
        Ok(prove::Opened { thread: Some(_), .. }) | Err(NoPidfd::Thread) => Look::Gone,
        Ok(opened) => look_at(kernel, opened.fd.as_fd()),
        Err(refused) => refused.into(),
    })
}

/// [`of`], from what `look` says of `pid`, asked again when the pid changed hands.
fn of_looked(
    kernel: &dyn Kernel,
    pid: RawPid,
    look: impl Fn(&dyn Kernel, RawPid) -> Look,
) -> (Resolved<Key>, UnknownCause) {
    loop {
        match look(kernel, pid) {
            Look::Ticks(task) => match labelled_stat(kernel, pid, task) {
                Ok(read) => return ticks_key(read, pid, task),
                Err(change) => log_read_again(pid, change),
            },
            look => return key_of(kernel, pid, look),
        }
    }
}

/// `pid`'s `stat`, read between the open that said `task` holds the pid and another open of it. The
/// same kind of task both times means the `stat` is of that task: a number is another task's only
/// after its holder is reaped and the allocator, which hands numbers out in a cycle, wraps the whole
/// pid space, and a thread never becomes a group leader or the reverse (an `execve` in a thread hands
/// the leader's number to that thread, and frees the thread's own). A kind that changed means the pid
/// changed hands: `Err`, and the caller opens it again; so does a read that saw the holder change
/// ([`StatOutcome::Replaced`]). A pid the open after finds free is `Gone`. A read that could not tell is
/// checked the same way, as it may have failed for the next holder: with the same kind of task after it,
/// or an open that fails, its own answer and cause stand.
fn labelled_stat(
    kernel: &dyn Kernel,
    pid: RawPid,
    task: Task,
) -> Result<(Resolved<Vec<u8>>, UnknownCause), HolderChange> {
    let read = match read_stat(kernel, pid) {
        StatOutcome::Found(stat) => (Resolved::Found(stat), UnknownCause::default()),
        StatOutcome::Gone => return Ok((Resolved::Gone, UnknownCause::default())),
        StatOutcome::Replaced => return Err(HolderChange::StatReplaced),
        StatOutcome::Unknown(cause) => (Resolved::Unknown, cause),
    };
    match open(kernel, pid) {
        Ok(_) if task == Task::GroupLeader => Ok(read),
        Err(NoPidfd::Thread) if task == Task::Thread => Ok(read),
        Ok(_) | Err(NoPidfd::Thread) => Err(HolderChange::Kind),
        Err(NoPidfd::Gone) => Ok((Resolved::Gone, UnknownCause::default())),
        Err(NoPidfd::Unknown(cause)) if matches!(read.0, Resolved::Found(_)) => Ok((Resolved::Unknown, cause)),
        Err(NoPidfd::Unknown(_)) => Ok(read),
    }
}

/// The key of the task `task` that `read`, a read of `pid`'s `stat`, is of.
fn ticks_key(read: (Resolved<Vec<u8>>, UnknownCause), pid: RawPid, task: Task) -> (Resolved<Key>, UnknownCause) {
    let (stat, cause) = read;
    (ticks_from(pid, stat).map(|ticks| Key::of_task(task, ticks)), cause)
}

/// What [`of_opened`] found at `pid`. `H` is a held process's key (above the backend, its id).
pub(crate) enum OfOpenedOutcome<H> {
    /// The process holding the pid, and the pidfd the read opened, which names it.
    Held { id: H, opened: prove::Opened },
    /// A thread leading no group holds the pid (before Linux 6.9): `pidfd_open` refused it with
    /// `EINVAL` before and after two `stat` reads that show one start time, and the second read says
    /// whether it runs.
    Unopened { liveness: Liveness },
    /// No process holds the pid.
    Gone,
    /// The read could not tell, for this cause.
    Unknown(UnknownCause),
    /// The read saw the pid change holder. It says nothing of who holds the pid now.
    Overtaken(HolderChange),
}

impl<H> OfOpenedOutcome<H> {
    /// `read`, a read that found no `stat`.
    fn unread(read: StatOutcome) -> Self {
        debug_assert!(
            !matches!(read, StatOutcome::Found(_)),
            "a read that found its value has another outcome"
        );
        match read {
            StatOutcome::Gone => OfOpenedOutcome::Gone,
            StatOutcome::Replaced => OfOpenedOutcome::Overtaken(HolderChange::StatReplaced),
            StatOutcome::Found(_) => OfOpenedOutcome::Unknown(UnknownCause::default()),
            StatOutcome::Unknown(cause) => OfOpenedOutcome::Unknown(cause),
        }
    }
}

/// [`of`], keeping the pidfd the read opened.
pub(super) fn of_opened(kernel: &dyn Kernel, pid: RawPid) -> OfOpenedOutcome<Key> {
    match open(kernel, pid) {
        Ok(opened) => match look_at(kernel, opened.fd.as_fd()) {
            Look::Pidfs(ino) => held_pidfs(kernel, pid, ino, opened),
            Look::Ticks(task) => {
                debug_assert!(
                    matches!(task, Task::GroupLeader),
                    "a pidfd that opened names a group leader"
                );
                held_ticks(kernel, pid, opened)
            }
            Look::Gone => OfOpenedOutcome::Gone,
            Look::Unknown(cause) => OfOpenedOutcome::Unknown(cause),
        },
        Err(NoPidfd::Thread) => unopened(kernel, pid),
        Err(NoPidfd::Gone) => OfOpenedOutcome::Gone,
        Err(NoPidfd::Unknown(cause)) => OfOpenedOutcome::Unknown(cause),
    }
}

/// The `Pidfs` key `ino` of the process `opened` names, which was opened by `pid`. A pidfd that only
/// `PIDFD_THREAD` opened (`opened.thread`) names a thread, after the open that refused it: the thread's
/// number may have been freed and taken by a group leader, or by another thread, between the two. The
/// pid is opened again and its inode compared with `ino` ([`prove::prove`]): another holder (or none)
/// is [`OfOpenedOutcome::Overtaken`], and a failed open is the answer. The same holder is answered
/// from that open's own fd and thread mark, so a leader the `PIDFD_THREAD` open took is a process and
/// a thread (a ptraced zombie included) stays one.
fn held_pidfs(kernel: &dyn Kernel, pid: RawPid, ino: u64, opened: prove::Opened) -> OfOpenedOutcome<Key> {
    let opened = if opened.thread.is_some() {
        match prove::prove(kernel, pid, ino) {
            Proof::Holds { fd, thread } => prove::Opened { fd, thread },
            Proof::Lost => return OfOpenedOutcome::Overtaken(HolderChange::ThreadReplaced),
            Proof::Unknown(call) => return OfOpenedOutcome::Unknown(UnknownCause::of_call(call)),
        }
    } else {
        opened
    };
    OfOpenedOutcome::Held {
        id: Key::Pidfs(ino),
        opened,
    }
}

/// The `Ticks` key of the process `opened` names, which was opened by `pid`: its `stat` read through
/// one `/proc` dirfd, then the pidfd's fdinfo read there ([`proc_view::pidfd_numbers`]). A target
/// the fdinfo shows reaped may have left the pid to another process before the `stat` read:
/// [`OfOpenedOutcome::Overtaken`], and so is a `stat` read that saw the holder change
/// ([`StatOutcome::Replaced`]). A target the fdinfo numbers as `pid` held it through the read, and the
/// `stat`, or its failure, was its own; a view not shown to be ours, or a `/proc` that does not open,
/// answers with its reason ([`unviewable`]).
fn held_ticks(kernel: &dyn Kernel, pid: RawPid, opened: prove::Opened) -> OfOpenedOutcome<Key> {
    let read = match kernel.open_proc() {
        Ok(dir) => {
            let read = pid_file::read(kernel, &dir, pid, "stat");
            match proc_view::pidfd_numbers(kernel, &dir, opened.fd.as_fd(), pid) {
                Ok(proc_view::Numbering::Matches) => resolve_read(kernel, pid, read),
                Ok(proc_view::Numbering::Reaped) => return OfOpenedOutcome::Overtaken(HolderChange::Reaped),
                Err(why) => unviewable(kernel, pid, why),
            }
        }
        Err(why) => unviewable(kernel, pid, why.into()),
    };
    match read {
        StatOutcome::Found(stat) => match starttime_of(pid, &stat) {
            Some(ticks) => OfOpenedOutcome::Held {
                id: Key::Ticks(ticks),
                opened,
            },
            None => OfOpenedOutcome::Unknown(UnknownCause::default()),
        },
        unread => OfOpenedOutcome::unread(unread),
    }
}

/// What holds `pid`, which `pidfd_open` refused with `EINVAL` (before Linux 6.9): its `stat` read,
/// the pid opened again, and the `stat` read again, through one `/proc` view. An open that now takes
/// the pid, a read that sees the holder change ([`StatOutcome::Replaced`]), or two start times, is
/// [`OfOpenedOutcome::Overtaken`]. A first read that shows the pid free is `Gone`, and one that sees
/// the holder change is `Overtaken`, before the second open; one that says neither
/// ([`unopened_stat`]) is the answer when the second open refuses the pid too.
fn unopened(kernel: &dyn Kernel, pid: RawPid) -> OfOpenedOutcome<Key> {
    let first = match proc_view::proc_view_with(kernel).into_dir() {
        Ok(dir) => unopened_stat(kernel, &dir, pid).map(|seen| (dir, seen)),
        Err(why) => Err(OfOpenedOutcome::unread(unviewable(kernel, pid, why))),
    };
    if let Err(answer @ (OfOpenedOutcome::Gone | OfOpenedOutcome::Overtaken(_))) = first {
        return answer;
    }
    match open(kernel, pid) {
        Ok(_) => return OfOpenedOutcome::Overtaken(HolderChange::Opened),
        Err(NoPidfd::Thread) => {}
        Err(NoPidfd::Gone) => return OfOpenedOutcome::Gone,
        Err(NoPidfd::Unknown(cause)) => return OfOpenedOutcome::Unknown(cause),
    }
    let (dir, (first, _)) = match first {
        Ok(first) => first,
        Err(answer) => return answer,
    };
    match unopened_stat(kernel, &dir, pid) {
        Ok((now, stat)) if now == first => OfOpenedOutcome::Unopened {
            liveness: running_from_stat(&stat, now, Task::Thread),
        },
        Ok(_) => OfOpenedOutcome::Overtaken(HolderChange::StartTime),
        Err(answer) => answer,
    }
}

/// One read of `pid`'s `stat` in `dir` for [`unopened`]: the task's start time and `stat`. A read that
/// sees the holder change is `Err(Overtaken)` ([`StatOutcome::Replaced`]); any other read that finds no
/// task cannot tell who holds the pid: `Err` of what [`resolve_read`] makes of it, `Gone` or `Unknown`.
/// A `stat` that `hidepid` hides says nothing of whether a task is there: `ENOENT` under
/// `hidepid=invisible`, the same as of a task that is gone, or `EPERM` under `hidepid=noaccess`.
fn unopened_stat(kernel: &dyn Kernel, dir: &ProcDir, pid: RawPid) -> Result<(u64, Vec<u8>), OfOpenedOutcome<Key>> {
    match read_in(kernel, dir, pid) {
        StatOutcome::Found(stat) => match starttime_of(pid, &stat) {
            Some(ticks) => Ok((ticks, stat)),
            None => Err(OfOpenedOutcome::Unknown(UnknownCause::default())),
        },
        unread => Err(OfOpenedOutcome::unread(unread)),
    }
}

/// [`of`] through `held`, a pidfd the caller already holds for `pid`, instead of opening the pid
/// again. A pidfd that has no inode of its own (before Linux 6.9) falls back to `/proc` by `pid`.
pub(super) fn of_held(
    kernel: &dyn Kernel,
    pid: RawPid,
    held: std::os::fd::BorrowedFd<'_>,
) -> (Resolved<Key>, UnknownCause) {
    debug_assert!(
        !held_names_another_pid(kernel, pid, held),
        "`held` is a pidfd of another process than {pid}"
    );
    key_of(kernel, pid, look_at(kernel, held))
}

/// Whether the fdinfo of `held` shows a pid other than `pid`. A reaped target, a target the `/proc`
/// view does not number, and an fdinfo or view that cannot be read show none.
fn held_names_another_pid(kernel: &dyn Kernel, pid: RawPid, held: std::os::fd::BorrowedFd<'_>) -> bool {
    let Ok(dir) = proc_view::proc_view_with(kernel).into_dir() else {
        return false;
    };
    matches!(
        proc_view::pidfd_pid_in(kernel, &dir, held),
        Ok(proc_view::PidfdTarget::Pid(shown)) if shown != 0 && shown != pid
    )
}

/// The key `look` says `pid` has. A ticks `stat` is read with no open after it: `of_held`'s pidfd
/// holds the process the label is of, which held the pid before the read.
fn key_of(kernel: &dyn Kernel, pid: RawPid, look: Look) -> (Resolved<Key>, UnknownCause) {
    match look {
        Look::Pidfs(ino) => (Resolved::Found(Key::Pidfs(ino)), UnknownCause::default()),
        Look::Gone => (Resolved::Gone, UnknownCause::default()),
        Look::Unknown(cause) => (Resolved::Unknown, cause),
        Look::Ticks(task) => ticks_key(read_stat(kernel, pid).of_earlier_holder(), pid, task),
    }
}

/// [`of`], and a `stat` record that is that process's own: for a `Pidfs` key the bracketed one, and
/// for ticks the very record the ticks were read from. `expected`: see
/// [`ProcessId::of_ordered_with`](super::ProcessId::of_ordered_with). A pidfd that shows another
/// kind of key or another inode is `Gone` before the `stat` is read. The ticks are of the task
/// [`labelled_stat`] shows the `stat` is of, and a `Ticks` key other than `expected`, known only from
/// that `stat`, is `Gone`.
///
/// A read that saw the pid change holder is made again, whatever the kind of key, unless `expected` names
/// the process: that one held the pid before the read, so it is `Gone`.
pub(super) fn of_stat(
    kernel: &dyn Kernel,
    pid: RawPid,
    expected: Option<Key>,
) -> (Resolved<(Key, Vec<u8>)>, UnknownCause) {
    loop {
        let read = match look(kernel, pid) {
            Look::Pidfs(ino) if expected.is_some_and(|expected| expected != Key::Pidfs(ino)) => {
                Ok((Resolved::Gone, UnknownCause::default()))
            }
            Look::Ticks(_) if matches!(expected, Some(Key::Pidfs(_))) => Ok((Resolved::Gone, UnknownCause::default())),
            Look::Gone => Ok((Resolved::Gone, UnknownCause::default())),
            Look::Unknown(cause) => Ok((Resolved::Unknown, cause)),
            Look::Pidfs(ino) => {
                bracketed_stat(kernel, pid, ino).map(|(stat, cause)| (stat.map(|stat| (Key::Pidfs(ino), stat)), cause))
            }
            Look::Ticks(task) => labelled_stat(kernel, pid, task).map(|(stat, cause)| {
                let bytes = match &stat {
                    Resolved::Found(bytes) => bytes.clone(),
                    _ => Vec::new(),
                };
                match ticks_from(pid, stat).map(|ticks| (Key::of_task(task, ticks), bytes)) {
                    Resolved::Found((key, _)) if expected.is_some_and(|expected| expected != key) => {
                        (Resolved::Gone, UnknownCause::default())
                    }
                    read => (read, cause),
                }
            }),
        };
        match read {
            Ok(read) => return read,
            Err(_) if expected.is_some() => return (Resolved::Gone, UnknownCause::default()),
            Err(change) => log_read_again(pid, change),
        }
    }
}

/// Whether the process `pid` names is in process group `pgid`, read from one `stat` that gives both its identity and
/// its group. A `stat` with no parseable group is [`GroupRead::Unknown`], with no cause.
///
/// `expected`: the process the caller means, when it has one. A pid that another process holds is [`GroupRead::Gone`],
/// and so is one that changed holder during the read ([`of_stat`]).
pub(crate) fn group_member(
    kernel: &dyn Kernel,
    pid: RawPid,
    pgid: RawPid,
    expected: Option<super::ProcessId>,
) -> GroupRead {
    debug_assert!(
        !expected.is_some_and(|expected| expected.pid() != pid),
        "{expected:?} is not the process asked about, at pid {pid}"
    );
    match super::ProcessId::of_stat_with(kernel, pid, expected.map(|id| id.key)) {
        (Resolved::Found((id, stat)), _) => match parse_pgrp(&stat) {
            Some(group) if group == pgid => GroupRead::Member { id, system: false },
            Some(_) => GroupRead::Elsewhere,
            None => {
                log::debug!("identity: the stat of pid {pid} has no parseable process group");
                GroupRead::Unknown(UnknownCause::default())
            }
        },
        (Resolved::Gone, _) => GroupRead::Gone,
        (Resolved::Unknown, cause) => GroupRead::Unknown(cause),
    }
}

/// The key and the parent number of `pid`, the latter from the `stat` that [`of_stat`] pairs with
/// the key, with no order key. The ppid is parsed (and an unreadable one logged) only when
/// `ask_parent`, and is then unreadable, not a parent number.
pub(super) fn ordered_read(kernel: &dyn Kernel, pid: RawPid, expected: Option<Key>, ask_parent: bool) -> OrderedRead {
    let (read, cause) = of_stat(kernel, pid, expected);
    let (key, stat) = match read {
        Resolved::Found(found) => found,
        Resolved::Gone => return OrderedRead::missing(Resolved::Gone, cause, ask_parent),
        Resolved::Unknown => return OrderedRead::missing(Resolved::Unknown, cause, ask_parent),
    };
    let parent = if !ask_parent {
        ParentRead::NotAsked
    } else if let Some(ppid) = parse_ppid(&stat) {
        ParentRead::Is(ppid)
    } else {
        log::debug!("identity: the stat of pid {pid} has no readable ppid");
        ParentRead::Unreadable
    };
    // No order key: nothing on Linux orders by the start time, so a `stat` without one still gives
    // its ppid.
    OrderedRead {
        read: Resolved::Found((key, None)),
        parent,
        cause,
    }
}

/// Whether the process `key` names still holds `pid`.
pub(super) fn exists(kernel: &dyn Kernel, pid: RawPid, key: Key) -> (Existence, UnknownCause) {
    match key {
        Key::Ticks(ticks) | Key::ThreadTicks(ticks) => ticks_existence(read_stat(kernel, pid), pid, ticks),
        Key::Pidfs(ino) => match prove::prove(kernel, pid, ino) {
            Proof::Holds { .. } => (Existence::Present, UnknownCause::default()),
            Proof::Lost => (Existence::Gone, UnknownCause::default()),
            Proof::Unknown(call) => (Existence::Unknown, UnknownCause::of_call(call)),
        },
    }
}

/// [`exists`], reading through the `/proc` at `proc_dir`: a `Pidfs` id needs no `/proc`.
pub(super) fn exists_in_explained(
    kernel: &dyn Kernel,
    proc_dir: &ProcDir,
    pid: RawPid,
    key: Key,
) -> (Existence, UnknownCause) {
    match key {
        Key::Ticks(ticks) | Key::ThreadTicks(ticks) => ticks_existence(read_in(kernel, proc_dir, pid), pid, ticks),
        Key::Pidfs(_) => exists(kernel, pid, key),
    }
}

/// What `read`, a read of `pid`'s `stat`, says of whether the process with `Ticks` key `ticks`
/// still holds `pid`.
fn ticks_existence(read: StatOutcome, pid: RawPid, ticks: u64) -> (Existence, UnknownCause) {
    let (held, cause) = held_stat(read, pid, ticks);
    let existence = match held {
        Resolved::Found(_) => Existence::Present,
        Resolved::Gone => Existence::Gone,
        Resolved::Unknown => Existence::Unknown,
    };
    (existence, cause)
}

/// What holds a pid that the process with `Ticks` key `ticks` held, from one read of the pid's `stat`.
#[derive(Debug)]
pub(crate) enum Occupant {
    /// The pid holds no process of that key.
    Gone,
    /// The pid still holds it, and `Liveness` says whether it runs, from the same `stat`.
    Present(Liveness),
    /// The read could not say whether the pid still holds it; the cause is what the read knows.
    Unknown(UnknownCause),
}

/// [`Occupant`] of `pid` for the process with `Ticks` key `ticks`, reading through the `/proc` at
/// `proc_dir`: the one [`held_stat`] read tells whether the pid still holds the process and, by
/// [`running_from_stat`], whether it runs as `task`.
pub(super) fn occupant_in(kernel: &dyn Kernel, proc_dir: &ProcDir, pid: RawPid, ticks: u64, task: Task) -> Occupant {
    match held_stat(read_in(kernel, proc_dir, pid), pid, ticks) {
        (Resolved::Found(stat), _) => Occupant::Present(running_from_stat(&stat, ticks, task)),
        (Resolved::Gone, _) => Occupant::Gone,
        (Resolved::Unknown, cause) => Occupant::Unknown(cause),
    }
}

/// `read`, a read of `pid`'s `stat`, when it is the record of the process with `Ticks` key `ticks`:
/// `Gone` when the pid holds no such process, `Unknown` when the read cannot say. The one place that
/// decides, from a `stat`, whether a pid still holds a `Ticks` process.
fn held_stat(read: StatOutcome, pid: RawPid, ticks: u64) -> (Resolved<Vec<u8>>, UnknownCause) {
    let (stat, cause) = match read.of_earlier_holder() {
        (Resolved::Found(stat), cause) => (stat, cause),
        unread => return unread,
    };
    match starttime_of(pid, &stat) {
        Some(now) if now == ticks => (Resolved::Found(stat), cause),
        Some(_) => (Resolved::Gone, cause),
        None => (Resolved::Unknown, cause),
    }
}

/// `pid`'s `starttime` ticks from `stat`: RAW jiffies, NOT converted to wall-clock.
fn ticks_from(pid: RawPid, stat: Resolved<Vec<u8>>) -> Resolved<u64> {
    match stat {
        Resolved::Found(stat) => starttime_of(pid, &stat).map_or(Resolved::Unknown, Resolved::Found),
        Resolved::Gone => Resolved::Gone,
        Resolved::Unknown => Resolved::Unknown,
    }
}

/// `stat`'s `starttime` ticks; `None` when the record is truncated.
fn starttime_of(pid: RawPid, stat: &[u8]) -> Option<u64> {
    let ticks = parse_starttime_jiffies(stat);
    if ticks.is_none() {
        // Reachable when a task exits mid-read and the kernel hands back a truncated
        // buffer, so this must not be an assertion.
        log::debug!("/proc/{pid}/stat has no parseable starttime");
    }
    ticks
}

/// `pid`'s `stat` while the process with `pidfs` inode `ino` holds the pid: read, then proved again.
/// A process that holds the pid when the proof is made held it from when the id was made, so the
/// `stat` read between is its own; the other order would let a reuser's `stat` through. `Err` when
/// the read saw the pid change holder ([`StatOutcome::Replaced`]), or the proof finds another process
/// or none. A read that could not tell is proved too, as it may have failed for a reuser: with no change
/// of holder shown, its own answer and cause stand.
fn bracketed_stat(
    kernel: &dyn Kernel,
    pid: RawPid,
    ino: u64,
) -> Result<(Resolved<Vec<u8>>, UnknownCause), HolderChange> {
    let read = match read_stat(kernel, pid) {
        StatOutcome::Found(stat) => (Resolved::Found(stat), UnknownCause::default()),
        StatOutcome::Gone => return Ok((Resolved::Gone, UnknownCause::default())),
        StatOutcome::Replaced => return Err(HolderChange::StatReplaced),
        StatOutcome::Unknown(cause) => (Resolved::Unknown, cause),
    };
    match prove::prove(kernel, pid, ino) {
        Proof::Holds { .. } => Ok(read),
        Proof::Lost => Err(HolderChange::InodeReplaced),
        Proof::Unknown(call) if matches!(read.0, Resolved::Found(_)) => {
            Ok((Resolved::Unknown, UnknownCause::of_call(call)))
        }
        Proof::Unknown(_) => Ok(read),
    }
}

/// When the process `key` names started, in ticks: a `Ticks` key is that, and a `Pidfs` key's
/// process shows it in its bracketed `stat`. A pid that changed holder during that read is `Gone`: the
/// process held it before.
fn start_ticks(kernel: &dyn Kernel, pid: RawPid, key: Key) -> (Resolved<u64>, UnknownCause) {
    match key {
        Key::Ticks(ticks) | Key::ThreadTicks(ticks) => (Resolved::Found(ticks), UnknownCause::default()),
        Key::Pidfs(ino) => match bracketed_stat(kernel, pid, ino) {
            Ok((stat, cause)) => (ticks_from(pid, stat), cause),
            Err(_) => (Resolved::Gone, UnknownCause::default()),
        },
    }
}

pub(super) fn is_running(kernel: &dyn Kernel, pid: RawPid, key: Key) -> Liveness {
    match key {
        Key::Ticks(ticks) => liveness_of(read_stat(kernel, pid), ticks, Task::GroupLeader),
        Key::ThreadTicks(ticks) => liveness_of(read_stat(kernel, pid), ticks, Task::Thread),
        // The pidfd polls readable once the process has exited, a zombie included, and not before:
        // `/proc` shows `Z` for a live process whose leader thread exited, its pidfd does not.
        Key::Pidfs(ino) => match prove::prove(kernel, pid, ino) {
            Proof::Holds { fd, .. } => match crate::os_process::poll::is_readable(fd.as_fd()) {
                Ok(true) => Liveness::Dead,
                Ok(false) => Liveness::Alive,
                Err(e) => {
                    log::debug!(
                        "the pidfd of pid {pid} could not be polled: {report}",
                        report = crate::error::Report(&e)
                    );
                    Liveness::Unknown
                }
            },
            Proof::Lost => Liveness::Dead,
            Proof::Unknown(call) => {
                log::debug!(
                    "the pidfd of pid {pid} could not be opened or proved ({name}): {report}",
                    name = call.name(),
                    report = crate::error::Report(&std::io::Error::from(call.errno()))
                );
                Liveness::Unknown
            }
        },
    }
}

/// Whether the `task` with `Ticks` key `ticks` runs, from `read` of its `stat`; the id records which task it names.
fn liveness_of(read: StatOutcome, ticks: u64, task: Task) -> Liveness {
    match read.of_earlier_holder().0 {
        Resolved::Found(stat) => running_from_stat(&stat, ticks, task),
        Resolved::Gone => Liveness::Dead,
        Resolved::Unknown => Liveness::Unknown,
    }
}

/// Our own key.
///
/// `ProcessId` is the pair `(std::process::id(), key)`. On pidfs it is the inode of the process's
/// own pidfd, which names the process whatever `/proc` the caller sees. Where pidfds have none, it
/// is read from `/proc/self/stat`: under an outer namespace's `/proc` (`unshare --pid --fork`
/// without `--mount-proc`: `getpid()` is 1, `/proc/1` is another process) `/proc/<getpid()>` names
/// someone else, but the kernel resolves `self` for the reader. A plain read, so it needs neither
/// `openat2` nor a `/proc` view; the by-pid re-reads (`exists()`/`is_alive()`) then answer
/// `Unknown`, never `Gone`/`Dead` for the running caller.
///
/// It reads this process's own start token by path, not through the checked `/proc`, so that
/// [`ProcessId::current`](super::ProcessId::current) stays infallible where `openat2` is refused; a
/// mount over this process's own `/proc/self/stat` is out of scope.
///
/// `hidepid` never hides a task from itself, so a failure here is not a foreign-pid outcome:
/// [`ProcessId::current`](super::ProcessId::current) panics on it. That includes a kernel or filter
/// that refuses `pidfd_open` to the process itself, which is the error [`Process::open`] gives (an
/// `Unsupported` for a refusal).
pub(super) fn current_key(kernel: &dyn Kernel) -> Result<Key, Error> {
    match own_pidfs_ino(kernel) {
        Ok(Some(ino)) => Ok(Key::Pidfs(ino)),
        Ok(None) => {
            let stat = std::fs::read("/proc/self/stat").map_err(Error::Io)?;
            match ticks_from(std::process::id(), Resolved::Found(stat)) {
                Resolved::Found(ticks) => Ok(Key::Ticks(ticks)),
                _ => Err(Error::Io(std::io::Error::other(
                    "/proc/self/stat has no parseable starttime",
                ))),
            }
        }
        Err(failed) => Err(crate::os_process::linux::open::open_error(failed)),
    }
}

/// The error for a by-pid identity read of `subject` that `why` (an unusable view) made `Unknown`:
/// [`Error::Unsupported`] naming `openat2` when that is missing, else [`Error::Unassessable`]
/// carrying the view's reason.
pub(crate) fn view_error(subject: &str, why: proc_view::ViewUnreadable) -> Error {
    why.unsupported(format!("identifying {subject}"))
        .unwrap_or_else(|| unassessable_view(subject, &why.reason, why.source))
}

/// The error for a by-pid identity read of `subject` that a failed pidfd call made `Unknown`:
/// [`Error::Unsupported`] when the call was refused, else [`Error::Unassessable`] naming the call
/// and carrying the errno.
pub(crate) fn call_error(subject: &str, call: FailedCall) -> Error {
    call.unsupported(format!("identifying {subject}"))
        .unwrap_or_else(|| Error::Unassessable {
            detail: format!("{subject} identity could not be read: {}", call.name()),
            source: Some(Error::io_cause(std::io::Error::from(call.errno()))),
        })
}

/// The error for a by-pid identity read of `subject` whose `stat` could not be read, beyond absence
/// and refusal: [`Error::Unassessable`] with the unreadable `stat` (which names the pid, and holds
/// the errno below it) as its source.
pub(crate) fn unreadable_error(subject: &str, unreadable: pid_file::Unreadable) -> Error {
    Error::Unassessable {
        detail: format!("{subject} identity could not be read"),
        source: Some(std::sync::Arc::new(unreadable.into_cause())),
    }
}

fn unassessable_view(subject: &str, reason: &str, source: Option<std::io::Error>) -> Error {
    Error::Unassessable {
        detail: format!("{subject} identity could not be read: {reason}"),
        source: source.map(Error::io_cause),
    }
}

pub(super) fn created_at(kernel: &dyn Kernel, pid: RawPid, key: Key) -> Option<SystemTime> {
    let jiffies = start_ticks(kernel, pid, key).0.found()?;
    let hz = clock_ticks_per_sec()?;
    let btime = boot_time_secs()?;
    let secs = btime + jiffies / hz;
    let nanos = ((jiffies % hz) * 1_000_000_000 / hz) as u32;
    Some(SystemTime::UNIX_EPOCH + Duration::new(secs, nanos))
}

fn clock_ticks_per_sec() -> Option<u64> {
    // SAFETY: sysconf with a constant name is always safe.
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    (hz > 0).then_some(hz as u64)
}

fn boot_time_secs() -> Option<u64> {
    std::fs::read_to_string("/proc/stat")
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix("btime "))
        .and_then(|v| v.trim().parse::<u64>().ok())
}

// Persisted-identity session scope ====================================================

use super::persist::{Scope, ScopeReadError};

const BOOT_ID_PATH: &str = "/proc/sys/kernel/random/boot_id";
const PID_NS_PATH: &str = "/proc/self/ns/pid";

/// This host's boot session, as the things a saved token is relative to.
///
/// `boot_id` scopes the token, which restarts at every boot (the jiffy counter, the pidfs inode
/// counter); the `/proc/self/ns/pid` inode scopes the PID, because a container shares the host's
/// `boot_id` (it is not namespaced) while numbering its processes independently. Either alone
/// would let a saved token be compared against an unrelated process.
///
/// Both reads are of the caller's own `/proc` entries, which no `hidepid` mount hides from the
/// task itself; a failure there means `/proc` is not mounted at all.
pub(super) fn session_scope() -> Result<Scope, ScopeReadError> {
    session_scope_at(std::path::Path::new(BOOT_ID_PATH), std::path::Path::new(PID_NS_PATH))
}

/// [`session_scope`] with the two `/proc` paths as parameters, so a test can point them at paths
/// that really do not exist and exercise the failure without mocking a syscall.
pub(super) fn session_scope_at(
    boot_id_path: &std::path::Path,
    pid_ns_path: &std::path::Path,
) -> Result<Scope, ScopeReadError> {
    use std::os::unix::fs::MetadataExt;

    let boot_id = std::fs::read_to_string(boot_id_path).map_err(|source| ScopeReadError {
        path: boot_id_path.display().to_string(),
        source,
    })?;
    // Trimmed: the kernel appends a newline, and an untrimmed value would never match a
    // record written by anything else that reads this file.
    let boot_id = boot_id.trim();
    // A BLANK value is refused, not stored. A container runtime that masks this file by
    // bind-mounting /dev/null over it makes the read SUCCEED and return "", which would be
    // stored as `Some("")` and then compare equal to the next boot's `Some("")` — silently
    // turning the boot-session check into a no-op, which is the exact aliasing this record
    // exists to prevent. Failing here surfaces it as `ScopeUnreadable` instead.
    if boot_id.is_empty() {
        return Err(ScopeReadError {
            path: boot_id_path.display().to_string(),
            source: std::io::Error::new(std::io::ErrorKind::InvalidData, "boot_id is empty"),
        });
    }
    let pid_ns = std::fs::metadata(pid_ns_path)
        .map_err(|source| ScopeReadError {
            path: pid_ns_path.display().to_string(),
            source,
        })?
        .ino();
    Ok(Scope {
        boot_id: Some(boot_id.to_owned()),
        pid_ns: Some(pid_ns),
    })
}

/// The inode of this process's own pidfd: `Some` on pidfs, `None` where pidfds have none.
fn own_pidfs_ino(kernel: &dyn Kernel) -> Result<Option<u64>, FailedCall> {
    let pidfd = own_pidfd(kernel)?;
    kernel.pidfs_ino(pidfd.as_fd()).map_err(FailedCall::pidfs_ino)
}

/// A pidfd of this process.
fn own_pidfd(kernel: &dyn Kernel) -> Result<std::os::fd::OwnedFd, FailedCall> {
    kernel
        .pidfd_open(rustix::process::getpid(), PidfdFlags::empty())
        .map_err(FailedCall::pidfd_open)
}
