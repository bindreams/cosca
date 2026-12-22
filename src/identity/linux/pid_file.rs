//! One pid's file (`<pid>/stat`, `<pid>/cgroup`, a thread's `stat`, `fdinfo/<fd>` or `mountinfo`), link
//! (`<pid>/ns/pid`, a thread's `exe`) or listing (`<pid>/task`, a thread's `fd`) through the checked
//! `/proc`: the functions here are the one read of such an entry in the crate, and the one place that
//! decides what its failure means.
//!
//! A scan that skips a pid it could not read reports a table with a live process missing, and a
//! tree walk over it misses that process and its subtree. So only the failures that mean "this pid
//! is not there for us" skip; every other one fails the scan, as `Unsupported` when it is a
//! [`Refusal`].

use std::borrow::Cow;
use std::io;
use std::sync::Arc;

use super::kernel::Kernel;
use super::proc_read::{read_own, OpenFile, OwnUnreadable, ProcDir, ReadFailure};
use super::refusal::Refusal;
use crate::error::io_context;

/// What reading one pid's entry yielded: a file's bytes, a link's target, or a listing's numbers.
#[derive(Debug)]
pub(crate) enum ReadOutcome<T = Vec<u8>> {
    Read(T),
    /// The pid exited: `ESRCH`, of the open, of a file's `read(2)` or of a link's `readlinkat`; or, of
    /// a link's `readlinkat`, `ENOENT` (the task has no namespace left). The error is why.
    Exited(io::Error),
    /// The entry is not there (`ENOENT`): the pid or thread is gone, or `hidepid` 2 or 4 does not list
    /// it. The error is why. A caller that holds the pid unreaped, so that it cannot be gone, reads this
    /// as `/proc` hiding it.
    Missing(io::Error),
    /// The pid is not shown to us: `hidepid` hides it (`EACCES`, or `EPERM` while the checked directory
    /// still answers); of a link's `readlinkat`, `EACCES`, with its reason (ptrace of the task is denied,
    /// or the task has exited) as the error's words. The error is why.
    Hidden(io::Error),
    /// The `openat2` was refused.
    Refused(Refusal),
}

/// Why one pid's file could not be read and is not simply absent. Its words say what failed; the OS
/// error behind them is the [`source`](std::error::Error::source).
///
/// A layer of the error chain: a caller wraps it as the cause of its own error and never folds its
/// words into a message of its own.
#[derive(Debug)]
pub(crate) struct Unreadable {
    pid: u32,
    /// The file of the pid that was read: `stat`, `cgroup`, the link `ns/pid`, or a thread's, `task/<tid>/stat`.
    file: Cow<'static, str>,
    kind: Kind,
    cause: io::Error,
    /// The other read that failed with it, when there is one ([`Kind::RecheckFailed`]): the pid's
    /// `EPERM` beside the re-check's error. It is no layer of the chain; the caller takes it
    /// ([`into_cause`](Self::into_cause)).
    peer: Option<io::Error>,
}

impl Unreadable {
    /// The other failure that came with this one, once: for a caller that holds both.
    pub(crate) fn take_peer(&mut self) -> Option<io::Error> {
        self.peer.take()
    }

    /// This failure as the cause of its caller's error, with the peer beside it when there is one
    /// (a [`Error::Several`](crate::error::Error::Several), this failure first).
    pub(crate) fn into_cause(mut self) -> crate::error::Error {
        use crate::error::Error;
        let peer = self.take_peer();
        let own = Error::Io(io::Error::other(self));
        match peer {
            None => own,
            Some(peer) => Error::Several(crate::error::Failures::new(
                std::sync::Arc::new(own),
                [Error::io_cause(peer)],
            )),
        }
    }

    /// [`into_cause`](Self::into_cause) as an `io::Error`, for a caller that returns one: this
    /// failure alone, or both failures as the members of a list that a context ("two reads failed")
    /// holds, which names neither the pid nor the file again.
    pub(crate) fn into_io(self) -> io::Error {
        self.into_cause().into_io_over("two reads failed")
    }
}

#[derive(Debug)]
enum Kind {
    /// `EXDEV`/`ELOOP` of the `openat2`: the checked directory refused to cross a mount, so the
    /// record is not the kernel's.
    BeyondMount,
    /// The pid's failure beside a refusal ([`Refusal::beside`]); the source of this layer.
    BesideRefusal,
    /// `EPERM`, and the `self/stat` re-check failed without refusing: whether the pid is hidden is
    /// unknown. The re-check's error is the source, and the pid's own `EPERM` is the peer.
    RecheckFailed,
    /// `EMFILE`, `ENOMEM`, `EIO`, ... of the `openat2`, or a failure of the read step (`read(2)`, or a
    /// link's `readlinkat`) that is no exit or hiding of the pid: nothing is known about it.
    Other,
}

impl std::fmt::Display for Unreadable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Unreadable { pid, file, kind, .. } = self;
        match kind {
            Kind::BeyondMount => write!(f, "{pid}/{file} lies beyond a mount in /proc and was not read"),
            Kind::BesideRefusal => write!(
                f,
                "{pid}/{file} was refused, and the checked /proc refused self/stat too"
            ),
            Kind::RecheckFailed => write!(f, "{pid}/{file} was refused, and the re-check of self/stat failed"),
            Kind::Other => write!(f, "{pid}/{file} could not be read"),
        }
    }
}

impl std::error::Error for Unreadable {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.cause)
    }
}

/// `pid`'s `file` (`stat`, `cgroup`) through `dir`: a pid that is not there for us is
/// [`ReadOutcome::Exited`], [`ReadOutcome::Missing`] or [`ReadOutcome::Hidden`], a [`Refusal`] is [`ReadOutcome::Refused`], any
/// other failure is [`Unreadable`].
///
/// Never asks `kill(pid, 0)`: under `hidepid` it answers a foreign uid `EPERM` too, so the first
/// foreign process would abort every scan.
pub(crate) fn read(
    kernel: &dyn Kernel,
    dir: &ProcDir,
    pid: u32,
    file: &'static str,
) -> Result<ReadOutcome, Unreadable> {
    classify(
        kernel,
        dir,
        pid,
        file.into(),
        Entry::File,
        kernel.read(dir, &format!("{pid}/{file}")),
    )
}

/// [`read`] of the file `file` of the thread `tid` of `pid`: `<pid>/task/<tid>/<file>`, its `stat`,
/// `mountinfo` or `fdinfo/<fd>`. A thread that exited is [`ReadOutcome::Missing`] (`ENOENT`) or
/// [`ReadOutcome::Exited`] (`ESRCH`), as a pid does; so is a descriptor closed since its `fdinfo` was
/// opened, and a thread whose `mountinfo` finds no namespace left.
pub(crate) fn read_task(
    kernel: &dyn Kernel,
    dir: &ProcDir,
    pid: u32,
    tid: u32,
    file: &str,
) -> Result<ReadOutcome, Unreadable> {
    let entry = match file {
        "mountinfo" => Entry::Mountinfo,
        _ if file.starts_with("fdinfo/") => Entry::Fdinfo,
        _ => Entry::File,
    };
    classify(
        kernel,
        dir,
        pid,
        format!("task/{tid}/{file}").into(),
        entry,
        kernel.read(dir, &format!("{pid}/task/{tid}/{file}")),
    )
}

/// [`read_link`] of the link `file` (`exe`) of the thread `tid` of `pid`.
pub(crate) fn read_task_link(
    kernel: &dyn Kernel,
    dir: &ProcDir,
    pid: u32,
    tid: u32,
    file: &str,
) -> Result<ReadOutcome, Unreadable> {
    classify(
        kernel,
        dir,
        pid,
        format!("task/{tid}/{file}").into(),
        Entry::Link,
        kernel.read_link(dir, &format!("{pid}/task/{tid}/{file}")),
    )
}

/// [`read`] of the directory `<pid>/task`: the ids of the threads listed, [`ReadOutcome::Read`] of them.
/// Each call lists afresh.
pub(crate) fn read_tasks(kernel: &dyn Kernel, dir: &ProcDir, pid: u32) -> Result<ReadOutcome<Vec<u32>>, Unreadable> {
    classify(kernel, dir, pid, "task".into(), Entry::Listing, kernel.tids(dir, pid))
}

/// [`read_tasks`] of the descriptor table of the thread `tid` of `pid`, `<pid>/task/<tid>/fd`: the
/// descriptor numbers listed.
pub(crate) fn read_descriptors(
    kernel: &dyn Kernel,
    dir: &ProcDir,
    pid: u32,
    tid: u32,
) -> Result<ReadOutcome<Vec<u32>>, Unreadable> {
    classify(
        kernel,
        dir,
        pid,
        format!("task/{tid}/fd").into(),
        Entry::Listing,
        kernel.descriptors(dir, &format!("{pid}/task/{tid}/fd")),
    )
}

/// The file behind descriptor `fd` of the thread `tid` of `pid`. The `openat2` of the table is classed
/// as [`read`] classes one; the `statx` follows the link into the file's own file system, so its errno
/// is that file system's answer, [`ReadOutcome::Read`] of an `Err`.
pub(crate) fn read_descriptor_file(
    kernel: &dyn Kernel,
    dir: &ProcDir,
    pid: u32,
    tid: u32,
    fd: u32,
) -> Result<ReadOutcome<io::Result<OpenFile>>, Unreadable> {
    match kernel.descriptor_file(dir, &format!("{pid}/task/{tid}/fd"), fd) {
        Err(ReadFailure::Read(e)) => Ok(ReadOutcome::Read(Err(e))),
        read => classify(
            kernel,
            dir,
            pid,
            format!("task/{tid}/fd/{fd}").into(),
            Entry::File,
            read.map(Ok),
        ),
    }
}

/// [`read`] of the symlink `<pid>/<file>` (`ns/pid`): its target is the [`ReadOutcome::Read`] bytes.
/// The `readlinkat` is the read step, as `read(2)` is of a file, with its own errnos.
pub(crate) fn read_link(
    kernel: &dyn Kernel,
    dir: &ProcDir,
    pid: u32,
    file: &'static str,
) -> Result<ReadOutcome, Unreadable> {
    classify(
        kernel,
        dir,
        pid,
        file.into(),
        Entry::Link,
        kernel.read_link(dir, &format!("{pid}/{file}")),
    )
}

/// What kind of entry of a pid's directory is read, which decides what its read step's errno means,
/// and for `mountinfo` one errno of its open.
#[derive(Clone, Copy)]
enum Entry {
    File,
    Link,
    /// A directory listed: `task`, or a thread's `fd`.
    Listing,
    /// A thread's `fdinfo/<fd>`.
    Fdinfo,
    /// A thread's `mountinfo`.
    Mountinfo,
}

/// The one rule of a pid's `file`, of the kind `entry` says, applied to `read`, the result of reading
/// it through `kernel` and `dir`: what the read yielded.
fn classify<T>(
    kernel: &dyn Kernel,
    dir: &ProcDir,
    pid: u32,
    file: Cow<'static, str>,
    entry: Entry,
    read: Result<T, ReadFailure>,
) -> Result<ReadOutcome<T>, Unreadable> {
    let source = match read {
        Ok(read) => return Ok(ReadOutcome::Read(read)),
        Err(ReadFailure::Open(source)) => source,
        // The entry opened, so no `openat2` errno is in play; only the read step's own say anything
        // about the pid.
        Err(ReadFailure::Read(source)) => match (entry, source.raw_os_error()) {
            // A task that exited after the open: a file's `read(2)` reports it, and so does gVisor's
            // `checkTaskState` for a link whose task is dead.
            (_, Some(libc::ESRCH)) => return Ok(ReadOutcome::Exited(source)),
            // The `readlinkat` of a namespace link. Linux v6.12: `proc_ns_readlink`
            // (fs/proc/namespaces.c) answers `EACCES` when ptrace of the task is denied or the task is
            // gone before it is looked up, and `ns_get_name` (fs/nsfs.c) `ENOENT` when the task, once
            // found, has no namespace left, which is exiting. gVisor ab5f509c
            // (pkg/sentry/fsimpl/proc/task_files.go, `namespaceSymlink.Readlink`): `checkTaskState`
            // answers `EACCES` for a zombie and `ESRCH` for a dead task, and `ENOENT` for a task with
            // no namespace of the kind; it checks no ptrace right.
            (Entry::Link, Some(libc::EACCES)) => {
                return Ok(ReadOutcome::Hidden(io_context(
                    "the link was not read: ptrace of the task is denied, or the task has exited",
                    source,
                )));
            }
            (Entry::Link, Some(libc::ENOENT)) => return Ok(ReadOutcome::Exited(source)),
            // The task went after the open. Linux v5.6, fs/proc/base.c `proc_task_readdir`
            // (`proc_inode_is_dead`) and fs/proc/fd.c `proc_readfd_common` (`get_proc_task`).
            (Entry::Listing, Some(libc::ENOENT)) => return Ok(ReadOutcome::Exited(source)),
            // The descriptor was closed after the open, or its task went. Linux v5.6, fs/proc/fd.c
            // `seq_show`.
            (Entry::Fdinfo, Some(libc::ENOENT)) => return Ok(ReadOutcome::Missing(source)),
            _ => {
                return Err(Unreadable {
                    pid,
                    file,
                    kind: Kind::Other,
                    cause: source,
                    peer: None,
                });
            }
        },
    };
    let (kind, cause, peer) = match (entry, source.raw_os_error()) {
        (_, Some(libc::ESRCH)) => return Ok(ReadOutcome::Exited(source)),
        // The task has no namespaces left, which is exiting. Linux v5.6, fs/proc_namespace.c
        // `mounts_open_common`.
        (Entry::Mountinfo, Some(libc::EINVAL)) => return Ok(ReadOutcome::Exited(source)),
        (_, Some(libc::ENOENT)) => return Ok(ReadOutcome::Missing(source)),
        (_, Some(libc::EACCES)) => return Ok(ReadOutcome::Hidden(source)),
        // `hidepid`'s answer only if the checked directory still reads.
        (_, Some(libc::EPERM)) => match read_own(kernel, dir, "self/stat") {
            Ok(_) => return Ok(ReadOutcome::Hidden(source)),
            Err(OwnUnreadable::Refused(refusal)) => {
                let pid_failure = Unreadable {
                    pid,
                    file,
                    kind: Kind::BesideRefusal,
                    cause: source,
                    peer: None,
                };
                return Ok(ReadOutcome::Refused(refusal.beside(Arc::new(pid_failure.into_cause()))));
            }
            Err(OwnUnreadable::Failed(recheck)) => (Kind::RecheckFailed, recheck, Some(source)),
        },
        (_, Some(libc::EXDEV | libc::ELOOP)) => (Kind::BeyondMount, source, None),
        _ => {
            let failure = ReadFailure::Open(source);
            match failure.refusal() {
                Some(refusal) => return Ok(ReadOutcome::Refused(refusal)),
                None => (Kind::Other, failure.into_io(), None),
            }
        }
    };
    Err(Unreadable {
        pid,
        file,
        kind,
        cause,
        peer,
    })
}

#[cfg(test)]
#[path = "pid_file_tests.rs"]
mod pid_file_tests;
