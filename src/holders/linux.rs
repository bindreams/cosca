//! Linux: each process's descriptors are read from `/proc` and compared with the file.
//!
//! Asking what a descriptor has open walks to the file, and on a mount whose server is gone that walk does
//! not return, whatever flags `statx` has. So `/proc`'s text is read first ([`shown`]), which asks no file
//! system, and only a descriptor it cannot prove to be another file's is asked about. Measured on Linux 5.10
//! and 6.8: the text is returned for dead NFS and FUSE mounts, detached ones too, and rules out no descriptor
//! of the same file.
//!
//! A thread can have a descriptor table of its own (`unshare(CLONE_FILES)`), and the main thread's is gone
//! once it has ended, so every thread's table is read. A thread that shares the main thread's is skipped:
//! threads share a table only from their creation, so one that shares it now did when it was read.
//!
//! An exiting thread loses its table first; then its files are closed, which can wait for a server; only then
//! does it show as `Z` or `X`. In between its table lists as empty or is refused, so each table is judged by
//! the thread's `stat`, read after it ([`judged`]).

#[path = "linux/shown.rs"]
mod shown;

use std::cell::OnceCell;
use std::collections::HashMap;
use std::ffi::OsString;
use std::os::fd::AsRawFd as _;
use std::os::unix::ffi::OsStringExt as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use self::shown::{Mounts, Shown};
use super::{proved, Holder, Look};
use crate::error::{Error, Report};
use crate::identity::pid_file::{self, ReadOutcome, Unreadable};
use crate::identity::stat_parse::{parse_flags, parse_num_threads, parse_state, PF_EXITING, PF_KTHREAD};
use crate::identity::{read_own, FailedCall, FileId, Kernel, OpenFile, OwnUnreadable, ProcDir, ProcScan, ProcessId};
use crate::identity::{NumberRead, RawPid, ReadFailure, Resolved};

const SCAN: ProcScan = ProcScan {
    caller: "holders::of",
    op: "asking which processes use a file",
    failed: "the processes that use the file could not be looked for",
};

/// The file asked about, and the processes to look at.
pub(super) struct Question<'k> {
    kernel: &'k dyn Kernel,
    dir: ProcDir,
    pids: Vec<RawPid>,
    target: Target,
}

/// What a search of descriptor tables found. A later one outweighs an earlier one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum SearchOutcome {
    /// Every descriptor listed was looked at, and none is the file.
    Absent,
    /// None of those looked at is the file, and a thread or a descriptor was gone, new or on its way out.
    Changed,
    /// None of those looked at is the file, and the OS did not answer for some.
    Refused,
    /// This thread has the file open.
    Found(RawPid),
}

/// What `outcome`, of a thread's table, is worth by the thread's `stat`, read after it.
fn judged(outcome: SearchOutcome, stat: &[u8]) -> SearchOutcome {
    let (Some(state), Some(flags)) = (parse_state(stat), parse_flags(stat)) else {
        // A thread that exits mid-read can hand back a truncated record.
        log::debug!("holders: a thread's stat does not parse, so its table is not proved: {stat:?}");
        return SearchOutcome::Refused;
    };
    match state {
        // The kernel has released its files.
        b'Z' | b'X' => SearchOutcome::Absent,
        // The kernel's own, which opens no file for a user.
        _ if flags & PF_KTHREAD != 0 => SearchOutcome::Absent,
        // The table may have been gone while the files were still open.
        _ if flags & PF_EXITING != 0 => SearchOutcome::Changed,
        _ => outcome,
    }
}

impl<'k> Question<'k> {
    pub(super) fn ask(kernel: &'k dyn Kernel, path: &Path) -> Result<Self, Error> {
        // `O_PATH` needs no right on the file, and does not wait for the other end of a FIFO.
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH)
            .open(path)
            .map_err(Error::Io)?;
        let (dir, pids) = SCAN.pids(kernel)?;
        let target = Target::of(kernel, &dir, file)?;
        Ok(Self {
            kernel,
            dir,
            pids,
            target,
        })
    }

    pub(super) fn candidates(&self) -> Vec<RawPid> {
        self.pids.clone()
    }

    pub(super) fn look(&self, pid: RawPid) -> Result<Look, Error> {
        let main = self.process(pid)?;
        if matches!(main, Resolved::Gone) {
            return Ok(Look::NotUsing);
        }
        let before = main.found();
        Ok(match self.search(pid, main)? {
            SearchOutcome::Found(tid) => {
                let image = self.image(pid, tid)?;
                let after = self.process_after(pid, before)?;
                if matches!(after, Resolved::Gone) {
                    return Ok(Look::NotUsing);
                }
                match proved(before, after.found()) {
                    Some(id) => Look::Uses(Holder {
                        pid,
                        id: Some(id),
                        image,
                    }),
                    // Not read at both ends, so the process that had the file may be another.
                    None => Look::Refused,
                }
            }
            SearchOutcome::Absent => Look::NotUsing,
            unfinished @ (SearchOutcome::Changed | SearchOutcome::Refused) => {
                // Before the identity: a main thread already released shows no thread count, whether the process
                // exited or another thread took its pid (`execve`). The identity then tells which.
                if self.has_ended(pid)? {
                    return Ok(Look::NotUsing);
                }
                match self.process_after(pid, before)? {
                    Resolved::Gone => Look::NotUsing,
                    _ if unfinished == SearchOutcome::Changed => Look::Changed,
                    _ => Look::Refused,
                }
            }
        })
    }

    /// The identity of the listed process `pid`: `Gone` also once a thread has its number, under which `/proc`
    /// then lists that thread's whole process.
    fn process(&self, pid: RawPid) -> Result<Resolved<ProcessId>, Error> {
        self.identified(pid, ProcessId::of_process_with(self.kernel, pid))
    }

    /// [`process`](Self::process) at the end of a look that read `before` at its start: `Gone` also once the
    /// pid is another process's, which the look did not search. An `execve` keeps the identity, in any thread.
    fn process_after(&self, pid: RawPid, before: Option<ProcessId>) -> Result<Resolved<ProcessId>, Error> {
        Ok(match self.process(pid)? {
            Resolved::Found(after) if before.is_some_and(|before| before != after) => Resolved::Gone,
            after => after,
        })
    }

    /// The identity of the thread `tid`, a main thread or another.
    fn thread(&self, tid: RawPid) -> Result<Resolved<ProcessId>, Error> {
        self.identified(tid, ProcessId::of_with(self.kernel, tid))
    }

    /// What `read`, an identity read of `pid`, found. `Unknown` only where nothing is known of why; a refused
    /// call, or a read that failed for a reason the identity knows, ends the question.
    fn identified(&self, pid: RawPid, read: NumberRead) -> Result<Resolved<ProcessId>, Error> {
        let (resolved, cause) = read;
        if !matches!(resolved, Resolved::Unknown) {
            return Ok(resolved);
        }
        let cause = match cause.into_refusal() {
            Ok(refusal) => return Err(SCAN.refused(&refusal)),
            Err(cause) => cause,
        };
        match cause.into_error(&format!("pid {pid}")) {
            Some(error) => Err(SCAN.ended_by(error)),
            None => Ok(Resolved::Unknown),
        }
    }

    /// Searches the descriptor table of every thread of `pid`. `main` is the identity of its main thread, read
    /// before.
    ///
    /// Every thread that holds a table at the end was looked at: the second listing holds only threads of the
    /// first, each the same thread before its table and after that listing. A listing misses a live thread only
    /// when a thread it printed ends meanwhile, which the second identity shows. A thread takes a table only
    /// when it is created or as a new copy, so the one that holds the file's table at the end held it when its
    /// table was read.
    fn search(&self, pid: RawPid, main: Resolved<ProcessId>) -> Result<SearchOutcome, Error> {
        let tids = match self.searched(pid, "task", pid_file::read_tasks(self.kernel, &self.dir, pid))? {
            Ok(tids) => tids,
            Err(outcome) => return Ok(outcome),
        };
        let mut seen = HashMap::from([(pid, main)]);
        let mut outcome = SearchOutcome::Absent;
        // The main thread's first: a thread is skipped only for sharing a table already read.
        let others = tids.iter().copied().filter(|tid| *tid != pid);
        for tid in std::iter::once(pid).chain(others) {
            if tid != pid {
                seen.insert(tid, self.thread(tid)?);
            }
            outcome = outcome.max(self.search_thread(pid, tid)?);
            if let SearchOutcome::Found(_) = outcome {
                return Ok(outcome);
            }
        }
        let now = match self.searched(pid, "task", pid_file::read_tasks(self.kernel, &self.dir, pid))? {
            Ok(now) => now,
            Err(unfinished) => return Ok(outcome.max(unfinished)),
        };
        for tid in now {
            let Some(before) = seen.get(&tid) else {
                log::debug!("holders: thread {tid} of pid {pid} is new since the first listing");
                outcome = outcome.max(SearchOutcome::Changed);
                continue;
            };
            outcome = outcome.max(match (before, self.thread(tid)?) {
                (Resolved::Found(before), Resolved::Found(after)) if *before == after => SearchOutcome::Absent,
                (Resolved::Unknown, _) | (_, Resolved::Unknown) => SearchOutcome::Refused,
                _ => {
                    log::debug!(
                        "holders: thread {tid} of pid {pid} has ended, or is another thread, since its table was read"
                    );
                    SearchOutcome::Changed
                }
            });
        }
        Ok(outcome)
    }

    /// Searches the descriptor table of the thread `tid` of `pid`.
    fn search_thread(&self, pid: RawPid, tid: RawPid) -> Result<SearchOutcome, Error> {
        // No answer is no skip, which only saves time. Two threads without a table compare as sharing one.
        let shared = tid != pid && self.kernel.share_descriptors(pid, tid) == Ok(true);
        let outcome = if shared {
            SearchOutcome::Absent
        } else {
            self.read_table(pid, tid)?
        };
        if let SearchOutcome::Found(_) = outcome {
            return Ok(outcome);
        }
        let stat = pid_file::read_task(self.kernel, &self.dir, pid, tid, "stat");
        Ok(match self.searched(pid, &format!("task/{tid}/stat"), stat)? {
            Ok(stat) => judged(outcome, &stat),
            Err(unfinished) => unfinished,
        })
    }

    fn read_table(&self, pid: RawPid, tid: RawPid) -> Result<SearchOutcome, Error> {
        let table = format!("task/{tid}/fd");
        let fds = match self.searched(
            pid,
            &table,
            pid_file::read_descriptors(self.kernel, &self.dir, pid, tid),
        )? {
            Ok(fds) => fds,
            Err(outcome) => return Ok(outcome),
        };
        let mounts = OnceCell::new();
        let mut outcome = SearchOutcome::Absent;
        for fd in fds {
            let fdinfo = pid_file::read_task(self.kernel, &self.dir, pid, tid, &format!("fdinfo/{fd}"));
            let fdinfo = match self.searched(pid, &format!("task/{tid}/fdinfo/{fd}"), fdinfo)? {
                Ok(fdinfo) => fdinfo,
                // Also one that is gone since the listing: closed, or moved to a number already passed.
                Err(unfinished) => {
                    outcome = outcome.max(unfinished);
                    continue;
                }
            };
            let shown = Shown::parse(&fdinfo);
            // A descriptor opened with `O_PATH` does not use the file. Copies of this question's own, in a child
            // forked meanwhile, are such descriptors.
            if shown.path_only {
                continue;
            }
            let device = || -> Result<Option<(u32, u32)>, Error> {
                let Some(mount) = shown.mount else {
                    return Ok(None);
                };
                let mounts = match mounts.get() {
                    Some(mounts) => mounts,
                    None => {
                        let read = self.mounts(pid, tid)?;
                        mounts.get_or_init(|| read)
                    }
                };
                Ok(mounts.device(mount))
            };
            if !self.target.may_be(&shown, device)? {
                continue;
            }
            let file = format!("{table}/{fd}");
            let opened = pid_file::read_descriptor_file(self.kernel, &self.dir, pid, tid, fd);
            match self.searched(pid, &file, opened)? {
                Ok(Ok(OpenFile { id, .. })) if id == self.target.id => return Ok(SearchOutcome::Found(tid)),
                Ok(Ok(_)) => {}
                Ok(Err(e)) => outcome = outcome.max(file_answered(pid, &file, &e)),
                Err(unfinished) => outcome = outcome.max(unfinished),
            }
        }
        Ok(outcome)
    }

    /// What `read` of `pid`'s `file` says of the look: its value, the look's outcome without it, or the error
    /// that ends the question. A counted failure is logged at debug.
    fn searched<T>(
        &self,
        pid: RawPid,
        file: &str,
        read: Result<ReadOutcome<T>, Unreadable>,
    ) -> Result<Result<T, SearchOutcome>, Error> {
        let (outcome, why) = match read {
            Ok(ReadOutcome::Read(value)) => return Ok(Ok(value)),
            Ok(ReadOutcome::Exited(e) | ReadOutcome::Missing(e)) => (SearchOutcome::Changed, e),
            Ok(ReadOutcome::Hidden(e)) => (SearchOutcome::Refused, e),
            Ok(ReadOutcome::Refused(refusal)) => return Err(SCAN.refused(&refusal)),
            Err(unreadable) => return Err(SCAN.unreadable(unreadable)),
        };
        log::debug!(
            "holders: {pid}/{file} was not read ({report}): the process is counted as {outcome:?}",
            report = Report(&why)
        );
        Ok(Err(outcome))
    }

    /// The mounts the thread `tid` of `pid` lists: none where they cannot be read, which rules out no
    /// descriptor. A refusal ends the question.
    fn mounts(&self, pid: RawPid, tid: RawPid) -> Result<Mounts, Error> {
        Ok(
            match pid_file::read_task(self.kernel, &self.dir, pid, tid, "mountinfo") {
                Ok(ReadOutcome::Read(mountinfo)) => Mounts::parse(&mountinfo),
                Ok(ReadOutcome::Refused(refusal)) => return Err(SCAN.refused(&refusal)),
                unread => {
                    log::debug!(
                        "holders: {pid}/task/{tid}/mountinfo was not read, so no mount is ruled out: {unread:?}"
                    );
                    Mounts::default()
                }
            },
        )
    }

    /// Whether `pid` has exited, reaped or not: its main thread has ended and no other is left. An ended main
    /// thread alone is no proof: others may run, or have taken its pid (`execve`). Only a `stat` that was read
    /// is proof; a refusal ends the question.
    fn has_ended(&self, pid: RawPid) -> Result<bool, Error> {
        Ok(match pid_file::read(self.kernel, &self.dir, pid, "stat") {
            Ok(ReadOutcome::Read(stat)) => {
                matches!(parse_state(&stat), Some(b'Z' | b'X')) && parse_num_threads(&stat) == Some(1)
            }
            Ok(ReadOutcome::Refused(refusal)) => return Err(SCAN.refused(&refusal)),
            _ => false,
        })
    }

    /// The program `pid` runs, read from its thread `tid`, which has not ended as the main thread may have:
    /// `None` where it cannot be read. A refusal ends the question.
    fn image(&self, pid: RawPid, tid: RawPid) -> Result<Option<PathBuf>, Error> {
        Ok(
            match pid_file::read_task_link(self.kernel, &self.dir, pid, tid, "exe") {
                Ok(ReadOutcome::Read(target)) => Some(PathBuf::from(OsString::from_vec(target))),
                Ok(ReadOutcome::Refused(refusal)) => return Err(SCAN.refused(&refusal)),
                unread => {
                    log::debug!("holders: the program of pid {pid} could not be read: {unread:?}");
                    None
                }
            },
        )
    }
}

/// What the file behind `pid`'s descriptor `file` answering `e` to its `statx` says of the look: one gone
/// since it was listed is a change, any other answer is the file system's own. Logged at debug.
fn file_answered(pid: RawPid, file: &str, e: &std::io::Error) -> SearchOutcome {
    let outcome = match e.raw_os_error() {
        Some(libc::ENOENT | libc::ESRCH) => SearchOutcome::Changed,
        _ => SearchOutcome::Refused,
    };
    log::debug!(
        "holders: the file of {pid}/{file} answered {report}: the process is counted as {outcome:?}",
        report = Report(e)
    );
    outcome
}

/// The file asked about. `_file` keeps its inode and its mount from being reused during the question.
struct Target {
    id: FileId,
    shown: Shown,
    device: Option<(u32, u32)>,
    _file: std::fs::File,
}

impl Target {
    /// What `/proc` and `statx` say of `file`, read as a candidate's descriptor is. `thread-self`, since the
    /// calling thread may have a table of its own.
    fn of(kernel: &dyn Kernel, dir: &ProcDir, file: std::fs::File) -> Result<Target, Error> {
        let ended = |path: &str, unreadable| match unreadable {
            OwnUnreadable::Refused(refusal) => SCAN.refused(&refusal),
            OwnUnreadable::Failed(e) => SCAN.unassessable(&format!("{path} could not be read"), Some(e)),
        };
        let fd = file.as_raw_fd().unsigned_abs();
        let fdinfo = format!("thread-self/fdinfo/{fd}");
        let shown = match read_own(kernel, dir, &fdinfo) {
            Ok(text) => Shown::parse(&text),
            // Before Linux 5.14 a process that is not dumpable may not read its own `fdinfo`, which is then
            // root's, mode 0500. Nothing is shown, and `statx` decides every descriptor it does not rule out.
            Err(OwnUnreadable::Failed(e)) if e.raw_os_error() == Some(libc::EACCES) => {
                log::debug!(
                    "holders: {fdinfo} was not read ({report}): no descriptor is ruled out by its text",
                    report = Report(&e)
                );
                Shown {
                    path_only: false,
                    mount: None,
                    ino: None,
                }
            }
            Err(unreadable) => return Err(ended(&fdinfo, unreadable)),
        };
        let mountinfo = "thread-self/mountinfo";
        let mounts =
            Mounts::parse(&read_own(kernel, dir, mountinfo).map_err(|unreadable| ended(mountinfo, unreadable))?);
        let open = kernel.descriptor_file(dir, "thread-self/fd", fd).map_err(|failure| {
            match (failure.refusal(), failure) {
                (Some(refusal), _) => SCAN.refused(&refusal),
                (None, ReadFailure::Open(e)) => SCAN.unassessable("thread-self/fd could not be opened", Some(e)),
                (None, ReadFailure::Read(e)) => {
                    let statx = |errno| FailedCall::statx(rustix::io::Errno::from_raw_os_error(errno));
                    match e.raw_os_error().and_then(|errno| statx(errno).refusal()) {
                        Some(refusal) => SCAN.refused(&refusal),
                        None => SCAN.unassessable("statx of the file asked about failed", Some(e)),
                    }
                }
            }
        })?;
        // One kernel field, `fdinfo`'s where it is read, else `statx`'s.
        let shown = Shown {
            mount: shown.mount.or(open.mount),
            ..shown
        };
        Ok(Target {
            id: open.id,
            device: shown.mount.and_then(|mount| mounts.device(mount)),
            shown,
            _file: file,
        })
    }

    /// Whether a descriptor may be this file. `false` only where `/proc` proves it is another one: one open
    /// inode has one number, and is on one file system. Equal numbers prove nothing (btrfs repeats them
    /// between subvolumes). `device` reads the device of the descriptor's mount, when it is listed; its error
    /// is the answer.
    fn may_be<E>(&self, shown: &Shown, device: impl FnOnce() -> Result<Option<(u32, u32)>, E>) -> Result<bool, E> {
        if let (Some(own), Some(other)) = (self.shown.ino, shown.ino) {
            if own != other {
                return Ok(false);
            }
        }
        if shown.mount.is_none() || shown.mount == self.shown.mount {
            return Ok(true);
        }
        Ok(match (self.device, device()?) {
            (Some(own), Some(other)) => own == other,
            _ => true,
        })
    }
}

#[cfg(test)]
#[path = "linux_tests.rs"]
mod linux_tests;
