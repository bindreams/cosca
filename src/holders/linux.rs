//! Linux: each process's descriptors are read from `/proc` and compared with the file.
//!
//! Asking what a descriptor has open walks to the file, and on a mount whose server is gone that walk does
//! not return, whatever flags `statx` has. So `/proc`'s text is read first ([`shown`]), which asks no file
//! system, and only a descriptor it cannot prove to be another file's is asked about. Measured on Linux 5.10
//! and 6.8: the text returned for files of a dead NFS and a dead FUSE mount, attached or detached, and over
//! ext4, tmpfs, btrfs, overlayfs, FUSE and NFS it ruled out no descriptor that `statx` calls the same file.
//!
//! A thread can have a descriptor table of its own (`unshare(CLONE_FILES)`), and the main thread's is gone
//! once it has ended, so every thread's table is read. A thread that shares the main thread's is skipped:
//! threads share a table only from their creation, so one that shares it now did when it was read.

#[path = "linux/shown.rs"]
mod shown;

use std::cell::OnceCell;
use std::ffi::OsString;
use std::os::fd::AsRawFd as _;
use std::os::unix::ffi::OsStringExt as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use rustix::io::Errno;

use self::shown::{Mounts, Shown};
use super::{proved, Holder, Look};
use crate::error::{Error, Report};
use crate::identity::pid_file::{self, ReadOutcome};
use crate::identity::stat_parse::{parse_flags, parse_num_threads, parse_status_number, PF_KTHREAD};
use crate::identity::{read_own, FileId, Kernel, OwnUnreadable, ProcDir, ProcScan, ProcessId};
use crate::identity::{RawPid, ReadFailure, Resolved};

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
    /// None of those looked at is the file, and a thread or a descriptor listed was gone.
    Changed,
    /// None of those looked at is the file, and the OS did not answer for some.
    Refused,
    /// This thread has the file open.
    Found(RawPid),
}

/// What a read that failed says of the search.
fn unread(failure: &ReadFailure) -> SearchOutcome {
    let (ReadFailure::Open(e) | ReadFailure::Read(e)) = failure;
    match e.raw_os_error() {
        Some(libc::ENOENT | libc::ESRCH) => SearchOutcome::Changed,
        _ => SearchOutcome::Refused,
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

    pub(super) fn look(&self, pid: RawPid) -> Look {
        let before = match self.identity(pid) {
            Resolved::Gone => return Look::NotUsing,
            read => read.found(),
        };
        match self.search(pid) {
            SearchOutcome::Found(tid) => {
                let image = self.image(pid, tid);
                let id = proved(before, self.identity(pid).found());
                Look::Uses(Holder {
                    pid,
                    id,
                    image: image.filter(|_| id.is_some()),
                })
            }
            SearchOutcome::Absent => Look::NotUsing,
            unfinished @ (SearchOutcome::Changed | SearchOutcome::Refused) => match (before, self.identity(pid)) {
                (_, Resolved::Gone) => Look::NotUsing,
                (Some(before), Resolved::Found(after)) if before != after => Look::NotUsing,
                _ if self.has_ended(pid) => Look::NotUsing,
                _ if unfinished == SearchOutcome::Changed => Look::Changed,
                _ => Look::Refused,
            },
        }
    }

    fn identity(&self, pid: RawPid) -> Resolved<ProcessId> {
        ProcessId::of_with(self.kernel, pid).0
    }

    /// Searches the descriptor table of every thread of `pid`.
    fn search(&self, pid: RawPid) -> SearchOutcome {
        let tids = match pid_file::read_tasks(self.kernel, &self.dir, pid) {
            Ok(ReadOutcome::Read(tids)) => tids,
            Ok(ReadOutcome::Exited(_) | ReadOutcome::Hidden(_)) => return SearchOutcome::Absent,
            Ok(ReadOutcome::Refused(_)) | Err(_) => return SearchOutcome::Refused,
        };
        // The kernel's listing can skip a live thread when another ends meanwhile. It did not where the
        // count read after it agrees and every thread listed is still there to be looked at.
        let mut outcome = match self.thread_count(pid) {
            Some(count) if count == tids.len() as u64 => SearchOutcome::Absent,
            Some(_) => SearchOutcome::Changed,
            None => SearchOutcome::Refused,
        };
        // The main thread's first: a thread is skipped only for sharing a table already read.
        outcome = outcome.max(self.search_table(pid, pid));
        for tid in tids.into_iter().filter(|tid| *tid != pid) {
            if let SearchOutcome::Found(_) = outcome {
                break;
            }
            outcome = outcome.max(match self.kernel.share_descriptors(pid, tid) {
                Ok(true) => continue,
                Err(Errno::SRCH) => SearchOutcome::Changed,
                // Two tables, or no answer: the skip only saves time.
                Ok(false) | Err(_) => self.search_table(pid, tid),
            });
        }
        outcome
    }

    fn thread_count(&self, pid: RawPid) -> Option<u64> {
        match pid_file::read(self.kernel, &self.dir, pid, "stat") {
            Ok(ReadOutcome::Read(stat)) => parse_num_threads(&stat),
            _ => None,
        }
    }

    /// Searches the descriptor table of the thread `tid` of `pid`. One that has none holds nothing, whatever
    /// failed on the way: the kernel refuses the table of an ended thread even to its own user, and one that
    /// ends meanwhile loses all its descriptors at once.
    fn search_table(&self, pid: RawPid, tid: RawPid) -> SearchOutcome {
        match self.read_table(pid, tid) {
            SearchOutcome::Changed | SearchOutcome::Refused if self.has_no_table(pid, tid) => SearchOutcome::Absent,
            outcome => outcome,
        }
    }

    fn read_table(&self, pid: RawPid, tid: RawPid) -> SearchOutcome {
        let thread = format!("{pid}/task/{tid}");
        let table = format!("{thread}/fd");
        let fds = match self.kernel.descriptors(&self.dir, &table) {
            Ok(fds) => fds,
            Err(failure) => return unread(&failure),
        };
        let mounts = OnceCell::new();
        let mut outcome = SearchOutcome::Absent;
        for fd in fds {
            let file = match self.kernel.read(&self.dir, &format!("{thread}/fdinfo/{fd}")) {
                Ok(fdinfo) => {
                    let shown = Shown::parse(&fdinfo);
                    // The copies of this question's own descriptor in a forked child, and another program's
                    // question.
                    if shown.path_only {
                        continue;
                    }
                    let device = || mounts.get_or_init(|| self.mounts(&thread)).device(shown.mount?);
                    if !self.target.may_be(&shown, device) {
                        continue;
                    }
                    self.kernel.descriptor_file(&self.dir, &table, fd)
                }
                Err(failure) => Err(failure),
            };
            match file {
                Ok(id) if id == self.target.id => return SearchOutcome::Found(tid),
                Ok(_) => {}
                // Also one that is gone since the listing: closed, or moved to a number already passed.
                Err(failure) => outcome = outcome.max(unread(&failure)),
            }
        }
        outcome
    }

    /// The mounts `thread` lists; none where they cannot be read, which rules out no descriptor.
    fn mounts(&self, thread: &str) -> Mounts {
        match self.kernel.read(&self.dir, &format!("{thread}/mountinfo")) {
            Ok(mountinfo) => Mounts::parse(&mountinfo),
            Err(_) => Mounts::default(),
        }
    }

    /// Whether the thread `tid` of `pid` has no descriptor table (`FDSize` is 0), or is the kernel's, which opens
    /// no file for a user. The state is no test: it shows the end only after the files are closed.
    fn has_no_table(&self, pid: RawPid, tid: RawPid) -> bool {
        let read = |file| match pid_file::read_task(self.kernel, &self.dir, pid, tid, file) {
            Ok(ReadOutcome::Read(bytes)) => Some(bytes),
            _ => None,
        };
        read("status").and_then(|status| parse_status_number(&status, "FDSize:")) == Some(0)
            || read("stat")
                .and_then(|stat| parse_flags(&stat))
                .is_some_and(|flags| flags & PF_KTHREAD != 0)
    }

    /// Whether `pid` has exited, reaped or not: its main thread has no table, and no other thread is left. The
    /// kernel prints `FDSize` first, and neither can change back.
    fn has_ended(&self, pid: RawPid) -> bool {
        match pid_file::read(self.kernel, &self.dir, pid, "status") {
            Ok(ReadOutcome::Read(status)) => {
                let number = |name| parse_status_number(&status, name);
                number("FDSize:") == Some(0) && number("Threads:") == Some(1)
            }
            Ok(ReadOutcome::Exited(_) | ReadOutcome::Hidden(_)) => true,
            Ok(ReadOutcome::Refused(_)) | Err(_) => false,
        }
    }

    /// The program `pid` runs, read from its thread `tid`, which has not ended as the main thread may have.
    fn image(&self, pid: RawPid, tid: RawPid) -> Option<PathBuf> {
        match self.kernel.read_link(&self.dir, &format!("{pid}/task/{tid}/exe")) {
            Ok(target) => Some(PathBuf::from(OsString::from_vec(target))),
            Err(failure) => {
                log::debug!(
                    "holders: the program of pid {pid} could not be read ({report})",
                    report = Report(&failure.into_io())
                );
                None
            }
        }
    }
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
        let own = |path: &str| {
            read_own(kernel, dir, path).map_err(|unreadable| match unreadable {
                OwnUnreadable::Refused(refusal) => SCAN.refused(&refusal),
                OwnUnreadable::Failed(e) => SCAN.unassessable(&format!("{path} could not be read"), Some(e)),
            })
        };
        let fd = file.as_raw_fd().unsigned_abs();
        let shown = Shown::parse(&own(&format!("thread-self/fdinfo/{fd}"))?);
        let mounts = Mounts::parse(&own("thread-self/mountinfo")?);
        let id = kernel.descriptor_file(dir, "thread-self/fd", fd).map_err(|failure| {
            match (failure.refusal(), failure) {
                (Some(refusal), _) => SCAN.refused(&refusal),
                (None, ReadFailure::Open(e)) => SCAN.unassessable("thread-self/fd could not be opened", Some(e)),
                (None, ReadFailure::Read(e)) => Error::Io(e),
            }
        })?;
        Ok(Target {
            id,
            device: shown.mount.and_then(|mount| mounts.device(mount)),
            shown,
            _file: file,
        })
    }

    /// Whether a descriptor may be this file. `false` only where `/proc` proves it is another one: one open
    /// inode has one number, and is on one file system. Equal numbers prove nothing (btrfs repeats them
    /// between subvolumes). `device` reads the device of the descriptor's mount, when it is listed.
    fn may_be(&self, shown: &Shown, device: impl FnOnce() -> Option<(u32, u32)>) -> bool {
        if let (Some(own), Some(other)) = (self.shown.ino, shown.ino) {
            if own != other {
                return false;
            }
        }
        if shown.mount.is_none() || shown.mount == self.shown.mount {
            return true;
        }
        match (self.device, device()) {
            (Some(own), Some(other)) => own == other,
            _ => true,
        }
    }
}

#[cfg(test)]
#[path = "linux_tests.rs"]
mod linux_tests;
