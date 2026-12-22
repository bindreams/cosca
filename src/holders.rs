//! Which processes use a file: [`of`] names them, to tell a person who is in the way of a sharing
//! violation, an `ETXTBSY` or an `EBUSY`.
//!
//! The answer is out of date when it returns, so it does not decide whether a file is free.
//!
//! # What the answer promises
//!
//! - Every process named was using the file while the question was asked.
//! - A process that keeps the file open on one descriptor or handle, and runs the same program, for as long as
//!   cosca looks at it, is named, or counted in [`HolderReport::refused`] or [`HolderReport::changed`]. The
//!   sections below say which uses and which processes cosca does not see.
//! - **An empty answer never means nobody holds the file.**
//! - The calling process is never named, even when it holds the file.
//! - Windows also names a process that runs the file, loaded it as a library or has it mapped, and the
//!   answer cannot say which. On Linux such a process is named only if it also has the file open.
//!
//! # Alternate data streams
//!
//! A process that holds a stream of the file (`file:stream`) is named for the file: it too is in the way of
//! deleting or renaming it. A path that names a stream asks about that stream alone, since who holds the
//! rest of the file is not in its way.
//!
//! # Windows
//!
//! A file marked for deletion cannot be asked about, nor can one with a stream that is: the answer is the
//! error of opening it.
//!
//! On a network share a process can be missing from the answer: a process that opened the file by its
//! local path is not named when the file is asked about through the share, and one that opened it through
//! the share shows as the system process (pid 4), which serves it, when asked by the local path.
//!
//! A process that has the file open only to read its attributes is named too. Another program asking this
//! same question is one.
//!
//! # Linux
//!
//! Without the privilege to look at them, the processes of other users are counted in
//! [`HolderReport::refused`]. Those that `/proc` does not list (`hidepid=2`) are not counted. Neither is a
//! process in a pid namespace other than the caller's and those below it.
//!
//! A process uses a file when one of its descriptors is of it. One opened with `O_PATH` can neither read nor
//! write the file, though it does keep the file system from being unmounted. A process that has only such a
//! descriptor throughout is not named; one that opens such a descriptor while cosca looks at it can be. A
//! descriptor that is on its way over a socket, or registered with io_uring and closed, is not seen.
//!
//! The descriptors of a process are read one after another, so a process that moves the file to another
//! descriptor meanwhile (`dup2`, then `close`) can be missing. It is counted in [`HolderReport::changed`] when
//! cosca finds the old descriptor gone, and so is a process that only closed some other file.
//!
//! A process that is exiting is named or counted until the kernel has closed its files, which can wait for a
//! server. One that has exited is not counted.
//!
//! Before Linux 6.9 a thread is known by its start time in clock ticks, as a [`ProcessId`] is. A process can be
//! missing when, while cosca looks at it, one of its threads ends and a new one takes the same number within
//! the same tick.
//!
//! While a mount whose server does not answer has a file open in some process, a question about any file can
//! wait for that server. It waits until the server answers, or until `umount -f` of that mount, which ends the
//! wait even when it fails because the files are still open. Most descriptors on such a mount are ruled out
//! without asking its server. One is asked about, and the question can wait, in three cases: the mount was
//! detached while in use (`umount --lazy`) or lies outside the holder's root directory, and the kernel is older
//! than 5.14 or that file has the same inode number as the file asked about; the kernel is older than 5.8 and
//! the calling process is not dumpable (after `setuid`, or `PR_SET_DUMPABLE` 0); or the process opens, moves
//! or closes a file there while cosca looks at it.
//!
//! The same data reached through another file system is another file. A process in a container that opened
//! a file through an overlay mount is not named when the file in the layer's directory is asked about, and
//! one that opened it through a network mount is not named when the server's own file is.

use std::fmt;
use std::path::{Path, PathBuf};

use crate::error::Error;
use crate::identity::{HostKernel, Kernel, ProcessId, RawPid};

#[cfg_attr(windows, path = "holders/windows.rs")]
#[cfg_attr(target_os = "linux", path = "holders/linux.rs")]
mod backend;

use backend::Question;

/// The processes, other than the calling one, that use the file at `path`. The
/// [module docs](self) say what the answer promises.
///
/// Blocks the calling thread while it asks the OS; async code runs it on a blocking thread. A file on a
/// network mount or share whose server does not answer can keep it waiting, as it does any call that opens
/// the file.
///
/// # Errors
///
/// [`Error::Io`] when the file cannot be opened to ask about it
/// ([`NotFound`](std::io::ErrorKind::NotFound) when there is none), or when the OS refuses the question.
///
/// Linux: [`Error::Unsupported`] when the kernel refuses a call cosca requires (`openat2`, `pidfd_open`,
/// `statx`), and [`Error::Unassessable`] when `/proc` cannot be read, is another pid namespace's, or fails a
/// read for a reason that is not the process looked at, such as this process's descriptor table being full.
///
/// # Examples
///
/// ```no_run
/// use cosca::error::Report;
///
/// fn explain(path: &std::path::Path) {
///     match cosca::holders::of(path) {
///         Ok(report) => eprintln!("{report}"),
///         Err(e) => eprintln!("could not ask who uses {}: {}", path.display(), Report::new(&e)),
///     }
/// }
/// ```
#[doc(alias = "lsof")]
#[doc(alias = "sharing_violation")]
#[doc(alias = "ETXTBSY")]
pub fn of(path: impl AsRef<Path>) -> Result<HolderReport, Error> {
    of_with(&HostKernel, path.as_ref())
}

/// What [`of`] found. Its `Display` is one line, for a person.
#[derive(Debug, Clone)]
pub struct HolderReport {
    path: PathBuf,
    holders: Vec<Holder>,
    refused: usize,
    changed: usize,
}

impl HolderReport {
    /// The path asked about, as it was given.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The processes found using the file, each once, sorted by pid.
    pub fn holders(&self) -> &[Holder] {
        &self.holders
    }

    /// How many processes cosca could not look at completely because the OS did not let it (another user's
    /// process, `hidepid=1`), or because the file behind one of their descriptors answered an error; any of
    /// them may use the file. More rights can help with the first. Always 0 on Windows, which is asked about
    /// the file and not about each process.
    pub fn refused(&self) -> usize {
        self.refused
    }

    /// How many processes changed while cosca looked at them, or were exiting, so that it may have missed the
    /// file; any of them may use it. Asking again can help. Always 0 on Windows.
    pub fn changed(&self) -> usize {
        self.changed
    }
}

impl fmt::Display for HolderReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let path = self.path.display();
        if self.holders.is_empty() {
            write!(f, "no process was found using {path}")?;
        } else {
            write!(f, "{path} is used by ")?;
        }
        for (i, holder) in self.holders.iter().enumerate() {
            let separator = if i == 0 { "" } else { ", " };
            write!(f, "{separator}{}", holder.pid)?;
            if let Some(image) = &holder.image {
                write!(f, " ({})", image.display())?;
            }
        }
        match self.refused {
            0 => {}
            1 => write!(f, "; 1 process could not be looked at completely")?,
            refused => write!(f, "; {refused} processes could not be looked at completely")?,
        }
        match self.changed {
            0 => Ok(()),
            1 => write!(f, "; 1 process changed while it was looked at"),
            changed => write!(f, "; {changed} processes changed while they were looked at"),
        }
    }
}

/// A process that was using the file.
#[derive(Debug, Clone)]
pub struct Holder {
    pid: RawPid,
    id: Option<ProcessId>,
    image: Option<PathBuf>,
}

impl Holder {
    /// The pid the OS named. Without an [`id`](Holder::id), another process may have it by now.
    pub fn pid(&self) -> RawPid {
        self.pid
    }

    /// The process's identity, or `None` when it was not proved that one process had the pid throughout the
    /// question.
    pub fn id(&self) -> Option<ProcessId> {
        self.id
    }

    /// The full path of the program the process runs, or `None` when it could not be read or
    /// [`id`](Holder::id) is `None`. On Linux the path of a program whose file was removed ends in
    /// ` (deleted)`.
    pub fn image(&self) -> Option<&Path> {
        self.image.as_deref()
    }
}

fn of_with(kernel: &dyn Kernel, path: &Path) -> Result<HolderReport, Error> {
    let question = Question::ask(kernel, path)?;
    let mut report = HolderReport {
        path: path.to_owned(),
        holders: Vec::new(),
        refused: 0,
        changed: 0,
    };
    for pid in others(question.candidates(), std::process::id()) {
        report.add(question.look(pid)?);
    }
    Ok(report)
}

/// What a look at one candidate found.
#[derive(Debug)]
#[cfg_attr(
    windows,
    allow(
        dead_code,
        reason = "Windows names the users itself, so every candidate uses the file"
    )
)]
enum Look {
    Uses(Holder),
    /// Linux: the process does not have the file open.
    NotUsing,
    /// Linux: a descriptor was gone, a thread was new or had another thread's number, or a thread was on its
    /// way out.
    Changed,
    /// Linux: the OS did not let cosca look at all of the process.
    Refused,
}

impl HolderReport {
    fn add(&mut self, look: Look) {
        match look {
            Look::Uses(holder) => self.holders.push(holder),
            Look::NotUsing => {}
            Look::Changed => self.changed += 1,
            Look::Refused => self.refused += 1,
        }
    }
}

/// The candidates to look at: each once, in order, without the calling process `own`.
fn others(mut pids: Vec<RawPid>, own: RawPid) -> Vec<RawPid> {
    pids.retain(|pid| *pid != own);
    pids.sort_unstable();
    pids.dedup();
    pids
}

/// The identity rule: an id read before the question and again after it is of one process that had the pid
/// the whole time, so it is the one the question met.
fn proved(before: Option<ProcessId>, after: Option<ProcessId>) -> Option<ProcessId> {
    before.filter(|_| before == after)
}

#[cfg(test)]
#[path = "holders_tests.rs"]
mod holders_tests;
