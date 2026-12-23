//! Which processes use a file: [`of`] names them, to tell a person who is in the way of an `ETXTBSY` or an
//! `EBUSY`. Linux only.
//!
//! The answer is out of date when it returns, so it does not decide whether a file is free.
//!
//! # What the answer promises
//!
//! - Every process named was using the file while the question was asked.
//! - A process that keeps the file open on one descriptor, and runs the same program, for as long as cosca
//!   looks at it, is named, or counted in [`HolderReport::refused`] or [`HolderReport::changed`]. The section
//!   below says which uses and which processes cosca does not see.
//! - **An empty answer never means nobody holds the file.**
//! - The calling process is never named, even when it holds the file.
//! - A process that runs the file, loaded it as a library or has it mapped is named only if it also has the
//!   file open.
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
//! without asking its server. One is asked about, and the question can wait, in four cases:
//!
//! - The mount was detached while in use (`umount --lazy`) or lies outside the holder's root directory, and the
//!   kernel is older than 5.14 or that file has the same inode number as the file asked about.
//! - The file asked about is itself on a mount that the calling process does not see (one detached while in
//!   use, one outside its root directory, or one reached through `/proc/<pid>/root`), and the kernel is older
//!   than 5.14 or the two files have the same inode number.
//! - The kernel is older than 5.8 and the calling process is not dumpable (after `setuid`, or
//!   `PR_SET_DUMPABLE` 0).
//! - The process opens, moves or closes a file there while cosca looks at it.
//!
//! The same data reached through another file system is another file. A process in a container that opened
//! a file through an overlay mount is not named when the file in the layer's directory is asked about, and
//! one that opened it through a network mount is not named when the server's own file is.

use std::fmt;
use std::path::{Path, PathBuf};

use crate::error::Error;
use crate::identity::{HostKernel, Kernel, ProcessId, RawPid};

#[path = "holders/linux.rs"]
mod backend;

use backend::Question;

/// The processes, other than the calling one, that use the file at `path`. The
/// [module docs](self) say what the answer promises.
///
/// Blocks the calling thread while it asks the OS; async code runs it on a blocking thread. A file on a
/// network mount whose server does not answer can keep it waiting, as it does any call that opens the file.
///
/// # Errors
///
/// [`Error::Io`] when the file cannot be opened to ask about it
/// ([`NotFound`](std::io::ErrorKind::NotFound) when there is none).
///
/// [`Error::Unsupported`] when the kernel refuses a call cosca requires (`openat2`, `pidfd_open`,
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
#[doc(alias = "ETXTBSY")]
pub fn of(path: impl AsRef<Path>) -> Result<HolderReport, Error> {
    of_with(&HostKernel, path.as_ref())
}

/// What [`of`] found. Its `Display` is one line, for a person: control characters in a path are escaped.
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

    /// How many processes cosca could not look at completely: the OS did not let it (another user's process,
    /// `hidepid=1`), the file behind one of their descriptors answered an error, or it found the file but could
    /// not read which process had it; any of them may use the file. More rights can help with the first and the
    /// last, and asking again with the last.
    pub fn refused(&self) -> usize {
        self.refused
    }

    /// How many processes changed while cosca looked at them, or were exiting, so that it may have missed the
    /// file; any of them may use it. Asking again can help.
    pub fn changed(&self) -> usize {
        self.changed
    }
}

impl fmt::Display for HolderReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let path = OnOneLine(&self.path);
        if self.holders.is_empty() {
            write!(f, "no process was found using {path}")?;
        } else {
            write!(f, "{path} is used by ")?;
        }
        for (i, holder) in self.holders.iter().enumerate() {
            let separator = if i == 0 { "" } else { ", " };
            write!(f, "{separator}{}", holder.pid)?;
            if let Some(image) = &holder.image {
                write!(f, " ({})", OnOneLine(image))?;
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

/// A path as [`Path::display`] prints it, with control characters and line separators escaped: another
/// user's process may have chosen it.
struct OnOneLine<'a>(&'a Path);

impl fmt::Display for OnOneLine<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for c in self.0.to_string_lossy().chars() {
            if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') {
                write!(f, "{}", c.escape_default())?;
            } else {
                write!(f, "{c}")?;
            }
        }
        Ok(())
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
    /// The pid the OS named. Another process may have it by now; [`id`](Holder::id) tells them apart.
    pub fn pid(&self) -> RawPid {
        self.pid
    }

    /// The process's identity. Always `Some` on Linux: a process is named only when the same identity was read
    /// before cosca looked at it and after.
    pub fn id(&self) -> Option<ProcessId> {
        self.id
    }

    /// The full path of the program the process runs, or `None` when it could not be read. The path of a program
    /// whose file was removed ends in ` (deleted)`.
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
enum Look {
    Uses(Holder),
    /// The process does not have the file open.
    NotUsing,
    /// A descriptor was gone, a thread was new or had another thread's number, or a thread was on its
    /// way out.
    Changed,
    /// The OS did not let cosca look at all of the process, or the file was found and not which process had it.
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
