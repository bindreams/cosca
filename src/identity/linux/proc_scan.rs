//! One pass over the processes `/proc` lists: the view it reads through, the pids, and each failure as
//! the error its caller returns.

use std::io;
use std::sync::Arc;

use super::kernel::Kernel;
use super::pid_file::Unreadable;
use super::proc_read::ProcDir;
use super::proc_view::proc_view_with;
use super::refusal::{warn_refused, Refusal};
use crate::error::{Error, Report};

/// Who scans, as its errors and log lines say it. A [`Refusal`] ends the scan as [`Error::Unsupported`],
/// any other failure as [`Error::Unassessable`], each warned about once, where it is made.
pub(crate) struct ProcScan {
    /// The function the log lines name.
    pub(crate) caller: &'static str,
    /// The `op` of the [`Error::Unsupported`].
    pub(crate) op: &'static str,
    /// What the [`Error::Unassessable`] says went wrong, before the reason.
    pub(crate) failed: &'static str,
}

impl ProcScan {
    /// This pid namespace's `/proc`, and the pids it lists. An outer namespace's lists pids that mean
    /// nothing to the caller, so it is an error.
    pub(crate) fn pids(&self, kernel: &dyn Kernel) -> Result<(ProcDir, Vec<u32>), Error> {
        let dir = proc_view_with(kernel).into_dir().map_err(|why| match why.refusal() {
            Some(refusal) => self.refused(&refusal),
            None => self.unassessable(&why.reason, why.source),
        })?;
        let pids = kernel.pids(&dir).map_err(|failure| match failure.refusal() {
            Some(refusal) => self.refused(&refusal),
            None => self.unassessable("/proc could not be listed", Some(failure.into_io())),
        })?;
        Ok((dir, pids))
    }

    /// The scan that `refusal` ended.
    pub(crate) fn refused(&self, refusal: &Refusal) -> Error {
        warn_refused(self.caller, refusal.unsupported(self.op))
    }

    /// The scan that failed because of `why`.
    pub(crate) fn unassessable(&self, why: &str, source: Option<io::Error>) -> Error {
        self.end(format!("{}: {why}", self.failed), source.map(Error::io_cause))
    }

    /// The scan that one pid's unreadable file ended.
    pub(crate) fn unreadable(&self, unreadable: Unreadable) -> Error {
        self.ended_by(unreadable.into_cause())
    }

    /// The scan that `cause` ended.
    pub(crate) fn ended_by(&self, cause: Error) -> Error {
        self.end(self.failed.to_owned(), Some(Arc::new(cause)))
    }

    fn end(&self, detail: String, source: Option<Arc<Error>>) -> Error {
        let error = Error::Unassessable { detail, source };
        log::warn!("{}: {}", self.caller, Report(&error));
        error
    }
}
