//! `resume` of a child held before its `execve` ([`hold`](crate::child::spawn::hold)): the release, and
//! the wait for the `execve`.

use super::ResumeFailure;
use crate::child::spawn::fork_spawn::warn_garbled;
use crate::child::spawn::hold::Hold;
use crate::child::spawn::moved_channel::{self, Execed};
use crate::child::Child;
use crate::error::Error;
use crate::os_process::drive::{Step, Waitable};

/// Releases the hold; the returned wait confirms the `execve`. A failed send is
/// [`ResumeFailure::NotStarted`]: the one-byte release is sent whole or not at all, so the child, still
/// held, never ran.
pub(crate) fn release(child: &Child, hold: Hold) -> Result<ExecWait, ResumeFailure> {
    hold.release()
        .map(|wait| ExecWait::new(wait, child.pid()))
        .map_err(|e| ResumeFailure::NotStarted(Error::Io(crate::error::io_context(RELEASE, e))))
}

/// The wait for the released child's `execve`, as `resume` reads it. A channel that cannot be read proves
/// nothing: the program is taken to have started, with a warning.
#[derive(Debug)]
pub(crate) struct ExecWait {
    wait: moved_channel::ExecWait,
    pid: u32,
}

impl ExecWait {
    pub(crate) fn new(wait: moved_channel::ExecWait, pid: u32) -> ExecWait {
        ExecWait { wait, pid }
    }
}

impl Waitable for ExecWait {
    type Output = Result<(), Error>;

    fn look(&mut self) -> Result<Step<'_, Self::Output>, Error> {
        Ok(match self.wait.look()? {
            Step::Done(Ok(Execed::Started)) => Step::Done(Ok(())),
            Step::Done(Ok(Execed::Garbled(e))) => {
                warn_garbled(self.pid, &e, true);
                Step::Done(Ok(()))
            }
            Step::Done(Err(cause)) => Step::Done(Err(cause.into())),
            Step::Wait(on) => Step::Wait(on),
            Step::Recheck => Step::Recheck,
        })
    }
}

/// What failed for a held child whose release could not be sent.
pub(crate) const RELEASE: &str = "sending the held child's release";
