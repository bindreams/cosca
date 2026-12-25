//! The wait for the exec of a child that moved its channel.

use std::io;

use super::{Progress, Status};
use crate::child::spawn::{fork_spawn, NotStartedCause};
use crate::error::Error;
use crate::os_process::drive::{Step, Waitable};
use crate::os_process::WaitFor;

/// The wait for a child's exec, on its moved channel, whose end is exact. Its output is `Err` with why
/// the program did not start. It logs nothing.
#[derive(Debug)]
pub(crate) struct ExecWait {
    status: Status,
    pid: u32,
}

/// What [`ExecWait`] found of a program that is not known to have failed to start.
#[derive(Debug)]
pub(crate) enum Execed {
    /// The exec happened, or the child was killed between its ready record and the exec.
    Started,
    /// The channel could not be read, with this error: it proves nothing of the program.
    Garbled(io::Error),
}

impl ExecWait {
    /// The wait for the exec of the child `pid`, whose `status` reads the moved channel.
    pub(crate) fn new(status: Status, pid: u32) -> ExecWait {
        ExecWait { status, pid }
    }
}

impl Waitable for ExecWait {
    type Output = Result<Execed, NotStartedCause>;

    fn look(&mut self) -> Result<Step<'_, Self::Output>, Error> {
        Ok(match self.status.progress() {
            Ok(Progress::Failed(failure)) => Step::Done(Err(fork_spawn::failed(self.pid, failure, Default::default()))),
            Ok(Progress::Ended { ready: true }) => Step::Done(Ok(Execed::Started)),
            Ok(Progress::Ended { ready: false }) => Step::Done(Err(fork_spawn::died_before_exec(self.pid))),
            Ok(Progress::Pending | Progress::Ready) => Step::Wait(WaitFor::Readable(self.status.as_fd())),
            Err(e) => Step::Done(Ok(Execed::Garbled(e))),
        })
    }
}
