//! The hold of a child whose program is loaded and stopped before its first instruction, on Windows
//! and macOS.

use crate::error::Error;
use crate::os_process::drive::{Step, Waitable};

/// A frozen child carries nothing beyond its handle, which the platform's `release` acts through.
#[derive(Debug)]
pub(crate) struct Hold;

/// The wait for the program's start after the platform's `release`: the program is loaded already,
/// so the release runs it.
#[derive(Debug)]
pub(crate) struct ExecWait;

impl Waitable for ExecWait {
    type Output = Result<(), Error>;

    fn look(&mut self) -> Result<Step<'_, Self::Output>, Error> {
        Ok(Step::Done(Ok(())))
    }
}
