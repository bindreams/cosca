//! Async `communicate` and `communicate_timeout`: the sync calls' pump, awaited
//! ([`pump::communicate_async`]).

use std::time::Duration;

use crate::child::pump;
use crate::error::Error;
use crate::{CommunicateOutcome, Output};

use super::child::Child;
use super::wait::{require_drivers, require_drivers_within, WaitKind};

impl Child {
    /// Writes `input` to stdin, then closes it, and reads stdout and stderr to EOF, then waits for the child.
    /// The sync [`communicate`](crate::Child::communicate) has the details, and the errors. A pipe that the
    /// runtime refuses to register fails the call with the runtime's error at once: the pipes are closed, and
    /// the exit is not waited for.
    ///
    /// # Runtime
    ///
    /// As [`wait`](Self::wait): on Unix it needs a runtime with the IO **and** time drivers enabled, and
    /// where either is missing tokio panics before a pipe is taken. On Windows it needs neither, nor a runtime:
    /// the pipes are waited on through the OS, as the exit is.
    ///
    /// # Dropping the future
    ///
    /// The child keeps running and stays with this handle. The pipes the call took are closed: the child reads
    /// the end of its input where the call had got to, its next write to stdout or stderr fails, and what was
    /// read is lost. To stop after a time and keep all of that, use
    /// [`communicate_timeout`](Self::communicate_timeout).
    pub async fn communicate(&mut self, input: Option<Vec<u8>>) -> Result<Output, Error> {
        require_drivers(WaitKind::Exit);
        pump::communicate_async(&mut self.inner, input, None)
            .await
            .map(CommunicateOutcome::without_deadline)
    }

    /// [`communicate`](Self::communicate) that ends by `timeout`, counted from the first poll. The sync
    /// [`communicate_timeout`](crate::Child::communicate_timeout) has the details: at the deadline the child keeps
    /// running, the pipes stay with this handle, and what came until then is returned.
    ///
    /// # Runtime
    ///
    /// As [`communicate`](Self::communicate). A zero `timeout` is one poll, which needs no runtime.
    ///
    /// # Dropping the future
    ///
    /// As dropping `communicate`'s: the child keeps running, and the pipes are closed. Only the deadline gives
    /// them back. So a bound of your own around this call (`tokio::time::timeout`, `select!`) loses what
    /// `timeout` would have kept.
    pub async fn communicate_timeout(
        &mut self,
        input: Option<Vec<u8>>,
        timeout: Duration,
    ) -> Result<CommunicateOutcome, Error> {
        require_drivers_within(WaitKind::Exit, timeout);
        let deadline = crate::tokio::drive::absolute(Some(timeout));
        pump::communicate_async(&mut self.inner, input, deadline).await
    }
}

#[cfg(test)]
#[path = "pump_tests.rs"]
mod pump_tests;
