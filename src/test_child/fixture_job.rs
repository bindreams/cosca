//! A Job Object a fixture holds its process tree in.

use std::io::Write;
use std::os::windows::io::{AsRawHandle, BorrowedHandle};

use crate::containment::drain_edge::EdgeVerdict;
use crate::containment::windows::{assign_to_kill_on_close_job, JobHandle};
use crate::identity::{spawn_kernel, HostKernel};

/// A Job Object a fixture holds its process tree in, apart from any job the test makes. Dropped, it
/// ends every process in it and waits until the job is empty.
///
/// [`hold`](Self::hold)'s process has run nothing yet, so everything it starts is in the job; the
/// caller guarantees that, and nothing here checks it. The kill and the wait go through the thread's
/// job and wait seams like any job call, so a test that arms one spends or drops it before its
/// fixture drops.
pub(crate) struct FixtureJob(JobHandle);

impl FixtureJob {
    /// Put `process`, which has run nothing yet, in a new kill-on-close job.
    #[track_caller]
    pub(crate) fn hold(process: BorrowedHandle<'_>) -> FixtureJob {
        FixtureJob(
            assign_to_kill_on_close_job(process.as_raw_handle(), spawn_kernel(HostKernel))
                .expect("put the fixture's process in its job"),
        )
    }

    /// The job's handle, for a caller that lists its members.
    pub(crate) fn handle(&self) -> BorrowedHandle<'_> {
        self.0.handle()
    }
}

impl Drop for FixtureJob {
    fn drop(&mut self) {
        // `writeln!`, not `eprintln!`, which panics on a closed stderr (an abort mid-unwind).
        let panicking = std::thread::panicking();
        if let Err(e) = self.0.hard_kill() {
            _ = writeln!(std::io::stderr(), "FixtureJob: kill: {e}");
            debug_assert!(panicking, "kill the fixture's job: {e}");
            // Not waited for: the job may still have members, and its close kills.
            return;
        }
        match crate::containment::windows::wait_drained_raw(&self.0, None) {
            Ok(drain) => debug_assert!(
                panicking || drain == EdgeVerdict::AllMembersExited,
                "the fixture's job drains: {drain:?}"
            ),
            Err(e) => {
                _ = writeln!(std::io::stderr(), "FixtureJob: wait: {e}");
                debug_assert!(panicking, "wait for the fixture's job: {e}");
            }
        }
    }
}
