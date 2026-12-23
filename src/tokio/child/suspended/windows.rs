//! The Windows async frozen child's `AsHandle` and test-only accessors.

use std::os::windows::io::{AsHandle, BorrowedHandle};

use super::SuspendedChild;

/// The frozen child's process handle, as the sync [`SuspendedChild`](crate::SuspendedChild) lends
/// it, and the same one after [`resume`](SuspendedChild::resume).
impl AsHandle for SuspendedChild {
    fn as_handle(&self) -> BorrowedHandle<'_> {
        self.child.as_handle()
    }
}

/// Test-only accessors, `pub` so integration tests can call them.
impl SuspendedChild {
    /// Whether the child is inside its containment job.
    #[doc(hidden)]
    pub fn test_job_handle_contains_self(&self) -> bool {
        self.child.test_job_handle_contains_self()
    }

    /// Test-only: whether the child's containment job kills its members when its last handle closes.
    /// `false` if the child is not job-contained; panics if the job's limits cannot be queried.
    #[doc(hidden)]
    pub fn test_job_kills_on_close(&self) -> bool {
        self.child.inner.tree.job_kills_on_close_for_test()
    }
}
