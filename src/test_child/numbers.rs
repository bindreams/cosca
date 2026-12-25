//! The kernel a wait opens members through, for a test that hides who holds a member's number.

use crate::identity::{HostKernel, ProcessId, SpawnKernel};
use crate::test_own_process::Completion;

/// The host's kernel, whose answer about one number a test can hide ([`hide`](Numbers::hide)).
pub(crate) struct Numbers {
    pub(crate) kernel: SpawnKernel,
    #[cfg(unix)]
    rows: std::sync::Arc<crate::identity::FakeKernel<'static>>,
}

impl Numbers {
    pub(crate) fn new() -> Numbers {
        #[cfg(windows)]
        return Numbers {
            kernel: crate::identity::spawn_kernel(HostKernel),
        };
        #[cfg(unix)]
        {
            let rows = std::sync::Arc::new(crate::identity::FakeKernel::over(&HostKernel));
            Numbers {
                kernel: rows.clone(),
                rows,
            }
        }
    }

    /// The live process `id` as this kernel names it: Linux, as a host before 6.9 does, where `/proc` holds the
    /// identity.
    pub(crate) fn name(&self, id: ProcessId) -> ProcessId {
        #[cfg(target_os = "linux")]
        return crate::identity::ticks_id(id.pid());
        #[cfg(not(target_os = "linux"))]
        id
    }

    /// From now on nothing says who holds the number of `id`. Linux: a process that runs holds it, and `/proc` hides
    /// its record, so the open is refused whether or not the process of `id` has exited. Windows: the process refuses
    /// every open, unless by a privilege that is dropped here for the whole process, so the test runs [`alone!`].
    pub(crate) fn hide(&self, id: ProcessId, alone: &Completion) {
        let pid = id.pid();
        #[cfg(windows)]
        {
            crate::identity::windows_fixture::drop_se_debug_privilege(alone);
            crate::identity::windows_fixture::deny_every_open_by_pid(pid);
        }
        #[cfg(unix)]
        let _ = alone;
        #[cfg(target_os = "linux")]
        {
            self.rows.state_read(&format!("{pid}/stat"), Err(libc::EACCES));
            // The test's own process stands for the holder.
            let holder = crate::child::front_cgroup_tests::pidfd_of(std::process::id());
            self.rows.state_pidfd_open(pid, Ok(holder));
        }
        #[cfg(target_os = "macos")]
        self.rows
            .state_every_unique_info(pid, || crate::identity::UniqRead::Refused(libc::EPERM));
        let opened = crate::os_process::open_with(&*self.kernel, id);
        assert!(opened.is_err(), "precondition: the holder of pid {pid} is hidden");
    }
}

/// Runs the rest of the test `$test` in a process of its own, for [`Numbers::hide`].
macro_rules! alone {
    ($test:ident) => {
        match crate::test_own_process::own_process(crate::test_own_process::test_path!($test), crate::test_spawn::spawn)
        {
            Some(done) => done,
            None => return,
        }
    };
}
pub(crate) use alone;
