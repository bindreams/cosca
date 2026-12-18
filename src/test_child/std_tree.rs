//! A std child of a test, with every process it starts, held in a job.

use std::os::windows::io::AsHandle;
use std::process::{Child, Command};

use windows::Win32::System::Threading::CREATE_SUSPENDED;

use super::fixture_job::FixtureJob;
use super::{Console, StdChild};

/// A std child of this test and every process it starts, held in a [`FixtureJob`]. Dropped, the job
/// ends the whole tree and waits for it, then the root is reaped.
pub(crate) struct StdTree {
    // Field order is drop order: the job ends the tree before the root is reaped.
    _job: FixtureJob,
    root: StdChild,
}

impl StdTree {
    /// Spawn `cmd`, which the test built itself, and hold it: [`spawn_with`](Self::spawn_with)
    /// with no flags.
    #[track_caller]
    pub(crate) fn spawn(cmd: &mut Command) -> StdTree {
        Self::spawn_with(cmd, 0, Console::Hidden)
    }

    /// [`StdChild::spawn_with`], held in a job before the root runs. A `flags` with
    /// `CREATE_SUSPENDED` leaves the root suspended for the test to resume.
    #[track_caller]
    pub(crate) fn spawn_with(cmd: &mut Command, flags: u32, console: Console) -> StdTree {
        Self::spawn_into_with(cmd, flags, console, |_| ()).0
    }

    /// [`spawn`](Self::spawn) for a root the test also puts in a job of its own: `join` runs on the
    /// suspended root before the fixture's job takes it, and its result is returned.
    #[track_caller]
    pub(crate) fn spawn_into<J>(cmd: &mut Command, join: impl FnOnce(&Child) -> J) -> (StdTree, J) {
        Self::spawn_into_with(cmd, 0, Console::Hidden, join)
    }

    #[track_caller]
    fn spawn_into_with<J>(
        cmd: &mut Command,
        flags: u32,
        console: Console,
        join: impl FnOnce(&Child) -> J,
    ) -> (StdTree, J) {
        let root = StdChild::spawn_with(cmd, flags | CREATE_SUSPENDED.0, console);
        let joined = join(&root);
        let job = FixtureJob::hold(root.as_handle());
        if flags & CREATE_SUSPENDED.0 == 0 {
            assert_eq!(
                crate::test_frozen::InitialThread::of(root.id()).release_one(),
                1,
                "the tree's root resumes from its one suspension"
            );
        }
        (StdTree { _job: job, root }, joined)
    }
}

impl std::ops::Deref for StdTree {
    type Target = Child;
    fn deref(&self) -> &Child {
        &self.root
    }
}

impl std::ops::DerefMut for StdTree {
    fn deref_mut(&mut self) -> &mut Child {
        &mut self.root
    }
}
