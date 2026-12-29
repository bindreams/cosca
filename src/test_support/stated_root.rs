//! A [`Root`] answering from stated facts (pid, [`RootState`], Linux pidfd and its kernel).

use crate::containment::Root;
use crate::signal::RootState;

pub(crate) struct StatedRoot<'a> {
    pid: u32,
    /// Built fresh per call: a `RootState` holds an `io::Error`.
    state: Box<dyn Fn() -> RootState + 'a>,
    /// What a signal through the handle answers.
    answer: crate::signal::Sent,
    /// What a look at its exit through the handle answers.
    exited: Box<dyn Fn() -> Result<bool, crate::error::Error> + 'a>,
    #[cfg(target_os = "linux")]
    front: bool,
    /// The signals sent through the handle.
    signals: std::cell::RefCell<Vec<crate::signal::Sig>>,
    exit: crate::os_process::ExitFacts,
    #[cfg(target_os = "linux")]
    pidfd: Option<crate::containment::RootPidfd<'a>>,
    /// The pidfd [`unreaped_leading`](Self::unreaped_leading) opened, and its kernel.
    #[cfg(target_os = "linux")]
    own: Option<(std::os::fd::OwnedFd, crate::identity::FakeKernel<'static>)>,
}

impl<'a> StatedRoot<'a> {
    /// An unreaped root, with no pidfd.
    pub(crate) fn unreaped() -> StatedRoot<'a> {
        StatedRoot::with_state(std::process::id(), || RootState::Unreaped)
    }

    /// [`unreaped`](Self::unreaped), for a `SIGKILL` pass over the group the live or zombie `leader` leads. Linux: its
    /// pidfd is `leader`'s, never this process's, since the leader's signal goes through it; its kernel is without
    /// the group flag, so the group's send goes by number.
    pub(crate) fn unreaped_leading(leader: u32) -> StatedRoot<'a> {
        StatedRoot {
            #[cfg(target_os = "linux")]
            own: Some((
                crate::containment::cgroup::test_support::pidfd_of(leader),
                crate::test_child::without_group_signal(),
            )),
            ..StatedRoot::with_state(leader, || RootState::Unreaped)
        }
    }

    pub(crate) fn with_state(pid: u32, state: impl Fn() -> RootState + 'a) -> StatedRoot<'a> {
        StatedRoot {
            pid,
            state: Box::new(state),
            answer: crate::signal::Sent::Gone,
            exited: Box::new(|| Ok(false)),
            #[cfg(target_os = "linux")]
            front: false,
            signals: std::cell::RefCell::default(),
            exit: crate::os_process::ExitFacts::default(),
            #[cfg(target_os = "linux")]
            pidfd: None,
            #[cfg(target_os = "linux")]
            own: None,
        }
    }

    /// Its handle answers a signal with `answer`; unstated, that it is gone.
    pub(crate) fn answering(mut self, answer: crate::signal::Sent) -> StatedRoot<'a> {
        self.answer = answer;
        self
    }

    /// A look at its exit answers `exited`; unstated, that it still runs.
    pub(crate) fn exiting(mut self, exited: impl Fn() -> Result<bool, crate::error::Error> + 'a) -> StatedRoot<'a> {
        self.exited = Box::new(exited);
        self
    }

    /// An elevation front.
    #[cfg(target_os = "linux")]
    pub(crate) fn being_a_front(mut self) -> StatedRoot<'a> {
        self.front = true;
        self
    }

    pub(crate) fn signal_calls(&self) -> Vec<crate::signal::Sig> {
        self.signals.borrow().clone()
    }

    /// A root with the pidfd `fd`, whose handle asks `kernel`.
    #[cfg(target_os = "linux")]
    pub(crate) fn with_pidfd(
        mut self,
        fd: std::os::fd::BorrowedFd<'a>,
        kernel: &'a dyn crate::identity::Kernel,
    ) -> StatedRoot<'a> {
        self.pidfd = Some(crate::containment::RootPidfd { fd, kernel });
        self
    }
}

impl Root for StatedRoot<'_> {
    fn pid(&self) -> u32 {
        self.pid
    }

    fn exit(&self) -> &crate::os_process::ExitFacts {
        &self.exit
    }

    /// A stated root holds no process: its handle answers as stated, that the root is gone unless told
    /// otherwise.
    fn signal(&self, sig: crate::signal::Sig) -> Result<crate::signal::Sent, crate::error::Error> {
        self.signals.borrow_mut().push(sig);
        Ok(self.answer)
    }

    fn exited(&self) -> Result<bool, crate::error::Error> {
        (self.exited)()
    }

    #[cfg(target_os = "linux")]
    fn is_front(&self) -> bool {
        self.front
    }

    fn state(&self) -> RootState {
        (self.state)()
    }

    #[cfg(target_os = "linux")]
    fn pidfd(&self) -> Option<crate::containment::RootPidfd<'_>> {
        use std::os::fd::AsFd as _;
        self.pidfd.or_else(|| {
            let (fd, kernel) = self.own.as_ref()?;
            Some(crate::containment::RootPidfd { fd: fd.as_fd(), kernel })
        })
    }
}
