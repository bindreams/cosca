//! A [`Root`] that exits as its kill is refused.

use crate::containment::Root;
use crate::error::Error;
use crate::signal::{RootState, Sent, Sig};

/// A running root whose kill finds it exited and is refused, as one of another user's is between its exit and its
/// reap: its zombie keeps its credentials. Every read is the held root's own.
pub(crate) struct ExitsRefusing<'a> {
    root: &'a dyn Root,
    stdin: std::cell::RefCell<Option<crate::PipeWriter>>,
}

impl<'a> ExitsRefusing<'a> {
    /// `root`, which exits once `stdin` closes.
    pub(crate) fn new(root: &'a dyn Root, stdin: crate::PipeWriter) -> ExitsRefusing<'a> {
        ExitsRefusing {
            root,
            stdin: std::cell::RefCell::new(Some(stdin)),
        }
    }
}

impl Root for ExitsRefusing<'_> {
    fn pid(&self) -> u32 {
        self.root.pid()
    }

    fn exit(&self) -> Option<&crate::containment::RootExit> {
        self.root.exit()
    }

    fn signal(&self, _sig: Sig) -> Result<Sent, Error> {
        drop(self.stdin.take());
        crate::test_child::wait_until_zombie(self.pid());
        Err(Error::Io(std::io::Error::from_raw_os_error(libc::EPERM)))
    }

    fn exited(&self) -> Result<bool, Error> {
        self.root.exited()
    }

    #[cfg(target_os = "linux")]
    fn is_front(&self) -> bool {
        self.root.is_front()
    }

    fn state(&self) -> RootState {
        self.root.state()
    }

    #[cfg(target_os = "linux")]
    fn pidfd(&self) -> Option<crate::containment::RootPidfd<'_>> {
        self.root.pidfd()
    }
}
