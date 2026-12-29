//! A contained root with a grandchild that holds its marker, and the ends of its pipes a test keeps.

/// The ends of a [`TREE_ARGV`] spawn the test keeps.
pub(crate) struct Tree {
    /// Gives one byte once the grandchild runs.
    ready: std::io::PipeReader,
    /// The grandchild, and after it the root, blocks reading this pipe until the writer is dropped.
    hold: Option<std::io::PipeWriter>,
    /// What the grandchild writes if it outlives the teardown, then EOF.
    out: std::io::PipeReader,
}

/// A root `sh` with a grandchild that says it runs on fd 3, blocks reading fd 4, and once that
/// returns writes `survived` to fd 5. The root outlives a killed grandchild: it then reads fd 4 itself, so only the
/// test's writer, or a kill of its own, ends it.
pub(crate) const TREE_ARGV: [&str; 3] = [
    "/bin/sh",
    "-c",
    "(printf r >&3; read x <&4; printf survived >&5) & wait; read x <&4",
];

/// The pipes of a [`TREE_ARGV`] spawn: the child's ends for fds 3, 4 and 5, and the test's.
pub(crate) fn tree_pipes() -> (Tree, [(i32, crate::stdio::Stdio); 3]) {
    use std::os::fd::OwnedFd;
    let child_end = |end: OwnedFd| crate::stdio::Stdio::from_file(std::fs::File::from(end));
    let (ready, ready_w) = std::io::pipe().expect("pipe");
    let (hold_r, hold) = std::io::pipe().expect("pipe");
    let (out, out_w) = std::io::pipe().expect("pipe");
    let ends = [
        (3, child_end(ready_w.into())),
        (4, child_end(hold_r.into())),
        (5, child_end(out_w.into())),
    ];
    (
        Tree {
            ready,
            hold: Some(hold),
            out,
        },
        ends,
    )
}

impl Tree {
    /// Blocks until the grandchild runs. Called from a spawn hook ([`fault::spawn_pid`] names the
    /// root). The spawn holds a copy of the ready pipe's write end until it returns, so a root that
    /// died first would not close the pipe: one kqueue watches the root's exit too, which fails here.
    ///
    /// [`fault::spawn_pid`]: crate::child::spawn::fault::spawn_pid
    pub(crate) fn await_grandchild(&mut self) {
        use std::io::Read;
        use std::os::fd::AsRawFd;

        use nix::sys::event::{EvFlags, EventFilter, FilterFlag, KEvent};

        use crate::os_process::macos::kqueue::{Kqueue, Subscription};

        let root = crate::child::spawn::fault::spawn_pid();
        let kq = Kqueue::new().expect("kqueue");
        kq.subscribe(Subscription::Readable {
            fd: self.ready.as_raw_fd(),
            low_water: 1,
        })
        .expect("watch the ready pipe");
        kq.subscribe(Subscription::Process {
            pid: root,
            signals: false,
            reap: false,
        })
        .unwrap_or_else(|e| panic!("the root {root} must be alive until its grandchild runs: {e}"));
        let blank = KEvent::new(0, EventFilter::EVFILT_READ, EvFlags::empty(), FilterFlag::empty(), 0, 0);
        let mut events = [blank; 2];
        let n = loop {
            match kq.native().kevent(&[], &mut events, None) {
                Err(nix::errno::Errno::EINTR) => continue,
                other => break other.expect("wait for the grandchild or the root's exit"),
            }
        };
        assert!(
            events[..n].iter().any(|e| e.filter() == Ok(EventFilter::EVFILT_READ)),
            "the root {root} exited before its grandchild ran"
        );
        let mut byte = [0u8; 1];
        let n = self.ready.read(&mut byte).expect("read the ready pipe");
        assert_eq!(n, 1, "the grandchild must run before the teardown");
    }

    /// Releases the grandchild, and answers whether it was still alive to say so.
    pub(crate) fn grandchild_survived(self) -> bool {
        use std::io::Read;
        let Tree { ready, hold, mut out } = self;
        drop((ready, hold));
        let mut said = String::new();
        out.read_to_string(&mut said).expect("read the grandchild's word");
        !said.is_empty()
    }
}

/// A stdio for a spawn while fds 0 and 1 are closed: `/dev/null`, opened before the close so it
/// lands above stdio, since a closed descriptor cannot be inherited.
pub(crate) fn null_stdio() -> crate::stdio::Stdio {
    crate::stdio::Stdio::from_file(std::fs::File::open("/dev/null").expect("open /dev/null"))
}
