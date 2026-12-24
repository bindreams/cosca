//! Std-owned children for tests of the foreign `Process` surface. The test holds the std handle,
//! so it reads the child's own exit status, and the piped stdin it takes out of that handle is the
//! one thing a fixture blocks on.

use std::io::Read;
use std::os::unix::process::ExitStatusExt;
use std::process::{ChildStdin, ChildStdout, Command, Stdio};

use super::StdChild;
use crate::error::Error;
use crate::send_log::Capture;

/// A root (see [`blocked_tree_root`](super::blocked_tree_root), which defines what it reports) with
/// a `cat` grandchild blocked on the stdin held in `grandchild_stdin`.
pub(crate) struct BlockedTree {
    pub(crate) root: StdChild,
    pub(crate) grandchild: u32,
    grandchild_stdin: ChildStdin,
    stdout: ChildStdout,
}

/// Spawn a [`BlockedTree`], with the grandchild's pid already read.
///
/// The root shares its stdout with the grandchild, so that reaches EOF only when the whole tree is
/// gone. The grandchild's stdin is kept out of `root.stdin`, so `Child::wait` does not release it.
pub(crate) fn blocked_tree() -> BlockedTree {
    let mut root = StdChild::spawn(
        super::blocked_tree_root::ROLE
            .command(&[])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped()),
    );
    let grandchild_stdin = root.stdin.take().expect("piped stdin");
    let mut stdout = root.stdout.take().expect("piped stdout");
    let mut line = Vec::new();
    loop {
        let mut byte = [0u8; 1];
        stdout.read_exact(&mut byte).expect("the grandchild's pid");
        if byte[0] == b'\n' {
            break;
        }
        line.push(byte[0]);
    }
    let grandchild = String::from_utf8(line)
        .expect("utf-8")
        .parse()
        .expect("the grandchild's pid");
    BlockedTree {
        root,
        grandchild,
        grandchild_stdin,
        stdout,
    }
}

/// The identity-checked `SIGTERM`s of the tree walk over `root` and its `grandchild`: exactly the
/// root, then the grandchild.
pub(crate) fn assert_tree_sigtermed(sends: &Capture, root: u32, grandchild: u32) {
    let sent: Vec<_> = sends
        .entries()
        .into_iter()
        .map(|(pid, sig, _)| (pid, sig.as_libc()))
        .collect();
    assert_eq!(
        sent,
        [(root, libc::SIGTERM), (grandchild, libc::SIGTERM)],
        "the walk must SIGTERM the root {root}, then its grandchild {grandchild}"
    );
}

/// `answer` is the error of a `terminate_tree` whose every send was refused: nothing was sent, and it
/// names each of `pids` once, in order, with the OS's refusal.
#[track_caller]
pub(crate) fn assert_refused_by_all(answer: Result<(), crate::stop::StopError>, pids: &[u32]) {
    let err = answer.expect_err("every send was refused");
    assert_eq!(err.outcome(), crate::stop::SendOutcome::NotSent, "{err:?}");
    assert!(matches!(err.error(), Error::Containment { .. }), "{err:?}");
    let below = err.error().failures_below();
    assert_eq!(below.len(), pids.len(), "{below:?}");
    for (refused, pid) in below.into_iter().zip(pids) {
        assert!(
            matches!(refused, Error::Containment { detail, .. } if detail.starts_with(&format!("pid {pid}:"))),
            "pid {pid}: {refused:?}"
        );
        assert_eq!(crate::error::first_os_code(refused), Some(libc::EPERM), "{refused:?}");
    }
}

/// `answer` is the error of a graceful tree shutdown of the tree rooted at `root`, refused every signal:
/// the sweep's members, with the refusal of the `SIGTERM` walk beside them.
#[track_caller]
pub(crate) fn assert_left_beside_a_refused_sigterm(answer: Result<(), Error>, root: u32) {
    let err = answer.expect_err("the sweep was refused too");
    let Error::MembersLeft {
        others: Some(others), ..
    } = &err
    else {
        panic!("the sweep's error, with the refusal in its slot: {err:?}");
    };
    assert!(
        matches!(&**others, Error::Containment { detail, .. }
            if detail.contains("SIGTERM") && detail.contains(&format!("pid {root}"))),
        "{others:?}"
    );
}

/// Since `mark`, a graceful tree shutdown of the tree rooted at `root` logged once, at debug, the refusal
/// of its `SIGTERM` walk that its sweep superseded.
#[track_caller]
pub(crate) fn assert_superseded_refusal_logged(mark: usize, root: u32) {
    let logged = crate::log_capture::records_since_on_current_thread(mark, "superseded");
    let [(level, text)] = &logged[..] else {
        panic!("the refusal is logged once: {logged:?}");
    };
    assert_eq!(*level, log::Level::Debug, "{text}");
    assert!(
        text.contains(&format!("graceful_shutdown_tree({root})")) && text.contains("SIGTERM"),
        "{text}"
    );
}

impl BlockedTree {
    /// Release the grandchild's stdin and assert both members ended of `SIGTERM`: the root by its
    /// own status, the grandchild by the one the root read. A member the walk did not signal
    /// leaves with 0 once released, which fails here.
    pub(crate) fn assert_died_of_sigterm(self) {
        let Self {
            mut root,
            grandchild_stdin,
            mut stdout,
            ..
        } = self;
        drop(grandchild_stdin);
        let status = root.wait().expect("reap the root");
        assert_eq!(status.signal(), Some(libc::SIGTERM), "root: got {status:?}");
        let mut reported = String::new();
        stdout
            .read_to_string(&mut reported)
            .expect("read to the end of the tree's stdout");
        assert_eq!(
            reported.trim(),
            (128 + libc::SIGTERM).to_string(),
            "the grandchild's reported status: 128 + the signal it died of"
        );
    }
}

/// A std tree on one stdin pipe: a root that a `SIGTERM` ends, and below it a subshell and its `cat`
/// that ignore `SIGTERM`. Its descendants exist once the readiness line is read. The `Process` is open
/// on the root, and `members` are the descendants' identities.
pub(crate) struct SurvivorTree {
    pub(crate) child: StdChild,
    stdout: ChildStdout,
    pub(crate) process: crate::Process,
    pub(crate) members: Vec<crate::identity::ProcessId>,
}

impl SurvivorTree {
    /// Asserts what a [`leaf_outliving_tree`] reported to its end: both members got the `SIGTERM`, and
    /// nothing but the end of its stdin ended the leaf.
    pub(crate) fn assert_the_leaf_ended_by_itself(mut self) {
        let mut said = String::new();
        self.stdout.read_to_string(&mut said).expect("the tree's reports");
        let mut reports: Vec<_> = said.lines().collect();
        reports.sort_unstable();
        assert_eq!(reports, super::LEAF_OUTLIVING_REPORTS);
        let status = self.child.wait().expect("reap the root");
        assert_eq!(status.code(), Some(0), "the root's own exit: {status:?}");
    }

    /// The report lines of the tree, sorted, read to the end of its stdout.
    #[cfg(target_os = "linux")]
    pub(crate) fn reports_to_end(mut self) -> Vec<String> {
        let mut said = String::new();
        self.stdout.read_to_string(&mut said).expect("the tree's reports");
        self.child.wait().expect("reap the root");
        let mut reports: Vec<_> = said.lines().map(str::to_owned).collect();
        reports.sort_unstable();
        reports
    }
}

pub(crate) fn survivor_tree() -> SurvivorTree {
    tree_of(super::TERM_SURVIVOR_TREE_ARGV)
}

/// [`survivor_tree`] over `argv`, which prints `r\n` once its descendants exist.
pub(crate) fn tree_of(argv: &[&str]) -> SurvivorTree {
    tree_from(Command::new(argv[0]).args(&argv[1..]))
}

/// A tree whose root exits on the `SIGTERM`, and whose one member reports it and goes on until its stdin
/// ends ([`Mode::LeafOutlives`](super::signal_tree::Mode::LeafOutlives)).
pub(crate) fn leaf_outliving_tree() -> SurvivorTree {
    tree_from(&mut super::signal_tree::command(super::signal_tree::Mode::LeafOutlives))
}

fn tree_from(command: &mut Command) -> SurvivorTree {
    let mut child = StdChild::spawn(command.stdin(Stdio::piped()).stdout(Stdio::piped()));
    let mut stdout = child.stdout.take().expect("piped stdout");
    let mut ready = [0u8; 2];
    stdout.read_exact(&mut ready).expect("the readiness line");
    let process = crate::Process::open_pid(child.id()).expect("open").expect("running");
    let members = process
        .id()
        .children(crate::Recursive::Yes)
        .expect("the root's descendants");
    assert!(!members.is_empty(), "the subshell is a descendant of the root");
    SurvivorTree {
        child,
        stdout,
        process,
        members,
    }
}
