//! A tree walk's kill of a member whose exit has begun and not finished: the kill is refused, and the member is
//! waited for as one the kill reached. The member is real, held in its exit by a debugger, which is the test's
//! thread.

use std::cell::{Cell, RefCell};
use std::io::{Read as _, Write as _};
use std::rc::Rc;
use std::time::Duration;

use super::fault::set_before_terminate;
use crate::error::Error;
use crate::identity::windows_fixture::{drop_se_debug_privilege, has_image, restrict_opens_by_pid};
use crate::identity::{HostKernel, Liveness, ProcessId};
use crate::os_process::drive::exited_held;
use crate::os_process::{kill, open};
use crate::test_child::exiting::HeldExit;
use crate::test_child::{command, held_writer_stdin, windows_more, Console, IDENTITY_READ};
use crate::test_own_process::{own_process, test_path, Completion};
use crate::wait::block_probe;
use crate::{ContainMode, Process, Recursive};

/// The public surface a tree is killed through.
#[derive(Clone, Copy, Debug)]
enum Surface {
    Process,
    Child,
}

/// Every surface, over a member whose handle may kill it and one whose handle may not.
const ROWS: [(Surface, bool); 4] = [
    (Surface::Process, true),
    (Surface::Process, false),
    (Surface::Child, true),
    (Surface::Child, false),
];

/// A [`ContainMode::TreeWalk`] child, `cmd /c more`, whose `more` is held in its exit. The next walk on this thread
/// finds every other process of the tree exited once it kills its first descendant, so `more` is the only one its
/// wait can block on.
struct Tree {
    // Field order is drop order: the member's exit finishes first.
    held: Rc<RefCell<Option<HeldExit>>>,
    /// Whether every other process of the tree has exited: the fixture waits for them inside the walk, and a block
    /// before this is its own.
    others_ended: Rc<Cell<bool>>,
    member: ProcessId,
    root: crate::Child,
    _stdin: crate::PipeWriter,
    _stdout: crate::PipeReader,
}

impl Tree {
    /// `kill_right`: whether an open of the member by its identity is granted `PROCESS_TERMINATE`.
    fn with_member_in_its_exit(alone: &Completion, kill_right: bool) -> Tree {
        let (stdin, mut writer) = held_writer_stdin();
        let mut cmd = command(Console::Hidden);
        cmd.args([
            std::ffi::OsStr::new("cmd.exe"),
            "/c".as_ref(),
            windows_more().as_os_str(),
        ]);
        cmd.stdin(stdin).expect("set stdin");
        cmd.stdout(crate::Stdio::pipe()).expect("set stdout");
        cmd.contain_with(ContainMode::TreeWalk);
        let mut root = cmd.spawn().expect("spawn the root");
        // The first byte read back says `more` exists.
        writer.write_all(b"x\r\n").expect("feed the member a line");
        let mut stdout = root.stdout().expect("piped stdout");
        stdout.read_exact(&mut [0u8; 1]).expect("read the echo");

        let id = root.id().expect(IDENTITY_READ);
        let descendants = id.children(Recursive::Yes).expect("the root's descendants");
        let (members, mut others): (Vec<_>, Vec<_>) =
            descendants.into_iter().partition(|id| has_image(id.pid(), "more.com"));
        let [member] = members[..] else {
            panic!("the root has one `more`: {members:?}");
        };
        others.push(id);

        let process = open(member).expect("open the member").expect("the member runs");
        let held = HeldExit::of(member.pid(), || kill(&*process).expect("kill the member"));
        if !kill_right {
            use windows::Win32::System::Threading::{PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE};
            drop_se_debug_privilege(alone);
            restrict_opens_by_pid(
                member.pid(),
                (PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE).0,
            );
        }
        assert!(
            !exited_held(&*process, Some(Duration::ZERO)).expect("look at the member"),
            "the handle of a process held in its exit is not signalled"
        );

        let others: Vec<_> = others
            .into_iter()
            .map(|id| open(id).expect("open a process of the tree").expect("it runs"))
            .collect();
        let others_ended = Rc::new(Cell::new(false));
        set_before_terminate({
            let others_ended = Rc::clone(&others_ended);
            move || {
                for other in &others {
                    kill(&**other).expect("end a process of the tree");
                    assert!(exited_held(&**other, None).expect("wait for a process of the tree"));
                }
                others_ended.set(true);
            }
        });
        Tree {
            held: Rc::new(RefCell::new(Some(held))),
            others_ended,
            member,
            root,
            _stdin: writer,
            _stdout: stdout,
        }
    }

    fn foreign(&self) -> Process {
        Process::open(self.root.id().expect(IDENTITY_READ))
            .expect("open the root")
            .expect("the root runs")
    }

    /// Lets the member's exit finish.
    fn release(&self) {
        drop(self.held.borrow_mut().take());
    }
}

/// `answer` is a [`Error::TimedOut`] that names `member` alone.
#[track_caller]
fn assert_timed_out_naming(answer: Result<(), Error>, member: ProcessId, row: &str) {
    match answer {
        Err(Error::TimedOut { members, .. }) => assert_eq!(members, [member], "{row}"),
        other => panic!("{row}: a member still in its exit was not reported: {other:?}"),
    }
}

/// `kill_tree` over a member whose exit has begun blocks until the exit finishes, and is `Ok`. The member's exit
/// finishes at the call's first block once every other process of the tree has exited: only the member can cause it.
///
/// Mutant: a refused kill of a process in its exit reads as `Gone` (the call returns without a block).
#[skuld::test]
fn kill_tree_waits_for_a_member_whose_exit_has_begun() {
    let Some(alone) = own_process(
        test_path!(kill_tree_waits_for_a_member_whose_exit_has_begun),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    for (surface, kill_right) in ROWS {
        let row = format!("{surface:?}, kill right {kill_right}");
        let tree = Tree::with_member_in_its_exit(&alone, kill_right);
        let blocked = Rc::new(Cell::new(false));
        let foreign = tree.foreign();
        let _blocking = block_probe::on_each_block({
            let (held, others_ended) = (Rc::clone(&tree.held), Rc::clone(&tree.others_ended));
            let blocked = Rc::clone(&blocked);
            move |_| {
                if others_ended.get() {
                    blocked.set(true);
                    drop(held.borrow_mut().take());
                }
            }
        });

        let answer = match surface {
            Surface::Process => foreign.kill_tree(),
            Surface::Child => tree.root.kill_tree(),
        };

        assert!(blocked.get(), "{row}: the call did not wait for the member: {answer:?}");
        answer.unwrap_or_else(|e| panic!("{row}: {e:?}"));
        assert_eq!(tree.member.is_alive(), Liveness::Dead, "{row}");
    }
}

/// `kill_tree_timeout` over a member whose exit has begun and does not finish in time is `TimedOut` naming the
/// member. A later kill of the same `Child` waits for it again, and is `Ok` once the exit finished.
///
/// Mutant: a refused kill of a process in its exit reads as `Gone` (the call is `Ok`).
#[skuld::test]
fn kill_tree_timeout_names_a_member_whose_exit_has_begun() {
    let Some(alone) = own_process(
        test_path!(kill_tree_timeout_names_a_member_whose_exit_has_begun),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    for (surface, kill_right) in ROWS {
        let row = format!("{surface:?}, kill right {kill_right}");
        let tree = Tree::with_member_in_its_exit(&alone, kill_right);
        match surface {
            Surface::Process => {
                assert_timed_out_naming(tree.foreign().kill_tree_timeout(Duration::ZERO), tree.member, &row);
            }
            Surface::Child => {
                assert_timed_out_naming(tree.root.kill_tree_timeout(Duration::ZERO), tree.member, &row);
                assert_timed_out_naming(tree.root.kill_tree_timeout(Duration::ZERO), tree.member, &row);
                tree.release();
                tree.root.kill_tree().unwrap_or_else(|e| panic!("{row}: {e:?}"));
                assert_eq!(tree.member.is_alive(), Liveness::Dead, "{row}");
            }
        }
    }
}

/// The async twins of the two rows above, in one process: `kill_tree` is pending while the member is held in its
/// exit and `Ok` once that finishes, and `kill_tree_timeout` names the member.
///
/// Mutant: a refused kill of a process in its exit reads as `Gone` (the first poll is `Ok`, and so is the timeout).
#[cfg(feature = "tokio")]
#[skuld::test]
fn an_async_kill_tree_waits_for_a_member_whose_exit_has_begun() {
    use std::future::Future;
    use std::pin::Pin;

    use crate::tokio::drive::drive_tests::poll_once;

    type Call<'a> = Pin<Box<dyn Future<Output = Result<(), Error>> + 'a>>;

    let Some(alone) = own_process(
        test_path!(an_async_kill_tree_waits_for_a_member_whose_exit_has_begun),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    // The debugger that holds the member is this thread, which also runs the tasks.
    let runtime = ::tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build the runtime");
    let _entered = runtime.enter();
    for (surface, kill_right) in ROWS {
        for timeout in [None, Some(Duration::ZERO)] {
            let row = format!("{surface:?}, kill right {kill_right}, timeout {timeout:?}");
            let tree = Tree::with_member_in_its_exit(&alone, kill_right);
            let foreign = crate::tokio::Process::open(tree.root.id().expect(IDENTITY_READ))
                .expect("open the root")
                .expect("the root runs");
            let Tree {
                held,
                member,
                root,
                _stdin,
                _stdout,
                ..
            } = tree;
            let root = crate::tokio::Child { inner: root };
            let mut call: Call<'_> = match (surface, timeout) {
                (Surface::Process, None) => Box::pin(foreign.kill_tree()),
                (Surface::Process, Some(timeout)) => Box::pin(foreign.kill_tree_timeout(timeout)),
                (Surface::Child, None) => Box::pin(root.kill_tree()),
                (Surface::Child, Some(timeout)) => Box::pin(root.kill_tree_timeout(timeout)),
            };

            let first = poll_once(call.as_mut());

            if timeout.is_some() {
                let std::task::Poll::Ready(answer) = first else {
                    panic!("{row}: a call with no time left waits for nothing");
                };
                assert_timed_out_naming(answer, member, &row);
                drop(held.borrow_mut().take());
            } else {
                assert!(
                    first.is_pending(),
                    "{row}: the call did not wait for the member: {first:?}"
                );
                drop(held.borrow_mut().take());
                runtime.block_on(call).unwrap_or_else(|e| panic!("{row}: {e:?}"));
                assert_eq!(member.is_alive(), Liveness::Dead, "{row}");
            }
        }
    }
}

/// The walk's own answer for a member in its exit, by its identity: reached, its exit begun.
///
/// Mutant: it is `AlreadyGone`.
#[skuld::test]
fn kill_by_identity_of_a_member_held_in_its_exit_is_exited() {
    let (child, _stdin, id) = crate::test_child::live_blocker();
    let held = HeldExit::of(id.pid(), || child.kill().expect("kill the member"));
    let outcome = super::kill_by_identity(&HostKernel, id);
    drop(held);
    child.wait().expect("reap the member");
    assert!(matches!(outcome, super::KillOutcome::Exited), "{outcome:?}");
}
