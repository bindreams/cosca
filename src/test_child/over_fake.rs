//! A [`Child`] or an [`Unreaped`] over a [`FakeProcess`]: no process exists, so every wait, look and
//! signal the child makes is answered from the fake's stated tables.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::rc::Rc;

use crate::child::owned::unreaped::DropKind;
use crate::child::owned::OwnedChild;
use crate::child::spawn::policy::SpawnPolicy;
use crate::containment::fake::FakeContains;
use crate::containment::treewalk::{Listing, Walker};
use crate::containment::{Attachment, Containment, Mechanism, Tree};
use crate::identity::{Key, ProcessId};
use crate::os_process::child::ExitRecord;
use crate::os_process::fake::{Answer, FakeProcess, ReapAnswer};
use crate::signal::Sent;
use crate::wait::block_probe;
use crate::{Child, Unreaped};

/// No process has this number, so a call that went by number instead of through the fake would
/// find nothing to signal.
pub(crate) const ABSENT_PID: u32 = 0x7fff_fffe;

/// An uncontained `Child` over `fake`, which the test keeps to script and read it. It does not
/// kill on drop. The fake answers [`ABSENT_PID`] to the child's pid, as its identity names it.
pub(crate) fn child_over(fake: &FakeProcess) -> Child {
    child_reported(fake, None)
}

/// [`child_over`], with the elevation `report` its spawn would have kept.
fn child_reported(fake: &FakeProcess, report: Option<crate::elevation::ElevationReport>) -> Child {
    let mut child = Child::from_parts(
        OwnedChild::new(Box::new(fake.clone().with_pid(ABSENT_PID)), report),
        Some(ProcessId::from_parts_for_test(ABSENT_PID, Key::for_test(1))),
        BTreeMap::new(),
        Attachment {
            tree: Tree::none(),
            #[cfg(windows)]
            console: Default::default(),
        },
        SpawnPolicy::SYNC,
        stop_over_a_fake(),
        #[cfg(windows)]
        Default::default(),
    );
    child.armed = false;
    child
}

/// The stop of a child over a fake. Unix: the default, which sends through the fake's tables. Windows: the
/// default would send a `CTRL_BREAK` to a pid no process has, through the OS, so the action states a break
/// that went out ([`stated_break`]).
fn stop_over_a_fake() -> crate::stop::StopAction {
    #[cfg(unix)]
    return crate::stop::StopAction::default();
    #[cfg(windows)]
    return crate::stop::StopAction::sync(stated_break);
}

/// Windows: a break that went out, as a stop over a fake states it: a tree target hands the fake mechanism
/// the answer of that send, and a root target sends nothing.
#[cfg(windows)]
fn stated_break(target: &crate::StopTarget<'_>) -> Result<(), crate::error::Error> {
    match target.scope() {
        crate::stop::Scope::Root => Ok(()),
        crate::stop::Scope::Tree(call) => target.send_tree(
            call,
            crate::containment::TreeStop::named(
                crate::stop::proxy::protocol::CtrlEvent::CtrlBreak.name(),
                crate::containment::SendAnswer::Sent(Ok(())),
            ),
        ),
    }
}

/// A root of stated answers: its kill is delivered, and its looks answer `exits`. The kernel it lends to
/// the policy layer (`OsChild::kernel`) has no rows, so any read through it panics.
pub(crate) fn root_looking(exits: impl IntoIterator<Item = Answer>) -> FakeProcess {
    let root = FakeProcess::new(exits)
        .signals([Ok(Sent::Delivered)])
        .with_kernel(crate::identity::spawn_kernel(crate::identity::FakeKernel::new()));
    #[cfg(target_os = "macos")]
    let root = root.peeks_always(|| Ok(crate::os_process::child::PeekOutcome::Running));
    root
}

/// A fake root for a shutdown that grace-waits, kills and reaps it: the reap's first look finds it running, so a
/// reap whose deadline has passed ends there, and any other goes on to the exit. Its grace looks answer
/// `grace_looks`, and the kill is delivered.
pub(crate) fn killed_root(grace_looks: impl IntoIterator<Item = Answer>) -> FakeProcess {
    root_looking(grace_looks)
        .signals([Ok(Sent::Delivered), Ok(Sent::Delivered)])
        .reaps([
            ReapAnswer::Running,
            ReapAnswer::Exited(ExitRecord::Status(std::process::ExitStatus::default())),
        ])
}

/// A child over `root` whose mechanism states that its kill reached `members`.
pub(crate) fn child_reaching(root: &FakeProcess, members: &[ProcessId]) -> Child {
    let (fake, _) = FakeContains::new(Containment::Session, false);
    child_with(root, fake.reaching(members.iter().copied()))
}

/// A child over `root` whose tree is `fake`.
pub(crate) fn child_with(root: &FakeProcess, fake: FakeContains) -> Child {
    in_tree(child_over(root), Mechanism::Fake(fake))
}

/// [`child_with`], launched by `sudo`: the root is an elevation front.
pub(crate) fn front_with(root: &FakeProcess, fake: FakeContains) -> Child {
    elevated_with(crate::elevation::Backend::Sudo, root, fake)
}

/// [`child_with`], launched by `backend`.
pub(crate) fn elevated_with(backend: crate::elevation::Backend, root: &FakeProcess, fake: FakeContains) -> Child {
    let report = crate::elevation::elevation_tests::report(crate::elevation::ElevatedVia::Wrapped(backend));
    in_tree(child_reported(root, Some(report)), Mechanism::Fake(fake))
}

/// `child`, whose tree is `mechanism`'s.
pub(crate) fn in_tree(mut child: Child, mechanism: Mechanism) -> Child {
    child.tree = Tree::contained(mechanism);
    // The new tree is the one the root's handle writes to, as at a spawn.
    child.proc.link_tree(child.tree.root_ended_record());
    child
}

/// What a call that signalled only an fd marker's holders was told it skipped, for a child whose
/// root's number may name another process.
#[cfg(unix)]
pub(crate) fn holders_only_skip(child: &Child) -> crate::containment::Skip {
    use crate::containment::{Refusal, Why};
    crate::containment::Skip {
        action: "signal its process group".to_owned(),
        why: Why::MayNameAnother(Refusal::Unpinned(child.pid()), None),
        root_alone: false,
        no_holder_reached: false,
        holders: Some(Ok(())),
    }
}

/// [`child_reaching`], as a tokio `Child`.
#[cfg(feature = "tokio")]
pub(crate) fn tokio_child_reaching(root: &FakeProcess, members: &[ProcessId]) -> crate::tokio::Child {
    let (fake, _) = FakeContains::new(Containment::Session, false);
    tokio_child_with(root, fake.reaching(members.iter().copied()))
}

/// [`child_with`], as a tokio `Child`.
#[cfg(feature = "tokio")]
pub(crate) fn tokio_child_with(root: &FakeProcess, fake: FakeContains) -> crate::tokio::Child {
    #[cfg_attr(unix, allow(unused_mut, reason = "only Windows swaps the stop for an async one"))]
    let mut inner = child_with(root, fake);
    #[cfg(windows)]
    {
        inner.stop = crate::stop::StopAction::asynchronous(|target| Box::pin(async move { stated_break(target) }));
    }
    crate::tokio::Child { inner }
}

/// The root's identity, as a `TimedOut` names it: none when the child has none.
pub(crate) fn the_root(child: &Child) -> Vec<ProcessId> {
    child.id().into_iter().collect()
}

/// A tree whose successive kills answer `outcomes`.
pub(crate) fn tree_answering(
    outcomes: impl IntoIterator<Item = crate::containment::dispatch::TreeKillOutcome>,
) -> Tree {
    let (fake, _) = FakeContains::new(Containment::TreeWalk, false);
    Tree::contained(Mechanism::Fake(fake.answering_kills(outcomes)))
}

/// What a drop says of `tree` after its kill, which is given no root.
pub(crate) fn left_by_a_drop(tree: &Tree) -> Option<crate::containment::dispatch::TreeLeft> {
    use crate::containment::{Call, KillTree};
    let call = Call {
        walk: None,
        walk_follows: &|| false,
    };
    let killed = tree.kill(None, call, KillTree::SendOnly);
    tree.left_for_drop(killed.answer, killed.unwalked.as_ref())
}

/// The listing of a `SIGTERM` walk that found `members` and read every candidate, from a root that ran.
pub(crate) fn whole_listing(members: Vec<ProcessId>) -> Listing {
    Listing {
        members,
        unread: false,
        root_ran: true,
    }
}

/// The listing of a `SIGTERM` walk that met one process, which it could not read.
pub(crate) fn unread_listing() -> Listing {
    Listing {
        unread: true,
        ..whole_listing(Vec::new())
    }
}

/// A tree walk's mechanism, and a member that no kill through it reaches: its kernel refuses the open of
/// the member. `kills`: how many kills of the member the test makes, each a row on Windows, where the
/// pid must open and is this process's, by an identity it does not have. The look below the member that comes
/// before each kill lists no process there, and is refused the member as the kill is.
pub(crate) fn walker_and_unreachable_member(kills: usize) -> (Mechanism, ProcessId) {
    use crate::identity::FakeKernel;
    #[cfg(windows)]
    let (pid, kernel) = {
        let refused = windows::core::HRESULT::from_win32(windows::Win32::Foundation::ERROR_ACCESS_DENIED.0);
        let pid = std::process::id();
        let kernel = (0..kills).fold(FakeKernel::new(), |kernel, _| {
            kernel
                .on_processes(Ok(Vec::new()))
                .on_creation_token(pid, Err(refused))
                .on_creation_token(pid, Err(refused))
        });
        (pid, kernel)
    };
    #[cfg(target_os = "linux")]
    let (pid, kernel) = {
        let _ = kills;
        let kernel = FakeKernel::over(&crate::identity::HostKernel);
        (
            ABSENT_PID,
            kernel.on_pidfd_open(ABSENT_PID, Err(rustix::io::Errno::MFILE)),
        )
    };
    #[cfg(target_os = "macos")]
    let (pid, kernel) = {
        let _ = kills;
        let refused = || crate::identity::UniqRead::Refused(libc::EPERM);
        let kernel = FakeKernel::over(&crate::identity::HostKernel);
        (ABSENT_PID, kernel.on_every_unique_info(ABSENT_PID, refused))
    };
    let walker = Mechanism::Walk(Walker::over(ProcessId::current(), kernel));
    (walker, ProcessId::from_parts_for_test(pid, Key::for_test(1)))
}

/// A live held member and the write end of its stdin, which ends it.
pub(crate) fn live_member() -> (Child, crate::PipeWriter, ProcessId) {
    let (member, writer) = super::held_uncontained_blocker(false);
    let id = member.id().expect(super::IDENTITY_READ);
    (member, writer, id)
}

/// Ends the member `writer` holds at this thread's next block, and says whether that block came.
pub(crate) fn ended_at_the_block(writer: crate::PipeWriter) -> (block_probe::Armed, Rc<Cell<bool>>) {
    let blocked = Rc::new(Cell::new(false));
    let armed = block_probe::on_blocking({
        let blocked = blocked.clone();
        move || {
            blocked.set(true);
            drop(writer);
        }
    });
    (armed, blocked)
}

pub(crate) fn unreaped_over(fake: &FakeProcess, id: Option<ProcessId>) -> Unreaped {
    unreaped_dropping(fake, id, SpawnPolicy::SYNC.unreaped_drop)
}

/// [`unreaped_over`] whose drop does what `drop_kind` says.
pub(crate) fn unreaped_dropping(fake: &FakeProcess, id: Option<ProcessId>, drop_kind: DropKind) -> Unreaped {
    Unreaped::new(OwnedChild::new(Box::new(fake.clone()), None), id, drop_kind)
}

/// A boxed `Unreaped` over a fake that has exited, so dropping it waits for nothing.
pub(crate) fn exited_unreaped(id: ProcessId) -> Box<Unreaped> {
    let exit = ExitRecord::Status(std::process::ExitStatus::default());
    let fake = FakeProcess::new([])
        .with_pid(id.pid())
        .reaps([ReapAnswer::Exited(exit)]);
    Box::new(unreaped_over(&fake, Some(id)))
}
