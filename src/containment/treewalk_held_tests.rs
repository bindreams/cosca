//! The held members of a tree: the settlement of a kill does not try again the ones its own walk handled,
//! whatever the walk's kill of each came to, and each one it leaves is held by its own identity, whatever
//! its pid. A held member that it kills goes with what runs below it. Linux only: a [`FakeKernel`] counts the
//! kernel's opens and refuses them.

use std::sync::Arc;

use crate::child::front_cgroup_tests::pidfd_of;
use crate::containment::dispatch::{TreeKillOutcome, TreeKilled, TreeStatus, UnvouchedKind};
use crate::containment::mechanism::{Contains as _, KillLeftOutcome};
use crate::containment::{Call, KillTree, Mechanism, Tree};
use crate::error::Error;
use crate::identity::exit_begun_tests::await_exit_without_reaping;
use crate::identity::{ticks_id, FakeKernel, HostKernel, Key, ProcessId};
use crate::test_child::over_fake::whole_listing;
use crate::test_child::{await_member_ready, release_unsignalled, stat_of_a_new_owner, StdChild};
use crate::Recursive;

use super::treewalk_view_tests::{live_member_with_descendant, release_with_a_signalled_root};
use super::{with_earlier, Left, Sighting, WalkToken, Walker};

/// A kernel in which `root` and `descendant` are told by their `/proc` start time.
fn kernel_of(root: ProcessId, descendant: ProcessId) -> FakeKernel<'static> {
    FakeKernel::over(&HostKernel)
        .live_without_pidfs(root.pid(), pidfd_of(root.pid()))
        .live_without_pidfs(descendant.pid(), pidfd_of(descendant.pid()))
}

/// One kill of the tree of `root` through `kernel`, with `descendant` held first if `held`: its answer, and
/// the pidfds the call opened.
fn kill_once(
    kernel: FakeKernel<'static>,
    root: ProcessId,
    descendant: ProcessId,
    held: bool,
) -> (Result<(), Error>, usize) {
    let kernel = Arc::new(kernel);
    let tree = Tree::contained(Mechanism::Walk(Walker::over(root, Arc::clone(&kernel))));
    if held {
        tree.hold_walked(Sighting::Listing(whole_listing(vec![descendant])), None);
    }
    let call = Call {
        walk: None,
        walk_follows: &|| false,
    };
    let answer = tree.kill(None, call, KillTree::SendOnly).answer;
    (answer, kernel.pidfds_opened())
}

/// A held member that the call's walk lists, and whose kill finds it gone, is opened as often as one that is
/// not held.
///
/// Mutant: a member found gone is left out of what the walk handled.
#[skuld::test]
fn a_held_member_the_walks_kill_finds_gone_is_not_opened_again() {
    let opened = [false, true].map(|held| {
        let (child, root, descendant) = live_member_with_descendant();
        let (root, descendant) = (ticks_id(root.pid()), ticks_id(descendant.pid()));
        // The walk reads the descendant, and its kill finds the pid another process's.
        let kernel = kernel_of(root, descendant).on_read_after(
            &format!("{}/stat", descendant.pid()),
            2,
            Ok(&stat_of_a_new_owner(descendant.pid())),
        );

        let (answer, opened) = kill_once(kernel, root, descendant, held);

        answer.expect("the root was killed, and the descendant is gone");
        release_with_a_signalled_root("kill", child, libc::SIGKILL);
        opened
    });

    assert_eq!(opened[1], opened[0], "the opens of a held member and of one not held");
}

/// A held member that refuses the walk's kill is tried as often as one that is not held, and is one member of
/// the answer.
///
/// Mutant: a member that refused is left out of what the walk handled.
#[skuld::test]
fn a_held_member_that_refuses_the_walks_kill_is_not_tried_again() {
    let opened = [false, true].map(|held| {
        let (child, root, descendant) = live_member_with_descendant();
        let (root, descendant) = (ticks_id(root.pid()), ticks_id(descendant.pid()));
        let refusing = crate::signal::seams::refuse_kills();

        let (answer, opened) = kill_once(kernel_of(root, descendant), root, descendant, held);

        drop(refusing);
        let Err(Error::MembersLeft { members, .. }) = answer else {
            panic!("every kill was refused: {answer:?}");
        };
        let named = members
            .iter()
            .filter(|member| matches!(&***member, Error::MemberNotKilled { pid, .. } if *pid == descendant.pid()))
            .count();
        assert_eq!(named, 1, "held: {held}: {members:?}");
        release_unsignalled(child);
        opened
    });

    assert_eq!(opened[1], opened[0], "the opens of a held member and of one not held");
}

/// Two held members under one reused pid, both refused by a kill, are held each by its own identity. What runs
/// below them could not be listed either, which adds no entry: the next kill lists again.
///
/// Mutants: a refused held member is left with no identity; it is left with the first identity under its pid; a
/// member left gets a second entry for what is below it.
#[skuld::test]
fn members_left_under_a_reused_pid_are_held_each_by_its_own_identity() {
    let members = [1, 2].map(|start| ProcessId::from_parts_for_test(7, Key::for_test(start)));
    let refusing = FakeKernel::new()
        .open_proc_fails(rustix::io::Errno::MFILE)
        .on_pidfd_open(7, Err(rustix::io::Errno::MFILE));

    let left = with_earlier(&refusing, members.map(Left::Resolved).into(), Ok(()))
        .0
        .expect_err("neither member could be opened");

    let left_by: Vec<_> = left.members.iter().map(|member| member.id).collect();
    assert_eq!(left_by, members.map(Some));
}

/// A member read later under the pid of a process a walk could not read does not stand in for it: once the
/// member is gone the tree is still not vouched for.
///
/// Mutant: the end of the member with the pid of the process never read vouches for the tree.
#[skuld::test]
fn a_process_never_read_and_a_member_read_under_its_pid_are_two() {
    let (child, root, descendant) = live_member_with_descendant();
    let (root, descendant) = (ticks_id(root.pid()), ticks_id(descendant.pid()));
    let pid = descendant.pid();
    // The walk of each kill reads the member's `stat` once. Each of the last two, which hold the member, reads it
    // twice more to look below it: in a second table, and to prove the member. The first two kills cannot open it;
    // to the third it is gone.
    let kernel = FakeKernel::over(&HostKernel)
        .live_without_pidfs(root.pid(), pidfd_of(root.pid()))
        .on_pidfd_open(pid, Err(rustix::io::Errno::MFILE))
        .on_pidfd_open_after_reads(pid, &format!("{pid}/stat"), 5, Err(rustix::io::Errno::SRCH));
    let tree = Tree::contained(Mechanism::Walk(Walker::over(root, kernel)));
    let kill = || {
        let call = Call {
            walk: None,
            walk_follows: &|| false,
        };
        tree.kill(None, call, KillTree::SendOnly)
            .answer
            .expect_err("no kill vouches for the tree")
    };
    let left_under_the_pid = |error: &Error| {
        error
            .left_members()
            .into_iter()
            .filter(|member| matches!(member, Error::MemberNotKilled { pid: left, .. } if *left == pid))
            .count()
    };

    assert_eq!(left_under_the_pid(&kill()), 1, "the walk could not read it");
    // The kernel reparents a process's children before a wait sees its exit: no later walk finds the member.
    await_exit_without_reaping(root.pid());
    tree.hold_walked(Sighting::Listing(whole_listing(vec![descendant])), None);
    assert_eq!(left_under_the_pid(&kill()), 1, "the member is tried by its identity");
    let after_exit = kill();

    assert!(
        matches!(&after_exit, Error::Unassessable { detail, .. } if detail.contains("met a process that it could not read")),
        "{after_exit:?}"
    );
    release_with_a_signalled_root("kill", child, libc::SIGKILL);
}

// Below a held member =====

/// A live shell with two `cat` children, all on one stdin that the shell's guard holds: the shell's identity
/// and theirs.
fn member_with_two_children() -> (StdChild, ProcessId, [ProcessId; 2]) {
    let mut cmd = std::process::Command::new("/bin/sh");
    cmd.arg("-c")
        .arg("exec 3<&0; cat <&3 3<&- & cat <&3 3<&- & echo $$; wait")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped());
    let mut child = StdChild::spawn(&mut cmd);
    await_member_ready(&mut child);
    let member = ProcessId::of(child.id()).found().expect("the live member resolves");
    let children = member.children(Recursive::No).expect("the member's children");
    let children = children.try_into().expect("the member has two children");
    (child, member, children)
}

/// The kill of a held member and of one of its two children kills the other child too, and names each of the
/// three once, for the call's wait. This process adopts the orphans and does not reap them, so a second kill of
/// one would find it.
///
/// Mutants: what was found is not waited for; a held process found again is killed twice.
#[skuld::test]
fn what_runs_below_a_held_member_is_killed_and_waited_for_once() {
    let Some(_done) = crate::test_own_process::own_process(
        crate::test_own_process::test_path!(what_runs_below_a_held_member_is_killed_and_waited_for_once),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    // SAFETY: `prctl` of this process, which runs this test alone.
    assert_eq!(unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1) }, 0);
    let (_child, member, [held, found]) = member_with_two_children();

    let (answer, killed) = with_earlier(&HostKernel, [member, held].map(Left::Termed).into(), Ok(()));

    answer.expect("all three are killed");
    assert_eq!(killed, [member, held, found]);
}

/// A process found below a held member whose own kill is refused is left by name and held by its identity, so
/// the next kill, which can open it, kills it though its parent is gone.
///
/// Mutant: a found process that is left is not held.
#[skuld::test]
fn a_process_found_below_a_held_member_that_refuses_its_kill_is_held_for_the_next() {
    let (mut child, member, found) = live_member_with_descendant();
    let (member, found) = (ticks_id(member.pid()), ticks_id(found.pid()));
    // The table and the walk read the found process's `stat`; its kill cannot.
    let refusing = kernel_of(member, found).on_read_after(&format!("{}/stat", found.pid()), 2, Err(libc::EACCES));
    let refusing = Walker::over(ProcessId::current(), refusing);
    let opening = Walker::over(ProcessId::current(), kernel_of(member, found));

    let KillLeftOutcome { result, left, killed } = refusing.kill_left(Ok(()), vec![Left::Termed(member)]);

    let unkilled = result.expect_err("the found process is left");
    let [left_one] = &unkilled.members[..] else {
        panic!("one process is left: {unkilled:?}");
    };
    assert!(
        matches!(&left_one.error, Error::MemberNotKilled { pid, .. } if *pid == found.pid()),
        "{unkilled:?}"
    );
    assert!(!unkilled.process_unread, "it was read, and is held: {unkilled:?}");
    assert_eq!(killed, [member]);

    let again = opening.kill_left(Ok(()), left);

    again.result.expect("the found process can be opened now");
    assert_eq!(again.killed, [found]);
    child.wait().expect("reap the member");
}

/// A held member is killed whether or not what runs below it can be looked for, and where it cannot the call is
/// an error with the OS cause, and the tree is not vouched for again: over a gone root although the call's own
/// list stands, and over a walk that killed all it found and could not read the root's exit flag.
///
/// Mutants: a failed listing counts as an empty one; a process below that could not be read is dropped; the tree
/// is not recorded as having met one.
#[skuld::test]
fn a_held_member_whose_descendants_cannot_be_looked_for_is_killed_and_the_tree_is_not_vouched_for() {
    type Unlistable = fn(FakeKernel<'static>, ProcessId) -> FakeKernel<'static>;
    type Walked = fn(u32, WalkToken) -> TreeKillOutcome;
    let no_table: Unlistable = |kernel, _| kernel.on_pids(Err(libc::EIO));
    let unreadable: Unlistable =
        |kernel, descendant| kernel.on_pidfd_open(descendant.pid(), Err(rustix::io::Errno::MFILE));
    let gone_root: Walked = |root, call| TreeKillOutcome::NoRoot(root, Some(call));
    let exit_unread: Walked = |_, _| {
        TreeKillOutcome::ExitUnread(Error::Unassessable {
            detail: "the exit flag could not be read".into(),
            source: None,
        })
    };
    let rows = [
        ("no process table", no_table, gone_root, libc::EIO),
        ("an unreadable process", unreadable, gone_root, libc::EMFILE),
        (
            "no process table, an unread exit flag",
            no_table,
            exit_unread,
            libc::EIO,
        ),
    ];
    for (row, unlistable, walked, errno) in rows {
        let (child, member, descendant) = live_member_with_descendant();
        let root = ProcessId::current();
        let kernel = unlistable(FakeKernel::over(&HostKernel), descendant);
        let mechanism = Mechanism::Walk(Walker::over(root, kernel));
        let killed = TreeKilled::default();
        let call = WalkToken::new();
        killed.hold(whole_listing(vec![member]), Some(&call));

        let settled = killed.settle(Some(&mechanism), walked(root.pid(), call));

        let error = settled.answer.expect_err(row);
        assert_eq!(crate::error::first_os_code(&error), Some(errno), "{row}: {error:?}");
        assert_eq!(settled.killed_again, [member], "{row}");
        assert_eq!(
            killed.status(),
            TreeStatus::Unvouched(UnvouchedKind::ProcessUnread),
            "{row}"
        );
        release_with_a_signalled_root(row, child, libc::SIGKILL);
    }
}

/// Two members are held, and each process of their tree is read by up to two walks, one from each. Of a process that
/// one walk could not read, only a held member under its pid can say that it was that member: its identity is older
/// than the table, and a walk that read it, or the refusal of its kill, proves that it has the pid still. A held
/// member that is gone, or that nothing could read, proves nothing, nor does a process first read by the other walk,
/// whether it is killed or refuses: it may have got the pid since the table.
///
/// Mutants: a process stays unread though the held member under its pid was read, or refused its kill; a member's own
/// failed walk counts though the other walk read it; any held member answers for its pid, or one that could not be
/// opened does; any process that a walk read does, or any that refused its kill.
#[skuld::test]
fn a_process_a_walk_could_not_read_is_unread_unless_it_was_the_held_member_under_its_pid() {
    /// The three processes of the tree, each the parent of the next.
    type Tree = [ProcessId; 3];
    struct Row {
        name: &'static str,
        held: fn(Tree) -> [ProcessId; 2],
        kernel: fn(FakeKernel<'static>, ProcessId) -> FakeKernel<'static>,
        kills_refused: bool,
        killed: fn(Tree) -> Vec<ProcessId>,
        /// The identity each entry of the error is held by.
        left: fn(Tree) -> Vec<Option<ProcessId>>,
        process_unread: bool,
    }
    /// The first walk to meet `id` below its root cannot open it. The walk from `id` opens nothing: it reads its
    /// `stat`.
    fn unopened_once(kernel: FakeKernel<'static>, id: ProcessId) -> FakeKernel<'static> {
        kernel.refuse_next_pidfd_open(id.pid(), rustix::io::Errno::MFILE);
        kernel
    }
    /// The table reads `id`'s `stat`. No later read of it can.
    fn unread_after_the_table(kernel: FakeKernel<'static>, id: ProcessId) -> FakeKernel<'static> {
        kernel.on_read_after(&format!("{}/stat", id.pid()), 1, Err(libc::EACCES))
    }
    /// The one read of `id`'s `stat` after the table's fails: with `id` held first, that of the walk from it.
    fn unread_once_after_the_table(kernel: FakeKernel<'static>, id: ProcessId) -> FakeKernel<'static> {
        let stat = std::fs::read(format!("/proc/{}/stat", id.pid())).expect("the live member's stat");
        unread_after_the_table(kernel, id).on_read_after(&format!("{}/stat", id.pid()), 2, Ok(&stat))
    }
    /// The process that gets the pid of `id` once the table has listed `id`.
    fn later_owner(id: ProcessId) -> ProcessId {
        ProcessId::from_parts_for_test(id.pid(), Key::for_test(id.key().ticks() + 1))
    }
    let rows = [
        Row {
            name: "a held member that the walk from it read",
            held: |[_, middle, lowest]| [middle, lowest],
            kernel: unopened_once,
            kills_refused: false,
            killed: |[_, middle, lowest]| vec![middle, lowest],
            left: |_| vec![],
            process_unread: false,
        },
        Row {
            name: "a process that the other walk found",
            held: |[root, middle, _]| [root, middle],
            kernel: unopened_once,
            kills_refused: false,
            killed: |tree| tree.to_vec(),
            left: |_| vec![None],
            process_unread: true,
        },
        Row {
            name: "a process that the other walk found, and that refused its kill",
            held: |[root, middle, _]| [root, middle],
            kernel: unopened_once,
            kills_refused: true,
            killed: |_| vec![],
            left: |tree| tree.map(Some).into_iter().chain([None]).collect(),
            process_unread: true,
        },
        Row {
            name: "a process whose pid another had by the time of the other walk",
            held: |[root, middle, _]| [root, middle],
            kernel: |kernel, lowest| {
                let later = stat_of_a_new_owner(lowest.pid());
                unopened_once(kernel, lowest).on_read_after(&format!("{}/stat", lowest.pid()), 1, Ok(&later))
            },
            kills_refused: false,
            killed: |[root, middle, lowest]| vec![root, middle, later_owner(lowest)],
            left: |_| vec![None],
            process_unread: true,
        },
        Row {
            name: "a held member that the walk from it could not read, and the other did",
            held: |[_, middle, lowest]| [lowest, middle],
            kernel: unread_once_after_the_table,
            kills_refused: false,
            killed: |[_, middle, lowest]| vec![lowest, middle],
            left: |_| vec![],
            process_unread: false,
        },
        Row {
            name: "a held member that neither walk read, and that refused its kill",
            held: |[_, middle, lowest]| [lowest, middle],
            kernel: |kernel, lowest| unopened_once(unread_once_after_the_table(kernel, lowest), lowest),
            kills_refused: true,
            killed: |_| vec![],
            left: |[_, middle, lowest]| vec![Some(lowest), Some(middle)],
            process_unread: false,
        },
        Row {
            name: "a held member that nothing could read",
            held: |[_, middle, lowest]| [lowest, middle],
            kernel: unread_after_the_table,
            kills_refused: false,
            killed: |[_, middle, _]| vec![middle],
            left: |[_, _, lowest]| vec![Some(lowest), None],
            process_unread: true,
        },
        Row {
            name: "a process under the pid of a held member that is gone",
            held: |[_, middle, lowest]| [middle, ProcessId::from_parts_for_test(lowest.pid(), Key::for_test(1))],
            kernel: unopened_once,
            kills_refused: false,
            killed: |[_, middle, _]| vec![middle],
            left: |_| vec![None],
            process_unread: true,
        },
    ];
    for row in rows {
        let name = row.name;
        let mut tree = crate::test_child::foreign::tree_of(crate::test_child::TERM_IGNORING_TREE_ARGV);
        let [middle, lowest] = tree.members[..] else {
            panic!("{name}: the root has a child and a grandchild: {:?}", tree.members);
        };
        let members = [tree.process.id(), middle, lowest].map(|member| ticks_id(member.pid()));
        let kernel = members.iter().fold(FakeKernel::over(&HostKernel), |kernel, member| {
            kernel.live_without_pidfs(member.pid(), pidfd_of(member.pid()))
        });
        let kernel = (row.kernel)(kernel, members[2]);
        let refusing = row.kills_refused.then(crate::signal::seams::refuse_kills);

        let (answer, killed) = with_earlier(&kernel, (row.held)(members).map(Left::Termed).into(), Ok(()));

        drop(refusing);
        assert_eq!(killed, (row.killed)(members), "{name}: {answer:?}");
        let left = answer.as_ref().err().map_or(&[][..], |unkilled| &unkilled.members);
        let held_by: Vec<_> = left.iter().map(|member| member.id).collect();
        assert_eq!(held_by, (row.left)(members), "{name}: {answer:?}");
        let process_unread = answer.is_err_and(|unkilled| unkilled.process_unread);
        assert_eq!(process_unread, row.process_unread, "{name}");
        // Its wait closes the stdin first, which ends what was not killed.
        tree.child.wait().expect("reap the root");
    }
}
