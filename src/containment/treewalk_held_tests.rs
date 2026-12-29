//! The held members of a tree: the settlement of a kill does not try again the ones its own walk handled,
//! whatever the walk's kill of each came to, and each one it leaves is held by its own identity, whatever
//! its pid. Linux only: a [`FakeKernel`] counts the kernel's opens and refuses them.

use std::sync::Arc;

use crate::child::front_cgroup_tests::pidfd_of;
use crate::containment::{Call, KillTree, Mechanism, Tree};
use crate::error::Error;
use crate::identity::exit_begun_tests::await_exit_without_reaping;
use crate::identity::{ticks_id, FakeKernel, HostKernel, Key, ProcessId};
use crate::test_child::over_fake::whole_listing;
use crate::test_child::{release_unsignalled, stat_of_a_new_owner};

use super::treewalk_view_tests::{live_member_with_descendant, release_with_a_signalled_root};
use super::{with_earlier, Left, Sighting, Walker};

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

/// Two held members under one reused pid, both refused by a kill, are held each by its own identity.
///
/// Mutants: a refused held member is left with no identity; it is left with the first identity under its pid.
#[skuld::test]
fn members_left_under_a_reused_pid_are_held_each_by_its_own_identity() {
    let members = [1, 2].map(|start| ProcessId::from_parts_for_test(7, Key::for_test(start)));
    let refusing = FakeKernel::new().on_pidfd_open(7, Err(rustix::io::Errno::MFILE));

    let left = with_earlier(&refusing, members.map(Left::Resolved).into(), Ok(()))
        .0
        .expect_err("neither member could be opened");

    let left_by: Vec<_> = left
        .members
        .iter()
        .map(|member| match member {
            super::MemberLeft::Refused { id, .. } => Some(*id),
            _ => None,
        })
        .collect();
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
    // Each kill's snapshot reads the member's `stat` once. The first two kills cannot open it; to the third it
    // is gone.
    let kernel = FakeKernel::over(&HostKernel)
        .live_without_pidfs(root.pid(), pidfd_of(root.pid()))
        .on_pidfd_open(pid, Err(rustix::io::Errno::MFILE))
        .on_pidfd_open_after_reads(pid, &format!("{pid}/stat"), 3, Err(rustix::io::Errno::SRCH));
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
