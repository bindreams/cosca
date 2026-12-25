//! Linux: a spawn whose program already runs, and has a member, when the spawn finds that it could not read the
//! child's placement report. The attach fails, and the spawn ends the running tree.

use std::cell::{Cell, RefCell};
use std::io::BufRead as _;
use std::os::fd::OwnedFd;
use std::rc::Rc;

use crate::child::spawn::failure::expect_may_have_started_with;
use crate::child::spawn::fault::{set_at, SpawnPoint};
use crate::child::spawn::identity_group_tests::left_running_note;
use crate::containment::cgroup::test_support::pidfd_of;
use crate::error::{ChildFate, Failures};
use crate::send_log::{assert_group_signalled_first_through_the_pidfd, Capture, GroupStep};
use crate::test_child::member::{Member, RELEASE_FD};
use crate::test_child::Console;
use crate::test_groups::{cgroup, pidfd_group_signal, Group};
use crate::ContainMode;

/// [`ROOT_WITH_A_MEMBER`](crate::test_child::member::ROOT_WITH_A_MEMBER), saying its member's pid in place of
/// `started`.
const ROOT_NAMING_ITS_MEMBER: [&str; 3] = [
    "sh",
    "-c",
    "exec 3<&0; (cat <&3 3<&- 4<&- >/dev/null && echo survived >&2) & echo $!; exec cat <&4 3<&- 4<&- >/dev/null 2>/dev/null",
];

/// Spawns a `mode` root whose placement report is unread and holds the spawn before its attach until the root has
/// named its member. Asserts that the spawn fails with its root reaped, its leaf removed and the member ended.
/// Returns the group steps the spawn made, what failed in its teardown, and whether the error says that members
/// of the root's process group may be left running.
fn fail_a_running_tree(
    mode: ContainMode,
    spawn: fn(&mut crate::Command) -> Result<crate::Child, crate::error::Error>,
) -> (Vec<GroupStep>, Option<Failures>, bool) {
    let (stdio, named, member) = Member::pipes();
    // A teardown that missed the root fails an assertion below, not its wait.
    let release = member.release_root_when_a_teardown_waits();
    let running: Rc<RefCell<Option<(OwnedFd, std::path::PathBuf)>>> = Rc::default();
    let pid = Rc::new(Cell::new(0));
    let hold = set_at(SpawnPoint::BeforeAttach, {
        let (running, root) = (Rc::clone(&running), Rc::clone(&pid));
        move || {
            root.set(crate::child::spawn::fault::spawn_pid());
            let mut pid = String::new();
            std::io::BufReader::new(named)
                .read_line(&mut pid)
                .expect("read the member's pid");
            let pid = pid.trim().parse().expect("the member's pid");
            let leaf = crate::test_groups::cgroup_leaf::cgroup_of(pid);
            *running.borrow_mut() = Some((pidfd_of(pid), leaf));
        }
    });
    crate::containment::cgroup::fault::set_force_unread_report(libc::EIO);
    let capture = Capture::start();
    let spawned = {
        let mut cmd = crate::test_child::command(Console::Hidden);
        cmd.args(ROOT_NAMING_ITS_MEMBER);
        cmd.contain_with(mode);
        cmd.stdin(stdio.stdin).expect("set stdin");
        cmd.stdout(stdio.stdout).expect("set stdout");
        cmd.stderr(stdio.stderr).expect("set stderr");
        cmd.fd(RELEASE_FD, stdio.release).expect("set the release fd");
        spawn(&mut cmd)
    };
    let steps = capture.group_steps();
    hold.assert_fired();
    drop((hold, release));

    let error = spawned.expect_err("an unread placement fails the attach");
    let cleanup = error.failures().cloned();
    let left_running = matches!(&error, crate::error::Error::MayHaveStarted { detail: Some(detail), .. }
        if detail.contains(&left_running_note(pid.get())));
    let (_, fate) = expect_may_have_started_with(error);
    assert_eq!(fate, ChildFate::Reaped, "the root is killed and reaped");
    let (member_pidfd, leaf) = running.take().expect("the member ran before the attach");
    // First: a leaf that is gone holds no live member, so the wait for the member's exit below ends.
    assert!(!leaf.exists(), "the leaf {} is removed", leaf.display());
    let mut exit = [rustix::event::PollFd::new(&member_pidfd, rustix::event::PollFlags::IN)];
    crate::wait::poll_ready(&mut exit).expect("wait for the member's exit");
    member.assert_killed();
    (steps, cleanup, left_running)
}

/// Mutants: the leaf is not killed through; the process group is killed beside it.
#[skuld::test]
fn cgroup_a_strongest_spawn_of_unread_placement_ends_its_running_tree_through_the_leaf_alone(
    #[fixture(cgroup)] _cgroup: &Group,
) {
    let (steps, cleanup, left_running) = fail_a_running_tree(ContainMode::Strongest, crate::Command::spawn);
    assert_eq!(steps, [], "the process group is sent nothing");
    assert!(!left_running, "the leaf holds all the root started");
    assert!(cleanup.is_none(), "nothing failed: {cleanup:?}");
}

/// Mutants: the leaf is not killed through; the process group is not killed; the error says members may be left
/// running although the group was killed.
#[skuld::test]
fn cgroup_a_best_effort_spawn_of_unread_placement_ends_its_running_tree_and_its_group(
    #[fixture(cgroup)] _cgroup: &Group,
    #[fixture(pidfd_group_signal)] _group: &Group,
) {
    let (steps, cleanup, left_running) = fail_a_running_tree(ContainMode::BestEffort, crate::Command::spawn);
    assert!(!left_running, "the group was killed");
    assert_group_signalled_first_through_the_pidfd(&steps, libc::SIGKILL);
    assert!(cleanup.is_none(), "nothing failed: {cleanup:?}");
}

/// Below 6.9 nothing is sent to the group, which the error says (its `detail` that members may be left running, its
/// `cleanup` why), and the leaf's kill still ends the tree that is in it.
///
/// Mutants: the leaf is not killed through; the unkilled group is not in the `cleanup`, or not in the `detail`.
#[skuld::test]
fn cgroup_a_best_effort_spawn_of_unread_placement_below_6_9_ends_its_running_tree_through_the_leaf(
    #[fixture(cgroup)] _cgroup: &Group,
) {
    let (steps, cleanup, left_running) =
        fail_a_running_tree(ContainMode::BestEffort, crate::test_child::spawn_without_group_signal);
    assert_eq!(steps, [], "nothing was sent to the group");
    assert!(left_running, "the error says members of the group may be left running");
    let cleanup = cleanup.expect("the unkilled group is the teardown's failure");
    assert_eq!(cleanup.iter().len(), 1, "{cleanup:?}");
    let said = crate::error::said(&**cleanup.first());
    assert!(said.contains("PIDFD_SIGNAL_PROCESS_GROUP"), "{cleanup:?}");
}
