//! An elevation front that leaves its cgroup leaf between the rule's read of its place and the `cgroup.kill` write, and
//! whose place cannot be read after it: no kill is shown to have reached it, for the call's answer, the record of its
//! exit and every wait alike. The kernel has no `PIDFD_GET_INFO`, so `/proc` places the front.

use std::sync::Arc;
use std::time::Duration;

use crate::child::front_cgroup_tests::{in_cgroup, move_out_of_its_leaf, read_running_at_every_read, SUDO};
use crate::child::front_kill_tests::{
    assert_ends_unsignalled, assert_reaped_unsignalled, assert_refused_by, cat, spawn_as, spawn_as_over,
};
use crate::identity::{FakeKernel, HostKernel, Support};
use crate::test_groups::{cgroup, Group};

/// A `sudo` front in a cgroup, its stdin, and the hook that, right before the leaf's kill, moves it out and makes every
/// later read of its `/proc/<pid>/cgroup` fail with `errno`.
fn front_leaving_unread(errno: i32) -> (crate::Child, crate::PipeWriter, crate::oneshot_hook::Armed) {
    let kernel = Arc::new(FakeKernel::over(&HostKernel).on_pidfd_info(Support::Absent));
    let (child, stdin) = spawn_as_over(in_cgroup(cat()), SUDO, Arc::clone(&kernel));
    assert_eq!(child.containment(), crate::Containment::CgroupV2);
    let pid = child.pid();
    let leaving = crate::containment::cgroup::fault::set_before_kill_write(move || {
        move_out_of_its_leaf(pid);
        kernel.state_read(&format!("{pid}/cgroup"), Err(errno));
    });
    (child, stdin, leaving)
}

const NOT_SHOWN: &str = "nothing shows the cgroup kill reached it";

/// The refusal of a front that left its leaf and that `/proc` hides leaves no record that its exit is certain.
///
/// Mutant: the leaf places a live front, and counts a hidden one inside.
#[skuld::test]
fn cgroup_a_hidden_front_that_left_before_its_kill_has_no_certain_exit(#[fixture(cgroup)] _group: &Group) {
    let (child, stdin, _leaving) = front_leaving_unread(libc::ENOENT);

    assert_refused_by(child.send_kill_tree(), NOT_SHOWN);

    assert!(
        !child.proc.exit().is_certain(),
        "no kill is shown to have reached the front"
    );
    assert_ends_unsignalled(&child, stdin);
}

/// A timed tree kill does not wait for such a front, so its answer is the refusal and no `TimedOut`.
///
/// Mutant: the leaf places a live front, and counts a hidden one inside.
#[skuld::test]
fn cgroup_a_timed_tree_kill_does_not_wait_for_a_hidden_front_that_left_before_it(#[fixture(cgroup)] _group: &Group) {
    let (child, stdin, _leaving) = front_leaving_unread(libc::ENOENT);

    assert_refused_by(child.kill_tree_timeout(Duration::ZERO), NOT_SHOWN);

    assert_ends_unsignalled(&child, stdin);
}

/// A front whose place fails to read after its leaf's kill is reported once: the call's error holds the read's `EIO`, and
/// nothing is logged at `warn`.
///
/// Mutant: the leaf places a live front, so its wait reports the failed read too.
#[skuld::test]
fn cgroup_a_front_whose_place_fails_after_the_kill_is_reported_once(#[fixture(cgroup)] _group: &Group) {
    crate::log_capture::install();
    let (child, stdin, _leaving) = front_leaving_unread(libc::EIO);
    let mark = crate::log_capture::mark();

    let answer = child.kill_tree();

    let warns = crate::log_capture::warns_on_any_thread_since(mark);
    let read = answer
        .as_ref()
        .err()
        .and_then(|error| crate::error::first_os_code(error));
    assert_refused_by(answer, NOT_SHOWN);
    assert_eq!(read, Some(libc::EIO), "the refusal holds the read's error");
    assert!(warns.is_empty(), "{warns:?}");
    assert_ends_unsignalled(&child, stdin);
}

/// The drop of a front that left its leaf and that `/proc` hides does not wait for it. Its stdin is closed only by a
/// wait's hook, so a drop that waits ends it and reaps it, which the test sees, rather than hanging.
///
/// Mutant: the drop reaps a front its kill is not shown to have reached.
#[skuld::test]
fn cgroup_drop_of_a_hidden_front_that_left_before_its_kill_does_not_wait(#[fixture(cgroup)] _group: &Group) {
    let (child, stdin, _leaving) = front_leaving_unread(libc::ENOENT);
    let pid = child.pid();
    let stdin = std::rc::Rc::new(std::cell::Cell::new(Some(stdin)));
    let _released = crate::graceful_hooks::at(crate::graceful_hooks::HookPoint::BetweenKillAndWait, {
        let stdin = std::rc::Rc::clone(&stdin);
        move || drop(stdin.take())
    });

    drop(child);

    drop(stdin.take().expect("the drop must not wait for the front"));
    assert_reaped_unsignalled(pid);
}

/// A second `kill` of a front that is still in its leaf is `Ok`: its tree is sent nothing, and the front's place says that
/// the first kill reached it. The front reads running at every read, so its exit answers neither call.
///
/// Mutant: a kill of a tree that is killed already is no success.
#[skuld::test]
fn cgroup_a_second_kill_of_a_front_still_in_its_leaf_is_ok(#[fixture(cgroup)] _group: &Group) {
    let (mut child, _stdin) = spawn_as(in_cgroup(cat()), SUDO);
    read_running_at_every_read(&mut child);

    child.kill().expect("the cgroup's kill reaches the front");
    child.kill().expect("the front is in the leaf that was killed");
}
