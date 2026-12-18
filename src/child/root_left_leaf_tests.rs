//! A cgroup root that another process moved out of its leaf before the call: the leaf drains with the
//! root still running, and `graceful_shutdown_tree` answers that the kill's listing did not find the
//! root, which runs on with the handle, instead of reaping it.

use std::os::unix::process::ExitStatusExt as _;

use crate::child::front_cgroup_tests::{in_cgroup, move_out_of_its_leaf};
use crate::child::front_kill_tests::cat;
use crate::test_groups::{cgroup, Group};

/// A `cat` contained in a cgroup leaf, held on its stdin, moved out of the leaf into this process's own
/// cgroup, and what keeps it running.
fn spawn_moved_root() -> (crate::Child, crate::PipeWriter) {
    let (stdin, writer) = crate::test_child::held_writer_stdin();
    let mut cmd = in_cgroup(cat());
    cmd.stdin(stdin).expect("set stdin");
    let child = cmd.spawn().expect("spawn the root");
    assert_eq!(child.containment(), crate::Containment::CgroupV2);
    move_out_of_its_leaf(child.pid());
    (child, writer)
}

/// `graceful_shutdown_tree` over a leaf that drained because its root was moved out answers at once
/// that the kill's listing did not find the root, which runs on with the handle; with a timeout too,
/// instead of waiting it out. The timed call runs first: a call that reaps the root answers `TimedOut`
/// there, by assertion, before the untimed call, which would wait for ever.
///
/// Mutant: a drained tree's root is reaped whether or not the drain showed it in the leaf.
#[skuld::test]
fn graceful_shutdown_tree_answers_at_once_for_a_root_moved_out_of_its_drained_leaf(#[fixture(cgroup)] _group: &Group) {
    type Call = fn(&crate::Child) -> Result<std::process::ExitStatus, crate::error::Error>;
    let calls: [(&str, Call); 2] = [
        ("graceful_shutdown_tree_timeout", |child| {
            child.graceful_shutdown_tree_timeout(std::time::Duration::ZERO, std::time::Duration::from_secs(30))
        }),
        ("graceful_shutdown_tree", |child| {
            child.graceful_shutdown_tree(std::time::Duration::ZERO)
        }),
    ];
    for (name, call) in calls {
        let (child, writer) = spawn_moved_root();

        let error = call(&child).expect_err(name);

        assert!(
            matches!(&error, crate::error::Error::Containment { detail, .. }
                if detail.contains("the kill's listing did not find the root in the tree; its status is on the handle")),
            "{name}: {error:?}"
        );
        let exited = child
            .proc
            .exited_by(crate::wait::deadline_from(std::time::Duration::ZERO))
            .expect("look at the root");
        assert!(!exited, "{name}: the moved root was not killed");
        // SAFETY: the root is this handle's unreaped child, so its pid names it.
        assert_eq!(
            unsafe { libc::kill(child.pid() as i32, libc::SIGKILL) },
            0,
            "kill the root"
        );
        let status = child.wait().expect("reap the root");
        assert_eq!(status.signal(), Some(libc::SIGKILL), "{name}: {status:?}");
        drop(writer);
    }
}
