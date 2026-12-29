//! A cgroup root that another process moved out of its leaf before the call: the leaf drains with the
//! root still running, and `graceful_shutdown_tree` answers that the kill did not find the
//! root, which runs on with the handle, instead of reaping it; `wait_tree_timeout` reads where the root is
//! on each call.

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
/// that the kill did not find the root, which runs on with the handle; with a timeout too,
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
                if detail.contains("the kill did not find the root in the tree; its status is on the handle")),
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

/// `wait_tree_timeout` over a leaf that drained because its root was moved out reads where the root is
/// on each call, through the root's kernel, whose rows state its `/proc/<pid>/cgroup` (no
/// `PIDFD_GET_INFO`, so `/proc` places it). Each call's deadline is now.
///
/// Mutants: a failed read is recorded as shown, or taken as not shown; a hidden root is outside, or an
/// error.
#[skuld::test]
fn cgroup_wait_tree_timeout_reads_a_moved_roots_place_on_each_call(#[fixture(cgroup)] _group: &Group) {
    use std::sync::Arc;

    use crate::containment::TreeDrain;
    use crate::identity::{FakeKernel, HostKernel, Support};

    let kernel = Arc::new(FakeKernel::over(&HostKernel).on_pidfd_info(Support::Absent));
    let (stdin, writer) = crate::test_child::held_writer_stdin();
    let mut cmd = in_cgroup(cat());
    cmd.stdin(stdin).expect("set stdin");
    let child = crate::child::spawn::spawn_with(&mut cmd, Arc::clone(&kernel))
        .map_err(crate::error::Error::from)
        .expect("spawn the root");
    assert_eq!(child.containment(), crate::Containment::CgroupV2);
    move_out_of_its_leaf(child.pid());

    let unreadable = kernel.state_every_pid_read("cgroup", Err(libc::EIO));
    let failed = child.wait_tree_timeout(std::time::Duration::ZERO);
    drop(unreadable);
    let recorded_after_failure = child.proc.exit().is_certain();
    let again = child.wait_tree_timeout(std::time::Duration::ZERO);
    let hidden = kernel.state_every_pid_read("cgroup", Err(libc::ENOENT));
    let waited = child.wait_tree_timeout(std::time::Duration::ZERO);
    drop(hidden);
    let recorded_hidden = child.proc.exit().is_certain();
    // SAFETY: the root is this handle's unreaped child, so its pid names it.
    assert_eq!(
        unsafe { libc::kill(child.pid() as i32, libc::SIGKILL) },
        0,
        "kill the root"
    );
    child.wait().expect("reap the root");
    drop(writer);

    let failed = failed.expect_err("an unreadable place is the call's error");
    assert!(
        matches!(failed, crate::error::Error::Io(_)),
        "the read's error: {failed:?}"
    );
    assert_eq!(crate::error::first_os_code(&failed), Some(libc::EIO), "{failed:?}");
    assert!(!recorded_after_failure, "a failed read records nothing");
    assert_eq!(
        again.expect("the next call reads the place again"),
        TreeDrain::AllMembersExited,
        "a root outside its leaf is not waited for"
    );
    assert_eq!(
        waited.expect("a hidden root is counted inside"),
        TreeDrain::MembersRemain,
        "the hidden root's exit is waited for"
    );
    assert!(recorded_hidden, "the drain showed the hidden root");
}

/// A root the tree already records ended is not placed again: a later `wait_tree_timeout` or
/// `graceful_shutdown_tree_timeout` whose read of its place would fail waits for its exit instead.
///
/// Mutant: a drain reads the root's place even when its end is already recorded.
#[skuld::test]
fn a_drain_after_the_roots_end_is_recorded_reads_nothing_of_its_place(#[fixture(cgroup)] _group: &Group) {
    use std::io::Read as _;
    use std::sync::Arc;
    use std::time::Duration;

    use crate::containment::TreeDrain;
    use crate::identity::{FakeKernel, HostKernel, Support};

    let kernel = Arc::new(FakeKernel::over(&HostKernel).on_pidfd_info(Support::Absent));
    let (stdin, writer) = crate::test_child::held_writer_stdin();
    let mut cmd = in_cgroup(crate::test_child::command(crate::test_child::Console::Hidden));
    // An ignored disposition survives `exec`; `ready` says it is set.
    cmd.args(["sh", "-c", "trap '' TERM; echo ready; exec cat"]);
    cmd.stdin(stdin).expect("set stdin");
    cmd.stdout(crate::Stdio::pipe_out()).expect("stdout pipe");
    let mut child = crate::child::spawn::spawn_with(&mut cmd, Arc::clone(&kernel))
        .map_err(crate::error::Error::from)
        .expect("spawn the root");
    let mut ready = [0u8; 6];
    child
        .stdout()
        .expect("stdout pipe")
        .read_exact(&mut ready)
        .expect("read `ready`");
    move_out_of_its_leaf(child.pid());
    let hidden = kernel.state_every_pid_read("cgroup", Err(libc::ENOENT));
    let recorded = child.wait_tree_timeout(Duration::ZERO);
    drop(hidden);
    let recorded_ended = child.proc.exit().is_certain();

    let unreadable = kernel.state_every_pid_read("cgroup", Err(libc::EIO));
    let waited = child.wait_tree_timeout(Duration::ZERO);
    let shutdown = child.graceful_shutdown_tree_timeout(Duration::ZERO, Duration::ZERO);
    drop(unreadable);
    // SAFETY: the root is this handle's unreaped child, so its pid names it.
    assert_eq!(
        unsafe { libc::kill(child.pid() as i32, libc::SIGKILL) },
        0,
        "kill the root"
    );
    child.wait().expect("reap the root");
    drop(writer);

    assert_eq!(ready, *b"ready\n");
    assert!(
        matches!(recorded, Ok(TreeDrain::MembersRemain)) && recorded_ended,
        "the hidden root is recorded ended: {recorded:?}"
    );
    assert_eq!(
        waited.expect("an ended root's place is not read"),
        TreeDrain::MembersRemain,
        "the ended root's exit is waited for"
    );
    assert!(
        matches!(shutdown, Err(crate::error::Error::TimedOut { .. })),
        "the ended root's reap is waited for: {shutdown:?}"
    );
}

/// The command of a `cat` contained in a cgroup leaf, held on its stdin by the writer.
fn held_cat_in_cgroup() -> (crate::Command, crate::PipeWriter) {
    let (stdin, writer) = crate::test_child::held_writer_stdin();
    let mut cmd = in_cgroup(cat());
    cmd.stdin(stdin).expect("set stdin");
    (cmd, writer)
}

/// Non-zero, so the freeze is not skipped and the send is reached. None of it is waited: a drained leaf
/// answers the freeze wait at its first read, and the call ends at the send's read.
const GRACE: std::time::Duration = std::time::Duration::from_secs(3600);

/// What a drained `graceful_shutdown_tree` whose read of the root's place failed with `EIO`
/// left: the call's answer must be that read's error, and the root, which nothing reaped, still runs.
fn assert_ended_on_the_read(shutdown: Result<std::process::ExitStatus, crate::error::Error>, exited: bool) {
    let error = shutdown.expect_err("an unreadable place ends the call");
    assert!(
        matches!(error, crate::error::Error::Io(_)),
        "the read's error: {error:?}"
    );
    assert_eq!(crate::error::first_os_code(&error), Some(libc::EIO), "{error:?}");
    assert!(!exited, "the handle keeps the root, which runs on");
}

/// `graceful_shutdown_tree` over a leaf that drained because its root was moved out, whose read
/// of the root's place fails (`EIO`), ends with that read's error, and the handle keeps the root.
///
/// Mutant: the failed read is dropped, so the call goes on as for a root outside its leaf.
#[skuld::test]
fn a_drained_shutdown_whose_roots_place_cannot_be_read_ends_on_the_read(#[fixture(cgroup)] _group: &Group) {
    use std::sync::Arc;
    use std::time::Duration;

    use crate::identity::{FakeKernel, HostKernel, Support};

    let kernel = Arc::new(FakeKernel::over(&HostKernel).on_pidfd_info(Support::Absent));
    let (mut cmd, writer) = held_cat_in_cgroup();
    let child = crate::child::spawn::spawn_with(&mut cmd, Arc::clone(&kernel))
        .map_err(crate::error::Error::from)
        .expect("spawn the root");
    move_out_of_its_leaf(child.pid());

    let unreadable = kernel.state_every_pid_read("cgroup", Err(libc::EIO));
    let shutdown = child.graceful_shutdown_tree(GRACE);
    drop(unreadable);
    let exited = child
        .proc
        .exited_by(crate::wait::deadline_from(Duration::ZERO))
        .expect("look at the root");
    // SAFETY: the root is this handle's unreaped child, so its pid names it.
    assert_eq!(
        unsafe { libc::kill(child.pid() as i32, libc::SIGKILL) },
        0,
        "kill the root"
    );
    child.wait().expect("reap the root");
    drop(writer);

    assert_ended_on_the_read(shutdown, exited);
}

/// The async twin of `a_drained_shutdown_whose_roots_place_cannot_be_read_ends_on_the_read`.
///
/// Mutant: the failed read is dropped, so the call goes on as for a root outside its leaf.
#[cfg(feature = "tokio")]
#[skuld::test]
async fn async_a_drained_shutdown_whose_roots_place_cannot_be_read_ends_on_the_read(#[fixture(cgroup)] _group: &Group) {
    use std::sync::Arc;
    use std::time::Duration;

    use crate::identity::{FakeKernel, HostKernel, Support};

    let kernel = Arc::new(FakeKernel::over(&HostKernel).on_pidfd_info(Support::Absent));
    let (mut cmd, writer) = held_cat_in_cgroup();
    let mut child = crate::tokio::spawn::spawn_with(&mut cmd, Arc::clone(&kernel))
        .await
        .map_err(crate::error::Error::from)
        .expect("spawn the root");
    let pid = child.inner.pid();
    move_out_of_its_leaf(pid);

    let unreadable = kernel.state_every_pid_read("cgroup", Err(libc::EIO));
    let shutdown = child.graceful_shutdown_tree(GRACE).await;
    drop(unreadable);
    let exited = child
        .inner
        .proc
        .exited_by(crate::wait::deadline_from(Duration::ZERO))
        .expect("look at the root");
    // SAFETY: the root is this handle's unreaped child, so its pid names it.
    assert_eq!(unsafe { libc::kill(pid as i32, libc::SIGKILL) }, 0, "kill the root");
    child.wait().await.expect("reap the root");
    drop(writer);

    assert_ended_on_the_read(shutdown, exited);
}
