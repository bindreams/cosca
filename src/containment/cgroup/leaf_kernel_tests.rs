//! A leaf asks the kernel its spawn started with, in every read it makes of a task by its number:
//! each test states a row for a pid the host does not have (above Linux's `PID_MAX_LIMIT`), which a
//! kernel of the leaf's own would not answer. A leaf made by a real spawn reads the spawn's kernel
//! the same way (`cgroup_a_created_leaf_reads_through_the_kernel_it_was_created_over`).

use super::{CgroupLeaf, Unsignalled};
use crate::containment::cgroup::test_support::{handle_of, kill_record, pidfd_of};
use crate::containment::cgroup::{NotPlaced, PlacedAtRemoval, Subtree, Swept};
use crate::containment::mechanism::Contains;
use crate::identity::{spawn_kernel, FakeKernel, HostKernel};
use crate::test_groups::{cgroup, Group};

/// A pid above any `pid_max`: no host process has it.
const STATED: u32 = 2_000_000_000;

/// A leaf over `kernel`, with the unified-hierarchy path `/leaf` and its own directory.
fn leaf_over(kernel: FakeKernel<'static>, dir: &std::path::Path) -> CgroupLeaf {
    let mut leaf = CgroupLeaf::for_test_at(dir.to_path_buf()).asking_for_test(spawn_kernel(kernel));
    leaf.set_cgroup_path_for_test("/leaf".to_owned());
    leaf
}

/// A leaf reads where its watched front is through the kernel its spawn started with: the row states
/// the front's `<pid>/cgroup` for a pid the host does not have.
///
/// Mutant: the leaf reads `/proc` through a host kernel of its own, so the pid has no cgroup to read
/// and the place is cleared instead of recorded.
#[skuld::test]
fn a_leaf_records_its_fronts_place_through_the_kernel_it_was_given() {
    let dir = tempfile::tempdir().expect("tempdir");
    let kernel = FakeKernel::over(&HostKernel)
        .same_view()
        .on_read(&format!("{STATED}/cgroup"), Ok(b"0::/elsewhere\n"));
    let mut leaf = leaf_over(kernel, dir.path());
    leaf.watch_front(STATED);

    leaf.record_watched_place();

    assert_eq!(leaf.placed_for_test().of(STATED), Some(false));
}

/// A leaf pins the members it lists through the kernel its spawn started with: the row refuses the
/// pidfd of a pid the host does not have, which the host answers `ESRCH` (no member, nothing said).
///
/// Mutant: the pin opens its pidfd through a host kernel of its own.
#[skuld::test]
fn a_leaf_pins_the_members_it_lists_through_the_kernel_it_was_given() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("cgroup.procs"), format!("{STATED}\n")).expect("state the leaf's member");
    let kernel = FakeKernel::over(&HostKernel).on_pidfd_open(STATED, Err(rustix::io::Errno::MFILE));
    let leaf = leaf_over(kernel, dir.path());

    let (listed, unobserved) = leaf.list_members();

    assert!(
        listed.is_empty(),
        "a member that could not be pinned is not listed: {listed:?}"
    );
    assert_eq!(unobserved.len(), 1, "it is reported: {unobserved:?}");
    assert_eq!(unobserved[0].pid(), Some(STATED), "{unobserved:?}");
}

/// The leaf's kill does not report a root its listing could not pin as a member whose exit cannot be
/// observed: the root has a handle, and its reach is its place after the kill, which the row states
/// outside the leaf, so it is not reached and its status is that handle's. A member the listing could
/// not pin is still reported.
///
/// Mutant: the root's pin failure stays among the members whose exit cannot be observed.
#[skuld::test]
fn a_root_the_kills_listing_could_not_pin_is_not_reached_and_not_unobserved() {
    let dir = tempfile::tempdir().expect("tempdir");
    let member = STATED + 1;
    std::fs::write(dir.path().join("cgroup.procs"), format!("{STATED}\n{member}\n")).expect("state the leaf's members");
    let kernel = FakeKernel::over(&HostKernel)
        .same_view()
        .on_read(&format!("{STATED}/cgroup"), Ok(b"0::/elsewhere\n"))
        .on_pidfd_open(STATED, Err(rustix::io::Errno::MFILE))
        .on_pidfd_open(member, Err(rustix::io::Errno::MFILE));
    let leaf = leaf_over(kernel, dir.path());
    let root = crate::test_support::stated_root::StatedRoot::with_state(STATED, || crate::signal::RootState::Unreaped);

    let (sent, wait) = Contains::kill(&leaf, Some(&root)).split();

    assert!(
        matches!(sent.outcome, crate::containment::dispatch::TreeKillOutcome::Ran(Ok(()))),
        "the kill landed: {sent:?}"
    );
    assert_eq!(
        wait.root_reach(),
        crate::containment::RootReach::NotReached,
        "a root the listing could not pin is not reached"
    );
    let unobserved: Vec<Option<u32>> = wait.unobserved_for_test().iter().map(|unnamed| unnamed.pid()).collect();
    assert_eq!(unobserved, [Some(member)], "only the member is unobserved");
}

/// The leaf's kill reached the root when the root is in the leaf after the kill, whether or not
/// `cgroup.procs` listed it: a root whose exit took it off the listing (Linux `cgroup_exit`) keeps the
/// leaf's cgroup until it is freed. A root found in another cgroup was not reached. Each row states an
/// empty `cgroup.procs` and the root's `/proc/<pid>/cgroup`.
///
/// Mutant: the root is reached only when the listing showed it.
#[skuld::test]
fn the_leafs_kill_reached_the_root_it_did_not_list_when_the_root_is_in_the_leaf() {
    for (place, reached) in [(&b"0::/leaf\n"[..], true), (&b"0::/elsewhere\n"[..], false)] {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("cgroup.procs"), "").expect("state no member listed");
        let kernel = FakeKernel::over(&HostKernel)
            .same_view()
            .on_read(&format!("{STATED}/cgroup"), Ok(place));
        let leaf = leaf_over(kernel, dir.path());
        let root =
            crate::test_support::stated_root::StatedRoot::with_state(STATED, || crate::signal::RootState::Unreaped);

        let (sent, wait) = Contains::kill(&leaf, Some(&root)).split();

        assert!(
            matches!(sent.outcome, crate::containment::dispatch::TreeKillOutcome::Ran(Ok(()))),
            "the kill landed: {sent:?}"
        );
        assert_eq!(
            wait.root_reach() == crate::containment::RootReach::Reached,
            reached,
            "a root placed at {:?} after the kill",
            String::from_utf8_lossy(place)
        );
    }
}

/// The leaf's kill reached a root `/proc` hides (`ENOENT` under `hidepid=2`, `EACCES` under
/// `hidepid=1`): its handle holds it unreaped, so it is counted in the leaf and its exit is waited for.
/// Whether it reached a root whose place cannot be read otherwise is not known, and the kill's wait names the
/// root among the processes whose exit cannot be observed. A send-only kill reaches the root alike, with no error
/// of its own. Each row states an empty `cgroup.procs` and the root's
/// `/proc/<pid>/cgroup`.
///
/// Mutants: a hidden root is not reached (the hidden rows); a read error is dropped, so nothing is
/// unobserved, or it reads as a root not reached (the `EIO` row).
#[skuld::test]
fn the_leafs_kill_reached_a_hidden_root_and_names_a_root_it_cannot_place() {
    use crate::containment::RootReach;
    for (errno, reach, unobserved) in [
        (libc::ENOENT, RootReach::Reached, &[][..]),
        (libc::EACCES, RootReach::Reached, &[][..]),
        (libc::EIO, RootReach::Unknown, &[Some(STATED)][..]),
    ] {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("cgroup.procs"), "").expect("state no member listed");
        let kernel = FakeKernel::over(&HostKernel)
            .same_view()
            .on_read(&format!("{STATED}/cgroup"), Err(errno));
        let leaf = leaf_over(kernel, dir.path());
        let root =
            crate::test_support::stated_root::StatedRoot::with_state(STATED, || crate::signal::RootState::Unreaped);

        let (sent, wait) = Contains::kill(&leaf, Some(&root)).split();

        assert!(
            matches!(sent.outcome, crate::containment::dispatch::TreeKillOutcome::Ran(Ok(()))),
            "the kill landed: {sent:?}"
        );
        assert_eq!(wait.root_reach(), reach, "errno {errno}");
        let named: Vec<Option<u32>> = wait.unobserved_for_test().iter().map(|unnamed| unnamed.pid()).collect();
        assert_eq!(named, unobserved, "errno {errno}");

        let (sent, wait) = Contains::send_kill(&leaf, Some(&root)).split();
        assert!(
            matches!(sent.outcome, crate::containment::dispatch::TreeKillOutcome::Ran(Ok(()))),
            "the send landed: {sent:?}"
        );
        assert_eq!(wait.root_reach(), reach, "send only, errno {errno}");
    }
}

/// The leaf's kill says nothing of a live elevation front, whose reach is the elevation rule's to read: it is not
/// reached, nothing is unobserved, and its place, which `/proc` hides or fails to read, is not read. The same for a
/// waiting kill and a send-only one, and for a front its caller looked at (a drop's).
///
/// Mutants: the leaf places a live front; `Seen` does not say that its root is a front.
#[skuld::test]
fn the_leafs_kill_does_not_place_a_live_front() {
    use crate::containment::{Root, RootReach, Seen};
    use crate::signal::RootState;
    use crate::test_support::stated_root::StatedRoot;

    let front = StatedRoot::with_state(STATED, || RootState::Unreaped).being_a_front();
    let looked_at = Seen::new(&front, RootState::Unreaped);
    let roots: [(&str, &dyn Root); 2] = [("the front", &front), ("the front looked at", &looked_at)];
    let place = format!("{STATED}/cgroup");
    for (name, root) in roots {
        for errno in [libc::ENOENT, libc::EIO] {
            for send_only in [false, true] {
                let row = format!("{name}, errno {errno}, send only: {send_only}");
                let dir = tempfile::tempdir().expect("tempdir");
                std::fs::write(dir.path().join("cgroup.procs"), "").expect("state no member listed");
                let kernel = std::sync::Arc::new(FakeKernel::over(&HostKernel).same_view().on_read(&place, Err(errno)));
                let mut leaf = CgroupLeaf::for_test_at(dir.path().to_path_buf())
                    .asking_for_test(spawn_kernel(std::sync::Arc::clone(&kernel)));
                leaf.set_cgroup_path_for_test("/leaf".to_owned());

                let kill = if send_only {
                    Contains::send_kill(&leaf, Some(root))
                } else {
                    Contains::kill(&leaf, Some(root))
                };
                let (sent, wait) = kill.split();

                assert!(
                    matches!(sent.outcome, crate::containment::dispatch::TreeKillOutcome::Ran(Ok(()))),
                    "{row}: the kill landed: {sent:?}"
                );
                assert_eq!(wait.root_reach(), RootReach::NotReached, "{row}");
                let named = wait.unobserved_for_test();
                assert!(named.is_empty(), "{row}: nothing is unobserved: {named:?}");
                assert_eq!(kernel.reads_of(&place), 0, "{row}: the front's place is not read");
            }
        }
    }
}

/// A root whose exit the call already saw, an elevation front too, was reached by a leaf kill that landed: its place,
/// whose read would fail here, is not read, and nothing is unobserved.
///
/// Mutants: the place of a root whose exit was seen is read; an exited front is not reached.
#[skuld::test]
fn the_leafs_kill_reached_a_root_whose_exit_was_seen_without_placing_it() {
    use crate::signal::RootState;

    let stated = || crate::test_support::stated_root::StatedRoot::with_state(STATED, || RootState::Unreaped);
    for (name, stated) in [("a root", stated()), ("a front", stated().being_a_front())] {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("cgroup.procs"), "").expect("state no member listed");
        let kernel = FakeKernel::over(&HostKernel)
            .same_view()
            .on_read(&format!("{STATED}/cgroup"), Err(libc::EIO));
        let leaf = leaf_over(kernel, dir.path());
        let seen = crate::containment::Seen::new(&stated, RootState::Reaped);

        let (_, wait) = Contains::kill(&leaf, Some(&seen)).split();

        assert_eq!(wait.root_reach(), crate::containment::RootReach::Reached, "{name}");
        let named: Vec<Option<u32>> = wait.unobserved_for_test().iter().map(|unnamed| unnamed.pid()).collect();
        assert!(named.is_empty(), "{name}: nothing is unobserved: {named:?}");
    }
}

/// The leaf's kill reached a root another reaper took: its place reads `ESRCH` (`PIDFD_GET_INFO`) or
/// fails (`/proc`), and its pidfd polls readable, so it exited in the tree and nothing is unobserved.
///
/// Mutant: the root's place error is returned without asking its pidfd whether it exited.
#[skuld::test]
fn the_leafs_kill_reached_a_root_reaped_by_another() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("cgroup.procs"), "").expect("state no member listed");
    let kernel = FakeKernel::over(&HostKernel)
        .same_view()
        .on_read(&format!("{STATED}/cgroup"), Err(libc::EIO));
    let leaf = leaf_over(kernel, dir.path());
    let mut reaped = crate::test_spawn::spawn(&mut std::process::Command::new("true")).expect("spawn true");
    let pidfd = pidfd_of(reaped.id());
    reaped.wait().expect("reap true");
    let _esrch = crate::containment::cgroup::fault::fail_pidfd_info_with(libc::ESRCH);
    let root = crate::test_support::stated_root::StatedRoot::with_state(STATED, || crate::signal::RootState::Unreaped)
        .with_pidfd(std::os::fd::AsFd::as_fd(&pidfd), &HostKernel);

    let (sent, wait) = Contains::kill(&leaf, Some(&root)).split();

    assert!(
        matches!(sent.outcome, crate::containment::dispatch::TreeKillOutcome::Ran(Ok(()))),
        "the kill landed: {sent:?}"
    );
    assert_eq!(
        wait.root_reach(),
        crate::containment::RootReach::Reached,
        "a reaped root was in the tree"
    );
    let named: Vec<Option<u32>> = wait.unobserved_for_test().iter().map(|unnamed| unnamed.pid()).collect();
    assert!(named.is_empty(), "nothing is unobserved: {named:?}");
}

/// A member `terminate` is to signal is pinned through the leaf's kernel: its row refuses the pidfd,
/// so the member is unproven, where the host answers `ESRCH` (gone, so nothing to signal).
///
/// Mutant: `terminate_member` opens the pin through a host kernel.
#[skuld::test]
fn terminate_pins_a_member_through_the_kernel_the_leaf_was_given() {
    let dir = tempfile::tempdir().expect("tempdir");
    let kernel = FakeKernel::over(&HostKernel).on_pidfd_open(STATED, Err(rustix::io::Errno::MFILE));
    let leaf = leaf_over(kernel, dir.path());
    let subtree = leaf.subtree_with(None);

    let result = leaf.terminate_member(STATED, &subtree, crate::signal::Signal::Term);

    assert!(
        matches!(result, Err(Unsignalled::Unproven(_))),
        "a member that could not be pinned is unproven"
    );
}

/// A member `terminate` has pinned is placed through the leaf's kernel: its row says the member is in
/// another cgroup, so it is no member of the leaf and is not signalled. Where the host is asked, the
/// pid has no cgroup to read and the member is unproven.
///
/// Mutant: `terminate_member` places the member through a host kernel.
#[skuld::test]
fn terminate_places_a_pinned_member_through_the_kernel_the_leaf_was_given() {
    let dir = tempfile::tempdir().expect("tempdir");
    // The pin is this process's own pidfd, which is never signalled: the member is outside the leaf.
    let kernel = FakeKernel::over(&HostKernel)
        .same_view()
        .on_pidfd_open(STATED, Ok(pidfd_of(std::process::id())))
        .on_read(&format!("{STATED}/cgroup"), Ok(b"0::/elsewhere\n"));
    let leaf = leaf_over(kernel, dir.path());
    let subtree = leaf.subtree_with(None);

    let result = leaf.terminate_member(STATED, &subtree, crate::signal::Signal::Term);

    assert!(
        matches!(result, Ok(crate::signal::Sent::Gone)),
        "a pinned member outside the leaf is not signalled, and is no error"
    );
}

/// `would_reach` places a task through the leaf's kernel: its row says the task is under the leaf.
/// Where the host is asked, the pid has no cgroup to read and the question fails. A real leaf, whose
/// cgroup id `would_reach` reads.
///
/// Mutant: `would_reach` places the task through a host kernel.
#[skuld::test]
fn cgroup_would_reach_places_a_task_through_the_kernel_the_leaf_was_given(#[fixture(cgroup)] _group: &Group) {
    let kernel = spawn_kernel(
        FakeKernel::over(&HostKernel)
            .same_view()
            .on_read(&format!("{STATED}/cgroup"), Ok(b"0::/leaf/inner\n")),
    );
    let mut leaf = crate::containment::cgroup::try_create_leaf(&kernel, None).expect("create a real leaf");
    leaf.set_cgroup_path_for_test("/leaf".to_owned());

    assert!(leaf.would_reach(STATED, None).expect("the stated row places the task"));
}

/// A leaf reads the `/proc` state of a child that did not enter it through the kernel its spawn
/// started with: the row states a state for a pid the host does not have.
///
/// Mutant: `take_placement` reads the state through a host kernel, so the state is unknown.
#[skuld::test]
fn take_placement_reads_the_childs_state_through_the_kernel_the_leaf_was_given() {
    let dir = tempfile::tempdir().expect("tempdir");
    let leaf_path = dir.path().join("cosca-stated-state");
    std::fs::create_dir(&leaf_path).expect("create the leaf");
    std::fs::write(leaf_path.join("cgroup.procs"), "").expect("write cgroup.procs");
    let kernel = FakeKernel::over(&HostKernel).same_view().on_read(
        &format!("{STATED}/stat"),
        Ok(format!("{STATED} (stated) D 1\n").as_bytes()),
    );
    let mut leaf = leaf_over(kernel, &leaf_path);
    // A pidfd that has not exited: this process's own.
    let pidfd = pidfd_of(std::process::id());

    let verdict = leaf.take_placement(handle_of(STATED, &pidfd));

    match verdict {
        Err(NotPlaced::Absent { child_state, .. }) => {
            assert_eq!(child_state, Some('D'), "the state the leaf's kernel was told");
        }
        Err(other) => panic!("a readable cgroup.procs is quoted: {other}"),
        Ok(()) => panic!("no child reported a placement"),
    }
}

/// A leaf created over a kernel keeps it: a read through the created leaf answers the row stated for
/// it, and the leaf's hold on the kernel ends with the leaf.
///
/// Mutant: `create_leaf_under` builds the leaf over a host kernel of its own, so the pid has no
/// cgroup to read and the place is cleared instead of recorded.
#[skuld::test]
fn cgroup_a_created_leaf_reads_through_the_kernel_it_was_created_over(#[fixture(cgroup)] _group: &Group) {
    let kernel = spawn_kernel(
        FakeKernel::over(&HostKernel)
            .same_view()
            .on_read(&format!("{STATED}/cgroup"), Ok(b"0::/elsewhere\n")),
    );
    let mut leaf = crate::containment::cgroup::try_create_leaf(&kernel, None).expect("create a real leaf");
    assert_eq!(std::sync::Arc::strong_count(&kernel), 2, "the leaf owns a clone");
    leaf.watch_front(STATED);

    leaf.record_watched_place();

    assert_eq!(leaf.placed_for_test().of(STATED), Some(false));
    drop(leaf);
    assert_eq!(std::sync::Arc::strong_count(&kernel), 1, "the leaf's hold ends with it");
}

/// A subtree asked whether a kill reached a child reads the child's place through the kernel the
/// child's box owns (`OsChild::kernel`): its row says the child is under the leaf. Where the host is
/// asked, the pid has no cgroup to read and the question fails.
///
/// Mutant: `Subtree::reached` places the child through a host kernel.
#[skuld::test]
fn a_subtree_places_a_child_through_the_kernel_its_box_owns() {
    use crate::child::owned::teardown::Reach;
    use crate::child::owned::OwnedChild;
    use crate::os_process::fake::FakeProcess;

    let kernel = FakeKernel::over(&HostKernel)
        .same_view()
        .on_read(&format!("{STATED}/cgroup"), Ok(b"0::/leaf/inner\n"));
    let child = OwnedChild::new(
        Box::new(FakeProcess::new([]).with_pid(STATED).with_kernel(spawn_kernel(kernel))),
        None,
    );
    let subtree = Subtree::new(
        None,
        None,
        Some("/leaf".to_owned()),
        Swept::default(),
        PlacedAtRemoval::default(),
        kill_record(true),
    );

    assert!(subtree.reached(&child).expect("the stated row places the child"));
}
