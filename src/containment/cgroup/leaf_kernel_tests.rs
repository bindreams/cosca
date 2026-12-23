//! A leaf asks the kernel its spawn started with, in every read it makes of a task by its number:
//! each test states a row for a pid the host does not have (above Linux's `PID_MAX_LIMIT`), which a
//! kernel of the leaf's own would not answer. A leaf made by a real spawn reads the spawn's kernel
//! the same way (`cgroup_a_created_leaf_reads_through_the_kernel_it_was_created_over`).

use super::{CgroupLeaf, Unsignalled};
use crate::child::owned::owned_tests::teardown::held_owned_blocker;
use crate::containment::cgroup::test_support::{entered_leaf_at, handle_of, kill_record, pidfd_of, FakeLeaf};
use crate::containment::cgroup::{fault, NotPlaced, PlacedAtRemoval, Subtree, Swept};
use crate::containment::mechanism::Contains;
use crate::error::ChildFate;
use crate::identity::{spawn_kernel, FakeKernel, HostKernel};
use crate::os_process::child::ExitRecord;
use crate::os_process::fake::ReapAnswer;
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

/// A front whose path is the leaf's, or under it, is recorded inside while the leaf is there. Once another party has
/// removed the leaf, that path is a live cgroup made in its place, and the front is recorded outside.
///
/// Mutant: the leaf hands its place's read no directory to look at.
#[skuld::test]
fn a_front_in_a_live_cgroup_at_a_removed_leafs_path_is_recorded_outside() {
    for path in ["/leaf", "/leaf/sub"] {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("cgroup.events"), "populated 0\n").expect("state the leaf live");
        let kernel = FakeKernel::over(&HostKernel)
            .same_view()
            .on_read(&format!("{STATED}/cgroup"), Ok(format!("0::{path}\n").as_bytes()));
        let mut leaf = leaf_over(kernel, dir.path());
        leaf.watch_front(STATED);

        leaf.record_watched_place();
        assert_eq!(leaf.placed_for_test().of(STATED), Some(true), "{path}, the leaf there");

        FakeLeaf::remove(dir.path());
        leaf.record_watched_place();
        assert_eq!(
            leaf.placed_for_test().of(STATED),
            Some(false),
            "{path}, the leaf removed"
        );
    }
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
    assert_eq!(unobserved[0].pid, Some(STATED), "{unobserved:?}");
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
        matches!(sent, crate::containment::dispatch::TreeKillOutcome::Ran(Ok(()))),
        "the kill landed: {sent:?}"
    );
    assert_eq!(
        wait.root_reach(),
        crate::containment::RootReach::NotReached,
        "a root the listing could not pin is not reached"
    );
    let unobserved: Vec<Option<u32>> = wait.unobserved_for_test().iter().map(|unnamed| unnamed.pid).collect();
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
        std::fs::write(dir.path().join("cgroup.events"), "populated 0\n").expect("state the leaf live");
        let kernel = FakeKernel::over(&HostKernel)
            .same_view()
            .on_read(&format!("{STATED}/cgroup"), Ok(place));
        let leaf = leaf_over(kernel, dir.path());
        let root =
            crate::test_support::stated_root::StatedRoot::with_state(STATED, || crate::signal::RootState::Unreaped);

        let (sent, wait) = Contains::kill(&leaf, Some(&root)).split();

        assert!(
            matches!(sent, crate::containment::dispatch::TreeKillOutcome::Ran(Ok(()))),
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
            matches!(sent, crate::containment::dispatch::TreeKillOutcome::Ran(Ok(()))),
            "the kill landed: {sent:?}"
        );
        assert_eq!(wait.root_reach(), reach, "errno {errno}");
        let named: Vec<Option<u32>> = wait.unobserved_for_test().iter().map(|unnamed| unnamed.pid).collect();
        assert_eq!(named, unobserved, "errno {errno}");

        let (sent, wait) = Contains::send_kill(&leaf, Some(&root)).split();
        assert!(
            matches!(sent, crate::containment::dispatch::TreeKillOutcome::Ran(Ok(()))),
            "the send landed: {sent:?}"
        );
        assert_eq!(wait.root_reach(), reach, "send only, errno {errno}");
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
        matches!(sent, crate::containment::dispatch::TreeKillOutcome::Ran(Ok(()))),
        "the kill landed: {sent:?}"
    );
    assert_eq!(
        wait.root_reach(),
        crate::containment::RootReach::Reached,
        "a reaped root was in the tree"
    );
    let named: Vec<Option<u32>> = wait.unobserved_for_test().iter().map(|unnamed| unnamed.pid).collect();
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

/// The cgroup id [`look_after_removal`] states for its leaf.
const LEAF_ID: u64 = 7;

/// [`look_at_path_after_removal`] for a front whose `/proc` path is outside the leaf.
fn look_after_removal(placed_in: u64, reaps: Vec<ReapAnswer>, remove: impl FnOnce(&std::path::Path)) -> ChildFate {
    look_at_path_after_removal(placed_in, b"0::/elsewhere\n", reaps, remove)
}

/// The fate a look finds for a front whose pidfd states the cgroup id `placed_in` and whose `/proc/<pid>/cgroup`
/// is `cgroup`, once the empty leaf that was given it, at `/leaf`, is gone: `remove` runs first, then the leaf's
/// own teardown. `reaps` states what each look at the front's exit answers, so a front whose exit does not show yet
/// is `Running` first.
fn look_at_path_after_removal(
    placed_in: u64,
    cgroup: &[u8],
    reaps: Vec<ReapAnswer>,
    remove: impl FnOnce(&std::path::Path),
) -> ChildFate {
    let dir = tempfile::tempdir().expect("tempdir");
    let leaf_path = dir.path().join("cosca-removed-under-a-front");
    std::fs::create_dir(&leaf_path).expect("create the leaf");
    let mut leaf = entered_leaf_at(leaf_path.clone());
    leaf.set_cgroup_path_for_test("/leaf".to_owned());
    let subtree = leaf.subtree_with(Some(LEAF_ID));
    let kernel = FakeKernel::over(&HostKernel).on_every_pid_read("cgroup", Ok(cgroup));
    let (front, stdin) = held_owned_blocker(|f| f.reaps(reaps).with_kernel(spawn_kernel(kernel)));
    let pid = front.pid().expect("the held child has a pid");

    remove(&leaf_path);
    drop(leaf);
    assert!(!leaf_path.exists(), "the empty leaf is removed");
    let look = {
        let _placed = fault::force_pidfd_cgroup_id(placed_in);
        front.look_at_front(None, Ok(Some(&subtree)), None)
    };

    // The real blocker ends on its stdin's close, and is the test's to reap.
    drop((front, stdin));
    crate::child::front_kill_tests::reap(pid);
    look.fate
}

/// A front whose exit does not show yet, then does.
fn exiting() -> Vec<ReapAnswer> {
    let record = ExitRecord::Status(std::process::ExitStatus::default());
    vec![ReapAnswer::Running, ReapAnswer::Exited(record)]
}

/// An exiting task leaves its cgroup's count of live tasks before its exit shows, so an empty leaf can be
/// removed while its front still reads as running. The front is placed in the removed leaf, so its exit
/// follows: the look waits for it and reaps it, though no `cgroup.kill` was written.
///
/// Mutant: the leaf's removal is not recorded, so the front is left running.
#[skuld::test]
fn a_front_placed_in_a_leaf_its_teardown_removed_is_waited_for_and_reaped() {
    assert_eq!(look_after_removal(LEAF_ID, exiting(), |_| {}), ChildFate::Reaped);
}

/// The same front, whose empty leaf another party removed before the teardown: its `rmdir` finds the leaf gone.
///
/// Mutant: only a removal by the leaf's own `rmdir` is recorded.
#[skuld::test]
fn a_front_placed_in_a_leaf_another_party_removed_is_waited_for_and_reaped() {
    let fate = look_after_removal(LEAF_ID, exiting(), |leaf| {
        std::fs::remove_dir(leaf).expect("remove the leaf behind the handle's back");
    });
    assert_eq!(fate, ChildFate::Reaped);
}

/// The removal says nothing of a front that left the leaf before it: it may run on, so it is looked at once and
/// never waited for.
///
/// Mutant: a removed leaf counts every task as reached, wherever it is.
#[skuld::test]
fn a_front_that_left_its_leaf_before_the_removal_is_left_running() {
    let fate = look_after_removal(LEAF_ID + 1, exiting(), |_| {});
    assert_eq!(fate, ChildFate::Running { id: None });
}

/// A live cgroup made at the removed leaf's path, or under it, is not the leaf: a front in it runs on, so it is
/// looked at once and never waited for.
///
/// Mutant: a path at or under the leaf's is in the leaf, though the leaf is gone.
#[skuld::test]
fn a_front_in_a_live_cgroup_at_its_removed_leafs_path_is_left_running() {
    for cgroup in [&b"0::/leaf\n"[..], b"0::/leaf/sub\n"] {
        let fate = look_at_path_after_removal(LEAF_ID + 1, cgroup, exiting(), |_| {});
        assert_eq!(
            fate,
            ChildFate::Running { id: None },
            "a front at {:?}",
            String::from_utf8_lossy(cgroup)
        );
    }
}
