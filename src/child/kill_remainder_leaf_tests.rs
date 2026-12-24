//! What a later `kill_tree` of a cgroup leaf answers for what an earlier kill could not observe: a member or the root it
//! could not place, a member its listing could not name, and a listing that failed.
//!
//! The leaf is plain files that read drained, so its `cgroup.kill` ends nobody: a member or a root runs until the test
//! ends it, and a wait for it blocks. The kernel's rows state where each one is, on a host below Linux 6.9.

use std::cell::Cell;
use std::sync::Arc;
use std::time::Duration;

use rustix::io::Errno;

use crate::containment::cgroup::fault::set_after_kill_write;
use crate::containment::cgroup::test_support::{pidfd_of, FakeLeaf};
use crate::containment::cgroup::CgroupLeaf;
use crate::containment::{Mechanism, TreeDrain};
use crate::error::{said, Error};
use crate::identity::{FakeKernel, HostKernel, Support};
use crate::test_child::over_fake::{child_over, ended_at_the_block, in_tree, live_member, root_looking, ABSENT_PID};
use crate::Child;

const INSIDE: Result<&[u8], i32> = Ok(b"0::/leaf\n");
const OUTSIDE: Result<&[u8], i32> = Ok(b"0::/elsewhere\n");
const UNREAD: Result<&[u8], i32> = Err(libc::EIO);

/// States where `pid` is, from now on.
fn place(kernel: &FakeKernel<'_>, pid: u32, place: Result<&[u8], i32>) {
    kernel.state_read(&format!("{pid}/cgroup"), place);
}

/// How often `pid` was placed.
fn placings(kernel: &FakeKernel<'_>, pid: u32) -> usize {
    kernel.reads_of(&format!("{pid}/cgroup"))
}

/// A drained leaf that lists `pids`, and asks `kernel`.
fn leaf(kernel: &Arc<FakeKernel<'static>>, pids: &[u32]) -> (FakeLeaf, CgroupLeaf) {
    let files = FakeLeaf::new("cosca-kill-remainder", false);
    let lines: String = pids.iter().map(|pid| format!("{pid}\n")).collect();
    std::fs::write(files.leaf.join("cgroup.procs"), lines).expect("state the leaf's members");
    let mut leaf = CgroupLeaf::for_test_at(files.leaf.clone()).asking_for_test(kernel.clone());
    leaf.set_cgroup_path_for_test("/leaf".to_owned());
    (files, leaf)
}

fn kernel() -> FakeKernel<'static> {
    FakeKernel::over(&HostKernel).same_view().on_pidfd_info(Support::Absent)
}

/// A child over a drained leaf that lists the live process `pid`, which is in it, and whose root is outside; and the
/// kernel the leaf asks.
fn over_a_leaf_listing(pid: u32) -> (FakeLeaf, Arc<FakeKernel<'static>>, Child) {
    let kernel = Arc::new(kernel().live_without_pidfs(pid, pidfd_of(pid)));
    place(&kernel, pid, INSIDE);
    place(&kernel, ABSENT_PID, OUTSIDE);
    let (files, leaf) = leaf(&kernel, &[pid]);
    let child = in_tree(child_over(&root_looking([])), Mechanism::Cgroup(leaf));
    (files, kernel, child)
}

/// The `kill_tree` of `child` whose open of the listed member `pid`, made once the kill landed, fails with `EMFILE`: it
/// tries once, and waits for nothing (`blocked`).
fn kill_that_cannot_open(child: &Child, kernel: &Arc<FakeKernel<'static>>, pid: u32, blocked: &Cell<bool>) {
    let refusing = kernel.clone();
    let _refusing = set_after_kill_write(move || refusing.refuse_next_pidfd_open(pid, Errno::MFILE));
    let answer = child.kill_tree();
    assert!(
        !blocked.get(),
        "the kill waited for a member it could not place: {answer:?}"
    );
    assert_names(&answer, pid);
    assert!(kernel.all_rows_taken(), "the kill tried to open the member");
    assert_eq!(kernel.pidfds_opened(), 1, "only the listing opened the member");
}

/// Asserts that `answer` says the exit of `pid` cannot be observed.
#[track_caller]
fn assert_names(answer: &Result<(), Error>, pid: u32) {
    assert!(
        matches!(answer, Err(error @ Error::Unassessable { .. })
            if said(error).contains(&format!("pid {pid} was killed, but its exit cannot be observed"))),
        "{answer:?}"
    );
}

/// Asserts that `answer` says `pid` is outside, and that whether the kill reached it is not known.
#[track_caller]
fn assert_found_outside(answer: &Result<(), Error>, pid: u32) {
    let Err(error @ Error::Unassessable { .. }) = answer else {
        panic!("{answer:?}");
    };
    let said = said(error);
    assert!(
        said.contains(&format!("pid {pid} was found outside its cgroup"))
            && said.contains("whether the kill reached it is not known")
            && !said.contains("was killed"),
        "{said}"
    );
}

/// A member the first kill could not open, once it landed, is placed by the next `kill_tree` and waited for, though the
/// leaf has drained. Once its exit was seen no call looks for it.
///
/// Mutants: a member not placed is not recorded; the first kill places it a second time.
#[skuld::test]
fn a_member_the_first_kill_could_not_place_is_waited_for_by_the_next_kill_tree() {
    let (member, writer, id) = live_member();
    let pid = id.pid();
    let (_files, kernel, child) = over_a_leaf_listing(pid);
    let (blocking, blocked) = ended_at_the_block(writer);
    kill_that_cannot_open(&child, &kernel, pid, &blocked);

    let answer = child.kill_tree();

    assert!(blocked.get(), "the call did not wait for the member: {answer:?}");
    answer.expect("the member exited");
    assert_eq!(
        kernel.pidfds_opened(),
        3,
        "the call opened the member once to place it and once to wait for it"
    );
    child.kill_tree().expect("the member was seen to exit");
    assert_eq!(kernel.pidfds_opened(), 3, "a settled member is not opened again");
    drop(blocking);
    _ = member.wait();
}

/// The next `kill_tree` finds that member outside the leaf, where it may have been moved since the kill reached it: each
/// call says that it does not know, after one open, and waits for nothing. Once the member is gone the call is `Ok`, and
/// no later call looks for it.
///
/// Mutant: a later call takes a member outside to have left before the kill.
#[skuld::test]
fn a_member_a_later_kill_tree_finds_outside_is_the_answer_until_it_exits() {
    let (member, writer, id) = live_member();
    let pid = id.pid();
    let (_files, kernel, child) = over_a_leaf_listing(pid);
    let (blocking, blocked) = ended_at_the_block(writer);
    kill_that_cannot_open(&child, &kernel, pid, &blocked);
    place(&kernel, pid, OUTSIDE);

    for opens in 2..4 {
        let answer = child.kill_tree();

        assert!(!blocked.get(), "the call waited for a member outside: {answer:?}");
        assert_found_outside(&answer, pid);
        assert_eq!(kernel.pidfds_opened(), opens, "one open placed the member");
    }
    drop(blocking);
    member.wait().expect("reap the member");
    child.kill_tree().expect("the member exited");
    let opened = kernel.pidfds_opened();
    child.kill_tree().expect("the member was seen to exit");
    assert_eq!(kernel.pidfds_opened(), opened, "a settled member is not opened again");
}

/// A member outside the leaf that has exited is settled, though nothing has reaped it.
///
/// Mutant: a later call does not look at the exit of a member outside.
#[skuld::test]
fn a_zombie_member_a_later_kill_tree_finds_outside_is_settled() {
    let (member, writer, id) = live_member();
    let pid = id.pid();
    let (_files, kernel, child) = over_a_leaf_listing(pid);
    let (blocking, blocked) = ended_at_the_block(writer);
    kill_that_cannot_open(&child, &kernel, pid, &blocked);
    place(&kernel, pid, OUTSIDE);
    drop(blocking);
    crate::test_child::wait_until_zombie(pid);

    child.kill_tree().expect("the member has exited");
    assert_eq!(
        kernel.pidfds_opened(),
        3,
        "the call opened the member once to place it and once to wait for it"
    );
    child.kill_tree().expect("the member was seen to exit");
    assert_eq!(kernel.pidfds_opened(), 3, "a settled member is not opened again");
    _ = member.wait();
}

/// A member that one call placed in the leaf, and did not see exit, is waited for by the next, though it has been moved
/// out of the leaf since: a member known to be reached is not placed again.
///
/// Mutant: a member placed in the leaf stays one to place.
#[skuld::test]
fn a_member_placed_in_the_leaf_is_waited_for_after_it_is_moved_out() {
    let (member, writer, id) = live_member();
    let pid = id.pid();
    let (_files, kernel, child) = over_a_leaf_listing(pid);
    let (blocking, blocked) = ended_at_the_block(writer);
    kill_that_cannot_open(&child, &kernel, pid, &blocked);
    let cut = child.kill_tree_timeout(Duration::ZERO);
    assert!(
        matches!(&cut, Err(Error::TimedOut { members, .. }) if matches!(&members[..], [member] if member.pid() == pid)),
        "the member runs at the deadline: {cut:?}"
    );
    place(&kernel, pid, OUTSIDE);

    let answer = child.kill_tree();

    assert!(blocked.get(), "the call did not wait for the member: {answer:?}");
    answer.expect("the member exited");
    drop(blocking);
    _ = member.wait();
}

/// Each later `kill_tree` that cannot open the member says so again, after one try.
///
/// Mutants: a member not placed is not recorded; one refused again is dropped; the wait opens a member again that the
/// call could not place.
#[skuld::test]
fn a_member_refused_again_is_the_answer_again_after_one_open() {
    let (member, writer, id) = live_member();
    let pid = id.pid();
    let (_files, kernel, child) = over_a_leaf_listing(pid);
    let (blocking, blocked) = ended_at_the_block(writer);
    kill_that_cannot_open(&child, &kernel, pid, &blocked);

    for call in ["the second", "the third"] {
        kernel.refuse_next_pidfd_open(pid, Errno::MFILE);

        let answer = child.kill_tree();

        assert!(!blocked.get(), "{call} call waited for the member: {answer:?}");
        assert_names(&answer, pid);
        assert!(kernel.all_rows_taken(), "{call} call tried to place the member");
        assert_eq!(kernel.pidfds_opened(), 1, "{call} call tried once");
    }
    drop(blocking);
    _ = member.wait();
}

/// The next `kill_tree` opens a number whose holder `/proc` hides: the leaf's drain settles the member, for good.
///
/// Mutants: a member held back is waited for by its identity; one settled by the drain stays recorded.
#[skuld::test]
fn a_member_hidden_when_a_later_kill_tree_places_it_is_settled_by_the_drain() {
    let (member, writer, id) = live_member();
    let pid = id.pid();
    let (_files, kernel, child) = over_a_leaf_listing(pid);
    let (blocking, blocked) = ended_at_the_block(writer);
    kill_that_cannot_open(&child, &kernel, pid, &blocked);
    kernel.state_read(&format!("{pid}/stat"), Err(libc::EACCES));

    let hidden = child.kill_tree();
    let opened = kernel.pidfds_opened();
    let after = child.kill_tree();

    assert!(!blocked.get(), "a call waited for the member: {hidden:?} {after:?}");
    hidden.expect("the leaf drained");
    after.expect("the leaf drained");
    assert_eq!(opened, 2, "one open placed the member");
    assert_eq!(kernel.pidfds_opened(), 2, "a settled member is not placed again");
    drop(blocking);
    _ = member.wait();
}

/// A member the listing could not name has no identity to place later: it is the answer of every `kill_tree`, though the
/// leaf drained.
///
/// Mutant: what the kill could not name is not recorded.
#[skuld::test]
fn a_member_the_listing_could_not_name_is_the_answer_of_every_kill_tree_of_a_leaf() {
    let (member, writer, id) = live_member();
    let pid = id.pid();
    let (_files, kernel, child) = over_a_leaf_listing(pid);
    kernel.state_read(&format!("{pid}/stat"), Err(libc::EACCES));

    for _ in 0..2 {
        assert_names(&child.kill_tree(), pid);
    }

    assert_eq!(kernel.pidfds_opened(), 1, "only the listing opened the member");
    drop(writer);
    _ = member.wait();
}

/// A listing that failed before the kill is the answer of every later `kill_tree` too, with its cause. `cgroup.procs`
/// is a directory, whose read fails with `EISDIR`.
///
/// Mutant: what the kill could not name is not recorded.
#[skuld::test]
fn a_listing_that_failed_is_the_answer_of_every_kill_tree_of_a_leaf() {
    let kernel = Arc::new(kernel());
    place(&kernel, ABSENT_PID, OUTSIDE);
    let (files, leaf) = leaf(&kernel, &[]);
    let procs = files.leaf.join("cgroup.procs");
    std::fs::remove_file(&procs).expect("remove cgroup.procs");
    std::fs::create_dir(&procs).expect("make cgroup.procs a directory");
    let child = in_tree(child_over(&root_looking([])), Mechanism::Cgroup(leaf));

    for _ in 0..2 {
        let answer = child.kill_tree();

        let Err(error @ Error::Unassessable { detail, .. }) = &answer else {
            panic!("{answer:?}");
        };
        assert!(detail.contains("could not be listed before the kill"), "{error:?}");
        assert_eq!(crate::error::first_os_code(error), Some(libc::EISDIR), "{error:?}");
    }
}

// The root =====

/// The first kill of a tree.
#[derive(Debug, Clone, Copy)]
enum FirstKill {
    Waiting,
    SendOnly,
}

/// A live root over a drained leaf, after `first` landed and could not read the root's place; the root's stdin, which
/// ends it, and the kernel the leaf asks.
fn killed_with_an_unread_root(first: FirstKill) -> (FakeLeaf, Arc<FakeKernel<'static>>, Child, crate::PipeWriter) {
    let (root, writer, id) = live_member();
    let kernel = Arc::new(kernel());
    place(&kernel, id.pid(), UNREAD);
    let (files, leaf) = leaf(&kernel, &[]);
    let child = in_tree(root, Mechanism::Cgroup(leaf));
    match first {
        FirstKill::Waiting => assert_names(&child.kill_tree(), id.pid()),
        FirstKill::SendOnly => child.send_kill_tree().expect("the kill was sent"),
    }
    assert_eq!(placings(&kernel, id.pid()), 1, "{first:?}: the kill placed the root");
    (files, kernel, child, writer)
}

/// A root whose place no kill could read is placed by the next `kill_tree`, and waited for if it is in the leaf.
///
/// Mutants: a root not placed is not recorded; the send-only kill records none; a root found inside is not recorded as
/// ended.
#[skuld::test]
fn a_root_a_later_kill_tree_finds_in_the_leaf_is_waited_for() {
    for first in [FirstKill::Waiting, FirstKill::SendOnly] {
        let (_files, kernel, child, writer) = killed_with_an_unread_root(first);
        place(&kernel, child.pid(), INSIDE);
        let (blocking, blocked) = ended_at_the_block(writer);

        let answer = child.kill_tree();

        assert!(
            blocked.get(),
            "{first:?}: the call did not wait for the root: {answer:?}"
        );
        answer.expect("the root exited");
        child.kill_tree().expect("the root has exited");
        assert_eq!(
            placings(&kernel, child.pid()),
            2,
            "{first:?}: the root was placed once more"
        );
        drop(blocking);
        _ = child.wait();
    }
}

/// One it finds outside may have been moved there since the kill reached it: each call says that it does not know, and
/// waits for nothing. Once the root has exited, reaped or not, the call is `Ok`, and no later call places it.
///
/// Mutants: a later call takes a root outside to have left before the kill; it does not look at the root's exit.
#[skuld::test]
fn a_root_a_later_kill_tree_finds_outside_the_leaf_is_the_answer_until_it_exits() {
    for first in [FirstKill::Waiting, FirstKill::SendOnly] {
        let (_files, kernel, child, writer) = killed_with_an_unread_root(first);
        let pid = child.pid();
        place(&kernel, pid, OUTSIDE);
        let (blocking, blocked) = ended_at_the_block(writer);

        for calls in 2..4 {
            let answer = child.kill_tree();

            assert!(!blocked.get(), "{first:?}: the call waited for the root: {answer:?}");
            assert_found_outside(&answer, pid);
            assert_eq!(
                placings(&kernel, pid),
                calls,
                "{first:?}: each call placed the root once"
            );
        }
        drop(blocking);
        crate::test_child::wait_until_zombie(pid);
        child.kill_tree().expect("the root has exited");
        let placed = placings(&kernel, pid);
        child.kill_tree().expect("the root was seen to exit");
        assert_eq!(
            placings(&kernel, pid),
            placed,
            "{first:?}: a settled root is not placed again"
        );
        _ = child.wait();
    }
}

/// [`Child::kill`] settles a root that every `kill_tree` finds outside: the next one waits for it, and does not place it.
///
/// Mutant: a root recorded as ended is still one to place.
#[skuld::test]
fn a_root_found_outside_the_leaf_is_settled_by_its_own_kill() {
    let (_files, kernel, child, writer) = killed_with_an_unread_root(FirstKill::Waiting);
    place(&kernel, child.pid(), OUTSIDE);
    let (blocking, blocked) = ended_at_the_block(writer);
    let outside = child.kill_tree();
    assert!(!blocked.get(), "the call waited for the root: {outside:?}");
    assert_found_outside(&outside, child.pid());

    child.kill().expect("the root's own kill");

    child.kill_tree().expect("the root was killed");
    assert_eq!(placings(&kernel, child.pid()), 2, "a settled root is not placed again");
    drop(blocking);
    _ = child.wait();
}

/// Each later `kill_tree` that cannot read the root's place says so again, after one try.
///
/// Mutants: a root not placed is not recorded; the send-only kill records none; one not placed again is dropped.
#[skuld::test]
fn a_root_whose_place_stays_unread_is_the_answer_of_every_kill_tree() {
    for first in [FirstKill::Waiting, FirstKill::SendOnly] {
        let (_files, kernel, child, writer) = killed_with_an_unread_root(first);

        for calls in 2..4 {
            assert_names(&child.kill_tree(), child.pid());
            assert_eq!(
                placings(&kernel, child.pid()),
                calls,
                "{first:?}: each call placed the root once"
            );
        }

        drop(writer);
        _ = child.wait();
    }
}

/// A drain that showed the root outside the leaf does not say whether the kill reached it: the next `kill_tree` places
/// it. The drain asks the root's own kernel, the host's, where the root is in no such leaf.
///
/// Mutant: a drain that shows the root outside records it as ended.
#[skuld::test]
fn a_drain_that_showed_the_root_outside_does_not_settle_a_root_not_placed() {
    let (_files, kernel, child, writer) = killed_with_an_unread_root(FirstKill::SendOnly);
    place(&kernel, child.pid(), OUTSIDE);
    let (blocking, blocked) = ended_at_the_block(writer);
    assert_eq!(
        child.wait_tree().expect("the leaf drained"),
        TreeDrain::AllMembersExited
    );

    let answer = child.kill_tree();

    assert!(!blocked.get(), "a call waited for the root: {answer:?}");
    assert_found_outside(&answer, child.pid());
    assert_eq!(placings(&kernel, child.pid()), 2, "the call placed the root");
    drop(blocking);
    _ = child.wait();
}
