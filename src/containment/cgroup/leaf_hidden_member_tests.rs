//! A leaf's first kill of a member whose `/proc` record is hidden, from the kill on or from before its listing, on a host
//! below Linux 6.9.
//!
//! The leaf is plain files, so its `cgroup.kill` ends nobody: the member runs until the test ends it, and a wait that
//! looks for it by its identity blocks. The rows state where the member is and what `/proc` shows of it.

use std::sync::Arc;
use std::time::Duration;

use super::CgroupLeaf;
use crate::containment::cgroup::fault::set_after_kill_write;
use crate::containment::cgroup::test_support::{pidfd_of, FakeLeaf};
use crate::containment::mechanism::Contains;
use crate::containment::KillWait;
use crate::error::{said, Error};
use crate::identity::{FakeKernel, HostKernel, Support};
use crate::stop::Deadline;
use crate::test_child::over_fake::{ended_at_the_block, live_member};

/// A leaf that lists the process `pid`, whose drain edge reads "not empty" if `populated`, and the kernel it asks.
fn leaf_listing(pid: u32, populated: bool) -> (FakeLeaf, Arc<FakeKernel<'static>>, CgroupLeaf) {
    let files = FakeLeaf::new("cosca-hidden-member", populated);
    std::fs::write(files.leaf.join("cgroup.procs"), format!("{pid}\n")).expect("state the leaf's member");
    let kernel = Arc::new(
        FakeKernel::over(&HostKernel)
            .same_view()
            .live_without_pidfs(pid, pidfd_of(pid))
            .on_pidfd_info(Support::Absent)
            .on_read(&format!("{pid}/cgroup"), Ok(b"0::/leaf\n")),
    );
    let mut leaf = CgroupLeaf::for_test_at(files.leaf.clone()).asking_for_test(kernel.clone());
    leaf.set_cgroup_path_for_test("/leaf".to_owned());
    (files, kernel, leaf)
}

/// The wait of a kill through `leaf` that landed.
fn killed(leaf: &CgroupLeaf) -> KillWait<'_> {
    let (sent, wait) = leaf.kill(None).split();
    sent.outcome.into_result().expect("the kill landed");
    wait
}

/// [`killed`], with the record of `pid` hidden from when the kill lands.
fn killed_hiding<'l>(leaf: &'l CgroupLeaf, kernel: &Arc<FakeKernel<'static>>, pid: u32) -> KillWait<'l> {
    let kernel = kernel.clone();
    let _hiding = set_after_kill_write(move || kernel.state_read(&format!("{pid}/stat"), Err(libc::EACCES)));
    killed(leaf)
}

/// Whether `error` says that the exit of `pid` cannot be observed.
fn names(error: &Error, pid: u32) -> bool {
    said(error).contains(&format!("pid {pid} was killed, but its exit cannot be observed"))
}

/// A member the listing named, and whose number hides its holder once the kill landed, is left to the drain. Nothing
/// showed that the kill reached it, so the wait does not look for it by its identity, which by then opens it and finds
/// it running.
///
/// Mutants: the refusal is the answer though the leaf drained; the member is waited for by its identity.
#[skuld::test]
fn a_member_hidden_after_the_kill_is_settled_by_the_drain_and_not_waited_for() {
    let (member, writer, id) = live_member();
    let pid = id.pid();
    let stat = std::fs::read(format!("/proc/{pid}/stat")).expect("the live member's stat");
    let (_files, kernel, leaf) = leaf_listing(pid, false);
    let wait = killed_hiding(&leaf, &kernel, pid);
    kernel.state_read(&format!("{pid}/stat"), Ok(&stat));
    let (blocking, blocked) = ended_at_the_block(writer);

    let answer = wait.wait(None);

    assert!(
        !blocked.get(),
        "the wait blocked on a member nothing showed was killed: {answer:?}"
    );
    answer.expect("the leaf drained");
    // Drops the write end, which ends the member.
    drop(blocking);
    _ = member.wait();
}

/// The same member of a leaf that is not seen to drain is named below the timeout.
///
/// Mutant: the refusal is dropped though the edge ran out.
#[skuld::test]
fn a_member_hidden_after_the_kill_is_named_when_the_drain_is_not_seen_in_time() {
    let (member, writer, id) = live_member();
    let pid = id.pid();
    let (_files, kernel, leaf) = leaf_listing(pid, true);
    let wait = killed_hiding(&leaf, &kernel, pid);

    let answer = wait.wait(Deadline::real(Duration::ZERO));

    let Err(error @ Error::TimedOut { members, .. }) = &answer else {
        panic!("the leaf had not drained: {answer:?}");
    };
    assert!(members.is_empty(), "the member was not seen running: {error:?}");
    assert!(names(error, pid), "{error:?}");
    drop(writer);
    _ = member.wait();
}

/// A member hidden from before the listing has no identity the kill read, and the listing showed that the holder of its
/// number is the member: the drain does not settle it.
///
/// Mutant: a drain settles every failure of a member.
#[skuld::test]
fn a_member_hidden_from_the_listing_on_is_the_answer_though_the_leaf_drained() {
    let (member, writer, id) = live_member();
    let pid = id.pid();
    let (_files, kernel, leaf) = leaf_listing(pid, false);
    kernel.state_read(&format!("{pid}/stat"), Err(libc::EACCES));

    let answer = killed(&leaf).wait(None);

    assert!(
        matches!(&answer, Err(error @ Error::Unassessable { .. }) if names(error, pid)),
        "{answer:?}"
    );
    drop(writer);
    _ = member.wait();
}
