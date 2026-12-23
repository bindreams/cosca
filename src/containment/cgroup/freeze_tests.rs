//! [`LeafFreeze`](super::LeafFreeze) on real leaves, in the CGROUP lane.

use std::io::{Read as _, Write as _};

use crate::child::front_cgroup_tests::WithoutCap;
use crate::containment::cgroup::test_support::{
    entered_real_leaf, entered_real_leaf_of, remove_drained_leaf, FuseServer,
};
use crate::containment::cgroup::{parse_frozen, CgroupLeaf, LeafFreeze};
use crate::containment::FreezeOutcome;
use crate::test_child::StdChild;
use crate::test_groups::{cgroup, Group};
use crate::wait::block_probe::{on_each_block, WaitObject};

/// What the leaf's own `cgroup.freeze` holds: whether the leaf itself is asked to be frozen.
fn freeze_file(leaf: &CgroupLeaf) -> String {
    let read = std::fs::read_to_string(leaf.path().join("cgroup.freeze")).expect("read cgroup.freeze");
    read.trim().to_owned()
}

/// Whether the kernel reports every member of the leaf frozen.
fn frozen(leaf: &CgroupLeaf) -> bool {
    let events = std::fs::read_to_string(leaf.path().join("cgroup.events")).expect("read cgroup.events");
    parse_frozen(&events).expect("cgroup.events has a frozen key")
}

/// A leaf whose one member, `cat`, echoes what it is given on a pipe.
fn echoing_member() -> (CgroupLeaf, StdChild) {
    let mut command = std::process::Command::new("cat");
    command
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped());
    entered_real_leaf_of(Some(command))
}

/// The member echoes a byte: it runs.
fn assert_runs(member: &mut StdChild) {
    member
        .stdin
        .as_mut()
        .expect("piped stdin")
        .write_all(b"x")
        .expect("write to the member");
    let mut echo = [0u8];
    member
        .stdout
        .as_mut()
        .expect("piped stdout")
        .read_exact(&mut echo)
        .expect("the member's echo");
    assert_eq!(&echo, b"x");
}

/// A leaf whose member waits in a write a FUSE server outside the leaf holds: the leaf does not reach
/// `frozen 1` until the server answers. The fields drop in order: the server first, which ends the
/// write, then the member, then the leaf.
struct Stuck {
    server: FuseServer,
    _member: StdChild,
    leaf: CgroupLeaf,
}

fn stuck() -> Stuck {
    let mut server = FuseServer::start();
    let (leaf, member) = entered_real_leaf_of(Some(server.writer()));
    server.await_write();
    Stuck {
        server,
        _member: member,
        leaf,
    }
}

/// A leaf the call froze is thawed by its `thaw`, and its member runs again. Mutant: "`thaw` writes
/// nothing" (`cgroup.freeze` reads `1`).
#[skuld::test]
fn a_leaf_it_froze_is_thawed(#[fixture(cgroup)] _group: &Group) {
    let (leaf, mut member) = echoing_member();
    let freeze = leaf.freeze().expect("freeze the leaf");
    assert_eq!(freeze.wait(None).expect("wait for frozen 1"), FreezeOutcome::Frozen);
    assert!(frozen(&leaf), "the wait answered Frozen before the kernel reported it");
    freeze.thaw().expect("thaw the leaf");
    assert_eq!(freeze_file(&leaf), "0");
    assert_runs(&mut member);
}

/// A freeze dropped without `thaw` (a dropped async call, a panic) thaws the leaf as `thaw` does.
/// Mutant: "the drop thaws nothing".
#[skuld::test]
fn a_dropped_freeze_thaws_the_leaf(#[fixture(cgroup)] _group: &Group) {
    let (leaf, mut member) = echoing_member();
    let freeze = leaf.freeze().expect("freeze the leaf");
    assert_eq!(freeze.wait(None).expect("wait for frozen 1"), FreezeOutcome::Frozen);
    drop(freeze);
    assert_eq!(freeze_file(&leaf), "0");
    assert_runs(&mut member);
}

/// A leaf another party froze before the call is not the call's to thaw: it waits for `frozen 1` as
/// for its own freeze, and leaves the leaf frozen. Mutant: "`thaw` writes `0` whoever froze the leaf".
#[skuld::test]
fn a_leaf_another_party_froze_stays_frozen(#[fixture(cgroup)] _group: &Group) {
    let (leaf, _member) = echoing_member();
    std::fs::write(leaf.path().join("cgroup.freeze"), "1").expect("freeze the leaf as another party");
    let freeze = leaf.freeze().expect("freeze the leaf");
    assert_eq!(freeze.wait(None).expect("wait for frozen 1"), FreezeOutcome::Frozen);
    freeze.thaw().expect("thaw the leaf");
    assert_eq!(freeze_file(&leaf), "1", "the other party's freeze was undone");
    std::fs::write(leaf.path().join("cgroup.freeze"), "0").expect("thaw the leaf as the other party");
}

/// Two calls hold one leaf frozen: the first to finish leaves it frozen for the other, and the last
/// thaws it. Mutant: "each holder thaws" (`0` after the first).
#[skuld::test]
fn the_last_of_two_holders_thaws(#[fixture(cgroup)] _group: &Group) {
    let (leaf, mut member) = echoing_member();
    let first = leaf.freeze().expect("the first freeze");
    let second = leaf.freeze().expect("the second freeze");
    assert_eq!(second.wait(None).expect("wait for frozen 1"), FreezeOutcome::Frozen);
    first.thaw().expect("the first thaw");
    assert_eq!(freeze_file(&leaf), "1", "a thaw while another call holds the freeze");
    second.thaw().expect("the second thaw");
    assert_eq!(freeze_file(&leaf), "0");
    assert_runs(&mut member);
}

/// `freeze`'s thaw, refused by the kernel: `cgroup.freeze` is read-only, and this thread may not
/// override that. The leaf stays frozen; the file is writable again on return.
fn refused_thaw(leaf: &CgroupLeaf, freeze: LeafFreeze<'_>) {
    use std::os::unix::fs::PermissionsExt as _;
    let file = leaf.path().join("cgroup.freeze");
    let set_mode = |mode| {
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).expect("chmod cgroup.freeze");
    };
    set_mode(0o444);
    let refused = {
        let _refusing = WithoutCap::dropping(rustix::thread::CapabilitySet::DAC_OVERRIDE);
        freeze.thaw()
    };
    set_mode(0o644);
    assert!(
        matches!(refused, Err(crate::error::Error::Containment { .. })),
        "the thaw must be refused: {refused:?}"
    );
    assert_eq!(freeze_file(leaf), "1", "a refused thaw leaves the leaf frozen");
}

/// After a refused thaw the leaf is still frozen by the calls: the next call's thaw ends that freeze.
/// Mutant: "a leaf that reads `1` is always another party's" (`1` after the second thaw).
#[skuld::test]
fn the_next_call_thaws_after_a_refused_thaw(#[fixture(cgroup)] _group: &Group) {
    let (leaf, mut member) = echoing_member();
    refused_thaw(&leaf, leaf.freeze().expect("the first freeze"));
    let freeze = leaf.freeze().expect("the second freeze");
    assert_eq!(freeze.wait(None).expect("wait for frozen 1"), FreezeOutcome::Frozen);
    freeze.thaw().expect("the second thaw");
    assert_eq!(freeze_file(&leaf), "0");
    assert_runs(&mut member);
}

/// After a refused thaw another party writes `0`, the recovery the docs name: the next call freezes
/// the leaf again. Mutant: "a leaf still owed a thaw is not read" (`0` after the second freeze).
#[skuld::test]
fn a_leaf_thawed_after_a_refused_thaw_is_frozen_again(#[fixture(cgroup)] _group: &Group) {
    let (leaf, mut member) = echoing_member();
    refused_thaw(&leaf, leaf.freeze().expect("the first freeze"));
    std::fs::write(leaf.path().join("cgroup.freeze"), "0").expect("thaw the leaf as another party");
    let freeze = leaf.freeze().expect("the second freeze");
    assert_eq!(freeze_file(&leaf), "1", "the second freeze left the leaf running");
    assert_eq!(freeze.wait(None).expect("wait for frozen 1"), FreezeOutcome::Frozen);
    freeze.thaw().expect("the second thaw");
    assert_eq!(freeze_file(&leaf), "0");
    assert_runs(&mut member);
}

/// A freeze the kernel refuses holds nothing: the next call reads the leaf again, writes `1`, and its
/// thaw writes `0`. Mutant: "a refused freeze is counted as a holder" (the next call skips the write, and
/// `cgroup.freeze` reads `0`).
#[skuld::test]
fn a_refused_freeze_holds_nothing(#[fixture(cgroup)] _group: &Group) {
    use std::os::unix::fs::PermissionsExt as _;
    let (leaf, mut member) = echoing_member();
    let file = leaf.path().join("cgroup.freeze");
    let set_mode = |mode| {
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).expect("chmod cgroup.freeze");
    };
    set_mode(0o444);
    let refused = {
        let _refusing = WithoutCap::dropping(rustix::thread::CapabilitySet::DAC_OVERRIDE);
        leaf.freeze().map(drop)
    };
    set_mode(0o644);
    assert!(
        matches!(refused, Err(crate::error::Error::Containment { .. })),
        "the freeze must be refused: {refused:?}"
    );

    let freeze = leaf.freeze().expect("the second freeze");
    assert_eq!(freeze_file(&leaf), "1", "the second freeze left the leaf running");
    assert_eq!(freeze.wait(None).expect("wait for frozen 1"), FreezeOutcome::Frozen);
    freeze.thaw().expect("the second thaw");
    assert_eq!(freeze_file(&leaf), "0");
    assert_runs(&mut member);
}

/// A freeze of a leaf already removed holds a leaf with nothing to freeze: it is no error, the wait finds
/// the leaf drained, and the thaw has nothing to do. Mutant: "a removed leaf's `ENOENT` at the freeze is an
/// error".
#[skuld::test]
fn a_freeze_of_a_removed_leaf_finds_it_drained(#[fixture(cgroup)] _group: &Group) {
    let (leaf, mut member) = entered_real_leaf();
    member.kill().expect("kill the member");
    member.wait().expect("reap the member");
    remove_drained_leaf(leaf.path());
    let freeze = leaf.freeze().expect("freeze a removed leaf");
    assert_eq!(freeze.wait(None).expect("wait for frozen 1"), FreezeOutcome::Drained);
    freeze.thaw().expect("thaw a removed leaf");
}

/// A leaf removed while the call waits for `frozen 1` held nothing when it went: the wait answers
/// `Drained`, and the thaw finds nothing to do. Mutant: "a removed leaf's `ENOENT` is an error".
#[skuld::test]
fn a_removed_leaf_ends_the_wait(#[fixture(cgroup)] _group: &Group) {
    let (leaf, mut member) = entered_real_leaf();
    let freeze = leaf.freeze().expect("freeze the leaf");
    member.kill().expect("kill the member");
    member.wait().expect("reap the member");
    remove_drained_leaf(leaf.path());
    assert_eq!(freeze.wait(None).expect("wait for frozen 1"), FreezeOutcome::Drained);
    freeze.thaw().expect("thaw a removed leaf");
}

/// A wait whose deadline has passed looks once and blocks no thread: `DeadlinePassed`. Mutant: "the
/// wait blocks past its deadline" (the probe fails at the block).
#[skuld::test]
fn a_past_deadline_is_one_look(#[fixture(cgroup)] _group: &Group) {
    let stuck = stuck();
    let freeze = stuck.leaf.freeze().expect("freeze the leaf");
    let _probe = on_each_block(|block| {
        assert!(
            !matches!(block.on, WaitObject::Freeze),
            "a wait past its deadline blocked: {block:?}"
        );
    });
    assert_eq!(
        freeze.wait(Some(crate::wait::now())).expect("look at the leaf"),
        FreezeOutcome::DeadlinePassed
    );
    freeze.thaw().expect("thaw the leaf");
    assert_eq!(freeze_file(&stuck.leaf), "0");
}

/// A wait for a leaf that cannot freeze ends at its deadline, never before it, every block it makes
/// is bounded by it, and no round starts once it has passed: a block armed with nothing left, which
/// the deadline passing between the wait's look and its block makes, is the last. Mutants: "the
/// deadline is dropped" (an unbounded block), "a passed deadline is not looked at" (a second block
/// with nothing left); the probe fails both.
#[skuld::test]
fn a_deadline_bounds_every_block(#[fixture(cgroup)] _group: &Group) {
    let stuck = stuck();
    let freeze = stuck.leaf.freeze().expect("freeze the leaf");
    let mut passed = false;
    let _probe = on_each_block(move |block| {
        if matches!(block.on, WaitObject::Freeze) {
            assert!(block.armed.is_some(), "an unbounded block of a bounded wait: {block:?}");
            assert!(!passed, "a round after the deadline had passed: {block:?}");
            passed = block.armed == Some(std::time::Duration::ZERO);
        }
    });
    let deadline = crate::wait::now() + std::time::Duration::from_millis(50);
    assert_eq!(
        freeze.wait(Some(deadline)).expect("wait for frozen 1"),
        FreezeOutcome::DeadlinePassed
    );
    assert!(crate::wait::now() >= deadline, "the wait ended before its deadline");
    assert!(
        !frozen(&stuck.leaf),
        "the member froze, so the deadline was never the answer"
    );
    freeze.thaw().expect("thaw the leaf");
}

/// An untimed wait blocks until the leaf reports `frozen 1`, and wakes when it does: here once the
/// held write is answered, which the test does at the wait's first block. Mutant: "the wait answers
/// `Frozen` before the kernel reports it" (the leaf is not frozen when it returns).
#[skuld::test]
fn a_wait_wakes_when_the_leaf_freezes(#[fixture(cgroup)] _group: &Group) {
    let stuck = stuck();
    let mut server = Some(stuck.server);
    let freeze = stuck.leaf.freeze().expect("freeze the leaf");
    let _probe = on_each_block(move |block| {
        if matches!(block.on, WaitObject::Freeze) {
            if let Some(server) = server.as_mut() {
                server.answer_writes();
            }
        }
    });
    assert_eq!(freeze.wait(None).expect("wait for frozen 1"), FreezeOutcome::Frozen);
    assert!(
        frozen(&stuck.leaf),
        "the wait answered Frozen before the kernel reported it"
    );
    freeze.thaw().expect("thaw the leaf");
}

/// The async wait awaits the leaf's `frozen 1` and blocks no thread: on a current-thread runtime the
/// held write is answered at its first await, and it answers `Frozen`. Mutant: "the async wait blocks
/// on the pump" (a `Freeze` block, which the probe fails).
#[cfg(feature = "tokio")]
#[skuld::test]
fn an_awaited_freeze_wait_blocks_no_thread(#[fixture(cgroup)] _group: &Group) {
    let stuck = stuck();
    let mut server = Some(stuck.server);
    let freeze = stuck.leaf.freeze().expect("freeze the leaf");
    let _probe = on_each_block(move |block| match block.on {
        WaitObject::Freeze => panic!("the async wait blocked a thread: {block:?}"),
        WaitObject::FreezeAwait => {
            if let Some(server) = server.as_mut() {
                server.answer_writes();
            }
        }
        _ => {}
    });
    let runtime = ::tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    assert_eq!(
        runtime.block_on(freeze.wait_async(None)).expect("await frozen 1"),
        FreezeOutcome::Frozen
    );
    assert!(
        frozen(&stuck.leaf),
        "the wait answered Frozen before the kernel reported it"
    );
    freeze.thaw().expect("thaw the leaf");
}
