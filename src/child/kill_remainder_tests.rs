//! What a later `kill_tree` answers for what an earlier kill of the handle could not observe, over a Job Object, and
//! for the holders that a holders-only shutdown killed; and what it answers where another call settled that meanwhile.

use std::sync::{Arc, Weak};
use std::time::Duration;

use crate::containment::fake::{FakeContains, Sends};
use crate::containment::tree_kill::{exit_unobserved, Listed, Placing, Unnamed, UnplacedMember, UnplacedRoot};
use crate::containment::Containment;
use crate::error::Error;
use crate::identity::ProcessId;
use crate::os_process::fake::{Answer, FakeProcess};
use crate::test_child::over_fake::{child_over, child_with, ended_at_the_block, live_member, root_looking, ABSENT_PID};
use crate::Child;

/// The answers of two `kill_tree`s of `job`, which is seen to drain between them. `failing` is dropped after the first.
#[cfg(windows)]
fn killed_twice<F>(job: crate::containment::windows::JobHandle, failing: F) -> [Result<(), Error>; 2] {
    use crate::containment::drain_edge::EdgeVerdict;
    use crate::containment::Mechanism;

    let root = root_looking([Answer::Exited, Answer::Exited, Answer::Exited]);
    let child = crate::test_child::over_fake::in_tree(child_over(&root), Mechanism::Job(job));
    let first = child.kill_tree();
    drop(failing);
    let drained = child.tree.wait_drained(None).expect("the job's edge can be waited for");
    assert_eq!(drained, EdgeVerdict::AllMembersExited);
    [first, child.kill_tree()]
}

/// A member the kill's listing could not name is the answer of every later `kill_tree` too: the job's drain does not
/// show that member's exit.
///
/// Mutant: what the kill could not name is not recorded.
#[cfg(windows)]
#[skuld::test]
fn a_member_the_listing_could_not_name_is_the_answer_of_every_kill_tree_of_a_job() {
    use crate::test_child::numbers::alone;

    let done = alone!(a_member_the_listing_could_not_name_is_the_answer_of_every_kill_tree_of_a_job);
    let refused = crate::identity::windows_fixture::spawn_unkillable(&done);
    let job = crate::containment::windows::JobHandle::create_empty_for_test();
    job.assign_for_test(refused.handle().0)
        .expect("assign the refusing member to the job");

    let answers = killed_twice(job, ());

    let expected = format!("pid {} was killed, but its exit cannot be observed", refused.pid());
    for answer in answers {
        assert!(
            matches!(&answer, Err(Error::Unassessable { detail, .. }) if *detail == expected),
            "{answer:?}"
        );
    }
}

/// A listing that failed before the kill is the answer of every later `kill_tree` too, with its cause.
///
/// Mutant: what the kill could not name is not recorded.
#[cfg(windows)]
#[skuld::test]
fn a_listing_that_failed_is_the_answer_of_every_kill_tree_of_a_job() {
    use windows::Win32::Foundation::ERROR_NOT_ENOUGH_MEMORY;

    let job = crate::containment::windows::JobHandle::create_empty_for_test();
    let failing = crate::containment::windows::fault::force_job_pid_lists_then_failure([], ERROR_NOT_ENOUGH_MEMORY.0);

    let answers = killed_twice(job, failing);

    for answer in answers {
        let Err(error @ Error::Unassessable { detail, .. }) = &answer else {
            panic!("{answer:?}");
        };
        assert!(detail.contains("could not be listed before the kill"), "{error:?}");
        assert_eq!(
            crate::error::first_os_code(error),
            Some(ERROR_NOT_ENOUGH_MEMORY.0 as i32),
            "{error:?}"
        );
    }
}

/// A holder that a holders-only shutdown killed and did not see exit is waited for by a later `kill_tree` of a tree that
/// was killed before the shutdown.
///
/// Mutant: the holders-only shutdown does not record what its kill reached.
#[cfg(unix)]
#[skuld::test]
fn a_kill_tree_waits_for_the_holder_a_holders_only_shutdown_ran_out_on() {
    use super::graceful::shutdown::{holders_only, run_ready, BlockingDriver};
    use crate::containment::dispatch::TreeKillOutcome;
    use crate::signal::{Sig, Signal};
    use crate::stop::Deadline;
    use crate::test_child::over_fake::holders_only_skip;

    let (member, writer, id) = live_member();
    let root = root_looking([Answer::Exited]);
    // Every fake child has the same pid, which is all the skip reads of it.
    let skipped = holders_only_skip(&child_over(&root_looking([])));
    let (fake, sends) = FakeContains::new(Containment::Session, false);
    let child = child_with(
        &root,
        fake.answering_kills_reaching([
            (TreeKillOutcome::Ran(Ok(())), vec![]),
            (TreeKillOutcome::Skipped(skipped), vec![id]),
        ]),
    );
    child.kill_tree().expect("the first kill left nothing running");
    let cut = run_ready(holders_only(
        &BlockingDriver(&child),
        holders_only_skip(&child),
        Sig::Graceful(Signal::Term),
        Duration::ZERO,
        Deadline::real(Duration::ZERO),
    ));
    assert!(
        matches!(&cut, Error::TimedOut { members, .. } if members == &[id]),
        "the holder runs at the deadline: {cut:?}"
    );
    let (blocking, blocked) = ended_at_the_block(writer);

    let answer = child.kill_tree();

    assert!(blocked.get(), "the call did not wait for the holder: {answer:?}");
    answer.expect("the holder exited");
    assert_eq!(
        sends.lock().unwrap().as_slice(),
        ["kill", "kill"],
        "the last call sent nothing"
    );
    drop(blocking);
    _ = member.wait();
}

// Two calls at once =====

/// What the listed member `id` is to a call whose open of it failed.
fn unplaced_member(id: ProcessId) -> UnplacedMember {
    UnplacedMember {
        member: Listed { id, seen: None },
        why: open_failed(id.pid()),
        held_back: false,
    }
}

/// What the root is to a call that could not read its place.
fn unplaced_root() -> UnplacedRoot {
    UnplacedRoot {
        pid: ABSENT_PID,
        why: open_failed(ABSENT_PID),
    }
}

fn open_failed(pid: u32) -> Error {
    exit_unobserved(pid, Error::Io(std::io::Error::other("refused")))
}

/// A child over `root` whose tree is `fake`, killed, with `unplaced` left. The next call's placing answers `refused`, and
/// while it is made `other` runs on the same child, whose own placing answers `found`.
fn child_two_calls_place(
    root: &FakeProcess,
    fake: FakeContains,
    unplaced: Unnamed,
    refused: Placing,
    other: impl FnOnce(&Child) + Send + 'static,
    found: Placing,
) -> Arc<Child> {
    let child = Arc::new_cyclic(|child: &Weak<Child>| {
        let child = child.clone();
        let meanwhile = move || other(&child.upgrade().expect("the call that places holds the child"));
        child_with(
            root,
            fake.leaving(unplaced).placing(meanwhile, refused).placing(|| {}, found),
        )
    });
    child.send_kill_tree().expect("the kill was sent");
    child
}

#[track_caller]
fn assert_both_calls_placed(sends: &Sends) {
    assert_eq!(sends.lock().unwrap().as_slice(), ["kill", "place", "place"]);
}

/// [`child_two_calls_place`] for the listed member `id`, which the other call finds in the tree.
fn child_whose_member_another_call_finds(
    id: ProcessId,
    other: impl FnOnce(&Child) + Send + 'static,
) -> (Arc<Child>, Sends) {
    let (fake, sends) = FakeContains::new(Containment::Session, false);
    let child = child_two_calls_place(
        &root_looking([]),
        fake.missing_the_root(),
        Unnamed::Unplaced(unplaced_member(id)),
        Placing {
            unplaced: vec![unplaced_member(id)],
            ..Placing::default()
        },
        other,
        Placing {
            reached: vec![id],
            ..Placing::default()
        },
    );
    (child, sends)
}

/// A member that another call placed and saw exit, while this call's open of it was refused, is no error of this call.
///
/// Mutant: the answer names what the call could not place, whatever the record says of it now.
#[skuld::test]
fn a_member_another_call_settled_while_this_one_could_not_open_it_is_no_error() {
    let (member, writer, id) = live_member();
    let (blocking, blocked) = ended_at_the_block(writer);
    let (child, sends) = child_whose_member_another_call_finds(id, |child| {
        child.kill_tree().expect("the other call saw the member exit");
    });

    let answer = child.kill_tree();

    assert!(blocked.get(), "the other call did not wait for the member");
    answer.expect("the member was seen to exit");
    assert_both_calls_placed(&sends);
    drop(blocking);
    _ = member.wait();
}

/// A member that another call showed reached, and did not see exit, is waited for by a call whose own open of it was
/// refused.
///
/// Mutant: the answer names what the call could not place, whatever the record says of it now.
#[skuld::test]
fn a_member_another_call_found_while_this_one_could_not_open_it_is_waited_for() {
    let (member, writer, id) = live_member();
    let (blocking, blocked) = ended_at_the_block(writer);
    let (child, sends) = child_whose_member_another_call_finds(id, move |child| {
        let cut = child.kill_tree_timeout(Duration::ZERO);
        assert!(
            matches!(&cut, Err(Error::TimedOut { members, .. }) if members == &[id]),
            "the member runs at the other call's deadline: {cut:?}"
        );
    });

    let answer = child.kill_tree();

    assert!(blocked.get(), "the call did not wait for the member: {answer:?}");
    answer.expect("the member exited");
    assert_both_calls_placed(&sends);
    drop(blocking);
    _ = member.wait();
}

/// A root that another call found in the tree, while this call's read of its place failed, is no error of this call: it
/// has ended.
///
/// Mutants: the answer names what the call could not place, whatever the record says of it now; a root recorded as ended
/// is still one to place.
#[skuld::test]
fn a_root_another_call_placed_while_this_one_could_not_read_its_place_is_no_error() {
    let (fake, sends) = FakeContains::new(Containment::Session, false);
    let child = child_two_calls_place(
        &root_looking([Answer::Exited, Answer::Exited]),
        fake.unsure_of_the_root(),
        Unnamed::Root(unplaced_root()),
        Placing {
            root: Some(Err(unplaced_root())),
            ..Placing::default()
        },
        |child| child.kill_tree().expect("the other call placed the root"),
        Placing {
            root: Some(Ok(())),
            ..Placing::default()
        },
    );

    let answer = child.kill_tree();

    answer.expect("the other call found the root in the tree");
    assert_both_calls_placed(&sends);
}
