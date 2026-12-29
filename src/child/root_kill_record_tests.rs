//! The handle's one send of the root's `SIGKILL` records that the root's exit is certain
//! ([`ExitFacts`](crate::os_process::ExitFacts)), so every caller that kills the root through it is covered:
//! a root-only `kill`, a graceful shutdown's escalation, a kill sent through the handle by any other route.
//! So does a tree's kill that reached the root, for a holders-only shutdown's last kill too.
//! Each row drives a `Child` over a root of stated answers.

use std::time::Duration;

use crate::containment::fake::FakeContains;
use crate::containment::Containment;
use crate::os_process::fake::{Answer, FakeProcess};
use crate::signal::{Sent, Sig};
use crate::test_child::over_fake::{child_over, child_with, killed_root, root_looking};

/// A root whose one send answers `sent`.
fn root_answering(sent: Result<Sent, std::io::Error>) -> FakeProcess {
    root_looking([Answer::Running]).signals([sent])
}

/// A root-only `kill` that was delivered records the root's exit as certain, on an uncontained child and on a
/// contained one alike.
///
/// Mutant: the handle's send of `SIGKILL` writes no record.
#[skuld::test]
fn a_root_only_kill_that_was_delivered_records_that_the_root_ended() {
    let uncontained = root_answering(Ok(Sent::Delivered));
    let child = child_over(&uncontained);
    assert!(!child.proc.exit().is_certain(), "nothing has been sent yet");
    child.kill().expect("the kill was delivered");
    assert!(child.proc.exit().is_certain(), "an uncontained child's root-only kill");

    let contained = root_answering(Ok(Sent::Delivered));
    let (fake, _) = FakeContains::new(Containment::Session, false);
    let child = child_with(&contained, fake);
    child.kill().expect("the kill was delivered");
    assert!(child.proc.exit().is_certain(), "a contained child's root-only kill");
}

/// A graceful shutdown that escalates to the kill records the root's exit as certain: the kill is the handle's
/// send of `SIGKILL`.
///
/// Mutant: the escalation's kill is sent by a route that writes no record.
#[skuld::test]
fn a_graceful_shutdown_that_kills_the_root_records_that_it_ended() {
    let root = killed_root([Answer::Running]);
    let child = child_over(&root);

    child
        .graceful_shutdown_timeout(Duration::ZERO, Duration::from_secs(3600))
        .expect("the root exited after the kill");

    assert_eq!(root.signal_calls().last(), Some(&Sig::Kill), "the root was killed");
    assert!(child.proc.exit().is_certain());
}

/// The `kill_root_only` an escalation through the root's pidfd uses records the same way.
///
/// Mutant: that route sends its kill by a path that writes no record.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_kill_through_kill_root_only_records_that_the_root_ended() {
    let root = root_answering(Ok(Sent::Delivered));
    let child = child_over(&root);

    child
        .proc
        .kill_root_only(Some(&child.tree))
        .expect("the kill was delivered");

    assert!(child.proc.exit().is_certain());
}

/// Any send of `SIGKILL` through the handle that was delivered records it, whoever sends it.
///
/// Mutant: only the callers named above record, and the handle's own send does not.
#[skuld::test]
fn a_kill_delivered_through_the_handle_records_that_the_root_ended() {
    let root = root_answering(Ok(Sent::Delivered));
    let child = child_over(&root);

    child.proc.signal(Sig::Kill).expect("the kill was delivered");

    assert!(child.proc.exit().is_certain());
}

/// A kill the OS refused, or that found the root gone, sends nothing to it: it records nothing.
///
/// Mutant: a send is recorded whatever it answered.
#[skuld::test]
fn a_kill_that_was_refused_or_found_the_root_gone_records_nothing() {
    let refused = root_answering(Err(std::io::ErrorKind::PermissionDenied.into()));
    let child = child_over(&refused);
    child.proc.signal(Sig::Kill).expect_err("the kill was refused");
    assert!(!child.proc.exit().is_certain(), "a refused kill");

    let gone = root_answering(Ok(Sent::Gone));
    let child = child_over(&gone);
    child
        .proc
        .signal(Sig::Kill)
        .expect("a root already gone is not an error");
    assert!(!child.proc.exit().is_certain(), "a root already gone");
}

/// A cooperative signal ends nothing: delivered, it records nothing.
///
/// Mutant: any delivered signal is recorded.
#[cfg(unix)]
#[skuld::test]
fn a_cooperative_signal_records_nothing() {
    let root = root_answering(Ok(Sent::Delivered));
    let child = child_over(&root);

    child
        .proc
        .signal(Sig::Graceful(crate::Signal::Term))
        .expect("the signal was delivered");

    assert!(!child.proc.exit().is_certain());
}

/// The last kill of a holders-only shutdown looks at the root's number again, so it can reach the root that the
/// shutdown's signal was kept from. One that reached it records the root's exit as certain; one that did not records
/// nothing.
///
/// Mutant: what a tree's kill reached is not recorded in the root's handle.
#[cfg(unix)]
#[skuld::test]
fn a_holders_only_shutdown_whose_kill_reached_the_root_records_its_exit_as_certain() {
    use crate::child::graceful::shutdown::{holders_only, run_ready, BlockingDriver};
    use crate::test_child::over_fake::holders_only_skip;

    for reached in [true, false] {
        let root = root_looking([]);
        let (fake, sends) = FakeContains::new(Containment::Session, false);
        let fake = if reached {
            fake.reaching_the_root()
        } else {
            fake.missing_the_root()
        };
        let child = child_with(&root, fake);

        let ended = run_ready(holders_only(
            &BlockingDriver(&child),
            holders_only_skip(&child),
            Sig::Graceful(crate::Signal::Term),
            Duration::ZERO,
            None,
        ));

        assert_eq!(*sends.lock().unwrap(), ["kill"], "{ended:?}");
        assert_eq!(child.proc.exit().is_certain(), reached, "reached {reached}: {ended:?}");
    }
}
