//! What [`Tree`] adds: the containment each kind of tree reports, and a consumer that drives a tree
//! only through the trait, over a mechanism of stated answers.

use crate::containment::dispatch::TreeKillOutcome;
use crate::containment::fake::FakeContains;
use crate::containment::treewalk::Walker;
use crate::containment::{Containment, Mechanism, Tree};
use crate::error::Error;
#[cfg(target_os = "linux")]
use crate::test_groups::cgroup;

/// `Tree::containment()` is the one source of what a child reports: it answers for each kind of
/// tree this platform has, with no `Containment` stored beside it.
///
/// Mutant: a mechanism reports another mechanism's containment; a delegated tree reports `None`.
#[skuld::test]
fn a_tree_reports_the_containment_of_what_holds_it() {
    assert_eq!(Tree::none().containment(), Containment::None);
    assert_eq!(Tree::delegated().containment(), Containment::Delegated);
    let walk = Tree::contained(Mechanism::Walk(Walker::over(
        crate::identity::ProcessId::current(),
        crate::identity::HostKernel,
    )));
    assert_eq!(walk.containment(), Containment::TreeWalk);
    #[cfg(unix)]
    {
        use crate::containment::unix::Group;
        let group = Tree::contained(Mechanism::Group(Group::process_group(
            1,
            crate::identity::spawn_kernel(crate::identity::HostKernel),
        )));
        assert_eq!(group.containment(), Containment::ProcessGroup);
        let session = Tree::contained(Mechanism::Group(Group::session(
            1,
            crate::identity::spawn_kernel(crate::identity::HostKernel),
        )));
        assert_eq!(session.containment(), Containment::Session);
    }
    #[cfg(target_os = "linux")]
    {
        let leaf = crate::containment::cgroup::CgroupLeaf::placeholder_for_test();
        assert_eq!(
            Tree::contained(Mechanism::Cgroup(leaf)).containment(),
            Containment::CgroupV2
        );
    }
    #[cfg(windows)]
    {
        let job = crate::containment::windows::JobHandle::create_empty_for_test();
        assert_eq!(
            Tree::contained(Mechanism::Job(job)).containment(),
            Containment::JobObject
        );
    }
}

/// Only a cgroup leaf has awaitable release steps: the awaited teardown asks every mechanism the same
/// question and takes the steps of the one that answers.
///
/// Mutant: a mechanism other than the leaf answers `Some`; the leaf answers `None`.
#[cfg(all(feature = "tokio", target_os = "linux"))]
#[skuld::test]
fn only_a_cgroup_leaf_has_awaitable_release_steps() {
    use crate::containment::mechanism::Contains;
    use crate::containment::unix::Group;
    let (fake, _) = FakeContains::new(Containment::ProcessGroup, false);
    let others = [
        Mechanism::Walk(Walker::over(
            crate::identity::ProcessId::current(),
            crate::identity::HostKernel,
        )),
        Mechanism::Group(Group::process_group(
            1,
            crate::identity::spawn_kernel(crate::identity::HostKernel),
        )),
        Mechanism::Fake(fake),
    ];
    for other in &others {
        assert!(other.awaitable_release().is_none(), "{other:?}");
    }
    let leaf = Mechanism::Cgroup(crate::containment::cgroup::CgroupLeaf::placeholder_for_test());
    assert!(leaf.awaitable_release().is_some());
}

/// A tree is driven only through what a mechanism answers: its kind, its sends, its drain edge, its
/// reach and its release are the fake's stated ones, and the fake is sent every call the tree makes.
///
/// Mutant: a `Tree` stops forwarding a call to its mechanism (`disarm` or `release` answers without
/// asking it); the tree answers a stated edge where the mechanism has none.
#[skuld::test]
fn a_consumer_drives_a_tree_only_through_what_its_mechanism_answers() {
    let (fake, sends) = FakeContains::new(Containment::ProcessGroup, true);
    #[cfg_attr(not(unix), allow(unused_mut, reason = "only a Unix tree is released"))]
    let mut tree = Tree::contained(Mechanism::Fake(fake));

    assert_eq!(tree.containment(), Containment::ProcessGroup);
    tree.require_contained().expect("a contained tree is actionable");
    assert!(matches!(
        tree.kill_unsettled(None).outcome(),
        TreeKillOutcome::Ran(Ok(()))
    ));
    assert_eq!(*sends.lock().unwrap(), ["kill"]);
    assert!(tree.drain_edge().is_none(), "the fake states no drain edge");
    let err = tree.wait_drained(None).expect_err("no edge to wait on");
    assert!(matches!(err, Error::Unsupported { .. }), "{err:?}");
    #[cfg(unix)]
    assert!(tree.would_reach(1, None).expect("stated"));
    tree.disarm().expect("nothing to neutralize");
    #[cfg(unix)]
    assert!(tree.release().wait().is_none());
    #[cfg(unix)]
    assert_eq!(*sends.lock().unwrap(), ["kill", "disarm", "release"]);
    #[cfg(not(unix))]
    assert_eq!(*sends.lock().unwrap(), ["kill", "disarm"]);
}

/// A tree that is none or delegated holds no mechanism to reach with, and a fake whose kill does not
/// reach the child asked about answers so through the tree.
///
/// Mutant: a tree that is none or delegated answers `true`; the tree answers `true` for a mechanism
/// whose `reaches` is stated `false`, or asks it for the other call's answer.
#[cfg(unix)]
#[skuld::test]
fn a_tree_reaches_only_what_its_mechanism_says_it_reaches() {
    use crate::child::owned::teardown::Reach;
    use crate::os_process::fake::FakeProcess;
    use crate::test_child::over_fake::child_over;

    let child = child_over(&FakeProcess::new([]));
    for tree in [Tree::none(), Tree::delegated()] {
        assert!(!tree.would_reach(1, None).expect("a tree with no mechanism answers"));
        assert!(!tree.reached(&child.proc).expect("a tree with no mechanism answers"));
    }

    let (fake, _) = FakeContains::new(Containment::ProcessGroup, false);
    let tree = Tree::contained(Mechanism::Fake(fake));
    assert!(!tree.would_reach(1, None).expect("stated"));
    assert!(!tree.reached(&child.proc).expect("stated"));
}

/// A tree released keeps what its kills settled: the settle that follows a release (a drop's report,
/// a failed spawn's cleanup) reads the handle's real state, which the release does not reset.
///
/// Mutant: `release` takes the whole tree, settlement included, and leaves a fresh one.
#[cfg(unix)]
#[skuld::test]
fn a_released_tree_keeps_what_its_kills_settled() {
    let (fake, _) = FakeContains::new(Containment::ProcessGroup, false);
    let mut tree = Tree::contained(Mechanism::Fake(fake));
    tree.settle(TreeKillOutcome::Ran(Ok(())), None)
        .answer
        .expect("a kill that left nothing");
    assert!(tree.is_killed());

    assert!(tree.release().wait().is_none());

    assert!(tree.is_killed(), "the release reset the settlement");
}

/// A held member that only an earlier kill of the handle reached, and that runs, is this call's to kill: the
/// settlement drops what this call's own kill handled and nothing else.
///
/// Mutant: the settlement drops the members the wait names, which the earlier kills' are among.
#[skuld::test]
fn a_held_member_only_an_earlier_kill_reached_is_killed() {
    use crate::containment::{Call, KillTree};
    use crate::test_child::{assert_killed, held_uncontained_blocker, IDENTITY_READ};
    let (root, root_stdin) = held_uncontained_blocker(false);
    let (member, member_stdin) = held_uncontained_blocker(false);
    let id = member.id().expect(IDENTITY_READ);
    let tree = Tree::contained(Mechanism::Walk(Walker::over(
        root.id().expect(IDENTITY_READ),
        crate::identity::HostKernel,
    )));
    tree.killed.remainder().record([id], &[]);
    tree.hold_walked(
        crate::containment::treewalk::Sighting::Listing(crate::test_child::over_fake::whole_listing(vec![id])),
        None,
    );
    let call = Call {
        walk: None,
        walk_follows: &|| false,
    };

    let killed = tree.kill(Some(&root.proc.hold(root.pid())), call, KillTree::Waiting);

    killed.answer.expect("the root and the held member are killed");
    // Released after the kill: a member sent nothing exits on the EOF, which fails the assertion instead of
    // leaving a wait unbounded.
    drop((root_stdin, member_stdin));
    assert_killed("the held member", member.wait().expect("reap the member"));
    assert_killed("the root", root.wait().expect("reap the root"));
}

/// A tree released still is what it was: it reports its containment, and a settle after the release
/// is the real settle of the tree: a walk's still re-kills the members it holds.
///
/// Mutant: `release` leaves a tree that reports `None`, or one a walk's settle no longer reaches.
#[cfg(unix)]
#[skuld::test]
fn a_released_tree_keeps_its_kind() {
    use crate::containment::dispatch::Unkilled;
    use crate::containment::unix::Group;

    let (fake, _) = FakeContains::new(Containment::Session, false);
    let trees = [
        (
            Tree::contained(Mechanism::Group(Group::process_group(
                1,
                crate::identity::spawn_kernel(crate::identity::HostKernel),
            ))),
            Containment::ProcessGroup,
        ),
        (Tree::contained(Mechanism::Fake(fake)), Containment::Session),
    ];
    for (mut tree, kind) in trees {
        assert!(tree.release().wait().is_none());
        assert_eq!(tree.containment(), kind);
        tree.settle(TreeKillOutcome::Ran(Ok(())), None)
            .answer
            .expect("a kill that left nothing");
    }

    let mut walk = Tree::contained(Mechanism::Walk(Walker::over(
        crate::identity::ProcessId::current(),
        crate::identity::HostKernel,
    )));
    let left_running = || {
        TreeKillOutcome::Ran(Err(Unkilled {
            members: vec![Error::MemberNotKilled {
                pid: 8,
                source: std::sync::Arc::new(Error::Unassessable {
                    detail: "its identity could not be read".into(),
                    source: None,
                }),
            }
            .into()],
            root: None,
            process_unread: true,
        }))
    };
    walk.settle(left_running(), None)
        .answer
        .expect_err("a member is running");
    assert!(walk.release().wait().is_none());
    assert_eq!(walk.containment(), Containment::TreeWalk);
    walk.settle(TreeKillOutcome::Ran(Ok(())), None)
        .answer
        .expect_err("the walk still knows that it met a process it could not read");
}

/// A tree released is not one to act or wait on, whether its release consumed the mechanism or gave it
/// back: no tree teardown is actionable and there is no drain edge.
///
/// Mutant: a tree whose release gave its mechanism back answers `Ok` to `require_contained` or
/// `Some` to `drain_edge`.
#[cfg(unix)]
#[skuld::test]
fn a_released_tree_is_not_actionable_and_has_no_drain_edge() {
    use crate::containment::unix::Group;

    let trees = [
        Tree::contained(Mechanism::Group(Group::process_group(
            1,
            crate::identity::spawn_kernel(crate::identity::HostKernel),
        ))),
        Tree::contained(Mechanism::Walk(Walker::over(
            crate::identity::ProcessId::current(),
            crate::identity::HostKernel,
        ))),
    ];
    for mut tree in trees {
        assert!(tree.release().wait().is_none());
        let err = tree.require_contained().expect_err("a released tree is not actionable");
        assert!(matches!(err, Error::Unsupported { .. }), "{err:?}");
        assert!(tree.drain_edge().is_none());
    }
}

/// A send on a released tree whose mechanism the release gave back asserts in debug, as one on a tree
/// that holds none does.
///
/// Mutant: a tree that kept its mechanism through a release sends to it without the assertion.
#[cfg(all(unix, debug_assertions))]
#[skuld::test]
fn a_send_on_a_released_tree_that_kept_its_mechanism_asserts() {
    use std::panic::{catch_unwind, AssertUnwindSafe};

    use crate::containment::unix::Group;

    let mut tree = Tree::contained(Mechanism::Group(Group::process_group(
        1,
        crate::identity::spawn_kernel(crate::identity::HostKernel),
    )));
    assert!(tree.release().wait().is_none());
    let asserts = |send: &dyn Fn()| catch_unwind(AssertUnwindSafe(send)).is_err();
    assert!(asserts(&|| _ = tree.kill_unsettled(None)), "kill did not assert");
    assert!(
        asserts(&|| _ = tree.terminate(1, None, None, crate::containment::TreeStop::default())),
        "terminate did not assert"
    );
    assert!(asserts(&|| _ = tree.would_reach(1, None)), "would_reach did not assert");
    assert!(asserts(&|| _ = tree.disarm()), "disarm did not assert");
}

/// `Tree::kill` and `Tree::terminate` on a tree with no mechanism panic.
///
/// Mutant: `Tree::kill` or `Tree::terminate` of a none or delegated tree returns.
#[skuld::test]
fn killing_or_terminating_a_tree_that_holds_no_mechanism_panics() {
    use std::panic::{catch_unwind, AssertUnwindSafe};

    for tree in [Tree::none(), Tree::delegated()] {
        assert!(
            catch_unwind(AssertUnwindSafe(|| _ = tree.kill_unsettled(None))).is_err(),
            "kill did not panic"
        );
        assert!(
            catch_unwind(AssertUnwindSafe(|| {
                let how = crate::child::graceful::fault::default_stop();
                _ = tree.terminate(1, None, None, how);
            }))
            .is_err(),
            "terminate did not panic"
        );
    }
}

/// A wait on a tree with no containment answers what its tree calls answer, and so advises none of them. A
/// contained mechanism with no drain edge is advised to use them.
///
/// Mutant: a tree with no containment is answered with the advice to call `kill_tree()`/`terminate_tree()`,
/// which it refuses.
#[skuld::test]
fn a_wait_on_a_tree_with_no_containment_advises_no_tree_call() {
    for tree in [Tree::none(), Tree::delegated()] {
        let refused = tree.require_contained().expect_err("no containment");
        let err = tree.wait_drained(None).expect_err("no containment");
        assert_eq!(err.to_string(), refused.to_string());
    }

    let (fake, _) = FakeContains::new(Containment::ProcessGroup, false);
    let tree = Tree::contained(Mechanism::Fake(fake));
    let err = tree.wait_drained(None).expect_err("no drain edge");
    assert!(err.to_string().contains("kill_tree()/terminate_tree()"), "{err}");
}

/// A cgroup leaf's release consumes it: the tree still reports a cgroup, a settle still answers, and
/// the awaited steps of the release have nothing left to take.
///
/// Mutant: a released leaf's tree reports `None`, or `await_release_steps` reaches a leaf the release
/// owns.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_released_cgroup_leaf_leaves_a_tree_that_still_reports_and_settles() {
    let dir = tempfile::tempdir().expect("tempdir");
    let leaf_path = dir.path().join("cosca-released-leaf");
    std::fs::create_dir(&leaf_path).expect("create the leaf");
    // A tree is given its leaf once the spawn has taken the leaf's verdict.
    let leaf = crate::containment::cgroup::test_support::entered_leaf_at(leaf_path);
    let mut tree = Tree::contained(Mechanism::Cgroup(leaf));

    assert!(tree.release().wait().is_none());

    assert_eq!(tree.containment(), Containment::CgroupV2);
    tree.settle(TreeKillOutcome::Ran(Ok(())), None)
        .answer
        .expect("a kill that left nothing");
    #[cfg(feature = "tokio")]
    ::tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a runtime")
        .block_on(tree.await_release_steps(1));
}

/// A child over a mechanism of stated answers: what it reports and what its tree calls do come from
/// the mechanism alone.
///
/// Mutant: `Child::containment` is read from a field the mechanism does not decide;
/// `terminate_tree` skips the mechanism.
#[skuld::test]
fn a_child_over_a_stated_mechanism_reports_and_signals_through_it() {
    use crate::os_process::fake::FakeProcess;
    use crate::test_child::over_fake::child_over;

    let (fake, sends) = FakeContains::new(Containment::Session, false);
    let mut child = child_over(&FakeProcess::new([]));
    child.tree = Tree::contained(Mechanism::Fake(fake));

    assert_eq!(child.containment(), Containment::Session);
    child.terminate_tree().expect("the fake's terminate succeeds");
    assert_eq!(*sends.lock().unwrap(), ["terminate"]);
    let err = child.wait_tree().expect_err("the fake states no drain edge");
    assert!(matches!(err, Error::Unsupported { .. }), "{err:?}");
}

/// A tree whose root and descendant each report the signal they receive
/// ([`signal_reporting_tree_argv`](crate::test_child::signal_reporting_tree_argv)), sent `SIGUSR1` by the
/// tree's own terminate: both report `SIGUSR1`, and the outcome's `earlier` names it.
#[cfg(unix)]
fn terminate_sends_the_signal_it_is_given(mode: crate::ContainMode, gives: Containment) {
    use crate::containment::{TerminateOutcome, TreeStop};
    use crate::signal::Signal;

    let (child, stdin, stdout) =
        crate::test_child::ready_tree(crate::test_child::signal_reporting_tree_argv(), |cmd| {
            cmd.contain_with(mode);
        });
    assert_eq!(child.containment(), gives);
    {
        let root = child.proc.hold(child.pid());
        let outcome = child
            .tree
            .terminate(child.pid(), Some(&root), None, TreeStop::of(Signal::Usr1));
        let TerminateOutcome::Sent {
            result: Ok(()),
            earlier,
        } = outcome
        else {
            panic!("the terminate sent: {outcome:?}");
        };
        assert_eq!(earlier.as_deref(), Some("the SIGUSR1"));
    }
    // The stdin's end makes a member the signal missed report `eof`, so a miss fails the assertion and
    // the read does not wait on it.
    drop(stdin);
    assert_eq!(
        crate::test_child::signal_reports_to_end(stdout),
        ["leaf SIGUSR1", "root SIGUSR1"]
    );
    child.wait().expect("the root reported the signal and exited");
}

/// Mutant: the leaf sends `SIGTERM` whatever it is given.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_cgroup_leaf_terminate_sends_the_signal_it_is_given(#[fixture(cgroup)] _group: &crate::test_groups::Group) {
    terminate_sends_the_signal_it_is_given(crate::ContainMode::Strongest, Containment::CgroupV2);
}

/// Mutant: the group sends `SIGTERM` whatever it is given.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_session_terminate_sends_the_signal_it_is_given() {
    terminate_sends_the_signal_it_is_given(crate::ContainMode::Session, Containment::Session);
}

/// Mutant: the walk sends `SIGTERM` whatever it is given.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_tree_walk_terminate_sends_the_signal_it_is_given() {
    terminate_sends_the_signal_it_is_given(crate::ContainMode::TreeWalk, Containment::TreeWalk);
}

/// Mutant: the marker's sweep sends `SIGTERM` whatever it is given.
#[cfg(target_os = "macos")]
#[skuld::test]
fn an_fd_marker_terminate_sends_the_signal_it_is_given() {
    terminate_sends_the_signal_it_is_given(crate::ContainMode::Strongest, Containment::FdMarker);
}

/// Windows: a tree lists the members its mechanism names, as the mechanism states them.
///
/// Mutant: the tree answers its own list, or another mechanism's, or drops a member that was not named.
#[cfg(windows)]
#[skuld::test]
fn a_tree_lists_the_members_its_mechanism_names() {
    use crate::containment::Containment;
    use crate::identity::{Key, ProcessId};

    let members = [
        ProcessId::from_parts_for_test(11, Key::for_test(1)),
        ProcessId::from_parts_for_test(12, Key::for_test(2)),
    ];
    let (fake, _) = FakeContains::new(Containment::JobObject, false);
    let tree = Tree::contained(Mechanism::Fake(
        fake.naming(members).unable_to_name("pid 13 could not be named"),
    ));

    let listed = tree.member_ids(10).expect("a stated list");
    assert_eq!(listed.named, members);
    assert_eq!(listed.unnamed.len(), 1, "{:?}", listed.unnamed);
}

/// Windows: once a listing's walk met a process it could not read, no later kill through the tree answers
/// `Ok`, the second one included. A member that a job could not name is still in the job, whose kill reaches
/// it, so it leaves a later kill's answer alone.
///
/// Mutants: the tree keeps nothing of the listing; any member not named counts as a process unread.
#[cfg(windows)]
#[skuld::test]
fn a_listing_that_met_a_process_unread_leaves_no_later_kill_an_ok() {
    use crate::containment::Containment;

    let unnamed = || {
        FakeContains::new(Containment::TreeWalk, false)
            .0
            .unable_to_name("pid 13 could not be named")
    };
    for (what, fake, unread) in [
        ("a walk met a process unread", unnamed().with_a_process_unread(), true),
        ("a job could not name a member", unnamed(), false),
    ] {
        let tree = Tree::contained(Mechanism::Fake(fake));
        tree.member_ids(10).expect("a stated list");
        for kill in 1..=2 {
            let answer = tree.settle(TreeKillOutcome::Ran(Ok(())), None).answer;
            if unread {
                assert!(
                    matches!(&answer, Err(Error::Unassessable { detail, .. }) if detail.contains("met a process that it could not read")),
                    "{what}, kill {kill}: {answer:?}"
                );
            } else {
                assert!(answer.is_ok(), "{what}, kill {kill}: {answer:?}");
            }
        }
    }
}

/// Windows: a tree that holds no mechanism has no members to list, which the tree calls rule out before an
/// action runs: asked anyway, it panics.
///
/// Mutant: an uncontained tree answers an empty list.
#[cfg(windows)]
#[skuld::test]
fn listing_the_members_of_a_tree_that_holds_no_mechanism_panics() {
    use std::panic::{catch_unwind, AssertUnwindSafe};

    for tree in [Tree::none(), Tree::delegated()] {
        assert!(
            catch_unwind(AssertUnwindSafe(|| _ = tree.member_ids(10))).is_err(),
            "member_ids did not panic"
        );
    }
}
