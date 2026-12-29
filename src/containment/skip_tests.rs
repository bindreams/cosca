use super::call::ROOT_HANDLE;
use super::{SendAnswer, Skip, Why};
use crate::containment::dispatch::{Settled, TreeKillOutcome};
use crate::containment::{Refusal, Tree};
use crate::test_child::over_fake::left_by_a_drop;

const PID: u32 = 999_999;

fn skip(why: Why) -> Skip {
    Skip {
        action: "kill its process group".to_owned(),
        why,
        root_alone: false,
        no_holder_reached: false,
        holders: None,
    }
}

/// A fresh tree whose kill skips as `skip` says.
fn skipping(skip: Skip) -> Tree {
    crate::test_child::over_fake::tree_answering([TreeKillOutcome::Skipped(skip)])
}

/// A tree a completed kill settled, and a fresh one.
fn killed(settled: bool) -> Tree {
    let tree = Tree::none();
    if settled {
        tree.settle(TreeKillOutcome::Ran(Ok(())), None)
            .answer
            .expect("a kill that left nothing");
    }
    assert_eq!(tree.is_killed(), settled);
    tree
}

/// A skipped call whose root's handle could not say whether it was reaped answers `Unassessable`
/// with the handle's error as its `source()`, so its OS code is reachable, and not in the `detail`.
/// Nothing is warned of: the answer is returned.
///
/// Mutants: the answer folds the error into its text and keeps no source; the skip is warned of too.
#[skuld::test]
fn a_skip_over_an_unsure_handle_answers_with_its_error_as_the_source() {
    use crate::error::Error;
    use crate::signal::Sent;

    crate::log_capture::install();
    let os_error = std::io::Error::from_raw_os_error(libc::EPERM).to_string();
    for (signal, name) in SENT {
        let mark = crate::log_capture::mark();
        let why = Why::MayNameAnother(
            Refusal::Unsure(PID, std::sync::Arc::new(std::io::Error::from_raw_os_error(libc::EPERM))),
            None,
        );

        let answer = graceful_call("skip_cause_probe_7e1", signal)
            .answer(&killed(false), skip(why), Some(Ok(Sent::Delivered)))
            .answer
            .expect_err("a skipped call is no success");

        let Error::Unassessable { detail, .. } = &answer else {
            panic!("got {answer:?}");
        };
        assert_eq!(crate::error::first_os_code(&answer), Some(libc::EPERM), "{answer:?}");
        assert!(!detail.contains(&os_error), "{detail}");
        assert_names_only(detail, name);
        assert!(
            detail.contains(&format!("sent the {name} to the root through its {ROOT_HANDLE}")),
            "{detail}"
        );
        let warns = crate::log_capture::warns_since(mark, "skip_cause_probe_7e1");
        assert_eq!(warns, Vec::<String>::new(), "the answer says it");
    }
}

/// A sweep that skipped what the root's number names, and whose holders' sweep (macOS) failed
/// nowhere, is `Unassessable` with the handle's error behind the skip as its `source()`; a holders'
/// sweep that failed is the answer itself.
///
/// Mutant: the answer folds the error into its text, or keeps no source.
#[skuld::test]
fn a_sweep_that_skipped_has_the_handles_error_as_its_source_unless_the_holders_failed() {
    use crate::error::Error;

    let os_error = std::io::Error::from_raw_os_error(libc::EPERM).to_string();
    let why = || {
        Why::MayNameAnother(
            Refusal::Unsure(PID, std::sync::Arc::new(std::io::Error::from_raw_os_error(libc::EPERM))),
            None,
        )
    };

    let answer = skip(why()).sweep_error();

    let Error::Unassessable { detail, .. } = &answer else {
        panic!("got {answer:?}");
    };
    assert_eq!(crate::error::first_os_code(&answer), Some(libc::EPERM), "{answer:?}");
    assert!(!detail.contains(&os_error), "{detail}");
    assert!(
        detail.contains(&format!(
            "whether it (pid {PID}) was reaped, so its number may name another process: its tree did not"
        )),
        "{detail}"
    );

    let own = Error::Containment {
        detail: "the holders' sweep failed".into(),
        source: None,
    };
    let answer = Skip {
        no_holder_reached: false,
        holders: Some(Err(own)),
        ..skip(why())
    }
    .sweep_error();
    assert!(matches!(answer, Error::Containment { .. }), "{answer:?}");
    assert_eq!(
        crate::error::first_os_code(&answer),
        Some(libc::EPERM),
        "the skip's reason is below the holders' error: {answer:?}"
    );
}

/// A skip is moot only over a tree this handle killed, and only because the root's number cannot be
/// trusted (macOS): a root reaped elsewhere and a handle that could not say leave the tree's number
/// in doubt for another reason.
///
/// Mutants: any one of the refusals reads as moot; a skip is moot over a tree never killed.
#[skuld::test]
fn a_skip_is_moot_only_over_a_killed_tree_whose_root_is_untrusted() {
    /// A reason, and whether it makes a skip moot over a killed tree.
    type Case = (&'static str, fn() -> Why, bool);
    let whys: [Case; 3] = [
        (
            "reaped elsewhere",
            || Why::MayNameAnother(Refusal::ReapedElsewhere(PID), None),
            false,
        ),
        (
            "handle could not say",
            || {
                Why::MayNameAnother(
                    Refusal::Unsure(PID, std::sync::Arc::new(std::io::Error::other("forced"))),
                    None,
                )
            },
            false,
        ),
        (
            "untrusted",
            || Why::Untrusted {
                why: "forced".to_owned(),
                cause: None,
            },
            true,
        ),
    ];
    for (name, why, moot) in whys {
        assert_eq!(skip(why()).is_moot(&killed(true)), moot, "{name}, tree killed");
        assert!(!skip(why()).is_moot(&killed(false)), "{name}, tree never killed");
    }
}

// A skip over an untrusted root settles the same for a tree call and a drop =====

/// A tree call that skipped an untrusted root answers an error but leaves the tree as it was, so a
/// later drop warns as a drop alone does. `swept`: whether the macOS fd marker's holders were swept.
///
/// Mutant: the tree call settles the skip as a kill that ran and left something, which leaves the
/// tree unvouched, so a drop after it warns that the tree could not be vouched for.
#[skuld::test]
fn a_tree_call_that_skipped_an_untrusted_root_leaves_the_drop_what_a_drop_alone_finds() {
    let untrusted = |swept: bool| Skip {
        no_holder_reached: false,
        holders: swept.then_some(Ok(())),
        ..skip(Why::untrusted(&crate::signal::RootState::Unpinned))
    };
    for swept in [false, true] {
        let alone = skipping(untrusted(swept));
        assert!(
            left_by_a_drop(&alone).is_none(),
            "swept {swept}: a drop alone has nothing to warn of"
        );

        let called = skipping(untrusted(swept));
        skipped_kill("skip_untrusted_probe_c3", &called, untrusted(swept), None)
            .answer
            .expect_err("a skipped kill is no success");
        assert!(!called.is_killed(), "swept {swept}: a skip kills nothing");
        let left = left_by_a_drop(&called);
        assert!(
            left.is_none(),
            "swept {swept}: the drop after a skipped tree call warns as a drop alone does: {:?}",
            left.map(|left| left.text)
        );
    }
}

type Kind = (&'static str, fn() -> Why);

/// The two kinds of skip a tree call settles: the root's number cannot be trusted (macOS), and it may
/// name another process.
fn kinds() -> [Kind; 2] {
    [
        ("untrusted", || Why::untrusted(&crate::signal::RootState::Unpinned)),
        ("may name another", || {
            Why::MayNameAnother(Refusal::ReapedElsewhere(PID), None)
        }),
    ]
}

/// What the tree call `op`, a kill, answers to `skip`: settled as [`Tree::kill`] settles it, and worded by the call.
fn skipped_kill(
    op: &'static str,
    tree: &Tree,
    skip: Skip,
    root: Option<Result<crate::signal::Sent, crate::error::Error>>,
) -> Settled<Result<(), crate::error::Error>> {
    let call = super::SkipCall {
        op,
        pid: PID,
        signal: crate::signal::Sig::Kill,
        earlier: None,
    };
    let (settled, skipped) = super::SkippedKill::settle(tree, call.signal, skip, root, None);
    Settled {
        answer: call.word(settled.answer, skipped),
        killed_again: settled.killed_again,
    }
}

/// A kill that swept the marker holders and also sent the root its own signal through its handle says both, in the
/// error alone, which has each failure as a peer and says of it only that it failed.
///
/// Mutants: the signal to the root goes unsaid beside the holders; a sweep that reached no holder says that
/// nothing was sent beside a root that was killed.
#[skuld::test]
fn a_skipped_kill_that_swept_the_holders_and_signalled_the_root_says_both() {
    use crate::error::Error;
    use crate::signal::Sent;
    crate::log_capture::install();
    let failure = |words: &str| Error::Containment {
        detail: words.into(),
        source: None,
    };
    type Row = (bool, bool, bool, String);
    let root = format!("killed the root through its {ROOT_HANDLE}, which names it exactly");
    let no_root = format!("sent nothing to the root: the kill of the root through its {ROOT_HANDLE} failed");
    // Whether the sweep reached no holder, whether it failed, whether the root's kill was delivered, and the words
    // of the error.
    let rows: [Row; 6] = [
        (false, false, true, format!("signalled the marker holders, and {root}")),
        (
            false,
            false,
            false,
            format!("signalled the marker holders, and {no_root}"),
        ),
        (
            false,
            true,
            true,
            format!("signalled the marker holders, which failed, and {root}"),
        ),
        (true, false, true, format!("{root}, and no marker holder was signalled")),
        (
            true,
            false,
            false,
            format!("sent nothing: no marker holder was signalled, and {no_root}"),
        ),
        (
            true,
            true,
            true,
            format!("{root}, and no marker holder was signalled, and the sweep of the holders failed"),
        ),
    ];
    for (no_holder_reached, sweep_failed, delivered, plain) in rows {
        let row = (no_holder_reached, sweep_failed, delivered);
        let holders = if sweep_failed {
            Err(failure("sweep failed"))
        } else {
            Ok(())
        };
        let sent = if delivered {
            Ok(Sent::Delivered)
        } else {
            Err(failure("root refused"))
        };
        let skip = Skip {
            no_holder_reached,
            holders: Some(holders),
            ..skip(Why::MayNameAnother(Refusal::ReapedElsewhere(PID), None))
        };
        let mark = crate::log_capture::mark();

        let answer = skipped_kill("skip_both_probe_r9", &killed(false), skip, Some(sent))
            .answer
            .expect_err("a skipped kill is no success");

        let error = format!("{answer:?}");
        assert!(error.contains(&format!("and {plain}\"")), "{row:?}: {plain}: {error}");
        assert_eq!(
            [error.contains("\"sweep failed\""), error.contains("\"root refused\"")],
            [sweep_failed, !delivered],
            "{row:?}: each failure is in the error: {error}"
        );
        let warns = crate::log_capture::warns_since(mark, "skip_both_probe_r9");
        assert_eq!(warns, Vec::<String>::new(), "{row:?}");
    }
}

/// A tree that names its members by a walk, which settles held members by identity.
fn walking_tree() -> Tree {
    use crate::containment::mechanism::Mechanism;
    Tree::contained(Mechanism::Walk(crate::containment::treewalk::Walker::over(
        crate::identity::ProcessId::current(),
        crate::identity::HostKernel,
    )))
}

/// [`walking_tree`], and a member that no kill of it reaches.
fn walking_tree_and_unreachable_member() -> (Tree, crate::identity::ProcessId) {
    let (walker, id) = crate::test_child::over_fake::walker_and_unreachable_member(1);
    (Tree::contained(walker), id)
}

/// Members an earlier kill refused, as a settlement holds them.
fn refused(tree: &Tree, members: &[crate::identity::ProcessId]) {
    use crate::containment::dispatch::{MemberLeft, Unkilled};
    tree.settle(
        TreeKillOutcome::Ran(Err(Unkilled {
            members: members
                .iter()
                .map(|&id| MemberLeft::Refused {
                    id,
                    why: std::sync::Arc::new(crate::error::Error::Containment {
                        detail: "the kill was refused".into(),
                        source: None,
                    }),
                })
                .collect(),
            root: None,
        })),
        None,
    )
    .answer
    .expect_err("the members were left");
}

/// A skipped kill over a tree that holds a member an earlier kill refused answers that member, for
/// either kind of skip: the answer holds every member the tree is left with, whether or not the
/// skip's sweep of the marker holders ran, and says too that the kill by the root's number was
/// skipped.
///
/// Mutants: the settlement's answer is dropped when no holders were swept; the skip's words are
/// dropped when the settlement left a member.
#[skuld::test]
fn a_skipped_kill_answers_a_member_the_tree_holds_for_either_kind() {
    for (kind, why) in kinds() {
        let (tree, left) = walking_tree_and_unreachable_member();
        refused(&tree, &[left]);

        let answer = skipped_kill("skip_held_probe_e1", &tree, skip(why()), None)
            .answer
            .expect_err("a skipped kill is no success");

        let members = answer.left_members();
        assert!(
            members
                .iter()
                .any(|member| matches!(member, crate::error::Error::MemberNotKilled { pid, .. } if *pid == left.pid())),
            "{kind}: the member the tree holds is named: {answer:?}"
        );
        let said = crate::error::Report(&answer).to_string();
        assert!(
            said.contains("it did not kill its process group"),
            "{kind}: the skip is worded beside the member: {said}"
        );
    }
}

/// A skipped kill over a tree that holds a member it can kill again by identity and one it cannot
/// answers the second, and says the kill by the root's number was skipped and which member it killed,
/// for either kind of skip.
///
/// Mutant: the answer names only the member left, and not the member killed by identity.
#[skuld::test]
fn a_skipped_kill_that_left_a_member_says_what_it_skipped_and_killed() {
    for (kind, why) in kinds() {
        let (blocker, stdin) = crate::test_child::held_uncontained_blocker(false);
        let id = blocker.id().expect(crate::test_child::IDENTITY_READ);
        let (tree, left) = walking_tree_and_unreachable_member();
        refused(&tree, &[left, id]);

        let settled = skipped_kill("skip_left_probe_h1", &tree, skip(why()), None);

        drop(stdin);
        crate::test_child::assert_killed("the held member", blocker.wait().expect("reap the member"));
        assert_eq!(settled.killed_again, vec![id], "{kind}");
        let answer = settled.answer.expect_err("a skipped kill is no success");
        assert!(
            answer
                .left_members()
                .iter()
                .any(|member| matches!(member, crate::error::Error::MemberNotKilled { pid, .. } if *pid == left.pid())),
            "{kind}: the member left is named: {answer:?}"
        );
        let said = crate::error::Report(&answer).to_string();
        assert!(
            said.contains(&format!("killed the members it held by identity (pid {})", id.pid())),
            "{kind}: {said}"
        );
        assert!(said.contains("it did not kill its process group"), "{kind}: {said}");
    }
}

/// A skipped kill that killed the members the handle held by identity says so, for either kind of
/// skip, and does not claim it sent nothing.
///
/// Mutant: the answer says "sent nothing" over a settlement that killed a held member.
#[skuld::test]
fn a_skipped_kill_that_killed_a_held_member_says_so_for_either_kind() {
    use crate::error::Error;
    for (kind, why) in kinds() {
        let (blocker, stdin) = crate::test_child::held_uncontained_blocker(false);
        let id = blocker.id().expect(crate::test_child::IDENTITY_READ);
        let tree = walking_tree();
        refused(&tree, &[id]);

        let settled = skipped_kill("skip_held_probe_e2", &tree, skip(why()), None);

        // Released after the kill: a settlement that sent nothing lets the member exit on EOF, which
        // fails the assertion instead of leaving a wait unbounded.
        drop(stdin);
        crate::test_child::assert_killed("the held member", blocker.wait().expect("reap the member"));
        assert_eq!(settled.killed_again, vec![id], "{kind}");
        let answer = settled.answer.expect_err("a skipped kill is no success");
        let Error::Unassessable { detail, .. } = &answer else {
            panic!("{kind}: got {answer:?}");
        };
        let said = format!("killed the members it held by identity (pid {})", id.pid());
        assert!(detail.contains(&said), "{kind}: {detail}");
        assert!(!detail.contains("sent nothing"), "{kind}: {detail}");
    }
}

/// A skipped kill that sent the root a signal through its handle and killed a held member by identity
/// says both, and never that it sent nothing else, and warns of nothing: the answer is returned.
///
/// Mutants: a row of the root's words says "sent nothing" or "nothing else" beside a member killed by
/// identity; the "; it also" clause is dropped; the skip is warned of too.
#[skuld::test]
fn a_skipped_kill_that_signalled_the_root_and_killed_a_held_member_says_both() {
    use crate::error::Error;
    use crate::signal::Sent;
    crate::log_capture::install();
    // What the call sent the root, and the words that say it.
    let gone = &format!("sent nothing to the root: its {ROOT_HANDLE} shows it is gone");
    let rows = [
        (
            Sent::Delivered,
            &format!("killed the root through its {ROOT_HANDLE}, which names it exactly"),
        ),
        (Sent::Gone, gone),
        (Sent::Exited { seen: false }, gone),
    ];
    for (kind, why) in kinds() {
        for (sent, said_of_root) in rows {
            let (blocker, stdin) = crate::test_child::held_uncontained_blocker(false);
            let id = blocker.id().expect(crate::test_child::IDENTITY_READ);
            let tree = walking_tree();
            refused(&tree, &[id]);
            let mark = crate::log_capture::mark();

            let settled = skipped_kill("skip_held_probe_e3", &tree, skip(why()), Some(Ok(sent)));

            drop(stdin);
            crate::test_child::assert_killed("the held member", blocker.wait().expect("reap the member"));
            let answer = settled.answer.expect_err("a skipped kill is no success");
            let Error::Unassessable { detail, .. } = &answer else {
                panic!("{kind}: got {answer:?}");
            };
            let held = format!("killed the members it held by identity (pid {})", id.pid());
            assert!(
                detail.contains(&format!("{said_of_root}; it also {held}")),
                "{kind}: {detail}"
            );
            assert!(!detail.contains("nothing else"), "{kind}: {detail}");
            let warns = crate::log_capture::warns_since(mark, "skip_held_probe_e3");
            assert_eq!(warns, Vec::<String>::new(), "{kind}");
        }
    }
}

/// A skipped kill whose sweep of the marker holders failed answers that failure and leaves the drop a
/// warn, whichever of the tree call and the drop ran first, for either kind of skip.
///
/// Mutant: a kind of skip settles differently in a tree call than in a drop.
#[skuld::test]
fn a_skipped_kill_whose_holders_failed_leaves_the_drop_a_warn_in_either_order() {
    use crate::error::Error;
    for (kind, why) in kinds() {
        let failing = || Skip {
            no_holder_reached: false,
            holders: Some(Err(Error::Containment {
                detail: "the holders' sweep failed".into(),
                source: None,
            })),
            ..skip(why())
        };
        let says = |answer: Error| {
            assert!(
                matches!(&answer, Error::Containment { detail, .. } if detail == "the holders' sweep failed"),
                "{kind}: {answer:?}"
            );
        };

        let called_first = skipping(failing());
        says(
            skipped_kill("skip_failed_probe_f1", &called_first, failing(), None)
                .answer
                .expect_err("a failed sweep is no success"),
        );
        let after = left_by_a_drop(&called_first).unwrap_or_else(|| panic!("{kind}: the drop after the call warns"));

        let dropped_first = skipping(failing());
        let before = left_by_a_drop(&dropped_first).unwrap_or_else(|| panic!("{kind}: the drop alone warns"));
        says(
            skipped_kill("skip_failed_probe_f1", &dropped_first, failing(), None)
                .answer
                .expect_err("a failed sweep is no success"),
        );

        assert_eq!(
            after.text, before.text,
            "{kind}: the drop warns the same in both orders"
        );
    }
}

/// A skipped call over a tree this handle already killed is moot when its reason is one a kill does
/// not outlive (an untrusted root): a kill and a terminate answer `Ok`.
/// A root reaped elsewhere outlives the kill, so it is the control: it answers an error, which says that an
/// earlier call killed the tree only for a kill. Neither warns.
///
/// Mutants: an untrusted skip over a killed tree answers `Unassessable`; a skip warns; the
/// control is moot; a terminate of a killed tree is worded as a kill of one.
#[skuld::test]
fn a_skipped_call_over_a_killed_tree_is_moot_when_a_kill_does_not_outlive_its_reason() {
    crate::log_capture::install();
    type Case = (&'static str, fn() -> Why, bool);
    let cases: [Case; 2] = [
        (
            "untrusted",
            || Why::untrusted(&crate::signal::RootState::Unpinned),
            true,
        ),
        (
            "reaped elsewhere",
            || Why::MayNameAnother(Refusal::ReapedElsewhere(PID), None),
            false,
        ),
    ];
    for (name, why, moot) in cases {
        for signal in crate::test_support::kill_and_two_graceful_signals() {
            let mark = crate::log_capture::mark();
            let (op, tree) = ("skip_moot_probe_g1", killed(true));
            let answer = match signal {
                crate::signal::Sig::Kill => skipped_kill(op, &tree, skip(why()), None),
                crate::signal::Sig::Graceful(signal) => graceful_call(op, signal).answer(&tree, skip(why()), None),
            }
            .answer;
            let warns = crate::log_capture::warns_since(mark, "skip_moot_probe_g1");
            if moot {
                answer.unwrap_or_else(|e| panic!("{name}, {signal:?}: a moot skip answers Ok: {e:?}"));
            } else {
                let left = answer.expect_err("a root reaped elsewhere leaves the tree in doubt");
                let said = crate::error::said(&left);
                assert_eq!(
                    said.contains("an earlier call killed the tree"),
                    matches!(signal, crate::signal::Sig::Kill),
                    "{name}, {signal:?}: {said}"
                );
            }
            assert_eq!(warns, Vec::<String>::new(), "{name}, {signal:?}");
        }
    }
}

/// A kill skipped over a tree this handle already killed says what it sent the root through its handle, and holds the
/// reason of the skip and then the failure of that send below its variant.
///
/// Mutants: the root's failure is dropped; it is the answer in place of the member's; the answer says nothing was sent.
#[skuld::test]
fn a_skipped_kill_over_a_killed_tree_keeps_the_roots_failure_and_the_reason() {
    use crate::error::Error;
    let refused = Error::Unassessable {
        detail: "the root's signal failed".into(),
        source: Some(Error::io_cause(std::io::Error::from_raw_os_error(libc::EPERM))),
    };
    let delivered = format!("killed the root through its {ROOT_HANDLE}, which names it exactly");
    let failed = format!("sent nothing to the root: the kill of the root through its {ROOT_HANDLE} failed");
    let answer = |sent, said: &str| {
        let answer = skipped_kill(
            "skip_killed_probe_h1",
            &killed(true),
            skip(unsure(libc::EACCES)),
            Some(sent),
        )
        .answer
        .expect_err("the member's exit was not seen");
        let Error::Unassessable { detail, .. } = &answer else {
            panic!("{said}: {answer:?}");
        };
        assert!(
            detail.contains("whose exit was not seen") && detail.ends_with(&format!("this call {said}")),
            "{detail}"
        );
        answer
    };

    let answered = answer(Ok(crate::signal::Sent::Delivered), &delivered);
    assert_eq!(crate::error::first_os_code(&answered), Some(libc::EACCES));
    let answered = answer(Err(refused), &failed);
    assert_eq!(codes_below(&answered), [Some(libc::EACCES), Some(libc::EPERM)]);
}

/// A kill skipped over a tree this handle already killed says that the member's exit can no longer be observed only
/// where no later call can look for it: the root was reaped elsewhere, and its handle names no group. Where the look
/// failed (the root's handle could not say, or the probe of its group failed), only this call could not look.
///
/// Mutants: every reason is worded as final; none is; a failed probe of a reaped root's group is worded as final.
#[skuld::test]
fn a_skipped_kill_over_a_killed_tree_says_whether_a_later_call_can_look_for_the_member() {
    use crate::error::Error;

    let probe = || {
        Some(std::sync::Arc::new(Error::Unassessable {
            detail: "the group's probe failed".into(),
            source: None,
        }))
    };
    let unsure = || Refusal::Unsure(PID, std::sync::Arc::new(std::io::Error::other("forced")));
    let final_words = "whose exit was not seen and can no longer be observed; this call sent nothing";
    let this_call = "whose exit was not seen and could not be looked for in this call; this call sent nothing";
    let cases = [
        (Why::MayNameAnother(Refusal::ReapedElsewhere(PID), None), final_words),
        (Why::MayNameAnother(Refusal::ReapedElsewhere(PID), probe()), this_call),
        (Why::MayNameAnother(unsure(), None), this_call),
        (Why::MayNameAnother(unsure(), probe()), this_call),
    ];
    for (why, said) in cases {
        let name = format!("{why:?}");

        let answer = skipped_kill("skip_killed_probe_h2", &killed(true), skip(why), None)
            .answer
            .expect_err("the member's exit was not seen");

        let Error::Unassessable { detail, .. } = &answer else {
            panic!("{name}: {answer:?}");
        };
        assert!(detail.ends_with(said), "{name}: {detail}");
    }
}

/// A moot skip is decided under the settlement's own lock: over a tree that was killed and then
/// moved off `Killed` (a later kill left a member), the skip is not moot and answers an error.
///
/// Mutant: the skip's moot decision is read before, and apart from, the settlement.
#[skuld::test]
fn a_skip_is_not_moot_over_a_tree_moved_off_killed() {
    let whys: [fn() -> Why; 1] = [|| Why::untrusted(&crate::signal::RootState::Unpinned)];
    for why in whys {
        let (tree, left) = walking_tree_and_unreachable_member();
        tree.settle(TreeKillOutcome::Ran(Ok(())), None)
            .answer
            .expect("a kill that left nothing");
        assert!(tree.is_killed());
        refused(&tree, &[left]);
        assert!(!tree.is_killed(), "a member left moves the tree off killed");

        skipped_kill("skip_moot_probe_g2", &tree, skip(why()), None)
            .answer
            .expect_err("a skip over a tree that is not killed is not moot");
    }
}

/// A moot skip whose signal to the root failed answers `Ok` and says the failure in a debug line: the
/// killed tree makes it moot, and nothing else reports it.
///
/// Mutant: the root's failure is dropped without a trace.
#[skuld::test]
fn a_moot_skips_root_failure_is_logged_at_debug() {
    crate::log_capture::install();
    let mark = crate::log_capture::mark();
    let root = crate::error::Error::Unassessable {
        detail: "the root's signal failed".into(),
        source: None,
    };

    skipped_kill(
        "skip_moot_probe_g3",
        &killed(true),
        skip(Why::untrusted(&crate::signal::RootState::Unpinned)),
        Some(Err(root)),
    )
    .answer
    .expect("a moot skip answers Ok");

    let records = crate::log_capture::records_since(mark, "skip_moot_probe_g3");
    assert!(
        records
            .iter()
            .any(|record| record.contains("the signal to the root failed")
                && record.contains("the root's signal failed")),
        "{records:?}"
    );
}

// The other failures of a skipped call join the error it returns =====

/// A skip whose reason holds an error with the code `code`.
fn unsure(code: i32) -> Why {
    Why::MayNameAnother(
        Refusal::Unsure(PID, std::sync::Arc::new(std::io::Error::from_raw_os_error(code))),
        None,
    )
}

fn graceful_call(op: &'static str, signal: crate::signal::Signal) -> super::SkipCall<'static> {
    super::SkipCall {
        op,
        pid: PID,
        signal: crate::signal::Sig::Graceful(signal),
        earlier: None,
    }
}

/// The signals a call's texts are run with, and how each is spelled: a text that hardcodes one
/// name is wrong for the other.
const SENT: [(crate::signal::Signal, &str); 2] = [
    (crate::signal::Signal::Term, "SIGTERM"),
    (crate::signal::Signal::Usr1, "SIGUSR1"),
];

/// `text` names `name`, and none of the other `SENT` signals.
#[track_caller]
fn assert_names_only(text: &str, name: &str) {
    assert!(text.contains(name), "{name} is missing: {text}");
    for (_, other) in SENT.iter().filter(|(_, other)| *other != name) {
        assert!(!text.contains(other), "{other} is named beside {name}: {text}");
    }
}

/// The codes of the members of the `Several` an error holds as its source, in order.
fn codes_below(error: &crate::error::Error) -> Vec<Option<i32>> {
    use std::error::Error as _;
    let source = error.source().and_then(|s| s.downcast_ref::<crate::error::Error>());
    let Some(crate::error::Error::Several(list)) = source else {
        panic!("expected a Several below the variant: {error:?}");
    };
    list.iter()
        .map(|member| crate::error::first_os_code(&**member))
        .collect()
}

/// The last failure below `error` is the skip's own `Unassessable`, which says what was not done.
#[track_caller]
fn assert_says_the_skip(error: &crate::error::Error) {
    let below = error.failures_below();
    assert!(
        matches!(below.last(), Some(crate::error::Error::Unassessable { detail, .. }) if detail.contains("it did not ")),
        "{error:?}"
    );
}

/// A call whose holders' sweep failed and whose root signal failed too returns the holders' error with
/// the root's failure and the refusal's cause below its variant, in that order. No member's words
/// are in the detail.
///
/// Mutants: the root's failure is dropped when the holders failed; the refusal's cause is dropped.
#[skuld::test]
fn a_skipped_call_whose_holders_and_root_both_failed_keeps_both_and_the_reason() {
    use crate::error::Error;
    let holders = Error::Containment {
        detail: "the holders' sweep failed".into(),
        source: None,
    };
    let root = Error::Unassessable {
        detail: "the root's signal failed".into(),
        source: Some(Error::io_cause(std::io::Error::from_raw_os_error(libc::EPERM))),
    };

    let answer = graceful_call("skip_peers_probe_a1", crate::signal::Signal::Term)
        .answer(
            &killed(false),
            Skip {
                no_holder_reached: false,
                holders: Some(Err(holders)),
                ..skip(unsure(libc::EACCES))
            },
            Some(Err(root)),
        )
        .answer
        .expect_err("a skipped call is no success");

    let Error::Containment { detail, .. } = &answer else {
        panic!("the holders' variant is kept: {answer:?}");
    };
    assert_eq!(detail, "the holders' sweep failed");
    assert_eq!(codes_below(&answer), [Some(libc::EPERM), Some(libc::EACCES)]);
}

/// A root signal that failed with a variant that holds a cause (not an `Error::Io`, which keeps its
/// code as it is) takes the skip as a peer of its own: an `Unassessable` that says what was skipped, with
/// the refusal's cause, or none, below it.
///
/// Mutant: only the refusal's cause is the peer, so nothing says what was skipped.
#[skuld::test]
fn a_skipped_calls_root_failure_takes_the_reason_as_a_peer() {
    use crate::error::Error;
    for (why, code) in [
        (unsure(libc::EACCES), Some(libc::EACCES)),
        (Why::MayNameAnother(Refusal::ReapedElsewhere(PID), None), None),
    ] {
        let root = Error::Unassessable {
            detail: "the root's signal failed".into(),
            source: Some(Error::io_cause(std::io::Error::from_raw_os_error(libc::EPERM))),
        };

        let answer = graceful_call("skip_peers_probe_a2", crate::signal::Signal::Term)
            .answer(&killed(false), skip(why), Some(Err(root)))
            .answer
            .expect_err("a skipped call is no success");

        assert!(matches!(&answer, Error::Unassessable { detail, .. } if detail == "the root's signal failed"));
        assert_eq!(codes_below(&answer), [Some(libc::EPERM), code]);
        assert_says_the_skip(&answer);
    }
}

/// A root signal that failed with an `Error::Io`, a leaf with no slot for peers, goes below the call's
/// `Unassessable`, after the refusal's cause: also when nothing else failed. Its code is found down
/// the chain, as `Error`'s "The OS code" section promises.
///
/// Mutants: the `Io` is returned bare; the `Io` is dropped; it comes before the refusal's cause.
#[skuld::test]
fn a_skipped_calls_io_failure_goes_below_the_unassessable_after_the_reason() {
    use crate::error::Error;
    let eperm = || Error::Io(std::io::Error::from_raw_os_error(libc::EPERM));

    for (signal, name) in SENT {
        let answer = graceful_call("skip_peers_probe_a3", signal)
            .answer(&killed(false), skip(unsure(libc::EACCES)), Some(Err(eperm())))
            .answer
            .expect_err("a skipped call is no success");
        let Error::Unassessable { detail, .. } = &answer else {
            panic!("{answer:?}");
        };
        assert_names_only(detail, name);
        assert!(
            detail.contains(&format!("the {name} to the root through its {ROOT_HANDLE} failed")),
            "{detail}"
        );
        assert_eq!(codes_below(&answer), [Some(libc::EACCES), Some(libc::EPERM)]);
    }

    let alone = graceful_call("skip_peers_probe_a4", crate::signal::Signal::Term)
        .answer(
            &killed(false),
            skip(Why::MayNameAnother(Refusal::ReapedElsewhere(PID), None)),
            Some(Err(eperm())),
        )
        .answer
        .expect_err("a skipped call is no success");
    assert!(matches!(&alone, Error::Unassessable { .. }), "{alone:?}");
    assert_eq!(crate::error::first_os_code(&alone), Some(libc::EPERM), "{alone:?}");
}

/// A call over an untrusted root (macOS) whose holders' sweep failed returns that failure with the
/// error of the root's state below it, which was only a debug line.
#[skuld::test]
fn an_untrusted_roots_cause_joins_the_failed_holders_sweep() {
    use crate::error::Error;
    let untrusted = Why::Untrusted {
        why: "its state could not be read".to_owned(),
        cause: Some(std::sync::Arc::new(std::io::Error::from_raw_os_error(libc::EACCES))),
    };
    let holders = Error::Containment {
        detail: "the holders' sweep failed".into(),
        source: Some(Error::io_cause(std::io::Error::from_raw_os_error(libc::EPERM))),
    };

    let answer = graceful_call("skip_peers_probe_b1", crate::signal::Signal::Term)
        .answer(
            &killed(false),
            Skip {
                no_holder_reached: false,
                holders: Some(Err(holders)),
                ..skip(untrusted)
            },
            None,
        )
        .answer
        .expect_err("a skipped call is no success");

    assert!(matches!(&answer, Error::Containment { detail, .. } if detail == "the holders' sweep failed"));
    assert_eq!(codes_below(&answer), [Some(libc::EPERM), Some(libc::EACCES)]);
}

/// A reason that holds two causes (a handle that could not say, and the group probe that failed
/// before it) joins a failed holders' sweep as two more members of one flat list in a sweep's error,
/// and below the skip's own `Unassessable` in a call's.
///
/// Mutant: the reason's `Several` is nested in the sweep's list as one member.
#[skuld::test]
fn a_reason_with_two_causes_joins_the_failed_holders_sweep_flat() {
    use crate::error::Error;
    let reason = || {
        Why::MayNameAnother(
            Refusal::Unsure(
                PID,
                std::sync::Arc::new(std::io::Error::from_raw_os_error(libc::EACCES)),
            ),
            Some(Error::joined_cause(
                Some(Error::io_cause(std::io::Error::from_raw_os_error(libc::EACCES))),
                [Error::io_cause(std::io::Error::from_raw_os_error(libc::EMFILE))],
            )),
        )
    };
    let holders = || Error::Containment {
        detail: "the holders' sweep failed".into(),
        source: Some(Error::io_cause(std::io::Error::from_raw_os_error(libc::EPERM))),
    };
    let expected = [Some(libc::EPERM), Some(libc::EACCES), Some(libc::EMFILE)];

    // In the call's answer the causes are below the skip's own `Unassessable`, the one peer.
    let answer = graceful_call("skip_peers_probe_d1", crate::signal::Signal::Term)
        .answer(
            &killed(false),
            Skip {
                no_holder_reached: false,
                holders: Some(Err(holders())),
                ..skip(reason())
            },
            None,
        )
        .answer
        .expect_err("a skipped call is no success");
    assert_eq!(
        codes_below(&answer),
        [Some(libc::EPERM), Some(libc::EACCES)],
        "{answer:?}"
    );
    let Some(Error::Several(list)) = std::error::Error::source(&answer).and_then(|s| s.downcast_ref::<Error>()) else {
        panic!("expected a Several below the variant: {answer:?}");
    };
    let skipped = list.iter().nth(1).expect("the skip's own Unassessable is the peer");
    assert!(matches!(&**skipped, Error::Unassessable { .. }), "{skipped:?}");
    let below: Vec<_> = skipped
        .failures_below()
        .into_iter()
        .map(|member| crate::error::first_os_code(member))
        .collect();
    assert_eq!(below, [Some(libc::EACCES), Some(libc::EMFILE)], "{skipped:?}");

    let swept = Skip {
        no_holder_reached: false,
        holders: Some(Err(holders())),
        ..skip(reason())
    }
    .sweep_error();
    assert_eq!(codes_below(&swept), expected, "{swept:?}");
}

/// The kill after a holders-only `SIGTERM` that failed too (macOS) returns the kill's error with the
/// `SIGTERM`'s failure and the skip, with its reason, below its variant, in that order; a kill that left nothing
/// is the call's `Unassessable` with the reason first, then the `SIGTERM`'s failure.
///
/// Mutants: the `SIGTERM`'s failure is dropped; it comes after the reason; nothing says what was skipped.
#[skuld::test]
fn a_holders_only_kill_that_failed_takes_the_term_and_the_reason_as_peers() {
    use crate::containment::dispatch::Unkilled;
    use crate::error::Error;
    let kill = Error::Containment {
        detail: "a holder refused the kill".into(),
        source: Some(Error::io_cause(std::io::Error::from_raw_os_error(libc::EPERM))),
    };
    let term_failed = || Error::Containment {
        detail: "a holder refused the SIGTERM".into(),
        source: Some(Error::io_cause(std::io::Error::from_raw_os_error(libc::EIO))),
    };

    let settled = graceful_call("skip_peers_probe_c1", crate::signal::Signal::Term).holders_settled(
        &killed(false),
        Skip {
            no_holder_reached: false,
            holders: Some(Err(term_failed())),
            ..skip(unsure(libc::EACCES))
        },
        TreeKillOutcome::Ran(Err(Unkilled::from(kill))),
    );
    assert!(matches!(&settled.answer, Error::Containment { detail, .. } if detail == "a holder refused the kill"));
    assert_eq!(
        codes_below(&settled.answer),
        [Some(libc::EPERM), Some(libc::EIO), Some(libc::EACCES)]
    );
    assert_says_the_skip(&settled.answer);

    // The detail says which signal the holders were sent.
    for (signal, name) in SENT {
        let settled = graceful_call("skip_peers_probe_c2", signal).holders_settled(
            &killed(false),
            Skip {
                no_holder_reached: false,
                holders: Some(Err(term_failed())),
                ..skip(unsure(libc::EACCES))
            },
            TreeKillOutcome::Ran(Ok(())),
        );
        let Error::Unassessable { detail, .. } = &settled.answer else {
            panic!("{:?}", settled.answer);
        };
        assert_names_only(detail, name);
        assert!(
            detail.contains(&format!("sent the {name} only to the marker holders")),
            "{detail}"
        );
        assert_eq!(codes_below(&settled.answer), [Some(libc::EACCES), Some(libc::EIO)]);
    }
}

/// A holders-only graceful call whose sweep reached no holder (macOS) words what it sent from that: nothing,
/// no marker holder having been signalled, whether the marker had none or the sweep of those it had failed.
/// Whichever way it ends (the call's own answer, or the kill after the grace), it does not say it signalled
/// the holders, and a failed sweep is named. A pass that did signal one says so.
///
/// Mutants: the words follow the sweep's check alone, so a pass that reached no holder says it signalled
/// them (a failed sweep of holders none of which was reached above all); a pass that signalled one says it
/// reached none.
#[skuld::test]
fn a_holders_only_call_that_reached_no_holder_says_it_sent_nothing() {
    use crate::error::{Error, Report};

    // Not an `Io`, a leaf with no slot for the peers a settlement joins to an error.
    let refused = || Error::Unassessable {
        detail: "a holder refused the signal".into(),
        source: Some(Error::io_cause(std::io::Error::from_raw_os_error(libc::EPERM))),
    };
    for (kind, why) in kinds() {
        for (signal, name) in SENT {
            let to_holders = format!("sent the {name} only to the marker holders");
            for (none, failed) in [(false, false), (true, false), (true, true)] {
                let held = || Skip {
                    no_holder_reached: none,
                    holders: Some(if failed { Err(refused()) } else { Ok(()) }),
                    ..skip(why())
                };
                let answered = graceful_call("skip_none_probe_f1", signal)
                    .answer(&killed(false), held(), None)
                    .answer
                    .expect_err("a skipped call is no success");
                let mut worded = vec![("answer", answered, "signalled the marker holders")];
                // The kill after the grace is the end of a holders-only call over a root whose number may
                // name another process; an untrusted root's call ends at its answer.
                if kind == "may name another" {
                    let settled = graceful_call("skip_none_probe_f2", signal)
                        .holders_settled(&killed(false), held(), TreeKillOutcome::Ran(Ok(())))
                        .answer;
                    worded.push(("holders_settled", settled, to_holders.as_str()));
                }
                for (what, error, sent) in worded {
                    let text = Report(&error).to_string();
                    let ctx = format!("{kind}, {what}, none {none}, failed {failed}: {text}");
                    assert_eq!(text.contains(sent), !none, "{ctx}");
                    assert_eq!(text.contains("no marker holder was signalled"), none, "{ctx}");
                    assert_eq!(text.contains("the sweep of the holders failed"), failed, "{ctx}");
                }
            }
        }
    }
}

/// A Linux call that signalled the root through its pidfd and failed, over a skip with a reason,
/// returns the signal's error with the skip's own `Unassessable` below its variant, and an `Error::Io` (a leaf)
/// goes below the call's `Unassessable` after the reason.
///
/// Mutant: the signal's error loses what was skipped.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_pidfd_shutdown_that_failed_takes_the_skip_as_a_peer() {
    use crate::child::graceful::PidfdShutdown;
    use crate::error::Error;
    let failed = |term: Error, signal| {
        PidfdShutdown::new(Err(term)).finish(
            &graceful_call("skip_peers_probe_d1", signal),
            &skip(unsure(libc::EACCES)),
            None,
            || Ok(crate::signal::Sent::Delivered),
        )
    };

    let answer = failed(
        Error::Unassessable {
            detail: "the SIGTERM failed".into(),
            source: Some(Error::io_cause(std::io::Error::from_raw_os_error(libc::EPERM))),
        },
        crate::signal::Signal::Term,
    );
    assert!(matches!(&answer, Error::Unassessable { detail, .. } if detail == "the SIGTERM failed"));
    assert_eq!(codes_below(&answer), [Some(libc::EPERM), Some(libc::EACCES)]);
    assert_says_the_skip(&answer);

    for (signal, name) in SENT {
        let answer = failed(Error::Io(std::io::Error::from_raw_os_error(libc::EPERM)), signal);
        let Error::Unassessable { detail, .. } = &answer else {
            panic!("{answer:?}");
        };
        assert_names_only(detail, name);
        assert!(
            detail.contains(&format!("the {name} to the root through its {ROOT_HANDLE} failed")),
            "{detail}"
        );
        assert_eq!(codes_below(&answer), [Some(libc::EACCES), Some(libc::EPERM)]);
    }
}

/// A tree call that makes one send answers `Err` for a send that did not go out (not sent, or the
/// root had exited) and what the send answered for one that did.
///
/// Mutant: a `RootExited` is answered `Ok`, or a `Sent(Err)` loses its error.
#[skuld::test]
fn a_tree_calls_answer_is_the_sends_unless_nothing_was_sent() {
    use crate::error::Error;

    let error = |detail: &str| Error::Unassessable {
        detail: detail.to_owned(),
        source: None,
    };
    let detail = |answer: Result<(), Error>| match answer {
        Err(Error::Unassessable { detail, .. }) => detail,
        other => panic!("{other:?}"),
    };

    assert_eq!(
        detail(SendAnswer::NotSent(error("not sent"), crate::containment::UnsentKind::NotSent).into_tree_result()),
        "not sent"
    );
    assert_eq!(
        detail(SendAnswer::RootExited(error("exited")).into_tree_result()),
        "exited"
    );
    assert_eq!(
        detail(SendAnswer::Sent(Err(error("unverified"))).into_tree_result()),
        "unverified"
    );
    SendAnswer::Sent(Ok(()))
        .into_tree_result()
        .expect("a send that went out and checked");
}
