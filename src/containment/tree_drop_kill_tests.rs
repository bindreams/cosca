//! A drop's one kill of a contained tree is the tree's ([`Tree::kill`](super::Tree::kill)): nothing is sent
//! to the root after it, a tree this handle already killed is sent nothing again, and a root the kill did
//! not end is looked at once, never waited for. Every row drops a `Child` over a mechanism and a root of
//! stated answers.

use crate::child::owned::teardown::Disposition;
#[cfg(all(unix, feature = "tokio"))]
use crate::containment::dispatch::TeardownCaller;
use crate::containment::fake::FakeContains;
use crate::containment::Containment;
use crate::error::ChildFate;
use crate::os_process::child::ExitRecord;
use crate::os_process::fake::{FakeProcess, ReapAnswer};
use crate::test_child::over_fake::{child_with, root_looking, ABSENT_PID};
use crate::Child;

/// A root whose looks for its exit answer `reaps`, and whose handle sees it unreaped (Unix).
fn root_reaping(reaps: impl IntoIterator<Item = ReapAnswer>) -> FakeProcess {
    let root = root_looking([]).reaps(reaps);
    #[cfg(unix)]
    let root = root.peeks_always(|| Ok(crate::os_process::child::PeekOutcome::Running));
    root
}

/// The look that finds the root exited.
fn exited() -> ReapAnswer {
    ReapAnswer::Exited(ExitRecord::Status(std::process::ExitStatus::default()))
}

/// A drop whose tree's kill completed sends the root no kill of its own and reaps it: the tree's kill
/// ended it.
///
/// Mutant: the drop kills the root through its handle after the tree's kill (the backstop).
#[skuld::test]
fn a_drop_sends_the_root_no_kill_after_its_tree_kill() {
    let root = root_reaping([exited()]);
    let (fake, sends) = FakeContains::new(Containment::Session, false);
    let mut child = child_with(&root, fake);

    let remains = child.tear_down_dropped();

    assert_eq!(*sends.lock().unwrap(), ["kill"], "one kill of the tree");
    assert_eq!(
        root.signal_calls(),
        [],
        "nothing was sent to the root after the tree's kill"
    );
    assert_eq!(remains.fate, ChildFate::Reaped, "the root the kill ended was reaped");
}

/// A drop after a `kill_tree_timeout` that ran out with a member running does not wait for that member: the tree
/// is already killed, so the drop sends nothing and waits only for the root, which it reaps.
///
/// Mutant: the drop's kill of a killed tree waits for the members the earlier kill reached.
#[skuld::test]
fn a_drop_after_a_timed_out_tree_kill_does_not_wait_for_the_member_it_named() {
    use crate::identity::Liveness;
    use crate::os_process::fake::Answer;

    let (member, writer, id) = crate::test_child::over_fake::live_member();
    let root = root_looking([Answer::Running]).reaps([exited()]);
    #[cfg(unix)]
    let root = root.peeks_always(|| Ok(crate::os_process::child::PeekOutcome::Running));
    let (fake, sends) = FakeContains::new(Containment::Session, false);
    let mut child = child_with(&root, fake.reaching([id]));
    let timed_out = child.kill_tree_timeout(std::time::Duration::ZERO);
    assert!(
        matches!(&timed_out, Err(crate::error::Error::TimedOut { members, .. }) if members.first() == Some(&id)),
        "{timed_out:?}"
    );
    // A block the drop made on the member would end it here.
    let blocking = crate::wait::block_probe::on_blocking(move || drop(writer));

    let remains = child.tear_down_dropped();

    assert_eq!(id.is_alive(), Liveness::Alive, "the drop waited for the member");
    assert_eq!(
        *sends.lock().unwrap(),
        ["kill"],
        "the killed tree was sent nothing again"
    );
    assert_eq!(remains.fate, ChildFate::Reaped, "the root was reaped");
    // Ends the member: the hook, unrun, holds its stdin.
    drop(blocking);
    _ = member.wait();
}

/// A drop whose tree's kill completed without reaching the root (a process group's root that moved to
/// another group) sends the root nothing, looks at it once, does not wait for it, and warns that the tree's kill
/// is not known to have reached its pid.
///
/// Mutants: the drop kills the root through its handle; it waits for the root; it says the kill did not reach it.
#[skuld::test]
fn a_drop_whose_tree_kill_missed_the_root_looks_once_and_warns_with_its_pid() {
    crate::log_capture::install();
    let root = root_reaping([ReapAnswer::Running, exited()]);
    let (fake, _) = FakeContains::new(Containment::ProcessGroup, false);
    let mut child = child_with(&root, fake.missing_the_root());

    let mark = crate::log_capture::mark();
    let remains = child.tear_down_dropped();

    assert_eq!(root.signal_calls(), [], "nothing was sent to the root");
    assert_eq!(root.looks(), 1, "one look at the root, and no wait");
    assert!(matches!(remains.fate, ChildFate::Running { .. }), "{:?}", remains.fate);
    let warns = crate::log_capture::warns_since(mark, "");
    let why = if cfg!(windows) {
        "the tree's kill did not end it"
    } else {
        "the kill completed, and nothing shows the child among what it ended"
    };
    let said = format!("the tree's kill is not known to have reached child {ABSENT_PID} ({why})");
    assert!(warns.iter().any(|warn| warn.contains(&said)), "{warns:?}");
}

/// Unix: a drop whose tree's kill could not tell whether it reached the root (a process group's listing
/// after the send failed) sends the root nothing, looks at it once, does not wait for it, and warns that
/// the tree's kill is not known to have reached it, not that it was not killed. The kill's answer is said once.
///
/// Mutants: a reach not known is worded as not killed; the kill's answer is dropped, or said again as the reason
/// of the root's clause; the drop waits for the root.
#[cfg(unix)]
#[skuld::test]
fn a_drop_whose_tree_kill_could_not_tell_its_reach_says_so_and_does_not_wait() {
    use crate::containment::dispatch::{TreeKillOutcome, Unkilled};
    crate::log_capture::install();
    let unlisted = crate::error::Error::Unassessable {
        detail: "process group 7 could not be listed after SIGKILL".into(),
        source: None,
    };
    let root = root_reaping([ReapAnswer::Running, exited()]);
    let (fake, _) = FakeContains::new(Containment::ProcessGroup, false);
    let fake = fake
        .answering_kills([TreeKillOutcome::Ran(Err(Unkilled::from(unlisted)))])
        .unsure_of_the_root();
    let mut child = child_with(&root, fake);

    let mark = crate::log_capture::mark();
    let remains = child.tear_down_dropped();

    assert_eq!(root.signal_calls(), [], "nothing was sent to the root");
    assert_eq!(root.looks(), 1, "one look at the root, and no wait");
    assert!(matches!(remains.fate, ChildFate::Running { .. }), "{:?}", remains.fate);
    let warns = crate::log_capture::warns_since(mark, "");
    let said = format!("the tree's kill is not known to have reached child {ABSENT_PID} (the tree's kill failed)");
    assert!(
        matches!(warns.as_slice(), [warn] if warn.contains(&said)
            && warn.matches("process group 7 could not be listed").count() == 1),
        "{warns:?}"
    );
    assert!(!warns.iter().any(|warn| warn.contains("was not killed")), "{warns:?}");
}

/// A tree the teardown's kill cannot vouch for (the walk saw the root running, and killed it) may still have
/// members: a failed run's cleanup answers so, and so does a failed password write's (Unix), and neither warns.
///
/// Mutant: an unvouched tree adds nothing to the cleanup (its text reaches only the warn).
#[skuld::test]
fn an_unvouched_tree_is_in_the_cleanup() {
    use crate::containment::dispatch::{TreeKillOutcome, Unkilled};
    use crate::error::{Error, Failures};
    use crate::test_child::HandedBack;

    type TearDown = fn(Child) -> (ChildFate, Option<Failures>, HandedBack<()>);
    let rows: &[(&str, TearDown)] = &[
        ("a failed run", |child| {
            let (fate, cleanup, _, handed_back) =
                crate::test_child::tear_down_holding_parts(child, (), Disposition::HandBack);
            (fate, cleanup, handed_back)
        }),
        #[cfg(unix)]
        ("a failed password write", |child| {
            let (cleanup, fate, handed_back) = crate::child::front_kill_tests::failed_password_write(child, ());
            (fate, cleanup, handed_back)
        }),
    ];
    crate::log_capture::install();
    for (row, tear_down) in rows {
        let root = root_reaping([exited()]);
        let seen_running = Unkilled {
            members: Vec::new(),
            root: Some(Box::new(Error::MemberNotKilled {
                pid: ABSENT_PID,
                source: std::sync::Arc::new(Error::Unassessable {
                    detail: "seen running".into(),
                    source: None,
                }),
            })),
            process_unread: false,
        };
        let (fake, _) = FakeContains::new(Containment::TreeWalk, false);
        let fake = fake
            .answering_kills([TreeKillOutcome::Ran(Err(seen_running))])
            .reaching_the_root();
        let mut child = child_with(&root, fake);
        child.armed = true;

        let mark = crate::log_capture::mark();
        let (fate, cleanup, handed_back) = tear_down(child);

        assert!(handed_back.is_none(), "{row}: {fate:?}");
        assert_eq!(fate, ChildFate::Reaped, "{row}");
        let cleanup = cleanup.unwrap_or_else(|| panic!("{row}: the unvouched tree is in the cleanup"));
        assert_eq!(cleanup.iter().len(), 1, "{row}: {cleanup:?}");
        assert!(
            matches!(
                &**cleanup.first(),
                Error::Unassessable { detail, .. } if detail.contains("could not be vouched for")
            ),
            "{row}: {cleanup:?}"
        );
        let warns = crate::log_capture::warns_since(mark, "could not be vouched for");
        assert_eq!(warns, Vec::<String>::new(), "{row}");
    }
}

/// An outcome that leaves the root to its own kill in a drop, which no walk follows: the row's name, the outcome,
/// and the root's peek.
#[cfg(unix)]
type LeftToItsKill = (
    &'static str,
    crate::containment::dispatch::TreeKillOutcome,
    fn() -> crate::os_process::fake::PeekAnswer,
);

/// [`left_to_its_kill`] without the walk that found no root, which saw its exit.
#[cfg(unix)]
fn left_to_its_kill_unseen() -> impl Iterator<Item = LeftToItsKill> {
    use crate::containment::dispatch::TreeKillOutcome;
    left_to_its_kill()
        .into_iter()
        .filter(|(_, outcome, _)| !matches!(outcome, TreeKillOutcome::NoRoot(..)))
}

/// A walk that found no root, one not made, and a skip over a root whose own handle cannot say whether it was
/// reaped.
#[cfg(unix)]
fn left_to_its_kill() -> [LeftToItsKill; 3] {
    use crate::containment::dispatch::TreeKillOutcome;
    use crate::containment::{Skip, Why};
    use crate::os_process::child::PeekOutcome;
    use crate::os_process::fake::PeekAnswer;

    let running = || -> PeekAnswer { Ok(PeekOutcome::Running) };
    let unread = || -> PeekAnswer { Err(std::io::Error::other("forced peek failure")) };
    let unwalked = TreeKillOutcome::Unwalked(crate::error::Error::Unassessable {
        detail: "the process table could not be read".into(),
        source: None,
    });
    let skipped = TreeKillOutcome::Skipped(Skip {
        action: format!("walk the process table from the root's pid (root pid {ABSENT_PID})"),
        why: Why::untrusted(&crate::signal::RootState::of_peek(unread())),
        root_alone: false,
        no_holder_reached: false,
        holders: None,
    });
    [
        ("no root", TreeKillOutcome::NoRoot(ABSENT_PID, None), running),
        ("unwalked", unwalked, running),
        ("skip", skipped, unread),
    ]
}

/// What a drop left: the root's fate, what it warned, its failures, and the tree's state.
#[cfg(unix)]
type Dropped = (
    ChildFate,
    Vec<String>,
    Vec<String>,
    crate::containment::dispatch::TreeStatus,
);

/// Drops a child whose tree's kill is the row's and whose root's own kill answers `kill`. `looks` are the looks for
/// the exit of a root that refused it, and `reaps` the drop's own.
#[cfg(unix)]
fn drop_with_root_kill(
    (row, outcome, peek): LeftToItsKill,
    kill: crate::os_process::fake::SignalAnswer,
    looks: impl IntoIterator<Item = crate::os_process::fake::Answer>,
    reaps: impl IntoIterator<Item = ReapAnswer>,
) -> Dropped {
    crate::log_capture::install();
    let root = root_looking(looks).peeks_always(peek).signals([kill]).reaps(reaps);
    let (fake, _) = FakeContains::new(Containment::TreeWalk, false);
    let mut child = child_with(&root, fake.answering_kills([outcome]));

    let mark = crate::log_capture::mark();
    let remains = child.tear_down_dropped();

    assert_eq!(root.signal_calls(), [crate::signal::Sig::Kill], "{row}: one kill");
    (
        remains.fate,
        crate::log_capture::warns_since(mark, ""),
        failures_of(&remains),
        child.tree.state(),
    )
}

/// Each failure of `remains`, in full.
#[cfg(unix)]
fn failures_of(remains: &crate::child::owned::teardown::Remains) -> Vec<String> {
    remains
        .failures
        .iter()
        .flat_map(|failures| failures.iter())
        .map(|failure| crate::error::Report(&**failure).to_string())
        .collect()
}

/// Unix: a root whose exit a wait recorded and that something else then reaped stays `Gone` in a drop, whichever kill
/// the drop makes, and is sent nothing.
///
/// Mutant: the drop reaps a root whose exit is recorded without asking whose it is.
#[cfg(unix)]
#[skuld::test]
fn a_drop_over_a_recorded_exit_that_was_reaped_elsewhere_is_gone() {
    use crate::containment::dispatch::TreeKillOutcome;
    use crate::os_process::child::{Foreign, PeekOutcome};
    use crate::test_child::over_fake::child_over;

    let contained = |root: &FakeProcess, outcome| {
        let (fake, _) = FakeContains::new(Containment::TreeWalk, false);
        child_with(root, fake.answering_kills([outcome]))
    };
    type Made<'a> = &'a dyn Fn(&FakeProcess) -> Child;
    let rows: [(&str, Made<'_>); 3] = [
        ("no tree", &child_over),
        ("a tree's kill", &|root| contained(root, TreeKillOutcome::Ran(Ok(())))),
        ("a walk that found no root", &|root| {
            contained(root, TreeKillOutcome::NoRoot(ABSENT_PID, None))
        }),
    ];
    for (row, made) in rows {
        let root = root_looking([])
            .peeks_always(|| Ok(PeekOutcome::Foreign(Foreign::Gone)))
            .reaps([exited()]);
        let mut child = made(&root);
        child.proc.wait(None).expect("the exit is recorded");

        let remains = child.tear_down_dropped();

        assert_eq!(remains.fate, ChildFate::Gone, "{row}");
        assert_eq!(root.signal_calls(), [], "{row}: nothing was sent");
    }
}

/// Unix: a skipped kill leaves the root to its own, which the OS refuses, of a root known to have ended: recorded
/// ended before, or reaped elsewhere when the skip was decided. The refusal changes nothing: it is no failure of the
/// drop, and is said once, at `debug`.
///
/// Mutants, for each: the refusal is dropped unsaid; it is among the failures.
#[cfg(unix)]
#[skuld::test]
fn a_refused_kill_of_a_root_known_to_have_ended_is_said_at_debug() {
    use crate::containment::dispatch::TreeKillOutcome;
    use crate::containment::{Refusal, Skip, Why};
    use crate::os_process::child::PeekOutcome;
    use crate::os_process::fake::failed_signal;

    crate::log_capture::install();
    let unread = || {
        Why::untrusted(&crate::signal::RootState::of_peek(Err(std::io::Error::other(
            "no peek",
        ))))
    };
    let rows: [(&str, Why, bool, ChildFate); 2] = [
        ("recorded ended", unread(), true, ChildFate::Reaped),
        (
            "not ours",
            Why::MayNameAnother(Refusal::Unpinned(ABSENT_PID), None),
            false,
            ChildFate::Gone,
        ),
    ];
    for (row, why, recorded, fate) in rows {
        let skip = Skip {
            action: format!("signal its process group (pgid {ABSENT_PID})"),
            why,
            root_alone: true,
            no_holder_reached: false,
            holders: None,
        };
        let root = root_looking([crate::os_process::fake::Answer::Running])
            .peeks_always(|| Ok(PeekOutcome::Running))
            .signals([failed_signal(libc::EPERM)])
            .reaps(recorded.then(exited));
        let (fake, _) = FakeContains::new(Containment::ProcessGroup, false);
        let mut child = child_with(&root, fake.answering_kills([TreeKillOutcome::Skipped(skip)]));
        if recorded {
            child.proc.exit().record_certain();
        }
        let mark = crate::log_capture::mark();

        let remains = child.tear_down_dropped();

        assert_eq!(remains.fate, fate, "{row}");
        let refusal = std::io::Error::from_raw_os_error(libc::EPERM).to_string();
        let failures = failures_of(&remains);
        assert!(
            !failures.iter().any(|failure| failure.contains(&refusal)),
            "{row}: {failures:?}"
        );
        let said = crate::log_capture::records_since_on_current_thread(mark, &refusal);
        assert!(matches!(said.as_slice(), [(log::Level::Debug, _)]), "{row}: {said:?}");
    }
}

/// Unix: the root's own kill is refused, and the root has exited (a zombie of another user's keeps its
/// credentials). That is no failed kill: the drop reaps the root, and says, returns and settles what it does where
/// the kill itself found the exit.
///
/// Mutants, for each way a tree's kill leaves the root to its own: the refusal is the tree's failure; it un-vouches
/// the tree; the exit is not recorded, so the drop looks once instead of reaping.
#[cfg(unix)]
#[skuld::test]
fn a_drop_whose_root_refuses_its_kill_and_has_exited_reaps_it_and_reports_no_failed_kill() {
    use crate::os_process::fake::{failed_signal, Answer};
    use crate::signal::Sent;

    for (refusing, finding) in left_to_its_kill().into_iter().zip(left_to_its_kill()) {
        let row = refusing.0;
        let refused = drop_with_root_kill(refusing, failed_signal(libc::EPERM), [Answer::Exited], [exited()]);
        let found = drop_with_root_kill(finding, Ok(Sent::Exited), [], [exited()]);

        assert_eq!(refused.0, ChildFate::Reaped, "{row}: {refused:?}");
        assert_eq!(refused, found, "{row}");
    }
}

/// Unix: the same refusal by a root that still runs is the kill's failure: the drop warns of it once, with the
/// root's pid, returns it, and leaves the root.
///
/// Mutant: every refusal is taken as an exited root's.
#[cfg(unix)]
#[skuld::test]
fn a_drop_whose_running_root_refuses_its_kill_reports_it() {
    use crate::os_process::fake::{failed_signal, Answer};

    let refusal = crate::error::io_said(std::io::Error::from_raw_os_error(libc::EPERM));
    for outcome in left_to_its_kill_unseen() {
        let row = outcome.0;
        let (fate, warns, failures, _) = drop_with_root_kill(
            outcome,
            failed_signal(libc::EPERM),
            [Answer::Running],
            [ReapAnswer::Running, exited()],
        );

        assert!(matches!(fate, ChildFate::Running { .. }), "{row}: {fate:?}");
        assert!(
            matches!(warns.as_slice(), [warn] if warn.contains(&refusal) && warn.contains(&ABSENT_PID.to_string())),
            "{row}: {warns:?}"
        );
        assert!(
            failures.iter().any(|failure| failure.contains(&refusal)),
            "{row}: {failures:?}"
        );
    }
}

/// Unix: a drop whose walk was not made says what was killed in its place: the members the tree held, by identity,
/// if it held any, and the root, through its handle, if that kill was delivered. The `detail` of a failed run's
/// error says the same.
///
/// Mutants: a root that refused its kill is said to be killed; members killed beside such a root go unsaid; a tree
/// that held none is said to have had members killed; the error's `detail` does not say it.
#[cfg(unix)]
#[skuld::test]
fn a_drop_whose_walk_was_not_made_says_what_it_killed_instead() {
    use crate::identity::{Key, ProcessId};
    use crate::os_process::fake::{failed_signal, Answer};
    use crate::signal::Sent;

    const MEMBERS: &str = "; the members this handle held were killed by identity (pid 77, 78)";
    const ROOT: &str = "the root is killed regardless, so its other descendants may be orphaned";
    crate::log_capture::install();
    let held = [77, 78].map(|pid| ProcessId::from_parts_for_test(pid, Key::for_test(1)));
    let rows: [(&[ProcessId], bool, Option<String>); 4] = [
        (&held, true, Some(format!("{MEMBERS}, and {ROOT}"))),
        (&[], true, Some(format!("; {ROOT}"))),
        (&held, false, Some(MEMBERS.to_owned())),
        (&[], false, None),
    ];
    for (members, delivered, said) in rows {
        let row = (members.len(), delivered);
        let unwalked = || {
            let root = root_reaping(if delivered {
                vec![exited()]
            } else {
                vec![ReapAnswer::Running, exited()]
            })
            .signals([if delivered {
                Ok(Sent::Delivered)
            } else {
                failed_signal(libc::EPERM)
            }])
            .exits([Answer::Running]);
            let (fake, _) = FakeContains::new(Containment::TreeWalk, false);
            let child = child_with(&root, fake.unwalked().killing_again(members.iter().copied()));
            (root, child)
        };
        let (root, mut child) = unwalked();

        let mark = crate::log_capture::mark();
        _ = child.tear_down_dropped();

        assert_eq!(root.signal_calls(), [crate::signal::Sig::Kill], "{row:?}: one kill");
        let warns = crate::log_capture::warns_since(mark, "");
        let [warn] = warns.as_slice() else {
            panic!("{row:?}: {warns:?}");
        };
        assert!(warn.contains("the process table could not be read"), "{row:?}: {warn}");
        match &said {
            Some(said) => assert!(warn.contains(said.as_str()), "{row:?}: {warn}"),
            None => assert!(!warn.contains("killed by identity"), "{row:?}: {warn}"),
        }
        assert_eq!(warn.contains("killed regardless"), delivered, "{row:?}: {warn}");
        assert_eq!(
            warn.contains("killed by identity"),
            !members.is_empty(),
            "{row:?}: {warn}"
        );

        let (_root, mut child) = unwalked();
        child.armed = true;
        let (_, _, detail, _) = crate::test_child::tear_down_holding_parts(child, (), Disposition::Leave);
        let detail = detail.unwrap_or_default();
        // The report joins it to the tree's own words.
        let said = said.as_deref().map(|said| said.trim_start_matches("; "));
        assert!(said.is_none_or(|said| detail.contains(said)), "{row:?}: {detail}");
        assert_eq!(detail.contains("killed regardless"), delivered, "{row:?}: {detail}");
        assert_eq!(
            detail.contains("killed by identity"),
            !members.is_empty(),
            "{row:?}: {detail}"
        );
    }
}

/// Unix: the rule saw a front exited, its kill is then refused, and any further look would fail. The exit that was
/// seen stays true: the drop settles, returns and says what it does where the kill itself found the exit.
///
/// Mutant: the root of the drop's kill reads its exit again, though the rule saw it.
#[cfg(unix)]
#[skuld::test]
fn a_drop_of_a_front_the_rule_saw_exited_does_not_look_again_when_its_kill_is_refused() {
    use crate::os_process::child::PeekOutcome;
    use crate::os_process::fake::{failed_signal, Answer, SignalAnswer};
    use crate::signal::Sent;

    crate::log_capture::install();
    let dropped = |(row, outcome, peek): LeftToItsKill, kill: SignalAnswer| {
        let root = root_looking([Answer::Err(std::io::ErrorKind::InvalidData)])
            .peeks([Ok(PeekOutcome::Exit(ExitRecord::Status(Default::default())))])
            .peeks_always(peek)
            .signals([kill])
            .reaps([exited()]);
        let (fake, _) = FakeContains::new(Containment::TreeWalk, false);
        let mut child = crate::test_child::over_fake::front_with(&root, fake.answering_kills([outcome]));
        let mark = crate::log_capture::mark();
        let remains = child.tear_down_dropped();
        assert_eq!(root.signal_calls(), [crate::signal::Sig::Kill], "{row}: one kill");
        let dropped: Dropped = (
            remains.fate,
            crate::log_capture::warns_since(mark, ""),
            failures_of(&remains),
            child.tree.state(),
        );
        (dropped, child.proc.exit().is_certain())
    };
    for (refusing, finding) in left_to_its_kill().into_iter().zip(left_to_its_kill()) {
        let row = refusing.0;
        let (refused, ended) = dropped(refusing, failed_signal(libc::EPERM));
        let (found, _) = dropped(finding, Ok(Sent::Exited));

        assert!(ended, "{row}: the root is recorded ended: {refused:?}");
        assert_eq!(refused.0, ChildFate::Reaped, "{row}: {refused:?}");
        assert_eq!(refused, found, "{row}");
    }
}

/// Unix: the walk found no root, so it saw the root's exit; the root's own kill is refused, and any further look would
/// fail. The exit that was seen stays true: the root is recorded ended, and nothing says a kill failed.
///
/// Mutant: the root is looked at again after its refusal.
#[cfg(unix)]
#[skuld::test]
fn a_drop_whose_walk_found_no_root_does_not_look_again_when_its_kill_is_refused() {
    use crate::containment::dispatch::TreeKillOutcome;
    use crate::os_process::fake::{failed_signal, Answer};

    let root = root_looking([Answer::Err(std::io::ErrorKind::InvalidData)])
        .peeks_always(|| Ok(crate::os_process::child::PeekOutcome::Running))
        .signals([failed_signal(libc::EPERM)])
        .reaps([exited()]);
    let (fake, _) = FakeContains::new(Containment::TreeWalk, false);
    let no_root = TreeKillOutcome::NoRoot(ABSENT_PID, None);
    let mut child = child_with(&root, fake.answering_kills([no_root]));

    let remains = child.tear_down_dropped();

    assert_eq!(root.signal_calls(), [crate::signal::Sig::Kill], "one kill");
    let refusal = crate::error::io_said(std::io::Error::from_raw_os_error(libc::EPERM));
    let failures = failures_of(&remains);
    assert!(
        !failures.iter().any(|failure| failure.contains(&refusal)),
        "{failures:?}"
    );
    assert!(child.proc.exit().is_certain(), "the root's record");
    assert_eq!(remains.fate, ChildFate::Reaped);
}

/// Unix: nothing saw the root exit, its kill is refused, and the look whether it has exited fails. The refusal is the
/// answer, alone: the warn and the failures name it and not the look, whose error is one debug line.
///
/// Mutants: the look's error is dropped without a line; a look that failed is taken as an exit.
#[cfg(unix)]
#[skuld::test]
fn a_drop_whose_look_after_a_refused_kill_fails_answers_the_refusal_alone_and_logs_the_look() {
    use crate::elevation::Backend;
    use crate::os_process::fake::{failed_signal, Answer};
    use crate::test_child::over_fake::elevated_with;

    crate::log_capture::install();
    let refusal = crate::error::io_said(std::io::Error::from_raw_os_error(libc::EPERM));
    let look = crate::error::io_said(std::io::Error::from(std::io::ErrorKind::InvalidData));
    // This process's own child, whose refusal is the OS's error, and another user's, whose is `Unkillable`.
    for elevated in [false, true] {
        for (row, outcome, peek) in left_to_its_kill_unseen() {
            let row = format!("{row}, elevated: {elevated}");
            let root = root_looking([Answer::Err(std::io::ErrorKind::InvalidData)])
                .peeks_always(peek)
                .signals([failed_signal(libc::EPERM)])
                .reaps([ReapAnswer::Running, exited()]);
            let (fake, _) = FakeContains::new(Containment::TreeWalk, false);
            let fake = fake.answering_kills([outcome]);
            let mut child = if elevated {
                elevated_with(Backend::Pkexec, &root, fake)
            } else {
                child_with(&root, fake)
            };

            let mark = crate::log_capture::mark();
            let remains = child.tear_down_dropped();

            assert!(
                matches!(remains.fate, ChildFate::Running { .. }),
                "{row}: {:?}",
                remains.fate
            );
            assert!(!child.proc.exit().is_certain(), "{row}: nothing shows the root ended");
            let warns = crate::log_capture::warns_since(mark, "");
            assert!(
                matches!(warns.as_slice(), [warn] if warn.contains(&refusal) && !warn.contains(&look)),
                "{row}: {warns:?}"
            );
            let failures = failures_of(&remains);
            assert!(
                failures.iter().any(|text| text.contains(&refusal)),
                "{row}: {failures:?}"
            );
            assert!(!failures.iter().any(|text| text.contains(&look)), "{row}: {failures:?}");
            let lines = crate::log_capture::records_since_on_current_thread(mark, "could not be looked at");
            assert!(
                matches!(lines.as_slice(), [(log::Level::Debug, line)] if line.contains(&look) && line.contains(&refusal)),
                "{row}: {lines:?}"
            );
        }
    }
}

/// Unix: a front whose cgroup's kill was its only one, and failed. The failure is the tree's whatever became of the
/// front: the warn and the failures each say it once. Only a front the look finds running is said to be left running,
/// and that clause does not repeat the failure. After a kill that worked there is nothing to say.
///
/// Mutants: the failure is the front's, so it goes with a front that has exited or been reaped; the front's clause
/// repeats it.
#[cfg(unix)]
#[skuld::test]
fn a_failed_cgroup_kill_in_a_drop_is_the_trees_failure_whatever_became_of_the_front() {
    use crate::containment::dispatch::{TreeKillOutcome, Unkilled};
    use crate::os_process::child::{Foreign, PeekOutcome};
    use crate::os_process::fake::PeekAnswer;
    use crate::test_child::over_fake::front_with;

    const FAILED: &str = "process containment failed: the kernel refused the write of leaf/cgroup.kill";
    crate::log_capture::install();
    let running = || -> PeekAnswer { Ok(PeekOutcome::Running) };
    let reaped = || -> PeekAnswer { Ok(PeekOutcome::Foreign(Foreign::Gone)) };
    let gone = ReapAnswer::Foreign(Foreign::Gone);
    let id = crate::identity::ProcessId::from_parts_for_test(ABSENT_PID, crate::identity::Key::for_test(1));
    let left = ChildFate::Running { id: Some(id) };
    // The row, whether the kill failed, the view's peek, the looks after the kill, and the front's fate.
    type Row = (&'static str, bool, fn() -> PeekAnswer, Vec<ReapAnswer>, ChildFate);
    let rows: [Row; 5] = [
        ("running", true, running, vec![ReapAnswer::Running, exited()], left),
        ("exited at the look", true, running, vec![exited()], ChildFate::Reaped),
        ("reaped at the look", true, running, vec![gone], ChildFate::Gone),
        ("reaped before the view", true, reaped, vec![], ChildFate::Gone),
        ("reaped, the kill worked", false, reaped, vec![], ChildFate::Gone),
    ];
    let (mut got, mut want) = (Vec::new(), Vec::new());
    for (row, failed, view, looks, fate) in rows {
        let refused = || {
            Unkilled::from(crate::error::Error::Containment {
                detail: "the kernel refused the write of leaf/cgroup.kill".into(),
                source: None,
            })
        };
        let outcome = TreeKillOutcome::Ran(if failed { Err(refused()) } else { Ok(()) });
        // The rule's read comes before the view's.
        let root = root_looking([]).peeks([running()]).peeks_always(view).reaps(looks);
        let (fake, sends) = FakeContains::new(Containment::CgroupV2, true);
        let mut child = front_with(&root, fake.answering_kills([outcome]));

        let mark = crate::log_capture::mark();
        let remains = child.tear_down_dropped();

        let kills = sends.lock().unwrap().iter().filter(|send| **send == "kill").count();
        assert_eq!(kills, 1, "{row}: one kill of the leaf");
        assert_eq!(root.signal_calls(), [], "{row}: nothing was sent to the front");
        let mut said = format!("Child::drop: contained-tree teardown did not fully succeed: {FAILED}");
        if fate == left {
            said.push_str(&format!(
                "; elevation front pid {ABSENT_PID} is left running and unreaped: its cgroup was not killed, and it \
                 was sent no kill of its own, as it is {}; the elevated program may be running",
                crate::elevation::front::what_it_is(crate::elevation::front::Front::Sudo)
            ));
        }
        let (warned, failures) = if failed {
            (vec![said], vec![FAILED.to_owned()])
        } else {
            (vec![], vec![])
        };
        want.push((row, fate, warned, failures));
        let warns = crate::log_capture::warns_since(mark, "");
        got.push((row, remains.fate, warns, failures_of(&remains)));
    }
    assert_eq!(got, want);
}

/// A drop over a tree this handle already killed sends nothing: not to the tree, and not to the root.
///
/// Mutant: the drop sends the tree's kill again, or kills the root through its handle.
#[skuld::test]
fn a_drop_over_a_tree_already_killed_sends_nothing() {
    let root = root_reaping([exited(), exited()]);
    let (fake, sends) = FakeContains::new(Containment::Session, false);
    let mut child = child_with(&root, fake);
    child.send_kill_tree().expect("the mechanism's kill completed");

    _ = child.tear_down_dropped();

    assert_eq!(*sends.lock().unwrap(), ["kill"], "the drop sent the tree nothing");
    assert_eq!(root.signal_calls(), [], "the drop sent the root nothing");
}

/// Unix: a skip whose root's number is untrusted names the tree by nothing. In a drop, which no walk
/// follows, that skip's one send reaches a root this process pins through its handle: an `Unknown` root
/// (a failed read) is still its unreaped child, killed and then reaped. An `Unpinned` root is not this
/// process's to signal, and `kill_tree`, which a walk can follow, sends the root nothing either way.
///
/// Mutants: a skip that does not leave the root alone sends the root nothing in a call no walk follows;
/// every untrusted root is killed; the kill is sent in a call a walk can follow.
#[cfg(unix)]
#[skuld::test]
fn a_drop_over_an_untrusted_skip_kills_a_root_it_pins_through_its_handle() {
    use crate::containment::dispatch::TreeKillOutcome;
    use crate::containment::{Skip, Why};
    use crate::os_process::child::{Foreign, PeekOutcome};
    use crate::os_process::fake::PeekAnswer;
    use crate::signal::{RootState, Sent, Sig};

    let failed = || -> PeekAnswer { Err(std::io::Error::other("forced peek failure")) };
    let orphaned = || -> PeekAnswer { Ok(PeekOutcome::Foreign(Foreign::Orphaned)) };
    // The root's own peek, which the skip's reason states the same way; and the drop's looks: exited
    // after its kill, else running. `kill_tree`'s one look for a walk to follow sees it running.
    //
    // The row, the root's peek, whether it is a drop (else `kill_tree`), the kills sent the root, its looks.
    type Row<'a> = (&'a str, fn() -> PeekAnswer, bool, &'a [Sig], fn() -> Vec<ReapAnswer>);
    let rows: [Row<'_>; 4] = [
        ("unknown, drop", failed, true, &[Sig::Kill], || vec![exited()]),
        ("unpinned, drop", orphaned, true, &[], || vec![ReapAnswer::Running]),
        ("unknown, kill_tree", failed, false, &[], || {
            vec![ReapAnswer::Running, exited()]
        }),
        ("unpinned, kill_tree", orphaned, false, &[], || {
            vec![ReapAnswer::Running, exited()]
        }),
    ];
    for (row, peek, drop, killed, looks) in rows {
        let skip = Skip {
            action: format!("walk the process table from the root's pid (root pid {ABSENT_PID})"),
            why: Why::untrusted(&RootState::of_peek(peek())),
            root_alone: false,
            no_holder_reached: false,
            holders: None,
        };
        let root = root_looking((!drop).then_some(crate::os_process::fake::Answer::Running))
            .reaps(looks())
            .peeks_always(peek)
            .signals([Ok(Sent::Delivered)]);
        let (fake, _) = FakeContains::new(Containment::TreeWalk, false);
        let mut child = child_with(&root, fake.answering_kills([TreeKillOutcome::Skipped(skip)]));

        if drop {
            let remains = child.tear_down_dropped();
            if !killed.is_empty() {
                assert_eq!(
                    remains.fate,
                    ChildFate::Reaped,
                    "{row}: the root its kill ended was reaped"
                );
            }
        } else {
            _ = child.kill_tree();
        }

        assert_eq!(root.signal_calls(), killed, "{row}: the root's kill through its handle");
    }
}

/// What a marker's holders-only kill did with a root whose state could not be read, and the kills a drop then sends it.
#[cfg(unix)]
struct HoldersOnlyRow {
    name: &'static str,
    /// States the reach on the mechanism.
    reach: fn(FakeContains) -> FakeContains,
    /// Whether the kill left the root, which is then its holders' error.
    left: bool,
    killed: &'static [crate::signal::Sig],
}

#[cfg(unix)]
const HOLDERS_ONLY_ROWS: [HoldersOnlyRow; 5] = [
    HoldersOnlyRow {
        name: "delivered",
        reach: FakeContains::reaching_the_root,
        left: false,
        killed: &[],
    },
    HoldersOnlyRow {
        name: "it had ended",
        reach: FakeContains::finding_the_root_ended,
        left: false,
        killed: &[],
    },
    HoldersOnlyRow {
        name: "its send failed",
        reach: FakeContains::failing_the_roots_send,
        left: true,
        killed: &[],
    },
    HoldersOnlyRow {
        name: "not among the holders",
        reach: FakeContains::missing_the_root,
        left: false,
        killed: &[crate::signal::Sig::Kill],
    },
    HoldersOnlyRow {
        name: "no send was tried",
        reach: FakeContains::unsure_of_the_root,
        left: true,
        killed: &[crate::signal::Sig::Kill],
    },
];

#[cfg(unix)]
impl HoldersOnlyRow {
    const LEFT: &'static str = "the sweep left the root";

    /// A child whose mechanism's kill skips what the root's number names and answers this row, and its root.
    fn child(&self) -> (Child, FakeProcess) {
        use crate::containment::dispatch::TreeKillOutcome;
        use crate::containment::{Skip, Why};
        use crate::signal::{RootState, Sent};

        let unread = || std::io::Error::other("forced peek failure");
        let left = self.left.then(|| crate::error::Error::Containment {
            detail: Self::LEFT.to_owned(),
            source: None,
        });
        let skip = Skip {
            action: "kill its process group (pgid 7)".to_owned(),
            why: Why::untrusted(&RootState::Unknown(std::sync::Arc::new(unread()))),
            root_alone: false,
            no_holder_reached: false,
            holders: Some(left.map_or(Ok(()), Err)),
        };
        let root = root_looking([])
            .reaps([exited()])
            .peeks_always(move || Err(unread()))
            .signals([Ok(Sent::Delivered)]);
        let (fake, _) = FakeContains::new(Containment::FdMarker, false);
        let fake = (self.reach)(fake.answering_kills([TreeKillOutcome::Skipped(skip)]));
        (child_with(&root, fake), root)
    }

    #[track_caller]
    fn assert_dropped(&self, root: &FakeProcess, warns: &[String]) {
        let name = self.name;
        assert_eq!(root.signal_calls(), self.killed, "{name}");
        let said: usize = warns.iter().map(|warn| warn.matches(Self::LEFT).count()).sum();
        assert_eq!(said, usize::from(self.left), "{name}: {warns:?}");
    }
}

/// A drop over a marker's holders-only kill sends the root a kill through its handle only where that kill tried none:
/// a root it reached or found ended, and one whose own send was refused or failed, take no second one. What the kill
/// left is in the drop's warn, once.
///
/// Mutants: the drop asks whether the kill reached the root, so a root that refused is sent a second kill; a root found
/// ended reads as one not tried.
#[cfg(unix)]
#[skuld::test]
fn a_drop_sends_a_root_that_its_holders_kill_tried_no_second_kill() {
    crate::log_capture::install();
    for row in &HOLDERS_ONLY_ROWS {
        let (mut child, root) = row.child();
        let mark = crate::log_capture::mark();

        _ = child.tear_down_dropped();

        row.assert_dropped(&root, &crate::log_capture::warns_since(mark, ""));
    }
}

/// [`a_drop_sends_a_root_that_its_holders_kill_tried_no_second_kill`], for the teardown that awaits the root.
#[cfg(all(unix, feature = "tokio"))]
#[skuld::test]
async fn an_async_teardown_sends_a_root_that_its_holders_kill_tried_no_second_kill() {
    crate::log_capture::install();
    for row in &HOLDERS_ONLY_ROWS {
        let (mut child, root) = row.child();
        let mark = crate::log_capture::mark();

        child
            .tear_down_awaiting(TeardownCaller::Drop, Disposition::Leave)
            .await
            .warn_dropped(Disposition::Leave);

        row.assert_dropped(&root, &crate::log_capture::warns_since(mark, ""));
    }
}

/// Windows: a drop whose job's kill failed sends the root nothing and counts it killed, not running: the
/// job's close, which follows, ends it. One warn says so.
///
/// Mutants: the drop kills the root through its handle; it reports the root running and uncollected; the warn
/// omits the job's close.
#[cfg(windows)]
#[skuld::test]
fn a_drop_whose_job_kill_failed_says_the_jobs_close_ends_the_child() {
    use crate::containment::dispatch::{TreeKillOutcome, Unkilled};
    crate::log_capture::install();
    let failed = crate::error::Error::Containment {
        detail: "TerminateJobObject failed".into(),
        source: None,
    };
    // A look at the root would see it running.
    let root = root_reaping([ReapAnswer::Running]);
    let (fake, _) = FakeContains::new(Containment::JobObject, false);
    let mut child = child_with(
        &root,
        fake.ended_by_its_close()
            .answering_kills([TreeKillOutcome::Ran(Err(Unkilled::from(failed)))]),
    );

    let mark = crate::log_capture::mark();
    let remains = child.tear_down_dropped();

    assert_eq!(root.signal_calls(), [], "nothing was sent to the root");
    assert_eq!(remains.fate, ChildFate::Killed);
    assert!(!remains.uncollected, "nothing is left to hand back");
    let warns = crate::log_capture::warns_since(mark, "");
    assert_eq!(warns.len(), 1, "{warns:?}");
    let ends = format!("the job's close ends child {ABSENT_PID}");
    assert!(warns[0].contains(&ends), "{warns:?}");
}
