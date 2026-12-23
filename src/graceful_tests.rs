//! Unit tests for the policies a graceful shutdown applies to the answers of its waits.

use std::cell::Cell;

use super::{after_grace, after_tree_grace, watch_tree, TreeWatch};
use crate::child::graceful::shutdown::run_ready;
use crate::containment::mechanism::Members;
use crate::containment::tree_kill::Unnamed;
use crate::error::{said, Error};
use crate::identity::ProcessId;

/// The call a pure policy row names, as a caller's `graceful_shutdown_tree(pid)` does.
const CALL: &str = "graceful_shutdown_tree(7)";

fn io_error(msg: &str) -> Error {
    Error::Io(std::io::Error::other(msg.to_owned()))
}

/// Runs `policy` with a closure that counts its calls and returns `result`; returns the policy's
/// result and the call count.
fn counted(
    result: Result<(), Error>,
    policy: impl FnOnce(&mut dyn FnMut() -> Result<(), Error>) -> Result<(), Error>,
) -> (Result<(), Error>, u32) {
    let calls = Cell::new(0);
    let mut result = Some(result);
    let out = policy(&mut || {
        calls.set(calls.get() + 1);
        result.take().expect("called at most once")
    });
    (out, calls.get())
}

fn message(r: Result<(), Error>) -> String {
    said(&r.expect_err("an error"))
}

// after_grace / after_tree_grace =====
// Pure: the policy takes the watch result and one closure, so no process is involved.

fn call() -> String {
    CALL.to_owned()
}

/// `after_grace`, then the watch failure it hands back surfaced, as a call with nothing after the kill does.
fn grace_surfacing(watch: Result<bool, Error>, kill: &mut dyn FnMut() -> Result<(), Error>) -> Result<(), Error> {
    after_grace(call, watch, kill)?.map_or(Ok(()), Err)
}

/// The watch failure is handed back to the caller, not surfaced, once the kill is done: the lone core
/// reaps before it answers.
///
/// Mutant: `after_grace` surfaces the watch failure itself.
#[skuld::test]
fn after_grace_hands_back_the_watch_error_once_the_kill_is_done() {
    let (out, kills) = counted(Ok(()), |k| {
        let handed = after_grace(call, Err(io_error("watch")), k).expect("the kill succeeded");
        assert!(message(handed.map_or(Ok(()), Err)).contains("watch"));
        Ok(())
    });
    out.expect("handed back");
    assert_eq!(kills, 1);
}

/// The call's label is built for a kill error only.
///
/// Mutant: the label is built whatever happens.
#[skuld::test]
fn after_grace_builds_the_label_for_a_kill_error_only() {
    let (out, _) = counted(Ok(()), |k| {
        after_grace(|| panic!("the label was built"), Ok(false), k)?;
        Ok(())
    });
    out.expect("no kill error");
}

#[skuld::test]
fn after_grace_is_done_without_a_kill_when_the_process_exited_in_grace() {
    let (out, kills) = counted(Ok(()), |k| grace_surfacing(Ok(true), k));
    out.expect("exited in grace is done");
    assert_eq!(kills, 0);
}

#[skuld::test]
fn after_grace_kills_when_the_grace_ran_out() {
    let (out, kills) = counted(Ok(()), |k| grace_surfacing(Ok(false), k));
    out.expect("a successful kill is done");
    assert_eq!(kills, 1);
}

#[skuld::test]
fn after_grace_kills_then_reports_the_watch_error() {
    let (out, kills) = counted(Ok(()), |k| grace_surfacing(Err(io_error("watch")), k));
    assert!(message(out).contains("watch"));
    assert_eq!(kills, 1, "an unobservable grace escalates");
}

/// The texts of the failures below a slot variant's cause.
fn failures_below(error: &Error) -> Vec<String> {
    error
        .failures_below()
        .into_iter()
        .map(|failure| said(failure))
        .collect()
}

/// A failure that has a slot, with nothing below it.
fn containment(detail: &str) -> Error {
    Error::Containment {
        detail: detail.to_owned(),
        source: None,
    }
}

// A kill's `Io` is the answer at every count, with its OS code: nothing's meaning covers a refused
// kill but the refusal itself. The grace wait's failure is logged at warn, not carried.
#[skuld::test]
fn after_grace_an_io_kill_error_stays_the_answer_and_the_watch_error_is_a_warn() {
    crate::log_capture::install();
    let mark = crate::log_capture::mark();
    let (out, kills) = counted(Err(io_error("kill")), |k| grace_surfacing(Err(io_error("watch")), k));
    assert!(matches!(&out, Err(Error::Io(e)) if e.to_string() == "kill"), "{out:?}");
    assert_eq!(kills, 1);
    let logged = crate::log_capture::records_since_on_current_thread(mark, "watch");
    assert!(
        matches!(&logged[..], [(log::Level::Warn, line)] if line.starts_with(CALL)),
        "the warn names the caller's call: {logged:?}"
    );
}

// With no watch failure the kill's error is returned as it is: a raw `Io` keeps its code.
#[skuld::test]
fn after_grace_a_lone_kill_error_stays_as_it_is() {
    let (out, _) = counted(Err(io_error("kill")), |k| grace_surfacing(Ok(false), k));
    assert!(matches!(out, Err(Error::Io(_))), "{out:?}");
}

// A kill error that has a slot keeps its variant, with the watch failure as its cause.
#[skuld::test]
fn after_grace_a_kill_error_with_a_slot_keeps_its_variant() {
    let (out, _) = counted(Err(containment("kill")), |k| grace_surfacing(Err(io_error("watch")), k));
    assert!(
        matches!(&out, Err(Error::Containment { detail, source: Some(cause) })
            if detail == "kill" && said(cause) == crate::error::io_said("watch")),
        "{out:?}"
    );
}

#[skuld::test]
fn after_tree_grace_sweeps_even_when_the_root_exited() {
    let (out, sweeps) = counted(Ok(()), |s| after_tree_grace(CALL, None, s));
    out.expect("a successful sweep is done");
    assert_eq!(sweeps, 1);
}

#[skuld::test]
fn after_tree_grace_an_io_sweep_error_stays_the_answer_and_the_watch_error_is_a_warn() {
    crate::log_capture::install();
    let mark = crate::log_capture::mark();
    let (out, sweeps) = counted(Err(io_error("sweep")), |s| {
        after_tree_grace(CALL, Some(io_error("watch")), s)
    });
    assert!(matches!(&out, Err(Error::Io(e)) if e.to_string() == "sweep"), "{out:?}");
    assert_eq!(sweeps, 1);
    let logged = crate::log_capture::records_since_on_current_thread(mark, "watch");
    assert!(matches!(&logged[..], [(log::Level::Warn, _)]), "{logged:?}");
}

// A sweep that left members has a slot for the call's other failures: they are its `others`, in the
// order given, and not members.
#[skuld::test]
fn a_sweep_that_left_members_carries_the_refusal_and_the_watch_error_in_others() {
    let left = || {
        Error::members_left(
            crate::error::Failures::new(
                std::sync::Arc::new(Error::MemberNotKilled {
                    pid: 7,
                    source: std::sync::Arc::new(io_error("member")),
                }),
                [],
            ),
            None,
        )
    };
    let out = super::joined(CALL, left(), [containment("refused"), io_error("watch")]);
    let Error::MembersLeft { members, others } = &out else {
        panic!("the variant is kept: {out:?}");
    };
    assert_eq!(members.iter().len(), 1);
    let Some(Error::Several(others)) = others.as_deref() else {
        panic!("expected a Several in others: {out:?}");
    };
    let texts: Vec<_> = others.iter().map(|e| said(e)).collect();
    assert!(
        texts[0].contains("refused") && texts[1] == crate::error::io_said("watch") && texts.len() == 2,
        "{texts:?}"
    );

    let out = after_tree_grace(CALL, Some(io_error("watch")), || Err(left()));
    assert!(
        matches!(&out, Err(Error::MembersLeft { others: Some(o), .. }) if said(o) == crate::error::io_said("watch")),
        "{out:?}"
    );
}

#[skuld::test]
fn after_tree_grace_a_sweep_error_with_a_slot_keeps_its_variant() {
    let (out, _) = counted(Err(containment("sweep")), |s| {
        after_tree_grace(CALL, Some(io_error("watch")), s)
    });
    assert!(
        matches!(&out, Err(Error::Containment { detail, source: Some(cause) })
            if detail == "sweep" && said(cause) == crate::error::io_said("watch")),
        "{out:?}"
    );
}

// The root's reap is the answer when it fails, with the refusal of the cooperative signal and then
// the watch failure below it; a reap that succeeds leaves the watch failure as the answer (the sweep
// proved the tree clear, which supersedes the refusal), and with neither failing the status comes
// back.
#[skuld::test]
fn after_reap_takes_the_refusal_and_the_watch_error_as_peers_of_a_failed_reap() {
    let status = std::process::ExitStatus::default();
    let out = super::after_reap(
        call,
        Err(containment("reap")),
        Some(containment("refused")),
        Some(io_error("watch")),
    );
    let out = out.expect_err("all failed");
    assert!(
        matches!(&out, Error::Containment { detail, .. } if detail == "reap"),
        "{out:?}"
    );
    let below = failures_below(&out);
    assert!(
        below.len() == 2 && below[0].contains("refused") && below[1] == crate::error::io_said("watch"),
        "{below:?}"
    );
    assert_eq!(
        message_of(super::after_reap(
            call,
            Ok(status),
            Some(containment("refused")),
            Some(io_error("watch"))
        )),
        crate::error::io_said("watch")
    );
    assert_eq!(
        message_of(super::after_reap(call, Err(io_error("reap")), None, None)),
        crate::error::io_said("reap")
    );
    assert_eq!(
        super::after_reap(call, Ok(status), None, None).expect("neither failed"),
        status
    );
    assert_eq!(
        super::after_reap(call, Ok(status), Some(containment("refused")), None).expect("a superseded refusal"),
        status
    );
}

fn message_of(r: Result<std::process::ExitStatus, Error>) -> String {
    said(&r.expect_err("an error"))
}

#[skuld::test]
fn after_tree_grace_reports_the_watch_error_after_the_sweep() {
    let (out, sweeps) = counted(Ok(()), |s| after_tree_grace(CALL, Some(io_error("watch")), s));
    assert!(message(out).contains("watch"));
    assert_eq!(sweeps, 1);
}

// watch_tree =====

fn member(pid: u32) -> ProcessId {
    ProcessId::from_parts_for_test(pid, crate::identity::Key::for_test(1))
}

/// The grace that [`watched`] states: left throughout, or over once that many members were waited for.
#[derive(Clone, Copy)]
enum Grace {
    Left,
    OverAfter(usize),
}

/// Runs [`watch_tree`] over `listed` in `grace`, whose members answer `answers` in turn (one past them
/// is still running): what it saw, and the pids it waited for, in order.
fn watched(
    root: Result<bool, Error>,
    listed: Members,
    grace: Grace,
    answers: Vec<Result<bool, Error>>,
) -> (TreeWatch, Vec<u32>) {
    let mut answers = answers.into_iter();
    let waited = std::cell::RefCell::new(Vec::new());
    let over = || match grace {
        Grace::Left => false,
        Grace::OverAfter(waits) => waited.borrow().len() >= waits,
    };
    let member_exited = |id: ProcessId| {
        waited.borrow_mut().push(id.pid());
        std::future::ready(answers.next().unwrap_or(Ok(false)))
    };
    let watch = run_ready(watch_tree(|| CALL.to_owned(), root, listed, over, member_exited));
    assert_eq!(answers.len(), 0, "every stated answer is used");
    (watch, waited.into_inner())
}

fn naming(pids: &[u32]) -> Members {
    Members {
        named: pids.iter().copied().map(member).collect(),
        unnamed: Vec::new(),
    }
}

/// The grace is every listed member's: each is waited for in turn, and a tree that exited in the grace is no
/// failure.
///
/// Mutant: only the root is waited for.
#[skuld::test]
fn watch_tree_waits_for_every_listed_member_in_turn() {
    let exits = vec![Ok(true), Ok(true), Ok(true)];
    let (watch, waited) = watched(Ok(true), naming(&[11, 12, 13]), Grace::Left, exits);
    assert_eq!(waited, [11, 12, 13]);
    assert!(matches!(watch.root, Ok(true)), "{watch:?}");
    assert!(watch.into_failure().is_none());
}

/// A process still running when the grace ends ends the wait: the grace is one instant, so nobody after it is
/// waited for. The root's answer is the root's own, whatever a member's was. Neither is a failure.
///
/// Mutants: the wait goes on past a root, or a member, that outlived the grace; a member's answer is folded into
/// the root's.
#[skuld::test]
fn watch_tree_ends_at_the_first_process_still_running() {
    let (watch, waited) = watched(Ok(false), naming(&[11, 12]), Grace::OverAfter(0), vec![]);
    assert_eq!(waited, Vec::<u32>::new());
    assert!(matches!(watch.root, Ok(false)), "{watch:?}");
    assert!(watch.into_failure().is_none());

    let answers = vec![Ok(true), Ok(false)];
    let (watch, waited) = watched(Ok(true), naming(&[11, 12, 13]), Grace::OverAfter(2), answers);
    assert_eq!(waited, [11, 12]);
    assert!(matches!(watch.root, Ok(true)), "the root exited: {watch:?}");
    assert!(watch.into_failure().is_none());
}

/// A process that cannot be watched does not stop the wait for the others, and every such failure is in the
/// watch failure: the root's, then each unnamed member's, then each unwatched one's, which names its pid.
///
/// Mutants: the first failure ends the wait; a failure is dropped.
#[skuld::test]
fn watch_tree_waits_for_the_others_when_one_cannot_be_watched() {
    let listed = Members {
        unnamed: vec![Unnamed::nameless(containment("unnamed"))],
        ..naming(&[11, 12, 13])
    };
    let (watch, waited) = watched(
        Err(containment("root")),
        listed,
        Grace::Left,
        vec![Ok(true), Err(io_error("refused")), Ok(true)],
    );
    assert_eq!(waited, [11, 12, 13]);
    let failure = watch.into_failure().expect("three failures");
    assert!(
        matches!(&failure, Error::Containment { detail, .. } if detail == "root"),
        "{failure:?}"
    );
    let below = failures_below(&failure);
    assert!(
        below.len() == 2 && below[0].contains("unnamed") && below[1].contains("pid 12"),
        "{below:?}"
    );
}

/// Members of which pid 11 is named, and two are not.
fn partly_named() -> Members {
    Members {
        unnamed: ["the first unnamed", "the second unnamed"]
            .map(|detail| Unnamed::nameless(containment(detail)))
            .into(),
        ..naming(&[11])
    }
}

/// What the current thread logged of [`CALL`] since `mark`.
fn logged_since(mark: usize) -> Vec<(log::Level, String)> {
    crate::log_capture::records_since_on_current_thread(mark, CALL)
}

/// With the grace over when the root's wait returned, nobody would have been waited for, so what could not be
/// named is no failure, whatever the root's wait answered: it is logged at debug, in one record that names each.
///
/// Mutants: an unnamed member is a failure whatever is left of the grace; it is dropped with no record; each has a
/// record of its own.
#[skuld::test]
fn watch_tree_logs_what_it_could_not_name_when_the_grace_is_over() {
    crate::log_capture::install();
    for root in [Ok(true), Ok(false), Err(containment("root"))] {
        let root_failed = root.is_err();
        let mark = crate::log_capture::mark();

        let (watch, waited) = watched(root, partly_named(), Grace::OverAfter(0), vec![]);

        assert_eq!(waited, Vec::<u32>::new());
        let failure = watch.into_failure();
        assert_eq!(failure.is_some(), root_failed, "the root's failure alone: {failure:?}");
        assert!(failure.is_none_or(|e| failures_below(&e).is_empty()));
        let records = logged_since(mark);
        let [(log::Level::Debug, text)] = &records[..] else {
            panic!("one debug record: {records:?}");
        };
        assert!(
            text.contains("the first unnamed") && text.contains("the second unnamed"),
            "{text}"
        );
    }
}

/// With grace left when the root's wait returned, the call would have waited for what could not be named, so each
/// is a failure, and is not logged beside it.
///
/// Mutants: an unnamed member is only logged; it is logged and a failure.
#[skuld::test]
fn watch_tree_fails_for_what_it_could_not_name_with_grace_left() {
    crate::log_capture::install();
    let mark = crate::log_capture::mark();

    let (watch, waited) = watched(Ok(true), partly_named(), Grace::Left, vec![Ok(true)]);

    assert_eq!(waited, [11]);
    let failure = watch.into_failure().expect("the grace would have waited for them");
    assert!(
        matches!(&failure, Error::Containment { detail, .. } if detail == "the first unnamed"),
        "{failure:?}"
    );
    assert_eq!(failures_below(&failure).len(), 1, "{failure:?}");
    assert_eq!(logged_since(mark), []);
}

/// The grace can end while a member that exited is waited for: nobody after that member is waited for.
///
/// Mutant: only a member's answer ends the wait (the next is waited for with no grace left).
#[skuld::test]
fn watch_tree_waits_for_nobody_once_the_grace_is_over() {
    let (watch, waited) = watched(Ok(true), naming(&[11, 12]), Grace::OverAfter(1), vec![Ok(true)]);
    assert_eq!(waited, [11]);
    assert!(watch.into_failure().is_none());
}

/// The calling process is waited for as any other member: another of its threads can handle the signal, clean up
/// and exit while the call waits.
///
/// Mutant: it is left out.
#[skuld::test]
fn watch_tree_waits_for_the_calling_process_as_for_any_member() {
    let own = std::process::id();
    let answers = vec![Ok(true), Ok(true), Ok(true)];
    let (watch, waited) = watched(Ok(true), naming(&[11, own, 13]), Grace::Left, answers);
    assert_eq!(waited, [11, own, 13]);
    assert!(watch.into_failure().is_none());
}

/// The union of two listings names each process once, by identity: another process that has a listed one's number
/// since is a member of its own.
///
/// Mutants: a member of both is named twice; one of the second listing alone is dropped; the pid alone tells them
/// apart.
#[skuld::test]
fn members_and_others_are_each_named_once() {
    let reused = ProcessId::from_parts_for_test(11, crate::identity::Key::for_test(2));
    let listed = Members {
        unnamed: vec![Unnamed::nameless(containment("unnamed"))],
        ..naming(&[11, 12])
    };

    let union = listed.and(vec![member(12), member(13), reused, member(13)]);

    assert_eq!(union.named, [member(11), member(12), member(13), reused]);
    assert_eq!(union.unnamed.len(), 1);
}
