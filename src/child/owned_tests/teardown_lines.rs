//! Every line a teardown can log, in one table.
//!
//! A teardown ends in one of thirteen ways: what its kill answered (delivered, found nothing to
//! signal, refused) times what the wait or look after it found. [`rows`] states, once, the clause
//! each way is said as, for a caller that leaves the child and for one that hands it back. Each
//! caller then says it as one line, led by its own name: `<label>: <clause>`, at the clause's level.
//!
//! The rule of the table: no line says two contradictory things (never both where the child goes
//! and that something else happens to it), every line names its caller, and one fate has one
//! wording, whoever says it. The rows run the real [`OwnedChild`] teardown over a `FakeProcess`,
//! and the real callers' logging over its outcome.

use std::io;

use super::teardown::{exit, fake, id};
use crate::child::owned::teardown::{Disposition, TeardownOutcome};
pub(crate) use crate::child::owned::teardown::{LEAVING_RUNNING, LEFT};
use crate::child::owned::OwnedChild;
use crate::os_process::child::Foreign;
use crate::os_process::fake::ReapAnswer;
use crate::signal::Sent;

/// The pid of the child every row tears down.
pub(crate) const PID: u32 = super::teardown::PID;

/// What the refused kill's error says.
const REFUSED: &str = "cosca-refused-5b0e";

/// What a log line says of the failed wait, beside the clause: the error the teardown holds, through `Report`.
pub(crate) fn wait_error() -> String {
    crate::error::io_said("waiting for the child: other error")
}

/// What a log line says of the refused kill, beside the clause: the error the teardown holds, through `Report`.
pub(crate) fn refusal() -> String {
    crate::error::io_said(format!("killing child {PID}: {REFUSED}"))
}

/// What the teardown's kill answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kill {
    /// A signal reached the child.
    Delivered,
    /// The child's exit had begun (macOS, Windows): nothing was delivered, and the kill is read as one that
    /// was, the exit being what it asked for.
    Exited,
    /// The child was already gone: nothing to signal, and none reached it.
    Nothing,
    /// The signal was refused, so the teardown looks once and never waits.
    Refused,
}

/// What the wait (after a kill) or the look (after a refused one) found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Found {
    Exited,
    /// Someone else reaped it.
    ReapedElsewhere,
    /// Launchd holds its zombie.
    Orphaned,
    /// The wait failed.
    WaitFailed,
    /// The look found it running. Only a look: a wait never answers it.
    Running,
}

/// One way a teardown ends, and the clause it is said as under each disposition.
pub(crate) struct Row {
    pub(crate) kill: Kill,
    pub(crate) found: Found,
    pub(crate) level: log::Level,
    /// Whether the teardown left the child uncollected: still this process's, so a caller that hands
    /// children back has one to hand back.
    pub(crate) uncollected: bool,
    /// The clause of a caller that leaves the child.
    pub(crate) leave: String,
    /// The clause of a caller that hands the child back.
    pub(crate) hand_back: String,
    /// The failures of the teardown, which a log line says after the clause.
    pub(crate) failures: Vec<String>,
}

impl Row {
    pub(crate) fn clause(&self, disposition: Disposition) -> &str {
        match disposition {
            Disposition::Leave => &self.leave,
            Disposition::HandBack => &self.hand_back,
        }
    }

    /// The clause and the failures, as a log line has them.
    pub(crate) fn line(&self, disposition: Disposition) -> String {
        let clause = self.clause(disposition);
        if self.failures.is_empty() {
            clause.to_owned()
        } else {
            format!("{clause} ({})", self.failures.join("; "))
        }
    }
}

/// The table.
pub(crate) fn rows() -> Vec<Row> {
    use log::Level::{Debug, Warn};
    // What a clause says of a child: the teardown's, after a kill; the look's, after a refused one.
    let after_a_kill = format!("teardown of child {PID}");
    let ended = format!("child {PID}");
    let after_a_refusal = format!("child {PID} could not be terminated");
    let orphaned = "not ours to reap (launchd holds its zombie, because its tracer died)";
    let failed = "the wait failed";
    let same = |kill, found, level, clause: String| Row {
        kill,
        found,
        level,
        uncollected: false,
        leave: clause.clone(),
        hand_back: clause,
        failures: vec![],
    };
    let by_disposition = |kill, found, clause: String, failures| Row {
        kill,
        found,
        level: Warn,
        uncollected: true,
        leave: format!("{clause}{LEFT}"),
        hand_back: clause,
        failures,
    };
    let mut rows = vec![
        // The kill reached the child: the wait that follows is the reap.
        same(
            Kill::Delivered,
            Found::Exited,
            Debug,
            format!("{after_a_kill}: reaped it after the kill"),
        ),
        same(
            Kill::Delivered,
            Found::ReapedElsewhere,
            Debug,
            format!("{after_a_kill}: reaped by someone else"),
        ),
        same(
            Kill::Delivered,
            Found::Orphaned,
            Warn,
            format!("{after_a_kill}: {orphaned}"),
        ),
        by_disposition(
            Kill::Delivered,
            Found::WaitFailed,
            format!("{after_a_kill}: {failed}"),
            vec![wait_error()],
        ),
        // The child was already gone: no kill reached it, so the line does not say "after the kill".
        same(
            Kill::Nothing,
            Found::Exited,
            Debug,
            format!("{after_a_kill}: reaped it"),
        ),
        same(
            Kill::Nothing,
            Found::ReapedElsewhere,
            Debug,
            format!("{after_a_kill}: reaped by someone else"),
        ),
        same(
            Kill::Nothing,
            Found::Orphaned,
            Warn,
            format!("{after_a_kill}: {orphaned}"),
        ),
        by_disposition(
            Kill::Nothing,
            Found::WaitFailed,
            format!("{after_a_kill}: {failed}"),
            vec![wait_error()],
        ),
        // The kill was refused: one look, which names the refusal unless the child has ended.
        same(Kill::Refused, Found::Exited, Debug, format!("{ended}: reaped it")),
        same(
            Kill::Refused,
            Found::ReapedElsewhere,
            Debug,
            format!("{ended}: reaped by someone else"),
        ),
        same(Kill::Refused, Found::Orphaned, Warn, format!("{ended}: {orphaned}")),
        by_disposition(
            Kill::Refused,
            Found::WaitFailed,
            format!("{after_a_refusal}: {failed}"),
            vec![refusal(), wait_error()],
        ),
        // Still running: a caller that leaves it says it keeps running and nothing reaps it. The clause of
        // one that hands it back does not say where it goes: that is known where the answer ends.
        Row {
            kill: Kill::Refused,
            found: Found::Running,
            level: Warn,
            uncollected: true,
            leave: format!("{after_a_refusal}{LEAVING_RUNNING}"),
            hand_back: after_a_refusal.clone(),
            failures: vec![refusal()],
        },
    ];
    // A kill that found the exit begun is said as a delivered one.
    let exited: Vec<Row> = rows
        .iter()
        .filter(|row| row.kill == Kill::Delivered)
        .map(|row| Row {
            kill: Kill::Exited,
            found: row.found,
            level: row.level,
            uncollected: row.uncollected,
            leave: row.leave.clone(),
            hand_back: row.hand_back.clone(),
            failures: row.failures.clone(),
        })
        .collect();
    rows.extend(exited);
    rows
}

/// What `torn` said of the child, and at what level.
pub(crate) fn said_of(torn: &TeardownOutcome) -> Option<(log::Level, String)> {
    torn.said().map(|said| (said.level(), said.text().to_owned()))
}

/// The outcome of the real teardown `row` states, for a caller that does `disposition`.
pub(crate) fn outcome(row: &Row, disposition: Disposition) -> TeardownOutcome {
    let kill = crate::child::owned::teardown::Kill {
        disposition,
        need: crate::elevation::front::KillNeed::ThenRoot,
    };
    // A kill is refused for want of permission: the only refusal a teardown over its own handle expects.
    let refused = || io::Error::new(io::ErrorKind::PermissionDenied, REFUSED);
    let signal = match row.kill {
        Kill::Delivered => Ok(Sent::Delivered),
        Kill::Exited => Ok(Sent::Exited { seen: false }),
        Kill::Nothing => Ok(Sent::Gone),
        Kill::Refused => Err(refused()),
    };
    OwnedChild::new(Box::new(fake().reaps([reap_answer(row.found)]).signals([signal])), None).tear_down(
        Some(id()),
        kill,
        None,
    )
}

/// What the wait or look of `found` answers.
fn reap_answer(found: Found) -> ReapAnswer {
    match found {
        Found::Exited => ReapAnswer::Exited(exit()),
        Found::ReapedElsewhere => ReapAnswer::Foreign(Foreign::Gone),
        Found::Orphaned => ReapAnswer::Foreign(Foreign::Orphaned),
        Found::WaitFailed => ReapAnswer::Err(io::ErrorKind::Other),
        Found::Running => ReapAnswer::Running,
    }
}

/// The outcome of the reap of a child a tree kill has just ended ([`OwnedChild::reap_after_tree_kill`]),
/// for the row whose kill was delivered, for a caller that does `disposition` and names the child
/// `subject`. It sends the child nothing: the kill was sent elsewhere.
pub(crate) fn outcome_after_a_tree_kill(row: &Row, subject: &str, disposition: Disposition) -> TeardownOutcome {
    assert_eq!(row.kill, Kill::Delivered, "a tree kill reached the child");
    let child = OwnedChild::new(Box::new(fake().reaps([reap_answer(row.found)])), None);
    child.reap_after_tree_kill(subject, disposition, None)
}

/// What no clause says, whoever says it.
const NEVER_SAID: [&str; 4] = ["not waited on", "torn down through", "left uncollected", "handed back"];

/// What a clause says of where the child goes, or what is done to it: it says at most one.
fn fates() -> [&'static str; 2] {
    [LEFT, LEAVING_RUNNING]
}

/// The clause says one thing of the child's fate, in the one wording, and nothing of [`NEVER_SAID`].
#[track_caller]
fn assert_one_wording(clause: &str) {
    let said: Vec<_> = fates().into_iter().filter(|fate| clause.contains(fate)).collect();
    assert!(said.len() <= 1, "{clause:?} says {said:?}");
    for old in NEVER_SAID {
        assert!(!clause.contains(old), "{clause:?} says {old:?}");
    }
    if cfg!(windows) {
        assert!(!clause.contains("unreaped"), "{clause:?}: Windows has no zombies");
    }
}

/// The table's own rows state one wording per fate, and the real teardown says each row's clause at
/// its level, and leaves the child uncollected as the row says.
///
/// Mutants: a clause is worded apart from `Disposition::suffix`; it says that the child is handed back;
/// "after the kill" is said of a kill
/// that reached nothing; the leave wording is the hand-back one; a failed wait or a look that finds
/// the child running leaves it collected, or a reaped one uncollected; a kill that found the exit begun
/// (`Sent::Exited`) is not waited for as a delivered one is; a failure is lost, or is in the clause.
#[skuld::test]
fn the_teardown_says_every_row_as_the_table_states_it() {
    for row in rows() {
        for disposition in [Disposition::Leave, Disposition::HandBack] {
            let torn = outcome(&row, disposition);
            let wanted = row.clause(disposition);
            assert_one_wording(wanted);
            assert_eq!(torn.uncollected(), row.uncollected, "{:?} {:?}", row.kill, row.found);
            assert_eq!(
                disposition.hands_back(&torn.remains()),
                row.uncollected && disposition == Disposition::HandBack
            );
            assert_eq!(
                said_of(&torn),
                Some((row.level, wanted.to_owned())),
                "{:?} {:?} {disposition:?}",
                row.kill,
                row.found
            );
            let failures = torn.remains().failures;
            let failures: Vec<_> = failures.iter().flat_map(|failures| failures.iter()).collect();
            let failures: Vec<_> = failures.into_iter().map(|e| crate::error::said(&**e)).collect();
            assert_eq!(failures, row.failures, "{:?} {:?} {disposition:?}", row.kill, row.found);
        }
    }
}

/// The reap of a child a tree kill ended says each delivered-kill row as the table states it, under
/// both dispositions, a failed reap included: it is `uncollected` and handed back or left, as the
/// row says.
///
/// Mutants: the tree-kill reap drops a failed wait, or says it as the other disposition.
#[skuld::test]
fn the_reap_after_a_tree_kill_says_every_delivered_row_as_the_table_states_it() {
    for row in rows().into_iter().filter(|row| row.kill == Kill::Delivered) {
        for disposition in [Disposition::Leave, Disposition::HandBack] {
            let torn = outcome_after_a_tree_kill(&row, &format!("teardown of child {PID}"), disposition);
            assert_eq!(torn.uncollected(), row.uncollected, "{:?} {disposition:?}", row.found);
            assert_eq!(
                said_of(&torn),
                Some((row.level, row.clause(disposition).to_owned())),
                "{:?} {disposition:?}",
                row.found
            );
        }
    }
}

/// The reap after a tree kill is said of the subject its caller names, every delivered row alike: a
/// drop whose cgroup kill ended an elevation front says it of the front, not of a plain child's
/// teardown.
///
/// Mutant: the reap words the clause of a plain child's teardown whatever subject it is given.
#[skuld::test]
fn the_reap_after_a_tree_kill_is_said_of_the_subject_its_caller_names() {
    let plain = format!("teardown of child {PID}");
    let front = crate::elevation::front::front_named(Some(PID));
    assert_eq!(front, format!("elevation front pid {PID}"));
    for row in rows().into_iter().filter(|row| row.kill == Kill::Delivered) {
        for disposition in [Disposition::Leave, Disposition::HandBack] {
            let torn = outcome_after_a_tree_kill(&row, &front, disposition);
            assert_eq!(
                said_of(&torn),
                Some((row.level, row.clause(disposition).replacen(&plain, &front, 1))),
                "{:?} {disposition:?}",
                row.found
            );
        }
    }
}

/// Every caller says every row as one line: its own name, a colon, the clause, at the clause's
/// level. A line at warn is the one warn of the event; a lower one is logged on its own. An answer that is dropped says that a child its caller would have handed
/// back is left.
///
/// Mutants: a caller words the clause itself or drops its own name; a line is logged at the wrong
/// level; a clause is logged twice; a dropped answer says that the child is handed back, or does not say
/// that it is left.
#[skuld::test]
fn every_caller_says_every_row_as_one_line_under_its_own_name() {
    crate::log_capture::install();
    for row in rows() {
        for disposition in [Disposition::Leave, Disposition::HandBack] {
            for (label, say, answers_a_call) in callers() {
                // The teardown logs nothing of its own but the OS layer's: the callers log the clause.
                let torn = outcome(&row, disposition);
                let left = if answers_a_call && disposition.hands_back(&torn.remains()) {
                    LEFT
                } else {
                    ""
                };
                let mark = crate::log_capture::mark();
                say(torn, disposition);
                assert_eq!(
                    crate::log_capture::records_since_on_current_thread(mark, ""),
                    [(row.level, format!("{label}: {}{left}", row.line(disposition)))],
                    "{label} {:?} {:?} {disposition:?}",
                    row.kill,
                    row.found
                );
            }
        }
    }
}

type Say = fn(TeardownOutcome, Disposition);

/// Each caller's name, what it logs of an outcome its error has no place for, or whose call was dropped,
/// and whether that is the answer of a call: its child may then be one the caller would have handed back.
fn callers() -> Vec<(&'static str, Say, bool)> {
    use crate::containment::dispatch::TeardownCaller;
    let mut callers: Vec<(&'static str, Say, bool)> = Vec::new();
    #[cfg(unix)]
    {
        callers.push((
            TeardownCaller::Drop.label(),
            // A drop never hands its child back.
            |torn, _| say_in_a_report(TeardownCaller::Drop, torn, Disposition::Leave),
            false,
        ));
        callers.push((
            TeardownCaller::FailedRun.label(),
            |torn, disposition| say_in_a_report(TeardownCaller::FailedRun, torn, disposition),
            true,
        ));
        callers.push((
            TeardownCaller::NotStartedResume.label(),
            |torn, disposition| say_in_a_report(TeardownCaller::NotStartedResume, torn, disposition),
            true,
        ));
    }
    #[cfg(any(target_os = "linux", windows))]
    callers.push((
        TeardownCaller::FailedSpawn.label(),
        |torn, _| {
            use crate::child::owned::teardown::{Expect, HandleTeardown};
            use crate::os_process::child::KillRefusal;
            let expect = Expect {
                refusal: KillRefusal::Permission,
                wait_may_fail: true,
            };
            HandleTeardown::new(torn, expect).say_as_failed_spawn(&mut crate::child::spawn::Diagnosis::default());
        },
        false,
    ));
    callers
}

/// What a `Child`'s drop does with an outcome, and a failed run whose call was dropped: fold its
/// clause into the event's one report and warn of it.
#[cfg(unix)]
fn say_in_a_report(
    caller: crate::containment::dispatch::TeardownCaller,
    torn: TeardownOutcome,
    disposition: Disposition,
) {
    use crate::containment::dispatch::DropView;
    use crate::signal::RootState;

    let view = DropView {
        caller,
        root_pid: PID,
        root: RootState::Unreaped,
    };
    let mut report = crate::child::drop_report::DropReport::new(&view);
    let remains = report.fold_clause(torn);
    let report = report.line();
    crate::child::owned::teardown::Remains { report, ..remains }.warn_dropped(disposition);
}
