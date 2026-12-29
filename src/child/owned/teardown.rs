//! The teardown of a child, written once for every OS: [`OwnedChild::tear_down`] kills it and
//! settles what became of it, and [`OwnedChild::look_at_front`] looks at an elevation front.
//!
//! # Kill
//!
//! Kill it, then settle it. What the kill answered decides.
//!
//! - **Delivered, or found nothing to signal (`Gone`):** the child is dead or dying, so the reap is
//!   a blocking wait through [`OwnedChild::wait`]. A kill cannot be caught or refused on the way, so
//!   the wait ends.
//! - **Failed, whatever the error:** nothing asked the child to exit (an elevated child a plain
//!   parent cannot signal fails with `EPERM` on Unix and `ACCESS_DENIED` on Windows, and so can a
//!   handle that lost its rights), so the teardown never blocks on it: one look at the present
//!   moment ([`OwnedChild::look_at_front`]), which collects it if it has exited. The decision is on
//!   the observed answer and never on a flag saying elevation was asked for: a child that gained
//!   privilege on its own (a setuid helper) fails the kill the same way, and a blocking wait would
//!   hang the drop for ever.
//!
//! A child whose containment's kill ended it is not killed here: it is reaped
//! ([`OwnedChild::begin_reap_after_tree_kill`]).
//!
//! # Split
//!
//! The teardown has one wait, for the root's exit after a kill that reached it. The first half
//! ([`begin_tear_down`](OwnedChild::begin_tear_down), [`begin_look_at_front`](OwnedChild::begin_look_at_front))
//! never blocks, and answers [`BeginOutcome::Done`] or the pending [`TeardownWait`], which a driver
//! makes: [`settle`](TeardownWait::settle) blocks, and `settle_async` awaits. The wait carries what
//! the first half decided (the child, its identity, its wording), so the second half takes only the
//! child, and asserts it is the one the first half was made on. [`OwnedChild::tear_down`] is
//! `begin_tear_down` then `settle`.
//!
//! # Look
//!
//! A child no kill ended gets one look, never a wait: an elevation front, which is sent nothing (a
//! kill of it would orphan the elevated program), a child whose kill was refused, and a root its
//! containment's kill did not reach. One look at the present moment collects it if it has exited. A
//! running child is waited for only if [`Reach::reached`] says a kill sent elsewhere (a cgroup leaf's)
//! reached it, since that kill bounds the wait; otherwise it is left running. [`FrontLook`] says how
//! it went, as data, and is no [`TeardownOutcome`]: the caller knows why the child was not killed
//! ([`NotKilled`]) and whether it hands a running child back ([`Disposition`]), and words the look
//! into one ([`NotKilled::word`]). A child that the other kill reached is worded as killed by it.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use super::OwnedChild;
use crate::child::lifecycle::{wait_to_exit, Settlement, Wording};
use crate::elevation::front::{what_it_is, Front, KillNeed, SENT_NO_KILL};
use crate::error::{ChildFate, Error, Failures};
use crate::identity::ProcessId;
use crate::os_process::child::KillRefusal;
use crate::os_process::child_named;
use crate::signal::{Sent, Sig};
use crate::wait::teardown_warn::Due;

/// What the caller does with a child that still runs after its kill was refused, or after it was
/// sent none (an elevation front): `Leave` it running, or `HandBack` it as an
/// [`Unreaped`](crate::Unreaped). Whether anyone receives that child is known only where the teardown's
/// answer ends, so a `HandBack` teardown does not say where it goes: the returned error adds
/// [`HANDED_BACK`], and an answer that is dropped adds what then becomes of the child.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Disposition {
    Leave,
    HandBack,
}

impl Disposition {
    /// Whether the caller hands back the child whose teardown left `torn`: it does under
    /// [`HandBack`](Disposition::HandBack) when the teardown left the child
    /// [uncollected](Remains::uncollected), whatever its fate says. The one rule of every
    /// hand-back; the caller owns the child and builds the [`Unreaped`](crate::Unreaped).
    pub(crate) fn hands_back(self, torn: &Remains) -> bool {
        self == Disposition::HandBack && torn.uncollected
    }

    /// What a clause about a child the teardown left [uncollected](Remains::uncollected) adds for where the
    /// child goes: [`LEFT`] for a caller that leaves it, and nothing for one that hands it back.
    pub(crate) fn suffix(self) -> &'static str {
        match self {
            Disposition::Leave => LEFT,
            Disposition::HandBack => "",
        }
    }
}

/// What a child that a caller leaves is, after the semicolon. Unix: a zombie once it exits, until
/// someone reaps it. Windows has no zombies: what is true is that nothing waits for it.
pub(crate) const LEFT: &str = if cfg!(unix) {
    "; left unreaped"
} else {
    "; nothing waits for it"
};

/// Where a child the teardown could not collect goes, after the semicolon, in the `detail` of the error that
/// hands it back.
pub(crate) const HANDED_BACK: &str = "; handed back to the caller in the error";

/// The same of a child in an answer that no call returns: its [`Unreaped`](crate::Unreaped) is dropped.
#[cfg(feature = "tokio")]
pub(crate) const LET_GO: &str = "; no call returns it, so it is let go";

/// What a caller that leaves a child running after its kill was refused says of it. Nothing reaps it
/// afterwards, so on Unix it is a zombie once it exits; Windows has none.
pub(crate) const LEAVING_RUNNING: &str = if cfg!(unix) {
    "; leaving it running and unreaped"
} else {
    "; leaving it running"
};

/// What every line about a child that its cgroup's kill reached says of it, after its subject.
pub(crate) const KILLED_THROUGH_ITS_CGROUP: &str = "was killed through its cgroup";

/// The one line, for a log, of a clause and the failures behind it, which the clause does not hold.
pub(crate) fn with_failures<'a>(clause: &str, failures: impl IntoIterator<Item = &'a Arc<Error>>) -> String {
    let failures: Vec<String> = failures
        .into_iter()
        .map(|failure| crate::error::Report(&**failure).to_string())
        .collect();
    if failures.is_empty() {
        clause.to_owned()
    } else {
        format!("{clause} ({})", failures.join("; "))
    }
}

/// How [`OwnedChild::tear_down`] kills the child, then settles it as the module doc says.
pub(crate) struct Kill {
    pub(crate) disposition: Disposition,
    /// What the elevation rule saw of the child: a refused kill of a front it saw exited fails nothing.
    pub(crate) need: KillNeed,
}

/// Whether a kill sent elsewhere (a cgroup leaf's `cgroup.kill`) reached a child.
pub(crate) trait Reach {
    /// `Ok(true)`: the kill landed and reached `child`, so its exit follows. `Err`: where `child` is
    /// could not be read, so whether the kill reached it is not known.
    fn reached(&self, child: &OwnedChild) -> Result<bool, Error>;

    /// `Ok(true)`: a kill through the containment would reach `child` whatever its credentials,
    /// whether or not one was sent: where `child` is, not what a kill did. `Err`: where `child` is
    /// could not be read.
    fn would_reach(&self, child: &OwnedChild) -> Result<bool, Error>;
}

/// How the look at an elevation front went ([`OwnedChild::look_at_front`]). The policy words none
/// of it: the caller knows why the front was not killed.
#[derive(Debug)]
pub(crate) enum LookOutcome {
    /// The look itself ended, and the settlement classifies how: reaped, reaped elsewhere, or failed. What
    /// ended the front is not known.
    Ended(Settlement),
    /// The look found it running where a kill sent elsewhere had reached it, and the settlement classifies how
    /// the wait for its exit ([`FrontWait`]) ended.
    Reached(Settlement),
    /// It is running and no kill reached it: it is left running and unreaped, or handed back by a
    /// [`Disposition::HandBack`] caller.
    LeftRunning,
    /// It is running and where it is could not be read, so whether a kill reached it is not known:
    /// it is left unreaped, or handed back by a caller that does ([`Disposition::HandBack`]).
    PlaceUnreadable(Error),
    /// It is running and the subtree the kill went through could not be read, so whether it reached
    /// the front is not known: it is left unreaped, or handed back as above.
    SubtreeUnreadable(Error),
}

/// How a look at an elevation front went ([`OwnedChild::look_at_front`]): the front's fate, and the
/// look as data. It is no [`TeardownOutcome`]: it has no clause until the caller, which knows why
/// the child was not killed, words it ([`NotKilled::word`]).
#[derive(Debug)]
pub(crate) struct FrontLook {
    pub(crate) fate: ChildFate,
    pub(crate) look: LookOutcome,
}

impl FrontLook {
    /// The look that went `how`, as `settlement` states, of a front whose identity the caller read as `id`.
    fn settled(how: fn(Settlement) -> LookOutcome, settlement: Settlement, id: Option<ProcessId>) -> FrontLook {
        FrontLook {
            fate: settlement.fate(id),
            look: how(settlement),
        }
    }
}

/// The child a look is at, as the look's words name it ([`NotKilled::word`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LookedAt {
    /// An elevation front, which is sent nothing: a kill of it would orphan the elevated program.
    #[cfg_attr(windows, allow(dead_code, reason = "no Windows spawn tracks a front"))]
    Front(Front),
    /// Any other child.
    Child,
}

impl LookedAt {
    /// What `child` is.
    #[cfg(unix)]
    pub(crate) fn of(child: &OwnedChild) -> LookedAt {
        child.tracked_kind().front().map_or(LookedAt::Child, LookedAt::Front)
    }

    pub(crate) fn named(self, pid: Option<u32>) -> String {
        match self {
            LookedAt::Front(_) => crate::elevation::front::front_named(pid),
            LookedAt::Child => child_named(pid),
        }
    }
}

/// Why a child that gets one look was not killed, or is not known to have been, as known when its teardown
/// began: its cgroup may be killed after that, so a front's refusal denies only a kill of the front's own.
#[derive(Debug, Clone)]
pub(crate) enum NotKilled {
    /// Its kill was refused.
    Refused(Arc<Error>),
    /// Not known to have been killed, for a reason that is words alone.
    InWords(String),
}

impl NotKilled {
    /// Not killed as `refusal` says.
    pub(crate) fn by(refusal: Error) -> NotKilled {
        NotKilled::Refused(Arc::new(refusal))
    }

    /// Not known to have been killed, as `why` says.
    pub(crate) fn in_words(why: impl Into<String>) -> NotKilled {
        NotKilled::InWords(why.into())
    }

    /// The refusal as a failure of the teardown that found the child, which `named` names, to have come to `fate`.
    /// Of a child known to have ended it changes nothing: it is logged at `debug`, and this answers `None`.
    pub(crate) fn refusal_after(&self, named: &str, fate: &ChildFate) -> Option<Arc<Error>> {
        let NotKilled::Refused(refusal) = self else {
            return None;
        };
        if !fate.is_end() {
            return Some(refusal.clone());
        }
        log::debug!(
            "{named} is known to have ended; discarding the refusal of its own kill: {}",
            crate::error::Report(&**refusal)
        );
        None
    }

    /// Words how the look at `pid` (`None`: not known), which `at` says what it is, went, as the outcome
    /// of its teardown. The clause holds none of the errors: they are the failures, the refusal, if it is one
    /// ([`refusal_after`](Self::refusal_after)), ahead of the look's. A child not known to have ended is said
    /// with why it was not killed ([`reason`](Self::reason)), and as left if `disposition` is that of a caller
    /// that leaves it.
    pub(crate) fn word(
        &self,
        pid: impl Into<Option<u32>>,
        at: LookedAt,
        disposition: Disposition,
        look: FrontLook,
    ) -> TeardownOutcome {
        let pid = pid.into();
        let named = at.named(pid);
        let FrontLook { fate, look } = look;
        let (said, failure) = match look {
            LookOutcome::Reached(settlement) => {
                let killed = format!("{named} {KILLED_THROUGH_ITS_CGROUP}");
                (settlement.wording(&killed, None, disposition), settlement.failure())
            }
            // Why it was not killed does not matter of a child that has ended.
            LookOutcome::Ended(settlement) if fate.is_end() => {
                (settlement.wording(&named, None, disposition), settlement.failure())
            }
            LookOutcome::Ended(settlement) => {
                let reason = self.reason(pid, at);
                let said = match at {
                    LookedAt::Front(_) => {
                        let failed = settlement.wording(&named, None, disposition);
                        Wording::Uncollected(format!("{}; {reason}", failed.text()))
                    }
                    LookedAt::Child => settlement.wording(&reason, None, disposition),
                };
                (said, settlement.failure())
            }
            LookOutcome::LeftRunning => (self.running(pid, at, disposition, None), None),
            LookOutcome::PlaceUnreadable(e) => (
                self.running(pid, at, disposition, Some(PLACE_UNREAD)),
                Some(Arc::new(e.with_note(&format!("where {named} is cannot be read")))),
            ),
            LookOutcome::SubtreeUnreadable(e) => (
                self.running(pid, at, disposition, Some(SUBTREE_UNREAD)),
                Some(Arc::new(
                    e.with_note(&format!("the subtree of {named}'s leaf cannot be read")),
                )),
            ),
        };
        let refusal = self.refusal_after(&named, &fate);
        TeardownOutcome::new(fate, said, refusal.into_iter().chain(failure))
    }

    /// Why the child `pid`, which `at` says what it is and which is not known to have ended, was not killed. Of a
    /// front: that it was sent no kill of its own, why, unless a refusal among the failures says it, and that its
    /// program may be running. Of any other child: a clause that names it.
    pub(crate) fn reason(&self, pid: Option<u32>, at: LookedAt) -> String {
        match (at, self) {
            (LookedAt::Front(_), NotKilled::Refused(_)) => {
                format!("{SENT_NO_KILL}; {PROGRAM_MAY_RUN}")
            }
            (LookedAt::Front(front), NotKilled::InWords(why)) => format!(
                "{why}, and {SENT_NO_KILL}, as it is {what}; {PROGRAM_MAY_RUN}",
                what = what_it_is(front)
            ),
            (LookedAt::Child, NotKilled::Refused(_)) => format!("{} could not be terminated", child_named(pid)),
            (LookedAt::Child, NotKilled::InWords(why)) => format!(
                "the tree's kill is not known to have reached {} ({why})",
                child_named(pid)
            ),
        }
    }

    /// The clause of a child the look saw running. `unread`: what could not be read, and what is then not known.
    fn running(&self, pid: Option<u32>, at: LookedAt, disposition: Disposition, unread: Option<&str>) -> Wording {
        let reason = self.reason(pid, at);
        let unknown = unread.map_or_else(String::new, |unread| format!("; {unread}"));
        Wording::Uncollected(match (at, disposition) {
            (LookedAt::Front(_), Disposition::HandBack) => {
                format!("{} is running and unreaped: {reason}{unknown}", at.named(pid))
            }
            (LookedAt::Front(_), Disposition::Leave) => {
                let left = if unread.is_some() {
                    "left unreaped"
                } else {
                    "left running and unreaped"
                };
                format!("{} is {left}: {reason}{unknown}", at.named(pid))
            }
            (LookedAt::Child, Disposition::HandBack) => format!("{reason}{unknown}"),
            (LookedAt::Child, Disposition::Leave) => {
                let left = if unread.is_some() { LEFT } else { LEAVING_RUNNING };
                format!("{reason}{unknown}{left}")
            }
        })
    }
}

/// What a clause says of a child whose place cannot be read. The place is read only after a cgroup kill that landed.
const PLACE_UNREAD: &str = "where it is cannot be read, so it is not known whether the cgroup kill ended it";

/// What a clause says of a child whose leaf's subtree cannot be read. That is read before the kill, which can then
/// fail.
const SUBTREE_UNREAD: &str = "its leaf's subtree cannot be read, so it is not known whether it was still in its cgroup";

/// What a clause says of a front not known to have ended.
const PROGRAM_MAY_RUN: &str = "the elevated program may be running";

/// What was known of a child when an unwinding thread gave it up with no look at it.
#[cfg(feature = "tokio")]
pub(crate) enum Known<'a> {
    /// It is not known to have been killed.
    #[cfg(unix)]
    NotKilled(&'a NotKilled),
    /// Its cgroup's kill reached it, after it was not killed on its own.
    #[cfg(unix)]
    KilledThroughItsCgroup(&'a NotKilled),
    /// Its reap was pending, on this wait.
    Reaping(&'a TeardownWait),
}

/// What a teardown of the root did: the child's fate, and what it said of it, for the event's one
/// report (a child it could not signal and left running, a reap that failed after the kill).
///
/// A child the teardown left uncollected (still this process's, neither reaped by it nor shown
/// reaped elsewhere: the child the caller can hand back, [`Disposition::hands_back`]) carries the
/// warn that says so, and there is no outcome of one without it. That is not the
/// [`fate`](Self::fate)'s to say: a refused kill whose look failed is `Unknown`, and a kill whose
/// wait failed is `Killed`, and both are uncollected, while a `Killed` child someone else reaped is
/// not.
///
/// The clause holds none of the failures. An error takes the two apart, as its `detail` and its `cleanup`
/// ([`remains`](Self::remains)); a log line has both ([`with_failures`]). The teardown logs neither: the caller
/// takes the line ([`take_warn`](Self::take_warn), [`HandleTeardown::say_as_failed_spawn`]).
#[derive(Debug)]
pub(crate) struct TeardownOutcome {
    fate: ChildFate,
    /// What the teardown said of the child; `None` for a collected child it settled nothing of
    /// (one it did not signal or wait for).
    said: Option<Wording>,
    /// The kind of the error the kill was refused with, if it was.
    refused: Option<io::ErrorKind>,
    /// What failed in the teardown, in the order it did: a refused kill, a failed wait, a look at an
    /// elevation front that could not read where the front is.
    failures: Vec<Arc<Error>>,
}

/// What is left of a [`TeardownOutcome`] once its clause is said: the fate, whether the child is
/// uncollected, the kind of the error its kill was refused with, if it was, and the failures the
/// teardown had.
#[derive(Debug, Clone)]
pub(crate) struct Remains {
    pub(crate) fate: ChildFate,
    pub(crate) uncollected: bool,
    pub(crate) refused: Option<io::ErrorKind>,
    /// Every failure of the teardown, for the `cleanup` of the error of a failed spawn or run.
    pub(crate) failures: Option<Failures>,
    /// What the fate and the failures do not say, for the `detail` of that error.
    pub(crate) detail: Option<String>,
    /// The event's one report, for a log: what is above, in a line its caller's label leads. `None` when
    /// nothing is worth a warn, and for a failed spawn's teardown, which has its error to say it in.
    pub(crate) report: Option<String>,
}

impl Remains {
    /// With `failures` and `details` of the earlier steps ahead of the root's own.
    pub(crate) fn after_tree_kill(
        mut self,
        failures: impl IntoIterator<Item = Error>,
        details: impl IntoIterator<Item = Option<String>>,
    ) -> Remains {
        self.failures = Failures::merged(Failures::collect(failures.into_iter().map(Arc::new)), self.failures);
        self.detail = joined(details.into_iter().chain([self.detail]));
        self
    }

    /// Drops what is left of a teardown made for `disposition`: no call returns it, so its report is the one
    /// warn. A child the caller would have handed back is left.
    pub(crate) fn warn_dropped(&self, disposition: Disposition) {
        let left = if disposition.hands_back(self) { LEFT } else { "" };
        if let Some(report) = &self.report {
            log::warn!("{report}{left}");
        }
    }
}

/// The `Some` clauses, joined with "; ".
pub(crate) fn joined(clauses: impl IntoIterator<Item = Option<String>>) -> Option<String> {
    let clauses: Vec<String> = clauses.into_iter().flatten().collect();
    (!clauses.is_empty()).then(|| clauses.join("; "))
}

impl TeardownOutcome {
    /// A teardown that collected the child, with nothing to say: `fate` is not
    /// [`Running`](ChildFate::Running).
    #[cfg(unix)]
    pub(crate) fn collected(fate: ChildFate) -> TeardownOutcome {
        debug_assert!(
            !matches!(fate, ChildFate::Running { .. }),
            "a running child is not collected"
        );
        TeardownOutcome {
            fate,
            said: None,
            refused: None,
            failures: Vec::new(),
        }
    }

    /// The outcome of a child whose fate is `fate`, which `said` says what became of, and whose teardown had
    /// `failures`.
    pub(crate) fn new(
        fate: ChildFate,
        said: Wording,
        failures: impl IntoIterator<Item = Arc<Error>>,
    ) -> TeardownOutcome {
        let failures: Vec<_> = failures.into_iter().collect();
        debug_assert!(
            failures.is_empty() || said.level() == log::Level::Warn,
            "a clause below warn has no failure: {said:?}, {failures:?}"
        );
        TeardownOutcome {
            fate,
            said: Some(said),
            refused: None,
            failures,
        }
    }

    /// The outcome of the child `pid`, which `at` says what it is, given up unreaped with no look at it as an
    /// unwinding thread drops its teardown. `known` is what the teardown knew of it by then.
    #[cfg(feature = "tokio")]
    pub(crate) fn given_up(pid: Option<u32>, at: LookedAt, known: Known<'_>) -> TeardownOutcome {
        let named = at.named(pid);
        let (fate, known, refusal) = match known {
            #[cfg(unix)]
            Known::NotKilled(why) => {
                let fate = ChildFate::Unknown;
                (fate, Some(why.reason(pid, at)), why.refusal_after(&named, &fate))
            }
            #[cfg(unix)]
            Known::KilledThroughItsCgroup(why) => {
                let fate = ChildFate::Killed;
                let killed = format!("it {KILLED_THROUGH_ITS_CGROUP}, and is not yet collected");
                (fate, Some(killed), why.refusal_after(&named, &fate))
            }
            // The kill reached it, or found that it had exited: the wait does not tell which.
            Known::Reaping(wait) if wait.pending.reached => {
                let ended = "it was killed or had already exited, and is not yet collected";
                (ChildFate::Killed, Some(ended.to_owned()), None)
            }
            Known::Reaping(_) => (ChildFate::Unknown, None, None),
        };
        let mut said = format!("{named} was given up unreaped: its teardown was dropped while the thread is panicking");
        if let Some(known) = known {
            said = format!("{said}; {known}");
        }
        TeardownOutcome::new(fate, Wording::Uncollected(said), refusal)
    }

    /// The outcome of the child `pid`, whose job's kill was refused: the job's close ends it, so nothing
    /// is left to look at, wait for or hand back. The refusal is the caller's to report.
    #[cfg(not(unix))]
    pub(crate) fn ended_by_job_close(pid: Option<u32>) -> TeardownOutcome {
        let said = format!("the job's close ends {}", child_named(pid));
        TeardownOutcome::new(ChildFate::Killed, Wording::Collected(log::Level::Warn, said), None)
    }

    /// The outcome `settlement` states: its fate, its clause, led by `subject`, and its failed wait as its
    /// failure. `disposition` words it as [`Settlement::wording`] says.
    pub(crate) fn of_settlement(
        settlement: &Settlement,
        id: Option<ProcessId>,
        subject: &str,
        disposition: Disposition,
    ) -> TeardownOutcome {
        TeardownOutcome::new(
            settlement.fate(id),
            settlement.wording(subject, None, disposition),
            settlement.failure(),
        )
    }

    /// Whether the teardown left the child uncollected.
    pub(crate) fn uncollected(&self) -> bool {
        matches!(self.said, Some(Wording::Uncollected(_)))
    }

    /// What is left once the clause is said. A clause worth a warn is its `detail`.
    pub(crate) fn remains(&self) -> Remains {
        Remains {
            fate: self.fate,
            uncollected: self.uncollected(),
            refused: self.refused,
            failures: Failures::collect(self.failures.iter().cloned()),
            detail: self
                .said
                .as_ref()
                .filter(|said| said.level() == log::Level::Warn)
                .map(|said| said.text().to_owned()),
            report: None,
        }
    }

    /// Takes the clause for `caller`'s one report: one at warn comes back, with the failures, to fold into
    /// it. Any other is logged here at its level, led by the caller's label (the same one that leads the
    /// caller's report, so every line names its caller).
    pub(crate) fn take_warn(self, caller: crate::containment::dispatch::TeardownCaller) -> (Option<String>, Remains) {
        let remains = self.remains();
        let warn = self.said.and_then(|said| {
            if said.level() == log::Level::Warn {
                return Some(with_failures(said.text(), &self.failures));
            }
            log::log!(said.level(), "{}: {}", caller.label(), said.text());
            None
        });
        (warn, remains)
    }

    /// The one line of the teardown of a failed spawn whose error has no place for it (the program did
    /// not start), led by the caller's name: the clause and the failures, `why` (the
    /// spawn's diagnosis, if still owed) leading them. It is the event's one warn if the clause is at
    /// warn or `why` is owed (the diagnosis is then the warn, and says what became of the child in
    /// it, whatever the clause's level); the caller logs the returned line. Otherwise the clause is
    /// logged here at its level, on its own. An outcome with no clause (a child found collected)
    /// returns `why`'s owed diagnosis alone, and no line if none is owed; a carried check is left to
    /// `why`'s drop, at `debug`.
    pub(crate) fn failed_spawn_line(self, why: &mut crate::child::spawn::Diagnosis) -> (Option<String>, Remains) {
        let label = crate::containment::dispatch::TeardownCaller::FailedSpawn.label();
        let remains = self.remains();
        let Some(said) = self.said else {
            // No clause to fold into: an owed diagnosis is the event's one warn alone; a carried check is not.
            return (why.take_owed().map(|owed| format!("{label}: {owed}")), remains);
        };
        if said.level() == log::Level::Warn || why.is_owed() {
            let line = why.fold(with_failures(said.text(), &self.failures));
            return (Some(format!("{label}: {line}")), remains);
        }
        log::log!(said.level(), "{label}: {}", said.text());
        (None, remains)
    }
}

/// What a teardown over a handle may come to: what the handle allows, from its constructor
/// ([`KillRefusal`], [`OsChild::wait_may_fail`](crate::os_process::child::OsChild::wait_may_fail)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Expect {
    pub(crate) refusal: KillRefusal,
    pub(crate) wait_may_fail: bool,
}

impl Expect {
    /// What `child`'s handle allows a teardown over it.
    pub(crate) fn of(child: &OwnedChild) -> Expect {
        Expect {
            refusal: child.kill_refusal(),
            wait_may_fail: child.wait_may_fail(),
        }
    }
}

/// What a teardown over a handle came to, and what the handle allows.
#[derive(Debug)]
pub(crate) struct HandleTeardown {
    pub(crate) outcome: TeardownOutcome,
    pub(crate) expect: Expect,
}

impl HandleTeardown {
    pub(crate) fn new(outcome: TeardownOutcome, expect: Expect) -> HandleTeardown {
        HandleTeardown { outcome, expect }
    }

    /// Warns [`failed_spawn_line`](TeardownOutcome::failed_spawn_line), if any: for a failed spawn whose
    /// error has no place for the teardown.
    pub(crate) fn say_as_failed_spawn(self, why: &mut crate::child::spawn::Diagnosis) -> Remains {
        let (line, remains) = self.outcome.failed_spawn_line(why);
        if let Some(line) = line {
            log::warn!("{line}");
        }
        assert_contract(&remains, self.expect);
        remains
    }

    /// What the teardown left, for the error a failed spawn returns: the `detail` is led by the
    /// diagnosis `why` owes, which is then no longer owed. The clause is logged at `debug`.
    pub(crate) fn returned(self, why: &mut crate::child::spawn::Diagnosis) -> Remains {
        if let Some(said) = &self.outcome.said {
            let label = crate::containment::dispatch::TeardownCaller::FailedSpawn.label();
            log::debug!("{label}: {}", with_failures(said.text(), &self.outcome.failures));
        }
        let mut remains = self.outcome.remains();
        remains.detail = joined([why.take_owed(), remains.detail]);
        assert_contract(&remains, self.expect);
        remains
    }
}

/// Asserts the contract of a handle teardown, after it was logged, so that a panic does not lose it.
/// That a child left uncollected has a clause is not asserted: an outcome of one cannot be built without
/// it. `remains` is the teardown's ([`TeardownOutcome::remains`]); `expect` is its handle's.
fn assert_contract(remains: &Remains, expect: Expect) {
    let Remains {
        fate,
        uncollected,
        refused,
        ..
    } = *remains;
    let Expect { refusal, wait_may_fail } = expect;
    debug_assert!(
        !uncollected || wait_may_fail || matches!(fate, ChildFate::Running { .. }),
        "a wait on a child's own handle failed: {fate:?}"
    );
    debug_assert!(
        refusal != KillRefusal::Never || refused.is_none(),
        "the kill of a handle that is never refused was refused: {refused:?}"
    );
    debug_assert!(
        refusal == KillRefusal::Any || refused.is_none_or(|kind| kind == io::ErrorKind::PermissionDenied),
        "the kill of a child's own handle was refused for a reason other than permission: {refused:?}"
    );
}

/// What a refused kill was refused for: what the OS refused it with, which is an I/O error. Any other
/// error is another reason.
fn refusal_kind(refused: &Error) -> io::ErrorKind {
    match refused {
        Error::Io(e) => e.kind(),
        _ => io::ErrorKind::Other,
    }
}

impl OwnedChild {
    /// Best-effort teardown, the one entry point: kill the child as `kill` says, then settle it. `id`
    /// is the child's identity, if the caller read one. `warn_after` is the threshold of the
    /// slow-teardown warn on the blocking wait (`None`: no warn). The warn watches the handle's own
    /// bounded wait: a child that is visible as exited but cannot be reaped yet (a zombie a tracer
    /// holds) is still waited for when the threshold passes, and warned of.
    ///
    /// Returns the child's fate, and what to say of how it went (the outcome's clause). It
    /// logs nothing but that slow-teardown warn.
    pub(crate) fn tear_down(&self, id: Option<ProcessId>, kill: Kill, warn_after: Option<Duration>) -> TeardownOutcome {
        match self.begin_tear_down(id, kill, warn_after) {
            BeginOutcome::Done(torn) => torn,
            BeginOutcome::Wait(wait) => wait.settle(self),
        }
    }

    /// The first half of [`tear_down`](Self::tear_down), which never blocks: the kill, and what can
    /// be settled without waiting. [`Done`](BeginOutcome::Done) when no wait is left (the child is
    /// reaped, or its kill was refused and one look settled it), else the pending
    /// [`TeardownWait`], which the caller [settles](TeardownWait::settle). `id` and `warn_after`
    /// are as for `tear_down`.
    pub(crate) fn begin_tear_down(
        &self,
        id: Option<ProcessId>,
        kill: Kill,
        warn_after: Option<Duration>,
    ) -> BeginOutcome<TeardownOutcome, TeardownWait> {
        let Kill { disposition, need } = kill;
        #[cfg(test)]
        super::seams::note_root_teardown();
        match self.signal_to(Sig::Kill, need == KillNeed::Exited) {
            Ok(sent) => {
                #[cfg(test)]
                crate::graceful_hooks::run_hook(crate::graceful_hooks::HookPoint::BetweenKillAndWait);
                let reached = match sent {
                    Sent::Delivered => true,
                    // One that this handle saw exit was sent nothing.
                    Sent::Exited => !self.exit.is_seen(),
                    Sent::Gone => false,
                };
                let wait = TeardownWait::new(self, warn_after, reached, id, self.teardown_subject(), disposition);
                // The exit is recorded for good: asking again answers it, and blocks on nothing.
                if self.exit_recorded() {
                    let settlement = Settlement::new(self.wait(None), wait.pending.reached);
                    return BeginOutcome::Done(wait.outcome(self, &settlement));
                }
                BeginOutcome::Wait(wait)
            }
            Err(refused) => BeginOutcome::Done(self.look_after_refused_kill(id, refused, disposition)),
        }
    }

    /// The wait of a child a tree kill has just ended, which is sent nothing: the kill bounds the
    /// wait, so it is always pending. `subject` is what the clause calls the child:
    /// [`teardown_subject`](Self::teardown_subject) for a plain child, and the elevation front's
    /// name for a front. `warn_after` is as for [`tear_down`](Self::tear_down).
    pub(crate) fn begin_reap_after_tree_kill(
        &self,
        id: Option<ProcessId>,
        subject: String,
        disposition: Disposition,
        warn_after: Option<Duration>,
    ) -> TeardownWait {
        #[cfg(test)]
        crate::graceful_hooks::run_hook(crate::graceful_hooks::HookPoint::BetweenKillAndWait);
        TeardownWait::new(self, warn_after, true, id, subject, disposition)
    }

    /// What the clause of a root teardown calls a plain child.
    pub(crate) fn teardown_subject(&self) -> String {
        format!("teardown of {}", child_named(self.pid()))
    }

    /// The one look after a kill that failed with `refused` ([`look_at_front`](Self::look_at_front),
    /// with no kill to wait on), worded as a plain child's ([`NotKilled::word`]). `id` is the child's
    /// identity, if the caller read one.
    pub(crate) fn look_after_refused_kill(
        &self,
        id: Option<ProcessId>,
        refused: Error,
        disposition: Disposition,
    ) -> TeardownOutcome {
        let refused_kind = refusal_kind(&refused);
        let step = format!("killing {}", child_named(self.pid()));
        let mut torn = NotKilled::by(refused.in_step(&step)).word(
            self.pid(),
            LookedAt::Child,
            disposition,
            self.look_at_front(id, Ok(None), None),
        );
        torn.refused = Some(refused_kind);
        torn
    }

    /// Looks once at the child this handle is, sending it nothing: an elevation front, or a child no
    /// kill ended. One that has exited is reaped. One that has not is waited for if `reach` says its
    /// place is where a kill landed, and otherwise left. `reach`: `Ok(None)` is no such kill, so a
    /// running child is always left; `Err`: the subtree that kill went through could not be read, so
    /// whether it reached the child is not known. `id` and `warn_after` are as for
    /// [`tear_down`](Self::tear_down).
    pub(crate) fn look_at_front(
        &self,
        id: Option<ProcessId>,
        reach: Result<Option<&dyn Reach>, Error>,
        warn_after: Option<Duration>,
    ) -> FrontLook {
        match self.begin_look_at_front(id, reach, warn_after) {
            BeginOutcome::Done(look) => look,
            BeginOutcome::Wait(wait) => wait.settle(self),
        }
    }

    /// The first half of [`look_at_front`](Self::look_at_front), which never blocks:
    /// [`Done`](BeginOutcome::Done) unless the look finds the front dying, when the pending
    /// [`FrontWait`] is the wait that ends it.
    pub(crate) fn begin_look_at_front(
        &self,
        id: Option<ProcessId>,
        reach: Result<Option<&dyn Reach>, Error>,
        warn_after: Option<Duration>,
    ) -> BeginOutcome<FrontLook, FrontWait> {
        let looked = Settlement::new(self.wait(Some(crate::wait::now())), false);
        if looked.ended() {
            return BeginOutcome::Done(FrontLook::settled(LookOutcome::Ended, looked, id));
        }
        // The look saw it running; an unreadable reach leaves open only whether the kill reached it.
        let running = |look| FrontLook {
            fate: ChildFate::Running { id },
            look,
        };
        let reach = match reach {
            Err(e) => return BeginOutcome::Done(running(LookOutcome::SubtreeUnreadable(e))),
            Ok(None) => return BeginOutcome::Done(running(LookOutcome::LeftRunning)),
            Ok(Some(reach)) => reach,
        };
        match reach.reached(self) {
            Ok(false) => BeginOutcome::Done(running(LookOutcome::LeftRunning)),
            Err(e) => BeginOutcome::Done(running(LookOutcome::PlaceUnreadable(e))),
            // Dying: its kill is pending, so this wait ends.
            Ok(true) => {
                #[cfg(test)]
                crate::graceful_hooks::run_hook(crate::graceful_hooks::HookPoint::BetweenKillAndWait);
                BeginOutcome::Wait(FrontWait {
                    pending: Pending::new(self, warn_after, true),
                    id,
                })
            }
        }
    }
}

/// What the first half of a teardown came to ([`OwnedChild::begin_tear_down`],
/// [`OwnedChild::begin_look_at_front`]): `D`, its answer, when it ended without a wait, or the
/// wait `W` it left, which carries what its second half needs.
#[must_use = "a pending wait that is dropped leaves the child unreaped"]
#[derive(Debug)]
pub(crate) enum BeginOutcome<D, W> {
    /// No wait is left.
    Done(D),
    /// The root's reap is pending.
    Wait(W),
}

/// The wait a teardown's first half left, whichever child and kill it was made on.
#[derive(Debug)]
struct Pending {
    /// The child's handle ([`OwnedChild::handle_id`]), which a wait carried across an await is
    /// checked against: a pid may be absent or shared.
    handle: usize,
    /// How long into the wait it warns that it is slow (`None`: it does not).
    warn_after: Option<Duration>,
    /// Whether a kill reached the child, as [`Settlement::new`] has it.
    reached: bool,
}

impl Pending {
    fn new(child: &OwnedChild, warn_after: Option<Duration>, reached: bool) -> Pending {
        Pending {
            handle: child.handle_id(),
            warn_after,
            reached,
        }
    }

    /// Blocks until `child` has exited and been reaped, and says how that ended. The threshold
    /// starts when the wait does (see [`wait_to_exit`]).
    fn settle(&self, child: &OwnedChild) -> Settlement {
        debug_assert_eq!(
            self.handle,
            child.handle_id(),
            "a wait is settled on the child it began on"
        );
        Settlement::new(wait_to_exit(child, Due::in_(self.warn_after)), self.reached)
    }

    /// [`settle`](Self::settle) awaited, through [`OwnedChild::wait_async`], with no warn: the
    /// threshold is about a blocked thread.
    #[cfg(feature = "tokio")]
    async fn settle_async(&self, child: &mut OwnedChild) -> Settlement {
        debug_assert_eq!(
            self.handle,
            child.handle_id(),
            "a wait is settled on the child it began on"
        );
        Settlement::new(child.wait_async(None).await, self.reached)
    }
}

/// The one wait of a root's teardown: for the child to exit and be reaped, which a kill that reached
/// it bounds. [`settle`](Self::settle) makes it, blocking, and words it as the first half decided.
#[must_use = "a pending wait that is dropped leaves the child unreaped"]
#[derive(Debug)]
pub(crate) struct TeardownWait {
    pending: Pending,
    /// The child's identity, if the first half's caller read one.
    id: Option<ProcessId>,
    /// What the clause calls the child.
    subject: String,
    /// As for [`Kill`].
    disposition: Disposition,
}

impl TeardownWait {
    fn new(
        child: &OwnedChild,
        warn_after: Option<Duration>,
        reached: bool,
        id: Option<ProcessId>,
        subject: String,
        disposition: Disposition,
    ) -> TeardownWait {
        TeardownWait {
            pending: Pending::new(child, warn_after, reached),
            id,
            subject,
            disposition,
        }
    }

    /// Blocks until `child`, the one the first half was made on, has exited and been reaped, and
    /// says what became of it. With a threshold, warns once past it.
    pub(crate) fn settle(self, child: &OwnedChild) -> TeardownOutcome {
        let settlement = self.pending.settle(child);
        self.outcome(child, &settlement)
    }

    /// [`settle`](Self::settle) awaited, with no warn. By reference: a caller whose future is dropped
    /// mid-wait still holds the wait, and settles it blocking, as the drop would.
    #[cfg(feature = "tokio")]
    pub(crate) async fn settle_async(&self, child: &mut OwnedChild) -> TeardownOutcome {
        let settlement = self.pending.settle_async(child).await;
        self.outcome(child, &settlement)
    }

    /// What the root teardown's `settlement`, of the wait on `child`, says of it: its fate and its
    /// clause, led by the subject.
    #[cfg_attr(
        not(test),
        allow(unused_variables, reason = "only the test recorder reads the child")
    )]
    fn outcome(&self, child: &OwnedChild, settlement: &Settlement) -> TeardownOutcome {
        #[cfg(test)]
        if let Some(status) = settlement.status() {
            // An unknown pid records as 0.
            crate::child::spawn::fault::record_teardown_reap(child.pid().unwrap_or(0), status);
        }
        TeardownOutcome::of_settlement(settlement, self.id, &self.subject, self.disposition)
    }
}

/// The one wait of a look at an elevation front: for a front a kill sent elsewhere is ending to
/// exit and be reaped. [`settle`](Self::settle) makes it, blocking.
#[must_use = "a pending wait that is dropped leaves the front unreaped"]
#[derive(Debug)]
pub(crate) struct FrontWait {
    pending: Pending,
    /// The front's identity, if the first half's caller read one.
    id: Option<ProcessId>,
}

impl FrontWait {
    /// Blocks until `child`, the front the first half was made on, has exited and been reaped, and
    /// says how the look ended. With a threshold, warns once past it.
    pub(crate) fn settle(self, child: &OwnedChild) -> FrontLook {
        FrontLook::settled(LookOutcome::Reached, self.pending.settle(child), self.id)
    }

    /// [`settle`](Self::settle) awaited, with no warn, by reference as [`TeardownWait::settle_async`].
    #[cfg(all(feature = "tokio", unix))]
    pub(crate) async fn settle_async(&self, child: &mut OwnedChild) -> FrontLook {
        FrontLook::settled(LookOutcome::Reached, self.pending.settle_async(child).await, self.id)
    }
}

#[cfg(test)]
#[path = "teardown_tests.rs"]
mod teardown_tests;
