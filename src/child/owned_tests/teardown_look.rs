//! The look arm of the teardown policy of `OwnedChild` over a `FakeProcess`: an elevation front,
//! which is sent nothing (see `owned::teardown`). The signals table of every fake is empty, so a
//! signal panics.

use std::cell::RefCell;
use std::io;
use std::time::Duration;

use super::teardown::{due_now, exit, fake, id, slow_warns, PID};
use crate::child::owned::teardown::{FrontLook, LookOutcome, Reach};
use crate::child::owned::OwnedChild;
use crate::error::{ChildFate, Error};
use crate::identity::ProcessId;
use crate::os_process::child::Foreign;
use crate::os_process::fake::{FakeProcess, ReapAnswer};

/// A [`Reach`] with a stated answer, and the pids of the children it was asked about.
pub(super) struct FakeReach {
    answer: Result<bool, Failing>,
    asked: RefCell<Vec<Option<u32>>>,
}

/// How a [`FakeReach`] fails: an I/O error of a kind, or a refusal.
#[derive(Clone, Copy)]
enum Failing {
    Kind(io::ErrorKind),
    Refused,
}

/// The refusal a [`FakeReach::refusing`] answers with.
fn refusal() -> Error {
    Error::Unsupported {
        op: "reading where the front is".to_owned(),
        platform: "linux",
        detail: "cosca requires openat2 (Linux \u{2265} 5.6), refused here".to_owned(),
        source: Some(Error::io_cause(io::Error::from(io::ErrorKind::Other))),
    }
}

impl FakeReach {
    pub(super) fn answering(answer: Result<bool, io::ErrorKind>) -> Self {
        Self {
            answer: answer.map_err(Failing::Kind),
            asked: RefCell::default(),
        }
    }

    /// A reach that answers [`refusal`].
    fn refusing() -> Self {
        Self {
            answer: Err(Failing::Refused),
            asked: RefCell::default(),
        }
    }

    pub(super) fn asked(&self) -> Vec<Option<u32>> {
        self.asked.borrow().clone()
    }
}

impl Reach for FakeReach {
    fn reached(&self, child: &OwnedChild) -> Result<bool, Error> {
        self.asked.borrow_mut().push(child.pid());
        self.would_reach(child)
    }

    fn would_reach(&self, _child: &OwnedChild) -> Result<bool, Error> {
        self.answer.map_err(|failing| match failing {
            Failing::Kind(kind) => Error::Io(io::Error::from(kind)),
            Failing::Refused => refusal(),
        })
    }
}

/// What the look at a front is given to tell whether a kill sent elsewhere reached it: a reach, or
/// none; or the failure of reading the subtree that kill went through.
type Reaches<'a> = Result<Option<&'a dyn Reach>, Error>;

/// `look_at_front(id, reach, warn_after)` over `fake`, and everything it logged on this thread.
fn look_logged(
    fake: &FakeProcess,
    id: Option<ProcessId>,
    reach: Reaches<'_>,
    warn_after: Option<Duration>,
) -> (FrontLook, Vec<(log::Level, String)>) {
    crate::log_capture::install();
    let child = OwnedChild::new(Box::new(fake.clone()), None);
    let mark = crate::log_capture::mark();
    let torn = child.look_at_front(id, reach, warn_after);
    (torn, crate::log_capture::records_since_on_current_thread(mark, ""))
}

fn look(fake: &FakeProcess, reach: Option<&dyn Reach>) -> FrontLook {
    look_logged(fake, Some(id()), Ok(reach), None).0
}

/// How the look at a front went, as far as the tests tell it apart.
#[derive(Debug, PartialEq, Eq)]
enum Went {
    /// The look ended; the fate says how, and `NotKilled::word` words it.
    Ended,
    /// The wait for a front that a kill reached ended, likewise.
    Reached,
    LeftRunning,
    PlaceUnreadable,
    SubtreeUnreadable,
}

fn went(torn: &FrontLook) -> Went {
    match &torn.look {
        LookOutcome::Ended(_) => Went::Ended,
        LookOutcome::Reached(_) => Went::Reached,
        LookOutcome::LeftRunning => Went::LeftRunning,
        LookOutcome::PlaceUnreadable(_) => Went::PlaceUnreadable,
        LookOutcome::SubtreeUnreadable(_) => Went::SubtreeUnreadable,
    }
}

/// The policy words nothing of a front: what the drop says is its own, from the typed look.
#[track_caller]
fn assert_outcome(torn: &FrontLook, fate: ChildFate, went_as: Went) {
    assert_eq!((&torn.fate, went(torn)), (&fate, went_as), "{torn:?}");
}

/// A front that has exited at the look is reaped, and nothing asks where it is.
///
/// Mutant: the reach is asked first.
#[skuld::test]
fn a_front_that_has_exited_is_reaped_without_asking_where_it_is() {
    let fake = fake().reaps([ReapAnswer::Exited(exit())]);
    let reach = FakeReach::answering(Ok(true));
    let torn = look(&fake, Some(&reach));
    assert_outcome(&torn, ChildFate::Reaped, Went::Ended);
    assert_eq!(reach.asked(), []);
}

/// A running front with no reach is left running, not waited for, and not worded by the policy.
///
/// Mutants: it is waited for; it is called reaped; the policy words it.
#[skuld::test]
fn a_running_front_with_no_reach_is_left_running_and_not_waited_for() {
    let fake = fake().reaps([ReapAnswer::Running]);
    let torn = look(&fake, None);
    assert_outcome(&torn, ChildFate::Running { id: Some(id()) }, Went::LeftRunning);
    assert_eq!(fake.looks(), 1);
    assert_eq!(crate::wait::block_probe::take(), [], "no wait");
}

/// A running front the kill did not reach is left, as with no reach, and the reach was asked once
/// about this child.
///
/// Mutant: `Ok(false)` is taken for `Ok(true)`.
#[skuld::test]
fn a_running_front_the_kill_did_not_reach_is_left_running() {
    let fake = fake().reaps([ReapAnswer::Running]);
    let reach = FakeReach::answering(Ok(false));
    let torn = look(&fake, Some(&reach));
    assert_outcome(&torn, ChildFate::Running { id: Some(id()) }, Went::LeftRunning);
    assert_eq!(reach.asked(), [Some(PID)]);
    assert_eq!(crate::wait::block_probe::take(), [], "no wait");
}

/// A running front the kill reached is dying: it is waited for, without a bound, and reaped.
///
/// Mutants: it is left; the wait is a look; the wait is bounded.
#[skuld::test]
fn a_running_front_the_kill_reached_is_waited_for_and_reaped() {
    let fake = fake().reaps([ReapAnswer::Running, ReapAnswer::Running, ReapAnswer::Exited(exit())]);
    let torn = look(&fake, Some(&FakeReach::answering(Ok(true))));
    assert_outcome(&torn, ChildFate::Reaped, Went::Reached);
    assert_eq!(fake.looks(), 3, "the look, the wait's look, the look the wait woke to");
    assert_eq!(crate::wait::block_probe::take(), [None], "one unbounded block");
}

/// A wait for a dying front that fails leaves it unaccounted for. The kill landed, so the fate is
/// `Killed`.
///
/// Mutant: the failure is dropped; the fate is `Unknown`.
#[skuld::test]
fn a_failed_wait_for_a_reached_front_is_unaccounted_for() {
    let fake = fake().reaps([ReapAnswer::Running, ReapAnswer::Err(io::ErrorKind::Other)]);
    let torn = look(&fake, Some(&FakeReach::answering(Ok(true))));
    assert_outcome(&torn, ChildFate::Killed, Went::Reached);
}

/// A front reaped by someone else between the look and the wait is `Killed` (the cgroup kill landed
/// first), unaccounted for, and nothing above `debug` is logged.
///
/// Mutants: the foreign reap is warned of; it is `Gone`.
#[skuld::test]
fn a_front_reaped_elsewhere_between_the_look_and_the_wait_is_killed_and_silent() {
    let fake = fake().reaps([ReapAnswer::Running, ReapAnswer::Foreign(Foreign::Gone)]);
    let (torn, records) = look_logged(&fake, Some(id()), Ok(Some(&FakeReach::answering(Ok(true)))), None);
    assert_outcome(&torn, ChildFate::Killed, Went::Reached);
    assert!(
        records.iter().all(|(level, _)| *level >= log::Level::Debug),
        "{records:?}"
    );
}

/// A front reaped by someone else in the wait for it, whose zombie launchd holds, is `Killed`, as for
/// any foreign reap after the kill, and the policy logs nothing above `debug`: the note is the
/// wording's.
///
/// Mutant: the policy logs the launchd note itself.
#[skuld::test]
fn a_dying_front_launchd_holds_is_killed_and_not_logged_by_the_policy() {
    let fake = fake().reaps([ReapAnswer::Running, ReapAnswer::Foreign(Foreign::Orphaned)]);
    let (torn, records) = look_logged(&fake, Some(id()), Ok(Some(&FakeReach::answering(Ok(true)))), None);
    assert_outcome(&torn, ChildFate::Killed, Went::Reached);
    assert!(
        records.iter().all(|(level, _)| *level < log::Level::Warn),
        "{records:?}"
    );
}

/// A front whose place cannot be read is not waited for. The look saw it running, so its fate is
/// `Running`, and it is left for an unreadable place.
///
/// Mutants: an unreadable place is taken for reached; the fate is `Unknown`.
#[skuld::test]
fn a_front_whose_place_cannot_be_read_is_left_running_and_not_waited_for() {
    let fake = fake().reaps([ReapAnswer::Running]);
    let torn = look(&fake, Some(&FakeReach::answering(Err(io::ErrorKind::Other))));
    assert_outcome(&torn, ChildFate::Running { id: Some(id()) }, Went::PlaceUnreadable);
    assert_eq!(fake.looks(), 1);
    assert_eq!(crate::wait::block_probe::take(), [], "no wait");
}

/// What the test reads an error back by, to tell the error that went in from a copy of it.
#[derive(Debug)]
struct Original;

impl std::fmt::Display for Original {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the leaf cannot be read")
    }
}

impl std::error::Error for Original {}

/// A front whose leaf's subtree cannot be read is left running for that, not for an unreadable
/// place, with the very error it was given.
///
/// Mutants: an unreadable subtree is reported as an unreadable place; the error is rebuilt from its
/// kind and text; the fate is `Unknown`.
#[skuld::test]
fn a_front_whose_subtree_cannot_be_read_is_left_for_the_subtree_with_its_own_error() {
    let fake = fake().reaps([ReapAnswer::Running]);
    let unreadable = Error::Io(io::Error::new(io::ErrorKind::PermissionDenied, Original));
    let (torn, _) = look_logged(&fake, Some(id()), Err(unreadable), None);
    assert_outcome(&torn, ChildFate::Running { id: Some(id()) }, Went::SubtreeUnreadable);
    let LookOutcome::SubtreeUnreadable(Error::Io(e)) = &torn.look else {
        panic!("{torn:?}");
    };
    assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
    assert!(e.get_ref().is_some_and(|inner| inner.is::<Original>()), "{e:?}");
}

/// A front that has exited is reaped whatever the subtree: the subtree is asked about only for a
/// front still running.
///
/// Mutant: an unreadable subtree is looked at before the front.
#[skuld::test]
fn a_front_that_has_exited_is_reaped_though_its_subtree_cannot_be_read() {
    let fake = fake().reaps([ReapAnswer::Exited(exit())]);
    let (torn, _) = look_logged(
        &fake,
        Some(id()),
        Err(Error::Io(io::Error::from(io::ErrorKind::Other))),
        None,
    );
    assert_outcome(&torn, ChildFate::Reaped, Went::Ended);
}

/// A live front that only its cgroup's kill can end is sent nothing, so what the rule reads after that kill records the
/// front's exit as certain. A cgroup kill that failed reached no front, and records nothing.
///
/// Mutants: a front its cgroup's kill reached is not recorded; one of a failed kill is.
#[skuld::test]
fn a_front_its_cgroups_kill_reached_has_a_certain_exit() {
    use crate::elevation::elevation_tests::report;
    use crate::elevation::front::{AloneStep, KillRootOutcome};
    use crate::elevation::{Backend, ElevatedVia};
    use crate::os_process::child::PeekOutcome;

    for landed in [true, false] {
        // The rule's read before the kill, and the one after it.
        let front = fake().peeks([Ok(PeekOutcome::Running), Ok(PeekOutcome::Running)]);
        let sudo = report(ElevatedVia::Wrapped(Backend::Sudo));
        let child = OwnedChild::new(Box::new(front.clone()), Some(sudo));
        let sent = if landed { Ok(()) } else { Err(refusal()) };

        let killed: KillRootOutcome<()> = child.kill_root(
            Some(&FakeReach::answering(Ok(true))),
            |_| AloneStep::Killed(sent),
            |_| panic!("the rule left the front to its cgroup"),
        );

        let KillRootOutcome::Contained(reached) = killed else {
            panic!("landed {landed}: the cgroup's kill was the front's one kill");
        };
        assert_eq!(reached.is_ok(), landed, "{reached:?}");
        assert_eq!(child.exit().is_certain(), landed, "landed {landed}");
    }
}

/// A front of a cgroup that was not killed, whose leaf's subtree cannot be read either: the clause says that the
/// kill failed, and not beside it that the kill may have ended the front.
///
/// Mutant: an unreadable subtree is worded as an unreadable place, which is read only after a kill that landed.
#[skuld::test]
fn a_front_of_an_unkilled_cgroup_is_not_said_to_be_maybe_ended_by_the_kill() {
    use crate::child::owned::teardown::{Disposition, LookedAt, NotKilled};
    use crate::elevation::front::{Front, CGROUP_NOT_KILLED};

    let look = FrontLook {
        fate: ChildFate::Running { id: Some(id()) },
        look: LookOutcome::SubtreeUnreadable(Error::Io(io::Error::other("unread 5b1f"))),
    };

    let torn = NotKilled::in_words(CGROUP_NOT_KILLED).word(PID, LookedAt::Front(Front::Sudo), Disposition::Leave, look);

    let said = torn.remains().detail.expect("a front left is said");
    assert!(
        said.starts_with("elevation front pid 4242 is left unreaped: its cgroup was not killed, ")
            && said.ends_with(
                "; its leaf's subtree cannot be read, so it is not known whether it was still in its cgroup"
            ),
        "{said}"
    );
}

/// What a teardown says of each way it leaves a front, over what the look at it returned: the front's pid,
/// what became of it, and, of one not known to have ended, why it was sent no kill, once.
#[cfg(unix)]
mod worded {
    use super::super::teardown::warn_of;
    use super::super::teardown_lines::said_of;
    use super::*;
    use crate::child::lifecycle::Wording;
    use crate::child::owned::teardown::{Disposition, TeardownOutcome};

    const WHY: &str = "its spawn failed";

    /// Why the front was sent no kill, with [`WHY`], and what that leaves of its program.
    const REASON: &str = "its spawn failed, and it was sent no kill of its own, as it is what sudo left this process \
                          tracking: sudo itself, which runs as this user and outlives the elevated program it \
                          launched, so a kill would orphan the program, or, with direct exec, the root program \
                          itself, whose kill is refused; the elevated program may be running";

    /// The two things a caller can do with a front still running. An outcome that hands nothing
    /// back is worded the same under both.
    const BOTH: [Disposition; 2] = [Disposition::Leave, Disposition::HandBack];

    /// The outcome of `tear_down` over `fake`, as the drop words it for a caller that does
    /// `disposition`, and what the wording logged: nothing, the caller logs the clause.
    fn worded_by_the_drop(
        disposition: Disposition,
        fake: &FakeProcess,
        reach: Reaches<'_>,
    ) -> (TeardownOutcome, Vec<(log::Level, String)>) {
        let (torn, _) = look_logged(fake, Some(id()), reach, None);
        let mark = crate::log_capture::mark();
        let worded = crate::child::owned::teardown::NotKilled::in_words(WHY).word(
            PID,
            crate::child::owned::teardown::LookedAt::Front(crate::elevation::front::Front::Sudo),
            disposition,
            torn,
        );
        (
            worded,
            crate::log_capture::records_since_on_current_thread(mark, "elevation front pid"),
        )
    }

    /// The clause is a warn that says `wanted`, for the caller's one warn.
    #[track_caller]
    fn assert_left(disposition: Disposition, reach: Reaches<'_>, fake: &FakeProcess, wanted: &str) {
        let (worded, records) = worded_by_the_drop(disposition, fake, reach);
        assert_eq!(warn_of(&worded), Some(wanted), "{disposition:?}: {worded:?}");
        assert_eq!(worded.remains().detail.as_deref(), Some(wanted), "{disposition:?}");
        assert_eq!(records, [], "the wording logs nothing: the caller does");
    }

    /// The clause is a `debug` line that says `wanted`.
    #[track_caller]
    fn assert_debug(disposition: Disposition, reach: Reaches<'_>, fake: &FakeProcess, wanted: &str) {
        let (worded, records) = worded_by_the_drop(disposition, fake, reach);
        assert_eq!(
            said_of(&worded),
            Some((log::Level::Debug, wanted.to_owned())),
            "{disposition:?}: {worded:?}"
        );
        assert_eq!(records, [], "the wording logs nothing: the caller does");
    }

    /// What `word_front` builds is uncollected (`wanted`) or not, as the look left the front.
    #[track_caller]
    fn assert_uncollected(disposition: Disposition, reach: Reaches<'_>, fake: &FakeProcess, wanted: bool) {
        let (worded, _) = worded_by_the_drop(disposition, fake, reach);
        assert_eq!(
            matches!(worded.said(), Some(Wording::Uncollected(_))),
            wanted,
            "{disposition:?}: {worded:?}"
        );
        assert_eq!(worded.uncollected(), wanted, "{disposition:?}: {worded:?}");
    }

    /// A front is worded as uncollected exactly when it is still this process's: seen running (left,
    /// its place or its leaf's subtree unreadable) or whose look or wait failed; one reaped here or
    /// elsewhere is not.
    ///
    /// Mutant: `word_front` builds `Collected(Warn, ..)` for `LeftRunning`, `PlaceUnreadable` or
    /// `SubtreeUnreadable`.
    #[skuld::test]
    fn a_front_is_worded_uncollected_exactly_when_it_is_still_ours() {
        let unreadable = || Err(Error::Io(io::Error::from(io::ErrorKind::Other)));
        for disposition in BOTH {
            let running = || fake().reaps([ReapAnswer::Running]);
            assert_uncollected(disposition, Ok(None), &running(), true);
            assert_uncollected(
                disposition,
                Ok(Some(&FakeReach::answering(Ok(false)))),
                &running(),
                true,
            );
            assert_uncollected(
                disposition,
                Ok(Some(&FakeReach::answering(Err(io::ErrorKind::Other)))),
                &running(),
                true,
            );
            assert_uncollected(disposition, unreadable(), &running(), true);
            let failed = || fake().reaps([ReapAnswer::Err(io::ErrorKind::Other)]);
            assert_uncollected(disposition, Ok(None), &failed(), true);
            assert_uncollected(
                disposition,
                Ok(Some(&FakeReach::answering(Ok(true)))),
                &fake().reaps([ReapAnswer::Running, ReapAnswer::Err(io::ErrorKind::Other)]),
                true,
            );
            assert_uncollected(
                disposition,
                Ok(None),
                &fake().reaps([ReapAnswer::Exited(exit())]),
                false,
            );
            assert_uncollected(
                disposition,
                Ok(None),
                &fake().reaps([ReapAnswer::Foreign(Foreign::Gone)]),
                false,
            );
            assert_uncollected(
                disposition,
                Ok(Some(&FakeReach::answering(Ok(true)))),
                &fake().reaps([ReapAnswer::Running, ReapAnswer::Foreign(Foreign::Gone)]),
                false,
            );
        }
    }

    #[skuld::test]
    fn a_front_left_running_is_worded_with_why() {
        assert_left(
            Disposition::Leave,
            Ok(None),
            &fake().reaps([ReapAnswer::Running]),
            &format!("elevation front pid 4242 is left running and unreaped: {REASON}"),
        );
        assert_left(
            Disposition::Leave,
            Ok(Some(&FakeReach::answering(Ok(false)))),
            &fake().reaps([ReapAnswer::Running]),
            &format!("elevation front pid 4242 is left running and unreaped: {REASON}"),
        );
    }

    /// For a caller that hands the front back it is running, where for one that leaves it, it is left.
    ///
    /// Mutant: the wording ignores the disposition.
    #[skuld::test]
    fn a_front_left_running_is_worded_as_running_for_a_caller_that_hands_it_back() {
        assert_left(
            Disposition::HandBack,
            Ok(None),
            &fake().reaps([ReapAnswer::Running]),
            &format!("elevation front pid 4242 is running and unreaped: {REASON}"),
        );
        assert_left(
            Disposition::HandBack,
            Ok(Some(&FakeReach::answering(Ok(false)))),
            &fake().reaps([ReapAnswer::Running]),
            &format!("elevation front pid 4242 is running and unreaped: {REASON}"),
        );
    }

    /// Mutant: `Leave` words the front as handed back.
    #[skuld::test]
    fn a_front_whose_place_cannot_be_read_is_worded_as_left_for_a_caller_that_leaves_it() {
        assert_left(
            Disposition::Leave,
            Ok(Some(&FakeReach::answering(Err(io::ErrorKind::Other)))),
            &fake().reaps([ReapAnswer::Running]),
            &format!(
                "elevation front pid 4242 is left unreaped: {REASON}; where it is cannot be read, so it is not known whether the cgroup kill \
                 ended it"
            ),
        );
    }

    /// Mutant: `HandBack` words the front as left.
    #[skuld::test]
    fn a_front_whose_place_cannot_be_read_is_worded_as_running_for_a_caller_that_hands_it_back() {
        assert_left(
            Disposition::HandBack,
            Ok(Some(&FakeReach::answering(Err(io::ErrorKind::Other)))),
            &fake().reaps([ReapAnswer::Running]),
            &format!(
                "elevation front pid 4242 is running and unreaped: {REASON}; where it is cannot be read, so it is not known whether the cgroup kill \
                 ended it"
            ),
        );
    }

    /// A refusal that hides where a front is reads in its own words, in the one line of a log, with what it hid
    /// between them and its cause, and the failure it leaves is still the `Unsupported` it was.
    ///
    /// Mutants: the refusal is worded as an I/O failure; the failure is rebuilt as `Error::Io`; the log line has
    /// no failure.
    #[skuld::test]
    fn a_front_whose_place_a_refusal_hides_is_worded_in_its_own_words_and_fails_as_unsupported() {
        for disposition in BOTH {
            let fake = fake().reaps([ReapAnswer::Running]);
            let (worded, _) = worded_by_the_drop(disposition, &fake, Ok(Some(&FakeReach::refusing())));
            let failures = worded.remains().failures.expect("the look's failure");
            let listed: Vec<_> = failures.iter().collect();
            let [kept] = listed[..] else {
                panic!("{disposition:?}: {listed:?}");
            };
            let Error::Unsupported { source, .. } = &**kept else {
                panic!("{disposition:?}: {kept:?}");
            };
            assert!(source.is_some(), "{disposition:?}: the refusal's cause is kept");
            let (line, _) = worded.take_warn(crate::containment::dispatch::TeardownCaller::Drop);
            let line = line.expect("a warn");
            assert!(
                line.ends_with(
                    " (reading where the front is is not supported on linux: cosca requires openat2 (Linux \u{2265} \
                     5.6), refused here; where elevation front pid 4242 is cannot be read: an I/O operation failed: \
                     other error)"
                ),
                "{disposition:?}: {line}"
            );
        }
    }

    /// Mutant: `Leave` words the front as handed back.
    #[skuld::test]
    fn a_front_whose_subtree_cannot_be_read_is_worded_as_left_for_a_caller_that_leaves_it() {
        assert_left(
            Disposition::Leave,
            Err(Error::Io(io::Error::from(io::ErrorKind::Other))),
            &fake().reaps([ReapAnswer::Running]),
            &format!(
                "elevation front pid 4242 is left unreaped: {REASON}; its leaf's subtree cannot be read, so it is not known whether it was still \
                 in its cgroup"
            ),
        );
    }

    /// Mutant: `HandBack` words the front as left.
    #[skuld::test]
    fn a_front_whose_subtree_cannot_be_read_is_worded_as_running_for_a_caller_that_hands_it_back() {
        assert_left(
            Disposition::HandBack,
            Err(Error::Io(io::Error::from(io::ErrorKind::Other))),
            &fake().reaps([ReapAnswer::Running]),
            &format!(
                "elevation front pid 4242 is running and unreaped: {REASON}; its leaf's subtree cannot be read, so it is not known whether it was still \
                 in its cgroup"
            ),
        );
    }

    /// A front whose kill the rule refused, however the look at it left it: the one line of a log has the refusal and
    /// the look's own error, and the `detail` of an error, whose `cleanup` has the two, has neither. The reason the
    /// refusal gives is said by it alone.
    ///
    /// Mutants: the line loses the refusal, or the failed read; the `detail` repeats either, or gives the refusal's
    /// reason itself; `Leave` and `HandBack` are swapped; the clause does not say that the program may be running.
    #[skuld::test]
    fn a_refused_front_is_said_with_every_failure_in_a_log_and_with_none_in_a_detail() {
        use crate::child::owned::teardown::{LookedAt, NotKilled};
        use crate::elevation::front::Front;

        fn running(look: LookOutcome) -> FrontLook {
            FrontLook {
                fate: ChildFate::Running { id: Some(id()) },
                look,
            }
        }

        let why = "it was sent no kill of its own; the elevated program may be running";
        let unplaced =
            format!("{why}; where it is cannot be read, so it is not known whether the cgroup kill ended it");
        let unread =
            format!("{why}; its leaf's subtree cannot be read, so it is not known whether it was still in its cgroup");
        type Look = fn() -> FrontLook;
        let rows: [(Look, String, String, Option<&str>); 4] = [
            (
                || running(LookOutcome::LeftRunning),
                format!(" is running and unreaped: {why}"),
                format!(" is left running and unreaped: {why}"),
                None,
            ),
            (
                || running(LookOutcome::PlaceUnreadable(Error::Io(io::Error::other("unread 5b1f")))),
                format!(" is running and unreaped: {unplaced}"),
                format!(" is left unreaped: {unplaced}"),
                Some("unread 5b1f"),
            ),
            (
                || {
                    running(LookOutcome::SubtreeUnreadable(Error::Io(io::Error::other(
                        "unread 5b1f",
                    ))))
                },
                format!(" is running and unreaped: {unread}"),
                format!(" is left unreaped: {unread}"),
                Some("unread 5b1f"),
            ),
            (
                || super::look(&fake().reaps([ReapAnswer::Err(io::ErrorKind::Other)]), None),
                format!(": the wait failed; {why}"),
                format!(": the wait failed; left unreaped; {why}"),
                Some("other error"),
            ),
        ];
        for (look, handed_back, left, unread) in rows {
            for (disposition, is) in [(Disposition::HandBack, &handed_back), (Disposition::Leave, &left)] {
                let torn = NotKilled::by(refusal()).word(PID, LookedAt::Front(Front::Sudo), disposition, look());

                let wanted = format!("elevation front pid 4242{is}");
                assert_eq!(torn.remains().detail.as_ref(), Some(&wanted));
                let (line, _) = torn.take_warn(crate::containment::dispatch::TeardownCaller::Drop);
                let line = line.expect("a child left is a warn");
                let failures = line
                    .strip_prefix(&wanted)
                    .expect("the line is the clause, then the failures");
                assert!(
                    failures.starts_with(&format!(" ({}", crate::error::said(&refusal()))),
                    "{line}"
                );
                assert!(unread.is_none_or(|unread| failures.contains(unread)), "{line}");
            }
        }
    }

    /// The suffix of an uncollected front: left by a caller that leaves it, and nothing for one that hands it
    /// back.
    ///
    /// Mutant: the wording ignores the disposition.
    fn suffix_of(disposition: Disposition) -> &'static str {
        match disposition {
            Disposition::Leave => crate::child::owned::owned_tests::teardown_lines::LEFT,
            Disposition::HandBack => "",
        }
    }

    /// A look that failed, and a wait that failed after the kill, are the same failed wait. Only the first leaves it
    /// open what became of the front, and so says why it was sent no kill, and that its program may be running.
    ///
    /// Mutants: a front whose fate is `Unknown` is not said to be one whose program may be running; a killed one is.
    #[skuld::test]
    fn a_front_whose_wait_failed_is_worded() {
        let worded = |after: &str, disposition: Disposition| {
            format!(
                "elevation front pid 4242{after}: the wait failed{}",
                suffix_of(disposition)
            )
        };
        for disposition in BOTH {
            assert_left(
                disposition,
                Ok(None),
                &fake().reaps([ReapAnswer::Err(io::ErrorKind::Other)]),
                &format!("{}; {REASON}", worded("", disposition)),
            );
            assert_left(
                disposition,
                Ok(Some(&FakeReach::answering(Ok(true)))),
                &fake().reaps([ReapAnswer::Running, ReapAnswer::Err(io::ErrorKind::Other)]),
                &worded(" was killed through its cgroup", disposition),
            );
        }
    }

    /// A front reaped with a status is said at `debug` as reaped, "after the kill" only after a wait
    /// that a kill sent elsewhere bounded.
    ///
    /// Mutants: the clause is a warn, or missing; "after the kill" ignores the kill.
    #[skuld::test]
    fn a_front_reaped_with_a_status_is_said_at_debug() {
        for disposition in BOTH {
            assert_debug(
                disposition,
                Ok(None),
                &fake().reaps([ReapAnswer::Exited(exit())]),
                "elevation front pid 4242: reaped it",
            );
            assert_debug(
                disposition,
                Ok(Some(&FakeReach::answering(Ok(true)))),
                &fake().reaps([ReapAnswer::Running, ReapAnswer::Running, ReapAnswer::Exited(exit())]),
                "elevation front pid 4242 was killed through its cgroup: reaped it after the kill",
            );
        }
    }

    /// A front whose zombie launchd holds is warned of at the first look and in the wait for it, led
    /// by its name.
    ///
    /// Mutant: the wording is quiet about launchd, or says it at `debug`.
    #[skuld::test]
    fn a_front_launchd_holds_is_warned_of_in_the_wording() {
        let note = "not ours to reap (launchd holds its zombie, because its tracer died)";
        for disposition in BOTH {
            assert_left(
                disposition,
                Ok(None),
                &fake().reaps([ReapAnswer::Foreign(Foreign::Orphaned)]),
                &format!("elevation front pid 4242: {note}"),
            );
            assert_left(
                disposition,
                Ok(Some(&FakeReach::answering(Ok(true)))),
                &fake().reaps([ReapAnswer::Running, ReapAnswer::Foreign(Foreign::Orphaned)]),
                &format!("elevation front pid 4242 was killed through its cgroup: {note}"),
            );
        }
    }

    #[skuld::test]
    fn a_front_reaped_by_someone_else_is_said_at_debug() {
        for disposition in BOTH {
            assert_debug(
                disposition,
                Ok(None),
                &fake().reaps([ReapAnswer::Foreign(Foreign::Gone)]),
                "elevation front pid 4242: reaped by someone else",
            );
            assert_debug(
                disposition,
                Ok(Some(&FakeReach::answering(Ok(true)))),
                &fake().reaps([ReapAnswer::Running, ReapAnswer::Foreign(Foreign::Gone)]),
                "elevation front pid 4242 was killed through its cgroup: reaped by someone else",
            );
        }
    }
}

/// A front someone else reaped is gone, unaccounted for.
///
/// Mutant: the look reads it as running.
#[skuld::test]
fn a_front_reaped_by_someone_else_is_gone() {
    let fake = fake().reaps([ReapAnswer::Foreign(Foreign::Gone)]);
    let reach = FakeReach::answering(Ok(true));
    let torn = look(&fake, Some(&reach));
    assert_outcome(&torn, ChildFate::Gone, Went::Ended);
    assert_eq!(reach.asked(), []);
}

/// A place a refusal hides is held as the `Unsupported` it was, not rebuilt as an I/O failure.
///
/// Mutant: the look wraps the reach's error as `Error::Io`.
#[skuld::test]
fn a_front_whose_place_a_refusal_hides_keeps_the_refusal() {
    let fake = fake().reaps([ReapAnswer::Running]);
    let torn = look(&fake, Some(&FakeReach::refusing()));
    assert_outcome(&torn, ChildFate::Running { id: Some(id()) }, Went::PlaceUnreadable);
    let LookOutcome::PlaceUnreadable(Error::Unsupported { op, .. }) = &torn.look else {
        panic!("{torn:?}");
    };
    assert_eq!(op, "reading where the front is");
}

/// A front whose zombie launchd holds is gone and collected, and the policy logs nothing above
/// `debug`: the launchd note is the wording's.
///
/// Mutant: the policy logs that launchd holds the zombie.
#[skuld::test]
fn a_front_launchd_holds_is_gone_and_not_logged_by_the_policy() {
    let fake = fake().reaps([ReapAnswer::Foreign(Foreign::Orphaned)]);
    let (torn, records) = look_logged(&fake, Some(id()), Ok(None), None);
    assert_outcome(&torn, ChildFate::Gone, Went::Ended);
    assert!(
        records.iter().all(|(level, _)| *level < log::Level::Warn),
        "{records:?}"
    );
}

/// A front with no pid that launchd holds is as quiet in the policy.
///
/// Mutant: the note is built for a pid-less front.
#[skuld::test]
fn a_pidless_front_launchd_holds_is_gone_and_not_logged_by_the_policy() {
    let fake = FakeProcess::new([]).reaps([ReapAnswer::Foreign(Foreign::Orphaned)]);
    let (torn, records) = look_logged(&fake, None, Ok(None), None);
    assert_outcome(&torn, ChildFate::Gone, Went::Ended);
    assert!(
        records.iter().all(|(level, _)| *level < log::Level::Warn),
        "{records:?}"
    );
}

/// A look that fails leaves the front unaccounted for, with an unknown fate.
///
/// Mutant: the failed look is read as an exit or as running.
#[skuld::test]
fn a_failed_look_at_a_front_is_unknown() {
    let fake = fake().reaps([ReapAnswer::Err(io::ErrorKind::Other)]);
    let reach = FakeReach::answering(Ok(true));
    let torn = look(&fake, Some(&reach));
    assert_outcome(&torn, ChildFate::Unknown, Went::Ended);
    assert_eq!(reach.asked(), []);
}

/// A look sends nothing, whatever it finds.
///
/// Mutant: the front is signalled (the empty `signals` table panics, and the send is recorded).
#[skuld::test]
fn a_look_teardown_sends_nothing() {
    let fake = fake().reaps([ReapAnswer::Running]);
    let _ = look(&fake, None);
    assert_eq!(fake.signal_calls(), []);
}

/// The identity the caller read, or its absence, is the one a running front keeps.
///
/// Mutant: the outcome carries a made-up identity.
#[skuld::test]
fn the_identity_passes_into_a_front_left_running() {
    for given in [Some(id()), None] {
        let fake = fake().reaps([ReapAnswer::Running]);
        let (torn, _) = look_logged(&fake, given, Ok(None), None);
        assert_eq!(torn.fate, ChildFate::Running { id: given });
    }
}

/// A front with no pid is left running like any other.
///
/// Mutant: a pid is made up.
#[skuld::test]
fn a_pidless_front_is_left_running() {
    let fake = FakeProcess::new([]).reaps([ReapAnswer::Running]);
    let torn = look(&fake, None);
    assert_eq!(went(&torn), Went::LeftRunning, "{torn:?}");
}

/// A front waited for past the threshold is warned of once before the wait blocks; one that exits
/// before it is not.
///
/// Mutants: no warn; the warn is not conditional on the bounded wait.
#[skuld::test]
fn a_front_waited_for_past_its_threshold_warns_once() {
    // The look sees it running; then the bounded wait either finds it still running (the warn) or
    // reaps it.
    for (reaps, warned) in [
        (
            vec![ReapAnswer::Running, ReapAnswer::Running, ReapAnswer::Exited(exit())],
            1,
        ),
        (vec![ReapAnswer::Running, ReapAnswer::Exited(exit())], 0),
    ] {
        let fake = fake().reaps(reaps);
        let (torn, records) = look_logged(
            &fake,
            Some(id()),
            Ok(Some(&FakeReach::answering(Ok(true)))),
            Some(due_now()),
        );
        assert_outcome(&torn, ChildFate::Reaped, Went::Reached);
        assert_eq!(slow_warns(&records).len(), warned, "{records:?}");
    }
}

/// A front left running is never waited for, so a threshold never has it look for the exit.
///
/// Mutant: the threshold's watch runs whatever the reach said (the empty `exited` table panics).
#[skuld::test]
fn a_front_left_running_never_looks_for_the_exit() {
    let fake = fake().reaps([ReapAnswer::Running]);
    let (torn, records) = look_logged(&fake, Some(id()), Ok(None), Some(due_now()));
    assert_eq!(went(&torn), Went::LeftRunning, "{torn:?}");
    assert_eq!(fake.looks(), 1);
    assert_eq!(slow_warns(&records).len(), 0);
}

/// A look is not a root teardown; a kill is.
///
/// Mutant: the count is taken at the entry point.
#[skuld::test]
fn a_look_teardown_counts_no_root_teardown() {
    let recorder = crate::child::owned::seams::record_root_teardowns();
    let fake = fake().reaps([ReapAnswer::Exited(exit())]);
    let _ = look(&fake, None);
    assert_eq!(recorder.count(), 0);
}

/// A child that a kill sent elsewhere reached after its own was refused is said to be killed through its cgroup, and
/// how its wait went. The refusal is no failure of a teardown that ended the child: it is said once, at `debug`.
///
/// Mutants: the refusal stays among the failures; the clause gives the refusal as the reason; the refusal is lost.
#[skuld::test]
fn a_child_its_cgroups_kill_reached_is_said_to_be_killed_and_not_refused() {
    use crate::child::owned::teardown::{Disposition, LookedAt, NotKilled};
    use crate::elevation::front::Front;

    for (at, named) in [
        (LookedAt::Front(Front::Sudo), "elevation front pid 4242"),
        (LookedAt::Child, "child 4242"),
    ] {
        let killed = format!("{named} was killed through its cgroup");
        let failed = format!("{killed}: the wait failed");
        for (reap, said, detail, failures) in [
            (
                ReapAnswer::Exited(exit()),
                format!("{killed}: reaped it after the kill"),
                None,
                0,
            ),
            (ReapAnswer::Err(io::ErrorKind::Other), failed.clone(), Some(failed), 1),
        ] {
            let fake = fake().reaps([ReapAnswer::Running, reap]);
            let look = look(&fake, Some(&FakeReach::answering(Ok(true))));
            let mark = crate::log_capture::mark();

            let torn = NotKilled::by(refusal()).word(PID, at, Disposition::HandBack, look);

            assert_eq!(torn.said().map(|said| said.text()), Some(said.as_str()));
            let remains = torn.remains();
            assert_eq!(remains.detail, detail, "{said}");
            let listed: Vec<_> = remains.failures.iter().flat_map(|failures| failures.iter()).collect();
            assert_eq!(listed.len(), failures, "{said}: only a failed wait: {listed:?}");
            assert!(
                !listed.iter().any(|e| matches!(&***e, Error::Unsupported { .. })),
                "{said}: {listed:?}"
            );
            let superseded = crate::log_capture::records_since_on_current_thread(mark, "reading where the front is");
            assert!(
                matches!(superseded.as_slice(), [(log::Level::Debug, _)]),
                "{said}: {superseded:?}"
            );
        }
    }
}

/// A refused kill is a failure of a teardown that leaves its child running, or that cannot say what became of it. Of a
/// child that is then found to have ended, whatever ended it, the refusal is said once, at `debug`.
///
/// Mutants: a look that finds the child ended keeps the refusal among the failures, or drops it unsaid; a look that
/// failed, or that cannot place the child, loses it.
#[skuld::test]
fn a_refused_kill_is_a_failure_unless_the_child_is_known_to_have_ended() {
    use crate::child::owned::teardown::{Disposition, LookedAt, NotKilled};
    use crate::elevation::front::Front;

    let unplaced = FakeReach::answering(Err(io::ErrorKind::Other));
    let unread = || Error::Io(io::Error::from(io::ErrorKind::Other));
    for at in [LookedAt::Front(Front::Sudo), LookedAt::Child] {
        let looks: [(&str, ReapAnswer, Reaches<'_>, bool); 7] = [
            ("reaped", ReapAnswer::Exited(exit()), Ok(None), false),
            ("reaped elsewhere", ReapAnswer::Foreign(Foreign::Gone), Ok(None), false),
            (
                "held by launchd",
                ReapAnswer::Foreign(Foreign::Orphaned),
                Ok(None),
                false,
            ),
            ("missed", ReapAnswer::Running, Ok(None), true),
            ("failed look", ReapAnswer::Err(io::ErrorKind::Other), Ok(None), true),
            ("place unread", ReapAnswer::Running, Ok(Some(&unplaced)), true),
            ("subtree unread", ReapAnswer::Running, Err(unread()), true),
        ];
        for (row, reap, reach, fails) in looks {
            let row = format!("{at:?}, {row}");
            let (look, _) = look_logged(&fake().reaps([reap]), Some(id()), reach, None);
            let mark = crate::log_capture::mark();

            let torn = NotKilled::by(refusal()).word(PID, at, Disposition::HandBack, look);

            let failures = torn.remains().failures;
            let refusals = failures
                .iter()
                .flat_map(|failures| failures.iter())
                .filter(|failure| matches!(&***failure, Error::Unsupported { .. }))
                .count();
            assert_eq!(refusals, usize::from(fails), "{row}: {failures:?}");
            let said = crate::log_capture::records_since_on_current_thread(mark, "reading where the front is");
            let levels: Vec<_> = said.iter().map(|(level, _)| *level).collect();
            let wanted = if fails { vec![] } else { vec![log::Level::Debug] };
            assert_eq!(levels, wanted, "{row}: {said:?}");
            if !fails {
                let text = torn.said().expect("an ended child is said").text();
                assert!(!text.contains("reading where the front is"), "{row}: {text}");
            }
        }
    }
}

/// The `detail` of a child whose refused kill left it running says so, also where its fate has its identity: the error
/// that hands it back adds where it goes to that `detail`.
///
/// Mutant: a child with an identity has no `detail`.
#[skuld::test]
fn a_child_its_refused_kill_left_running_has_a_detail() {
    use crate::child::owned::teardown::{Disposition, LookedAt, NotKilled, LEAVING_RUNNING};

    for (disposition, goes) in [(Disposition::HandBack, ""), (Disposition::Leave, LEAVING_RUNNING)] {
        let look = look(&fake().reaps([ReapAnswer::Running]), None);

        let torn = NotKilled::by(refusal()).word(PID, LookedAt::Child, disposition, look);

        assert_eq!(
            torn.remains().detail,
            Some(format!("child 4242 could not be terminated{goes}"))
        );
    }
}

/// A child given up while its thread is unwinding is named as what it is, with why it was not killed, in the words of
/// a look that finds it running. A refusal is a failure of the teardown, as nothing shows that the child ended, unless
/// its cgroup's kill reached it.
///
/// Mutants: what is known is left out; a front is named as a plain child; the refusal is lost, or stays among the
/// failures of a killed child.
#[cfg(all(feature = "tokio", unix))]
#[skuld::test]
fn a_child_given_up_says_why_it_was_not_killed() {
    use crate::child::owned::teardown::{BeginOutcome, Disposition, Kill, Known, LookedAt, NotKilled, TeardownOutcome};
    use crate::elevation::front::Front;

    let given_up = "was given up unreaped: its teardown was dropped while the thread is panicking";
    let front = LookedAt::Front(Front::Sudo);
    let refused = NotKilled::by(refusal());
    let missed = NotKilled::in_words("missed 7c2e");
    let child = OwnedChild::new(Box::new(fake()), None);
    let killed = child.begin_reap_after_tree_kill(
        None,
        "the child".to_owned(),
        crate::signal::Sent::Delivered,
        Disposition::Leave,
        None,
    );
    let gone = OwnedChild::new(Box::new(fake().signals([Ok(crate::signal::Sent::Gone)])), None);
    let kill = Kill {
        disposition: Disposition::Leave,
        need: crate::elevation::front::KillNeed::ThenRoot,
    };
    let begun = gone.begin_tear_down(None, kill, None);
    let BeginOutcome::Wait(gone) = begun else {
        panic!("a sent kill leaves the reap pending: {begun:?}");
    };
    let rows = [
        (
            front,
            Known::Reaping(&killed),
            format!(
                "elevation front pid 4242 {given_up}; it was killed or had already exited, and is not yet collected"
            ),
            (ChildFate::Killed, 0),
        ),
        (
            LookedAt::Child,
            Known::Reaping(&gone),
            format!("child 4242 {given_up}"),
            (ChildFate::Unknown, 0),
        ),
        (
            front,
            Known::NotKilled(&refused),
            format!(
                "elevation front pid 4242 {given_up}; it was sent no kill of its own; the elevated program may be \
                 running"
            ),
            (ChildFate::Unknown, 1),
        ),
        (
            front,
            Known::KilledThroughItsCgroup(&refused),
            format!("elevation front pid 4242 {given_up}; it was killed through its cgroup, and is not yet collected"),
            (ChildFate::Killed, 0),
        ),
        (
            LookedAt::Child,
            Known::NotKilled(&refused),
            format!("child 4242 {given_up}; child 4242 could not be terminated"),
            (ChildFate::Unknown, 1),
        ),
        (
            LookedAt::Child,
            Known::NotKilled(&missed),
            format!("child 4242 {given_up}; the tree's kill is not known to have reached child 4242 (missed 7c2e)"),
            (ChildFate::Unknown, 0),
        ),
    ];
    for (at, known, wanted, (fate, failures)) in rows {
        let torn = TeardownOutcome::given_up(Some(PID), at, known);

        assert_eq!(torn.fate(), fate, "{wanted}");
        let listed = torn.remains().failures;
        assert_eq!(
            listed.map_or(0, |failures| failures.iter().count()),
            failures,
            "{wanted}"
        );
        let said = torn.said().expect("a child given up is said");
        assert_eq!((said.level(), said.text()), (log::Level::Warn, wanted.as_str()));
    }
}
