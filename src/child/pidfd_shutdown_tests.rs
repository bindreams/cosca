//! [`PidfdShutdown`](super::PidfdShutdown)'s outcomes: the `SIGTERM` through the root's pidfd, the grace, and the kill, for
//! a root whose number may name another process but whose pidfd names it exactly (Linux).

use std::cell::RefCell;

use super::SignalTreeCooperativelyOutcome;
use crate::child::front_kill_tests::sudo_report;
use crate::child::owned::slot::ChildSlot;
use crate::child::owned::OwnedChild;
use crate::containment::fake::FakeContains;
use crate::containment::{Containment, Refusal, Skip, SkipCall, TerminateOutcome, Why};
use crate::elevation::elevation_tests::report;
use crate::elevation::ElevatedVia;
use crate::error::{ElevationErrorKind, Error};
use crate::log_capture::warns_since;
use crate::os_process::child::PeekOutcome;
use crate::os_process::fake::{FakeProcess, SignalAnswer};
use crate::signal::Sent;
use crate::signal::Sig;
use crate::test_child::over_fake::child_with;
use crate::test_child::reaped_elsewhere::{ROOT_KILLED_BY_PIDFD, ROOT_TERMED_BY_PIDFD};

/// A pgid no test process holds: the decisions only name it in their text.
const PGID: i32 = 999_999;

fn graceful_call() -> SkipCall<'static> {
    SkipCall {
        op: "graceful_shutdown_tree",
        pid: PGID as u32,
        signal: Sig::Graceful(crate::signal::Signal::Term),
        earlier: None,
    }
}

/// What the call skipped: a root its handle could not answer for, which the pidfd still names.
fn skip() -> Skip {
    Skip {
        action: format!("signal its process group (pgid {PGID})"),
        why: Why::MayNameAnother(
            Refusal::Unsure(PGID as u32, std::sync::Arc::new(std::io::Error::other("forced"))),
            None,
        ),
        root_alone: true,
        no_holder_reached: false,
        holders: None,
    }
}

/// The call's own `Unassessable` names the skip: what it left undone and why. Answers its words.
#[track_caller]
fn assert_names_the_skip(err: &Error) -> &str {
    let Error::Unassessable { detail, .. } = err else {
        panic!("{err:?}")
    };
    let said = format!(
        "graceful_shutdown_tree(): the root's own handle could not say whether it (pid {PGID}) was reaped, \
         so its number may name another process; it did not signal its process group (pgid {PGID}), and "
    );
    assert!(detail.starts_with(&said), "{detail}");
    assert!(!detail.contains("forced"), "{detail}");
    assert!(crate::error::said(err).contains("forced"), "{err:?}");
    detail
}

/// What the box of a [`run`] is: the rule's answer to a `SIGTERM` or a kill follows from it.
#[derive(Clone, Copy)]
enum LiveBox {
    /// Not a front: its `SIGTERM` and its kill go as `run`'s rows say.
    Own,
    /// A live osascript front: the rule refuses its `SIGTERM`, and nothing is sent.
    Osascript,
    /// A live sudo front in no cgroup: the rule lets its `SIGTERM` through and refuses the escalation's
    /// kill, which goes through the box's [`kill_root_only`](OwnedChild::kill_root_only).
    SudoOutsideACgroup,
}

/// One run over the box `kind`: the child's default stop (the real action, on a shutdown target over a
/// mechanism that names no tree but the root's pidfd) sends the `SIGTERM`, which `term` answers (unless
/// the rule refuses it); `exited` answers the grace (`None`: the grace is not asked), `kill` the
/// escalation (unless the rule refuses it). Returns the error, what was sent, and the warns.
fn run(
    kind: LiveBox,
    term: SignalAnswer,
    exited: Option<Result<bool, std::io::Error>>,
    kill: Result<Sent, Error>,
) -> (Error, Vec<&'static str>, Vec<String>) {
    crate::log_capture::install();
    let call = graceful_call();
    let sent = RefCell::new(Vec::new());
    let mark = crate::log_capture::mark();
    let root = FakeProcess::new([])
        .peeks_always(|| Ok(PeekOutcome::Running))
        .with_exact_consume(false)
        .signals([term]);
    let (tree, _) = FakeContains::new(Containment::Session, false);
    let mut child = child_with(
        &root,
        tree.answering_terminates([TerminateOutcome::RootThroughPidfd(skip())]),
    );
    child.proc = ChildSlot::new(OwnedChild::new(
        Box::new(root.clone().with_pid(child.pid())),
        match kind {
            LiveBox::Own => None,
            LiveBox::Osascript => Some(report(ElevatedVia::MacosOsascript)),
            LiveBox::SudoOutsideACgroup => sudo_report(),
        },
    ));
    let outcome = super::shutdown::run_ready(super::shutdown::signal_tree_cooperatively(
        &super::shutdown::BlockingDriver(&child),
        &crate::containment::treewalk::WalkToken::new(),
        std::time::Duration::from_secs(3600),
        None,
    ));
    if !root.signal_calls().is_empty() {
        sent.borrow_mut().push("term");
    }
    let SignalTreeCooperativelyOutcome::RootThroughPidfd(skip, shutdown, _, acted) = outcome else {
        let SignalTreeCooperativelyOutcome::End(refused) = outcome else {
            panic!("the stop ended neither on its pidfd nor on a refusal");
        };
        return (refused, sent.into_inner(), warns_since(mark, ""));
    };
    assert!(acted.is_none(), "the default action answered Ok: {acted:?}");
    // A grace the row does not answer reads as an exit, so a wrongly waited one shows in `sent`.
    let waited = shutdown.needs_grace().then(|| {
        sent.borrow_mut().push("grace");
        exited.unwrap_or(Ok(true)).map_err(Error::Io)
    });
    let err = shutdown.finish(&call, &skip, waited, || match kind {
        LiveBox::SudoOutsideACgroup => child.proc.kill_root_only(None),
        LiveBox::Own | LiveBox::Osascript => {
            sent.borrow_mut().push("kill");
            kill
        }
    });
    (err, sent.into_inner(), warns_since(mark, ""))
}

#[skuld::test]
fn a_front_the_sigterm_may_not_reach_is_refused_with_nothing_sent() {
    let (err, sent, warns) = run(
        LiveBox::Osascript,
        Ok(Sent::Delivered),
        Some(Ok(true)),
        Ok(Sent::Delivered),
    );
    assert!(
        matches!(&err, Error::Elevation { kind: ElevationErrorKind::Unkillable, detail, .. }
            if detail.contains("is osascript") && detail.contains("no signal was sent")),
        "{err:?}"
    );
    assert_eq!(sent, Vec::<&str>::new());
    assert_eq!(warns, Vec::<String>::new());
}

/// A failed grace wait kills the root at once, and its failure is in the answer: below the call's
/// `Unassessable`, after the refusal's cause. The answer says what was sent, so nothing is warned of.
///
/// Mutants: the failure is logged and dropped; the skip is warned of beside the answer.
#[skuld::test]
fn a_failed_grace_wait_kills_the_root_at_once_and_is_in_the_answer() {
    let (err, sent, warns) = run(
        LiveBox::Own,
        Ok(Sent::Delivered),
        Some(Err(std::io::Error::other("forced wait failure"))),
        Ok(Sent::Delivered),
    );
    let said = assert_names_the_skip(&err);
    assert_eq!(sent, ["term", "grace", "kill"]);
    assert!(said.contains(ROOT_KILLED_BY_PIDFD), "{said}");
    assert_eq!(warns, Vec::<String>::new(), "the error says it");
    let below = err.failures_below();
    assert!(
        matches!(&below[..], [cause, watch]
            if crate::error::said(*cause).contains("forced")
                && crate::error::said(*watch) == crate::error::io_said("forced wait failure")),
        "{below:?}"
    );
}

/// With the grace wait failed and the kill failed too, both are in the answer after the refusal's
/// cause: the kill's, which is the call's failure, then the wait's, as at every graceful site.
///
/// Mutants: the watch failure is dropped when the kill fails; the failures are warned of beside the answer.
#[skuld::test]
fn a_failed_grace_wait_and_a_failed_kill_are_both_in_the_answer_in_order() {
    let (err, sent, warns) = run(
        LiveBox::Own,
        Ok(Sent::Delivered),
        Some(Err(std::io::Error::other("forced wait failure"))),
        Err(Error::Io(std::io::Error::other("forced kill failure"))),
    );
    assert_eq!(sent, ["term", "grace", "kill"]);
    assert_eq!(warns, Vec::<String>::new(), "the error says it");
    assert!(
        matches!(&err, Error::Unassessable { detail, .. }
            if detail.contains("then the kill of the root through its pidfd failed")
                && !detail.contains("forced kill failure")),
        "the failure is below the answer, not in its words: {err:?}"
    );
    let below: Vec<_> = err
        .failures_below()
        .into_iter()
        .map(|failure| crate::error::said(failure))
        .collect();
    assert_eq!(below.len(), 3, "{below:?}");
    assert!(below[0].contains("forced"), "{below:?}");
    assert_eq!(below[1], crate::error::io_said("forced kill failure"), "{below:?}");
    assert_eq!(below[2], crate::error::io_said("forced wait failure"), "{below:?}");
}

/// The escalation's kill of a live front outside a cgroup goes through the box's rule, which refuses
/// it and sends nothing. The refusal is the answer, and the call's own `Unassessable` its peer: it alone says what
/// was skipped and that the `SIGTERM` went out.
///
/// Mutants: the escalation's kill bypasses the rule and sends the front its kill; the refusal loses what was skipped.
#[skuld::test]
fn a_front_the_kill_may_not_reach_is_refused_after_the_grace() {
    let (err, sent, warns) = run(
        LiveBox::SudoOutsideACgroup,
        Ok(Sent::Delivered),
        Some(Ok(false)),
        Ok(Sent::Delivered),
    );
    assert!(
        matches!(&err, Error::Elevation { kind: ElevationErrorKind::Unkillable, detail, .. }
            if detail.contains("sudo")
                && detail.contains("it was sent no kill of its own.")
                && detail.contains("Only a cgroup (Linux containment) that holds it reaches the program.")),
        "{err:?}"
    );
    assert_eq!(sent, ["term", "grace"]);
    let below = err.failures_below();
    let said = assert_names_the_skip(below.last().expect("the refusal has the skip as its peer"));
    assert!(said.contains(ROOT_TERMED_BY_PIDFD), "{said}");
    assert!(
        said.contains("then the kill of the root through its pidfd failed"),
        "{said}"
    );
    assert_eq!(warns, Vec::<String>::new(), "the error says it");
}

#[skuld::test]
fn a_failed_sigterm_waits_no_grace_and_is_the_error() {
    let forced = std::io::Error::other("forced term failure");
    let (err, sent, warns) = run(LiveBox::Own, Err(forced), None, Ok(Sent::Delivered));
    // An `Io` is a leaf with no slot for peers: the call's `Unassessable` holds it, after the refusal's cause.
    let said = assert_names_the_skip(&err);
    assert!(
        said.ends_with("sent nothing: the SIGTERM to the root through its pidfd failed"),
        "the failure is below the answer, not in its words: {said}"
    );
    assert!(
        matches!(err.failures_below().get(1), Some(Error::Io(e)) if e.to_string() == "forced term failure"),
        "{err:?}"
    );
    assert_eq!(sent, ["term"]);
    assert_eq!(warns, Vec::<String>::new(), "the error says it");
}

/// A `SIGTERM` that finds the root gone, or whose exit has begun, waits no grace and sends no kill.
#[skuld::test]
fn a_sigterm_that_finds_the_root_gone_waits_no_grace() {
    let says = "sent nothing: the root's pidfd shows it is gone";
    for found in [Sent::Gone, Sent::Exited { seen: false }] {
        let (err, sent, warns) = run(LiveBox::Own, Ok(found), None, Ok(Sent::Delivered));
        let said = assert_names_the_skip(&err);
        assert_eq!(sent, ["term"], "{found:?}: {says}");
        assert!(said.contains(says), "{found:?}: {said}");
        assert!(!said.contains(ROOT_TERMED_BY_PIDFD), "{found:?}: {said}");
        assert_eq!(warns, Vec::<String>::new(), "{found:?}: the error says it");
    }
}

#[skuld::test]
fn a_kill_that_finds_the_root_gone_says_so() {
    for found in [Sent::Gone, Sent::Exited { seen: false }] {
        let (err, sent, warns) = run(LiveBox::Own, Ok(Sent::Delivered), Some(Ok(false)), Ok(found));
        let said = assert_names_the_skip(&err);
        assert_eq!(sent, ["term", "grace", "kill"], "{found:?}");
        assert!(
            said.contains("its pidfd showed it gone after the grace"),
            "{found:?}: {said}"
        );
        assert!(!said.contains(ROOT_KILLED_BY_PIDFD), "{found:?}: {said}");
        assert_eq!(warns, Vec::<String>::new(), "{found:?}: the error says it");
    }
}

/// The grace of the root-through-its-pidfd path is cut to the call's deadline, pinned through the wait it arms on a
/// frozen clock: a grace of an hour under a timeout of 30 s blocks for 30 s, and ends when the root does (the hook
/// ends it at that block, so a wait armed for the hour answers the same and fails the assertion on the value).
///
/// Mutant: the path waits its whole grace (`root_exited`), whatever the call's deadline.
#[skuld::test]
fn a_timed_root_through_its_pidfd_arms_its_grace_wait_at_the_timeout_not_the_grace() {
    use std::io::Read as _;
    use std::time::Duration;

    use crate::child::graceful::shutdown::{root_through_pidfd, run_ready, signal_tree_cooperatively, BlockingDriver};
    use crate::containment::{Mechanism, Tree};
    use crate::wait::block_probe;
    use crate::wait::test_clock::FrozenClockGuard;

    let mut cmd = crate::test_child::command(crate::test_child::Console::Hidden);
    cmd.args(crate::test_child::TERM_IGNORING_BLOCKER_ARGV.iter().copied());
    cmd.stdin(crate::Stdio::pipe()).expect("set stdin pipe");
    cmd.stdout(crate::Stdio::pipe()).expect("set stdout pipe");
    let mut child = cmd.spawn().expect("spawn");
    let stdin = child.stdin().expect("piped stdin");
    child
        .stdout()
        .expect("piped stdout")
        .read_exact(&mut [0u8; 1])
        .expect("readiness byte");
    let (tree, _) = FakeContains::new(Containment::Session, false);
    child.tree = Tree::contained(Mechanism::Fake(
        tree.answering_terminates([TerminateOutcome::RootThroughPidfd(skip())]),
    ));
    let driver = BlockingDriver(&child);
    let SignalTreeCooperativelyOutcome::RootThroughPidfd(skip, started, sig, acted) =
        run_ready(signal_tree_cooperatively(
            &driver,
            &crate::containment::treewalk::WalkToken::new(),
            std::time::Duration::from_secs(3600),
            None,
        ))
    else {
        panic!("the default stop did not end on the root's pidfd");
    };
    assert!(acted.is_none(), "the default action answered Ok: {acted:?}");
    let stdin = RefCell::new(Some(stdin));
    let _release = block_probe::on_blocking(move || drop(stdin.borrow_mut().take()));
    let (_clock, _) = FrozenClockGuard::install();
    block_probe::take();

    let timeout = Duration::from_secs(30);
    let error = run_ready(root_through_pidfd(
        &driver,
        &skip,
        started,
        sig,
        Duration::from_secs(3600),
        crate::stop::Deadline::real(timeout),
    ));

    assert!(matches!(error, Error::Unassessable { .. }), "{error:?}");
    assert_eq!(block_probe::take().first(), Some(&Some(timeout)));
    child.wait().expect("the root ended when its input did");
}
