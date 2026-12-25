//! `Unreaped` over a `FakeProcess`: a call past a fake's table panics, which is how a test notices
//! a second wait on a child that was already consumed.

use super::teardown::{exit, fake, id, PID};
use crate::child::owned::unreaped::{DropKind, Unreaped};
use crate::error::Error;
use crate::os_process::child::Foreign;
use crate::os_process::fake::{FakeProcess, ReapAnswer};
use crate::os_process::PIDLESS_CHILD;
use crate::test_child::over_fake::unreaped_dropping;
use crate::test_child::over_fake::unreaped_over as unreaped;

// `Error` carries an `Unreaped`, and users move errors across threads.
static_assertions::assert_impl_all!(Unreaped: Send, Sync);

/// What dropping an `Unreaped` over a child that runs and then answers `reap` logged on this
/// thread, and the timeouts of the blocks it made.
fn dropped_when_the_reap_answers(
    fake: FakeProcess,
    reap: ReapAnswer,
) -> (Vec<(log::Level, String)>, Vec<Option<std::time::Duration>>) {
    crate::log_capture::install();
    let fake = fake.reaps([ReapAnswer::Running, reap]);
    let child = unreaped(&fake, Some(id()));
    let mark = crate::log_capture::mark();
    drop(child);
    (
        crate::log_capture::records_since_on_current_thread(mark, ""),
        crate::wait::block_probe::take(),
    )
}

/// `wait` blocks once, without a deadline, for the exit and returns its status; the consumed value
/// then looks at nothing more.
///
/// Mutants: `wait` is a look; the drop that follows waits again (the fake's table is empty).
#[skuld::test]
fn wait_blocks_until_the_child_exits_and_returns_its_status() {
    crate::log_capture::install();
    let fake = fake().reaps([ReapAnswer::Running, ReapAnswer::Exited(exit())]);
    let child = unreaped(&fake, Some(id()));
    let mark = crate::log_capture::mark();
    let status = child.wait().expect("the child exits");
    assert!(status.success());
    assert_eq!(crate::wait::block_probe::take(), [None], "one unbounded block");
    assert_eq!(crate::log_capture::records_since_on_current_thread(mark, ""), []);
}

/// A failed `wait` returns the failure once and logs nothing; the drop of the consumed value does
/// not wait or log again.
///
/// Mutants: `wait` leaves the child in the value for the drop (the one-entry table panics, or the
/// drop logs); `wait` answers another error.
#[skuld::test]
fn a_failed_wait_is_returned_once_and_the_drop_does_not_wait_again() {
    crate::log_capture::install();
    let fake = fake().reaps([ReapAnswer::Err(std::io::ErrorKind::Other)]);
    let child = unreaped(&fake, Some(id()));
    let mark = crate::log_capture::mark();
    let result = child.wait();
    assert!(
        matches!(result, Err(Error::Io(ref e)) if e.kind() == std::io::ErrorKind::Other),
        "{result:?}"
    );
    assert_eq!(crate::log_capture::records_since_on_current_thread(mark, ""), []);
}

/// A child someone else reaped is an error, not a hang.
///
/// Mutant: `wait` answers a status, or waits on.
#[skuld::test]
fn a_wait_on_a_child_reaped_elsewhere_is_an_error_and_does_not_hang() {
    let fake = fake().reaps([ReapAnswer::Foreign(Foreign::Gone)]);
    let result = unreaped(&fake, Some(id())).wait();
    assert!(matches!(result, Err(Error::Io(_))), "{result:?}");
}

/// A zombie launchd holds is an error from `wait`, its only report above `debug`; who holds the zombie is
/// one `debug` line.
///
/// Mutants: `wait` warns of the failure it returns; the holder is not said.
#[skuld::test]
fn a_wait_on_a_zombie_launchd_holds_is_an_error_and_says_who_holds_it_at_debug() {
    crate::log_capture::install();
    let fake = fake().reaps([ReapAnswer::Foreign(Foreign::Orphaned)]);
    let child = unreaped(&fake, Some(id()));
    let mark = crate::log_capture::mark();
    let result = child.wait();
    assert!(matches!(result, Err(Error::Io(_))), "{result:?}");
    let records = crate::log_capture::records_since_on_current_thread(mark, "");
    assert!(
        matches!(
            records.as_slice(),
            [(log::Level::Debug, text)] if text.contains(&PID.to_string()) && text.contains("launchd")
        ),
        "{records:?}"
    );
}

/// The drop waits for the child, reaps it, and says so in one `warn` naming it.
///
/// Mutants: the drop does not wait; it logs nothing, or logs twice, or logs below `warn`.
#[skuld::test]
fn dropping_waits_for_the_child_and_logs_one_warn_naming_it() {
    let (records, blocks) = dropped_when_the_reap_answers(fake(), ReapAnswer::Exited(exit()));
    assert_eq!(blocks, [None], "one unbounded block");
    assert!(
        matches!(records.as_slice(), [(log::Level::Warn, text)] if text.contains(&PID.to_string())),
        "{records:?}"
    );
}

/// A child reaped by someone else before the drop's wait is a handled case: one line at `debug`.
///
/// Mutant: the drop warns of a foreign reap.
#[skuld::test]
fn a_drop_that_meets_a_foreign_reap_logs_one_debug_line() {
    let (records, _) = dropped_when_the_reap_answers(fake(), ReapAnswer::Foreign(Foreign::Gone));
    assert!(
        matches!(records.as_slice(), [(log::Level::Debug, text)] if text.contains(&PID.to_string())),
        "{records:?}"
    );
}

/// A zombie launchd holds is not ours to reap: one `warn` with the launchd text.
///
/// Mutant: the drop treats it as a foreign reap (`debug`).
#[skuld::test]
fn a_drop_that_meets_launchd_logs_one_warn_saying_so() {
    let (records, _) = dropped_when_the_reap_answers(fake(), ReapAnswer::Foreign(Foreign::Orphaned));
    assert!(
        matches!(
            records.as_slice(),
            [(log::Level::Warn, text)] if text.contains(&PID.to_string()) && text.contains("launchd")
        ),
        "{records:?}"
    );
}

/// A wait that fails is one `warn` with the failure.
///
/// Mutant: the failure is swallowed, or logged at `debug`.
#[skuld::test]
fn a_drop_whose_wait_fails_logs_one_warn_with_the_failure() {
    let (records, _) = dropped_when_the_reap_answers(fake(), ReapAnswer::Err(std::io::ErrorKind::Other));
    assert!(
        matches!(
            records.as_slice(),
            [(log::Level::Warn, text)] if text.contains(&PID.to_string()) && text.contains("failed")
        ),
        "{records:?}"
    );
}

/// `leak` gives the child up: no look, no wait, no line (any call on the empty fake panics).
///
/// Mutant: `leak` lets the drop wait.
#[skuld::test]
fn leak_calls_nothing_and_logs_nothing() {
    crate::log_capture::install();
    let child = unreaped(&fake(), Some(id()));
    let mark = crate::log_capture::mark();
    child.leak();
    assert_eq!(crate::log_capture::records_since_on_current_thread(mark, ""), []);
}

/// A child whose pid the spawn never learned (a Linux pidfd with no number) is named without one.
///
/// Mutant: the line prints a number, or panics on the missing pid.
#[skuld::test]
fn a_pidless_child_is_named_without_a_number() {
    crate::log_capture::install();
    let fake = FakeProcess::new([]).reaps([ReapAnswer::Exited(exit())]);
    let child = unreaped(&fake, None);
    assert_eq!(child.pid(), None);
    let mark = crate::log_capture::mark();
    drop(child);
    let records = crate::log_capture::records_since_on_current_thread(mark, "");
    assert!(
        matches!(records.as_slice(), [(log::Level::Warn, text)] if text.contains(PIDLESS_CHILD)),
        "{records:?}"
    );
}

/// `pid` is the child's, and `id` is what the spawn read, absent or not.
///
/// Mutant: `id` is derived from the pid, or `pid` is stored beside the child.
#[skuld::test]
fn pid_comes_from_the_child_and_id_from_the_spawn() {
    let with_id = unreaped(&fake(), Some(id()));
    assert_eq!(with_id.pid(), Some(PID));
    assert_eq!(with_id.id(), Some(id()));
    with_id.leak();
    let without_id = unreaped(&fake(), None);
    assert_eq!(without_id.pid(), Some(PID));
    assert_eq!(without_id.id(), None);
    without_id.leak();
}

/// An `Unreaped` dropped while its thread panics gives the child up without waiting for it: one
/// `warn` naming the pid and the panic, no block, and the child still runs. The stdin that ends the
/// child stays with the test; a drop that waited anyway would close it from the blocking hook and
/// reap the child, so a regression fails by assertion, not by a hang. The given-up child is not
/// reaped (it has no owner left): the test closes its stdin so it exits, and waits for the exit; the
/// process exit collects its zombie.
///
/// Mutants: the drop waits though the thread is panicking (blocks, reaps, warns of the reap); it
/// logs nothing, or twice; it kills the child.
#[skuld::test]
fn dropping_an_unreaped_while_panicking_gives_the_child_up_without_waiting() {
    use std::cell::RefCell;
    use std::panic::{catch_unwind, AssertUnwindSafe};
    use std::rc::Rc;

    use super::fixtures::identity_of;
    use crate::child::owned::OwnedChild;
    use crate::identity::Liveness;

    crate::log_capture::install();
    let blocker = crate::test_child::blocker();
    let blocker_id = identity_of(&blocker);
    // Declared first so it drops last: the stdin closes before the guard waits.
    let _exit = crate::test_child::ExitGuard::new(None, blocker_id);
    let (child, stdin) = blocker.into_parts();
    let owned = OwnedChild::adopt(child, blocker_id, None).unwrap_or_else(|(e, _)| panic!("adopt: {e}"));
    let unreaped = Unreaped::new(owned, Some(blocker_id), DropKind::Wait);
    let stdin = Rc::new(RefCell::new(Some(stdin)));
    crate::wait::block_probe::take();
    let _end = crate::wait::block_probe::on_blocking({
        let stdin = Rc::clone(&stdin);
        move || drop(stdin.borrow_mut().take())
    });
    let mark = crate::log_capture::mark();

    let outcome = catch_unwind(AssertUnwindSafe(move || {
        let _held = unreaped;
        panic!("the thread panics while it holds the Unreaped");
    }));

    assert!(outcome.is_err());
    assert_eq!(crate::wait::block_probe::take(), [], "the drop did not block");
    let records = crate::log_capture::records_since_on_current_thread(mark, "");
    assert!(
        matches!(
            records.as_slice(),
            [(log::Level::Warn, text)]
                if text.contains(&blocker_id.pid().to_string()) && text.contains("panicking")
        ),
        "{records:?}"
    );
    assert_eq!(blocker_id.is_alive(), Liveness::Alive, "the child was given up running");
    drop(stdin.borrow_mut().take());
}

/// A real child that is still running when its `Unreaped` drops is waited for and reaped: the drop
/// blocks, the child exits (its stdin closes as the wait is about to block), and it is gone.
///
/// Mutant: the drop leaves the child a zombie (Unix), or does not wait for it.
#[skuld::test]
fn dropping_an_unreaped_blocker_waits_for_it_and_reaps_it() {
    use super::fixtures::identity_of;
    use crate::child::owned::OwnedChild;

    let (child, stdin) = crate::test_child::blocker().into_parts();
    let blocker_id = identity_of(&child);
    let owned = OwnedChild::adopt(child, blocker_id, None).unwrap_or_else(|(e, _)| panic!("adopt: {e}"));
    let unreaped = Unreaped::new(owned, Some(blocker_id), DropKind::Wait);
    crate::wait::block_probe::take();
    let _end = crate::wait::block_probe::on_blocking(move || drop(stdin));
    drop(unreaped);
    // A Windows process object outlives its last handle for a moment, so only Unix can ask for
    // the reap itself; on Windows the drop's wait shows as the child having exited.
    #[cfg(unix)]
    assert_eq!(
        blocker_id.exists(),
        crate::identity::Existence::Gone,
        "the drop reaped the child"
    );
    #[cfg(windows)]
    assert_eq!(
        blocker_id.is_alive(),
        crate::identity::Liveness::Dead,
        "the drop waited for the child"
    );
}

// `wait_async` =====

/// This thread's records since `mark`, less the reap's own: on macOS every consuming reap is
/// followed by a second one that logs at debug (`exit_only::second_reap`), which is not the drop's.
#[cfg(feature = "tokio")]
fn drop_records(mark: usize) -> Vec<(log::Level, String)> {
    crate::log_capture::records_since_on_current_thread(mark, "")
        .into_iter()
        .filter(|(_, line)| !line.starts_with("second reap of pid"))
        .collect()
}

/// The same status `wait` gives, for a real child that is still running at the first poll.
///
/// Mutant: the status is not the child's.
#[cfg(feature = "tokio")]
#[skuld::test]
async fn wait_async_returns_the_status_wait_would() {
    use super::wait_async::exits_three_on_eof;
    use crate::tokio::drive::drive_tests::poll_once;

    crate::log_capture::install();
    let (owned, stdin) = exits_three_on_eof();
    let child = Unreaped::new(owned, None, DropKind::Wait);
    let mark = crate::log_capture::mark();
    let mut wait = std::pin::pin!(child.wait_async());
    assert!(poll_once(wait.as_mut()).is_pending(), "a running child is waited for");
    drop(stdin);
    assert_eq!(wait.await.expect("the child exits").code(), Some(3));
    assert_eq!(drop_records(mark), [], "the settled value's drop is silent");
}

/// A child reaped elsewhere is the error `wait` gives for it, not a status and not a hang.
///
/// Mutant: `wait_async` maps the outcome another way.
#[cfg(feature = "tokio")]
#[skuld::test]
async fn wait_async_on_a_child_reaped_elsewhere_is_the_error_wait_gives() {
    crate::log_capture::install();
    let gone = || fake().reaps([ReapAnswer::Foreign(Foreign::Gone)]);
    let sync = unreaped(&gone(), Some(id())).wait().expect_err("reaped elsewhere");
    let fake = gone();
    let mark = crate::log_capture::mark();
    let asynchronous = unreaped(&fake, Some(id()))
        .wait_async()
        .await
        .expect_err("reaped elsewhere");
    assert_eq!(
        crate::log_capture::records_since_on_current_thread(mark, ""),
        [],
        "the settled value's drop is silent"
    );
    assert_eq!(fake.looks(), 1, "the drop made no further look");
    let (Error::Io(sync), Error::Io(asynchronous)) = (&sync, &asynchronous) else {
        panic!("{sync:?} / {asynchronous:?}");
    };
    assert_eq!(asynchronous.kind(), sync.kind());
    assert_eq!(asynchronous.raw_os_error(), sync.raw_os_error());
}

/// A cancelled `wait_async` lets a real child go: the drop on the runtime thread does not block,
/// looks at the child once, and warns once naming its pid. The stdin that ends the child stays
/// with the test; a drop that waited would close it from the blocking hook, so it fails by
/// assertion, not by a hang. It sends no kill: once its stdin closes, the child exits by itself,
/// with status 0.
///
/// Mutants: the drop waits; it kills the child (the status is the kill's); it looks more than once;
/// it says nothing, or twice.
#[cfg(feature = "tokio")]
#[skuld::test]
async fn a_cancelled_wait_async_lets_a_real_child_go_without_killing_it() {
    use std::cell::RefCell;
    use std::rc::Rc;

    use crate::child::lifecycle::wait_for_status;
    use crate::child::owned::OwnedChild;
    use crate::os_process::child::adopted_blocker;
    use crate::tokio::drive::drive_tests::poll_once;

    crate::log_capture::install();
    let (os, blocker_id, stdin) = adopted_blocker();
    let fake = FakeProcess::over(os);
    let child = Unreaped::new(
        OwnedChild::new(Box::new(fake.clone()), None),
        Some(blocker_id),
        DropKind::Wait,
    );
    let stdin = Rc::new(RefCell::new(Some(stdin)));
    crate::wait::block_probe::take();
    let _end = crate::wait::block_probe::on_blocking({
        let stdin = Rc::clone(&stdin);
        move || drop(stdin.borrow_mut().take())
    });
    let mark = crate::log_capture::mark();
    {
        let mut wait = std::pin::pin!(child.wait_async());
        assert!(poll_once(wait.as_mut()).is_pending(), "a running child is waited for");
        assert_eq!(fake.looks(), 1);
    }
    assert_eq!(crate::wait::block_probe::take(), [], "the drop did not block");
    assert_eq!(fake.looks(), 2, "one look");
    let records = drop_records(mark);
    let [(log::Level::Warn, said)] = records.as_slice() else {
        panic!("the drop warns once: {records:?}");
    };
    assert!(said.contains(&blocker_id.pid().to_string()), "{said}");
    // The test's clone of the fake still holds the real child, which the drop gave up running.
    drop(stdin.borrow_mut().take());
    let status =
        wait_for_status(&OwnedChild::new(Box::new(fake), None)).expect("the child exits once its stdin closes");
    assert!(status.success(), "the child exited by itself, not by a kill: {status}");
}

/// Every line a let-go drop can say, and its level: one row per look that can occur, over the pure
/// `let_go_line`, so no process is involved. Every line names the child, is one line, and says
/// "unreaped" at most once. Where a child is still ours (running, or its wait failed), Windows
/// wording says nothing of reaping.
///
/// Mutants: any row worded another way: a foreign reap above `debug`, a running child said reaped
/// or left running, the wrong per-OS clause, a doubled "unreaped".
#[skuld::test]
fn the_let_go_line_is_pinned_for_every_look() {
    use crate::child::lifecycle::Settlement;
    use crate::child::owned::teardown::LEFT;
    use crate::child::owned::unreaped::let_go_line;
    use crate::child::owned::ChildWaitOutcome;
    use log::Level::{Debug, Warn};

    let status = std::process::ExitStatus::default().to_string();
    let boom = format!(
        "the wait failed{LEFT} ({})",
        crate::error::io_said("waiting for the child: boom")
    );
    let not_exited = format!("child 4242 was dropped without wait or leak; it had not exited yet{LEFT}");
    let rows: [(Result<ChildWaitOutcome, Error>, log::Level, Vec<&str>); 5] = [
        (Ok(ChildWaitOutcome::Exited(exit())), Warn, vec!["reaped it", &status]),
        (
            Ok(ChildWaitOutcome::Foreign(Foreign::Gone)),
            Debug,
            vec!["reaped by someone else"],
        ),
        (Ok(ChildWaitOutcome::Foreign(Foreign::Orphaned)), Warn, vec!["launchd"]),
        (Err(Error::Io(std::io::Error::other("boom"))), Warn, vec![boom.as_str()]),
        (Ok(ChildWaitOutcome::DeadlinePassed), Warn, vec![not_exited.as_str()]),
    ];
    for (look, level, says) in rows {
        let look = Settlement::new(look, false);
        let (got, line) = let_go_line(Some(PID), &look);
        let case = format!("{look:?}: {line}");
        assert_eq!(got, level, "{case}");
        assert!(line.contains("child 4242") && !line.contains('\n'), "{case}");
        for phrase in &says {
            assert!(line.contains(phrase), "missing {phrase:?}: {case}");
        }
        assert!(line.matches("unreaped").count() <= 1, "{case}");
        let ours = matches!(
            look.fate(None),
            crate::error::ChildFate::Running { .. } | crate::error::ChildFate::Unknown
        );
        if cfg!(windows) && ours {
            assert!(!line.contains("reap"), "{case}");
        }
    }
}

/// A child whose teardown failed, dropped by a caller that returns no error the failure could go in: the drop's one
/// line says the failure after what became of the child, and is a `warn` whatever that was.
///
/// Mutants: the failure is dropped; it is a line of its own; the line keeps the `debug` of a child reaped elsewhere.
#[skuld::test]
fn a_drop_after_a_failed_teardown_says_the_failure_in_its_one_warn() {
    use crate::child::owned::teardown::LEFT;

    crate::log_capture::install();
    let dropped = "child 4242 was dropped without wait or leak";
    let status = std::process::ExitStatus::default();
    for (drop_kind, reap, said) in [
        (
            DropKind::LetGo,
            ReapAnswer::Running,
            format!("{dropped}; it had not exited yet{LEFT}"),
        ),
        (
            DropKind::LetGo,
            ReapAnswer::Exited(exit()),
            format!("{dropped}: reaped it ({status})"),
        ),
        (
            DropKind::Wait,
            ReapAnswer::Exited(exit()),
            format!("{dropped}; waited for it and reaped it ({status})"),
        ),
    ] {
        let child = unreaped_dropping(&fake().reaps([reap]), Some(id()), drop_kind);
        let mark = crate::log_capture::mark();
        child.drop_after(Some("the kill was refused".to_owned()));
        assert_eq!(
            crate::log_capture::records_since_on_current_thread(mark, ""),
            [(
                log::Level::Warn,
                format!("{said}; its teardown failed: the kill was refused")
            )]
        );
    }

    // Reaped elsewhere, which the drop says at `debug` when nothing failed.
    let gone = || fake().reaps([ReapAnswer::Foreign(Foreign::Gone)]);
    for (torn, level) in [(None, log::Level::Debug), (Some("refused"), log::Level::Warn)] {
        let child = unreaped_dropping(&gone(), Some(id()), DropKind::LetGo);
        let mark = crate::log_capture::mark();
        child.drop_after(torn.map(str::to_owned));
        let records = crate::log_capture::records_since_on_current_thread(mark, "");
        assert!(
            matches!(records.as_slice(), [(got, line)]
                if *got == level && line.starts_with(dropped) && line.contains("its teardown failed: refused") == torn.is_some()),
            "{torn:?}: {records:?}"
        );
    }
}

/// A running child, dropped with its `wait_async` future never polled: the drop lets it go (the
/// kind is set at the call), looks once without blocking, and warns once that it had not exited.
/// A drop that waited would block and then meet the scripted foreign reap.
///
/// Mutant: `self.drop_kind = DropKind::LetGo` moves inside the `async move` block.
#[cfg(feature = "tokio")]
#[skuld::test]
async fn an_unpolled_wait_async_lets_a_running_child_go_without_blocking() {
    use crate::child::owned::OwnedChild;

    crate::log_capture::install();
    let fake = fake().reaps([ReapAnswer::Running, ReapAnswer::Foreign(Foreign::Gone)]);
    let child = Unreaped::new(
        OwnedChild::new(Box::new(fake.clone()), None),
        Some(id()),
        DropKind::Wait,
    );
    crate::wait::block_probe::take();
    let mark = crate::log_capture::mark();
    drop(child.wait_async());
    assert_eq!(crate::wait::block_probe::take(), [], "the drop did not block");
    assert_eq!(fake.looks(), 1, "one look");
    let records = crate::log_capture::records_since_on_current_thread(mark, "");
    assert!(
        matches!(
            records.as_slice(),
            [(log::Level::Warn, said)] if said.contains("child 4242") && said.contains("had not exited yet")
        ),
        "{records:?}"
    );
}

/// A child someone else reaped, dropped with its `wait_async` future never polled: the drop looks
/// once and says so at `debug`.
///
/// Mutant: the line is a `warn`.
#[cfg(feature = "tokio")]
#[skuld::test]
async fn a_let_go_of_a_child_someone_else_reaped_logs_one_debug_line() {
    use crate::child::owned::OwnedChild;

    crate::log_capture::install();
    let fake = fake().reaps([ReapAnswer::Foreign(Foreign::Gone)]);
    let child = Unreaped::new(
        OwnedChild::new(Box::new(fake.clone()), None),
        Some(id()),
        DropKind::Wait,
    );
    let mark = crate::log_capture::mark();
    drop(child.wait_async());
    assert_eq!(fake.looks(), 1, "one look, which does not wait");
    let records = crate::log_capture::records_since_on_current_thread(mark, "");
    assert!(
        matches!(
            records.as_slice(),
            [(log::Level::Debug, said)] if said.contains("child 4242") && said.contains("reaped by someone else")
        ),
        "{records:?}"
    );
}
