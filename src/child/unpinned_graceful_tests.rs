//! macOS: the sync `Child`'s graceful shutdowns while the root's state is `Unpinned` (launchd holds
//! its zombie) or `Unknown`. The error is the one report: the waits stay quiet and never reap a
//! zombie launchd holds. Each tree refusal that sends nothing is followed by a call once the state
//! reads true, which must send.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::graceful::fault as graceful_fault;
use super::unpinned_public_tests::{
    assert_descendant_dies, assert_holders_only, assert_nothing_sent, assert_sent_by_identity, assert_tree_refused,
    group_blocker, session_tree, walked_blocker, Untrusted, BOTH,
};
use crate::error::Error;
use crate::log_capture::warns_since;
use crate::os_process::child::{Foreign, PeekOutcome};
use crate::os_process::fake::{FakeProcess, ReapAnswer};
use crate::send_log::{Capture, Via};
use crate::signal::Sig;

/// The hook that makes the next peek of `fake`'s root read `Orphaned`, for a test that flips the
/// state at a point of the shutdown.
fn orphan_next_peek(fake: &FakeProcess) -> impl FnOnce() + 'static {
    let fake = fake.clone();
    move || drop(fake.peeks([Untrusted::Unpinned.result()]))
}

/// The reap is where a root orphaned late is found out.
fn orphan_next_reap(fake: &FakeProcess) -> impl FnOnce() + 'static {
    let fake = fake.clone();
    move || drop(fake.reaps([ReapAnswer::Foreign(Foreign::Orphaned)]))
}

// graceful_shutdown =====

/// A root that exited and is held by launchd is neither killed nor looked at before the reap, and
/// nothing warns that the zombie is not ours to reap: the grace watch ends at once on the exit, with
/// the grace unspent, and the reap's own answer, that launchd holds it, is the refusal, saying the
/// exit status cannot be collected. The root's exit watch reading past `NOTE_EXIT` for a parent that
/// is launchd is pinned beside `MacosChild::exited`.
///
/// Mutants: the grace watch or the reap warns that the zombie is not ours to reap; the call looks
/// at the root before the reap instead of asking the reap; the escalation kills an exited root; the
/// grace is spent on a root that has exited.
#[skuld::test]
fn graceful_shutdown_of_an_exited_root_launchd_holds_is_refused_without_a_warn() {
    use crate::os_process::fake::Answer;
    use crate::test_child::over_fake::{child_over, root_looking};

    crate::log_capture::install();
    let mark = crate::log_capture::mark();
    let root = root_looking([Answer::Exited]).reaps([ReapAnswer::Foreign(Foreign::Orphaned)]);
    let child = child_over(&root);

    let err = child
        .graceful_shutdown(Duration::from_secs(3600))
        .expect_err("the status of a zombie launchd holds cannot be collected");

    assert!(
        matches!(&err, Error::Unassessable { detail, source: None }
            if detail.contains("graceful_shutdown: the root's exit status cannot be collected")
                && detail.contains("exit status cannot be collected")
                && detail.contains("launchd")),
        "{err:?}"
    );
    assert_eq!(
        root.signal_calls(),
        vec![Sig::Graceful(crate::signal::Signal::Term)],
        "only the SIGTERM was sent"
    );
    assert_eq!(root.looks(), 2, "one look at the exit, and the reap's");
    assert_eq!(warns_since(mark, ""), Vec::<String>::new());
}

/// A root launchd holds, from the start or from the escalation on, whose exit the grace watch did not
/// see, is sent the `SIGTERM` and then the kill through its audit token, as any root is, and the call reads
/// none of its state. The reap's answer, that launchd holds it, is the call's, and nothing warns.
///
/// Mutant: `shutdown_lone` refuses an unpinned root before its kill.
#[skuld::test]
fn graceful_shutdown_kills_a_root_launchd_holds_and_answers_its_reap() {
    use crate::os_process::fake::Answer;
    use crate::signal::Sent;
    use crate::test_child::over_fake::{child_over, root_looking};

    crate::log_capture::install();
    for from_the_start in [true, false] {
        let mark = crate::log_capture::mark();
        // A zombie's send reaches nothing, and answers so.
        let term = if from_the_start { Sent::Exited } else { Sent::Delivered };
        let root = root_looking([Answer::Running])
            .signals([Ok(term), Ok(Sent::Exited)])
            .reaps([ReapAnswer::Foreign(Foreign::Orphaned)]);
        let root = if from_the_start {
            root.peeks([Untrusted::Unpinned.result()])
        } else {
            root
        };
        let child = child_over(&root);
        let hook = (!from_the_start).then(|| {
            crate::graceful_hooks::at(
                crate::graceful_hooks::HookPoint::BeforeEscalation,
                orphan_next_peek(&root),
            )
        });

        let err = child
            .graceful_shutdown(Duration::ZERO)
            .expect_err("the status of a zombie launchd holds cannot be collected");
        drop(hook);

        assert!(
            matches!(&err, Error::Unassessable { detail, source: None }
                if detail.contains("graceful_shutdown: the root's exit status cannot be collected")
                    && detail.contains("launchd")),
            "from the start: {from_the_start}: {err:?}"
        );
        assert_eq!(
            root.signal_calls(),
            vec![Sig::Graceful(crate::signal::Signal::Term), Sig::Kill],
            "from the start: {from_the_start}"
        );
        assert_eq!(
            root.peeks_left(),
            1,
            "from the start: {from_the_start}: the call read the root's state"
        );
        assert_eq!(
            warns_since(mark, ""),
            Vec::<String>::new(),
            "from the start: {from_the_start}"
        );
        drop(root.peeks([]));
    }
}

/// The public `wait_timeout` answers a root launchd holds with `ECHILD`, and warns of nothing: the error is
/// the report.
///
/// Mutant: the wait warns of the failure it returns.
#[skuld::test]
fn wait_timeout_answers_an_orphaned_root_with_echild_and_does_not_warn() {
    crate::log_capture::install();
    let (mut child, writer) = walked_blocker();
    let mark = crate::log_capture::mark();
    // The wait's own look is a reap.
    let fake = child
        .proc
        .script_over(|f| f.reaps([ReapAnswer::Foreign(Foreign::Orphaned)]));

    let error = child
        .wait_timeout(Duration::ZERO)
        .expect_err("a zombie launchd holds is not reaped");

    assert_eq!(fake.looks(), 1, "the wait looked once");
    assert!(
        matches!(&error, crate::error::Error::Io(e) if e.raw_os_error() == Some(libc::ECHILD)),
        "{error:?}"
    );
    assert_eq!(warns_since(mark, ""), Vec::<String>::new());
    drop(writer);
}

// graceful_shutdown_tree =====

/// Mechanisms with no channel by identity (a tree walk, a process group) have nothing to signal,
/// wait for or sweep: the shutdown ends up front, before the grace. The hook at the first point
/// after the terminate fails the test if the shutdown gets that far. Once the root reads true the
/// same call shuts the tree down.
///
/// Mutants: the check is dropped, or moved after the terminate or the grace wait; the refusal never
/// lets go; `Unknown` is let through.
#[skuld::test]
fn graceful_shutdown_tree_of_an_untrusted_root_with_no_identity_channel_ends_up_front() {
    crate::log_capture::install();
    for state in BOTH {
        for group in [false, true] {
            let groups = crate::containment::unix::fault::record_term_group();
            let (mut child, writer) = if group { group_blocker() } else { walked_blocker() };
            let sends = Capture::start();
            let mark = crate::log_capture::mark();
            let hook = crate::graceful_hooks::at(crate::graceful_hooks::HookPoint::AfterTerminate, || {
                panic!("the grace wait began on a root this process cannot vouch for")
            });
            let fake = state.script(&mut child);

            let err = child
                .graceful_shutdown_tree(Duration::from_secs(3600))
                .expect_err("a root this process cannot vouch for is not shut down");

            fake.assert_peeks_exhausted();
            assert_tree_refused(&err, "graceful_shutdown_tree", state);
            assert_nothing_sent(&sends);
            assert_eq!(groups.termed(), Vec::<i32>::new(), "{state:?}, group: {group}");
            assert_eq!(warns_since(mark, ""), Vec::<String>::new(), "{state:?}, group: {group}");
            drop(hook);

            child
                .graceful_shutdown_tree(Duration::ZERO)
                .expect("a root that reads true is shut down");
            drop(writer);
        }
    }
}

/// An fd marker still has its holders: they get the `SIGTERM` by identity, and no `killpg`. A hook
/// right after the terminate reads who was signalled, before the sweep: the descendant, and the
/// root only when it is `Unknown`, not `Unpinned`. The grace is zero, so the sweep follows at
/// once. The root reads the same to the sweep, which kills the holders and is `Unassessable`
/// all the same, as it skipped the rest of the tree.
///
/// Mutants: the terminate fires `killpg`; it signals the `Unpinned` root; it spares the `Unknown`
/// root; it signals no holder; the sweep does not look at the root; the sweep's answer is `Ok`.
#[skuld::test]
fn graceful_shutdown_tree_of_an_untrusted_session_root_signals_its_holders_only() {
    crate::log_capture::install();
    for state in BOTH {
        let groups = crate::containment::unix::fault::record_term_group();
        let _holders = crate::containment::fdmarker::fault::record_holder_kills();
        let (mut child, writer, descendant, gone) = session_tree();
        let sends = Capture::start();
        let pid = child.pid();
        let mark = crate::log_capture::mark();
        let after_terminate: Arc<Mutex<Option<Vec<u32>>>> = Arc::default();
        let hook = crate::graceful_hooks::at(crate::graceful_hooks::HookPoint::AfterTerminate, {
            let seen = Arc::clone(&after_terminate);
            move || {
                *seen.lock().expect("the hook's slot") =
                    Some(crate::containment::fdmarker::fault::holder_kills_so_far())
            }
        });
        // The terminate's look and the sweep's.
        let fake = child.proc.script_over(|f| f.peeks([state.result(), state.result()]));

        let err = child
            .graceful_shutdown_tree(Duration::ZERO)
            .expect_err("the sweep reached the holders only, and skipped the rest of the tree");
        fake.assert_peeks_exhausted();
        assert_holders_only(&err, "graceful_shutdown_tree", state);

        drop(hook);
        assert_eq!(groups.termed(), Vec::<i32>::new(), "{state:?}");
        let mut signalled = after_terminate
            .lock()
            .expect("the hook's slot")
            .clone()
            .expect("the terminate ran");
        signalled.sort_unstable();
        signalled.dedup();
        let want = match state {
            Untrusted::Unpinned => vec![descendant],
            Untrusted::Unknown => {
                let mut both = vec![pid, descendant];
                both.sort_unstable();
                both
            }
        };
        assert_eq!(signalled, want, "{state:?}");
        assert_sent_by_identity(&sends, Sig::Graceful(crate::signal::Signal::Term), &want, state);
        assert_eq!(warns_since(mark, ""), Vec::<String>::new(), "{state:?}");
        assert_descendant_dies(gone);
        drop(writer);
    }
}

/// The cooperative signal is decided on one look at the root's state, as `terminate_tree`'s is. The
/// hook right after it counts the looks left.
///
/// Mutant: the untrusted-root check and the reaped-root check each look, and the second look's
/// `Unpinned` is let through to the group signal.
#[skuld::test]
fn graceful_shutdown_tree_decides_its_signal_on_one_look_at_the_root() {
    let _termed = crate::containment::unix::fault::record_term_group();
    let _killed = crate::containment::unix::fault::record_kill_group();
    let (mut child, writer) = group_blocker();
    let left: Arc<Mutex<Option<usize>>> = Arc::default();
    let fake = child
        .proc
        .script_over(|f| f.peeks([Ok(PeekOutcome::Running), Ok(PeekOutcome::Foreign(Foreign::Orphaned))]));
    let _hook = crate::graceful_hooks::at(crate::graceful_hooks::HookPoint::AfterTerminate, {
        let left = Arc::clone(&left);
        let fake = fake.clone();
        move || *left.lock().expect("the hook's slot") = Some(fake.peeks_left())
    });

    // The sweep and what follows are not under test. The recorder's kill reaches no root, so the call
    // does not wait for it.
    _ = child.graceful_shutdown_tree(Duration::ZERO);
    drop(writer);

    assert_eq!(
        *left.lock().expect("the hook's slot"),
        Some(1),
        "the signal's decision looked at the root twice"
    );
    // The answer left over must not reach the drop.
    drop(fake.peeks([]));
}

/// A root orphaned during the grace is refused by the sweep, which sends it nothing, and the
/// refusal says the `SIGTERM` was sent. The hook flips the next peek between the terminate and the
/// sweep.
///
/// Mutants: the sweep (`kill_tree`) does not read the root's state; it says it sent nothing at all.
#[skuld::test]
fn graceful_shutdown_tree_sweep_refuses_a_root_orphaned_during_the_grace() {
    crate::log_capture::install();
    let (mut child, writer) = walked_blocker();
    let pid = child.pid();
    let sends = Capture::start();
    let mark = crate::log_capture::mark();
    let fake = child.proc.script_over(|f| f);
    let _hook = crate::graceful_hooks::at(
        crate::graceful_hooks::HookPoint::AfterTerminate,
        orphan_next_peek(&fake),
    );

    let err = child
        .graceful_shutdown_tree(Duration::ZERO)
        .expect_err("a root this process does not pin is not swept");

    fake.assert_peeks_exhausted();
    assert_tree_refused(&err, "graceful_shutdown_tree", Untrusted::Unpinned);
    assert!(
        matches!(&err, Error::Unassessable { detail, .. } if detail.contains("though the SIGTERM was sent before it")),
        "{err:?}"
    );
    // The terminate sent the root its SIGTERM through the handle; the refused sweep sent it nothing.
    assert_eq!(
        sends.via(Via::Handle),
        vec![(pid, Sig::Graceful(crate::signal::Signal::Term), Via::Handle)]
    );
    assert!(
        !sends.entries().iter().any(|&(_, sig, _)| sig == Sig::Kill),
        "{:?}",
        sends.entries()
    );
    assert_eq!(warns_since(mark, ""), Vec::<String>::new());
    drop(writer);
}

/// The call's one look after a failed sweep finds a root launchd holds out by asking the reap: it is an exited
/// zombie, so the root reads as exited, the reap answers `Orphaned`, and nothing warns or waits. The root is a real
/// zombie; the sweep's look reads it `Orphaned`, and the reap's answer is stated. The sweep's refusal stays the answer,
/// with the look's `Unassessable` (the root's status cannot be collected) and the cooperative signal's forced failure
/// below it.
///
/// Mutants: the look waits on, or warns of, an `Unpinned` root; the look's answer is dropped.
#[skuld::test]
fn graceful_shutdown_tree_reports_an_exited_orphaned_root_below_a_failed_sweep() {
    crate::log_capture::install();
    let (mut child, writer) = walked_blocker();
    let pid = child.pid();
    // SAFETY: `pid` is this test's own child.
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
    crate::test_child::wait_until_zombie(pid);
    graceful_fault::set_force_terminate(graceful_fault::Forced::Containment);
    let mark = crate::log_capture::mark();
    // The entry's read and the sweep's; the reap's answer.
    let fake = child.proc.script_over(|f| {
        f.peeks([Ok(PeekOutcome::Running), Ok(PeekOutcome::Foreign(Foreign::Orphaned))])
            .reaps([ReapAnswer::Foreign(Foreign::Orphaned)])
    });

    let err = child
        .graceful_shutdown_tree(Duration::ZERO)
        .expect_err("a root this process does not pin is not swept");

    fake.assert_peeks_exhausted();
    // The answer is the sweep's refusal, as `assert_tree_refused` words it; its causes are a list, so they are read
    // below and not as one `source`.
    let Error::Unassessable { detail, .. } = &err else {
        panic!("expected Unassessable, got {err:?}");
    };
    assert!(
        detail.contains(Untrusted::Unpinned.why())
            && detail.contains("graceful_shutdown_tree sent nothing")
            && detail.contains("named by the root's number"),
        "{detail}"
    );
    let below = err.failures_below();
    assert!(
        below.iter().any(|failure| matches!(
            failure,
            Error::Unassessable { detail, source: None }
                if detail.starts_with(&format!(
                    "pid {pid}: graceful_shutdown_tree: the root's exit status cannot be collected"
                ))
        )),
        "the look's answer is below the refusal: {below:?}"
    );
    assert!(
        below.iter().any(|failure| matches!(
            failure,
            Error::Containment { detail, .. } if detail.contains("forced term_group refusal")
        )),
        "the cooperative signal's failure is below the refusal: {below:?}"
    );
    assert!(
        crate::test_child::is_unreaped_child(pid),
        "the zombie launchd holds was waited on"
    );
    assert_eq!(warns_since(mark, ""), Vec::<String>::new());
    drop(writer);
}

/// A root orphaned after the sweep is not waited on: the reap answers that launchd holds it, its
/// status cannot be collected, and the error says so instead of the wait warning. The zombie is left
/// as it was.
///
/// Mutant: the reap waits on an `Unpinned` root.
#[skuld::test]
fn graceful_shutdown_tree_does_not_wait_for_a_root_orphaned_before_its_reap() {
    crate::log_capture::install();
    let (mut child, writer) = walked_blocker();
    let pid = child.pid();
    let mark = crate::log_capture::mark();
    let fake = child.proc.script_over(|f| f);
    let _hook = crate::graceful_hooks::at(crate::graceful_hooks::HookPoint::BeforeReap, orphan_next_reap(&fake));

    let err = child
        .graceful_shutdown_tree(Duration::ZERO)
        .expect_err("the status of a zombie launchd holds cannot be collected");

    fake.assert_peeks_exhausted();
    assert!(
        matches!(&err, Error::Unassessable { detail, source: None } if detail.contains("exit status cannot be collected")),
        "{err:?}"
    );
    assert!(
        crate::test_child::is_unreaped_child(pid),
        "the zombie launchd holds was waited on"
    );
    assert_eq!(warns_since(mark, ""), Vec::<String>::new());
    drop(writer);
}
