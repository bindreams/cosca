//! Async twins of `process/graceful_tests.rs` — watch-failure ordering via the shared seam.
//! Unix-only: both foreign soft ops are `Unsupported` on Windows before any watch runs. The
//! foreign surface is non-reaping, so the Child twins' reap discriminator does not exist
//! here; the child IGNORES `SIGTERM`, making the escalation's `SIGKILL` the only signal that
//! can terminate it — the owned std handle's reaped status proves the escalation ran.
#![cfg(unix)]

use std::io::Read;
use std::os::unix::process::ExitStatusExt;
use std::time::Duration;

use crate::graceful_hooks::{at, release_at, HookPoint};
use crate::send_log::Capture;
use crate::test_child::foreign;
use crate::wait::fault;

/// A std child that ignores `SIGTERM` (`trap '' TERM` before `exec`; an ignored disposition
/// survives the exec) and blocks on the piped stdin the returned `std::process::Child` holds. The
/// readiness byte on stdout proves the trap is installed before any signal is sent.
///
/// A test that never sends `SIGKILL` cannot hang on it: `std::process::Child::wait` closes that
/// stdin before waiting, so the stranded `cat` exits 0 at once and fails the `SIGKILL` assertion.
/// Taking the stdin out of the `Child`, or reaping through another handle, would lose that EOF.
/// Identical to the sync twin's helper in `src/process/graceful_tests.rs`.
fn spawn_term_ignoring_blocker() -> crate::test_child::StdChild {
    // Held for the fork itself: a fork landing while a `fdmarker_tests.rs` test's marker write
    // end is transiently open would inherit it into this not-yet-`exec`'d process, and a
    // concurrent sweep could then find and SIGKILL it — see that module's docs.
    let mut child = crate::test_child::StdChild::spawn(
        std::process::Command::new("sh")
            .args(["-c", "trap '' TERM; echo r; exec cat"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped()),
    );
    let mut buf = [0u8; 1];
    child
        .stdout
        .take()
        .expect("piped stdout")
        .read_exact(&mut buf)
        .expect("readiness byte");
    child
}

#[skuld::test]
async fn async_foreign_graceful_watch_error_still_escalates() {
    let mut child = spawn_term_ignoring_blocker();
    let p = crate::tokio::Process::open_pid(child.id())
        .expect("open")
        .expect("running");
    fault::set_force_watch_error(true);
    let err = p
        .graceful_shutdown(Duration::from_secs(30))
        .await
        .expect_err("the watch error must surface");
    assert!(
        !fault::armed(),
        "seam not consumed — the watch did not run on this thread"
    );
    assert!(matches!(err, crate::error::Error::Io(_)), "got {err:?}");
    // Death proof via the OWNED handle: SIGTERM is ignored, so only the escalation's SIGKILL
    // can have terminated it.
    let status = child.wait().expect("reap");
    assert_eq!(
        status.signal(),
        Some(libc::SIGKILL),
        "child must be force-killed despite the watch error, got {status:?}"
    );
}

/// The foreign `Process`'s escalation sweeps after a failed watch. Gap: no row shows that this
/// escalation awaits its wait, because a real member's exit after its `SIGKILL` cannot be held
/// without a new kernel seam on the escalation (`tokio::Child`'s is shown in `tree_kill_tests.rs`).
#[skuld::test]
async fn async_foreign_graceful_tree_watch_error_still_sweeps() {
    let mut child = spawn_term_ignoring_blocker();
    let p = crate::tokio::Process::open_pid(child.id())
        .expect("open")
        .expect("running");
    fault::set_force_watch_error(true);
    let err = p
        .graceful_shutdown_tree(Duration::from_secs(30))
        .await
        .expect_err("the watch error must surface");
    assert!(
        !fault::armed(),
        "seam not consumed — the watch did not run on this thread"
    );
    assert!(matches!(err, crate::error::Error::Io(_)), "got {err:?}");
    let status = child.wait().expect("reap");
    assert_eq!(
        status.signal(),
        Some(libc::SIGKILL),
        "root must be swept despite the watch error, got {status:?}"
    );
}

#[skuld::test]
async fn async_foreign_terminate_tree_sigterms_the_root_and_its_descendant() {
    crate::tokio::test_runtime::assert_current_thread();
    let tree = foreign::blocked_tree();
    let p = crate::tokio::Process::open_pid(tree.root.id())
        .expect("open")
        .expect("running");
    let sends = Capture::start();
    p.terminate_tree().expect("terminate_tree");
    foreign::assert_tree_sigtermed(&sends, tree.root.id(), tree.grandchild);
    tree.assert_died_of_sigterm();
}

// As the sync call: a walk from an exited root finds no member, sends nothing and says `NotSent`.
//
// Mutants: the empty walk is `Ok`; the outcome is `Sent` or `Unknown`.
#[skuld::test]
async fn async_foreign_terminate_tree_over_an_exited_root_with_an_empty_walk_says_not_sent() {
    let mut child = crate::test_child::blocker();
    let p = crate::tokio::Process::open_pid(child.id())
        .expect("open")
        .expect("running");
    child.kill().expect("kill the root");
    crate::test_child::wait_until_zombie(child.id());
    let sends = Capture::start();

    let err = p
        .terminate_tree()
        .expect_err("a walk from an exited root finds no member");

    assert!(
        matches!(err.error(), crate::error::Error::Unassessable { .. }),
        "{err:?}"
    );
    assert_eq!(err.outcome(), crate::stop::SendOutcome::NotSent, "{err:?}");
    assert_eq!(sends.entries(), vec![], "nothing was sent");
}

/// Async twin of `foreign_terminate_tree_whose_every_send_is_refused_names_every_member`.
///
/// Mutant: the walk's refusals are dropped.
#[skuld::test]
async fn async_foreign_terminate_tree_whose_every_send_is_refused_names_every_member() {
    crate::tokio::test_runtime::assert_current_thread();
    let tree = foreign::blocked_tree();
    let p = crate::tokio::Process::open_pid(tree.root.id())
        .expect("open")
        .expect("running");
    let refused = crate::signal::seams::refuse_kills();

    let answer = p.terminate_tree();
    drop(refused);

    foreign::assert_refused_by_all(answer, &[tree.root.id(), tree.grandchild]);
}

/// Async twin of `foreign_graceful_shutdown_tree_whose_sigterms_are_refused_sweeps_and_is_ok`.
///
/// Mutant: the refusal is the call's answer after a sweep that cleared the tree.
#[skuld::test]
async fn async_foreign_graceful_shutdown_tree_whose_sigterms_are_refused_sweeps_and_is_ok() {
    crate::tokio::test_runtime::assert_current_thread();
    crate::log_capture::install();
    let mut tree = foreign::blocked_tree();
    let pid = tree.root.id();
    let p = crate::tokio::Process::open_pid(pid).expect("open").expect("running");
    let _armed = release_at(HookPoint::AfterTerminate, crate::signal::seams::refuse_kills());
    let mark = crate::log_capture::mark();

    let answer = p.graceful_shutdown_tree(Duration::ZERO).await;

    answer.expect("the sweep cleared the tree");
    let status = tree.root.wait().expect("reap the root");
    assert_eq!(status.signal(), Some(libc::SIGKILL), "got {status:?}");
    foreign::assert_superseded_refusal_logged(mark, pid);
}

/// Async twin of
/// `foreign_graceful_shutdown_tree_whose_every_send_is_refused_joins_the_sigterm_refusal_to_the_sweeps`.
///
/// Mutant: the async call hands `after_sweep` no refusal.
#[skuld::test]
async fn async_foreign_graceful_shutdown_tree_whose_every_send_is_refused_joins_the_sigterm_refusal_to_the_sweeps() {
    crate::tokio::test_runtime::assert_current_thread();
    let tree = foreign::blocked_tree();
    let p = crate::tokio::Process::open_pid(tree.root.id())
        .expect("open")
        .expect("running");
    let refused = crate::signal::seams::refuse_kills();

    let answer = p.graceful_shutdown_tree(Duration::ZERO).await;
    drop(refused);

    foreign::assert_left_beside_a_refused_sigterm(answer, tree.root.id());
}

#[skuld::test]
async fn async_foreign_graceful_shutdown_tree_graceful_path() {
    crate::tokio::test_runtime::assert_current_thread();
    let tree = foreign::blocked_tree();
    let (root, grandchild) = (tree.root.id(), tree.grandchild);
    let p = crate::tokio::Process::open_pid(root).expect("open").expect("running");
    let sends = Capture::start();
    let _armed = at(HookPoint::AfterTerminate, move || {
        foreign::assert_tree_sigtermed(&sends, root, grandchild)
    });
    p.graceful_shutdown_tree(Duration::from_secs(30))
        .await
        .expect("graceful_shutdown_tree");
    tree.assert_died_of_sigterm();
}

/// Async twin of `foreign_graceful_shutdown_tree_kills_a_member_that_ignores_the_sigterm_after_the_root_exits`
/// in `process/graceful_tests.rs`: the root ends on the `SIGTERM`, and the sweep kills by identity the
/// members the call's own walk found.
///
/// Mutant: the async call sweeps with no settlement (the walk from the exited root finds nothing).
#[skuld::test]
async fn async_foreign_graceful_shutdown_tree_kills_a_member_that_ignores_the_sigterm_after_the_root_exits() {
    crate::tokio::test_runtime::assert_current_thread();
    let mut tree = foreign::survivor_tree();
    let p = crate::tokio::Process::open_pid(tree.child.id())
        .expect("open")
        .expect("running");
    // With the root exited, a zero grace sweeps at once instead of waiting it out for the members.
    let root = tree.child.id();
    let root_exits = crate::graceful_hooks::at(crate::graceful_hooks::HookPoint::AfterTerminate, move || {
        crate::test_child::wait_until_zombie(root)
    });

    p.graceful_shutdown_tree(Duration::ZERO)
        .await
        .expect("every member the walk found is killed");
    root_exits.assert_fired();

    for member in &tree.members {
        assert_eq!(
            member.is_alive(),
            crate::identity::Liveness::Dead,
            "{member:?} ignored the SIGTERM and is killed by identity"
        );
    }
    let status = tree.child.wait().expect("reap the root");
    assert_eq!(status.signal(), Some(libc::SIGTERM), "got {status:?}");
}

/// Async twin of `foreign_graceful_shutdown_tree_waits_the_grace_for_a_member_that_exits_after_the_root`.
///
/// Mutant: the grace waits for the root alone (the leaf is killed, and reports no end of its input).
#[skuld::test]
async fn async_foreign_graceful_shutdown_tree_waits_the_grace_for_a_member_that_exits_after_the_root() {
    crate::tokio::test_runtime::assert_current_thread();
    let mut tree = foreign::leaf_outliving_tree();
    let stdin = tree.child.stdin.take().expect("piped stdin");
    let root = tree.child.id();
    let p = crate::tokio::Process::open_pid(root).expect("open").expect("running");

    crate::test_child::ending_stdin_at_the_first_wait_past_the_root(
        root,
        || (),
        stdin,
        p.graceful_shutdown_tree(Duration::from_secs(30)),
    )
    .await
    .expect("every member exited in the grace");

    tree.assert_the_leaf_ended_by_itself();
}

/// Async twin of `foreign_graceful_shutdown_tree_kills_a_member_reparented_while_the_root_outlives_the_grace`:
/// the member is reparented before the sweep, and killed by identity.
///
/// Mutant: the async call sweeps with no settlement.
#[skuld::test]
async fn async_foreign_graceful_shutdown_tree_kills_a_member_reparented_while_the_root_outlives_the_grace() {
    crate::tokio::test_runtime::assert_current_thread();
    let mut tree = foreign::tree_of(crate::test_child::ROOT_OUTLIVING_THE_GRACE_ARGV);
    let p = crate::tokio::Process::open_pid(tree.child.id())
        .expect("open")
        .expect("running");
    let reparented = crate::test_child::wait_for_the_middle_to_exit_after_the_term(tree.process.id());

    p.graceful_shutdown_tree(Duration::ZERO)
        .await
        .expect("the member its walk reached is killed by identity");

    reparented.assert_fired();
    for member in &tree.members {
        assert_eq!(
            member.is_alive(),
            crate::identity::Liveness::Dead,
            "{member:?} is killed or ended by the SIGTERM"
        );
    }
    let status = tree.child.wait().expect("reap the root");
    assert_eq!(
        status.signal(),
        Some(libc::SIGKILL),
        "the sweep killed the live root: {status:?}"
    );
}

#[skuld::test]
async fn async_foreign_graceful_shutdown_graceful_path() {
    crate::tokio::test_runtime::assert_current_thread();
    let mut child = crate::test_child::blocker();
    let p = crate::tokio::Process::open_pid(child.id())
        .expect("open")
        .expect("running");
    let stdin = child.stdin.take().expect("piped stdin");
    let _release = release_at(HookPoint::AfterTerminate, stdin);
    p.graceful_shutdown(Duration::from_secs(30))
        .await
        .expect("graceful_shutdown");
    let status = child.wait().expect("reap");
    assert_eq!(status.signal(), Some(libc::SIGTERM), "got {status:?}");
}

/// Async twin of
/// `foreign_graceful_shutdown_tree_waits_for_the_members_its_walk_read_when_it_could_not_read_another`.
///
/// Mutant: an incomplete walk ends the grace (the subshell is killed).
#[cfg(target_os = "linux")]
#[skuld::test]
async fn async_foreign_graceful_shutdown_tree_waits_for_the_members_its_walk_read_when_it_could_not_read_another() {
    use crate::identity::{spawn_kernel, FakeKernel, HostKernel};
    use crate::test_child::only_child;
    crate::tokio::test_runtime::assert_current_thread();
    let mut tree = foreign::survivor_tree();
    let leaf = only_child(only_child(tree.process.id()));
    let kernel = spawn_kernel(FakeKernel::over(&HostKernel).on_pidfd_open(leaf.pid(), Err(rustix::io::Errno::MFILE)));
    let stdin = tree.child.stdin.take().expect("piped stdin");
    let root = tree.child.id();
    let p = crate::tokio::Process::open_pid(root).expect("open").expect("running");

    let answer = crate::test_child::ending_stdin_at_the_first_wait_past_the_root(
        root,
        || (),
        stdin,
        p.shutdown_tree(&kernel, Duration::from_secs(30), None),
    )
    .await;

    assert_eq!(tree.reports_to_end(), ["leaf", "sub"], "{answer:?}");
    assert!(
        matches!(answer, Err(crate::error::Error::Unassessable { .. })),
        "{answer:?}"
    );
}

/// Async twin of
/// `foreign_graceful_shutdown_tree_waits_for_the_others_when_a_member_cannot_be_opened_in_the_grace`.
///
/// Mutants: the failed open ends the wait (the leaf is killed); it is dropped (`Ok`).
#[cfg(target_os = "linux")]
#[skuld::test]
async fn async_foreign_graceful_shutdown_tree_waits_for_the_others_when_a_member_cannot_be_opened_in_the_grace() {
    crate::tokio::test_runtime::assert_current_thread();
    let mut tree = foreign::survivor_tree();
    let subshell = crate::test_child::only_child(tree.process.id());
    let (refused, kernel) = crate::test_child::RefusedOpen::of(subshell);
    let kernel = crate::identity::spawn_kernel(kernel);
    let stdin = tree.child.stdin.take().expect("piped stdin");
    let root = tree.child.id();
    let p = crate::tokio::Process::open_pid(root).expect("open").expect("running");

    let answer = crate::test_child::ending_stdin_at_the_first_wait_past_the_root(
        root,
        refused.refuse(),
        (refused, stdin),
        p.shutdown_tree(&kernel, Duration::from_secs(30), None),
    )
    .await;

    let reports = tree.reports_to_end();
    assert!(reports.iter().any(|report| report == "leaf"), "{reports:?}, {answer:?}");
    crate::test_child::assert_unwatched(&answer.expect_err("a member was not watched"), subshell);
}
