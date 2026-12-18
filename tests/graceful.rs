//! Graceful-escalation trio integration tests (Child + Process). Death is proven only by a
//! real exit event — control-socket EOF/ConnectionReset or an inspected ExitStatus signal —
//! never by sleep, poll loop, or wall-clock. Escalation tests use a SIGTERM-ignoring child +
//! Duration::ZERO, so escalation is deterministic (the child is alive at the single poll).

#[path = "common/mod.rs"]
mod common;

#[cfg(unix)]
#[skuld::test]
fn child_terminate_sends_sigterm() {
    use std::os::unix::process::ExitStatusExt;
    let (child, sock) = common::spawn_blocker();
    child.terminate().expect("terminate sends SIGTERM");
    // Released after the signal: a terminate that sent nothing exits 0.
    drop(sock);
    // Reap and assert it died by SIGTERM (soft), NOT SIGKILL.
    let status = child.wait().expect("reap");
    assert_eq!(
        status.signal(),
        Some(libc::SIGTERM),
        "control-block must die by SIGTERM, got {status:?}"
    );
}

/// An uncontained child on our console, which leads no group: the default is the direct send's refusal, and
/// no proxy is started.
#[cfg(windows)]
#[skuld::test]
fn child_terminate_unsupported_for_an_uncontained_child_on_windows() {
    let (child, sock) = common::spawn_control_on_console("control-block", &["R"], false);
    let err = child
        .terminate()
        .expect_err("a child that leads no group cannot be addressed");
    common::assert_refused_for_no_group(err.error());
    common::kill_release_reap(&child, sock);
}

#[cfg(windows)]
#[skuld::test]
fn child_graceful_shutdown_unsupported_for_an_uncontained_child_on_windows() {
    use std::time::Duration;
    let (child, sock) = common::spawn_control_on_console("control-block", &["R"], false);
    let err = child
        .graceful_shutdown(Duration::from_secs(1))
        .expect_err("a child that leads no group cannot be addressed");
    common::assert_refused_for_no_group(&err);
    common::kill_release_reap(&child, sock);
}

#[cfg(unix)]
#[skuld::test]
fn process_terminate_sends_sigterm() {
    use std::os::unix::process::ExitStatusExt;
    let (child, sock) = common::spawn_blocker();
    let p = cosca::Process::open_pid(child.pid()).expect("open").expect("running");
    p.terminate().expect("foreign terminate");
    // Release after the kill: a kill that sent nothing lets it exit 0, failing the status assertion.
    drop(sock);
    let status = child.wait().expect("reap");
    assert_eq!(status.signal(), Some(libc::SIGTERM), "got {status:?}");
}

#[cfg(unix)]
#[skuld::test]
fn process_graceful_shutdown_escalates() {
    use std::os::unix::process::ExitStatusExt;
    use std::time::Duration;
    // SIGTERM is ignored → SIGKILL is the only terminating signal the child can receive, so the
    // reaped status is unambiguously SIGKILL.
    let (child, sock) = common::spawn_control("control-block-ignore-term", &["R"], false);
    let p = cosca::Process::open_pid(child.pid()).expect("open").expect("running");
    p.graceful_shutdown(Duration::ZERO).expect("foreign escalates");
    // Release after the kill: a kill that sent nothing lets it exit 0, failing the status assertion.
    drop(sock);
    let status = child.wait().expect("reap");
    assert_eq!(status.signal(), Some(libc::SIGKILL), "got {status:?}");
}

#[cfg(windows)]
#[skuld::test]
fn process_lone_graceful_unsupported_on_windows() {
    use std::time::Duration;
    let (child, sock) = common::spawn_blocker();
    let p = cosca::Process::open_pid(child.pid()).expect("open").expect("running");
    assert!(matches!(p.terminate(), Err(cosca::error::Error::Unsupported { .. })));
    assert!(matches!(
        p.graceful_shutdown(Duration::from_secs(1)),
        Err(cosca::error::Error::Unsupported { .. })
    ));
    common::kill_release_reap(&child, sock);
}

/// An UNcontained 2-level tree (root R + grandchild G), taken foreign and stopped by `stop`, which must leave both
/// dead: the identity-walk (snapshot-then-kill) reaches both. All OSes.
fn foreign_tree_stopped_by(stop: impl FnOnce(&cosca::Process)) {
    let (child, socks) = common::spawn_tree_with("spawn-grandchild", false, |cmd| {
        cmd.env(common::ECHO_HELD_ENV, "1");
    });
    let [root, grand]: [_; 2] = socks.try_into().expect("a root and a grandchild socket");
    let (root, grand) = (
        common::Member::new(root, child.pid()),
        common::Member::new(grand, common::last_reported_grandchild().expect("the grandchild's pid")),
    );
    let p = cosca::Process::open_pid(child.pid()).expect("open").expect("running");
    stop(&p);
    // A kill that sent nothing fails here by assertion.
    common::assert_members_killed(vec![(root, "the root"), (grand, "the grandchild")]);
    let _ = child.wait(); // reap the owned root (grandchild is reaped by init)
}

#[skuld::test]
fn process_kill_tree_tears_down_tree() {
    foreign_tree_stopped_by(|p| p.kill_tree().expect("kill_tree"));
}

/// `kill_tree_timeout` on a real foreign tree: the members are dead and the call is `Ok`. The timeout is only the
/// failure bound of a kill that never lands.
#[skuld::test]
fn process_kill_tree_timeout_tears_down_tree() {
    foreign_tree_stopped_by(|p| {
        p.kill_tree_timeout(std::time::Duration::from_secs(60))
            .expect("kill_tree_timeout")
    });
}

/// `graceful_shutdown_tree_timeout` on a real foreign tree: `SIGTERM` ends the root within the grace, the sweep
/// ends the rest, and the call is `Ok`. The grace and the timeout are only the failure bounds.
#[cfg(unix)]
#[skuld::test]
fn process_graceful_shutdown_tree_timeout_tears_down_tree() {
    use std::time::Duration;
    foreign_tree_stopped_by(|p| {
        p.graceful_shutdown_tree_timeout(Duration::from_secs(30), Duration::from_secs(60))
            .expect("graceful_shutdown_tree_timeout")
    });
}

#[cfg(windows)]
#[skuld::test]
fn process_soft_tree_unsupported_on_windows() {
    use std::time::Duration;
    let (child, sock) = common::spawn_blocker();
    let p = cosca::Process::open_pid(child.pid()).expect("open").expect("running");
    let refused = p
        .terminate_tree()
        .expect_err("a foreign tree has no graceful signal on Windows");
    assert!(
        matches!(refused.error(), cosca::error::Error::Unsupported { .. }),
        "{refused:?}"
    );
    assert_eq!(refused.outcome(), cosca::stop::SendOutcome::NotSent, "{refused:?}");
    assert!(matches!(
        p.graceful_shutdown_tree(Duration::from_secs(1)),
        Err(cosca::error::Error::Unsupported { .. })
    ));
    assert!(matches!(
        p.graceful_shutdown_tree_timeout(Duration::from_secs(1), Duration::from_secs(2)),
        Err(cosca::error::Error::Unsupported { .. })
    ));
    common::kill_release_reap(&child, sock);
}

// The recorded console route =====

/// On Windows the two must DISAGREE: the group is the spawn's recorded fact, and by default only a
/// contained spawn leads one, so an uncontained child leads none while a contained one does, on our
/// console. A hardcoded return value fails one of the two.
#[cfg(windows)]
#[skuld::test]
fn the_recorded_route_distinguishes_contained_from_uncontained_on_windows() {
    let _warns = common::warn_watch();
    use cosca::StopTarget;

    let (uncontained, s1) = common::spawn_blocker();
    let (contained, s2) = common::spawn_control_on_console("control-block", &["R"], true);
    assert!(!StopTarget::from(&uncontained).leads_group_on_our_console());
    assert!(StopTarget::from(&contained).leads_group_on_our_console());
    common::kill_release_reap_all(vec![(uncontained, s1), (contained, s2)]);
}

// The lone graceful ops on a console-group child =====

/// The parity contract, deliberately not `cfg`-gated so it is one test rather than two: the
/// `Child` pins the pid for its whole life, so an already-exited child is `Ok` on every
/// platform: on our console, on a console of its own (which on Windows the default asks the proxy for;
/// this host's `main` calls the hook, so the proxy route is open), and uncontained. The one exception is a Windows
/// child created on our console that leads no group: the direct send refuses it before and after its
/// exit, which the last block pins.
#[skuld::test]
fn child_terminate_reports_ok_for_an_already_exited_child() {
    let _warns = common::warn_watch();
    let (child, sock) = common::spawn_control_on_console("control-block", &["R"], true);
    // `kill_tree`, not `kill`: reaping a contained root first and then dropping it warns (#382).
    common::kill_tree_release_reap(&child, sock);
    child.terminate().expect("already-dead must be Ok");

    let (child, sock) = common::spawn_control_with("control-block", &["R"], true, |_| {});
    common::kill_tree_release_reap(&child, sock);
    child
        .terminate()
        .expect("already-dead, on a console of its own, must be Ok");

    let (child, sock) = common::spawn_control_with("control-block", &["R"], false, |_| {});
    common::kill_release_reap(&child, sock);
    child
        .terminate()
        .expect("already-dead, uncontained, on a console of its own, must be Ok");

    // The exception: the direct send's refusal of a child that leads no group does not look at the exit.
    #[cfg(windows)]
    {
        let (child, sock) = common::spawn_control_on_console("control-block", &["R"], false);
        common::kill_release_reap(&child, sock);
        let err = child
            .terminate()
            .expect_err("a child on our console that leads no group is refused, exited or not");
        common::assert_refused_for_no_group(err.error());
    }
}

#[path = "../src/test_harness.rs"]
mod test_harness;

fn main() {
    // A host that stops a Windows child by default calls the hook first: its proxy is a copy of this binary.
    #[cfg(windows)]
    cosca::init_helpers();
    common::install_log_capture();
    common::temp_root::apply();
    let mut runner = skuld::TestRunner::new();
    runner.libtest_names();
    runner.require_known_labels();
    runner.run()
}
