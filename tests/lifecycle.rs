use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::{Duration, Instant};

#[path = "common/mod.rs"]
mod common;
use common::{spawn_control, testbin};

#[skuld::test]
fn wait_timeout_returns_none_while_running() {
    // `control-block` blocks on sock.read forever; the test never writes, so the
    // child cannot exit. wait_timeout bounds a never-completing event -> Ok(None),
    // independent of the duration.
    let (child, sock) = spawn_control("control-block", &["R"], false);
    let r = child.wait_timeout(Duration::from_millis(200)).expect("wait_timeout");
    assert!(r.is_none(), "still-running child must time out to None, got {r:?}");
    common::kill_release_reap(&child, sock);
}

#[skuld::test]
fn wait_timeout_returns_some_after_exit() {
    // Writing a byte makes the child's sock.read return -> it exits(0). A generous
    // wait_timeout then observes the exit; the bound is only a failure backstop.
    let (child, mut sock) = spawn_control("control-block", &["R"], false);
    sock.write_all(b"x").expect("trigger child exit");
    let r = child.wait_timeout(Duration::from_secs(30)).expect("wait_timeout");
    assert!(
        matches!(r, Some(s) if s.success()),
        "exited child must be observed, got {r:?}"
    );
}

#[skuld::test]
fn wait_timeout_huge_duration_does_not_panic() {
    // Duration::MAX overflows `Instant::now() + timeout`; wait_timeout must treat it as
    // unbounded (block until exit) and return Some, never panic. Trigger the exit first so the
    // unbounded wait completes deterministically (the child exits when it reads the byte).
    let (child, mut sock) = spawn_control("control-block", &["R"], false);
    sock.write_all(b"x").expect("trigger child exit");
    let r = child.wait_timeout(Duration::MAX).expect("wait_timeout");
    assert!(
        matches!(r, Some(s) if s.success()),
        "huge-timeout wait must observe the exit, got {r:?}"
    );
}

#[skuld::test]
fn wait_timeout_zero_returns_none_while_running() {
    // Duration::ZERO is the try_wait path: it must return immediately with None for a
    // still-running (structurally wedged) child, never block or false-positive Some.
    let (child, sock) = spawn_control("control-block", &["R"], false);
    let r = child.wait_timeout(Duration::ZERO).expect("wait_timeout");
    assert!(r.is_none(), "ZERO timeout on a live child must be None, got {r:?}");
    common::kill_release_reap(&child, sock);
}

#[skuld::test]
fn wait_deadline_past_returns_none_while_running() {
    // A deadline at/before now is the try_wait path. Aliveness is STRUCTURAL: the child
    // is blocked on an un-written control socket and cannot exit, so None is determined
    // by structure, not by the deadline value.
    let (child, sock) = spawn_control("control-block", &["R"], false);
    let r = child.wait_deadline(Instant::now()).expect("wait_deadline");
    assert!(r.is_none(), "live child past a past deadline must be None, got {r:?}");
    common::kill_release_reap(&child, sock);
}

#[skuld::test]
fn wait_deadline_past_returns_some_after_exit() {
    // After the child exits and is reaped, a deadline at/before now (== try_wait) returns
    // the cached Some — proving the past-deadline path is try_wait, not a block.
    let (child, mut sock) = spawn_control("control-block", &["R"], false);
    sock.write_all(b"x").expect("trigger child exit");
    child.wait().expect("reap"); // deterministically confirm exit + reap first
    let r = child.wait_deadline(Instant::now()).expect("wait_deadline");
    assert!(
        matches!(r, Some(s) if s.success()),
        "reaped child past a past deadline must be Some, got {r:?}"
    );
}

#[skuld::test]
fn concurrent_wait_timeout_and_kill_is_safe() {
    // `OwnedChild` makes this race-free (the pidfd, handle or unreaped zombie pins the child).
    // The kill guarantees death, so wait_timeout observes Some — deterministic, no
    // is_alive/sleep. The 30s is only a backstop against a hang. The release after the kill is
    // what lets a `kill` that sent nothing fail the signal assertion, not block the waiter.
    let (child, sock) = spawn_control("control-block", &["R"], false);
    std::thread::scope(|s| {
        let waiter = s.spawn(|| child.wait_timeout(Duration::from_secs(30)));
        child.kill().expect("kill");
        drop(sock);
        let result = waiter.join().expect("join waiter");
        let Ok(Some(status)) = result else {
            panic!("concurrent wait_timeout must observe the kill, got {result:?}");
        };
        common::assert_killed("the killed child", status);
    });
}

#[skuld::test]
fn child_is_send_and_sync() {
    // Load-bearing for `concurrent_wait_timeout_and_kill_is_safe` (shares &Child across
    // threads).
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<cosca::Child>();
}

#[skuld::test]
fn tree_ops_on_uncontained_child_are_unsupported() {
    let mut cmd = common::command(common::Console::Hidden);
    cmd.executable(testbin()).args(["cosca_testbin", "exit", "0"]);
    let child = cmd.spawn().expect("spawn");
    assert_eq!(child.containment(), cosca::Containment::None);
    for r in [
        child.kill_tree(),
        child.send_kill_tree(),
        child.terminate_tree().map_err(cosca::error::Error::from),
        child.graceful_shutdown_tree(Duration::ZERO).map(drop),
    ] {
        assert!(
            matches!(r, Err(cosca::error::Error::Unsupported { .. })),
            "uncontained _tree op must be Unsupported, got {r:?}"
        );
    }
    let _ = child.wait();
}

#[skuld::test]
fn nested_member_kill_tree_is_unsupported_end_to_end() {
    let _warns = common::warn_watch();
    // Spawn the reporter CONTAINED so its crate-spawned grandchild is a real nested member,
    // exercising the full prepare->attach->require_contained chain rather than a hand-built
    // Prepared. The grandchild reports b"D" only when it is specifically Containment::Delegated
    // (real marker detection -> attach() -> Delegated) AND kill_tree() is Unsupported, so a
    // marker-propagation regression degrading nested -> None (also Unsupported) is caught.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().unwrap().to_string();
    let mut cmd = common::command(common::Console::Hidden);
    cmd.executable(testbin())
        .args(["cosca_testbin", "report-nested-kill-tree", &addr])
        .env(common::ACK_ENV, "1");
    common::contain_without_cgroup(&mut cmd);
    let mut child = cmd.spawn().expect("spawn reporter");
    let mut sock = common::accept_or_die(&listener, &mut child);
    let mut tag = [0u8; 1];
    sock.read_exact(&mut tag).expect("read report");
    assert_eq!(
        &tag, b"D",
        "a nested member must report Containment::Delegated AND kill_tree() Unsupported"
    );
    // The group, before the reap: a contained root reaped first and then dropped warns (#382).
    child.kill_tree().expect("cleanup the group");
    let _ = child.wait();
}

/// Runs a contained root that starts a nested middle as `how` says (`testbin/nested_chain.rs`), which starts
/// a contained member. Kills the root's tree, asserts that the member died of it, and returns what
/// containment the middle's child had.
fn containment_below_a_nested_spawn(how: &str) -> String {
    let report = TcpListener::bind("127.0.0.1:0").expect("bind");
    let member = TcpListener::bind("127.0.0.1:0").expect("bind");
    let [report_addr, member_addr] = [&report, &member].map(|l| l.local_addr().unwrap().to_string());
    let mut cmd = common::command(common::Console::Hidden);
    cmd.executable(testbin())
        .args(["cosca_testbin", "nested-chain", &report_addr, &member_addr, how])
        .env(common::ACK_ENV, "1");
    common::silence(&mut cmd);
    common::contain_without_cgroup(&mut cmd);
    let mut root = cmd.spawn().expect("spawn the root");
    let report = common::accept_or_die(&report, &mut root);
    let containment = common::read_report_line(&report);
    let mut member = common::accept_or_die(&member, &mut root);
    let (_, pid) = common::read_tag_and_pid(&mut member);
    let member = common::Member::new(member, pid);

    root.kill_tree().expect("kill the root's tree");

    common::assert_members_killed(vec![(member, "the member below the nested spawn")]);
    root.wait().expect("reap the root");
    containment.trim_end().to_owned()
}

/// A contained spawn below a nested one that marks is a member of the outer root's tree, and dies with it,
/// also when the nested spawn's environment was cleared.
///
/// Mutant: a nested spawn that marks leaves the marker as its environment calls do. On Linux the member is
/// then in a group of its own, which the root's kill does not reach.
#[skuld::test]
fn a_spawn_below_a_nested_one_with_a_cleared_environment_is_in_the_roots_tree() {
    assert_eq!(containment_below_a_nested_spawn("mark-cleared"), "Delegated");
}

/// A contained spawn below a nested `Opaque` one is a root of its own.
///
/// It stays in the outer root's process group, session or job, as a tree walk makes none, so the outer kill
/// ends it.
///
/// Mutant: a nested `Opaque` spawn passes the inherited marker on.
#[skuld::test]
fn a_spawn_below_a_nested_opaque_one_is_a_root() {
    assert_eq!(
        containment_below_a_nested_spawn("opaque"),
        format!("{:?}", common::tree_walk_gives())
    );
}

#[path = "../src/test_harness.rs"]
mod test_harness;

fn main() {
    common::install_log_capture();
    test_harness::run_suite()
}
