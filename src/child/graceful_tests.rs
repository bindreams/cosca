//! Unit tests for the graceful trio's watch-failure ordering (the fault seam is pub(crate),
//! unreachable from tests/).

use std::time::Duration;

use crate::test_child::Console;
#[cfg(target_os = "linux")]
use crate::test_groups::{cgroup, Group};

use super::fault as term_fault;
use crate::wait::fault;

/// A contained [`crate::test_child::BLOCKER_ARGV`] child with piped stdin and stdout, plus its
/// stdin writer, which the caller must keep for exactly as long as the child must stay running.
/// `Existence::Present` is not proof of life — it is zombie-inclusive on every platform — so a
/// liveness claim goes through [`assert_still_running`].
fn blocker() -> (crate::Child, crate::PipeWriter) {
    crate::test_child::held_contained_blocker_on_console(crate::Stdio::pipe())
}

/// What keeps a [`kill_only_blocker`] running while the caller holds it.
#[cfg(unix)]
type Held = crate::PipeWriter;
#[cfg(windows)]
type Held = std::net::TcpStream;

/// A [`blocker`] for a test whose only end is a real kill: on Unix it ignores `SIGTERM`, on Windows
/// it ignores every console event and is returned after its handshake, which orders a break sent
/// afterwards after the handler's installation (a break before it ends a child with `0xC0000142`,
/// not the kill's 1).
fn kill_only_blocker() -> (crate::Child, Held) {
    #[cfg(unix)]
    {
        crate::test_child::term_ignoring_blocker()
    }
    #[cfg(windows)]
    {
        crate::test_child::ctrl_break::spawn_ignoring_root()
    }
}

/// Proves a [`blocker`] is genuinely still running, not merely resolvable. On Unix, round-trips
/// a byte through `cat`'s piped stdout over the stdin writer the caller holds; a killed-but-unreaped
/// `cat` cannot echo.
///
/// On Windows, `is_alive()` races the asynchronous `TerminateProcess`. Instead, write a line
/// `x`, close stdin, and require both a clean exit (`more.com`'s own; a kill gives code 1) and the
/// echoed line on stdout; a killed process produces neither.
/// This consumes `stdin` and reaps the child.
fn assert_still_running(child: &mut crate::Child, mut stdin: crate::PipeWriter) {
    #[cfg(unix)]
    {
        let mut stdout = child.stdout().expect("piped stdout");
        crate::test_child::assert_echoes(&mut stdin, &mut stdout);
    }
    #[cfg(windows)]
    {
        use std::io::{Read as _, Write as _};
        stdin.write_all(b"x\r\n").expect("write to the blocker");
        drop(stdin); // EOF: the blocker can now finish reading and exit
        let mut output = Vec::new();
        child
            .stdout()
            .expect("piped stdout")
            .read_to_end(&mut output)
            .expect("read stdout to EOF");
        let status = child.wait().expect("the blocker must exit after stdin closes");
        assert!(status.success(), "the blocker must exit 0 on EOF, got {status:?}");
        assert!(
            output.windows(1).any(|w| w == b"x"),
            "the blocker's stdout must contain the echoed line, got {output:?}"
        );
    }
}

/// Sweeps the tree and reaps the child. Windows discards errors: `assert_still_running` already
/// reaped the child there, so a second kill or wait has nothing to act on.
fn cleanup(child: &mut crate::Child) {
    #[cfg(unix)]
    {
        child.kill_tree().expect("cleanup sweep");
        child.wait().expect("reap");
    }
    #[cfg(windows)]
    {
        _ = child.kill_tree();
        _ = child.wait();
    }
}

// A watch failure must not strand the tree between the soft signal and the hard sweep: the
// sweep and reap still run, then the watch error surfaces. The reap is proven by identity on
// all Unix — procfs and `proc_pidinfo` (`arg = 1`) are both zombie-inclusive, so a swept-but-unreaped
// root would still be exists()-visible. (Windows runs the same body but skips that assert:
// exists() stays true there while `child` still holds the process handle.)
#[skuld::test]
fn graceful_tree_watch_error_still_sweeps_and_reaps() {
    let (child, stdin) = kill_only_blocker();
    fault::set_force_watch_error(true);
    // Released between the sweep and the reap (see `release_at`).
    let _release = term_fault::release_at(term_fault::HookPoint::BeforeReap, stdin);
    let err = child
        .graceful_shutdown_tree(Duration::from_secs(30))
        .expect_err("the watch error must surface");
    assert!(
        !fault::armed(),
        "seam not consumed — the watch did not run on this thread"
    );
    assert!(matches!(err, crate::error::Error::Io(_)), "got {err:?}");
    assert!(
        child.proc.exit_seen(),
        "root must be swept AND its exit seen despite the watch error"
    );
    let status = child.wait().expect("cached status — already seen by the graceful op");
    crate::test_child::assert_killed("the swept root", status);
}

// The LONE-path twin of the same invariant (Unix-gated: graceful_shutdown is Unsupported on
// Windows before the watch runs). With the old `wait_timeout(grace)?` shape the child would
// die by our SIGTERM but stay a zombie — `exists()` catches exactly that on all Unix
// (procfs / `proc_pidinfo` with `arg = 1` are both zombie-inclusive).
#[cfg(unix)]
#[skuld::test]
fn graceful_lone_watch_error_still_escalates_and_reaps() {
    let (child, stdin) = kill_only_blocker();
    fault::set_force_watch_error(true);
    // Released between the kill and the reap (see `release_at`).
    let _release = term_fault::release_at(term_fault::HookPoint::BeforeReap, stdin);
    let err = child
        .graceful_shutdown(Duration::from_secs(30))
        .expect_err("the watch error must surface");
    assert!(
        !fault::armed(),
        "seam not consumed — the watch did not run on this thread"
    );
    assert!(matches!(err, crate::error::Error::Io(_)), "got {err:?}");
    assert!(
        child.proc.exit_seen(),
        "child must be killed AND its exit seen despite the watch error"
    );
    let status = child.wait().expect("cached status — already seen by the graceful op");
    crate::test_child::assert_killed("the escalated child", status);
}

/// A reap that fails after the kill is the answer, and the grace wait's failure beside it is logged
/// at warn, naming the call: the reap's failure is an `Io`, which holds nothing.
///
/// Mutant: the watch failure is dropped when the reap fails.
#[cfg(unix)]
#[skuld::test]
fn a_failed_lone_reap_is_the_answer_and_the_watch_failure_a_warn_naming_the_call() {
    use crate::child::spawn::failure::seams;
    use crate::error::Error;

    crate::log_capture::install();
    let mark = crate::log_capture::mark();
    let (child, stdin) = kill_only_blocker();
    fault::set_force_watch_error(true);
    let _armed = seams::fail_the_next_wait();

    let err = child.graceful_shutdown(Duration::ZERO).expect_err("the reap failed");

    assert!(
        matches!(&err, Error::Io(e) if e.to_string().contains(seams::FAILURE)),
        "{err:?}"
    );
    let logged = crate::log_capture::records_since_on_current_thread(mark, "forced grace-watch failure");
    let call = format!("graceful_shutdown({})", child.pid());
    assert!(
        matches!(&logged[..], [(log::Level::Warn, line)] if line.starts_with(&call)),
        "{logged:?}"
    );
    // The kill landed: the seam consumed, this wait reaps what it killed.
    let status = child.wait().expect("reap the killed child");
    crate::test_child::assert_killed("the escalated child", status);
    drop(stdin);
}

/// A root reaped behind the handle's back has exited, as the grace watch (which reaps nothing) sees it:
/// no escalation follows, and the answer is the one `graceful_shutdown_tree` gives (`Unassessable`, the
/// reap's `ECHILD` its `source()`), with no warn beside it.
///
/// Mutant: the grace watch reaps, so the foreign reap is its failure, and the escalation and a warn
/// for it follow; the reap's verdict is folded into an `Io`.
#[cfg(unix)]
#[skuld::test]
fn graceful_lone_shutdown_of_a_root_reaped_elsewhere_answers_unassessable_with_the_reaps_echild() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    use crate::test_child::reaped_elsewhere::{kill_own_child, reap_behind, session_cat};

    crate::log_capture::install();
    let mut child = session_cat().spawn().expect("spawn");
    let _stdin = child.stdin().expect("stdin pipe");
    let pid = child.pid();
    kill_own_child(pid);
    reap_behind(pid);
    let escalated = Arc::new(AtomicBool::new(false));
    let _hook = term_fault::at(term_fault::HookPoint::BeforeEscalation, {
        let escalated = Arc::clone(&escalated);
        move || escalated.store(true, Ordering::Relaxed)
    });
    let mark = crate::log_capture::mark();

    let err = child
        .graceful_shutdown(Duration::ZERO)
        .expect_err("a root reaped elsewhere has no exit status");

    assert!(
        matches!(&err, crate::error::Error::Unassessable { detail, .. }
            if detail.contains("exit status cannot be collected: the root was reaped elsewhere")
                && detail.contains("graceful_shutdown: the root's exit status cannot be collected")),
        "{err:?}"
    );
    assert_eq!(crate::error::first_os_code(&err), Some(libc::ECHILD), "{err:?}");
    assert!(
        !escalated.load(Ordering::Relaxed),
        "a root the watch saw exit was escalated against"
    );
    assert_eq!(crate::log_capture::warns_since(mark, ""), Vec::<String>::new());
}

/// Whichever foreign verdict the reap gives for a root that exited within the grace (reaped elsewhere,
/// or its pid named another process now), the answer is the same: no kill, no warn, `Unassessable`
/// with the `ECHILD` as its `source()`.
///
/// Mutant: one of the verdicts is folded into an `Io`, or answers a status.
#[cfg(unix)]
#[skuld::test]
fn graceful_lone_shutdown_answers_every_foreign_reap_as_unassessable_with_the_echild() {
    use crate::os_process::child::Foreign;
    use crate::os_process::fake::{Answer, ReapAnswer};
    use crate::test_child::over_fake::{child_over, root_looking};

    crate::log_capture::install();
    for foreign in [Foreign::Gone, Foreign::Other] {
        let mark = crate::log_capture::mark();
        let root = root_looking([Answer::Exited]).reaps([ReapAnswer::Foreign(foreign)]);
        let child = child_over(&root);

        let err = child
            .graceful_shutdown(Duration::from_secs(3600))
            .expect_err("a root reaped elsewhere has no exit status");

        assert!(
            matches!(&err, crate::error::Error::Unassessable { detail, .. }
                if detail.contains("exit status cannot be collected: the root was reaped elsewhere")),
            "{foreign:?}: {err:?}"
        );
        assert_eq!(
            crate::error::first_os_code(&err),
            Some(libc::ECHILD),
            "{foreign:?}: {err:?}"
        );
        assert_eq!(
            root.signal_calls(),
            vec![crate::signal::Sig::Graceful(crate::signal::Signal::Term)],
            "{foreign:?}: no kill"
        );
        assert_eq!(
            crate::log_capture::warns_since(mark, ""),
            Vec::<String>::new(),
            "{foreign:?}"
        );
    }
}

// The graceful path: an uncontained `cat` dies to `SIGTERM`'s default disposition within the
// grace. Its stdin is released via `release_at` after `terminate` returns; a `terminate` that sent
// nothing yields exit 0 and fails the assertion.
#[cfg(unix)]
#[skuld::test]
fn child_graceful_shutdown_graceful_path() {
    use std::os::unix::process::ExitStatusExt;
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.args(crate::test_child::BLOCKER_ARGV.iter().copied());
    cmd.stdin(crate::Stdio::pipe()).expect("set stdin pipe");
    let mut child = cmd.spawn().expect("spawn");
    let stdin = child.stdin().expect("piped stdin");
    let _release = term_fault::release_at(term_fault::HookPoint::AfterTerminate, stdin);
    let status = child
        .graceful_shutdown(Duration::from_secs(30))
        .expect("graceful_shutdown");
    assert_eq!(
        status.signal(),
        Some(libc::SIGTERM),
        "graceful path must exit via SIGTERM, got {status:?}"
    );
}

// The graceful half of `graceful_shutdown_tree`: a contained `cat` root dies to the group's
// `SIGTERM` within the grace, and the call returns its status. Its stdin is released via
// `release_at` after `terminate_tree` returns; a `terminate_tree` that sent nothing yields exit 0
// and fails the assertion.
#[cfg(unix)]
#[skuld::test]
fn child_graceful_shutdown_tree_graceful_root_sigterm() {
    let _warns = crate::log_capture::warn_watch();
    use std::os::unix::process::ExitStatusExt;
    let (child, stdin) = crate::test_child::held_contained_blocker_without_cgroup(crate::Stdio::pipe());
    let _release = term_fault::release_at(term_fault::HookPoint::AfterTerminate, stdin);
    let status = child
        .graceful_shutdown_tree(Duration::from_secs(30))
        .expect("tree graceful");
    assert_eq!(
        status.signal(),
        Some(libc::SIGTERM),
        "root must exit via SIGTERM, got {status:?}"
    );
}

// A contained two-member tree, a root `cat` and a grandchild `sh` reading the same stdin pipe: the
// group's `SIGTERM` leaves neither alive. The root's status is `SIGTERM`, which the release (as in
// the test above) turns into 0 if no `SIGTERM` was sent. The grandchild prints `leaf` once the
// released stdin ends it, so an empty stdout shows it was ended by the `SIGTERM`.
#[cfg(unix)]
#[skuld::test]
fn child_graceful_shutdown_tree_tears_down_tree() {
    let _warns = crate::log_capture::warn_watch();
    use std::io::Read as _;
    use std::os::unix::process::ExitStatusExt;
    let mut cmd = crate::test_child::command(Console::Hidden);
    // `exec 3<&0` keeps the backgrounded `sh` on the real pipe (see `test_child::BLOCKER_ARGV`).
    cmd.args([
        "sh",
        "-c",
        "exec 3<&0; sh -c 'echo r; read -r _; echo leaf' <&3 3<&- & exec cat",
    ]);
    cmd.stdin(crate::Stdio::pipe()).expect("set stdin pipe");
    cmd.stdout(crate::Stdio::pipe()).expect("set stdout pipe");
    crate::test_child::contain_without_cgroup(&mut cmd);
    let mut child = cmd.spawn().expect("spawn");
    let stdin = child.stdin().expect("piped stdin");
    let mut stdout = child.stdout().expect("piped stdout");
    // The grandchild writes the readiness line, so both members exist.
    let mut ready = [0u8; 2];
    stdout.read_exact(&mut ready).expect("readiness line");
    assert_eq!(&ready, b"r\n");

    let _release = term_fault::release_at(term_fault::HookPoint::AfterTerminate, stdin);
    let status = child
        .graceful_shutdown_tree(Duration::from_secs(30))
        .expect("tree graceful");

    assert_eq!(
        status.signal(),
        Some(libc::SIGTERM),
        "root must exit via SIGTERM, got {status:?}"
    );
    let mut rest = Vec::new();
    stdout
        .read_to_end(&mut rest)
        .expect("both members are gone, so the pipe ends");
    assert!(rest.is_empty(), "nothing was written: {rest:?}");
}

// The case the sweep-before-reap invariant protects: the root honors the group's `SIGTERM` and ends
// within the grace, but the grandchild ignores it and survives, so only the hard sweep, which runs
// while the unreaped root still pins the group, can end it. The grandchild never ends on its own,
// so the grace runs out (1 s, the call's own bound). Its stdin is released once the sweep returned
// (`release_at`): a leaf the sweep missed then ends of its own accord and prints `leaf`, and a subshell
// it missed prints `sub`, so an empty stdout shows both were killed. The root's own status is not asserted: the sweep's `SIGKILL`
// may reach it before its `SIGTERM` has ended it.
#[cfg(unix)]
#[skuld::test]
fn child_graceful_shutdown_tree_sweeps_survivor_after_graceful_root_exit() {
    let _warns = crate::log_capture::warn_watch();
    use std::io::Read as _;
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.args(crate::test_child::TERM_SURVIVOR_TREE_ARGV.iter().copied());
    cmd.stdin(crate::Stdio::pipe()).expect("set stdin pipe");
    cmd.stdout(crate::Stdio::pipe()).expect("set stdout pipe");
    crate::test_child::contain_without_cgroup(&mut cmd);
    let mut child = cmd.spawn().expect("spawn");
    let stdin = child.stdin().expect("piped stdin");
    let mut stdout = child.stdout().expect("piped stdout");
    let mut ready = [0u8; 2];
    stdout.read_exact(&mut ready).expect("readiness line");
    assert_eq!(&ready, b"r\n");

    let _release = term_fault::release_at(term_fault::HookPoint::BeforeReap, stdin);
    child
        .graceful_shutdown_tree(Duration::from_secs(1))
        .expect("tree graceful with survivor");

    let mut rest = Vec::new();
    stdout
        .read_to_end(&mut rest)
        .expect("every member is gone, so the pipe ends");
    assert!(rest.is_empty(), "the sweep missed a survivor: {rest:?}");
}

// The escalation: a child that ignores `SIGTERM` is still alive at `Duration::ZERO`'s one poll, so
// only the hard kill can end it, and `SIGKILL` is the only signal it can die of. Its stdin is
// released via `release_at` after the kill; an escalation that sent nothing yields exit 0.
#[cfg(unix)]
#[skuld::test]
fn child_graceful_shutdown_escalates() {
    let (child, stdin) = crate::test_child::term_ignoring_blocker();
    let _release = term_fault::release_at(term_fault::HookPoint::BeforeReap, stdin);
    let status = child
        .graceful_shutdown(Duration::ZERO)
        .expect("graceful_shutdown escalates");
    crate::test_child::assert_killed("the SIGTERM-ignoring child", status);
}

// The tree escalation: all three members ignore the group's `SIGTERM` (`TERM_IGNORING_TREE_ARGV`),
// so only the hard sweep ends them. The root's status shows it was killed; the subshell and its
// child each print a marker once the released stdin ends them, so an empty stdout shows the sweep
// ended both.
#[cfg(unix)]
#[skuld::test]
fn child_graceful_shutdown_tree_escalates_with_a_surviving_grandchild() {
    let _warns = crate::log_capture::warn_watch();
    use std::io::Read as _;
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.args(crate::test_child::TERM_IGNORING_TREE_ARGV.iter().copied());
    cmd.stdin(crate::Stdio::pipe()).expect("set stdin pipe");
    cmd.stdout(crate::Stdio::pipe()).expect("set stdout pipe");
    crate::test_child::contain_without_cgroup(&mut cmd);
    let mut child = cmd.spawn().expect("spawn");
    let stdin = child.stdin().expect("piped stdin");
    let mut stdout = child.stdout().expect("piped stdout");
    let mut ready = [0u8; 2];
    stdout.read_exact(&mut ready).expect("readiness line");
    assert_eq!(
        &ready,
        b"r
"
    );

    let _release = term_fault::release_at(term_fault::HookPoint::BeforeReap, stdin);
    let status = child.graceful_shutdown_tree(Duration::ZERO).expect("tree escalates");

    crate::test_child::assert_killed("the SIGTERM-ignoring root", status);
    let mut rest = Vec::new();
    stdout
        .read_to_end(&mut rest)
        .expect("every member is gone, so the pipe ends");
    assert!(rest.is_empty(), "the sweep missed a grandchild: {rest:?}");
}

// A term_group refusal must not strand the tree between the soft signal and the hard sweep:
// the sweep and reap still run, then the refusal surfaces. Mirrors
// `graceful_tree_watch_error_still_sweeps_and_reaps` above, for the terminate seam instead
// of the watch seam. Uses `Duration::ZERO`, not a nonzero grace: the watch-error test's
// `from_secs(30)` was safe there because that seam fires BEFORE the watch ever runs, so the
// grace is never actually waited. This seam replaces `terminate_tree` itself, so with a
// nonzero grace the watch WOULD really block for the full window, synchronizing on time. `ZERO` is
// documented (`graceful_shutdown`'s own rustdoc) as "signals, polls once, then escalates",
// which is exactly the ordering this test needs and nothing more.
#[skuld::test]
fn graceful_tree_terminate_refusal_still_sweeps_and_reaps() {
    let (child, stdin) = kill_only_blocker();
    let id = child.id().expect(crate::test_child::IDENTITY_READ);
    crate::log_capture::install();
    let mark = crate::log_capture::mark();
    term_fault::set_force_terminate(term_fault::Forced::Containment);
    // A successful sweep is fresher, positive proof the group cleared, superseding the held
    // refusal — the call must report `Ok`, not resurface the disproved `Containment` error.
    // Released between the sweep and the reap (see `release_at`).
    let _release = term_fault::release_at(term_fault::HookPoint::BeforeReap, stdin);
    let status = child
        .graceful_shutdown_tree(std::time::Duration::ZERO)
        .expect("a successful sweep must supersede the forced terminate refusal");
    crate::test_child::assert_killed("the root", status);
    assert!(
        crate::log_capture::contains_since(
            mark,
            &format!(
                "graceful_shutdown_tree({pid}): tree confirmed clear; discarding the superseded terminate_tree refusal",
                pid = id.pid()
            )
        ),
        "the refusal must be logged as discarded, not silently dropped"
    );
    assert!(
        child.proc.exit_seen(),
        "root must be swept AND its exit seen despite the forced terminate refusal"
    );
}

// Same hold-and-continue contract as the `Containment` test above, but for the OTHER
// ordinary #61 outcome: `Error::Unassessable { source: None, .. }` (group::decide's
// per-member-unconfirmed shape). Mirrors the test above almost exactly; kept as a fully
// separate test (not parameterized) matching this file's existing convention of one test
// per forced-error shape.
#[skuld::test]
fn graceful_tree_unassessable_per_member_still_sweeps_and_reaps() {
    let (child, stdin) = kill_only_blocker();
    let id = child.id().expect(crate::test_child::IDENTITY_READ);
    crate::log_capture::install();
    let mark = crate::log_capture::mark();
    term_fault::set_force_terminate(term_fault::Forced::UnassessablePerMember);
    // Same supersession as the `Containment` test above: the sweep's success disproves the
    // held per-member-unconfirmed state, so the call must report `Ok`.
    // Released between the sweep and the reap (see `release_at`).
    let _release = term_fault::release_at(term_fault::HookPoint::BeforeReap, stdin);
    let status = child
        .graceful_shutdown_tree(std::time::Duration::ZERO)
        .expect("a successful sweep must supersede the forced unassessable state");
    crate::test_child::assert_killed("the root", status);
    assert!(
        crate::log_capture::contains_since(
            mark,
            &format!(
                "graceful_shutdown_tree({pid}): tree confirmed clear; discarding the superseded terminate_tree refusal",
                pid = id.pid()
            )
        ),
        "the refusal must be logged as discarded, not silently dropped"
    );
    assert!(
        child.proc.exit_seen(),
        "root must be swept AND its exit seen despite the forced unassessable state"
    );
}

// A failed check after the signal went out, whatever its variant, holds like a refusal does: the
// grace is waited and the sweep runs. Here the `Unassessable` carries a `source`, as a failed
// listing of a process group's members does after the `killpg`.
#[skuld::test]
fn graceful_tree_unassessable_with_a_source_still_sweeps_and_reaps() {
    let (child, stdin) = kill_only_blocker();
    term_fault::set_force_terminate(term_fault::Forced::UnassessableMechanism);
    let _release = term_fault::release_at(term_fault::HookPoint::BeforeReap, stdin);
    let status = child
        .graceful_shutdown_tree(std::time::Duration::ZERO)
        .expect("a successful sweep must supersede the forced check failure");
    crate::test_child::assert_killed("the root", status);
    assert!(
        child.proc.exit_seen(),
        "root must be swept AND its exit seen despite the forced check failure"
    );
}

// The sweep's failure is the answer, and what failed decides its variant, not how many things failed:
// the forced sweep failure is an `Io`, which no variant's meaning covers, so it is the answer as it is
// and the refusal of the cooperative signal and the grace wait's failure are each logged at warn,
// naming the call, in that order.
#[skuld::test]
fn graceful_tree_io_sweep_error_stays_the_answer_and_the_refusal_and_the_watch_error_are_warns() {
    use crate::error::Error;
    crate::log_capture::install();
    let mark = crate::log_capture::mark();
    let (mut child, stdin) = kill_only_blocker();
    term_fault::set_force_terminate(term_fault::Forced::Containment);
    fault::set_force_watch_error(true);
    let _armed = term_fault::ArmedKillTreeError::arm();
    let err = child
        .graceful_shutdown_tree(Duration::ZERO)
        .expect_err("the sweep failed");
    assert!(
        matches!(&err, Error::Io(e) if e.to_string().contains("forced kill_tree failure")),
        "{err:?}"
    );
    let call = format!("graceful_shutdown_tree({})", child.pid());
    let logged = crate::log_capture::records_since_on_current_thread(mark, &call);
    assert!(
        matches!(&logged[..], [(log::Level::Warn, refusal), (log::Level::Warn, watch)]
            if refusal.contains("forced term_group refusal") && watch.contains("forced grace-watch failure")),
        "{logged:?}"
    );
    cleanup(&mut child);
    drop(stdin);
}

/// A sweep that left a member has a slot for the call's other failures: the refusal of the
/// cooperative signal and the grace wait's failure are its `others`, in that order, and not members.
///
/// Mutants: they are logged and dropped, or become members.
#[cfg(all(unix, not(target_os = "macos")))]
#[skuld::test]
fn graceful_tree_that_left_members_carries_the_refusal_and_the_watch_error_in_others() {
    use crate::containment::treewalk::fault::{self as walk_fault, LeftBehind};
    use crate::error::Error;
    use std::io::Read as _;

    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.args(crate::test_child::TERM_IGNORING_BLOCKER_ARGV.iter().copied());
    cmd.stdin(crate::Stdio::pipe()).expect("set stdin pipe");
    cmd.stdout(crate::Stdio::pipe()).expect("set stdout pipe");
    cmd.contain_with(crate::ContainMode::TreeWalk);
    let mut child = cmd.spawn().expect("spawn");
    let _stdin = child.stdin().expect("piped stdin");
    let mut readiness = [0u8; 1];
    child
        .stdout()
        .expect("piped stdout")
        .read_exact(&mut readiness)
        .expect("readiness byte");

    walk_fault::force_incomplete_once(LeftBehind::Descendant);
    term_fault::set_force_terminate(term_fault::Forced::Containment);
    fault::set_force_watch_error(true);
    let err = child
        .graceful_shutdown_tree(Duration::from_millis(200))
        .expect_err("a descendant was left");

    let Error::MembersLeft { members, others } = &err else {
        panic!("expected MembersLeft, got {err:?}");
    };
    assert!(
        members.iter().all(|m| matches!(**m, Error::MemberNotKilled { .. })),
        "{err:?}"
    );
    let Some(Error::Several(others)) = others.as_deref() else {
        panic!("expected the refusal and the watch failure in others: {err:?}");
    };
    let others: Vec<&Error> = others.iter().map(|e| &**e).collect();
    assert!(
        matches!(others[..], [Error::Containment { .. }, watch]
            if crate::error::said(watch).contains("forced grace-watch failure")),
        "{others:?}"
    );
}

/// A refused cooperative signal is never lost: when the reap fails after the tree was proved clear, the
/// reap's failure is the answer and the refusal is in the call's report. The reap's failure here is
/// an `Io`, which holds nothing, so the refusal is logged at warn, naming the call.
///
/// Mutant: the refusal is dropped when the reap fails.
#[skuld::test]
fn a_refused_terminate_is_logged_when_the_reap_fails_after_a_clean_sweep() {
    use crate::containment::fake::FakeContains;
    use crate::containment::Containment;
    use crate::error::Error;
    use crate::os_process::fake::{Answer, ReapAnswer};
    use crate::test_child::over_fake::{child_with, root_looking};

    crate::log_capture::install();
    let mark = crate::log_capture::mark();
    let root = root_looking([Answer::Exited; 4]).reaps([ReapAnswer::Err(std::io::ErrorKind::PermissionDenied)]);
    // The sweep runs for real, and a Linux sweep reads the root's state, which the helper answers only
    // on macOS.
    #[cfg(all(unix, not(target_os = "macos")))]
    let root = root.peeks(std::iter::repeat_with(|| Ok(crate::os_process::child::PeekOutcome::Running)).take(32));
    let (fake, _) = FakeContains::new(Containment::Session, false);
    let child = child_with(&root, fake);
    term_fault::set_force_terminate(term_fault::Forced::Containment);

    let err = child
        .graceful_shutdown_tree(Duration::ZERO)
        .expect_err("the reap failed");

    assert!(
        matches!(&err, Error::Io(e) if e.kind() == std::io::ErrorKind::PermissionDenied),
        "{err:?}"
    );
    let logged = crate::log_capture::records_since_on_current_thread(mark, "forced term_group refusal");
    let call = format!("graceful_shutdown_tree({})", child.pid());
    assert!(
        matches!(&logged[..], [(log::Level::Warn, line)] if line.starts_with(&call)),
        "{logged:?}"
    );
}

/// The look at the root after a failed sweep does not wait: a zombie that is not ours yet stays with the handle, and
/// the sweep's error is the answer, with nothing logged at warn. Mutant: the look is `Waits::reap`, which loops on
/// the `Recheck` into a reap the fake has no answer for.
#[cfg(unix)]
#[skuld::test]
fn a_look_at_the_root_that_is_not_ready_after_a_failed_sweep_does_not_wait() {
    use crate::containment::fake::FakeContains;
    use crate::containment::Containment;
    use crate::error::Error;
    use crate::os_process::fake::{Answer, ReapAnswer};
    use crate::test_child::over_fake::{child_with, root_looking};

    crate::log_capture::install();
    let mark = crate::log_capture::mark();
    let root = root_looking([Answer::Exited; 4]).reaps([ReapAnswer::Recheck]);
    let (fake, _) = FakeContains::new(Containment::Session, false);
    let child = child_with(&root, fake);
    let _armed = term_fault::ArmedKillTreeError::arm();

    let err = child
        .graceful_shutdown_tree(Duration::ZERO)
        .expect_err("the sweep failed");

    assert!(
        matches!(&err, Error::Io(e) if e.to_string().contains("forced kill_tree failure")),
        "{err:?}"
    );
    assert_eq!(
        crate::log_capture::records_since_on_current_thread(mark, "graceful_shutdown_tree("),
        Vec::<(log::Level, String)>::new()
    );
}

// The invariant under test: only an AUTHORITATIVE drain-observable mechanism (cgroup v2, Windows
// job object — kernel-owned membership a live process cannot leave without exiting) may skip
// the hard sweep when a tree drains on its own within `grace`. macOS's fd marker IS
// drain-observable (`can_observe_drain()` is true) but its EOF is advisory — see `TreeDrain`'s
// own doc — so it must land in the same "sweep always runs" bucket as a mechanism with no drain
// edge at all, not the "skip the sweep" bucket. Proven by forcing `kill_tree` to fail: the call
// only comes back `Ok` if that branch was never entered. Both arms are real, exercised
// assertions on every platform, not a skip.
//
// Both arms block on a readiness edge from the child's own code before signalling. Without it
// the child has not registered with the console (Windows) or installed its disposition (Unix)
// when the signal arrives, and what the test measures is an abrupt death during startup rather
// than the cooperative path it is named for.
//
// `contain` is the mechanism the caller asks for and `expected` the one it must get, which
// decides the arm: each mechanism has its own test below.
fn drained_tree_sweep_decision(contain: impl FnOnce(&mut crate::Command), expected: crate::Containment) {
    use std::io::Read;

    // Asked on Windows: the test sends a console-group break to a child that registered with the
    // console; a unix child has no console, so the argument is moot there.
    let mut cmd = crate::test_child::command(Console::Asked);
    #[cfg(unix)]
    {
        // `exec` keeps the signalled root `cat` itself, so the SIGTERM assertion still means what it
        // says; the `AfterTerminate` release (below) ends it on EOF if the SIGTERM never came.
        cmd.args(["sh", "-c", "echo r; exec cat"]);
        cmd.stdin(crate::Stdio::pipe()).expect("set stdin pipe");
        cmd.stdout(crate::Stdio::pipe()).expect("set stdout pipe");
    }
    #[cfg(windows)]
    let (listener, addr) = crate::test_child::registration_rendezvous();
    #[cfg(windows)]
    {
        cmd.executable(std::env::current_exe().expect("current_exe"))
            .args(crate::test_child::fixture_argv(
                crate::test_child::FIXTURE_REGISTERS_THEN_BLOCKS_TEST,
            ));
        cmd.env(crate::test_child::FIXTURE_REGISTERS_THEN_BLOCKS_ADDR_ENV, addr);
        crate::test_reexec::scrub_env(|var| _ = cmd.env_remove(var));
        cmd.env(crate::test_child::ack::ACK_ENV, "1");
    }
    contain(&mut cmd);
    #[cfg_attr(
        windows,
        allow(
            unused_mut,
            reason = "on windows only .containment()/.graceful_shutdown_tree() are called below, both &self; unix's child.stdout() needs &mut"
        )
    )]
    let mut child = cmd.spawn().expect("spawn");
    assert_eq!(child.containment(), expected);
    #[cfg(unix)]
    let stdin = child.stdin().expect("piped stdin");
    #[cfg(unix)]
    {
        let mut readiness = [0u8; 1];
        child
            .stdout()
            .expect("piped stdout")
            .read_exact(&mut readiness)
            .expect("readiness byte");
    }
    #[cfg(windows)]
    let _sock = {
        let mut sock = crate::test_child::accept_or_die(&listener, child.id().expect(crate::test_child::IDENTITY_READ));
        let mut tag = [0u8; 1];
        sock.read_exact(&mut tag).expect("registration tag");
        sock
    };
    let authoritative = matches!(
        expected,
        crate::containment::Containment::CgroupV2 | crate::containment::Containment::JobObject
    );
    let armed = term_fault::ArmedKillTreeError::arm();
    // Released once `terminate_tree` has returned, before any watch: SIGTERM is then already
    // pending on the root, so it beats the EOF this release causes.
    #[cfg(unix)]
    let _release = term_fault::release_at(term_fault::HookPoint::AfterTerminate, stdin);
    // Windows: assert the break was sent once `terminate_tree` returns, so a missing one fails
    // here and not when the grace runs out.
    #[cfg(windows)]
    let check = {
        let pid = child.pid();
        term_fault::at_checked(term_fault::HookPoint::AfterTerminate, move || {
            crate::test_child::ctrl_break::assert_break_sent_to(pid)
        })
    };
    let result = child.graceful_shutdown_tree(Duration::from_secs(30));
    #[cfg(windows)]
    check.assert_fired();
    if authoritative {
        let status = result.expect("an authoritatively-drained tree must not invoke the sweep at all");
        assert!(
            term_fault::kill_tree_armed(),
            "the forced kill_tree failure must still be armed — the sweep was never entered"
        );
        drop(armed); // disarm now that this branch's own assertion above has run
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            assert_eq!(
                status.signal(),
                Some(libc::SIGTERM),
                "graceful root exit, got {status:?}"
            );
        }
        #[cfg(windows)]
        assert_eq!(
            status.code(),
            Some(0xC000013A_u32 as i32),
            "the root must die to the console event, not to a loader-init kill or the sweep, got {status:?}"
        );
    } else {
        // Either the marker is advisory (macOS, drain-observable but not authoritative) or
        // there is no kernel drain edge at all: either way the sweep is unconditional by design
        // (see graceful_shutdown_tree's own doc), so the forced failure must surface — proving
        // the sweep WAS entered, the opposite of the branch above.
        let err = result.expect_err("a non-authoritative mechanism must always run the sweep");
        assert!(
            !term_fault::kill_tree_armed(),
            "the sweep must have consumed the forced-failure seam"
        );
        drop(armed); // already disarmed by the sweep above; this is a no-op, kept for symmetry
        assert!(matches!(err, crate::error::Error::Io(_)), "got {err:?}");
        _ = child.kill_tree(); // cleanup: the forced failure means the real sweep never ran
        let status = child.wait().expect("the root was observed exited, so it is reaped");
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            assert_eq!(
                status.signal(),
                Some(libc::SIGTERM),
                "the root must die to the SIGTERM, not exit on its own, got {status:?}"
            );
        }
        #[cfg(windows)]
        assert_eq!(
            status.code(),
            Some(0xC000013A_u32 as i32),
            "the root must die to the console event, not to the cleanup sweep, got {status:?}"
        );
    }
}

/// A Job Object is authoritative: the drained tree skips the sweep.
#[cfg(windows)]
#[skuld::test]
fn graceful_tree_drained_skips_sweep_in_a_job_object() {
    drained_tree_sweep_decision(|cmd| _ = cmd.contain(), crate::Containment::JobObject);
}

/// A cgroup leaf is authoritative: the drained tree skips the sweep.
#[cfg(target_os = "linux")]
#[skuld::test]
fn graceful_tree_drained_skips_sweep_in_a_cgroup(#[fixture(cgroup)] _group: &Group) {
    drained_tree_sweep_decision(|cmd| _ = cmd.contain(), crate::Containment::CgroupV2);
}

/// A session (Linux) has no drain edge and the macOS fd marker's is advisory: the sweep always runs.
#[cfg(unix)]
#[skuld::test]
fn graceful_tree_drained_still_sweeps_without_an_authoritative_mechanism() {
    drained_tree_sweep_decision(
        |cmd| _ = crate::test_child::contain_without_cgroup(cmd),
        crate::test_child::contain_without_cgroup_gives(),
    );
}

// Regression test: an already-exited, unreaped root's exit is seen even when the hard sweep fails: the call's
// one look after a failed sweep sees it. Mutant: the look is skipped.
//
// Fixture: the root shell ignores TERM (`trap ''` survives `exec`) and backgrounds a `cat` blocked
// on a stdin this test holds open, so the tree cannot drain. It then writes a readiness byte (the
// trap and background job are in place) and waits for a line on fd 4 before `exit 0`. The gate
// keeps the exit from racing `spawn()`.
// The test releases it with `x\n`: `read` returns on the newline, so the release does not depend
// on EOF, which a concurrent fork inheriting the write end would withhold. It then waits with
// `OwnedChild::exited_by`, which does not reap, so the root is an unreaped zombie when
// `graceful_shutdown_tree` runs. Asserting `Present` at that point keeps the final `Gone` from
// passing vacuously: had the test reaped the root itself, a mutant that skips the function's own
// reap would still read `Gone`.
//
// The `exec 3<&0; cat <&3 3<&- &` idiom is explained at `test_child::BLOCKER_ARGV`. Without a
// kernel drain edge, the fixture still exercises the root-only watch, asserted below.
//
// `mode` is the mechanism the root runs under, spawned as on a kernel without the group's signal
// through the root's pidfd when `without_group_signal`, and `swept` asserts what a `kill_tree` says
// once the call has reaped the root.
#[cfg(unix)]
fn members_remain_still_reaps_an_already_exited_root(
    mode: crate::ContainMode,
    without_group_signal: bool,
    swept: impl FnOnce(&crate::Child),
) {
    use std::io::{Read, Write};

    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.args([
        "sh",
        "-c",
        "trap '' TERM; exec 3<&0; cat <&3 >/dev/null 3<&- & echo r; read _ <&4; exit 0",
    ]);
    cmd.stdin(crate::Stdio::pipe()).expect("set stdin pipe");
    cmd.stdout(crate::Stdio::pipe()).expect("set stdout pipe");
    cmd.fd(4, crate::Stdio::pipe_in()).expect("set exit-gate pipe");
    cmd.contain_with(mode);
    let mut child = if without_group_signal {
        crate::test_child::spawn_without_group_signal(&mut cmd)
    } else {
        cmd.spawn()
    }
    .expect("spawn");
    // Held for the test's whole body: dropping it delivers EOF to the backgrounded `cat`.
    let stdin = child.stdin().expect("piped stdin");
    let mut exit_gate = child.fd_write_end(4.into()).expect("exit-gate write end");
    let mut readiness = [0u8; 1];
    child
        .stdout()
        .expect("piped stdout")
        .read_exact(&mut readiness)
        .expect("readiness byte");
    let id = child.id().expect(crate::test_child::IDENTITY_READ);
    // The root is still blocked on `read _ <&4`: release it, then wait for its exit WITHOUT
    // reaping.
    exit_gate.write_all(b"x\n").expect("release the root's exit 0");
    drop(exit_gate);
    assert!(
        child.proc.exited_by(None).expect("the root must exit"),
        "exited_by must observe the exit, not a timeout (None means unbounded)"
    );
    assert_eq!(
        id.exists(),
        crate::identity::Existence::Present,
        "the exited root must still be an unreaped zombie before graceful_shutdown_tree runs"
    );
    term_fault::set_force_kill_tree_error(true);
    let err = child
        .graceful_shutdown_tree(Duration::from_secs(2))
        .expect_err("the forced sweep failure must surface");
    assert!(matches!(err, crate::error::Error::Io(_)), "got {err:?}");
    assert!(
        !term_fault::kill_tree_armed(),
        "the sweep must have consumed the forced-failure seam"
    );
    assert!(
        child.proc.exit_seen(),
        "an already-exited root's exit must be seen even when the sweep fails"
    );
    // The forced sweep failure was a stub, so the TERM-ignoring descendant is still alive, and the
    // call above saw the root's exit.
    swept(&child);
    drop(stdin);
}

/// The leaf is swept by its own handle.
#[cfg(target_os = "linux")]
#[skuld::test]
fn graceful_tree_members_remain_still_reaps_an_already_exited_root_in_a_cgroup(#[fixture(cgroup)] _group: &Group) {
    members_remain_still_reaps_an_already_exited_root(crate::ContainMode::Strongest, false, |child| {
        assert_eq!(child.containment(), crate::containment::Containment::CgroupV2);
        child.kill_tree().expect("the leaf is swept by its own handle");
    });
}

/// A cgroup leaf whose only listed member could not be shown to be in it got no `SIGTERM`, and the
/// call's answer is an `Unassessable` with a `source`. Nothing proves the send did not go out for the
/// others, so it holds like any failed check: the grace is waited and the sweep's `cgroup.kill` ends
/// the tree.
///
/// Mutant: a failed `terminate` whose `Unassessable` has one cause returns at once.
#[cfg(target_os = "linux")]
#[skuld::test]
fn graceful_tree_with_only_unprovable_members_still_sweeps_in_a_cgroup(#[fixture(cgroup)] _group: &Group) {
    use crate::containment::cgroup::fault::{fail_terminate_once, TerminateStep};
    let (child, stdin) = kill_only_blocker();
    assert_eq!(child.containment(), crate::containment::Containment::CgroupV2);
    let _pin = fail_terminate_once(TerminateStep::Pin, libc::EMFILE);
    let _release = term_fault::release_at(term_fault::HookPoint::BeforeReap, stdin);

    let status = child
        .graceful_shutdown_tree(Duration::ZERO)
        .expect("the sweep ends the tree the unprovable member left");

    crate::test_child::assert_killed("the root", status);
    assert!(child.proc.exit_seen(), "the root's exit is seen");
}

/// The root whose exit the shutdown saw is still a zombie that pins its group's number, so the group
/// is signalled by it, and the TERM-ignoring member dies.
#[cfg(unix)]
#[skuld::test]
fn graceful_tree_members_remain_still_reaps_an_already_exited_root_in_a_process_group() {
    // Below Linux 6.9 a group is signalled by its number alone.
    members_remain_still_reaps_an_already_exited_root(crate::ContainMode::Session, true, |child| {
        assert_eq!(child.containment(), crate::test_child::session_gives());
        child
            .kill_tree()
            .expect("the root's zombie pins the group's number: the group is killed by it");
    });
}

/// A sweep that left a descendant behind but whose walk killed the root has killed the root: it
/// is reaped, its status is kept, and the sweep's error is what returns. The root ignores `SIGTERM`,
/// so the grace ends with it running and the sweep is what kills it. A reap of a root nothing
/// killed would not return. Mutant: the error is returned before the root is reaped.
#[cfg(all(unix, not(target_os = "macos")))]
#[skuld::test]
fn graceful_tree_that_left_a_descendant_reaps_the_root_the_walk_killed_and_returns_the_error() {
    use std::io::Read as _;

    use crate::containment::treewalk::fault::{self, LeftBehind};

    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.args(crate::test_child::TERM_IGNORING_BLOCKER_ARGV.iter().copied());
    cmd.stdin(crate::Stdio::pipe()).expect("set stdin pipe");
    cmd.stdout(crate::Stdio::pipe()).expect("set stdout pipe");
    cmd.contain_with(crate::ContainMode::TreeWalk);
    let mut child = cmd.spawn().expect("spawn");
    let _stdin = child.stdin().expect("piped stdin");
    let mut readiness = [0u8; 1];
    child
        .stdout()
        .expect("piped stdout")
        .read_exact(&mut readiness)
        .expect("readiness byte");
    let id = child.id().expect(crate::test_child::IDENTITY_READ);
    assert_eq!(
        id.exists(),
        crate::identity::Existence::Present,
        "precondition: the root runs"
    );

    fault::force_incomplete_once(LeftBehind::Descendant);
    let err = child
        .graceful_shutdown_tree(Duration::from_millis(200))
        .expect_err("a descendant was left");

    assert!(matches!(err, crate::error::Error::MembersLeft { .. }), "{err:?}");
    assert!(
        child.proc.exit_seen(),
        "the root the walk killed must have its exit seen before the error returns"
    );
    crate::test_child::assert_killed("the root", child.wait().expect("the root's status is kept"));
}

// Windows twin of `graceful_tree_members_remain_still_reaps_an_already_exited_root` above,
// reached via a job object instead of cgroup/process-group — but NOT a check on the same
// postcondition, because that postcondition does not translate. The Unix test proves an
// already-exited root is best-effort REAPED (`waitpid`-collected) even when the sweep also
// fails, so it never strands a zombie. Windows has no reap concept to strand: per the
// `shared_child` crate's own comment on its Windows backend (the dependency `SharedChild`
// replaced), "there's no such thing as reaping
// child processes on Windows — instead, you close the child handle when you're done with it,
// like a file", and `Child::wait()` never closes that handle on any Windows backend (raw or
// std) — only `Child`'s own `Drop` does. A Windows process object stays resolvable exactly as
// long as ANY handle referencing it is open, including this very `Child`'s own handle, held for
// this whole test — so `id.exists()` reports `Present` here whether or not the best-effort
// `self.wait()` call inside `graceful_shutdown_tree` ran, on both the fixed code and the bug it
// was meant to catch. There is no Windows-observable difference to assert here; asserting `Gone`
// would be tautologically false regardless of correctness (as CI's `left: Present, right: Gone`
// failure demonstrated) rather than evidence of anything. What IS Windows-observable, and
// exercised below, is that a drain-observable-but-not-fully-drained mechanism (`MembersRemain`)
// still runs the hard sweep and surfaces its failure — the same control flow this branch is
// otherwise built to protect.
//
// Fixture: `test_child::fixture_survives_group_signal` (see its own doc) plays the Unix root
// shell's role — it spawns a `CREATE_NEW_PROCESS_GROUP` grandchild the group `CTRL_BREAK` can
// never reach (forcing `MembersRemain` on the drain-observable job object, exactly like the Unix
// fixture's backgrounded, TERM-immune `cat`). The grandchild is itself a re-exec'd
// `fixture_registers_then_blocks`, blocked on a control socket connected DIRECTLY to the
// listener below — not to a socket the short-lived intermediate `fixture_survives_group_signal`
// process would itself own and then close on its own exit. That connect-and-tag IS the
// happens-before edge (the grandchild cannot tag until its own code is running, in its own
// group), over the same control-channel shape `tests/common::spawn_tree` uses (a stdout byte
// would not work here: the fixture's stdout is null — see the fixture's own doc). `sock` is held for this
// whole test: dropping it would deliver EOF and let the grandchild exit on its own, defeating
// the MembersRemain fixture.
#[cfg(windows)]
#[skuld::test]
fn windows_graceful_tree_members_remain_surfaces_the_forced_sweep_failure() {
    use std::io::Read;
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind readiness listener");
    let addr = listener.local_addr().expect("local_addr").to_string();

    // Asked: `graceful_shutdown_tree` breaks the root's console group, which a hidden root would
    // not be in.
    let mut cmd = crate::test_child::command(Console::Asked);
    cmd.executable(std::env::current_exe().expect("current_exe"))
        .args(crate::test_child::fixture_argv(
            crate::test_child::FIXTURE_SURVIVES_GROUP_SIGNAL_TEST,
        ));
    cmd.env(crate::test_child::FIXTURE_SURVIVES_GROUP_SIGNAL_ADDR_ENV, addr);
    crate::test_reexec::scrub_env(|var| _ = cmd.env_remove(var));
    cmd.env(crate::test_child::ack::ACK_ENV, "1");
    cmd.contain();
    let child = std::sync::Arc::new(cmd.spawn().expect("spawn"));
    // The fixture exits at once and its descendant connects: see `accept_or_signalled`. The
    // watcher is detached, so the test returns its assertion or a failed kill even if the job
    // never drains.
    let drained = std::sync::Arc::new(crate::test_child::DrainSignal::new());
    {
        let (child, drained) = (child.clone(), drained.clone());
        std::thread::spawn(move || drained.watch(|| child.wait_tree()));
    }
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // Blocks until the survivor has connected, which it does only once it exists in its
        // own process group (see the fixture's own doc).
        let mut sock = crate::test_child::accept_or_signalled(&listener, &drained);
        let mut tag = [0u8; 1];
        sock.read_exact(&mut tag).expect("readiness tag");
        term_fault::set_force_kill_tree_error(true);
        let err = child
            .graceful_shutdown_tree(Duration::from_secs(2))
            .expect_err("the forced sweep failure must surface");
        assert!(matches!(err, crate::error::Error::Io(_)), "got {err:?}");
        assert!(
            !term_fault::kill_tree_armed(),
            "the sweep must have consumed the forced-failure seam"
        );
    }));
    // The forced failure was a stub, so the survivor lives; the real sweep (seam consumed) kills it
    // and drains the job.
    if let Err(e) = child.kill_tree() {
        let unwinding = outcome.as_ref().err().map(|p| {
            p.downcast_ref::<String>()
                .cloned()
                .or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_default()
        });
        panic!("cleanup kill_tree failed ({e}); unwinding from: {unwinding:?}");
    }
    if let Err(payload) = outcome {
        std::panic::resume_unwind(payload);
    }
}

// `accept_or_signalled` fails once the job drains with nothing having connected, instead of
// waiting forever. The contained fixture matches no test, so it exits at once and leaves no
// descendant.
#[cfg(windows)]
#[skuld::test]
fn death_watch_windows_accept_or_signalled_panics_when_the_tree_drains_before_anything_connects() {
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind readiness listener");
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.executable(std::env::current_exe().expect("current_exe"))
        .args(crate::test_child::fixture_argv("test_child::__no_such_test__"));
    cmd.contain();
    let child = cmd.spawn().expect("spawn");
    let drained = crate::test_child::DrainSignal::new();
    let result = std::thread::scope(|scope| {
        scope.spawn(|| drained.watch(|| child.wait_tree()));
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            crate::test_child::accept_or_signalled(&listener, &drained)
        }))
    });
    let payload = result.expect_err("a drained job with no connection must panic");
    let message = payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
        .expect("string panic payload");
    assert!(
        message.starts_with("the tree drained (") && message.ends_with(") before anything connected"),
        "got: {message:?}"
    );
    child.wait().expect("reap the root");
}

// A terminate_tree error that says nothing was sent (`NotSent`, modelling NoConsole/Unsupported)
// is not held: no signal went out, so no grace is waited and nothing is swept, and the tree is left
// running. `Duration::ZERO` here too: the function returns before ever reaching the watch,
// whatever the requested grace, so there is nothing to synchronize on.
#[skuld::test]
fn graceful_tree_non_containment_terminate_error_fails_fast() {
    let (mut child, stdin) = blocker();
    term_fault::set_force_terminate(term_fault::Forced::Unsupported);
    let err = child
        .graceful_shutdown_tree(std::time::Duration::ZERO)
        .expect_err("the forced Unsupported error must surface immediately");
    assert!(matches!(err, crate::error::Error::Unsupported { .. }), "got {err:?}");
    // Fails fast: no grace was waited, no sweep ran, so the child is STILL ALIVE.
    assert_still_running(&mut child, stdin);
    cleanup(&mut child);
}

/// A stand-in tree in a child's place, disarmed so its drop kills nothing, and the child's own tree put
/// back when this drops: a failing assertion cannot leave the stand-in to drop with the child, nor drop
/// the child's own tree early (which would tear the child down).
#[cfg(target_os = "linux")]
struct TreeStandIn<'a> {
    child: &'a mut crate::Child,
    own: Option<crate::containment::Tree>,
}

#[cfg(target_os = "linux")]
impl<'a> TreeStandIn<'a> {
    fn new(child: &'a mut crate::Child, stand_in: crate::containment::Tree) -> TreeStandIn<'a> {
        stand_in.disarm().expect("disarm the stand-in");
        let own = std::mem::replace(&mut child.tree, stand_in);
        TreeStandIn { child, own: Some(own) }
    }
}

#[cfg(target_os = "linux")]
impl Drop for TreeStandIn<'_> {
    fn drop(&mut self) {
        if let Some(own) = self.own.take() {
            self.child.tree = own;
        }
    }
}

/// A leaf whose `cgroup.procs` cannot be read listed no member, so nothing was sent: `NotSent`, which
/// `graceful_shutdown_tree` ends the call on, with no grace waited and no sweep, so the tree is left
/// running. Here `cgroup.procs` is a directory, which a real read of it fails on (`EISDIR`).
///
/// Mutant: the leaf's `NotSent` is read as a send that went out (`Sent { result: Err(..) }`), so the call
/// holds and sweeps and the child is dead.
#[cfg(target_os = "linux")]
#[skuld::test]
fn graceful_tree_over_a_leaf_whose_procs_cannot_be_read_fails_fast() {
    let dir = tempfile::tempdir().expect("tempdir");
    let leaf_path = dir.path().join("cosca-unreadable-procs-leaf");
    std::fs::create_dir_all(leaf_path.join("cgroup.procs")).expect("make cgroup.procs a directory");
    let (mut child, stdin) = blocker();
    let in_place = TreeStandIn::new(
        &mut child,
        crate::containment::Tree::contained(crate::containment::Mechanism::Cgroup(
            crate::containment::cgroup::test_support::entered_leaf_at(leaf_path),
        )),
    );

    let err = in_place
        .child
        .graceful_shutdown_tree(std::time::Duration::ZERO)
        .expect_err("a leaf that cannot list its members sent nothing");

    drop(in_place);
    assert_eq!(crate::error::first_os_code(&err), Some(libc::EISDIR), "{err:?}");
    // Fails fast: no grace was waited, no sweep ran, so the child is STILL ALIVE.
    assert_still_running(&mut child, stdin);
    cleanup(&mut child);
}

/// A holders-only escalation whose wait for the holders it killed fails answers with the
/// holders-only error, as `kill_tree` answers a failed kill over a failed wait; the wait's failure is
/// logged once, at warn (`failure_after_wait`). The fake has no drain edge, so the grace wait fails too;
/// that failure is below the answer.
///
/// Mutants: `finish` puts the wait's failure in the error; `finish` returns the error without
/// waiting; the grace wait's failure is logged and dropped.
#[cfg(unix)]
#[skuld::test]
fn a_holders_only_escalation_whose_wait_fails_answers_the_holders_only_error() {
    use crate::containment::fake::FakeContains;
    use crate::containment::Containment;
    use crate::os_process::fake::Answer;
    use crate::test_child::over_fake::{child_with, holders_only_skip, root_looking};

    crate::log_capture::install();
    let mark = crate::log_capture::mark();
    let root = root_looking([Answer::Exited]);
    let (fake, _) = FakeContains::new(Containment::Session, false);
    let child = child_with(&root, fake.reaching_unobserved(4242));
    let skip = holders_only_skip(&child);

    let error = super::shutdown::run_ready(super::shutdown::holders_only(
        &super::shutdown::BlockingDriver(&child),
        skip,
        crate::signal::Sig::Graceful(crate::signal::Signal::Term),
        std::time::Duration::ZERO,
        None,
    ));

    assert!(
        matches!(&error, crate::error::Error::Unassessable { detail, .. }
            if detail.contains("sent the SIGTERM only to the marker holders")),
        "the answer is the holders-only error: {error}"
    );
    assert!(
        matches!(error.failures_below()[..], [crate::error::Error::Unsupported { .. }]),
        "the holders' grace wait's failure is its cause: {error:?}"
    );
    let waited =
        crate::log_capture::records_since_on_current_thread(mark, "the wait after a failed holders-only shutdown");
    assert!(
        matches!(&waited[..], [(log::Level::Warn, line)]
            if line.contains("pid 4242 was killed, but its exit cannot be observed")),
        "the member was waited for, and its failure is logged once, at warn: {waited:?}"
    );
}

/// A holders-only escalation whose wait for the holders it killed ran into the call's deadline is a timeout
/// naming the holder that runs, with the holders-only error and the grace wait's failure below it. The wait looks
/// once and blocks on nothing: a hook at a block would end the holder, and a wait that ignored the deadline would
/// answer the holders-only error alone.
///
/// Mutants: the holders' wait has no bound; its timeout is only logged, and the answer is the holders-only
/// error.
#[cfg(unix)]
#[skuld::test]
fn a_holders_only_escalation_whose_wait_ran_out_is_a_timeout_with_the_holders_only_error_below_it() {
    use std::cell::Cell;
    use std::rc::Rc;

    use crate::containment::fake::FakeContains;
    use crate::containment::Containment;
    use crate::os_process::fake::Answer;
    use crate::stop::Deadline;
    use crate::test_child::over_fake::{child_with, holders_only_skip, live_member, root_looking};

    let (member, writer, id) = live_member();
    let root = root_looking([Answer::Exited]);
    let (fake, _) = FakeContains::new(Containment::Session, false);
    let child = child_with(&root, fake.reaching([id]));
    let skip = holders_only_skip(&child);
    let writer = Cell::new(Some(writer));
    let blocked = Rc::new(Cell::new(false));
    let _blocking = crate::wait::block_probe::on_blocking({
        let blocked = blocked.clone();
        move || {
            blocked.set(true);
            drop(writer.take());
        }
    });

    let error = super::shutdown::run_ready(super::shutdown::holders_only(
        &super::shutdown::BlockingDriver(&child),
        skip,
        crate::signal::Sig::Graceful(crate::signal::Signal::Term),
        std::time::Duration::ZERO,
        Deadline::real(std::time::Duration::ZERO),
    ));

    assert!(!blocked.get(), "the wait blocked past the deadline");
    let crate::error::Error::TimedOut { members, .. } = &error else {
        panic!("{error:?}");
    };
    assert_eq!(members, &[id]);
    let below = error.failures_below();
    assert!(
        below.iter().any(|cause| matches!(cause,
            crate::error::Error::Unassessable { detail, .. }
                if detail.contains("sent the SIGTERM only to the marker holders"))),
        "the holders-only error is below the timeout: {error:?}"
    );
    _ = member.wait();
}

// A graceful shutdown given a timeout =====

/// The timeout of the rows that arm the grace wait of a tree shutdown.
const GRACE_ROW_TIMEOUT: Duration = Duration::from_secs(30);

/// A tree shutdown of `child`, which `held` keeps running, given a timeout of [`GRACE_ROW_TIMEOUT`] and a grace of an
/// hour, on a frozen clock: every wait it blocks on is armed within the timeout, and the root ends at the first block.
/// Returns what each block was armed for.
fn blocks_of_a_timed_tree_shutdown(child: crate::Child, held: Held) -> Vec<Option<Duration>> {
    use std::cell::RefCell;
    use std::rc::Rc;

    use crate::wait::block_probe;
    use crate::wait::test_clock::FrozenClockGuard;

    let timeout = GRACE_ROW_TIMEOUT;
    let held = Rc::new(RefCell::new(Some(held)));
    let _release = block_probe::on_blocking({
        let held = held.clone();
        move || drop(held.borrow_mut().take())
    });
    let (_clock, _) = FrozenClockGuard::install();
    block_probe::take();

    child
        .graceful_shutdown_tree_timeout(Duration::from_secs(3600), timeout)
        .expect("the root ended when its input did");

    let armed = block_probe::take();
    assert!(
        armed.iter().all(|armed| armed.is_some_and(|armed| armed <= timeout)),
        "every wait is armed within the timeout: {armed:?}"
    );
    assert!(held.borrow().is_none(), "the hook ended the root at the grace's block");
    armed
}

/// The grace wait of a tree shutdown given a timeout, whichever mechanism it watches (a Job Object's drain edge on
/// Windows, the root elsewhere), is armed within the timeout and not for the grace.
///
/// Mutants: the grace is not cut to the timeout (the first block is armed for the hour); a block is armed with no
/// bound.
#[skuld::test]
fn a_timed_tree_shutdown_arms_its_grace_wait_at_the_timeout_not_the_grace() {
    let (child, held) = kill_only_blocker();
    let armed = blocks_of_a_timed_tree_shutdown(child, held);
    assert_eq!(
        armed.first(),
        Some(&Some(GRACE_ROW_TIMEOUT)),
        "the first block is the grace: {armed:?}"
    );
}

/// The same over a cgroup, whose drain edge the grace watches, which no other Linux row of the call reaches. The
/// drain's wait counts what is left on the real clock, so its blocks are armed a little under the timeout.
///
/// Mutant: the drain edge's wait is armed from the grace alone (every block is armed for the hour).
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_timed_tree_shutdown_arms_its_cgroup_drain_wait_at_the_timeout_not_the_grace(#[fixture(cgroup)] _group: &Group) {
    let (child, held) = crate::test_child::term_ignoring_blocker();
    assert_eq!(child.containment(), crate::Containment::CgroupV2);
    let armed = blocks_of_a_timed_tree_shutdown(child, held);
    assert!(!armed.is_empty(), "the grace watched the tree's drain");
}

/// A root only the kill ends, a timeout far off: the call kills the tree and answers the root's status, as it
/// does without a timeout. The input is released after the sweep (before the reap), as the untimed rows do.
///
/// Mutant: a set deadline is treated as already passed (the sweep's wait for the root does not wait, and the call
/// answers `TimedOut`).
#[skuld::test]
fn a_timed_tree_shutdown_with_time_left_kills_the_tree_and_answers_the_roots_status() {
    let _warns = crate::log_capture::warn_watch();
    let (child, held) = kill_only_blocker();
    let _release = term_fault::release_at(term_fault::HookPoint::BeforeReap, held);

    let status = child
        .graceful_shutdown_tree_timeout(Duration::ZERO, Duration::from_secs(3600))
        .expect("the tree was killed");

    crate::test_child::assert_killed("the root", status);
}

/// The lone twin of [`a_timed_tree_shutdown_with_time_left_kills_the_tree_and_answers_the_roots_status`].
///
/// Mutant: a set deadline is treated as already passed.
#[cfg(unix)]
#[skuld::test]
fn a_timed_lone_shutdown_with_time_left_kills_the_child_and_answers_its_status() {
    let (child, stdin) = crate::test_child::term_ignoring_blocker();
    let _release = term_fault::release_at(term_fault::HookPoint::BeforeReap, stdin);

    let status = child
        .graceful_shutdown_timeout(Duration::ZERO, Duration::from_secs(3600))
        .expect("the child was killed");

    crate::test_child::assert_killed("the SIGTERM-ignoring child", status);
}

/// A tree whose root ends on the group's `SIGTERM` within the grace: the timed call answers the root's status,
/// as `child_graceful_shutdown_tree_graceful_root_sigterm` has the untimed one do.
///
/// Mutant: the sweep after the grace is waited for with a deadline that has passed, and the call answers `TimedOut`.
#[cfg(unix)]
#[skuld::test]
fn a_timed_tree_shutdown_of_a_root_that_ends_on_the_sigterm_answers_its_status() {
    use std::os::unix::process::ExitStatusExt;

    let _warns = crate::log_capture::warn_watch();
    let (child, stdin) = crate::test_child::held_contained_blocker_without_cgroup(crate::Stdio::pipe());
    let _release = term_fault::release_at(term_fault::HookPoint::AfterTerminate, stdin);

    let status = child
        .graceful_shutdown_tree_timeout(Duration::from_secs(30), Duration::from_secs(3600))
        .expect("the tree ended on the SIGTERM");

    assert_eq!(status.signal(), Some(libc::SIGTERM), "{status:?}");
}

/// The lone twin of [`a_timed_tree_shutdown_of_a_root_that_ends_on_the_sigterm_answers_its_status`].
///
/// Mutant: the reap's deadline is treated as already passed.
#[cfg(unix)]
#[skuld::test]
fn a_timed_lone_shutdown_of_a_child_that_ends_on_the_sigterm_answers_its_status() {
    use std::os::unix::process::ExitStatusExt;

    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.args(crate::test_child::BLOCKER_ARGV.iter().copied());
    cmd.stdin(crate::Stdio::pipe()).expect("set stdin pipe");
    let mut child = cmd.spawn().expect("spawn");
    let stdin = child.stdin().expect("piped stdin");
    let _release = term_fault::release_at(term_fault::HookPoint::AfterTerminate, stdin);

    let status = child
        .graceful_shutdown_timeout(Duration::from_secs(30), Duration::from_secs(3600))
        .expect("the child ended on the SIGTERM");

    assert_eq!(status.signal(), Some(libc::SIGTERM), "{status:?}");
}

/// The grace of a tree with no drain edge is one instant: what the root's wait took is not given to a member
/// again. The clock is frozen and moves on at a block: by 4 s of the 10 at the root's, after which the root
/// is seen to have exited, and the member's, armed for no more than the 6 left, ends the member.
///
/// Mutants: a member's wait starts a grace of its own (armed for 10 s); the member is not waited for (one block).
#[cfg(unix)]
#[skuld::test]
fn graceful_shutdown_tree_waits_for_the_root_and_the_members_within_one_grace() {
    use crate::containment::fake::FakeContains;
    use crate::containment::Containment;
    use crate::os_process::fake::Answer;
    use crate::test_child::over_fake::{child_with, killed_root, live_member};
    use crate::wait::block_probe;
    use crate::wait::test_clock::{advance, FrozenClockGuard};

    let grace = Duration::from_secs(10);
    let (member, writer, id) = live_member();
    let root = killed_root([Answer::Running, Answer::Exited, Answer::Exited]);
    let (fake, _) = FakeContains::new(Containment::Session, false);
    let child = child_with(&root, fake.naming([id]));
    let (_clock, _) = FrozenClockGuard::install();
    let mut writer = Some(writer);
    let mut first = true;
    let _blocks = block_probe::on_each_block(move |_| {
        if std::mem::take(&mut first) {
            advance(Duration::from_secs(4));
        } else {
            drop(writer.take());
        }
    });
    block_probe::take();

    let answer = child.graceful_shutdown_tree(grace);

    let armed = block_probe::take();
    // At most what is left: the time a block really took is added to the frozen clock too.
    assert!(
        matches!(armed[..], [Some(root), Some(member), ..] if root == grace && member <= Duration::from_secs(6)),
        "the root's wait and then the member's: {armed:?}, {answer:?}"
    );
    answer.expect("the root and the member exited in the grace");
    _ = member.wait();
}

/// With grace left when the root exited, a member the listing could not name, and a listing that could not be made,
/// are the grace's watch failure: the sweep still runs, and the failure is the call's answer after it.
///
/// Mutants: the failure is dropped (`Ok`); it ends the call before the sweep (no kill).
#[cfg(unix)]
#[skuld::test]
fn graceful_shutdown_tree_reports_what_its_grace_could_not_list_after_the_sweep() {
    use crate::containment::fake::FakeContains;
    use crate::containment::Containment;
    use crate::error::Error;
    use crate::os_process::fake::Answer;
    use crate::test_child::over_fake::{child_with, killed_root};

    let failures: [fn(FakeContains) -> FakeContains; 2] = [
        |fake| fake.unable_to_name("the stated failure"),
        |fake| fake.unable_to_list("the stated failure"),
    ];
    for failing in failures {
        let root = killed_root([Answer::Exited; 2]);
        let (fake, sends) = FakeContains::new(Containment::Session, false);
        let child = child_with(&root, failing(fake));

        let answer = child.graceful_shutdown_tree(Duration::from_secs(3600));

        assert!(
            matches!(&answer, Err(Error::Unassessable { detail, .. }) if detail == "the stated failure"),
            "{answer:?}"
        );
        assert_eq!(sends.lock().unwrap().as_slice(), ["terminate", "kill"]);
    }
}
