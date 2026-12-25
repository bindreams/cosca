//! The sync spawn's teardown of the child it holds after the clone (`tear_down_held`), over a
//! real child with scripted answers (`script_over`). Unprivileged: the leaf's subtree is stated, not
//! read from a cgroup.

use std::io;

use super::held_teardown::{tear_down_held, tear_down_unexecuted, HeldTeardown};
use super::policy::SpawnPolicy;
use super::Diagnosis;
use crate::child::owned::owned_tests::teardown::{
    held_owned_blocker as held_blocker, held_owned_blocker_reporting, slow_warns_during,
};
use crate::child::owned::owned_tests::teardown_lines::{self, Found, Kill};
use crate::child::owned::teardown::{Disposition, Expect, HandleTeardown, TeardownOutcome};
use crate::child::owned::OwnedChild;
use crate::containment::cgroup::{fault, PlacedAtRemoval, Subtree, Swept};
use crate::containment::mechanism::FrontReach;
use crate::elevation::front::Front;
use crate::error::{ChildFate, Error};
use crate::identity::{spawn_kernel, FakeKernel, HostKernel};
use crate::log_capture::warns_since;
use crate::os_process::child::{ExitRecord, Foreign, KillRefusal};
use crate::os_process::fake::{failed_signal, FakeProcess, ReapAnswer};
use crate::test_child::tear_down_held_holding;
use crate::test_own_process::{own_process, test_path};

/// [`held_blocker`] whose box tracks a `sudo` front.
fn held_front(script: impl FnOnce(FakeProcess) -> FakeProcess) -> (OwnedChild, crate::PipeWriter) {
    held_owned_blocker_reporting(crate::child::front_kill_tests::sudo_report(), script)
}

/// A subtree of a leaf with id 7 and a path, killed through, which places a task by its pidfd's
/// cgroup id, and by `/proc` where that ask is refused.
fn killed_subtree() -> Subtree {
    Subtree::new(
        Some(7),
        None,
        Some("/leaf".to_owned()),
        Swept::default(),
        PlacedAtRemoval::default(),
        crate::containment::cgroup::test_support::kill_record(true),
    )
}

/// A child whose kill is refused and whose look then fails is uncollected and still ours: the arm
/// hands it back though its fate is `Unknown`.
///
/// Mutant: only a `Running` fate hands back.
#[skuld::test]
fn a_refused_kill_whose_look_failed_is_handed_back() {
    let (owned, stdin) = held_blocker(|f| {
        f.signals([Err(io::Error::from(io::ErrorKind::PermissionDenied))])
            .reaps([ReapAnswer::Err(io::ErrorKind::Other)])
    });

    let (_, fate, handed_back) =
        tear_down_held_holding(owned, None, FrontReach::none(), &mut Diagnosis::default(), stdin);

    assert_eq!(fate, ChildFate::Unknown);
    handed_back.unreaped();
    handed_back.wait();
}

/// A front whose look fails is uncollected and still ours: handed back, and the error says so.
///
/// Mutants: only a `Running` fate hands back; the note does not say it is handed back.
#[skuld::test]
fn a_front_whose_look_failed_is_handed_back_and_the_error_says_so() {
    let (owned, stdin) = held_front(|f| f.reaps([ReapAnswer::Err(io::ErrorKind::Other)]));

    let (detail, fate, handed_back) =
        tear_down_held_holding(owned, None, FrontReach::none(), &mut Diagnosis::default(), stdin);

    assert_eq!(fate, ChildFate::Unknown);
    handed_back.unreaped();
    let detail = detail.expect("the teardown says what it did with the front");
    assert!(
        detail.contains("the wait failed") && detail.contains("handed back to the caller"),
        "{detail}"
    );
    handed_back.wait();
}

/// A front whose place cannot be read is handed back, and the error says where it is cannot be read.
/// The place is read by `PIDFD_GET_INFO`, then by `/proc` where that did not place it: both fail.
///
/// Mutants: `PlaceUnreadable` is worded as a front that no kill reached;
/// the front reads as not a front, so the teardown kills and waits for it.
#[skuld::test]
fn a_front_whose_place_cannot_be_read_is_handed_back_and_the_error_says_so() {
    let record = ExitRecord::Status(std::process::ExitStatus::default());
    let unreadable_proc = FakeKernel::over(&HostKernel).on_every_pid_read("cgroup", Err(libc::EIO));
    let (owned, stdin) = held_front(|f| {
        f.reaps([ReapAnswer::Running, ReapAnswer::Exited(record)])
            .with_kernel(spawn_kernel(unreadable_proc))
    });
    let pid = owned.pid().expect("the held child has a pid");
    let subtree = killed_subtree();

    let (detail, fate, handed_back) = {
        let _unreadable = fault::fail_pidfd_info();
        tear_down_held_holding(
            owned,
            None,
            FrontReach(Ok(Some(subtree))),
            &mut Diagnosis::default(),
            stdin,
        )
    };

    assert_eq!(
        crate::wait::block_probe::take(),
        [],
        "a front whose place cannot be read is looked at, never waited for"
    );
    assert!(matches!(fate, ChildFate::Running { .. }), "{fate:?}");
    handed_back.unreaped();
    let detail = detail.expect("the teardown says what it did with the front");
    assert!(
        detail.contains("where it is cannot be read") && detail.contains("handed back to the caller"),
        "{detail}"
    );
    // The scripted `Exited` ends the wait; the real blocker, released by it, is reaped here.
    handed_back.wait();
    crate::child::front_kill_tests::reap(pid);
}

/// A front its leaf's kill reached, whose reap then fails, is `Killed`, uncollected and still ours:
/// handed back, and the error says it was killed through its cgroup and that its wait failed, not that it was
/// reaped or that its program may be running.
///
/// Mutants: a wait that failed after the kill reads as `Reaped`, or is not handed back;
/// the error does not say what the leaf's kill did, or says that the program may be running;
/// the front reads as not a front, so the teardown kills and waits for it.
#[skuld::test]
fn a_front_whose_reap_failed_after_the_leaf_kill_is_handed_back_and_the_error_says_so() {
    let (owned, stdin) = held_front(|f| f.reaps([ReapAnswer::Running, ReapAnswer::Err(io::ErrorKind::Other)]));
    let subtree = killed_subtree();

    let (detail, fate, handed_back) = {
        let _placed = fault::force_pidfd_cgroup_id(7);
        tear_down_held_holding(
            owned,
            None,
            FrontReach(Ok(Some(subtree))),
            &mut Diagnosis::default(),
            stdin,
        )
    };

    assert_eq!(
        crate::wait::block_probe::take(),
        [],
        "the failed reap ends the wait at its first look, with no block"
    );
    assert_eq!(fate, ChildFate::Killed);
    handed_back.unreaped();
    let detail = detail.expect("the teardown says what it did with the front");
    assert!(
        detail.contains("was killed through its cgroup: the wait failed")
            && !detail.contains("the elevated program may be running")
            && detail.contains("handed back to the caller"),
        "{detail}"
    );
    handed_back.wait();
}

/// A child that is not a front is killed and reaped: nothing is handed back, the error is the
/// spawn's own, and nothing warns.
///
/// Mutant: the arm hands back whatever the teardown left.
#[skuld::test]
fn a_child_that_is_not_a_front_is_killed_and_reaped_and_nothing_is_handed_back() {
    crate::log_capture::install();
    let (owned, stdin) = held_blocker(|f| f);
    let pid = owned.pid().expect("the held child has a pid");
    let mark = crate::log_capture::mark();

    let (detail, fate, handed_back) =
        tear_down_held_holding(owned, None, FrontReach::none(), &mut Diagnosis::default(), stdin);

    assert_eq!(fate, ChildFate::Reaped);
    assert!(handed_back.is_none(), "a reaped child is not handed back");
    assert_eq!(detail, None, "a child that is not a front has nothing to say of it");
    assert_eq!(warns_since(mark, ""), Vec::<String>::new());
    assert_eq!(
        crate::child::front_kill_tests::reap(pid),
        None,
        "the teardown reaped it"
    );
}

/// A front someone else reaped has ended: nothing is handed back, and the error has nothing to add to its fate.
///
/// Mutants: the error says that the program may be running; the front is handed back.
#[skuld::test]
fn a_front_reaped_elsewhere_has_no_detail_and_no_hand_back() {
    let (owned, stdin) = held_front(|f| f.reaps([ReapAnswer::Foreign(Foreign::Gone)]));

    let (detail, fate, handed_back) =
        tear_down_held_holding(owned, None, FrontReach::none(), &mut Diagnosis::default(), stdin);

    assert_eq!(fate, ChildFate::Gone);
    assert!(handed_back.is_none());
    assert_eq!(detail, None);
}

/// What the look at a front found that its fate does not say is in the error: launchd holds its zombie, or the
/// look itself failed.
///
/// Mutant: the `detail` does not say what the look found.
#[skuld::test]
fn a_fronts_error_has_what_its_look_found() {
    for (look, found, uncollected) in [
        (
            ReapAnswer::Foreign(Foreign::Orphaned),
            "launchd holds its zombie",
            false,
        ),
        (ReapAnswer::Err(io::ErrorKind::Other), "the wait failed", true),
    ] {
        let (owned, stdin) = held_front(|f| f.reaps([look]));

        let (detail, _, handed_back) =
            tear_down_held_holding(owned, None, FrontReach::none(), &mut Diagnosis::default(), stdin);

        assert_eq!(!handed_back.is_none(), uncollected, "{found}");
        let detail = detail.expect("the teardown says what it did with the front");
        assert!(detail.contains(found), "{found}: {detail}");
        if uncollected {
            handed_back.wait();
        }
    }
}

/// A front with no leaf subtree to say its kill reached it is left running, so it is handed back, and
/// the error says so: it names the front once, and says once why it was sent no kill.
///
/// Mutants: the error says the front is left unreaped; it says the front's description, or the reason, twice;
/// the front reads as not a front, so the teardown kills and waits for it.
#[skuld::test]
fn a_running_front_with_no_subtree_is_handed_back_and_the_error_says_so() {
    let record = ExitRecord::Status(std::process::ExitStatus::default());
    let (owned, stdin) = held_front(|f| f.reaps([ReapAnswer::Running, ReapAnswer::Exited(record)]));
    let pid = owned.pid().expect("the held child has a pid");

    let (detail, fate, handed_back) =
        tear_down_held_holding(owned, None, FrontReach::none(), &mut Diagnosis::default(), stdin);

    assert_eq!(
        crate::wait::block_probe::take(),
        [],
        "a front with no subtree is looked at, never waited for"
    );
    assert!(matches!(fate, ChildFate::Running { .. }), "{fate:?}");
    handed_back.unreaped();
    let detail = detail.expect("the teardown says what it did with the front");
    assert!(
        detail.starts_with(&format!("elevation front pid {pid} is running and unreaped: "))
            && detail.ends_with("; the elevated program may be running; handed back to the caller in the error"),
        "{detail}"
    );
    for once in [&format!("pid {pid}"), "orphan", "it was sent no kill"] {
        assert_eq!(detail.matches(once).count(), 1, "{once:?}: {detail}");
    }
    // The scripted `Exited` ends the wait; the real blocker, released by it, is reaped here.
    handed_back.wait();
    crate::child::front_kill_tests::reap(pid);
}

/// A front whose leaf's subtree could not be read is handed back: the error's `cleanup` has the failed read, and
/// its `detail` that it is not known whether the leaf's kill ended the front.
///
/// Mutants: the failed read is taken for a front in no leaf, and is only logged; the error says that the front was
/// sent nothing.
#[skuld::test]
fn a_front_whose_subtree_cannot_be_read_has_the_failed_read_in_the_cleanup() {
    let (owned, stdin) = held_front(|f| f.reaps([ReapAnswer::Running, ReapAnswer::Running]));
    let _blocker = ReapsBlocker::new(&owned, stdin);
    let how = HeldTeardown {
        id: None,
        reach: FrontReach(Err(Error::Io(io::Error::other("unread subtree 3d70")))),
        disposition: Disposition::HandBack,
        policy: SpawnPolicy::LET_GO,
    };

    let torn = tear_down_held(owned, how, &mut Diagnosis::default());

    let failures = torn.cleanup.expect("the failed read");
    let failures: Vec<_> = failures.iter().map(|e| crate::error::said(&**e)).collect();
    let [failure] = failures.as_slice() else {
        panic!("{failures:?}");
    };
    assert!(failure.contains("unread subtree 3d70"), "{failure}");
    let detail = torn.detail.expect("the teardown says what it did with the front");
    assert!(
        detail.contains("its leaf's subtree cannot be read, so it is not known whether it was still in its cgroup")
            && !detail.contains("sent nothing")
            && !detail.contains("unread subtree 3d70"),
        "{detail}"
    );
    assert!(torn.unreaped.is_some(), "a front that runs is handed back");
}

/// The check that failed the spawn leads the error's `detail`, for a child killed and for a front looked
/// at, and nothing is warned of.
///
/// Mutants: the `detail` is the teardown's text alone, and the diagnosis is logged apart; the teardown
/// warns too.
#[skuld::test]
fn the_diagnosis_leads_the_detail_of_the_teardown() {
    crate::log_capture::install();
    for front in [None, Some(Front::Sudo)] {
        let script = |f: FakeProcess| {
            f.signals([failed_signal(libc::EPERM)])
                .reaps([ReapAnswer::Err(io::ErrorKind::Other)])
        };
        let (owned, stdin) = if front.is_some() {
            held_front(script)
        } else {
            held_blocker(script)
        };
        let mut why = Diagnosis::default();
        why.add("diagnosis 7c2e");
        let mark = crate::log_capture::mark();

        let (detail, _, handed_back) = tear_down_held_holding(owned, None, FrontReach::none(), &mut why, stdin);
        drop(why);

        assert_eq!(warns_since(mark, ""), Vec::<String>::new(), "{front:?}");
        let detail = detail.expect("the diagnosis is owed to the error");
        assert!(detail.starts_with("diagnosis 7c2e; "), "{front:?}: {detail}");
        handed_back.wait();
    }
}

/// A front that is already a zombie when the teardown looks, because it exited on its own, is reaped
/// by the look: the error has nothing to add to its fate and nothing is handed back. The test waits for the
/// front's exit through its handle, so the zombie is there before the look.
///
/// Mutant: a zombie front is left unreaped.
#[skuld::test]
fn a_front_that_has_exited_is_reaped_without_waiting() {
    let (owned, stdin) = held_front(|f| f);
    let mut blocker = ReapsBlocker::new(&owned, stdin);
    blocker.close_stdin();
    assert!(owned.exited_by(None).expect("watch the front"), "the front exited");

    let (detail, fate, handed_back) =
        tear_down_held_holding(owned, None, FrontReach::none(), &mut Diagnosis::default(), ());

    assert_eq!(fate, ChildFate::Reaped);
    assert!(handed_back.is_none());
    assert_eq!(detail, None);
    assert_eq!(blocker.finish(), None, "the teardown reaped the front");
}

/// `tear_down_held` for a caller that leaves what it could not end, with what the teardown is told
/// of the rest as `HeldTeardown` says, over `owned`.
fn tear_down_leaving(owned: OwnedChild, why: &mut Diagnosis) -> (Option<String>, ChildFate, Option<crate::Unreaped>) {
    let how = HeldTeardown {
        id: None,
        reach: FrontReach::none(),
        disposition: Disposition::Leave,
        policy: SpawnPolicy::SYNC,
    };
    let torn = tear_down_held(owned, how, why);
    (torn.detail, torn.fate, torn.unreaped)
}

/// A child whose kill is refused, under a caller that leaves it, is left running, the error's `detail` says
/// so with its pid, which no identity in the fate has, and nothing is handed back or warned of. The child
/// is the caller's to reap, and the test does.
///
/// Mutants: the arm hands back what a `Leave` caller leaves; the `detail` says it is handed back, or omits
/// the pid; the child is reported reaped; the teardown warns too.
#[skuld::test]
fn a_refused_kill_under_leave_is_left_running_and_said_and_nothing_is_handed_back() {
    crate::log_capture::install();
    let (owned, stdin) = held_blocker(|f| {
        f.signals([Err(io::Error::from(io::ErrorKind::PermissionDenied))])
            .reaps([ReapAnswer::Running])
    });
    let pid = owned.pid().expect("the held child has a pid");
    let blocker = ReapsBlocker::new(&owned, stdin);
    let mark = crate::log_capture::mark();

    let (detail, fate, unreaped) = tear_down_leaving(owned, &mut Diagnosis::default());

    assert_eq!(fate, ChildFate::Running { id: None });
    assert!(unreaped.is_none(), "a caller that leaves it is handed nothing back");
    assert_eq!(warns_since(mark, ""), Vec::<String>::new());
    let detail = detail.expect("nothing else names the child");
    assert!(
        detail.starts_with(&format!("child {pid} could not be terminated"))
            && detail.contains("leaving it running")
            && !detail.contains("handed back"),
        "{detail}"
    );
    blocker.finish().expect("the left child is still unreaped");
}

/// A front still running, under a caller that leaves it, is noted as left unreaped, and nothing is
/// handed back.
///
/// Mutants: the note says it is handed back; the front is handed back;
/// the front reads as not a front, so the teardown kills and waits for it.
#[skuld::test]
fn a_running_front_under_leave_is_noted_as_left_unreaped_and_nothing_is_handed_back() {
    crate::log_capture::install();
    let record = ExitRecord::Status(std::process::ExitStatus::default());
    let (owned, stdin) = held_front(|f| f.reaps([ReapAnswer::Running, ReapAnswer::Exited(record)]));
    let blocker = ReapsBlocker::new(&owned, stdin);
    let mark = crate::log_capture::mark();

    let (detail, fate, unreaped) = tear_down_leaving(owned, &mut Diagnosis::default());

    assert_eq!(
        crate::wait::block_probe::take(),
        [],
        "a front under a caller that leaves it is looked at, never waited for"
    );
    assert_eq!(fate, ChildFate::Running { id: None });
    assert!(unreaped.is_none());
    let detail = detail.expect("the teardown says what it did with the front");
    assert!(
        detail.contains("is left running and unreaped: ")
            && detail.ends_with("; the elevated program may be running")
            && !detail.contains("handed back"),
        "{detail}"
    );
    assert_eq!(warns_since(mark, ""), Vec::<String>::new());
    blocker.finish().expect("the left front is still unreaped");
}

/// A front whose pid is not known (tokio's spawn failed before it returned one) is named so, in the
/// error, and nothing is warned of. The front is a fake with no real child and no pid, whose one look finds it
/// running.
///
/// Mutants: the front is named `pid 0`; a running front with no reach is waited for.
#[skuld::test]
fn a_front_with_no_pid_is_named_as_such() {
    crate::log_capture::install();
    let pidless = OwnedChild::new(
        Box::new(
            FakeProcess::new([])
                .reaps([ReapAnswer::Running])
                .with_kill_refusal(KillRefusal::Any)
                .with_wait_may_fail(true),
        ),
        crate::child::front_kill_tests::sudo_report(),
    );
    let mark = crate::log_capture::mark();

    let (detail, _, unreaped) = tear_down_leaving(pidless, &mut Diagnosis::default());

    assert!(unreaped.is_none());
    let detail = detail.expect("the teardown says what it did with the front");
    assert!(
        detail.starts_with(&format!("{} is left", crate::elevation::front::front_named(None))),
        "{detail}"
    );
    assert_eq!(warns_since(mark, ""), Vec::<String>::new());
}

/// The teardown of the table's row `kill` and `found` over a pidfd, as a caller that leaves the child,
/// and the clause its row says.
fn teardown_of(kill: teardown_lines::Kill, found: teardown_lines::Found) -> (HandleTeardown, String) {
    let row = teardown_lines::rows()
        .into_iter()
        .find(|row| row.kill == kill && row.found == found)
        .expect("the table has the row");
    let expect = Expect {
        refusal: KillRefusal::Any,
        wait_may_fail: true,
    };
    let torn = HandleTeardown::new(teardown_lines::outcome(&row, Disposition::Leave), expect);
    (torn, row.leave)
}

/// The teardown whose kill was delivered and whose wait then failed: uncollected, and `Killed`, over a
/// handle whose wait may fail or not, as `wait_may_fail` says.
fn after_a_failed_wait(wait_may_fail: bool) -> HandleTeardown {
    let (mut torn, _) = teardown_of(Kill::Delivered, Found::WaitFailed);
    torn.expect.wait_may_fail = wait_may_fail;
    torn
}

/// A failed wait on a handle whose wait may not fail is a breach of the contract, asserted by
/// `assert_contract`, whoever the caller is.
///
/// Mutant: `assert_contract` asserts nothing.
#[cfg(debug_assertions)]
#[skuld::test]
#[should_panic(expected = "a wait on a child's own handle failed")]
fn a_failed_wait_on_a_handle_whose_wait_may_not_fail_breaks_the_contract() {
    crate::log_capture::install();
    after_a_failed_wait(false).say_as_failed_spawn(&mut Diagnosis::default());
}

/// The same teardown over a handle whose wait may fail is no breach.
///
/// Mutant: the assertion ignores what the handle says.
#[skuld::test]
fn a_failed_wait_on_a_handle_whose_wait_may_fail_is_not_a_breach() {
    crate::log_capture::install();
    let mark = crate::log_capture::mark();
    after_a_failed_wait(true).say_as_failed_spawn(&mut Diagnosis::default());
    assert_eq!(warns_since(mark, "").len(), 1);
}

/// The kernel refuses the wait on a child that never ran (`poll` answers `EINVAL` at a descriptor limit
/// of 0): the teardown leaves the killed child, says the wait's error in its one warn, and takes it for
/// no broken contract.
///
/// Mutants: a pidfd says its wait may not fail; the assertion ignores what the handle says.
#[skuld::test]
fn a_refused_wait_on_an_unexecuted_childs_pidfd_is_warned_of_and_breaks_no_contract() {
    use rustix::process::{getrlimit, setrlimit, Resource, Rlimit};

    // Its own process: the limit is process-wide.
    let Some(_done) = own_process(
        test_path!(a_refused_wait_on_an_unexecuted_childs_pidfd_is_warned_of_and_breaks_no_contract),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    crate::log_capture::install();
    let (owned, stdin) = held_blocker(|f| f);
    let blocker = ReapsBlocker::new(&owned, stdin);
    let mark = crate::log_capture::mark();
    let saved = getrlimit(Resource::Nofile);
    let none = Rlimit {
        current: Some(0),
        ..saved
    };
    setrlimit(Resource::Nofile, none).expect("lower the limit");

    let torn = tear_down_unexecuted(owned, None, SpawnPolicy::SYNC, &mut Diagnosis::default());

    setrlimit(Resource::Nofile, saved).expect("restore the limit");
    let warns = warns_since(mark, "");
    blocker.finish();
    assert_eq!(torn.fate, ChildFate::Killed, "the kill was sent, and the wait failed");
    assert_eq!(warns.len(), 1, "{warns:?}");
    let refused = io::Error::from_raw_os_error(libc::EINVAL).to_string();
    assert!(
        warns[0].contains("the wait failed") && warns[0].contains(&refused),
        "the warn says the wait's error: {warns:?}"
    );
}

/// The kernel, a seccomp filter or a security module refuses the kill of a child that never ran the
/// program, with an errno of its choice: the child is left, the spawn's one warn says the errno and that
/// the child is left running, and no contract is broken.
///
/// Mutants: a refused kill of such a child is asserted against (the `EPERM` row); a pidfd says its kill is
/// refused for permission alone (the `ENOSYS` row).
#[skuld::test]
fn a_refused_kill_of_a_child_that_never_ran_is_warned_of_and_breaks_no_contract() {
    crate::log_capture::install();
    for errno in [libc::EPERM, libc::ENOSYS] {
        let refused = io::Error::from_raw_os_error(errno).to_string();
        let (owned, stdin) = held_blocker(|f| f.signals([failed_signal(errno)]));
        let blocker = ReapsBlocker::new(&owned, stdin);
        let mark = crate::log_capture::mark();

        let torn = tear_down_unexecuted(owned, None, SpawnPolicy::SYNC, &mut Diagnosis::default());

        assert_eq!(torn.fate, ChildFate::Running { id: None }, "{refused}");
        assert!(torn.unreaped.is_none(), "{refused}: nothing is handed back");
        let warns = warns_since(mark, "");
        assert_eq!(warns.len(), 1, "{refused}: {warns:?}");
        assert!(
            warns[0].contains(&refused) && warns[0].contains(teardown_lines::LEAVING_RUNNING),
            "{refused}: {warns:?}"
        );
        blocker.finish().expect("the left child is still unreaped");
    }
}

/// The test's cleanup of a blocker that a teardown may leave running: it exits on its stdin's
/// close, and is the test's to reap. A test that asserts the reap calls [`ReapsBlocker::finish`];
/// otherwise the drop reaps. On unwind the drop closes stdin and neither blocks nor asserts.
struct ReapsBlocker {
    stdin: Option<crate::PipeWriter>,
    pid: Option<u32>,
}

impl ReapsBlocker {
    fn new(owned: &OwnedChild, stdin: crate::PipeWriter) -> ReapsBlocker {
        ReapsBlocker {
            stdin: Some(stdin),
            pid: Some(owned.pid().expect("the held child has a pid")),
        }
    }

    /// Lets the blocker exit, before the test is done with it.
    fn close_stdin(&mut self) {
        drop(self.stdin.take());
    }

    /// Closes stdin and reaps: how the blocker ended, or `None` if something reaped it already.
    fn finish(mut self) -> Option<std::process::ExitStatus> {
        self.close_stdin();
        crate::child::front_kill_tests::reap(self.pid.take().expect("the blocker is not yet reaped"))
    }
}

impl Drop for ReapsBlocker {
    fn drop(&mut self) {
        self.close_stdin();
        if let Some(pid) = self.pid.take() {
            if !std::thread::panicking() {
                crate::child::front_kill_tests::reap(pid);
            }
        }
    }
}

/// A teardown that collected the child, said with a diagnosis still owed, is the event's one warn:
/// the diagnosis leads it, and the clause that stands alone at `debug` says what became of the child
/// in it, under the failed spawn's name.
///
/// Mutant: the clause is logged apart at `debug` and the diagnosis warns unlabelled when dropped.
#[skuld::test]
fn a_clean_teardown_with_a_diagnosis_owed_is_one_labelled_warn() {
    crate::log_capture::install();
    let (torn, clause) = teardown_of(Kill::Delivered, Found::Exited);
    let mut why = Diagnosis::default();
    why.add("the identity check failed");
    let mark = crate::log_capture::mark();

    torn.say_as_failed_spawn(&mut why);
    drop(why);

    assert_eq!(
        warns_since(mark, ""),
        [format!(
            "teardown after a failed spawn: the identity check failed; {clause}"
        )]
    );
}

/// A teardown with no clause (it found the child collected) and a diagnosis owed says the diagnosis
/// alone as the event's one warn, under the failed spawn's name; with nothing owed it says nothing.
///
/// Mutant: `failed_spawn_line` returns no line for an outcome with no clause.
#[skuld::test]
fn a_teardown_with_no_clause_says_an_owed_diagnosis_alone_and_nothing_otherwise() {
    let mut why = Diagnosis::default();
    why.add("the attach's cleanup failed: a refused kill");
    let (line, remains) = TeardownOutcome::collected(ChildFate::Reaped).failed_spawn_line(&mut why);
    assert_eq!(
        line.as_deref(),
        Some("teardown after a failed spawn: the attach's cleanup failed: a refused kill")
    );
    assert!(!remains.uncollected);
    assert!(!why.is_owed(), "what the line said is no longer owed");

    let (line, _) = TeardownOutcome::collected(ChildFate::Reaped).failed_spawn_line(&mut Diagnosis::default());
    assert_eq!(line, None);
}

/// The teardown of a child kept without an identity, whose spawn's error is the carried check, does not say that
/// check: not with no clause, not with a clause that stands at `debug`, and not in the warn of a refused kill. The
/// check is logged once, at `debug`, by the drop.
///
/// Mutants: `take_owed` takes the carried check too; a carried check makes a clean teardown's clause a warn; the
/// warn of a refused kill leads with it.
#[skuld::test]
fn a_teardown_leaves_a_kept_check_at_debug() {
    crate::log_capture::install();
    let rows = [
        ("no clause", TeardownOutcome::collected(ChildFate::Reaped), false),
        ("clean", teardown_of(Kill::Delivered, Found::Exited).0.outcome, false),
        ("refused", teardown_of(Kill::Refused, Found::Running).0.outcome, true),
    ];
    for (row, torn, warns) in rows {
        let mark = crate::log_capture::mark();
        let mut why = Diagnosis::of_failed_check("check 4e2a, kept".to_owned(), io::Error::other("forced"));
        let _ = super::kept_without_identity(1, Default::default(), &mut why);

        let (line, _) = torn.failed_spawn_line(&mut why);
        drop(why);

        assert_eq!(line.is_some(), warns, "{row}: {line:?}");
        assert!(!line.unwrap_or_default().contains("check 4e2a"), "{row}");
        assert_eq!(
            crate::log_capture::levels_since(mark, "check 4e2a, kept"),
            [log::Level::Debug],
            "{row}: the carried check is logged once, at debug"
        );
    }
}

// The spawn's policy -----

/// `tear_down_held` over a front, handing back one it cannot end, under `policy`.
fn tear_down_front_under(
    owned: OwnedChild,
    reach: FrontReach,
    policy: SpawnPolicy,
) -> (Option<String>, ChildFate, Option<crate::Unreaped>) {
    let how = HeldTeardown {
        id: None,
        reach,
        disposition: Disposition::HandBack,
        policy,
    };
    let torn = tear_down_held(owned, how, &mut Diagnosis::default());
    (torn.detail, torn.fate, torn.unreaped)
}

/// The wait for a front its leaf's kill reached warns past the threshold the spawn's policy gave
/// the teardown, once. The look, the wait's first bounded try, its second, and the block it ends
/// in, are the four answers; the last is scripted, and the real blocker is reaped by the test.
///
/// Mutants: `tear_down_held` hands the front's look no threshold; the front reads as not a front, so
/// the teardown kills it.
#[skuld::test]
fn the_wait_for_a_front_its_leafs_kill_reached_warns_past_its_policys_threshold() {
    let record = ExitRecord::Status(std::process::ExitStatus::default());
    let mut fake = None;
    let (owned, stdin) = held_front(|f| {
        fake = Some(f.clone());
        f.reaps([
            ReapAnswer::Running,
            ReapAnswer::Running,
            ReapAnswer::Running,
            ReapAnswer::Exited(record),
        ])
    });
    let _blocker = ReapsBlocker::new(&owned, stdin);
    let subtree = killed_subtree();
    let mut handed_back = None;

    let warns = slow_warns_during(|| {
        let _placed = fault::force_pidfd_cgroup_id(7);
        handed_back = Some(tear_down_front_under(owned, FrontReach(Ok(Some(subtree))), SpawnPolicy::WARNS_AT_ONCE).2);
    });

    assert!(
        handed_back.expect("the teardown ran").is_none(),
        "a reaped front is not handed back"
    );
    assert_eq!(warns, 1);
    assert_eq!(
        fake.expect("the script ran").signal_calls(),
        [],
        "a front is looked at and waited for, and sent nothing"
    );
}

/// The `Unreaped` a failed spawn hands back for a front does what the spawn's policy says when
/// dropped: under `LetGo` it looks once and gives the front up, and does not wait for it. The look
/// after the teardown's own is the scripted `Reaped`, which a `Wait` drop's wait finds as well.
///
/// Mutants: `tear_down_held` hands the front's `Unreaped` the sync drop kind;
/// the front reads as not a front, so the teardown kills and waits for it.
#[skuld::test]
fn the_unreaped_a_failed_spawn_hands_back_for_a_front_does_what_its_policy_says_on_drop() {
    crate::log_capture::install();
    let record = ExitRecord::Status(std::process::ExitStatus::default());
    let (owned, stdin) = held_front(|f| f.reaps([ReapAnswer::Running, ReapAnswer::Exited(record)]));
    let _blocker = ReapsBlocker::new(&owned, stdin);
    let (_, _, handed_back) = tear_down_front_under(owned, FrontReach::none(), SpawnPolicy::LET_GO);
    assert_eq!(
        crate::wait::block_probe::take(),
        [],
        "the teardown looks at the front once and does not wait for it"
    );
    let handed_back = handed_back.expect("a front left running is handed back");
    let mark = crate::log_capture::mark();

    drop(handed_back);

    let warns = warns_since(mark, "");
    assert_eq!(warns.len(), 1, "{warns:?}");
    assert!(
        warns[0].contains("dropped without wait or leak") && !warns[0].contains("waited for it"),
        "{warns:?}"
    );
}
