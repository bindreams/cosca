//! Unit tests for the public `Job` wrapper: delegation to `JobHandle`, not the suspend/resume
//! contract (that needs a genuine `CREATE_SUSPENDED` process and lives in the integration suite,
//! `tests/windows_job_object.rs`). These use a plain, already-running `cmd /C more` — mirroring
//! `windows_tests.rs`'s `wait_drained_raw_tracks_a_real_member_through_exit`.

use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle};

use super::Job;
use crate::containment::windows::{fault, JobHandle};
use crate::containment::{Mechanism, Tree};
use crate::error::Error;
use crate::test_child::spawn_more_blocker;

/// A `Job` over `handle`, which [`Job::assign`] did not make.
fn job_over(handle: JobHandle) -> Job {
    Job(Tree::contained(Mechanism::Job(handle)))
}

/// The Job Object of `job`.
fn handle_of(job: &Job) -> &JobHandle {
    job.0.job_for_test().expect("a Job is contained by its Job Object")
}

#[skuld::test]
fn assign_then_kill_tree_terminates_the_process() {
    let mut child = spawn_more_blocker();
    let raw = child.as_raw_handle();
    // SAFETY: `child` outlives this borrow.
    let job = Job::assign(unsafe { BorrowedHandle::borrow_raw(raw) }).expect("assign to job");

    job.kill_tree().expect("kill_tree");

    let status = child.wait().expect("wait for the killed child");
    assert!(
        !status.success(),
        "a job-killed process must not report success: {status:?}"
    );
}

/// `kill_tree` returns once the member it terminated has exited: its identity reads `Dead` the moment
/// the call returns, before any wait of the test's own.
#[skuld::test]
fn kill_tree_returns_with_the_member_exited() {
    let child = spawn_more_blocker();
    let id = crate::identity::ProcessId::of(child.id())
        .found()
        .expect("the member's identity");
    let raw = child.as_raw_handle();
    // SAFETY: `child` outlives this borrow.
    let job = Job::assign(unsafe { BorrowedHandle::borrow_raw(raw) }).expect("assign to job");

    job.kill_tree().expect("kill_tree");

    assert_eq!(
        id.is_alive(),
        crate::identity::Liveness::Dead,
        "the member has exited when kill_tree returns"
    );
}

/// The wait over a job's listed members blocks on a member that is running, and ends once it has exited
/// and the job has drained. The kill is stated, not made: a real kill ends the member before the wait
/// looks at it, so only a member the kill left running shows that the wait blocks.
#[skuld::test]
fn the_wait_over_a_jobs_listed_members_blocks_on_a_running_member() {
    use std::cell::Cell;
    use std::rc::Rc;

    use crate::containment::dispatch::TreeKillOutcome;
    use crate::containment::drain_edge::DrainEdge;
    use crate::containment::TreeKill;

    let mut child = spawn_more_blocker();
    let id = crate::identity::ProcessId::of(child.id())
        .found()
        .expect("the member's identity");
    let raw = child.as_raw_handle();
    // SAFETY: `child` outlives this borrow.
    let job = Job::assign(unsafe { BorrowedHandle::borrow_raw(raw) }).expect("assign to job");
    let (members, unobserved) = handle_of(&job).list_members(None);
    assert!(members.contains(&id), "the member is listed: {members:?}");
    let stdin = Cell::new(child.stdin.take());
    let blocked = Rc::new(Cell::new(false));
    let _blocking = crate::wait::block_probe::on_blocking({
        let blocked = blocked.clone();
        move || {
            blocked.set(true);
            drop(stdin.take());
        }
    });

    let (_, wait) = TreeKill::listed(
        TreeKillOutcome::Ran(Ok(())),
        members,
        unobserved,
        DrainEdge::Job(handle_of(&job)),
        &crate::identity::HostKernel,
    )
    .split();
    wait.wait(None).expect("the member exited and the job drained");

    assert!(blocked.get(), "the wait did not block on a member that was running");
}

/// `send_kill_tree` terminates the member and returns without waiting for it: nothing blocks in the
/// call, and `wait_tree` after it finds the member's exit.
///
/// Mutant: `send_kill_tree` waits for the members.
#[skuld::test]
fn send_kill_tree_terminates_the_member_and_waits_for_nothing() {
    use std::cell::Cell;
    use std::rc::Rc;

    let mut child = spawn_more_blocker();
    let raw = child.as_raw_handle();
    // SAFETY: `child` outlives this borrow.
    let job = Job::assign(unsafe { BorrowedHandle::borrow_raw(raw) }).expect("assign to job");

    let blocked = Rc::new(Cell::new(false));
    let blocking = crate::wait::block_probe::on_blocking({
        let blocked = blocked.clone();
        move || blocked.set(true)
    });
    job.send_kill_tree().expect("send_kill_tree");
    drop(blocking);

    assert!(!blocked.get(), "send_kill_tree blocked on a member");
    let verdict = job.wait_tree().expect("wait_tree after send_kill_tree");
    assert_eq!(verdict, crate::containment::TreeDrain::AllMembersExited);
    let status = child.wait().expect("reap the killed member");
    assert!(!status.success(), "the member was killed: {status:?}");
}

#[skuld::test]
fn disarm_clears_kill_on_job_close() {
    let child = spawn_more_blocker();
    let raw = child.as_raw_handle();
    // SAFETY: `child` outlives this borrow.
    let job = Job::assign(unsafe { BorrowedHandle::borrow_raw(raw) }).expect("assign to job");

    job.disarm().expect("disarm");

    assert_eq!(
        crate::test_frozen::limit_flags(handle_of(&job)).0,
        0,
        "disarm() must clear every limit flag, including KILL_ON_JOB_CLOSE"
    );
}

#[skuld::test]
fn wait_tree_reports_members_remain_then_all_exited() {
    let mut child = spawn_more_blocker();
    let raw = child.as_raw_handle();
    // SAFETY: `child` outlives this borrow.
    let job = Job::assign(unsafe { BorrowedHandle::borrow_raw(raw) }).expect("assign to job");

    // An already-elapsed deadline reads as `Duration::ZERO` without blocking (see
    // `crate::wait::remaining`) — a live member reports `MembersRemain` instantly.
    let past = std::time::Instant::now() - std::time::Duration::from_secs(1);
    // `wait_tree_deadline` is private to `job`, but `job_tests` is its child module, so it's
    // reachable directly — no need for a test-only public wrapper.
    let verdict = job
        .wait_tree_deadline(Some(past))
        .expect("wait_tree (elapsed deadline)");
    assert_eq!(verdict, crate::containment::TreeDrain::MembersRemain);

    // Let the child exit on its own terms (EOF on stdin) — a real synchronization point.
    drop(child.stdin.take());
    child.wait().expect("wait for cmd /C more to exit");

    let verdict = job.wait_tree().expect("wait_tree (no deadline, already drained)");
    assert_eq!(verdict, crate::containment::TreeDrain::AllMembersExited);
}

/// `wait_tree` after `kill_tree` reports the drain once the killed member has exited.
#[skuld::test]
fn wait_tree_after_kill_tree_reports_the_drain() {
    let mut child = spawn_more_blocker();
    let raw = child.as_raw_handle();
    // SAFETY: `child` outlives this borrow.
    let job = Job::assign(unsafe { BorrowedHandle::borrow_raw(raw) }).expect("assign to job");

    job.kill_tree().expect("kill_tree");
    let verdict = job.wait_tree().expect("wait_tree after kill_tree");

    assert_eq!(verdict, crate::containment::TreeDrain::AllMembersExited);
    let status = child.wait().expect("reap the killed member");
    assert!(!status.success(), "the member was killed: {status:?}");
}

#[skuld::test]
fn assign_to_an_invalid_handle_is_an_error() {
    // A real, valid, open handle — just not a process handle. `BorrowedHandle::borrow_raw`
    // requires a genuinely live handle (never null / INVALID_HANDLE_VALUE), which a plain
    // file satisfies; `AssignProcessToJobObject` still rejects it deterministically, since the
    // kernel object behind it isn't a process.
    let file = std::fs::File::open(std::env::current_exe().expect("current_exe")).expect("open self as a plain file");
    assert!(
        Job::assign(file.as_handle()).is_err(),
        "assigning a non-process handle must fail, not succeed"
    );
}

/// `Job` is shared across threads by callers. Pinning the bound here means a future change that
/// makes `Job` thread-hostile fails at compile time rather than silently narrowing what callers
/// may do — the same assertion `Process` carries.
#[skuld::test]
fn job_is_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Job>();
}

/// `disarm` after `kill_tree` really clears `KILL_ON_JOB_CLOSE`.
#[skuld::test]
fn disarm_after_kill_tree_clears_kill_on_job_close() {
    let child = spawn_more_blocker();
    let raw = child.as_raw_handle();
    // SAFETY: `child` outlives the borrow.
    let job = Job::assign(unsafe { BorrowedHandle::borrow_raw(raw) }).expect("assign to job");

    job.kill_tree().expect("kill_tree");
    job.disarm().expect("disarm after kill_tree");

    assert_eq!(crate::test_frozen::limit_flags(handle_of(&job)).0, 0);
}

/// A `disarm` the OS refuses is the caller's error: the public `Job::disarm` returns it as
/// `Error::Io`, with the Win32 code.
///
/// Mutant: `Job::disarm` drops the error.
#[skuld::test]
fn a_refused_disarm_is_returned_as_an_io_error() {
    let job = job_over(JobHandle::create_without_set_access_for_test(&[]));

    let err = job
        .disarm()
        .expect_err("the OS refuses SetInformationJobObject on this handle");

    let crate::error::Error::Io(io) = err else {
        panic!("expected Io, got {err:?}");
    };
    assert_eq!(
        io.raw_os_error(),
        Some(windows::Win32::Foundation::ERROR_ACCESS_DENIED.0 as i32),
        "{io:?}"
    );
}

/// A zero timeout on a live tree reports `MembersRemain` rather than blocking or guessing.
#[skuld::test]
fn wait_tree_timeout_zero_reports_members_remain() {
    let child = spawn_more_blocker();
    let raw = child.as_raw_handle();
    // SAFETY: `child` outlives the borrow.
    let job = Job::assign(unsafe { BorrowedHandle::borrow_raw(raw) }).expect("assign to job");

    let drain = job
        .wait_tree_timeout(std::time::Duration::ZERO)
        .expect("a zero-timeout drain query must succeed");
    assert_eq!(
        drain,
        crate::containment::TreeDrain::MembersRemain,
        "a live member must be reported as remaining"
    );

    job.kill_tree().expect("kill_tree");
}

/// A job's listing for a send that reaches each member by itself names the root's child, and leaves the
/// root out whether or not its identity can be read: the send asks the root by the handle that holds it.
/// Here the root's identity read is forced to fail.
///
/// Mutants: the listing names no member; it skips every listed pid; it names the root; it lists the root's
/// failed identity read as a member it could not name.
#[skuld::test]
fn a_jobs_member_ids_name_the_roots_child_and_leave_out_the_root() {
    use windows::Win32::Foundation::ERROR_ACCESS_DENIED;

    use crate::containment::windows::fault::{force_next_for_thread, Step};
    use crate::test_child::ctrl_break::{kill_release_reap, spawn_member, Handler};

    let (child, sock, grand) = spawn_member(
        Handler::Ignore,
        Some(Handler::Ignore),
        crate::ContainMode::Strongest,
        |cmd| _ = cmd.no_window(),
    );
    assert_eq!(child.containment(), crate::Containment::JobObject);
    let grand = grand.expect("a grandchild was asked for");
    let root = child.id().expect("the root's identity").pid();
    let failed = force_next_for_thread(Step::Identity, ERROR_ACCESS_DENIED.0, root);

    let members = child.tree.member_ids(root).expect("the job lists its members");

    // The failure is the listing's alone: the kill below reads the root's identity when the drain's snapshot
    // still names it, and must not fail there (#1113).
    drop(failed);

    assert!(
        members.named.contains(&grand.id),
        "the root's child is not named: {members:?}"
    );
    assert!(
        members.named.iter().all(|id| id.pid() != root),
        "the root is named: {members:?}"
    );
    let root_named = format!("pid {root} ");
    assert!(
        members
            .unnamed
            .iter()
            .all(|gap| !crate::error::said(gap).contains(&root_named)),
        "the root is a member that could not be named: {members:?}"
    );
    drop(grand);
    kill_release_reap(&child, sock, true);
}

/// A job whose members cannot be listed answers the listing's error: it names no member, and an empty list
/// would read as a tree with nothing to ask. Its text says what a listing did, not what a kill did.
///
/// Mutants: the failed listing is an empty list of members; the text is the kill's ("before the kill, so
/// their exit cannot be observed").
#[skuld::test]
fn a_jobs_member_ids_are_an_error_when_the_job_cannot_be_listed() {
    use windows::Win32::System::SystemServices::JOB_OBJECT_TERMINATE;

    use crate::containment::Contains as _;

    let child = spawn_more_blocker();
    let raw = child.as_raw_handle();
    // SAFETY: `child` outlives this borrow.
    let job = Job::assign(unsafe { BorrowedHandle::borrow_raw(raw) }).expect("assign to job");
    // A handle that may terminate the job and not query it: the OS refuses the listing.
    let unlistable = handle_of(&job).duplicate_with_access_for_test(JOB_OBJECT_TERMINATE);

    let error = unlistable.member_ids(child.id()).expect_err("the listing is refused");

    assert!(
        matches!(&error, crate::error::Error::Unassessable { detail, .. }
            if detail.as_str() == "the members of the job could not be listed, so no member is asked"),
        "{error:?}"
    );
}

// A second kill of a job =====

/// The answers of two `kill_tree`s of `job`, which is seen to drain between them. `failing` is dropped after the first.
fn killed_twice<F>(job: &Job, failing: F) -> [Result<(), Error>; 2] {
    let first = job.kill_tree();
    drop(failing);
    assert_eq!(
        job.wait_tree().expect("the job can be waited for"),
        crate::containment::TreeDrain::AllMembersExited
    );
    [first, job.kill_tree()]
}

/// A member the kill's listing could not name is the answer of the next `kill_tree` too, though the job drained.
///
/// Mutant: a second `kill_tree` answers by the job's list alone.
#[skuld::test]
fn a_member_the_listing_could_not_name_is_the_answer_of_a_second_kill_tree() {
    let done =
        crate::test_child::numbers::alone!(a_member_the_listing_could_not_name_is_the_answer_of_a_second_kill_tree);
    let refused = crate::identity::windows_fixture::spawn_unkillable(&done);
    let handle = JobHandle::create_empty_for_test();
    handle
        .assign_for_test(refused.handle().0)
        .expect("assign the refusing member to the job");

    let answers = killed_twice(&job_over(handle), ());

    let expected = format!("pid {} was killed, but its exit cannot be observed", refused.pid());
    for answer in answers {
        assert!(
            matches!(&answer, Err(Error::Unassessable { detail, .. }) if *detail == expected),
            "{answer:?}"
        );
    }
}

/// A listing that failed before the kill is the answer of the next `kill_tree` too, with its cause.
///
/// Mutant: a second `kill_tree` answers by the job's list alone.
#[skuld::test]
fn a_listing_that_failed_is_the_answer_of_a_second_kill_tree() {
    use windows::Win32::Foundation::ERROR_NOT_ENOUGH_MEMORY;

    let job = job_over(JobHandle::create_empty_for_test());
    let failing = fault::force_job_pid_lists_then_failure([], ERROR_NOT_ENOUGH_MEMORY.0);

    let answers = killed_twice(&job, failing);

    for answer in answers {
        let Err(error @ Error::Unassessable { detail, .. }) = &answer else {
            panic!("{answer:?}");
        };
        assert!(detail.contains("could not be listed before the kill"), "{error:?}");
        assert_eq!(
            crate::error::first_os_code(error),
            Some(ERROR_NOT_ENOUGH_MEMORY.0 as i32),
            "{error:?}"
        );
    }
}

/// Whether `call` reaches `TerminateJobObject`, and its answer.
fn terminates(call: impl FnOnce() -> Result<(), Error>) -> (bool, Result<(), Error>) {
    let sent = std::rc::Rc::new(std::cell::Cell::new(false));
    let _armed = fault::set_before_job_kill({
        let sent = sent.clone();
        move || sent.set(true)
    });
    let answer = call();
    (sent.get(), answer)
}

/// A job that a kill landed on is sent no other, whichever of the two calls made the first and makes the second.
///
/// Mutant: each call terminates the job.
#[skuld::test]
fn a_killed_job_is_not_terminated_again() {
    for (first, call) in [
        ("kill_tree", Job::kill_tree as fn(&Job) -> _),
        ("send_kill_tree", Job::send_kill_tree),
    ] {
        let job = job_over(JobHandle::create_empty_for_test());
        let (sent, answer) = terminates(|| call(&job));
        assert!(sent, "the first {first} terminates the job");
        answer.expect("the first kill");

        for (second, again) in [
            ("kill_tree", Job::kill_tree as fn(&Job) -> _),
            ("send_kill_tree", Job::send_kill_tree),
        ] {
            let (sent, answer) = terminates(|| again(&job));

            assert!(!sent, "{second} after {first} terminated the job again");
            answer.expect("the job was killed");
        }
    }
}

/// A kill the OS refused is the caller's error, with the Win32 code, and is sent again by the next call.
///
/// Mutant: a kill that failed leaves the job killed.
#[skuld::test]
fn a_refused_kill_is_sent_again_by_the_next_call() {
    use windows::Win32::Foundation::ERROR_INVALID_HANDLE;

    for call in [Job::kill_tree as fn(&Job) -> Result<(), Error>, Job::send_kill_tree] {
        let mut child = spawn_more_blocker();
        let raw = child.as_raw_handle();
        // SAFETY: `child` outlives this borrow.
        let job = Job::assign(unsafe { BorrowedHandle::borrow_raw(raw) }).expect("assign to job");
        let refusal = fault::force_next(fault::Step::JobKill, ERROR_INVALID_HANDLE.0);
        let refused = call(&job);
        drop(refusal);
        let Err(error @ Error::Containment { .. }) = &refused else {
            panic!("expected Containment, got {refused:?}");
        };
        assert_eq!(
            crate::error::first_os_code(error),
            Some(ERROR_INVALID_HANDLE.0 as i32),
            "{error:?}"
        );

        // A call that sends nothing waits for the member: it ends then.
        let stdin = std::cell::Cell::new(child.stdin.take());
        let _blocking = crate::wait::block_probe::on_blocking(move || drop(stdin.take()));

        let (sent, answer) = terminates(|| call(&job));

        assert!(sent, "the job is terminated again");
        answer.expect("the second kill");
        assert!(
            !child.wait().expect("reap the member").success(),
            "the member was killed"
        );
    }
}
