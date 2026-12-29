//! Windows: what a spawn gets when its Job Object assignment fails. `Strongest` fails the spawn
//! and the program never runs; `BestEffort` degrades to a tree walk, warns, and the program runs.
//! A spawn whose resume fails ends its child once: by its job (the kill, or the close where the kill is
//! refused), else by its handle.

use crate::child::spawn::fault::{self, SpawnPoint};
use crate::containment::windows::fault::{force_next, set_before_job_kill, Step};
use crate::error::{ChildFate, Error};
use crate::test_child::Console;
use crate::test_frozen::{InitialThread, Remote, ResumeOnDrop};
use crate::{ContainMode, Containment};

const ERROR_ACCESS_DENIED: u32 = 5;
/// Distinct from the assignment's code, so a code read from the wrong layer is caught.
const ERROR_READ_FAULT: u32 = 30;
const ERROR_INVALID_HANDLE: u32 = 6;

/// A windowless command that creates `marker` when it runs: its absence shows the program did not
/// run to its end.
fn writes_marker(marker: &std::path::Path, mode: ContainMode) -> crate::Command {
    let cmd_exe = crate::test_child::system32("cmd.exe");
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.args([
        cmd_exe.to_str().expect("a UTF-8 System32 path"),
        "/d",
        "/c",
        "type",
        "nul",
        ">",
    ])
    .arg(marker);
    cmd.contain_with(mode);
    cmd
}

/// Holds a handle on the child of the next spawn on this thread, opened while it is still
/// suspended, so the test can ask the process object itself whether it is gone.
struct ChildWatch {
    remote: std::rc::Rc<std::cell::RefCell<Option<Remote>>>,
    _armed: crate::oneshot_hook::Armed,
}

impl ChildWatch {
    fn arm() -> ChildWatch {
        ChildWatch::arm_then(|_| ())
    }

    /// [`arm`](Self::arm), and `then` runs with the child's pid right after the child is opened.
    fn arm_then(then: impl FnOnce(u32) + 'static) -> ChildWatch {
        let remote = std::rc::Rc::new(std::cell::RefCell::new(None));
        let _armed = fault::set_at(SpawnPoint::BeforeAttach, {
            let remote = std::rc::Rc::clone(&remote);
            move || {
                let pid = fault::spawn_pid();
                *remote.borrow_mut() = Some(Remote::open(pid));
                then(pid);
            }
        });
        ChildWatch { remote, _armed }
    }

    /// The child's handle. Panics when the spawn never reached its attach.
    fn into_child(self) -> Remote {
        self.remote
            .borrow_mut()
            .take()
            .expect("the spawn reached its attach, which opened the child")
    }
}

/// A `Strongest` or `Session` spawn (Windows treats `Session` as `Strongest`) whose Job Object
/// assignment fails is `Error::Containment` that names the Job Object, with the OS error as its
/// source and the program not started. The child is gone when the spawn returns,
/// and the program wrote nothing. (That the root's thread was never resumed is pinned at the attach,
/// in `dispatch_tests`: a root resumed and killed at once leaves no marker either.)
///
/// Mutants: the spawn degrades to a tree walk; the child is left; the failure answers
/// `MayHaveStarted`; the OS error is dropped.
#[skuld::test]
fn a_strict_spawn_whose_job_assignment_fails_fails_and_the_program_never_runs() {
    for mode in [ContainMode::Strongest, ContainMode::Session] {
        let dir = tempfile::tempdir().expect("tempdir");
        let marker = dir.path().join("ran");
        let watch = ChildWatch::arm();
        let _forced = force_next(Step::Assign, ERROR_ACCESS_DENIED);

        let spawned = writes_marker(&marker, mode).spawn();

        let Err(error) = spawned else {
            panic!("{mode:?}: a failed Job assignment must fail a strict spawn");
        };
        let which = format!("{mode:?}: {error:?}");
        let Error::Containment { detail, .. } = &error else {
            panic!("not started, as Containment: {which}");
        };
        assert!(detail.contains("Job Object"), "the error names the Job Object: {which}");
        assert_eq!(
            crate::error::first_os_code(&error),
            Some(ERROR_ACCESS_DENIED as i32),
            "{which}"
        );
        assert!(error.fate().is_none(), "the program did not start: {which}");
        // The process object says it is gone; only then does the marker's absence say the
        // program never ran, and not that it had not yet got to it.
        assert!(
            watch.into_child().is_dead_now(),
            "the child was torn down before the spawn returned: {which}"
        );
        assert!(!marker.exists(), "the program ran: {which}");
    }
}

/// A strict spawn whose root was resumed by someone else before the assignment, and whose
/// assignment then fails, cannot say the program did not run: it is `MayHaveStarted`, with the OS
/// error as its source, the child is torn down and reaped, and the cause does not say the program did
/// not run.
///
/// Mutants: the failure answers not started without looking at the root's thread; the child is not
/// torn down; the cause claims the program did not run.
#[skuld::test]
fn a_strict_spawn_whose_root_was_resumed_before_the_failed_assignment_may_have_started() {
    // A child that stays alive once it runs, so the check finds a running thread, not a gone one.
    let (stdin, _writer) = crate::test_child::held_writer_stdin();
    let watch = ChildWatch::arm_then(|pid| {
        let previous = InitialThread::of(pid).release_one();
        assert_eq!(previous, 1, "the root was created suspended");
    });
    let _forced = force_next(Step::Assign, ERROR_ACCESS_DENIED);
    let blocker: &[&str] = *crate::test_child::BLOCKER_ARGV;
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.args(blocker)
        .stdin(stdin)
        .expect("stdin")
        .contain_with(ContainMode::Strongest);

    let Err(error) = cmd.spawn() else {
        panic!("a failed Job assignment must fail a strict spawn");
    };

    assert!(
        matches!(error, Error::MayHaveStarted { .. }),
        "a root that was resumed may have run: {error:?}"
    );
    assert_eq!(
        crate::error::first_os_code(&error),
        Some(ERROR_ACCESS_DENIED as i32),
        "{error:?}"
    );
    assert_eq!(error.fate(), Some(ChildFate::Reaped), "{error:?}");
    let said = crate::error::said(&error);
    assert!(
        !said.contains("so the program did not run"),
        "the cause claims the program did not run: {error:?}"
    );
    // What the proof saw varies (a running root may have started threads); the assignment is the
    // only failure below.
    assert!(
        said.contains("it could not be shown that the program did not run"),
        "{said}"
    );
    let Error::MayHaveStarted { source, .. } = &error else {
        unreachable!("matched above")
    };
    assert_eq!(
        source.failures_below().len(),
        1,
        "the failed assignment alone, what the proof saw is in the detail: {said}"
    );
    assert!(
        watch.into_child().is_dead_now(),
        "the child was torn down before the spawn returned"
    );
}

/// A strict spawn whose suspended root has a second thread (as an EDR agent or a debugger starts
/// one) cannot say the program did not run, though the root's own thread is still suspended: it is
/// `MayHaveStarted`, and the child is torn down. (The proof's thread count is pinned apart: the
/// injected thread's loader run races the proof's read here.)
#[skuld::test]
fn a_strict_spawn_whose_root_has_a_second_thread_may_have_started() {
    let dir = tempfile::tempdir().expect("tempdir");
    let marker = dir.path().join("ran");
    let watch = ChildWatch::arm_then(|pid| _ = crate::test_frozen::inject_running_thread_into_pid(pid));
    let _forced = force_next(Step::Assign, ERROR_ACCESS_DENIED);

    let Err(error) = writes_marker(&marker, ContainMode::Strongest).spawn() else {
        panic!("a failed Job assignment must fail a strict spawn");
    };

    assert!(matches!(error, Error::MayHaveStarted { .. }), "{error:?}");
    assert!(
        !crate::error::said(&error).contains("so the program did not run"),
        "{error:?}"
    );
    assert!(watch.into_child().is_dead_now(), "the child was torn down");
}

/// A strict spawn whose proof cannot be taken (the read of the root's loader state
/// fails) cannot say the program did not run: it is `MayHaveStarted`, the child is torn down,
/// and the error says it could not be told whether the program ran, and why, with no logger
/// installed: its cause holds the failed assignment first, as it does for a proved root, and the
/// failed read beside it, each with its own OS code.
///
/// Mutants: a failed read is taken as proof that the program did not run; the reason is only
/// logged; the reason is dropped; the read's OS code is lost (folded into text, or replacing the
/// assignment's as the cause's code); a failed read is worded as an observation that the program may
/// have run.
#[skuld::test]
fn a_strict_spawn_whose_proof_cannot_be_read_may_have_started_and_says_why() {
    let dir = tempfile::tempdir().expect("tempdir");
    let marker = dir.path().join("ran");
    let watch = ChildWatch::arm();
    let _assign = force_next(Step::Assign, ERROR_ACCESS_DENIED);
    let _unreadable = force_next(Step::LoaderRead, ERROR_READ_FAULT);

    let Err(error) = writes_marker(&marker, ContainMode::Strongest).spawn() else {
        panic!("a failed Job assignment must fail a strict spawn");
    };

    let which = format!("{error:?}");
    let Error::MayHaveStarted { source, .. } = &error else {
        panic!("not proved, so MayHaveStarted: {which}");
    };
    let said = crate::error::said(&error);
    assert!(!said.contains("so the program did not run"), "{which}");
    assert!(
        said.contains("whether the program ran could not be told"),
        "the error says so: {which}: {said}"
    );
    assert!(
        said.contains("the loader's state"),
        "the error names the read that failed: {which}: {said}"
    );
    let [assignment, read] = source.failures_below()[..] else {
        panic!("the failed assignment and the failed read: {which}");
    };
    assert_eq!(
        crate::error::first_os_code(assignment),
        Some(ERROR_ACCESS_DENIED as i32),
        "{which}"
    );
    assert_eq!(
        crate::error::first_os_code(read),
        Some(ERROR_READ_FAULT as i32),
        "{which}"
    );
    assert_eq!(
        crate::error::first_os_code(&error),
        Some(ERROR_ACCESS_DENIED as i32),
        "the failed assignment stays the source: {which}"
    );
    assert!(watch.into_child().is_dead_now(), "{which}");
}

/// A strict spawn whose proof cannot be read, and whose undo of the proof's suspend then fails too,
/// has three failures of the call, in this order: the failed assignment, the failed read and the
/// failed undo, each with its own OS code, and the assignment's code is still the error's.
///
/// Mutants: the undo's failure is dropped; it replaces the read's.
#[skuld::test]
fn a_strict_spawn_whose_proof_cannot_be_read_or_undone_has_all_three_failures_in_order() {
    let dir = tempfile::tempdir().expect("tempdir");
    let marker = dir.path().join("ran");
    let watch = ChildWatch::arm();
    let _assign = force_next(Step::Assign, ERROR_ACCESS_DENIED);
    let _read = force_next(Step::LoaderRead, ERROR_READ_FAULT);
    let _undo = force_next(Step::Resume, ERROR_INVALID_HANDLE);

    let Err(error) = writes_marker(&marker, ContainMode::Strongest).spawn() else {
        panic!("a failed Job assignment must fail a strict spawn");
    };

    let which = format!("{error:?}");
    let Error::MayHaveStarted { source, .. } = &error else {
        panic!("not proved, so MayHaveStarted: {which}");
    };
    let [assignment, read, undo] = source.failures_below()[..] else {
        panic!("the assignment, the read and the undo: {which}");
    };
    for (failure, code) in [
        (assignment, ERROR_ACCESS_DENIED),
        (read, ERROR_READ_FAULT),
        (undo, ERROR_INVALID_HANDLE),
    ] {
        assert_eq!(crate::error::first_os_code(failure), Some(code as i32), "{which}");
    }
    assert_eq!(
        crate::error::first_os_code(&error),
        Some(ERROR_ACCESS_DENIED as i32),
        "the failed assignment stays the error's code: {which}"
    );
    assert!(watch.into_child().is_dead_now(), "{which}");
}

/// A contained spawn needs no open of its child's thread by id, which this process may be refused: the
/// program runs.
///
/// Mutant: the attach finds the thread by its id.
#[skuld::test]
fn a_contained_spawn_runs_a_child_whose_thread_refuses_every_open_by_id() {
    use crate::identity::windows_fixture::{deny_every_open_by_tid, drop_se_debug_privilege};

    let Some(done) = crate::test_own_process::own_process(
        crate::test_own_process::test_path!(a_contained_spawn_runs_a_child_whose_thread_refuses_every_open_by_id),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    drop_se_debug_privilege(&done);
    let dir = tempfile::tempdir().expect("tempdir");
    let marker = dir.path().join("ran");
    let watch = ChildWatch::arm_then(|pid| deny_every_open_by_tid(InitialThread::of(pid).tid()));

    let child = writes_marker(&marker, ContainMode::Strongest)
        .spawn()
        .expect("the resume needs no open by id");

    child.wait().expect("wait");
    assert!(marker.exists(), "the program ran");
    // The spawn reached the point at which the thread was closed to opens.
    watch.into_child();
}

/// A contained spawn resumes the thread it created suspended, and no other: one that another party holds
/// suspended in the child stays so.
///
/// Mutant: the attach resumes every thread of the child.
#[skuld::test]
fn a_contained_spawn_leaves_a_thread_another_party_holds_suspended() {
    let injected = std::rc::Rc::new(std::cell::RefCell::new(None));
    let _watch = ChildWatch::arm_then({
        let injected = std::rc::Rc::clone(&injected);
        move |pid| *injected.borrow_mut() = Some(crate::test_frozen::inject_suspended_thread_into_pid(pid))
    });
    let (stdin, writer) = crate::test_child::held_writer_stdin();
    let blocker: &[&str] = *crate::test_child::BLOCKER_ARGV;
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.args(blocker)
        .stdin(stdin)
        .expect("stdin")
        .contain_with(ContainMode::Strongest);

    let child = cmd.spawn().expect("spawn");

    let held = injected.take().expect("the spawn reached its attach");
    let count = held.suspend_count();
    // The child ends by its stdin's close or by the kill, whatever the count.
    child.kill().expect("kill the child");
    drop(writer);
    child.wait().expect("reap the child");
    assert_eq!(count, 1, "the other party's suspension");
}

/// The same failure under `BestEffort`: the spawn degrades to a tree walk, says so at `warn`, and
/// the program runs.
///
/// Mutants: the degrade is silent; the child is not resumed.
#[skuld::test]
fn a_best_effort_spawn_whose_job_assignment_fails_degrades_to_a_tree_walk_and_warns() {
    crate::log_capture::install();
    let dir = tempfile::tempdir().expect("tempdir");
    let marker = dir.path().join("ran");
    let _forced = force_next(Step::Assign, ERROR_ACCESS_DENIED);
    let mark = crate::log_capture::mark();

    let child = writes_marker(&marker, ContainMode::BestEffort)
        .spawn()
        .unwrap_or_else(|e| panic!("BestEffort degrades: {e}"));
    let pid = child.pid();

    assert_eq!(child.containment(), Containment::TreeWalk);
    child.wait().expect("wait");
    assert!(marker.exists(), "the program ran");
    let warns = crate::log_capture::warns_since(mark, "Job Object");
    assert_eq!(warns.len(), 1, "{warns:?}");
    assert!(
        warns[0].contains(&format!("pid {pid}")),
        "the warn names the child: {warns:?}"
    );
    let os_text = std::io::Error::from_raw_os_error(ERROR_ACCESS_DENIED as i32).to_string();
    assert!(warns[0].contains(&os_text), "the warn carries the OS error: {warns:?}");
}

/// A child that something else ended between its create and the attach fails the spawn, and no warning says
/// a tree walk took it over. Windows refuses to assign an ended process to a job: `BestEffort` goes on to
/// the resume, which finds the child ended, and `Strongest` fails at the assignment.
///
/// Mutant: the thread is not looked at, so the resume of an ended child succeeds.
#[skuld::test]
fn a_contained_spawn_whose_child_ended_before_the_resume_fails() {
    crate::log_capture::install();
    for (mode, says) in [
        (ContainMode::BestEffort, "the child ended before it was resumed"),
        (ContainMode::Strongest, "the child could not be put in its Job Object"),
    ] {
        let dir = tempfile::tempdir().expect("tempdir");
        let marker = dir.path().join("ran");
        let watch = ChildWatch::arm_then(|pid| Remote::open(pid).end());
        let mark = crate::log_capture::mark();

        let spawned = writes_marker(&marker, mode).spawn();

        let Err(error) = spawned else {
            panic!("{mode:?}: the child ended before it was resumed");
        };
        let which = format!("{mode:?}: {error:?}");
        assert!(matches!(error, Error::MayHaveStarted { .. }), "{which}");
        let said = crate::error::said(&error);
        assert!(said.contains(says), "{mode:?}: {said}");
        assert_eq!(
            crate::log_capture::warns_since(mark, "tree walk"),
            Vec::<String>::new(),
            "{which}"
        );
        assert!(watch.into_child().is_dead_now(), "{which}");
        assert!(!marker.exists(), "the program ran: {which}");
    }
}

/// `spawn_suspended` keeps its answer: a failed assignment is a `Containment` cause inside
/// `MayHaveStarted`, with the child's fate.
#[skuld::test]
fn a_suspended_spawn_whose_job_assignment_fails_keeps_its_answer() {
    let dir = tempfile::tempdir().expect("tempdir");
    let marker = dir.path().join("ran");
    let _forced = force_next(Step::Assign, ERROR_ACCESS_DENIED);

    let Err(error) = writes_marker(&marker, ContainMode::Strongest).spawn_suspended() else {
        panic!("a failed Job assignment must fail a frozen spawn");
    };

    assert!(matches!(error, Error::MayHaveStarted { .. }), "{error:?}");
    assert_eq!(
        crate::error::first_os_code(&error),
        Some(ERROR_ACCESS_DENIED as i32),
        "{error:?}"
    );
    assert!(!marker.exists(), "the program ran");
}

/// What a spawn whose resume was forced to fail came to.
struct FailedResume {
    /// The resume's failure, checked to be the error's cause.
    cause: std::sync::Arc<Error>,
    cleanup: Option<crate::error::Failures>,
    detail: Option<String>,
    fate: ChildFate,
    /// How many kills the root was sent by its handle.
    by_handle: u32,
    child: Remote,
}

/// Spawns `cmd` with its resume forced to fail: the error says the program may have started, hands no
/// child back, and has the resume's failure as its cause.
fn fail_the_resume(cmd: &mut crate::Command, watch: ChildWatch) -> FailedResume {
    let by_handle = crate::child::owned::seams::record_root_teardowns();
    let _resume = force_next(Step::Resume, ERROR_ACCESS_DENIED);

    let Err(error) = cmd.spawn() else {
        panic!("a failed resume must fail the spawn");
    };

    let said = format!("{error:?}");
    let Error::MayHaveStarted {
        source,
        cleanup,
        fate,
        unreaped,
        detail,
        ..
    } = error
    else {
        panic!("expected MayHaveStarted: {said}");
    };
    assert!(unreaped.is_none(), "the child was handed back: {said}");
    assert!(matches!(*source, Error::Containment { .. }), "{said}");
    assert_eq!(
        crate::error::first_os_code(&*source),
        Some(ERROR_ACCESS_DENIED as i32),
        "the resume's failure is the cause: {said}"
    );
    FailedResume {
        cause: source,
        cleanup,
        detail,
        fate,
        by_handle: by_handle.count(),
        child: watch.into_child(),
    }
}

/// A child whose resume failed is ended by its job's kill alone: its handle sends it nothing, and it
/// is reaped before the spawn returns. Nothing failed in the cleanup, so the error has none.
///
/// Mutant: the root is killed by its handle after the job's kill landed.
#[skuld::test]
fn a_child_whose_resume_failed_is_killed_once_by_its_job() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut cmd = writes_marker(&dir.path().join("ran"), ContainMode::Strongest);
    let job_kill = set_before_job_kill(|| ());

    let failed = fail_the_resume(&mut cmd, ChildWatch::arm());

    job_kill.assert_fired();
    assert_eq!(failed.by_handle, 0, "the job's kill is the one kill");
    assert!(failed.cleanup.is_none(), "{:?}", failed.cleanup);
    assert_eq!(failed.fate, ChildFate::Reaped);
    assert!(failed.child.is_dead_now(), "the child was left");
}

/// A child whose resume failed and whose job refused the kill is ended by the job's close: its handle
/// sends it nothing, and it is killed and not waited for. The refusal is in the error's `cleanup`, and
/// its `detail` says that the close ends the child. Nothing is warned of.
///
/// The test resumes the child after the spawn, so one the close did not end writes its marker and exits.
///
/// Mutants: the root is killed by its handle too; the job stays open; the refusal is left out of
/// `cleanup`; it is warned of too; the `detail` is left out.
#[skuld::test]
fn a_child_whose_resume_failed_and_whose_job_kill_is_refused_is_ended_by_its_jobs_close() {
    crate::log_capture::install();
    let dir = tempfile::tempdir().expect("tempdir");
    let marker = dir.path().join("ran");
    let mut cmd = writes_marker(&marker, ContainMode::Strongest);
    let root = std::rc::Rc::new(std::cell::RefCell::new(None));
    let watch = ChildWatch::arm_then({
        let root = std::rc::Rc::clone(&root);
        move |pid| *root.borrow_mut() = Some((pid, InitialThread::of(pid)))
    });
    let mark = crate::log_capture::mark();
    let _job_kill = force_next(Step::JobKill, ERROR_INVALID_HANDLE);

    let failed = fail_the_resume(&mut cmd, watch);

    let (pid, thread) = root.take().expect("the spawn reached its attach");
    assert_eq!(failed.by_handle, 0, "the job's close is the one kill");
    assert_eq!(failed.fate, ChildFate::Killed);
    thread.resume_whatever_the_outcome();
    failed.child.wait_for_death();
    assert!(!marker.exists(), "the job's close did not end the child");
    assert_eq!(
        failed.child.exit_code(),
        0,
        "the close's code, not a handle's kill's ({})",
        crate::identity::WINDOWS_TERMINATE_EXIT_CODE
    );
    let cleanup = failed.cleanup.unwrap_or_else(|| panic!("the refusal is the cleanup"));
    assert_eq!(cleanup.iter().len(), 1, "{cleanup:?}");
    assert_eq!(
        crate::error::first_os_code(&**cleanup.first()),
        Some(ERROR_INVALID_HANDLE as i32),
        "{cleanup:?}"
    );
    assert_eq!(failed.detail, Some(format!("the job's close ends child {pid}")));
    assert_eq!(
        crate::log_capture::warns_since(mark, ""),
        Vec::<String>::new(),
        "the error holds it all"
    );
}

/// A child whose resume failed and that has no job (its assignment failed too, under `BestEffort`) is
/// killed by its handle, once. The error holds both failures, the resume's first, and nothing is
/// logged above `debug`.
///
/// Mutants: a child with no job is taken as ended by one; the assignment's failure is dropped; it is in
/// `cleanup`; it is logged at warn.
#[skuld::test]
fn a_child_whose_resume_failed_and_that_has_no_job_is_killed_by_its_handle() {
    crate::log_capture::install();
    let dir = tempfile::tempdir().expect("tempdir");
    let mut cmd = writes_marker(&dir.path().join("ran"), ContainMode::BestEffort);
    let mark = crate::log_capture::mark();
    let _assign = force_next(Step::Assign, ERROR_READ_FAULT);
    let frozen = std::rc::Rc::new(std::cell::Cell::new(None));
    let watch = ChildWatch::arm_then({
        let frozen = std::rc::Rc::clone(&frozen);
        move |pid| frozen.set(Some(ResumeOnDrop(InitialThread::of(pid))))
    });
    // Under the first mutant nothing kills the frozen child: resumed before the wait, it ends by itself,
    // so the count fails and nothing hangs. The resume of a killed child does nothing.
    let _resumed = crate::graceful_hooks::at(crate::graceful_hooks::HookPoint::BetweenKillAndWait, move || {
        drop(frozen.take())
    });

    let FailedResume {
        cause,
        cleanup,
        fate,
        by_handle,
        child,
        ..
    } = fail_the_resume(&mut cmd, watch);

    assert_eq!(by_handle, 1, "nothing else kills the child");
    assert_eq!(fate, ChildFate::Reaped);
    assert!(child.is_dead_now(), "the child was left");
    assert!(cleanup.is_none(), "{cleanup:?}");
    let [resume, assignment] = cause.failures_below()[..] else {
        panic!("the failed resume and the failed assignment: {cause:?}");
    };
    assert_eq!(
        crate::error::first_os_code(resume),
        Some(ERROR_ACCESS_DENIED as i32),
        "{cause:?}"
    );
    assert_eq!(
        crate::error::first_os_code(assignment),
        Some(ERROR_READ_FAULT as i32),
        "{cause:?}"
    );
    assert!(
        matches!(assignment, Error::Containment { detail, .. } if detail == "the child could not be put in its Job Object"),
        "a failed assignment is a containment failure in every mode: {assignment:?}"
    );
    let above_debug: Vec<_> = crate::log_capture::levels_since(mark, "")
        .into_iter()
        .filter(|level| *level < log::Level::Debug)
        .collect();
    assert_eq!(above_debug, Vec::<log::Level>::new(), "the error is the one report");
}
