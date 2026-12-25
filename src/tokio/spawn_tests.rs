//! The async spawn runs the sync spawn whole on the blocking pool, and leaves the command as the
//! sync spawn does.

use std::cell::Cell;
use std::future::Future as _;
use std::rc::Rc;
use std::task::{Context, Poll};

use crate::child::spawn::fault::{self, SpawnPoint};
use crate::command::Arguments;
use crate::graceful_hooks::{self, HookPoint};
use crate::identity::{Liveness, Resolved};
use crate::test_child::{held_writer_stdin, tokio_command, Console, BLOCKER_ARGV};

/// Set on a command to check that its environment survives the async spawn.
const SPAWN_TEST_ENV: &str = "COSCA_SPAWN_TEST";

/// The sync spawn's own code runs on a blocking-pool thread, not on the runtime's.
///
/// Mutant: the async spawn runs the sync spawn in place.
#[skuld::test]
async fn the_spawn_runs_on_a_blocking_pool_thread() {
    crate::tokio::test_runtime::assert_current_thread();
    let (tx, rx) = std::sync::mpsc::channel();
    let _probe = fault::install_ran(tx);
    let (stdin, writer) = held_writer_stdin();
    let mut cmd = tokio_command(Console::Hidden);
    cmd.args(BLOCKER_ARGV.iter().copied());
    cmd.stdin(stdin).expect("stdin");
    let mut child = cmd.spawn().await.expect("spawn");
    drop(writer);
    child.wait().await.expect("wait");

    let ran: Vec<_> = rx.try_iter().collect();
    assert!(
        ran.iter().any(|at| at.point == SpawnPoint::BeforeIdentity),
        "the sync spawn reported no step: the probe did not follow it"
    );
    let here = std::thread::current().id();
    for at in &ran {
        assert_ne!(
            at.thread, here,
            "the sync spawn ran on the runtime's thread at {:?}",
            at.point
        );
    }
}

/// A spawn that completed leaves the command as the sync spawn does: its fds taken, the rest kept.
///
/// Mutant: the command is moved into the blocking task and not moved back.
#[skuld::test]
async fn a_completed_spawn_leaves_the_command_as_the_sync_spawn_does() {
    let (stdin, writer) = held_writer_stdin();
    let mut cmd = tokio_command(Console::Hidden);
    cmd.args(BLOCKER_ARGV.iter().copied()).env(SPAWN_TEST_ENV, "kept");
    cmd.stdin(stdin).expect("stdin");
    let mut child = cmd.spawn().await.expect("spawn");
    drop(writer);
    child.wait().await.expect("wait");

    let sync = cmd.sync();
    assert!(
        matches!(sync.get_arguments(), Arguments::Argv(argv) if argv.len() == BLOCKER_ARGV.len()),
        "the args are kept"
    );
    assert_eq!(sync.env_ops().len(), 1, "the env is kept");
    assert_eq!(sync.get_fds().next(), None, "the spawn takes the fds");
}

/// A failed spawn leaves the command as a completed one does.
///
/// Mutant: the command is moved back on success only.
#[skuld::test]
async fn a_failed_spawn_leaves_the_command_as_the_sync_spawn_does() {
    let mut cmd = tokio_command(Console::Hidden);
    cmd.executable("cosca-no-such-program-176").arg("kept");
    cmd.spawn().await.expect_err("there is no such program");
    assert!(matches!(cmd.get_arguments(), Arguments::Argv(argv) if argv.len() == 1));
}

/// A spawn future dropped after its first poll leaves the command as `Command::new()` makes it, and
/// the spawn still runs to its end on the pool, where the child it made is dropped: a `kill_on_drop`
/// child is killed and reaped.
///
/// Mutants: the command is not moved into the task; a dropped future's child is not dropped.
#[skuld::test]
fn a_spawn_dropped_after_its_first_poll_runs_to_its_end_on_the_pool() {
    let (tx, rx) = std::sync::mpsc::channel();
    let _probe = fault::install_ran(tx);
    let (stdin, _writer) = held_writer_stdin();
    let rt = crate::tokio::test_runtime::single_thread_pool_runtime();
    let (release, held) = std::sync::mpsc::channel::<()>();
    let hold = rt.spawn_blocking(move || held.recv());
    let mut cmd = tokio_command(Console::Hidden);
    cmd.args(BLOCKER_ARGV.iter().copied()).env(SPAWN_TEST_ENV, "gone");
    cmd.stdin(stdin).expect("stdin");
    cmd.stdout(crate::Stdio::null()).expect("stdout");
    rt.block_on(async {
        let mut spawn = Box::pin(cmd.spawn());
        std::future::poll_fn(|cx| {
            assert!(
                spawn.as_mut().poll(cx).is_pending(),
                "the spawn is queued behind the held thread"
            );
            Poll::Ready(())
        })
        .await;
        drop(spawn);
    });
    release.send(()).expect("release the held thread");
    drop(hold);
    drop(rt);

    let sync = cmd.sync();
    assert_eq!(sync.get_arguments(), &Arguments::Empty, "the args went with the spawn");
    assert!(sync.env_ops().is_empty(), "the env went with the spawn");
    let child = rx
        .try_iter()
        .find(|at| at.point == SpawnPoint::BeforeIdentity)
        .expect("the spawn ran to its end after its future was dropped");
    let Resolved::Found(id) = child.id else {
        panic!("the child was not identified: {:?}", child.id)
    };
    assert_eq!(
        id.is_alive(),
        Liveness::Dead,
        "the dropped spawn's child is killed and reaped"
    );
}

/// A spawn future dropped after its task finished, before its next poll, drops the finished spawn's
/// child on the pool, not on the runtime thread that drops the future: a `kill_on_drop` child's
/// teardown waits.
///
/// The one blocking thread is held, so the first poll is `Pending`; the waker says the task has
/// finished, and the future is dropped without another poll. The kill-on-drop teardown reports to a
/// hook armed on the dropping thread, so a drop there is seen.
///
/// Mutant: the finished task's output is the join handle's own, dropped with it on the dropping thread.
#[skuld::test]
fn a_spawn_dropped_after_its_task_finished_drops_the_child_off_the_runtime_thread() {
    let (tx, rx) = std::sync::mpsc::channel();
    let _probe = fault::install_ran(tx);
    let (stdin, _writer) = held_writer_stdin();
    let rt = crate::tokio::test_runtime::single_thread_pool_runtime();
    let (release, held) = std::sync::mpsc::channel::<()>();
    let hold = rt.spawn_blocking(move || held.recv());
    let mut cmd = tokio_command(Console::Hidden);
    cmd.args(BLOCKER_ARGV.iter().copied());
    cmd.stdin(stdin).expect("stdin");
    let dropped_here = Rc::new(Cell::new(false));
    rt.block_on(async {
        let _teardown_here = graceful_hooks::at(HookPoint::AfterDropKill, {
            let dropped_here = Rc::clone(&dropped_here);
            move || dropped_here.set(true)
        });
        let (waker, finished) = crate::tokio::test_runtime::counting_waker();
        let mut spawn = Box::pin(cmd.spawn());
        assert!(
            spawn.as_mut().poll(&mut Context::from_waker(&waker)).is_pending(),
            "the spawn is queued behind the held thread"
        );
        release.send(()).expect("release the held thread");
        finished.recv().expect("the spawn's task finished");
        drop(spawn);
    });
    drop(hold);
    // Control: a child dropped on the armed thread is seen by the same hook, so the negative
    // assertion below can fail.
    let control_here = Rc::new(Cell::new(false));
    rt.block_on(async {
        let _teardown_here = graceful_hooks::at(HookPoint::AfterDropKill, {
            let control_here = Rc::clone(&control_here);
            move || control_here.set(true)
        });
        let (stdin, _writer) = held_writer_stdin();
        let mut control = tokio_command(Console::Hidden);
        control.args(BLOCKER_ARGV.iter().copied());
        control.stdin(stdin).expect("stdin");
        drop(control.spawn().await.expect("spawn the control child"));
    });
    drop(rt);

    assert!(
        control_here.get(),
        "a child dropped on the armed thread is not seen by the hook"
    );
    assert!(
        !dropped_here.get(),
        "the finished spawn's child was dropped on the runtime thread"
    );
    let child = rx
        .try_iter()
        .find(|at| at.point == SpawnPoint::BeforeIdentity)
        .expect("the spawn ran");
    let Resolved::Found(id) = child.id else {
        panic!("the child was not identified: {:?}", child.id)
    };
    assert_eq!(id.is_alive(), Liveness::Dead, "the dropped child is killed and reaped");
}

/// The failure of a spawn whose future was dropped is in no call's answer, so it is warned of, once, whether
/// the drop came before the spawn ran or after it ended.
///
/// Mutants: a failure whose future was dropped first is not reported; one that had ended first is not; the
/// one report is made twice.
#[skuld::test]
fn the_failure_of_a_spawn_whose_future_was_dropped_is_warned_of_once() {
    use crate::tokio::test_runtime::{drop_unread, Unread};

    crate::log_capture::install();
    for when in [Unread::BeforeTheTask, Unread::AfterTheTask] {
        let mark = crate::log_capture::mark();
        let mut cmd = tokio_command(Console::Hidden);
        cmd.executable("cosca-no-such-program-1092");
        drop_unread(when, || cmd.spawn());

        // By the warn's own words: a Unix error for a missing program does not name it.
        let levels = crate::log_capture::levels_since(mark, "after its future was dropped");
        assert_eq!(levels, [log::Level::Warn], "{when:?}");
    }
}

/// An uncollected child in an answer no call returns is let go, and the line says so; the same failure, returned,
/// says that the child was handed back.
///
/// Mutants: either dropped answer says "handed back"; the returned error does not.
#[skuld::test]
fn an_uncollected_child_in_an_unread_answer_is_not_said_to_be_handed_back() {
    use crate::child::drop_teardown::Torn;
    use crate::child::owned::teardown::{HANDED_BACK, LET_GO};
    use crate::child::owned::unreaped::{DropKind, Unreaped};
    use crate::child::owned::OwnedChild;
    use crate::child::spawn::failure::failed_after_steps;
    use crate::error::{ChildFate, Error};
    use crate::os_process::fake::{FakeProcess, ReapAnswer};
    use crate::tokio::wait::HopValue as _;

    let torn = || {
        let child = FakeProcess::new([]).with_pid(4242).reaps([ReapAnswer::Running]);
        let child = OwnedChild::new(Box::new(child), None);
        Torn {
            unreaped: Some(Unreaped::new(child, None, DropKind::LetGo)),
            detail: Some("the detail".to_owned()),
            report: Some("the report".to_owned()),
            ..Torn::left(ChildFate::Killed)
        }
    };
    let failure = || failed_after_steps(Error::Io(std::io::Error::other("the cause")), None, torn());

    let (resume, _torn) = torn().into_failure();
    assert_eq!(resume, Some(format!("the report{LET_GO}")));
    let (spawn, _failure) = Err::<(), _>(failure()).into_failure();
    let spawn = spawn.expect("a failure");
    assert!(spawn.contains(&format!("the detail{LET_GO}")), "{spawn}");
    assert!(!spawn.contains("handed back"), "{spawn}");
    let returned = Error::from(failure());
    assert_eq!(
        crate::test_child::detail_of(&returned),
        format!("the detail{HANDED_BACK}")
    );
}

/// The one warn for a failed spawn whose future was dropped is the whole error the caller would have got: the
/// teardown's failure beside the cause, and which child it was. The attach's resume and the job's kill after
/// it are made to fail, on the pool thread that runs the spawn.
///
/// Mutants: only the cause is reported; the teardown warns of its own beside it.
#[cfg(windows)]
#[skuld::test]
fn the_warn_of_a_dropped_spawn_names_its_teardowns_failure_beside_its_cause() {
    use crate::containment::windows::fault::{force_next, set_before_job_kill, Step};
    use crate::tokio::test_runtime::{drop_unread, Unread};
    use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_INVALID_HANDLE};

    crate::log_capture::install();
    for when in [Unread::BeforeTheTask, Unread::AfterTheTask] {
        let mark = crate::log_capture::mark();
        let (stdin, _writer) = held_writer_stdin();
        let mut cmd = tokio_command(Console::Hidden);
        cmd.args(BLOCKER_ARGV.iter().copied());
        cmd.stdin(stdin).expect("stdin");
        cmd.contain();
        drop_unread(when, || {
            // Queued ahead of the spawn's task, on the pool's one thread. The faults are that thread's, so
            // their guards are not dropped: each is spent by the spawn.
            drop(::tokio::task::spawn_blocking(|| {
                std::mem::forget(force_next(Step::Resume, ERROR_ACCESS_DENIED.0));
                std::mem::forget(set_before_job_kill(|| {
                    std::mem::forget(force_next(Step::JobKill, ERROR_INVALID_HANDLE.0));
                }));
            }));
            cmd.spawn()
        });

        let warned = crate::log_capture::warns_on_any_thread_since(mark);
        assert_eq!(warned.len(), 1, "{when:?}: {warned:?}");
        for part in [
            "after its future was dropped",
            "the program may have started",
            "the job's close ends child ",
            "(os error 5)",
            "; cleanup: [(1) ",
            " by its job failed: ",
            "(os error 6)",
        ] {
            assert!(warned[0].contains(part), "{when:?}: no {part:?} in {:?}", warned[0]);
        }
    }
}

/// An awaited kill of a Windows raw tree-walk spawn settles the exited root, which a delivered kill
/// recorded as ended, through the kernel the spawn was started with: the settlement reads the root's
/// `creation_token` through the wait's kernel. The handle's kill is a stated `terminate` that ends
/// nothing; the root exits once its stdin closes.
///
/// Mutant: `KillWait::wait_async` settles the root through a host kernel.
#[cfg(windows)]
#[skuld::test]
async fn an_awaited_kill_settles_the_root_through_the_kernel_the_spawn_was_started_with() {
    use std::sync::Arc;

    use crate::identity::{FakeKernel, Key};

    let (stdin, writer) = crate::test_child::held_writer_stdin();
    let mut cmd = tokio_command(Console::Hidden);
    cmd.args(crate::test_child::BLOCKER_ARGV.iter().copied());
    // The raw backend: `CreateProcessW`, not std's spawn.
    cmd.executable(crate::test_child::BLOCKER_ARGV[0]);
    cmd.stdin(stdin).expect("set stdin");
    cmd.contain_with(crate::ContainMode::TreeWalk);
    // An armed drop would walk once more, after the rows were counted.
    cmd.kill_on_drop(false);
    let kernel = Arc::new(
        FakeKernel::new()
            .on_terminate(Ok(()))
            // The spawn's identity, the walk's proof of its root, and the wait's settlement of it.
            .on_any_creation_token(Ok(Key::from_raw(1)))
            .on_any_creation_token(Ok(Key::from_raw(1)))
            .on_any_creation_token(Ok(Key::from_raw(1)))
            .on_processes(Ok(Vec::new())),
    );
    let child = crate::child::spawn::spawn_uncommitted(
        cmd.as_sync_mut(),
        crate::tokio::child::async_policy(),
        Arc::clone(&kernel),
    )
    .and_then(crate::child::Child::commit_kill_on_drop)
    .expect("spawn");
    let mut child = crate::tokio::child::Child::from_sync(child);
    child.kill().expect("the stated kill was delivered");
    drop(writer);
    child.wait().await.expect("the root exits once its stdin closes");

    // Its answer (an exited root names no process of the tree) is not the row's subject.
    _ = child.kill_tree().await;

    assert!(
        kernel.all_rows_taken(),
        "the awaited wait settled the root through the spawn's kernel"
    );
}
