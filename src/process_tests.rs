use super::Process;
use crate::error::Error;
use crate::identity::{Liveness, ProcessId};

#[skuld::test]
fn current_opens_and_is_alive() {
    let me = Process::current().expect("this process opens");
    assert_eq!(me.id(), ProcessId::current());
    assert_eq!(me.is_alive(), Liveness::Alive);
    let by_id = Process::open(me.id()).expect("open").expect("this process is running");
    assert_eq!(by_id.id(), me.id());
    let by_pid = Process::open_pid(me.id().pid())
        .expect("open")
        .expect("this process is running");
    assert_eq!(by_pid.id(), me.id());
}

/// A live pid bearing a DIFFERENT start token is the recycle case: the pid resolves, but its
/// identity does not match the saved one. Built against our own (definitely-live) pid with a token
/// that cannot be the real one. Mutant: `open` verifies the pid and not the start token.
#[skuld::test]
fn open_of_a_recycled_identity_is_none() {
    let real = ProcessId::current();
    let stale = real.with_other_value();
    assert!(Process::open(stale)
        .expect("a stale identity is not an error")
        .is_none());
    assert_eq!(stale.exists(), crate::identity::Existence::Gone);
    assert_eq!(stale.is_alive(), Liveness::Dead);
}

#[skuld::test]
fn process_is_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Process>();
}

/// A live pid whose identity read is refused (`hidepid`, a sandbox) cannot be opened by pid: the
/// error names the pid, it is not `Ok(None)`. Mutant: "an unqueryable pid is gone" (on Linux, the
/// `stat` read's `Hidden` arm answers `Gone`).
#[cfg(unix)]
#[skuld::test]
fn open_pid_of_a_pid_that_cannot_be_queried_is_unassessable() {
    let (child, id) = crate::test_child::live_exiting_member();
    let kernel = crate::identity::unreadable(id.pid());
    match Process::open_pid_with(kernel, id.pid()) {
        Err(Error::Unassessable { detail, .. }) => {
            assert!(
                detail.contains(&format!("pid {} exists but could not be queried", id.pid())),
                "{detail}"
            )
        }
        other => panic!("expected Unassessable, got {other:?}"),
    }
    crate::test_child::release_unsignalled(child);
}

/// The open reads the pid through the kernel it is given: a kernel whose pidfd for the pid has
/// inode 77 opens a process with that id, not the real process's. Mutant: "`open_pid_with` opens
/// through `HostKernel`": the id is the real process's, whose inode is not 77.
#[cfg(target_os = "linux")]
#[skuld::test]
fn open_pid_with_opens_through_its_kernel() {
    use crate::identity::{FakeKernel, HostKernel};

    let (child, id) = crate::test_child::live_exiting_member();
    let (stand_in, _writer) = std::io::pipe().expect("a pipe");
    let kernel = FakeKernel::over(&HostKernel)
        .on_pidfd_open(id.pid(), Ok(stand_in.into()))
        .on_pidfs_ino(id.pid(), Ok(Some(77)));
    let opened = Process::open_pid_with(kernel, id.pid())
        .expect("the open is not an error")
        .expect("a process holds the pid");
    assert_eq!(opened.id().pidfs_ino(), Some(77));
    crate::test_child::release_unsignalled(child);
}

/// The open reads the pid's unique id through the kernel it is given: a kernel that says the pid is
/// gone makes the open `Ok(None)` for a live process, which the real kernel would open. Mutant:
/// "`Process::open_with` opens through `HostKernel`": the live process opens.
#[cfg(target_os = "macos")]
#[skuld::test]
fn open_with_opens_through_its_kernel() {
    use crate::identity::{FakeKernel, HostKernel, UniqRead};

    let (child, id) = crate::test_child::live_exiting_member();
    let kernel = FakeKernel::over(&HostKernel).on_unique_info(id.pid(), UniqRead::Gone);
    let opened = Process::open_with(kernel, id).expect("the open is not an error");
    assert!(
        opened.is_none(),
        "the kernel's answer decides the open, not the live process"
    );
    crate::test_child::release_unsignalled(child);
}

/// A pidfd call that failed while reading the pid's identity is the open's own failure, as for
/// `open`: a refused `pidfd_open` is `Unsupported`, a failed inode read `Io` naming `pidfs_ino` with
/// the raw errno. Mutant: "the identity read's failed call is `Unassessable`".
#[cfg(target_os = "linux")]
#[skuld::test]
fn open_pid_of_a_pid_whose_pidfd_call_failed_is_the_opens_error() {
    use rustix::io::Errno;

    use crate::identity::FakeKernel;

    const PID: u32 = 4242;
    let refused = FakeKernel::new().on_pidfd_open(PID, Err(Errno::PERM));
    assert!(
        matches!(Process::open_pid_with(refused, PID), Err(Error::Unsupported { .. })),
        "a refused pidfd_open"
    );

    let (stand_in, _writer) = std::io::pipe().expect("a pipe");
    let unreadable = FakeKernel::new()
        .on_pidfd_open(PID, Ok(stand_in.into()))
        .on_pidfs_ino(PID, Err(Errno::BADF));
    let result = Process::open_pid_with(unreadable, PID);
    let Err(e @ Error::Io(_)) = &result else {
        panic!("a failed inode read: expected Io, got {result:?}");
    };
    assert!(
        crate::error::said(e).starts_with(&crate::error::io_said("pidfs_ino: ")),
        "{e:?}"
    );
    assert_eq!(crate::error::first_os_code(e), Some(Errno::BADF.raw_os_error()));
}

#[cfg(windows)]
#[skuld::test]
fn open_pid_of_an_access_denied_process_is_unassessable() {
    let Some(done) = crate::test_own_process::own_process(
        crate::test_own_process::test_path!(open_pid_of_an_access_denied_process_is_unassessable),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    use windows::Win32::System::Threading::PROCESS_SYNCHRONIZE;
    let child = crate::identity::windows_fixture::spawn_restricted(&done, PROCESS_SYNCHRONIZE.0);
    assert!(child.is_running(), "precondition: the subject must be live");
    let result = Process::open_pid(child.pid());
    assert!(
        matches!(result, Err(Error::Unassessable { .. })),
        "a live process we may not query must not open as gone: {result:?}"
    );
}

/// A saved identity of a process we may not open reaches `Unassessable` through `open`, a
/// different path than `open_pid`: the identity is already in hand, and the denial comes from the
/// open. Mutant: "a denied open is `Ok(None)`".
#[cfg(windows)]
#[skuld::test]
fn open_of_a_denied_identity_is_unassessable_not_none() {
    let Some(done) = crate::test_own_process::own_process(
        crate::test_own_process::test_path!(open_of_a_denied_identity_is_unassessable_not_none),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    use windows::Win32::System::Threading::PROCESS_SYNCHRONIZE;
    let child = crate::identity::windows_fixture::spawn_restricted(&done, PROCESS_SYNCHRONIZE.0);
    let id =
        crate::identity::windows_identity_from_handle_result(&crate::identity::HostKernel, child.handle(), child.pid())
            .expect("the owned handle always yields an identity");
    assert!(child.is_running(), "precondition: the subject must be live");
    let result = Process::open(id);
    assert!(
        matches!(result, Err(Error::Unassessable { .. })),
        "denied must not read as gone: {result:?}"
    );
    assert_eq!(id.exists(), crate::identity::Existence::Unknown);
    assert_eq!(id.is_alive(), Liveness::Unknown);
    assert!(child.is_running(), "and it must still have been live throughout");
}

/// A handle with QUERY alone (no `SYNCHRONIZE`) cannot tell a running process from exit code 259:
/// `is_alive` is `Unknown`, `wait_timeout` is the OS's `ERROR_ACCESS_DENIED`, and an exit proves
/// itself, so `is_alive` reads `Dead` once the process is terminated.
///
/// Mutant: the refused look reads as `Alive`, as `Dead`, or as `Ok(false)` from `wait_timeout`.
#[cfg(windows)]
#[skuld::test]
fn a_query_only_handle_is_unknown_while_running_and_dead_after_termination() {
    let Some(done) = crate::test_own_process::own_process(
        crate::test_own_process::test_path!(a_query_only_handle_is_unknown_while_running_and_dead_after_termination),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let child = crate::identity::windows_fixture::spawn_query_only(&done);
    let id =
        crate::identity::windows_identity_from_handle_result(&crate::identity::HostKernel, child.handle(), child.pid())
            .expect("the owned handle always yields an identity");
    let p = Process::open(id)
        .expect("QUERY alone opens")
        .expect("a live process opens");

    assert_eq!(p.is_alive(), Liveness::Unknown);
    let Err(Error::Io(io)) = p.wait_timeout(std::time::Duration::ZERO) else {
        panic!("a look at a running process without SYNCHRONIZE must be Io");
    };
    assert_eq!(
        io.raw_os_error(),
        Some(windows::Win32::Foundation::ERROR_ACCESS_DENIED.0 as i32),
        "{io:?}"
    );

    child.terminate();
    assert_eq!(p.is_alive(), Liveness::Dead);
}

/// An open by pid keeps the rights the process granted: a process that grants the query right alone
/// opens, its look is `Unknown` (no `SYNCHRONIZE`), and its kill is the OS's denial (no
/// `PROCESS_TERMINATE`) and kills nothing.
///
/// Mutant: `open_pid` takes the handle to hold rights it was not granted (`CREATE_PROCESS_ACCESS`):
/// the refused kill reads as an exit.
#[cfg(windows)]
#[skuld::test]
fn open_pid_of_a_query_only_process_keeps_its_granted_rights() {
    let Some(done) = crate::test_own_process::own_process(
        crate::test_own_process::test_path!(open_pid_of_a_query_only_process_keeps_its_granted_rights),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let child = crate::identity::windows_fixture::spawn_query_only(&done);
    let p = Process::open_pid(child.pid())
        .expect("QUERY alone opens")
        .expect("a live process opens");

    assert_eq!(p.is_alive(), Liveness::Unknown);
    let Err(Error::Io(io)) = p.kill() else {
        panic!("a kill without PROCESS_TERMINATE must be Io");
    };
    assert_eq!(
        io.raw_os_error(),
        Some(windows::Win32::Foundation::ERROR_ACCESS_DENIED.0 as i32),
        "{io:?}"
    );
    assert!(child.is_running(), "nothing killed it");
}

/// `kill_tree` kills the root through the handle the `Process` holds, not through a second open of
/// its identity: the held fake is sent the one `SIGKILL`. On Unix the sends log shows none by
/// identity, and the live process the fake stands in front of still runs, which a kill by its number
/// or identity would end.
///
/// Gap: on Windows no row shows the real root was not killed by its identity, because the walk's
/// console-host kill ends the root either way.
///
/// Mutant: the walk kills the root by its identity.
#[skuld::test]
fn kill_tree_sends_the_roots_kill_through_the_held_handle() {
    use crate::os_process::fake::{Answer, FakeProcess};
    use crate::signal::{Sent, Sig};

    let (child, _stdin) = crate::test_child::held_uncontained_blocker(true);
    let id = child.id().expect(crate::test_child::IDENTITY_READ);
    // The kill is delivered, so the call waits for the root through the same handle: it states its exit.
    let fake = FakeProcess::new([Answer::Exited]).signals([Ok(Sent::Delivered)]);
    let held = Process {
        id,
        os: crate::os_process::ProcessHandle::new(Box::new(fake.clone())),
    };

    #[cfg(unix)]
    let sends = crate::send_log::Capture::start();

    held.kill_tree_with("kill_tree", &crate::identity::HostKernel, None)
        .expect("the held handle took the kill and the root has no descendant");

    // A walk that killed the root by its identity would send the held handle nothing. (On Windows the
    // real root's own state is not asserted: the walk also kills its console host, which ends the
    // root of its own accord.)
    assert_eq!(fake.signal_calls(), vec![Sig::Kill]);
    // On Unix the root was sent nothing by its identity, and the real root still runs: its kill went
    // to the fake handle.
    #[cfg(unix)]
    {
        assert_eq!(sends.entries(), vec![], "the root was sent a signal by its identity");
        assert!(
            child.try_wait().expect("look at the live process").is_none(),
            "the real root exited (a kill by its number or identity would do this)"
        );
    }
}

/// `send_kill_tree` sends the root its kill through the held handle and does not wait for it: the held
/// fake states no look at the root, so a look would panic.
///
/// Mutant: `send_kill_tree` waits for the root.
#[skuld::test]
fn send_kill_tree_sends_the_roots_kill_and_waits_for_nothing() {
    use crate::os_process::fake::FakeProcess;
    use crate::signal::{Sent, Sig};

    let (child, _stdin) = crate::test_child::held_uncontained_blocker(true);
    let id = child.id().expect(crate::test_child::IDENTITY_READ);
    let fake = FakeProcess::new([]).signals([Ok(Sent::Delivered)]);
    let held = Process {
        id,
        os: crate::os_process::ProcessHandle::new(Box::new(fake.clone())),
    };

    held.send_kill_tree_with(&crate::identity::HostKernel)
        .expect("the held handle took the kill and the root has no descendant");

    assert_eq!(fake.signal_calls(), vec![Sig::Kill]);
    assert_eq!(fake.looks(), 0, "the call looked at the root it sent its kill to");
}

/// [`tokio::Process::send_kill_tree`](crate::tokio::Process::send_kill_tree) sends as the sync one does:
/// the held fake states no look at the root, so a look would panic.
///
/// Mutant: the async `send_kill_tree` waits (it calls `kill_tree`).
#[cfg(feature = "tokio")]
#[skuld::test]
fn a_tokio_send_kill_tree_sends_the_roots_kill_and_waits_for_nothing() {
    use crate::os_process::fake::FakeProcess;
    use crate::signal::{Sent, Sig};

    let (child, _stdin) = crate::test_child::held_uncontained_blocker(true);
    let id = child.id().expect(crate::test_child::IDENTITY_READ);
    let fake = FakeProcess::new([]).signals([Ok(Sent::Delivered)]);
    let held = crate::tokio::Process::from(Process {
        id,
        os: crate::os_process::ProcessHandle::new(Box::new(fake.clone())),
    });

    held.send_kill_tree()
        .expect("the held handle took the kill and the root has no descendant");

    assert_eq!(fake.signal_calls(), vec![Sig::Kill]);
    assert_eq!(fake.looks(), 0, "the call looked at the root it sent its kill to");
}

/// With time left, `kill_tree_timeout` waits for what its kill reached, as `kill_tree` does: the held fake states a
/// root running at its first look and gone at the next, the call blocks between the two and answers `Ok`, and no
/// block is armed for longer than the timeout. The root stands for what the kill reached, because no test can hold
/// a real member once its `SIGKILL` is sent.
///
/// Mutants: the deadline is dropped (a block is armed for ever); a set deadline counts as passed (`TimedOut`).
#[skuld::test]
fn process_kill_tree_timeout_with_time_left_waits_for_what_the_kill_reached() {
    use crate::os_process::fake::{Answer, FakeProcess};
    use crate::signal::{Sent, Sig};

    let timeout = std::time::Duration::from_secs(3600);
    let (child, _stdin) = crate::test_child::held_uncontained_blocker(true);
    let id = child.id().expect(crate::test_child::IDENTITY_READ);
    let fake = FakeProcess::new([Answer::Running, Answer::Exited]).signals([Ok(Sent::Delivered)]);
    let held = Process {
        id,
        os: crate::os_process::ProcessHandle::new(Box::new(fake.clone())),
    };
    crate::wait::block_probe::take();

    held.kill_tree_timeout(timeout)
        .expect("what the kill reached exited within the timeout");

    let armed = crate::wait::block_probe::take();
    assert!(
        !armed.is_empty() && armed.iter().all(|armed| armed.is_some_and(|armed| armed <= timeout)),
        "the call blocked, armed within the timeout: {armed:?}"
    );
    assert_eq!(fake.signal_calls(), vec![Sig::Kill]);
    assert_eq!(fake.looks(), 2, "the call waited until the root's exit showed");
}

/// [`process_kill_tree_timeout_with_time_left_waits_for_what_the_kill_reached`] for
/// [`tokio::Process`](crate::tokio::Process). What the awaited wait is armed for is read where each platform reports
/// it: the timer on Unix, the registered wait's reads of the time left on Windows.
///
/// Mutants: the async call passes no deadline (no timer is armed; an unbounded read); a set deadline counts as
/// passed (`TimedOut`).
#[cfg(feature = "tokio")]
#[skuld::test]
async fn tokio_process_kill_tree_timeout_with_time_left_waits_for_what_the_kill_reached() {
    use crate::os_process::fake::{Answer, FakeProcess};
    use crate::signal::{Sent, Sig};

    crate::tokio::test_runtime::assert_current_thread();
    let timeout = std::time::Duration::from_secs(3600);
    let (child, _stdin) = crate::test_child::held_uncontained_blocker(true);
    let id = child.id().expect(crate::test_child::IDENTITY_READ);
    let fake = FakeProcess::new([Answer::Running, Answer::Exited]).signals([Ok(Sent::Delivered)]);
    let held = crate::tokio::Process::from(Process {
        id,
        os: crate::os_process::ProcessHandle::new(Box::new(fake.clone())),
    });
    let (tx, rx) = std::sync::mpsc::channel();
    #[cfg(unix)]
    let _seam = crate::tokio::wait::armed_deadline_seam::install(tx);
    #[cfg(windows)]
    let _log = crate::wait::read_probe::install(tx);
    #[cfg(unix)]
    let before = crate::tokio::wait::tokio_now();

    held.kill_tree_timeout(timeout)
        .await
        .expect("what the kill reached exited within the timeout");

    let armed: Vec<_> = rx.try_iter().collect();
    #[cfg(unix)]
    {
        use crate::tokio::wait::armed_deadline_seam::Armed;

        assert!(!armed.is_empty(), "no timer was armed");
        let after = crate::tokio::wait::tokio_now();
        let within = before + timeout..=after + timeout;
        assert!(
            armed
                .iter()
                .all(|armed| matches!(armed, Armed::At(at) if within.contains(at))),
            "every timer was armed at the call's deadline: {armed:?}"
        );
    }
    #[cfg(windows)]
    {
        use crate::wait::read_probe::Event;

        let left: Vec<_> = armed.iter().map(|Event::Read { remaining, .. }| *remaining).collect();
        assert!(
            !left.is_empty() && left.iter().all(|left| left.is_some_and(|left| left <= timeout)),
            "every wait was bounded by the timeout: {left:?}"
        );
    }
    assert_eq!(fake.signal_calls(), vec![Sig::Kill]);
    assert_eq!(fake.looks(), 2, "the call waited until the root's exit showed");
}

/// The root a `kill_tree_timeout` test holds: a fake over a real process's identity, so the walk finds the root
/// and its kill goes to the fake. The child and its stdin end are kept to the test's end.
pub(super) fn held_root(fake: &crate::os_process::fake::FakeProcess) -> (Process, crate::Child, crate::PipeWriter) {
    let (child, stdin) = crate::test_child::held_uncontained_blocker(true);
    let id = child.id().expect(crate::test_child::IDENTITY_READ);
    let held = Process {
        id,
        os: crate::os_process::ProcessHandle::new(Box::new(fake.clone())),
    };
    (held, child, stdin)
}

/// A timeout of zero is the call's expiry at once: the kill is sent, the root is looked at once with no block, and
/// the answer is `TimedOut` naming it.
///
/// Mutants: the deadline is dropped (the call blocks, then looks a second time, which the fake refuses); the kill is
/// skipped at a passed deadline (no `Sig::Kill`).
#[skuld::test]
fn process_kill_tree_timeout_of_zero_sends_the_kill_and_looks_once() {
    use crate::os_process::fake::{Answer, FakeProcess};
    use crate::signal::{Sent, Sig};

    let fake = FakeProcess::new([Answer::Running]).signals([Ok(Sent::Delivered)]);
    let (held, _child, _stdin) = held_root(&fake);
    crate::wait::block_probe::take();

    let answer = held.kill_tree_timeout(std::time::Duration::ZERO);

    let Err(Error::TimedOut { members, .. }) = &answer else {
        panic!("the root was running at the one look: {answer:?}");
    };
    assert_eq!(members.last(), Some(&held.id()), "the root, waited for last, is named");
    assert_eq!(fake.signal_calls(), vec![Sig::Kill], "the kill is always sent");
    assert_eq!(fake.looks(), 1, "one look");
    assert_eq!(crate::wait::block_probe::take(), [], "and no block");
}

/// A root still running when the deadline passes during the wait is `TimedOut` naming it, after one more look. The
/// clock is frozen and each block moves it on by what it is armed for, so the wait is armed for the whole timeout
/// and ends exactly at the deadline.
///
/// Mutants: the deadline is dropped (the block is armed for ever, and the clock does not move); the call answers
/// `TimedOut` without the look after the deadline (one look).
#[skuld::test]
fn process_kill_tree_timeout_that_runs_out_in_the_wait_names_the_root_still_running() {
    use crate::os_process::fake::{Answer, FakeProcess};
    use crate::signal::{Sent, Sig};
    use crate::wait::block_probe;
    use crate::wait::test_clock::{advance, FrozenClockGuard};

    let timeout = std::time::Duration::from_secs(10);
    let fake = FakeProcess::new([Answer::Running, Answer::Running]).signals([Ok(Sent::Delivered)]);
    let (held, _child, _stdin) = held_root(&fake);
    let (_clock, _) = FrozenClockGuard::install();
    let _blocks = block_probe::on_each_block(|block| {
        if let Some(armed) = block.armed {
            advance(armed);
        }
    });
    block_probe::take();

    let answer = held.kill_tree_timeout(timeout);

    let blocks = block_probe::take();
    assert_eq!(
        blocks.first(),
        Some(&Some(timeout)),
        "the first wait is armed for the whole timeout: {answer:?}"
    );
    let Err(Error::TimedOut { members, .. }) = &answer else {
        panic!("the root was running when the timeout ran out: {answer:?}");
    };
    assert_eq!(members.last(), Some(&held.id()), "the root, waited for last, is named");
    assert_eq!(fake.signal_calls(), vec![Sig::Kill]);
    // Windows: a descendant the walk found has the first block, and the root gets its one look at the passed deadline.
    #[cfg(unix)]
    {
        assert_eq!(blocks, [Some(timeout)], "one wait, for the root");
        assert_eq!(fake.looks(), 2, "a look after the block, at the deadline");
    }
}

/// A timeout too large for the clock is no bound: the wait is armed for ever and ends on the root's exit.
///
/// Mutants: the deadline is a far instant (a block is armed for a time); the overflow counts as a passed deadline
/// (`TimedOut`).
#[skuld::test]
fn process_kill_tree_timeout_too_large_for_the_clock_is_no_bound() {
    use crate::os_process::fake::{Answer, FakeProcess};
    use crate::signal::Sent;

    let fake = FakeProcess::new([Answer::Running, Answer::Exited]).signals([Ok(Sent::Delivered)]);
    let (held, _child, _stdin) = held_root(&fake);
    crate::wait::block_probe::take();

    held.kill_tree_timeout(std::time::Duration::MAX)
        .expect("the root exited, and the timeout bounded nothing");

    let armed = crate::wait::block_probe::take();
    assert!(
        !armed.is_empty() && armed.iter().all(Option::is_none),
        "every block was unbounded: {armed:?}"
    );
    assert_eq!(fake.looks(), 2);
}

/// [`process_kill_tree_timeout_of_zero_sends_the_kill_and_looks_once`] for [`tokio::Process`](crate::tokio::Process).
///
/// Mutants: the async call drops the deadline (a second look, which the fake refuses); the kill is skipped at a
/// passed deadline.
#[cfg(feature = "tokio")]
#[skuld::test]
async fn tokio_process_kill_tree_timeout_of_zero_sends_the_kill_and_looks_once() {
    use crate::os_process::fake::{Answer, FakeProcess};
    use crate::signal::{Sent, Sig};

    crate::tokio::test_runtime::assert_current_thread();
    let fake = FakeProcess::new([Answer::Running]).signals([Ok(Sent::Delivered)]);
    let (held, _child, _stdin) = held_root(&fake);
    let id = held.id();
    let held = crate::tokio::Process::from(held);

    let answer = held.kill_tree_timeout(std::time::Duration::ZERO).await;

    let Err(Error::TimedOut { members, .. }) = &answer else {
        panic!("the root was running at the one look: {answer:?}");
    };
    assert_eq!(members.last(), Some(&id), "the root, waited for last, is named");
    assert_eq!(fake.signal_calls(), vec![Sig::Kill], "the kill is always sent");
    assert_eq!(fake.looks(), 1, "one look");
}

/// A timer that runs out under the awaited wait ends it with a look at the deadline: `TimedOut` naming the root.
/// The runtime's clock is paused and the fake's wait held, and the call is polled by hand, so it is read parked on its
/// timer before the clock is moved by the timeout.
///
/// Mutants: the async call passes no deadline (nothing is armed); the timer is armed for another instant.
#[cfg(all(feature = "tokio", unix))]
#[skuld::test(runtime = crate::tokio::test_runtime::paused)]
async fn tokio_process_kill_tree_timeout_that_runs_out_in_the_wait_names_the_root_still_running() {
    use std::future::Future as _;
    use std::task::{Context, Poll, Waker};

    use crate::os_process::fake::{Answer, FakeProcess};
    use crate::signal::{Sent, Sig};
    use crate::tokio::wait::armed_deadline_seam::{install, Armed};

    let timeout = std::time::Duration::from_secs(10);
    let fake = FakeProcess::new([Answer::Running, Answer::Running])
        .signals([Ok(Sent::Delivered)])
        .held_until_woken();
    let (held, _child, _stdin) = held_root(&fake);
    let id = held.id();
    let held = crate::tokio::Process::from(held);
    let (tx, rx) = std::sync::mpsc::channel();
    let _seam = install(tx);
    let start = crate::tokio::wait::tokio_now();
    let mut call = std::pin::pin!(held.kill_tree_timeout(timeout));
    let mut cx = Context::from_waker(Waker::noop());

    assert!(call.as_mut().poll(&mut cx).is_pending(), "the held root is running");
    assert_eq!(
        rx.try_iter().collect::<Vec<_>>(),
        [Armed::At(start + timeout)],
        "the wait is parked on a timer at the deadline"
    );
    ::tokio::time::advance(timeout).await;
    let Poll::Ready(answer) = call.as_mut().poll(&mut cx) else {
        panic!("the timer ran out, and the call ends with one look");
    };

    let Err(Error::TimedOut { members, .. }) = &answer else {
        panic!("the root was running when the timeout ran out: {answer:?}");
    };
    assert_eq!(members.last(), Some(&id), "the root, waited for last, is named");
    assert_eq!(fake.signal_calls(), vec![Sig::Kill]);
    assert_eq!(fake.looks(), 2, "a look at the deadline");
}

/// [`process_kill_tree_timeout_too_large_for_the_clock_is_no_bound`] for [`tokio::Process`](crate::tokio::Process).
/// What the awaited wait is armed for is read where each platform reports it: the timer on Unix, the registered
/// wait's reads of the time left on Windows.
///
/// Mutants: the async deadline for a timeout past the clock is a far instant (a timer is armed; a read says a time);
/// it is a passed deadline (`TimedOut`).
#[cfg(feature = "tokio")]
#[skuld::test]
async fn tokio_process_kill_tree_timeout_too_large_for_the_clock_is_no_bound() {
    use crate::os_process::fake::{Answer, FakeProcess};
    use crate::signal::Sent;

    crate::tokio::test_runtime::assert_current_thread();
    let fake = FakeProcess::new([Answer::Running, Answer::Exited]).signals([Ok(Sent::Delivered)]);
    let (held, _child, _stdin) = held_root(&fake);
    let held = crate::tokio::Process::from(held);
    let (tx, rx) = std::sync::mpsc::channel();
    #[cfg(unix)]
    let _seam = crate::tokio::wait::armed_deadline_seam::install(tx);
    #[cfg(windows)]
    let _log = crate::wait::read_probe::install(tx);

    held.kill_tree_timeout(std::time::Duration::MAX)
        .await
        .expect("the root exited, and the timeout bounded nothing");

    let armed: Vec<_> = rx.try_iter().collect();
    #[cfg(unix)]
    assert_eq!(armed, [], "no timer is armed");
    #[cfg(windows)]
    {
        use crate::wait::read_probe::Event;

        assert!(!armed.is_empty(), "the wait reads the clock");
        assert!(
            armed.iter().all(|Event::Read { remaining, .. }| remaining.is_none()),
            "every wait is unbounded: {armed:?}"
        );
    }
    assert_eq!(fake.looks(), 2);
}

const HOUR: std::time::Duration = std::time::Duration::from_secs(3600);

/// A fake that has exited at every look and takes every signal: only the code under test decides how many of each
/// it makes.
fn exited_at_every_look() -> crate::os_process::fake::FakeProcess {
    use crate::os_process::fake::{Answer, FakeProcess};
    use crate::signal::Sent;

    FakeProcess::new([Answer::Exited; 32]).signals((0..32).map(|_| Ok(Sent::Delivered)))
}

/// The exit one call saw through the handle is not looked for by the next call, which sends the root nothing. What a
/// tree call answers over an exited root is not asserted: the walk decides it.
///
/// Mutants: a look records nothing; a wait records nothing; a send, a look or a wait does not ask the record.
#[skuld::test]
fn the_exit_one_call_saw_is_not_looked_for_and_nothing_is_sent_by_the_next() {
    type Call = (&'static str, fn(&Process));
    let sees: [Call; 4] = [
        ("wait", |p| p.wait().expect("wait")),
        ("a zero wait_timeout", |p| {
            assert!(p.wait_timeout(std::time::Duration::ZERO).expect("wait_timeout"))
        }),
        ("is_alive", |p| assert_eq!(p.is_alive(), Liveness::Dead)),
        ("kill_tree", |p| {
            p.kill_tree().expect("the root took its kill and exited")
        }),
    ];
    let after: [Call; 11] = [
        ("wait", |p| p.wait().expect("it has exited")),
        ("wait_timeout", |p| {
            assert!(p.wait_timeout(HOUR).expect("it has exited"))
        }),
        ("a zero wait_timeout", |p| {
            assert!(p.wait_timeout(std::time::Duration::ZERO).expect("it has exited"))
        }),
        ("is_alive", |p| assert_eq!(p.is_alive(), Liveness::Dead)),
        ("kill", |p| p.kill().expect("it has exited")),
        ("terminate", |p| drop(p.terminate())),
        ("graceful_shutdown", |p| drop(p.graceful_shutdown(HOUR))),
        ("kill_tree", |p| drop(p.kill_tree())),
        ("send_kill_tree", |p| drop(p.send_kill_tree())),
        ("terminate_tree", |p| drop(p.terminate_tree())),
        ("graceful_shutdown_tree", |p| drop(p.graceful_shutdown_tree(HOUR))),
    ];
    for (seen_by, see) in sees {
        let fake = exited_at_every_look();
        let (held, _child, _stdin) = held_root(&fake);

        see(&held);

        assert_eq!(fake.looks(), 1, "{seen_by} looks once");
        let signals = fake.signal_calls();
        for (call, make) in after {
            make(&held);
            assert_eq!(fake.looks(), 1, "{call} after {seen_by}: looked again");
            assert_eq!(fake.signal_calls(), signals, "{call} after {seen_by}: sent a signal");
        }
    }
}

/// [`the_exit_one_call_saw_is_not_looked_for_and_nothing_is_sent_by_the_next`] for the awaited calls of
/// [`tokio::Process`](crate::tokio::Process).
///
/// Mutants: the awaited waits go past the handle's record to the process below it.
#[cfg(feature = "tokio")]
#[skuld::test]
async fn tokio_the_exit_one_call_saw_is_not_looked_for_and_nothing_is_sent_by_the_next() {
    for seen_by in ["wait", "a zero wait_timeout", "kill_tree"] {
        let fake = exited_at_every_look();
        let (held, _child, _stdin) = held_root(&fake);
        let held = crate::tokio::Process::from(held);

        match seen_by {
            "wait" => held.wait().await.expect("wait"),
            "kill_tree" => held.kill_tree().await.expect("the root took its kill and exited"),
            _ => assert!(held
                .wait_timeout(std::time::Duration::ZERO)
                .await
                .expect("wait_timeout")),
        }

        assert_eq!(fake.looks(), 1, "{seen_by} looks once");
        let signals = fake.signal_calls();
        let unchanged = |call: &str| {
            assert_eq!(fake.looks(), 1, "{call} after {seen_by}: looked again");
            assert_eq!(fake.signal_calls(), signals, "{call} after {seen_by}: sent a signal");
        };
        held.wait().await.expect("it has exited");
        unchanged("wait");
        assert!(held.wait_timeout(HOUR).await.expect("it has exited"));
        unchanged("wait_timeout");
        drop(held.graceful_shutdown(HOUR).await);
        unchanged("graceful_shutdown");
        drop(held.kill_tree().await);
        unchanged("kill_tree");
        drop(held.kill_tree_timeout(HOUR).await);
        unchanged("kill_tree_timeout");
        drop(held.graceful_shutdown_tree(HOUR).await);
        unchanged("graceful_shutdown_tree");
    }
}

/// A kill that finds the root's exit begun, and not finished, still waits for the root.
///
/// Mutant: a send answered `Exited` is recorded as an exit that was seen (no look).
#[skuld::test]
fn a_kill_tree_that_finds_the_exit_begun_still_waits_for_the_root() {
    use crate::os_process::fake::{Answer, FakeProcess};
    use crate::signal::{Sent, Sig};

    let fake = FakeProcess::new([Answer::Running, Answer::Exited]).signals([Ok(Sent::Exited { seen: false })]);
    let (held, _child, _stdin) = held_root(&fake);

    held.kill_tree().expect("the root finished its exit");

    assert_eq!(fake.signal_calls(), [Sig::Kill]);
    assert_eq!(fake.looks(), 2, "the call waited until the root's exit showed");
}

/// [`a_kill_tree_that_finds_the_exit_begun_still_waits_for_the_root`] for
/// [`tokio::Process`](crate::tokio::Process).
#[cfg(feature = "tokio")]
#[skuld::test]
async fn tokio_a_kill_tree_that_finds_the_exit_begun_still_waits_for_the_root() {
    use crate::os_process::fake::{Answer, FakeProcess};
    use crate::signal::{Sent, Sig};

    let fake = FakeProcess::new([Answer::Running, Answer::Exited]).signals([Ok(Sent::Exited { seen: false })]);
    let (held, _child, _stdin) = held_root(&fake);
    let held = crate::tokio::Process::from(held);

    held.kill_tree().await.expect("the root finished its exit");

    assert_eq!(fake.signal_calls(), [Sig::Kill]);
    assert_eq!(fake.looks(), 2, "the call waited until the root's exit showed");
}

/// A walk's kill that the root refuses, and whose look then finds the root exited, reached it: it was sent, whatever the
/// handle has recorded by the time the reach is read.
///
/// Mutant: the reach is told from the handle's record after the send.
#[skuld::test]
fn a_walks_kill_reached_a_root_whose_exit_the_look_after_its_refusal_recorded() {
    use crate::containment::RootReach;
    use crate::os_process::fake::{Answer, FakeProcess};
    use crate::signal::Sig;

    let fake = FakeProcess::new([Answer::Exited]).signals([Err(std::io::ErrorKind::PermissionDenied.into())]);
    let (held, _child, _stdin) = held_root(&fake);

    let (_, wait) =
        crate::containment::treewalk::hard_kill(&crate::identity::HostKernel, held.id(), Some(&held)).split();

    assert_eq!(fake.signal_calls(), [Sig::Kill]);
    assert!(held.os.exit().is_seen(), "the look recorded the exit");
    assert_eq!(wait.root_reach(), RootReach::Reached);
}

/// [`a_walks_kill_reached_a_root_whose_exit_the_look_after_its_refusal_recorded`], for the root's own kill after a walk
/// that found no root's tree: it makes the exit certain.
///
/// Mutant: what the kill did is told from the handle's record after the send.
#[skuld::test]
fn a_trees_kill_makes_certain_an_exit_that_the_look_after_its_refusal_recorded() {
    use crate::containment::dispatch::TreeKillOutcome;
    use crate::containment::fake::FakeContains;
    use crate::containment::{Call, Containment, KillTree, Mechanism, Tree};
    use crate::os_process::fake::{Answer, FakeProcess};
    use crate::signal::Sig;

    let fake = FakeProcess::new([Answer::Exited]).signals([Err(std::io::ErrorKind::PermissionDenied.into())]);
    let (held, _child, _stdin) = held_root(&fake);
    let unread = Error::Io(std::io::Error::other("the walk was not made"));
    let (walk, _) = FakeContains::new(Containment::TreeWalk, false);
    let tree = Tree::contained(Mechanism::Fake(
        walk.answering_kills([TreeKillOutcome::Unwalked(unread)]),
    ));
    let call = Call {
        walk: None,
        walk_follows: &|| false,
    };

    _ = tree.kill(Some(&held), call, KillTree::SendOnly);

    assert_eq!(fake.signal_calls(), [Sig::Kill]);
    assert!(held.os.exit().is_seen(), "the look recorded the exit");
    assert!(held.os.exit().is_certain(), "the kill found the exit begun");
}

/// What a kill records of the root's exit: certain once a `SIGKILL` was delivered or found the exit begun, or a tree's
/// kill found the root ended, and seen only by a look. A `SIGTERM` makes nothing certain.
///
/// Mutants: a kill records nothing; every signal records; a sweep records nothing of its own; a kill records the exit
/// as seen.
#[skuld::test]
fn a_kill_records_the_exit_as_certain_and_only_a_look_records_it_as_seen() {
    use std::io::ErrorKind::PermissionDenied;

    use crate::os_process::fake::{Answer, FakeProcess, SignalAnswer};
    use crate::signal::Sent;

    let kill: fn(&Process) = |p| drop(p.kill());
    let send_kill_tree: fn(&Process) = |p| drop(p.send_kill_tree());
    let terminate: fn(&Process) = |p| drop(p.terminate());
    // The call, what its send is answered, whether the exit is then certain, and whether it was seen.
    type Row = (&'static str, fn(&Process), SignalAnswer, bool, bool);
    let rows: [Row; 7] = [
        ("a delivered kill", kill, Ok(Sent::Delivered), true, false),
        (
            "a kill that found the exit begun",
            kill,
            Ok(Sent::Exited { seen: false }),
            true,
            false,
        ),
        ("a kill that found it gone", kill, Ok(Sent::Gone), false, false),
        ("a refused kill", kill, Err(PermissionDenied.into()), false, false),
        (
            "a tree kill that found it gone",
            send_kill_tree,
            Ok(Sent::Gone),
            true,
            false,
        ),
        (
            "a refused tree kill whose look found it exited",
            send_kill_tree,
            Err(PermissionDenied.into()),
            true,
            true,
        ),
        ("a terminate", terminate, Ok(Sent::Delivered), false, false),
    ];
    for (row, call, answer, certain, seen) in rows {
        let fake = FakeProcess::new([Answer::Exited]).signals([answer]);
        let (held, _child, _stdin) = held_root(&fake);

        call(&held);

        assert_eq!(held.os.exit().is_certain(), certain, "{row}: certain");
        assert_eq!(held.os.exit().is_seen(), seen, "{row}: seen");
    }
}
