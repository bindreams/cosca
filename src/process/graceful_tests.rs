//! Unit tests for the foreign graceful trio's watch-failure ordering (the fault seam is
//! pub(crate), unreachable from tests/). Unix-only: both foreign soft ops are `Unsupported`
//! on Windows before any watch runs. The foreign surface is non-reaping, so the Child twins'
//! reap discriminator (`!id.exists()`) does not exist here; instead the child IGNORES
//! `SIGTERM`, making the escalation's `SIGKILL` the only signal that can terminate it — the
//! owned std handle's reaped status proves the escalation ran despite the watch error.
#![cfg(unix)]

use std::io::Read;
use std::os::unix::process::ExitStatusExt;
use std::time::Duration;

use crate::graceful_hooks::{at, release_at, HookPoint};
use crate::process::process_tests::held_root;
use crate::send_log::Capture;
use crate::test_child::foreign::{self, survivor_tree, tree_of};
use crate::test_child::{blocker, StdChild};
use crate::wait::fault;

/// A std child that ignores `SIGTERM` (`trap '' TERM` before `exec`; an ignored disposition
/// survives the exec) and blocks on the piped stdin the returned `std::process::Child` holds. The
/// readiness byte on stdout proves the trap is installed before any signal is sent.
///
/// A test that never sends `SIGKILL` cannot hang on it: `std::process::Child::wait` closes that
/// stdin before waiting, so the stranded `cat` exits 0 at once and fails the `SIGKILL` assertion.
/// Taking the stdin out of the `Child`, or reaping through another handle, would lose that EOF.
fn spawn_term_ignoring_blocker() -> StdChild {
    // Held for the fork itself: a fork landing while a `fdmarker_tests.rs` test's marker write
    // end is transiently open would inherit it into this not-yet-`exec`'d process, and a
    // concurrent sweep could then find and SIGKILL it — see that module's docs.
    let mut child = StdChild::spawn(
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

// A watch failure must not strand the foreign process between the soft signal and the
// escalation: the kill still runs, then the watch error surfaces. A wait that returned the error
// first would leave the SIGTERM-ignoring child alive.
#[skuld::test]
fn foreign_graceful_lone_watch_error_still_escalates() {
    let mut child = spawn_term_ignoring_blocker();
    let p = crate::Process::open_pid(child.id()).expect("open").expect("running");
    fault::set_force_watch_error(true);
    let err = p
        .graceful_shutdown(Duration::from_secs(30))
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

// The TREE twin of the same invariant: the hard sweep must still run after a watch failure
// (the old shape propagated it before `kill_tree`, stranding the whole tree). A tree of one
// suffices — the ordering, not the walk's reach, is under test (tests/graceful.rs covers reach).
#[skuld::test]
fn foreign_graceful_tree_watch_error_still_sweeps() {
    let mut child = spawn_term_ignoring_blocker();
    let p = crate::Process::open_pid(child.id()).expect("open").expect("running");
    fault::set_force_watch_error(true);
    let err = p
        .graceful_shutdown_tree(Duration::from_secs(30))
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

// `terminate_tree` sends `SIGTERM` to the root and to its descendant. The send record is asserted
// before anything waits, so a call that sent nothing fails there, and nothing is released that
// could race the signal.
//
// Mutants: `terminate_tree` sends nothing; sends another signal; stops at the root.
#[skuld::test]
fn foreign_terminate_tree_sigterms_the_root_and_its_descendant() {
    let tree = foreign::blocked_tree();
    let p = crate::Process::open_pid(tree.root.id())
        .expect("open")
        .expect("running");
    let sends = Capture::start();
    p.terminate_tree().expect("terminate_tree");
    foreign::assert_tree_sigtermed(&sends, tree.root.id(), tree.grandchild);
    tree.assert_died_of_sigterm();
}

// A walk that finds a live root and a live member, and whose every send fails, is `Ok`: a failed send is
// only warned of, and a send that reached no process is no error. Both sends are attempted (recorded),
// and the kernel refuses each.
//
// Mutant: `terminate_tree_with` answers a `StopError` whenever the walk's outcome is `NotSent`.
#[skuld::test]
fn foreign_terminate_tree_whose_every_send_fails_is_ok() {
    let tree = foreign::blocked_tree();
    let p = crate::Process::open_pid(tree.root.id())
        .expect("open")
        .expect("running");
    let sends = Capture::start();
    let refused = crate::signal::seams::refuse_kills();

    let answer = p.terminate_tree();
    drop(refused);

    answer.expect("a walk whose every send failed is Ok");
    foreign::assert_tree_sigtermed(&sends, tree.root.id(), tree.grandchild);
}

// The graceful path of the tree shutdown: the walk's `SIGTERM`s are asserted at `AfterTerminate`,
// inside the call, so the root must leave to the soft signal, not to the sweep.
//
// Mutants: `terminate_tree` sends nothing; `graceful_shutdown_tree` skips it.
#[skuld::test]
fn foreign_graceful_shutdown_tree_graceful_path() {
    let tree = foreign::blocked_tree();
    let (root, grandchild) = (tree.root.id(), tree.grandchild);
    let p = crate::Process::open_pid(root).expect("open").expect("running");
    let sends = Capture::start();
    let _armed = at(HookPoint::AfterTerminate, move || {
        foreign::assert_tree_sigtermed(&sends, root, grandchild)
    });
    p.graceful_shutdown_tree(Duration::from_secs(30))
        .expect("graceful_shutdown_tree");
    tree.assert_died_of_sigterm();
}

// The graceful path of the lone shutdown: a blocker dies to `SIGTERM`'s default disposition within
// the grace. Its stdin is released once `terminate` returned (see `release_at`), so a `terminate`
// that sent nothing lets it exit 0 and fails the assertion instead of the grace running out first.
// A sent `SIGTERM` is already pending then, so it beats the release.
//
// Mutants: `os_process::terminate` sends nothing; `graceful_shutdown` skips it.
#[skuld::test]
fn foreign_graceful_shutdown_graceful_path() {
    let mut child = blocker();
    let p = crate::Process::open_pid(child.id()).expect("open").expect("running");
    let stdin = child.stdin.take().expect("piped stdin");
    let _release = release_at(HookPoint::AfterTerminate, stdin);
    p.graceful_shutdown(Duration::from_secs(30)).expect("graceful_shutdown");
    let status = child.wait().expect("reap");
    assert_eq!(status.signal(), Some(libc::SIGTERM), "got {status:?}");
}

// The root ends on the `SIGTERM` and a member that ignores it is left, reparented. The sweep kills the
// members the call's own walk found, by identity, waits for them, and answers `Ok`: the call's listing
// is clear. A root that was waited for as a zombie shows its own status.
//
// Mutant: the sweep walks from the exited root, finds nothing, and answers `Ok` with the member running.
#[skuld::test]
fn foreign_graceful_shutdown_tree_kills_a_member_that_ignores_the_sigterm_after_the_root_exits() {
    let mut tree = survivor_tree();
    // With the root exited, a zero grace sweeps at once instead of waiting it out for the members.
    let root = tree.child.id();
    let root_exits = at(HookPoint::AfterTerminate, move || {
        crate::test_child::wait_until_zombie(root)
    });

    tree.process
        .graceful_shutdown_tree(Duration::ZERO)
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

// The grace is every listed member's: the root exits on the `SIGTERM` at once, the leaf goes on until the
// call waits for it, and the sweep then finds nobody to kill, as the leaf's own report of the end of its
// input shows.
//
// Mutant: the grace waits for the root alone (the sweep kills the leaf, which reports no end).
#[skuld::test]
fn foreign_graceful_shutdown_tree_waits_the_grace_for_a_member_that_exits_after_the_root() {
    let mut tree = foreign::leaf_outliving_tree();
    let stdin = tree.child.stdin.take().expect("piped stdin");
    let (after_term, _blocks) = crate::test_child::end_stdin_at_the_first_wait_past_the_root(tree.child.id(), stdin);

    tree.process
        .graceful_shutdown_tree(Duration::from_secs(30))
        .expect("every member exited in the grace");

    after_term.assert_fired();
    tree.assert_the_leaf_ended_by_itself();
}

// Every sweep kills the held members by identity: when the root has exited and the
// sweep's walk cannot be made (the process table cannot be listed), the members the call's own
// `SIGTERM` walk held are killed by identity all the same. The call is an error, and nothing is left
// running.
//
// Mutant: the sweep leaves held members alone when its walk was not made.
#[cfg(target_os = "linux")]
#[skuld::test]
fn foreign_graceful_sweep_whose_walk_is_not_made_kills_the_members_its_sigterm_walk_held() {
    use crate::identity::{FakeKernel, HostKernel};
    let tree = survivor_tree();
    let kernel = std::sync::Arc::new(FakeKernel::over(&HostKernel));
    let settling = tree
        .process
        .begin_graceful(&crate::identity::spawn_kernel(std::sync::Arc::clone(&kernel)))
        .expect("the SIGTERM walk");
    crate::test_child::wait_until_zombie(tree.child.id());
    kernel.state_pids(Err(libc::EIO));

    let err = tree
        .process
        .kill_tree_settling("graceful_shutdown_tree", &settling, None)
        .expect_err("the walk was not made");

    assert!(matches!(err, crate::error::Error::Unassessable { .. }), "{err:?}");
    for member in &tree.members {
        assert_eq!(
            member.is_alive(),
            crate::identity::Liveness::Dead,
            "{member:?} was held by the SIGTERM walk and is killed by identity"
        );
    }
}

// A sweep whose walk cannot be made over a root that
// outlives the grace kills the member its `SIGTERM` walk held, which the root's child's exit reparented
// out of the root's walk, by identity. The root is left running, and the answer is the walk's own
// `Unassessable`: a retry walks from that root.
//
// Mutant: the sweep keeps the held member when its walk was not made; it kills the root.
#[cfg(target_os = "linux")]
#[skuld::test]
fn foreign_graceful_sweep_whose_walk_is_not_made_over_a_live_root_kills_the_held_member_and_leaves_the_root() {
    use crate::identity::{FakeKernel, HostKernel, Liveness};
    let tree = tree_of(crate::test_child::ROOT_OUTLIVING_THE_GRACE_ARGV);
    let middle = tree
        .process
        .id()
        .children(crate::Recursive::No)
        .expect("the root's children")
        .pop()
        .expect("the root's child");
    let middle = crate::Process::open(middle)
        .expect("open the middle")
        .expect("the middle runs");
    let kernel = std::sync::Arc::new(FakeKernel::over(&HostKernel));
    let settling = tree
        .process
        .begin_graceful(&crate::identity::spawn_kernel(std::sync::Arc::clone(&kernel)))
        .expect("the SIGTERM walk");
    middle.wait().expect("the middle exits on the SIGTERM");
    let running: Vec<_> = tree
        .members
        .iter()
        .copied()
        .filter(|member| member.is_alive() == Liveness::Alive)
        .collect();
    assert_eq!(running.len(), 1, "the member that ignores the SIGTERM runs, reparented");
    kernel.state_pids(Err(libc::EIO));

    let err = tree
        .process
        .kill_tree_settling("graceful_shutdown_tree", &settling, None)
        .expect_err("the walk was not made");

    assert!(matches!(err, crate::error::Error::Unassessable { .. }), "{err:?}");
    assert_eq!(
        running[0].is_alive(),
        Liveness::Dead,
        "the reparented member was held by the SIGTERM walk and is killed by identity"
    );
    assert_eq!(tree.process.id().is_alive(), Liveness::Alive, "the root is not killed");
    tree.process.kill().expect("end the root");
}

// A root that ignores the `SIGTERM` outlives the grace, and the `SIGTERM` ends its child, which
// reparents the member below it out of the sweep's walk from the root. The member the call's own walk
// reached is killed by identity all the same, as a `Child`'s tree does through its settlement, and the
// call is `Ok`.
//
// The call waits for the child to end before the sweep, so the member is reparented whatever the
// scheduling.
//
// Mutant: the sweep kills only what the walk from the live root finds.
#[skuld::test]
fn foreign_graceful_shutdown_tree_kills_a_member_reparented_while_the_root_outlives_the_grace() {
    let mut tree = tree_of(crate::test_child::ROOT_OUTLIVING_THE_GRACE_ARGV);
    assert_eq!(tree.members.len(), 2, "the child and the member below it");
    let reparented = crate::test_child::wait_for_the_middle_to_exit_after_the_term(tree.process.id());

    tree.process
        .graceful_shutdown_tree(Duration::ZERO)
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

// The `SIGTERM` walk of `begin_graceful` reads the process table through the kernel it is given, and a
// row stated before the call refuses it: the walk is not made, and nothing is signalled.
//
// Mutant: the walk reads through the host's kernel, lists the tree, and signals it.
#[cfg(target_os = "linux")]
#[skuld::test]
fn begin_graceful_walks_through_the_kernel_it_is_given() {
    use crate::identity::{FakeKernel, HostKernel};
    let mut child = blocker();
    let process = crate::Process::open_pid(child.id()).expect("open").expect("running");
    let kernel = std::sync::Arc::new(FakeKernel::over(&HostKernel).on_pids(Err(libc::EIO)));
    let sends = Capture::start();

    let Err(err) = process.begin_graceful(&crate::identity::spawn_kernel(std::sync::Arc::clone(&kernel))) else {
        panic!("the process table cannot be read, so the walk is not made");
    };

    assert!(matches!(err, crate::error::Error::Unassessable { .. }), "{err:?}");
    assert_eq!(sends.entries(), vec![], "nothing was signalled");
    child.kill().expect("end the root");
    child.wait().expect("reap the root");
}

// The settlement of `begin_graceful` holds the kernel the call was given, in its `Walker` as for its
// sweep: three holders of that `Arc` stand while the settlement does, the caller's, the `Walker`'s and the
// sweep's.
//
// Mutant: the `Walker` is built over a kernel of its own.
#[skuld::test]
fn begin_graceful_holds_the_kernel_it_is_given_in_the_settlement_and_its_walker() {
    let mut child = blocker();
    let process = crate::Process::open_pid(child.id()).expect("open").expect("running");
    let kernel = crate::identity::spawn_kernel(crate::identity::HostKernel);

    let Ok(settling) = process.begin_graceful(&kernel) else {
        panic!("the SIGTERM walk");
    };

    assert_eq!(std::sync::Arc::strong_count(&kernel), 3);
    drop(settling);
    assert_eq!(
        std::sync::Arc::strong_count(&kernel),
        1,
        "the settlement held every other"
    );
    child.wait().expect("reap the root");
}

// A walk from an exited root finds nothing, so `kill_tree` says it could not see the tree.
//
// Mutant: the empty walk is `Ok`.
#[skuld::test]
fn foreign_kill_tree_over_an_exited_unreaped_root_is_unassessable() {
    let mut tree = survivor_tree();
    tree.child.kill().expect("kill the root alone");
    crate::test_child::wait_until_zombie(tree.child.id());

    let err = tree
        .process
        .kill_tree()
        .expect_err("a walk from an exited root finds no member");

    assert!(matches!(err, crate::error::Error::Unassessable { .. }), "{err:?}");
}

// `terminate_tree` over an exited root whose walk finds no member is `Unassessable`, `NotSent`, and
// sends nothing.
//
// Mutants: the empty walk is `Ok`; the outcome is `Sent` or `Unknown`.
#[skuld::test]
fn foreign_terminate_tree_over_an_exited_root_with_an_empty_walk_is_unassessable_and_sends_nothing() {
    let mut child = blocker();
    let p = crate::Process::open_pid(child.id()).expect("open").expect("running");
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

/// The timeout bounds the whole call: a grace of an hour under a timeout of 10 s arms its wait for 10 s, on a frozen
/// clock that the block moves on by what it is armed for. The deadline has then passed, so the sweep is sent, the
/// root is looked at once, and the answer names it.
///
/// Mutants: the grace is not cut (its block is armed for the hour); the sweep's wait gets no deadline (a second
/// block, and `Ok`); the kill is not sent once the deadline has passed.
#[skuld::test]
fn process_graceful_shutdown_tree_timeout_cuts_the_grace_to_the_timeout() {
    use crate::os_process::fake::{Answer, FakeProcess};
    use crate::signal::{Sent, Sig};
    use crate::wait::block_probe;
    use crate::wait::test_clock::{advance, FrozenClockGuard};

    let timeout = Duration::from_secs(10);
    let (child, _stdin) = crate::test_child::held_uncontained_blocker(true);
    let id = child.id().expect(crate::test_child::IDENTITY_READ);
    let fake = FakeProcess::new([Answer::Running, Answer::Running, Answer::Running, Answer::Exited])
        .signals([Ok(Sent::Delivered), Ok(Sent::Delivered)]);
    let held = crate::Process {
        id,
        os: Box::new(fake.clone()),
    };
    let (_clock, _) = FrozenClockGuard::install();
    let _blocks = block_probe::on_each_block(|block| {
        if let Some(armed) = block.armed {
            advance(armed);
        }
    });
    block_probe::take();

    let answer = held.graceful_shutdown_tree_timeout(Duration::from_secs(3600), timeout);

    assert_eq!(
        block_probe::take(),
        [Some(timeout)],
        "the grace is cut to the timeout, and nothing blocks past it: {answer:?}"
    );
    let Err(crate::error::Error::TimedOut { members, .. }) = &answer else {
        panic!("the root was running when the timeout ran out: {answer:?}");
    };
    assert_eq!(members, &[id]);
    assert_eq!(
        fake.signal_calls(),
        [Sig::Graceful(crate::signal::Signal::Term), Sig::Kill],
        "the kill is always sent"
    );
}

/// [`process_graceful_shutdown_tree_timeout_cuts_the_grace_to_the_timeout`] for
/// [`tokio::Process`](crate::tokio::Process), on a paused runtime: the first wait is armed for the instant 10 s after
/// the call's start. The fake's waits are held, so only the timer ends the grace.
///
/// Mutants: the grace is not cut (armed for the hour); the sweep's wait gets no deadline (`Ok`).
#[cfg(feature = "tokio")]
#[skuld::test(runtime = crate::tokio::test_runtime::paused)]
async fn tokio_process_graceful_shutdown_tree_timeout_cuts_the_grace_to_the_timeout() {
    use crate::os_process::fake::{Answer, FakeProcess};
    use crate::signal::{Sent, Sig};
    use crate::tokio::wait::armed_deadline_seam::{install, Armed};

    /// The index of the sweep's look, after the grace's two.
    const SWEEP_LOOK: usize = 2;

    let timeout = Duration::from_secs(10);
    let (child, _stdin) = crate::test_child::held_uncontained_blocker(true);
    let id = child.id().expect(crate::test_child::IDENTITY_READ);
    let fake = FakeProcess::new([Answer::Running, Answer::Running, Answer::Running, Answer::Exited])
        .signals([Ok(Sent::Delivered), Ok(Sent::Delivered)])
        .held_until_woken();
    let waker = fake.clone();
    fake.on_look(move |look| {
        if look == SWEEP_LOOK {
            waker.wake();
        }
    });
    let held = crate::tokio::Process::from(crate::Process {
        id,
        os: Box::new(fake.clone()),
    });
    let (tx, rx) = std::sync::mpsc::channel();
    let _seam = install(tx);
    let start = crate::tokio::wait::tokio_now();

    let answer = held
        .graceful_shutdown_tree_timeout(Duration::from_secs(3600), timeout)
        .await;

    let armed: Vec<_> = rx.try_iter().collect();
    assert_eq!(armed, [Armed::At(start + timeout)], "{answer:?}");
    let Err(crate::error::Error::TimedOut { members, .. }) = &answer else {
        panic!("the root was running when the timeout ran out: {answer:?}");
    };
    assert_eq!(members, &[id]);
    assert_eq!(
        fake.signal_calls(),
        [Sig::Graceful(crate::signal::Signal::Term), Sig::Kill],
        "the kill is always sent"
    );
}

/// A frozen clock that each block moves on by what it is armed for: a wait ends at its deadline exactly, and the
/// blocks it made are what [`block_probe::take`](crate::wait::block_probe::take) reads.
fn clock_moved_by_its_blocks() -> (
    crate::wait::test_clock::FrozenClockGuard,
    crate::wait::block_probe::Armed,
) {
    use crate::wait::block_probe;
    use crate::wait::test_clock::{advance, FrozenClockGuard};

    let (clock, _) = FrozenClockGuard::install();
    let blocks = block_probe::on_each_block(|block| {
        if let Some(armed) = block.armed {
            advance(armed);
        }
    });
    block_probe::take();
    (clock, blocks)
}

/// A grace shorter than the timeout stays whole, and the sweep's wait gets what the timeout has left: 3 s of grace
/// under 10 s arms a block for 3 s, then the sweep's for the other 7 s, after which the root, still running, is named.
///
/// Mutants: the grace is cut to the whole timeout (the first block is armed for 10 s); the sweep's wait gets the
/// whole timeout, or a new one (its block is armed for 10 s); the sweep's wait gets no deadline (no second block).
#[skuld::test]
fn process_graceful_shutdown_tree_timeout_leaves_the_sweep_what_the_grace_left() {
    use crate::os_process::fake::{Answer, FakeProcess};
    use crate::signal::{Sent, Sig};

    let (grace, timeout) = (Duration::from_secs(3), Duration::from_secs(10));
    let fake = FakeProcess::new([Answer::Running, Answer::Running, Answer::Running, Answer::Running])
        .signals([Ok(Sent::Delivered), Ok(Sent::Delivered)]);
    let (held, _child, _stdin) = held_root(&fake);
    let (_clock, _blocks) = clock_moved_by_its_blocks();

    let answer = held.graceful_shutdown_tree_timeout(grace, timeout);

    // The frozen clock also moves on by the real time a block took, so the sweep's wait is armed for what is left
    // of the timeout less a few microseconds.
    let blocks = crate::wait::block_probe::take();
    assert!(
        matches!(blocks[..], [Some(first), Some(second)] if first == grace && second <= timeout - grace),
        "the grace whole, then at most the rest of the timeout: {blocks:?}, {answer:?}"
    );
    let Err(crate::error::Error::TimedOut { members, .. }) = &answer else {
        panic!("the root was running when the timeout ran out: {answer:?}");
    };
    assert_eq!(members.last(), Some(&held.id()), "the root is named");
    assert_eq!(
        fake.signal_calls(),
        [Sig::Graceful(crate::signal::Signal::Term), Sig::Kill]
    );
    assert_eq!(fake.looks(), 4, "two looks at the grace, two at the sweep");
}

/// A timeout equal to the grace is spent when the grace is: the kill is sent, the root is looked at once and no
/// block is made for the sweep.
///
/// Mutants: the sweep's wait gets a deadline of its own, or none (a second block).
#[skuld::test]
fn process_graceful_shutdown_tree_timeout_equal_to_the_grace_sends_the_kill_and_looks_once() {
    use crate::os_process::fake::{Answer, FakeProcess};
    use crate::signal::{Sent, Sig};

    let (grace, timeout) = (Duration::from_secs(10), Duration::from_secs(10));
    let fake = FakeProcess::new([Answer::Running, Answer::Running, Answer::Running])
        .signals([Ok(Sent::Delivered), Ok(Sent::Delivered)]);
    let (held, _child, _stdin) = held_root(&fake);
    let (_clock, _blocks) = clock_moved_by_its_blocks();

    let answer = held.graceful_shutdown_tree_timeout(grace, timeout);

    assert_eq!(
        crate::wait::block_probe::take(),
        [Some(grace)],
        "only the grace blocked: {answer:?}"
    );
    let Err(crate::error::Error::TimedOut { members, .. }) = &answer else {
        panic!("the root was running when the timeout ran out: {answer:?}");
    };
    assert_eq!(members.last(), Some(&held.id()), "the root is named");
    assert_eq!(
        fake.signal_calls(),
        [Sig::Graceful(crate::signal::Signal::Term), Sig::Kill]
    );
    assert_eq!(fake.looks(), 3, "two looks at the grace, one at the sweep");
}

/// A root that exits within the grace ends the call `Ok`, and the grace was waited for as the grace, not the
/// timeout. The sweep still runs, as for `graceful_shutdown_tree`, and a kill sent to the exited root is answered
/// `Gone`.
///
/// Mutants: the timeout is read as passed (the grace is not waited: no block); the grace is cut to nothing.
#[skuld::test]
fn process_graceful_shutdown_tree_timeout_over_a_root_that_exits_in_the_grace_is_ok() {
    use crate::os_process::fake::{Answer, FakeProcess};
    use crate::signal::{Sent, Sig};

    let (grace, timeout) = (Duration::from_secs(3), Duration::from_secs(10));
    let fake = FakeProcess::new([Answer::Running, Answer::Exited, Answer::Exited])
        .signals([Ok(Sent::Delivered), Ok(Sent::Gone)]);
    let (held, _child, _stdin) = held_root(&fake);
    let (_clock, _blocks) = clock_moved_by_its_blocks();

    held.graceful_shutdown_tree_timeout(grace, timeout)
        .expect("the root exited in the grace");

    assert_eq!(crate::wait::block_probe::take(), [Some(grace)]);
    assert_eq!(
        fake.signal_calls(),
        [Sig::Graceful(crate::signal::Signal::Term), Sig::Kill]
    );
}

/// [`process_graceful_shutdown_tree_timeout_leaves_the_sweep_what_the_grace_left`] for
/// [`tokio::Process`](crate::tokio::Process), on a paused runtime, polled by hand: each wait is read parked on its
/// timer before the clock is moved to it.
///
/// Mutants: the grace is cut to the whole timeout (the first timer is armed 10 s out); the sweep's wait gets the whole
/// timeout, or a new one (its timer is armed 13 s or 10 s after the start), or none (no second timer).
#[cfg(feature = "tokio")]
#[skuld::test(runtime = crate::tokio::test_runtime::paused)]
async fn tokio_process_graceful_shutdown_tree_timeout_leaves_the_sweep_what_the_grace_left() {
    use std::future::Future as _;
    use std::task::{Context, Poll, Waker};

    use crate::os_process::fake::{Answer, FakeProcess};
    use crate::signal::{Sent, Sig};
    use crate::tokio::wait::armed_deadline_seam::{install, Armed};

    let (grace, timeout) = (Duration::from_secs(3), Duration::from_secs(10));
    let fake = FakeProcess::new([Answer::Running, Answer::Running, Answer::Running, Answer::Running])
        .signals([Ok(Sent::Delivered), Ok(Sent::Delivered)])
        .held_until_woken();
    let (held, _child, _stdin) = held_root(&fake);
    let id = held.id();
    let held = crate::tokio::Process::from(held);
    let (tx, rx) = std::sync::mpsc::channel();
    let _seam = install(tx);
    let start = crate::tokio::wait::tokio_now();
    let mut call = std::pin::pin!(held.graceful_shutdown_tree_timeout(grace, timeout));
    let mut cx = Context::from_waker(Waker::noop());

    assert!(call.as_mut().poll(&mut cx).is_pending(), "the held root is running");
    assert_eq!(
        rx.try_iter().collect::<Vec<_>>(),
        [Armed::At(start + grace)],
        "the grace is parked on a timer at its own end"
    );
    ::tokio::time::advance(grace).await;
    assert!(call.as_mut().poll(&mut cx).is_pending(), "the held root is running");
    assert_eq!(
        rx.try_iter().collect::<Vec<_>>(),
        [Armed::At(start + timeout)],
        "the sweep's wait is parked on a timer at the call's deadline"
    );
    ::tokio::time::advance(timeout - grace).await;
    let Poll::Ready(answer) = call.as_mut().poll(&mut cx) else {
        panic!("the deadline passed, and the call ends with one look");
    };

    let Err(crate::error::Error::TimedOut { members, .. }) = &answer else {
        panic!("the root was running when the timeout ran out: {answer:?}");
    };
    assert_eq!(members.last(), Some(&id), "the root is named");
    assert_eq!(
        fake.signal_calls(),
        [Sig::Graceful(crate::signal::Signal::Term), Sig::Kill]
    );
    assert_eq!(fake.looks(), 4, "two looks at the grace, two at the sweep");
}

/// [`process_graceful_shutdown_tree_timeout_equal_to_the_grace_sends_the_kill_and_looks_once`] for
/// [`tokio::Process`](crate::tokio::Process), on a paused runtime, polled by hand.
///
/// Mutants: the sweep's wait gets a deadline of its own, or none (a second timer, and the call parks).
#[cfg(feature = "tokio")]
#[skuld::test(runtime = crate::tokio::test_runtime::paused)]
async fn tokio_process_graceful_shutdown_tree_timeout_equal_to_the_grace_sends_the_kill_and_looks_once() {
    use std::future::Future as _;
    use std::task::{Context, Poll, Waker};

    use crate::os_process::fake::{Answer, FakeProcess};
    use crate::signal::{Sent, Sig};
    use crate::tokio::wait::armed_deadline_seam::{install, Armed};

    let (grace, timeout) = (Duration::from_secs(10), Duration::from_secs(10));
    let fake = FakeProcess::new([Answer::Running, Answer::Running, Answer::Running])
        .signals([Ok(Sent::Delivered), Ok(Sent::Delivered)])
        .held_until_woken();
    let (held, _child, _stdin) = held_root(&fake);
    let id = held.id();
    let held = crate::tokio::Process::from(held);
    let (tx, rx) = std::sync::mpsc::channel();
    let _seam = install(tx);
    let start = crate::tokio::wait::tokio_now();
    let mut call = std::pin::pin!(held.graceful_shutdown_tree_timeout(grace, timeout));
    let mut cx = Context::from_waker(Waker::noop());

    assert!(call.as_mut().poll(&mut cx).is_pending(), "the held root is running");
    ::tokio::time::advance(grace).await;
    let Poll::Ready(answer) = call.as_mut().poll(&mut cx) else {
        panic!("the grace and the timeout ended together, and the sweep looks once");
    };

    assert_eq!(
        rx.try_iter().collect::<Vec<_>>(),
        [Armed::At(start + grace)],
        "only the grace armed a timer"
    );
    let Err(crate::error::Error::TimedOut { members, .. }) = &answer else {
        panic!("the root was running when the timeout ran out: {answer:?}");
    };
    assert_eq!(members.last(), Some(&id), "the root is named");
    assert_eq!(
        fake.signal_calls(),
        [Sig::Graceful(crate::signal::Signal::Term), Sig::Kill]
    );
    assert_eq!(fake.looks(), 3, "two looks at the grace, one at the sweep");
}

/// [`process_graceful_shutdown_tree_timeout_over_a_root_that_exits_in_the_grace_is_ok`] for
/// [`tokio::Process`](crate::tokio::Process), on a paused runtime.
///
/// Mutants: the timeout is read as passed (no timer is armed for the grace); the grace is cut to nothing.
#[cfg(feature = "tokio")]
#[skuld::test(runtime = crate::tokio::test_runtime::paused)]
async fn tokio_process_graceful_shutdown_tree_timeout_over_a_root_that_exits_in_the_grace_is_ok() {
    use crate::os_process::fake::{Answer, FakeProcess};
    use crate::signal::{Sent, Sig};
    use crate::tokio::wait::armed_deadline_seam::{install, Armed};

    let (grace, timeout) = (Duration::from_secs(3), Duration::from_secs(10));
    let fake = FakeProcess::new([Answer::Running, Answer::Exited, Answer::Exited])
        .signals([Ok(Sent::Delivered), Ok(Sent::Gone)]);
    let (held, _child, _stdin) = held_root(&fake);
    let held = crate::tokio::Process::from(held);
    let (tx, rx) = std::sync::mpsc::channel();
    let _seam = install(tx);
    let start = crate::tokio::wait::tokio_now();

    held.graceful_shutdown_tree_timeout(grace, timeout)
        .await
        .expect("the root exited in the grace");

    assert_eq!(rx.try_iter().collect::<Vec<_>>(), [Armed::At(start + grace)]);
    assert_eq!(
        fake.signal_calls(),
        [Sig::Graceful(crate::signal::Signal::Term), Sig::Kill]
    );
}

// The grace and the calling process =====

/// A `Process` whose tree this process is in, as the kernel handed to the call states it, and nobody is
/// signalled but what stands in for it: a send to this process's pid goes to a stand-in, which ignores
/// `SIGTERM`. The root exits on the `SIGTERM`.
#[cfg(target_os = "linux")]
pub(crate) struct AboveTheCaller {
    pub(crate) process: crate::Process,
    pub(crate) kernel: crate::identity::SpawnKernel,
    pub(crate) swept: Swept,
}

#[cfg(target_os = "linux")]
impl AboveTheCaller {
    pub(crate) fn new() -> AboveTheCaller {
        use crate::child::front_cgroup_tests::pidfd_of;
        use crate::identity::{spawn_kernel, FakeKernel, HostKernel, Key, ProcessId};
        use crate::os_process::fake::Answer;

        const ROOT_INO: u64 = 900;
        const CALLER_INO: u64 = 5;
        let caller = std::process::id();
        let root = blocker();
        let stand_in = spawn_term_ignoring_blocker();
        // The root is stated to be no child of this process, which it is.
        let stat = |pid: u32, ppid: u32| {
            format!("{pid} (x) S {ppid} {ppid} 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 1000 0 0").into_bytes()
        };
        let kernel = FakeKernel::over(&HostKernel)
            .same_view()
            .on_pids(Ok(&[root.id(), caller]))
            .on_read(&format!("{}/stat", root.id()), Ok(&stat(root.id(), 1)))
            .on_read(&format!("{caller}/stat"), Ok(&stat(caller, root.id())))
            .on_pidfd_open(root.id(), Ok(pidfd_of(root.id())))
            .on_pidfs_ino(root.id(), Ok(Some(ROOT_INO)))
            .on_pidfd_open(caller, Ok(pidfd_of(stand_in.id())))
            .on_pidfs_ino(caller, Ok(Some(CALLER_INO)));
        let fake = crate::test_child::over_fake::root_looking([Answer::Exited, Answer::Exited])
            .signals([Ok(crate::signal::Sent::Delivered), Ok(crate::signal::Sent::Delivered)]);
        AboveTheCaller {
            process: crate::Process {
                id: ProcessId::from_parts_for_test(root.id(), Key::Pidfs(ROOT_INO)),
                os: Box::new(fake),
            },
            kernel: spawn_kernel(kernel),
            swept: Swept { stand_in, _root: root },
        }
    }

    /// The tokio `Process` and the kernel of the call, and what tells whether the caller was swept.
    #[cfg(feature = "tokio")]
    pub(crate) fn into_tokio(self) -> (crate::tokio::Process, crate::identity::SpawnKernel, Swept) {
        (self.process.into(), self.kernel, self.swept)
    }
}

/// The processes that stand in for an [`AboveTheCaller`]'s.
#[cfg(target_os = "linux")]
pub(crate) struct Swept {
    /// The process whose pidfd this process's pid opens as.
    stand_in: StdChild,
    /// The process whose number the root has. Its stdin ends it.
    _root: StdChild,
}

#[cfg(target_os = "linux")]
impl Swept {
    /// The calling process was signalled as any member, by the sends of `sends`: the `SIGTERM`, then the sweep's
    /// `SIGKILL`, which ended its stand-in.
    pub(crate) fn assert_the_caller_was_swept(mut self, sends: &Capture) {
        use crate::signal::Sig;

        let caller = std::process::id();
        let sent: Vec<_> = sends.entries().into_iter().map(|(pid, sig, _)| (pid, sig)).collect();
        assert!(
            matches!(&sent[..], [first, swept @ ..] if *first == (caller, Sig::Graceful(crate::Signal::Term))
                && !swept.is_empty() && swept.iter().all(|send| *send == (caller, Sig::Kill))),
            "{sent:?}"
        );
        let status = self.stand_in.wait().expect("reap the stand-in");
        assert_eq!(status.signal(), Some(libc::SIGKILL), "{status:?}");
    }
}

// The calling process is in the tree of an ancestor. The grace does not wait for it, for it cannot exit during the
// call; the signal and the sweep treat it as any member.
//
// Mutants: the calling process is waited for (a block armed for the grace); the sweep spares it.
#[cfg(target_os = "linux")]
#[skuld::test]
fn foreign_graceful_shutdown_tree_does_not_wait_for_the_calling_process() {
    let tree = AboveTheCaller::new();
    let sends = Capture::start();
    let _blocks = crate::wait::block_probe::on_each_block(|block| {
        assert_eq!(
            block.armed, None,
            "the call waits in the grace, where only its own process runs"
        );
    });

    let answer = tree
        .process
        .shutdown_tree(&tree.kernel, Duration::from_secs(3600), None);

    answer.expect("every member was killed");
    tree.swept.assert_the_caller_was_swept(&sends);
}

/// A `Process` of this very process, whose handle is `fake`: a signal to the root goes to the fake.
pub(crate) fn of_the_caller(fake: &crate::os_process::fake::FakeProcess) -> crate::Process {
    crate::Process {
        id: crate::identity::ProcessId::current(),
        os: Box::new(fake.clone()),
    }
}

// The root is the calling process itself. The grace does not wait for it either, so the only look at it is the
// sweep's, once it was killed.
//
// Mutant: the root is waited for in the grace (a second look).
#[skuld::test]
fn foreign_graceful_shutdown_tree_of_the_calling_process_does_not_wait_for_it() {
    use crate::os_process::fake::Answer;
    use crate::signal::{Sent, Sig};

    let fake = crate::test_child::over_fake::root_looking([Answer::Exited, Answer::Exited])
        .signals([Ok(Sent::Delivered), Ok(Sent::Delivered)]);
    let process = of_the_caller(&fake);
    let kernel = crate::identity::spawn_kernel(crate::identity::HostKernel);

    let answer = process.shutdown_tree(&kernel, Duration::from_secs(3600), None);

    answer.expect("the root was killed");
    assert_eq!(
        fake.signal_calls(),
        [Sig::Graceful(crate::Signal::Term), Sig::Kill],
        "it is signalled as any root"
    );
    assert_eq!(fake.looks(), 1, "the sweep's look alone");
}

// What the walk could not read is no failure of a zero grace =====

/// A tree whose root and one member ignore `SIGTERM`, and a kernel that cannot open the member during the
/// `SIGTERM` walk (`EMFILE`), and can after it.
#[cfg(target_os = "linux")]
pub(crate) fn tree_with_a_member_the_term_walk_cannot_read() -> (
    foreign::SurvivorTree,
    std::sync::Arc<crate::identity::FakeKernel<'static>>,
    String,
) {
    use crate::child::front_cgroup_tests::pidfd_of;
    use crate::identity::{FakeKernel, HostKernel};

    let tree = tree_of(&[
        "sh",
        "-c",
        "trap '' TERM; exec 3<&0; cat <&3 3<&- >/dev/null & echo r; exec cat <&3 >/dev/null",
    ]);
    let [member] = tree.members[..] else {
        panic!("one member: {:?}", tree.members);
    };
    let stat = format!("{}/stat", member.pid());
    // The table of each walk reads the member's `stat` once, before the walk opens it.
    let kernel = FakeKernel::over(&HostKernel)
        .on_pidfd_open(member.pid(), Err(rustix::io::Errno::MFILE))
        .on_pidfd_open_after_reads(member.pid(), &stat, 2, Ok(pidfd_of(member.pid())));
    (tree, std::sync::Arc::new(kernel), stat)
}

// With no grace left when the root's wait returned, a candidate the `SIGTERM` walk could not read is no failure of
// the call: nobody would have waited for it, and the sweep reached it.
//
// Mutant: the candidate fails the call whatever is left of the grace.
#[cfg(target_os = "linux")]
#[skuld::test]
fn foreign_graceful_shutdown_tree_with_no_grace_is_ok_whatever_its_sigterm_walk_could_not_read() {
    let (mut tree, kernel, stat) = tree_with_a_member_the_term_walk_cannot_read();
    let walked = at(HookPoint::AfterTerminate, {
        let kernel = std::sync::Arc::clone(&kernel);
        move || {
            assert_eq!(
                kernel.reads_of(&stat),
                1,
                "the kernel's rows are stated for one read a walk"
            )
        }
    });

    let answer = tree
        .process
        .shutdown_tree(&crate::identity::spawn_kernel(kernel), Duration::ZERO, None);

    walked.assert_fired();
    answer.expect("the sweep killed the tree");
    assert_eq!(tree.members[0].is_alive(), crate::identity::Liveness::Dead);
    let status = tree.child.wait().expect("reap the root");
    assert_eq!(status.signal(), Some(libc::SIGKILL), "{status:?}");
}
