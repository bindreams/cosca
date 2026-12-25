//! Rows for what the async `Child` adds to the sync one it holds: its awaited teardown. What the
//! teardown decides is the sync policy's, with its own rows.

use std::future::Future as _;
use std::task::Poll;

use crate::child::drop_teardown::drop_teardown_tests::drop_while_panicking;
use crate::identity::Liveness;
use crate::os_process::fake::ReapAnswer;
use crate::test_child::{held_blocker_async, Console};

/// The async spawn tells the one spawn the async policy: the child it made carries it, so every
/// teardown of that child warns past the threshold the async side reads when the spawn starts, and
/// an `Unreaped` it hands back lets the child go. The failed-spawn arms' own pass-through is pinned
/// by the rows of `spawn/slow_teardown_*_tests`.
///
/// Mutant: `spawn_uncommitted` is given the sync policy.
#[skuld::test]
async fn the_async_spawn_hands_its_child_the_async_policy() {
    use crate::child::owned::unreaped::DropKind;
    use crate::child::spawn::policy::SpawnPolicy;

    crate::tokio::test_runtime::assert_current_thread();
    let _warn = super::fault::warn_slow_teardowns_after(std::time::Duration::ZERO);
    let (child, _stdin) = held_blocker_async(crate::Stdio::null(), Console::Hidden, |_| {}).await;

    assert_eq!(
        child.inner.policy,
        SpawnPolicy {
            teardown_warn_after: Some(std::time::Duration::ZERO),
            unreaped_drop: DropKind::LetGo,
        }
    );
}

/// A teardown future dropped at its wait settles it as a drop does: the drop blocks until the root
/// is reaped, so no child is left behind by a cancelled `status`, `output` or `read`. The first look
/// at the root's exit is stated `Running`, and nothing wakes that wait, so the teardown is pending
/// at its wait, after its kill went to the real child. Nothing failed, so nothing is warned of.
///
/// Mutants: the awaited teardown's guard does nothing when the future is dropped, leaving the child
/// killed and unreaped; the guard warns of a clean settle.
#[skuld::test]
async fn a_teardown_future_dropped_at_its_wait_settles_as_a_drop_does() {
    crate::tokio::test_runtime::assert_current_thread();
    crate::log_capture::install();
    let (mut child, _stdin) = held_blocker_async(crate::Stdio::null(), Console::Hidden, |_| {}).await;
    let id = child.id().expect(crate::test_child::IDENTITY_READ);
    #[cfg(unix)]
    let pid = child.pid();
    child
        .inner
        .proc
        .script_over(|f| f.reaps([ReapAnswer::Running]).held_until_woken());
    let mut teardown = Box::pin(child.tear_down_awaiting());

    let first = std::future::poll_fn(|cx| Poll::Ready(teardown.as_mut().poll(cx))).await;
    assert!(first.is_pending(), "the teardown waits for the root");
    let mark = crate::log_capture::mark();
    drop(teardown);

    assert_eq!(
        crate::log_capture::warns_on_any_thread_since(mark),
        Vec::<String>::new(),
        "a teardown that did all it had to warns of nothing"
    );
    assert_eq!(id.is_alive(), Liveness::Dead, "the dropped teardown ended the root");
    // A killed root that nobody reaped reads as dead too: it is the reap that says it was settled.
    #[cfg(unix)]
    assert_eq!(
        crate::child::front_kill_tests::reap(pid),
        None,
        "the dropped teardown reaped the root"
    );
}

/// A teardown future dropped at its wait warns, once, of a teardown that failed: no call returns the
/// error that would have said it. The look the drop makes is stated to fail.
///
/// Mutants: the guard's drop discards the teardown's answer; the teardown warns of its own too; the line says
/// that the child was handed back, which it was to nobody.
#[skuld::test]
async fn a_teardown_future_dropped_at_its_wait_warns_of_its_failure_once() {
    crate::tokio::test_runtime::assert_current_thread();
    crate::log_capture::install();
    let (mut child, _stdin) = held_blocker_async(crate::Stdio::null(), Console::Hidden, |_| {}).await;
    let pid = child.pid();
    child.inner.proc.script_over(|f| {
        f.reaps([ReapAnswer::Running, ReapAnswer::Err(std::io::ErrorKind::TimedOut)])
            .with_wait_may_fail(true)
            .held_until_woken()
    });
    let mut teardown = Box::pin(child.tear_down_awaiting());
    let first = std::future::poll_fn(|cx| Poll::Ready(teardown.as_mut().poll(cx))).await;
    assert!(first.is_pending(), "the teardown waits for the root");
    let mark = crate::log_capture::mark();

    drop(teardown);

    let warned = crate::log_capture::warns_on_any_thread_since(mark);
    assert_eq!(warned.len(), 1, "{warned:?}");
    for part in [
        "teardown after a failed run: ",
        &format!("child {pid}: the wait failed ("),
        "waiting for the child: ",
    ] {
        assert!(warned[0].contains(part), "no {part:?} in {warned:?}");
    }
    assert!(!warned[0].contains("handed back"), "{warned:?}");
    assert!(
        warned[0].ends_with(crate::child::owned::teardown::LEFT),
        "it says what becomes of the child: {warned:?}"
    );
}

/// The same teardown, whose answer the caller has: nothing is warned of, and the answer has the failure,
/// the fate and the child's pid.
///
/// Mutants: the teardown warns beside its answer; the pid is left out of the answer.
#[skuld::test]
async fn an_awaited_teardown_that_fails_warns_of_nothing_and_answers_it() {
    crate::tokio::test_runtime::assert_current_thread();
    crate::log_capture::install();
    let (mut child, _stdin) = held_blocker_async(crate::Stdio::null(), Console::Hidden, |_| {}).await;
    let pid = child.pid();
    child.inner.proc.script_over(|f| {
        f.reaps([ReapAnswer::Err(std::io::ErrorKind::TimedOut)])
            .with_wait_may_fail(true)
    });
    let mark = crate::log_capture::mark();

    let torn = child.tear_down_awaiting().await;

    torn.unreaped.expect("an uncollected child is handed back").leak();
    assert_eq!(
        crate::log_capture::warns_on_any_thread_since(mark),
        Vec::<String>::new()
    );
    assert_eq!(torn.fate, crate::error::ChildFate::Killed);
    assert_eq!(torn.cleanup.map(|failures| failures.iter().len()), Some(1));
    assert_eq!(
        torn.detail,
        Some(format!("teardown of child {pid}: the wait failed")),
        "the failure itself is in the cleanup"
    );
}

/// `wait` closes the untaken stdin before it waits, so a child that reads stdin to EOF can exit.
///
/// Mutant: `wait` leaves stdin open.
#[skuld::test]
async fn death_watch_wait_closes_the_untaken_stdin() {
    let mut cmd = crate::test_child::tokio_command(Console::Hidden);
    cmd.args(crate::test_child::BLOCKER_ARGV.iter().copied());
    cmd.stdin(crate::Stdio::pipe()).expect("stdin pipe");
    let mut child = cmd.spawn().await.expect("spawn");
    child.wait().await.expect("the child ends on the EOF wait made");
}

/// The same when another slot merges into the stdin pipe: the merge is a copy of the child's end,
/// so the parent's end is still the only writer and closes with the wait.
///
/// Mutant: the merge's resolution keeps a second parent end of the pipe open.
#[skuld::test]
async fn death_watch_wait_closes_an_untaken_stdin_another_slot_merges_into() {
    let mut cmd = crate::test_child::tokio_command(Console::Hidden);
    cmd.args(crate::test_child::BLOCKER_ARGV.iter().copied());
    cmd.stdin(crate::Stdio::pipe_in()).expect("stdin pipe");
    cmd.fd(3, crate::Stdio::merge(crate::Fd::STDIN)).expect("merge fd 3");
    let mut child = cmd.spawn().await.expect("spawn");
    child.wait().await.expect("the child ends on the EOF wait made");
}

/// The same beside a pipe at fd 3, which the Windows spawn carries in its own attribute list: the
/// untaken stdin closes with the wait, beside the fd 3 pipe it leaves open.
///
/// Mutant: the pipes `wait` closes are not the ones the spawn made.
#[cfg(windows)]
#[skuld::test]
async fn death_watch_wait_closes_the_untaken_stdin_beside_an_fd_3_pipe() {
    let mut cmd = crate::test_child::tokio_command(Console::Hidden);
    cmd.args(crate::test_child::BLOCKER_ARGV.iter().copied());
    cmd.stdin(crate::Stdio::pipe_in()).expect("stdin pipe");
    cmd.fd(3, crate::Stdio::pipe_out()).expect("fd 3 pipe");
    let mut child = cmd.spawn().await.expect("spawn");
    child.wait().await.expect("the child ends on the EOF wait made");
}

/// A teardown future dropped by an unwind (a sibling branch panicked) does not block on the root: it
/// gives the child up, as an `Unreaped`'s drop does, and says so with the child's pid.
///
/// Mutants: the guard's drop gives the child up without a word; what the wait was for is left out, or is said to be a
/// kill through a cgroup.
#[skuld::test]
async fn a_teardown_future_dropped_while_panicking_gives_the_child_up_and_warns() {
    crate::tokio::test_runtime::assert_current_thread();
    crate::log_capture::install();
    let (mut child, _stdin) = held_blocker_async(crate::Stdio::null(), Console::Hidden, |_| {}).await;
    let pid = child.pid();
    child
        .inner
        .proc
        .script_over(|f| f.reaps([ReapAnswer::Running]).held_until_woken());
    let mut teardown = Box::pin(child.tear_down_awaiting());
    let first = std::future::poll_fn(|cx| Poll::Ready(teardown.as_mut().poll(cx))).await;
    assert!(first.is_pending(), "the teardown waits for the root");

    let mark = drop_while_panicking(teardown);

    let warns = crate::log_capture::records_since_on_current_thread(mark, "while the thread is panicking");
    assert_eq!(warns.len(), 1, "one warn, got {warns:?}");
    assert_eq!(warns[0].0, log::Level::Warn);
    assert!(warns[0].1.contains(&format!("child {pid}")), "names the pid: {warns:?}");
    assert!(
        warns[0]
            .1
            .ends_with("; it was killed or had already exited, and is not yet collected"),
        "says what the wait is for: {warns:?}"
    );
}

/// The same teardown, whose tree's kill was refused while the root's own had been delivered: the one warn of the
/// given-up child has the refusal too, as no call returns it.
///
/// Mutant: the guard's drop gives the child up without what its kills left.
#[skuld::test]
async fn a_teardown_future_dropped_while_panicking_says_the_refused_kill_of_its_tree() {
    use crate::containment::dispatch::{TreeKillOutcome, Unkilled};
    use crate::test_child::over_fake::{root_looking, tokio_child_with, ABSENT_PID};

    const REFUSED: &str = "the kill of tree 5c1e was refused";
    crate::tokio::test_runtime::assert_current_thread();
    crate::log_capture::install();
    let root = root_looking([]).reaps([ReapAnswer::Running]).held_until_woken();
    #[cfg(unix)]
    let root = root.peeks_always(|| Ok(crate::os_process::child::PeekOutcome::Running));
    let refused = crate::error::Error::Containment {
        detail: REFUSED.into(),
        source: None,
    };
    let (fake, _) = crate::containment::fake::FakeContains::new(crate::Containment::Session, false);
    let mut child = tokio_child_with(
        &root,
        fake.answering_kills([TreeKillOutcome::Ran(Err(Unkilled::from(refused)))]),
    );
    child.inner.kill_on_drop = true;
    child.inner.kill().expect("the root's own kill is delivered");
    let mut teardown = Box::pin(child.tear_down_awaiting());
    let first = std::future::poll_fn(|cx| Poll::Ready(teardown.as_mut().poll(cx))).await;
    assert!(first.is_pending(), "the teardown waits for the root");

    let mark = drop_while_panicking(teardown);

    let warns = crate::log_capture::warns_since(mark, "");
    assert_eq!(warns.len(), 1, "one warn, got {warns:?}");
    for part in [
        REFUSED,
        "teardown after a failed run: ",
        &format!("child {ABSENT_PID} was given up unreaped"),
    ] {
        assert_eq!(warns[0].matches(part).count(), 1, "{part:?} once in {warns:?}");
    }
}

/// The awaited teardown awaits its cgroup leaf's drain and never blocks the thread on it: a drain
/// that is pending leaves the teardown pending. A fake leaf that no one empties holds the drain
/// open. A teardown that blocks its thread on the drain is let go as it blocks, which the row sees in
/// [`assert_never_blocked`](UndrainedLeaf::assert_never_blocked); the awaited drain is a
/// [`DrainAwait`](crate::wait::block_probe::WaitObject::DrainAwait) await, no block. The release runs on the
/// teardown's own thread as it blocks, so the order is the call order.
#[cfg(target_os = "linux")]
mod leaf_drain {
    use std::cell::Cell;
    use std::future::Future as _;
    use std::rc::Rc;
    use std::task::Poll;

    use crate::child::drop_teardown::drop_teardown_tests::drop_while_panicking;
    use crate::containment::cgroup::fault as leaf_fault;
    use crate::containment::cgroup::test_support::{entered_leaf_at, FakeLeaf};
    use crate::test_child::{held_blocker_async, Console};
    use crate::test_groups::{cgroup, Group};
    use crate::wait::block_probe::{on_each_block, Armed, WaitObject};

    /// A fake leaf `populated 1` until [`drain`](Self::drain), under an async child's spawn.
    struct UndrainedLeaf {
        fake: FakeLeaf,
        blocked: Rc<Cell<bool>>,
        _release: Armed,
    }

    impl UndrainedLeaf {
        fn new(name: &str) -> UndrainedLeaf {
            let fake = FakeLeaf::new(name, true);
            let (path, events) = (fake.leaf.clone(), fake.events.clone());
            leaf_fault::set_rmdir_hook(move |_| FakeLeaf::rmdir(&path, &events));
            let blocked = Rc::new(Cell::new(false));
            let _release = on_each_block({
                let (blocked, events) = (Rc::clone(&blocked), fake.events.clone());
                move |block| {
                    if matches!(block.on, WaitObject::Drain) {
                        blocked.set(true);
                        FakeLeaf::set_populated(&events, false);
                    }
                }
            });
            UndrainedLeaf {
                fake,
                blocked,
                _release,
            }
        }

        /// The teardown never blocked its thread on the leaf's drain.
        #[track_caller]
        fn assert_never_blocked(&self) {
            assert!(
                !self.blocked.get(),
                "the teardown blocked its thread on the leaf's drain instead of awaiting it"
            );
        }

        /// The held blocker, spawned into the leaf.
        async fn spawn(&self) -> (crate::tokio::Child, crate::tokio::ChildStdin) {
            self.spawn_reporting(None).await
        }

        /// [`spawn`](Self::spawn) as a `sudo` front: the held blocker launched by `sudo`.
        async fn spawn_front(&self) -> (crate::tokio::Child, crate::tokio::ChildStdin) {
            self.spawn_reporting(crate::child::front_kill_tests::sudo_report())
                .await
        }

        async fn spawn_reporting(
            &self,
            elevation: Option<crate::elevation::ElevationReport>,
        ) -> (crate::tokio::Child, crate::tokio::ChildStdin) {
            let (mut child, stdin) = held_blocker_async(crate::Stdio::null(), Console::Hidden, |cmd| {
                cmd.set_elevation_report(elevation)
            })
            .await;
            child.inner.tree = crate::containment::Tree::contained(crate::containment::Mechanism::Cgroup(
                entered_leaf_at(self.fake.leaf.clone()),
            ));
            (child, stdin)
        }

        fn drain(&self) {
            FakeLeaf::set_populated(&self.fake.events, false);
        }
    }

    impl Drop for UndrainedLeaf {
        fn drop(&mut self) {
            leaf_fault::take_rmdir_hook();
        }
    }

    /// Polls `future` once.
    async fn poll_once<F: std::future::Future + Unpin>(future: &mut F) -> Poll<F::Output> {
        std::future::poll_fn(|cx| Poll::Ready(std::pin::Pin::new(&mut *future).poll(cx))).await
    }

    /// A root that is reaped already ends the teardown at its first half, with the leaf's kill
    /// written: the drain it bounds is awaited, not left to the leaf's drop.
    ///
    /// Mutant: the teardown returns at its first half without awaiting the drain.
    ///
    /// A pump that never broadcasts hangs this test;
    /// `a_changed_batch_notifies_a_listener_that_was_there_before_it` fails it by assertion.
    #[skuld::test]
    async fn death_watch_a_teardown_of_a_reaped_root_awaits_the_leafs_drain() {
        crate::tokio::test_runtime::assert_current_thread();
        let leaf = UndrainedLeaf::new("cosca-awaited-reaped-root");
        let (mut child, stdin) = leaf.spawn().await;
        drop(stdin);
        child.wait().await.expect("the blocker ends at EOF");
        let mut teardown = Box::pin(child.tear_down_awaiting());

        let first = poll_once(&mut teardown).await;
        leaf.assert_never_blocked();
        assert!(first.is_pending(), "the leaf has not drained, so the teardown waits");
        leaf.drain();
        let torn = teardown.await;

        assert_eq!(torn.fate, crate::error::ChildFate::Reaped);
        assert!(torn.unreaped.is_none());
        assert!(!leaf.fake.leaf.exists(), "the drained leaf is removed");
    }

    /// A teardown future dropped at the leaf's drain, with the root settled: what the teardown found is
    /// still in no call's answer, so it is warned of once. The root is stated to be a zombie launchd holds,
    /// which is reported and not waited for.
    ///
    /// Mutant: the guard lets the settled teardown go before the drain is awaited.
    #[skuld::test]
    async fn a_teardown_future_dropped_at_the_leafs_drain_warns_of_what_it_found_once() {
        use crate::os_process::child::{Foreign, PeekOutcome};
        crate::tokio::test_runtime::assert_current_thread();
        crate::log_capture::install();
        let leaf = UndrainedLeaf::new("cosca-awaited-dropped-at-drain");
        let (mut child, _stdin) = leaf.spawn().await;
        child
            .inner
            .proc
            .script_over(|f| f.peeks_always(|| Ok(PeekOutcome::Foreign(Foreign::Orphaned))));
        let mut teardown = Box::pin(child.tear_down_awaiting());
        let first = poll_once(&mut teardown).await;
        assert!(first.is_pending(), "the leaf has not drained, so the teardown waits");
        leaf.drain();
        let mark = crate::log_capture::mark();

        drop(teardown);

        let warned = crate::log_capture::warns_on_any_thread_since(mark);
        assert_eq!(warned.len(), 1, "{warned:?}");
        assert!(
            warned[0].starts_with("teardown after a failed run: RootState::Unpinned"),
            "{warned:?}"
        );
    }

    /// A refused `cgroup.kill` is no kill: the awaited teardown does not await a drain that the leaf's
    /// members may never allow.
    ///
    /// The refusal is of the tree's kill, so it is among the failures the teardown answers, and no warn has
    /// it: the leaf's drop says only that the leaf is left.
    ///
    /// Mutants: the awaited teardown awaits the leaf's drain after a refused kill write; the leaf's drop, or
    /// the awaited step, repeats the refusal.
    #[skuld::test]
    async fn a_teardown_whose_leafs_kill_is_refused_does_not_await_its_drain() {
        crate::tokio::test_runtime::assert_current_thread();
        crate::log_capture::install();
        let leaf = UndrainedLeaf::new("cosca-awaited-refused-kill");
        let _failing = leaf_fault::fail_kill_writes();
        let (mut child, stdin) = leaf.spawn().await;
        drop(stdin);
        child.wait().await.expect("the blocker ends at EOF");
        let mark = crate::log_capture::mark();

        let torn = child.tear_down_awaiting().await;

        assert_eq!(torn.fate, crate::error::ChildFate::Reaped);
        assert!(torn.unreaped.is_none());
        leaf.assert_never_blocked();
        assert!(leaf.fake.leaf.exists(), "the leaf holds its members, so it stays");
        let left = crate::log_capture::warns_since(mark, "was not removed");
        assert_eq!(left.len(), 1, "the leaf's drop reports it left behind: {left:?}");
        assert!(
            left[0].contains("cosca-awaited-refused-kill"),
            "names the leaf: {left:?}"
        );
        assert_eq!(
            refusals_in(&torn),
            1,
            "the refusal is answered once: {:?}",
            torn.cleanup
        );
        let refusal = std::io::Error::from_raw_os_error(libc::EIO).to_string();
        let warned = crate::log_capture::warns_since(mark, &refusal);
        assert_eq!(warned, Vec::<String>::new(), "the answer has the refusal");
    }

    /// How many of the failures `torn` answers are the `EIO` of a [failing](leaf_fault::fail_kill_writes)
    /// `cgroup.kill`.
    fn refusals_in(torn: &crate::child::drop_teardown::Torn) -> usize {
        torn.cleanup
            .iter()
            .flat_map(|failures| failures.iter())
            .filter(|failure| crate::error::first_os_code(&***failure) == Some(libc::EIO))
            .count()
    }

    /// A front behind a closed gate is sent no tree kill, so the leaf's first `cgroup.kill` is the one of the
    /// teardown's release, blocking or awaited. Its refusal is among the failures the teardown answers, naming the
    /// leaf, and no warn has it: the leaf says only that it is left.
    ///
    /// Mutants: the release's refusal is dropped; the release warns of it; the leaf's end repeats it.
    #[skuld::test]
    async fn a_refused_kill_of_the_release_is_in_the_teardowns_cleanup() {
        use crate::child::owned::teardown::Disposition;
        use crate::containment::dispatch::TeardownCaller;
        crate::tokio::test_runtime::assert_current_thread();
        crate::log_capture::install();
        for awaited in [true, false] {
            let row = format!("awaited: {awaited}");
            let leaf = UndrainedLeaf::new("cosca-release-refused-kill");
            let _failing = leaf_fault::fail_kill_writes();
            // The fake leaf holds no member, so the gate finds no cgroup kill that reaches the front.
            let (child, _stdin) = leaf.spawn_front().await;
            let mark = crate::log_capture::mark();

            let torn = if awaited {
                child.tear_down_awaiting().await
            } else {
                child
                    .inner
                    .tear_down_or_hand_back(TeardownCaller::FailedRun, Disposition::HandBack)
            };

            if awaited {
                leaf.assert_never_blocked();
            }
            assert!(torn.unreaped.is_some(), "{row}: a front left running is the caller's");
            assert_eq!(
                refusals_in(&torn),
                1,
                "{row}: the refusal is answered once: {:?}",
                torn.cleanup
            );
            let said: Vec<String> = torn
                .cleanup
                .iter()
                .flat_map(|failures| failures.iter())
                .map(|failure| crate::error::Report(&**failure).to_string())
                .collect();
            assert!(
                said.iter().any(|said| said.contains("cosca-release-refused-kill")),
                "{row}: names the leaf: {said:?}"
            );
            let report = torn.report.as_deref().expect("a front left running is worth a report");
            assert!(
                report.contains("cosca-release-refused-kill"),
                "{row}: whoever drops the answer says it: {report}"
            );
            let refusal = std::io::Error::from_raw_os_error(libc::EIO).to_string();
            let warned = crate::log_capture::warns_since(mark, &refusal);
            assert_eq!(warned, Vec::<String>::new(), "{row}: the answer has the refusal");
            let left = crate::log_capture::warns_since(mark, "was not removed");
            assert_eq!(left.len(), 1, "{row}: the leaf reports it left behind: {left:?}");
        }
    }

    /// An elevation front that has exited and cannot be reaped yet (a tracer holds its zombie), in a leaf whose
    /// `cgroup.kill` is refused: its awaited teardown is dropped by an unwinding task. One warn has the refusal,
    /// the one that gives the front up; the leaf's own says only that the leaf is left. The caller's own kill of
    /// the front came first, so the teardown waits for its exit whatever the leaf's kill answers.
    ///
    /// Mutants: the guard's drop gives the front up without the refusal; the leaf's drop repeats it; what the wait was for
    /// is left out, or is said to be a kill through the cgroup.
    #[skuld::test]
    async fn a_teardown_of_a_front_dropped_while_panicking_says_its_leafs_refused_kill_once() {
        use crate::os_process::child::{ExitRecord, PeekOutcome};
        use crate::os_process::fake::ReapAnswer;
        crate::tokio::test_runtime::assert_current_thread();
        crate::log_capture::install();
        let leaf = UndrainedLeaf::new("cosca-awaited-unwound-refused-kill");
        let _failing = leaf_fault::fail_kill_writes();
        let (mut child, _stdin) = leaf.spawn_front().await;
        let pid = child.pid();
        let record = child.inner.tree.root_ended_record();
        child.inner.proc.link_tree(record);
        child.inner.proc.script_over(|f| {
            f.peeks_always(|| Ok(PeekOutcome::Exit(ExitRecord::Status(Default::default()))))
                .signals([Ok(crate::signal::Sent::Exited)])
                .reaps([ReapAnswer::Running])
                .held_until_woken()
        });
        child.inner.kill().expect("the kill of an exited front is made");
        let mut teardown = Box::pin(child.tear_down_awaiting());
        let first = poll_once(&mut teardown).await;
        assert!(first.is_pending(), "the teardown waits for the front");

        let mark = drop_while_panicking(teardown);

        let refusal = std::io::Error::from_raw_os_error(libc::EIO).to_string();
        let warned = crate::log_capture::warns_since(mark, &refusal);
        assert_eq!(warned.len(), 1, "one warn has the refusal: {warned:?}");
        for part in [
            "cosca-awaited-unwound-refused-kill",
            &format!(
                "elevation front pid {pid} {GIVEN_UP}; it was killed or had already exited, and is not yet collected"
            ),
        ] {
            assert!(warned[0].contains(part), "no {part:?} in {warned:?}");
        }
        assert!(!warned[0].contains("through its cgroup"), "{warned:?}");
        let left = crate::log_capture::warns_since(mark, "was not removed");
        assert_eq!(left.len(), 1, "the leaf's drop reports it left behind: {left:?}");
        leaf.assert_never_blocked();
    }

    const GIVEN_UP: &str = "was given up unreaped: its teardown was dropped while the thread is panicking";

    /// The one warn that gives a child up since `mark`, without its caller's label. A slow host may warn of the drain
    /// too.
    #[track_caller]
    fn given_up_since(mark: usize) -> String {
        let warned = crate::log_capture::warns_since(mark, "given up unreaped");
        let [warn] = &warned[..] else {
            panic!("one warn gives the child up: {warned:?}");
        };
        warn.strip_prefix("teardown after a failed run: ")
            .unwrap_or_else(|| panic!("led by its caller: {warn}"))
            .to_owned()
    }

    /// What a line that gives the `sudo` front `pid` up says of it when its own kill was refused for `why`, with its cause.
    fn refused_front(pid: u32, why: &str, cause: Option<crate::error::Error>) -> String {
        use crate::elevation::front::{describe, Front};
        let refusal = crate::error::Error::Elevation {
            kind: crate::error::ElevationErrorKind::Unkillable,
            detail: format!(
                "{}; it was sent no kill of its own. Only a cgroup (Linux containment) that holds it reaches the \
                 program. ({why})",
                describe(Front::Sudo, pid)
            ),
            source: cause.map(std::sync::Arc::new),
        };
        format!(
            "elevation front pid {pid} {GIVEN_UP}; it was sent no kill of its own; the elevated program may be running \
             ({})",
            crate::error::Report(&refusal)
        )
    }

    /// [`refused_front`] by a gate that could not read the leaf's cgroup id, `ENOSYS`.
    fn unplaced_front(pid: u32) -> String {
        let cause = crate::error::Error::Io(std::io::Error::from_raw_os_error(libc::ENOSYS));
        refused_front(pid, "whether its cgroup kill reaches it could not be read", Some(cause))
    }

    /// Polls `teardown` once, in which it panics, and answers the log's mark from just before.
    fn poll_that_panics(mut teardown: std::pin::Pin<Box<impl std::future::Future>>) -> usize {
        let mark = crate::log_capture::mark();
        let polled = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            _ = teardown
                .as_mut()
                .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()));
        }));
        assert!(polled.is_err(), "the poll panics");
        mark
    }

    /// A front behind a closed gate, whose awaited teardown an unwinding task drops at the leaf's drain: the leaf's
    /// kill went out after the gate refused the front's own, and nobody has looked at the front since. The one warn
    /// says why the front was sent no kill of its own.
    ///
    /// Mutant: the step says nothing.
    #[skuld::test]
    async fn a_teardown_of_a_front_behind_a_closed_gate_dropped_while_panicking_says_why_it_was_sent_no_kill() {
        crate::tokio::test_runtime::assert_current_thread();
        crate::log_capture::install();
        let leaf = UndrainedLeaf::new("cosca-awaited-unwound-closed-gate");
        // The gate cannot place the front, so it refuses its kill.
        let _unplaced = leaf_fault::fail_cgroup_id(libc::ENOSYS);
        let (child, _stdin) = leaf.spawn_front().await;
        let pid = child.pid();
        let mut teardown = Box::pin(child.tear_down_awaiting());
        let first = poll_once(&mut teardown).await;
        assert!(first.is_pending(), "the leaf has not drained, so the teardown waits");
        assert!(!leaf.fake.kill_written().is_empty(), "the leaf's kill is out");

        let mark = drop_while_panicking(teardown);

        assert_eq!(given_up_since(mark), unplaced_front(pid));
    }

    /// The same drop of a plain child: the leaf's one kill was its tree's, which is not known to have reached the child.
    ///
    /// Mutant: the step says nothing.
    #[skuld::test]
    async fn a_teardown_of_a_child_its_leafs_kill_missed_dropped_while_panicking_says_why() {
        crate::tokio::test_runtime::assert_current_thread();
        crate::log_capture::install();
        let leaf = UndrainedLeaf::new("cosca-awaited-unwound-missed-child");
        // The fake leaf holds no member, so its kill is not shown to have reached the child.
        let (child, _stdin) = leaf.spawn().await;
        let pid = child.pid();
        let mut teardown = Box::pin(child.tear_down_awaiting());
        let first = poll_once(&mut teardown).await;
        assert!(first.is_pending(), "the leaf has not drained, so the teardown waits");
        assert!(!leaf.fake.kill_written().is_empty(), "the leaf's kill is out");

        let mark = drop_while_panicking(teardown);

        assert_eq!(
            given_up_since(mark),
            format!(
                "child {pid} {GIVEN_UP}; the tree's kill is not known to have reached child {pid} (the kill completed, \
                 and nothing shows the child among what it ended)"
            )
        );
    }

    /// A teardown that panics in its leaf's release after the leaf's kill was refused: the one warn has the refusal
    /// and why the child was not killed, and does not say that the cgroup was. The removal that the release tries
    /// last panics, as nothing suspends the teardown after a refused kill.
    ///
    /// Mutant: the refusal is not said.
    #[skuld::test]
    async fn a_teardown_that_unwinds_after_its_leafs_refused_kill_says_the_refusal_and_why() {
        use crate::error::Error;
        crate::tokio::test_runtime::assert_current_thread();
        crate::log_capture::install();
        let _unplaced = leaf_fault::fail_cgroup_id(libc::ENOSYS);
        for is_front in [true, false] {
            let leaf = UndrainedLeaf::new("cosca-awaited-unwound-in-release");
            let _failing = leaf_fault::fail_kill_writes();
            let mut removals = 0;
            leaf_fault::set_rmdir_hook(move |_| {
                removals += 1;
                assert!(removals < 2, "the release's own removal panics");
                Err(std::io::Error::from_raw_os_error(libc::EBUSY))
            });
            let (child, _stdin) = if is_front {
                leaf.spawn_front().await
            } else {
                leaf.spawn().await
            };
            let pid = child.pid();
            let refused = Error::Containment {
                detail: format!(
                    "the kernel refused the write of {}",
                    leaf.fake.leaf.join("cgroup.kill").display()
                ),
                source: Some(Error::io_cause(std::io::Error::from_raw_os_error(libc::EIO))),
            };

            let mark = poll_that_panics(Box::pin(child.tear_down_awaiting()));

            let wanted = if is_front {
                let unkilled = Error::Containment {
                    detail: format!("the cgroup leaf of child {pid} was not killed"),
                    source: Some(std::sync::Arc::new(refused)),
                };
                format!(
                    "contained-tree teardown did not fully succeed: {}; {}",
                    crate::error::Report(&unkilled),
                    unplaced_front(pid)
                )
            } else {
                format!(
                    "contained-tree teardown did not fully succeed: {}; child {pid} {GIVEN_UP}; the tree's kill is not \
                     known to have reached child {pid} (the tree's kill failed)",
                    crate::error::Report(&refused)
                )
            };
            assert_eq!(given_up_since(mark), wanted);
        }
    }

    /// A held blocker in a leaf of its own, launched as `elevation` says, and the leaf's path. Until the leaf's first
    /// removal, which its release tries before its kill, the child reads as placed in another cgroup. No removal
    /// succeeds until the caller takes the `rmdir` hook.
    async fn spawn_placed_at_the_release(
        elevation: Option<crate::elevation::ElevationReport>,
    ) -> (crate::tokio::Child, crate::tokio::ChildStdin, std::path::PathBuf) {
        let (child, stdin) = held_blocker_async(crate::Stdio::null(), Console::Hidden, |cmd| {
            cmd.contain_with(crate::ContainMode::Strongest);
            cmd.set_elevation_report(elevation);
        })
        .await;
        let leaf = crate::child::front_cgroup_tests::cgroup_dir_of(child.pid());
        let elsewhere = crate::test_child::Parked::default();
        elsewhere.hold(leaf_fault::force_pidfd_cgroup_id(u64::MAX));
        leaf_fault::set_rmdir_hook(move |_| {
            elsewhere.release();
            Err(std::io::Error::from_raw_os_error(libc::EBUSY))
        });
        (child, stdin, leaf.into())
    }

    /// A teardown dropped by an unwind as it waits for a child that its leaf's kill reached: the one warn says that
    /// the child was killed through its cgroup, and gives no reason for a kill not sent.
    ///
    /// Until the leaf's first removal the child is placed in another cgroup, so the front's gate refuses and the tree's
    /// kill is not shown to have reached the plain child. The child's exit is stated as not seen, as before Linux 6.19,
    /// where a killed task leaves its cgroup before it can be collected. The leaf stays, so that its path places the
    /// child on a kernel whose pidfd gives no cgroup id.
    ///
    /// Mutant: the step says the reason that the teardown began with.
    #[skuld::test]
    async fn a_teardown_dropped_while_panicking_as_it_waits_for_a_child_its_leaf_killed_says_so(
        #[fixture(cgroup)] _group: &Group,
    ) {
        use crate::os_process::child::PeekOutcome;
        use crate::os_process::fake::ReapAnswer;
        crate::tokio::test_runtime::assert_current_thread();
        crate::log_capture::install();
        for (elevation, named) in [
            (crate::child::front_kill_tests::sudo_report(), "elevation front pid"),
            (None, "child"),
        ] {
            let (mut child, stdin, leaf) = spawn_placed_at_the_release(elevation).await;
            let pid = child.pid();
            let fake = child.inner.proc.script_over(|f| {
                f.peeks_always(|| Ok(PeekOutcome::Running))
                    // The look's, and the first of the wait it leaves.
                    .reaps([ReapAnswer::Running, ReapAnswer::Running])
                    .held_until_woken()
            });
            let mut teardown = Box::pin(child.tear_down_awaiting());
            // The drain's own wake polls again until the look at the child was made and left its wait.
            std::future::poll_fn(|cx| {
                assert!(teardown.as_mut().poll(cx).is_pending(), "the child's exit is not seen");
                if fake.looks() == 0 {
                    Poll::Pending
                } else {
                    Poll::Ready(())
                }
            })
            .await;

            let mark = drop_while_panicking(teardown);

            assert_eq!(
                given_up_since(mark),
                format!("{named} {pid} {GIVEN_UP}; it was killed through its cgroup, and is not yet collected")
            );
            leaf_fault::take_rmdir_hook();
            drop(stdin);
            crate::child::front_kill_tests::reap(pid);
            crate::containment::cgroup::test_support::remove_drained_leaf(&leaf);
        }
    }

    /// A child that its leaf's kill reached only in the teardown, after the teardown had a reason for no kill: the
    /// error of the call says what the teardown knows, blocking or awaited. A front that has ended leaves nothing
    /// to say, and a child whose wait failed was killed through its cgroup. No text says that no kill was sent.
    ///
    /// The front's kill was refused, as it read as placed elsewhere; the look finds its exit, or waits for it. Either
    /// way the refusal is said at `debug` alone.
    ///
    /// Mutants: a front that is waited for, or that the look finds ended, keeps its refusal; a failed wait is worded with the reason that the teardown began with; the refusal says that no kill was sent.
    #[skuld::test]
    async fn a_teardown_of_a_child_its_leaf_killed_does_not_say_that_no_kill_was_sent(
        #[fixture(cgroup)] _group: &Group,
    ) {
        use crate::child::owned::teardown::Disposition;
        use crate::containment::dispatch::TeardownCaller;
        use crate::error::ChildFate;
        use crate::os_process::fake::ReapAnswer;
        crate::tokio::test_runtime::assert_current_thread();
        crate::log_capture::install();
        type Looks = fn() -> Vec<ReapAnswer>;
        let ended: Looks = Vec::new;
        let waited: Looks = || vec![ReapAnswer::Running];
        let failed: Looks = || vec![ReapAnswer::Running, ReapAnswer::Err(std::io::ErrorKind::Other)];
        for awaited in [true, false] {
            for (row, is_front, looks, fails) in [
                ("a front that ended", true, ended, false),
                ("a front that is waited for", true, waited, false),
                ("a front whose wait fails", true, failed, true),
                ("a child whose wait fails", false, failed, true),
            ] {
                let row = format!("{row}, awaited: {awaited}");
                let (elevation, named) = if is_front {
                    (crate::child::front_kill_tests::sudo_report(), "elevation front pid")
                } else {
                    (None, "child")
                };
                let (mut child, stdin, leaf) = spawn_placed_at_the_release(elevation).await;
                let pid = child.pid();
                let fake = child.inner.proc.script_over(|f| f.reaps(looks()));
                // The look comes after the leaf's kill, which ends the child.
                fake.on_look(move |_| crate::test_child::wait_until_zombie(pid));
                let mark = crate::log_capture::mark();

                let torn = if awaited {
                    child.tear_down_awaiting().await
                } else {
                    child
                        .inner
                        .tear_down_or_hand_back(TeardownCaller::FailedRun, Disposition::HandBack)
                };

                let detail = fails.then(|| format!("{named} {pid} was killed through its cgroup: the wait failed"));
                assert_eq!(torn.detail, detail, "{row}");
                let cleanup: Vec<String> = torn
                    .cleanup
                    .iter()
                    .flat_map(|failures| failures.iter())
                    .map(|failure| crate::error::Report(&**failure).to_string())
                    .collect();
                let own = "; it was sent no kill of its own.";
                assert!(!cleanup.iter().any(|said| said.contains(own)), "{row}: {cleanup:?}");
                assert_eq!(cleanup.len(), usize::from(fails), "{row}: {cleanup:?}");
                let report = torn.report.as_deref().unwrap_or_default();
                for said in cleanup.iter().map(String::as_str).chain([report]) {
                    assert!(!said.contains("no kill was sent"), "{row}: {said}");
                }
                let logged = crate::log_capture::records_since_on_current_thread(mark, own);
                let levels: Vec<_> = logged.iter().map(|(level, _)| *level).collect();
                let wanted = if is_front { vec![log::Level::Debug] } else { vec![] };
                assert_eq!(levels, wanted, "{row}: the moot refusal: {logged:?}");
                let fate = if fails { ChildFate::Killed } else { ChildFate::Reaped };
                assert_eq!(torn.fate, fate, "{row}");
                assert_eq!(torn.unreaped.is_some(), fails, "{row}");
                if let Some(unreaped) = torn.unreaped {
                    unreaped.wait().expect("the killed child is collected");
                }
                leaf_fault::take_rmdir_hook();
                drop(stdin);
                crate::containment::cgroup::test_support::remove_drained_leaf(&leaf);
            }
        }
    }

    /// A front that left its leaf before its tree's kill, which landed and missed it, blocking or awaited. If it ends by
    /// itself before the look, the miss changes nothing and is said at `debug`; if the look fails, the front may still
    /// run, and the teardown answers that the kill did not reach it.
    ///
    /// Mutants: a look that finds the front ended keeps the refusal; one that fails loses it.
    #[skuld::test]
    async fn a_front_its_trees_kill_missed_is_a_failure_unless_the_front_then_ends(#[fixture(cgroup)] _group: &Group) {
        use crate::child::front_cgroup_tests::{cgroup_dir_of, move_out_of_its_leaf};
        use crate::child::owned::teardown::Disposition;
        use crate::containment::dispatch::TeardownCaller;
        use crate::os_process::fake::ReapAnswer;
        crate::tokio::test_runtime::assert_current_thread();
        crate::log_capture::install();
        for awaited in [true, false] {
            for fails in [false, true] {
                let row = format!("awaited: {awaited}, the look fails: {fails}");
                let (mut child, stdin) = held_blocker_async(crate::Stdio::null(), Console::Hidden, |cmd| {
                    cmd.contain_with(crate::ContainMode::Strongest);
                    cmd.set_elevation_report(crate::child::front_kill_tests::sudo_report());
                })
                .await;
                let pid = child.pid();
                let leaf = cgroup_dir_of(pid);
                let _leaving = leaf_fault::set_before_kill_write(move || move_out_of_its_leaf(pid));
                let looks = fails.then_some(ReapAnswer::Err(std::io::ErrorKind::Other));
                let fake = child.inner.proc.script_over(|f| f.reaps(looks));
                let mut stdin = Some(stdin);
                // The look comes after the leaf's teardown. The front ends at its EOF: nothing killed it.
                fake.on_look(move |_| {
                    drop(stdin.take());
                    crate::test_child::wait_until_zombie(pid);
                });
                let mark = crate::log_capture::mark();

                let torn = if awaited {
                    child.tear_down_awaiting().await
                } else {
                    child
                        .inner
                        .tear_down_or_hand_back(TeardownCaller::FailedRun, Disposition::HandBack)
                };

                assert!(!std::path::Path::new(&leaf).exists(), "{row}: the leaf is removed");
                let cleanup: Vec<String> = torn
                    .cleanup
                    .iter()
                    .flat_map(|failures| failures.iter())
                    .map(|failure| crate::error::Report(&**failure).to_string())
                    .collect();
                let missed = "left the cgroup before its kill, which did not reach it";
                let logged = crate::log_capture::records_since_on_current_thread(mark, missed);
                if fails {
                    assert_eq!(cleanup.len(), 2, "{row}: the miss, and the failed look: {cleanup:?}");
                    assert!(
                        cleanup[0].contains("; it was sent no kill of its own.") && cleanup[0].contains(missed),
                        "{row}: {cleanup:?}"
                    );
                } else {
                    assert_eq!(cleanup, Vec::<String>::new(), "{row}");
                    assert!(
                        matches!(logged.as_slice(), [(log::Level::Debug, _)]),
                        "{row}: the miss: {logged:?}"
                    );
                }
                assert_eq!(torn.unreaped.is_some(), fails, "{row}");
                if let Some(unreaped) = torn.unreaped {
                    let status = unreaped.wait().expect("the front is collected");
                    assert!(status.success(), "{row}: nothing killed the front: {status:?}");
                }
            }
        }
    }

    /// A front that left its leaf before the leaf's kill, so that the kill missed it: the warn says so. A process that
    /// enters the leaf after the kill holds the drain open, until the unwinding drop blocks on it.
    ///
    /// Mutant: the step says nothing.
    #[skuld::test]
    async fn a_teardown_of_a_front_its_leafs_kill_missed_dropped_while_panicking_says_why(
        #[fixture(cgroup)] _group: &Group,
    ) {
        use crate::child::front_cgroup_tests::{cgroup_dir_of, move_out_of_its_leaf};
        crate::tokio::test_runtime::assert_current_thread();
        crate::log_capture::install();
        let (holder, holder_stdin) = crate::test_child::held_uncontained_blocker(true);
        let (child, stdin) = held_blocker_async(crate::Stdio::null(), Console::Hidden, |cmd| {
            cmd.contain_with(crate::ContainMode::Strongest);
            cmd.set_elevation_report(crate::child::front_kill_tests::sudo_report());
        })
        .await;
        let pid = child.pid();
        let leaf = cgroup_dir_of(pid);
        let _leaving = leaf_fault::set_before_kill_write(move || move_out_of_its_leaf(pid));
        let _entering = leaf_fault::set_after_kill_write({
            let (procs, holder) = (format!("{leaf}/cgroup.procs"), holder.pid().to_string());
            move || std::fs::write(&procs, holder).unwrap_or_else(|e| panic!("move the holder into {procs}: {e}"))
        });
        let mut holder_stdin = Some(holder_stdin);
        let _release = on_each_block(move |block| {
            if matches!(block.on, WaitObject::Drain) {
                drop(holder_stdin.take());
            }
        });
        let mut teardown = Box::pin(child.tear_down_awaiting());
        let first = poll_once(&mut teardown).await;
        assert!(first.is_pending(), "the holder is in the leaf, so the teardown waits");

        let mark = drop_while_panicking(teardown);

        assert_eq!(
            given_up_since(mark),
            refused_front(
                pid,
                "it reads as having left the cgroup before its kill, which did not reach it",
                None
            )
        );
        assert!(!std::path::Path::new(&leaf).exists(), "the drained leaf is removed");
        assert!(holder.wait().expect("wait").success(), "the holder ended at its EOF");
        drop(stdin);
        let front = crate::child::front_kill_tests::reap(pid).expect("the front was given up unreaped");
        assert!(front.success(), "nothing killed the front: {front:?}");
    }

    /// A drain that cannot be watched is left to the leaf's drop: the teardown ends, says at debug
    /// that it did not wait, and the leaf's own drop reports the leaf left behind. The leaf's
    /// `cgroup.events` is unreadable as a state, so neither wait for the drain can run.
    ///
    /// Mutant: the awaited drain's failure ends the teardown with an error, or is not said.
    #[skuld::test]
    async fn a_teardown_whose_leafs_drain_cannot_be_watched_leaves_it_to_the_drop() {
        crate::tokio::test_runtime::assert_current_thread();
        crate::log_capture::install();
        let leaf = UndrainedLeaf::new("cosca-awaited-unwatchable");
        // The leaf is never removed: nothing it holds drains.
        leaf_fault::set_rmdir_hook(|_| Err(std::io::Error::from_raw_os_error(libc::EBUSY)));
        let (mut child, stdin) = leaf.spawn().await;
        drop(stdin);
        child.wait().await.expect("the blocker ends at EOF");
        std::fs::write(&leaf.fake.events, "garbled\n").expect("garble cgroup.events");
        let mark = crate::log_capture::mark();

        let torn = child.tear_down_awaiting().await;

        assert_eq!(torn.fate, crate::error::ChildFate::Reaped);
        assert!(torn.unreaped.is_none());
        let said = crate::log_capture::records_since(mark, "its leaf's drain cannot be watched");
        assert_eq!(said.len(), 1, "{said:?}");
        let warned = crate::log_capture::records_since(mark, "its drain could not be watched");
        assert_eq!(warned.len(), 1, "the leaf's drop reports it left behind: {warned:?}");
        leaf.assert_never_blocked();
    }

    /// A front behind a closed gate: the leaf is killed through and its drain awaited, then the front
    /// is looked at. That the leaf's subtree is read before the leaf's first step is not pinned: a
    /// fake leaf's id never reads, so the order shows nothing.
    ///
    /// Mutant: the closed-gate arm drops the leaf in the first half, which waits for the drain.
    ///
    /// A pump that never broadcasts hangs this test;
    /// `a_changed_batch_notifies_a_listener_that_was_there_before_it` fails it by assertion.
    #[skuld::test]
    async fn death_watch_a_teardown_of_a_front_behind_a_closed_gate_awaits_the_leafs_drain() {
        crate::tokio::test_runtime::assert_current_thread();
        let leaf = UndrainedLeaf::new("cosca-awaited-closed-gate");
        // The fake leaf holds no member, so the gate finds no cgroup kill that reaches the front.
        let (child, _stdin) = leaf.spawn_front().await;
        let mut teardown = Box::pin(child.tear_down_awaiting());

        let first = poll_once(&mut teardown).await;
        leaf.assert_never_blocked();
        assert!(first.is_pending(), "the leaf has not drained, so the teardown waits");
        leaf.drain();
        let torn = teardown.await;

        assert!(!leaf.fake.leaf.exists(), "the drained leaf is removed");
        // The fake leaf's kill reaches nothing, so the front still runs and is handed back.
        assert!(
            matches!(torn.fate, crate::error::ChildFate::Running { .. }),
            "got {:?}",
            torn.fate
        );
        assert!(torn.unreaped.is_some(), "a front left running is the caller's");
    }

    /// A front behind a closed gate whose leaf is empty: the awaited teardown removes the leaf at
    /// the leaf's first step and writes no kill, as the leaf's drop does.
    ///
    /// Mutant: the leaf's first step writes `cgroup.kill` before it tries the removal.
    #[skuld::test]
    async fn a_teardown_of_a_front_behind_a_closed_gate_removes_an_empty_leaf_and_writes_no_kill() {
        crate::tokio::test_runtime::assert_current_thread();
        let leaf = UndrainedLeaf::new("cosca-awaited-empty-leaf");
        leaf.drain();
        let (child, _stdin) = leaf.spawn_front().await;

        let _torn = child.tear_down_awaiting().await;

        assert!(!leaf.fake.leaf.exists(), "the empty leaf is removed");
        assert!(leaf.fake.kill_written().is_empty(), "an empty leaf is written no kill");
        leaf.assert_never_blocked();
    }

    /// The leaf removed by the awaited teardown's first step is not removed again by its drop: a
    /// second `rmdir` would read the removed leaf's place again, where the first read it live (a
    /// zombie front's path then names the leaf ` (deleted)`, which clears the record the look at
    /// the front is placed by).
    ///
    /// Mutant: the leaf's removal does not remember it succeeded.
    #[skuld::test]
    async fn a_teardown_of_a_front_behind_a_closed_gate_removes_its_leaf_once() {
        crate::tokio::test_runtime::assert_current_thread();
        let leaf = UndrainedLeaf::new("cosca-awaited-removed-once");
        leaf.drain();
        let (child, _stdin) = leaf.spawn_front().await;
        leaf_fault::record_leaf_steps();

        let _torn = child.tear_down_awaiting().await;

        let rmdirs = leaf_fault::take_leaf_steps()
            .iter()
            .filter(|step| step.starts_with("rmdir"))
            .count();
        assert_eq!(rmdirs, 1, "the leaf is removed once");
        leaf.assert_never_blocked();
    }
}
