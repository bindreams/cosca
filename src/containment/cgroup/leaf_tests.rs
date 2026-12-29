#[cfg(target_os = "linux")]
use std::os::fd::AsFd as _;

use crate::containment::cgroup::test_support::{entered_leaf_at, handle_of, pidfd_of};
#[cfg(target_os = "linux")]
use crate::containment::cgroup::test_support::{entered_real_leaf, entered_real_leaf_of};
#[cfg(target_os = "linux")]
use crate::containment::cgroup::PlacedIn;
use crate::containment::cgroup::{DrainStep, LeafError, NotEntered, NotPlaced, PlacementReport};
#[cfg(target_os = "linux")]
use crate::test_child::{blocker, blocker_with, StdChild};
#[cfg(target_os = "linux")]
use crate::test_groups::{cgroup, Group};
#[cfg(target_os = "linux")]
use crate::wait::block_probe::{on_drain_block, on_each_drain_block};

/// What a `terminate` that was made found, whether or not it reached a member. A `cgroup.procs` that could
/// not be read, or a walk's `RootExited`, fails the test.
fn sent(outcome: crate::containment::SendAnswer) -> Result<(), crate::error::Error> {
    match outcome {
        crate::containment::SendAnswer::Sent(found) | crate::containment::SendAnswer::NoneReached(found) => found,
        other => panic!("cgroup.procs is readable: {other:?}"),
    }
}

/// Fails if this thread logged a record above `debug` naming `marker` since `mark`: the error
/// `terminate` returns is the only report.
#[track_caller]
fn assert_nothing_above_debug(mark: usize, marker: &str) {
    let above: Vec<_> = crate::log_capture::records_since_on_current_thread(mark, marker)
        .into_iter()
        .filter(|(level, _)| *level < log::Level::Debug)
        .collect();
    assert!(above.is_empty(), "{above:?}");
}

// removed_after_drain tests -----
// Linux-only: the function itself is `#[cfg(target_os = "linux")]` (it interprets raw kernel
// errno values that only mean anything against a real cgroupfs).

/// `ENODEV` — a syscall through an fd opened before the leaf was removed, once the kernel
/// deactivates the underlying kernfs node — is proof of drain.
#[cfg(target_os = "linux")]
#[skuld::test]
fn enodev_is_removed_after_drain() {
    let e = std::io::Error::from_raw_os_error(libc::ENODEV);
    assert!(crate::containment::cgroup::removed_after_drain(&e));
}

/// `ENOENT` — a fresh `open` through the now-unlinked leaf directory — is proof of drain too.
#[cfg(target_os = "linux")]
#[skuld::test]
fn enoent_is_removed_after_drain() {
    let e = std::io::Error::from_raw_os_error(libc::ENOENT);
    assert!(crate::containment::cgroup::removed_after_drain(&e));
}

/// Every other errno is a genuine failure, not proof of anything — must NOT be folded into a
/// guessed drain verdict. `EACCES` (permission denied) and `EIO` (real device/backing-store
/// failure) are both plausible `cgroup.events` failures unrelated to removal.
#[cfg(target_os = "linux")]
#[skuld::test]
fn unrelated_errnos_are_not_removed_after_drain() {
    for errno in [libc::EACCES, libc::EIO, libc::EBUSY, libc::EPERM] {
        let e = std::io::Error::from_raw_os_error(errno);
        assert!(
            !crate::containment::cgroup::removed_after_drain(&e),
            "errno {errno} must not be classified as proof of drain"
        );
    }
}

// drain_step's Block carries the caller's own deadline, not a computed duration -----
// A `FakeLeaf`, no COSCA_TEST_CGROUP needed.

/// `Block` carries the caller's deadline instant unchanged, so the wait can arm against it
/// directly. Structural: no clock or thread needed.
#[cfg(target_os = "linux")]
#[skuld::test]
fn drain_step_block_carries_the_original_deadline_instant() {
    use crate::containment::cgroup::test_support::{entered_leaf_at, FakeLeaf};
    use std::time::{Duration, Instant};

    let fake = FakeLeaf::new("cosca-drain-step-block-deadline", true);
    let leaf = entered_leaf_at(fake.leaf.clone());
    // Disarmed: the fake never drains, so an armed Drop would block forever.
    leaf.disarm();

    // An hour out: a populated leaf never takes the zero-remaining shortcut.
    let at = Instant::now() + Duration::from_secs(3600);
    for (deadline, expected) in [(Some(at), Some(at)), (None, None)] {
        match leaf.drain_step(deadline).expect("drain_step") {
            DrainStep::Block { deadline, .. } => {
                assert_eq!(
                    deadline, expected,
                    "Block must carry the caller's deadline instant unchanged"
                )
            }
            DrainStep::Done(_) => {
                panic!("expected Block for {deadline:?}: a populated fake leaf must not shortcut to Done")
            }
        }
    }

    // Already past: the zero-remaining shortcut, not a `Block` carrying a stale instant.
    let past = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
    match leaf.drain_step(Some(past)).expect("drain_step") {
        DrainStep::Done(crate::containment::drain_edge::EdgeVerdict::MembersRemain) => {}
        DrainStep::Done(other) => {
            panic!("expected Done(MembersRemain) for an already-expired deadline, got Done({other:?})")
        }
        DrainStep::Block { .. } => {
            panic!("expected Done(MembersRemain) for an already-expired deadline, got Block")
        }
    }
}

/// The zero-remaining shortcut's own boundary, pinned exactly through `drain_step` itself (not
/// just `remaining` in isolation, which does not prove this consumer reads it the same way), via
/// the frozen test clock rather than a real one: one nanosecond before the deadline still takes
/// `Block`; at the deadline takes the shortcut.
#[cfg(target_os = "linux")]
#[skuld::test]
fn drain_step_pins_the_exact_zero_remaining_boundary() {
    use crate::containment::cgroup::test_support::{entered_leaf_at, FakeLeaf};
    use std::time::Duration;

    let fake = FakeLeaf::new("cosca-drain-step-zero-boundary", true);
    let leaf = entered_leaf_at(fake.leaf.clone());
    leaf.disarm();

    let (_guard, t0) = crate::wait::test_clock::FrozenClockGuard::install();
    let at = t0 + Duration::from_secs(3600);
    let deadline = Some(at);

    crate::wait::test_clock::advance(Duration::from_secs(3600) - Duration::from_nanos(1));
    match leaf.drain_step(deadline).expect("drain_step") {
        DrainStep::Block { .. } => {}
        DrainStep::Done(_) => panic!("1ns before the deadline must still take Block, not the shortcut"),
    }

    crate::wait::test_clock::advance(Duration::from_nanos(1));
    match leaf.drain_step(deadline).expect("drain_step") {
        DrainStep::Done(crate::containment::drain_edge::EdgeVerdict::MembersRemain) => {}
        DrainStep::Done(other) => {
            panic!("at the deadline exactly, expected Done(MembersRemain), got Done({other:?})")
        }
        DrainStep::Block { .. } => {
            panic!("at the deadline exactly, drain_step must take the zero-remaining shortcut, not Block")
        }
    }
}

/// `wait_drained`'s bounded arm, driven end to end on a `FakeLeaf` (no cgroup needed): a
/// populated leaf that never drains must answer `MembersRemain` no earlier than the caller's own
/// deadline. No upper bound is asserted — only that it never answers early.
#[cfg(target_os = "linux")]
#[skuld::test]
fn wait_drained_through_wait_deadline_never_answers_early() {
    use crate::containment::cgroup::test_support::{entered_leaf_at, FakeLeaf, WaitDeadlineArgGuard};
    use crate::containment::drain_edge::EdgeVerdict;
    use std::time::{Duration, Instant};

    let fake = FakeLeaf::new("cosca-wait-drained-fakeleaf-bounded", true);
    let leaf = entered_leaf_at(fake.leaf.clone());
    leaf.disarm();

    const BOUND: Duration = Duration::from_millis(50);
    let start = Instant::now();
    let deadline = start + BOUND;
    let (_guard, armed_rx) = WaitDeadlineArgGuard::install();
    let result = leaf.wait_drained(Some(deadline)).expect("wait_drained");
    let elapsed = start.elapsed();

    assert_eq!(
        result,
        EdgeVerdict::MembersRemain,
        "a populated leaf that never drains must report MembersRemain once its deadline passes"
    );
    assert!(
        elapsed >= BOUND,
        "wait_drained returned after {elapsed:?}, before its own {BOUND:?} deadline"
    );
    let armed: Vec<Instant> = armed_rx.try_iter().collect();
    assert!(
        !armed.is_empty(),
        "a bounded wait with no deadline passed yet must arm `wait_deadline` at least once"
    );
    assert!(
        armed.iter().all(|&at| at == deadline),
        "wait_deadline must be armed with exactly the caller's own requested deadline \
         ({deadline:?}), got {armed:?}"
    );
}

/// `wait_drained`'s bounded arm with its frozen-clock advance dropped fails at the second round
/// instead of re-arming forever.
///
/// Mutant: drop the `advance_by_elapsed_if_frozen` call in `wait_drained` -> same panic, without
/// the seam. Mutant: drop `wait_drained`'s `check.round()` -> the leaf drains after the second
/// block is announced, `wait_drained` returns, and the test fails on "did not panic" instead of
/// the loop spinning forever.
#[cfg(target_os = "linux")]
#[skuld::test]
#[should_panic(expected = "no progress")]
fn wait_drained_panics_when_its_advance_is_dropped() {
    use crate::containment::cgroup::test_support::{entered_leaf_at, FakeLeaf, WaitObserver};
    use crate::wait::test_clock::{FrozenClockGuard, SkipAdvanceGuard};
    use std::time::Duration;

    /// Joins the drainer before the leaf's directory goes, panic or not.
    struct JoinOnDrop(Option<std::thread::JoinHandle<()>>);
    impl Drop for JoinOnDrop {
        fn drop(&mut self) {
            if let Some(drainer) = self.0.take() {
                drainer.join().expect("the drainer thread");
            }
        }
    }

    let fake = FakeLeaf::new("cosca-wait-drained-advance-dropped", true);
    let leaf = entered_leaf_at(fake.leaf.clone());
    leaf.disarm();

    // Ends a loop whose check is gone: the leaf drains once the second block is announced. The
    // announcement is sent from the waiting thread, so no timing is involved; if the wait
    // panics first, the observer guard drops the sender and the drainer returns.
    let (block_tx, block_rx) = std::sync::mpsc::channel();
    let events = fake.events.clone();
    let _drainer = JoinOnDrop(Some(std::thread::spawn(move || {
        for _ in 0..2 {
            if block_rx.recv().is_err() {
                return;
            }
        }
        FakeLeaf::set_populated(&events, false);
    })));

    let (_clock, at) = FrozenClockGuard::install();
    let _skip = SkipAdvanceGuard::install();
    WaitObserver::run_with_block_sender(block_tx, || leaf.wait_drained(Some(at + Duration::from_millis(5))).ok());
}

/// Under a frozen clock a bounded `wait_drained` on a leaf that never drains ends: each real
/// park advances the clock.
///
/// Mutant: drop the `advance_by_elapsed_if_frozen` call in `wait_drained` -> the second round
/// panics with "no progress" instead of re-arming forever.
#[cfg(target_os = "linux")]
#[skuld::test]
fn wait_drained_terminates_under_a_frozen_clock() {
    use crate::containment::cgroup::test_support::{entered_leaf_at, FakeLeaf};
    use crate::containment::drain_edge::EdgeVerdict;
    use crate::wait::test_clock::FrozenClockGuard;
    use std::time::Duration;

    let fake = FakeLeaf::new("cosca-wait-drained-frozen-clock", true);
    let leaf = entered_leaf_at(fake.leaf.clone());
    leaf.disarm();

    let (_clock, at) = FrozenClockGuard::install();
    let verdict = leaf
        .wait_drained(Some(at + Duration::from_millis(5)))
        .expect("wait_drained");
    assert_eq!(verdict, EdgeVerdict::MembersRemain);
}

// CgroupLeaf::wait_drained real-mechanism test -----
// Linux + cgroup-v2 only; each takes the `cgroup` fixture.

/// Two real, simultaneously live processes placed directly in the same leaf via the crate's own
/// `place_self_in_cgroup` — not a synthetic membership list — exercising `wait_drained`'s
/// full mechanism: the real kernel `populated` 1→0 transition once both members are gone, and a
/// real park at `wait_drained`'s `Block` arm — proven by counting the pump's changed batches
/// (`fault::set_pump_batch_notifier`) against every park that woke, not just that the wait call
/// returned.
///
/// Precondition on the kernel (cgroup-v2.rst): a `populated` flip generates a modify event on
/// `cgroup.events`; not asserted here. A pump that never broadcasts hangs this test;
/// `a_changed_batch_notifies_a_listener_that_was_there_before_it` fails it by assertion.
#[cfg(target_os = "linux")]
#[skuld::test]
fn cgroup_wait_drained_tracks_two_real_members_through_exit(#[fixture(cgroup)] _group: &Group) {
    use crate::containment::cgroup::fault;
    use crate::containment::cgroup::test_support::{assert_bounded_conclusion, WaitDeadlineArgGuard, WaitObserver};
    use crate::containment::drain_edge::EdgeVerdict;
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    let leaf =
        crate::containment::cgroup::try_create_leaf(&crate::identity::spawn_kernel(crate::identity::HostKernel), None)
            .unwrap_or_else(|e| {
                panic!(
                    "the cgroup tests are enabled but no usable delegated cgroup v2 leaf could be created \
             ({e}) — is this process running inside a writable, delegated cgroup v2 slice with \
             cgroup.kill support (kernel >= 5.14)?"
                )
            });

    let leaf_name = leaf
        .leaf_path
        .file_name()
        .expect("a leaf has a name")
        .to_str()
        .expect("leaf names are UTF-8");
    let (batches_tx, batches_rx) = mpsc::channel();
    fault::set_pump_batch_notifier(leaf_name, batches_tx);
    let mut total_woken = 0usize;

    // Each member is `cat` reading from a pipe this test holds open and never writes to or closes
    // until it explicitly kills the member (below).
    let spawn_member = |leaf: &crate::containment::cgroup::CgroupLeaf| -> StdChild {
        let procs_fd = leaf.procs_fd();
        blocker_with(|cmd| {
            cmd.stdout(Stdio::null()).stderr(Stdio::null());
            // SAFETY: `Command::pre_exec` runs this closure only between `fork` and `exec` in the
            // child; `procs_fd` is a valid, open, writable fd owned by `leaf` for the parent's whole
            // lifetime (fork gives the child its own fd-table entry pointing at the same underlying
            // open file description, and the placement closes only that child-side copy) — exactly
            // its own documented contract. `leaf` outlives every member spawned through it in this
            // test.
            unsafe {
                cmd.pre_exec(move || crate::containment::cgroup::test_support::place_in_pre_exec(procs_fd));
            }
        })
    };

    // `spawn()` returned after each member's `exec`, so its placement write has returned: a write that
    // failed would have failed the spawn.
    let mut a = spawn_member(&leaf);
    let mut b = spawn_member(&leaf);

    let procs = std::fs::read_to_string(leaf.leaf_path.join("cgroup.procs")).expect("read cgroup.procs");
    for (name, member) in [("a", &a), ("b", &b)] {
        assert!(
            procs.lines().any(|line| line.trim() == member.id().to_string()),
            "member {name} must actually be placed in the leaf; cgroup.procs is {procs:?}"
        );
    }

    let mut bounded_wait_drained = || {
        const BOUND: Duration = Duration::from_millis(250);
        let start = Instant::now();
        let deadline = start + BOUND;
        let (_deadline_arg_guard, armed_rx) = WaitDeadlineArgGuard::install();
        let (result, parks, blocks, zero_remainings) =
            WaitObserver::run(|| leaf.wait_drained(Some(deadline)).expect("wait_drained"));
        let elapsed = start.elapsed();
        assert_bounded_conclusion(&parks, blocks, zero_remainings, deadline);
        // Never early; no upper bound is asserted (scheduler lateness).
        assert!(
            elapsed >= BOUND,
            "wait_drained returned after {elapsed:?}, before its own {BOUND:?} deadline"
        );
        let armed: Vec<Instant> = armed_rx.try_iter().collect();
        assert!(
            armed.iter().all(|&at| at == deadline),
            "wait_deadline must always be armed with exactly the caller's own requested \
             deadline ({deadline:?}), got {armed:?}"
        );
        total_woken += parks.iter().filter(|p| p.woken).count();
        result
    };

    assert_eq!(
        bounded_wait_drained(),
        EdgeVerdict::MembersRemain,
        "both members are alive; must report MembersRemain"
    );

    // One survivor: `populated` never flips (still nonzero), so the verdict must not change.
    a.kill().expect("kill member a");
    a.wait().expect("reap member a");
    assert_eq!(
        bounded_wait_drained(),
        EdgeVerdict::MembersRemain,
        "one member is still alive; must still report MembersRemain"
    );

    // Both gone: an UNBOUNDED wait_drained blocks on the real kernel `populated` 1→0 edge — the
    // "external event that might never happen" case the crate's no-sleep-sync rule allows a real
    // wait for. Made deterministic without timing: run the wait on its own thread, and kill and
    // reap the last member only once that thread's own `signal_when_drain_blocks` signal proves it armed a
    // listener while the leaf still read populated — a real rendezvous, not a race against how
    // fast the kernel clears `populated` relative to `wait()` returning. The wait has no end this
    // test controls, so a wake that never arrives is not an assertion here.
    let (rendezvous_tx, rendezvous_rx) = mpsc::channel();
    let (result, parks, zero_remainings) = std::thread::scope(|scope| {
        let handle = scope.spawn(|| {
            WaitObserver::run_with_block_sender(rendezvous_tx, || {
                leaf.wait_drained(None).expect("wait_drained once both are gone")
            })
        });
        rendezvous_rx
            .recv()
            .expect("drain_step must announce blocking before wait_drained returns");
        b.kill().expect("kill member b");
        b.wait().expect("reap member b");
        handle.join().expect("wait_drained thread must not panic")
    });
    // The rendezvous already consumed one signal via `recv` above; count whatever else arrived.
    let blocks = 1 + rendezvous_rx.try_iter().count();
    assert_eq!(
        result,
        EdgeVerdict::AllMembersExited,
        "both members exited; must report AllMembersExited"
    );
    assert_eq!(
        zero_remainings, 0,
        "an unbounded call has no deadline to shortcut on, so the zero-remaining seam must never \
         fire, got {zero_remainings}"
    );
    assert_eq!(
        blocks,
        parks.len(),
        "drain_step announced blocking {blocks} times, but the wait site's own wait call \
         returned {} times — every announced block must show up as a wait-site return",
        parks.len()
    );
    assert!(
        !parks.is_empty(),
        "the rendezvous above guarantees the wait call reached the wait site at least once \
         before the kill; got none"
    );
    assert!(
        parks.iter().all(|p| p.deadline.is_none() && p.woken),
        "every park in an unbounded call is armed with no deadline and can only conclude by \
         being woken — it has no timeout to elapse, got {parks:?}"
    );
    total_woken += parks.iter().filter(|p| p.woken).count();

    // A dropped listener also returns as if woken, so count the pump's changed batches: no more
    // parks can have woken than that. Dropping the leaf stops and joins the pump, so every report
    // happens-before the read.
    drop(leaf);
    let changed_batches = batches_rx.try_iter().filter(|&notified| notified).count();
    assert!(
        total_woken <= changed_batches,
        "{total_woken} parks woke across this test, but the pump reported only \
         {changed_batches} changed batches — a woken park with no matching changed batch behind \
         it is not a real park"
    );
}

/// A real leaf of the lane.
#[cfg(target_os = "linux")]
fn lane_leaf() -> crate::containment::cgroup::CgroupLeaf {
    crate::containment::cgroup::try_create_leaf(&crate::identity::spawn_kernel(crate::identity::HostKernel), None)
        .unwrap_or_else(|e| {
            panic!(
                "the cgroup tests are enabled but no usable delegated cgroup v2 leaf could be created ({e}) — is this \
             process running inside a writable, delegated cgroup v2 slice with cgroup.kill support (kernel >= 5.14)?"
            )
        })
}

/// A `cat` blocked on its piped stdin, in the test's own cgroup until the test moves it. Once
/// placed in a leaf, declare it after the leaf, so it is killed and reaped before the leaf is
/// removed.
#[cfg(target_os = "linux")]
fn cat_member() -> (StdChild, crate::identity::ProcessId) {
    cat_member_as(None)
}

/// [`cat_member`], run as `uid` where there is one (the cgroup group's root may switch to any).
#[cfg(target_os = "linux")]
fn cat_member_as(uid: Option<u32>) -> (StdChild, crate::identity::ProcessId) {
    use std::os::unix::process::CommandExt as _;
    use std::process::Stdio;

    let child = blocker_with(|cat| {
        cat.stdout(Stdio::null()).stderr(Stdio::null());
        if let Some(uid) = uid {
            cat.uid(uid);
        }
    });
    let id = crate::identity::ProcessId::of(child.id())
        .found()
        .expect("the member's identity");
    (child, id)
}

/// Move `member` into the cgroup `dir`.
#[cfg(target_os = "linux")]
fn place(member: &StdChild, dir: &std::path::Path) {
    std::fs::write(dir.join("cgroup.procs"), member.id().to_string())
        .unwrap_or_else(|e| panic!("move {} into {}: {e}", member.id(), dir.display()));
}

/// The listing a cgroup kill makes names the members of every cgroup under the leaf, `cgroup.kill`
/// reaching them all: one in the leaf, one in a cgroup under it, and one under that.
///
/// Mutant: the listing reads the leaf's own `cgroup.procs` alone.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_cgroup_listing_names_the_members_of_the_cgroups_under_the_leaf(#[fixture(cgroup)] _group: &Group) {
    let leaf = lane_leaf();
    let (in_leaf, in_leaf_id) = cat_member();
    let (under, under_id) = cat_member();
    let (deeper, deeper_id) = cat_member();
    let nested = leaf.leaf_path.join("nested");
    let deepest = nested.join("deeper");
    std::fs::create_dir(&nested).expect("make a cgroup under the leaf");
    std::fs::create_dir(&deepest).expect("make a cgroup under that");
    place(&in_leaf, &leaf.leaf_path);
    place(&under, &nested);
    place(&deeper, &deepest);

    let (members, unobserved) = leaf.list_members();

    assert!(unobserved.is_empty(), "every member can be named: {unobserved:?}");
    for (id, who) in [
        (in_leaf_id, "the member in the leaf"),
        (under_id, "the member in a cgroup under the leaf"),
        (deeper_id, "the member two cgroups down"),
    ] {
        assert!(members.iter().any(|m| m.id == id), "{who} is named: {members:?}");
    }
}

/// A member the walk of the leaf's descendants cannot place is placed through `/proc`, and its listing
/// keeps no cgroup id: only an id that itself placed it is kept. The member's pidfd is made to read
/// an id that is no cgroup, and the walk to fail at a cgroup under the leaf.
///
/// Mutant: the id the pidfd read is kept whichever route placed the member.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_member_placed_through_proc_is_listed_with_no_cgroup_id(#[fixture(cgroup)] _group: &Group) {
    use crate::containment::cgroup::fault;
    use crate::containment::cgroup::WalkStep;

    let leaf = lane_leaf();
    let (member, id) = cat_member();
    place(&member, &leaf.leaf_path);
    std::fs::create_dir(leaf.leaf_path.join("nested")).expect("make a cgroup under the leaf");
    let _read = fault::force_pidfd_cgroup_id(u64::MAX);
    let _walk = fault::fail_walk_step("./nested", WalkStep::Id, libc::EIO);

    let (listed, unobserved) = leaf.list_members();

    assert!(unobserved.is_empty(), "{unobserved:?}");
    assert_eq!(
        listed.iter().map(|m| (m.id, m.seen)).collect::<Vec<_>>(),
        [(id, None)],
        "placed through /proc, so no cgroup id placed it"
    );
}

#[cfg(target_os = "linux")]
fn id_of(dir: &std::path::Path) -> u64 {
    crate::containment::cgroup::cgroup_id(
        rustix::fs::open(
            dir,
            rustix::fs::OFlags::PATH | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .expect("open the cgroup")
        .as_fd(),
    )
    .expect("its id")
}

/// While the guard lives, counts the walks of the leaf's descendants this thread starts: each opens
/// the leaf itself first.
#[cfg(target_os = "linux")]
fn count_walks() -> (
    std::rc::Rc<std::cell::Cell<usize>>,
    crate::containment::cgroup::fault::BeforeWalkOpen,
) {
    count_walks_and(|_| {})
}

/// [`count_walks`], also running `then` with the path of each cgroup a walk is about to open.
#[cfg(target_os = "linux")]
fn count_walks_and(
    mut then: impl FnMut(&std::path::Path) + 'static,
) -> (
    std::rc::Rc<std::cell::Cell<usize>>,
    crate::containment::cgroup::fault::BeforeWalkOpen,
) {
    let walks = std::rc::Rc::new(std::cell::Cell::new(0));
    let guard = crate::containment::cgroup::fault::set_before_walk_open({
        let walks = walks.clone();
        move |at| {
            if at == std::path::Path::new(".") {
                walks.set(walks.get() + 1);
            }
            then(at);
        }
    });
    (walks, guard)
}

/// The members of the cgroups under a leaf are placed by the listing's own walk of them, so the
/// listing walks the leaf's descendants once, for that listing, and not again for each member.
///
/// Mutant: each listed member of a nested cgroup is placed by a walk of the leaf's descendants.
#[cfg(target_os = "linux")]
#[skuld::test]
fn the_listing_walks_the_leafs_descendants_once_however_many_members_are_nested(#[fixture(cgroup)] _group: &Group) {
    use crate::containment::cgroup::fault;

    let leaf = lane_leaf();
    let nested = leaf.leaf_path.join("nested");
    std::fs::create_dir(&nested).expect("make a cgroup under the leaf");
    std::fs::create_dir(nested.join("deeper")).expect("make a cgroup under that");
    let nested_id = id_of(&nested);
    let members: Vec<_> = (0..3)
        .map(|_| {
            let (member, id) = cat_member();
            place(&member, &nested);
            (member, id)
        })
        .collect();
    let _read = fault::force_pidfd_cgroup_id(nested_id);
    let (walks, _count) = count_walks();

    let (listed, unobserved) = leaf.list_members();

    assert!(unobserved.is_empty(), "{unobserved:?}");
    let mut named: Vec<_> = listed.iter().map(|m| (m.id, m.seen)).collect();
    let mut expected: Vec<_> = members.iter().map(|(_, id)| (*id, Some(nested_id))).collect();
    named.sort_by_key(|(id, _)| id.pid());
    expected.sort_by_key(|(id, _)| id.pid());
    assert_eq!(
        named, expected,
        "every member is named, placed by the nested cgroup's id"
    );
    assert_eq!(walks.get(), 1, "one walk");
}

/// A member the leaf's own `cgroup.procs` lists, that moved into a cgroup under the leaf before it was
/// pinned, is placed by the id of that cgroup, which the listing's walk found: no walk of its own.
/// The move is made by a pidfd that reads the nested cgroup's id for a member still in the leaf.
///
/// Mutant: a member the leaf's own `cgroup.procs` lists is placed by a walk when its id is not the
/// leaf's.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_member_that_moved_into_a_cgroup_under_the_leaf_is_placed_without_a_walk(#[fixture(cgroup)] _group: &Group) {
    use crate::containment::cgroup::fault;

    let leaf = lane_leaf();
    let nested = leaf.leaf_path.join("nested");
    std::fs::create_dir(&nested).expect("make a cgroup under the leaf");
    let nested_id = id_of(&nested);
    let (member, id) = cat_member();
    place(&member, &leaf.leaf_path);
    let _read = fault::force_pidfd_cgroup_id(nested_id);
    let (walks, _count) = count_walks();

    let (listed, unobserved) = leaf.list_members();

    assert!(unobserved.is_empty(), "{unobserved:?}");
    assert_eq!(
        listed.iter().map(|m| (m.id, m.seen)).collect::<Vec<_>>(),
        [(id, Some(nested_id))],
        "placed by the nested cgroup's id"
    );
    assert_eq!(walks.get(), 1, "only the listing's own walk");
}

/// A member of a cgroup whose id the listing cannot read is not in the listing's set, so a walk
/// looks for it: that walk fails at the same cgroup, and `/proc` places the member. One walk of its
/// own, besides the listing's.
///
/// Mutant: a member whose id the listing's set lacks is placed by `/proc` with no walk, or a failed
/// walk fails the member.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_member_of_a_cgroup_whose_id_cannot_be_read_is_placed_through_proc_after_one_walk(
    #[fixture(cgroup)] _group: &Group,
) {
    use crate::containment::cgroup::fault;
    use crate::containment::cgroup::WalkStep;

    let leaf = lane_leaf();
    let nested = leaf.leaf_path.join("nested");
    std::fs::create_dir(&nested).expect("make a cgroup under the leaf");
    let nested_id = id_of(&nested);
    let (member, id) = cat_member();
    place(&member, &nested);
    let _read = fault::force_pidfd_cgroup_id(nested_id);
    let _walk = fault::fail_walk_step("./nested", WalkStep::Id, libc::EIO);
    let (walks, _count) = count_walks();

    let (listed, unobserved) = leaf.list_members();

    assert!(unobserved.is_empty(), "{unobserved:?}");
    assert_eq!(
        listed.iter().map(|m| (m.id, m.seen)).collect::<Vec<_>>(),
        [(id, None)],
        "placed through /proc, so no cgroup id placed it"
    );
    assert_eq!(walks.get(), 2, "the listing's walk and the member's own");
}

/// A cgroup under the leaf whose id cannot be read does not cost the members of the others a walk:
/// a member of a readable cgroup is placed by its id, with the listing's walk alone.
///
/// Mutant: an unreadable id anywhere under the leaf sends every member to a walk or to `/proc`.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_member_of_a_readable_cgroup_is_placed_without_a_walk_beside_an_unreadable_one(#[fixture(cgroup)] _group: &Group) {
    use crate::containment::cgroup::fault;
    use crate::containment::cgroup::WalkStep;

    let leaf = lane_leaf();
    let readable = leaf.leaf_path.join("readable");
    std::fs::create_dir(&readable).expect("make a cgroup under the leaf");
    std::fs::create_dir(readable.join("unreadable")).expect("make a cgroup under that");
    let readable_id = id_of(&readable);
    let (member, id) = cat_member();
    place(&member, &readable);
    let _read = fault::force_pidfd_cgroup_id(readable_id);
    let _walk = fault::fail_walk_step("./readable/unreadable", WalkStep::Id, libc::EIO);
    let (walks, _count) = count_walks();

    let (listed, unobserved) = leaf.list_members();

    assert!(unobserved.is_empty(), "{unobserved:?}");
    assert_eq!(
        listed.iter().map(|m| (m.id, m.seen)).collect::<Vec<_>>(),
        [(id, Some(readable_id))],
        "placed by the readable cgroup's id"
    );
    assert_eq!(walks.get(), 1, "only the listing's own walk");
}

/// A member two cgroups down is placed by its cgroup's id, with the listing's walk alone.
///
/// Mutant: the ids recorded are those of the leaf's children alone.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_member_two_cgroups_down_is_placed_without_a_walk(#[fixture(cgroup)] _group: &Group) {
    use crate::containment::cgroup::fault;

    let leaf = lane_leaf();
    let deeper = leaf.leaf_path.join("nested").join("deeper");
    std::fs::create_dir_all(&deeper).expect("make two cgroups under the leaf");
    let deeper_id = id_of(&deeper);
    let (member, id) = cat_member();
    place(&member, &deeper);
    let _read = fault::force_pidfd_cgroup_id(deeper_id);
    let (walks, _count) = count_walks();

    let (listed, unobserved) = leaf.list_members();

    assert!(unobserved.is_empty(), "{unobserved:?}");
    assert_eq!(
        listed.iter().map(|m| (m.id, m.seen)).collect::<Vec<_>>(),
        [(id, Some(deeper_id))],
        "placed by the id of the cgroup it is in"
    );
    assert_eq!(walks.get(), 1, "only the listing's own walk");
}

/// A member listed in the leaf's own `cgroup.procs`, whose pidfd reads an id the listing's set lacks
/// (a cgroup made under the leaf after the listing's walk passed the leaf), takes exactly one walk,
/// which finds it under the leaf: it is listed, placed by that id.
///
/// Mutant: a member whose id the set lacks is not looked for under the leaf, or looked for twice.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_member_in_a_cgroup_made_after_the_listing_is_placed_by_one_walk(#[fixture(cgroup)] _group: &Group) {
    use std::cell::RefCell;
    use std::rc::Rc;

    use crate::containment::cgroup::fault::{self, ForcedPidfdCgroupId};

    let leaf = lane_leaf();
    std::fs::create_dir(leaf.leaf_path.join("first")).expect("make a cgroup under the leaf");
    let (member, id) = cat_member();
    place(&member, &leaf.leaf_path);
    // Once the listing has passed the leaf, a cgroup appears in it, which the pidfd reads.
    let late = leaf.leaf_path.join("late");
    let made: Rc<RefCell<Option<(ForcedPidfdCgroupId, u64)>>> = Rc::new(RefCell::new(None));
    let (walks, _count) = count_walks_and({
        let made = made.clone();
        move |at| {
            if at == std::path::Path::new("./first") && made.borrow().is_none() {
                std::fs::create_dir(&late).expect("make a cgroup under the leaf mid-listing");
                let late_id = id_of(&late);
                *made.borrow_mut() = Some((fault::force_pidfd_cgroup_id(late_id), late_id));
            }
        }
    });

    let (listed, unobserved) = leaf.list_members();

    let late_id = made.borrow().as_ref().expect("the cgroup was made mid-listing").1;
    assert!(unobserved.is_empty(), "{unobserved:?}");
    assert_eq!(
        listed.iter().map(|m| (m.id, m.seen)).collect::<Vec<_>>(),
        [(id, Some(late_id))],
        "found under the leaf by the walk"
    );
    assert_eq!(walks.get(), 2, "the listing's walk and the member's own, one");
}

/// The same member, whose pidfd reads the id of a cgroup outside the leaf, takes the one walk, which
/// finds it nowhere: it is no member, and is not listed.
///
/// Mutant: a member whose id the set lacks is listed without a walk.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_member_in_a_cgroup_outside_the_leaf_is_not_listed_after_one_walk(#[fixture(cgroup)] _group: &Group) {
    use crate::containment::cgroup::fault;

    let leaf = lane_leaf();
    std::fs::create_dir(leaf.leaf_path.join("first")).expect("make a cgroup under the leaf");
    let (member, _id) = cat_member();
    place(&member, &leaf.leaf_path);
    let outside = id_of(leaf.leaf_path.parent().expect("a leaf has a parent cgroup"));
    let _read = fault::force_pidfd_cgroup_id(outside);
    let (walks, _count) = count_walks();

    let (listed, unobserved) = leaf.list_members();

    assert!(unobserved.is_empty(), "{unobserved:?}");
    assert!(listed.is_empty(), "outside the leaf: {listed:?}");
    assert_eq!(walks.get(), 2, "the listing's walk and the member's own, one");
}

/// A member the leaf's `cgroup.procs` lists that another process then moves into a cgroup under the
/// leaf, before the listing pins it, is listed once, and takes no walk of its own: the listing's walk
/// had visited that cgroup. A real move, with no id forced.
///
/// Mutant: a member that moved into a cgroup under the leaf is dropped or walked for.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_member_moved_into_a_cgroup_under_the_leaf_before_it_is_pinned_is_listed(#[fixture(cgroup)] _group: &Group) {
    let leaf = lane_leaf();
    let nested = leaf.leaf_path.join("nested");
    std::fs::create_dir_all(nested.join("deeper")).expect("make two cgroups under the leaf");
    let (member, id) = cat_member();
    place(&member, &leaf.leaf_path);
    // The listing has read the leaf's `cgroup.procs` and `nested`'s, and is about to open `deeper`.
    let (walks, _count) = count_walks_and({
        let pid = member.id().to_string();
        move |at| {
            if at == std::path::Path::new("./nested/deeper") {
                std::fs::write(nested.join("cgroup.procs"), &pid).expect("move the member into nested");
            }
        }
    });

    let (listed, unobserved) = leaf.list_members();

    assert!(unobserved.is_empty(), "{unobserved:?}");
    assert_eq!(listed.iter().map(|m| m.id).collect::<Vec<_>>(), [id]);
    assert_eq!(walks.get(), 1, "only the listing's own walk");
}

/// The members are listed before `cgroup.kill`, not after it: a member that has gone from the leaf by
/// the time the kill is written is still named. The member is ended and reaped right before the write,
/// so the leaf's `cgroup.procs` is empty when the kill runs.
///
/// Mutant: the listing is read after the kill.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_cgroup_lists_its_members_before_it_kills_them(#[fixture(cgroup)] _group: &Group) {
    use crate::containment::cgroup::fault;
    use crate::containment::Contains as _;

    let leaf = lane_leaf();
    let (member, id) = cat_member();
    place(&member, &leaf.leaf_path);
    let member = std::rc::Rc::new(std::cell::RefCell::new(member));
    let _ending = fault::set_before_kill_write({
        let member = member.clone();
        move || {
            let mut member = member.borrow_mut();
            member.kill().expect("end the member");
            member.wait().expect("reap the member");
        }
    });

    let (sent, wait) = leaf.kill(None).split();

    sent.outcome.into_result().expect("the leaf's kill");
    assert_eq!(
        wait.members(),
        [id.into()],
        "the member was named before the kill ended it"
    );
}

/// A cgroup kill is waited for through the kernel the leaf holds: the member the test adds to the wait
/// is a pid the host does not have (above `pid_max`), and the stated row refuses its open, where the
/// host answers `ESRCH`, which is an exit.
///
/// Mutant: `Contains::kill` of the leaf builds its `TreeKill::listed` over a host kernel.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_cgroup_kill_waits_through_the_kernel_the_leaf_holds(#[fixture(cgroup)] _group: &Group) {
    use crate::containment::Contains as _;
    use crate::identity::{spawn_kernel, FakeKernel, HostKernel, Key, ProcessId};

    const STATED: u32 = 2_000_000_000;
    let kernel = FakeKernel::over(&HostKernel).on_pidfd_open(STATED, Err(rustix::io::Errno::MFILE));
    let leaf = lane_leaf().asking_for_test(spawn_kernel(kernel));
    let (mut member, id) = cat_member();
    place(&member, &leaf.leaf_path);

    let (sent, mut wait) = leaf.kill(None).split();
    sent.outcome.into_result().expect("the leaf's kill");
    assert_eq!(wait.members(), [id.into()], "the leaf's own member was reached");
    wait.reaching([ProcessId::from_parts_for_test(STATED, Key::Pidfs(1))]);
    let err = wait.wait(None).expect_err("the stated member's open was refused");

    _ = member.wait();
    let said = crate::error::said(&err);
    assert!(
        said.contains(&format!("pid {STATED} was killed, but its exit cannot be observed")),
        "{said}"
    );
    assert_eq!(crate::error::first_os_code(&err), Some(libc::EMFILE), "{err:?}");
}

/// A kill the kernel refused names no member to wait for: its `Err` is returned, where a wait over
/// members it did not kill would hang. The wait is made to end the member where it blocks, so a mutant
/// fails by assertion.
///
/// Mutant: the members are named whether or not the kill landed.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_cgroup_kill_the_kernel_refused_waits_for_no_member(#[fixture(cgroup)] _group: &Group) {
    use std::cell::Cell;
    use std::rc::Rc;

    use crate::containment::cgroup::fault;
    use crate::containment::Contains as _;

    let leaf = lane_leaf();
    let (member, _) = cat_member();
    place(&member, &leaf.leaf_path);
    let pid = member.id();
    let _refused = fault::fail_next_kill_write();

    let (sent, wait) = leaf.kill(None).split();
    assert!(sent.outcome.into_result().is_err(), "the kill was refused");
    let blocked = Rc::new(Cell::new(false));
    let _blocking = crate::wait::block_probe::on_blocking({
        let blocked = blocked.clone();
        move || {
            blocked.set(true);
            nix::sys::signal::kill(
                nix::unistd::Pid::from_raw(pid as i32),
                nix::sys::signal::Signal::SIGKILL,
            )
            .expect("end the member");
        }
    });
    wait.wait(None).expect("a kill that failed waits for nothing");

    assert!(!blocked.get(), "the wait blocked on a member the kill did not reach");
    drop(member);
}

/// A member that left the leaf between the listing and `cgroup.kill` is not reached by the kill: it is
/// no part of the tree, so it is neither killed nor waited for. If the wait blocks on it, the probe
/// ends it, so the row fails by assertion.
///
/// Mutant: every listed member is waited for, whether or not the kill reached it.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_member_that_left_the_leaf_before_the_kill_is_neither_killed_nor_waited_for(#[fixture(cgroup)] _group: &Group) {
    use std::cell::Cell;
    use std::rc::Rc;

    use crate::containment::cgroup::fault;
    use crate::containment::Contains as _;

    let leaf = lane_leaf();
    let (member, _) = cat_member();
    place(&member, &leaf.leaf_path);
    let pid = member.id();
    let outside = leaf
        .leaf_path
        .parent()
        .expect("the leaf has a parent cgroup")
        .to_owned();
    let member = Rc::new(std::cell::RefCell::new(member));
    let _leaving = fault::set_before_kill_write({
        let member = member.clone();
        move || place(&member.borrow(), &outside)
    });
    let blocked = Rc::new(Cell::new(false));
    let _blocking = crate::wait::block_probe::on_blocking({
        let blocked = blocked.clone();
        move || {
            blocked.set(true);
            _ = nix::sys::signal::kill(
                nix::unistd::Pid::from_raw(pid as i32),
                nix::sys::signal::Signal::SIGKILL,
            );
        }
    });

    let (sent, wait) = leaf.kill(None).split();
    sent.outcome.into_result().expect("the leaf's kill");
    wait.wait(None).expect("the leaf drained");

    assert!(!blocked.get(), "the wait blocked on a member that left the leaf");
    let mut member = member.borrow_mut();
    assert_eq!(
        member.try_wait().expect("look at the member"),
        None,
        "the member outside the leaf was not killed"
    );
    member.kill().expect("end the member");
    _ = member.wait();
}

/// After a kill that landed, a listed member still in the leaf was reached (whatever its credentials: the
/// kernel's kill does not ask), one that left the leaf was not, and one that is gone has exited and
/// is kept, its wait ending at once. The check sends nothing: the members it leaves running still run.
///
/// Mutant: every listed member is kept.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_member_still_in_the_leaf_is_reached_by_the_kill_and_one_that_left_is_not(#[fixture(cgroup)] _group: &Group) {
    let leaf = lane_leaf();
    let (mut inside, inside_id) = cat_member();
    let (mut outside, outside_id) = cat_member();
    let (mut gone, gone_id) = cat_member();
    place(&inside, &leaf.leaf_path);
    place(&outside, leaf.leaf_path.parent().expect("the leaf has a parent cgroup"));
    gone.kill().expect("end the member");
    gone.wait().expect("reap the member");
    leaf.kill.record(Ok(()));

    let listed = [inside_id, outside_id, gone_id].map(listed_before).to_vec();
    let placing = leaf.reached_by_kill(listed, PlacedIn::KillsCall);

    assert_eq!(placing.reached, [inside_id, gone_id]);
    assert!(placing.unplaced.is_empty(), "every member could be placed: {placing:?}");
    for (member, who) in [
        (&mut inside, "the member in the leaf"),
        (&mut outside, "the member outside"),
    ] {
        assert_eq!(
            member.try_wait().expect("look at the member"),
            None,
            "{who} was not signalled by the check"
        );
        member.kill().expect("end the member");
        _ = member.wait();
    }
}

/// `id` as a listing before the kill would have named it, with no cgroup id seen.
#[cfg(target_os = "linux")]
fn listed_before(id: crate::identity::ProcessId) -> super::Listed {
    super::Listed { id, seen: None }
}

/// A member of another uid still in the leaf is reached by the kill and waited for, as one of the
/// tree's own uid: the kernel's `cgroup.kill` asks nobody's credentials, and the check sends nothing,
/// so no refused send takes it out. The lane's root runs the member as the `nobody` uid.
///
/// Mutant: a member the check cannot signal is left out.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_member_of_another_uid_still_in_the_leaf_is_reached_by_the_kill(#[fixture(cgroup)] _group: &Group) {
    let leaf = lane_leaf();
    let (mut other, other_id) = cat_member_as(Some(65534));
    place(&other, &leaf.leaf_path);
    let (listed, unobserved) = leaf.list_members();
    assert_eq!(
        listed.iter().map(|m| m.id).collect::<Vec<_>>(),
        [other_id],
        "the member is listed"
    );
    leaf.kill.record(Ok(()));

    let placing = leaf.reached_by_kill(listed, PlacedIn::KillsCall);

    assert_eq!(placing.reached, [other_id]);
    assert!(
        unobserved.is_empty() && placing.unplaced.is_empty(),
        "{unobserved:?} {placing:?}"
    );
    assert_eq!(
        other.try_wait().expect("look at the member"),
        None,
        "the check signalled nothing"
    );
    other.kill().expect("end the member");
    _ = other.wait();
}

/// A listed member that cannot be opened to be placed is not dropped: it is an error saying its exit
/// cannot be observed, and it names the member.
///
/// Mutant: a member whose check fails is left out without a word.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_member_whose_place_cannot_be_checked_after_the_kill_is_an_unobserved_error(#[fixture(cgroup)] _group: &Group) {
    use crate::identity::{spawn_kernel, FakeKernel, HostKernel};

    let leaf = lane_leaf();
    let (mut unplaced, unplaced_id) = cat_member();
    place(&unplaced, &leaf.leaf_path);
    let kernel = FakeKernel::over(&HostKernel).on_pidfd_open(unplaced_id.pid(), Err(rustix::io::Errno::MFILE));
    let leaf = leaf.asking_for_test(spawn_kernel(kernel));
    leaf.kill.record(Ok(()));

    let placing = leaf.reached_by_kill(vec![listed_before(unplaced_id)], PlacedIn::KillsCall);
    let unobserved = placing.unplaced;

    assert!(
        placing.reached.is_empty(),
        "a member that cannot be placed is not claimed reached"
    );
    assert_eq!(unobserved.len(), 1, "it is reported: {unobserved:?}");
    let report = crate::error::said(&unobserved[0].why);
    assert!(
        report.contains(&unplaced_id.pid().to_string()) && report.contains("exit cannot be observed"),
        "the error names the member and what is left undone: {report}"
    );
    assert_eq!(
        unobserved[0].member.id, unplaced_id,
        "the member is carried with the error: {unobserved:?}"
    );
    unplaced.kill().expect("end the member");
    _ = unplaced.wait();
}

/// The wait over a leaf's listed members blocks on a member that is running, and ends once it has exited
/// and the leaf has drained. The kill is stated, not made: a real kill ends the member before the wait
/// looks at it, so only a member the kill left running shows that the wait blocks.
#[cfg(target_os = "linux")]
#[skuld::test]
fn the_wait_over_a_leafs_listed_members_blocks_on_a_running_member(#[fixture(cgroup)] _group: &Group) {
    use std::cell::Cell;
    use std::rc::Rc;

    use crate::containment::dispatch::TreeKillOutcome;
    use crate::containment::drain_edge::DrainEdge;
    use crate::containment::TreeKill;

    let leaf = lane_leaf();
    let (mut member, id) = cat_member();
    place(&member, &leaf.leaf_path);
    let pid = member.id();
    let (members, unobserved) = leaf.list_members();
    assert_eq!(
        members.iter().map(|m| m.id).collect::<Vec<_>>(),
        [id],
        "the member is listed"
    );
    let members = members.into_iter().map(|m| m.id).collect();
    let blocked = Rc::new(Cell::new(false));
    let _blocking = crate::wait::block_probe::on_blocking({
        let blocked = blocked.clone();
        move || {
            blocked.set(true);
            nix::sys::signal::kill(
                nix::unistd::Pid::from_raw(pid as i32),
                nix::sys::signal::Signal::SIGKILL,
            )
            .expect("end the member");
        }
    });

    let (_, wait) = TreeKill::listed(
        TreeKillOutcome::Ran(Ok(())),
        members,
        unobserved,
        DrainEdge::Cgroup(&leaf),
        &crate::identity::HostKernel,
    )
    .split();
    wait.wait(None).expect("the member exited and the leaf drained");

    assert!(blocked.get(), "the wait did not block on a member that was running");
    _ = member.wait();
}

/// The parent's `cgroup.procs` fd stays close-on-exec for as long as the parent holds it. The
/// child's placement write needs it only between `fork` and `exec`, where a CLOEXEC fd is still
/// open; any other program this process starts meanwhile must not inherit a writable
/// `cgroup.procs`, through which it could move itself into the leaf and be killed with it.
#[cfg(target_os = "linux")]
#[skuld::test]
fn cgroup_leaf_procs_fd_is_not_inherited_across_exec(#[fixture(cgroup)] _group: &Group) {
    let leaf =
        crate::containment::cgroup::try_create_leaf(&crate::identity::spawn_kernel(crate::identity::HostKernel), None)
            .unwrap_or_else(|e| {
                panic!("the cgroup tests are enabled but no usable delegated cgroup v2 leaf could be created ({e})")
            });
    // SAFETY: `procs_fd` is open for as long as `leaf` lives.
    let flags = unsafe { libc::fcntl(leaf.procs_fd(), libc::F_GETFD) };
    assert_ne!(flags, -1, "F_GETFD: {}", std::io::Error::last_os_error());
    assert_ne!(
        flags & libc::FD_CLOEXEC,
        0,
        "the parent-held cgroup.procs fd must be CLOEXEC"
    );

    // An unrelated program started while the leaf is alive lists its own open descriptors.
    let out =
        crate::test_spawn::output_captured(std::process::Command::new("/bin/sh").args(["-c", "ls -l /proc/$$/fd"]))
            .expect("run sh");
    assert!(out.status.success(), "ls failed: {out:?}");
    let fds = String::from_utf8_lossy(&out.stdout);
    let procs = leaf.leaf_path.join("cgroup.procs");
    assert!(
        !fds.contains(&*procs.to_string_lossy()),
        "an unrelated program inherited {}:\n{fds}",
        procs.display()
    );
}

// Linux failure-path tests -----
// Real filesystem, no cgroup v2 required: `create_leaf_under` is parameterised by the
// directory it creates the leaf in, so every precondition it checks can be failed for real
// against a temp directory on any Linux host. The temp directory stands for the own cgroup, so it
// holds the `cgroup.procs` a cgroup always shows.

/// A temp directory that stands for the own cgroup: it holds a `cgroup.procs`.
#[cfg(target_os = "linux")]
fn own_cgroup_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("cgroup.procs"), "").expect("create cgroup.procs");
    dir
}

/// What a failed leaf creation left in the own cgroup's directory besides its `cgroup.procs`.
#[cfg(target_os = "linux")]
fn strays_in(own: &std::path::Path) -> Vec<std::ffi::OsString> {
    std::fs::read_dir(own)
        .expect("read the own cgroup")
        .map(|e| e.expect("entry").file_name())
        .filter(|name| name != "cgroup.procs")
        .collect()
}

/// An own cgroup the kernel cannot show reports the open step, its path and its errno, and makes
/// nothing: not a bare "cgroups unavailable".
///
/// The refusal is a directory that does not exist (`ENOENT`), not one whose mode forbids
/// writing: CI's cgroup lane runs as root, and root ignores directory permissions. The mode rows
/// are in `own_tests`, under the `unprivileged` group.
#[cfg(target_os = "linux")]
#[skuld::test]
fn create_leaf_under_reports_an_own_cgroup_it_cannot_open() {
    let dir = tempfile::tempdir().expect("tempdir");
    let parent = dir.path().join("no-such-slice");

    let err = match crate::containment::cgroup::create_leaf_under(
        &parent,
        &crate::identity::spawn_kernel(crate::identity::HostKernel),
        None,
    ) {
        Err(e) => e,
        Ok(_) => panic!("creating a leaf under a nonexistent directory must fail"),
    };
    assert!(
        matches!(err, LeafError::OpenOwnCgroup { .. }),
        "expected OpenOwnCgroup, got {err:?}"
    );
    let rendered = err.to_string();
    assert!(rendered.contains("no-such-slice"), "path missing from {rendered:?}");
    assert_eq!(crate::error::first_os_code(&err), Some(libc::ENOENT), "{err:?}");
}

/// An own cgroup whose `cgroup.procs` cannot be opened is the same step, naming that file.
#[cfg(target_os = "linux")]
#[skuld::test]
fn create_leaf_under_reports_an_own_cgroup_procs_it_cannot_open() {
    let dir = tempfile::tempdir().expect("tempdir");

    let err = match crate::containment::cgroup::create_leaf_under(
        dir.path(),
        &crate::identity::spawn_kernel(crate::identity::HostKernel),
        None,
    ) {
        Err(e) => e,
        Ok(_) => panic!("an own cgroup with no cgroup.procs must fail"),
    };
    assert!(matches!(err, LeafError::OpenOwnCgroup { .. }), "got {err:?}");
    assert!(err.to_string().contains("cgroup.procs"), "got {err}");
    assert_eq!(crate::error::first_os_code(&err), Some(libc::ENOENT), "{err:?}");
    assert!(
        strays_in(dir.path()).is_empty(),
        "nothing is made before the own cgroup opens"
    );
}

/// A writable directory with no `cgroup.kill` in the created leaf (i.e. not a cgroupfs, or a
/// kernel older than 5.14) reports THAT, and leaves no stray directory behind.
#[cfg(target_os = "linux")]
#[skuld::test]
fn create_leaf_under_reports_a_missing_cgroup_kill() {
    let dir = own_cgroup_dir();
    let err = match crate::containment::cgroup::create_leaf_under(
        dir.path(),
        &crate::identity::spawn_kernel(crate::identity::HostKernel),
        None,
    ) {
        Err(e) => e,
        Ok(_) => panic!("a plain directory has no cgroup.kill; leaf creation must fail"),
    };
    assert!(
        matches!(err, LeafError::KillUnsupported { .. }),
        "expected KillUnsupported, got {err:?}"
    );
    assert!(err.to_string().contains("cgroup.kill"), "got {err}");
    let strays = strays_in(dir.path());
    assert!(strays.is_empty(), "a failed leaf creation left {strays:?} behind");
}

/// A degrade whose leaf cannot be removed says so, the way `Drop` does for a leaf it could not
/// remove: a stray `cosca-*` cgroup stays on the host, and this record is all anyone will have.
#[cfg(target_os = "linux")]
#[skuld::test]
fn create_leaf_under_reports_a_leaf_its_unwind_could_not_remove() {
    crate::log_capture::install();
    let dir = own_cgroup_dir();
    let marker = dir.path().to_string_lossy().into_owned();
    crate::containment::cgroup::fault::set_force_occupy_before_unwind(true);

    let mark = crate::log_capture::mark();
    let err = match crate::containment::cgroup::create_leaf_under(
        dir.path(),
        &crate::identity::spawn_kernel(crate::identity::HostKernel),
        None,
    ) {
        Err(e) => e,
        Ok(_) => panic!("a plain directory has no cgroup.kill; leaf creation must fail"),
    };
    assert!(
        !crate::containment::cgroup::fault::occupy_before_unwind_armed(),
        "the seam must be consumed by the unwind it stands in for"
    );
    assert!(matches!(err, LeafError::KillUnsupported { .. }), "got {err:?}");
    assert_eq!(
        crate::log_capture::levels_since(mark, &marker),
        vec![log::Level::Warn],
        "the unwind left a leaf behind and must say so"
    );
    let enotempty = std::io::Error::from_raw_os_error(libc::ENOTEMPTY).to_string();
    assert!(
        crate::log_capture::records_since(mark, &marker)
            .iter()
            .any(|record| record.contains(&enotempty)),
        "the record must carry the kernel's reason"
    );
}

/// A leaf whose creation failed and that cannot be removed names what holds it, as every removal
/// does. Nothing of a child's was ever in it, so a look that names nothing lists the outside causes.
///
/// Mutants: that report does not say what holds the leaf; it lists no outside cause.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_leaf_left_by_its_failed_creation_names_who_holds_it(#[fixture(cgroup)] _group: &Group) {
    use crate::containment::cgroup::fault;
    use crate::containment::cgroup::WalkStep;

    crate::log_capture::install();
    let probe = lane_leaf();
    let own = probe.leaf_path.parent().expect("a leaf has a parent").to_path_buf();
    drop(probe);

    for unlisted in [false, true] {
        fault::set_force_kill_check_errno(libc::EIO);
        // A child cgroup: the kernel refuses the unwind's `rmdir` with `EBUSY`.
        fault::set_force_occupy_before_unwind(true);
        let listing = unlisted.then(|| fault::fail_walk_step(".", WalkStep::List, libc::EIO));

        let mark = crate::log_capture::mark();
        let err = match crate::containment::cgroup::create_leaf_under(
            &own,
            &crate::identity::spawn_kernel(crate::identity::HostKernel),
            None,
        ) {
            Err(e) => e,
            Ok(_) => panic!("the forced cgroup.kill check must fail the creation"),
        };
        drop(listing);
        let LeafError::CheckKill { path, .. } = err else {
            panic!("got {err:?}");
        };
        let leaf = path.parent().expect("cgroup.kill is in the leaf");
        let name = leaf.file_name().expect("a name").to_string_lossy().into_owned();
        let warns = crate::log_capture::warns_since(mark, &name);
        std::fs::remove_dir(leaf.join("occupant")).expect("remove the child cgroup");
        std::fs::remove_dir(leaf).expect("remove the leaf");

        assert_eq!(warns.len(), 1, "the leaf left behind is reported, once: {warns:?}");
        let warning = &warns[0];
        assert!(warning.contains("after its creation failed ("), "{warning}");
        if unlisted {
            assert!(
                warning.contains("its child cgroups could not all be listed ("),
                "{warning}"
            );
            assert!(warning.contains(ANY_OF_THEM), "{warning}");
        } else {
            assert!(warning.contains("; child cgroup \"occupant\" made in it"), "{warning}");
        }
    }
}

/// A leaf that was made, could not be opened and cannot be removed says what holds it: a mount, where the
/// open met one, and otherwise the outside causes, since nothing of a child's was ever in it.
///
/// Mutants: that report says neither; it lists the causes where the open met a mount.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_leaf_that_can_be_neither_opened_nor_removed_says_what_holds_it(#[fixture(cgroup)] _group: &Group) {
    use crate::containment::cgroup::fault;

    crate::log_capture::install();
    let probe = lane_leaf();
    let own = probe.leaf_path.parent().expect("a leaf has a parent").to_path_buf();
    drop(probe);

    for (errno, held) in [(libc::EXDEV, "a mount is on it"), (libc::EMFILE, ANY_OF_THEM)] {
        fault::set_force_leaf_open_failure(errno);
        // A child cgroup: the kernel refuses the `rmdir` with `EBUSY`.
        fault::set_force_occupy_before_unwind(true);

        let mark = crate::log_capture::mark();
        let err = match crate::containment::cgroup::create_leaf_under(
            &own,
            &crate::identity::spawn_kernel(crate::identity::HostKernel),
            None,
        ) {
            Err(e) => e,
            Ok(_) => panic!("the forced open failure must fail the creation"),
        };
        assert!(!fault::occupy_before_unwind_armed(), "the leaf was not occupied");
        let LeafError::CreateLeafDir { path, .. } = err else {
            panic!("got {err:?}");
        };
        let name = path.file_name().expect("a name").to_string_lossy().into_owned();
        let warns = crate::log_capture::warns_since(mark, &name);
        std::fs::remove_dir(path.join("occupant")).expect("remove the child cgroup");
        std::fs::remove_dir(&path).expect("remove the leaf");

        assert_eq!(warns.len(), 1, "the leaf left behind is reported, once: {warns:?}");
        let said = format!(
            "rmdir failed ({}) after it could not be opened ({}); {held}; it stays on this host",
            std::io::Error::from_raw_os_error(libc::EBUSY),
            std::io::Error::from_raw_os_error(errno)
        );
        assert!(warns[0].contains(&said), "{said:?} in {}", warns[0]);
    }
}

/// A `cgroup.kill` the kernel cannot even look up is not a missing one: the errno is the
/// diagnosis, and "the kernel is older than 5.14" would be a confident false cause. The lookup is
/// through the held leaf directory, where a temp directory yields only `ENOENT`, so the fault
/// seam supplies the errno.
#[cfg(target_os = "linux")]
#[skuld::test]
fn create_leaf_under_reports_a_cgroup_kill_it_could_not_check() {
    let dir = own_cgroup_dir();
    let parent = dir.path().to_path_buf();
    crate::containment::cgroup::fault::set_force_kill_check_errno(libc::EACCES);

    let err = match crate::containment::cgroup::create_leaf_under(
        &parent,
        &crate::identity::spawn_kernel(crate::identity::HostKernel),
        None,
    ) {
        Err(e) => e,
        Ok(_) => panic!("a plain directory has no cgroup.kill; leaf creation must fail"),
    };
    assert!(
        matches!(err, LeafError::CheckKill { .. }),
        "expected CheckKill, got {err:?}"
    );
    assert_eq!(
        crate::error::first_os_code(&err),
        Some(libc::EACCES),
        "the errno is the diagnosis: {err:?}"
    );
    let strays = strays_in(&parent);
    assert!(strays.is_empty(), "a failed leaf creation left {strays:?} behind");
}

// hard_kill outcome reporting -----
// `cgroup.kill` is the whole of the CgroupV2 mechanism's teardown promise, so whether the write
// landed is the caller's answer, not a detail. Real filesystem, no cgroupfs: a `cgroup.kill`
// that is a DIRECTORY makes the kernel refuse the write with `EISDIR` on any Linux host, which
// is the same shape as the production failures (`EACCES` after a privilege drop, `EROFS` on a
// remounted cgroupfs) — a kill that did NOT happen.

/// A `cgroup.kill` write the kernel refused must reach the caller through the public
/// `Tree::kill`'s cgroup arm, exactly as every sibling mechanism's failure does. Swallowing it
/// makes `Child::kill_tree()` return `Ok(())` over a tree that is still running.
#[cfg(target_os = "linux")]
#[skuld::test]
fn hard_kill_propagates_a_kill_the_kernel_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let leaf_path = dir.path().join("cosca-refused-kill");
    std::fs::create_dir(&leaf_path).expect("create the leaf");
    // A directory where the kernel expects a writable file: `write` fails with EISDIR.
    std::fs::create_dir(leaf_path.join("cgroup.kill")).expect("create cgroup.kill as a directory");

    let leaf = crate::containment::cgroup::CgroupLeaf::for_test_at(leaf_path);
    let err = leaf
        .hard_kill()
        .expect_err("a refused cgroup.kill write must not read as success");
    // A `Containment` over the kernel's error, not a bare `Io`: a kill that can have peers returns a
    // variant with a `source`. The errno stays down the chain, and several errnos share one `ErrorKind`.
    assert!(
        matches!(&err, crate::error::Error::Containment { source: Some(_), .. }),
        "a refused cgroup.kill write must surface as Error::Containment over the OS error, got {err:?}"
    );
    assert_eq!(
        crate::error::first_os_code(&err),
        Some(libc::EISDIR),
        "the kernel's errno must reach the caller, got {err}"
    );

    let tree = crate::containment::Tree::contained(crate::containment::Mechanism::Cgroup(leaf));
    assert!(
        tree.kill_unsettled(None).outcome().into_result().is_err(),
        "a cgroup tree must propagate like every sibling mechanism; swallowing it makes \
         kill_tree() report a completed teardown over a live tree"
    );
}

/// An already-removed leaf is a COMPLETED teardown, not a failed kill: `rmdir` on a cgroup v2
/// leaf succeeds only once the leaf is empty, so its absence is proof every member had already
/// exited. It must stay `Ok`, and must not be narrated at `warn` — nothing was reduced.
#[cfg(target_os = "linux")]
#[skuld::test]
fn hard_kill_reads_an_already_removed_leaf_as_a_completed_teardown() {
    crate::log_capture::install();
    let mark = crate::log_capture::mark();

    // Its OWN leaf name, not the shared placeholder: `log_capture` is process-wide and
    // trials can overlap (`--nocapture` with `--test-threads` > 1), so a marker a sibling test also emits makes the
    // count below a count of whatever else happened to run alongside.
    let leaf = crate::containment::cgroup::CgroupLeaf::for_test_at(std::path::PathBuf::from(
        "/nonexistent/cosca-hard-kill-already-gone",
    ));
    leaf.hard_kill()
        .expect("an already-removed leaf is a completed teardown, not a failure");

    assert_eq!(
        crate::log_capture::levels_since(mark, "cosca-hard-kill-already-gone"),
        vec![log::Level::Debug],
        "an already-gone leaf is routine: exactly one record, and not at warn"
    );
}

/// `terminate` reads an already-removed leaf as a completed teardown, as `hard_kill` does, and says it sent
/// nothing: no member was there to receive it.
///
/// Mutant: the removed leaf's `terminate` is a `Sent`.
#[cfg(target_os = "linux")]
#[skuld::test]
fn terminate_reads_an_already_removed_leaf_as_a_completed_teardown() {
    // Its own leaf name, for the reason `hard_kill`'s twin above gives.
    let leaf = crate::containment::cgroup::CgroupLeaf::for_test_at(std::path::PathBuf::from(
        "/nonexistent/cosca-terminate-already-gone",
    ));
    let answer = leaf.terminate(crate::signal::Signal::Term);
    assert_eq!(answer.outcome(), crate::stop::SendOutcome::NotSent, "{answer:?}");
    sent(answer).expect("an already-removed leaf has no member left to signal");

    let tree = crate::containment::Tree::contained(crate::containment::Mechanism::Cgroup(leaf));
    assert!(
        matches!(
            tree.terminate(0, None, None, crate::containment::TreeStop::default()),
            crate::containment::TerminateOutcome::NoneReached { result: Ok(()) }
        ),
        "terminate and hard_kill must agree about an already-gone leaf"
    );
    assert!(tree.kill_unsettled(None).outcome().into_result().is_ok());
}

// Drop's leaf-removal reporting -----
// `Drop` is the only place a leaf cosca could not remove is ever mentioned: it has returned by
// the time anything could look, and nothing — cosca or a cgroup manager — revisits a `cosca-*`
// leaf by name. A host accumulating them is diagnosable only if each one says so as it
// happens.

/// A leaf the host refuses to remove is reported through the real `Drop`. Real filesystem, any
/// Linux host: a leaf directory holding a subdirectory refuses both `rmdir`s.
#[cfg(target_os = "linux")]
#[skuld::test]
fn drop_reports_a_leaf_it_could_not_remove() {
    crate::log_capture::install();
    let dir = tempfile::tempdir().expect("tempdir");
    let leaf_path = dir.path().join("cosca-undeletable-leaf");
    std::fs::create_dir(&leaf_path).expect("create the leaf");
    // A file, not a directory: `rmdir` refuses it, and no child-cgroup sweep removes it.
    std::fs::write(leaf_path.join("occupant"), "").expect("make the leaf unremovable");

    let mark = crate::log_capture::mark();
    drop(crate::containment::cgroup::CgroupLeaf::for_test_at(leaf_path));

    assert_eq!(
        crate::log_capture::levels_since(mark, "cosca-undeletable-leaf"),
        vec![log::Level::Warn],
        "a leaf that outlived its Drop is reported, or never known about"
    );
}

/// `Drop` writes `cgroup.kill` through an unremovable leaf unless the child provably never entered it
/// (see the module's report contract): when it reported `Placed`, or when the spawn could not read
/// what it reported (`Unknown`). Before the verdict, `Drop` abandons the spawn first, which
/// reads the report the spawn recorded: nothing recorded then means the child never execs.
///
/// Mutant: an unreadable report is read as proof of absence.
#[cfg(target_os = "linux")]
#[skuld::test]
fn drop_kills_through_a_leaf_unless_the_child_provably_never_entered() {
    crate::log_capture::install();
    let reports = [
        PlacementReport::NotReported,
        PlacementReport::WriteFailed(libc::EBADF),
        PlacementReport::Placed,
        PlacementReport::Unknown(libc::EIO),
    ];
    // Before the verdict `Drop` reads the report the leaf holds; after it, from what the verdict
    // recorded when it took it.
    for (report, verdict_taken) in reports.into_iter().flat_map(|report| [(report, false), (report, true)]) {
        let kills = matches!(report, PlacementReport::Placed | PlacementReport::Unknown(_));
        let dir = tempfile::tempdir().expect("tempdir");
        let leaf_path = dir.path().join("cosca-drop-kill-leaf");
        std::fs::create_dir(&leaf_path).expect("create the leaf");
        // A file, not a directory: `rmdir` refuses it, and no child-cgroup sweep removes it.
        std::fs::write(leaf_path.join("occupant"), "").expect("make the leaf unremovable");

        let mut leaf = crate::containment::cgroup::CgroupLeaf::for_test_at(leaf_path.clone());
        leaf.record_placement(report);
        if verdict_taken {
            // The verdict needs a live pid: this process's own stands in for the child.
            assert_eq!(
                leaf.take_placement(handle_of(std::process::id(), &pidfd_of(std::process::id())))
                    .is_ok(),
                report == PlacementReport::Placed
            );
            assert!(!leaf.holds_spawn_resources());
        }
        let mark = crate::log_capture::mark();
        drop(leaf);

        assert_eq!(
            leaf_path.join("cgroup.kill").exists(),
            kills,
            "a child that reported {report:?} (verdict taken: {verdict_taken}): cgroup.kill \
             written must be {kills}"
        );
        assert_eq!(
            crate::log_capture::levels_since(mark, &leaf_path.to_string_lossy()),
            vec![log::Level::Warn],
            "the unremoved leaf is reported either way"
        );
    }
}

// detach's disarm -----
// See `CgroupLeaf::disarm`.

/// A disarmed leaf never writes `cgroup.kill`, and leaves the occupied directory alone. The
/// occupant stands in for the detached tree; a real leaf refuses both `rmdir`s while one runs.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_disarmed_leaf_does_not_kill_the_tree_it_was_detached_from() {
    crate::log_capture::install();
    let dir = tempfile::tempdir().expect("tempdir");
    let leaf_path = dir.path().join("cosca-detached-leaf");
    std::fs::create_dir(&leaf_path).expect("create the leaf");
    std::fs::write(leaf_path.join("occupant"), "").expect("stand in for the detached tree");
    std::fs::write(leaf_path.join("cgroup.kill"), b"").expect("create cgroup.kill");
    // `populated 1`: a real cgroupfs always has this file, and Drop's never-killed branch reads
    // it to tell a leaf still holding its tree from one that already drained on its own.
    std::fs::write(leaf_path.join("cgroup.events"), b"populated 1\nfrozen 0\n").expect("create cgroup.events");

    let tree = crate::containment::Tree::contained(crate::containment::Mechanism::Cgroup(entered_leaf_at(
        leaf_path.clone(),
    )));
    let mark = crate::log_capture::mark();
    tree.disarm().expect("disarm");
    drop(tree);

    assert_eq!(
        std::fs::read(leaf_path.join("cgroup.kill")).expect("read cgroup.kill"),
        b"",
        "a detached tree must not be killed: cgroup.kill must never be written"
    );
    assert!(leaf_path.is_dir(), "the detached tree's leaf must survive with it");
    assert_eq!(
        crate::log_capture::levels_since(mark, "cosca-detached-leaf"),
        vec![log::Level::Debug],
        "a leaf left behind for a detached tree is what the caller asked for, not a leak"
    );
}

/// The same leaf, left armed, DOES fire `cgroup.kill` — so the test above pins the disarm, not
/// an inert path.
#[cfg(target_os = "linux")]
#[skuld::test]
fn an_armed_leaf_still_kills_the_tree_on_drop() {
    let dir = tempfile::tempdir().expect("tempdir");
    let leaf_path = dir.path().join("cosca-armed-leaf");
    std::fs::create_dir(&leaf_path).expect("create the leaf");
    std::fs::write(leaf_path.join("occupant"), "").expect("keep the leaf unremovable");
    std::fs::write(leaf_path.join("cgroup.kill"), b"").expect("create cgroup.kill");

    drop(entered_leaf_at(leaf_path.clone()));

    assert_eq!(
        std::fs::read(leaf_path.join("cgroup.kill")).expect("read cgroup.kill"),
        b"1",
        "an occupied leaf that was NOT detached must still be killed on Drop"
    );
}

/// A disarmed leaf whose tree has already gone still removes the empty directory: detach gives
/// up the KILL, not the tidying. cosca does not come back for a leaf it left.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_disarmed_leaf_still_removes_itself_once_it_is_empty() {
    let dir = tempfile::tempdir().expect("tempdir");
    let leaf_path = dir.path().join("cosca-detached-empty-leaf");
    std::fs::create_dir(&leaf_path).expect("create the leaf");

    let tree = crate::containment::Tree::contained(crate::containment::Mechanism::Cgroup(entered_leaf_at(
        leaf_path.clone(),
    )));
    tree.disarm().expect("disarm");
    drop(tree);

    assert!(
        !leaf_path.exists(),
        "an empty leaf is removable, and cosca does not come back for one it left"
    );
}

/// A disarmed leaf whose tree the caller KILLED (`kill_on_drop(false)`, `kill_tree()`, no
/// `wait_tree()`) is not simply left behind for a live detached tree: this fix makes `Drop`
/// wait for that kill's drain before retrying the `rmdir`, exactly as the armed path does (see
/// `a_disarmed_leaf_whose_tree_was_killed_removes_itself_only_after_it_drains`, which proves the
/// retried `rmdir` succeeds once a — there, simulated — drain completes). This leaf's directory
/// has no `cgroup.events`, so its drain watch arms as already-gone (see `DrainWatch::arm`) and the
/// wait is a no-op — the retried `rmdir` still fails here on `ENOTEMPTY`, from the leftover
/// `occupant` and `cgroup.kill` files left in the directory, a genuine leftover unrelated to the
/// drain. It is reported once, at `warn`, like every other leaf `Drop` fails to remove.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_disarmed_leaf_whose_tree_was_killed_but_still_refuses_rmdir_is_reported_once() {
    crate::log_capture::install();
    let dir = tempfile::tempdir().expect("tempdir");
    let leaf_path = dir.path().join("cosca-killed-opted-out-leaf");
    std::fs::create_dir(&leaf_path).expect("create the leaf");
    std::fs::write(leaf_path.join("occupant"), "").expect("leftover file that makes rmdir fail with ENOTEMPTY");
    std::fs::write(leaf_path.join("cgroup.kill"), b"").expect("create cgroup.kill");

    let leaf = entered_leaf_at(leaf_path);
    leaf.disarm();
    // Only sets the leaf's "killed" flag: this test's subject is the log level, not the write.
    leaf.hard_kill().expect("kill the tree");
    let mark = crate::log_capture::mark();
    drop(leaf);

    let records = crate::log_capture::records_since(mark, "cosca-killed-opted-out-leaf");
    assert_eq!(
        crate::log_capture::levels_since(mark, "cosca-killed-opted-out-leaf"),
        vec![log::Level::Warn],
        "a killed tree's leaf that outlived its Drop is a leak, got {records:?}"
    );
    assert!(
        records.iter().all(|r| !r.contains("detached")),
        "the caller killed this tree; it was not left running, got {records:?}"
    );
}

/// A SIGTERM is catchable, so `terminate_tree()` proves no teardown: a disarmed leaf whose tree
/// ignored a SIGTERM that was sent is a live opted-out tree keeping its leaf, reported at `debug`,
/// not a leak. Mutant for the premise: "`terminate` sends nothing" (the SIGTERM assertion fails).
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_disarmed_leaf_whose_tree_survived_terminate_is_not_reported_as_a_leak(#[fixture(cgroup)] _group: &Group) {
    use std::io::Read as _;

    crate::log_capture::install();
    let mut sh = std::process::Command::new("sh");
    sh.args(["-c", "trap '' TERM; echo r; exec cat"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped());
    let (leaf, mut member) = entered_real_leaf_of(Some(sh));
    let pid = member.id();
    let leaf_path = leaf.path().to_owned();
    let leaf_name = leaf_path
        .file_name()
        .expect("a leaf name")
        .to_string_lossy()
        .into_owned();
    // The member ignores SIGTERM from here on, and keeps it ignored through its `exec`.
    let mut ready = [0u8; 2];
    member
        .stdout
        .as_mut()
        .expect("piped stdout")
        .read_exact(&mut ready)
        .expect("the member reports that it ignores SIGTERM");
    leaf.disarm();
    crate::containment::cgroup::fault::take_member_terms();
    sent(leaf.terminate(crate::signal::Signal::Term)).expect("terminate the leaf");
    assert_eq!(
        crate::containment::cgroup::fault::take_member_terms(),
        [(Some(pid), crate::send_log::Via::Pidfd, libc::SIGTERM)],
        "the SIGTERM the member survives was sent"
    );
    let mark = crate::log_capture::mark();
    drop(leaf);
    let levels = crate::log_capture::levels_since(mark, &leaf_name);
    let records = crate::log_capture::records_since(mark, &leaf_name);
    // The member lives until its stdin closes: the leaf's `Drop` has run with it alive. `wait`
    // closes it.
    member.wait().expect("reap the member");
    // The disarmed leaf was left for its tree; the tree is gone, and the leaf is empty.
    std::fs::remove_dir(&leaf_path).expect("remove the emptied leaf");

    assert_eq!(
        levels,
        vec![log::Level::Debug],
        "a tree that survived SIGTERM is left running, not leaked, got {records:?}"
    );
}

/// A disarmed leaf whose directory is already GONE leaves nothing behind, so `Drop` must not
/// say it did. `rmdir` failing with `ENOENT` is proof of removal, not of survival — the armed
/// path already reads it that way, and a detached leaf's one `rmdir` is the only reading it
/// gets.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_disarmed_leaf_that_is_already_gone_reports_nothing() {
    crate::log_capture::install();
    let leaf = entered_leaf_at(std::path::PathBuf::from("/nonexistent/cosca-detached-gone-leaf"));
    leaf.disarm();

    let mark = crate::log_capture::mark();
    drop(leaf);

    assert_eq!(
        crate::log_capture::levels_since(mark, "cosca-detached-gone-leaf"),
        Vec::<log::Level>::new(),
        "nothing is left behind for the detached tree, so there is nothing to report"
    );
}

// Drop's three flags -----
// See the truth table in `CgroupLeaf`'s `Drop`.

/// All four combinations, each against an occupied leaf whose verdict is taken: only both-set
/// writes `cgroup.kill`.
#[cfg(target_os = "linux")]
#[skuld::test]
fn drop_kills_only_a_leaf_its_child_entered_and_that_is_armed() {
    for (entered, armed) in [(true, true), (true, false), (false, true), (false, false)] {
        let dir = tempfile::tempdir().expect("tempdir");
        let leaf_path = dir.path().join("cosca-two-flags-leaf");
        std::fs::create_dir(&leaf_path).expect("create the leaf");
        std::fs::write(leaf_path.join("occupant"), "").expect("keep the leaf unremovable");
        std::fs::write(leaf_path.join("cgroup.kill"), b"").expect("create cgroup.kill");

        let leaf = if entered {
            entered_leaf_at(leaf_path.clone())
        } else {
            let mut leaf = crate::containment::cgroup::CgroupLeaf::for_test_at(leaf_path.clone());
            leaf.record_placement(PlacementReport::WriteFailed(libc::EBADF));
            assert!(
                leaf.take_placement(handle_of(std::process::id(), &pidfd_of(std::process::id())))
                    .is_err(),
                "a failed write is not a placement"
            );
            leaf
        };
        if !armed {
            leaf.disarm();
        }
        drop(leaf);

        let expected: &[u8] = if entered && armed { b"1" } else { b"" };
        assert_eq!(
            std::fs::read(leaf_path.join("cgroup.kill")).expect("read cgroup.kill"),
            expected,
            "entered={entered}, armed={armed}"
        );
    }
}

// A killed leaf's drain, armed and disarmed -----
// Each test gives a fake leaf cgroupfs's `rmdir` answers through the rmdir hook, and drives it from
// the thread of the drop's drain wait, as that wait is about to block.

/// An armed `Drop` that kills through its leaf removes it only once the leaf has drained: no
/// `rmdir` after the `cgroup.kill` write sees `populated 1`.
#[cfg(target_os = "linux")]
#[skuld::test]
fn an_armed_drop_removes_its_leaf_only_after_it_drains() {
    use crate::containment::cgroup::fault;
    use crate::containment::cgroup::test_support::FakeLeaf;

    let fake = FakeLeaf::new("cosca-draining-leaf", true);
    let (leaf, events) = (fake.leaf.clone(), fake.events.clone());
    fault::set_rmdir_hook(move |_| FakeLeaf::rmdir(&leaf, &events));
    let events = fake.events.clone();
    let actor = on_each_drain_block(move || FakeLeaf::set_populated(&events, false));

    fault::record_leaf_steps();
    drop(entered_leaf_at(fake.leaf.clone()));
    let steps = fault::take_leaf_steps();
    drop(actor);
    fault::take_rmdir_hook();

    assert!(
        !fake.leaf.exists(),
        "the drop must remove the drained leaf, got {steps:?}"
    );
    assert_eq!(
        fake.kill_written(),
        crate::containment::cgroup::KILL_PAYLOAD,
        "the drop must write cgroup.kill, not only record the step, got {steps:?}"
    );
    let killed_at = steps
        .iter()
        .position(|s| s == "kill")
        .unwrap_or_else(|| panic!("an occupied armed leaf must be killed through, got {steps:?}"));
    let after_kill = &steps[killed_at + 1..];
    assert!(!after_kill.is_empty(), "the drop must retry the rmdir, got {steps:?}");
    assert!(
        after_kill.iter().all(|s| s.starts_with("rmdir populated 0")),
        "every rmdir after the kill must wait for the drain, got {steps:?}"
    );
}

/// Disarmed twin of `an_armed_drop_removes_its_leaf_only_after_it_drains`: a
/// leaf whose caller explicitly killed the tree (`hard_kill`, mirroring `Child::kill_tree()`)
/// and THEN disarmed `Drop`'s own teardown (`kill_on_drop(false)`) must still have its `Drop`
/// wait for that kill's drain before its retried `rmdir` — not fire one unwaited `rmdir` and
/// report the leaf left behind while the kill it already made is still draining.
///
/// Deterministic, no sleeps: `on_each_drain_block` drives the fake leaf's `populated` flag from
/// `Drop`'s own thread, as its wait is about to block.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_disarmed_leaf_whose_tree_was_killed_removes_itself_only_after_it_drains() {
    use crate::containment::cgroup::fault;
    use crate::containment::cgroup::test_support::FakeLeaf;

    let fake = FakeLeaf::new("cosca-disarmed-draining-leaf", true);
    let (leaf, events) = (fake.leaf.clone(), fake.events.clone());
    fault::set_rmdir_hook(move |_| FakeLeaf::rmdir(&leaf, &events));
    let events = fake.events.clone();
    let actor = on_each_drain_block(move || FakeLeaf::set_populated(&events, false));

    let leaf = entered_leaf_at(fake.leaf.clone());
    leaf.disarm();
    leaf.hard_kill().expect("kill the tree");
    fake.clear_kill();

    fault::record_leaf_steps();
    drop(leaf);
    let steps = fault::take_leaf_steps();
    drop(actor);
    fault::take_rmdir_hook();

    assert!(
        !fake.leaf.exists(),
        "a disarmed Drop must still remove a leaf its caller already killed, once it drains, got {steps:?}"
    );
    assert_eq!(fake.kill_written(), b"", "the landed kill is not written again");
    // The kill happened before `record_leaf_steps()`, so it leaves no step here.
    assert_eq!(
        steps,
        vec!["rmdir populated 1", "rmdir populated 0"],
        "a disarmed leaf's landed kill is not written again, and the rmdir retries only once it drains, got {steps:?}"
    );
}

/// An armed `Drop` after a `cgroup.kill` that failed does not write it again: the failure is final,
/// and the leaf is left behind, with a warn that does not repeat the refusal, which the write's caller has. The
/// fault fails only the first
/// write, so a second would be recorded as a kill, and the drop would then wait for the leaf's drain.
/// A fake leaf nothing drains holds that wait open, so the drop ends it itself, at the moment it is
/// about to block, and the test sees that it did: the drop's own thread is both the waiter and the
/// one that ends the wait, so the order between them is the call order.
///
/// Mutants: the armed `Drop` writes `cgroup.kill` again after a failed write; it says the refusal again.
#[cfg(target_os = "linux")]
#[skuld::test]
fn an_armed_drop_after_a_failed_kill_does_not_write_it_again() {
    use crate::containment::cgroup::fault;
    use crate::containment::cgroup::test_support::FakeLeaf;

    crate::log_capture::install();
    let name = "cosca-armed-drop-earlier-kill-failed";
    let fake = FakeLeaf::new(name, true);
    let (leaf_dir, events) = (fake.leaf.clone(), fake.events.clone());
    fault::set_rmdir_hook(move |_| FakeLeaf::rmdir(&leaf_dir, &events));
    let waited = std::rc::Rc::new(std::cell::Cell::new(false));
    let events = fake.events.clone();
    let _release = crate::wait::block_probe::on_drain_block({
        let waited = std::rc::Rc::clone(&waited);
        move || {
            waited.set(true);
            FakeLeaf::set_populated(&events, false);
        }
    });
    let leaf = entered_leaf_at(fake.leaf.clone());
    {
        let _first_write_fails = fault::fail_next_kill_write();
        leaf.hard_kill().expect_err("the forced failure");
    }
    let mark = crate::log_capture::mark();
    fault::record_leaf_steps();
    drop(leaf);
    let steps = fault::take_leaf_steps();
    fault::take_rmdir_hook();

    assert!(
        !waited.get(),
        "the drop waited for a drain, so it wrote cgroup.kill again"
    );
    assert_eq!(steps, ["rmdir populated 1"], "no second write, and no wait for a drain");
    assert_eq!(fake.kill_written(), b"", "nothing wrote cgroup.kill");
    assert!(fake.leaf.exists(), "the leaf is left behind");
    // Its caller has the refusal: the drop says only that the leaf is left.
    let warns = crate::log_capture::warns_since(mark, "");
    assert_eq!(warns.len(), 1, "the leaf left behind is warned of once: {warns:?}");
    let refusal = std::io::Error::from_raw_os_error(libc::EIO).to_string();
    assert!(
        warns[0].contains("the kill through it failed") && !warns[0].contains(&refusal),
        "{warns:?}"
    );
}

/// An armed `Drop` after a `cgroup.kill` that landed (`kill_tree()`) waits for that kill's drain and
/// does not write it again: one write per teardown. The cleared fake file shows a second write.
///
/// Mutant: the armed `Drop` writes `cgroup.kill` again after a landed write.
#[cfg(target_os = "linux")]
#[skuld::test]
fn an_armed_drop_after_a_landed_kill_waits_for_its_drain_and_does_not_write_it_again() {
    use crate::containment::cgroup::fault;
    use crate::containment::cgroup::test_support::FakeLeaf;

    let fake = FakeLeaf::new("cosca-armed-drop-landed-kill", true);
    let (leaf_dir, events) = (fake.leaf.clone(), fake.events.clone());
    fault::set_rmdir_hook(move |_| FakeLeaf::rmdir(&leaf_dir, &events));
    let events = fake.events.clone();
    let actor = on_each_drain_block(move || FakeLeaf::set_populated(&events, false));

    let leaf = entered_leaf_at(fake.leaf.clone());
    leaf.hard_kill().expect("kill the tree");
    fake.clear_kill();
    fault::record_leaf_steps();
    drop(leaf);
    let steps = fault::take_leaf_steps();
    drop(actor);
    fault::take_rmdir_hook();

    assert_eq!(fake.kill_written(), b"", "the landed kill is not written again");
    assert_eq!(
        steps,
        ["rmdir populated 1", "rmdir populated 0"],
        "the drop waits for the drain of the kill that landed, then removes the leaf"
    );
    assert!(!fake.leaf.exists());
}

/// A failed `cgroup.kill` write leaves the tree not killed, so a later tree kill writes again.
///
/// Mutant: `CgroupLeaf::bare_kill` answers with the recorded failure and writes nothing.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_later_tree_kill_writes_a_failed_cgroup_kill_again() {
    use crate::containment::cgroup::fault;
    use crate::containment::cgroup::test_support::FakeLeaf;
    use crate::containment::{Call, KillTree, Mechanism, Tree};

    let fake = FakeLeaf::new("cosca-failed-kill-written-again", false);
    let (leaf_dir, events) = (fake.leaf.clone(), fake.events.clone());
    fault::set_rmdir_hook(move |_| FakeLeaf::rmdir(&leaf_dir, &events));
    let tree = Tree::contained(Mechanism::Cgroup(entered_leaf_at(fake.leaf.clone())));
    let call = Call {
        walk: None,
        walk_follows: &|| false,
    };
    {
        let _first_write_fails = fault::fail_next_kill_write();
        let first = tree.kill(None, call, KillTree::SendOnly).answer;
        first.expect_err("the forced failure");
    }

    let second = tree.kill(None, call, KillTree::SendOnly).answer;

    second.expect("the later kill writes, and the kernel takes it");
    assert_eq!(fake.kill_written(), b"1");
    assert!(tree.cgroup_leaf_for_test().expect("a cgroup tree").kill_landed());
    drop(tree);
    fault::take_rmdir_hook();
}

/// #194 follow-up: in `Drop`'s never-killed branch, a first `rmdir` that fails is not always the
/// caller's tree left running by request — a leaf can drain on its own (no kill needed) yet still
/// hold an empty child cgroup a grandchild left behind. `cgroup.events` already reading
/// `populated 0` is `Drop`'s cue to sweep that child cgroup away and retry, exactly as the killed
/// path already does, rather than reporting — or silently keeping — a leaf nothing is running in.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_disarmed_never_killed_leaf_sweeps_and_retries_once_it_has_already_drained() {
    use crate::containment::cgroup::fault;
    use crate::containment::cgroup::test_support::FakeLeaf;

    let fake = FakeLeaf::new("cosca-disarmed-self-drained-leaf", false);
    std::fs::create_dir(fake.leaf.join("leftover-child")).expect("leave an empty child cgroup behind");
    let (leaf, events) = (fake.leaf.clone(), fake.events.clone());
    // Real cgroupfs `rmdir` semantics: `EBUSY` while a child cgroup exists, same errno as while
    // populated — neither is proof of anything else ([`removed_after_drain`] never applies to it).
    fault::set_rmdir_hook(move |path| {
        if !path.exists() {
            return Err(std::io::Error::from_raw_os_error(libc::ENOENT));
        }
        if path.join("leftover-child").exists() {
            return Err(std::io::Error::from_raw_os_error(libc::EBUSY));
        }
        FakeLeaf::rmdir(&leaf, &events)
    });

    let leaf = entered_leaf_at(fake.leaf.clone());
    leaf.disarm();

    crate::log_capture::install();
    let mark = crate::log_capture::mark();
    drop(leaf);
    fault::take_rmdir_hook();

    assert!(
        !fake.leaf.exists(),
        "a leaf that already drained on its own must be removed once its leftover child cgroup is swept"
    );
    assert!(
        !crate::log_capture::levels_since(mark, "cosca-disarmed-self-drained-leaf").contains(&log::Level::Warn),
        "a clean sweep-and-retry is success, not a leak"
    );
}

/// The sibling of the previous test: a leaf that never killed its tree and is STILL populated
/// keeps the old single-`rmdir`, debug-only behaviour — the caller asked for the tree to be left
/// running, and `Drop` must not sweep a child cgroup a still-live tree may yet be using.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_disarmed_never_killed_leaf_still_populated_does_not_sweep() {
    use crate::containment::cgroup::fault;
    use crate::containment::cgroup::test_support::FakeLeaf;

    let fake = FakeLeaf::new("cosca-disarmed-still-populated-leaf", true);
    std::fs::create_dir(fake.leaf.join("live-child")).expect("a live tree's own child cgroup");
    let (leaf, events) = (fake.leaf.clone(), fake.events.clone());
    let sweeps = std::rc::Rc::new(std::cell::Cell::new(0));
    let counted = sweeps.clone();
    fault::set_rmdir_hook(move |path| {
        if !path.exists() {
            return Err(std::io::Error::from_raw_os_error(libc::ENOENT));
        }
        if path.join("live-child").exists() {
            counted.set(counted.get() + 1);
            return Err(std::io::Error::from_raw_os_error(libc::EBUSY));
        }
        FakeLeaf::rmdir(&leaf, &events)
    });

    let leaf = entered_leaf_at(fake.leaf.clone());
    leaf.disarm();

    crate::log_capture::install();
    let mark = crate::log_capture::mark();
    drop(leaf);
    fault::take_rmdir_hook();

    assert_eq!(
        sweeps.get(),
        1,
        "a still-populated leaf gets exactly the one, doomed rmdir, no retry"
    );
    assert!(
        fake.leaf.join("live-child").exists(),
        "a live tree's child cgroup must not be swept away"
    );
    assert_eq!(
        crate::log_capture::levels_since(mark, "cosca-disarmed-still-populated-leaf"),
        vec![log::Level::Debug],
        "a tree the caller left running is not a leak"
    );
}

/// A disarmed leaf whose caller's own `kill_tree()`/`hard_kill()` genuinely FAILED (not merely
/// "already gone") is not the "opted out and left running by request" case the debug-level message
/// promises: the caller was told the opposite of the truth if this is buried at `debug`. It is
/// reported exactly as loudly as the armed path reports its own kill failure.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_disarmed_leaf_whose_kill_attempt_failed_is_reported_at_warn() {
    use crate::containment::cgroup::fault;
    use crate::containment::cgroup::test_support::FakeLeaf;

    crate::log_capture::install();
    let fake = FakeLeaf::new("cosca-disarmed-kill-failed-leaf", true);
    // A directory, not a file, in `cgroup.kill`'s place: opening it for writing fails `EISDIR`,
    // unconditionally — no permission bit a privileged test process could bypass.
    std::fs::remove_file(fake.leaf.join("cgroup.kill")).expect("remove the real cgroup.kill");
    std::fs::create_dir(fake.leaf.join("cgroup.kill")).expect("make cgroup.kill unwritable");
    let (leaf, events) = (fake.leaf.clone(), fake.events.clone());
    fault::set_rmdir_hook(move |_| FakeLeaf::rmdir(&leaf, &events));

    let leaf = entered_leaf_at(fake.leaf.clone());
    leaf.disarm();
    // A kill the kernel took empties the leaf. This write is refused, so it never does. A call
    // that returns `Ok` anyway drains the fake here, so the `expect_err` fails by assertion.
    let killed = leaf.hard_kill();
    if killed.is_ok() {
        FakeLeaf::set_populated(&fake.events, false);
    }
    killed.expect_err("a directory cannot be written as cgroup.kill");

    let mark = crate::log_capture::mark();
    drop(leaf);
    fault::take_rmdir_hook();

    assert_eq!(
        crate::log_capture::levels_since(mark, "cosca-disarmed-kill-failed-leaf"),
        vec![log::Level::Warn],
        "a kill_tree() that actually failed is a mechanism failure, not an opt-out"
    );
}

/// A drain wait wakes when the leaf is removed, even with no event on `cgroup.events`: removing a
/// cgroup cancels a `populated` notification the kernel had postponed (see `DrainWatch`), so a
/// third party can remove a drained leaf while the wait still reads it populated. A pump that
/// never broadcasts hangs this test; `a_changed_batch_notifies_a_listener_that_was_there_before_it`
/// fails it by assertion.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_drain_wait_wakes_when_the_leaf_is_removed_without_a_populated_event() {
    use crate::containment::cgroup::test_support::FakeLeaf;
    use crate::containment::drain_edge::EdgeVerdict;

    let fake = FakeLeaf::new("cosca-removed-while-waited", true);
    let waited = fake.leaf.clone();
    let removed = fake.leaf.clone();
    let waiter = std::thread::spawn(move || {
        let _actor = on_drain_block(move || FakeLeaf::remove(&removed));
        crate::containment::cgroup::CgroupLeaf::for_test_at(waited).wait_drained(None)
    });

    assert_eq!(
        waiter.join().expect("waiter").expect("wait_drained"),
        EdgeVerdict::AllMembersExited,
        "a removed leaf holds no member"
    );
}

/// The same for a `Drop` killing through its leaf: it wakes, finds the leaf gone, and reports
/// nothing, since nothing was left behind.
#[cfg(target_os = "linux")]
#[skuld::test]
fn an_armed_drop_whose_leaf_a_third_party_removes_reports_nothing() {
    use crate::containment::cgroup::fault;
    use crate::containment::cgroup::test_support::FakeLeaf;

    crate::log_capture::install();
    let fake = FakeLeaf::new("cosca-removed-under-drop", true);
    let (leaf, events) = (fake.leaf.clone(), fake.events.clone());
    fault::set_rmdir_hook(move |_| FakeLeaf::rmdir(&leaf, &events));
    let removed = fake.leaf.clone();
    let actor = on_drain_block(move || FakeLeaf::remove(&removed));

    let mark = crate::log_capture::mark();
    drop(entered_leaf_at(fake.leaf.clone()));
    drop(actor);
    fault::take_rmdir_hook();

    let records = crate::log_capture::records_since(mark, "cosca-removed-under-drop");
    assert!(
        !crate::log_capture::levels_since(mark, "cosca-removed-under-drop").contains(&log::Level::Warn),
        "a leaf a third party removed was not left behind, got {records:?}"
    );
}

/// The report of a child whose placement write failed: it never entered the leaf.
#[cfg(target_os = "linux")]
const WRITE_FAILED: PlacementReport = PlacementReport::WriteFailed(libc::EBADF);

/// What a report of a leaf left behind lists when a look finds nothing that holds it.
#[cfg(target_os = "linux")]
const ANY_OF_THEM: &str = "it was one of: a process moved into it, a child cgroup made in it, or a mount on it \
                           or on a child cgroup";

/// What a report of a leaf left behind says when a look finds nothing that holds it.
#[cfg(target_os = "linux")]
const NOTHING_FOUND: &str =
    "a look after it found no process, child cgroup or mount (what held it is gone since, or it \
                             has a mount that the directory cosca holds does not show, such as one made in a mount \
                             namespace entered after the leaf was made)";

/// Drops an armed fake leaf whose `rmdir` answers `EBUSY` once it has drained, after `shape` has put
/// into its directory what the look is to find there. Asserts that the drop tries that `rmdir` once
/// and warns once, and answers the warning.
#[cfg(target_os = "linux")]
fn warning_of_a_fake_leaf_refused_after_its_drain(name: &str, shape: impl FnOnce(&std::path::Path)) -> String {
    use crate::containment::cgroup::fault;
    use crate::containment::cgroup::test_support::FakeLeaf;

    crate::log_capture::install();
    let fake = FakeLeaf::new(name, true);
    shape(&fake.leaf);
    let (leaf, events) = (fake.leaf.clone(), fake.events.clone());
    let drained_rmdirs = std::rc::Rc::new(std::cell::Cell::new(0));
    let counted = drained_rmdirs.clone();
    fault::set_rmdir_hook(move |_| {
        if !FakeLeaf::is_populated(&events) {
            counted.set(counted.get() + 1);
            // Something a third party did since the sweep.
            return Err(std::io::Error::from_raw_os_error(libc::EBUSY));
        }
        FakeLeaf::rmdir(&leaf, &events)
    });
    let events = fake.events.clone();
    let actor = on_each_drain_block(move || FakeLeaf::set_populated(&events, false));

    let mark = crate::log_capture::mark();
    drop(entered_leaf_at(fake.leaf.clone()));
    drop(actor);
    fault::take_rmdir_hook();

    let records = crate::log_capture::records_since(mark, name);
    assert_eq!(drained_rmdirs.get(), 1, "one rmdir after the drain, no retry");
    assert_eq!(
        crate::log_capture::levels_since(mark, name),
        vec![log::Level::Warn],
        "reported once, got {records:?}"
    );
    records[0].clone()
}

/// An `rmdir` that fails `EBUSY` after the kill, drain and sweep is terminal: `Drop` tries once,
/// then reports the leaf once. A retry would only make a third party's race rarer, never
/// impossible. A look that finds nothing holding the leaf says so, and lists what can have held it.
///
/// Mutant: a look that found nothing lists nothing.
#[cfg(target_os = "linux")]
#[skuld::test]
fn an_armed_drop_reports_an_rmdir_refused_after_its_drain_once_without_retrying() {
    let warning = warning_of_a_fake_leaf_refused_after_its_drain("cosca-refused-after-drain", |_| {});
    assert!(
        warning.contains("a look after it found no process, child cgroup or mount"),
        "{warning}"
    );
    assert!(warning.contains(ANY_OF_THEM), "{warning}");
}

/// Each pid the leaf lists is named once, and a member with no pid in this namespace, or a line that
/// is no pid, is said as what it is.
///
/// Mutants: a pid listed twice is named twice; a listed `0` is named as a pid; a line that is no pid
/// is dropped.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_leaf_left_behind_names_each_listed_process_once() {
    let warning = warning_of_a_fake_leaf_refused_after_its_drain("cosca-refused-listing", |leaf| {
        std::fs::write(leaf.join("cgroup.procs"), "7\n0\n7\nx\n").expect("write cgroup.procs");
    });
    assert!(
        warning.contains(
            "process 7 moved into it, a process in a pid namespace this one cannot see moved into it, \
             its cgroup.procs listed \"x\", which is no pid"
        ),
        "{warning}"
    );
    assert!(!warning.contains(ANY_OF_THEM), "{warning}");
}

/// A look that cannot read something names it with its error, and lists what can have held the leaf.
///
/// Mutants: a failed read is taken for an empty one; its error is left out.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_leaf_left_behind_names_what_could_not_be_read() {
    use crate::containment::cgroup::fault;
    use crate::containment::cgroup::WalkStep;

    // The sweep lists the leaf once before the look does.
    let _listing = fault::fail_walk_step_after(".", WalkStep::List, libc::EIO, 1);
    let warning = warning_of_a_fake_leaf_refused_after_its_drain("cosca-refused-unread", |leaf| {
        let procs = leaf.join("cgroup.procs");
        std::fs::remove_file(&procs).expect("remove cgroup.procs");
        // Through a link: the sweep removes an empty directory.
        std::os::unix::fs::symlink("/", &procs).expect("make a cgroup.procs that cannot be read");
    });

    for (read, errno) in [
        ("its cgroup.procs could not be read", libc::EISDIR),
        ("its child cgroups could not all be listed", libc::EIO),
    ] {
        let clause = format!("{read} ({}", std::io::Error::from_raw_os_error(errno));
        assert!(warning.contains(&clause), "{clause:?} in {warning}");
    }
    assert!(warning.contains(ANY_OF_THEM), "{warning}");
    assert!(!warning.contains("found no process"), "{warning}");
}

/// Runs `end`, a teardown of the leaf at `path`, and answers the one warning it made about it.
#[cfg(target_os = "linux")]
fn the_one_warning_about(path: &std::path::Path, end: impl FnOnce()) -> String {
    crate::log_capture::install();
    let name = path.file_name().expect("a name").to_string_lossy().into_owned();
    let mark = crate::log_capture::mark();
    end();
    let warns = crate::log_capture::warns_since(mark, &name);
    assert_eq!(warns.len(), 1, "the leaf left behind is reported, once: {warns:?}");
    warns[0].clone()
}

/// Does `act` just before the second `rmdir` of a leaf on this thread, the one after a teardown's
/// sweep, and lets the production removal run.
#[cfg(target_os = "linux")]
fn before_the_second_rmdir(mut act: impl FnMut() + 'static) -> crate::containment::cgroup::fault::ObserveRmdirs {
    let mut rmdirs = 0;
    crate::containment::cgroup::fault::observe_rmdirs(move |_| {
        rmdirs += 1;
        if rmdirs == 2 {
            act();
        }
    })
}

/// Moves `pid` into the leaf at `path` once its teardown has swept it.
#[cfg(target_os = "linux")]
fn move_in_after_the_sweep(path: &std::path::Path, pid: u32) -> crate::containment::cgroup::fault::ObserveRmdirs {
    let procs = path.join("cgroup.procs");
    before_the_second_rmdir(move || std::fs::write(&procs, pid.to_string()).expect("move a process in"))
}

/// A process another party moves into a drained leaf is what holds it: the report names it, and no
/// cause that does not apply.
///
/// Mutant: the look finds nothing.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_leaf_refused_after_its_drain_names_the_process_that_moved_in(#[fixture(cgroup)] _group: &Group) {
    let (leaf, member) = entered_real_leaf();
    let path = leaf.leaf_path.clone();
    let (intruder, _) = cat_member();
    let pid = intruder.id();

    let moving = move_in_after_the_sweep(&path, pid);
    let warning = the_one_warning_about(&path, || drop(leaf));
    drop(moving);
    drop((member, intruder));
    crate::containment::cgroup::test_support::remove_drained_leaf(&path);

    assert!(warning.contains(&format!("process {pid} moved into it")), "{warning}");
    assert!(
        !warning.contains("child cgroup") && !warning.contains("mount"),
        "{warning}"
    );
}

/// A child cgroup another party makes in a swept leaf is named; the cgroups under it are not.
///
/// Mutants: the look does not list the leaf's children; it names their descendants.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_leaf_refused_after_its_drain_names_the_child_cgroup_made_in_it(#[fixture(cgroup)] _group: &Group) {
    let (leaf, member) = entered_real_leaf();
    let path = leaf.leaf_path.clone();
    let (late, deeper) = (path.join("late"), path.join("late/deeper"));

    let (made_late, made_deeper) = (late.clone(), deeper.clone());
    let making = before_the_second_rmdir(move || {
        std::fs::create_dir(&made_late).expect("make a cgroup in the leaf");
        std::fs::create_dir(&made_deeper).expect("make a cgroup under it");
    });
    let warning = the_one_warning_about(&path, || drop(leaf));
    drop(making);
    drop(member);
    std::fs::remove_dir(&deeper).expect("remove the deeper cgroup");
    std::fs::remove_dir(&late).expect("remove the child cgroup");
    crate::containment::cgroup::test_support::remove_drained_leaf(&path);

    assert!(warning.contains("child cgroup \"late\" made in it"), "{warning}");
    assert!(
        !warning.contains("deeper") && !warning.contains("process") && !warning.contains("mount"),
        "{warning}"
    );
}

/// The leaf of a tree that opted out of teardown and exited on its own is swept and removed without a
/// kill: a process that moves in after the sweep is named.
///
/// Mutant: the report after that sweep does not say what holds the leaf.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_leaf_refused_after_a_tree_exited_on_its_own_names_the_process_that_moved_in(#[fixture(cgroup)] _group: &Group) {
    let (leaf, mut member) = entered_real_leaf();
    let path = leaf.leaf_path.clone();
    // Closes the member's stdin: it exits on its own.
    member.wait().expect("reap the member");
    // An empty child cgroup, so that the first `rmdir` of the drained leaf fails.
    std::fs::create_dir(path.join("early")).expect("make a cgroup in the leaf");
    leaf.disarm();
    let (intruder, _) = cat_member();
    let pid = intruder.id();

    let moving = move_in_after_the_sweep(&path, pid);
    let warning = the_one_warning_about(&path, || drop(leaf));
    drop(moving);
    drop(intruder);
    crate::containment::cgroup::test_support::remove_drained_leaf(&path);

    assert!(warning.contains("after its sweep"), "{warning}");
    assert!(warning.contains(&format!("process {pid} moved into it")), "{warning}");
}

/// A leaf its child never entered is removed without a kill: whatever holds it is another party's,
/// and is named.
///
/// Mutant: the report of a never-entered leaf does not say what holds it.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_leaf_its_child_never_entered_names_who_holds_it(#[fixture(cgroup)] _group: &Group) {
    let mut leaf = lane_leaf();
    let path = leaf.leaf_path.clone();
    let (intruder, _) = cat_member();
    let pid = intruder.id();
    place(&intruder, &path);
    leaf.record_placement(WRITE_FAILED);
    leaf.take_placement(handle_of(std::process::id(), &pidfd_of(std::process::id())))
        .expect_err("a child that reported a failed write never entered");

    let warning = the_one_warning_about(&path, || leaf.remove_unentered());
    drop(intruder);
    crate::containment::cgroup::test_support::remove_drained_leaf(&path);

    assert!(warning.contains("cgroup.kill not written"), "{warning}");
    assert!(warning.contains(&format!("process {pid} moved into it")), "{warning}");
}

/// An abandoned spawn's leaf that holds nothing of its child's names who holds it.
///
/// Mutant: that report does not say what holds the leaf.
#[cfg(target_os = "linux")]
#[skuld::test]
fn an_abandoned_leaf_holding_nothing_of_its_childs_names_who_holds_it(#[fixture(cgroup)] _group: &Group) {
    let mut leaf = lane_leaf();
    let path = leaf.leaf_path.clone();
    let (intruder, _) = cat_member();
    let pid = intruder.id();
    place(&intruder, &path);

    leaf.record_placement(WRITE_FAILED);
    let warning = the_one_warning_about(&path, || {
        leaf.abandon_without_child(&mut crate::containment::cgroup::NoWarn)
    });
    drop(leaf);
    drop(intruder);
    crate::containment::cgroup::test_support::remove_drained_leaf(&path);

    assert!(warning.contains("after its spawn was abandoned"), "{warning}");
    assert!(warning.contains(&format!("process {pid} moved into it")), "{warning}");
}

/// An abandoned spawn's leaf whose child cgroups were swept, and whose `rmdir` still fails, names who
/// holds it.
///
/// Mutant: the report of that second failure does not say what holds the leaf.
#[cfg(target_os = "linux")]
#[skuld::test]
fn an_abandoned_leaf_refused_after_its_sweep_names_who_holds_it(#[fixture(cgroup)] _group: &Group) {
    let mut leaf = lane_leaf();
    let path = leaf.leaf_path.clone();
    std::fs::create_dir(path.join("early")).expect("make a cgroup in the leaf");
    let (intruder, _) = cat_member();
    let pid = intruder.id();

    let moving = move_in_after_the_sweep(&path, pid);
    leaf.record_placement(WRITE_FAILED);
    let warning = the_one_warning_about(&path, || {
        leaf.abandon_without_child(&mut crate::containment::cgroup::NoWarn)
    });
    drop(moving);
    drop(leaf);
    drop(intruder);
    crate::containment::cgroup::test_support::remove_drained_leaf(&path);

    assert!(warning.contains("but rmdir failed again"), "{warning}");
    assert!(warning.contains(&format!("process {pid} moved into it")), "{warning}");
}

/// An abandoned spawn's leaf whose child cgroups could not be swept names who holds it.
///
/// Mutant: that report does not say what holds the leaf.
#[cfg(target_os = "linux")]
#[skuld::test]
fn an_abandoned_leaf_that_cannot_be_swept_names_who_holds_it(#[fixture(cgroup)] _group: &Group) {
    use crate::containment::cgroup::fault;
    use crate::containment::cgroup::WalkStep;

    let mut leaf = lane_leaf();
    let path = leaf.leaf_path.clone();
    let (intruder, _) = cat_member();
    let pid = intruder.id();
    place(&intruder, &path);
    let listing = fault::fail_walk_step(".", WalkStep::List, libc::EIO);

    leaf.record_placement(WRITE_FAILED);
    let warning = the_one_warning_about(&path, || {
        leaf.abandon_without_child(&mut crate::containment::cgroup::NoWarn)
    });
    drop(listing);
    drop(leaf);
    drop(intruder);
    crate::containment::cgroup::test_support::remove_drained_leaf(&path);

    assert!(warning.contains("a child cgroup could not be removed"), "{warning}");
    assert!(warning.contains(&format!("process {pid} moved into it")), "{warning}");
}

/// An `rmdir` refused for another reason than `EBUSY` is not blamed on anything in the leaf.
///
/// Mutant: the leaf is looked into whatever the `rmdir` answered.
#[cfg(target_os = "linux")]
#[skuld::test]
fn an_rmdir_refused_for_another_reason_is_reported_without_a_look() {
    use crate::containment::cgroup::fault;

    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("cosca-refused-otherwise");
    std::fs::create_dir(&path).expect("create the leaf");
    std::fs::write(path.join("cgroup.procs"), "7\n").expect("write cgroup.procs");
    let mut leaf = crate::containment::cgroup::CgroupLeaf::for_test_at(path.clone());
    leaf.record_placement(WRITE_FAILED);
    fault::set_rmdir_hook(|_| Err(std::io::Error::from_raw_os_error(libc::EPERM)));

    let warning = the_one_warning_about(&path, || {
        leaf.abandon_without_child(&mut crate::containment::cgroup::NoWarn)
    });
    fault::take_rmdir_hook();

    assert!(
        !warning.contains("process 7") && !warning.contains("it was one of"),
        "{warning}"
    );
}

/// A tree that opted out and whose kill failed still runs in the leaf: its processes are named as in
/// it, not as having moved in.
///
/// Mutants: that report does not say what holds the leaf; it says the processes moved in.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_leaf_whose_kill_failed_names_the_processes_still_in_it(#[fixture(cgroup)] _group: &Group) {
    let (leaf, member) = entered_real_leaf();
    let path = leaf.leaf_path.clone();
    let pid = member.id();
    {
        let _refused = crate::containment::cgroup::fault::fail_next_kill_write();
        leaf.hard_kill().expect_err("the kill write fails");
    }
    leaf.disarm();

    let warning = the_one_warning_about(&path, || drop(leaf));
    drop(member);
    crate::containment::cgroup::test_support::remove_drained_leaf(&path);

    assert!(warning.contains("is still running"), "{warning}");
    assert!(warning.contains(&format!("process {pid} is in it")), "{warning}");
    assert!(!warning.contains("moved into it"), "{warning}");
}

/// Drops an armed real leaf with a mount over its cgroup `mounted`, a child or one under a child, and
/// answers the warning. The cgroup `late`, relative to the leaf, is made after the sweep, and `unread`,
/// as the look's walk names it, has a `cgroup.procs` that fails with `EIO`.
#[cfg(target_os = "linux")]
fn warning_of_a_leaf_with_a_mount_on(
    mounted: &'static str,
    late: Option<&'static str>,
    unread: Option<&str>,
) -> String {
    use crate::containment::cgroup::fault;
    use crate::containment::cgroup::WalkStep;

    crate::log_capture::install();
    let unread = unread.map(str::to_owned);
    let (path, warning) = std::thread::spawn(move || {
        enter_a_private_mount_namespace();
        let (leaf, mut member) = entered_real_leaf();
        let stdin = member.stdin.take().expect("piped stdin");
        let path = leaf.leaf_path.clone();
        std::fs::create_dir_all(path.join(mounted)).expect("make the cgroups to mount over");
        mount_a_tmpfs_over(&path.join(mounted));
        // Released after Drop's `hard_kill()`; see `drop_under_a_mount`.
        let mut stdin = Some(stdin);
        let _guard = on_each_drain_block(move || {
            if let Some(mut s) = stdin.take() {
                crate::test_child::write_to_possibly_dead_stdin(&mut s, b"x");
            }
        });
        let made = late.map(|late| path.join(late));
        let _making = before_the_second_rmdir(move || {
            if let Some(made) = &made {
                std::fs::create_dir(made).expect("make a cgroup in the leaf");
            }
        });
        let _read = unread.map(|at| fault::fail_walk_step(&at, WalkStep::Procs, libc::EIO));
        let warning = the_one_warning_about(&path, || drop(leaf));
        (path, warning)
    })
    .join()
    .expect("the dropping thread");
    // Outside the dropping thread's namespace nothing is mounted.
    if let Some(late) = late {
        std::fs::remove_dir(path.join(late)).expect("remove the cgroup made late");
    }
    for cgroup in std::path::Path::new(mounted).ancestors() {
        if cgroup.as_os_str().is_empty() {
            continue;
        }
        std::fs::remove_dir(path.join(cgroup)).expect("remove a cgroup of the leaf");
    }
    crate::containment::cgroup::test_support::remove_drained_leaf(&path);
    warning
}

/// A mount on a child cgroup keeps the sweep from removing it: the report names the child and its
/// mount.
///
/// Mutants: the child is named alone; the mount is said as the `errno` it is met with.
#[cfg(target_os = "linux")]
#[skuld::test]
fn cgroup_a_leaf_held_by_a_mount_on_a_child_cgroup_names_both(#[fixture(cgroup)] _group: &Group) {
    let warning = warning_of_a_leaf_with_a_mount_on("late", None, None);
    assert!(
        warning.contains("child cgroup \"late\" (a mount is on it or under it) made in it"),
        "{warning}"
    );
}

/// A mount under a child cgroup is said beside a failed read of the child's processes, in it or under
/// it.
///
/// Mutants: a failed read of the child's own processes hides the mount; one under the child does.
#[cfg(target_os = "linux")]
#[skuld::test]
fn cgroup_a_mount_under_a_child_whose_processes_cannot_be_read_is_said(#[fixture(cgroup)] _group: &Group) {
    // The walk of a child's subtree names a cgroup relative to that child: `./unread`.
    for unread in ["./child", "./unread"] {
        let warning = warning_of_a_leaf_with_a_mount_on("child/mounted", Some("child/unread"), Some(unread));
        let said = format!(
            "child cgroup \"child\" (a mount is on it or under it, its processes could not all be read: {}) made in it",
            std::io::Error::from_raw_os_error(libc::EIO)
        );
        assert!(warning.contains(&said), "{unread}: {said:?} in {warning}");
    }
}

/// The processes in a child cgroup, and in the cgroups under it, hold the leaf as much as the child
/// does: each is named with that child, and a child with none is named alone.
///
/// Mutants: a child's processes are not read; only those in it are; only those under it are.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_leaf_left_behind_names_the_processes_in_and_under_each_child(#[fixture(cgroup)] _group: &Group) {
    let (leaf, member) = entered_real_leaf();
    let path = leaf.leaf_path.clone();
    let (late, deeper, bare) = (path.join("late"), path.join("late/deeper"), path.join("bare"));
    let (in_late, _) = cat_member();
    let (in_deeper, _) = cat_member();
    let pids = [in_late.id(), in_deeper.id()];

    let (made_late, made_deeper, made_bare) = (late.clone(), deeper.clone(), bare.clone());
    let making = before_the_second_rmdir(move || {
        for dir in [&made_late, &made_deeper, &made_bare] {
            std::fs::create_dir(dir).expect("make a cgroup in the leaf");
        }
        for (pid, dir) in [(pids[0], &made_late), (pids[1], &made_deeper)] {
            std::fs::write(dir.join("cgroup.procs"), pid.to_string()).expect("move a process in");
        }
    });
    let warning = the_one_warning_about(&path, || drop(leaf));
    drop(making);
    drop((member, in_late, in_deeper));
    for dir in [&deeper, &late, &bare] {
        crate::containment::cgroup::test_support::remove_drained_leaf(dir);
    }
    crate::containment::cgroup::test_support::remove_drained_leaf(&path);

    let held = format!("\"late\" (holding processes {}, {})", pids[0], pids[1]);
    assert!(warning.contains(&held), "{held:?} in {warning}");
    assert!(warning.contains("child cgroups "), "{warning}");
    assert!(warning.contains("\"bare\""), "{warning}");
    assert!(
        !warning.contains("\"bare\" (") && !warning.contains("deeper") && !warning.contains("moved into it"),
        "{warning}"
    );
}

/// A child cgroup whose processes cannot be read, or those of a cgroup under it, says so.
///
/// Mutants: the failure of the child's own read is dropped; that of a cgroup under it is.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_leaf_left_behind_says_that_a_childs_processes_could_not_be_read(#[fixture(cgroup)] _group: &Group) {
    use crate::containment::cgroup::fault;
    use crate::containment::cgroup::WalkStep;

    // The walk of a child's subtree names a cgroup relative to that child: `./deeper`.
    for failing in ["./late", "./deeper"] {
        let (leaf, member) = entered_real_leaf();
        let path = leaf.leaf_path.clone();
        let (late, deeper) = (path.join("late"), path.join("late/deeper"));

        let (made_late, made_deeper) = (late.clone(), deeper.clone());
        let making = before_the_second_rmdir(move || {
            std::fs::create_dir(&made_late).expect("make a cgroup in the leaf");
            std::fs::create_dir(&made_deeper).expect("make a cgroup under it");
        });
        let read = fault::fail_walk_step(failing, WalkStep::Procs, libc::EIO);
        let warning = the_one_warning_about(&path, || drop(leaf));
        drop(read);
        drop(making);
        drop(member);
        std::fs::remove_dir(&deeper).expect("remove the deeper cgroup");
        std::fs::remove_dir(&late).expect("remove the child cgroup");
        crate::containment::cgroup::test_support::remove_drained_leaf(&path);

        let said = format!(
            "child cgroup \"late\" (its processes could not all be read: {}) made in it",
            std::io::Error::from_raw_os_error(libc::EIO)
        );
        assert!(warning.contains(&said), "{failing}: {said:?} in {warning}");
    }
}

/// A process listed by the leaf and by a child cgroup, as one that moved between the two reads is, is
/// named once, where first listed.
///
/// Mutant: a child's processes are not deduplicated against the leaf's.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_process_listed_by_the_leaf_and_a_child_is_named_once() {
    use crate::containment::cgroup::fault;

    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("cosca-listed-twice");
    std::fs::create_dir_all(path.join("late")).expect("create the leaf and a child");
    std::fs::write(path.join("cgroup.events"), "populated 0\n").expect("write cgroup.events");
    std::fs::write(path.join("cgroup.procs"), "7\n").expect("write cgroup.procs");
    // The sweep cannot remove a directory with a file in it, so the child is still there to look at.
    std::fs::write(path.join("late/cgroup.procs"), "7\n8\n0\n").expect("write the child's cgroup.procs");
    let mut leaf = crate::containment::cgroup::CgroupLeaf::for_test_at(path.clone());
    fault::set_rmdir_hook(|_| Err(std::io::Error::from_raw_os_error(libc::EBUSY)));

    leaf.record_placement(WRITE_FAILED);
    let warning = the_one_warning_about(&path, || {
        leaf.abandon_without_child(&mut crate::containment::cgroup::NoWarn)
    });
    fault::take_rmdir_hook();

    let found = "process 7 moved into it, child cgroup \"late\" (holding process 8, holding a process in a pid \
                 namespace this one cannot see) made in it";
    assert!(warning.contains(found), "{warning}");
}

/// An armed `Drop` whose `cgroup.kill` fails gives the leaf up with its tree still running: the
/// processes are named as in it.
///
/// Mutants: that report does not say what holds the leaf; it says the processes moved in.
#[cfg(target_os = "linux")]
#[skuld::test]
fn an_armed_drop_whose_kill_fails_names_the_processes_still_in_the_leaf(#[fixture(cgroup)] _group: &Group) {
    let (leaf, member) = entered_real_leaf();
    let path = leaf.leaf_path.clone();
    let pid = member.id();

    let refused = crate::containment::cgroup::fault::fail_next_kill_write();
    let warning = the_one_warning_about(&path, || drop(leaf));
    drop(refused);
    drop(member);
    crate::containment::cgroup::test_support::remove_drained_leaf(&path);

    assert!(warning.contains("cgroup.kill failed ("), "{warning}");
    assert!(warning.contains(&format!("; process {pid} is in it")), "{warning}");
}

/// An armed `Drop` that cannot watch the drain has not seen it: the leaf's processes are named as in
/// it.
///
/// Mutants: that report does not say what holds the leaf; it says the processes moved in.
#[cfg(target_os = "linux")]
#[skuld::test]
fn an_armed_drop_that_cannot_watch_the_drain_names_the_processes_in_the_leaf() {
    use crate::containment::cgroup::fault;
    use crate::containment::cgroup::test_support::FakeLeaf;

    let fake = FakeLeaf::new("cosca-unwatched-drain", true);
    std::fs::write(fake.leaf.join("cgroup.procs"), "7\n8\n").expect("write cgroup.procs");
    fault::set_rmdir_hook(|_| Err(std::io::Error::from_raw_os_error(libc::EBUSY)));
    let leaf = entered_leaf_at(fake.leaf.clone());
    // The watch's read of a `cgroup.events` with no `populated` field fails.
    FakeLeaf::set_unreadable(&fake.events);

    let warning = the_one_warning_about(&fake.leaf, || drop(leaf));
    fault::take_rmdir_hook();

    assert!(warning.contains("its drain could not be watched ("), "{warning}");
    assert!(warning.contains("; processes 7, 8 are in it"), "{warning}");
}

/// An armed `Drop` whose sweep of the drained leaf fails says what holds it: whatever is in it moved
/// in.
///
/// Mutants: that report does not say what holds the leaf; it says the processes are in it.
#[cfg(target_os = "linux")]
#[skuld::test]
fn an_armed_drop_that_cannot_sweep_the_drained_leaf_names_who_holds_it() {
    use crate::containment::cgroup::fault;
    use crate::containment::cgroup::test_support::FakeLeaf;
    use crate::containment::cgroup::WalkStep;

    let fake = FakeLeaf::new("cosca-unswept-drained", true);
    std::fs::write(fake.leaf.join("cgroup.procs"), "7\n").expect("write cgroup.procs");
    let (leaf, events) = (fake.leaf.clone(), fake.events.clone());
    fault::set_rmdir_hook(move |_| FakeLeaf::rmdir(&leaf, &events));
    let events = fake.events.clone();
    let _drain = on_each_drain_block(move || FakeLeaf::set_populated(&events, false));
    let leaf = entered_leaf_at(fake.leaf.clone());

    let _listing = fault::fail_walk_step(".", WalkStep::List, libc::EIO);
    let warning = the_one_warning_about(&fake.leaf, || drop(leaf));
    fault::take_rmdir_hook();

    assert!(warning.contains("a child cgroup could not be removed ("), "{warning}");
    assert!(warning.contains("; process 7 moved into it"), "{warning}");
}

/// The leaf of a tree that opted out of teardown and exited on its own, whose sweep fails, says what
/// holds it: whatever is in it moved in.
///
/// Mutants: that report does not say what holds the leaf; it says the processes are in it.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_leaf_of_an_exited_tree_that_cannot_be_swept_names_who_holds_it() {
    use crate::containment::cgroup::fault;
    use crate::containment::cgroup::test_support::FakeLeaf;
    use crate::containment::cgroup::WalkStep;

    let fake = FakeLeaf::new("cosca-unswept-exited", false);
    std::fs::write(fake.leaf.join("cgroup.procs"), "7\n").expect("write cgroup.procs");
    fault::set_rmdir_hook(|_| Err(std::io::Error::from_raw_os_error(libc::EBUSY)));
    let leaf = entered_leaf_at(fake.leaf.clone());
    leaf.disarm();

    let _listing = fault::fail_walk_step(".", WalkStep::List, libc::EIO);
    let warning = the_one_warning_about(&fake.leaf, || drop(leaf));
    fault::take_rmdir_hook();

    assert!(
        warning.contains("after a caller-opted-out tree exited on its own; a child cgroup could not be removed ("),
        "{warning}"
    );
    assert!(warning.contains("; process 7 moved into it"), "{warning}");
}

/// Tears a fake leaf down with `end`, its `cgroup.procs` listing nothing and every `rmdir` of it
/// answering `EBUSY`, and answers the one warning made about it. A look then finds nothing that holds
/// it, but for what `end` puts into it.
#[cfg(target_os = "linux")]
fn warning_of_an_empty_fake_leaf(
    name: &str,
    populated: bool,
    end: impl FnOnce(&crate::containment::cgroup::test_support::FakeLeaf),
) -> String {
    use crate::containment::cgroup::fault;
    use crate::containment::cgroup::test_support::FakeLeaf;

    let fake = FakeLeaf::new(name, populated);
    fault::set_rmdir_hook(|_| Err(std::io::Error::from_raw_os_error(libc::EBUSY)));
    let warning = the_one_warning_about(&fake.leaf, || end(&fake));
    fault::take_rmdir_hook();
    warning
}

/// Given up before the leaf was seen drained, what refused its `rmdir` may have been the child's own:
/// a look that finds nothing lists no outside cause.
///
/// Mutant: one of these reports lists them.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_leaf_given_up_before_its_drain_was_seen_lists_no_outside_cause() {
    use crate::containment::cgroup::fault;
    use crate::containment::cgroup::test_support::FakeLeaf;

    let unkilled = warning_of_an_empty_fake_leaf("cosca-empty-unkilled", true, |fake| {
        let leaf = entered_leaf_at(fake.leaf.clone());
        let _refused = fault::fail_next_kill_write();
        drop(leaf);
    });
    let unwatched = warning_of_an_empty_fake_leaf("cosca-empty-unwatched", true, |fake| {
        let leaf = entered_leaf_at(fake.leaf.clone());
        FakeLeaf::set_unreadable(&fake.events);
        drop(leaf);
    });
    let opted_out = warning_of_an_empty_fake_leaf("cosca-empty-opted-out", true, |fake| {
        let leaf = entered_leaf_at(fake.leaf.clone());
        {
            let _refused = fault::fail_next_kill_write();
            leaf.hard_kill().expect_err("the kill write fails");
        }
        leaf.disarm();
        drop(leaf);
    });

    for (site, warning) in [
        ("cgroup.kill failed (", unkilled),
        ("its drain could not be watched (", unwatched),
        ("is still running", opted_out),
    ] {
        assert!(warning.contains(site), "{site:?} in {warning}");
        assert!(warning.contains(NOTHING_FOUND), "{warning}");
        assert!(!warning.contains("it was one of"), "{warning}");
    }
}

/// A leaf seen drained only after the refused `rmdir`, whose sweep then failed: what refused it may have
/// been the child's own, so a look that finds nothing lists no outside cause. The sweep's failure and
/// the look's each say their cause, also when it is the same.
///
/// Mutant: one of these reports lists outside causes.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_leaf_whose_sweep_failed_lists_no_outside_cause() {
    use crate::containment::cgroup::fault;
    use crate::containment::cgroup::WalkStep;

    let eio = std::io::Error::from_raw_os_error(libc::EIO).to_string();
    let swept = format!("a child cgroup could not be removed ({eio})");

    for (name, armed) in [("cosca-empty-swept", true), ("cosca-empty-exited", false)] {
        let warning = warning_of_an_empty_fake_leaf(name, false, |fake| {
            let leaf = entered_leaf_at(fake.leaf.clone());
            if !armed {
                leaf.disarm();
            }
            let _listing = fault::fail_walk_step(".", WalkStep::List, libc::EIO);
            drop(leaf);
        });
        let said = format!("{swept}; its child cgroups could not all be listed ({eio})");
        assert!(warning.contains(&said), "{said:?} in {warning}");
        assert!(!warning.contains("it was one of"), "{warning}");
    }

    let warning = warning_of_an_empty_fake_leaf("cosca-empty-unopened", false, |fake| {
        std::fs::create_dir(fake.leaf.join("late")).expect("make a child");
        let leaf = entered_leaf_at(fake.leaf.clone());
        let _open = fault::fail_walk_step("./late", WalkStep::Open, libc::EIO);
        drop(leaf);
    });
    let said = format!("{swept}; child cgroup \"late\" (its processes could not all be read: {eio}) made in it");
    assert!(warning.contains(&said), "{said:?} in {warning}");
    assert!(!warning.contains("it was one of"), "{warning}");
}

/// A look that fails with another error than the sweep did says that error.
///
/// Mutant: after a failed sweep, a failure of the look is said without its cause.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_sweep_and_a_look_that_fail_differently_say_both_causes() {
    use crate::containment::cgroup::fault;
    use crate::containment::cgroup::WalkStep;

    let warning = warning_of_an_empty_fake_leaf("cosca-failed-differently", false, |fake| {
        let procs = fake.leaf.join("cgroup.procs");
        std::fs::remove_file(&procs).expect("remove cgroup.procs");
        std::fs::create_dir(&procs).expect("make a cgroup.procs that cannot be read");
        let leaf = entered_leaf_at(fake.leaf.clone());
        let _listing = fault::fail_walk_step(".", WalkStep::List, libc::EIO);
        drop(leaf);
    });
    let said = format!(
        "a child cgroup could not be removed ({}); its cgroup.procs could not be read ({})",
        std::io::Error::from_raw_os_error(libc::EIO),
        std::io::Error::from_raw_os_error(libc::EISDIR)
    );
    assert!(warning.contains(&said), "{said:?} in {warning}");
}

/// Tears down a leaf at `path` whose child's placement write failed, so that it never entered.
#[cfg(target_os = "linux")]
fn drop_a_never_entered_leaf(path: &std::path::Path) {
    let mut leaf = crate::containment::cgroup::CgroupLeaf::for_test_at(path.to_path_buf());
    leaf.record_placement(WRITE_FAILED);
    leaf.take_placement(handle_of(std::process::id(), &pidfd_of(std::process::id())))
        .expect_err("a child that reported a failed write never entered");
    leaf.remove_unentered();
}

/// A look for a mount on the leaf that fails says so with its error, and is not taken for none.
///
/// Mutant: a failed look for a mount is taken for no mount.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_leaf_left_behind_says_that_a_mount_could_not_be_looked_for() {
    use crate::containment::cgroup::fault;
    use crate::containment::cgroup::WalkStep;

    // A never-entered leaf is not swept, so only the look opens it.
    let _open = fault::fail_walk_step(".", WalkStep::Open, libc::EACCES);
    let warning = warning_of_an_empty_fake_leaf("cosca-unlooked-mount", false, |fake| {
        drop_a_never_entered_leaf(&fake.leaf)
    });
    let said = format!(
        "a mount on it could not be looked for ({})",
        std::io::Error::from_raw_os_error(libc::EACCES)
    );
    assert!(warning.contains(&said), "{said:?} in {warning}");
    assert!(warning.contains(ANY_OF_THEM), "{warning}");
}

/// A child cgroup listed and gone since, before it is opened or before its `cgroup.procs` is read, is
/// named: nothing of it could not be read.
///
/// Mutants: a child gone before its open is said as a failed read; one gone before its `cgroup.procs`
/// is read is.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_child_cgroup_gone_during_the_look_is_named_without_a_failed_read() {
    use crate::containment::cgroup::fault;
    use crate::containment::cgroup::WalkStep;

    for (step, errno) in [
        (WalkStep::Open, libc::ENOENT),
        (WalkStep::Procs, libc::ENOENT),
        (WalkStep::Procs, libc::ENODEV),
    ] {
        let warning = warning_of_an_empty_fake_leaf("cosca-child-gone", false, |fake| {
            std::fs::create_dir(fake.leaf.join("late")).expect("make a child");
            let _gone = fault::fail_walk_step("./late", step, errno);
            drop_a_never_entered_leaf(&fake.leaf);
        });
        assert!(
            warning.contains("; child cgroup \"late\" made in it"),
            "{step:?} {errno}: {warning}"
        );
        assert!(!warning.contains("could not"), "{step:?} {errno}: {warning}");
    }
}

/// The look reads the cgroups under the leaf without recording them as the leaf's: what places a task
/// in the leaf's subtree is not changed by a report.
///
/// Mutant: the look records the cgroups it visits.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_look_at_what_holds_a_leaf_records_no_cgroup(#[fixture(cgroup)] _group: &Group) {
    let (leaf, member) = entered_real_leaf();
    let path = leaf.leaf_path.clone();
    let swept = leaf.dir.swept();
    let (late, deeper) = (path.join("late"), path.join("late/deeper"));

    let made = deeper.clone();
    let making = before_the_second_rmdir(move || std::fs::create_dir_all(&made).expect("make cgroups in the leaf"));
    let warning = the_one_warning_about(&path, || drop(leaf));
    drop(making);
    drop(member);
    std::fs::remove_dir(&deeper).expect("remove the deeper cgroup");
    std::fs::remove_dir(&late).expect("remove the child cgroup");
    crate::containment::cgroup::test_support::remove_drained_leaf(&path);

    assert!(warning.contains("child cgroup \"late\" made in it"), "{warning}");
    assert!(swept.is_empty(), "{swept:?}");
}

/// Tears a fake leaf down with `end`, every `rmdir` of it answering `EBUSY` and another party removing
/// it at the `removed_at`th. Answers what is warned of it, and everything said of it.
#[cfg(target_os = "linux")]
fn said_of_a_fake_leaf_removed_at(
    name: &str,
    populated: bool,
    removed_at: u32,
    end: impl FnOnce(&crate::containment::cgroup::test_support::FakeLeaf),
) -> (Vec<String>, Vec<String>) {
    use crate::containment::cgroup::fault;
    use crate::containment::cgroup::test_support::FakeLeaf;

    crate::log_capture::install();
    let fake = FakeLeaf::new(name, populated);
    let mut rmdirs = 0;
    fault::set_rmdir_hook(move |leaf| {
        rmdirs += 1;
        if rmdirs == removed_at {
            FakeLeaf::remove(leaf);
        }
        Err(std::io::Error::from_raw_os_error(libc::EBUSY))
    });
    let mark = crate::log_capture::mark();
    end(&fake);
    fault::take_rmdir_hook();
    assert!(
        !fake.leaf.exists(),
        "{name}: the leaf was not removed at `rmdir` {removed_at}"
    );

    (
        crate::log_capture::warns_since(mark, name),
        crate::log_capture::records_since(mark, name),
    )
}

/// [`said_of_a_fake_leaf_removed_at`] for a teardown that warns of nothing, which it asserts. Answers
/// what is said of the leaf.
#[cfg(target_os = "linux")]
fn records_of_a_fake_leaf_removed_at(
    name: &str,
    populated: bool,
    removed_at: u32,
    end: impl FnOnce(&crate::containment::cgroup::test_support::FakeLeaf),
) -> Vec<String> {
    let (warns, records) = said_of_a_fake_leaf_removed_at(name, populated, removed_at, end);
    assert!(warns.is_empty(), "{name}: a leaf that is gone is warned of: {warns:?}");
    records
}

/// A leaf that another party removes after the refused `rmdir`, so that the look finds it gone, was not
/// left behind: no report of a leaf left behind is given for it, as none is for an `rmdir` that finds it
/// gone. What the teardown met is said at debug. A refused kill that no returned error carries is warned
/// of besides ([`a_refused_kill_of_a_leaf_then_found_gone_is_warned_of`]).
///
/// Mutants: the look takes a gone leaf for one it could not read; a gone leaf is warned of.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_leaf_the_look_finds_gone_is_not_reported_as_left_behind() {
    use crate::containment::cgroup::fault;
    use crate::containment::cgroup::test_support::FakeLeaf;
    use crate::containment::cgroup::NoWarn;
    use crate::containment::cgroup::WalkStep;

    let abandon = |fake: &FakeLeaf| {
        let mut leaf = crate::containment::cgroup::CgroupLeaf::for_test_at(fake.leaf.clone());
        leaf.record_placement(WRITE_FAILED);
        leaf.abandon_without_child(&mut NoWarn);
    };
    let unwatched = records_of_a_fake_leaf_removed_at("cosca-gone-unwatched", true, 1, |fake| {
        let leaf = entered_leaf_at(fake.leaf.clone());
        FakeLeaf::set_unreadable(&fake.events);
        drop(leaf);
    });
    let unswept = records_of_a_fake_leaf_removed_at("cosca-gone-unswept", false, 1, |fake| {
        let leaf = entered_leaf_at(fake.leaf.clone());
        let _listing = fault::fail_walk_step(".", WalkStep::List, libc::EIO);
        drop(leaf);
    });
    let drained = records_of_a_fake_leaf_removed_at("cosca-gone-drained", false, 2, |fake| {
        drop(entered_leaf_at(fake.leaf.clone()));
    });
    let exited_unswept = records_of_a_fake_leaf_removed_at("cosca-gone-exited-unswept", false, 1, |fake| {
        let leaf = entered_leaf_at(fake.leaf.clone());
        leaf.disarm();
        let _listing = fault::fail_walk_step(".", WalkStep::List, libc::EIO);
        drop(leaf);
    });
    let exited = records_of_a_fake_leaf_removed_at("cosca-gone-exited", false, 2, |fake| {
        let leaf = entered_leaf_at(fake.leaf.clone());
        leaf.disarm();
        drop(leaf);
    });
    let never_entered = records_of_a_fake_leaf_removed_at("cosca-gone-never-entered", false, 1, |fake| {
        drop_a_never_entered_leaf(&fake.leaf)
    });
    // Gone once its processes are read: the end of the listing finds it.
    let while_listed = records_of_a_fake_leaf_removed_at("cosca-gone-while-listed", false, 2, |fake| {
        let _alive = fault::fail_walk_step(".", WalkStep::Alive, libc::ENODEV);
        drop_a_never_entered_leaf(&fake.leaf);
        FakeLeaf::remove(&fake.leaf);
    });
    let bare = records_of_a_fake_leaf_removed_at("cosca-gone-abandoned", false, 1, abandon);
    let retried = records_of_a_fake_leaf_removed_at("cosca-gone-retried", false, 2, |fake| {
        std::fs::create_dir(fake.leaf.join("early")).expect("make a child");
        abandon(fake);
    });
    let abandoned_unswept = records_of_a_fake_leaf_removed_at("cosca-gone-abandoned-unswept", false, 1, |fake| {
        let _listing = fault::fail_walk_step(".", WalkStep::List, libc::EIO);
        abandon(fake);
    });

    for (site, records) in [
        ("its drain could not be watched (", unwatched),
        (
            "after its handle's teardown; a child cgroup could not be removed (",
            unswept,
        ),
        ("after its handle's teardown, after its kill, drain and sweep", drained),
        (
            "exited on its own; a child cgroup could not be removed (",
            exited_unswept,
        ),
        ("exited on its own, after its sweep", exited),
        ("; cgroup.kill not written", never_entered),
        ("; cgroup.kill not written", while_listed),
        ("after its spawn was abandoned; cgroup.kill not written", bare),
        ("but rmdir failed again (", retried),
        (
            "after its spawn was abandoned; a child cgroup could not be removed (",
            abandoned_unswept,
        ),
    ] {
        let said = records.iter().filter(|record| record.contains(site)).count();
        assert_eq!(said, 1, "{site:?} in {records:?}");
    }
}

/// A refused `cgroup.kill` that no returned error carries is warned of when the look finds the leaf gone:
/// a process moved out of it may still run. The leaf was not left behind, so the warning does not say so.
///
/// Mutant: the warning is dropped.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_refused_kill_of_a_leaf_then_found_gone_is_warned_of() {
    use crate::containment::cgroup::fault;

    let mut path = std::path::PathBuf::new();
    let (warns, _) = said_of_a_fake_leaf_removed_at("cosca-gone-unkilled", true, 1, |fake| {
        path = fake.leaf.clone();
        let leaf = entered_leaf_at(fake.leaf.clone());
        let _refused = fault::fail_next_kill_write();
        drop(leaf);
    });
    assert_eq!(warns.len(), 1, "the refused kill is warned of, once: {warns:?}");
    let warning = &warns[0];
    let refusal = std::io::Error::from_raw_os_error(libc::EIO).to_string();
    assert!(warning.contains(&path.display().to_string()), "{warning}");
    assert!(warning.contains("cgroup.kill"), "{warning}");
    assert!(warning.contains(&refusal), "{warning}");
    assert!(!warning.contains("was not removed"), "{warning}");
    assert!(!warning.contains("stays on this host"), "{warning}");
}

/// Where the caller reports a refused kill itself, a leaf the look then finds gone adds no warning to
/// that report: an abandoned spawn's one warning stays one, and a failed spawn's error carries the
/// refusal with none, as does the error of the call that made the write before the drop.
///
/// Mutants: the refused kill is warned of where the caller reports it too; the drop says again a refusal
/// that was answered to its caller.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_refused_kill_the_caller_reports_is_not_warned_of_again_for_a_leaf_then_found_gone() {
    use crate::containment::cgroup::fault;
    use crate::containment::cgroup::NoWarn;

    let (abandoned, _) = said_of_a_fake_leaf_removed_at("cosca-gone-owed-abandoned", true, 1, |fake| {
        let mut leaf = crate::containment::cgroup::CgroupLeaf::for_test_at(fake.leaf.clone());
        leaf.record_placement(PlacementReport::Placed);
        let _refused = fault::fail_next_kill_write();
        leaf.abandon_without_child(&mut NoWarn);
    });
    assert_eq!(abandoned.len(), 1, "the abandonment warns once: {abandoned:?}");
    assert!(abandoned[0].contains("cgroup.kill failed ("), "{abandoned:?}");

    let failed_spawn = records_of_a_fake_leaf_removed_at("cosca-gone-owed-failed-spawn", true, 1, |fake| {
        let leaf = entered_leaf_at(fake.leaf.clone());
        let _refused = fault::fail_next_kill_write();
        assert!(leaf.tear_down_answering().is_some(), "the refusal goes to the caller");
    });
    let answered = records_of_a_fake_leaf_removed_at("cosca-gone-owed-answered", true, 1, |fake| {
        let leaf = entered_leaf_at(fake.leaf.clone());
        {
            let _refused = fault::fail_next_kill_write();
            leaf.hard_kill().expect_err("the refusal goes to the caller");
        }
        drop(leaf);
    });
    for records in [failed_spawn, answered] {
        let owed = records
            .iter()
            .filter(|record| record.contains("the kill through it failed, which is reported apart"))
            .count();
        assert_eq!(owed, 1, "{records:?}");
    }
}

/// A child that ended before it reported its placement may have entered the leaf: a report calls what is
/// in the leaf neither moved in nor another party's, and lists no outside cause.
///
/// Mutants: one of these reports takes the child for one that never entered.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_leaf_whose_child_never_reported_is_not_said_to_hold_nothing_of_it() {
    use crate::containment::cgroup::fault;
    use crate::containment::cgroup::test_support::FakeLeaf;
    use crate::containment::cgroup::NoWarn;
    use crate::containment::cgroup::WalkStep;

    let abandon = |fake: &FakeLeaf| {
        crate::containment::cgroup::CgroupLeaf::for_test_at(fake.leaf.clone()).abandon_without_child(&mut NoWarn);
    };
    for (procs, held) in [("", NOTHING_FOUND), ("7\n", "process 7 is in it")] {
        let list = |fake: &FakeLeaf| std::fs::write(fake.leaf.join("cgroup.procs"), procs).expect("write cgroup.procs");
        let attached = warning_of_an_empty_fake_leaf("cosca-unreported", false, |fake| {
            list(fake);
            let mut leaf = crate::containment::cgroup::CgroupLeaf::for_test_at(fake.leaf.clone());
            leaf.take_placement(handle_of(std::process::id(), &pidfd_of(std::process::id())))
                .expect_err("the child reported nothing");
            leaf.remove_unentered();
        });
        let bare = warning_of_an_empty_fake_leaf("cosca-unreported-abandoned", false, |fake| {
            list(fake);
            abandon(fake);
        });
        let retried = warning_of_an_empty_fake_leaf("cosca-unreported-retried", false, |fake| {
            list(fake);
            std::fs::create_dir(fake.leaf.join("early")).expect("make a child");
            abandon(fake);
        });
        let unswept = warning_of_an_empty_fake_leaf("cosca-unreported-unswept", false, |fake| {
            list(fake);
            let _listing = fault::fail_walk_step(".", WalkStep::List, libc::EIO);
            abandon(fake);
        });

        for (site, warning) in [
            ("cgroup.kill not written", &attached),
            ("after its spawn was abandoned; cgroup.kill not written", &bare),
            ("but rmdir failed again", &retried),
            ("a child cgroup could not be removed (", &unswept),
        ] {
            assert!(warning.contains(site), "{site:?} in {warning}");
            assert!(
                !warning.contains("nothing of the child's")
                    && !warning.contains("moved into it")
                    && !warning.contains("it was one of"),
                "{warning}"
            );
        }
        // The failed listing is what that look has to say of an empty leaf.
        for warning in [&attached, &bare, &retried] {
            assert!(warning.contains(held), "{held:?} in {warning}");
        }
    }
}

/// Where nothing of the child's can have refused the `rmdir` (it came after the leaf was seen drained,
/// or the child never entered it), a look that finds nothing lists the outside causes.
///
/// Mutant: one of these reports lists none.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_leaf_held_by_nothing_of_its_childs_lists_the_outside_causes() {
    use crate::containment::cgroup::fault;
    use crate::containment::cgroup::NoWarn;
    use crate::containment::cgroup::WalkStep;

    let exited = warning_of_an_empty_fake_leaf("cosca-empty-exited-swept", false, |fake| {
        let leaf = entered_leaf_at(fake.leaf.clone());
        leaf.disarm();
        drop(leaf);
    });
    let never_entered = warning_of_an_empty_fake_leaf("cosca-empty-never-entered", false, |fake| {
        drop_a_never_entered_leaf(&fake.leaf)
    });
    let abandoned = |fake: &crate::containment::cgroup::test_support::FakeLeaf| {
        let mut leaf = crate::containment::cgroup::CgroupLeaf::for_test_at(fake.leaf.clone());
        leaf.record_placement(WRITE_FAILED);
        leaf.abandon_without_child(&mut NoWarn);
    };
    let bare = warning_of_an_empty_fake_leaf("cosca-empty-abandoned", false, abandoned);
    let retried = warning_of_an_empty_fake_leaf("cosca-empty-retried", false, |fake| {
        std::fs::create_dir(fake.leaf.join("early")).expect("make a child");
        abandoned(fake);
    });
    let unswept = warning_of_an_empty_fake_leaf("cosca-empty-unswept", false, |fake| {
        let _listing = fault::fail_walk_step(".", WalkStep::List, libc::EIO);
        abandoned(fake);
    });

    for (site, warning) in [
        (
            "after a caller-opted-out tree exited on its own, after its sweep",
            exited,
        ),
        ("cgroup.kill not written", never_entered),
        ("after its spawn was abandoned; cgroup.kill not written", bare),
        ("but rmdir failed again", retried),
        ("a child cgroup could not be removed (", unswept),
    ] {
        assert!(warning.contains(site), "{site:?} in {warning}");
        assert!(warning.contains(ANY_OF_THEM), "{warning}");
    }
}

/// A child cgroup that cannot be opened is said once, at that child.
///
/// Mutant: the look opens it a second time, to list the leaf's children.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_child_cgroup_that_cannot_be_opened_is_said_once(#[fixture(cgroup)] _group: &Group) {
    use crate::containment::cgroup::fault;
    use crate::containment::cgroup::WalkStep;

    let (leaf, member) = entered_real_leaf();
    let path = leaf.leaf_path.clone();
    let late = path.join("late");
    // Made after the sweep, so that only the look meets it.
    let made = late.clone();
    let making = before_the_second_rmdir(move || std::fs::create_dir(&made).expect("make a cgroup in the leaf"));
    let open = fault::fail_walk_step("./late", WalkStep::Open, libc::EIO);

    let warning = the_one_warning_about(&path, || drop(leaf));
    drop(open);
    drop(making);
    drop(member);
    std::fs::remove_dir(&late).expect("remove the child cgroup");
    crate::containment::cgroup::test_support::remove_drained_leaf(&path);

    let said = format!(
        "child cgroup \"late\" (its processes could not all be read: {}) made in it",
        std::io::Error::from_raw_os_error(libc::EIO)
    );
    assert!(warning.contains(&said), "{said:?} in {warning}");
    assert!(!warning.contains("could not all be listed"), "{warning}");
}

/// A child-cgroup sweep of a leaf that is already gone removes nothing, and is no failure.
#[cfg(target_os = "linux")]
#[skuld::test]
fn sweeping_a_leaf_that_is_already_gone_removes_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    assert_eq!(
        crate::containment::cgroup::LeafDir::open_for_test(&dir.path().join("cosca-gone"))
            .remove_children()
            .expect("sweep"),
        0
    );
}

/// Give the calling thread alone a mount namespace, private, so that every mount it makes stays in
/// it and is gone with the thread.
#[cfg(target_os = "linux")]
fn enter_a_private_mount_namespace() {
    // SAFETY: plain syscalls on valid NUL-terminated strings.
    unsafe {
        assert_eq!(
            libc::unshare(libc::CLONE_NEWNS),
            0,
            "unshare: {}",
            std::io::Error::last_os_error()
        );
        assert_eq!(
            libc::mount(
                std::ptr::null(),
                c"/".as_ptr(),
                std::ptr::null(),
                libc::MS_REC | libc::MS_PRIVATE,
                std::ptr::null()
            ),
            0,
            "make / private: {}",
            std::io::Error::last_os_error()
        );
    }
}

/// Mount a tmpfs over `over`, in the calling thread's mount namespace.
#[cfg(target_os = "linux")]
fn mount_a_tmpfs_over(over: &std::path::Path) {
    let over = std::ffi::CString::new(over.as_os_str().as_encoded_bytes()).expect("no NUL");
    // SAFETY: a plain syscall on valid NUL-terminated strings.
    let mounted = unsafe { libc::mount(c"tmpfs".as_ptr(), over.as_ptr(), c"tmpfs".as_ptr(), 0, std::ptr::null()) };
    assert_eq!(mounted, 0, "mount a tmpfs: {}", std::io::Error::last_os_error());
}

/// Drop `leaf` on a thread of its own mount namespace, private to it, with a tmpfs mounted over
/// `over`, and return the levels and texts of the records its `Drop` made about `marker`. The mount is
/// gone with the thread.
///
/// `member_stdin` (the member's piped stdin) is released, via [`on_each_drain_block`], the moment
/// the drop's drain wait is about to block, which is strictly after `Drop`'s own `hard_kill()`.
/// After a real kill the release is a no-op; if the kill were skipped, the member would exit on
/// the EOF, so `drop(leaf)` returns either way and the caller's `SIGKILL` assertion fails.
#[cfg(target_os = "linux")]
fn drop_under_a_mount(
    leaf: crate::containment::cgroup::CgroupLeaf,
    over: std::path::PathBuf,
    marker: String,
    member_stdin: std::process::ChildStdin,
) -> (Vec<log::Level>, Vec<String>) {
    crate::log_capture::install();
    std::thread::spawn(move || {
        enter_a_private_mount_namespace();
        mount_a_tmpfs_over(&over);
        let mut stdin = Some(member_stdin);
        let _guard = on_each_drain_block(move || {
            if let Some(mut s) = stdin.take() {
                crate::test_child::write_to_possibly_dead_stdin(&mut s, b"x");
            }
        });
        let mark = crate::log_capture::mark();
        drop(leaf);
        (
            crate::log_capture::levels_since(mark, &marker),
            crate::log_capture::records_since(mark, &marker),
        )
    })
    .join()
    .expect("the dropping thread")
}

/// A mount over the leaf itself: `rmdir` of its name fails `EBUSY` in the VFS, before cgroupfs is
/// asked. `Drop` kills the real tree through the held leaf, and reports the leaf it cannot remove
/// rather than retrying forever.
///
/// The stated limit of that report: this mount is made in a namespace entered after the leaf was
/// made, so the held directory does not show it, and the report names no holder.
///
/// Mutant: the report does not say that such a mount is not seen.
#[cfg(target_os = "linux")]
#[skuld::test]
fn cgroup_an_armed_drop_under_a_mount_over_its_leaf_kills_the_tree_and_reports_the_leaf(
    #[fixture(cgroup)] _group: &Group,
) {
    use std::os::unix::process::ExitStatusExt as _;

    let (leaf, mut member) = entered_real_leaf();
    let stdin = member.stdin.take().expect("piped stdin");
    let leaf_path = leaf.leaf_path.clone();
    let name = leaf_path.file_name().expect("a name").to_string_lossy().into_owned();

    let (levels, records) = drop_under_a_mount(leaf, leaf_path.clone(), name, stdin);
    let status = member.wait().expect("reap the member");
    // Outside the dropping thread's namespace nothing is mounted over the leaf.
    std::fs::remove_dir(&leaf_path).expect("remove the drained leaf");

    assert_eq!(status.signal(), Some(libc::SIGKILL), "the real tree must be killed");
    assert_eq!(levels, vec![log::Level::Warn], "the leaf left behind is reported, once");
    let nothing_found = format!("{NOTHING_FOUND}; {ANY_OF_THEM}");
    assert!(records[0].contains(&nothing_found), "{}", records[0]);
    assert!(!records[0].contains("a mount is on it"), "{}", records[0]);
}

/// A mount over the leaf's name in the namespace its held descriptors were opened in: the name
/// no longer reaches the leaf, which says nothing about whether the leaf is gone. `Drop` kills the
/// real tree through the held leaf, and reports the leaf it cannot remove.
#[cfg(target_os = "linux")]
#[skuld::test]
fn cgroup_an_armed_drop_under_a_mount_over_its_name_in_its_own_namespace_kills_the_tree_and_reports_the_leaf(
    #[fixture(cgroup)] _group: &Group,
) {
    use std::os::unix::process::ExitStatusExt as _;

    crate::log_capture::install();
    let (leaf_path, mut member, levels, records) = std::thread::spawn(|| {
        enter_a_private_mount_namespace();
        let (leaf, mut member) = entered_real_leaf();
        let stdin = member.stdin.take().expect("piped stdin");
        let leaf_path = leaf.leaf_path.clone();
        let name = leaf_path.file_name().expect("a name").to_string_lossy().into_owned();
        mount_a_tmpfs_over(&leaf_path);
        // Released after Drop's `hard_kill()`; see `drop_under_a_mount`.
        let mut stdin = Some(stdin);
        let _guard = on_each_drain_block(move || {
            if let Some(mut s) = stdin.take() {
                crate::test_child::write_to_possibly_dead_stdin(&mut s, b"x");
            }
        });
        let mark = crate::log_capture::mark();
        drop(leaf);
        (
            leaf_path,
            member,
            crate::log_capture::levels_since(mark, &name),
            crate::log_capture::records_since(mark, &name),
        )
    })
    .join()
    .expect("the dropping thread");
    let status = member.wait().expect("reap the member");
    // Outside the dropping thread's namespace nothing is mounted over the leaf.
    std::fs::remove_dir(&leaf_path).expect("remove the drained leaf");

    assert_eq!(status.signal(), Some(libc::SIGKILL), "the real tree must be killed");
    assert_eq!(levels, vec![log::Level::Warn], "the leaf left behind is reported, once");
    assert!(records[0].contains("a mount is on it"), "{}", records[0]);
    assert!(!records[0].contains("process"), "{}", records[0]);
}

/// A mount over the leaf's parent: the leaf's path finds nothing, which says nothing about the
/// leaf. `Drop` kills, drains and removes the real leaf through the held directories.
#[cfg(target_os = "linux")]
#[skuld::test]
fn cgroup_an_armed_drop_under_a_mount_over_its_parent_still_removes_the_leaf(#[fixture(cgroup)] _group: &Group) {
    use std::os::unix::process::ExitStatusExt as _;

    let (leaf, mut member) = entered_real_leaf();
    let stdin = member.stdin.take().expect("piped stdin");
    let leaf_path = leaf.leaf_path.clone();
    let parent = leaf_path.parent().expect("a parent").to_path_buf();
    let name = leaf_path.file_name().expect("a name").to_string_lossy().into_owned();

    let (levels, _) = drop_under_a_mount(leaf, parent, name, stdin);
    let removed = !leaf_path.exists();
    let status = member.wait().expect("reap the member");

    assert!(removed, "the real leaf must be killed through and removed");
    assert_eq!(status.signal(), Some(libc::SIGKILL), "the real tree must be killed");
    assert!(
        !levels.contains(&log::Level::Warn),
        "nothing was left behind, got {levels:?}"
    );
}

/// A seccomp filter that refuses `openat2` on the dropping thread, after the leaf exists: `rmdir`
/// cannot name the leaf, which says nothing about whether it is gone (`ENODEV` included). `Drop`
/// kills the real tree through the held leaf, and reports the leaf it cannot remove.
///
/// Mutant: `rmdir` returns the refusal's raw errno, so `ENODEV` reads as a removed leaf and the
/// drop kills nothing.
#[cfg(target_os = "linux")]
#[skuld::test]
fn cgroup_an_armed_drop_whose_openat2_is_refused_kills_the_tree_and_reports_the_leaf(
    #[fixture(cgroup)] _group: &Group,
) {
    use std::os::unix::process::ExitStatusExt as _;

    crate::log_capture::install();
    for (errno, errno_name) in crate::test_seccomp::OPENAT2_REFUSALS {
        let (leaf, mut member) = entered_real_leaf();
        let stdin = member.stdin.take().expect("piped stdin");
        let leaf_path = leaf.leaf_path.clone();
        let name = leaf_path.file_name().expect("a name").to_string_lossy().into_owned();

        let (levels, records) = std::thread::spawn(move || {
            crate::test_seccomp::deny_openat2_on_this_thread(errno);
            // Released after Drop's kill; see `drop_under_a_mount`.
            let mut stdin = Some(stdin);
            let _guard = on_each_drain_block(move || {
                if let Some(mut s) = stdin.take() {
                    crate::test_child::write_to_possibly_dead_stdin(&mut s, b"x");
                }
            });
            let mark = crate::log_capture::mark();
            drop(leaf);
            (
                crate::log_capture::levels_since(mark, &name),
                crate::log_capture::records_since(mark, &name),
            )
        })
        .join()
        .expect("the dropping thread");
        let status = member.wait().expect("reap the member");
        assert!(leaf_path.exists(), "{errno_name}: the drop cannot remove the leaf");
        // This thread's `openat2` is not filtered.
        crate::containment::cgroup::test_support::remove_drained_leaf(&leaf_path);

        assert_eq!(
            status.signal(),
            Some(libc::SIGKILL),
            "{errno_name}: the real tree must be killed"
        );
        assert_eq!(
            levels,
            vec![log::Level::Warn],
            "{errno_name}: the leaf left behind is reported, once: {records:?}"
        );
    }
}

/// Without an inotify instance — `fs.inotify.max_user_instances` reached — no leaf is created:
/// the spawn degrades as for any other failed step, rather than leaving a leaf whose teardown
/// could not be watched. The half-made leaf is removed.
#[cfg(target_os = "linux")]
#[skuld::test]
fn cgroup_a_leaf_whose_drain_cannot_be_watched_is_not_created(#[fixture(cgroup)] _group: &Group) {
    crate::containment::cgroup::fault::set_force_inotify_failure(true);
    let result =
        crate::containment::cgroup::try_create_leaf(&crate::identity::spawn_kernel(crate::identity::HostKernel), None);
    let consumed = !crate::containment::cgroup::fault::take_force_inotify_failure();

    assert!(consumed, "the creation must have tried, and failed, to watch");
    // The error names the leaf it made, so the check needs no view of what else is in its parent.
    let leaf = match result {
        Err(LeafError::WatchDrain { source, path }) => {
            assert_eq!(source.raw_os_error(), Some(libc::EMFILE));
            path.parent().expect("cgroup.events is in the leaf").to_path_buf()
        }
        Err(e) => panic!("expected WatchDrain, got {e:?}"),
        Ok(_) => panic!("a leaf whose drain cannot be watched must not be created"),
    };
    assert!(!leaf.exists(), "the half-made leaf must be removed: {}", leaf.display());
}

// The leaf's shared watcher -----
// A leaf holds one inotify instance. Its pump, a thread the leaf owns, blocks on it and broadcasts
// every change; waits only listen and re-read the leaf.

/// A wait polled once and then never again holds nothing another wait needs: a second wait on
/// the same leaf, already blocked when the leaf drains, still returns. A pump that never
/// broadcasts hangs this test; `a_changed_batch_notifies_a_listener_that_was_there_before_it`
/// fails it by assertion.
#[cfg(all(target_os = "linux", feature = "tokio"))]
#[skuld::test]
fn a_parked_async_wait_does_not_hold_up_another() {
    use std::future::Future as _;

    use crate::containment::cgroup::test_support::FakeLeaf;
    use crate::containment::drain_edge::EdgeVerdict;

    let fake = FakeLeaf::new("cosca-parked-waiter", true);
    let leaf = std::sync::Arc::new(crate::containment::cgroup::CgroupLeaf::for_test_at(fake.leaf.clone()));
    let runtime = ::tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    runtime.block_on(async {
        let mut parked = std::pin::pin!(crate::containment::drain_edge::cgroup_wait_tree_drained(&leaf, None));
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(parked.as_mut().poll(&mut context).is_pending(), "the leaf is populated");

        let (blocking, blocking_rx) = std::sync::mpsc::channel();
        let other_leaf = leaf.clone();
        let other = std::thread::spawn(move || {
            let _signal = crate::containment::cgroup::test_support::signal_when_drain_blocks(blocking);
            let runtime = ::tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("a runtime");
            runtime.block_on(crate::containment::drain_edge::cgroup_wait_tree_drained(
                &other_leaf,
                None,
            ))
        });
        blocking_rx.recv().expect("the second wait blocks");
        FakeLeaf::set_populated(&fake.events, false);
        assert_eq!(
            other.join().expect("the second waiter").expect("wait"),
            EdgeVerdict::AllMembersExited
        );
        // Still parked, never polled again: it held nothing the second wait needed.
        let _ = &parked;
    });
}

/// A sync and an async wait on one leaf both return once it drains, on the leaf's one watch: no
/// second inotify instance is armed. A pump that never broadcasts hangs this test;
/// `a_changed_batch_notifies_a_listener_that_was_there_before_it` fails it by assertion.
#[cfg(all(target_os = "linux", feature = "tokio"))]
#[skuld::test]
fn a_sync_and_an_async_wait_share_the_leafs_one_watch() {
    use crate::containment::cgroup::test_support::FakeLeaf;
    use crate::containment::drain_edge::EdgeVerdict;

    let fake = FakeLeaf::new("cosca-two-waiters", true);
    let leaf = std::sync::Arc::new(crate::containment::cgroup::CgroupLeaf::for_test_at(fake.leaf.clone()));
    let (blocking, blocking_rx) = std::sync::mpsc::channel();

    let (sync_leaf, sync_blocking) = (leaf.clone(), blocking.clone());
    let sync_waiter = std::thread::spawn(move || {
        let _signal = crate::containment::cgroup::test_support::signal_when_drain_blocks(sync_blocking);
        sync_leaf.wait_drained(None)
    });
    let (async_leaf, async_blocking) = (leaf.clone(), blocking.clone());
    let async_waiter = std::thread::spawn(move || {
        let _signal = crate::containment::cgroup::test_support::signal_when_drain_blocks(async_blocking);
        let runtime = ::tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");
        runtime.block_on(crate::containment::drain_edge::cgroup_wait_tree_drained(
            &async_leaf,
            None,
        ))
    });

    blocking_rx.recv().expect("a waiter blocks");
    blocking_rx.recv().expect("the other waiter blocks");
    FakeLeaf::set_populated(&fake.events, false);

    assert_eq!(
        sync_waiter.join().expect("sync waiter").expect("sync wait"),
        EdgeVerdict::AllMembersExited
    );
    assert_eq!(
        async_waiter.join().expect("async waiter").expect("async wait"),
        EdgeVerdict::AllMembersExited
    );
    assert_eq!(
        crate::containment::cgroup::fault::arms_of("cosca-two-waiters"),
        1,
        "only the leaf's own watch is armed, at creation"
    );
}

/// A cancelled async wait leaves the others waiting as before.
#[cfg(all(target_os = "linux", feature = "tokio"))]
#[skuld::test]
fn a_cancelled_async_wait_leaves_the_others_waiting() {
    use crate::containment::cgroup::test_support::FakeLeaf;
    use crate::containment::drain_edge::EdgeVerdict;

    let fake = FakeLeaf::new("cosca-cancelled-waiter", true);
    let leaf = std::sync::Arc::new(crate::containment::cgroup::CgroupLeaf::for_test_at(fake.leaf.clone()));
    let (blocking, blocking_rx) = std::sync::mpsc::channel();
    let (cancel, cancelled) = ::tokio::sync::oneshot::channel::<()>();

    let async_leaf = leaf.clone();
    let async_waiter = std::thread::spawn(move || {
        let _signal = crate::containment::cgroup::test_support::signal_when_drain_blocks(blocking);
        let runtime = ::tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");
        runtime.block_on(async {
            ::tokio::select! {
                drained = crate::containment::drain_edge::cgroup_wait_tree_drained(&async_leaf, None) => {
                    panic!("the leaf was never drained, got {drained:?}")
                }
                _ = cancelled => {}
            }
        });
    });
    blocking_rx.recv().expect("the async wait blocks");
    cancel.send(()).expect("cancel the async wait");
    async_waiter.join().expect("the async waiter");

    FakeLeaf::set_populated(&fake.events, false);
    assert_eq!(leaf.wait_drained(None).expect("wait"), EdgeVerdict::AllMembersExited);
}

/// A wait whose deadline has passed answers from the leaf's state at once.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_wait_past_its_deadline_answers_from_the_leafs_state() {
    use crate::containment::cgroup::test_support::FakeLeaf;
    use crate::containment::drain_edge::EdgeVerdict;

    let fake = FakeLeaf::new("cosca-past-deadline", true);
    let leaf = crate::containment::cgroup::CgroupLeaf::for_test_at(fake.leaf.clone());
    assert_eq!(
        leaf.wait_drained(Some(std::time::Instant::now())).expect("wait"),
        EdgeVerdict::MembersRemain
    );
    FakeLeaf::set_populated(&fake.events, false);
    assert_eq!(
        leaf.wait_drained(Some(std::time::Instant::now())).expect("wait"),
        EdgeVerdict::AllMembersExited
    );
}

/// Block a wait on `leaf` on a thread of its own, returning once it blocks. The caller must keep
/// the returned `Receiver` alive until the handle is joined: `drain_step` can legally re-block
/// (`populated` is re-read before the pump's own broadcast lands), sending on this notifier
/// again, and a send with no live receiver is a contract violation `signal_when_drain_blocks`
/// asserts against.
#[cfg(target_os = "linux")]
fn blocked_wait(
    leaf: &std::sync::Arc<crate::containment::cgroup::CgroupLeaf>,
) -> (
    std::thread::JoinHandle<Result<crate::containment::drain_edge::EdgeVerdict, crate::error::Error>>,
    std::sync::mpsc::Receiver<()>,
) {
    let (blocking, blocking_rx) = std::sync::mpsc::channel();
    let leaf = leaf.clone();
    let waiter = std::thread::spawn(move || {
        let _signal = crate::containment::cgroup::test_support::signal_when_drain_blocks(blocking);
        leaf.wait_drained(None)
    });
    blocking_rx.recv().expect("the wait blocks");
    (waiter, blocking_rx)
}

/// The pump starts with the first wait that blocks, and dropping the leaf stops and joins it
/// before `drop` returns. A pump that never broadcasts hangs this test;
/// `a_changed_batch_notifies_a_listener_that_was_there_before_it` fails it by assertion.
#[cfg(target_os = "linux")]
#[skuld::test]
fn dropping_the_leaf_stops_and_joins_its_pump() {
    use crate::containment::cgroup::fault;
    use crate::containment::cgroup::test_support::FakeLeaf;
    use crate::containment::drain_edge::EdgeVerdict;

    let fake = FakeLeaf::new("cosca-pumped-leaf", true);
    let leaf = std::sync::Arc::new(crate::containment::cgroup::CgroupLeaf::for_test_at(fake.leaf.clone()));
    _ = leaf.wait_drained(Some(std::time::Instant::now()));
    assert_eq!(
        fault::pumps_of("cosca-pumped-leaf"),
        (0, 0),
        "a wait that cannot block starts none"
    );

    let (waiter, _blocking_rx) = blocked_wait(&leaf);
    assert_eq!(
        fault::pumps_of("cosca-pumped-leaf"),
        (1, 0),
        "a blocking wait starts the pump"
    );
    FakeLeaf::set_populated(&fake.events, false);
    assert_eq!(
        waiter.join().expect("waiter").expect("wait"),
        EdgeVerdict::AllMembersExited
    );

    FakeLeaf::set_populated(&fake.events, true);
    let (waiter, _blocking_rx) = blocked_wait(&leaf);
    FakeLeaf::set_populated(&fake.events, false);
    assert_eq!(
        waiter.join().expect("waiter").expect("wait"),
        EdgeVerdict::AllMembersExited
    );
    assert_eq!(fault::pumps_of("cosca-pumped-leaf"), (1, 0), "one pump per leaf");

    drop(std::sync::Arc::into_inner(leaf).expect("the waiters are joined"));
    assert_eq!(
        fault::pumps_of("cosca-pumped-leaf"),
        (1, 1),
        "the drop joins the pump it stopped"
    );
}

/// A drained leaf is answered from one read: no pump is started for it.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_drained_leaf_is_answered_without_a_pump() {
    use crate::containment::cgroup::fault;
    use crate::containment::cgroup::test_support::FakeLeaf;
    use crate::containment::drain_edge::EdgeVerdict;

    let fake = FakeLeaf::new("cosca-drained-unpumped", false);
    let leaf = crate::containment::cgroup::CgroupLeaf::for_test_at(fake.leaf.clone());
    assert_eq!(leaf.wait_drained(None).expect("wait"), EdgeVerdict::AllMembersExited);
    assert_eq!(
        leaf.wait_drained(Some(std::time::Instant::now())).expect("wait"),
        EdgeVerdict::AllMembersExited
    );
    #[cfg(feature = "tokio")]
    {
        let runtime = ::tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");
        assert_eq!(
            runtime
                .block_on(crate::containment::drain_edge::cgroup_wait_tree_drained(&leaf, None))
                .expect("wait"),
            EdgeVerdict::AllMembersExited
        );
    }
    assert_eq!(fault::pumps_of("cosca-drained-unpumped"), (0, 0));
}

/// A pump that stops on its own wakes every wait, and each reports why.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_failed_pump_wakes_every_wait_with_its_error() {
    use crate::containment::cgroup::fault;
    use crate::containment::cgroup::test_support::FakeLeaf;

    let fake = FakeLeaf::new("cosca-failed-pump", true);
    let leaf = std::sync::Arc::new(crate::containment::cgroup::CgroupLeaf::for_test_at(fake.leaf.clone()));
    let waiters = [blocked_wait(&leaf), blocked_wait(&leaf)];
    fault::set_force_pump_failure("cosca-failed-pump");
    // Readable once more: the pump wakes, and fails.
    FakeLeaf::set_populated(&fake.events, true);

    for (waiter, _blocking_rx) in waiters {
        let e = waiter.join().expect("waiter").expect_err("the pump failed");
        let said = crate::error::said(&e);
        assert!(said.contains("can no longer be watched"), "{said}");
        // The failed read of the watch is the error's source, with its code (the forced failure is
        // an `EIO`), and its words do not say it was forced.
        assert_eq!(crate::error::first_os_code(&e), Some(libc::EIO), "{e:?}");
        assert!(!said.contains("forced"), "{said}");
    }
    assert!(
        !fault::take_force_pump_failure("cosca-failed-pump".as_ref()),
        "the pump took it"
    );
}

/// A sibling's removal reaches the pump, which wakes no wait for it. A pump that never
/// broadcasts hangs this test; `a_changed_batch_notifies_a_listener_that_was_there_before_it`
/// fails it by assertion.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_siblings_removal_wakes_no_wait() {
    use crate::containment::cgroup::fault;
    use crate::containment::cgroup::test_support::FakeLeaf;
    use crate::containment::drain_edge::EdgeVerdict;

    let fake = FakeLeaf::new("cosca-sibling-watcher", true);
    let leaf = std::sync::Arc::new(crate::containment::cgroup::CgroupLeaf::for_test_at(fake.leaf.clone()));
    let (batches, batches_rx) = std::sync::mpsc::channel();
    fault::set_pump_batch_notifier("cosca-sibling-watcher", batches);
    let (waiter, _blocking_rx) = blocked_wait(&leaf);

    let sibling = fake.leaf.with_file_name("cosca-sibling");
    std::fs::create_dir(&sibling).expect("make a sibling");
    std::fs::remove_dir(&sibling).expect("remove the sibling");
    assert!(
        !batches_rx.recv().expect("a batch"),
        "a sibling's removal notifies no one"
    );

    FakeLeaf::set_populated(&fake.events, false);
    assert!(batches_rx.recv().expect("a batch"), "a write to cgroup.events notifies");
    assert_eq!(
        waiter.join().expect("waiter").expect("wait"),
        EdgeVerdict::AllMembersExited
    );
}

/// A batch of changes the pump takes in notifies every listener that was already there: the
/// broadcast is the only wake a blocked wait has, and two waits can block on one leaf.
///
/// The pump reports a batch before it broadcasts it, so the test joins the pump, taking the watch
/// (`get_mut`), before polling.
///
/// Mutants: the pump takes a change in and does not notify; it notifies one listener
/// (`notify(1)`).
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_changed_batch_notifies_a_listener_that_was_there_before_it() {
    use std::future::Future as _;

    use crate::containment::cgroup::fault;
    use crate::containment::cgroup::test_support::FakeLeaf;

    let fake = FakeLeaf::new("cosca-broadcast", true);
    let mut leaf = crate::containment::cgroup::CgroupLeaf::for_test_at(fake.leaf.clone());
    let (batches, batches_rx) = std::sync::mpsc::channel();
    fault::set_pump_batch_notifier("cosca-broadcast", batches);
    let mut first = leaf.watch.listen().expect("start the pump");
    let mut second = leaf.watch.listen().expect("a second listener");

    FakeLeaf::set_populated(&fake.events, false);
    assert!(
        batches_rx.recv().expect("a batch"),
        "a write to cgroup.events is a change"
    );
    _ = leaf.watch.get_mut();

    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    for (which, listener) in [("first", &mut first), ("second", &mut second)] {
        assert!(
            std::pin::Pin::new(listener).poll(&mut context).is_ready(),
            "the pump took the change in, and did not notify the {which} listener"
        );
    }
}

/// A change after a step's first read of the leaf and before its listener exists is seen by the read
/// that follows the listener. The pump is running and has taken the change in by then, so the watch
/// holds nothing more of it.
///
/// The change is made from the step's clock, which `drain_step_on` reads after its first read. An
/// inotify watch on `cgroup.events` shows the first read opened it by then, and the leaf was still
/// populated; the step's answer is then the second read's.
///
/// Mutants: `drain_step_on` returns `Block` after it listens without reading the leaf again; it
/// reads the clock before its first read (the closure finds no open of `cgroup.events` yet).
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_change_before_the_listener_exists_is_seen_by_the_read_after_it() {
    use rustix::fs::inotify;

    use crate::containment::cgroup::fault;
    use crate::containment::cgroup::test_support::FakeLeaf;
    use crate::containment::drain_edge::EdgeVerdict;

    let fake = FakeLeaf::new("cosca-change-before-listen", true);
    let leaf = crate::containment::cgroup::CgroupLeaf::for_test_at(fake.leaf.clone());
    let (batches, batches_rx) = std::sync::mpsc::channel();
    fault::set_pump_batch_notifier("cosca-change-before-listen", batches);
    let _running = leaf.watch.listen().expect("start the pump");

    // Armed after the pump started, so only a read of the leaf by the step after this point opens
    // the file.
    let opens = inotify::init(inotify::CreateFlags::CLOEXEC | inotify::CreateFlags::NONBLOCK).expect("inotify_init");
    inotify::add_watch(&opens, &fake.events, inotify::WatchFlags::OPEN).expect("watch opens of cgroup.events");
    let mut ran = false;

    let step = leaf.drain_step_on(None, || {
        ran = true;
        let mut buf = [std::mem::MaybeUninit::<u8>::uninit(); 4096];
        assert!(
            inotify::Reader::new(&opens, &mut buf).next().is_ok(),
            "the step read the clock before its first read of cgroup.events"
        );
        assert!(
            FakeLeaf::is_populated(&fake.events),
            "the leaf was populated at the step's first read"
        );
        FakeLeaf::set_populated(&fake.events, false);
        assert!(
            batches_rx.recv().expect("a batch"),
            "a write to cgroup.events is a change"
        );
        std::time::Instant::now()
    });

    assert!(ran, "the step answered without reading the clock");
    match step.expect("drain_step_on") {
        DrainStep::Done(drain) => assert_eq!(drain, EdgeVerdict::AllMembersExited),
        DrainStep::Block { .. } => panic!("the step returned Block: its read after the listener missed the drain"),
    }
}

/// A pump started with no watch fails, waking its waits with the reason, rather than exiting
/// silently. Debug builds also assert it: every leaf that can be waited on holds a watch.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_pump_without_a_watch_fails_loudly() {
    use event_listener::Listener as _;

    crate::log_capture::install();
    let mark = crate::log_capture::mark();
    let watcher = crate::containment::cgroup::Watcher::new(None, "cosca-unwatched".into());
    let listener = watcher.listen().expect("start the pump");
    listener.wait();
    assert!(
        watcher.failure().is_some_and(|why| why.words.contains("never armed")),
        "{:?}",
        watcher.failure()
    );
    drop(watcher);
    assert_eq!(
        crate::log_capture::contains_since(mark, "cosca-unwatched"),
        cfg!(debug_assertions),
        "the joined pump panicked on its debug assertion in exactly the builds that keep it"
    );
}

/// The pump's thread name fits Linux's 15 bytes, which would truncate it.
#[cfg(target_os = "linux")]
#[skuld::test]
fn the_pump_thread_name_fits_the_kernels_limit() {
    assert!(crate::containment::cgroup::PUMP_THREAD.len() <= 15);
}

/// A leaf that is already GONE is not a leak at all: `rmdir` failing with `ENOENT` means some
/// other party removed it, which on a cgroup v2 leaf can only happen once it was empty. There
/// is nothing left on this host, so `Drop` must not report one — `hard_kill`'s own `debug` note
/// that the leaf is gone is the whole of what this path may say.
#[cfg(target_os = "linux")]
#[skuld::test]
fn drop_reports_nothing_for_a_leaf_that_is_already_gone() {
    crate::log_capture::install();
    let dir = tempfile::tempdir().expect("tempdir");
    let leaf_path = dir.path().join("cosca-already-gone-leaf");

    let mark = crate::log_capture::mark();
    drop(crate::containment::cgroup::CgroupLeaf::for_test_at(leaf_path));

    let levels = crate::log_capture::levels_since(mark, "cosca-already-gone-leaf");
    assert!(
        !levels.contains(&log::Level::Warn),
        "an already-removed leaf left nothing on this host; reporting one as a leak is \
         narrating a non-event, got {levels:?}"
    );
}

// Leaf-creation steps past the cgroup.kill check -----
// `create_leaf_under` refuses a leaf with no `cgroup.kill` before it reaches any later step, so
// a temp directory cannot exercise those steps at all. The fault seam supplies exactly the one
// fact a temp directory cannot (`cgroup.kill` is present); everything after it — the open, the
// mapping, the unwind — then runs for real against the kernel's own errnos.

/// A `cgroup.procs` that cannot be opened reports THAT step, and takes the leaf it just created
/// with it. The leaf must not survive the degrade: a stray `cosca-*` cgroup is permanent on the
/// host, since nothing ever revisits it.
#[cfg(target_os = "linux")]
#[skuld::test]
fn create_leaf_under_reports_an_unopenable_cgroup_procs_and_removes_the_leaf() {
    let dir = own_cgroup_dir();
    crate::containment::cgroup::fault::set_force_kill_supported(true);
    let err = match crate::containment::cgroup::create_leaf_under(
        dir.path(),
        &crate::identity::spawn_kernel(crate::identity::HostKernel),
        None,
    ) {
        Err(e) => e,
        Ok(_) => panic!("a plain directory has no cgroup.procs to open; leaf creation must fail"),
    };
    assert!(
        !crate::containment::cgroup::fault::kill_supported_armed(),
        "the seam must be consumed by the step it stands in for"
    );
    assert!(
        matches!(err, LeafError::OpenProcs { .. }),
        "expected OpenProcs, got {err:?}"
    );
    assert!(err.to_string().contains("cgroup.procs"), "got {err}");
    assert_eq!(crate::error::first_os_code(&err), Some(libc::ENOENT), "{err:?}");

    let strays = strays_in(dir.path());
    assert!(
        strays.is_empty(),
        "the degrade left {strays:?} behind — a cosca-* cgroup this host then keeps forever"
    );
}

/// A `cgroup.procs` that cannot be read is reported with the read's own error.
#[cfg(target_os = "linux")]
#[skuld::test]
fn take_placement_reports_an_unreadable_cgroup_procs() {
    let dir = tempfile::tempdir().expect("tempdir");
    let leaf_path = dir.path().join("cosca-unreadable-procs");
    std::fs::create_dir(&leaf_path).expect("create the leaf");

    let mut leaf = crate::containment::cgroup::CgroupLeaf::for_test_at(leaf_path.clone());
    match leaf.take_placement(handle_of(std::process::id(), &pidfd_of(std::process::id()))) {
        Err(NotPlaced::Unreadable {
            pid,
            path,
            source,
            report,
            ..
        }) => {
            assert_eq!(pid, std::process::id());
            assert_eq!(path, leaf_path.join("cgroup.procs"));
            assert_eq!(source.kind(), std::io::ErrorKind::NotFound);
            assert_eq!(report, NotEntered::NotReported, "no child ever ran");
        }
        Err(other) => panic!("an unreadable cgroup.procs must not read as an empty one: {other}"),
        Ok(()) => panic!("no child reported a placement"),
    }
}

/// A child that reported a failed write is diagnosed from the real `cgroup.procs` and its real
/// `/proc` state. The child is a zombie — exited, not yet reaped — so its state is known.
#[cfg(target_os = "linux")]
#[skuld::test]
fn take_placement_reads_the_real_procs_and_state_of_a_child_that_did_not_enter() {
    let dir = tempfile::tempdir().expect("tempdir");
    let leaf_path = dir.path().join("cosca-absent-procs");
    std::fs::create_dir(&leaf_path).expect("create the leaf");
    let listed = format!("{}\n", std::process::id());
    std::fs::write(leaf_path.join("cgroup.procs"), &listed).expect("write cgroup.procs");

    let mut leaf = crate::containment::cgroup::CgroupLeaf::for_test_at(leaf_path.clone());
    leaf.record_placement(PlacementReport::WriteFailed(libc::EBADF));

    let mut child = crate::test_spawn::spawn(&mut std::process::Command::new("/bin/true")).expect("spawn");
    let pid = child.id();
    crate::test_child::wait_until_zombie(pid);

    let verdict = leaf.take_placement(handle_of(pid, &pidfd_of(pid)));
    child.wait().expect("reap the child");
    match verdict {
        Err(NotPlaced::Absent {
            pid: reported,
            path,
            procs,
            report,
            child_state,
            ..
        }) => {
            assert_eq!(reported, pid);
            assert_eq!(path, leaf_path.join("cgroup.procs"));
            assert_eq!(procs, listed, "the file's real contents");
            assert_eq!(report, NotEntered::WriteFailed(libc::EBADF));
            assert_eq!(child_state, Some('Z'), "the child's real /proc state");
        }
        Err(other) => panic!("a readable cgroup.procs must be quoted: {other}"),
        Ok(()) => panic!("the child reported a failed write"),
    }
}

/// The child's `/proc` state is read BEFORE `cgroup.procs`, so a `Z` in the diagnosis means the
/// child had exited before the file was read.
///
/// `cgroup.procs` is a FIFO here, so the read of it is an event the test can act on: its writer
/// makes the child a zombie only once the read has begun, and lets the read finish only after.
/// Read first, the state is the live child's; read second, it would be `Z`.
#[cfg(target_os = "linux")]
#[skuld::test]
fn take_placement_reads_the_childs_state_before_cgroup_procs() {
    use std::io::Write;

    let dir = tempfile::tempdir().expect("tempdir");
    let leaf_path = dir.path().join("cosca-ordered-reads");
    std::fs::create_dir(&leaf_path).expect("create the leaf");
    let procs_path = leaf_path.join("cgroup.procs");
    nix::unistd::mkfifo(&procs_path, nix::sys::stat::Mode::S_IRWXU).expect("mkfifo cgroup.procs");
    // No report was stored, so the verdict reads both to diagnose the child.
    let mut leaf = crate::containment::cgroup::CgroupLeaf::for_test_at(leaf_path);

    // A live child, blocked reading a pipe nothing writes to.
    let mut child = blocker();
    let pid = child.id();
    let writer = std::thread::spawn(move || {
        // Blocks until the verdict opens the FIFO to read it.
        let mut fifo = std::fs::OpenOptions::new()
            .write(true)
            .open(&procs_path)
            .expect("open the FIFO");
        child.kill().expect("kill the child");
        crate::test_child::wait_until_zombie(pid);
        fifo.write_all(b"listed\n").expect("write the FIFO");
        child
    });

    let verdict = leaf.take_placement(handle_of(pid, &pidfd_of(pid)));
    writer.join().expect("the writer").wait().expect("reap the child");
    match verdict {
        Err(NotPlaced::Absent { procs, child_state, .. }) => {
            assert_eq!(procs, "listed\n");
            assert!(
                child_state.is_some_and(|state| state != 'Z'),
                "the state was read after cgroup.procs: {child_state:?}"
            );
        }
        Err(other) => panic!("a readable cgroup.procs must be quoted: {other}"),
        Ok(()) => panic!("no child reported a placement"),
    }
}

// What the placement step does -----
// It runs in the child of the spawn core and reports on the core's status channel. A failed placement
// must not end the child (it degrades to its process group), except for a refusing slot; a report the
// parent can never read must (it would read as never placed for as long as the child lives).

/// A child of the spawn core that runs [`placement_step`](crate::containment::cgroup::placement_step) on
/// `procs_fd` and then `/bin/true`, with the core's status channel to read.
#[cfg(target_os = "linux")]
fn run_placement_step(procs_fd: std::os::fd::RawFd, refusing: bool) -> crate::child::spawn::fork_exec::Spawned {
    use crate::child::spawn::fork_exec::{spawn, CloneOptions, Handlers, StepFailure};
    use crate::os_process::linux::fork::{fork_with_pidfd, CloneKind};

    let mut cmd = crate::Command::new();
    cmd.executable("/bin/true").arg("true");
    let program = crate::test_support::program(&cmd, &crate::Env::new());
    let _lock = crate::child::spawn::spawn_lock();
    // SAFETY: this thread holds `spawn_lock`, and the step makes raw system calls only and never waits on
    // the parent.
    unsafe {
        spawn(
            CloneOptions {
                kind: CloneKind::Vfork,
                handlers: Handlers::Reset,
                parent_end: None,
            },
            fork_with_pidfd,
            &program,
            &[],
            None,
            // This closure is the child's step: it runs only in the child of the clone.
            &mut |reporter| {
                crate::containment::cgroup::placement_step(procs_fd, refusing, reporter).map_err(|e| StepFailure {
                    kind: 1,
                    value: e.raw_os_error().expect("an errno") as u16,
                })
            },
            PLACEMENT_STEP_EXIT,
        )
    }
    .unwrap_or_else(|e| panic!("the core made no child: {e:?}"))
}

/// The exit code of the step's child when its step failed.
#[cfg(target_os = "linux")]
const PLACEMENT_STEP_EXIT: i32 = 126;

/// What `spawned`'s status has said once it has said all it will, with the report among it.
#[cfg(target_os = "linux")]
fn settled_status(
    spawned: &mut crate::child::spawn::fork_exec::Spawned,
) -> (crate::child::spawn::fork_exec::Progress, Option<u16>) {
    let progress = crate::test_support::settled(&mut spawned.status);
    (progress, spawned.status.reported())
}

/// The exit status of `spawned`'s child, reaped through its pidfd.
#[cfg(target_os = "linux")]
fn exit_code_of(spawned: &crate::child::spawn::fork_exec::Spawned) -> i32 {
    crate::test_support::exit_status(&spawned.child)
}

/// A placement whose write failed, in a slot that does not refuse it, is reported with the write's
/// errno and the child goes on to its program.
///
/// Mutants: the failed write is not reported; a failed write ends the child in a lenient slot.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_failed_placement_is_reported_and_the_child_goes_on() {
    use crate::child::spawn::fork_exec::Progress;

    // fd -1 is never writable, so the placement fails with EBADF.
    let mut spawned = run_placement_step(-1, false);
    assert_eq!(
        settled_status(&mut spawned),
        (Progress::Ended { ready: true }, Some(libc::EBADF as u16))
    );
    assert_eq!(exit_code_of(&spawned), 0, "the program ran");
}

/// A refusing slot's failed placement ends the child before its program with the write's errno, after
/// the report that carries the same errno to the parent.
///
/// Mutants: the refusing slot's child goes on to its program; the report is not written before the
/// failure.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_refusing_placement_that_fails_is_reported_and_ends_the_child() {
    use crate::child::spawn::fork_exec::{Failure, Progress, StepFailure};

    let mut spawned = run_placement_step(-1, true);
    let failure = StepFailure {
        kind: 1,
        value: libc::EBADF as u16,
    };
    assert_eq!(
        settled_status(&mut spawned),
        (Progress::Failed(Failure::Step(failure)), Some(libc::EBADF as u16))
    );
    assert_eq!(exit_code_of(&spawned), PLACEMENT_STEP_EXIT, "the program never ran");
}

/// A placement that succeeds is reported `Placed` and the child goes on, in either slot.
///
/// Mutant: a placement is reported with the write's errno, or not at all.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_successful_placement_is_reported_and_the_child_goes_on() {
    use crate::child::spawn::fork_exec::Progress;

    for refusing in [false, true] {
        let sink = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/null")
            .expect("open /dev/null");
        // The child closes its own copy; this one closes when `sink` does, after the spawn.
        let mut spawned = run_placement_step(std::os::fd::AsRawFd::as_raw_fd(&sink), refusing);
        assert_eq!(
            settled_status(&mut spawned),
            (Progress::Ended { ready: true }, Some(0)),
            "refusing: {refusing}"
        );
        assert_eq!(exit_code_of(&spawned), 0, "refusing: {refusing}");
    }
}

/// Only a write of the whole `"0"` is a placement. A write that returns without writing it — 0, where
/// no errno is set — is a failed placement, reported as `EIO`, never as `Placed`.
///
/// Mutant: a write that returned 0 is reported `Placed`.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_write_that_wrote_nothing_is_reported_as_failed() {
    use crate::child::spawn::fork_exec::Progress;

    let sink = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/null")
        .expect("open /dev/null");
    crate::containment::cgroup::fault::set_force_placement_write_result(
        crate::containment::cgroup::fault::ForcedWrite::Returns0,
    );
    let mut spawned = run_placement_step(std::os::fd::AsRawFd::as_raw_fd(&sink), false);
    assert_eq!(
        settled_status(&mut spawned),
        (Progress::Ended { ready: true }, Some(libc::EIO as u16))
    );
    assert_eq!(exit_code_of(&spawned), 0);
}

/// A child whose placement report cannot be written ends before its program, whatever the slot: a
/// missing report is the parent's proof that the program never ran, so a report lost alone must not be
/// followed by an `exec`. The report fails here (the channel's write end is closed) while the ready record
/// the core writes next would succeed (a spare pipe is put on the channel's number once the step returns
/// `Ok`), so the child's end is the step's alone.
///
/// The channel's write end is the second lowest free number, as `pipe2` makes it: probed in the parent and
/// checked in the child.
///
/// Mutant: `placement_step` ignores a failed report (the program runs).
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_placement_whose_report_cannot_be_written_ends_the_child() {
    use crate::child::spawn::fork_exec::{spawn, CloneOptions, Handlers, Progress};
    use crate::os_process::linux::fork::{fork_with_pidfd, CloneKind};
    use std::os::fd::AsRawFd;

    let dir = tempfile::tempdir().expect("tempdir");
    let spare = std::io::pipe().expect("spare pipe");
    let spare_write = spare.1.as_raw_fd();
    let procs = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/null")
        .expect("open /dev/null");
    let procs_fd = procs.as_raw_fd();
    let marker = dir.path().join("ran");
    let mut cmd = crate::Command::new();
    cmd.executable("/bin/sh")
        .args(["sh", "-c", "echo > \"$1\"", "sh"])
        .arg(&marker);
    let ran = crate::test_support::program(&cmd, &crate::Env::new());
    for refusing in [false, true] {
        let _lock = crate::child::spawn::spawn_lock();
        // The two lowest free numbers, which the core's `pipe2` takes next: the write end gets the second.
        // SAFETY: `fcntl` of a descriptor number the process owns; the two probes are closed right away.
        let channel_fd = unsafe {
            let first = libc::fcntl(0, libc::F_DUPFD_CLOEXEC, 3);
            let second = libc::fcntl(0, libc::F_DUPFD_CLOEXEC, 3);
            libc::close(first);
            libc::close(second);
            second
        };
        // SAFETY: this thread holds `spawn_lock`; the step makes raw system calls only.
        let mut spawned = unsafe {
            spawn(
                CloneOptions {
                    kind: CloneKind::Plain,
                    handlers: Handlers::Kept,
                    parent_end: None,
                },
                fork_with_pidfd,
                &ran,
                &[],
                None,
                &mut |reporter| {
                    // A guess that is not the channel's write end ends the child with 99, not the step's code.
                    if libc::fcntl(channel_fd, libc::F_GETPIPE_SZ) < 0
                        || libc::fcntl(channel_fd, libc::F_GETFL) & libc::O_ACCMODE != libc::O_WRONLY
                    {
                        libc::_exit(99);
                    }
                    // The report's write fails: the channel's write end is closed.
                    libc::close(channel_fd);
                    let placed = crate::containment::cgroup::placement_step(procs_fd, refusing, reporter);
                    // A step that went on gets a channel to write its ready record to, and the program runs.
                    if placed.is_ok() {
                        libc::dup2(spare_write, channel_fd);
                    }
                    placed.map_err(|_| crate::child::spawn::fork_exec::StepFailure { kind: 1, value: 0 })
                },
                PLACEMENT_STEP_EXIT,
            )
        }
        .expect("the core made a child");
        drop(_lock);
        assert_eq!(exit_code_of(&spawned), PLACEMENT_STEP_EXIT, "refusing: {refusing}");
        assert_eq!(
            settled_status(&mut spawned),
            (Progress::Ended { ready: false }, None),
            "refusing: {refusing}"
        );
        assert!(!marker.exists(), "refusing: {refusing}: the program ran");
    }
}

/// A leaf dropped before its verdict, with no report received and nothing in it, is removed: a
/// removed leaf admits no member, so the in-flight report cannot matter.
#[cfg(target_os = "linux")]
#[skuld::test]
fn drop_removes_an_empty_leaf_whose_report_is_in_flight_without_a_kill() {
    let dir = tempfile::tempdir().expect("tempdir");
    let leaf_path = dir.path().join("cosca-in-flight-empty");
    std::fs::create_dir(&leaf_path).expect("create the leaf");
    drop(crate::containment::cgroup::CgroupLeaf::for_test_at(leaf_path.clone()));
    assert!(!leaf_path.exists(), "the leaf must be removed");
}

/// A real leaf dropped before its verdict, occupied by a process that is not its child: the spawn
/// recorded no report on it, so no program of its child's ran there, and the occupant is not cosca's to
/// kill. It survives — proven by an echo — and the leaf is reported, not killed.
#[cfg(target_os = "linux")]
#[skuld::test]
fn cgroup_drop_of_an_abandoned_spawn_spares_an_occupant_that_is_not_its_child(#[fixture(cgroup)] _group: &Group) {
    use std::io::{Read, Write};
    use std::os::unix::process::CommandExt;
    let leaf =
        crate::containment::cgroup::try_create_leaf(&crate::identity::spawn_kernel(crate::identity::HostKernel), None)
            .expect("a delegated cgroup v2 leaf");
    let leaf_path = leaf.leaf_path.clone();
    // The occupant enters the leaf by itself, and no report is recorded on the leaf for it.
    let procs_fd = leaf.procs_fd();
    let mut occupant = blocker_with(|cmd| {
        cmd.stdout(std::process::Stdio::piped());
        // SAFETY: the closure runs between fork and exec, and performs only async-signal-safe calls
        // on a descriptor `leaf` keeps open across the spawn.
        unsafe { cmd.pre_exec(move || crate::containment::cgroup::test_support::place_in_pre_exec(procs_fd)) };
    });

    drop(leaf);

    let mut echo = [0u8; 1];
    occupant
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(b"x")
        .expect("write to the occupant");
    occupant
        .stdout
        .as_mut()
        .expect("stdout")
        .read_exact(&mut echo)
        .expect("the occupant must still be alive to echo");
    assert_eq!(&echo, b"x");
    assert!(leaf_path.exists(), "an occupied leaf is left, and reported");

    occupant.kill().expect("kill the occupant");
    occupant.wait().expect("reap the occupant");
    std::fs::remove_dir(&leaf_path).expect("remove the emptied leaf");
}

/// A leaf that is already gone answers its `cgroup.kill` write `Ok`, and that answer is the
/// teardown's one: a removal that then fails makes no second write (the fault would fail one).
///
/// Mutant: a write answered by a gone leaf is not recorded, so the removal writes again.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_gone_leafs_kill_is_the_teardowns_one_write() {
    use crate::containment::cgroup::fault;

    crate::log_capture::install();
    let dir = tempfile::tempdir().expect("tempdir");
    let leaf_path = dir.path().join("cosca-gone-leaf-kill");
    std::fs::create_dir(&leaf_path).expect("create the leaf");
    let mut leaf = crate::containment::cgroup::CgroupLeaf::for_test_at(leaf_path.clone());
    std::fs::remove_dir(&leaf_path).expect("remove the leaf behind the handle's back");
    leaf.hard_kill().expect("a gone leaf is a completed teardown");
    let _next_write_fails = fault::fail_next_kill_write();

    let mark = crate::log_capture::mark();
    let first = std::io::Error::from_raw_os_error(libc::EBUSY);
    leaf.drain_and_remove(&first, "in a test", &mut crate::containment::cgroup::NoWarn, false);

    let warns = crate::log_capture::records_since_on_current_thread(mark, "cgroup.kill failed");
    assert!(warns.is_empty(), "the removal wrote again: {warns:?}");
}

/// The teardown that makes the `cgroup.kill` write and the one that finds it made answer with one
/// failure, which keeps the write's errno.
///
/// Mutant: the record keeps the failure without its cause.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_failed_leaf_kill_is_answered_the_same_to_the_writer_and_to_a_later_teardown() {
    let dir = tempfile::tempdir().expect("tempdir");
    let leaf_path = dir.path().join("cosca-kill-wording");
    std::fs::create_dir(&leaf_path).expect("create the leaf");
    let leaf = crate::containment::cgroup::CgroupLeaf::for_test_at(leaf_path);
    let _write_fails = crate::containment::cgroup::fault::fail_next_kill_write();

    let written = leaf.kill_unless_written().expect_err("the write is refused");
    let found = leaf.kill_unless_written().expect_err("the refusal is final");

    assert_eq!(crate::error::first_os_code(&written), Some(libc::EIO), "{written:?}");
    assert!(std::sync::Arc::ptr_eq(&written, &found), "{written:?} / {found:?}");
}

/// A failed `cgroup.kill` of an abandoned spawn is warned once when the `rmdir` then succeeds: the
/// removal reports nothing, so the abandonment's one warn carries it.
///
/// Mutants: the failed kill is logged at `debug` and the successful removal says nothing; the warn leaves the OS
/// error out.
#[cfg(target_os = "linux")]
#[skuld::test]
fn an_abandoned_spawns_failed_leaf_kill_is_warned_when_the_removal_succeeds() {
    crate::log_capture::install();
    let dir = tempfile::tempdir().expect("tempdir");
    let leaf_path = dir.path().join("cosca-abandoned-kill-failed-removed");
    std::fs::create_dir(&leaf_path).expect("create the leaf");
    let mut leaf = crate::containment::cgroup::CgroupLeaf::for_test_at(leaf_path.clone());
    // The report says `Placed`, as a child that entered the leaf sends; no child is given.
    leaf.record_placement(PlacementReport::Placed);
    let _first_write_fails = crate::containment::cgroup::fault::fail_next_kill_write();

    let mark = crate::log_capture::mark();
    leaf.abandon_without_child(&mut crate::containment::cgroup::NoWarn);

    assert!(!leaf_path.exists(), "the leaf is removed");
    let warns = crate::log_capture::records_since_on_current_thread(mark, "cgroup.kill failed");
    assert_eq!(warns.len(), 1, "the failed kill is warned once: {warns:?}");
    let refusal = std::io::Error::from_raw_os_error(libc::EIO).to_string();
    assert!(warns[0].1.contains(&refusal), "it says the OS error: {warns:?}");
}

/// A spawn abandoned with no report recorded cannot tell whether its child forked, but a child with
/// no report never exec'd, so nothing of it is in the leaf: the empty leaf is removed.
#[cfg(target_os = "linux")]
#[skuld::test]
fn an_abandoned_spawn_with_no_report_removes_its_leaf() {
    let dir = tempfile::tempdir().expect("tempdir");
    let leaf_path = dir.path().join("cosca-abandoned-silent");
    std::fs::create_dir(&leaf_path).expect("create the leaf");
    let mut leaf = crate::containment::cgroup::CgroupLeaf::for_test_at(leaf_path.clone());

    leaf.abandon_without_child(&mut crate::containment::cgroup::NoWarn);
    assert!(!leaf_path.exists(), "the empty leaf is removed");
}

/// The leaf answers for a spawn once: a second abandonment is a breach of the contract, which
/// debug builds assert.
///
/// Mutant: a repeated call answers as the first did, or silently.
#[cfg(all(target_os = "linux", debug_assertions))]
#[skuld::test]
#[should_panic(expected = "the leaf answers for a child once")]
fn an_abandonment_without_a_child_repeated_is_a_breach() {
    let dir = tempfile::tempdir().expect("tempdir");
    let leaf_path = dir.path().join("cosca-abandoned-twice");
    std::fs::create_dir(&leaf_path).expect("create the leaf");
    let mut leaf = crate::containment::cgroup::CgroupLeaf::for_test_at(leaf_path);

    leaf.abandon_without_child(&mut crate::containment::cgroup::NoWarn);
    leaf.abandon_without_child(&mut crate::containment::cgroup::NoWarn);
}

/// The first report the spawn records stands: a later one does not replace it.
///
/// Mutant: a later report replaces the first.
#[cfg(target_os = "linux")]
#[skuld::test]
fn the_first_recorded_placement_report_stands() {
    let dir = tempfile::tempdir().expect("tempdir");
    let leaf_path = dir.path().join("cosca-first-report");
    std::fs::create_dir(&leaf_path).expect("create the leaf");
    std::fs::write(leaf_path.join("cgroup.procs"), "").expect("write cgroup.procs");
    let mut leaf = crate::containment::cgroup::CgroupLeaf::for_test_at(leaf_path);
    leaf.record_placement(PlacementReport::WriteFailed(libc::EBUSY));
    leaf.record_placement(PlacementReport::Placed);
    match leaf.take_placement(handle_of(std::process::id(), &pidfd_of(std::process::id()))) {
        Err(NotPlaced::Absent { report, .. }) => assert_eq!(report, NotEntered::WriteFailed(libc::EBUSY)),
        other => panic!("the first report was a failed write: {other:?}"),
    }
}

/// A report recorded after the verdict was taken is a breach: debug builds assert, release builds
/// ignore it, and the verdict stands.
///
/// Mutant: a late report is taken without the assertion (debug), or panics (release, which this test
/// shows only when built so).
#[cfg(target_os = "linux")]
#[skuld::test]
#[cfg_attr(debug_assertions, should_panic(expected = "after its verdict was taken"))]
fn a_report_recorded_after_the_verdict_is_ignored() {
    let dir = tempfile::tempdir().expect("tempdir");
    let leaf_path = dir.path().join("cosca-late-report");
    std::fs::create_dir(&leaf_path).expect("create the leaf");
    let mut leaf = crate::containment::cgroup::CgroupLeaf::for_test_at(leaf_path);
    leaf.record_placement(PlacementReport::Placed);
    leaf.take_placement(handle_of(std::process::id(), &pidfd_of(std::process::id())))
        .expect("a placed child");
    leaf.record_placement(PlacementReport::WriteFailed(libc::EBUSY));
    assert!(leaf.child_entered(), "the taken verdict stands");
}

/// `rmdir` refuses a leaf that holds a child cgroup with the same `EBUSY` it gives a populated
/// one, and killing through the leaf removes no directory. A leaf dropped with its report in
/// flight must remove the empty child cgroups itself rather than kill-and-retry forever.
///
/// The `rmdir` observer counts each attempt, and the production removal runs it: the drop makes one, then
/// sweeps and makes one more, and a third is the retry. The hook runs on the dropping thread at
/// each attempt, so the count is in call order.
///
/// Mutant: the drop kills and retries the `rmdir` until it succeeds, with no sweep.
#[cfg(target_os = "linux")]
#[skuld::test]
fn cgroup_drop_removes_a_leaf_holding_child_cgroups(#[fixture(cgroup)] _group: &Group) {
    // Placed: killed through, drained, swept. Nothing received: swept without a kill.
    for placed in [true, false] {
        let mut leaf = crate::containment::cgroup::try_create_leaf(
            &crate::identity::spawn_kernel(crate::identity::HostKernel),
            None,
        )
        .expect("a delegated cgroup v2 leaf");
        let leaf_path = leaf.leaf_path.clone();
        std::fs::create_dir_all(leaf_path.join("nested").join("deeper")).expect("create child cgroups");
        if placed {
            leaf.record_placement(PlacementReport::Placed);
        }
        let attempts = std::rc::Rc::new(std::cell::Cell::new(0));
        let observer = crate::containment::cgroup::fault::observe_rmdirs({
            let attempts = attempts.clone();
            move |_| {
                attempts.set(attempts.get() + 1);
                assert!(
                    attempts.get() <= 2,
                    "placed: {placed}: the drop made a third rmdir of a leaf it had swept"
                );
            }
        });

        drop(leaf);
        drop(observer);

        assert_eq!(
            attempts.get(),
            2,
            "placed: {placed}: the drop makes one rmdir, sweeps the child cgroups, and makes one more"
        );
        assert!(
            !leaf_path.exists(),
            "placed: {placed}: the leaf and its child cgroups must be removed"
        );
    }
}

/// A leaf's name carries 64 random bits past the pid and sequence number, which repeat across
/// pid namespaces sharing a delegated parent, and across processes reusing a pid.
#[cfg(target_os = "linux")]
#[skuld::test]
fn leaf_names_carry_random_bits_past_the_pid_and_sequence() {
    let suffix = |name: String| {
        let parts = name.split('-').collect::<Vec<_>>();
        assert_eq!(parts.len(), 4, "cosca-<pid>-<seq>-<random>: {name}");
        assert_eq!((parts[0], parts[1]), ("cosca", std::process::id().to_string().as_str()));
        assert!(
            parts[3].len() == 16 && parts[3].bytes().all(|b| b.is_ascii_hexdigit()),
            "{name}"
        );
        parts[3].to_owned()
    };
    let a = suffix(crate::containment::cgroup::leaf_name().expect("a name"));
    let b = suffix(crate::containment::cgroup::leaf_name().expect("a name"));
    assert_ne!(a, b);
}

/// A leaf watches one front: watching it again is fine, and a second front is refused. A contract,
/// asserted in debug.
#[cfg(all(target_os = "linux", debug_assertions))]
#[skuld::test]
fn a_leaf_watches_one_front() {
    let mut leaf = crate::containment::cgroup::CgroupLeaf::placeholder_for_test();
    leaf.watch_front(7);
    leaf.watch_front(7);
    let second = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| leaf.watch_front(8)));
    let message = second.expect_err("a second front was watched");
    let message = message
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| message.downcast_ref::<&str>().copied())
        .unwrap_or_default();
    assert!(message.contains("a leaf watches one front"), "{message}");
}

/// How [`terminate_reports_a_member_it_could_not_signal`] keeps a member from its `SIGTERM`.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy)]
enum Unsignalled {
    Unpinned,
    Unplaced,
    SendFailed,
}

/// A member `terminate` could not pin, place or signal got no `SIGTERM`: the call is an error that
/// names the leaf and the pid, and nothing is logged above `debug`. The member ends at its stdin's
/// EOF, after the call, so a `SIGTERM` sent anyway shows as its death by that signal. Mutants: "a member
/// left unsignalled is a `debug` line and `Ok`", "the member is signalled anyway, then reported", "a send
/// the seam refused is noted as made", "the failure is warned beside the error".
#[cfg(target_os = "linux")]
fn terminate_reports_a_member_it_could_not_signal(how: Unsignalled) {
    use std::os::unix::process::ExitStatusExt as _;

    use crate::containment::cgroup::fault::{fail_terminate, take_member_terms, TerminateStep};
    crate::log_capture::install();
    let (leaf, mut member) = entered_real_leaf();
    let kernel = std::sync::Arc::new(crate::identity::FakeKernel::over(&crate::identity::HostKernel));
    let leaf = match how {
        Unsignalled::Unplaced => leaf.asking_for_test(crate::identity::spawn_kernel(std::sync::Arc::clone(&kernel))),
        Unsignalled::Unpinned | Unsignalled::SendFailed => leaf,
    };
    let pid = member.id();
    let leaf_name = leaf
        .path()
        .file_name()
        .expect("a leaf name")
        .to_string_lossy()
        .into_owned();
    take_member_terms();
    let mark = crate::log_capture::mark();
    let guard = match how {
        Unsignalled::Unpinned => Some(fail_terminate(TerminateStep::Pin, libc::EMFILE)),
        Unsignalled::Unplaced => None,
        Unsignalled::SendFailed => Some(fail_terminate(TerminateStep::Send, libc::EIO)),
    };
    // Neither route can place the member: `/proc` hides it, and no pidfd gives its cgroup. The rows
    // cover the `terminate` call alone, not the leaf's drop.
    let hidden = matches!(how, Unsignalled::Unplaced).then(|| {
        (
            kernel.state_pidfd_info(crate::identity::Support::Absent),
            kernel.hide_every_pid_cgroup(),
        )
    });
    let result = sent(leaf.terminate(crate::signal::Signal::Term));
    drop(hidden);
    drop(guard);
    // No send was made, so none is noted, a refused one included.
    assert_eq!(take_member_terms(), []);
    assert_nothing_above_debug(mark, &leaf_name);
    let status = member.wait().expect("reap the member");
    drop(leaf);
    assert_eq!(status.signal(), None, "the member got no SIGTERM: {status:?}");
    let err = result.expect_err("a member got no SIGTERM");
    // The error names the leaf; the member below it names its pid.
    let detail = err.to_string();
    assert!(detail.contains(&leaf_name), "{detail}");
    let reported = crate::error::said(&err);
    assert!(reported.contains(&format!("pid {pid}")), "{reported}");
    match how {
        Unsignalled::SendFailed => assert!(matches!(err, crate::error::Error::Containment { .. }), "{err:?}"),
        _ => assert!(matches!(err, crate::error::Error::Unassessable { .. }), "{err:?}"),
    }
    // The one member's cause is the error's source, with its OS code, and not in its text.
    let code = match how {
        Unsignalled::Unpinned => libc::EMFILE,
        Unsignalled::SendFailed => libc::EIO,
        // The stated row's.
        Unsignalled::Unplaced => libc::ENOENT,
    };
    assert_eq!(crate::error::first_os_code(&err), Some(code), "{err:?}");
    let os_error = std::io::Error::from_raw_os_error(code).to_string();
    assert!(!detail.contains(&os_error), "{detail}");
}

#[cfg(target_os = "linux")]
#[skuld::test]
fn cgroup_terminate_reports_a_member_it_could_not_pin(#[fixture(cgroup)] _group: &Group) {
    terminate_reports_a_member_it_could_not_signal(Unsignalled::Unpinned);
}

#[cfg(target_os = "linux")]
#[skuld::test]
fn cgroup_terminate_reports_a_member_it_could_not_place(#[fixture(cgroup)] _group: &Group) {
    terminate_reports_a_member_it_could_not_signal(Unsignalled::Unplaced);
}

#[cfg(target_os = "linux")]
#[skuld::test]
fn cgroup_terminate_reports_a_member_whose_sigterm_failed(#[fixture(cgroup)] _group: &Group) {
    terminate_reports_a_member_it_could_not_signal(Unsignalled::SendFailed);
}

/// `terminate` signals a member only once it is shown, through a pidfd that pins it, to still be in
/// the leaf: one that left between the `cgroup.procs` read and that check is not signalled. A member
/// that leaves after the check is signalled anyway (see `CgroupLeaf::terminate`). Mutant: "signal
/// every listed pid by number".
#[cfg(target_os = "linux")]
#[skuld::test]
fn cgroup_terminate_leaves_alone_a_member_that_left_after_the_listing(#[fixture(cgroup)] _group: &Group) {
    use std::os::unix::process::ExitStatusExt as _;
    let (leaf, mut member) = entered_real_leaf();
    let pid = member.id();
    let _armed = crate::containment::cgroup::fault::set_after_procs_read(move || {
        crate::child::front_cgroup_tests::move_out_of_its_leaf(pid);
    });
    crate::containment::cgroup::fault::take_member_terms();
    sent(leaf.terminate(crate::signal::Signal::Term)).expect("terminate");
    assert_eq!(crate::containment::cgroup::fault::take_member_terms(), []);
    let status = member.wait().expect("reap the member");
    assert_eq!(status.signal(), None, "the member exited on its own EOF: {status:?}");
    drop(leaf);
}

/// `terminate` sends a running member its `SIGTERM` through the member's pidfd, which the shared
/// send notes once made, with the route of its syscall. Mutants: "the `SIGTERM` is not sent", "the
/// `SIGTERM` goes by the member's number", "the `SIGTERM` is another signal".
#[cfg(target_os = "linux")]
#[skuld::test]
fn cgroup_terminate_sends_a_member_its_sigterm(#[fixture(cgroup)] _group: &Group) {
    use std::os::unix::process::ExitStatusExt as _;
    let (leaf, mut member) = entered_real_leaf();
    let pid = member.id();
    crate::containment::cgroup::fault::take_member_terms();
    let result = sent(leaf.terminate(crate::signal::Signal::Term));
    let noted = crate::containment::cgroup::fault::take_member_terms();
    let status = member.wait().expect("reap the member");
    drop(leaf);
    assert_eq!(status.signal(), Some(libc::SIGTERM), "got {status:?}");
    assert_eq!(noted, [(Some(pid), crate::send_log::Via::Pidfd, libc::SIGTERM)]);
    result.expect("terminate");
}

/// `terminate` signals a member in a cgroup under the leaf, as `cgroup.kill` reaches it. Mutant:
/// "the listing reads only the leaf's own `cgroup.procs`".
#[cfg(target_os = "linux")]
#[skuld::test]
fn cgroup_terminate_signals_a_member_in_a_cgroup_under_the_leaf(#[fixture(cgroup)] _group: &Group) {
    use std::os::unix::process::ExitStatusExt as _;
    let (leaf, mut member) = entered_real_leaf();
    crate::child::front_cgroup_tests::move_under_its_leaf(member.id());
    let result = sent(leaf.terminate(crate::signal::Signal::Term));
    let status = member.wait().expect("reap the member");
    drop(leaf);
    assert_eq!(status.signal(), Some(libc::SIGTERM), "got {status:?}");
    result.expect("terminate");
}

/// When the cgroups under the leaf cannot all be listed, `terminate` still signals the leaf's own
/// member, then answers `Unassessable` with the walk's error below it: a member under the leaf may
/// have got no signal. Mutant: "a failed walk under the leaf is dropped, and the call is `Ok`".
#[cfg(target_os = "linux")]
#[skuld::test]
fn cgroup_terminate_whose_walk_under_the_leaf_failed_signals_the_leaf_and_is_unassessable(
    #[fixture(cgroup)] _group: &Group,
) {
    use crate::containment::cgroup::fault::fail_walk_step;
    use crate::containment::cgroup::WalkStep;
    use std::os::unix::process::ExitStatusExt as _;
    let (leaf, mut member) = entered_real_leaf();
    let failing = fail_walk_step(".", WalkStep::List, libc::EIO);
    let result = sent(leaf.terminate(crate::signal::Signal::Term));
    drop(failing);
    let status = member.wait().expect("reap the member");
    drop(leaf);
    assert_eq!(status.signal(), Some(libc::SIGTERM), "got {status:?}");
    let err = result.expect_err("a member under the leaf may have got no SIGTERM");
    assert!(matches!(err, crate::error::Error::Unassessable { .. }), "{err:?}");
    assert_eq!(crate::error::first_os_code(&err), Some(libc::EIO), "{err:?}");
}

/// A pid listed twice (a member that moved from one cgroup to another between their reads, or one
/// `cgroup.procs` listing it twice, as the kernel may) is one member: kept once, where first listed,
/// so it is pinned and signalled once. Each line that names no pid stays. Mutant: "the listing keeps
/// every line it read".
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_listing_keeps_a_pid_listed_twice_once() {
    use crate::containment::cgroup::{parse_procs_line, ProcsLine};
    let listing = super::Listing::new(["7", "0", "8", "7", "x", "0", "x", "8"].map(parse_procs_line), None);
    assert_eq!(
        listing.lines,
        [
            ProcsLine::Pid(7),
            ProcsLine::Unseen,
            ProcsLine::Pid(8),
            ProcsLine::NoPid("x".to_owned()),
            ProcsLine::Unseen,
            ProcsLine::NoPid("x".to_owned()),
        ]
    );
}

/// A threaded cgroup under the leaf lists no process of its own: its threads' processes are in its
/// threaded domain's `cgroup.procs`, and a read of its own answers `EOPNOTSUPP`. `terminate`
/// signals the member whose one thread is in it, and answers `Ok`. Mutant: "an `EOPNOTSUPP` from a
/// cgroup under the leaf fails the listing".
#[cfg(target_os = "linux")]
#[skuld::test]
fn cgroup_terminate_reaches_a_member_whose_thread_is_in_a_threaded_cgroup_under_the_leaf(
    #[fixture(cgroup)] _group: &Group,
) {
    use std::os::unix::process::ExitStatusExt as _;
    let (leaf, mut member) = entered_real_leaf();
    let threaded = leaf.path().join("t");
    std::fs::create_dir(&threaded).expect("make a cgroup under the leaf");
    std::fs::write(threaded.join("cgroup.type"), "threaded").expect("make it threaded");
    std::fs::write(threaded.join("cgroup.threads"), member.id().to_string()).expect("move the member's thread");
    let result = sent(leaf.terminate(crate::signal::Signal::Term));
    let status = member.wait().expect("reap the member");
    drop(leaf);
    assert_eq!(status.signal(), Some(libc::SIGTERM), "got {status:?}");
    result.expect("terminate");
}

/// A cgroup under the leaf that cannot be listed, at its open, its listing or its entries, is
/// skipped and the walk goes on: a member in a cgroup queued after it still gets its `SIGTERM`, and
/// the call answers `Unassessable` with that cgroup's `errno`. `a`'s failure comes before `c/d` is
/// visited, whichever of `a` and `c` is listed first. Mutant: "the walk ends at the first cgroup it
/// cannot list".
#[cfg(target_os = "linux")]
#[skuld::test]
fn cgroup_terminate_walks_past_a_cgroup_under_the_leaf_it_cannot_list(#[fixture(cgroup)] _group: &Group) {
    use crate::containment::cgroup::fault::fail_walk_step;
    use crate::containment::cgroup::WalkStep;
    use std::os::unix::process::ExitStatusExt as _;
    for step in [WalkStep::Open, WalkStep::List, WalkStep::Entries] {
        let (leaf, mut member) = entered_real_leaf();
        std::fs::create_dir(leaf.path().join("a")).expect("make `a`");
        std::fs::create_dir_all(leaf.path().join("c/d")).expect("make `c/d`");
        place(&member, &leaf.path().join("c/d"));
        let failing = fail_walk_step("./a", step, libc::EIO);
        let result = sent(leaf.terminate(crate::signal::Signal::Term));
        drop(failing);
        let status = member.wait().expect("reap the member");
        drop(leaf);
        assert_eq!(status.signal(), Some(libc::SIGTERM), "{step:?}: got {status:?}");
        let err = result.expect_err("`a` could not be listed");
        assert!(
            matches!(err, crate::error::Error::Unassessable { .. }),
            "{step:?}: {err:?}"
        );
        assert_eq!(crate::error::first_os_code(&err), Some(libc::EIO), "{step:?}: {err:?}");
    }
}

/// A cgroup under the leaf whose `cgroup.procs` cannot be read is still walked under: a member in a
/// cgroup under it gets its `SIGTERM`, and the call answers `Unassessable` with that read's `errno`.
/// The read fails for real: `a`'s write-only `cgroup.kill` is bind-mounted over its `cgroup.procs`,
/// whose read then fails with `EINVAL` (measured on Linux 6.12, as root). Mutant: "the walk passes
/// over what is under a cgroup whose `cgroup.procs` it cannot read".
#[cfg(target_os = "linux")]
#[skuld::test]
fn cgroup_terminate_walks_under_a_cgroup_whose_procs_it_cannot_read(#[fixture(cgroup)] _group: &Group) {
    use crate::containment::cgroup::dir_walk_tests::{enter_private_mount_ns, BindOver};
    use std::os::unix::process::ExitStatusExt as _;
    let (signal, kind, code) = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                enter_private_mount_ns();
                let (leaf, mut member) = entered_real_leaf();
                let a = leaf.path().join("a");
                std::fs::create_dir_all(a.join("b")).expect("make `a/b`");
                place(&member, &a.join("b"));
                let procs = rustix::fs::open(
                    a.join("cgroup.procs"),
                    rustix::fs::OFlags::PATH | rustix::fs::OFlags::CLOEXEC,
                    rustix::fs::Mode::empty(),
                )
                .expect("hold `a`'s cgroup.procs");
                let result = {
                    let _unreadable = BindOver::new(&a.join("cgroup.kill"), &procs);
                    sent(leaf.terminate(crate::signal::Signal::Term))
                };
                let status = member.wait().expect("reap the member");
                drop(leaf);
                let err = result.expect_err("`a`'s cgroup.procs could not be read");
                (
                    status.signal(),
                    matches!(err, crate::error::Error::Unassessable { .. }),
                    crate::error::first_os_code(&err),
                )
            })
            .join()
            .expect("the terminating thread")
    });
    assert_eq!(signal, Some(libc::SIGTERM), "the member under `a`");
    assert!(kind, "the call is Unassessable");
    assert_eq!(code, Some(libc::EINVAL), "the errno of `a`'s read");
}

/// A member that exits and is reaped after `terminate` pinned it, before it is placed, is gone, not
/// a failure: its place can no longer be read, and its pidfd says it exited. Nothing is sent, and
/// nothing warns; the debug record of it carries the placement error. Mutants: "a placement error
/// after the pin is a failure", "the record leaves the placement error out".
#[cfg(target_os = "linux")]
#[skuld::test]
fn cgroup_terminate_counts_a_member_reaped_after_its_pin_as_gone(#[fixture(cgroup)] _group: &Group) {
    crate::log_capture::install();
    let (leaf, member) = entered_real_leaf();
    #[allow(clippy::zombie_processes, reason = "reaped behind std, by pid, in the pin's seam")]
    let member = member.into_inner();
    let pid = member.id();
    let leaf_name = leaf
        .path()
        .file_name()
        .expect("a leaf name")
        .to_string_lossy()
        .into_owned();
    let _armed = crate::containment::cgroup::fault::set_after_terminate_pin(move || {
        // SAFETY: `pid` is this test's own unreaped child.
        assert_eq!(
            unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) },
            0,
            "kill the member"
        );
        crate::test_child::reaped_elsewhere::reap_behind(pid);
    });
    crate::containment::cgroup::fault::take_member_terms();
    let mark = crate::log_capture::mark();
    let result = sent(leaf.terminate(crate::signal::Signal::Term));
    let warns = crate::log_capture::warns_since(mark, &leaf_name);
    let gone = crate::log_capture::records_since_on_current_thread(mark, "exited before it was placed");
    assert_eq!(crate::containment::cgroup::fault::take_member_terms(), []);
    result.expect("a member reaped after its pin is gone");
    assert_eq!(warns, Vec::<String>::new(), "nothing warns of a member that is gone");
    let [(level, text)] = gone.as_slice() else {
        panic!("the member's debug record is the one that says it exited before it was placed: {gone:?}");
    };
    assert_eq!(*level, log::Level::Debug, "{text}");
    assert!(
        text.contains("os error"),
        "the record carries the placement error it was told by: {text}"
    );
    drop(leaf);
}

/// A leaf whose cgroup id cannot be read (no `CONFIG_FHANDLE`, a seccomp filter) still has its
/// members signalled, placed through `/proc`: the id serves only the pidfd route. The fallback is
/// logged at `debug`, naming `/proc`, and nothing warns. Mutants: "`terminate` needs the leaf's id
/// to place any member", "the fallback is a `warn`", "the fallback is not logged".
#[cfg(target_os = "linux")]
#[skuld::test]
fn cgroup_terminate_signals_a_member_when_the_leafs_id_cannot_be_read(#[fixture(cgroup)] _group: &Group) {
    use std::os::unix::process::ExitStatusExt as _;
    crate::log_capture::install();
    let (leaf, mut member) = entered_real_leaf();
    let pid = member.id();
    let leaf_name = leaf_name_of(&leaf);
    let _no_id = crate::containment::cgroup::fault::fail_cgroup_id(libc::EPERM);
    crate::containment::cgroup::fault::take_member_terms();
    let mark = crate::log_capture::mark();
    let result = sent(leaf.terminate(crate::signal::Signal::Term));
    let noted = crate::containment::cgroup::fault::take_member_terms();
    let records = crate::log_capture::records_since_on_current_thread(mark, &leaf_name);
    let status = member.wait().expect("reap the member");
    drop(_no_id);
    drop(leaf);
    assert_eq!(status.signal(), Some(libc::SIGTERM), "got {status:?}");
    assert_eq!(noted, [(Some(pid), crate::send_log::Via::Pidfd, libc::SIGTERM)]);
    result.expect("terminate");
    let [(level, text)] = records.as_slice() else {
        panic!("the fallback is the one record naming the leaf: {records:?}");
    };
    assert_eq!(*level, log::Level::Debug, "{text}");
    assert!(text.contains("/proc"), "{text}");
}

/// A leaf whose cgroup id cannot be read and a member that got no `SIGTERM` log nothing above
/// `debug`: the call's error names the leaf and the member. Mutant: "the fallback warns".
#[cfg(target_os = "linux")]
#[skuld::test]
fn cgroup_terminate_logs_nothing_above_debug_when_the_id_cannot_be_read_and_a_member_is_unsignalled(
    #[fixture(cgroup)] _group: &Group,
) {
    crate::log_capture::install();
    let leaf =
        crate::containment::cgroup::try_create_leaf(&crate::identity::spawn_kernel(crate::identity::HostKernel), None)
            .expect("create a real leaf");
    let leaf_name = leaf_name_of(&leaf);
    let _no_id = crate::containment::cgroup::fault::fail_cgroup_id(libc::EPERM);
    let mark = crate::log_capture::mark();
    let result = leaf.terminate_listed("0\n", crate::signal::Signal::Term);
    assert_nothing_above_debug(mark, &leaf_name);
    drop(_no_id);
    drop(leaf);
    let said = match result {
        Err(error @ crate::error::Error::Unassessable { .. }) => crate::error::said(&error),
        other => panic!("expected Unassessable, got {other:?}"),
    };
    assert!(said.contains(&leaf_name) && said.contains("pid 0: "), "{said}");
}

/// The leaf's name, which its log records carry.
#[cfg(target_os = "linux")]
fn leaf_name_of(leaf: &crate::containment::cgroup::CgroupLeaf) -> String {
    leaf.path()
        .file_name()
        .expect("a leaf name")
        .to_string_lossy()
        .into_owned()
}

/// A real leaf with `n` members, each a blocker on its own piped stdin: `member.wait()` closes it.
#[cfg(target_os = "linux")]
fn real_leaf_with_members(n: usize) -> (crate::containment::cgroup::CgroupLeaf, Vec<StdChild>) {
    use std::os::unix::process::CommandExt;

    let leaf =
        crate::containment::cgroup::try_create_leaf(&crate::identity::spawn_kernel(crate::identity::HostKernel), None)
            .expect("create a real leaf");
    let members = (0..n)
        .map(|_| {
            let procs_fd = leaf.procs_fd();
            // std's spawn returns after the `exec`: a member whose placement write failed is no member.
            blocker_with(|cmd| {
                // SAFETY: as `entered_real_leaf_of`'s member spawn: the closure runs between fork and
                // exec, and `leaf` outlives the spawn.
                unsafe {
                    cmd.pre_exec(move || crate::containment::cgroup::test_support::place_in_pre_exec(procs_fd));
                }
            })
        })
        .collect();
    (leaf, members)
}

/// A listed pid `0` is a live member in a pid namespace this process cannot see, which it can
/// neither name nor signal: the members after it are still signalled, and the call is
/// `Unassessable`, naming the leaf and `pid 0`, as for any member that got no `SIGTERM`. Mutants: "a
/// listed `0` is skipped and the call is `Ok`", "a listed `0` is pinned like any pid" (it is then reported as a pin failure, not as a member in another namespace).
#[cfg(target_os = "linux")]
#[skuld::test]
fn cgroup_terminate_reports_a_listed_pid_zero_as_unassessable(#[fixture(cgroup)] _group: &Group) {
    use std::os::unix::process::ExitStatusExt as _;
    crate::log_capture::install();
    let (leaf, mut member) = entered_real_leaf();
    let pid = member.id();
    let leaf_name = leaf
        .path()
        .file_name()
        .expect("a leaf name")
        .to_string_lossy()
        .into_owned();
    crate::containment::cgroup::fault::take_member_terms();
    let mark = crate::log_capture::mark();
    let result = leaf.terminate_listed(
        &format!(
            "0
{pid}
"
        ),
        crate::signal::Signal::Term,
    );
    assert_nothing_above_debug(mark, &leaf_name);
    let status = member.wait().expect("reap the member");
    drop(leaf);
    assert_eq!(
        status.signal(),
        Some(libc::SIGTERM),
        "the member after the 0 is signalled: {status:?}"
    );
    match result {
        // The one member that got no SIGTERM is the call's `source`, with its pid in its own words.
        Err(error @ crate::error::Error::Unassessable { .. }) => {
            let said = crate::error::said(&error);
            assert!(said.contains(&leaf_name), "{said}");
            assert!(said.contains("pid 0: "), "{said}");
            assert!(said.contains("pid namespace"), "{said}");
            assert!(
                !said.contains(&format!("pid {pid}:")),
                "the signalled member is not reported: {said}"
            );
        }
        other => panic!("a listed pid 0 was not signalled: expected Unassessable, got {other:?}"),
    }
}

/// A leaf that lists only pid `0` has nothing signalled, and says so: `Unassessable`, not `Ok`.
/// Mutant: "no pid left to signal is `Ok`, whatever was skipped".
#[cfg(target_os = "linux")]
#[skuld::test]
fn cgroup_terminate_reports_a_leaf_listing_only_pid_zero(#[fixture(cgroup)] _group: &Group) {
    let leaf =
        crate::containment::cgroup::try_create_leaf(&crate::identity::spawn_kernel(crate::identity::HostKernel), None)
            .expect("create a real leaf");
    let result = leaf.terminate_listed("0\n", crate::signal::Signal::Term);
    drop(leaf);
    assert!(
        matches!(result, Err(crate::error::Error::Unassessable { .. })),
        "got {result:?}"
    );
}

/// Listed members that got no `SIGTERM` are each a member of the `Several` below the error, in the
/// order of the listing, each with its own cause; the error's own words count them and carry no
/// member's pid or cause. Unprivileged: no member is real, as the pin is refused by a fault.
///
/// Mutants: the causes are folded into the detail; only one cause is kept when there are several; the
/// members with no cause of their own are dropped; the send, which reached no member, is `NotSent`.
#[cfg(target_os = "linux")]
#[skuld::test]
fn terminate_of_several_members_it_could_not_signal_keeps_every_cause_below_the_error() {
    use crate::containment::cgroup::fault::{fail_terminate, TerminateStep};
    use crate::error::Error;
    let _pin = fail_terminate(TerminateStep::Pin, libc::EMFILE);
    crate::log_capture::install();
    let mark = crate::log_capture::mark();

    let answer = crate::containment::cgroup::CgroupLeaf::placeholder_for_test()
        .terminate_listed_sent("0\nnot-a-pid\n4000001\n4000002\n", crate::signal::Signal::Term);

    assert_nothing_above_debug(mark, "cosca-cgroup-placeholder");
    assert_eq!(answer.outcome(), crate::stop::SendOutcome::NotSent, "{answer:?}");
    let err = answer.into_tree_result().expect_err("no member got a SIGTERM");
    let Error::Unassessable {
        detail,
        source: Some(source),
    } = &err
    else {
        panic!("{err:?}");
    };
    assert!(detail.contains("cosca-cgroup-placeholder"), "{detail}");
    assert!(detail.contains("4 could not be shown to be members"), "{detail}");
    assert!(
        !detail.contains("pid 4000001") && !detail.contains("os error"),
        "{detail}"
    );
    let Error::Several(members) = &**source else {
        panic!("expected Several, got {source:?}");
    };
    let said: Vec<_> = members.iter().map(|m| m.to_string()).collect();
    assert!(said[0].contains("pid 0"), "{said:?}");
    assert!(said[1].contains("not-a-pid"), "{said:?}");
    assert!(
        said[2].contains("pid 4000001") && said[3].contains("pid 4000002"),
        "{said:?}"
    );
    let codes: Vec<_> = members.iter().map(|m| crate::error::first_os_code(&**m)).collect();
    assert_eq!(codes, [None, None, Some(libc::EMFILE), Some(libc::EMFILE)]);
}

/// A member shown to be in the leaf whose exit then cannot be read got no `SIGTERM`, and the error
/// says its exit could not be read, not that it could not be placed. Mutant: "a failed exit read is
/// folded into the placement failure".
#[cfg(target_os = "linux")]
#[skuld::test]
fn cgroup_terminate_reports_a_member_whose_exit_could_not_be_read(#[fixture(cgroup)] _group: &Group) {
    use std::os::unix::process::ExitStatusExt as _;

    use crate::containment::cgroup::fault::{fail_terminate, take_member_terms, TerminateStep};
    crate::log_capture::install();
    let (leaf, mut member) = entered_real_leaf();
    let pid = member.id();
    let leaf_name = leaf_name_of(&leaf);
    take_member_terms();
    let mark = crate::log_capture::mark();
    let guard = fail_terminate(TerminateStep::Exited, libc::EIO);
    let result = sent(leaf.terminate(crate::signal::Signal::Term));
    drop(guard);
    let noted = take_member_terms();
    assert_nothing_above_debug(mark, &leaf_name);
    let status = member.wait().expect("reap the member");
    drop(leaf);
    assert_eq!(status.signal(), None, "the member got no SIGTERM: {status:?}");
    assert_eq!(noted, []);
    let err = result.expect_err("a member got no SIGTERM");
    let crate::error::Error::Unassessable { .. } = &err else {
        panic!("expected Unassessable, got {err:?}");
    };
    let reported = crate::error::said(&err);
    assert!(reported.contains(&leaf_name), "{reported}");
    assert!(
        reported.contains(&format!("pid {pid}: its exit could not be read")),
        "{reported}"
    );
    assert!(!reported.contains("could not be placed"), "{reported}");
    // The failed read is the source, with its code.
    assert_eq!(crate::error::first_os_code(&err), Some(libc::EIO), "{err:?}");
}

/// A member whose place and whose exit both cannot be read got no `SIGTERM`, and the error says
/// both. Mutant: "an unreadable exit after an unreadable place is reported as the place alone".
#[cfg(target_os = "linux")]
#[skuld::test]
fn cgroup_terminate_reports_a_member_whose_place_and_exit_cannot_be_read(#[fixture(cgroup)] _group: &Group) {
    use std::os::unix::process::ExitStatusExt as _;

    use crate::containment::cgroup::fault::{fail_terminate, take_member_terms, TerminateStep};
    let (leaf, mut member) = entered_real_leaf();
    // Neither route can place the member (`/proc` hides it, and no pidfd gives its cgroup), and its
    // exit cannot be read either.
    let kernel = std::sync::Arc::new(crate::identity::FakeKernel::over(&crate::identity::HostKernel));
    let leaf = leaf.asking_for_test(crate::identity::spawn_kernel(std::sync::Arc::clone(&kernel)));
    take_member_terms();
    let guard = (
        kernel.state_pidfd_info(crate::identity::Support::Absent),
        fail_terminate(TerminateStep::Exited, libc::EIO),
    );
    let hidden = kernel.hide_every_pid_cgroup();
    let result = sent(leaf.terminate(crate::signal::Signal::Term));
    drop(hidden);
    drop(guard);
    let noted = take_member_terms();
    let status = member.wait().expect("reap the member");
    drop(leaf);
    assert_eq!(status.signal(), None, "the member got no SIGTERM: {status:?}");
    assert_eq!(noted, []);
    let err = result.expect_err("a member got no SIGTERM");
    let crate::error::Error::Unassessable { .. } = &err else {
        panic!("expected Unassessable, got {err:?}");
    };
    let rendered = crate::error::said(&err);
    assert!(rendered.contains("could not be placed"), "{rendered}");
    assert!(
        rendered.contains("its placement and its exit could not be read"),
        "{rendered}"
    );
    assert!(
        rendered.contains("its exit could not be read") && rendered.contains("(os error 5)"),
        "the failed exit read is in the report too: {rendered}"
    );
    // The code the walk finds is the placement's (the stated row answers `ENOENT`), not the exit read's.
    assert_eq!(crate::error::first_os_code(&err), Some(libc::ENOENT), "{err:?}");
}

/// A placement that fails while the exit cannot be read either fails with the placement's own
/// `io::Error` as the error's source, so its OS code is reachable by walking `source()`; the exit
/// read's failure is in the detail, and the error's own text does not repeat the placement's.
/// Unprivileged: the placement is a compound, `PIDFD_GET_INFO` then `/proc`, and it fails where
/// both do: the ask is refused by a fault with `EIO`, the `/proc` read with `EMFILE`, and the
/// exit read with `EBADF`, so each code names the step it came from.
///
/// Mutants: the two failures are folded into one new `io::Error` with no OS code; the detail repeats
/// the placement's error.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_failed_placement_whose_exit_read_fails_too_keeps_its_os_code_as_the_source() {
    use crate::containment::cgroup::fault::{fail_pidfd_info, fail_terminate, TerminateStep};
    use crate::containment::cgroup::test_support::kill_record;
    use crate::identity::{FakeKernel, HostKernel};

    let subtree = crate::containment::cgroup::Subtree::new(
        Some(7),
        None,
        Some("/leaf".to_owned()),
        crate::containment::cgroup::Swept::default(),
        crate::containment::cgroup::PlacedAtRemoval::default(),
        kill_record(true),
    );
    let pidfd = rustix::process::pidfd_open(rustix::process::getpid(), rustix::process::PidfdFlags::empty())
        .expect("pidfd_open");
    let unreadable_proc = FakeKernel::over(&HostKernel).on_every_pid_read("cgroup", Err(libc::EMFILE));
    let _placement = fail_pidfd_info();
    let _exit = fail_terminate(TerminateStep::Exited, libc::EBADF);

    let result = super::placed_or_exited(
        pidfd.as_fd(),
        subtree.holds(&unreadable_proc, std::process::id(), Some(pidfd.as_fd())),
    );

    let err = match result {
        Err(err) => err,
        Ok(_) => panic!("neither the place nor the exit could be read"),
    };
    assert_eq!(crate::error::first_os_code(&err), Some(libc::EMFILE), "{err:?}");
    let own = err.to_string();
    assert!(own.contains("its placement and its exit could not be read"), "{own}");
    assert!(!own.contains("process containment failed"), "{own}");
    assert!(
        !own.contains("(os error"),
        "both errors are below the error, not in its own text: {own}"
    );
    // Both failures are kept whole, the placement's first.
    let crate::error::Error::Unassessable {
        source: Some(source), ..
    } = &err
    else {
        panic!("{err:?}");
    };
    let crate::error::Error::Several(both) = &**source else {
        panic!("expected Several, got {source:?}");
    };
    let codes: Vec<_> = both.iter().map(|e| crate::error::first_os_code(&**e)).collect();
    assert_eq!(codes, [Some(libc::EMFILE), Some(libc::EBADF)]);
}

/// A placement refused while its member is alive stays the `Unsupported` it was: the member is not
/// taken for exited, and the refusal is not wrapped as an I/O failure.
///
/// Mutant: `placed_or_exited` wraps the placement's error as `Error::Io` when the member lives.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_refused_placement_of_a_live_member_is_returned_as_unsupported() {
    use crate::containment::cgroup::test_support::kill_record;
    use crate::identity::{FakeKernel, HostKernel};

    // No leaf id: the task is placed through `/proc`, which the stated row refuses.
    let subtree = crate::containment::cgroup::Subtree::new(
        None,
        None,
        Some("/leaf".to_owned()),
        crate::containment::cgroup::Swept::default(),
        crate::containment::cgroup::PlacedAtRemoval::default(),
        kill_record(true),
    );
    let pidfd = rustix::process::pidfd_open(rustix::process::getpid(), rustix::process::PidfdFlags::empty())
        .expect("pidfd_open");
    let refusing = FakeKernel::over(&HostKernel).on_every_pid_read("cgroup", Err(libc::ENOSYS));

    let result = super::placed_or_exited(
        pidfd.as_fd(),
        subtree.holds(&refusing, std::process::id(), Some(pidfd.as_fd())),
    );

    let err = match result {
        Err(err) => err,
        Ok(_) => panic!("a refused placement of a live member is no answer"),
    };
    assert!(matches!(err, crate::error::Error::Unsupported { .. }), "{err:?}");
    assert_eq!(crate::error::first_os_code(&err), Some(libc::ENOSYS), "{err:?}");
}

/// A member whose placement fails while it is alive got no `SIGTERM`, and the message names the OS's
/// error once. The placement is a compound, `PIDFD_GET_INFO` then `/proc`, and fails where both do:
/// the ask is refused by a fault, and the leaf's `/proc` read of the member fails with `EMFILE`.
///
/// Mutant: the message renders the error through the report, which prints an `io::Error`'s text twice.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_member_whose_placement_fails_is_named_with_the_os_text_once() {
    use crate::containment::cgroup::fault::fail_pidfd_info;
    use crate::containment::cgroup::test_support::kill_record;
    use crate::identity::{spawn_kernel, FakeKernel, HostKernel};

    let subtree = crate::containment::cgroup::Subtree::new(
        Some(7),
        None,
        Some("/leaf".to_owned()),
        crate::containment::cgroup::Swept::default(),
        crate::containment::cgroup::PlacedAtRemoval::default(),
        kill_record(true),
    );
    let unreadable_proc = FakeKernel::over(&HostKernel).on_every_pid_read("cgroup", Err(libc::EMFILE));
    let _placement = fail_pidfd_info();
    // A live child of this test, blocked on its stdin: the member the row names, reaped below.
    let mut child = blocker();

    let result = crate::containment::cgroup::CgroupLeaf::placeholder_for_test()
        .asking_for_test(spawn_kernel(unreadable_proc))
        .terminate_member(child.id(), &subtree, crate::signal::Signal::Term);

    drop(child.stdin.take());
    let status = child.wait().expect("reap the member");
    assert!(status.success(), "the member was signalled: {status:?}");
    let Err(super::Unsignalled::Unproven(unsent)) = result else {
        panic!("a placement that failed on a live member is unproven");
    };
    // The error is the cause, named once, and not in the member's own words.
    let crate::error::Error::Unassessable {
        detail,
        source: Some(cause),
    } = &unsent
    else {
        panic!("a member that could not be placed is an Unassessable with its cause: {unsent:?}");
    };
    assert_eq!(detail.matches("(os error 24)").count(), 0, "{detail}");
    assert!(detail.contains(&format!("pid {}", child.id())), "{detail}");
    let message = crate::error::said(&**cause);
    assert_eq!(message.matches("(os error 24)").count(), 1, "{message}");
}

/// A listed member that has exited and is not yet reaped is not signalled, and is no failure: it
/// still has the leaf's place, so only its pidfd says it exited. Its answer is `Exited`, since it still
/// holds its pid. Nothing warns. Mutants: "a pinned member shown to be in the leaf is signalled without
/// asking whether it exited", "its answer is `Gone`".
#[cfg(target_os = "linux")]
#[skuld::test]
fn cgroup_terminate_does_not_signal_a_member_that_exited_unreaped(#[fixture(cgroup)] _group: &Group) {
    use crate::containment::cgroup::fault::take_member_terms;
    crate::log_capture::install();
    let (leaf, mut member) = entered_real_leaf();
    let pid = member.id();
    let leaf_name = leaf_name_of(&leaf);
    // SAFETY: `pid` is this test's own unreaped child.
    assert_eq!(
        unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) },
        0,
        "kill the member"
    );
    crate::test_child::wait_until_zombie(pid);
    take_member_terms();
    let mark = crate::log_capture::mark();
    let answer = leaf.terminate_listed_sent(&format!("{pid}\n"), crate::signal::Signal::Term);
    let member_answer = leaf.terminate_member(pid, &leaf.listing_subtree(), crate::signal::Signal::Term);
    let noted = take_member_terms();
    let warns = crate::log_capture::warns_since(mark, &leaf_name);
    member.wait().expect("reap the member");
    drop(leaf);
    assert!(
        matches!(member_answer, Ok(crate::signal::Sent::Exited { .. })),
        "an exited member that is not reaped still holds its pid"
    );
    assert_eq!(
        answer.outcome(),
        crate::stop::SendOutcome::NotSent,
        "a member that exited was sent nothing: {answer:?}"
    );
    answer
        .into_tree_result()
        .expect("a member that exited is not a failure");
    assert_eq!(noted, [], "a member that exited was signalled");
    assert_eq!(warns, Vec::<String>::new());
}

/// A listed pid that is gone before its pin (`pidfd_open` answers `ESRCH`) is not signalled and is
/// no failure. Mutant: "`ESRCH` from the pin is an unpinned member".
#[cfg(target_os = "linux")]
#[skuld::test]
fn cgroup_terminate_counts_a_member_gone_before_its_pin_as_gone(#[fixture(cgroup)] _group: &Group) {
    use crate::containment::cgroup::fault::take_member_terms;
    crate::log_capture::install();
    let (leaf, mut member) = entered_real_leaf();
    let pid = member.id();
    let leaf_name = leaf_name_of(&leaf);
    member.wait().expect("reap the member");
    take_member_terms();
    let mark = crate::log_capture::mark();
    let result = leaf.terminate_listed(&format!("{pid}\n"), crate::signal::Signal::Term);
    let noted = take_member_terms();
    let gone = crate::log_capture::records_since_on_current_thread(mark, &format!("pid {pid} is gone"));
    let warns = crate::log_capture::warns_since(mark, &leaf_name);
    drop(leaf);
    result.expect("a member gone before its pin is not a failure");
    assert_eq!(noted, []);
    assert_eq!(gone.len(), 1, "the pin answered ESRCH: {gone:?}");
    assert_eq!(warns, Vec::<String>::new());
}

/// A member that exits after the pin and before its `SIGTERM` (`pidfd_send_signal` answers
/// `ESRCH`) is gone, no failure, and nothing is noted as sent. Mutant: "`ESRCH` from the send is a
/// failed send".
#[cfg(target_os = "linux")]
#[skuld::test]
fn cgroup_terminate_counts_a_member_gone_at_its_send_as_gone(#[fixture(cgroup)] _group: &Group) {
    use std::os::unix::process::ExitStatusExt as _;

    use crate::containment::cgroup::fault::{fail_terminate, take_member_terms, TerminateStep};
    crate::log_capture::install();
    let (leaf, mut member) = entered_real_leaf();
    let pid = member.id();
    let leaf_name = leaf_name_of(&leaf);
    take_member_terms();
    let mark = crate::log_capture::mark();
    let guard = fail_terminate(TerminateStep::Send, libc::ESRCH);
    let result = sent(leaf.terminate(crate::signal::Signal::Term));
    drop(guard);
    let noted = take_member_terms();
    let exited =
        crate::log_capture::records_since_on_current_thread(mark, &format!("pid {pid} exited before its SIGTERM"));
    let warns = crate::log_capture::warns_since(mark, &leaf_name);
    let status = member.wait().expect("reap the member");
    drop(leaf);
    assert_eq!(status.signal(), None, "the seam refused the send: {status:?}");
    result.expect("a member gone at its send is not a failure");
    assert_eq!(noted, []);
    assert_eq!(exited.len(), 1, "{exited:?}");
    assert_eq!(warns, Vec::<String>::new());
}

/// A member that exits and is reaped between its pin and its placement is gone when the placement
/// is read through `/proc` (`ENOENT`), whatever the kernel: with `PIDFD_GET_INFO` missing, as
/// before 6.13, the place is read there. Mutant: "an `ENOENT` from `/proc` after the pin is an
/// unplaced member".
#[cfg(target_os = "linux")]
#[skuld::test]
fn cgroup_terminate_counts_a_member_reaped_after_its_pin_as_gone_through_proc(#[fixture(cgroup)] _group: &Group) {
    crate::log_capture::install();
    let (leaf, member) = entered_real_leaf();
    let kernel = std::sync::Arc::new(crate::identity::FakeKernel::over(&crate::identity::HostKernel));
    let leaf = leaf.asking_for_test(crate::identity::spawn_kernel(std::sync::Arc::clone(&kernel)));
    #[allow(clippy::zombie_processes, reason = "reaped behind std, by pid, in the pin's seam")]
    let member = member.into_inner();
    let pid = member.id();
    let leaf_name = leaf_name_of(&leaf);
    let _armed = crate::containment::cgroup::fault::set_after_terminate_pin(move || {
        // SAFETY: `pid` is this test's own unreaped child.
        assert_eq!(
            unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) },
            0,
            "kill the member"
        );
        crate::test_child::reaped_elsewhere::reap_behind(pid);
    });
    crate::containment::cgroup::fault::take_member_terms();
    let no_info = kernel.state_pidfd_info(crate::identity::Support::Absent);
    let mark = crate::log_capture::mark();
    let result = sent(leaf.terminate(crate::signal::Signal::Term));
    let warns = crate::log_capture::warns_since(mark, &leaf_name);
    let gone =
        crate::log_capture::records_since_on_current_thread(mark, &format!("pid {pid} exited before it was placed"));
    drop(no_info);
    assert_eq!(crate::containment::cgroup::fault::take_member_terms(), []);
    result.expect("a member reaped after its pin is gone");
    assert_eq!(warns, Vec::<String>::new());
    assert_eq!(
        gone.len(),
        1,
        "the place was read through /proc and found gone: {gone:?}"
    );
    drop(leaf);
}

/// A member that cannot be pinned does not stop the members listed after it: each is still
/// signalled, and the call reports only the one. Mutant: "the first member that got no `SIGTERM`
/// ends the call". The member after it got the signal, so the send went out.
#[cfg(target_os = "linux")]
#[skuld::test]
fn cgroup_terminate_tries_every_member_after_one_fails(#[fixture(cgroup)] _group: &Group) {
    use std::os::unix::process::ExitStatusExt as _;

    use crate::containment::cgroup::fault::{fail_terminate_once, take_member_terms, TerminateStep};
    let (leaf, mut members) = real_leaf_with_members(2);
    let pids: Vec<u32> = members.iter().map(|m| m.id()).collect();
    take_member_terms();
    let guard = fail_terminate_once(TerminateStep::Pin, libc::EMFILE);
    let answer = leaf.terminate_listed_sent(&format!("{}\n{}\n", pids[0], pids[1]), crate::signal::Signal::Term);
    drop(guard);
    assert_eq!(
        answer.outcome(),
        crate::stop::SendOutcome::Sent,
        "one member was signalled: {answer:?}"
    );
    let result = answer.into_tree_result();
    let noted = take_member_terms();
    let statuses: Vec<_> = members
        .drain(..)
        .map(|mut member| member.wait().expect("reap the member"))
        .collect();
    drop(leaf);
    assert_eq!(statuses[0].signal(), None, "the unpinned member got no SIGTERM");
    assert_eq!(
        statuses[1].signal(),
        Some(libc::SIGTERM),
        "the member after the failed one is signalled: {:?}",
        statuses[1]
    );
    assert_eq!(noted, [(Some(pids[1]), crate::send_log::Via::Pidfd, libc::SIGTERM)]);
    let said = match result {
        Err(error @ crate::error::Error::Unassessable { .. }) => crate::error::said(&error),
        other => panic!("expected Unassessable, got {other:?}"),
    };
    assert!(said.contains(&format!("pid {}:", pids[0])), "{said}");
    assert!(!said.contains(&format!("pid {}:", pids[1])), "{said}");
}

/// Several members that got no `SIGTERM`, of both kinds, make one error, naming the leaf and each pid,
/// and nothing above `debug` is logged; a failed send is what makes it `Containment`. Each member is an
/// error of its own below the call, with its OS cause, the failed sends first, and none of them is in the
/// call's detail. Mutants: "a mix of failed and unproven members is `Unassessable`", "one `warn` per
/// member", "only the first member of a kind is named", "a member's cause is dropped".
#[cfg(target_os = "linux")]
#[skuld::test]
fn cgroup_terminate_reports_every_member_that_got_no_sigterm_in_one_error(#[fixture(cgroup)] _group: &Group) {
    use crate::containment::cgroup::fault::{fail_terminate, take_member_terms, TerminateStep};
    crate::log_capture::install();
    let (leaf, mut members) = real_leaf_with_members(2);
    let pids: Vec<u32> = members.iter().map(|m| m.id()).collect();
    let leaf_name = leaf_name_of(&leaf);
    take_member_terms();
    let mark = crate::log_capture::mark();
    let guard = fail_terminate(TerminateStep::Send, libc::EIO);
    // Pid 0 is unproven, and both real members' sends fail: the signal reached nobody.
    let answer = leaf.terminate_listed_sent(&format!("0\n{}\n{}\n", pids[0], pids[1]), crate::signal::Signal::Term);
    drop(guard);
    assert_eq!(
        answer.outcome(),
        crate::stop::SendOutcome::NotSent,
        "no member was signalled: {answer:?}"
    );
    let result = answer.into_tree_result();
    let noted = take_member_terms();
    assert_nothing_above_debug(mark, &leaf_name);
    for mut member in members.drain(..) {
        member.wait().expect("reap the member");
    }
    drop(leaf);
    assert_eq!(noted, []);
    let (detail, source) = match result {
        Err(crate::error::Error::Containment { detail, source }) => (detail, source),
        other => panic!("a failed send makes the call Containment, got {other:?}"),
    };
    // Three members: the two failed sends first, then the unproven pid 0, each below the call.
    assert!(detail.contains(&leaf_name), "{detail}");
    assert!(
        !detail.contains("pid 0:") && !detail.contains("os error"),
        "no member's words are in the detail: {detail}"
    );
    assert!(detail.contains("failed for 2"), "{detail}");
    let Some(source) = source else {
        panic!("the members are the call's source");
    };
    let crate::error::Error::Several(members) = &*source else {
        panic!("expected Several, got {source:?}");
    };
    let said: Vec<_> = members.iter().map(|m| m.to_string()).collect();
    assert_eq!(said.len(), 3, "{said:?}");
    for (member, pid) in said
        .iter()
        .zip([pids[0].to_string(), pids[1].to_string(), "0".to_owned()])
    {
        assert!(member.contains(&format!("pid {pid}:")), "{pid}: {said:?}");
    }
    let codes: Vec<_> = members.iter().map(|m| crate::error::first_os_code(&**m)).collect();
    assert_eq!(codes, [Some(libc::EIO), Some(libc::EIO), None]);
}

/// A `cgroup.procs` line that is no pid is a member the call could not show or signal, not a line
/// to drop: `Unassessable`, naming the leaf and the line. Mutant: "a line that does not parse
/// is skipped".
#[cfg(target_os = "linux")]
#[skuld::test]
fn cgroup_terminate_reports_a_listed_line_that_is_no_pid(#[fixture(cgroup)] _group: &Group) {
    crate::log_capture::install();
    let leaf =
        crate::containment::cgroup::try_create_leaf(&crate::identity::spawn_kernel(crate::identity::HostKernel), None)
            .expect("create a real leaf");
    let leaf_name = leaf_name_of(&leaf);
    let mark = crate::log_capture::mark();
    let result = leaf.terminate_listed("abc\n", crate::signal::Signal::Term);
    assert_nothing_above_debug(mark, &leaf_name);
    drop(leaf);
    let said = match result {
        Err(error @ crate::error::Error::Unassessable { .. }) => crate::error::said(&error),
        other => panic!("expected Unassessable, got {other:?}"),
    };
    assert!(said.contains(&leaf_name) && said.contains("\"abc\""), "{said}");
}
