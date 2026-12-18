//! What a Unix wait does on a runtime built without a driver it needs
//! (`require_drivers`): it panics as tokio does, at its first poll, whether
//! or not the exit it waits for is already reported. Each test states both cases for certain: over a
//! fake, by what its looks answer; over a real process, by holding the process on its stdin or by
//! waiting for its exit first.

use std::future::Future;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::task::Poll;
use std::time::Duration;

use crate::os_process::child::ExitRecord;
use crate::os_process::fake::{Answer, FakeProcess, ReapAnswer};
use crate::test_child::over_fake::{child_over, root_looking, tokio_child_reaching};
#[cfg(target_os = "linux")]
use crate::test_groups::{cgroup, Group};
use crate::tokio::drive::drive_tests::poll_once;
use crate::tokio::drive::{exited_held, exited_until};

/// A runtime that lacks a driver, and the words of tokio's panic for the one it misses first.
pub(crate) struct Lacking {
    pub(crate) io: bool,
    time: bool,
    panic: &'static str,
}

const NO_IO: &str = "IO is disabled";
const NO_TIME: &str = "timers are disabled";

pub(crate) const LACKING: [Lacking; 3] = [
    Lacking {
        io: false,
        time: false,
        panic: NO_IO,
    },
    Lacking {
        io: false,
        time: true,
        panic: NO_IO,
    },
    Lacking {
        io: true,
        time: false,
        panic: NO_TIME,
    },
];

impl Lacking {
    /// Panics unless the first poll of `call` on this runtime is tokio's panic for the missing driver.
    #[track_caller]
    pub(crate) fn assert_refuses<F: Future>(&self, case: &str, call: F)
    where
        F::Output: std::fmt::Debug,
    {
        let mut builder = ::tokio::runtime::Builder::new_current_thread();
        if self.io {
            builder.enable_io();
        }
        if self.time {
            builder.enable_time();
        }
        let runtime = builder.build().expect("build the runtime");
        let _entered = runtime.enter();
        let case = format!("{case}, io: {}, time: {}", self.io, self.time);
        let panic = match catch_unwind(AssertUnwindSafe(|| poll_once(call))) {
            Ok(polled) => panic!("{case}: the first poll gave {polled:?}, not a panic"),
            Err(panic) => panic,
        };
        let said = panic
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| panic.downcast_ref::<&str>().copied())
            .unwrap_or("a panic with no text");
        assert!(said.contains(self.panic), "{case}: {said}");
    }
}

/// A deadline no test reaches.
const FAR: Duration = Duration::from_secs(3600);

/// A root whose exit is `reported`, or which runs for as long as the test lasts.
fn root(reported: bool) -> FakeProcess {
    if reported {
        FakeProcess::new([Answer::Exited]).reaps([ReapAnswer::Exited(ExitRecord::Status(Default::default()))])
    } else {
        FakeProcess::new([Answer::Running])
            .reaps([ReapAnswer::Running])
            .held_until_woken()
    }
}

/// The waits for one process, and for what a kill of a tree reached: one that reached nobody is refused
/// like one that has to wait.
///
/// Mutants: `exited_until`, `OwnedChild::wait_async` or `KillWait::wait_async` does not ask for the
/// drivers (its reported row answers); `require_drivers` asks for one driver only.
#[skuld::test]
fn a_wait_for_a_process_is_refused_whether_or_not_its_exit_is_reported() {
    for lacking in &LACKING {
        for reported in [true, false] {
            let case = |call: &str| format!("{call}, reported: {reported}");
            lacking.assert_refuses(&case("exited_held"), exited_held(&root(reported), None));
            lacking.assert_refuses(&case("exited_held, bounded"), exited_held(&root(reported), Some(FAR)));
            let passed = Some(super::tokio_now());
            lacking.assert_refuses(&case("exited_until, passed"), exited_until(&root(reported), passed));

            let mut child = crate::tokio::Child {
                inner: child_over(&root(reported)),
            };
            lacking.assert_refuses(&case("Child::wait"), child.wait());

            let killed = root_looking([if reported { Answer::Exited } else { Answer::Running }]).held_until_woken();
            let child = tokio_child_reaching(&killed, &[]);
            lacking.assert_refuses(&case("Child::kill_tree"), child.kill_tree());
        }
        let nobody = crate::containment::KillWait::none(&crate::identity::HostKernel);
        lacking.assert_refuses("KillWait::wait_async, nobody", nobody.wait_async(None));
    }
}

/// A root whose exit the handle has already recorded is refused too: whether an earlier `try_wait` saw
/// the exit is a matter of timing.
///
/// Mutant: `OwnedChild::wait_async` answers from its record before it asks for the drivers.
#[skuld::test]
fn a_wait_for_a_recorded_exit_is_refused() {
    for lacking in &LACKING {
        let mut child = crate::tokio::Child {
            inner: child_over(&root(true)),
        };
        child.inner.wait().expect("the exit is recorded");
        lacking.assert_refuses("Child::wait, recorded", child.wait());
    }
}

/// A zero timeout is one look, which never waits: it answers on a runtime with no driver.
///
/// Mutants: `exited_held` asks for the drivers at a zero timeout; `root_exited_within` gives a zero grace
/// under a deadline to the wait for an instant, which asks for them.
#[skuld::test]
fn a_zero_timeout_needs_no_driver() {
    let runtime = ::tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a runtime with no driver");
    let _entered = runtime.enter();
    for reported in [true, false] {
        let Poll::Ready(answer) = poll_once(exited_held(&root(reported), Some(Duration::ZERO))) else {
            panic!("a zero timeout must not wait");
        };
        assert_eq!(answer.expect("a look"), reported);

        let child = child_over(&root(reported));
        let driver = crate::tokio::stop::AsyncDriver(&child);
        let deadline = crate::stop::Deadline::tokio(FAR);
        let Poll::Ready(answer) = poll_once(crate::stop::root_exited_within(&driver, deadline, Duration::ZERO)) else {
            panic!("a zero grace must not wait");
        };
        assert_eq!(answer.expect("a look").0, reported);
    }
}

/// `wait_tree` and `wait_tree_timeout` over a tree that has not drained, and over one that has, whose
/// root's exit report has or has not followed yet: no user space can hold the kernel between the two, so
/// the leaf is a directory and the root a fake.
///
/// Mutant: `Tree::wait_drained_async` does not ask for the drivers (the rows not drained wait or answer).
#[cfg(target_os = "linux")]
#[skuld::test]
fn wait_tree_over_a_leaf_is_refused_whether_or_not_the_roots_exit_is_reported() {
    use crate::containment::cgroup::{test_support::FakeLeaf, CgroupLeaf};
    use crate::containment::{Mechanism, Tree};

    /// Empties the leaf, whose teardown waits for its drain.
    struct Emptied<'a>(&'a FakeLeaf);
    impl Drop for Emptied<'_> {
        fn drop(&mut self) {
            FakeLeaf::set_populated(&self.0.events, false);
        }
    }

    for lacking in &LACKING {
        for (drained, reported) in [(false, false), (true, false), (true, true)] {
            for timeout in [None, Some(FAR), Some(Duration::ZERO)] {
                let leaf = FakeLeaf::new("cosca-wait-tree-drivers", !drained);
                let mut inner = child_over(&root(reported));
                inner.tree = Tree::contained(Mechanism::Cgroup(CgroupLeaf::for_test_at(leaf.leaf.clone())));
                // The drain then reads nothing of the root's place, which a fake has none of.
                inner.tree.drained(true);
                let child = crate::tokio::Child { inner };
                // Dropped before the child, also when the assertion fails.
                let _emptied = Emptied(&leaf);
                let case = format!("{timeout:?}, drained: {drained}, reported: {reported}");
                match timeout {
                    None => lacking.assert_refuses(&case, child.wait_tree()),
                    Some(timeout) => lacking.assert_refuses(&case, child.wait_tree_timeout(timeout)),
                }
            }
        }
    }
}

/// The same over a real tree: one that runs, and one that has drained with its root's exit reported.
fn wait_tree_over_a_real_tree_is_refused() {
    for lacking in &LACKING {
        let (inner, stdin) = crate::test_child::held_contained_blocker(crate::Stdio::null());
        assert_eq!(inner.containment(), crate::test_child::drainable_gives());
        let child = crate::tokio::Child { inner };
        lacking.assert_refuses("wait_tree, running", child.wait_tree());
        lacking.assert_refuses("wait_tree_timeout, running", child.wait_tree_timeout(FAR));

        drop(stdin);
        child
            .inner
            .wait_tree()
            .expect("the tree drains and the root's exit is reported");
        lacking.assert_refuses("wait_tree, drained", child.wait_tree());
        lacking.assert_refuses("wait_tree_timeout, drained", child.wait_tree_timeout(FAR));
        child.inner.wait().expect("reap the root");
    }
}

/// Mutant: as for the fake tree.
#[cfg(target_os = "linux")]
#[skuld::test]
fn cgroup_wait_tree_over_a_real_tree_is_refused_whether_or_not_it_has_drained(#[fixture(cgroup)] _group: &Group) {
    wait_tree_over_a_real_tree_is_refused();
}

/// Mutant: as for the fake tree.
#[cfg(target_os = "macos")]
#[skuld::test]
fn marker_wait_tree_over_a_real_tree_is_refused_whether_or_not_it_has_drained() {
    wait_tree_over_a_real_tree_is_refused();
}

/// The waits for a real process, before and after its exit is reported.
///
/// Mutant: as for the fakes.
#[skuld::test]
fn a_wait_for_a_real_child_is_refused_whether_or_not_its_exit_is_reported() {
    for lacking in &LACKING {
        let (inner, stdin) = crate::test_child::held_uncontained_blocker(false);
        let id = inner.id().expect(crate::test_child::IDENTITY_READ);
        let process = crate::tokio::Process::from(crate::test_child::open_live(id));
        let mut child = crate::tokio::Child { inner };
        lacking.assert_refuses("Child::wait, running", child.wait());
        lacking.assert_refuses("Process::wait, running", process.wait());

        drop(stdin);
        crate::test_child::wait_until_zombie(child.pid());
        lacking.assert_refuses("Process::wait, exited", process.wait());
        lacking.assert_refuses("Process::wait_timeout, exited", process.wait_timeout(FAR));
        lacking.assert_refuses("Child::wait, exited", child.wait());
        child.inner.wait().expect("reap the child");
    }
}

/// `wait_tree` on a mechanism with no drain edge waits for nothing: it keeps its answer.
///
/// Mutant: the drivers are asked for before the drain edge.
#[skuld::test]
fn wait_tree_with_no_drain_edge_needs_no_driver() {
    let runtime = ::tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a runtime with no driver");
    let _entered = runtime.enter();
    let child = crate::tokio::Child {
        inner: child_over(&root(false)),
    };
    for answer in [poll_once(child.wait_tree()), poll_once(child.wait_tree_timeout(FAR))] {
        assert!(
            matches!(answer, Poll::Ready(Err(crate::error::Error::Unsupported { .. }))),
            "{answer:?}"
        );
    }
}
