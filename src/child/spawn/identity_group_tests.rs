//! Linux: a spawn that fails because its root was reaped by another party before its identity was
//! read, for a root that left a member in the process group that is its containment: a session, or
//! the group a cgroup leaf that did not take the root falls back to. On 6.9+ the cleanup kills the
//! group through the root's pidfd while it has a member, whoever reaped the root; below 6.9 it sends the
//! group nothing, and the spawn's error says that its members may be left running.

use crate::child::spawn::failure::expect_may_have_started_with;
use crate::child::spawn::fault;
use crate::error::{ChildFate, Error};
use crate::send_log::{assert_group_signalled_first_through_the_pidfd, Capture, GroupStep};
use crate::test_child::member::{await_started, Member, RELEASE_FD};
use crate::test_child::reaped_elsewhere::reap_behind;
use crate::test_child::Console;
use crate::test_groups::{cgroup, pidfd_group_signal, Group};

/// A session root `sh` that leaves a member in its group, says `started` and exits, as
/// `sh -c 'sleep 300 & exit'` does. Its member is [`ROOT_WITH_A_MEMBER`]'s.
pub(crate) const ROOT_LEAVING_A_MEMBER: [&str; 3] = [
    "sh",
    "-c",
    "exec 3<&0; (cat <&3 3<&- >/dev/null && echo survived >&2) & echo started",
];

/// Arms the spawn's `BeforeIdentity` hook: it waits for the member, then reaps the root elsewhere,
/// so the identity read finds it `Gone`. Dropping the guard disarms it.
pub(crate) fn arm_reaped_elsewhere(started: crate::PipeReader) -> Armed {
    let pid = std::rc::Rc::new(std::cell::Cell::new(0));
    let hook = fault::set_at(fault::SpawnPoint::BeforeIdentity, {
        let pid = std::rc::Rc::clone(&pid);
        move || {
            pid.set(fault::spawn_pid());
            await_started(started);
            reap_behind(fault::spawn_pid());
        }
    });
    Armed { _hook: hook, pid }
}

/// [`Failure::arm`]'s guard.
pub(crate) struct Armed {
    _hook: crate::oneshot_hook::Armed,
    pid: std::rc::Rc<std::cell::Cell<u32>>,
}

impl Armed {
    /// The pid of the root the spawn forked; set once the hook has run.
    pub(crate) fn pid(&self) -> u32 {
        let pid = self.pid.get();
        assert_ne!(pid, 0, "the spawn's hook has run");
        pid
    }
}

/// What the `detail` of a failed spawn's error says when nothing killed the process group of its root `pid`.
pub(crate) fn left_running_note(pid: u32) -> String {
    format!("members of the process group of pid {pid} may be left running: nothing killed the group")
}

/// What a failed spawn did, as the tests below read it.
pub(crate) struct Failed {
    pub(crate) fate: ChildFate,
    pub(crate) steps: Vec<GroupStep>,
    pub(crate) member: Member,
    /// The pid of the root the spawn forked.
    pub(crate) pid: u32,
    /// The `detail` of the spawn's error.
    pub(crate) detail: Option<String>,
    /// What the spawn warned of.
    pub(crate) warns: Vec<String>,
    /// The `cleanup` of the spawn's error: what failed in its teardown.
    pub(crate) cleanup: Option<crate::error::Failures>,
}

impl Failed {
    #[track_caller]
    fn assert_says_members_may_be_left_running(&self) {
        let detail = self.detail.as_deref().unwrap_or_default();
        assert!(detail.contains(&left_running_note(self.pid)), "{detail:?}");
    }
}

/// The root's containment, whose process group the root leads.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Container {
    Session,
    /// A cgroup leaf whose placement write is made to fail, so the process group set before the
    /// spawn is the containment. Asks for `BestEffort`: `Strongest` fails that spawn.
    LeafNotTaken,
    /// `BestEffort` with no cgroup leaf made (what a host without a delegated cgroup gives), so the
    /// process group set before the spawn is the containment.
    Leafless,
    /// A `Strongest` root in its cgroup leaf, whose placement report the spawn could not read: the leaf is
    /// the containment.
    LeafUnread,
}

impl Container {
    /// The mode to contain the root with, and a guard that ends the forced leaf or placement failure.
    pub(crate) fn arm(self) -> (crate::ContainMode, PlacementForced) {
        match self {
            Container::Session => (crate::ContainMode::Session, PlacementForced),
            Container::LeafNotTaken => {
                crate::containment::cgroup::fault::set_force_placement_write_result(
                    crate::containment::cgroup::fault::ForcedWrite::Returns0,
                );
                (crate::ContainMode::BestEffort, PlacementForced)
            }
            Container::Leafless => {
                crate::containment::cgroup::fault::set_force_leaf_open_failure(libc::EMFILE);
                (crate::ContainMode::BestEffort, PlacementForced)
            }
            Container::LeafUnread => {
                crate::containment::cgroup::fault::set_force_unread_report(libc::EISDIR);
                (crate::ContainMode::Strongest, PlacementForced)
            }
        }
    }
}

/// Clears this thread's forced placement result, which only the forked child takes, and a forced
/// leaf failure or unread report the spawn did not reach.
pub(crate) struct PlacementForced;

impl Drop for PlacementForced {
    fn drop(&mut self) {
        crate::containment::cgroup::fault::take_force_placement_write_result();
        crate::containment::cgroup::fault::take_force_leaf_open_failure();
        crate::containment::cgroup::fault::take_force_unread_report();
    }
}

/// Spawns the root in `container` by `spawn`, which is reaped elsewhere before the identity read: the
/// spawn's fate, the group steps it recorded and the root's member.
fn failed_spawn(container: Container, spawn: fn(&mut crate::Command) -> Result<crate::Child, Error>) -> Failed {
    crate::log_capture::install();
    let (stdio, started, member) = Member::pipes();
    // Released between the cleanup's kill and wait: a missed kill fails `assert_killed`, not the wait.
    let release = member.release_root_when_a_teardown_waits();
    let armed = arm_reaped_elsewhere(started);
    let (mode, placement) = container.arm();
    let capture = Capture::start();
    let mark = crate::log_capture::mark();
    let spawned = {
        let mut cmd = crate::test_child::command(Console::Hidden);
        cmd.args(ROOT_LEAVING_A_MEMBER);
        cmd.contain_with(mode);
        cmd.stdin(stdio.stdin).expect("set stdin");
        cmd.stdout(stdio.stdout).expect("set stdout");
        cmd.stderr(stdio.stderr).expect("set stderr");
        cmd.fd(RELEASE_FD, stdio.release).expect("set the release fd");
        spawn(&mut cmd)
    };
    let steps = capture.group_steps();
    let pid = armed.pid();
    drop((armed, placement, release));
    let error = match spawned {
        Ok(child) => panic!("the spawn must fail at its identity read: {:?}", child.id()),
        Err(e) => e,
    };
    let warns = crate::log_capture::warns_since(mark, "");
    let cleanup = error.failures().cloned();
    let Error::MayHaveStarted { detail, .. } = &error else {
        panic!("expected MayHaveStarted, got {error:?}");
    };
    let detail = detail.clone();
    let (_err, fate) = expect_may_have_started_with(error);
    Failed {
        fate,
        steps,
        member,
        pid,
        detail,
        warns,
        cleanup,
    }
}

/// 6.9+: the cleanup kills the root's group through its pidfd. Mutant: "the error says members
/// may be left running although the cleanup killed the group".
fn kills_the_group(container: Container) {
    let failed = failed_spawn(container, crate::Command::spawn);
    assert_group_signalled_first_through_the_pidfd(&failed.steps, libc::SIGKILL);
    failed.member.assert_killed();
    assert!(
        !failed
            .detail
            .as_deref()
            .is_some_and(|detail| detail.contains("left running")),
        "the group was killed, so nothing is left running: {:?}",
        failed.detail
    );
    assert_eq!(failed.warns, Vec::<String>::new());
    assert_eq!(failed.fate, ChildFate::Gone, "the root was reaped before any kill");
    assert!(failed.cleanup.is_none(), "nothing failed: {:?}", failed.cleanup);
}

/// Below 6.9 (a kernel without `PIDFD_SIGNAL_PROCESS_GROUP`) nothing is sent to the group, through
/// the pidfd or by its number, and its member lives on, which the spawn's error says in its `detail`,
/// naming the root; why is in its `cleanup`. Nothing is warned of. Mutants: "a kernel without the flag is
/// sent the kill through the pidfd anyway"; "it falls back to the group's number"; "the error does not say
/// that members may be left running"; "the unkilled group is warned of too".
fn below_6_9_sends_nothing_to_the_group(container: Container) {
    let refused = crate::containment::unix::fault::refuse_group_sends();
    let groups = crate::containment::unix::fault::record_kill_group();
    let failed = failed_spawn(container, crate::test_child::spawn_without_group_signal);
    drop(refused);
    assert_eq!(groups.killed(), Vec::<i32>::new(), "no kill of the group by its number");
    assert_eq!(failed.steps, [], "nothing was sent to the group");
    failed.assert_says_members_may_be_left_running();
    failed.member.assert_survived();
    assert_eq!(failed.warns, Vec::<String>::new(), "the error says it");
    // The group nothing killed is a failure of the teardown: the error's `cleanup` holds it.
    let cleanup = failed.cleanup.expect("the unkilled group is the teardown's failure");
    assert_eq!(cleanup.iter().len(), 1, "{cleanup:?}");
    let said = crate::error::said(&**cleanup.first());
    assert!(
        said.contains("killing the process group of pid") && said.contains("PIDFD_SIGNAL_PROCESS_GROUP"),
        "{cleanup:?}"
    );
}

#[skuld::test]
fn a_spawn_whose_root_was_reaped_before_its_identity_read_kills_the_group_left_behind(
    #[fixture(pidfd_group_signal)] _group: &Group,
) {
    kills_the_group(Container::Session);
}

#[skuld::test]
fn a_spawn_whose_root_was_reaped_before_its_identity_read_below_6_9_sends_nothing_to_the_group() {
    below_6_9_sends_nothing_to_the_group(Container::Session);
}

/// A cleanup kill of the group through the root's pidfd that is refused (`EACCES`, as a seccomp
/// profile or an LSM would) is that kill's answer: its member lives on, which the spawn's error says, and the
/// teardown's failure carries the refusing errno.
///
/// Mutants: the refusal reads as a kernel without the flag (the failure carries no errno); the error does not
/// say that members may be left running.
#[skuld::test]
fn a_spawn_whose_root_was_reaped_before_its_identity_read_whose_group_kill_is_refused_fails_with_the_errno() {
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                crate::test_seccomp::deny_group_signal_on_this_thread(Some(libc::SIGKILL), libc::EACCES);
                let failed = failed_spawn(Container::Session, crate::Command::spawn);
                assert_eq!(
                    failed.steps,
                    [GroupStep::Group(crate::send_log::Route::Pidfd, libc::SIGKILL)],
                    "the group's kill was sent, and refused"
                );
                failed.assert_says_members_may_be_left_running();
                failed.member.assert_survived();
                assert_eq!(failed.warns, Vec::<String>::new(), "the error says it");
                let cleanup = failed.cleanup.expect("the unkilled group is the teardown's failure");
                assert_eq!(cleanup.iter().len(), 1, "{cleanup:?}");
                assert_eq!(
                    crate::error::first_os_code(&**cleanup.first()),
                    Some(libc::EACCES),
                    "{cleanup:?}"
                );
            })
            .join()
            .expect("the filtered thread");
    });
}

#[skuld::test]
fn cgroup_a_spawn_whose_leaf_did_not_take_its_root_reaped_before_its_identity_read_kills_the_group_left_behind(
    #[fixture(cgroup)] _cgroup: &Group,
    #[fixture(pidfd_group_signal)] _group: &Group,
) {
    kills_the_group(Container::LeafNotTaken);
}

#[skuld::test]
fn cgroup_a_spawn_whose_leaf_did_not_take_its_root_reaped_before_its_identity_read_below_6_9_sends_nothing_to_the_group(
    #[fixture(cgroup)] _cgroup: &Group,
) {
    below_6_9_sends_nothing_to_the_group(Container::LeafNotTaken);
}

/// A `Strongest` root of unread placement that was reaped before its identity read has its leaf's kill alone. When
/// the kernel refuses that kill, the member the root left lives on, and the spawn's error says so in its `cleanup`.
/// Only the first write is refused, so a second one would kill the member.
///
/// Mutants: the refusal is only the leaf's warn; the group is killed beside the leaf; `cgroup.kill` is written again.
#[skuld::test]
fn cgroup_a_spawn_of_unread_placement_whose_root_was_reaped_and_whose_leafs_kill_is_refused_says_so(
    #[fixture(cgroup)] _cgroup: &Group,
) {
    crate::log_capture::install();
    let mark = crate::log_capture::mark();
    let refused = crate::containment::cgroup::fault::fail_next_kill_write();
    let failed = failed_spawn(Container::LeafUnread, crate::Command::spawn);
    drop(refused);

    assert_eq!(failed.steps, [], "the root's process group is sent nothing");
    failed.member.assert_survived();
    let cleanup = failed
        .cleanup
        .expect("the refused `cgroup.kill` is the teardown's failure");
    assert_eq!(cleanup.iter().len(), 1, "{cleanup:?}");
    assert_eq!(
        crate::error::first_os_code(&**cleanup.first()),
        Some(libc::EIO),
        "{cleanup:?}"
    );
    // The subject leaves it: a refused kill's leaf is left behind.
    let left = crate::log_capture::warns_since(mark, "the kill through it failed");
    assert_eq!(left.len(), 1, "{left:?}");
    let leaf = left[0]
        .strip_prefix("cgroup leaf ")
        .and_then(|rest| rest.split_once(" was not removed"))
        .map(|(leaf, _)| std::path::PathBuf::from(leaf))
        .unwrap_or_else(|| panic!("the warn names the leaf: {left:?}"));
    crate::test_groups::cgroup_leaf::drain_and_remove_leaf(&leaf);
}
