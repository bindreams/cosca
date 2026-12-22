//! A sweep's `SIGKILL`s, counted for each process: one that the sweep's kills reached is sent nothing
//! more, whichever channel finds it, and one they did not reach is still sent its own.
//!
//! Each test holds `crate::spawn_lock()` while a marker's write end is open (see `fdmarker_tests`). Every
//! process here is a child of the test, so one that was killed stays a zombie until the test reaps it: a
//! second kill of it is always made, and the send log shows it. `refuse_group_sends` keeps the group's own
//! send from ending a member before the group's listing, so the resend to it is always made too.

use std::os::unix::process::CommandExt as _;

use super::fdmarker_tests::{held_child, inert_root, install_on, reading_through};
use super::{Marker, PreparedMarker, Scope, SweepState};
use crate::child::spawn::identity_macos_tests::end_unsignalled_and_reap;
use crate::containment::dispatch::{TreeKillOutcome, Unkilled};
use crate::containment::unix::fault::refuse_group_sends;
use crate::containment::unix::KillReach;
use crate::containment::RootReach;
use crate::error::Error;
use crate::identity::{FakeKernel, HostKernel, Key, ProcessId};
use crate::send_log::{Capture, Entry, Via};
use crate::signal::{Sent, Sig};
use crate::test_child::{assert_killed, await_member_ready, member_command};
use crate::test_support::stated_root::StatedRoot;

/// Where a sweep finds the member of a [`Tree`].
#[derive(Debug, Clone, Copy)]
struct Found {
    /// In the root's process group, else in a group of its own.
    in_the_group: bool,
    /// By the walk: the marker's kernel states the root as its parent.
    by_the_walk: bool,
    /// By the marker, which it holds.
    by_the_marker: bool,
}

/// A root that leads its own process group and holds the marker, and one more process.
struct Tree {
    prepared: PreparedMarker,
    root: std::process::Child,
    member: std::process::Child,
}

impl Tree {
    /// The caller holds `crate::spawn_lock()`.
    fn spawn(found: Found) -> Tree {
        let mut marked = member_command(0);
        let prepared = install_on(&mut marked, &[]).expect("install the marker");
        let root = spawn_ready(&mut marked);
        let group = if found.in_the_group { root.id() as i32 } else { 0 };
        let member = if found.by_the_marker {
            spawn_ready(marked.process_group(group))
        } else {
            spawn_ready(&mut member_command(group))
        };
        drop(marked);
        let mut kernel = FakeKernel::over(&HostKernel);
        if found.by_the_walk {
            let child_of_root = crate::identity::short_info_held_by(member.id(), root.id(), 0);
            kernel = kernel.on_every_short_bsd(member.id(), move || Ok(child_of_root));
        }
        Tree {
            prepared: reading_through(prepared, kernel),
            root,
            member,
        }
    }
}

/// The caller holds `crate::spawn_lock()`.
fn spawn_ready(cmd: &mut std::process::Command) -> std::process::Child {
    #[allow(
        clippy::disallowed_methods,
        reason = "the caller holds spawn_lock for its whole body"
    )]
    let mut child = cmd.spawn().expect("spawn");
    await_member_ready(&mut child);
    child
}

fn id_of(child: &std::process::Child) -> ProcessId {
    ProcessId::of(child.id()).found().expect("the live child resolves")
}

/// A `SIGKILL` to `child` by its identity, as the send log has it.
fn kill_of(child: &std::process::Child) -> Entry {
    (child.id(), Sig::Kill, Via::Identity)
}

/// What one `SIGKILL` pass did.
struct Pass {
    found: usize,
    incomplete: bool,
    /// The sends by identity, in order.
    sent: Vec<Entry>,
}

/// One pass of `scope` over `marker`, adding to `reached`. The kernel refuses the group's own send.
fn pass(marker: &Marker, reached: &mut KillReach, first: bool, scope: Scope<'_>) -> Pass {
    let mut state = SweepState::new(reached);
    let refusing = refuse_group_sends();
    let sends = Capture::start();
    let found = marker.sweep_pass(Sig::Kill, &mut state, first, scope);
    let sent = sends.entries();
    drop(refusing);
    assert!(state.group_result.is_ok(), "{:?}", state.group_result);
    Pass {
        found,
        incomplete: state.incomplete,
        sent,
    }
}

/// A member and a root that the group's kill reached are sent nothing more, whether the walk, the marker or
/// both find the member. The pass still counts both, and the wait after the kill still has both, once.
///
/// Mutants: the walk's kill, or the holders', goes to a process the group's kill reached; a process that is
/// sent nothing more is not counted, or is left out of the reach.
#[skuld::test]
fn a_member_and_a_root_the_groups_kill_reached_are_sent_nothing_more() {
    for (by_the_walk, by_the_marker) in [(true, false), (false, true), (true, true)] {
        let row = Found {
            in_the_group: true,
            by_the_walk,
            by_the_marker,
        };
        let _serialize = crate::spawn_lock();
        let mut tree = Tree::spawn(row);
        let member = id_of(&tree.member);
        let marker = Marker::new(tree.prepared, id_of(&tree.root), Some(tree.root.id() as i32));
        let root = StatedRoot::unreaped_leading(tree.root.id()).answering(Sent::Delivered);
        let mut reached = KillReach::default();

        let pass = pass(&marker, &mut reached, true, Scope::Full(Some(&root)));

        assert_eq!(pass.sent, [kill_of(&tree.member)], "{row:?}: the group's resend alone");
        assert_eq!(root.signal_calls(), [Sig::Kill], "{row:?}: the group's resend alone");
        assert_eq!(pass.found, 2, "{row:?}");
        assert!(!pass.incomplete, "{row:?}");
        assert_eq!(reached.members, [member], "{row:?}");
        assert_eq!(reached.root, RootReach::Reached, "{row:?}");
        assert_killed("the member", tree.member.wait().expect("reap the member"));
        // Its handle only stated that it took the kill.
        end_unsignalled_and_reap(tree.root.id());
    }
}

/// A member outside the group, which only the walk or only the marker finds, is sent its kill.
///
/// Mutant: once the group's kill ran, the walk's kills or the holders' are not sent.
#[skuld::test]
fn a_member_outside_the_group_is_sent_its_kill() {
    for (by_the_walk, by_the_marker) in [(true, false), (false, true)] {
        let row = Found {
            in_the_group: false,
            by_the_walk,
            by_the_marker,
        };
        let _serialize = crate::spawn_lock();
        let mut tree = Tree::spawn(row);
        let member = id_of(&tree.member);
        let marker = Marker::new(tree.prepared, id_of(&tree.root), Some(tree.root.id() as i32));
        let root = StatedRoot::unreaped_leading(tree.root.id()).answering(Sent::Delivered);
        let mut reached = KillReach::default();

        let mut pass = pass(&marker, &mut reached, true, Scope::Full(Some(&root)));

        pass.sent.retain(|&(pid, ..)| pid == tree.member.id());
        assert_eq!(pass.sent, [kill_of(&tree.member)], "{row:?}");
        assert_eq!(reached.members, [member], "{row:?}");
        assert_killed("the member", tree.member.wait().expect("reap the member"));
        _ = tree.root.kill();
        _ = tree.root.wait();
    }
}

/// A root outside the marker's group, which the group's kill sends nothing, is sent its kill by identity.
///
/// Mutant: the root's own kill is not sent once the group's kill ran.
#[skuld::test]
fn a_root_outside_its_group_is_sent_its_kill() {
    let _serialize = crate::spawn_lock();
    let mut tree = Tree::spawn(Found {
        in_the_group: false,
        by_the_walk: false,
        by_the_marker: false,
    });
    // The group is the member's.
    let marker = Marker::new(tree.prepared, id_of(&tree.root), Some(tree.member.id() as i32));
    let root = StatedRoot::unreaped_leading(tree.root.id()).answering(Sent::Delivered);
    let mut reached = KillReach::default();

    let pass = pass(&marker, &mut reached, true, Scope::Full(Some(&root)));

    assert_eq!(root.signal_calls(), [], "the group's kill sends it nothing");
    assert_eq!(pass.sent, [kill_of(&tree.member), kill_of(&tree.root)]);
    assert_eq!(reached.root, RootReach::Reached);
    assert_killed("the root", tree.root.wait().expect("reap the root"));
    assert_killed("the member", tree.member.wait().expect("reap the member"));
}

/// A root the group's kill reached leaves the kill complete, though a kill of it by its identity would be
/// refused.
///
/// Mutant: the root is sent that kill too, whose refusal makes the sweep incomplete.
#[skuld::test]
fn a_reached_root_whose_identity_kill_would_be_refused_is_no_error() {
    let _serialize = crate::spawn_lock();
    let (child, prepared) = held_child();
    let marker = Marker::new(prepared, id_of(&child), Some(child.id() as i32));
    let root = StatedRoot::unreaped_leading(child.id()).answering(Sent::Delivered);
    let refusing = (refuse_group_sends(), crate::signal::seams::refuse_kills());

    let (outcome, wait) = marker.kill_tree(Some(&root)).split();

    drop(refusing);
    assert!(matches!(outcome, TreeKillOutcome::Ran(Ok(()))), "{outcome:?}");
    assert_eq!(wait.root_reach(), RootReach::Reached);
    end_unsignalled_and_reap(child.id());
}

/// A root that refuses the group's resend is sent no kill by its identity, and the kill's answer is that one
/// refusal, though a later pass resends to it: the root holds the marker in the group, so the group's kill
/// runs again.
///
/// Mutants: the root is sent the same kill by its identity; the refusal is said once for each pass, or beside
/// an incomplete sweep.
#[skuld::test]
fn a_root_that_refuses_the_groups_resend_is_sent_no_other_kill_and_is_one_error() {
    use crate::os_process::fake::failed_signal;

    let (mut child, stdin) = crate::test_child::held_contained_blocker_without_cgroup(crate::Stdio::null());
    assert_eq!(child.containment(), crate::Containment::FdMarker);
    child
        .proc
        .script_over(|f| f.signals([failed_signal(libc::EPERM), failed_signal(libc::EPERM)]));
    let root = child.proc.hold(child.pid());
    let refusing = refuse_group_sends();
    let sends = Capture::start();

    let (outcome, wait) = child.tree.kill_unsettled(Some(&root)).split();

    drop(refusing);
    assert_eq!(sends.entries(), [], "nothing went to the root by its identity");
    drop(sends);
    assert_eq!(wait.root_reach(), RootReach::NotReached);
    let TreeKillOutcome::Ran(Err(left)) = outcome else {
        panic!("the root refused its kill: {outcome:?}");
    };
    let error = Unkilled::into_error(left);
    let Error::Containment { detail, source } = &error else {
        panic!("{error:?}");
    };
    assert_eq!(*detail, format!("pid {}: refused the signal", child.pid()));
    assert!(
        matches!(source.as_deref(), Some(Error::Io(e)) if e.raw_os_error() == Some(libc::EPERM)),
        "{error:?}"
    );
    drop(stdin);
    assert!(child.wait().expect("the root exits on EOF").success());
}

/// What the group's kill found of the root decides the root's kill by identity. It goes out when the group's
/// kill sent the root nothing: it did not find the root in the group, or could not read where the root is. The
/// marker has no group, so the reach is what the row states.
///
/// Mutants: a root of unknown reach is sent nothing; a refusal is taken for a root that was sent nothing.
#[skuld::test]
fn the_roots_own_kill_goes_out_when_the_group_step_sent_it_nothing() {
    let left = |errno| Some(Error::Io(std::io::Error::from_raw_os_error(errno)));
    for (reach, error, goes_out) in [
        (RootReach::NotReached, None, true),
        (RootReach::Unknown, left(libc::EIO), true),
        (RootReach::NotReached, left(libc::EPERM), false),
        (RootReach::Reached, None, false),
    ] {
        let row = (reach, error.is_some());
        let _serialize = crate::spawn_lock();
        let (mut child, prepared) = held_child();
        let marker = Marker::new(prepared, id_of(&child), None);
        let root = StatedRoot::unreaped();
        let mut reached = KillReach::default();
        reached.found_root(reach, error);

        let pass = pass(&marker, &mut reached, true, Scope::Full(Some(&root)));

        let expected: &[Entry] = if goes_out { &[kill_of(&child)] } else { &[] };
        assert_eq!(pass.sent, expected, "{row:?}");
        assert_eq!(pass.found, 1, "{row:?}");
        assert!(!pass.incomplete, "{row:?}");
        if goes_out {
            assert_killed("the root", child.wait().expect("reap the root"));
        } else {
            end_unsignalled_and_reap(child.id());
        }
    }
}

/// A holder that a later pass is the first to find is sent nothing when an earlier pass's kill reached it, and
/// is counted. A process that has only the pid of one that was reached is sent its kill.
///
/// Mutants: a later pass kills a process an earlier pass reached; the reached processes are matched by pid.
#[skuld::test]
fn a_later_pass_sends_nothing_to_the_very_process_an_earlier_kill_reached() {
    let same_pid = |id: ProcessId| ProcessId::from_parts_for_test(id.pid(), Key::for_test(1));
    let the_holder: fn(ProcessId) -> ProcessId = |id| id;
    for (row, earlier, goes_out) in [
        ("the holder", the_holder, false),
        ("another process of its pid", same_pid, true),
    ] {
        let _serialize = crate::spawn_lock();
        let (mut child, prepared) = held_child();
        let holder = id_of(&child);
        let marker = Marker::new(prepared, inert_root(), None);
        let root = StatedRoot::unreaped();
        let mut reached = KillReach::default();
        reached.found_root(RootReach::Reached, None);
        reached.members.push(earlier(holder));

        let pass = pass(&marker, &mut reached, false, Scope::Full(Some(&root)));

        let expected: &[Entry] = if goes_out { &[kill_of(&child)] } else { &[] };
        assert_eq!(pass.sent, expected, "{row}");
        assert_eq!(pass.found, 2, "{row}: the inert root and the holder");
        assert_eq!(
            reached.members.iter().filter(|id| **id == holder).count(),
            1,
            "{row}: the wait has the holder once"
        );
        if goes_out {
            assert_killed("the holder", child.wait().expect("reap the holder"));
        } else {
            end_unsignalled_and_reap(child.id());
        }
    }
}

/// The kill of a marker made without its root sends each holder one `SIGKILL` and has each as a member for
/// the wait.
///
/// Mutants: a holder is sent no kill, or a second one; a holder the kill reached is not a member.
#[skuld::test]
fn a_kill_without_a_root_sends_each_holder_one_kill_and_waits_for_it() {
    let _serialize = crate::spawn_lock();
    let mut tree = Tree::spawn(Found {
        in_the_group: true,
        by_the_walk: false,
        by_the_marker: true,
    });
    let mut holders = [id_of(&tree.root), id_of(&tree.member)];
    let marker = Marker::without_root(tree.prepared);
    let mut reached = KillReach::default();
    let sends = Capture::start();

    marker
        .hard_kill_impl(Scope::HoldersOnly { except: None }, &mut reached)
        .expect("every holder took its kill");

    let mut sent = sends.entries();
    drop(sends);
    let mut expected = [kill_of(&tree.root), kill_of(&tree.member)];
    sent.sort_by_key(|&(pid, ..)| pid);
    expected.sort_by_key(|&(pid, ..)| pid);
    assert_eq!(sent, expected);
    holders.sort_by_key(|id| id.pid());
    reached.members.sort_by_key(|id| id.pid());
    assert_eq!(reached.members, holders);
    assert_eq!(reached.root, RootReach::NotReached);
    assert_killed("one holder", tree.root.wait().expect("reap"));
    assert_killed("the other holder", tree.member.wait().expect("reap"));
}
