//! The refusers a group's listing cannot be trusted to show: the root, which its own pidfd judges, and a member that
//! nobody listed, which the group's own signal 0 shows. And the name a killed member is waited for by.

use std::os::fd::AsFd as _;

use nix::sys::signal::Signal;
use rustix::io::Errno;

use super::group_tests::{assert_refused_by, await_zombie, hidden_child, sigkill_pass, TO_THE_GROUP};
use super::{converge, Delivery, GroupState, ListingFailure};
use crate::containment::cgroup::test_support::pidfd_of;
use crate::containment::unix::{fault, KillReach, Reach};
use crate::containment::Root;
use crate::error::first_os_code;
use crate::identity::{FakeKernel, HostKernel};
use crate::signal::RootState;
use crate::test_child::{await_member_ready, member_command, without_group_signal, StdChild};
use crate::test_support::stated_root::StatedRoot;

/// A host that tells nothing of `pid`: its `stat` answers `stat`, and its `getpgid` `EACCES`.
fn untold(pid: u32, stat: i32) -> FakeKernel<'static> {
    FakeKernel::over(&HostKernel)
        .on_read(&format!("{pid}/stat"), Err(stat))
        .on_process_group(pid, Err(Errno::ACCESS))
}

/// A pass of `signal` over the group `pgid`, after a send that went as `delivery` says.
fn pass(
    kernel: &FakeKernel<'_>,
    pgid: u32,
    signal: Signal,
    delivery: Delivery,
    root: &dyn Root,
) -> Result<GroupState, ListingFailure> {
    converge(
        kernel,
        pgid as i32,
        signal,
        delivery,
        Some(root),
        &mut KillReach::default(),
    )
}

// The root of a cooperative signal =====

/// A root that refuses a cooperative signal is a refuser, named once, whether the listing shows it, hides it
/// (`hidepid=2`, a security policy) or has no identity for it (`hidepid=1` before Linux 6.9): its own pidfd judges it.
///
/// Mutants: the root is judged by the listing (`Cleared`); it is judged by both (named twice).
#[skuld::test]
fn a_root_that_refuses_a_cooperative_signal_is_named_whatever_the_listing_shows() {
    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pid = child.id();
    let (pidfd, group) = (pidfd_of(pid), without_group_signal());
    let root = StatedRoot::with_state(pid, || RootState::Unreaped).with_pidfd(pidfd.as_fd(), &group);
    let _refusing = fault::refuse_probes();

    for (shown, kernel) in [
        ("policy", untold(pid, libc::EPERM)),
        ("hidepid=2", untold(pid, libc::ENOENT)),
        ("hidepid=1", hidden_child(&child, None)),
        ("listed", FakeKernel::over(&HostKernel)),
    ] {
        let state = pass(&kernel, pid, Signal::SIGTERM, TO_THE_GROUP, &root);
        assert_refused_by(&state, pid, shown);
    }
}

/// A root the listing does not show, and that takes the probe, is no refuser.
///
/// Mutant: a root the listing does not show is unassessable.
#[skuld::test]
fn an_unlisted_root_that_takes_a_cooperative_signal_is_no_refuser() {
    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pid = child.id();
    let (pidfd, group) = (pidfd_of(pid), without_group_signal());
    let root = StatedRoot::with_state(pid, || RootState::Unreaped).with_pidfd(pidfd.as_fd(), &group);

    for stat in [libc::EPERM, libc::ENOENT] {
        let state = pass(&untold(pid, stat), pid, Signal::SIGTERM, TO_THE_GROUP, &root);
        assert!(matches!(state, Ok(GroupState::Cleared)), "stat {stat}: got {state:?}");
    }
}

/// An exited root whose probe would be refused, as another user's zombie refuses it, is no refuser.
///
/// Mutant: the root's exit is not looked at.
#[skuld::test]
fn an_exited_root_that_refuses_a_probe_is_no_refuser() {
    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pid = child.id();
    let (pidfd, group) = (pidfd_of(pid), without_group_signal());
    let root = StatedRoot::with_state(pid, || RootState::Unreaped).with_pidfd(pidfd.as_fd(), &group);
    drop(child.stdin.take());
    await_zombie(pid);
    let _refusing = fault::refuse_probes();

    for stat in [libc::EPERM, libc::ENOENT] {
        let state = pass(&untold(pid, stat), pid, Signal::SIGTERM, TO_THE_GROUP, &root);
        assert!(matches!(state, Ok(GroupState::Cleared)), "stat {stat}: got {state:?}");
    }
}

/// A root that refused the signal and is in another group at the second look is outside the tree: no refuser.
///
/// Mutant: the root gets no second look.
#[skuld::test]
fn a_root_that_refuses_and_is_then_in_another_group_is_no_refuser() {
    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pid = child.id();
    let (pidfd, group) = (pidfd_of(pid), without_group_signal());
    let root = StatedRoot::with_state(pid, || RootState::Unreaped).with_pidfd(pidfd.as_fd(), &group);
    let _refusing = fault::refuse_probes();

    // The listing asks for the group of a pid whose `stat` is refused, and not of one it does not show.
    for (stat, listing_asks) in [(libc::EPERM, 1), (libc::ENOENT, 0)] {
        let kernel = untold(pid, stat).on_process_group_after(pid, listing_asks, Ok(pid as i32 + 1));
        let state = pass(&kernel, pid, Signal::SIGTERM, TO_THE_GROUP, &root);
        assert!(matches!(state, Ok(GroupState::Cleared)), "stat {stat}: got {state:?}");
    }
}

// The refuser nobody listed =====

/// The live group that `leader` leads, of which the listing shows nobody; the root's number is free, as once
/// something else reaped it.
fn unlisted_group(leader: u32) -> FakeKernel<'static> {
    FakeKernel::over(&HostKernel)
        .same_view()
        .on_pids(Ok(&[]))
        .on_process_group(leader, Err(Errno::SRCH))
}

/// A send that reached nobody.
const TO_NOBODY: Delivery = Delivery {
    reach: Reach::Nobody,
    session: None,
};

/// A group whose listing shows nobody, whose root is not in it and which still refuses signal 0 has a member that
/// refuses signals: it is not cleared, and the refusal is the cause.
///
/// Mutant: an empty listing is a cleared group.
#[skuld::test]
fn an_empty_listing_of_a_group_that_refuses_a_signal_is_not_a_cleared_group() {
    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pid = child.id();
    let pidfd = pidfd_of(pid);
    let flagged = FakeKernel::over(&HostKernel).on_pidfd_group_signal(true);
    let root = StatedRoot::with_state(pid, || RootState::Reaped).with_pidfd(pidfd.as_fd(), &flagged);

    for errno in [libc::EPERM, libc::EACCES] {
        let _answered = fault::answer_group_probes_with(errno);
        for signal in [Signal::SIGKILL, Signal::SIGTERM, Signal::SIGCONT] {
            let state = pass(&unlisted_group(pid), pid, signal, TO_NOBODY, &root);

            let Ok(GroupState::Unlistable {
                detail,
                source: ListingFailure::Failed(source),
            }) = &state
            else {
                panic!("{signal}, errno {errno}: got {state:?}");
            };
            assert_eq!(
                detail,
                &format!("process group {pid} has a member that refuses signals, and the listing shows none")
            );
            assert_eq!(first_os_code(source), Some(errno), "{signal}");
        }
    }
}

/// A group whose listing shows nobody is cleared where the group's signal 0 finds no member (`ESRCH`), is taken, or
/// fails with an error that is no refusal, and where the root's check keeps it from being sent.
///
/// Mutant: any failure is a refusal.
#[skuld::test]
fn an_empty_listing_of_a_group_that_refuses_nothing_is_a_cleared_group() {
    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pid = child.id();
    let pidfd = pidfd_of(pid);
    let flagged = FakeKernel::over(&HostKernel).on_pidfd_group_signal(true);
    let by_number = without_group_signal();
    let assert_cleared = |root: &StatedRoot<'_>, why: &str| {
        let state = pass(&unlisted_group(pid), pid, Signal::SIGKILL, TO_THE_GROUP, root);
        assert!(matches!(state, Ok(GroupState::Cleared)), "{why}: got {state:?}");
    };

    let root = StatedRoot::with_state(pid, || RootState::Reaped).with_pidfd(pidfd.as_fd(), &flagged);
    for errno in [libc::ESRCH, libc::EIO] {
        let _answered = fault::answer_group_probes_with(errno);
        assert_cleared(&root, &format!("errno {errno}"));
    }
    // The live group takes signal 0 for real.
    let root = StatedRoot::with_state(pid, || RootState::Unreaped).with_pidfd(pidfd.as_fd(), &by_number);
    assert_cleared(&root, "taken");
    let root = StatedRoot::with_state(pid, || RootState::Reaped).with_pidfd(pidfd.as_fd(), &by_number);
    assert_cleared(&root, "the root's check failed");
}

/// A `SIGCONT` the group took is not asked about by signal 0, which the kernel does not let through within a session.
///
/// Mutant: a `SIGCONT` is asked about too.
#[skuld::test]
fn an_empty_listing_after_a_sigcont_the_group_took_is_a_cleared_group() {
    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pid = child.id();
    let pidfd = pidfd_of(pid);
    let flagged = FakeKernel::over(&HostKernel).on_pidfd_group_signal(true);
    let root = StatedRoot::with_state(pid, || RootState::Reaped).with_pidfd(pidfd.as_fd(), &flagged);
    let _answered = fault::answer_group_probes_with(libc::EPERM);

    let state = pass(&unlisted_group(pid), pid, Signal::SIGCONT, TO_THE_GROUP, &root);

    assert!(matches!(state, Ok(GroupState::Cleared)), "got {state:?}");
}

/// A group whose send and signal 0 are both refused by the root's own zombie (another user's refuses as a live one
/// does) is cleared, whether the listing shows the zombie or hides it, also where the host tells nothing of some other
/// pid.
///
/// Mutant: a refused group send with a skipped pid is a refuser.
#[skuld::test]
fn a_group_of_the_roots_zombie_alone_is_cleared_where_the_host_hides_a_stranger() {
    // A number above the kernel's `PID_MAX_LIMIT` (4194304), so no process holds it.
    const STRANGER: u32 = 2_000_000_000;
    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pid = child.id();
    let pidfd = pidfd_of(pid);
    drop(child.stdin.take());
    await_zombie(pid);
    let flagged = FakeKernel::over(&HostKernel).on_pidfd_group_signal(true);
    let root = StatedRoot::with_state(pid, || RootState::Unreaped).with_pidfd(pidfd.as_fd(), &flagged);
    let stranger = rustix::process::Pid::from_raw(STRANGER as i32).expect("a pid");
    let _answered = fault::answer_group_probes_with(libc::EPERM);

    for listed in [&[STRANGER, pid][..], &[STRANGER]] {
        let kernel = untold(STRANGER, libc::EPERM)
            .on_pids(Ok(listed))
            .on_signal_probe(stranger, Err(Errno::PERM));

        let state = pass(&kernel, pid, Signal::SIGKILL, TO_NOBODY, &root);

        assert!(
            matches!(state, Ok(GroupState::Cleared)),
            "listed {listed:?}: got {state:?}"
        );
    }
}

// The name a killed member is waited for by =====

/// A member listed by its number only because its identity read failed once is named for the wait by
/// its identity, which the pidfd its kill goes through tells.
///
/// Mutant: a member listed by its number is always named by it.
#[skuld::test]
fn a_member_whose_pidfd_tells_its_identity_is_named_by_it_for_the_wait() {
    use crate::identity::{Key, ProcessId};

    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pid = child.id();
    let kernel = hidden_child(&child, Some(100))
        .on_pidfs_ino(pid, Err(Errno::NOMEM))
        .on_pidfs_ino_after_opens(pid, 1, Ok(Some(100)));

    let (state, killed) = sigkill_pass(&kernel, pid);

    assert!(matches!(state, Ok(GroupState::Cleared)), "got {state:?}");
    let id = ProcessId::from_parts_for_test(pid, Key::Pidfs(100));
    assert_eq!(killed.members, [id.into()]);
}

/// A member whose pidfd opens but whose inode cannot be read is unassessed with the read's errno, and sent nothing.
///
/// Mutant: an inode that cannot be read is no inode (the member is killed, and named by its number).
#[skuld::test]
fn a_member_whose_pidfd_inode_cannot_be_read_is_sent_nothing() {
    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pid = child.id();
    let sends = crate::send_log::Capture::start();
    let kernel = hidden_child(&child, Some(100)).on_pidfs_ino(pid, Err(Errno::MFILE));

    let (state, killed) = sigkill_pass(&kernel, pid);

    assert!(
        matches!(&state, Ok(GroupState::Unassessed { members }) if members.len() == 1
            && members[0].0 == pid
            && first_os_code(&members[0].1) == Some(libc::EMFILE)),
        "got {state:?}"
    );
    assert_eq!(sends.entries(), []);
    assert!(killed.members.is_empty(), "{killed:?}");
}
