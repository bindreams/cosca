//! The refusers a group's listing cannot be trusted to show: the root, which its own pidfd judges, and a member that
//! nobody listed, which the group's own signal 0 shows. And the name a killed member is waited for by.

use std::os::fd::AsFd as _;

use nix::sys::signal::Signal;
use rustix::io::Errno;

use super::group_tests::{assert_refused_by, await_zombie, hidden_child, only_entry, sigkill_pass, TO_THE_GROUP};
use super::{converge, Delivery, GroupState, ListingFailure, MemberOutcome};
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

/// The root's own pidfd names it exactly, so its probe needs no check of its number: one whose handle cannot say
/// whether it was reaped, or says it was, is still probed and judged by the probe's answer.
///
/// Mutant: the root is probed only after a check of its number (`Unassessed`, and no probe).
#[skuld::test]
fn a_root_whose_number_cannot_be_checked_is_still_probed_through_its_pidfd() {
    use crate::send_log::{Capture, GroupStep, Route};

    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pid = child.id();
    let (pidfd, group) = (pidfd_of(pid), without_group_signal());
    let states = [
        ("unsure", unsure as fn() -> RootState),
        ("reaped", || RootState::Reaped),
    ];

    for (said, state) in states {
        let root = StatedRoot::with_state(pid, state).with_pidfd(pidfd.as_fd(), &group);
        for refuses in [false, true] {
            let _refusing = refuses.then(fault::refuse_probes);
            let sends = Capture::start();

            let state = pass(
                &FakeKernel::over(&HostKernel),
                pid,
                Signal::SIGTERM,
                TO_THE_GROUP,
                &root,
            );

            let members: Vec<_> = sends
                .group_steps_with_probes()
                .into_iter()
                .filter(|step| matches!(step, GroupStep::Member(..)))
                .collect();
            assert_eq!(members, [GroupStep::Member(Route::Pidfd, pid, 0)], "{said}: {state:?}");
            if refuses {
                assert_refused_by(&state, pid, said);
            } else {
                assert!(matches!(state, Ok(GroupState::Cleared)), "{said}: got {state:?}");
            }
        }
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

/// A root that is in another group once the signal went out is outside the tree: it is not probed.
///
/// Mutant: the root is probed whatever its group.
#[skuld::test]
fn a_root_in_another_group_is_not_probed() {
    use crate::send_log::{Capture, GroupStep, Route};

    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pid = child.id();
    let (pidfd, group) = (pidfd_of(pid), without_group_signal());
    let root = StatedRoot::with_state(pid, || RootState::Unreaped).with_pidfd(pidfd.as_fd(), &group);

    for (place, probes) in [
        (pid as i32, vec![GroupStep::Member(Route::Pidfd, pid, 0)]),
        (pid as i32 + 1, Vec::new()),
    ] {
        let kernel = FakeKernel::over(&HostKernel)
            .on_read(&format!("{pid}/stat"), Err(libc::ENOENT))
            .on_process_group(pid, Ok(place));
        let sends = Capture::start();

        let state = pass(&kernel, pid, Signal::SIGTERM, TO_THE_GROUP, &root);

        assert!(matches!(state, Ok(GroupState::Cleared)), "group {place}: got {state:?}");
        let members: Vec<_> = sends
            .group_steps_with_probes()
            .into_iter()
            .filter(|step| matches!(step, GroupStep::Member(..)))
            .collect();
        assert_eq!(members, probes, "group {place}");
    }
}

/// A root whose probe says neither that it took the signal nor that it refused it is unassessed while it is in the
/// group, or where its group cannot be read. In another group, or with its number free, it is outside the tree.
///
/// Mutants: only a refusal gets the second look (`Unassessed`); a probe that cannot say is no failure (`Cleared`).
#[skuld::test]
fn a_root_whose_probe_cannot_say_is_unassessed_only_while_it_may_be_in_the_group() {
    // A pipe is no pidfd, so the kernel answers the probe through it `EBADF`. Open and empty, it polls as a live
    // process does.
    let (stands_in, _writer) = std::io::pipe().expect("a pipe");
    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pid = child.id();
    let group = without_group_signal();
    let root = StatedRoot::with_state(pid, || RootState::Unreaped).with_pidfd(stands_in.as_fd(), &group);
    let pass_then = |later| {
        // The first ask is the one before the probe.
        let kernel = FakeKernel::over(&HostKernel)
            .on_read(&format!("{pid}/stat"), Err(libc::ENOENT))
            .on_process_group(pid, Ok(pid as i32))
            .on_process_group_after(pid, 1, later);
        pass(&kernel, pid, Signal::SIGTERM, TO_THE_GROUP, &root)
    };

    for later in [Ok(pid as i32), Err(Errno::ACCESS)] {
        let state = pass_then(later);
        assert!(
            matches!(&state, Ok(GroupState::Unassessed { members }) if members.len() == 1
                && members[0].0 == pid
                && first_os_code(&members[0].1) == Some(libc::EBADF)),
            "then {later:?}: got {state:?}"
        );
    }
    for later in [Ok(pid as i32 + 1), Err(Errno::SRCH)] {
        let state = pass_then(later);
        assert!(
            matches!(state, Ok(GroupState::Cleared)),
            "then {later:?}: got {state:?}"
        );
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

    // The listing asks for the group of a pid whose `stat` is refused, and not of one it does not show. One more ask
    // comes before the probe.
    for (stat, earlier_asks) in [(libc::EPERM, 2), (libc::ENOENT, 1)] {
        let kernel = untold(pid, stat).on_process_group_after(pid, earlier_asks, Ok(pid as i32 + 1));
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

/// The state of a root whose handle cannot say whether it was reaped.
fn unsure() -> RootState {
    RootState::Unknown(std::sync::Arc::new(std::io::Error::from_raw_os_error(libc::EACCES)))
}

/// A send that reached nobody.
const TO_NOBODY: Delivery = Delivery {
    reach: Reach::Nobody,
    session: None,
};

/// A send that reached the root alone.
const TO_THE_ROOT: Delivery = Delivery {
    reach: Reach::LeaderAlone,
    session: None,
};

/// A group whose send was not taken, whose listing shows nobody, whose root is not in it and which still refuses
/// signal 0 has a hidden member that refuses signals: it is not cleared, and the errno is kept.
///
/// Mutants: an empty listing is a cleared group; the group is asked only when the send reached nobody.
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
        for (signal, delivery) in [
            (Signal::SIGKILL, TO_NOBODY),
            (Signal::SIGTERM, TO_NOBODY),
            (Signal::SIGCONT, TO_NOBODY),
            (Signal::SIGTERM, TO_THE_ROOT),
        ] {
            let state = pass(&unlisted_group(pid), pid, signal, delivery, &root);

            assert!(
                matches!(state, Ok(GroupState::HiddenRefuser { errno: refusal }) if refusal as i32 == errno),
                "{signal}, {delivery:?}, errno {errno}: got {state:?}"
            );
        }
    }
}

/// A group whose listing shows nobody is cleared where the group's signal 0 finds no member (`ESRCH`), also once the
/// root's check cannot show the number is still the group's, or is taken.
///
/// Mutants: any failure is a refusal; a root check that failed is the answer, and the group is not asked.
#[skuld::test]
fn an_empty_listing_of_a_group_that_refuses_nothing_is_a_cleared_group() {
    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pid = child.id();
    let pidfd = pidfd_of(pid);
    let flagged = FakeKernel::over(&HostKernel).on_pidfd_group_signal(true);
    let by_number = without_group_signal();
    let assert_cleared = |root: &StatedRoot<'_>, why: &str| {
        let state = pass(&unlisted_group(pid), pid, Signal::SIGKILL, TO_NOBODY, root);
        assert!(matches!(state, Ok(GroupState::Cleared)), "{why}: got {state:?}");
    };

    let root = StatedRoot::with_state(pid, || RootState::Reaped).with_pidfd(pidfd.as_fd(), &flagged);
    {
        let _answered = fault::answer_group_probes_with(libc::ESRCH);
        assert_cleared(&root, "no member");
        let reaped = StatedRoot::with_state(pid, || RootState::Reaped).with_pidfd(pidfd.as_fd(), &by_number);
        assert_cleared(&reaped, "no member, the root reaped elsewhere");
        let unsure = StatedRoot::with_state(pid, unsure).with_pidfd(pidfd.as_fd(), &by_number);
        assert_cleared(&unsure, "no member, the root's handle cannot say");
    }
    // The live group takes signal 0 for real.
    let root = StatedRoot::with_state(pid, || RootState::Unreaped).with_pidfd(pidfd.as_fd(), &by_number);
    assert_cleared(&root, "taken");
}

/// A group whose listing shows nobody and whose signal 0 says nothing of a hidden member is not cleared: signal 0
/// failed with an error that names no member, or it was taken or refused after a root check that failed, so a stranger
/// may have answered. The answer carries the cause, the check's own where the check failed.
///
/// Mutants: a signal 0 that failed clears the group; a check that failed clears it; a refusal after a check that failed
/// is the group's own (`HiddenRefuser`).
#[skuld::test]
fn an_empty_listing_of_a_group_that_cannot_be_asked_is_not_a_cleared_group() {
    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pid = child.id();
    let pidfd = pidfd_of(pid);
    let flagged = FakeKernel::over(&HostKernel).on_pidfd_group_signal(true);
    let by_number = without_group_signal();
    let assert_unasked = |root: &StatedRoot<'_>, words: &str, errno: Option<i32>| {
        for signal in [Signal::SIGKILL, Signal::SIGTERM] {
            let state = pass(&unlisted_group(pid), pid, signal, TO_NOBODY, root);
            let Ok(GroupState::Unasked { why, cause }) = &state else {
                panic!("{words}, {signal}: got {state:?}");
            };
            assert!(why.contains(words), "{words}, {signal}: {why}");
            assert_eq!(
                cause.as_deref().and_then(|cause| first_os_code(cause)),
                errno,
                "{words}, {signal}"
            );
        }
    };

    {
        let _answered = fault::answer_group_probes_with(libc::EIO);
        let root = StatedRoot::with_state(pid, || RootState::Reaped).with_pidfd(pidfd.as_fd(), &flagged);
        assert_unasked(&root, "signal 0 to it failed", Some(libc::EIO));
    }
    let reaped = StatedRoot::with_state(pid, || RootState::Reaped).with_pidfd(pidfd.as_fd(), &by_number);
    let unsure = StatedRoot::with_state(pid, unsure).with_pidfd(pidfd.as_fd(), &by_number);
    // `None`: the live group takes signal 0 for real.
    for answer in [None, Some(libc::EPERM), Some(libc::EIO)] {
        let _answered = answer.map(fault::answer_group_probes_with);
        assert_unasked(&reaped, "was reaped elsewhere", None);
        assert_unasked(&unsure, "could not say whether it", Some(libc::EACCES));
    }
}

/// A root whose group cannot be asked may be the one that refuses, so the listing's answer stands.
///
/// Mutant: only a root known to be in the group keeps the group from being asked (`HiddenRefuser`).
#[skuld::test]
fn an_empty_listing_beside_a_root_whose_group_cannot_be_asked_is_a_cleared_group() {
    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pid = child.id();
    let pidfd = pidfd_of(pid);
    let flagged = FakeKernel::over(&HostKernel).on_pidfd_group_signal(true);
    let root = StatedRoot::with_state(pid, || RootState::Unreaped).with_pidfd(pidfd.as_fd(), &flagged);
    let kernel = unlisted_group(pid).on_process_group(pid, Err(Errno::ACCESS));
    let _answered = fault::answer_group_probes_with(libc::EPERM);

    let state = pass(&kernel, pid, Signal::SIGKILL, TO_NOBODY, &root);

    assert!(matches!(state, Ok(GroupState::Cleared)), "got {state:?}");
}

/// A root that the listing could not read, and whose group it could not ask, is not left unassessed: its own handle
/// judges it.
///
/// Mutant: the root stays among the pids the listing could not read (`Unassessed`).
#[skuld::test]
fn a_root_the_listing_could_not_read_is_judged_by_its_handle_alone() {
    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pid = child.id();
    let (pidfd, group) = (pidfd_of(pid), without_group_signal());
    let root = StatedRoot::with_state(pid, || RootState::Unreaped).with_pidfd(pidfd.as_fd(), &group);

    for signal in [Signal::SIGKILL, Signal::SIGTERM] {
        let state = pass(&untold(pid, libc::EMFILE), pid, signal, TO_THE_GROUP, &root);
        assert!(matches!(state, Ok(GroupState::Cleared)), "{signal}: got {state:?}");
    }
}

// A member reached by its number =====

/// Pid 1 found in the group by its number is never sent the kill's resend, as a listed one is not: the kill's record has
/// it as unassessed.
///
/// Mutant: a member reached by its number is sent the kill whatever its pid.
#[skuld::test]
fn pid_1_listed_by_its_number_is_not_sent_the_kill() {
    const GROUP: i32 = 1234;
    // Open and empty, it polls as the pidfd of a live process does; no signal can go through it.
    let (stands_in, _writer) = std::io::pipe().expect("a pipe");
    let kernel = FakeKernel::listing_unreadable_pid(&HostKernel, 1, libc::EPERM)
        .on_read("self/stat", Ok(b""))
        .on_signal_probe(rustix::process::Pid::INIT, Err(Errno::PERM))
        .on_pidfs_kept(Some(false))
        .on_pidfd_open(1, Ok(stands_in.into()))
        .on_pidfs_ino(1, Ok(None))
        .on_process_group(1, Ok(GROUP));
    let sends = crate::send_log::Capture::start();

    let (state, killed) = sigkill_pass(&kernel, GROUP as u32);

    assert!(matches!(state, Ok(GroupState::Cleared)), "got {state:?}");
    let (name, outcome) = only_entry(&killed);
    assert_eq!(name, crate::containment::MemberName::InGroup { pid: 1, pgid: GROUP });
    assert!(
        matches!(&outcome, Some(MemberOutcome::NotAssessed(why))
            if crate::error::said(&**why).contains("excluded from the SIGKILL resend")),
        "got {outcome:?}"
    );
    assert_eq!(sends.entries(), []);
    assert!(killed.members().is_empty(), "nothing was sent: {killed:?}");
}

/// A cooperative signal's probe of a member with no identity goes out only once the root's check shows the group is
/// still the tree's: the member is unassessed where the check fails, and no survivor where it shows the group empty.
///
/// Mutant: the member is probed with no check (`Cleared` for a check that failed, and a probe sent).
#[skuld::test]
fn a_member_with_no_identity_is_probed_only_after_the_roots_check() {
    use crate::send_log::{Capture, GroupStep};

    // Above the kernel's `PID_MAX_LIMIT` (4194304), so no process holds it.
    const ROOT: u32 = 2_000_000_000;
    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pid = child.id();
    let pidfd = pidfd_of(pid);
    let flagged = FakeKernel::over(&HostKernel).on_pidfd_group_signal(true);
    let probe_pass = |signal, root: &StatedRoot<'_>| {
        let kernel = hidden_child(&child, None).on_process_group(ROOT, Err(Errno::SRCH));
        let sends = Capture::start();
        let state = pass(&kernel, pid, signal, TO_THE_GROUP, root);
        let probed = sends
            .group_steps_with_probes()
            .iter()
            .any(|step| matches!(step, GroupStep::Member(..)));
        assert!(!probed, "{signal}: the member was probed: {state:?}");
        state
    };

    for signal in [Signal::SIGTERM, Signal::SIGCONT] {
        let state = probe_pass(signal, &StatedRoot::with_state(ROOT, || RootState::Reaped));
        assert!(
            matches!(&state, Ok(GroupState::Unassessed { members }) if members.len() == 1 && members[0].0 == pid),
            "{signal}: got {state:?}"
        );

        let _empty = fault::answer_group_probes_with(libc::ESRCH);
        let root = StatedRoot::with_state(ROOT, || RootState::Reaped).with_pidfd(pidfd.as_fd(), &flagged);
        let state = probe_pass(signal, &root);
        assert!(matches!(state, Ok(GroupState::Cleared)), "{signal}: got {state:?}");
    }
}

/// A group that took the signal is not asked by signal 0: a process that took it takes signal 0 too until it is
/// reaped, so a refusal would show only which came first.
///
/// Mutants: the group is asked whatever the send reached; only a `SIGCONT` is passed over.
#[skuld::test]
fn a_group_that_took_the_signal_is_not_asked_again() {
    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pid = child.id();
    let pidfd = pidfd_of(pid);
    let flagged = FakeKernel::over(&HostKernel).on_pidfd_group_signal(true);
    let root = StatedRoot::with_state(pid, || RootState::Reaped).with_pidfd(pidfd.as_fd(), &flagged);
    let _answered = fault::answer_group_probes_with(libc::EPERM);

    for signal in [Signal::SIGKILL, Signal::SIGTERM, Signal::SIGCONT] {
        let state = pass(&unlisted_group(pid), pid, signal, TO_THE_GROUP, &root);
        assert!(matches!(state, Ok(GroupState::Cleared)), "{signal}: got {state:?}");
    }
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
    assert_eq!(killed.members(), [id.into()]);
}

/// A member whose pidfd opens but whose inode cannot be read is sent the kill, which needs the pidfd alone, and is
/// named for the wait by its number in the group.
///
/// Mutant: a member whose inode cannot be read is unassessable, and sent nothing.
#[skuld::test]
fn a_member_whose_pidfd_inode_cannot_be_read_is_killed_and_named_by_its_number() {
    use crate::send_log::Via;

    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pid = child.id();
    let sends = crate::send_log::Capture::start();
    let kernel = hidden_child(&child, Some(100)).on_pidfs_ino(pid, Err(Errno::MFILE));

    let (state, killed) = sigkill_pass(&kernel, pid);

    assert!(matches!(state, Ok(GroupState::Cleared)), "got {state:?}");
    assert_eq!(sends.entries(), [(pid, crate::signal::Sig::Kill, Via::Pidfd)]);
    assert_eq!(
        killed.members(),
        [crate::containment::MemberName::InGroup { pid, pgid: pid as i32 }]
    );
}
