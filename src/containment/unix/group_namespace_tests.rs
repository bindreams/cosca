//! `members` and `converge` against REAL namespace layouts, in re-exec'd children (see
//! `test_child::namespaces` for the group's gating).

use nix::errno::Errno;
use nix::sys::signal::{kill, Signal};
use nix::unistd::{getsid, setsid, Pid};

use super::group_tests::failed;
use super::{converge, members, GroupState};
use crate::identity::HostKernel;
use crate::test_child::namespaces as ns;
use crate::test_child::{await_member_ready, fixture_path, member_command, StdChild};
use crate::test_groups::{namespaces, Group};

/// pid 1 of a new pid namespace whose `/proc` is still the outer one: its listing names the
/// outer namespace's processes, whose pgids mean nothing to this caller. Mutant: "scan `/proc`
/// whatever the view" — the outer processes whose pgid is 1 are returned.
#[skuld::test]
fn namespaces_an_outer_procfs_lists_no_group(#[fixture(namespaces)] _group: &Group) {
    ns::run(fixture_path!(fixture_group_outer));
}

#[skuld::test]
fn fixture_group_outer() {
    if !ns::is_child() {
        return;
    }
    ns::enter_new_pid_ns_for_children();
    ns::run(fixture_path!(fixture_group_inner));
}

#[skuld::test]
fn fixture_group_inner() {
    if !ns::is_child_in_new_pid_ns() {
        return;
    }
    let err = failed(members(&HostKernel, 1), "an outer procfs must not be scanned");
    assert!(err.to_string().contains("outer pid namespace"), "{err}");
}

/// A file mounted over a member's `stat` is a mount below `/proc`, which no read crosses: the member is found by its
/// number, never excluded. It has an identity where its pidfd tells it (Linux 6.9 and later). Mutant: "read `stat`
/// with a plain `openat`" — the fake record (another pgid) is read and the live member is silently excluded.
#[skuld::test]
fn namespaces_a_member_with_a_stat_mounted_over_it_is_found_by_its_number(#[fixture(namespaces)] _group: &Group) {
    ns::run(fixture_path!(fixture_group_stat_overmount));
}

#[skuld::test]
fn fixture_group_stat_overmount() {
    if !ns::is_child() {
        return;
    }
    ns::enter_private_mount_ns();
    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pid = child.id();
    let scratch = tempfile::tempdir().expect("tempdir");
    let fake = scratch.path().join("stat");
    let zeros = ["0"; 16].join(" ");
    std::fs::write(&fake, format!("{pid} (fake) S 1 999 {zeros} 1 0\n")).expect("write the fake stat");
    ns::bind_over(&fake, std::path::Path::new(&format!("/proc/{pid}/stat")));

    let listed = members(&HostKernel, pid as i32).expect("a listed group");

    let identified = listed.members.iter().map(|member| member.id.pid());
    let found: Vec<_> = identified
        .chain(listed.numbered.iter().map(|member| member.pid))
        .collect();
    assert_eq!(found, [pid], "{listed:?}");
    assert!(listed.unreadable.is_empty(), "{listed:?}");
}

/// A group whose listing then fails, as it does where another file system covers `/proc`, was still sent the
/// `SIGTERM`: the answer is `Sent`, with the listing's failure as an `Unassessable` that is the check
/// after the send, so `graceful_shutdown_tree` holds the grace and sweeps for it.
///
/// Mutant: the failed listing is read as a send that did not go out (`NotSent`).
#[skuld::test]
fn namespaces_a_listing_that_fails_after_the_terminate_is_sent_with_the_failure(#[fixture(namespaces)] _group: &Group) {
    ns::run(fixture_path!(fixture_group_terminate_unlistable));
}

#[skuld::test]
fn fixture_group_terminate_unlistable() {
    use std::os::unix::process::ExitStatusExt as _;

    if !ns::is_child() {
        return;
    }
    ns::enter_private_mount_ns();
    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pid = child.id();
    let covering = tempfile::tempdir().expect("tempdir");
    ns::bind_over(covering.path(), std::path::Path::new("/proc"));

    let outcome = crate::containment::unix::term_group_tree(
        pid as i32,
        Some(&crate::test_support::stated_root::StatedRoot::unreaped()),
        crate::containment::TreeStop::default(),
    );

    let status = child.wait().expect("reap the member");
    assert_eq!(status.signal(), Some(libc::SIGTERM), "the group was sent the SIGTERM");
    match outcome {
        crate::containment::TerminateOutcome::Sent {
            result: Err(crate::error::Error::Unassessable { source: Some(_), .. }),
            ..
        } => {}
        other => panic!("expected Sent with an Unassessable listing failure, got {other:?}"),
    }
}

/// `getsid` answers `0` for a session whose leader is outside the caller's pid namespace, so two
/// such sessions both read `0`. Matching `0`s do not put a refuser in the caller's session. Mutant:
/// `0` is compared as a session, and the refused member counts as reached.
#[skuld::test]
fn namespaces_two_sessions_read_as_0_are_not_one_session(#[fixture(namespaces)] _group: &Group) {
    ns::run_dropping_to_nobody(fixture_path!(fixture_group_outer_sessions));
}

#[skuld::test]
fn fixture_group_outer_sessions() {
    if !ns::is_child() {
        return;
    }
    ns::enter_new_pid_ns_for_children();
    // pid 1 of the new namespace: root, leading a group of its own, in this process's session.
    let _member = StdChild::spawn(&mut member_command(0));
    // The caller, spawned next, is in a second session led from outside the namespace.
    setsid().expect("setsid");
    ns::run(fixture_path!(fixture_group_outer_sessions_caller));
}

#[skuld::test]
fn fixture_group_outer_sessions_caller() {
    if !ns::is_child_in_new_pid_ns() {
        return;
    }
    ns::enter_private_mount_ns();
    ns::mount_proc(std::path::Path::new("/proc"), c"");
    ns::drop_to_nobody();
    let member = Pid::from_raw(1);
    let unnumbered = Ok(Pid::from_raw(0));
    assert_eq!(getsid(None), unnumbered, "precondition: the caller's session");
    assert_eq!(getsid(Some(member)), unnumbered, "precondition: the member's session");
    assert_eq!(
        kill(member, Signal::SIGCONT),
        Err(Errno::EPERM),
        "precondition: the kernel refuses the member's SIGCONT"
    );

    let state = converge(
        &HostKernel,
        member.as_raw(),
        Signal::SIGCONT,
        super::Delivery {
            reach: crate::containment::unix::Reach::Group,
            session: super::caller_session(Signal::SIGCONT),
        },
        Some(&crate::test_support::stated_root::StatedRoot::unreaped()),
        &mut crate::containment::unix::KillReach::default(),
    );

    assert!(
        matches!(&state, Ok(GroupState::Refused { refused, .. }) if refused.len() == 1 && refused[0].0 == 1),
        "got {state:?}"
    );
}
