// Unit tests for process-group membership listing and the identity it carries.

use super::{members, state, GroupState, ListingFailure, Member};
#[cfg(target_os = "linux")]
use crate::containment::cgroup::test_support::pidfd_of;
use crate::error::first_os_code;
#[cfg(target_os = "linux")]
use crate::identity::{FakeKernel, UNREADABLE_STATUS_REASON};
use crate::identity::{HostKernel, Liveness, ProcessId};
use crate::test_groups::{stray_signal, Group};
use nix::sys::signal::Signal;

/// A send every member took, of a signal other than `SIGCONT`.
pub(super) const TO_THE_GROUP: super::Delivery = super::Delivery {
    reach: crate::containment::unix::Reach::Group,
    session: None,
};

fn is_alive(m: &Member) -> bool {
    matches!(m.id.is_alive(), Liveness::Alive)
}

/// The error of a listing that failed and is no refusal; `why` says what the row expected.
pub(super) fn failed(listed: Result<super::Listing, ListingFailure>, why: &str) -> std::io::Error {
    match listed {
        Err(ListingFailure::Failed(error)) => error,
        other => panic!("{why}: expected a failure that is no refusal, got {other:?}"),
    }
}

/// The `Unsupported` a refused listing's fields make; `why` says what the row expected.
#[cfg(target_os = "linux")]
fn refused(listed: Result<super::Listing, ListingFailure>, why: &str) -> crate::error::Error {
    match listed {
        Err(ListingFailure::Unsupported(refused)) => crate::error::Error::Unsupported {
            op: refused.op,
            platform: refused.platform,
            detail: refused.detail,
            source: refused.source,
        },
        other => panic!("{why}: expected a refusal, got {other:?}"),
    }
}

/// Block until `pid` has exited, leaving it UNREAPED so it is a zombie the
/// kernel still lists in its process group. `waitid(WEXITED | WNOWAIT)` is the
/// real primitive for this — nothing here is timed. `nix` does not expose
/// `waitid` on macOS (0.31 configures it out), so call `libc` directly,
/// following the same `waitid(WEXITED | WNOWAIT)` idiom `reap_now` uses in
/// `src/tokio/child.rs` — including its EINTR retry, so a stray signal to the
/// test process fails the wait, not the test.
pub(super) fn await_zombie(pid: u32) {
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    loop {
        // SAFETY: a well-formed `waitid` call; `info` is a valid, owned, zeroed
        // `siginfo_t` the kernel fills in. WNOWAIT leaves the child reapable.
        let rc = unsafe { libc::waitid(libc::P_PID, pid as libc::id_t, &mut info, libc::WEXITED | libc::WNOWAIT) };
        if rc == 0 {
            return;
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        panic!("waitid failed: {err}");
    }
}

use crate::test_child::{await_member_ready, member_command, StdChild};

/// A group we lead lists the member we put in it, with a token that resolves to Alive.
#[skuld::test]
fn members_lists_a_live_owned_group() {
    // Held for the fork itself — see `fdmarker_tests.rs`'s module docs.
    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pgid = child.id() as i32;

    let listed = members(&HostKernel, pgid).expect("list the group").members;
    let leader = listed
        .iter()
        .find(|m| m.id.pid() == child.id())
        .unwrap_or_else(|| panic!("leader {} missing from {listed:?}", child.id()));
    assert!(is_alive(leader), "a running leader's token must resolve to Alive");
}

/// Once the leader has exited unreaped, the kernel still lists it in the group,
/// and its token must resolve to Dead (zombie) — the state that makes an EPERM
/// answer meaningless.
#[skuld::test]
fn members_marks_an_unreaped_leader_as_dead() {
    use std::os::unix::process::CommandExt;
    // Held for the fork itself — see `fdmarker_tests.rs`'s module docs.
    let child = crate::test_spawn::spawn(std::process::Command::new("true").process_group(0)).expect("spawn true");
    let pid = child.id();
    await_zombie(pid);

    let listed = members(&HostKernel, pid as i32).expect("list the group").members;
    let leader = listed
        .iter()
        .find(|m| m.id.pid() == pid)
        .unwrap_or_else(|| panic!("unreaped leader {pid} missing from {listed:?}"));
    assert!(
        !is_alive(leader),
        "an exited, unreaped leader's token must resolve to Dead, not Alive"
    );

    let mut child = child;
    child.wait().expect("reap");
}

/// A pgid with no members at all lists nothing, and that is not an error. Uses `i32::MAX`
/// (2147483647), not a forward scan from the test's own pid: a forward scan would assert on
/// the exact predicate the scan itself already satisfied — a tautology proving nothing beyond
/// what the loop condition already established — AND a genuine (if narrow) check-then-act
/// gap, since the scanned range is exactly where the kernel's allocator is likely to hand out
/// a NEW pid next, including to this crate's own sibling tests, several of which spawn
/// `process_group(0)` children whose pgid == their pid. `i32::MAX` cannot collide: no real
/// pid/pgid is ever allocated anywhere near it (`kern.maxproc`/`pid_max` stay far below `2^31` on
/// every real system).
#[skuld::test]
fn members_of_an_absent_group_is_empty() {
    assert_eq!(
        members(&HostKernel, i32::MAX).expect("list an absent group").members,
        vec![]
    );
}

/// The id the listing carries equals `ProcessId::of`'s live read of the pid, so a later re-check compares like with like.
#[skuld::test]
fn members_id_matches_a_live_read_of_the_same_pid() {
    // Held for the fork itself — see `fdmarker_tests.rs`'s module docs.
    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pgid = child.id() as i32;

    let listed = members(&HostKernel, pgid).expect("list the group").members;
    let leader = listed.iter().find(|m| m.id.pid() == child.id()).expect("leader listed");
    let live = ProcessId::of(child.id()).found().expect("resolve the live leader");
    assert_eq!(leader.id, live, "listing id must match a fresh live read");
}

/// A group we own holds no refusers once SIGKILLed — and `state` really did deliver the
/// signal, not just classify: the leader is dead afterward.
#[skuld::test]
fn state_of_an_owned_group_is_cleared_and_the_signal_was_real() {
    use std::os::unix::process::ExitStatusExt;

    // Held for the fork itself — see `fdmarker_tests.rs`'s module docs.
    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pgid = child.id() as i32;
    assert!(
        matches!(
            state(
                &HostKernel,
                pgid,
                Signal::SIGKILL,
                TO_THE_GROUP,
                // Outside the group, so the leader is one of the members the pass sends to.
                Some(&crate::test_support::stated_root::StatedRoot::unreaped()),
                &mut crate::containment::unix::KillReach::default()
            ),
            GroupState::Cleared
        ),
        "a group we own must never report refusers"
    );
    let status = child.wait().expect("wait after state()'s own SIGKILL");
    // Not `!status.success()`: `Child::wait()` closes the piped stdin (see `member_command`), so
    // the leader exits non-zero on EOF even if `state()` never signalled it.
    assert_eq!(
        status.signal(),
        Some(libc::SIGKILL),
        "state() must have actually delivered SIGKILL, not just probed, got {status:?}"
    );
}

/// The members a group kill names for the wait after it leave out the root, which its owner waits for:
/// the group's leader is the root here, and its `SIGKILL` is delivered all the same.
///
/// Mutant: `converge` names every member whose resend was delivered, the root's included.
#[skuld::test]
fn a_group_kill_names_no_root_among_the_members_it_reached() {
    let (child, stdin) = crate::test_child::held_contained_blocker_without_cgroup(crate::Stdio::null());
    let root = child.proc.hold(child.pid());

    let mut killed = crate::containment::unix::KillReach::default();
    let verdict = state(
        &HostKernel,
        child.pid() as i32,
        Signal::SIGKILL,
        TO_THE_GROUP,
        Some(&root),
        &mut killed,
    );
    drop(stdin);

    assert!(matches!(verdict, GroupState::Cleared), "got {verdict:?}");
    crate::test_child::assert_killed("the root", child.wait().expect("reap"));
    assert!(
        killed.members().is_empty(),
        "the root is waited for through its owner: {killed:?}"
    );
}

/// A group whose only member is our own unreaped zombie is cleared: there is nothing left
/// running. This is the benign case macOS reports as EPERM.
#[skuld::test]
fn state_of_an_all_zombie_group_is_cleared() {
    use std::os::unix::process::CommandExt;
    // Held for the fork itself — see `fdmarker_tests.rs`'s module docs.
    let child = crate::test_spawn::spawn(std::process::Command::new("true").process_group(0)).expect("spawn true");
    let pid = child.id();
    await_zombie(pid);
    assert!(
        matches!(
            state(
                &HostKernel,
                pid as i32,
                Signal::SIGKILL,
                TO_THE_GROUP,
                Some(&crate::test_support::stated_root::StatedRoot::unreaped_leading(pid)),
                &mut crate::containment::unix::KillReach::default()
            ),
            GroupState::Cleared
        ),
        "a group holding only a zombie has nothing left to kill"
    );
    let mut child = child;
    child.wait().expect("reap");
}

/// `classify_member`'s pure decision. Only `Liveness::Dead` skips the attempt (a panicking
/// closure proves it); `Alive` AND `Unknown` both proceed to `attempt()` and take its
/// answer. An `Unknown` liveness needs a permission-denying host (`hidepid`) to occur live, so it is
/// passed in directly.
#[skuld::test]
fn classify_member_is_total_over_liveness_and_the_attempts_answer() {
    use super::{classify_member, MemberOutcome};
    use crate::identity::Liveness;

    assert!(matches!(
        classify_member(Liveness::Dead, || panic!("must not reach for Dead")),
        Some(MemberOutcome::Ended)
    ));
    for liveness in [Liveness::Alive, Liveness::Unknown] {
        assert!(classify_member(liveness, || None).is_none());
        assert!(matches!(
            classify_member(liveness, || Some(MemberOutcome::Delivered)),
            Some(MemberOutcome::Delivered)
        ));
        assert!(matches!(
            classify_member(liveness, || Some(MemberOutcome::Ended)),
            Some(MemberOutcome::Ended)
        ));
        // The cause the answer carried is the member's.
        assert!(matches!(
            classify_member(liveness, || Some(MemberOutcome::refused(cause(libc::EPERM)))),
            Some(MemberOutcome::Refused(ref why)) if first_os_code(why) == Some(libc::EPERM)
        ));
        assert!(matches!(
            classify_member(liveness, || Some(MemberOutcome::not_assessed(cause(libc::EIO)))),
            Some(MemberOutcome::NotAssessed(ref why)) if first_os_code(why) == Some(libc::EIO)
        ));
    }
}

/// An error that says what a member's signal or probe answered: the OS error `code`.
fn cause(code: i32) -> crate::error::Error {
    crate::error::Error::Io(std::io::Error::from_raw_os_error(code))
}

/// [`second_look`](super::second_look) alone, isolated from any real signal delivery: a process that refused its signal, or
/// whose `SIGKILL` was not tried, is looked at again. That failure goes only where the look finds the process exited (it
/// has ended) or outside the group (it has no outcome). No other outcome is looked at.
///
/// Mutants: a `SIGKILL` that was not tried is not followed by a look; any look clears the failure; an unread group does.
#[skuld::test]
fn a_second_look_downgrades_only_on_dead_or_outside() {
    use super::{second_look, MemberOutcome, Place};

    let failures: [fn() -> MemberOutcome; 2] = [
        || MemberOutcome::refused(cause(libc::EPERM)),
        || MemberOutcome::not_tried(cause(libc::EPERM)),
    ];
    for failure in failures {
        for place in [Place::Inside, Place::Unread(cause(libc::EACCES))] {
            let said = format!("{:?}, {place:?}", failure());
            let outcome = second_look(1, Some(failure()), || place).expect(&said);
            assert_eq!(
                std::mem::discriminant(&outcome),
                std::mem::discriminant(&failure()),
                "{said}: {outcome:?}"
            );
            let kept = outcome.into_failure().expect(&said);
            assert_eq!(first_os_code(&kept), Some(libc::EPERM), "{said}: {kept:?}");
        }
        let outcome = second_look(1, Some(failure()), || Place::Exited);
        assert!(
            matches!(outcome, Some(MemberOutcome::Ended)),
            "{:?}: {outcome:?}",
            failure()
        );
        let outcome = second_look(1, Some(failure()), || Place::Outside);
        assert!(outcome.is_none(), "{:?}: {outcome:?}", failure());
    }

    let no_recheck = || -> Place { panic!("only a refusal, or a kill that was not tried, is looked at again") };
    assert!(second_look(1, None, no_recheck).is_none());
    assert!(matches!(
        second_look(1, Some(MemberOutcome::Delivered), no_recheck),
        Some(MemberOutcome::Delivered)
    ));
    assert!(matches!(
        second_look(1, Some(MemberOutcome::Ended), no_recheck),
        Some(MemberOutcome::Ended)
    ));
    assert!(matches!(
        second_look(1, Some(MemberOutcome::not_assessed(cause(libc::EIO))), no_recheck),
        Some(MemberOutcome::NotAssessed(_))
    ));
}

/// A process's place is its group, then whether it runs: one outside the group is not asked whether it runs, one not seen
/// to have exited is in the group, and an unread group says nothing of a process that has exited.
///
/// Mutants: a process whose exit cannot be told has exited; an unread group is another group; an unread group hides the
/// exit.
#[skuld::test]
fn a_place_is_the_group_and_then_the_exit() {
    use super::Place;
    use crate::identity::Liveness::{Alive, Dead, Unknown};

    let place = |group, liveness| match Place::of(group, || liveness) {
        Place::Inside => ("inside", None),
        Place::Outside => ("outside", None),
        Place::Exited => ("exited", None),
        Place::Unread(why) => ("unread", first_os_code(&why)),
    };
    let unread = || Err(cause(libc::EACCES));
    for (group, liveness, expected) in [
        (Ok(true), Alive, ("inside", None)),
        (Ok(true), Unknown, ("inside", None)),
        (Ok(true), Dead, ("exited", None)),
        (unread(), Alive, ("unread", Some(libc::EACCES))),
        (unread(), Unknown, ("unread", Some(libc::EACCES))),
        (unread(), Dead, ("exited", None)),
    ] {
        let row = format!("{group:?}, {liveness:?}");
        assert_eq!(place(group, liveness), expected, "{row}");
    }
    let outside = Place::of(Ok(false), || panic!("a process outside is not asked whether it runs"));
    assert!(matches!(outside, Place::Outside), "{outside:?}");
}

/// `decide`'s pure priority ordering, isolated from any real listing: a known refusal beats
/// an unresolved member, which beats a clean group — and neither a refuser nor an
/// unassessable member is ever silently dropped when both are present at once.
#[skuld::test]
fn decide_prioritizes_refused_over_unassessable_over_cleared() {
    use super::{decide, GroupState};

    assert!(matches!(decide(vec![], vec![]), GroupState::Cleared));
    match decide(vec![], vec![(5, cause(libc::EIO).into())]) {
        GroupState::Unassessed { members } => {
            let pids: Vec<_> = members.iter().map(|(pid, _)| *pid).collect();
            assert_eq!(pids, [5]);
            assert_eq!(
                first_os_code(&members[0].1),
                Some(libc::EIO),
                "the member keeps its cause"
            );
        }
        other => panic!("expected Unassessed, got {other:?}"),
    }
    match decide(vec![(7, cause(libc::EPERM).into())], vec![(5, cause(libc::EIO).into())]) {
        GroupState::Refused { refused, unassessable } => {
            let pids = |members: &[(u32, std::sync::Arc<crate::error::Error>)]| {
                members.iter().map(|(pid, _)| *pid).collect::<Vec<_>>()
            };
            assert_eq!(
                pids(&refused),
                [7],
                "a known refuser must not be lost to an unassessable member"
            );
            assert_eq!(
                pids(&unassessable),
                [5],
                "the unassessable member must not be silently dropped either"
            );
            assert_eq!(first_os_code(&refused[0].1), Some(libc::EPERM));
            assert_eq!(first_os_code(&unassessable[0].1), Some(libc::EIO));
        }
        other => panic!("expected Refused, got {other:?}"),
    }
}

/// `excluded_from_sigkill_resend`'s pure predicate, isolated from any real listing or signal:
/// pid 1 is excluded regardless of `system`, a `system`-flagged pid is excluded regardless of
/// its number, and an ordinary user pid is excluded by neither rule.
#[skuld::test]
fn excluded_from_sigkill_resend_covers_pid_1_and_system_independently() {
    use super::excluded_from_sigkill_resend;

    assert!(excluded_from_sigkill_resend(1, false), "pid 1 must be excluded");
    assert!(
        excluded_from_sigkill_resend(1, true),
        "pid 1 must be excluded even if also flagged system"
    );
    assert!(
        excluded_from_sigkill_resend(12345, true),
        "a system-flagged pid other than 1 must be excluded"
    );
    assert!(
        !excluded_from_sigkill_resend(12345, false),
        "an ordinary, non-system pid must not be excluded"
    );
}

/// `term_group`'s probe path against pid 1 — the one live, unsignalable-by-an-unprivileged-
/// caller process every Unix host has. Safe to run for real: `state(pgid, SIGTERM)` on this
/// pgid only ever *probes* (`kill(pid, 0)`) because `SIGTERM` never triggers this task's
/// resend path — no signal is delivered to `launchd`/`init` or its group siblings, on any
/// host, root or not. This exercises the ACTUAL production `state` function, not a parallel
/// test-only probe. The expectation comes from POSIX (an unprivileged process may not signal
/// one owned by another user) plus the host's own answer to "who owns pid 1", and it is
/// total: a root caller, or a host where pid 1 is ours, gets the complementary assertion.
///
/// **`reachable` is asked directly of the kernel, not derived from a hand-reconstructed
/// permission rule.**
#[skuld::test]
fn term_group_probe_reports_pid_1_as_a_refuser_unless_reachable(#[fixture(stray_signal)] _stray: &Group) {
    let pgid = nix::unistd::getpgid(Some(nix::unistd::Pid::from_raw(1)))
        .expect("pid 1 has a process group")
        .as_raw();
    // SAFETY: pid 1 always exists; signal 0 sends no signal, only performs the kernel's own
    // permission check — this is the independent oracle, a syscall issued directly by the
    // test, not a call into any function this plan adds or modifies.
    let reachable = unsafe { libc::kill(1, 0) } == 0;
    match (
        state(
            &HostKernel,
            pgid,
            Signal::SIGTERM,
            TO_THE_GROUP,
            Some(&crate::test_support::stated_root::StatedRoot::unreaped()),
            &mut crate::containment::unix::KillReach::default(),
        ),
        reachable,
    ) {
        (GroupState::Refused { refused, .. }, false) => {
            assert!(
                refused.iter().any(|(pid, _)| *pid == 1),
                "pid 1 must be reported as a refuser, got {refused:?}"
            );
        }
        (GroupState::Cleared, true) => {}
        (got, reachable) => panic!("pid 1 owned by uid {}, reachable={reachable}: got {got:?}", pid1_uid()),
    }
}

/// The real uid of pid 1, read from an oracle independent of this module.
#[cfg(target_os = "linux")]
fn pid1_uid() -> u32 {
    let status = std::fs::read_to_string("/proc/1/status").expect("read /proc/1/status");
    status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .and_then(|v| v.split_whitespace().next())
        .and_then(|v| v.parse().ok())
        .expect("Uid: line in /proc/1/status")
}

/// macOS pid 1 is always `launchd`, started by the kernel as root.
#[cfg(target_os = "macos")]
fn pid1_uid() -> u32 {
    0
}

/// A member whose `pidfd_open` is refused or fails (`EMFILE`) is unassessable and nothing is sent to
/// it, by its pid or any route: without a pidfd nothing proves that its pid still names the listed
/// member, and the identity is told through a pidfd on every kernel. The log names the failure.
///
/// Mutants: the stated errno is ignored; a failed open falls back to `kill(2)` by number (the
/// member then dies, and its resend is in the log).
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_member_whose_pidfd_cannot_be_opened_is_unassessable_and_nothing_is_sent() {
    use crate::send_log::Capture;

    crate::log_capture::install();
    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let id = ProcessId::of(child.id()).found().expect("the live child resolves");

    for (errno, text) in [
        (
            rustix::io::Errno::PERM,
            "process open is not supported on linux: cosca requires pidfd_open (Linux \u{2265} 5.3), \
             refused here: pidfd_open answered EPERM",
        ),
        (rustix::io::Errno::MFILE, "pidfd_open: Too many open files"),
    ] {
        let mark = crate::log_capture::mark();
        let kernel = FakeKernel::over(&HostKernel).on_pidfd_open(child.id(), Err(errno));
        let capture = Capture::start();
        let reached = super::resend_sigkill(
            &kernel,
            id,
            Some(&crate::test_support::stated_root::StatedRoot::unreaped()),
        );

        // The member's cause is the open's error, with its errno.
        assert!(
            matches!(&reached, Some(super::MemberOutcome::NotAssessed(why)) if first_os_code(why) == Some(errno.raw_os_error())),
            "{errno}: got {reached:?}"
        );
        assert_eq!(capture.entries(), [], "{errno}: nothing was sent");
        assert!(capture.group_steps().is_empty(), "{errno}: nothing was sent by number");
        let lines = crate::log_capture::records_since_on_current_thread(mark, "could not be opened by identity");
        assert_eq!(lines.len(), 1, "{errno}: {lines:?}");
        assert_eq!(lines[0].0, log::Level::Debug, "the kill's error has it");
        assert!(lines[0].1.contains(text), "{errno}: {lines:?}");
    }
}

/// A pass reads each member through the kernel it is given. On the `/proc` path (below Linux 6.9)
/// the leader's `stat` is read by the listing, then by the member's identity, then by the look at
/// its liveness, then by the re-verify before the probe.
///
/// A re-verify that fails leaves the member unassessable, with the read's errno. Mutant: "the member
/// is re-verified through `HostKernel`": the probe reaches it and the group is `Cleared`.
#[cfg(target_os = "linux")]
#[skuld::test]
fn converge_re_verifies_a_member_through_its_kernel() {
    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pid = child.id();

    let kernel = FakeKernel::over(&HostKernel)
        .live_without_pidfs(pid, pidfd_of(pid))
        .on_read_after(&format!("{pid}/stat"), 3, Err(libc::EMFILE));
    let state = super::converge(
        &kernel,
        pid as i32,
        Signal::SIGTERM,
        TO_THE_GROUP,
        Some(&crate::test_support::stated_root::StatedRoot::unreaped()),
        &mut crate::containment::unix::KillReach::default(),
    );

    assert!(
        matches!(&state, Ok(GroupState::Unassessed { members }) if members.len() == 1
            && members[0].0 == pid
            && first_os_code(&members[0].1) == Some(libc::EMFILE)),
        "got {state:?}"
    );
}

/// What a `SIGTERM` pass over the group a live child leads says of it, and whether it was probed, where each probe is
/// refused and `re_verify` states, for the child's pid, what the re-verify meets: its read of the `stat` is the fourth,
/// and its open of the pidfd the first after the third. `root` has the group.
#[cfg(target_os = "linux")]
fn pass_re_verifying(
    re_verify: impl FnOnce(u32, FakeKernel<'static>) -> FakeKernel<'static>,
    root: crate::signal::RootState,
) -> (u32, Result<GroupState, ListingFailure>, bool) {
    use crate::send_log::{Capture, GroupStep};

    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pid = child.id();
    let kernel = re_verify(
        pid,
        FakeKernel::over(&HostKernel).live_without_pidfs(pid, pidfd_of(pid)),
    );
    let root = std::cell::Cell::new(Some(root));
    let root = crate::test_support::stated_root::StatedRoot::with_state(std::process::id(), || {
        root.take().expect("the root is checked once")
    });
    let _refusing = crate::containment::unix::fault::refuse_probes();
    let sends = Capture::start();
    let state = super::converge(
        &kernel,
        pid as i32,
        Signal::SIGTERM,
        TO_THE_GROUP,
        Some(&root),
        &mut crate::containment::unix::KillReach::default(),
    );
    let probed = sends
        .group_steps_with_probes()
        .iter()
        .any(|step| matches!(step, GroupStep::Member(..)));
    (pid, state, probed)
}

/// The error of the one member `state` could not assess, `pid`.
#[track_caller]
fn one_unassessed(state: &Result<GroupState, ListingFailure>, pid: u32) -> &crate::error::Error {
    let Ok(GroupState::Unassessed { members }) = state else {
        panic!("got {state:?}");
    };
    assert_eq!(members.iter().map(|(pid, _)| *pid).collect::<Vec<_>>(), [pid]);
    &members[0].1
}

/// A member that cannot be opened at its re-verify is not probed, and its error is the open's own, with the errno of
/// the call that failed: the `pidfd_open` itself (no descriptor free, or refused), or the `stat` read after it. A
/// `stat` that `hidepid` hides has no errno to give. The error is the answer, so nothing is logged as a warning.
///
/// Mutants: a failed open is an exit (`Cleared`); the member's error has no cause; the member's error says that no
/// signal was sent, though the group's went out; a warn says it too.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_member_that_cannot_be_opened_is_not_probed_and_its_error_is_the_opens() {
    use rustix::io::Errno;

    type ReVerify = fn(u32, FakeKernel<'static>) -> FakeKernel<'static>;
    let rows: [(&str, ReVerify, &str, Option<i32>); 4] = [
        (
            "no descriptor for the pidfd",
            |pid, host| host.on_pidfd_open_after_reads(pid, &format!("{pid}/stat"), 3, Err(Errno::MFILE)),
            "pidfd_open",
            Some(libc::EMFILE),
        ),
        (
            "a refused pidfd_open",
            |pid, host| host.on_pidfd_open_after_reads(pid, &format!("{pid}/stat"), 3, Err(Errno::PERM)),
            "requires pidfd_open",
            Some(libc::EPERM),
        ),
        (
            "no descriptor for the stat",
            |pid, host| host.on_read_after(&format!("{pid}/stat"), 3, Err(libc::EMFILE)),
            "existence query could not be read; it was not opened",
            Some(libc::EMFILE),
        ),
        (
            "a hidden stat",
            |pid, host| host.on_read_after(&format!("{pid}/stat"), 3, Err(libc::EACCES)),
            "existence query could not be read; it was not opened",
            None,
        ),
    ];
    let _no_warnings = crate::log_capture::warn_watch();
    for (row, re_verify, words, errno) in rows {
        let (pid, state, probed) = pass_re_verifying(re_verify, crate::signal::RootState::Unreaped);

        let why = one_unassessed(&state, pid);
        assert_eq!(first_os_code(why), errno, "{row}: {why:?}");
        assert!(crate::error::said(why).contains(words), "{row}: {why:?}");
        assert!(!probed, "{row}: {state:?}");
    }
}

/// The root's check comes before a member's re-verify: where both fail, the member's error is the check's.
///
/// Mutant: the member is re-verified first.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_probe_that_the_roots_check_stops_says_so_whatever_the_re_verify_would_say() {
    let (pid, state, probed) = pass_re_verifying(
        |pid, host| host.on_read_after(&format!("{pid}/stat"), 3, Err(libc::EMFILE)),
        crate::signal::RootState::Reaped,
    );

    let why = one_unassessed(&state, pid);
    assert!(why.to_string().contains("so it is not probed"), "{why:?}");
    assert_eq!(first_os_code(why), None, "{why:?}");
    assert!(!probed, "{state:?}");
}

/// A member whose pid holds another process at the re-verify is gone: it is not probed, and is no survivor.
///
/// Mutant: whatever holds the pid is probed.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_member_whose_pid_has_a_new_owner_at_the_re_verify_is_not_probed() {
    let (_, state, probed) = pass_re_verifying(
        |pid, host| {
            host.on_read_after(
                &format!("{pid}/stat"),
                3,
                Ok(&crate::test_child::stat_of_a_new_owner(pid)),
            )
        },
        crate::signal::RootState::Unreaped,
    );

    assert!(matches!(state, Ok(GroupState::Cleared)), "got {state:?}");
    assert!(!probed, "the pid's new owner was probed");
}

/// A member the kernel shows as another process (its pid's new owner) is not alive, so the pass
/// attempts nothing on it: the root is not even checked. The new owner shows from the third read of
/// the `stat`: after the scan's and the identity's. Mutant: "the liveness look reads through
/// `HostKernel`".
#[cfg(target_os = "linux")]
#[skuld::test]
fn converge_looks_at_a_members_liveness_through_its_kernel() {
    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pid = child.id();

    let kernel = FakeKernel::over(&HostKernel)
        .live_without_pidfs(pid, pidfd_of(pid))
        .on_read_after(
            &format!("{pid}/stat"),
            2,
            Ok(&crate::test_child::stat_of_a_new_owner(pid)),
        );
    let checks = std::cell::Cell::new(0);
    let root = crate::test_support::stated_root::StatedRoot::with_state(pid, || {
        checks.set(checks.get() + 1);
        crate::signal::RootState::Unreaped
    });
    let state = super::converge(
        &kernel,
        pid as i32,
        Signal::SIGTERM,
        TO_THE_GROUP,
        Some(&root),
        &mut crate::containment::unix::KillReach::default(),
    );

    assert!(matches!(state, Ok(GroupState::Cleared)), "got {state:?}");
    assert_eq!(checks.get(), 0, "nothing was attempted on a member that is not alive");
}

/// A member that refused the probe (`EPERM`) is looked at once more before it counts as a survivor,
/// through the kernel the pass reads through. Its `stat` is read by the listing, the member's
/// identity, the first look, the re-verify before the probe and then the second look, which finds
/// its pid's new owner: the member is gone. Mutant: "`second_look`'s look reads through
/// `HostKernel`": the member is still alive and the group is `Refused`.
#[cfg(target_os = "linux")]
#[skuld::test]
fn converge_looks_again_at_a_refusing_member_through_its_kernel() {
    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pid = child.id();

    let kernel = FakeKernel::over(&HostKernel)
        .live_without_pidfs(pid, pidfd_of(pid))
        .on_read_after(
            &format!("{pid}/stat"),
            4,
            Ok(&crate::test_child::stat_of_a_new_owner(pid)),
        );
    let refusing = crate::containment::unix::fault::refuse_probes();
    let state = super::converge(
        &kernel,
        pid as i32,
        Signal::SIGTERM,
        TO_THE_GROUP,
        Some(&crate::test_support::stated_root::StatedRoot::unreaped()),
        &mut crate::containment::unix::KillReach::default(),
    );
    drop(refusing);

    assert!(matches!(state, Ok(GroupState::Cleared)), "got {state:?}");
}

/// An observed `EPERM` stands where the second look cannot read the member's group: its `stat` read
/// fails, or the record has no parseable group. Mutant: such a read counts as the member having left.
#[cfg(target_os = "linux")]
#[skuld::test]
fn converge_keeps_a_refusing_member_whose_group_the_second_look_cannot_read() {
    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pid = child.id();
    let no_group = own_stat_with(pid, GROUP, "?");

    for answer in [Err(libc::EMFILE), Ok(&no_group[..])] {
        let kernel = FakeKernel::over(&HostKernel)
            .live_without_pidfs(pid, pidfd_of(pid))
            .on_read_after(&format!("{pid}/stat"), 4, answer);
        let state = refused_sigterm_pass(&kernel, pid);

        assert!(
            matches!(&state, Ok(GroupState::Refused { refused, .. }) if refused.len() == 1 && refused[0].0 == pid),
            "{answer:?}: got {state:?}"
        );
    }
}

/// `tail`'s index, in a `stat` record after the command, of field 3, the state.
#[cfg(target_os = "linux")]
const STATE: usize = 0;
/// `tail`'s index of field 5, the process group.
#[cfg(target_os = "linux")]
const GROUP: usize = 2;

/// The live `pid`'s own `stat` record, with `value` for the field at `index` after the command.
#[cfg(target_os = "linux")]
fn own_stat_with(pid: u32, index: usize, value: &str) -> Vec<u8> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).expect("the live pid's stat");
    let (head, tail) = stat.rsplit_once(')').expect("stat names its command in parentheses");
    let mut fields: Vec<&str> = tail.split_whitespace().collect();
    fields[index] = value;
    format!("{head}) {}\n", fields.join(" ")).into_bytes()
}

/// A `SIGTERM` pass over the group `pid` leads, through `kernel`, in which every member's probe is refused.
#[cfg(target_os = "linux")]
fn refused_sigterm_pass(kernel: &FakeKernel<'_>, pid: u32) -> Result<GroupState, ListingFailure> {
    let _refusing = crate::containment::unix::fault::refuse_probes();
    super::converge(
        kernel,
        pid as i32,
        Signal::SIGTERM,
        TO_THE_GROUP,
        Some(&crate::test_support::stated_root::StatedRoot::unreaped()),
        &mut crate::containment::unix::KillReach::default(),
    )
}

/// A refuser that the second look finds in the group under its own identity, but no longer running (a zombie), is
/// not a survivor. Mutant: the second look takes a member in the group to be running.
#[cfg(target_os = "linux")]
#[skuld::test]
fn converge_clears_a_refusing_member_the_second_look_finds_dead() {
    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pid = child.id();
    let zombie = own_stat_with(pid, STATE, "Z");
    let kernel = FakeKernel::over(&HostKernel)
        .live_without_pidfs(pid, pidfd_of(pid))
        .on_read_after(&format!("{pid}/stat"), 4, Ok(&zombie));

    let state = refused_sigterm_pass(&kernel, pid);

    assert!(matches!(state, Ok(GroupState::Cleared)), "got {state:?}");
}

/// A refuser whose group the second look cannot read (`EMFILE`), and that then reads as a zombie, is not a survivor.
/// Mutant: an unread group keeps the refusal without asking whether the member runs.
#[cfg(target_os = "linux")]
#[skuld::test]
fn converge_clears_a_refusing_zombie_whose_group_the_second_look_cannot_read() {
    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pid = child.id();
    let zombie = own_stat_with(pid, STATE, "Z");
    let path = format!("{pid}/stat");
    let kernel = FakeKernel::over(&HostKernel)
        .live_without_pidfs(pid, pidfd_of(pid))
        .on_read_after(&path, 4, Err(libc::EMFILE))
        .on_read_after(&path, 5, Ok(&zombie));

    let state = refused_sigterm_pass(&kernel, pid);

    assert!(matches!(state, Ok(GroupState::Cleared)), "got {state:?}");
}

/// A refuser that the second look finds under its own identity in another group has left the tree, whatever the
/// signal. Mutant: a member in another group keeps the refusal.
#[cfg(target_os = "linux")]
#[skuld::test]
fn converge_clears_a_refusing_member_the_second_look_finds_in_another_group() {
    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pid = child.id();
    let elsewhere = own_stat_with(pid, GROUP, &(pid + 1).to_string());
    let kernel = FakeKernel::over(&HostKernel)
        .live_without_pidfs(pid, pidfd_of(pid))
        .on_read_after(&format!("{pid}/stat"), 4, Ok(&elsewhere));

    let state = refused_sigterm_pass(&kernel, pid);

    assert!(matches!(state, Ok(GroupState::Cleared)), "got {state:?}");
}

/// The second look tells a pid that another process of the group now holds (outside the tree) from the listed
/// member that has died (in the group, not running). Mutant: any process in the group under the pid counts as the
/// member.
#[cfg(target_os = "linux")]
#[skuld::test]
fn second_look_tells_a_new_owner_of_the_pid_from_a_dead_member() {
    use super::{member_place, Place};

    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pid = child.id();
    let id = crate::identity::ticks_id(pid);
    let path = format!("{pid}/stat");

    let new_owner = crate::test_child::stat_of_a_new_owner(pid);
    let kernel = crate::identity::ticks_host(pid).on_read(&path, Ok(&new_owner));
    let look = member_place(&kernel, id, pid as i32);
    assert!(matches!(look, Place::Outside), "a new owner: {look:?}");

    let zombie = own_stat_with(pid, STATE, "Z");
    let kernel = crate::identity::ticks_host(pid).on_read(&path, Ok(&zombie));
    let look = member_place(&kernel, id, pid as i32);
    assert!(matches!(look, Place::Exited), "a dead member: {look:?}");
}

/// A member whose pid another process takes while the second look reads its `stat` is no survivor, on that read
/// alone: every later open of the pid fails here (`EMFILE`) and its number stays in the group, which would keep the
/// refusal.
///
/// Mutant: `member_place` asks `group_member` about whoever holds the number.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_member_whose_pid_is_taken_during_the_second_looks_stat_read_is_no_survivor() {
    use super::{member_place, second_look, MemberOutcome};
    use rustix::io::Errno;
    use rustix::process::{Pid, PidfdFlags};

    const PID: u32 = 4242;
    const STAT: &str = "4242/stat";
    let id = ProcessId::from_parts_for_test(PID, crate::identity::Key::Pidfs(100));

    // The read shows it in one of two ways: it fails with `ESRCH` while `kill(pid, 0)` finds a task, or the pid
    // opens as another inode after it, whether or not it gave a `stat`. The second column counts the opens made
    // until then.
    let ways: [(Result<&[u8], i32>, usize); 3] = [
        (Err(libc::ESRCH), 1),
        (Ok(b"4242 (x) S 1 4242"), 2),
        (Err(libc::ENOENT), 2),
    ];
    for (read, opens) in ways {
        let (pidfd, _writer) = std::io::pipe().expect("a pipe");
        let kernel = FakeKernel::over(&HostKernel)
            .same_view()
            .on_read(STAT, read)
            .on_pidfd_open(PID, Ok(pidfd.into()))
            .on_pidfs_ino(PID, Ok(Some(100)))
            .on_pidfs_ino_after_read(PID, STAT, Ok(Some(101)))
            .on_signal_probe(Pid::from_raw(PID as i32).expect("not zero"), Ok(()))
            .on_pidfd_open_flags_after_opens(PID, PidfdFlags::empty(), opens, Err(Errno::MFILE))
            .on_process_group(PID, Ok(PID as i32));

        let refusal = MemberOutcome::Refused(cause(libc::EPERM).into());
        let outcome = second_look(PID, Some(refusal), || member_place(&kernel, id, PID as i32));

        assert!(outcome.is_none(), "{read:?}: {outcome:?}");
    }
}

/// A pass lists the group through the kernel it is given, and a member's identity is made by
/// opening its pidfd: where that kernel fails the open, the member is unassessed, and nothing
/// is sent. Mutant: "`converge` hands `HostKernel` to the listing": the open succeeds and the kill
/// goes through the pidfd.
#[cfg(target_os = "linux")]
#[skuld::test]
fn converge_sigkill_lists_through_its_kernel_and_sends_nothing_when_a_pidfd_cannot_be_opened() {
    use crate::send_log::Capture;

    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pid = child.id();

    let kernel = FakeKernel::over(&HostKernel).on_pidfd_open(pid, Err(rustix::io::Errno::MFILE));
    let capture = Capture::start();
    let state = super::converge(
        &kernel,
        pid as i32,
        Signal::SIGKILL,
        TO_THE_GROUP,
        Some(&crate::test_support::stated_root::StatedRoot::unreaped()),
        &mut crate::containment::unix::KillReach::default(),
    );
    let sent = (capture.group_steps(), capture.entries());
    drop(capture);

    assert!(
        matches!(&state, Ok(GroupState::Unassessed { members }) if members.len() == 1
            && members[0].0 == pid
            && first_os_code(&members[0].1) == Some(libc::EMFILE)),
        "got {state:?}"
    );
    assert!(sent.0.is_empty() && sent.1.is_empty(), "nothing was sent: {sent:?}");
}

/// macOS: the `SIGKILL` resend to a member whose exit has begun (`killpg` just killed it) can be
/// answered `EPERM` by the token send, while the member is not yet a zombie. The member is not a
/// survivor: the group is `Cleared`, and the member is one the kill's wait goes on to wait for.
/// `P_LEXIT` is never cleared, so every flavor-13 read of the member, the listing's too, shows the exit.
///
/// Mutant: the `EPERM` is surfaced raw, so the member is a confirmed survivor.
#[cfg(target_os = "macos")]
#[skuld::test]
fn converge_clears_a_member_whose_exit_began_when_the_resend_was_refused() {
    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pid = child.id();

    let kernel = crate::identity::FakeKernel::over(&HostKernel)
        .on_every_short_bsd(pid, move || Ok(crate::identity::short_info_with_exit(pid, true)));
    let refused = crate::signal::seams::refuse_kills();
    let mut killed = crate::containment::unix::KillReach::default();
    let state = super::converge(
        &kernel,
        pid as i32,
        Signal::SIGKILL,
        TO_THE_GROUP,
        Some(&crate::test_support::stated_root::StatedRoot::unreaped()),
        &mut killed,
    );
    drop(refused);

    assert!(matches!(state, Ok(GroupState::Cleared)), "got {state:?}");
    assert_eq!(killed.members().iter().map(|id| id.pid()).collect::<Vec<_>>(), [pid]);
}

/// The same refusal from a member whose exit has not begun is a live refuser: the kill's record has the refusal,
/// after a read of the member's record that found the exit not begun.
///
/// Mutants: any `EPERM` from the resend is read as an exit; the `EPERM` is surfaced without the read.
#[cfg(target_os = "macos")]
#[skuld::test]
fn converge_refuses_a_member_whose_resend_was_refused_with_no_exit_begun() {
    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pid = child.id();

    let kernel = crate::identity::FakeKernel::over(&HostKernel)
        .on_every_short_bsd(pid, move || Ok(crate::identity::short_info_with_exit(pid, false)));
    let refused = crate::signal::seams::refuse_kills();
    let mut killed = crate::containment::unix::KillReach::default();
    let state = super::converge(
        &kernel,
        pid as i32,
        Signal::SIGKILL,
        TO_THE_GROUP,
        Some(&crate::test_support::stated_root::StatedRoot::unreaped()),
        &mut killed,
    );
    drop(refused);

    assert!(matches!(state, Ok(GroupState::Cleared)), "the record has it: {state:?}");
    assert!(
        matches!(killed.outcomes.as_slice(), [(name, Some(super::MemberOutcome::Refused(_)))] if name.pid() == pid),
        "got {killed:?}"
    );
    // The listing's read, the read after the refused resend, and the survivor's recheck: its group read and its
    // liveness read.
    assert_eq!(
        kernel.record_reads(pid),
        4,
        "the refused resend is followed by a read of the exit"
    );
}

/// A member that is a live non-leader thread is `Unknown`, with a debug record naming that cause, and is
/// never signalled by its number (a `kill` on a tid signals its whole thread group).
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_live_non_leader_thread_member_is_unknown_and_never_falls_back_to_kill() {
    crate::log_capture::install();

    let (tid_tx, tid_rx) = std::sync::mpsc::channel();
    let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
    let worker = std::thread::spawn(move || {
        // SAFETY: SYS_gettid takes no arguments and always succeeds.
        tid_tx.send(unsafe { libc::syscall(libc::SYS_gettid) } as u32).unwrap();
        _ = stop_rx.recv();
    });
    let tid = tid_rx.recv().unwrap();
    let id = ProcessId::of(tid).found().expect("the live worker's tid resolves");
    let mark = crate::log_capture::mark();

    // A thread that leads no group opens only with `PIDFD_THREAD`, and its leader-style open answers
    // `ENOENT` (Linux 6.16+); the retry goes to the real kernel.
    let kernel = crate::identity::FakeKernel::over(&crate::identity::HostKernel).on_pidfd_open_flags(
        tid,
        rustix::process::PidfdFlags::empty(),
        Err(rustix::io::Errno::NOENT),
    );
    let reached = super::resend_sigkill(
        &kernel,
        id,
        Some(&crate::test_support::stated_root::StatedRoot::unreaped()),
    );

    assert!(
        matches!(&reached, Some(super::MemberOutcome::NotAssessed(why))
            if matches!(**why, crate::error::Error::NotThreadGroupLeader { .. })),
        "got {reached:?}"
    );
    assert_eq!(
        crate::log_capture::levels_since(mark, &format!("pid {tid} is a live thread, not a thread-group leader")),
        vec![log::Level::Debug]
    );
    _ = stop_tx.send(());
    worker.join().unwrap();
}

/// What `resend_sigkill` answers for a live member whose send the kernel answers as `errno` (`None`:
/// a real send, which ends the member).
fn resend_answer(errno: Option<i32>) -> Option<super::MemberOutcome> {
    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let id = ProcessId::of(child.id()).found().expect("the live member resolves");
    let answering = errno.map(crate::signal::seams::fail_kills_with);
    let reached = super::resend_sigkill(
        &HostKernel,
        id,
        Some(&crate::test_support::stated_root::StatedRoot::unreaped()),
    );
    drop(answering);
    reached
}

/// The send's answer is the member's: delivered, or already gone, reached it; `EPERM` is a confirmed
/// refusal; any other errno says nothing about the member. `ESRCH` through a Linux pidfd is a gone
/// member; through a macOS token, from a member that still holds its pid, it is an exit that has begun,
/// which the kill waits for. Mutants: "`EPERM` is `NotAssessed`", "another errno is `Refused`", "`Gone` is
/// `NotAssessed`", "a begun exit is `Ended`".
#[skuld::test]
fn a_resends_answer_is_the_members_outcome() {
    use super::MemberOutcome;
    use crate::containment::treewalk::KillOutcome;
    use crate::signal::Sent;

    assert!(
        matches!(resend_answer(None), Some(MemberOutcome::Delivered)),
        "delivered"
    );
    #[cfg(target_os = "linux")]
    assert!(
        matches!(resend_answer(Some(libc::ESRCH)), Some(MemberOutcome::Ended)),
        "gone"
    );
    #[cfg(target_os = "macos")]
    assert!(
        matches!(resend_answer(Some(libc::ESRCH)), Some(MemberOutcome::Delivered)),
        "exit begun"
    );
    assert!(
        matches!(
            MemberOutcome::of_kill(1, KillOutcome::of(Ok(Sent::Gone))),
            MemberOutcome::Ended
        ),
        "gone"
    );
    assert!(
        matches!(
            MemberOutcome::of_kill(1, KillOutcome::of(Ok(Sent::Exited { seen: false }))),
            MemberOutcome::Delivered
        ),
        "exited, not reaped"
    );
    assert!(
        matches!(
            MemberOutcome::of_kill(1, KillOutcome::NotOpened(cause(libc::EPERM))),
            MemberOutcome::NotAssessed(ref why) if first_os_code(why) == Some(libc::EPERM)
        ),
        "not opened, whatever the errno"
    );
    // A refusal and an anomalous answer keep the error the send answered.
    assert!(
        matches!(resend_answer(Some(libc::EPERM)), Some(MemberOutcome::Refused(ref why)) if first_os_code(why) == Some(libc::EPERM)),
        "EPERM"
    );
    assert!(
        matches!(resend_answer(Some(libc::EIO)), Some(MemberOutcome::NotAssessed(ref why)) if first_os_code(why) == Some(libc::EIO)),
        "EIO"
    );
}

/// A member that could not be opened was sent nothing, and its debug line says so. Mutant: "it shares the line of a send
/// that was answered".
#[skuld::test]
fn the_line_of_a_member_that_could_not_be_opened_says_it_was_sent_nothing() {
    use super::MemberOutcome;
    use crate::containment::treewalk::KillOutcome;

    crate::log_capture::install();
    let mark = crate::log_capture::mark();

    MemberOutcome::of_kill(7, KillOutcome::NotOpened(cause(libc::EMFILE)));

    let lines = crate::log_capture::records_since_on_current_thread(mark, "");
    let why = std::io::Error::from_raw_os_error(libc::EMFILE).to_string();
    assert!(
        matches!(lines.as_slice(), [(log::Level::Debug, line)]
            if line.contains("pid 7 could not be opened, and was sent nothing") && line.contains(&why)),
        "{lines:?}"
    );
}

/// A probe's answer is the member's: one that takes signal 0 is delivered, and one that has gone (`ESRCH`) has ended.
/// The second look would find a gone member ended too, so only the probe's own answer tells the two apart. Mutant:
/// "`ESRCH` is `Refused`".
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_probes_answer_is_the_members_outcome() {
    use super::MemberOutcome;
    use crate::containment::unix::Sys;
    use std::os::fd::AsFd as _;

    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pid = child.id();
    let pidfd = pidfd_of(pid);
    let pass = super::Pass {
        kernel: &HostKernel,
        pgid: pid as i32,
        signal: Signal::SIGTERM,
        delivery: TO_THE_GROUP,
        root: None,
    };
    let probe = || super::probed(&pass, pid, Sys::Pidfd(pidfd.as_fd(), 0));

    let running = probe();
    child.kill().expect("end the member");
    child.wait().expect("reap the member");
    let reaped = probe();
    assert!(matches!(running, MemberOutcome::Delivered), "running: {running:?}");
    assert!(matches!(reaped, MemberOutcome::Ended), "reaped: {reaped:?}");
}

/// Passes of one kill over one member: it is sent one `SIGKILL` in the whole kill, whatever the first send answered,
/// the kill's record keeps it over each later pass, and an exit seen later ends it. The wait is for a member whose
/// kill was delivered, once.
///
/// Mutants: a later pass sends to a member that refused, to one whose send failed, or to one that was reached; a refusal
/// is forgotten by a later pass's answer; an exited member still refuses; the wait names the member twice.
#[skuld::test]
fn a_member_is_sent_one_kill_in_all_the_passes_of_a_kill() {
    use super::MemberOutcome;

    let entry = |killed: &crate::containment::unix::KillReach| match killed.outcomes.as_slice() {
        [(_, Some(MemberOutcome::Refused(_)))] => "refused",
        [(_, Some(MemberOutcome::NotAssessed(_)))] => "not assessed",
        [(_, Some(MemberOutcome::Delivered))] => "delivered",
        [(_, Some(MemberOutcome::Ended))] => "ended",
        _ => "another record",
    };
    for (answer, found, after_exit) in [
        (Some(libc::EPERM), "refused", "ended"),
        (Some(libc::EIO), "not assessed", "ended"),
        (None, "delivered", "delivered"),
    ] {
        let mut child = StdChild::spawn(&mut member_command(0));
        await_member_ready(&mut child);
        let pid = child.id();
        let id = ProcessId::of(pid).found().expect("the live member resolves");
        let mut killed = crate::containment::unix::KillReach::default();
        let mut pass = |answer: Option<i32>| {
            let _answering = answer.map(crate::signal::seams::fail_kills_with);
            let state = super::converge(
                &HostKernel,
                pid as i32,
                Signal::SIGKILL,
                TO_THE_GROUP,
                Some(&crate::test_support::stated_root::StatedRoot::unreaped()),
                &mut killed,
            );
            assert!(matches!(state, Ok(GroupState::Cleared)), "the record has it: {state:?}");
            entry(&killed)
        };
        let sends = crate::send_log::Capture::start();

        assert_eq!(pass(answer), found);
        // Its send would now be taken.
        assert_eq!(pass(None), found, "a later pass");
        child.kill().expect("end the member");
        await_zombie(pid);
        assert_eq!(pass(None), after_exit, "after its exit");

        assert_eq!(sends.killed_pids(), [pid], "{answer:?}");
        let waited: &[_] = if answer.is_none() { &[id.into()] } else { &[] };
        assert_eq!(killed.members(), waited, "{answer:?}");
    }
}

/// A member whose send was not made, since the root's check failed right before it, is recorded as not tried, and
/// a later pass of the same kill whose check holds sends it its one kill. The kill's error has the cause, so its log is
/// no warn.
///
/// Mutants: a failed check is recorded as a send that was tried (the later pass sends nothing); it is recorded as a kill
/// delivered; the failed check is warned of.
#[skuld::test]
fn a_member_not_tried_is_sent_its_kill_by_a_later_pass() {
    use super::MemberOutcome;
    use crate::signal::RootState;
    use crate::test_support::stated_root::StatedRoot;

    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pid = child.id();
    let id = ProcessId::of(pid).found().expect("the live member resolves");
    let reaped = StatedRoot::with_state(pid, || RootState::Reaped);
    let mut killed = crate::containment::unix::KillReach::default();
    let sends = crate::send_log::Capture::start();
    crate::log_capture::install();
    let mark = crate::log_capture::mark();

    let not_made = super::resend_sigkill(&HostKernel, id, Some(&reaped));
    assert_eq!(
        crate::log_capture::levels_since(mark, &format!("so pid {pid} is not resent SIGKILL")),
        [log::Level::Debug]
    );
    assert!(matches!(not_made, Some(MemberOutcome::NotTried(_))), "{not_made:?}");
    killed.send_to(id.into(), || false, || not_made);
    assert_eq!(sends.entries(), []);
    let state = super::converge(
        &HostKernel,
        pid as i32,
        Signal::SIGKILL,
        TO_THE_GROUP,
        Some(&StatedRoot::unreaped()),
        &mut killed,
    );

    assert!(matches!(state, Ok(GroupState::Cleared)), "got {state:?}");
    assert_eq!(sends.killed_pids(), [pid]);
    assert_eq!(killed.members(), [id.into()]);
}

// Checked /proc view (Linux) =====

/// An outer namespace's `/proc` lists another namespace's processes: their pgids mean nothing
/// here, so the listing is an error naming the view, never an answer about `pgid`. Mutant:
/// "scan `/proc` by path whatever the view".
#[cfg(target_os = "linux")]
#[skuld::test]
fn members_is_an_error_when_the_proc_view_is_diverged() {
    let kernel = FakeKernel::over(&HostKernel).diverged_view();
    let err = failed(members(&kernel, i32::MAX), "a diverged view lists nothing");
    assert!(err.to_string().contains("outer pid namespace"), "{err}");
}

#[cfg(target_os = "linux")]
#[skuld::test]
fn members_is_an_error_naming_the_cause_when_the_proc_view_is_unassessable() {
    let kernel = FakeKernel::over(&HostKernel).unreadable_view();
    let err = failed(members(&kernel, i32::MAX), "an unassessable view lists nothing");
    assert!(err.to_string().contains(UNREADABLE_STATUS_REASON), "{err}");
    // The view's read error is the source, with its code, and not repeated in the text.
    assert_eq!(first_os_code(&err), Some(libc::EIO), "{err:?}");
    let os_error = std::io::Error::from_raw_os_error(libc::EIO).to_string();
    assert!(!err.to_string().contains(&os_error), "{err}");
}

// Per-pid stat read failures =====

/// The pid the stat rows list and read.
#[cfg(target_os = "linux")]
const PID: u32 = 4242;

/// `/proc` lists `PID` alone and its `stat` read fails with the raw `errno`, while the checked directory still
/// answers: under `EPERM` that is `hidepid=1` hiding another user's process. The pidfd opens, and its inode is
/// `ino` (`None`: before Linux 6.9). The pid's group is each test's to state.
#[cfg(target_os = "linux")]
fn scan_cannot_read(errno: i32, ino: Option<u64>) -> (FakeKernel<'static>, std::io::PipeWriter) {
    let (reader, writer) = std::io::pipe().expect("a pipe");
    let kernel = FakeKernel::listing_unreadable_pid(&HostKernel, PID, errno)
        .on_read("self/stat", Ok(b""))
        .on_signal_probe(
            rustix::process::Pid::from_raw(PID as i32).expect("a pid"),
            Err(rustix::io::Errno::PERM),
        )
        .on_pidfs_kept(Some(ino.is_some()))
        .on_pidfd_open(PID, Ok(reader.into()))
        .on_pidfs_ino(PID, Ok(ino));
    (kernel, writer)
}

/// `PID`, told by its pidfd's inode 100.
#[cfg(target_os = "linux")]
fn member_by_pidfd() -> Member {
    Member {
        id: ProcessId::from_parts_for_test(PID, crate::identity::Key::Pidfs(100)),
        system: false,
    }
}

/// The one pid a listing with no member could not read, with its error; `why` says what the row expected.
#[cfg(target_os = "linux")]
fn unreadable(listed: Result<super::Listing, ListingFailure>, why: &str) -> crate::error::Error {
    let listed = listed.unwrap_or_else(|e| panic!("{why}: the listing failed: {e:?}"));
    assert!(listed.members.is_empty(), "{why}: {listed:?}");
    let [(PID, _)] = &listed.unreadable[..] else {
        panic!("{why}: expected pid {PID} alone as unreadable, got {listed:?}");
    };
    assert!(listed.numbered.is_empty(), "{why}: {listed:?}");
    let mut unreadable = listed.unreadable;
    unreadable.remove(0).1
}

/// The one pid a listing found in the group by its number alone, with the error that says why it has no identity;
/// `why` says what the row expected.
#[cfg(target_os = "linux")]
fn numbered(listed: Result<super::Listing, ListingFailure>, why: &str) -> crate::error::Error {
    let listed = listed.unwrap_or_else(|e| panic!("{why}: the listing failed: {e:?}"));
    assert!(
        listed.members.is_empty() && listed.unreadable.is_empty(),
        "{why}: {listed:?}"
    );
    let [super::NumberedMember { pid: PID, .. }] = &listed.numbered[..] else {
        panic!("{why}: expected pid {PID} alone by its number, got {listed:?}");
    };
    let mut numbered = listed.numbered;
    numbered.remove(0).why
}

/// A listing that names nothing; `why` says what the row expected.
#[cfg(target_os = "linux")]
#[track_caller]
fn assert_lists_nothing(listed: Result<super::Listing, ListingFailure>, why: &str) {
    let listed = listed.unwrap_or_else(|e| panic!("{why}: the listing failed: {e:?}"));
    assert!(
        listed.members.is_empty() && listed.numbered.is_empty() && listed.unreadable.is_empty(),
        "{why}: {listed:?}"
    );
}

/// A listed pid that a `stat` read finds gone (`ENOENT`, `ESRCH`) is no member, and its number is not asked for
/// its group. Mutant: "every failed read asks by the number".
#[cfg(target_os = "linux")]
#[skuld::test]
fn members_excludes_a_pid_whose_stat_read_says_it_is_gone() {
    for errno in [libc::ENOENT, libc::ESRCH] {
        let (kernel, _writer) = scan_cannot_read(errno, Some(100));
        let kernel = kernel.on_process_group(PID, Ok(1234));
        assert_lists_nothing(members(&kernel, 1234), &format!("{errno}"));
    }
}

/// A pid whose `stat` cannot be read, though it is not gone, is a member when its number is in the group and its
/// pidfd tells its identity: `hidepid=1` hides it (`EPERM`, `EACCES`), a mount covers it, or no descriptor was
/// free. Mutants: "a hidden pid is excluded"; "a failed read fails the listing".
#[cfg(target_os = "linux")]
#[skuld::test]
fn members_lists_a_pid_proc_does_not_show_by_its_number_and_its_pidfd() {
    for errno in [libc::EPERM, libc::EACCES, libc::EXDEV, libc::EMFILE] {
        let (kernel, _writer) = scan_cannot_read(errno, Some(100));
        let kernel = kernel.on_process_group(PID, Ok(1234));
        let listed = members(&kernel, 1234).unwrap_or_else(|e| panic!("{errno}: a member: {e:?}"));
        assert_eq!(listed.members, [member_by_pidfd()], "{errno}: {listed:?}");
        assert!(
            listed.numbered.is_empty() && listed.unreadable.is_empty(),
            "{errno}: {listed:?}"
        );
    }
}

/// Before Linux 6.9 a pid whose `stat` cannot be read has no identity. One in the group is listed by its number,
/// with the read's errno. Mutants: "a member with no identity is excluded"; "it is unreadable"; "its error drops the
/// errno".
#[cfg(target_os = "linux")]
#[skuld::test]
fn members_lists_a_pid_proc_does_not_show_by_its_number_alone_where_pidfds_have_no_inode() {
    for errno in [libc::EPERM, libc::EACCES, libc::EXDEV, libc::EMFILE] {
        let (kernel, _writer) = scan_cannot_read(errno, None);
        let kernel = kernel.on_process_group(PID, Ok(1234));
        let why = numbered(members(&kernel, 1234), "a member with no identity");
        assert_eq!(first_os_code(&why), Some(errno), "{errno}: {why:?}");
        let text = crate::error::said(&why);
        assert!(text.contains(&format!("pid {PID}")), "{errno}: {text}");
        if errno == libc::EXDEV {
            assert!(text.contains("beyond a mount"), "{text}");
        }
    }
}

/// A pid whose `stat` cannot be read is no member when its number is in another group or free, and it is not
/// opened: every other user's process is such a pid under `hidepid=1`. Mutant: "an unread pid is unreadable
/// whatever its group".
#[cfg(target_os = "linux")]
#[skuld::test]
fn members_excludes_a_pid_proc_does_not_show_that_is_not_in_the_group() {
    for errno in [libc::EPERM, libc::EMFILE] {
        for group in [Ok(99), Err(rustix::io::Errno::SRCH)] {
            let (kernel, _writer) = scan_cannot_read(errno, None);
            let kernel = kernel.on_process_group(PID, group);
            assert_lists_nothing(members(&kernel, 1234), &format!("{errno}, {group:?}"));
            assert_eq!(kernel.pidfds_opened(), 0, "{errno}, {group:?}");
        }
    }
}

/// The group is asked again once the identity is made: a pid that left the group, or was freed, between is no
/// member, since the identity may be of a process that took the number outside the group. Mutant: "the group is
/// asked once".
#[cfg(target_os = "linux")]
#[skuld::test]
fn members_excludes_a_pid_proc_does_not_show_that_left_before_its_identity_was_made() {
    for later in [Ok(99), Err(rustix::io::Errno::SRCH)] {
        let (kernel, _writer) = scan_cannot_read(libc::EPERM, Some(100));
        let kernel = kernel
            .on_process_group(PID, Ok(1234))
            .on_process_group_after(PID, 1, later);
        assert_lists_nothing(members(&kernel, 1234), &format!("{later:?}"));
    }
}

/// A pid whose `stat` and group the host both refuses to tell is skipped, and not opened: a security policy answers
/// so for every process of another domain. Mutant: "a refused ask is unreadable".
#[cfg(target_os = "linux")]
#[skuld::test]
fn members_skips_a_pid_whose_stat_and_group_the_host_both_refuses() {
    use rustix::io::Errno;

    for errno in [libc::EPERM, libc::EACCES] {
        for refusal in [Errno::ACCESS, Errno::PERM] {
            let (kernel, _writer) = scan_cannot_read(errno, Some(100));
            let kernel = kernel.on_process_group(PID, Err(refusal));
            assert_lists_nothing(members(&kernel, 1234), &format!("{errno}, {refusal:?}"));
            assert_eq!(kernel.pidfds_opened(), 0, "{errno}, {refusal:?}");
        }
    }
}

/// A pid whose group cannot be asked is unreadable where the host did not refuse its `stat` too: the scan's read
/// failed for want of a descriptor or a device, or the scan showed the pid in the group. Mutant: "every refused ask
/// is skipped".
#[cfg(target_os = "linux")]
#[skuld::test]
fn members_names_a_pid_whose_group_is_refused_and_whose_stat_is_not_as_unreadable() {
    for errno in [libc::EMFILE, libc::EIO, libc::EXDEV] {
        let refused = Err(rustix::io::Errno::ACCESS);

        let (kernel, _writer) = scan_cannot_read(errno, Some(100));
        let kernel = kernel.on_process_group(PID, refused);
        let why = unreadable(members(&kernel, 1234), "the scan's read failed");
        assert_eq!(first_os_code(&why), Some(errno), "the scan's read: {why:?}");

        let (kernel, _writer) = scan_shows_group_1234();
        let kernel = kernel
            .on_pidfs_kept(Some(true))
            .on_signal_probe(rustix::process::Pid::from_raw(PID as i32).expect("a pid"), Ok(()))
            .on_read_after(&format!("{PID}/stat"), 1, Err(errno))
            .on_process_group(PID, refused);
        let why = unreadable(members(&kernel, 1234), "the pid's own read failed");
        assert_eq!(first_os_code(&why), Some(errno), "the pid's own read: {why:?}");
    }
}

/// A pid found in the group by its number, whose group is refused when it is asked again for its identity, is
/// unreadable: it was in the group. Mutant: "a failed ask for the group is another group".
#[cfg(target_os = "linux")]
#[skuld::test]
fn members_names_a_pid_whose_group_is_refused_after_a_yes_as_unreadable() {
    let (kernel, _writer) = scan_cannot_read(libc::EPERM, Some(100));
    let kernel = kernel
        .on_process_group(PID, Ok(1234))
        .on_process_group_after(PID, 1, Err(rustix::io::Errno::ACCESS));
    let why = unreadable(members(&kernel, 1234), "a pid of unknown group");
    assert_eq!(first_os_code(&why), Some(libc::EPERM), "{why:?}");
}

/// `EPERM` whose re-check of the checked directory fails without refusing is the re-check's own error,
/// with the pid's `EPERM` kept as a second cause. Mutant: "the pid's `EPERM` is dropped".
#[cfg(target_os = "linux")]
#[skuld::test]
fn members_keeps_the_pids_eperm_when_the_checked_directory_fails_without_refusing() {
    let (kernel, _writer) = scan_cannot_read(libc::EPERM, None);
    let kernel = kernel
        .on_process_group(PID, Ok(1234))
        .on_read("self/stat", Err(libc::EMFILE));
    let err = numbered(
        members(&kernel, 1234),
        "a member whose stat is refused and whose re-check fails",
    );
    let text = crate::error::said(&err);
    assert!(text.contains("re-check of self/stat failed"), "{text}");
    let members = crate::error::several_in(&err).unwrap_or_else(|| panic!("a list of both failures: {text}"));
    let codes: Vec<_> = members.iter().map(|m| first_os_code(*m)).collect();
    assert_eq!(codes, [Some(libc::EMFILE), Some(libc::EPERM)], "{text}");
}

/// An `openat2` refused after the view opened (a seccomp filter installed mid-scan) is the same host
/// condition as a refused view-open: a [`ListingFailure::Unsupported`] naming `openat2`, with the refusing
/// errno as the source and the pid's own failure, which names the pid, as a second cause when the
/// refusal is the directory's. The refusal shows as the pid's `stat` answering `ENOSYS`/`ENODEV`, or
/// as `EPERM` beside a checked directory that refuses `self/stat` too. The listing does not warn of
/// it: the error is its caller's answer, and a drop's teardown warn is its one log. Mutant: "a refusal
/// mid-scan is `Other`"; "the pid's `EPERM` is the source of a refusal the directory made"; "the pid's
/// `EPERM` is dropped"; "the listing warns of the refusal" (a drop then logs it twice).
#[cfg(target_os = "linux")]
#[skuld::test]
fn members_is_unsupported_when_the_scan_meets_a_refused_openat2() {
    crate::log_capture::install();
    // The pid's `stat` answer, the `self/stat` answer where there is one, and the refusing errno.
    for (stat, recheck, refusing) in [
        (libc::EPERM, Some(libc::ENOSYS), libc::ENOSYS),
        (libc::ENOSYS, None, libc::ENOSYS),
    ] {
        let mut kernel = FakeKernel::listing_unreadable_pid(&HostKernel, PID, stat);
        if let Some(recheck) = recheck {
            kernel = kernel.on_read("self/stat", Err(recheck));
        }
        let mark = crate::log_capture::mark();
        let err = refused(members(&kernel, i32::MAX), "a refused openat2 lists nothing");
        let text = crate::error::said(&err);
        assert!(text.contains("requires openat2"), "{stat}/{recheck:?}: {text}");
        assert_eq!(first_os_code(&err), Some(refusing), "{stat}/{recheck:?}: {text}");
        match (recheck, text.split_once("(2) ")) {
            (Some(_), Some((_, second))) => {
                assert!(second.contains(&format!("{PID}/stat")), "{stat}/{recheck:?}: {text}");
                assert!(
                    second.contains(&std::io::Error::from_raw_os_error(stat).to_string()),
                    "{stat}/{recheck:?}: {text}"
                );
            }
            (Some(_), None) => panic!("{stat}/{recheck:?}: the pid's own failure is kept: {text}"),
            (None, second) => assert!(second.is_none(), "{stat}/{recheck:?}: a lone refusal: {text}"),
        }
        let warned = crate::log_capture::records_since_on_current_thread(mark, "containment::unix::group::members");
        assert!(
            warned.iter().all(|(level, _)| *level != log::Level::Warn),
            "{stat}/{recheck:?}: {warned:?}"
        );
    }
}

/// The member's own identity read goes through the `stat` of the pid again, and a refusal there is the
/// same refusal as one in the scan, with the pid's own failure beside it when the refusal
/// is the directory's. Mutant: "a refused read of the member's own `stat` excludes the member".
#[cfg(target_os = "linux")]
#[skuld::test]
fn members_is_unsupported_when_the_members_own_stat_read_is_refused() {
    use rustix::process::Pid;

    crate::log_capture::install();
    for (stat, recheck, refusing) in [
        (libc::EPERM, Some(libc::EPERM), libc::EPERM),
        (libc::EPERM, Some(libc::ENOSYS), libc::ENOSYS),
        (libc::EPERM, Some(libc::ENODEV), libc::ENODEV),
        (libc::ENOSYS, None, libc::ENOSYS),
        (libc::ENODEV, None, libc::ENODEV),
    ] {
        let (kernel, _writer) = scan_shows_group_1234();
        let mut kernel = kernel
            .on_signal_probe(Pid::from_raw(PID as i32).expect("a pid"), Ok(()))
            .on_read_after(&format!("{PID}/stat"), 1, Err(stat));
        if let Some(recheck) = recheck {
            kernel = kernel.on_read("self/stat", Err(recheck));
        }
        let mark = crate::log_capture::mark();
        let err = refused(members(&kernel, 1234), "a refused own read lists nothing");
        let text = crate::error::Report(&err).to_string();
        assert!(text.contains("requires openat2"), "{stat}/{recheck:?}: {text}");
        assert_eq!(first_os_code(&err), Some(refusing), "{stat}/{recheck:?}: {text}");
        match (recheck, text.split_once("(2) ")) {
            (Some(_), Some((_, second))) => {
                assert!(second.contains(&format!("{PID}/stat")), "{stat}/{recheck:?}: {text}");
                assert!(
                    second.contains(&std::io::Error::from_raw_os_error(libc::EPERM).to_string()),
                    "{stat}/{recheck:?}: the pid's EPERM is below the second cause: {text}"
                );
            }
            (Some(_), None) => panic!("{stat}/{recheck:?}: the pid's own failure is kept: {text}"),
            (None, second) => assert!(second.is_none(), "{stat}/{recheck:?}: a lone refusal: {text}"),
        }
        assert_eq!(
            crate::log_capture::warns_since(mark, ""),
            Vec::<String>::new(),
            "{stat}/{recheck:?}: the listing does not warn; its caller answers with the error"
        );
    }
}

/// A member that the scan's `stat` shows in the group and whose own `stat` read then fails, for any reason but a
/// refused `openat2`, is still a member while its number is in the group: `EIO`, `EMFILE`, a mount crossing, or an
/// absence `kill(pid, 0)` does not confirm (a member that became root's under `hidepid`: `EPERM`, or `ENOENT`
/// under `hidepid=2`). Its pidfd tells its identity, and before Linux 6.9 it is listed by its number, with the errno
/// where the read knows one. Mutants: "an own read with no cause excludes the member"; "a failed own read fails the
/// listing".
#[cfg(target_os = "linux")]
#[skuld::test]
fn members_keeps_a_member_whose_own_stat_read_fails() {
    use rustix::process::Pid;

    let answers = Ok(&b""[..]);
    for (stat, recheck, below) in [
        (libc::EIO, answers, Some(libc::EIO)),
        (libc::EMFILE, answers, Some(libc::EMFILE)),
        (libc::EXDEV, answers, Some(libc::EXDEV)),
        (libc::ELOOP, answers, Some(libc::ELOOP)),
        (libc::EPERM, Err(libc::EMFILE), Some(libc::EMFILE)),
        (libc::ENOENT, answers, None),
        (libc::EACCES, answers, None),
        (libc::EPERM, answers, None),
    ] {
        let hiding = |ino: Option<u64>| {
            let (kernel, writer) = scan_shows_group_1234();
            let kernel = kernel
                .on_pidfs_kept(Some(ino.is_some()))
                .on_pidfs_ino(PID, Ok(ino))
                .on_signal_probe(Pid::from_raw(PID as i32).expect("a pid"), Ok(()))
                .on_read_after(&format!("{PID}/stat"), 1, Err(stat))
                .on_read("self/stat", recheck)
                .on_process_group(PID, Ok(1234));
            (kernel, writer)
        };

        let (kernel, _writer) = hiding(Some(100));
        let listed = members(&kernel, 1234).unwrap_or_else(|e| panic!("{stat}/{recheck:?}: a member: {e:?}"));
        assert_eq!(listed.members, [member_by_pidfd()], "{stat}/{recheck:?}: {listed:?}");
        assert!(
            listed.numbered.is_empty() && listed.unreadable.is_empty(),
            "{stat}/{recheck:?}: {listed:?}"
        );

        let (kernel, _writer) = hiding(None);
        let why = numbered(members(&kernel, 1234), "a member with no identity");
        let text = crate::error::said(&why);
        assert!(text.contains(&format!("pid {PID}")), "{stat}/{recheck:?}: {text}");
        assert_eq!(first_os_code(&why), below, "{stat}/{recheck:?}: {text}");
    }
}

/// An `openat2` refused where the listing begins is the same refusal: the `/proc` listing and the read
/// of `self/status` that establishes the view, one row each (the errno table is `ReadFailure::refusal`'s).
/// Neither is warned about here. Any other listing failure stays an error with its own errno. Mutant:
/// "an `openat2` refused before any pid is read is a failure".
#[cfg(target_os = "linux")]
#[skuld::test]
fn members_is_unsupported_when_the_listing_or_the_view_read_is_refused() {
    crate::log_capture::install();
    let errno = libc::ENOSYS;
    let listing = FakeKernel::over(&HostKernel).same_view().on_pids(Err(errno));
    let status = FakeKernel::over(&HostKernel).on_read("self/status", Err(errno));
    for (what, kernel) in [("listing", listing), ("self/status", status)] {
        let mark = crate::log_capture::mark();
        let err = refused(members(&kernel, i32::MAX), "a refused openat2 lists nothing");
        let text = crate::error::Report(&err).to_string();
        assert!(text.contains("requires openat2"), "{what}: {text}");
        assert_eq!(first_os_code(&err), Some(errno), "{what}: {text}");
        assert_eq!(
            crate::log_capture::warns_since(mark, ""),
            Vec::<String>::new(),
            "{what}: the listing does not warn; its caller answers with the error"
        );
    }
    let kernel = FakeKernel::over(&HostKernel).same_view().on_pids(Err(libc::EIO));
    let err = failed(members(&kernel, i32::MAX), "an unlistable /proc lists nothing");
    assert_eq!(first_os_code(&err), Some(libc::EIO), "{err:?}");
}

/// A listing that fails after `/proc` opened is no `openat2` refusal, whatever its errno: its own
/// error, never one that says `openat2` is required. Mutant: "a listing failure is judged as an
/// `openat2` failure".
#[cfg(target_os = "linux")]
#[skuld::test]
fn members_is_not_unsupported_when_the_listing_fails_after_the_open() {
    for errno in [libc::ENOSYS, libc::EPERM, libc::ENODEV] {
        let kernel = FakeKernel::over(&HostKernel)
            .same_view()
            .on_pids_failing_after_open(errno);
        let err = failed(members(&kernel, i32::MAX), "an unlistable /proc lists nothing");
        let text = crate::error::Report(&err).to_string();
        assert!(!text.contains("requires openat2"), "{errno}: {text}");
        assert_eq!(first_os_code(&err), Some(errno), "{errno}: {text}");
    }
}

/// `PID` is in group 1234 by the scan's `stat`; the identity read that follows makes its own.
/// `stat_fixture` puts the process in group 1234.
#[cfg(target_os = "linux")]
fn scan_shows_group_1234() -> (FakeKernel<'static>, std::io::PipeWriter) {
    use crate::identity::stat_parse::stat_fixture;

    let (reader, writer) = std::io::pipe().expect("a pipe");
    let kernel = crate::identity::FakeKernel::over(&HostKernel)
        .same_view()
        .on_pids(Ok(&[PID]))
        .on_read(&format!("{PID}/stat"), Ok(&stat_fixture("S", 777)))
        .on_pidfd_open(PID, Ok(reader.into()))
        .on_pidfs_ino(PID, Ok(Some(100)));
    (kernel, writer)
}

/// The scan's `stat` is a record of whoever held the pid then: the identity read's own `stat`,
/// which shows another group, wins, and the pid is no member. Mutant: "the listing keeps the scan's
/// membership".
#[cfg(target_os = "linux")]
#[skuld::test]
fn members_excludes_a_pid_whose_own_stat_shows_another_group() {
    let (kernel, _writer) = scan_shows_group_1234();
    // The own read's pgrp is field 5; `stat_fixture` has 1234 there.
    let moved = String::from_utf8(crate::identity::stat_parse::stat_fixture("S", 777))
        .expect("a fixture is text")
        .replacen(" S 1 1234 1234 ", " S 1 99 99 ", 1);
    let kernel = kernel.on_read_after(&format!("{PID}/stat"), 1, Ok(moved.as_bytes()));
    assert!(members(&kernel, 1234)
        .expect("an exclusion, not an error")
        .members
        .is_empty());
}

/// A pid that is gone by the identity read is no member. Mutant: "a gone member fails the listing".
#[cfg(target_os = "linux")]
#[skuld::test]
fn members_excludes_a_pid_whose_identity_read_finds_it_gone() {
    let (kernel, _writer) = scan_shows_group_1234();
    let kernel = kernel.on_pidfd_open(PID, Err(rustix::io::Errno::SRCH));
    assert!(members(&kernel, 1234)
        .expect("an exclusion, not an error")
        .members
        .is_empty());
}

/// An identity read that fails with no cause the read knows (on a host whose pidfds have no inode:
/// a `stat` without a start time) leaves the pid to its number: listed by it while that is in the group, and no
/// member once it is free. Mutant: "an unknown read with no cause excludes the pid".
#[cfg(target_os = "linux")]
#[skuld::test]
fn members_asks_by_its_number_a_pid_whose_identity_read_is_unknown_with_no_cause() {
    let no_start_time = |group| {
        let (kernel, writer) = scan_shows_group_1234();
        let kernel = kernel
            .on_pidfs_ino(PID, Ok(None))
            .on_read_after(&format!("{PID}/stat"), 1, Ok(b"4242 (x) S 1 1234 1234"))
            .on_process_group(PID, group);
        (kernel, writer)
    };

    let (kernel, _writer) = no_start_time(Ok(1234));
    let why = numbered(members(&kernel, 1234), "a member with no start time");
    assert!(crate::error::said(&why).contains(&format!("pid {PID}")), "{why:?}");

    let (kernel, _writer) = no_start_time(Err(rustix::io::Errno::SRCH));
    assert_lists_nothing(members(&kernel, 1234), "a free number");
}

/// The same table lists the member when nothing moves. Mutant: "the listing excludes every pid".
#[cfg(target_os = "linux")]
#[skuld::test]
fn members_lists_a_pid_whose_scan_and_identity_read_agree() {
    let (kernel, _writer) = scan_shows_group_1234();
    let listed = members(&kernel, 1234).expect("a readable table").members;
    assert_eq!(
        listed,
        vec![Member {
            id: ProcessId::from_parts_for_test(PID, crate::identity::Key::Pidfs(100)),
            system: false
        }]
    );
}

/// A member whose pidfd cannot be opened, whether `/proc` shows it or not: a refused `pidfd_open` fails the
/// listing as a refusal (the caller reports it `Unsupported`), and a transient failure leaves the member to its
/// number, with the open's errno. Mutants: "a transient failure fails the listing"; "the member is excluded";
/// "a refusal for a pid `/proc` does not show is unreadable".
#[cfg(target_os = "linux")]
#[skuld::test]
fn members_names_a_member_whose_pidfd_cannot_be_opened_and_keeps_a_refusal_unsupported() {
    use rustix::io::Errno;

    for (shown, scan) in [
        (true, scan_shows_group_1234()),
        (false, scan_cannot_read(libc::EPERM, Some(100))),
    ] {
        let (kernel, _writer) = scan;
        let kernel = kernel
            .on_process_group(PID, Ok(1234))
            .on_pidfd_open(PID, Err(Errno::PERM));
        let err = refused(members(&kernel, 1234), "a refused open lists nothing");
        assert!(
            crate::error::said(&err).contains("requires pidfd_open"),
            "shown {shown}: {err:?}"
        );
        let crate::error::Error::Unsupported { op, .. } = &err else {
            panic!("shown {shown}: {err:?}");
        };
        assert_eq!(op, &format!("listing process group 1234 at pid {PID}"), "shown {shown}");

        let kernel = kernel.on_pidfd_open(PID, Err(Errno::MFILE));
        let why = numbered(members(&kernel, 1234), "a member no descriptor was free for");
        assert!(
            crate::error::said(&why).contains(&format!("pid {PID}")),
            "shown {shown}: {why:?}"
        );
        assert_eq!(first_os_code(&why), Some(libc::EMFILE), "shown {shown}: {why:?}");
    }
}

/// A pid that `/proc` does not show and `pidfd_open` finds free is no member. Mutant: "a gone pid is unreadable".
#[cfg(target_os = "linux")]
#[skuld::test]
fn members_excludes_a_pid_proc_does_not_show_whose_identity_read_finds_it_gone() {
    let (kernel, _writer) = scan_cannot_read(libc::EPERM, Some(100));
    let kernel = kernel
        .on_process_group(PID, Ok(1234))
        .on_pidfd_open(PID, Err(rustix::io::Errno::SRCH));
    assert_lists_nothing(members(&kernel, 1234), "a gone pid");
}

/// The live group of `child`, whose `stat` `/proc` hides (`EPERM`, as `hidepid=1` does another user's), on a host
/// whose pidfds have the inode `ino`, if any. Its group is the real one.
#[cfg(target_os = "linux")]
pub(super) fn hidden_child(child: &StdChild, ino: Option<u64>) -> FakeKernel<'static> {
    let pid = child.id();
    FakeKernel::over(&HostKernel)
        .on_read(&format!("{pid}/stat"), Err(libc::EPERM))
        .on_pidfs_kept(Some(ino.is_some()))
        .on_pidfs_ino(pid, Ok(ino))
}

/// A `SIGKILL` pass over the group `pid` leads, through `kernel`, and what it reached. `root` is another process.
#[cfg(target_os = "linux")]
pub(super) fn sigkill_pass(
    kernel: &FakeKernel<'_>,
    pid: u32,
) -> (Result<GroupState, ListingFailure>, crate::containment::unix::KillReach) {
    let mut killed = crate::containment::unix::KillReach::default();
    let state = super::converge(
        kernel,
        pid as i32,
        Signal::SIGKILL,
        TO_THE_GROUP,
        Some(&crate::test_support::stated_root::StatedRoot::unreaped()),
        &mut killed,
    );
    (state, killed)
}

/// `state` is `Refused`, naming `pid` alone.
#[cfg(target_os = "linux")]
#[track_caller]
pub(super) fn assert_refused_by(state: &Result<GroupState, ListingFailure>, pid: u32, why: &str) {
    assert!(
        matches!(state, Ok(GroupState::Refused { refused, unassessable })
            if refused.len() == 1 && refused[0].0 == pid && unassessable.is_empty()),
        "{why}: got {state:?}"
    );
}

/// A live member that `/proc` hides and that refuses the signal is named as a refuser, whether its pidfd tells its
/// identity or not (before Linux 6.9): never a cleared group. Mutants: "a hidden pid is excluded" (the group is
/// `Cleared` over a live member); "a member with no identity is unassessable without a probe".
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_hidden_member_that_refuses_the_signal_is_never_a_cleared_group() {
    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pid = child.id();

    for ino in [Some(100), None] {
        let state = refused_sigterm_pass(&hidden_child(&child, ino), pid);
        assert_refused_by(&state, pid, &format!("inode {ino:?}"));
    }
}

/// A hidden member that refused the signal and is then in another group, or whose number is then free, is no
/// survivor. Mutants: "the second look at a member reads the group only from its `stat`"; "a member with no identity
/// gets no second look".
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_hidden_member_that_refuses_and_then_leaves_the_group_is_no_survivor() {
    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pid = child.id();

    // The asks: the listing's; the one after the identity, or after the open; the second look's.
    for ino in [Some(100), None] {
        for later in [Ok(pid as i32 + 1), Err(rustix::io::Errno::SRCH)] {
            let kernel = hidden_child(&child, ino).on_process_group_after(pid, 2, later);
            let state = refused_sigterm_pass(&kernel, pid);
            assert!(
                matches!(state, Ok(GroupState::Cleared)),
                "inode {ino:?}, then {later:?}: got {state:?}"
            );
        }
    }
}

/// A live member with no identity takes the kill's resend through its pidfd, and the kill's wait is given its number
/// and its group. Mutants: "a delivered kill is not recorded"; "it is unassessable without a send".
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_member_with_no_identity_is_sent_the_kill_through_its_pidfd_and_named_for_the_wait() {
    use crate::send_log::{Capture, Via};

    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pid = child.id();
    let sends = Capture::start();

    let (state, killed) = sigkill_pass(&hidden_child(&child, None), pid);

    assert!(matches!(state, Ok(GroupState::Cleared)), "got {state:?}");
    assert_eq!(sends.entries(), [(pid, crate::signal::Sig::Kill, Via::Pidfd)]);
    assert_eq!(
        killed.members(),
        [crate::containment::MemberName::InGroup { pid, pgid: pid as i32 }]
    );
}

/// The one entry of `killed`, as the name of its member and its outcome.
#[cfg(target_os = "linux")]
#[track_caller]
pub(super) fn only_entry(
    killed: &crate::containment::unix::KillReach,
) -> (crate::containment::MemberName, Option<super::MemberOutcome>) {
    let [entry] = killed.outcomes.as_slice() else {
        panic!("one entry: {killed:?}");
    };
    entry.clone()
}

/// A live member with no identity that refuses the kill is a refuser in the kill's record, by its number, and not one
/// the kill reached. Mutant: "a refusal is unassessable".
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_member_with_no_identity_that_refuses_the_kill_is_a_refuser() {
    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pid = child.id();
    let _refusing = crate::signal::seams::refuse_kills();

    let (state, killed) = sigkill_pass(&hidden_child(&child, None), pid);

    assert!(matches!(state, Ok(GroupState::Cleared)), "got {state:?}");
    let (name, outcome) = only_entry(&killed);
    assert_eq!(name, crate::containment::MemberName::InGroup { pid, pgid: pid as i32 });
    assert!(
        matches!(outcome, Some(super::MemberOutcome::Refused(_))),
        "got {outcome:?}"
    );
    assert!(killed.members().is_empty(), "nothing was delivered: {killed:?}");
}

/// A member with no identity that has exited and is not reaped is no survivor: its one kill is refused, and the look
/// after that finds its exit. Mutant: "a refusal gets no second look" (a refuser).
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_member_with_no_identity_that_has_exited_is_no_survivor() {
    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pid = child.id();
    drop(child.stdin.take());
    await_zombie(pid);
    let _refusing = crate::signal::seams::refuse_kills();
    let sends = crate::send_log::Capture::start();

    let (state, killed) = sigkill_pass(&hidden_child(&child, None), pid);

    assert!(matches!(state, Ok(GroupState::Cleared)), "got {state:?}");
    assert_eq!(sends.killed_pids(), [pid]);
    let (_, outcome) = only_entry(&killed);
    assert!(matches!(outcome, Some(super::MemberOutcome::Ended)), "got {outcome:?}");
}

/// A cooperative signal's probe of a member with no identity goes through its pidfd, and one that takes it is no
/// survivor. Mutant: "it is unassessable without a probe".
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_member_with_no_identity_is_probed_through_its_pidfd() {
    use crate::send_log::{Capture, GroupStep, Route};

    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pid = child.id();
    let sends = Capture::start();

    let state = super::converge(
        &hidden_child(&child, None),
        pid as i32,
        Signal::SIGTERM,
        TO_THE_GROUP,
        Some(&crate::test_support::stated_root::StatedRoot::unreaped()),
        &mut crate::containment::unix::KillReach::default(),
    );

    assert!(matches!(state, Ok(GroupState::Cleared)), "got {state:?}");
    let probes: Vec<_> = sends
        .group_steps_with_probes()
        .into_iter()
        .filter(|step| matches!(step, GroupStep::Member(..)))
        .collect();
    assert_eq!(probes, [GroupStep::Member(Route::Pidfd, pid, 0)]);
}

/// A member with no identity whose probe is refused took the group's `SIGCONT` when it is in the caller's session.
/// Mutant: "`took_sigcont` is not asked".
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_member_with_no_identity_in_the_callers_session_took_the_sigcont() {
    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pid = child.id();
    let _refusing = crate::containment::unix::fault::refuse_probes();

    let state = super::converge(
        &hidden_child(&child, None),
        pid as i32,
        Signal::SIGCONT,
        super::Delivery {
            session: super::caller_session(Signal::SIGCONT),
            ..TO_THE_GROUP
        },
        Some(&crate::test_support::stated_root::StatedRoot::unreaped()),
        &mut crate::containment::unix::KillReach::default(),
    );

    assert!(matches!(state, Ok(GroupState::Cleared)), "got {state:?}");
}

/// A number that was in the group when it was listed, and is not once its process is opened, may hold a process from
/// outside: nothing is sent. Mutant: "the group is asked only before the open".
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_number_that_left_the_group_before_the_open_is_sent_nothing() {
    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pid = child.id();

    for later in [Ok(pid as i32 + 1), Err(rustix::io::Errno::SRCH)] {
        let sends = crate::send_log::Capture::start();
        let kernel = hidden_child(&child, None).on_process_group_after(pid, 1, later);

        let (state, killed) = sigkill_pass(&kernel, pid);

        assert_eq!(sends.entries(), [], "{later:?}");
        assert!(matches!(state, Ok(GroupState::Cleared)), "{later:?}: got {state:?}");
        assert!(killed.members().is_empty(), "{later:?}: {killed:?}");
    }
}

/// A member with no identity whose group is refused once it is opened was in the group: it is unassessed, naming it
/// with the ask's errno, and sent nothing. Mutant: "a failed ask after the open is another group".
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_member_with_no_identity_whose_group_is_refused_after_the_open_is_unassessed() {
    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pid = child.id();
    let sends = crate::send_log::Capture::start();
    let kernel = hidden_child(&child, None).on_process_group_after(pid, 1, Err(rustix::io::Errno::ACCESS));

    let (state, _) = sigkill_pass(&kernel, pid);

    assert!(
        matches!(&state, Ok(GroupState::Unassessed { members }) if members.len() == 1
            && members[0].0 == pid
            && first_os_code(&members[0].1) == Some(libc::EACCES)),
        "got {state:?}"
    );
    assert_eq!(sends.entries(), []);
}

/// The root of a kill, hidden and with no identity, is sent nothing by the members' loop: its own handle settles it.
/// Mutant: "the root stays among the numbered".
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_hidden_root_is_sent_nothing_by_the_members_loop() {
    use crate::test_support::stated_root::StatedRoot;

    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pid = child.id();
    let sends = crate::send_log::Capture::start();
    let mut killed = crate::containment::unix::KillReach::default();

    let state = super::converge(
        &hidden_child(&child, None),
        pid as i32,
        Signal::SIGKILL,
        TO_THE_GROUP,
        Some(&StatedRoot::with_state(pid, || crate::signal::RootState::Unreaped)),
        &mut killed,
    );

    assert_eq!(sends.entries(), []);
    assert!(matches!(state, Ok(GroupState::Cleared)), "got {state:?}");
    assert!(killed.members().is_empty(), "{killed:?}");
}

/// A pid of the group with no identity, which is reached by its number, keeps no other from its resend where it cannot be
/// opened: the kill reaches every member that was read, and the group is `Unassessed`, naming the pid with its errno.
///
/// Mutant: it is dropped, so the group is `Cleared`.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_group_with_a_numbered_pid_that_cannot_be_opened_is_unassessed_after_the_kill_reaches_the_rest() {
    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pid = child.id();
    // A number above the kernel's `PID_MAX_LIMIT` (4194304), so no process holds it.
    const NUMBERED: u32 = 2_000_000_000;

    let kernel = FakeKernel::over(&HostKernel)
        .on_pids(Ok(&[NUMBERED, pid]))
        .on_read(&format!("{NUMBERED}/stat"), Err(libc::EMFILE))
        .on_process_group(NUMBERED, Ok(pid as i32))
        .on_pidfd_open(NUMBERED, Err(rustix::io::Errno::MFILE));
    let mut killed = crate::containment::unix::KillReach::default();
    let state = super::converge(
        &kernel,
        pid as i32,
        Signal::SIGKILL,
        TO_THE_GROUP,
        Some(&crate::test_support::stated_root::StatedRoot::unreaped()),
        &mut killed,
    );

    let Ok(GroupState::Unassessed { members }) = &state else {
        panic!("expected Unassessed, got {state:?}");
    };
    let [(unassessed, why)] = &members[..] else {
        panic!("one unassessed pid: {members:?}");
    };
    assert_eq!(*unassessed, NUMBERED);
    assert_eq!(first_os_code(why), Some(libc::EMFILE), "{why:?}");
    assert_eq!(
        killed.members().iter().map(|id| id.pid()).collect::<Vec<_>>(),
        [pid],
        "the member with an identity was resent the kill"
    );
}

/// A member the listing cannot read keeps no other from its resend: the kill reaches every member that was read,
/// and its record has the unreadable pid with its errno.
///
/// Mutants: the unreadable pid fails the listing, so no member is resent the kill; it is dropped.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_kill_of_a_group_with_an_unreadable_pid_reaches_the_rest_and_records_the_pid() {
    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pid = child.id();
    // A number above the kernel's `PID_MAX_LIMIT` (4194304), so no process holds it.
    const UNREADABLE: u32 = 2_000_000_000;

    let kernel = FakeKernel::over(&HostKernel)
        .on_pids(Ok(&[UNREADABLE, pid]))
        .on_read(&format!("{UNREADABLE}/stat"), Err(libc::EMFILE))
        .on_process_group(UNREADABLE, Err(rustix::io::Errno::ACCESS));
    let mut killed = crate::containment::unix::KillReach::default();
    let state = super::converge(
        &kernel,
        pid as i32,
        Signal::SIGKILL,
        TO_THE_GROUP,
        Some(&crate::test_support::stated_root::StatedRoot::unreaped()),
        &mut killed,
    );

    assert!(matches!(state, Ok(GroupState::Cleared)), "the record has it: {state:?}");
    let [(unassessed, why)] = &killed.unread[..] else {
        panic!("one unread pid: {killed:?}");
    };
    assert_eq!(*unassessed, UNREADABLE);
    assert_eq!(first_os_code(why), Some(libc::EMFILE), "{why:?}");
    assert_eq!(
        killed.members().iter().map(|id| id.pid()).collect::<Vec<_>>(),
        [pid],
        "the readable member was resent the kill"
    );
}

// macOS: the group's listing and each member's read, as the kernel states them =====

/// A flavor-13 record of a process in group `pgid` with `pbsi_flags` `flags`.
#[cfg(target_os = "macos")]
fn in_group(pgid: u32, flags: u32) -> libc::proc_bsdshortinfo {
    let mut info = crate::identity::short_info(1, libc::SRUN);
    info.pbsi_pgid = pgid;
    info.pbsi_flags = flags;
    info
}

/// The members are the pids the kernel lists in the group whose own read (unique id, flavor 13, unique
/// id) still finds them in it, keyed by that read's unique id, with `PROC_FLAG_SYSTEM` from the same
/// record. A pid whose holder left the group, or is gone, is no member.
///
/// Mutants: `members` does not ask its kernel for the group (it lists nothing here, and the rows stay);
/// the key is not the read's unique id; a pid that left the group is kept; `system` is not the
/// record's flag.
#[cfg(target_os = "macos")]
#[skuld::test]
fn members_are_the_listed_pids_whose_own_read_finds_them_in_the_group() {
    use crate::identity::{FakeKernel, UniqRead, PROC_FLAG_SYSTEM};

    const GROUP: i32 = 4100;
    let kernel = FakeKernel::new()
        .on_group_pids(GROUP, Ok(&[4101, 4102, 4103, 4104]))
        .on_record(4101, 9101, in_group(GROUP as u32, PROC_FLAG_SYSTEM))
        .on_record(4102, 9102, in_group(4200, 0))
        .on_unique_info(4103, UniqRead::Gone)
        .on_record(4104, 9104, in_group(GROUP as u32, 0));

    let listed = members(&kernel, GROUP)
        .unwrap_or_else(|e| panic!("a readable group: {e:?}"))
        .members;

    assert_eq!(
        listed,
        [
            Member {
                id: ProcessId::from_parts(4101, 9101),
                system: true
            },
            Member {
                id: ProcessId::from_parts(4104, 9104),
                system: false
            },
        ]
    );
    assert!(kernel.all_rows_taken(), "each listed pid is read once");
}

/// A listed pid whose read is refused is unreadable, with the errno, beside the members that were read:
/// it may be a live member. A listing the kernel refuses fails with its errno.
///
/// Mutants: a refused member is left out; it fails the whole listing; the errno is dropped.
#[cfg(target_os = "macos")]
#[skuld::test]
fn a_refused_member_read_is_unreadable_and_a_refused_group_listing_fails_with_its_errno() {
    use crate::identity::{FakeKernel, UniqRead};

    const GROUP: i32 = 4300;
    let member_refused = FakeKernel::new()
        .on_group_pids(GROUP, Ok(&[4301, 4302]))
        .on_unique_info(4301, UniqRead::Refused(libc::EPERM))
        .on_record(4302, 9302, in_group(GROUP as u32, 0));
    let listed = members(&member_refused, GROUP).unwrap_or_else(|e| panic!("a listed group: {e:?}"));
    assert_eq!(
        listed.members,
        [Member {
            id: ProcessId::from_parts(4302, 9302),
            system: false
        }]
    );
    let [(pid, why)] = &listed.unreadable[..] else {
        panic!("one unreadable pid: {listed:?}");
    };
    assert_eq!(*pid, 4301);
    assert_eq!(first_os_code(why), Some(libc::EPERM), "{why:?}");
    assert!(member_refused.all_rows_taken());

    let listing_refused = FakeKernel::new().on_group_pids(GROUP, Err(libc::EPERM));
    let err = failed(members(&listing_refused, GROUP), "a refused listing lists nothing");
    assert_eq!(first_os_code(&err), Some(libc::EPERM), "{err:?}");
}

/// What a `SIGTERM` pass over group `GROUP` says where its one listed member, `MEMBER`, runs at the listing and at the
/// look at its liveness, and `re_verify` states what the read of its pid right before its probe answers. No probe is
/// made in any row; `root` has the group.
#[cfg(target_os = "macos")]
fn pass_re_verifying(
    row: &str,
    re_verify: impl FnOnce(crate::identity::FakeKernel<'static>) -> crate::identity::FakeKernel<'static>,
    root: fn() -> crate::signal::RootState,
) -> Result<GroupState, ListingFailure> {
    use crate::send_log::{Capture, GroupStep};

    let runs = in_group(GROUP as u32, 0);
    let kernel = re_verify(
        crate::identity::FakeKernel::new()
            .on_group_pids(GROUP, Ok(&[MEMBER as i32]))
            .on_record(MEMBER, MEMBER_ID, runs)
            .on_record(MEMBER, MEMBER_ID, runs),
    );
    let sends = Capture::start();
    let state = super::converge(
        &kernel,
        GROUP,
        Signal::SIGTERM,
        TO_THE_GROUP,
        Some(&crate::test_support::stated_root::StatedRoot::with_state(
            std::process::id(),
            root,
        )),
        &mut crate::containment::unix::KillReach::default(),
    );
    let steps = sends.group_steps_with_probes();
    assert!(
        !steps.iter().any(|step| matches!(step, GroupStep::Member(..))),
        "{row}: the pid was probed: {steps:?}"
    );
    assert!(kernel.all_rows_taken(), "{row}: the member is read as often as stated");
    state
}

/// The group of [`pass_re_verifying`].
#[cfg(target_os = "macos")]
const GROUP: i32 = 4400;
/// Its member: a pid no process holds here.
#[cfg(target_os = "macos")]
const MEMBER: u32 = 2_000_000_000;
/// The unique id of its member.
#[cfg(target_os = "macos")]
const MEMBER_ID: u64 = 9401;

/// A listed member whose pid another process holds, or none, right before its probe is no survivor, and the pid is not
/// probed. The first unique id read settles a new owner, whatever a later read would answer.
///
/// Mutants: a pid with a new owner is probed; a free pid is probed; the holder is read by number and compared
/// (`ProcessId::of_with`), so the refused reads leave the member unassessed.
#[cfg(target_os = "macos")]
#[skuld::test]
fn a_member_whose_pid_changed_hands_before_its_probe_is_not_probed() {
    use crate::identity::{ReadErr, UniqInfo, UniqRead};

    let unreaped = || crate::signal::RootState::Unreaped;
    let new_owner = pass_re_verifying(
        "a new owner",
        |kernel| {
            kernel
                .on_unique_info(
                    MEMBER,
                    UniqRead::Found(UniqInfo {
                        unique_id: MEMBER_ID + 1,
                        id_version: 1,
                    }),
                )
                .on_every_unique_info(MEMBER, || UniqRead::Refused(libc::EPERM))
                .on_every_short_bsd(MEMBER, || Err(ReadErr::Refused(libc::EPERM)))
        },
        unreaped,
    );
    assert!(matches!(new_owner, Ok(GroupState::Cleared)), "got {new_owner:?}");
    let free = pass_re_verifying(
        "a free pid",
        |kernel| kernel.on_unique_info(MEMBER, UniqRead::Gone),
        unreaped,
    );
    assert!(matches!(free, Ok(GroupState::Cleared)), "got {free:?}");
}

/// A listed member whose identity cannot be read right before its probe is not probed, and its error carries the read's
/// errno.
///
/// Mutants: an unread identity is an exit (`Cleared`); the errno is dropped.
#[cfg(target_os = "macos")]
#[skuld::test]
fn a_member_whose_identity_cannot_be_read_before_its_probe_is_not_probed_and_keeps_the_errno() {
    let state = pass_re_verifying(
        "a refused read",
        |kernel| kernel.on_unique_info(MEMBER, crate::identity::UniqRead::Refused(libc::EPERM)),
        || crate::signal::RootState::Unreaped,
    );

    let why = one_unassessed(&state, MEMBER);
    assert_eq!(first_os_code(why), Some(libc::EPERM), "{why:?}");
}

/// The root's check comes before a member's re-verify: where it fails, the member's error is the check's, and its pid
/// is not read again.
///
/// Mutant: the member is re-verified first.
#[cfg(target_os = "macos")]
#[skuld::test]
fn a_probe_that_the_roots_check_stops_reads_the_member_no_more() {
    // A read made all the same finds the pid free: an exit, and a cleared group.
    let state = pass_re_verifying(
        "a reaped root",
        |kernel| kernel.on_every_unique_info(MEMBER, || crate::identity::UniqRead::Gone),
        || crate::signal::RootState::Reaped,
    );

    let why = one_unassessed(&state, MEMBER);
    assert!(why.to_string().contains("so it is not probed"), "{why:?}");
}

/// A member the listing cannot read keeps no other from its resend: the kill reaches every member that was read,
/// and its record has the unreadable pid with its errno.
///
/// Mutants: the unreadable pid fails the listing, so no member is resent the kill; it is dropped.
#[cfg(target_os = "macos")]
#[skuld::test]
fn a_kill_of_a_group_with_an_unreadable_pid_reaches_the_rest_and_records_the_pid() {
    use crate::identity::UniqRead;

    /// A pid no process holds here; the kernel's listing names it, and its read is refused.
    const UNREADABLE: i32 = 2_000_000_000;
    let mut child = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut child);
    let pid = child.id();

    let kernel = crate::identity::FakeKernel::over(&HostKernel)
        .on_group_pids(pid as i32, Ok(&[pid as i32, UNREADABLE]))
        .on_unique_info(UNREADABLE as u32, UniqRead::Refused(libc::EPERM));
    let mut killed = crate::containment::unix::KillReach::default();
    let state = super::converge(
        &kernel,
        pid as i32,
        Signal::SIGKILL,
        TO_THE_GROUP,
        Some(&crate::test_support::stated_root::StatedRoot::unreaped()),
        &mut killed,
    );

    assert!(matches!(state, Ok(GroupState::Cleared)), "the record has it: {state:?}");
    let [(unassessed, why)] = &killed.unread[..] else {
        panic!("one unread pid: {killed:?}");
    };
    assert_eq!(*unassessed, UNREADABLE as u32);
    assert_eq!(first_os_code(why), Some(libc::EPERM), "{why:?}");
    assert_eq!(
        killed.members().iter().map(|id| id.pid()).collect::<Vec<_>>(),
        [pid],
        "the readable member was resent the kill"
    );
    assert!(kernel.all_rows_taken());
}
