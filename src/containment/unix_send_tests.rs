// How `kill_group` names its targets: through the root's pidfd where the kernel allows, and by the
// group's number only right after a check of the root.

use std::os::unix::process::ExitStatusExt as _;

use super::unix_tests::kill_group_pass;
use crate::send_log::{GroupStep, OrderedStep, Route};
use crate::test_child::StdChild;
#[cfg(target_os = "linux")]
use crate::test_groups::{pidfd_group_signal, stray_signal, Group};
use crate::test_support::stated_root::StatedRoot;

/// A leader in a group of its own with two members, all blocked on reads of the test's pipe, the
/// write end that ends them once dropped, and the members' pids. Returns once both members exist.
/// The leader exits only after that EOF, never because its members died: a test that reads where the
/// root is after a kill that spared the leader finds it in the group.
fn group_of_three() -> (StdChild, std::process::ChildStdin, [u32; 2]) {
    use std::io::BufRead as _;
    use std::os::unix::process::CommandExt;
    // Through fd 3: an asynchronous list's stdin is `/dev/null`, and dash points it there before a
    // `<&0` would apply. `read` is the shell's own, so no new process joins the group after `wait`.
    let mut child = StdChild::spawn(
        std::process::Command::new("sh")
            .arg("-c")
            .arg(r#"exec 3<&0; cat <&3 & a=$!; cat <&3 & echo "$a $!"; wait; read -r _ignored <&3 || :"#)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .process_group(0),
    );
    let stdin = child.stdin.take().expect("piped stdin");
    let mut line = String::new();
    std::io::BufReader::new(child.stdout.take().expect("piped stdout"))
        .read_line(&mut line)
        .expect("read the members' pids");
    let members: Vec<u32> = line
        .split_whitespace()
        .map(|pid| pid.parse().expect("a member's pid"))
        .collect();
    let members = <[u32; 2]>::try_from(members).unwrap_or_else(|got| panic!("two members' pids, got {got:?}"));
    (child, stdin, members)
}

/// Every send whose target is named by the group's number is right after its own check of the
/// root: the `killpg` and the leader's signal by number after a refused group send. A member's
/// resend is a send through its own handle, which the steps do not show.
#[track_caller]
fn assert_each_send_by_number_follows_its_check(steps: &[GroupStep]) {
    for (i, step) in steps.iter().enumerate() {
        let by_number = matches!(
            step,
            GroupStep::Group(Route::Number, _) | GroupStep::Leader(Route::Number, _)
        );
        if by_number {
            assert!(
                i > 0 && steps[i - 1] == GroupStep::Check,
                "step {i} ({step:?}) is not right after a check of the root: {steps:?}"
            );
        }
    }
}

/// Every send by the group's number, and every `SIGKILL` resend to a listed member through its own
/// handle, is right after its own check of the root. `steps` merges the two logs in the order the
/// sends were made.
#[track_caller]
fn assert_each_send_follows_its_check(steps: &[OrderedStep]) {
    for (i, step) in steps.iter().enumerate() {
        let needs_check = matches!(
            step,
            OrderedStep::Group(GroupStep::Group(Route::Number, _) | GroupStep::Leader(Route::Number, _))
                | OrderedStep::Process(_, libc::SIGKILL)
        );
        if needs_check {
            assert!(
                i > 0 && steps[i - 1] == OrderedStep::Group(GroupStep::Check),
                "step {i} ({step:?}) is not right after a check of the root: {steps:?}"
            );
        }
    }
}

/// With the group's own send refused, two members' resends follow it, and the send by the group's number and
/// each resend has a check of its own right before it. Mutants: "check once before the `killpg` and send the
/// rest on its strength", "check once before the members' resends".
#[skuld::test]
fn each_send_by_the_group_number_has_its_own_check_right_before_it() {
    let (mut child, stdin, members) = group_of_three();
    let pgid = child.id() as i32;
    let root = StatedRoot::unreaped_leading(child.id());
    let capture = crate::send_log::Capture::start();
    let refused = super::fault::refuse_group_sends();
    kill_group_pass(
        &crate::identity::HostKernel,
        pgid,
        Some(&root),
        &mut super::KillReach::default(),
    )
    .expect("kill_group on an owned group");
    drop(refused);
    let steps = capture.group_steps();
    let ordered = capture.ordered_steps();
    drop(stdin);

    assert_each_send_follows_its_check(&ordered);
    assert!(
        steps.iter().any(|s| matches!(s, GroupStep::Group(Route::Number, _))),
        "the group's send was made: {steps:?}"
    );
    // A resend is a send through the member's handle, which notes itself by identity.
    let resent: Vec<u32> = capture
        .entries()
        .into_iter()
        .filter(|&(_, sig, _)| sig == crate::signal::Sig::Kill)
        .map(|(pid, _, _)| pid)
        .collect();
    for member in members {
        assert_eq!(
            resent.iter().filter(|&&pid| pid == member).count(),
            1,
            "member {member} was resent the kill once: {steps:?}"
        );
    }
    assert!(
        resent.iter().all(|pid| members.contains(pid)),
        "only the members were resent the kill: {steps:?}"
    );
    assert_eq!(
        root.signal_calls(),
        [crate::signal::Sig::Kill],
        "the root, through its handle"
    );
    child.wait().expect("reap the leader");
}

/// A check that fails sends nothing by the group's number, and says why. Mutant: "send on a failed
/// check".
#[skuld::test]
fn a_failed_check_sends_nothing_by_the_group_number() {
    let (mut child, stdin, _) = group_of_three();
    let pgid = child.id() as i32;
    let root = StatedRoot::with_state(pgid as u32, || crate::signal::RootState::Reaped);
    let capture = crate::send_log::Capture::start();
    let err = kill_group_pass(
        &crate::identity::HostKernel,
        pgid,
        Some(&root),
        &mut super::KillReach::default(),
    )
    .expect_err("a failed check is an error");
    let steps = capture.group_steps();

    assert_eq!(steps, [GroupStep::Check], "nothing was sent");
    match &err {
        crate::error::Error::Unassessable { detail, source: None } => {
            assert!(detail.contains("was reaped elsewhere"), "{detail}");
        }
        other => panic!("expected Unassessable, got {other:?}"),
    }
    drop(stdin);
    let status = child.wait().expect("the leader exits once its stdin closes");
    assert!(status.success(), "nothing killed the leader: {status:?}");
}

/// A terminate whose check fails sent nothing, and the answer says so: the call ends with the error.
///
/// Mutant: the failed check is a `Sent` outcome whose result is an error.
#[skuld::test]
fn a_terminate_whose_check_fails_says_nothing_was_sent() {
    let (mut child, stdin, _) = group_of_three();
    let pgid = child.id() as i32;
    let root = StatedRoot::with_state(pgid as u32, || crate::signal::RootState::Reaped);
    let capture = crate::send_log::Capture::start();
    let sent = super::term_group_sent(pgid, Some(&root), crate::signal::Signal::Term);
    let steps = capture.group_steps();

    assert_eq!(steps, [GroupStep::Check], "nothing was sent");
    match sent {
        crate::containment::SendAnswer::NotSent(crate::error::Error::Unassessable { detail, source: None }, _) => {
            assert!(detail.contains("was reaped elsewhere"), "{detail}");
        }
        other => panic!("expected NotSent(Unassessable), got {other:?}"),
    }
    drop(stdin);
    let status = child.wait().expect("the leader exits once its stdin closes");
    assert!(status.success(), "nothing signalled the leader: {status:?}");
}

/// Over the host's kernel, the group's send takes the route that kernel has. Where it takes the flag (Linux 6.9+), the
/// send goes through the root's pidfd, which names the group exactly, and nothing goes by the number. Where it refuses
/// the flag, that refused send is followed by a check and the send by the group's number.
///
/// Mutants: "always `killpg`" (6.9+); "the refusal of the flag is the send's answer" (before 6.9).
#[cfg(target_os = "linux")]
#[skuld::test]
fn kill_group_signals_by_the_route_the_running_kernel_has() {
    use crate::test_groups::{probe_group_flag, GroupFlag};
    use std::os::fd::AsFd as _;

    let flag = probe_group_flag().expect("ask the kernel whether it takes the group flag");
    let (mut child, stdin, _) = group_of_three();
    let pidfd = crate::containment::cgroup::test_support::pidfd_of(child.id());
    let root = StatedRoot::with_state(child.id(), || crate::signal::RootState::Unreaped)
        .with_pidfd(pidfd.as_fd(), &crate::identity::HostKernel);
    let capture = crate::send_log::Capture::start();
    let killed = kill_group_pass(
        &crate::identity::HostKernel,
        child.id() as i32,
        Some(&root),
        &mut super::KillReach::default(),
    );
    let steps = capture.group_steps();
    drop(stdin);

    let release = kernel_release();
    match flag {
        GroupFlag::Taken => {
            assert_eq!(
                steps.first(),
                Some(&GroupStep::Group(Route::Pidfd, libc::SIGKILL)),
                "kernel {release} takes the flag, so the group's send goes through the pidfd: {steps:?}"
            );
            assert!(
                !steps.iter().any(|s| matches!(s, GroupStep::Group(Route::Number, _))),
                "kernel {release} takes the flag, so nothing goes by the group's number: {steps:?}"
            );
        }
        GroupFlag::Refused(errno) => {
            assert_eq!(
                steps.get(..3),
                Some(
                    &[
                        GroupStep::Group(Route::Pidfd, libc::SIGKILL),
                        GroupStep::Check,
                        GroupStep::Group(Route::Number, libc::SIGKILL)
                    ][..]
                ),
                "kernel {release} refuses the flag ({errno}), so the group's send goes by its number: {steps:?}"
            );
            assert_each_send_by_number_follows_its_check(&steps);
        }
    }
    killed.expect("kill_group on an owned group");
    let status = child.wait().expect("reap the leader");
    assert_eq!(status.signal(), Some(libc::SIGKILL), "got {status:?}");
}

/// The running kernel's release, for a failure message.
#[cfg(target_os = "linux")]
fn kernel_release() -> String {
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map_or_else(|e| format!("unreadable: {e}"), |r| r.trim().to_owned())
}

/// A kernel without `PIDFD_SIGNAL_PROCESS_GROUP` (before 6.9) gets the group's send by its number,
/// after a check, and nothing through the root's pidfd. Mutant: "the group's send goes through the
/// pidfd whatever the kernel has".
#[cfg(target_os = "linux")]
#[skuld::test]
fn kill_group_sends_by_the_number_on_a_kernel_without_the_group_flag() {
    use std::os::fd::AsFd as _;
    let kernel = crate::test_child::without_group_signal();
    let (mut child, stdin, _) = group_of_three();
    let pidfd = crate::containment::cgroup::test_support::pidfd_of(child.id());
    let root =
        StatedRoot::with_state(child.id(), || crate::signal::RootState::Unreaped).with_pidfd(pidfd.as_fd(), &kernel);
    let capture = crate::send_log::Capture::start();
    kill_group_pass(
        &crate::identity::HostKernel,
        child.id() as i32,
        Some(&root),
        &mut super::KillReach::default(),
    )
    .expect("kill_group on an owned group");
    let steps = capture.group_steps();
    drop(stdin);

    assert_eq!(
        steps.get(..2),
        Some(&[GroupStep::Check, GroupStep::Group(Route::Number, libc::SIGKILL)][..]),
        "{steps:?}"
    );
    assert_each_send_by_number_follows_its_check(&steps);
    let status = child.wait().expect("reap the leader");
    assert_eq!(status.signal(), Some(libc::SIGKILL), "got {status:?}");
}

/// A group send answered `EINVAL` on the flag goes by the number, and nothing of it is kept for the next
/// send: a kill whose first send went by the group's number sends its next send, the check's signal-0
/// probe, through the pidfd when the kernel accepts the flag then (another thread's send showed it, and
/// this thread's filter answered the first so). Here the kernel is stated to answer the first send as a
/// kernel without the flag and every later one with it.
///
/// Mutant: the call keeps the first send's route (the probe goes by no pidfd, so the check cannot say the
/// group has a member through it).
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_group_kill_whose_first_send_went_by_the_number_sends_its_next_send_through_the_pidfd(
    #[fixture(pidfd_group_signal)] _group: &Group,
) {
    use std::os::fd::AsFd as _;
    let kernel = crate::identity::FakeKernel::over(&crate::identity::HostKernel)
        .on_pidfd_group_signal(true)
        .on_first_pidfd_group_signal(false);
    let (mut child, stdin, _) = group_of_three();
    let pidfd = crate::containment::cgroup::test_support::pidfd_of(child.id());
    let root =
        StatedRoot::with_state(child.id(), || crate::signal::RootState::Unreaped).with_pidfd(pidfd.as_fd(), &kernel);
    let capture = crate::send_log::Capture::start();
    kill_group_pass(
        &crate::identity::HostKernel,
        child.id() as i32,
        Some(&root),
        &mut super::KillReach::default(),
    )
    .expect("kill_group on an owned group");
    let steps = capture.group_steps_with_probes();
    drop(stdin);

    assert_eq!(
        steps.get(..3),
        Some(
            &[
                GroupStep::Check,
                GroupStep::Group(Route::Pidfd, 0),
                GroupStep::Group(Route::Number, libc::SIGKILL)
            ][..]
        ),
        "{steps:?}"
    );
    let status = child.wait().expect("reap the leader");
    assert_eq!(status.signal(), Some(libc::SIGKILL), "got {status:?}");
}

/// What a send to a fresh [`group_of_three`] on a filtered thread came to.
#[cfg(target_os = "linux")]
struct FilteredSend<T> {
    answer: T,
    /// The group's steps, with no probe.
    steps: Vec<GroupStep>,
    members: [u32; 2],
    /// How the leader ended, once its stdin was closed after the send.
    status: std::process::ExitStatus,
}

/// `send` to a fresh group of three, by its number and its root, over the host's kernel, on a thread of its own under
/// the seccomp filter `deny` installs.
#[cfg(target_os = "linux")]
fn send_to_a_group_on_a_filtered_thread<T: Send>(
    deny: impl FnOnce() + Send,
    send: impl FnOnce(i32, &StatedRoot<'_>) -> T + Send,
) -> FilteredSend<T> {
    use std::os::fd::AsFd as _;
    let (mut child, stdin, members) = group_of_three();
    let pidfd = crate::containment::cgroup::test_support::pidfd_of(child.id());
    let pgid = child.id() as i32;
    let (answer, steps) = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                deny();
                let root = StatedRoot::with_state(pgid as u32, || crate::signal::RootState::Unreaped)
                    .with_pidfd(pidfd.as_fd(), &crate::identity::HostKernel);
                let capture = crate::send_log::Capture::start();
                (send(pgid, &root), capture.group_steps())
            })
            .join()
            .expect("the sending thread")
    });
    drop(stdin);
    let status = child.wait().expect("reap the leader");
    FilteredSend {
        answer,
        steps,
        members,
        status,
    }
}

/// `kill_group` by [`send_to_a_group_on_a_filtered_thread`]: its answer with what the root's handle was sent, the
/// group's steps, and the leader's status.
#[cfg(target_os = "linux")]
fn kill_a_group_on_a_filtered_thread(
    deny: impl FnOnce() + Send,
) -> (
    Result<Vec<crate::signal::Sig>, crate::error::Error>,
    Vec<GroupStep>,
    std::process::ExitStatus,
) {
    let sent = send_to_a_group_on_a_filtered_thread(deny, |pgid, root| {
        kill_group_pass(
            &crate::identity::HostKernel,
            pgid,
            Some(root),
            &mut super::KillReach::default(),
        )
        .map(|()| root.signal_calls())
    });
    (sent.answer, sent.steps, sent.status)
}

/// A host whose filter refuses `pidfd_send_signal` (`EPERM`) lets no signal of cosca's reach the group: a cooperative
/// stop sends nothing by a number, and its answer names every member that is still up, with the errno.
///
/// Mutants: a listed member is probed by its number (only the root is named); a refused group send is retried by the
/// number (the leader dies of `SIGTERM`).
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_cooperative_stop_under_a_filter_that_refuses_pidfd_sends_names_every_member_and_sends_nothing() {
    let sent = send_to_a_group_on_a_filtered_thread(
        || crate::test_seccomp::deny_pidfd_send_signal_on_this_thread(libc::EPERM),
        |pgid, root| super::term_group(pgid, Some(root)),
    );

    let by_number = |step: &GroupStep| {
        matches!(
            step,
            GroupStep::Group(Route::Number, _)
                | GroupStep::Leader(Route::Number, _)
                | GroupStep::Member(Route::Number, ..)
        )
    };
    assert!(!sent.steps.iter().any(by_number), "{:?}", sent.steps);
    assert_eq!(
        sent.status.code(),
        Some(0),
        "nothing reached the leader: {:?}",
        sent.status
    );
    let error = sent.answer.expect_err("nobody took the signal");
    assert!(matches!(error, crate::error::Error::Containment { .. }), "{error:?}");
    let refusers = super::unix_tests::members_below(&error);
    for member in sent.members {
        let refusal = format!("pid {member}: refused the signal");
        assert!(
            refusers
                .iter()
                .any(|(said, code)| said.ends_with(&refusal) && *code == Some(libc::EPERM)),
            "pid {member}: {refusers:?}"
        );
    }
}

/// A group send that the kernel answers `EINVAL` goes by the group's
/// number, after a check (a kernel before 6.9 checks the flags before anything else): that call's
/// route, and nothing is kept. Here a seccomp filter on
/// one thread answers the group's `SIGKILL` so, on a kernel that takes the flag.
///
/// Mutants: the `EINVAL` is that send's own answer (nothing reaches the group); the answer is kept
/// (the later send goes by the number).
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_group_send_answered_einval_goes_by_the_number_and_keeps_nothing(#[fixture(pidfd_group_signal)] _group: &Group) {
    let (killed, steps, status) = kill_a_group_on_a_filtered_thread(|| {
        crate::test_seccomp::deny_group_signal_on_this_thread(Some(libc::SIGKILL), libc::EINVAL);
    });
    assert!(
        killed.is_ok(),
        "the group was killed by its number: {killed:?}, {steps:?}"
    );
    assert_eq!(
        steps.get(..3),
        Some(
            &[
                GroupStep::Group(Route::Pidfd, libc::SIGKILL),
                GroupStep::Check,
                GroupStep::Group(Route::Number, libc::SIGKILL)
            ][..]
        ),
        "{steps:?}"
    );
    assert_each_send_by_number_follows_its_check(&steps);
    assert_eq!(status.signal(), Some(libc::SIGKILL), "got {status:?}");

    let (killed, steps, status) = kill_a_group_on_a_filtered_thread(|| {});
    assert!(killed.is_ok(), "{killed:?}, {steps:?}");
    assert_eq!(
        steps.first(),
        Some(&GroupStep::Group(Route::Pidfd, libc::SIGKILL)),
        "nothing was kept: {steps:?}"
    );
    assert_eq!(status.signal(), Some(libc::SIGKILL), "got {status:?}");
}

/// A group send answered `EINVAL` goes by the group's number after another call's send answered present,
/// as it does before one: nothing is kept, so no call's answer depends on what another thread has seen.
/// Here an unfiltered call's send shows the flag, then a seccomp filter on another thread answers the
/// group's `SIGKILL` `EINVAL`.
///
/// Mutant: once a send has answered present, an `EINVAL` is that send's own answer (nothing reaches the
/// group).
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_group_send_answered_einval_after_another_send_answered_present_still_goes_by_the_number(
    #[fixture(pidfd_group_signal)] _group: &Group,
) {
    let (killed, steps, status) = kill_a_group_on_a_filtered_thread(|| {});
    assert!(killed.is_ok(), "{killed:?}, {steps:?}");
    assert_eq!(
        steps.first(),
        Some(&GroupStep::Group(Route::Pidfd, libc::SIGKILL)),
        "the flag was shown: {steps:?}"
    );
    assert_eq!(status.signal(), Some(libc::SIGKILL), "got {status:?}");

    let (killed, steps, status) = kill_a_group_on_a_filtered_thread(|| {
        crate::test_seccomp::deny_group_signal_on_this_thread(Some(libc::SIGKILL), libc::EINVAL);
    });
    assert!(
        killed.is_ok(),
        "the group was killed by its number: {killed:?}, {steps:?}"
    );
    assert_eq!(
        steps.get(..3),
        Some(
            &[
                GroupStep::Group(Route::Pidfd, libc::SIGKILL),
                GroupStep::Check,
                GroupStep::Group(Route::Number, libc::SIGKILL)
            ][..]
        ),
        "{steps:?}"
    );
    assert_each_send_by_number_follows_its_check(&steps);
    assert_eq!(status.signal(), Some(libc::SIGKILL), "got {status:?}");
}

/// A group send through the pidfd that is refused with `EPERM` (here a seccomp filter's; the kernel's
/// own for a group whose every member is another user's) is that send's answer: the root, found in the group, is
/// sent its one resend through its handle, and the members theirs. Nothing is kept, so a later send goes through
/// the pidfd again.
///
/// Mutants: the leader is sent a signal of its own before its resend; the refusal reads as a kernel without the flag (the group goes by its number); the refusal
/// is kept as a kernel without the flag (the later send goes by the number).
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_group_send_refused_with_eperm_resends_to_the_root_and_keeps_nothing(
    #[fixture(pidfd_group_signal)] _group: &Group,
) {
    let (killed, steps, _) = kill_a_group_on_a_filtered_thread(|| {
        crate::test_seccomp::deny_group_signal_on_this_thread(Some(libc::SIGKILL), libc::EPERM);
    });
    let resent = killed.expect("the root and the members were killed");
    assert_eq!(resent, [crate::signal::Sig::Kill], "{steps:?}");
    assert_eq!(
        steps.first(),
        Some(&GroupStep::Group(Route::Pidfd, libc::SIGKILL)),
        "{steps:?}"
    );
    assert!(
        !steps
            .iter()
            .any(|s| matches!(s, GroupStep::Leader(..) | GroupStep::Group(Route::Number, _))),
        "{steps:?}"
    );

    let (killed, steps, status) = kill_a_group_on_a_filtered_thread(|| {});
    assert!(killed.is_ok(), "{killed:?}, {steps:?}");
    assert_eq!(
        steps.first(),
        Some(&GroupStep::Group(Route::Pidfd, libc::SIGKILL)),
        "nothing was kept: {steps:?}"
    );
    assert_eq!(status.signal(), Some(libc::SIGKILL), "got {status:?}");
}

/// A `SIGCONT` to a group goes through the root's pidfd where the kernel has
/// `PIDFD_SIGNAL_PROCESS_GROUP`, even where a signal-0 send to the group is refused: the kernel lets
/// `SIGCONT` reach a member of the caller's session that refuses other signals (another user's), so
/// only the send itself can answer for it. Here a seccomp filter refuses the group's signal 0 with
/// `EPERM`.
///
/// Mutant: a signal-0 send asks first, and its refusal stands in for the send (the leader alone is
/// sent `SIGCONT`).
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_sigcont_to_a_group_goes_through_the_pidfd_where_its_signal_0_is_refused(
    #[fixture(pidfd_group_signal)] _group: &Group,
) {
    use std::os::fd::AsFd as _;
    let (mut child, stdin, _) = group_of_three();
    let pidfd = crate::containment::cgroup::test_support::pidfd_of(child.id());
    let pgid = child.id() as i32;
    let (sent, steps) = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                crate::test_seccomp::deny_group_signal_on_this_thread(Some(0), libc::EPERM);
                let root = StatedRoot::unreaped().with_pidfd(pidfd.as_fd(), &crate::identity::HostKernel);
                let capture = crate::send_log::Capture::start();
                let sent = super::term_group_sent(pgid, Some(&root), crate::signal::Signal::Cont);
                (sent, capture.group_steps())
            })
            .join()
            .expect("the sending thread")
    });
    drop(stdin);
    child.wait().expect("reap the leader");

    assert_eq!(
        steps.first(),
        Some(&GroupStep::Group(Route::Pidfd, libc::SIGCONT)),
        "{steps:?}"
    );
    assert!(
        !steps.iter().any(|s| matches!(s, GroupStep::Leader(..))),
        "the group's own send went out: {steps:?}"
    );
    assert_eq!(sent.outcome(), crate::stop::SendOutcome::Sent, "{sent:?}");
}

/// After a refused group send, the leader's `SIGTERM` goes through the root's pidfd when it has one,
/// never by its number. Mutant: "the leader by number".
#[cfg(target_os = "linux")]
#[skuld::test]
fn the_leader_signal_goes_through_the_root_pidfd() {
    use std::os::fd::AsFd as _;
    let (mut child, stdin, _) = group_of_three();
    let pidfd = crate::containment::cgroup::test_support::pidfd_of(child.id());
    let root = StatedRoot::with_state(child.id(), || crate::signal::RootState::Unreaped)
        .with_pidfd(pidfd.as_fd(), &crate::identity::HostKernel);
    let capture = crate::send_log::Capture::start();
    let refused = super::fault::refuse_group_sends();
    super::term_group(child.id() as i32, Some(&root)).expect("term_group on an owned group");
    drop(refused);
    let steps = capture.group_steps();
    drop(stdin);

    assert!(
        steps
            .iter()
            .any(|s| matches!(s, GroupStep::Leader(Route::Pidfd, libc::SIGTERM))),
        "{steps:?}"
    );
    assert!(
        !steps.iter().any(|s| matches!(s, GroupStep::Leader(Route::Number, _))),
        "{steps:?}"
    );
    assert_each_send_by_number_follows_its_check(&steps);
    let status = child.wait().expect("reap the leader");
    assert_eq!(status.signal(), Some(libc::SIGTERM), "got {status:?}");
}

/// After a refused group send, a root with no pidfd gets the leader's `SIGTERM` by its number,
/// right after a check, and it ends the leader. Mutant: "the leader's signal by number is not made"
/// (the leader then exits at its stdin's EOF).
#[skuld::test]
fn term_group_ends_the_leader_by_its_number_when_the_group_send_is_refused() {
    let (mut child, stdin, _) = group_of_three();
    let root = StatedRoot::unreaped();
    let capture = crate::send_log::Capture::start();
    let refused = super::fault::refuse_group_sends();
    let result = super::term_group(child.id() as i32, Some(&root));
    drop(refused);
    let steps = capture.group_steps();
    drop(stdin);
    let status = child.wait().expect("reap the leader");

    assert_eq!(status.signal(), Some(libc::SIGTERM), "got {status:?}");
    assert!(
        steps
            .iter()
            .any(|s| matches!(s, GroupStep::Leader(Route::Number, libc::SIGTERM))),
        "{steps:?}"
    );
    assert_each_send_by_number_follows_its_check(&steps);
    result.expect("term_group on an owned group");
}

/// The leader's own signal, answered `ESRCH` for a leader whose check says it is unreaped, finds it exited:
/// macOS answers so while a process is exiting and not yet a zombie. The leader here is reaped, for the same
/// answer at any time, and its members keep its number from being used again.
///
/// Mutant: the exiting leader is `Gone`.
#[cfg(target_os = "macos")]
#[skuld::test]
fn the_leader_signal_to_an_exiting_leader_is_exited() {
    let (mut child, stdin, _) = group_of_three();
    child.kill().expect("kill the leader");
    child
        .wait()
        .expect("reap the leader; the members keep the group's number in use");
    let root = StatedRoot::with_state(child.id(), || crate::signal::RootState::Unreaped);
    let sent = super::signal_direct(child.id() as i32, super::Signal::SIGTERM, Some(&root));
    drop(stdin);

    assert_eq!(
        sent.expect("an exiting leader is no failure"),
        crate::signal::Sent::Exited { seen: false }
    );
}

/// The leader's own signal through the pidfd of a leader reaped elsewhere, whose group still has members,
/// finds it gone.
///
/// Mutant: every `ESRCH` is `Exited`.
#[cfg(target_os = "linux")]
#[skuld::test]
fn the_leader_signal_to_a_reaped_leader_is_gone() {
    use std::os::fd::AsFd as _;
    let (mut child, stdin, _) = group_of_three();
    let pidfd = crate::containment::cgroup::test_support::pidfd_of(child.id());
    child.kill().expect("kill the leader");
    child
        .wait()
        .expect("reap the leader; the members keep the group's number in use");
    let root = StatedRoot::with_state(child.id(), || crate::signal::RootState::Reaped)
        .with_pidfd(pidfd.as_fd(), &crate::identity::HostKernel);
    let sent = super::signal_direct(child.id() as i32, super::Signal::SIGTERM, Some(&root));
    drop(stdin);

    assert_eq!(sent.expect("a reaped leader is no failure"), crate::signal::Sent::Gone);
}

/// A group send the kernel refused whole, whose fallback (the leader's signal) finds the leader gone,
/// reached nobody: the members are up and the check after it finds nothing wrong, so the answer is `Ok`,
/// and the send did not go out ([`SendAnswer::outcome`](crate::containment::SendAnswer::outcome)).
///
/// Mutant: a refused group send followed by a fallback that found nothing is `Sent`.
#[skuld::test]
fn a_refused_group_send_whose_leader_is_gone_reached_nobody() {
    let (mut child, stdin, _) = group_of_three();
    let pgid = child.id() as i32;
    child.kill().expect("kill the leader");
    child
        .wait()
        .expect("reap the leader; the members keep the group's number in use");
    let refused = super::fault::refuse_group_sends();
    let sent = super::term_group_sent(pgid, Some(&StatedRoot::unreaped()), crate::signal::Signal::Term);
    drop(refused);
    drop(stdin);

    assert_eq!(sent.outcome(), crate::stop::SendOutcome::NotSent, "{sent:?}");
    sent.into_tree_result()
        .expect("the members are up: the check finds nothing wrong");
}

/// A group send the kernel refused whole, whose fallback reached the leader, went out to one process,
/// though the check after it finds every member refused its probe: the error is the check's, and the
/// outcome is `Sent`.
///
/// Mutant: an error from the check after a send that reached the leader reads the send as not made.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_refused_group_send_whose_leader_got_it_went_out_whatever_the_check_found() {
    let (mut child, stdin, _) = group_of_three();
    let refused = super::fault::refuse_group_sends();
    let refusing = super::fault::refuse_probes();
    let sent = super::term_group_sent(
        child.id() as i32,
        Some(&StatedRoot::unreaped()),
        crate::signal::Signal::Term,
    );
    drop((refused, refusing));
    drop(stdin);
    child.wait().expect("reap the leader");

    assert_eq!(sent.outcome(), crate::stop::SendOutcome::Sent, "{sent:?}");
    sent.into_tree_result()
        .expect_err("the refused probes leave the members refused");
}

/// A `SIGCONT` the kernel refused for the group reached no member by the group's send, whatever their session: a
/// member of the caller's session whose probe is refused is named. The leader took its own send.
///
/// Mutants: the session rule ignores what the send reached; a send that reached the leader alone counts for every
/// member.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_sigcont_refused_for_the_group_names_the_members_its_leader_alone_took() {
    let (mut child, stdin, members) = group_of_three();
    let leader = child.id();
    let refused = super::fault::refuse_group_sends();
    let refusing = super::fault::refuse_probes();
    let sent = super::term_group_sent(
        leader as i32,
        Some(&StatedRoot::unreaped()),
        crate::signal::Signal::Cont,
    );
    drop((refused, refusing));
    drop(stdin);
    child.wait().expect("reap the leader");

    let error = sent
        .into_tree_result()
        .expect_err("the members were not sent the SIGCONT");
    let said = crate::error::said(&error);
    for member in members {
        assert!(said.contains(&format!("pid {member}: refused")), "{said}");
    }
    assert!(!said.contains(&format!("pid {leader}:")), "the leader took it: {said}");
}

/// A `SIGCONT` refused for the group whose leader is gone reached nobody: a member of the caller's session whose
/// probe is refused is named.
///
/// Mutant: a send that reached nobody counts for a member of the caller's session.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_sigcont_that_reached_nobody_names_the_members() {
    let (mut child, stdin, members) = group_of_three();
    let pgid = child.id() as i32;
    child.kill().expect("kill the leader");
    child
        .wait()
        .expect("reap the leader; the members keep the group's number in use");
    let refused = super::fault::refuse_group_sends();
    let refusing = super::fault::refuse_probes();
    let sent = super::term_group_sent(pgid, Some(&StatedRoot::unreaped()), crate::signal::Signal::Cont);
    drop((refused, refusing));
    drop(stdin);

    assert_eq!(sent.outcome(), crate::stop::SendOutcome::NotSent, "{sent:?}");
    let error = sent
        .into_tree_result()
        .expect_err("the members were not sent the SIGCONT");
    let said = crate::error::said(&error);
    for member in members {
        assert!(said.contains(&format!("pid {member}: refused")), "{said}");
    }
}

/// After a `SIGCONT` the group took, a member whose probe is refused and whose session read answers `ESRCH` is gone,
/// and one whose session read fails otherwise is named.
///
/// Mutants: `ESRCH` keeps the refusal; any other failure counts as the caller's session.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_sigcont_member_whose_session_read_fails_is_named_unless_it_is_gone() {
    for (errno, gone) in [(libc::ESRCH, true), (libc::EINVAL, false)] {
        let (mut child, stdin, members) = group_of_three();
        let refusing = super::fault::refuse_probes().with_member_sessions_failing(errno);
        let sent = super::term_group_sent(
            child.id() as i32,
            Some(&StatedRoot::unreaped()),
            crate::signal::Signal::Cont,
        );
        drop(refusing);
        drop(stdin);
        child.wait().expect("reap the leader");

        match (sent.into_tree_result(), gone) {
            (Ok(()), true) => {}
            (Err(error), false) => {
                let said = crate::error::said(&error);
                assert!(
                    members.iter().all(|m| said.contains(&format!("pid {m}: refused"))),
                    "{errno}: {said}"
                );
            }
            (got, _) => panic!("{errno}: got {got:?}"),
        }
    }
}

/// A `SIGCONT` sent after this process left its members' session by `setsid` (here in the root's check, right
/// before the group's send) does not count a member of that old session as reached: one whose probe is refused is
/// named.
///
/// Mutant: the caller's session is read once, before the send.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_sigcont_sent_after_this_process_left_the_members_session_names_them() {
    use nix::unistd::{getsid, setpgid, setsid, Pid};
    use std::os::unix::process::CommandExt as _;
    let (mut child, stdin, members) = group_of_three();
    // `setsid` refuses a group leader, as nextest makes each test: this process joins its own child's group first.
    let joined = crate::test_child::blocker_with(|cmd| {
        cmd.process_group(0);
    });
    setpgid(Pid::from_raw(0), Pid::from_raw(joined.id() as i32)).expect("join the blocker's group");
    let moved = std::cell::Cell::new(false);
    let root = StatedRoot::with_state(std::process::id(), || {
        if !moved.replace(true) {
            setsid().expect("leave the members' session");
        }
        crate::signal::RootState::Unreaped
    });
    let refusing = super::fault::refuse_probes();
    let sent = super::term_group_sent(child.id() as i32, Some(&root), crate::signal::Signal::Cont);
    drop(refusing);
    let moved_away = members
        .iter()
        .all(|&m| getsid(Some(Pid::from_raw(m as i32))).ok() != getsid(None).ok());
    drop(stdin);
    child.wait().expect("reap the leader");

    assert!(
        moved.get() && moved_away,
        "precondition: the send went out from another session"
    );
    let error = sent
        .into_tree_result()
        .expect_err("the members' session is not this process's at the send");
    let said = crate::error::said(&error);
    for member in members {
        assert!(said.contains(&format!("pid {member}: refused")), "{said}");
    }
}

/// A send to the group of a root whose pidfd shows the leader gone (the kernel answers `ESRCH`) went to
/// nobody.
///
/// Mutant: an `ESRCH` from the group's send reads as `Sent`.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_group_send_the_kernel_answers_with_esrch_reached_nobody(
    #[fixture(pidfd_group_signal)] _group: &Group,
    #[fixture(stray_signal)] _stray: &Group,
) {
    use std::os::fd::AsFd as _;
    use std::os::unix::process::CommandExt as _;
    let mut child = StdChild::spawn(std::process::Command::new("true").process_group(0));
    let pidfd = crate::containment::cgroup::test_support::pidfd_of(child.id());
    let pgid = child.id() as i32;
    child
        .wait()
        .expect("the leader exits and is reaped; the pidfd names it still");
    let root = StatedRoot::unreaped().with_pidfd(pidfd.as_fd(), &crate::identity::HostKernel);
    let sent = super::term_group_sent(pgid, Some(&root), crate::signal::Signal::Term);

    assert_eq!(sent.outcome(), crate::stop::SendOutcome::NotSent, "{sent:?}");
}

/// A member's signal-0 probe is a send like any other: recorded, and refused by the probe seam.
/// The group's own `SIGTERM` is refused, so the members are alive at the listing. Mutant: "the
/// member probe bypasses `send_signal`".
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_member_probe_is_a_recorded_send() {
    let (mut child, stdin, members) = group_of_three();
    let root = StatedRoot::unreaped();
    let capture = crate::send_log::Capture::start();
    let refused = super::fault::refuse_group_sends();
    let refusing = super::fault::refuse_probes();
    let result = super::term_group(child.id() as i32, Some(&root));
    drop((refused, refusing));
    let steps = capture.group_steps_with_probes();
    drop(stdin);
    child.wait().expect("reap the leader");

    for member in members {
        assert!(
            steps.contains(&GroupStep::Member(Route::Pidfd, member, 0)),
            "member {member} was probed: {steps:?}"
        );
    }
    match result {
        Err(error @ crate::error::Error::Containment { .. }) => {
            // Each member refused is named below the error, with its own cause.
            let said = crate::error::said(&error);
            assert!(
                members.iter().all(|m| said.contains(&format!("pid {m}: refused"))),
                "{said}"
            );
        }
        other => panic!("the refused probes leave the members refused, got {other:?}"),
    }
}

/// A group's kill reads where its root is once, after its send, and that place alone decides. A root elsewhere then
/// is not reached, is no error, and is sent nothing, whether the group's send was delivered, was refused, or reached
/// nobody. One still in the group is sent the one resend through its handle, and no signal as the group's leader.
///
/// Mutants: the place is read before the send; a root elsewhere is an error; the leader is sent the refused group's
/// `SIGKILL` whatever its group.
#[skuld::test]
fn a_group_kill_settles_its_root_by_its_place_after_the_send() {
    use crate::containment::dispatch::TreeKillOutcome;
    use crate::containment::RootReach;
    use crate::signal::{Sent, Sig};

    /// A group no process of this session is in.
    const EMPTY: i32 = 2_000_000_000;
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum GroupSend {
        Delivered,
        Refused,
        ReachedNobody,
    }
    for (inside, send) in [
        (false, GroupSend::Delivered),
        (false, GroupSend::Refused),
        (false, GroupSend::ReachedNobody),
        (true, GroupSend::Refused),
    ] {
        let row = (inside, send);
        let (mut leader, stdin, _) = group_of_three();
        // A root elsewhere leads a group of its own.
        let (mut other, other_stdin, _) = group_of_three();
        let pid = if inside { leader.id() } else { other.id() };
        let root = StatedRoot::unreaped_leading(pid).answering(Sent::Delivered);
        let pgid = if send == GroupSend::ReachedNobody {
            EMPTY
        } else {
            leader.id() as i32
        };
        let refusing = (send == GroupSend::Refused).then(super::fault::refuse_group_sends);
        let capture = crate::send_log::Capture::start();

        let (report, wait) = super::kill_group_tree(&crate::identity::HostKernel, pgid, Some(&root)).split();

        let steps = capture.group_steps_with_probes();
        drop((capture, refusing));
        assert!(
            matches!(report.outcome, TreeKillOutcome::Ran(Ok(()))),
            "{row:?}: {report:?}"
        );
        let (reach, resends): (_, &[Sig]) = if inside {
            (RootReach::Reached, &[Sig::Kill])
        } else {
            (RootReach::NotReached, &[])
        };
        assert_eq!(wait.root_reach(), reach, "{row:?}");
        assert_eq!(root.signal_calls(), resends, "{row:?}");
        assert!(
            !steps
                .iter()
                .any(|step| matches!(step, GroupStep::Leader(_, libc::SIGKILL))),
            "{row:?}: {steps:?}"
        );
        #[cfg(target_os = "linux")]
        {
            // The signal 0 that proves whose group was read.
            let read = steps.iter().position(|step| matches!(step, GroupStep::Leader(_, 0)));
            let sent = steps
                .iter()
                .position(|step| matches!(step, GroupStep::Group(_, libc::SIGKILL)));
            assert!(read.is_some() && sent.is_some() && sent < read, "{row:?}: {steps:?}");
        }
        drop((stdin, other_stdin));
        leader.wait().expect("reap the leader");
        let status = other.wait().expect("reap the other group's leader");
        assert!(status.success(), "{row:?}: nothing reached the other group: {status:?}");
    }
}
