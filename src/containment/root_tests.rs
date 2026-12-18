use super::{look, number_holds, NumberLook, Refusal, Root as _};
use crate::signal::RootState;
use crate::test_support::stated_root::StatedRoot;

/// A pgid no test process holds: the checks only name it in their text.
const PGID: i32 = 999_999;

// look -----

/// What `look` answered, in a comparable shape.
#[derive(Debug, PartialEq, Eq)]
enum Answer {
    Trusted,
    /// macOS: the root is `Unpinned` or `Unknown`.
    Untrusted,
    /// `MayNameAnother`, with the refusal's kind.
    MayNameAnother(&'static str),
}

fn answered(state: impl Fn() -> RootState) -> Answer {
    let root = StatedRoot::with_state(PGID as u32, state);
    match look(&root) {
        NumberLook::Trusted => Answer::Trusted,
        NumberLook::Untrusted(_) => Answer::Untrusted,
        NumberLook::GroupGone => panic!("only a look through the root's pidfd answers GroupGone"),
        NumberLook::MayNameAnother { refusal, .. } => Answer::MayNameAnother(match refusal {
            Refusal::ReapedElsewhere(_) => "elsewhere",
            Refusal::Unsure(..) => "unsure",
            Refusal::Unpinned(_) => "unpinned",
        }),
    }
}

/// `look` over every state a root's own handle answers.
#[skuld::test]
fn look_answers_each_state() {
    // macOS trusts no number its root's handle cannot vouch for.
    #[cfg(target_os = "macos")]
    let unknown_answer = Answer::Untrusted;
    #[cfg(not(target_os = "macos"))]
    let unknown_answer = Answer::MayNameAnother("unsure");
    assert_eq!(answered(|| RootState::Unreaped), Answer::Trusted);
    assert_eq!(
        answered(|| RootState::Unknown(std::sync::Arc::new(std::io::Error::other("forced")))),
        unknown_answer
    );
    assert_eq!(answered(|| RootState::Reaped), Answer::MayNameAnother("elsewhere"));
}

/// macOS: an `Unpinned` root is `Untrusted`.
#[cfg(target_os = "macos")]
#[skuld::test]
fn look_answers_an_unpinned_root_untrusted() {
    assert_eq!(answered(|| RootState::Unpinned), Answer::Untrusted);
}

/// A root seen by its caller is decided on that look, and each send's check still reads the root's
/// own state.
///
/// Mutants: `Seen` answers the root's own state for the look; it answers the look for every read.
#[skuld::test]
fn a_seen_root_is_decided_on_its_callers_look_and_checked_on_its_own_state() {
    let root = StatedRoot::with_state(PGID as u32, || {
        RootState::Unknown(std::sync::Arc::new(std::io::Error::other("forced")))
    });
    let seen = super::Seen::new(&root, RootState::Reaped);

    assert!(matches!(
        look(&seen),
        NumberLook::MayNameAnother {
            refusal: Refusal::ReapedElsewhere(_),
            ..
        }
    ));
    assert!(matches!(seen.state(), RootState::Unknown(_)), "{:?}", seen.state());
}

/// A root its caller saw reaped has exited: it is not looked at again, though a look would fail.
///
/// Mutant: `Seen` reads the root's exit whatever its caller saw.
#[skuld::test]
fn a_root_its_caller_saw_reaped_has_exited_with_no_further_look() {
    use crate::os_process::fake::Answer;
    use crate::test_child::over_fake::{child_over, root_looking, ABSENT_PID};

    let child = child_over(&root_looking([Answer::Err(std::io::ErrorKind::InvalidData)]));
    let held = child.proc.hold(ABSENT_PID);

    let exited = super::Seen::new(&held, RootState::Reaped).exited();

    assert!(matches!(exited, Ok(true)), "{exited:?}");
}

// number_holds -----

/// A send by the group's number is allowed only while the root is unreaped.
#[skuld::test]
fn number_holds_only_for_an_unreaped_root() {
    let root = StatedRoot::with_state(PGID as u32, || RootState::Unreaped);
    assert!(number_holds(&root, RootState::Unreaped).is_ok());
    let refused = [
        (RootState::Reaped, "reaped elsewhere"),
        (
            RootState::Unknown(std::sync::Arc::new(std::io::Error::other("a failed peek"))),
            "could not say whether it",
        ),
        (RootState::Unpinned, "not pinned"),
    ];
    for (state, why) in refused {
        let label = format!("{state:?}");
        let err = number_holds(&root, state).expect_err(&label).to_string();
        assert!(err.contains(why), "{label}: {err}");
    }
}

/// A handle that could not say whether the root was reaped refuses with its error as the `source()`,
/// with its OS code, and not in the text, for the refusal and for the group's check that wraps it.
///
/// Mutant: the refusal formats the error into its text, or drops it.
#[skuld::test]
fn an_unsure_refusal_has_the_peeks_error_as_its_source() {
    use crate::containment::NotItsGroup;

    let os_error = std::io::Error::from_raw_os_error(libc::EPERM).to_string();
    let refusal = number_holds(
        &StatedRoot::unreaped(),
        RootState::Unknown(std::sync::Arc::new(std::io::Error::from_raw_os_error(libc::EPERM))),
    )
    .expect_err("an unsure handle refuses");
    assert!(!refusal.to_string().contains(&os_error), "{refusal}");
    // Read from the immediate source on purpose: the test pins that layer.
    let code = |e: &dyn std::error::Error| {
        let io = e
            .source()
            .and_then(|s| s.downcast_ref::<std::io::Error>())
            .expect("the immediate source is the peek's io::Error");
        io.raw_os_error()
    };
    assert_eq!(code(&refusal), Some(libc::EPERM));
    let unproven = NotItsGroup::unproven(refusal, None);
    assert!(!unproven.to_string().contains(&os_error), "{unproven}");
    assert_eq!(code(&unproven), Some(libc::EPERM));
    assert!(std::error::Error::source(&NotItsGroup::Empty).is_none());
}

// check_number through the root's pidfd -----

#[cfg(target_os = "linux")]
mod pidfd {
    use std::os::fd::AsFd as _;
    use std::os::unix::process::ExitStatusExt as _;

    use crate::containment::root::{through_the_pidfd, NumberLook};
    use crate::containment::{check_number, NotItsGroup, Refusal};
    use crate::identity::{FakeKernel, HostKernel, Kernel};
    use crate::send_log::{Capture, GroupStep, Route};
    use crate::signal::RootState;
    use crate::test_child::{await_member_ready, member_command, StdChild};
    use crate::test_groups::{pidfd_group_signal, Group};
    use crate::test_support::stated_root::StatedRoot;

    /// A leader in a group of its own, blocked on its stdin, and its pidfd.
    fn leader() -> (StdChild, std::os::fd::OwnedFd) {
        let mut leader = StdChild::spawn(&mut member_command(0));
        await_member_ready(&mut leader);
        let pidfd = crate::containment::cgroup::test_support::pidfd_of(leader.id());
        (leader, pidfd)
    }

    /// Kills and reaps `leader`, which leaves its group's number free once no member is left.
    fn kill_and_reap(mut leader: StdChild) {
        leader.kill().expect("kill the leader");
        let status = leader.wait().expect("reap the leader");
        assert_eq!(status.signal(), Some(libc::SIGKILL), "got {status:?}");
    }

    /// A root of `pid` whose own handle says it was reaped elsewhere, with `pidfd` on `kernel`.
    fn reaped_elsewhere<'a>(pid: u32, pidfd: std::os::fd::BorrowedFd<'a>, kernel: &'a dyn Kernel) -> StatedRoot<'a> {
        StatedRoot::with_state(pid, || RootState::Reaped).with_pidfd(pidfd, kernel)
    }

    fn reaped_elsewhere_text(pid: u32) -> String {
        format!("the root (pid {pid}) was reaped elsewhere")
    }

    /// The host's kernel, stated with `PIDFD_SIGNAL_PROCESS_GROUP`, for a group probe the fault seam
    /// answers: no probe reaches the kernel.
    fn with_group_signal() -> FakeKernel<'static> {
        FakeKernel::over(&HostKernel).on_pidfd_group_signal(true)
    }

    /// A pidfd of this test's own process: a root for a check whose group probe is answered by the
    /// fault seam, or never made, so no process of its own is needed.
    fn own_pidfd() -> std::os::fd::OwnedFd {
        crate::containment::cgroup::test_support::pidfd_of(std::process::id())
    }

    /// A look whose root was reaped elsewhere, before its pidfd is asked.
    fn reaped_look(pid: u32) -> NumberLook {
        NumberLook::MayNameAnother {
            refusal: Refusal::ReapedElsewhere(pid),
            causes: None,
        }
    }

    /// A reaped root's group with no member left has no tree to signal, but a root its handle cannot
    /// answer for may have left its group alive, so it keeps the reason it may name another process.
    #[skuld::test]
    fn through_the_pidfd_keeps_a_root_its_handle_cannot_answer_for(#[fixture(pidfd_group_signal)] _group: &Group) {
        use std::os::unix::process::CommandExt as _;

        let mut lone = crate::test_spawn::spawn(std::process::Command::new("true").process_group(0)).expect("spawn");
        let pidfd = crate::containment::cgroup::test_support::pidfd_of(lone.id());
        lone.wait().expect("reap it");
        let root = StatedRoot::unreaped().with_pidfd(pidfd.as_fd(), &HostKernel);
        let decide = |refusal| through_the_pidfd(NumberLook::MayNameAnother { refusal, causes: None }, &root);
        let pid = super::PGID as u32;
        let unsure = Refusal::Unsure(pid, std::sync::Arc::new(std::io::Error::other("forced")));
        assert!(matches!(decide(Refusal::ReapedElsewhere(pid)), NumberLook::GroupGone));
        assert!(matches!(
            decide(unsure),
            NumberLook::MayNameAnother {
                refusal: Refusal::Unsure(..),
                ..
            }
        ));
    }

    /// On a kernel without `PIDFD_SIGNAL_PROCESS_GROUP` the look keeps its refusal and probes
    /// nothing, though the root's group has a member.
    ///
    /// Mutant: the look probes the group whatever the kernel has.
    #[skuld::test]
    fn a_look_on_a_kernel_without_the_group_flag_keeps_its_refusal() {
        let kernel = crate::test_child::without_group_signal();
        let (leader, pidfd) = leader();
        let pid = leader.id();
        let root = reaped_elsewhere(pid, pidfd.as_fd(), &kernel);
        let capture = Capture::start();
        let decided = through_the_pidfd(reaped_look(pid), &root);
        let steps = capture.group_steps_with_probes();
        kill_and_reap(leader);

        assert_eq!(steps, [], "nothing was probed");
        assert!(
            matches!(
                decided,
                NumberLook::MayNameAnother {
                    refusal: Refusal::ReapedElsewhere(_),
                    causes: None,
                }
            ),
            "the look keeps its refusal"
        );
    }

    /// A reaped root whose group has no member left fails the check, though its state would pass
    /// it: its number may name another group.
    #[skuld::test]
    fn check_fails_once_the_group_has_no_member(#[fixture(pidfd_group_signal)] _group: &Group) {
        let (leader, pidfd) = leader();
        kill_and_reap(leader);
        let root = StatedRoot::unreaped().with_pidfd(pidfd.as_fd(), &HostKernel);
        assert!(matches!(check_number(Some(&root)), Err(NotItsGroup::Empty)));
    }

    /// A root reaped elsewhere whose group still has a member passes the check, though its state
    /// fails it: the group's number is still its own.
    #[skuld::test]
    fn check_passes_while_the_group_has_a_member(#[fixture(pidfd_group_signal)] _group: &Group) {
        let (leader, pidfd) = leader();
        let mut member = StdChild::spawn(&mut member_command(leader.id() as i32));
        await_member_ready(&mut member);
        let root = reaped_elsewhere(leader.id(), pidfd.as_fd(), &HostKernel);
        kill_and_reap(leader);
        check_number(Some(&root)).expect("a group with a member left");
    }

    /// On a kernel without `PIDFD_SIGNAL_PROCESS_GROUP` the root's state answers the check, even for
    /// a group with a member, and nothing is probed.
    ///
    /// Mutant: the check probes the group whatever the kernel has (the group's member then passes the
    /// reaped root).
    #[skuld::test]
    fn check_asks_the_roots_state_on_a_kernel_without_the_group_flag() {
        let kernel = crate::test_child::without_group_signal();
        let (leader, pidfd) = leader();
        let pid = leader.id();
        let reaped = reaped_elsewhere(pid, pidfd.as_fd(), &kernel);
        let capture = Capture::start();
        let failed = check_number(Some(&reaped));
        let unreaped = StatedRoot::unreaped().with_pidfd(pidfd.as_fd(), &kernel);
        let passed = check_number(Some(&unreaped));
        let steps = capture.group_steps_with_probes();
        kill_and_reap(leader);

        assert_eq!(
            failed.expect_err("reaped elsewhere").to_string(),
            reaped_elsewhere_text(pid)
        );
        passed.expect("an unreaped root");
        assert_eq!(steps, [GroupStep::Check, GroupStep::Check], "nothing was probed");
    }

    /// On a kernel with `PIDFD_SIGNAL_PROCESS_GROUP` a group probe that fails with any errno but
    /// `ESRCH` says nothing of the group (the kernel answers `EPERM` for a group whose every member
    /// is another user's; a seccomp filter may answer anything), so the root's state answers the
    /// check: an unreaped root passes it. A refusal has the probe's errno as a cause, after the
    /// state's own. Each failed probe is logged once at debug, with its errno.
    ///
    /// Mutants: a failed probe is the check's answer (the unreaped root then fails); the refusal
    /// drops the probe's errno, or puts it before the state's cause.
    #[skuld::test]
    fn a_failed_group_probe_leaves_the_check_to_the_roots_state() {
        use crate::error::first_os_code;

        crate::log_capture::install();
        let kernel = with_group_signal();
        let pidfd = own_pidfd();
        let pid = std::process::id();
        let unreaped = StatedRoot::unreaped().with_pidfd(pidfd.as_fd(), &kernel);
        let elsewhere = reaped_elsewhere(pid, pidfd.as_fd(), &kernel);
        let unsure = StatedRoot::with_state(pid, || {
            RootState::Unknown(std::sync::Arc::new(std::io::Error::from_raw_os_error(libc::ENOENT)))
        })
        .with_pidfd(pidfd.as_fd(), &kernel);
        for errno in [libc::EPERM, libc::EACCES, libc::EINVAL, libc::EIO] {
            let mark = crate::log_capture::mark();
            let answered = crate::containment::unix::fault::answer_group_probes_with(errno);
            let passed = check_number(Some(&unreaped));
            let alone = check_number(Some(&elsewhere));
            let beside = check_number(Some(&unsure));
            drop(answered);

            if let Err(why) = passed {
                panic!("errno {errno}: an unreaped root holds its number, but the check failed: {why:?}");
            }
            let alone = alone.expect_err("reaped elsewhere");
            assert_eq!(alone.to_string(), reaped_elsewhere_text(pid), "errno {errno}");
            assert_eq!(first_os_code(&alone), Some(errno), "{alone:?}");
            let beside = beside.expect_err("the handle could not say");
            let cause = beside.cause().expect("two causes");
            let codes: Vec<_> = cause
                .failures()
                .expect("the state's cause and the probe's")
                .iter()
                .map(|member| first_os_code(&**member))
                .collect();
            assert_eq!(codes, [Some(libc::ENOENT), Some(errno)], "{beside:?}");
            let report = std::io::Error::from_raw_os_error(errno).to_string();
            let logged = crate::log_capture::records_since(mark, "so the root's state decides");
            assert_eq!(logged.len(), 3, "errno {errno}: one line per check: {logged:?}");
            assert!(
                logged.iter().all(|line| line.contains(&report)),
                "{logged:?} lacks {report}"
            );
        }
    }

    /// A look whose group probe failed keeps its refusal, and a skip built from it has the probe's
    /// errno as a cause: the only one when the root's state says nothing of its own, else after the
    /// state's.
    ///
    /// The failure is also logged once at debug, with its errno, naming that the look keeps its
    /// refusal.
    ///
    /// Mutant: the look drops the probe's errno, puts it before the state's cause, or drops its
    /// failure without a word.
    #[skuld::test]
    fn a_look_after_a_failed_group_probe_keeps_the_probes_errno() {
        use crate::containment::skip::Why;
        use crate::error::first_os_code;

        crate::log_capture::install();
        let kernel = with_group_signal();
        let pidfd = own_pidfd();
        let pid = std::process::id();
        let root = reaped_elsewhere(pid, pidfd.as_fd(), &kernel);
        let unsure_root = StatedRoot::unreaped().with_pidfd(pidfd.as_fd(), &kernel);
        let unsure = NumberLook::MayNameAnother {
            refusal: Refusal::Unsure(
                pid,
                std::sync::Arc::new(std::io::Error::from_raw_os_error(libc::EACCES)),
            ),
            causes: None,
        };
        let mark = crate::log_capture::mark();
        let answered = crate::containment::unix::fault::answer_group_probes_with(libc::EPERM);
        let alone = through_the_pidfd(reaped_look(pid), &root);
        let beside = through_the_pidfd(unsure, &unsure_root);
        drop(answered);
        let cause_of = |look: NumberLook| {
            let NumberLook::MayNameAnother { refusal, causes } = look else {
                panic!("a failed probe leaves the look as it was");
            };
            Why::MayNameAnother(refusal, causes).cause().expect("the probe's errno")
        };

        let alone = cause_of(alone);
        assert_eq!(first_os_code(&*alone), Some(libc::EPERM), "{alone:?}");
        let beside = cause_of(beside);
        let codes: Vec<_> = beside
            .failures()
            .expect("the state's cause and the probe's")
            .iter()
            .map(|member| first_os_code(&**member))
            .collect();
        assert_eq!(codes, [Some(libc::EACCES), Some(libc::EPERM)], "{beside:?}");
        let errno = std::io::Error::from_raw_os_error(libc::EPERM).to_string();
        let logged = crate::log_capture::records_since(mark, "the look keeps its refusal");
        assert_eq!(logged.len(), 2, "{logged:?}");
        assert!(
            logged.iter().all(|line| line.contains(&errno)),
            "{logged:?} lacks {errno}"
        );
    }

    /// The check's signal-0 group send is a send like any other: recorded, through the root's pidfd.
    #[skuld::test]
    fn the_group_probe_is_a_recorded_send(#[fixture(pidfd_group_signal)] _group: &Group) {
        let (leader, pidfd) = leader();
        let root = StatedRoot::unreaped().with_pidfd(pidfd.as_fd(), &HostKernel);
        let capture = Capture::start();
        let checked = check_number(Some(&root));
        let steps = capture.group_steps_with_probes();
        kill_and_reap(leader);
        assert_eq!(steps, [GroupStep::Check, GroupStep::Group(Route::Pidfd, 0)]);
        checked.expect("the leader's group has a member");
    }
}
