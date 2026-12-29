//! What a group's `SIGKILL` pass does to its root: one resend through the root's handle when the root reads
//! as a member, whatever the group's listing found.

use nix::sys::signal::Signal;

use super::{state, GroupState};
use crate::containment::dispatch::{TreeKillOutcome, Unkilled};
use crate::containment::unix::{answer_of, KillReach, MemberOutcome, Reach};
use crate::containment::{Root, RootReach};
use crate::error::{first_os_code, Error};
use crate::identity::{FakeKernel, HostKernel};
use crate::send_log::Capture;
use crate::signal::{RootState, Sent, Sig};
use crate::test_support::exits_refusing::ExitsRefusing;
use crate::test_support::stated_root::StatedRoot;

/// A group no process of this session is in.
const ELSEWHERE: i32 = 2_000_000_000;

/// What the pass's listing answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Listed {
    /// The host's listing, which names the root.
    TheRoot,
    /// Nothing, as `hidepid` leaves out a root of another user.
    Nothing,
    Failed,
}

const LISTINGS: [Listed; 3] = [Listed::TheRoot, Listed::Nothing, Listed::Failed];

/// The errno a [`Listed::Failed`] listing fails with.
const LISTING_ERRNO: i32 = libc::EMFILE;

#[cfg(target_os = "linux")]
fn kernel(listed: Listed, _pgid: i32) -> FakeKernel<'static> {
    let host = FakeKernel::over(&HostKernel);
    match listed {
        Listed::TheRoot => host,
        Listed::Nothing => host.same_view().on_pids(Ok(&[])),
        Listed::Failed => host.same_view().on_pids_failing_after_open(LISTING_ERRNO),
    }
}

#[cfg(target_os = "macos")]
fn kernel(listed: Listed, pgid: i32) -> FakeKernel<'static> {
    let host = FakeKernel::over(&HostKernel);
    match listed {
        Listed::TheRoot => host,
        Listed::Nothing => host.on_group_pids(pgid, Ok(&[])),
        Listed::Failed => host.on_group_pids(pgid, Err(LISTING_ERRNO)),
    }
}

/// The pass over group `pgid` after its `SIGKILL`: the root's reach, and the kill's answer.
fn pass(kernel: &FakeKernel<'_>, pgid: i32, root: &dyn Root) -> (RootReach, Result<(), Error>) {
    pass_after(KillReach::default(), kernel, pgid, root)
}

/// [`pass`], of a kill whose earlier passes left `killed`.
fn pass_after(
    mut killed: KillReach,
    kernel: &FakeKernel<'_>,
    pgid: i32,
    root: &dyn Root,
) -> (RootReach, Result<(), Error>) {
    let state = state(
        kernel,
        pgid,
        Signal::SIGKILL,
        super::group_tests::TO_THE_GROUP,
        Some(root),
        &mut killed,
    );
    assert!(killed.members().is_empty(), "the root is no member: {killed:?}");
    let tree = format!("process group {pgid}");
    let ran = answer_of(state, &tree, Signal::SIGKILL, Reach::Group).map_err(Unkilled::from);
    let (report, wait) = killed
        .tree_kill(TreeKillOutcome::Ran(ran), &tree, Some(root), kernel)
        .split();
    let TreeKillOutcome::Ran(answer) = report.outcome else {
        panic!("the kill ran: {report:?}");
    };
    (wait.root_reach(), answer.map_err(Unkilled::into_error))
}

/// A live root that leads its process group, and the stdin that holds it.
fn held_root(elevation: Option<crate::elevation::ElevationReport>) -> (crate::Child, crate::PipeWriter) {
    crate::test_child::held_blocker(crate::Stdio::null(), crate::test_child::Console::Hidden, |cmd| {
        crate::test_child::contain_without_cgroup(cmd).set_elevation_report(elevation);
    })
}

/// The causes below `error` that name `pid`.
fn naming(error: &Error, pid: u32) -> Vec<String> {
    let mut named = Vec::new();
    let mut layers: Vec<&(dyn std::error::Error + 'static)> = vec![error];
    while let Some(layer) = layers.pop() {
        if let Some(Error::Several(failures)) = layer.downcast_ref::<Error>() {
            layers.extend(failures.iter().map(|e| &**e as &(dyn std::error::Error + 'static)));
            continue;
        }
        let said = layer.to_string();
        if said.contains(&format!("pid {pid}")) {
            named.push(said);
        }
        layers.extend(layer.source());
    }
    named
}

/// Has the next `reads` reads of `child`'s state fail: its own handle cannot say whether it was reaped.
fn fail_state_reads(child: &mut crate::Child, reads: usize) -> crate::os_process::fake::FakeProcess {
    let failed = (0..reads).map(|_| Err(std::io::Error::other("forced peek failure")));
    child.proc.script_over(|f| f.peeks(failed))
}

/// A root in the group is sent one `SIGKILL` through its handle and is reached by it, whether the listing named
/// it, left it out or failed, and whether its state could be read or not. No `killpg` was made here, so that send
/// alone ends the root.
///
/// Mutants: the root's reach is taken from the listing, or from its group with nothing sent; a listed root is
/// resent the kill as a member too; a root whose state cannot be read is sent nothing.
#[skuld::test]
fn a_root_in_the_group_is_reached_by_its_one_resend_whatever_the_listing_found() {
    for (listed, unread) in LISTINGS
        .into_iter()
        .flat_map(|listed| [(listed, false), (listed, true)])
    {
        let row = (listed, unread);
        let (mut child, stdin) = held_root(None);
        let pid = child.pid();
        let fake = fail_state_reads(&mut child, usize::from(unread));
        let root = child.proc.hold(pid);
        let sends = Capture::start();

        let (reach, answer) = pass(&kernel(listed, pid as i32), pid as i32, &root);

        fake.assert_peeks_exhausted();
        let sent: Vec<_> = sends
            .entries()
            .into_iter()
            .filter(|(to, sig, _)| *to == pid && *sig == Sig::Kill)
            .collect();
        drop(sends);
        drop(stdin);
        assert_eq!(sent.len(), 1, "{row:?}: {sent:?}");
        assert_eq!(reach, RootReach::Reached, "{row:?}");
        assert_eq!(answer.is_err(), listed == Listed::Failed, "{row:?}: {answer:?}");
        crate::test_child::assert_killed("the root", child.wait().expect("reap the root"));
    }
}

/// A root in another group is sent nothing and is not reached, and is in no error of the kill, though the listing
/// failed, and though its state could not be read.
///
/// Mutants: the resend goes to a root outside the group; a failed listing, or an unread state, leaves the reach
/// not known; a root elsewhere is an error.
#[skuld::test]
fn a_root_in_another_group_is_sent_nothing_whatever_the_listing_found() {
    for (listed, unread) in [
        (Listed::Nothing, false),
        (Listed::Nothing, true),
        (Listed::Failed, false),
        (Listed::Failed, true),
    ] {
        let row = (listed, unread);
        let (mut child, stdin) = held_root(None);
        let fake = fail_state_reads(&mut child, usize::from(unread));
        let root = child.proc.hold(child.pid());
        let sends = Capture::start();

        let (reach, answer) = pass(&kernel(listed, ELSEWHERE), ELSEWHERE, &root);

        fake.assert_peeks_exhausted();
        assert_eq!(sends.entries(), [], "{row:?}");
        drop(sends);
        assert_eq!(reach, RootReach::NotReached, "{row:?}");
        match answer {
            Ok(()) => assert_eq!(listed, Listed::Nothing, "{row:?}"),
            Err(error) => {
                assert_eq!(listed, Listed::Failed, "{row:?}: {error:?}");
                assert_eq!(naming(&error, child.pid()), [""; 0], "{row:?}: {error:?}");
            }
        }
        drop(stdin);
        assert!(
            child.wait().expect("the root exits on EOF").success(),
            "{row:?}: nothing killed it"
        );
    }
}

/// Linux: a root whose pidfd cannot be polled is taken as in the group, so the answer of a send to it decides; the
/// poll's error is one debug line. The poll is refused for real: the kernel answers `EINVAL` to a `poll` of more
/// descriptors than the process's limit.
///
/// Mutants: the poll's error is dropped without a line; the root is taken as exited.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_root_whose_pidfd_cannot_be_polled_is_in_the_group_and_the_poll_is_logged() {
    use rustix::process::{getrlimit, setrlimit, Resource, Rlimit};

    use super::{root_place, Place};

    if !crate::containment::cgroup::test_support::alone(crate::test_child::fixture_path!(
        a_root_whose_pidfd_cannot_be_polled_is_in_the_group_and_the_poll_is_logged
    )) {
        return;
    }
    crate::log_capture::install();
    let (child, stdin) = held_root(None);
    let pid = child.pid();
    let root = child.proc.hold(pid);
    let mark = crate::log_capture::mark();

    let saved = getrlimit(Resource::Nofile);
    let none = Rlimit {
        current: Some(0),
        ..saved
    };
    setrlimit(Resource::Nofile, none).expect("lower the limit");
    let place = root_place(&HostKernel, pid as i32, &root);
    setrlimit(Resource::Nofile, saved).expect("restore the limit");

    assert!(matches!(place, Place::Inside));
    let lines = crate::log_capture::records_since_on_current_thread(mark, "could not be polled for its exit");
    let refused = std::io::Error::from_raw_os_error(libc::EINVAL).to_string();
    assert!(
        matches!(lines.as_slice(), [(log::Level::Debug, line)] if line.contains(&refused) && line.contains(&pid.to_string())),
        "{lines:?}"
    );
    drop(stdin);
    child.wait().expect("the root exits on EOF");
}

/// A running root that refuses its resend is not reached, and the kill's answer says it refused, with the OS's
/// code, though the listing left the root out or failed; a failed listing is a cause beside it. So does a root
/// that runs as another user, whose handle words the refusal as `Unkillable`.
///
/// Mutants: a refusal is dropped when the listing did not name the root; the handle's `Unkillable` is read as a
/// root that could not be assessed; a failed listing's error is dropped beside the refusal.
#[skuld::test]
fn a_root_that_refuses_its_resend_is_in_the_kills_answer_whatever_the_listing_found() {
    use crate::elevation::{Backend, ElevatedVia};

    let pkexec = || crate::elevation::elevation_tests::report(ElevatedVia::Wrapped(Backend::Pkexec));
    for elevation in [None, Some(pkexec())] {
        for listed in LISTINGS {
            let (child, stdin) = held_root(elevation.clone());
            let pid = child.pid();
            let root = child
                .proc
                .hold_for_kill(pid, crate::elevation::front::KillNeed::ThenRoot);
            let refusing = crate::signal::seams::refuse_kills();

            let (reach, answer) = pass(&kernel(listed, pid as i32), pid as i32, &root);

            drop(refusing);
            let row = (elevation.is_some(), listed);
            assert_eq!(reach, RootReach::SendFailed, "{row:?}");
            let error = answer.expect_err("the root refused");
            assert!(matches!(error, Error::Containment { .. }), "{row:?}: {error:?}");
            assert_eq!(first_os_code(&error), Some(libc::EPERM), "{row:?}: {error:?}");
            let named = naming(&error, pid);
            assert!(
                named.iter().any(|said| said.contains("refused the signal")),
                "{row:?}: {named:?}"
            );
            assert_eq!(
                crate::error::Report(&error).to_string().contains("could not be listed"),
                listed == Listed::Failed,
                "{row:?}: {error:?}"
            );
            drop(stdin);
            child.wait().expect("the root exits on EOF");
        }
    }
}

/// Where a root is by the time it has refused its kill.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Then {
    InTheGroup,
    Elsewhere,
    Unread,
}

/// A kernel that lists nothing, and tells the root `pid` in the group it leads until it is sent the kill, and `then`
/// after.
#[cfg(target_os = "linux")]
fn kernel_then(pid: u32, then: Then) -> FakeKernel<'static> {
    kernel(Listed::Nothing, pid as i32)
        .on_process_group(pid, Ok(pid as i32))
        .on_process_group_after(
            pid,
            1,
            match then {
                Then::InTheGroup => Ok(pid as i32),
                Then::Elsewhere => Ok(ELSEWHERE),
                Then::Unread => Err(rustix::io::Errno::ACCESS),
            },
        )
}

#[cfg(target_os = "macos")]
fn kernel_then(pid: u32, then: Then) -> FakeKernel<'static> {
    use crate::identity::UniqRead;

    const UNIQUE: u64 = 9001;
    let in_group = |pgid: i32| {
        let mut info = crate::identity::short_info_with_exit(pid, false);
        info.pbsi_pgid = pgid as u32;
        info
    };
    let group = pid as i32;
    // A place in the group is two reads: the group's and the exit's.
    let before = kernel(Listed::Nothing, group)
        .on_record(pid, UNIQUE, in_group(group))
        .on_record(pid, UNIQUE, in_group(group));
    match then {
        Then::InTheGroup => before
            .on_record(pid, UNIQUE, in_group(group))
            .on_record(pid, UNIQUE, in_group(group)),
        Then::Elsewhere => before.on_record(pid, UNIQUE, in_group(ELSEWHERE)),
        Then::Unread => before.on_unique_info(pid, UniqRead::Refused(libc::EPERM)),
    }
}

/// A root that refuses its kill is looked at again, as any refuser is: one that has left the group is outside the tree,
/// so it is no error and is not reached; one still in the group, or whose group cannot be read, refused, and is named
/// once. It is sent one kill in each case.
///
/// Mutants: a refusing root gets only the look at its exit (one that left is an error); any second look clears the
/// refusal; an unread group clears it.
#[skuld::test]
fn a_root_that_refuses_its_kill_is_in_the_answer_unless_it_has_left_the_group() {
    for then in [Then::Elsewhere, Then::InTheGroup, Then::Unread] {
        let (child, stdin) = held_root(None);
        let pid = child.pid();
        let root = child.proc.hold(pid);
        let kernel = kernel_then(pid, then);
        let sends = Capture::start();
        let refusing = crate::signal::seams::refuse_kills();

        let (reach, answer) = pass(&kernel, pid as i32, &root);

        drop(refusing);
        assert_eq!(sends.killed_pids(), [pid], "{then:?}");
        drop(sends);
        assert!(kernel.all_rows_taken(), "{then:?}");
        let left = if then == Then::Elsewhere {
            RootReach::NotReached
        } else {
            RootReach::SendFailed
        };
        assert_eq!(reach, left, "{then:?}");
        match answer {
            Ok(()) => assert_eq!(then, Then::Elsewhere),
            Err(error) => {
                assert_ne!(then, Then::Elsewhere, "{error:?}");
                assert!(matches!(error, Error::Containment { .. }), "{then:?}: {error:?}");
                assert_eq!(first_os_code(&error), Some(libc::EPERM), "{then:?}: {error:?}");
                let said = crate::error::Report(&error).to_string();
                assert_eq!(said.matches(&format!("pid {pid}:")).count(), 1, "{then:?}: {said}");
            }
        }
        drop(stdin);
        child.wait().expect("the root exits on EOF");
    }
}

/// A root that refuses its kill is sent no second one by the later passes of the kill, and is named once. One that has
/// exited by a later pass had ended, and the kill is clean.
///
/// Mutants: a later pass sends the root its kill again; it does not look at the root for an exit.
#[skuld::test]
fn a_root_that_refuses_is_sent_one_kill_over_three_passes_and_named_once_unless_it_exits() {
    for exits in [false, true] {
        let (child, stdin) = held_root(None);
        let mut stdin = Some(stdin);
        let pid = child.pid();
        let pgid = pid as i32;
        let root = child.proc.hold(pid);
        let kernel = kernel(Listed::TheRoot, pgid);
        let mut killed = KillReach::default();
        let sends = Capture::start();
        let refusing = crate::signal::seams::refuse_kills();

        for number in 0..3 {
            let state = state(
                &kernel,
                pgid,
                Signal::SIGKILL,
                super::group_tests::TO_THE_GROUP,
                Some(&root),
                &mut killed,
            );
            assert!(matches!(state, GroupState::Cleared), "pass {number}: {state:?}");
            let ended = matches!(killed.root, Some((_, MemberOutcome::Ended)));
            assert_eq!(
                ended,
                exits && number > 0,
                "pass {number}, it exits: {exits}: {killed:?}"
            );
            if exits {
                drop(stdin.take());
                crate::test_child::wait_until_zombie(pid);
            }
        }

        drop(refusing);
        assert_eq!(sends.killed_pids(), [pid], "it exits: {exits}");
        drop(sends);
        let (report, _) = killed
            .tree_kill(TreeKillOutcome::Ran(Ok(())), "the group", Some(&root), &HostKernel)
            .split();
        let TreeKillOutcome::Ran(answer) = report.outcome else {
            panic!("the kill ran: {report:?}");
        };
        assert_eq!(answer.is_ok(), exits, "it exits: {exits}: {answer:?}");
        if let Err(left) = answer {
            let said = crate::error::Report(&left.into_error()).to_string();
            assert_eq!(said.matches(&format!("pid {pid}:")).count(), 1, "{said}");
        }
        drop(stdin);
        child.wait().expect("the root exits on EOF");
    }
}

/// A root that has exited and is unreaped, so it is still in its group, is sent nothing and had ended, whatever
/// the listing found.
///
/// Mutants: the resend goes to every root in the group; an exited root reads as not reached.
#[skuld::test]
fn an_exited_root_is_sent_nothing_and_had_ended() {
    for listed in LISTINGS {
        let (child, stdin) = held_root(None);
        let pid = child.pid();
        drop(stdin);
        crate::test_child::wait_until_zombie(pid);
        let root = child.proc.hold(pid);
        let sends = Capture::start();

        let (reach, answer) = pass(&kernel(listed, pid as i32), pid as i32, &root);

        assert_eq!(sends.entries(), [], "{listed:?}");
        drop(sends);
        assert_eq!(reach, RootReach::Ended, "{listed:?}");
        assert_eq!(answer.is_err(), listed == Listed::Failed, "{listed:?}: {answer:?}");
    }
}

/// A root that exited between its liveness read and its refused resend (an exited root of another user keeps its
/// credentials) was reached: it is no survivor.
///
/// Mutant: a refusal is taken as a running root's, with no second look.
#[skuld::test]
fn a_root_that_exits_as_it_refuses_its_resend_is_reached() {
    let (child, stdin) = held_root(None);
    let pid = child.pid();
    let held = child.proc.hold(pid);
    let root = ExitsRefusing::new(&held, stdin);

    let (reach, answer) = pass(&kernel(Listed::Nothing, pid as i32), pid as i32, &root);

    assert_eq!(reach, RootReach::Reached);
    assert!(answer.is_ok(), "{answer:?}");
}

/// A root the rule saw exited had ended for the group's kill: it is sent nothing, and where it is is not read, so a
/// read that would say otherwise changes nothing (here the real root, which runs).
///
/// Mutant: the root's place is read again, though the rule saw the exit.
#[skuld::test]
fn a_root_the_rule_saw_exited_had_ended_with_no_further_read() {
    for listed in LISTINGS {
        let (mut child, stdin) = held_root(None);
        let pid = child.pid();
        let fake = child.proc.script_over(|f| f);
        let root = child.proc.hold(pid).gated(crate::elevation::front::KillNeed::Exited);

        let (reach, _) = pass(&kernel(listed, pid as i32), pid as i32, &root);

        assert_eq!(reach, RootReach::Ended, "{listed:?}");
        assert_eq!(fake.signal_calls(), [], "{listed:?}: the root was sent nothing");
        drop(stdin);
        child.wait().expect("the root exits on EOF");
    }
}

/// A root whose exit another wait on its handle records after the pass has read where it is, is sent nothing and had
/// ended. The fake states the recorded exit; the process it stands for runs, so its place reads as in the group.
///
/// Mutant: every root that answers `Exited` was reached.
#[skuld::test]
fn a_root_whose_exit_is_recorded_as_the_pass_reads_its_place_had_ended() {
    use crate::os_process::child::ExitRecord;
    use crate::os_process::fake::ReapAnswer;

    let (mut child, stdin) = held_root(None);
    let pid = child.pid();
    let exit = ExitRecord::Status(std::process::ExitStatus::default());
    let fake = child.proc.script_over(|f| f.reaps([ReapAnswer::Exited(exit)]));
    child.proc.wait(None).expect("the exit is recorded");

    let (reach, answer) = pass(&kernel(Listed::Nothing, pid as i32), pid as i32, &child.proc.hold(pid));

    assert_eq!(reach, RootReach::Ended);
    assert_eq!(fake.signal_calls(), [], "the root was sent nothing");
    assert!(answer.is_ok(), "{answer:?}");
    drop(stdin);
    crate::test_child::wait_until_zombie(pid);
}

/// A root that refuses its resend, and whose look whether it has exited then fails, is not reached: the answer is the
/// refusal alone, a plain `Error::Io` cause as the doc of `Error::MemberNotKilled` states, with no `Several`, and the
/// look's error is one debug line.
///
/// Mutants: the look's error is dropped without a line; a look that failed is taken as an exit (the root is reached).
#[skuld::test]
fn a_root_that_refuses_its_resend_and_cannot_be_looked_at_is_refused_alone_and_the_look_is_logged() {
    use crate::os_process::fake::{failed_signal, Answer};

    crate::log_capture::install();
    let (mut child, stdin) = held_root(None);
    let pid = child.pid();
    child.proc.script_over(|f| {
        f.signals([failed_signal(libc::EPERM)])
            .exits([Answer::Err(std::io::ErrorKind::InvalidData)])
    });

    let mark = crate::log_capture::mark();
    let (reach, answer) = pass(&kernel(Listed::Nothing, pid as i32), pid as i32, &child.proc.hold(pid));

    let error = answer.expect_err("the root refused");
    assert_eq!(reach, RootReach::SendFailed, "{error:?}");
    assert_eq!(first_os_code(&error), Some(libc::EPERM), "{error:?}");
    assert!(
        !format!("{error:?}").contains("Several"),
        "the refusal is not joined: {error:?}"
    );
    let look = crate::error::io_said(std::io::Error::from(std::io::ErrorKind::InvalidData));
    assert!(!crate::error::Report(&error).to_string().contains(&look), "{error:?}");
    let lines = crate::log_capture::records_since_on_current_thread(mark, "could not be looked at");
    assert!(
        matches!(lines.as_slice(), [(log::Level::Debug, line)] if line.contains(&look) && line.contains(&pid.to_string())),
        "{lines:?}"
    );
    drop(stdin);
    child.wait().expect("the root exits on EOF");
}

/// A root that was reaped has exited, so it had ended: by its own state, or, where that cannot be read, by its
/// pidfd, which shows the reap. Its number, which another process holds by now, is not believed, whether that
/// process is in the group or not.
///
/// Mutants: a reaped root reads as not reached; the number's group is believed without the pidfd's proof (a process in
/// the group is sent the kill through the root's handle; one in another group leaves the root not reached).
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_reaped_root_had_ended_and_its_reused_number_is_not_believed() {
    use std::os::fd::AsFd as _;

    let mut gone = crate::test_spawn::spawn(&mut std::process::Command::new("true")).expect("spawn");
    let pidfd = crate::containment::cgroup::test_support::pidfd_of(gone.id());
    gone.wait().expect("reap it");
    // The number's holder now.
    let reuser = std::process::id();
    let unread = || RootState::Unknown(std::sync::Arc::new(std::io::Error::other("forced peek failure")));
    for (state, answer) in [
        ("reaped", (|| RootState::Reaped) as fn() -> RootState),
        ("unread", unread),
    ] {
        for group in [nix::unistd::getpgrp().as_raw(), ELSEWHERE] {
            let root = StatedRoot::with_state(reuser, answer)
                .with_pidfd(pidfd.as_fd(), &HostKernel)
                .answering(Sent::Delivered);

            let (reach, answer) = pass(&kernel(Listed::Nothing, group), group, &root);

            assert_eq!(root.signal_calls(), [], "{state}, group {group}");
            assert_eq!(reach, RootReach::Ended, "{state}, group {group}");
            assert!(answer.is_ok(), "{state}, group {group}: {answer:?}");
        }
    }
}

/// A root whose group's read cannot be proved its own is sent nothing, and its reach is not known, with the errno
/// in the answer, beside a failed listing's. Here the descriptor its handle gives is no pidfd.
///
/// Mutants: an unproved group is believed; the proof's errno is dropped.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_root_whose_group_cannot_be_proved_is_of_unknown_reach_with_the_cause_in_the_answer() {
    use std::os::fd::AsFd as _;

    let pid = std::process::id();
    let group = nix::unistd::getpgrp().as_raw();
    let no_pidfd = std::fs::File::open("/dev/null").expect("open /dev/null");
    for listed in [Listed::Nothing, Listed::Failed] {
        let root = StatedRoot::unreaped()
            .with_pidfd(no_pidfd.as_fd(), &HostKernel)
            .answering(Sent::Delivered);

        let (reach, answer) = pass(&kernel(listed, group), group, &root);

        assert_eq!(root.signal_calls(), [], "{listed:?}");
        assert_eq!(reach, RootReach::Unknown, "{listed:?}");
        let error = answer.expect_err("the root could not be assessed");
        assert!(matches!(error, Error::Unassessable { .. }), "{listed:?}: {error:?}");
        assert!(!naming(&error, pid).is_empty(), "{listed:?}: {error:?}");
        let said = crate::error::Report(&error).to_string();
        for (errno, told) in [(libc::EBADF, true), (LISTING_ERRNO, listed == Listed::Failed)] {
            let text = std::io::Error::from_raw_os_error(errno).to_string();
            assert_eq!(said.contains(&text), told, "{listed:?}: {said}");
        }
    }
}

/// The root's group is the one the kill's own kernel tells: that place alone decides what the root is sent and
/// whether it was reached. Here this process, held by its pidfd, stands for the root.
///
/// Mutants: the host is asked instead; a failed ask is another group; a free number is another group.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_roots_group_is_asked_of_the_kills_kernel() {
    use std::os::fd::AsFd as _;

    use rustix::io::Errno;

    const GROUP: i32 = 1234;
    let pid = std::process::id();
    let pidfd = crate::containment::cgroup::test_support::pidfd_of(pid);
    for (group, sent, expected) in [
        (Ok(GROUP), &[Sig::Kill][..], RootReach::Reached),
        (Ok(GROUP + 1), &[], RootReach::NotReached),
        (Err(Errno::SRCH), &[], RootReach::Ended),
        (Err(Errno::ACCESS), &[], RootReach::Unknown),
    ] {
        let kernel = kernel(Listed::Nothing, GROUP).on_process_group(pid, group);
        let root = StatedRoot::unreaped()
            .with_pidfd(pidfd.as_fd(), &HostKernel)
            .answering(Sent::Delivered);

        let (reach, answer) = pass(&kernel, GROUP, &root);

        assert_eq!(root.signal_calls(), sent, "{group:?}");
        assert_eq!(reach, expected, "{group:?}");
        match answer {
            Ok(()) => assert_ne!(expected, RootReach::Unknown, "{group:?}"),
            Err(error) => {
                assert_eq!(expected, RootReach::Unknown, "{group:?}: {error:?}");
                assert_eq!(first_os_code(&error), Some(libc::EACCES), "{group:?}: {error:?}");
            }
        }
    }
}

/// A root whose group's read is refused is sent nothing, and its reach is not known, with the errno in the answer.
///
/// Mutant: an unreadable group is another group, so the root is not reached.
#[cfg(target_os = "macos")]
#[skuld::test]
fn a_root_whose_group_cannot_be_read_is_of_unknown_reach() {
    use crate::identity::UniqRead;

    /// A pid no process holds here, whose read is refused.
    const ROOT: u32 = 2_000_000_000;
    let kernel = FakeKernel::new()
        .on_group_pids(ROOT as i32, Ok(&[]))
        .on_unique_info(ROOT, UniqRead::Refused(libc::EPERM));
    let root = StatedRoot::with_state(ROOT, || RootState::Unreaped).answering(Sent::Delivered);

    let (reach, answer) = pass(&kernel, ROOT as i32, &root);

    assert_eq!(root.signal_calls(), []);
    assert_eq!(reach, RootReach::Unknown);
    let error = answer.expect_err("the root could not be assessed");
    assert_eq!(first_os_code(&error), Some(libc::EPERM), "{error:?}");
    assert!(kernel.all_rows_taken());
}

/// A pass that finds the root in another group sends it nothing and records nothing of it, so what an earlier pass of
/// the same kill found of the root is still in the kill's answer.
///
/// Mutant: a pass that did not judge the root clears its entry.
#[skuld::test]
fn a_pass_that_finds_the_root_elsewhere_leaves_what_an_earlier_pass_found_of_it() {
    let cause = |errno| std::sync::Arc::new(Error::Io(std::io::Error::from_raw_os_error(errno)));
    for (earlier, expected, errno) in [
        (
            MemberOutcome::Refused(cause(libc::EPERM)),
            RootReach::SendFailed,
            libc::EPERM,
        ),
        (
            MemberOutcome::NotAssessed(cause(libc::EIO)),
            RootReach::SendFailed,
            libc::EIO,
        ),
    ] {
        let row = format!("{earlier:?}");
        let (child, stdin) = held_root(None);
        let pid = child.pid();
        let root = child.proc.hold(pid);
        let sends = Capture::start();
        let killed = KillReach {
            root: Some((pid, earlier)),
            ..KillReach::default()
        };

        let (reach, answer) = pass_after(killed, &kernel(Listed::Nothing, ELSEWHERE), ELSEWHERE, &root);

        assert_eq!(sends.entries(), [], "{row}");
        drop(sends);
        assert_eq!(reach, expected, "{row}");
        let error = answer.expect_err("what the earlier pass found is in the answer");
        assert_eq!(first_os_code(&error), Some(errno), "{row}: {error:?}");
        drop(stdin);
        child.wait().expect("the root exits on EOF");
    }
}

/// A pass of a kill that has reached the root already, by a delivered signal or by finding it ended (a later pass of a
/// marker's sweep), sends it nothing more, though a read of it now would find it running in the group.
///
/// Mutants: the root is resent the kill whatever reached it before; only a delivered kill keeps it from being read
/// again.
#[skuld::test]
fn a_root_already_reached_gets_no_resend() {
    for reached in [MemberOutcome::Delivered, MemberOutcome::Ended] {
        let row = format!("{reached:?}");
        let (child, stdin) = held_root(None);
        let pid = child.pid();
        let root = child.proc.hold(pid);
        let sends = Capture::start();
        let mut killed = KillReach {
            root: Some((pid, reached)),
            ..KillReach::default()
        };

        let state = state(
            &kernel(Listed::Nothing, pid as i32),
            pid as i32,
            Signal::SIGKILL,
            super::group_tests::TO_THE_GROUP,
            Some(&root),
            &mut killed,
        );

        assert_eq!(sends.entries(), [], "{row}: nothing more was sent");
        drop(sends);
        assert!(matches!(state, GroupState::Cleared), "{row}: {state:?}");
        let found = killed.root.as_ref().map(|(_, outcome)| format!("{outcome:?}"));
        assert_eq!(found.as_deref(), Some(&row[..]), "{killed:?}");
        drop(stdin);
        assert!(child.wait().expect("the root exits on EOF").success(), "{row}");
    }
}
