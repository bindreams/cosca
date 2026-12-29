//! A root whose exit has begun while its children still name it as their parent: the walk finds them,
//! but the kernel reparents the rest at the exit's next step, so a walk from the root's pid cannot say
//! it reached the tree. Linux only: the root shows `PF_EXITING` in every thread's `stat`, stated as a
//! [`FakeKernel`] row; these rows are about what a walk does once it reads the flag.

use std::io::Read as _;
use std::os::unix::process::ExitStatusExt as _;

use crate::containment::dispatch::{TreeKillOutcome, TreeKilled};
use crate::identity::{FakeKernel, HostKernel, ProcessId};
use crate::test_child::{live_exiting_member as live_member, release_unsignalled as release, StdChild};

use super::treewalk_view_tests::{
    assert_sent_nothing_and_names_the_unread, assert_unassessable_naming, live_member_with_descendant,
};
use super::treewalk_walks_tests::walks;

/// The flags of a thread inside `do_exit`, as measured on Linux 6.12.113: `PF_EXITING`, and `0x8` with it.
const EXITING: u32 = 0x40_014c;

/// The flags of the same thread before `do_exit`.
const RUNNING: u32 = 0x40_0140;

/// A kernel in which `root`, whose only thread is its own, has begun to exit.
fn exiting_root(root: ProcessId) -> FakeKernel<'static> {
    with_exiting_root(FakeKernel::over(&HostKernel), root)
}

/// `kernel`, in which `root`, whose only thread is its own, has begun to exit.
pub(crate) fn with_exiting_root(kernel: FakeKernel<'static>, root: ProcessId) -> FakeKernel<'static> {
    state_exiting_root(&kernel, root);
    kernel
}

/// [`with_exiting_root`] after the kernel is shared.
fn state_exiting_root(kernel: &FakeKernel<'static>, root: ProcessId) {
    state_root_flags(kernel, root, EXITING);
}

/// `kernel` shows `flags` for `root`, whose only thread is its own.
fn state_root_flags(kernel: &FakeKernel<'static>, root: ProcessId, flags: u32) {
    let pid = root.pid();
    let stat = format!("{pid} (sh) S 1 {pid} {pid} 0 -1 {flags} 0 0 0 0 0 0 0 0 20 0 1 0 1 0 0");
    kernel.state_tids(pid, Ok(&[pid]));
    kernel.state_read(&format!("{pid}/task/{pid}/stat"), Ok(stat.as_bytes()));
}

/// What a signalled root and descendant leave: the descendant printed nothing, and the root died of
/// `signo`. The stdin is released first, so a descendant that was not signalled prints and fails the
/// assertion instead of blocking the read.
#[track_caller]
fn assert_both_signalled(who: &str, mut child: StdChild, signo: i32) {
    drop(child.stdin.take());
    let mut printed = String::new();
    child
        .stdout
        .take()
        .expect("piped stdout")
        .read_to_string(&mut printed)
        .expect("read to EOF");
    assert_eq!(printed, "", "{who}: the descendant must have been signalled");
    assert_eq!(child.wait().expect("reap the root").signal(), Some(signo), "{who}");
}

/// The root's members are killed, and the answer is not `Ok`: children the exit had already reparented
/// are beyond the walk, so a kill that returned `Ok` would say it reached a tree it only partly did.
/// Mutants: "the check runs only when the walk found no member" (`Ok`); "a root that has begun to exit
/// reads as running".
#[skuld::test]
fn a_kill_of_a_root_that_has_begun_to_exit_kills_its_members_and_is_unassessable() {
    for (name, walk) in walks().into_iter().filter(|(name, _)| name.contains("kill")) {
        let (child, root, _descendant) = live_member_with_descendant();
        let kernel = exiting_root(root);
        let result = walk(&kernel, root);
        assert_unassessable_naming(result, &["had begun to exit", &format!("pid {}", root.pid())]);
        assert_both_signalled(name, child, libc::SIGKILL);
    }
}

/// The walk saw the root's exit begin, and the root then refuses its kill (an exiting process of another user's keeps
/// its credentials). The exit that was seen stays true: the walk did not leave the root, though a look finds it short
/// of a zombie.
///
/// Mutant: the root is looked at again after its refusal.
#[skuld::test]
fn a_kill_refused_by_a_root_that_has_begun_to_exit_does_not_leave_the_root() {
    let (child, root, descendant) = live_member_with_descendant();
    let kernel = exiting_root(root);
    let refusing = crate::signal::seams::refuse_kills();

    let left = super::hard_kill(&kernel, root, None)
        .outcome()
        .into_result()
        .expect_err("the descendant refused its kill");

    drop(refusing);
    assert!(left.root.is_none(), "{:?}", left.root);
    let read: Vec<ProcessId> = left
        .members
        .iter()
        .filter_map(|member| match member {
            super::MemberLeft::Refused { id, .. } => Some(*id),
            _ => None,
        })
        .collect();
    assert_eq!(read, [descendant]);
    release(child);
}

/// A root with no handle that refuses its signal, and has exited since the walk read its flag, refused nothing. It is
/// opened once: the look after the refusal is at the process the send held.
///
/// Mutants: the look opens the root again; the refusal is taken as a running root's.
#[skuld::test]
fn a_root_by_identity_that_exits_as_it_refuses_its_signal_is_opened_once_and_is_not_left() {
    type Walk = fn(&FakeKernel<'static>, ProcessId);
    let walks: [(&str, Walk); 2] = [
        ("kill_tree", |kernel, root| {
            super::kill_tree(kernel, root, None)
                .outcome()
                .into_result()
                .expect("the root had exited");
        }),
        ("terminate_tree", |kernel, root| {
            let (answer, _) = super::terminate_tree(kernel, root, None, crate::containment::TreeStop::default());
            assert!(
                matches!(
                    answer,
                    crate::containment::TerminateOutcome::NoneReached { result: Ok(()), .. }
                ),
                "the root had exited: {answer:?}"
            );
        }),
    ];
    for (name, walk) in walks {
        let (mut child, root) = live_member();
        let root = crate::identity::ticks_id(root.pid());
        let pidfd = crate::child::front_cgroup_tests::pidfd_of(root.pid());
        drop(child.stdin.take());
        crate::test_child::wait_until_zombie(root.pid());
        // The flag is from before the exit. A `starttime` id is proved by `/proc`, so only a send opens it.
        let kernel = FakeKernel::over(&HostKernel)
            .on_pids(Ok(&[]))
            .live_without_pidfs(root.pid(), pidfd);
        state_root_flags(&kernel, root, RUNNING);
        let refusing = crate::signal::seams::refuse_kills();

        walk(&kernel, root);

        drop(refusing);
        assert_eq!(
            kernel.pidfds_opened(),
            1,
            "{name}: one open for the send and the look after it"
        );
        assert_eq!(child.wait().expect("reap the root").code(), Some(0), "{name}");
    }
}

/// A root with no handle that cannot be opened for its signal is left, as a member is, and its descendant is signalled
/// all the same. It refused nothing, so the `SIGTERM`'s error is that it could not be assessed.
///
/// Mutants: the root is opened before the walk, or its failed open ends the call; the failed open is a refusal.
#[skuld::test]
fn a_root_by_identity_that_cannot_be_opened_for_its_signal_is_left_and_its_descendant_is_signalled() {
    let unopenable = |root: ProcessId| {
        FakeKernel::over(&HostKernel)
            .live_without_pidfs(root.pid(), crate::child::front_cgroup_tests::pidfd_of(root.pid()))
            .on_pidfd_open(root.pid(), Err(rustix::io::Errno::MFILE))
    };
    // The descendant was signalled, so it prints nothing; the root was not, and exits once it has reaped it.
    let assert_only_the_descendant_was_signalled = |name: &str, mut child: StdChild| {
        drop(child.stdin.take());
        let mut printed = String::new();
        let mut stdout = child.stdout.take().expect("piped stdout");
        stdout.read_to_string(&mut printed).expect("read to EOF");
        assert_eq!(printed, "", "{name}: the descendant must have been signalled");
        assert_eq!(child.wait().expect("reap the root").signal(), None, "{name}");
    };

    let (child, root, descendant) = live_member_with_descendant();
    let root = crate::identity::ticks_id(root.pid());
    let kernel = unopenable(root).live_without_pidfs(
        descendant.pid(),
        crate::child::front_cgroup_tests::pidfd_of(descendant.pid()),
    );
    let left = super::kill_tree(&kernel, root, None)
        .outcome()
        .into_result()
        .expect_err("the root was not killed");
    assert!(left.members.is_empty() && left.root.is_some(), "{left:?}");
    assert_only_the_descendant_was_signalled("kill_tree", child);

    let (child, root, descendant) = live_member_with_descendant();
    let root = crate::identity::ticks_id(root.pid());
    let kernel = unopenable(root).live_without_pidfs(
        descendant.pid(),
        crate::child::front_cgroup_tests::pidfd_of(descendant.pid()),
    );
    match super::terminate_tree(&kernel, root, None, crate::containment::TreeStop::default()) {
        (crate::containment::TerminateOutcome::Sent { result: Err(error), .. }, super::Sighting::Listing(_)) => {
            assert!(matches!(error, crate::error::Error::Unassessable { .. }), "{error:?}");
        }
        other => panic!("the descendant was signalled: {other:?}"),
    }
    assert_only_the_descendant_was_signalled("terminate_tree", child);
}

/// The `SIGTERM` walk signals the root and its members, and its listing says it cannot vouch for the
/// tree, so the sweep that follows does not take the members for the whole of it. Mutant: the listing
/// is `complete`.
#[skuld::test]
fn a_terminate_of_a_root_that_has_begun_to_exit_signals_its_members_and_lists_them_incomplete() {
    let (child, root, descendant) = live_member_with_descendant();
    let kernel = exiting_root(root);
    let walked = super::terminate(&kernel, root, None, crate::containment::TreeStop::default());
    let (super::SendAnswer::Sent(Ok(())), super::Sighting::Listing(listing)) = walked else {
        panic!("the members were walked");
    };
    assert_eq!(listing.members, [descendant]);
    assert!(
        !listing.complete() && !listing.unread,
        "the exit's reparenting may have taken members out of the walk"
    );
    assert_both_signalled("terminate", child, libc::SIGTERM);
}

/// A root that has begun to exit and has no member is an exited root: nothing is sent, as for a
/// zombie, for the exit's reparenting may have taken every child. Mutant: the check runs only for a
/// root the table shows as a zombie.
#[skuld::test]
fn a_root_that_has_begun_to_exit_with_no_member_is_no_root_and_nothing_is_sent() {
    let (child, id) = live_member();
    let kernel = exiting_root(id);
    assert!(
        matches!(
            super::hard_kill(&kernel, id, None).outcome(),
            TreeKillOutcome::NoRoot(..)
        ),
        "the root has no tree to walk"
    );
    let termed = super::terminate(&kernel, id, None, crate::containment::TreeStop::default());
    assert!(
        matches!(termed, (super::SendAnswer::RootExited(_), super::Sighting::Nothing)),
        "nothing is sent"
    );
    // Never signalled: the member ends by its own clean exit.
    release(child);
}

/// A kernel in which the threads of `root` cannot be read, so whether its exit has begun cannot be told.
fn flag_unreadable(root: ProcessId) -> FakeKernel<'static> {
    FakeKernel::over(&HostKernel).on_tids_failing_after_open(root.pid(), libc::EIO)
}

/// A flag that cannot be read leaves the walk as it was before the flag was read: the members found are
/// killed, with the root, and the answer is the read's error, not `Ok`. Mutants: the unreadable flag
/// fails the walk before any kill (`Unwalked`) whatever it found; the error is dropped (`Ok`).
#[skuld::test]
fn a_kill_whose_exit_flag_cannot_be_read_kills_its_members_and_answers_with_the_read_error() {
    for (name, walk) in walks().into_iter().filter(|(name, _)| name.contains("kill")) {
        let (child, root, _descendant) = live_member_with_descendant();
        let kernel = flag_unreadable(root);
        let result = walk(&kernel, root);
        assert_unassessable_naming(
            result,
            &["exit has begun could not be read", &format!("pid {}", root.pid())],
        );
        assert_both_signalled(name, child, libc::SIGKILL);
    }
}

/// A root whose exit the call that holds it already saw has begun to exit: the kernel's flag, whose read would fail
/// here, is not read. With no member there is no root to walk; with members they are killed.
///
/// Mutant: the flag is read though the exit was seen (`Unwalked`, and `ExitUnread`).
#[skuld::test]
fn a_kill_of_a_root_whose_exit_was_seen_does_not_read_its_exit_flag() {
    use crate::containment::Seen;
    use crate::signal::RootState;

    let (child, root) = live_member();
    let kernel = flag_unreadable(root);
    let held = crate::test_child::open_live(root);
    let outcome = super::hard_kill(&kernel, root, Some(&Seen::new(&held, RootState::Reaped))).outcome();
    assert!(matches!(outcome, TreeKillOutcome::NoRoot(..)), "{outcome:?}");
    release(child);

    let (child, root, _descendant) = live_member_with_descendant();
    let kernel = flag_unreadable(root);
    let held = crate::test_child::open_live(root);
    let outcome = super::hard_kill(&kernel, root, Some(&Seen::new(&held, RootState::Reaped))).outcome();
    assert!(matches!(outcome, TreeKillOutcome::RootExiting(..)), "{outcome:?}");
    assert_both_signalled("hard_kill", child, libc::SIGKILL);
}

/// The same for the terminate walk, whichever signal it sends: members and root are signalled, the
/// listing cannot vouch for the tree, and the one `warn` says so naming that signal. Mutants: the walk
/// is `NotSent` with nothing signalled, or its listing is `complete`; the `warn` names `SIGTERM`
/// whatever the walk sends.
#[skuld::test]
fn a_terminate_whose_exit_flag_cannot_be_read_signals_its_members_and_lists_them_incomplete() {
    use crate::signal::Signal;
    crate::log_capture::install();
    for (signal, signo, name) in [
        (Signal::Term, libc::SIGTERM, "SIGTERM"),
        (Signal::Usr1, libc::SIGUSR1, "SIGUSR1"),
    ] {
        let (child, root, descendant) = live_member_with_descendant();
        let kernel = flag_unreadable(root);
        let mark = crate::log_capture::mark();
        let walked = super::terminate(&kernel, root, None, crate::containment::TreeStop::of(signal));
        let (super::SendAnswer::Sent(Ok(())), super::Sighting::Listing(listing)) = walked else {
            panic!("the members were walked");
        };
        assert_eq!(listing.members, [descendant]);
        assert!(
            !listing.complete() && !listing.unread,
            "a listing with an unread flag cannot vouch for the tree"
        );
        assert_both_signalled("terminate", child, signo);
        let warns = crate::log_capture::warns_since(mark, &format!("walk of pid {} cannot vouch", root.pid()));
        assert_eq!(warns.len(), 1, "{warns:?}");
        assert!(warns[0].contains(&format!("the {name} walk")), "{warns:?}");
        let other = if name == "SIGTERM" { "SIGUSR1" } else { "SIGTERM" };
        assert!(!warns[0].contains(other), "{warns:?}");
    }
}

/// With no member found, a flag that cannot be read is a walk not made: nothing is killed or sent, the
/// root included, and a retry can read it.
#[skuld::test]
fn a_walk_with_no_member_whose_exit_flag_cannot_be_read_sends_nothing() {
    let (child, root) = live_member();
    let kernel = flag_unreadable(root);
    assert!(
        matches!(
            super::hard_kill(&kernel, root, None).outcome(),
            TreeKillOutcome::Unwalked(crate::error::Error::Unassessable { .. })
        ),
        "no member was found and the flag is unread"
    );
    let termed = super::terminate(&kernel, root, None, crate::containment::TreeStop::default());
    assert!(
        matches!(
            termed,
            (
                super::SendAnswer::NotSent(crate::error::Error::Unassessable { .. }, _),
                super::Sighting::Nothing
            )
        ),
        "nothing is sent"
    );
    release(child);
}

/// The same over a candidate that could not be read: nothing is sent, and the walk tells that it
/// met a process it could not read and its answer names that process, so a later kill through the handle, which can read the flag, does not
/// vouch for the tree.
///
/// Mutants: a walk that sends nothing tells of nothing; the answer drops what the walk could not read.
#[skuld::test]
fn a_terminate_that_sends_nothing_for_an_unread_flag_tells_of_a_process_it_could_not_read() {
    let (child, root, descendant) = live_member_with_descendant();
    let kernel = flag_unreadable(root).on_pidfd_open(descendant.pid(), Err(rustix::io::Errno::MFILE));

    let (answer, sighting) = super::terminate(&kernel, root, None, crate::containment::TreeStop::default());

    assert!(matches!(answer, super::SendAnswer::NotSent(..)), "{answer:?}");
    assert!(matches!(sighting, super::Sighting::ProcessUnread), "{sighting:?}");
    let err = assert_sent_nothing_and_names_the_unread(answer, descendant);
    assert!(
        err.to_string().contains("exit has begun could not be read"),
        "the flag's own failure stays the answer: {err}"
    );
    assert_eq!(
        crate::error::first_os_code(&err),
        Some(libc::EIO),
        "the flag's cause comes first: {err:?}"
    );
    release(child);
}

/// A root whose exit has begun, with candidates the walk could not read and no member, is not `Ok` for
/// want of members to answer for: the answer says the exit had begun, as `terminate`'s `RootExited` does.
/// Mutant: the entry is added only when members were found.
#[skuld::test]
fn a_kill_of_a_root_that_has_begun_to_exit_with_only_unread_candidates_says_so() {
    let (child, root, descendant) = live_member_with_descendant();
    let kernel = with_exiting_root(
        FakeKernel::over(&HostKernel).on_pidfd_open(descendant.pid(), Err(rustix::io::Errno::MFILE)),
        root,
    );
    let TreeKillOutcome::Ran(Err(left)) = super::hard_kill(&kernel, root, None).outcome() else {
        panic!("the unread candidate is left");
    };
    let said = left
        .members
        .into_iter()
        .map(|member| member.into_error().to_string())
        .collect::<Vec<_>>()
        .join("; ");
    assert!(
        said.contains(&format!("pid {}", descendant.pid())),
        "the candidate is named: {said}"
    );
    assert!(said.contains("had begun to exit"), "the root's exit is named: {said}");
    // The root was killed; the candidate was not, and ends on the EOF.
    release_candidate(child);
}

/// The root of `live_member_with_descendant`, killed, and the descendant released by the EOF of its
/// stdin: it prints, so it was not signalled.
fn release_candidate(mut child: StdChild) {
    use std::os::unix::process::ExitStatusExt as _;
    let mut printed = String::new();
    drop(child.stdin.take());
    child
        .stdout
        .take()
        .expect("piped stdout")
        .read_to_string(&mut printed)
        .expect("read to EOF");
    assert_eq!(
        printed, "released\n",
        "the unread candidate must not have been signalled"
    );
    assert_eq!(child.wait().expect("reap the root").signal(), Some(libc::SIGKILL));
}

/// The tree-walk mechanism of a tree rooted at `root`.
fn walker(root: ProcessId) -> crate::containment::mechanism::Mechanism {
    crate::containment::mechanism::Mechanism::Walk(super::Walker::over(root, crate::identity::HostKernel))
}

/// What `entries` hold of the root's begun exit: the entry that names it.
fn names_the_exit(entries: &[crate::containment::dispatch::MemberLeft]) -> bool {
    entries.iter().any(|entry| {
        matches!(entry, super::MemberLeft::Other(crate::error::Error::Unassessable { detail, .. }) if detail.contains("had begun to exit"))
    })
}

/// A root whose exit had begun, whose members were found and whose own kill was left, is not `Ok` when a
/// later kill ends the root: the settlement drops the root's entry, and the exit's must outlive it.
/// Mutant: the exit's entry is added only when nothing but members is left.
#[skuld::test]
fn a_begun_root_whose_own_kill_was_left_is_not_ok_once_a_later_kill_ends_it() {
    use super::fault::{force_incomplete_once, LeftBehind};
    let (child, root, _descendant) = live_member_with_descendant();
    let kernel = exiting_root(root);
    force_incomplete_once(LeftBehind::Root);

    let outcome = super::hard_kill(&kernel, root, None).outcome();
    let answer = TreeKilled::default()
        .settle_for_kill_tree(
            Some(&walker(root)),
            crate::containment::dispatch::KillReport::from(outcome).root_ended(true),
            crate::containment::dispatch::Keeping::Nothing,
            None,
            None,
        )
        .answer;

    assert!(
        matches!(&answer, Err(crate::error::Error::Unassessable { detail, .. }) if detail.contains("had begun to exit")),
        "{answer:?}"
    );
    assert_both_signalled("hard_kill", child, libc::SIGKILL);
}

/// A root whose exit had begun, with a member whose kill was refused, says the exit had begun beside
/// the member it left. Mutant: the entry is added only for unread candidates with no member.
#[skuld::test]
fn a_kill_of_a_begun_root_that_leaves_a_member_says_the_exit_had_begun() {
    use super::fault::{force_incomplete_once, LeftBehind};
    let (child, root, _descendant) = live_member_with_descendant();
    let kernel = exiting_root(root);
    force_incomplete_once(LeftBehind::Descendant);

    let TreeKillOutcome::Ran(Err(left)) = super::hard_kill(&kernel, root, None).outcome() else {
        panic!("a member is left");
    };

    assert!(names_the_exit(&left.members), "{:?}", left.members);
    assert_both_signalled("hard_kill", child, libc::SIGKILL);
}

/// A flag that cannot be read, with every member and the root killed, left nothing running: the
/// settlement does not take the read's error for a member seen running, so a later kill that finds the
/// root gone does not say a kill left something running. It does not vouch for the tree either: it
/// says the root's exit could not be told begun or not, so children it reparented may be left.
/// Mutants: any non-member error counts as running; the tree is `Killed` (the later answer is `Ok`).
#[skuld::test]
fn an_unreadable_exit_flag_with_everything_killed_is_not_something_left_running() {
    let (child, root, _descendant) = live_member_with_descendant();
    let kernel = flag_unreadable(root);
    let killed = TreeKilled::default();

    let outcome = super::hard_kill(&kernel, root, None).outcome();
    let first = killed.settle(Some(&walker(root)), outcome, None).answer;
    assert!(
        matches!(&first, Err(crate::error::Error::Unassessable { detail, .. }) if detail.contains("could not be read")),
        "the read's error is the answer: {first:?}"
    );

    let later = killed
        .settle(Some(&walker(root)), TreeKillOutcome::NoRoot(root.pid(), None), None)
        .answer;
    let Err(crate::error::Error::Unassessable { detail, .. }) = &later else {
        panic!("the tree is not vouched for: {later:?}");
    };
    assert!(
        detail.contains("whether the root's exit had begun"),
        "the answer names the unread exit: {detail}"
    );
    assert!(
        !detail.contains("a kill left something running"),
        "nothing was left running: {detail}"
    );
    assert_both_signalled("hard_kill", child, libc::SIGKILL);
}

/// A graceful call's own complete `SIGTERM` listing vouches for the tree over a root that its sweep
/// catches between the exit flag and the reparent, as it does a moment later, when the root is a
/// zombie: the sweep's members are killed, the listed ones are killed by identity, and the answer is
/// `Ok`. Mutant: a root seen exiting with members found is `Unassessable` whatever the call listed.
#[skuld::test]
fn a_graceful_sweep_over_a_root_caught_exiting_stands_on_its_own_listing() {
    let tree = crate::test_child::foreign::tree_of(crate::test_child::TERM_IGNORING_TREE_ARGV);
    let crate::test_child::foreign::SurvivorTree {
        mut child,
        process,
        members,
        ..
    } = tree;
    let kernel = std::sync::Arc::new(FakeKernel::over(&HostKernel));
    let settling = process
        .begin_graceful(&crate::identity::spawn_kernel(std::sync::Arc::clone(&kernel)))
        .expect("the SIGTERM walk");
    state_exiting_root(&kernel, process.id());

    process
        .kill_tree_settling("graceful_shutdown_tree", &settling, None)
        .expect("every member the call's own listing reached is killed");

    for member in &members {
        assert_eq!(
            member.is_alive(),
            crate::identity::Liveness::Dead,
            "{member:?} ignored the SIGTERM and is killed"
        );
    }
    assert_eq!(child.wait().expect("reap the root").signal(), Some(libc::SIGKILL));
}
