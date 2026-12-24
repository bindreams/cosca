// Unit tests for dispatch root-detection and mechanism-selection logic.
// These test pure functions directly — no process-env mutation required.

#[cfg(unix)]
use crate::test_child::Console;
#[cfg(unix)]
use crate::test_groups::setuid;
#[cfg(target_os = "linux")]
use crate::test_groups::{cgroup, Group};

use crate::containment::treewalk::Sighting;
use crate::test_child::over_fake::{unread_listing, walker_and_unreachable_member, whole_listing};

/// The listing of a `SIGTERM` walk that found `members` from a root whose exit had begun, and read every
/// candidate.
fn listing_of_an_exiting_root(members: Vec<crate::identity::ProcessId>) -> crate::containment::treewalk::Listing {
    crate::containment::treewalk::Listing {
        root_ran: false,
        ..whole_listing(members)
    }
}

/// The pid a gone root's outcome names.
const ROOT_PID: u32 = 4242;

/// A tree walk's mechanism, which answers the members an earlier kill left (the root it walks from
/// is never walked here).
fn walker() -> crate::containment::mechanism::Mechanism {
    crate::containment::mechanism::Mechanism::Walk(crate::containment::treewalk::Walker::over(
        crate::identity::ProcessId::current(),
        crate::identity::HostKernel,
    ))
}

/// A mechanism that is not a walk, which holds nothing an earlier kill left.
fn non_walk() -> crate::containment::mechanism::Mechanism {
    let (fake, _) = crate::containment::fake::FakeContains::new(crate::containment::Containment::ProcessGroup, false);
    crate::containment::mechanism::Mechanism::Fake(fake)
}

/// A kill that skipped `action`, with the sweep of its marker holders, if it made one, ended as
/// `holders`.
fn skipped_kill(action: &str, holders: Option<Result<(), crate::error::Error>>) -> super::TreeKillOutcome {
    super::TreeKillOutcome::Skipped(crate::containment::Skip {
        action: action.into(),
        why: crate::containment::skip::Why::MayNameAnother(crate::containment::root::Refusal::ReapedElsewhere(1), None),
        root_alone: false,
        no_holder_reached: false,
        holders,
    })
}

/// What a mechanism that is not a walk answers for a kill that left something running: it names no member.
fn unnamed_left() -> crate::error::Error {
    crate::error::Error::Containment {
        detail: "the kill was refused".into(),
        source: None,
    }
}

/// Three OS codes that name three different failures on this platform.
const CODES: [i32; 3] = if cfg!(windows) { [5, 2, 3] } else { [13, 2, 1] };

/// The member `pid` that a kill left because of the OS error `code`.
fn left_by(pid: u32, code: i32) -> crate::error::Error {
    crate::error::Error::MemberNotKilled {
        pid,
        source: crate::error::Error::io_cause(std::io::Error::from_raw_os_error(code)),
    }
}

/// The `(pid, OS code)` of each member of a `MembersLeft`.
fn members_of(error: &crate::error::Error) -> Vec<(u32, Option<i32>)> {
    let crate::error::Error::MembersLeft { members, .. } = error else {
        panic!("expected MembersLeft, got {error:?}");
    };
    members
        .iter()
        .map(|member| {
            let crate::error::Error::MemberNotKilled { pid, .. } = &**member else {
                panic!("a member of a MembersLeft is a MemberNotKilled: {member:?}");
            };
            (*pid, crate::error::first_os_code(&**member))
        })
        .collect()
}

/// The failures of a `MembersLeft` that name no member.
fn unwalked_of(error: &crate::error::Error) -> Option<&crate::error::Error> {
    let crate::error::Error::MembersLeft { others, .. } = error else {
        panic!("expected MembersLeft, got {error:?}");
    };
    others.as_deref()
}

/// What a tree kill left once the root had its say is one `MembersLeft` of every member, in the order
/// the walk found them and the root last, each with its own cause. Mutants: only the first member is
/// kept; a member's cause is put in a text; the root is listed first.
#[skuld::test]
fn what_a_kill_left_is_one_members_left_of_every_member_with_its_cause() {
    use super::Unkilled;
    let [a, b, c] = CODES;
    let unkilled = || Unkilled {
        members: vec![left_by(2, a).into(), left_by(3, b).into()],
        root: Some(Box::new(left_by(1, c))),
        process_unread: false,
    };

    let left = unkilled().unsettled(false).expect_err("members were left");
    assert_eq!(members_of(&left), [(2, Some(a)), (3, Some(b)), (1, Some(c))]);
    assert_eq!(crate::error::first_os_code(&left), Some(a), "the first member's code");

    let left = unkilled().unsettled(true).expect_err("members were left");
    assert_eq!(
        members_of(&left),
        [(2, Some(a)), (3, Some(b))],
        "a root that ended is not left"
    );
}

/// A kill that left one member is a `MembersLeft` of one, and the answer of a mechanism that is no
/// walk (one error that names no member) is that error as it is.
#[skuld::test]
fn one_member_is_a_members_left_and_one_error_that_is_no_member_stays_as_it_is() {
    use super::Unkilled;
    use crate::error::Error;
    let left = Unkilled::from(left_by(2, CODES[0])).unsettled(false).expect_err("left");
    assert_eq!(members_of(&left), [(2, Some(CODES[0]))]);
    assert!(unwalked_of(&left).is_none());

    let refused = Unkilled::from(Error::Containment {
        detail: "a member refused".into(),
        source: None,
    })
    .unsettled(false)
    .expect_err("left");
    assert!(matches!(refused, Error::Containment { .. }), "{refused:?}");
}

/// A walk's root that its caller ends is not named as left: in its place is that the tree cannot be vouched
/// for, beside the members left, and alone when there are none. With no root left, nothing is added.
///
/// Mutant: the root the walk left is not told of.
#[cfg(target_os = "macos")]
#[skuld::test]
fn a_root_its_caller_ends_leaves_the_tree_unvouched_beside_the_members_left() {
    use super::{Unkilled, UnvouchedKind};
    use crate::error::Error;
    let settled = |members: &[u32], root: bool| {
        Unkilled {
            members: members.iter().map(|&pid| left_by(pid, CODES[0]).into()).collect(),
            root: root.then(|| Box::new(left_by(1, CODES[1]))),
            process_unread: false,
        }
        .beside_the_roots_end()
    };
    let is_unvouched = |error: &Error| {
        matches!(error, Error::Unassessable { detail, source: None }
            if *detail == UnvouchedKind::RootSeenRunning.unvouched_text())
    };

    let left = settled(&[2], true).expect_err("a member and the tree are left");
    assert_eq!(members_of(&left), [(2, Some(CODES[0]))]);
    let Error::MembersLeft {
        others: Some(others), ..
    } = &left
    else {
        panic!("the unvouched tree is beside the member: {left:?}");
    };
    assert!(is_unvouched(others), "{others:?}");

    let alone = settled(&[], true).expect_err("the tree is unvouched");
    assert!(is_unvouched(&alone), "{alone:?}");

    let member = settled(&[2], false).expect_err("a member is left");
    assert!(matches!(member, Error::MembersLeft { others: None, .. }), "{member:?}");
    assert!(settled(&[], false).is_ok());
}

/// The error of a walk that was not made, after an earlier kill left members, is the `others` of
/// the `MembersLeft`, no member of it.
#[skuld::test]
fn the_error_of_a_walk_not_made_is_unwalked_after_earlier_members() {
    use super::Unkilled;
    use crate::error::Error;
    let unkilled = Unkilled {
        members: vec![
            left_by(2, CODES[0]).into(),
            Error::Unassessable {
                detail: "the snapshot failed".into(),
                source: None,
            }
            .into(),
        ],
        root: None,
        process_unread: false,
    };

    let left = unkilled.unsettled(false).expect_err("left");

    assert_eq!(members_of(&left), [(2, Some(CODES[0]))]);
    assert!(
        matches!(unwalked_of(&left), Some(crate::error::Error::Unassessable { detail, .. }) if detail == "the snapshot failed"),
        "{left:?}"
    );
}

/// Two errors that name no member are both kept, whether or not members were left: the `others` of
/// the `MembersLeft` is a `Several` of them, and with no member the answer is that `Several`.
///
/// Mutant: a later error overwrites the earlier one.
#[skuld::test]
fn two_errors_that_name_no_member_are_both_kept() {
    use super::Unkilled;
    use crate::error::Error;
    let unnamed = |detail: &str| Error::Unassessable {
        detail: detail.into(),
        source: None,
    };
    let details = |error: &Error| {
        let Error::Several(list) = error else {
            panic!("expected Several, got {error:?}");
        };
        list.iter()
            .map(|e| match &**e {
                Error::Unassessable { detail, .. } => detail.clone(),
                other => panic!("{other:?}"),
            })
            .collect::<Vec<_>>()
    };

    let with_members = Unkilled {
        members: vec![
            left_by(2, CODES[0]).into(),
            unnamed("first").into(),
            unnamed("second").into(),
        ],
        root: None,
        process_unread: false,
    }
    .unsettled(false)
    .expect_err("left");
    assert_eq!(members_of(&with_members), [(2, Some(CODES[0]))]);
    assert_eq!(
        details(unwalked_of(&with_members).expect("both kept")),
        ["first", "second"]
    );

    let alone = Unkilled {
        members: vec![unnamed("first").into(), unnamed("second").into()],
        root: None,
        process_unread: false,
    }
    .unsettled(false)
    .expect_err("left");
    // No member: the first is the answer in its own variant, the second its peer below it.
    let Error::Unassessable { detail, source } = &alone else {
        panic!("expected the first error's own variant, got {alone:?}");
    };
    assert_eq!(detail, "first");
    let Some(Error::Unassessable { detail: peer, .. }) = source.as_deref() else {
        panic!("expected the second error below the first, got {source:?}");
    };
    assert_eq!(peer, "second");
}

/// A call's error holds every member left, so none is warned of by itself: a member is reported once.
/// The pids are this row's own, as the capture is shared by parallel rows.
#[skuld::test]
fn a_kill_that_left_several_members_warns_of_none_of_them_by_itself() {
    use super::{TreeKillOutcome, TreeKilled, Unkilled};
    crate::log_capture::install();
    let mark = crate::log_capture::mark();
    let killed = TreeKilled::default();

    let left = killed
        .settle_for_kill_tree(
            Some(&walker()),
            TreeKillOutcome::Ran(Err(Unkilled {
                members: vec![left_by(71_001, CODES[0]).into(), left_by(71_002, CODES[1]).into()],
                root: None,
                process_unread: false,
            })),
            super::Keeping::Nothing,
            None,
        )
        .answer
        .expect_err("members were left");

    assert_eq!(members_of(&left).len(), 2);
    assert_eq!(
        crate::log_capture::records_since(mark, "pid 7100"),
        Vec::<String>::new()
    );
}

/// Every mode a spawn can request, `None` for an uncontained one.
const REQUESTS: [Option<crate::containment::ContainMode>; 5] = {
    use crate::containment::ContainMode;
    [
        None,
        Some(ContainMode::Strongest),
        Some(ContainMode::BestEffort),
        Some(ContainMode::TreeWalk),
        Some(ContainMode::Session),
    ]
};

/// A spawn whose environment has no nesting marker is a root, whatever it requests.
///
/// Mutant: root-ness depends on the mode for a spawn with no marker.
#[skuld::test]
fn a_spawn_without_the_marker_is_a_root() {
    for mode in REQUESTS {
        assert!(super::is_root_spawn(false, mode), "{mode:?}");
    }
}

/// On Unix a nested `Session` spawn is a root of its own; a nested spawn of any other request is not.
///
/// Mutants: a nested `Session` is not a root; a nested spawn of another mode is a root.
#[cfg(unix)]
#[skuld::test]
fn a_nested_unix_spawn_is_a_root_only_for_session() {
    use super::is_root_spawn;
    use crate::containment::ContainMode;

    assert!(is_root_spawn(true, Some(ContainMode::Session)));
    assert!(!is_root_spawn(true, Some(ContainMode::Strongest)));
    assert!(!is_root_spawn(true, Some(ContainMode::BestEffort)));
    assert!(!is_root_spawn(true, Some(ContainMode::TreeWalk)));
    assert!(!is_root_spawn(true, None));
}

/// On Windows no nested spawn is a root: it inherits the enclosing root's job, `Session` included.
///
/// Mutant: a nested `Session` is a root on Windows.
#[cfg(windows)]
#[skuld::test]
fn a_nested_windows_spawn_is_never_a_root() {
    for mode in REQUESTS {
        assert!(!super::is_root_spawn(true, mode), "{mode:?}");
    }
}

/// A unix spawn sets the nesting marker exactly when it is contained, a root and marks. An opaque root
/// removes an inherited one; every other spawn leaves it alone.
///
/// Mutants: an uncontained spawn marks; a nested non-`Session` spawn marks; a nested `Session` spawn
/// does not; an opaque request marks; an opaque nested `Session` keeps the inherited marker; a nested
/// spawn removes it; the marking or removing depends on `Session` for a root that inherited no marker.
#[cfg(unix)]
#[skuld::test]
fn a_unix_child_gets_the_marker_when_contained_root_and_marking() {
    use crate::containment::{child_marker_op, ContainMode, ContainRequest, MarkerOp, Nesting};

    let strongest = Some(ContainMode::Strongest);
    let session = Some(ContainMode::Session);
    // (mode, nesting, marker present in this process, what the spawn does to the child's marker)
    let rows = [
        (strongest, Nesting::Mark, false, MarkerOp::Set),
        (None, Nesting::Mark, false, MarkerOp::Keep),
        (None, Nesting::Mark, true, MarkerOp::Keep),
        (strongest, Nesting::Mark, true, MarkerOp::Keep),
        (session, Nesting::Mark, false, MarkerOp::Set),
        (session, Nesting::Mark, true, MarkerOp::Set),
        (strongest, Nesting::Opaque, false, MarkerOp::Keep),
        (strongest, Nesting::Opaque, true, MarkerOp::Keep),
        (session, Nesting::Opaque, false, MarkerOp::Keep),
        (session, Nesting::Opaque, true, MarkerOp::Remove),
    ];
    for (mode, nesting, marker_present, expected) in rows {
        assert_eq!(
            child_marker_op(&ContainRequest { mode, nesting }, marker_present),
            expected,
            "{mode:?} {nesting:?}, marker present: {marker_present}"
        );
    }
}

// unix_setup_for mutual-exclusivity tests (S3) =====

/// `ContainMode::Session` must select `UnixSetup::Session` (setsid) — never
/// `ProcessGroup`. This is the critical S3 invariant: calling both setsid AND
/// setpgid/process_group(0) on the same Command would cause EPERM.
#[cfg(unix)]
#[skuld::test]
fn unix_setup_for_session_selects_setsid() {
    use super::{unix_setup_for, UnixSetup};
    use crate::containment::ContainMode;
    assert_eq!(unix_setup_for(Some(ContainMode::Session)), UnixSetup::Session);
}

/// `ContainMode::Strongest` must select `UnixSetup::ProcessGroup` — never Session.
#[cfg(unix)]
#[skuld::test]
fn unix_setup_for_strongest_selects_process_group() {
    use super::{unix_setup_for, UnixSetup};
    use crate::containment::ContainMode;
    assert_eq!(unix_setup_for(Some(ContainMode::Strongest)), UnixSetup::ProcessGroup);
}

/// `ContainMode::TreeWalk` must select `UnixSetup::None` — NO pre-spawn process
/// group. TreeWalk exists to catch children that escape a process group via
/// `setsid`/`setpgid`, so the root must not be put in a group; teardown is by
/// identity at kill time.
#[cfg(unix)]
#[skuld::test]
fn unix_setup_for_treewalk_selects_none() {
    use super::{unix_setup_for, UnixSetup};
    use crate::containment::ContainMode;
    assert_eq!(unix_setup_for(Some(ContainMode::TreeWalk)), UnixSetup::None);
}

/// Uncontained (`None` mode) must select `UnixSetup::ProcessGroup` (the
/// prepare path gates on `mode.is_some()` before calling this, but the
/// default fallback is well-defined).
#[cfg(unix)]
#[skuld::test]
fn unix_setup_for_none_mode_selects_process_group() {
    use super::{unix_setup_for, UnixSetup};
    assert_eq!(unix_setup_for(None), UnixSetup::ProcessGroup);
}

// Tree actionability + nested delegation =====

#[skuld::test]
fn a_tree_is_actionable() {
    use crate::containment::{Mechanism, Tree};
    // No teardown mechanism -> not actionable (the _tree guard rejects these).
    assert!(Tree::none().require_contained().is_err()); // uncontained / lone
    assert!(Tree::delegated().require_contained().is_err());
    // Every real mechanism is actionable. Cheap variants are built inline; Cgroup/JobObject
    // need an OS handle, so a test-only constructor builds one (asserted on its own platform).
    let walk = Mechanism::Walk(crate::containment::treewalk::Walker::over(
        crate::identity::ProcessId::current(),
        crate::identity::HostKernel,
    ));
    assert!(Tree::contained(walk).require_contained().is_ok());
    #[cfg(unix)]
    assert!(
        Tree::contained(Mechanism::Group(crate::containment::unix::Group::process_group(
            0,
            crate::identity::spawn_kernel(crate::identity::HostKernel)
        )))
        .require_contained()
        .is_ok()
    );
    #[cfg(target_os = "linux")]
    assert!(Tree::contained(Mechanism::Cgroup(
        crate::containment::cgroup::CgroupLeaf::placeholder_for_test()
    ))
    .require_contained()
    .is_ok());
    #[cfg(windows)]
    assert!(Tree::contained(Mechanism::Job(
        crate::containment::windows::JobHandle::create_empty_for_test()
    ))
    .require_contained()
    .is_ok());
}

/// macOS: a root launchd holds (`Unpinned`), or one its handle cannot answer for, skips what names
/// the tree by the root's pid: a tree walk walks nothing, and a marker sweeps its holders alone, the
/// root excepted when it is not pinned. A root its handle shows unreaped is killed as usual.
#[cfg(target_os = "macos")]
#[skuld::test]
fn an_untrusted_root_skips_the_walk_and_leaves_a_marker_its_holders() {
    use std::os::unix::process::ExitStatusExt as _;

    use super::TreeKillOutcome;
    use crate::containment::treewalk::Walker;
    use crate::containment::{Mechanism, TerminateOutcome, Tree, Why};
    use crate::signal::RootState;
    use crate::test_support::stated_root::StatedRoot;

    // Held for the body: the marker's write end is open in this process between its install and
    // the holder's exec, and a fork landing there would inherit it.
    let _serialize = crate::child::spawn::spawn_lock();

    let walk = || {
        Tree::contained(Mechanism::Walk(Walker::over(
            crate::identity::ProcessId::current(),
            crate::identity::HostKernel,
        )))
    };
    let rooted = |state: fn() -> RootState| StatedRoot::with_state(1234, state);
    let unpinned = || rooted(|| RootState::Unpinned);
    let unknown = || rooted(|| RootState::Unknown(std::sync::Arc::new(std::io::Error::other("a failed peek"))));
    for (name, root) in [("unpinned", unpinned()), ("unknown", unknown())] {
        let killed = walk().kill_unsettled(Some(&root)).outcome();
        assert!(
            matches!(&killed, TreeKillOutcome::Skipped(skip) if matches!(skip.why, Why::Untrusted { .. }) && skip.holders.is_none()),
            "{name}: {killed:?}"
        );
        let termed = walk().terminate(1234, Some(&root), None, crate::containment::TreeStop::default());
        assert!(matches!(termed, TerminateOutcome::End(_)), "{name}: {termed:?}");
    }

    // A marker whose only holder is a live child: this process holding the write end would be its
    // own holder, which a sweep refuses. Each call is signalled once, so each gets a fresh holder.
    let held = || {
        let mut cmd = crate::test_child::member_command(0);
        let prepared = crate::containment::fdmarker::fdmarker_tests::install_on(&mut cmd, &[]).expect("install");
        #[allow(
            clippy::disallowed_methods,
            reason = "the test holds spawn_lock for its whole body via `_serialize`"
        )]
        let mut holder = cmd.spawn().expect("spawn the holder");
        drop(cmd);
        crate::test_child::await_member_ready(&mut holder);
        let root_id = crate::containment::fdmarker::fdmarker_tests::inert_root();
        let marker = Tree::contained(Mechanism::Marker(crate::containment::fdmarker::Marker::new(
            prepared,
            root_id,
            Some(1234),
        )));
        (marker, holder)
    };
    for (name, root) in [("unpinned", unpinned()), ("unknown", unknown())] {
        let (marker, mut holder) = held();
        let killed = marker.kill_unsettled(Some(&root)).outcome();
        assert!(
            matches!(&killed, TreeKillOutcome::Skipped(skip) if matches!(skip.why, Why::Untrusted { .. }) && matches!(skip.holders, Some(Ok(())))),
            "{name}: {killed:?}"
        );
        // A signal ended it, not the stdin's EOF at `wait`, which exits `sh` 1 with none.
        let status = holder.wait().expect("reap the holder");
        assert_eq!(status.signal(), Some(libc::SIGKILL), "{name}: {status:?}");

        let (marker, mut holder) = held();
        let termed = marker.terminate(1234, Some(&root), None, crate::containment::TreeStop::default());
        assert!(
            matches!(
                termed,
                TerminateOutcome::Sent {
                    result: Ok(()),
                    earlier: Some(ref earlier),
                    ..
                } if earlier == "the SIGTERM"
            ),
            "{name}: {termed:?}"
        );
        let status = holder.wait().expect("reap the holder");
        assert_eq!(status.signal(), Some(libc::SIGTERM), "{name}: {status:?}");
    }
}

/// `attach()` over the helper child, as a root or a nested member of `mode`, holding `kernel` in its
/// `Prepared`: the tree it yields. The arms it drives (a tree walk, and a nested member) do not touch the
/// child, so an exited child is fine.
fn attach_trivial(
    mode: crate::containment::ContainMode,
    is_root: bool,
    kernel: crate::identity::SpawnKernel,
) -> super::Tree {
    use super::{attach, Prepared};

    // Held for the fork itself: a fork landing while a `fdmarker_tests.rs` test's marker write end
    // is transiently open would inherit it into this not-yet-`exec`'d process, and a concurrent
    // sweep could then find and SIGKILL it.
    #[cfg(unix)]
    let mut child = crate::test_spawn::spawn(&mut std::process::Command::new("true")).expect("spawn true");
    #[cfg(windows)]
    let mut child =
        crate::test_spawn::spawn(std::process::Command::new("cmd").args(["/C", "exit"])).expect("spawn cmd");
    let prepared = Prepared {
        mode: Some(mode),
        is_root,
        #[cfg(target_os = "linux")]
        cgroup_leaf: None,
        #[cfg(target_os = "linux")]
        unplaceable: None,
        #[cfg(target_os = "linux")]
        front: false,
        #[cfg(target_os = "macos")]
        marker: None,
        #[cfg(target_os = "macos")]
        marker_failure: None,
        #[cfg(windows)]
        console: crate::containment::windows::ConsoleFacts::of(
            crate::command::flags::flags_tests::word(
                &crate::containment::ContainRequest {
                    mode: Some(mode),
                    nesting: crate::containment::Nesting::Mark,
                },
                crate::command::flags::FlagsRequest::default(),
                is_root,
                crate::command::flags::SpawnBackend::Std,
            ),
            true,
        ),
        #[cfg(windows)]
        frozen: false,
        kernel,
    };
    #[cfg(windows)]
    let proc_handle = {
        use std::os::windows::io::AsRawHandle;
        child.as_raw_handle()
    };
    let crate::identity::Resolved::Found(id) = crate::identity::ProcessId::of(child.id()) else {
        panic!("the helper child must be readable");
    };
    let attachment = attach(
        #[cfg(unix)]
        child.id(),
        Ok(id),
        #[cfg(target_os = "linux")]
        crate::containment::cgroup::test_support::handle_of(
            child.id(),
            &crate::containment::cgroup::test_support::pidfd_of(child.id()),
        ),
        #[cfg(windows)]
        proc_handle,
        prepared,
    )
    .expect("attach");
    // Reap before the caller asserts: the tree is owned and independent of `child`, so a failing
    // assertion must not leak the helper.
    _ = child.kill();
    _ = child.wait();
    attachment.tree
}

/// Drives the real `attach()` nested arms (not a hand-built variant): a nested
/// (`!is_root`) contained spawn must yield BOTH halves of the delegated pair —
/// `Containment::Delegated` and `Tree::Delegated` — for a kernel mechanism
/// (Strongest) and TreeWalk, so `containment()` predicts the `_tree` error.
#[skuld::test]
fn nested_attach_is_delegated() {
    use crate::containment::{ContainMode, Containment};

    for mode in [ContainMode::Strongest, ContainMode::TreeWalk] {
        let tree = attach_trivial(mode, false, crate::identity::spawn_kernel(crate::identity::HostKernel));
        assert_eq!(
            tree.containment(),
            Containment::Delegated,
            "nested member ({mode:?}) must report Containment::Delegated, got {:?}",
            tree.containment()
        );
    }
}

/// The session `pid` belongs to: 0 for this process, else an unreaped child, whose number is still its own.
#[cfg(unix)]
fn session_of(pid: libc::pid_t) -> libc::pid_t {
    // SAFETY: `getsid` reads only its argument.
    let sid = unsafe { libc::getsid(pid) };
    assert!(sid >= 0, "getsid({pid}): {}", std::io::Error::last_os_error());
    sid
}

/// Spawns a held blocker with `mode`, and with `close_fds()` if `close_fds`, from a process whose
/// environment carries the nesting marker, asserts it reports `expected`, ends it, and returns its pid
/// and the session it was in, both read while it was held. Run only in a fixture re-exec: the marker is
/// process-wide, and [`run_fixture_with_cwd`](crate::test_child::run_fixture_with_cwd) gives it to the
/// fixture alone.
#[cfg(unix)]
fn nested_blocker_session(
    mode: crate::containment::ContainMode,
    close_fds: bool,
    expected: crate::containment::Containment,
) -> (libc::pid_t, libc::pid_t) {
    let (child, stdin) = crate::test_child::held_blocker(crate::Stdio::null(), Console::Hidden, |cmd| {
        cmd.contain_with(mode);
        if close_fds {
            cmd.close_fds();
        }
    });
    assert_eq!(
        child.containment(),
        expected,
        "a nested {mode:?} spawn, close_fds: {close_fds}"
    );
    let pid = child.pid() as libc::pid_t;
    let sid = session_of(pid);
    drop(stdin);
    assert!(child.wait().expect("wait").success(), "the blocker ends at EOF");
    (pid, sid)
}

/// A `Session` spawn under a root that marks its descendants is a root of its own: it leads its own
/// session and reports a root `Session` spawn's containment (on macOS its own fd marker).
///
/// Mutants: a nested `Session` spawn reports `Delegated`; it skips the `setsid` step.
#[cfg(unix)]
#[skuld::test]
fn nested_session_spawn_leads_its_own_session() {
    let cwd = tempfile::tempdir().expect("tempdir");
    crate::test_child::run_fixture_with_cwd(
        crate::test_child::fixture_path!(fixture_nested_session_spawn_leads_its_own_session),
        cwd.path(),
        crate::containment::NESTED_ENV,
    );
}

/// The child half of [`nested_session_spawn_leads_its_own_session`]. The nesting marker carries the
/// fixture's directory; only its presence counts.
#[cfg(unix)]
#[skuld::test]
fn fixture_nested_session_spawn_leads_its_own_session() {
    if crate::test_child::expected_cwd(crate::containment::NESTED_ENV).is_none() {
        return; // picked up by an ordinary suite run: inert
    }
    #[cfg(target_os = "macos")]
    let expected = crate::containment::Containment::FdMarker;
    #[cfg(not(target_os = "macos"))]
    let expected = crate::containment::Containment::Session;
    let (pid, sid) = nested_blocker_session(crate::containment::ContainMode::Session, false, expected);
    assert_eq!(sid, pid, "the nested Session child leads its own session");
}

/// A `Strongest` spawn under a root that marks its descendants stays in the caller's session (it joins
/// the ancestor's tree and sets up nothing), and is `Delegated`, with `close_fds()` or without.
///
/// Mutants: a nested spawn of any mode calls `setsid`; a nested `close_fds()` spawn is a root.
#[cfg(unix)]
#[skuld::test]
fn nested_strongest_spawn_stays_in_the_callers_session() {
    let cwd = tempfile::tempdir().expect("tempdir");
    crate::test_child::run_fixture_with_cwd(
        crate::test_child::fixture_path!(fixture_nested_strongest_spawn_stays_in_the_callers_session),
        cwd.path(),
        crate::containment::NESTED_ENV,
    );
}

/// The child half of [`nested_strongest_spawn_stays_in_the_callers_session`].
#[cfg(unix)]
#[skuld::test]
fn fixture_nested_strongest_spawn_stays_in_the_callers_session() {
    if crate::test_child::expected_cwd(crate::containment::NESTED_ENV).is_none() {
        return; // picked up by an ordinary suite run: inert
    }
    for close_fds in [false, true] {
        let (_, sid) = nested_blocker_session(
            crate::containment::ContainMode::Strongest,
            close_fds,
            crate::containment::Containment::Delegated,
        );
        assert_eq!(
            sid,
            session_of(0),
            "the nested Strongest child is in the caller's session, close_fds: {close_fds}"
        );
    }
}

/// Whether the child of a `Session` spawn with `nesting`, made from a process whose environment carries
/// the nesting marker, has the marker in its environment. The child reports it and exits. Run only in a
/// fixture re-exec, as [`nested_blocker_session`] is.
#[cfg(unix)]
fn nested_session_child_has_the_marker(nesting: crate::containment::Nesting) -> bool {
    let mut cmd = crate::test_child::command(Console::Hidden);
    let script = format!("printf %s \"${{{}+present}}\"", crate::containment::NESTED_ENV);
    cmd.args(["/bin/sh", "-c", &script])
        .contain_with(crate::containment::ContainMode::Session)
        .nesting(nesting);
    let output = cmd.output().expect("run the reporting child");
    assert!(output.status.success(), "the reporting child: {output:?}");
    match output.stdout.as_slice() {
        b"present" => true,
        b"" => false,
        other => panic!("the reporting child printed {:?}", String::from_utf8_lossy(other)),
    }
}

/// An opaque nested `Session` spawn's child has no nesting marker, so its own contained spawns are roots.
///
/// Mutants: the child's environment keeps the inherited marker on `Remove`; it is built as if no marker
/// were inherited.
#[cfg(unix)]
#[skuld::test]
fn an_opaque_nested_session_childs_environment_has_no_marker() {
    let cwd = tempfile::tempdir().expect("tempdir");
    crate::test_child::run_fixture_with_cwd(
        crate::test_child::fixture_path!(fixture_an_opaque_nested_session_childs_environment_has_no_marker),
        cwd.path(),
        crate::containment::NESTED_ENV,
    );
}

/// The child half of [`an_opaque_nested_session_childs_environment_has_no_marker`].
#[cfg(unix)]
#[skuld::test]
fn fixture_an_opaque_nested_session_childs_environment_has_no_marker() {
    if crate::test_child::expected_cwd(crate::containment::NESTED_ENV).is_none() {
        return; // picked up by an ordinary suite run: inert
    }
    assert!(!nested_session_child_has_the_marker(
        crate::containment::Nesting::Opaque
    ));
}

/// A marking nested `Session` spawn's child has the nesting marker, so its own contained spawns are
/// `Delegated` under it.
///
/// Mutant: a nested `Session` spawn removes the inherited marker whatever its nesting.
#[cfg(unix)]
#[skuld::test]
fn a_marking_nested_session_childs_environment_has_the_marker() {
    let cwd = tempfile::tempdir().expect("tempdir");
    crate::test_child::run_fixture_with_cwd(
        crate::test_child::fixture_path!(fixture_a_marking_nested_session_childs_environment_has_the_marker),
        cwd.path(),
        crate::containment::NESTED_ENV,
    );
}

/// The child half of [`a_marking_nested_session_childs_environment_has_the_marker`].
#[cfg(unix)]
#[skuld::test]
fn fixture_a_marking_nested_session_childs_environment_has_the_marker() {
    if crate::test_child::expected_cwd(crate::containment::NESTED_ENV).is_none() {
        return; // picked up by an ordinary suite run: inert
    }
    assert!(nested_session_child_has_the_marker(crate::containment::Nesting::Mark));
}

/// A root's tree holds the kernel its `Prepared` carries (the same `Arc`), on every platform: a tree walk
/// (the Linux and non-Linux Unix arms, and the Windows arm that takes a tree walk by request), and on Unix
/// a session and a process group, and on Linux the degrade of a failed cgroup placement to the process
/// group. (A macOS root with an fd marker gets the marker, and a Windows root that
/// falls back to a tree walk because no job could be made is not driven here. The Windows Job arms run
/// over a live child, in `frozen_attach`.)
///
/// Mutant: an `attach_tree` arm builds its `Walker` or its `Group` over a kernel other than
/// `prepared.kernel`.
#[skuld::test]
fn a_root_holds_the_kernel_its_prepared_carries() {
    use crate::containment::ContainMode;

    // `Strongest` has no cgroup leaf here, so it is the process group.
    #[cfg(unix)]
    let modes = [ContainMode::TreeWalk, ContainMode::Session, ContainMode::Strongest];
    #[cfg(windows)]
    let modes = [ContainMode::TreeWalk];
    for mode in modes {
        let kernel = crate::identity::spawn_kernel(crate::identity::HostKernel);

        let tree = attach_trivial(mode, true, std::sync::Arc::clone(&kernel));

        assert_eq!(
            std::sync::Arc::strong_count(&kernel),
            2,
            "{mode:?}: the caller's and the tree's, which took the `Prepared`'s"
        );
        drop(tree);
        assert_eq!(
            std::sync::Arc::strong_count(&kernel),
            1,
            "{mode:?}: the tree held the other"
        );
    }

    // A `BestEffort` spawn whose child's placement write failed degrades to the process group.
    #[cfg(target_os = "linux")]
    {
        let kernel = crate::identity::spawn_kernel(crate::identity::HostKernel);
        let dir = tempfile::tempdir().expect("tempdir");
        let leaf_path = dir.path().join("cosca-degrade-leaf");
        std::fs::create_dir(&leaf_path).expect("create the leaf");

        let tree = decide_holding(
            std::sync::Arc::clone(&kernel),
            ContainMode::BestEffort,
            false,
            &leaf_path,
            ChildReport::WriteFailed,
        )
        .expect("attach_tree");

        assert_eq!(
            tree.containment(),
            crate::containment::Containment::ProcessGroup,
            "the degrade"
        );
        assert_eq!(
            std::sync::Arc::strong_count(&kernel),
            2,
            "degrade: the caller's and the group's, which took the `Prepared`'s"
        );
        drop(tree);
        assert_eq!(
            std::sync::Arc::strong_count(&kernel),
            1,
            "degrade: the group held the other"
        );
    }
}

/// A contained macOS spawn's fd-marker sweep lists processes through the kernel the spawn was started
/// with: a failed listing stated on it is the sweep's pass, which is blind, so the kill is an error and
/// the row is taken. The root is still killed, since neither its kill nor the group signal needs the
/// process table, and the root's handle kills it after the sweep: it ends by SIGKILL, sent before its
/// stdin is closed, so the stdin's end is not what ended it. The test does not tell those three killers
/// apart.
///
/// Mutants: the sweep lists through the host's kernel (the row is left, and the host's listing finds the
/// tree); a blind kill sends nothing to the root (the blocker ends at its stdin's end, by exit and not
/// by signal).
#[cfg(target_os = "macos")]
#[skuld::test]
fn a_spawns_fd_marker_sweep_lists_processes_through_the_kernel_the_spawn_started_with() {
    use std::os::unix::process::ExitStatusExt as _;

    let kernel = std::sync::Arc::new(crate::identity::FakeKernel::over(&crate::identity::HostKernel));
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.args(crate::test_child::BLOCKER_ARGV.iter().copied());
    cmd.stdin(crate::Stdio::pipe()).expect("set stdin pipe");
    cmd.contain_with(crate::ContainMode::TreeWalk);
    let mut child =
        crate::child::spawn::identity_macos_tests::spawn_over(&mut cmd, std::sync::Arc::clone(&kernel)).expect("spawn");
    let stdin = child.stdin().expect("piped stdin");
    kernel.state_pids(Err(libc::EIO));

    let result = child.kill_tree();

    assert!(
        kernel.all_rows_taken(),
        "the sweep did not list processes through the spawn's kernel"
    );
    assert!(result.is_err(), "a blind sweep is not a converged kill: {result:?}");
    // The signal was sent inside `kill_tree`, before the stdin closes here.
    drop(stdin);
    let status = child.wait().expect("reap");
    assert_eq!(
        status.signal(),
        Some(libc::SIGKILL),
        "the blind kill did not end the root by a signal: {status:?}"
    );
}

// What a tree kill comes to =====

/// `settle` over every kind of outcome, with and without a member or the root left, and with the
/// root not running or not: what it answers, and whether it marks the tree killed. A kill that did not
/// run marks nothing and answers with what its sweep by identity left.
///
/// A walk that saw the root running vouches for nothing, whatever ended the root afterwards (it may
/// have forked first), but the answer follows the root's end.
///
/// Mutants: a skipped kill marks; a skip drops its sweep's error; the root is dropped from the report
/// whatever the root's end; the root is kept when the root is not running; a root ended after the
/// walk marks the tree killed.
#[skuld::test]
fn settle_answers_and_marks_by_what_ran_what_was_left_and_the_root_s_end() {
    use super::{SettleOutcome, TreeKillOutcome, TreeKilled, Unkilled, UnvouchedKind};
    use crate::error::Error;
    let left = |pid| Error::MemberNotKilled {
        pid,
        source: std::sync::Arc::new(crate::error::Error::Unassessable {
            detail: "refused".into(),
            source: None,
        }),
    };
    let unkilled = |members: &[u32], root: Option<u32>| Unkilled {
        members: members.iter().map(|pid| left(*pid).into()).collect(),
        root: root.map(|pid| Box::new(left(pid))),
        process_unread: false,
    };
    let skipped = |holders| skipped_kill("walk", holders);

    // (outcome, root_ended, answer: Ok(outcome) or Err((first, others)), marked)
    type Answer = Result<SettleOutcome, (u32, Vec<u32>)>;
    let table: Vec<(TreeKillOutcome, bool, Answer, bool)> = vec![
        (TreeKillOutcome::Ran(Ok(())), false, Ok(SettleOutcome::Killed), true),
        (
            skipped(Some(Ok(()))),
            true,
            Ok(SettleOutcome::Skipped { over_killed: false }),
            false,
        ),
        (
            skipped(None),
            true,
            Ok(SettleOutcome::Skipped { over_killed: false }),
            false,
        ),
        (
            TreeKillOutcome::Answered(Ok(())),
            false,
            Ok(SettleOutcome::Killed),
            true,
        ),
        (
            TreeKillOutcome::Ran(Err(unkilled(&[], Some(1)))),
            false,
            Err((1, vec![])),
            false,
        ),
        (
            TreeKillOutcome::Ran(Err(unkilled(&[], Some(1)))),
            true,
            Ok(SettleOutcome::Unvouched {
                kind: UnvouchedKind::RootSeenRunning,
            }),
            false,
        ),
        (
            TreeKillOutcome::Ran(Err(unkilled(&[2, 3], None))),
            true,
            Err((2, vec![3])),
            false,
        ),
        (
            TreeKillOutcome::Ran(Err(unkilled(&[2], Some(1)))),
            true,
            Err((2, vec![])),
            false,
        ),
        (
            TreeKillOutcome::Ran(Err(unkilled(&[2], Some(1)))),
            false,
            Err((2, vec![1])),
            false,
        ),
    ];
    for (outcome, root_ended, want, marked) in table {
        let label = format!("{outcome:?}, root_ended {root_ended}");
        let killed = TreeKilled::default();

        let got = killed.settle_with_root(
            Some(&walker()),
            super::KillReport::from(outcome).root_ended(root_ended),
            None,
        );

        let got = got.answer.map_err(|left| {
            let pids: Vec<u32> = members_of(&left).iter().map(|(pid, _)| *pid).collect();
            (pids[0], pids[1..].to_vec())
        });
        assert_eq!(got, want, "{label}");
        assert_eq!(killed.is_set(), marked, "{label}");
    }

    let killed = TreeKilled::default();
    let swept = killed.settle_with_root(
        Some(&walker()),
        super::KillReport::from(skipped(Some(Err(unnamed_left())))).root_ended(true),
        None,
    );
    let left = swept.answer.expect_err("the sweep of the holders left something");
    assert!(matches!(left, crate::error::Error::Containment { .. }), "{left:?}");
    assert!(!killed.is_set());
}

/// A walk that was not made, or found no root, killed nothing: `settle` answers it with an error
/// (`Unassessable`; the snapshot's error as it was) and marks nothing, for a reader of any kind.
///
/// Mutants: either is answered `Ok`; either marks the tree killed.
#[skuld::test]
fn settle_answers_a_walk_that_was_not_made_with_an_error_and_marks_nothing() {
    use super::{TreeKillOutcome, TreeKilled};
    use crate::error::Error;
    for outcome in [TreeKillOutcome::NoRoot(ROOT_PID, None), unwalked()] {
        let label = format!("{outcome:?}");
        let killed = TreeKilled::default();

        let left = killed
            .settle(Some(&walker()), outcome)
            .answer
            .expect_err("nothing was killed, whatever became of the root");

        assert!(matches!(left, Error::Unassessable { .. }), "{label}: {left}");
        assert!(!killed.is_set(), "{label}");
    }
}

/// A root that is gone leaves nothing to walk once this handle has killed the tree: a later kill or
/// drop that finds no root is settled, not an error. Mutant: it is `Unassessable` whatever the mark
/// says (the drop after a `kill_tree` and a `wait` then warns, on Windows).
#[skuld::test]
fn settle_answers_a_gone_root_as_killed_once_the_handle_killed_the_tree() {
    use super::{SettleOutcome, TreeKillOutcome, TreeKilled};
    let killed = TreeKilled::default();
    killed
        .settle(Some(&walker()), TreeKillOutcome::Ran(Ok(())))
        .answer
        .expect("the tree is killed");

    let later = killed
        .settle(Some(&walker()), TreeKillOutcome::NoRoot(ROOT_PID, None))
        .answer
        .expect("the tree was killed already");

    assert_eq!(later, SettleOutcome::Killed);
}

// The tree's settlement: every state, every outcome =====

/// Where a tree's settlement stands: never settled, killed, left these members (their pids, in
/// order) over a tree never vouched for, or unvouched, with the kind it stores (and the members held
/// over it, if any).
#[derive(Debug, PartialEq)]
enum Standing {
    Never,
    Killed,
    Left(Vec<u32>),
    HeldOnUnvouched(Vec<u32>, super::UnvouchedKind),
    Unvouched(super::UnvouchedKind),
}

/// The state of `killed`.
fn standing(killed: &super::TreeKilled) -> Standing {
    standing_of(&killed.lock().state)
}

/// `state`, as a `Standing`.
fn standing_of(state: &super::TreeState) -> Standing {
    use super::Vouching;
    let pids: Vec<u32> = state.held.iter().map(|member| member.id().pid()).collect();
    match (state.vouching, pids.is_empty()) {
        (Vouching::Never, true) => Standing::Never,
        (Vouching::Never, false) => Standing::Left(pids),
        (Vouching::Killed, empty) => {
            assert!(empty, "a killed tree holds no member");
            Standing::Killed
        }
        (Vouching::Unvouched(kind), true) => Standing::Unvouched(kind),
        (Vouching::Unvouched(kind), false) => Standing::HeldOnUnvouched(pids, kind),
    }
}

/// `next` over every state and every combination of facts that can occur: a walk or not, members left
/// with identities or none, something left running or not, the root seen running or not. A member
/// left with an identity is something left running; the root seen running is a walk's fact. The
/// state it answers is whole, the kind included: the latest fact names the kind (the root seen
/// running, then held members all gone, then something else left with no identity), and a settlement
/// with no new fact keeps the stored one. A process a walk could not read is a fact over every other:
/// it names the kind from any state, and no settlement leaves that kind.
///
/// Mutants: a complete walk vouches for a tree whose walk met a process it could not read; the root seen
/// running renames that kind; the members left over it are not held; a fact that walked nothing vouches; a
/// member seen running leaves a state as it was (`Never` included: it means only that nothing has settled
/// the tree); held members outlive their own end; an unvouched tree keeps its kind over a newer fact (a
/// root seen running over `HeldMembersGone` or `Earlier`, with members left or none); a kind changes
/// without a fact (a skipped kill, a gone root or a walk not made over a stored kind); members left or
/// gone over an unvouched tree lose its kind; a killed tree stays vouched over members seen running.
#[skuld::test]
fn next_is_the_one_transition_of_state_and_facts() {
    use super::{TreeState, UnvouchedKind, Vouching};
    use crate::containment::treewalk::Left;
    let refused = |pid| Left::Resolved(stated_id(pid));
    let prev_names = [
        "Never",
        "Killed",
        "Left(7)",
        "Unvouched(HeldMembersGone)",
        "Unvouched(RootSeenRunning)",
        "Unvouched(Earlier)",
        "Unvouched(Earlier) with 7 held",
        "Unvouched(ProcessUnread)",
        "Unvouched(ProcessUnread) with 7 held",
    ];
    let state = |vouching, held| TreeState::new(vouching, held, Vec::new());
    let prev_at = |at: usize| match at {
        0 => state(Vouching::Never, vec![]),
        1 => state(Vouching::Killed, vec![]),
        2 => state(Vouching::Never, vec![refused(7)]),
        3 => state(Vouching::Unvouched(UnvouchedKind::HeldMembersGone), vec![]),
        4 => state(Vouching::Unvouched(UnvouchedKind::RootSeenRunning), vec![]),
        5 => state(Vouching::Unvouched(UnvouchedKind::Earlier), vec![]),
        6 => state(Vouching::Unvouched(UnvouchedKind::Earlier), vec![refused(7)]),
        7 => state(Vouching::Unvouched(UnvouchedKind::ProcessUnread), vec![]),
        _ => state(Vouching::Unvouched(UnvouchedKind::ProcessUnread), vec![refused(7)]),
    };
    // (label, walked, left_now, running, root_seen_running, process_unread, next from each state of
    // `prev_names`)
    type Row = (&'static str, bool, Vec<Left>, bool, bool, bool, [Standing; 9]);
    let killed = || Standing::Killed;
    let left_8 = || Standing::Left(vec![8]);
    let held = || Standing::Unvouched(UnvouchedKind::HeldMembersGone);
    let root = || Standing::Unvouched(UnvouchedKind::RootSeenRunning);
    let earlier = || Standing::Unvouched(UnvouchedKind::Earlier);
    let on = |kind| Standing::HeldOnUnvouched(vec![8], kind);
    let unread = || Standing::Unvouched(UnvouchedKind::ProcessUnread);
    let on_unread = || on(UnvouchedKind::ProcessUnread);
    #[rustfmt::skip]
    let facts: Vec<Row> = vec![
        ("walk, nothing left", true, vec![], false, false, false,
            [killed(), killed(), killed(), killed(), killed(), killed(), killed(), unread(), unread()]),
        ("walk, something running with no identity", true, vec![], true, false, false,
            [earlier(), earlier(), earlier(), earlier(), earlier(), earlier(), earlier(), unread(), unread()]),
        ("walk, the root seen running", true, vec![], true, true, false,
            [root(), root(), root(), root(), root(), root(), root(), unread(), unread()]),
        ("no walk, nothing left (skipped kill, gone root, walk not made)", false, vec![], false, false, false,
            [Standing::Never, killed(), held(), held(), root(), earlier(), earlier(), unread(), unread()]),
        ("no walk, something running with no identity", false, vec![], true, false, false,
            [earlier(), earlier(), earlier(), earlier(), earlier(), earlier(), earlier(), unread(), unread()]),
        ("walk, member 8 left", true, vec![refused(8)], true, false, false,
            [left_8(), left_8(), left_8(), on(UnvouchedKind::HeldMembersGone), on(UnvouchedKind::RootSeenRunning),
             on(UnvouchedKind::Earlier), on(UnvouchedKind::Earlier), on_unread(), on_unread()]),
        ("walk, member 8 left and the root seen running", true, vec![refused(8)], true, true, false,
            [left_8(), left_8(), left_8(), on(UnvouchedKind::RootSeenRunning), on(UnvouchedKind::RootSeenRunning),
             on(UnvouchedKind::RootSeenRunning), on(UnvouchedKind::RootSeenRunning), on_unread(), on_unread()]),
        ("no walk, member 8 left", false, vec![refused(8)], true, false, false,
            [left_8(), left_8(), left_8(), on(UnvouchedKind::HeldMembersGone), on(UnvouchedKind::RootSeenRunning),
             on(UnvouchedKind::Earlier), on(UnvouchedKind::Earlier), on_unread(), on_unread()]),
        ("walk, a process unread", true, vec![], true, false, true, std::array::from_fn(|_| unread())),
        ("walk, a process unread and the root seen running", true, vec![], true, true, true,
            std::array::from_fn(|_| unread())),
        ("walk, a process unread and member 8 left", true, vec![refused(8)], true, false, true,
            std::array::from_fn(|_| on_unread())),
        ("walk, a process unread, member 8 left and the root seen running", true, vec![refused(8)], true, true, true,
            std::array::from_fn(|_| on_unread())),
    ];
    for (label, walked, left_now, running, root_seen_running, process_unread, wants) in facts {
        for (at, want) in wants.into_iter().enumerate() {
            let (vouching, held) = super::next(
                &prev_at(at),
                walked,
                left_now.clone(),
                running,
                root_seen_running,
                false,
                process_unread,
            );

            assert_eq!(
                standing_of(&state(vouching, held)),
                want,
                "{} x {label}",
                prev_names[at]
            );
        }
    }
    // A walk that killed all it found and could not read the root's exit flag: unvouched from any state,
    // with the kind it names unless a process was met unread, nothing held.
    for (at, name) in prev_names.iter().enumerate() {
        let (vouching, held) = super::next(&prev_at(at), true, vec![], false, false, true, false);
        let want = if name.contains("ProcessUnread") {
            UnvouchedKind::ProcessUnread
        } else {
            UnvouchedKind::ExitUnread
        };
        assert_eq!(
            standing_of(&state(vouching, held)),
            Standing::Unvouched(want),
            "{name} x the exit flag unread"
        );
    }
}

/// An identity that no process of this host is asked about: a stated member.
fn stated_id(pid: u32) -> crate::identity::ProcessId {
    crate::identity::ProcessId::from_parts_for_test(pid, crate::identity::Key::for_test(1))
}

/// The five outcomes of the table, fresh.
fn table_outcomes() -> [(&'static str, super::TreeKillOutcome); 5] {
    use super::{TreeKillOutcome, Unkilled};
    [
        ("Ran(Ok)", TreeKillOutcome::Ran(Ok(()))),
        (
            "Ran(Err member 8)",
            TreeKillOutcome::Ran(Err(Unkilled {
                members: vec![refused_member(stated_id(8))],
                root: None,
                process_unread: false,
            })),
        ),
        ("NoRoot", TreeKillOutcome::NoRoot(ROOT_PID, None)),
        ("Unwalked", unwalked()),
        ("Skipped", skipped_kill("walk the process table", None)),
    ]
}

/// A walk that could not be made.
fn unwalked() -> super::TreeKillOutcome {
    super::TreeKillOutcome::Unwalked(crate::error::Error::Unassessable {
        detail: "the snapshot failed".into(),
        source: None,
    })
}

/// A tree whose walk left `member`.
fn tree_left_with(member: super::MemberLeft) -> super::TreeKilled {
    use super::{TreeKillOutcome, TreeKilled, Unkilled};
    let killed = TreeKilled::default();
    killed
        .settle(
            Some(&walker()),
            TreeKillOutcome::Ran(Err(Unkilled {
                members: vec![member],
                root: None,
                process_unread: false,
            })),
        )
        .answer
        .expect_err("a member was left");
    killed
}

/// What a `settle` answers, and the state it leaves.
type Want = (Result<super::SettleOutcome, Vec<String>>, Standing);

/// What a table row runs once it has settled, given the row's name and the members its settlement
/// killed again, before anything lets a held member go.
type AfterRow = Box<dyn FnOnce(&str, &[crate::identity::ProcessId])>;

/// Each outcome of the table settled over a tree that `enter` makes fresh: the answer (the
/// errors' names, first to last) and the state left, against the row of `rows`. `enter` returns the
/// tree, the pid it holds (or 0), and what to run once the row has settled.
fn check_table(state: &str, rows: impl Fn(u32) -> [Want; 5], enter: impl Fn() -> (super::TreeKilled, u32, AfterRow)) {
    use crate::error::Error;
    let name = |error: &Error| match error {
        Error::MemberNotKilled { pid, .. } => format!("pid {pid}"),
        Error::Unassessable { .. } => "unassessable".to_owned(),
        other => panic!("unexpected error {other:?}"),
    };
    for (at, (outcome_name, outcome)) in table_outcomes().into_iter().enumerate() {
        let (killed, pid, after) = enter();
        let (want_answer, want_standing) = rows(pid).into_iter().nth(at).expect("a row per outcome");

        let super::Settled { answer, killed_again } = killed.settle(Some(&walker()), outcome);
        let got = answer.map_err(|left| left.left_members().into_iter().map(name).collect::<Vec<_>>());

        assert_eq!(got, want_answer, "{state} x {outcome_name}: answer");
        assert_eq!(standing(&killed), want_standing, "{state} x {outcome_name}: next state");
        after(&format!("{state} x {outcome_name}"), &killed_again);
    }
}

/// A row that expects its settlement to have killed `member` again: fails here, before the member is
/// released, when `killed_again` does not hold it. The kill then sent nothing: a member still running
/// means cosca classified a live member as gone (a product defect), one that exited 0 means it ended
/// before the kill.
fn assert_kill_accepted(row: &str, member: &crate::Child, killed_again: &[crate::identity::ProcessId]) {
    let id = member.id().expect(crate::test_child::IDENTITY_READ);
    if !killed_again.contains(&id) {
        let look = member.try_wait();
        panic!(
            "{row}: the settlement sent no kill to the member {id:?} (killed_again {killed_again:?}); a look at it \
             without waiting: {look:?}. Running: cosca classified a live member as gone. Exited 0: the member ended \
             before the kill."
        );
    }
}

/// Releases a member whose kill `assert_kill_accepted` saw accepted, and reaps it. An accepted kill
/// fixes the exit status, so an exit that is not a kill contradicts that.
fn reap_accepted_kill(row: &str, member: crate::Child, stdin: crate::PipeWriter) {
    drop(stdin);
    crate::test_child::assert_killed(
        &format!("{row}: the member, whose kill was accepted (killed_again holds it)"),
        member.wait().expect("reap the member"),
    );
}

fn gone() -> Vec<String> {
    vec!["unassessable".to_owned()]
}

/// A tree that holds the member `pid`, which no outcome shows killed: every answer starts with it, a
/// gone root adds nothing of its own, and the tree stays left.
#[cfg(unix)]
fn holding_rows(pid: u32) -> [Want; 5] {
    let held = format!("pid {pid}");
    let two = vec![held.clone(), "pid 8".to_owned()];
    let walk_not_made = vec![held.clone(), "unassessable".to_owned()];
    [
        (Err(vec![held.clone()]), Standing::Left(vec![pid])),
        (Err(two), Standing::Left(vec![pid, 8])),
        (Err(vec![held.clone()]), Standing::Left(vec![pid])),
        (Err(walk_not_made), Standing::Left(vec![pid])),
        (Err(vec![held]), Standing::Left(vec![pid])),
    ]
}

/// A tree whose kill's walk met a process it could not read, and killed the rest.
fn tree_with_a_process_unread() -> super::TreeKilled {
    use super::{TreeKillOutcome, TreeKilled, Unkilled};
    let killed = TreeKilled::default();
    killed
        .settle(
            Some(&walker()),
            TreeKillOutcome::Ran(Err(Unkilled {
                members: vec![member_left(7).into()],
                root: None,
                process_unread: true,
            })),
        )
        .answer
        .expect_err("the process is named");
    killed
}

/// `settle` over a tree no walk has settled, one that is killed, and one whose walk met a process it
/// could not read: what each outcome answers, and the state it leaves. A gone root adds no error of its
/// own once a walk covered the tree; a member seen running moves a killed tree to left; the state is one
/// value, so no row can be killed and holding at once. Over an unread process no outcome vouches: a
/// complete walk and a gone root are both `Unassessable`, a member left is named, and the unread process
/// is not, for its number may be another's by then.
///
/// Mutants: a gone root over a covered tree adds its own error; a tree stays killed while it holds a
/// member; a walk that ran answers `Ok` over an unread process, or vouches for the tree.
#[skuld::test]
fn settle_answers_each_outcome_over_a_tree_never_settled_killed_or_with_a_process_unread() {
    use super::{
        SettleOutcome::{Killed, Skipped, Unvouched},
        TreeKillOutcome, TreeKilled, UnvouchedKind,
    };
    let nothing = || -> AfterRow { Box::new(|_, _| {}) };

    check_table(
        "never settled",
        |_| {
            [
                (Ok(Killed), Standing::Killed),
                (Err(vec!["pid 8".to_owned()]), Standing::Left(vec![8])),
                (Err(gone()), Standing::Never),
                (Err(gone()), Standing::Never),
                (Ok(Skipped { over_killed: false }), Standing::Never),
            ]
        },
        || (TreeKilled::default(), 0, nothing()),
    );
    check_table(
        "killed",
        |_| {
            [
                (Ok(Killed), Standing::Killed),
                (Err(vec!["pid 8".to_owned()]), Standing::Left(vec![8])),
                (Ok(Killed), Standing::Killed),
                (Err(gone()), Standing::Killed),
                (Ok(Skipped { over_killed: true }), Standing::Killed),
            ]
        },
        || {
            let killed = TreeKilled::default();
            killed
                .settle(Some(&walker()), TreeKillOutcome::Ran(Ok(())))
                .answer
                .expect("a complete kill");
            (killed, 0, nothing())
        },
    );
    let unread = || Standing::Unvouched(UnvouchedKind::ProcessUnread);
    check_table(
        "a process unread",
        |_| {
            [
                (Err(gone()), unread()),
                (
                    Err(vec!["pid 8".to_owned()]),
                    Standing::HeldOnUnvouched(vec![8], UnvouchedKind::ProcessUnread),
                ),
                (Err(gone()), unread()),
                (Err(gone()), unread()),
                // A skipped kill answers its caller by itself, and is no success.
                (
                    Ok(Unvouched {
                        kind: UnvouchedKind::ProcessUnread,
                    }),
                    unread(),
                ),
            ]
        },
        || (tree_with_a_process_unread(), 0, nothing()),
    );
}

/// The answer of a kill over a tree that holds `id`, whose walk could not read `id`'s pid for the OS error
/// `CODES[1]`, with the members its settlement killed and the state it leaves. No kill of a held member in
/// these tests fails for that code.
fn kill_that_could_not_read_the_pid_of(
    id: crate::identity::ProcessId,
    walker: &crate::containment::mechanism::Mechanism,
) -> (crate::error::Error, Vec<crate::identity::ProcessId>, Standing) {
    use super::{TreeKillOutcome, TreeKilled, Unkilled};
    let killed = TreeKilled::default();
    killed.hold(whole_listing(vec![id]), None);
    let met = Unkilled {
        members: vec![left_by(id.pid(), CODES[1]).into()],
        root: None,
        process_unread: true,
    };
    let super::Settled { answer, killed_again } = killed.settle(Some(walker), TreeKillOutcome::Ran(Err(met)));
    let answer = answer.expect_err("a walk that met a process unread vouches for nothing");
    (answer, killed_again, standing(&killed))
}

/// A held member killed by its identity held its pid during the walk that could not read it, so it is what
/// the walk met (or that is gone): it is not named as not killed. The walk looked for nothing below it, so
/// the call is an error with the walk's cause, and the tree is not vouched for.
///
/// Mutants: the member and the walk's process are not matched; the member is skipped by its pid; the
/// settlement asks whether the walk met a process unread only after the match.
#[skuld::test]
fn a_held_member_killed_after_the_walk_could_not_read_it_is_not_named_as_left() {
    let (member, stdin, id) = crate::test_child::over_fake::live_member();

    let (answer, killed_again, left) = kill_that_could_not_read_the_pid_of(id, &walker());

    assert_kill_accepted("killed", &member, &killed_again);
    reap_accepted_kill("killed", member, stdin);
    assert!(
        matches!(answer, crate::error::Error::Unassessable { .. }),
        "no member is left: {answer:?}"
    );
    assert_eq!(
        crate::error::first_os_code(&answer),
        Some(CODES[1]),
        "the walk's cause: {answer:?}"
    );
    assert_eq!(left, Standing::Unvouched(super::UnvouchedKind::ProcessUnread));
}

/// A held member that neither the walk nor its own kill could read is one member of the answer, and is held
/// for the next kill. What the walk could not read is beside it, with the walk's own cause: what the process
/// started was not looked for.
///
/// Mutants: the member and the walk's process are not matched; the walk's entry is dropped once an earlier
/// member is left.
#[skuld::test]
fn a_held_member_that_neither_the_walk_nor_its_kill_could_read_is_named_once() {
    let (unreaching, id) = walker_and_unreachable_member(1);

    let (answer, killed_again, left) = kill_that_could_not_read_the_pid_of(id, &unreaching);

    let [(named, code)] = members_of(&answer)[..] else {
        panic!("one member is left: {answer:?}");
    };
    assert_eq!(named, id.pid(), "{answer:?}");
    assert_ne!(code, Some(CODES[1]), "the member's own cause: {answer:?}");
    let beside = unwalked_of(&answer).expect("the walk's entry");
    assert!(
        matches!(beside, crate::error::Error::Unassessable { detail, .. } if detail.contains(&format!("pid {}", id.pid()))),
        "{beside:?}"
    );
    assert_eq!(crate::error::first_os_code(beside), Some(CODES[1]), "{beside:?}");
    assert_eq!(killed_again, []);
    assert_eq!(
        left,
        Standing::HeldOnUnvouched(vec![id.pid()], super::UnvouchedKind::ProcessUnread)
    );
}

/// A held member that has exited and still holds its pid (a zombie; on Windows a handle to it is open) is what
/// the walk could not read, so nobody is named as left. That is for a kill that found the member there. Where
/// the kill's answer is that the member is gone, which leaves its pid to another process, the walk's process
/// is named.
///
/// Mutant: the member and the walk's process are not matched when the kill found the member exited.
#[skuld::test]
fn a_held_member_that_exited_and_still_holds_its_pid_is_not_named_as_left() {
    let (member, stdin, id) = crate::test_child::over_fake::live_member();
    drop(stdin);
    #[cfg(unix)]
    crate::test_child::wait_until_zombie(id.pid());
    #[cfg(windows)]
    member.wait().expect("the member exits, and its handle stays open");

    let (answer, killed_again, left) = kill_that_could_not_read_the_pid_of(id, &walker());

    if killed_again == [id] {
        assert!(
            matches!(answer, crate::error::Error::Unassessable { .. }),
            "no member is left: {answer:?}"
        );
        assert_eq!(crate::error::first_os_code(&answer), Some(CODES[1]), "{answer:?}");
    } else {
        assert_eq!(members_of(&answer), [(id.pid(), Some(CODES[1]))]);
    }
    assert_eq!(left, Standing::Unvouched(super::UnvouchedKind::ProcessUnread));
    member.wait().expect("reap the member");
}

/// A held member that is gone says nothing of the process that has its pid now: the one the walk could not
/// read is named. A live process holds the pid here, and the settlement leaves it alone.
///
/// Mutant: the member and the walk's process are matched although the member is gone.
#[skuld::test]
fn a_process_the_walk_could_not_read_under_the_pid_of_a_member_that_is_gone_is_named() {
    let (now, stdin, id) = crate::test_child::over_fake::live_member();
    let gone = stated_id(id.pid());

    let (answer, killed_again, left) = kill_that_could_not_read_the_pid_of(gone, &walker());

    assert_eq!(members_of(&answer), [(id.pid(), Some(CODES[1]))]);
    assert_eq!(killed_again, []);
    assert_eq!(left, Standing::Unvouched(super::UnvouchedKind::ProcessUnread));
    drop(stdin);
    let status = now.wait().expect("reap the process");
    assert!(status.success(), "it was sent nothing: {status:?}");
}

/// A complete walk over a tree whose earlier walk met a process it could not read says so, once the
/// root it left has ended too, and a gone root says besides that the tree could not be walked.
///
/// Mutants: a walk that left only the root answers `Ok` once the root ended; the answer is another
/// kind's text.
#[skuld::test]
fn a_kill_over_a_process_unread_says_that_a_walk_met_one() {
    use super::{TreeKillOutcome, Unkilled};
    use crate::error::Error;
    let root_left = || {
        TreeKillOutcome::Ran(Err(Unkilled {
            members: Vec::new(),
            root: Some(Box::new(member_left(1))),
            process_unread: false,
        }))
    };
    let rows = [
        ("complete walk", TreeKillOutcome::Ran(Ok(())), false),
        ("the root left, and ended by its own kill", root_left(), false),
        ("gone root", TreeKillOutcome::NoRoot(ROOT_PID, None), true),
    ];
    for (row, outcome, unwalked) in rows {
        let killed = tree_with_a_process_unread();

        let answer = killed
            .settle_with_root(Some(&walker()), super::KillReport::from(outcome).root_ended(true), None)
            .answer;

        let Err(Error::Unassessable { detail, .. }) = &answer else {
            panic!("{row}: {answer:?}");
        };
        assert!(
            detail.contains("met a process that it could not read"),
            "{row}: {detail}"
        );
        assert_eq!(
            detail.contains("could not be walked from its exited root"),
            unwalked,
            "{row}: {detail}"
        );
    }
}

/// A `SIGTERM` walk that met a process it could not read makes the tree unvouched for as `ProcessUnread`
/// from any state, though it found no member to hold. A listing incomplete only for the root's exit does
/// not, and a second, complete listing of the same call does not vouch for the tree again.
///
/// Mutants: a listing with no members returns early; any incomplete listing names the kind; the later
/// token vouches.
#[skuld::test]
fn a_listing_with_a_process_unread_unvouches_the_tree_for_good() {
    use super::{TreeKillOutcome, TreeKilled, UnvouchedKind};
    use crate::containment::treewalk::WalkToken;
    let fresh = || (TreeKilled::default(), Standing::Never);
    let settled = || {
        let killed = TreeKilled::default();
        killed
            .settle(Some(&walker()), TreeKillOutcome::Ran(Ok(())))
            .answer
            .expect("a complete kill");
        (killed, Standing::Killed)
    };
    type Enter<'a> = &'a dyn Fn() -> (TreeKilled, Standing);
    let states: [(&str, Enter<'_>); 2] = [("never", &fresh), ("killed", &settled)];
    for (state, enter) in states {
        let call = WalkToken::new();
        let (exiting, before) = enter();
        exiting.hold(listing_of_an_exiting_root(Vec::new()), Some(&call));
        assert_eq!(
            standing(&exiting),
            before,
            "{state}: the root's exit alone is no process unread"
        );

        let (killed, _) = enter();
        killed.hold(unread_listing(), Some(&call));
        let unread = || Standing::Unvouched(UnvouchedKind::ProcessUnread);
        assert_eq!(standing(&killed), unread(), "{state}");

        killed.hold(whole_listing(Vec::new()), Some(&call));
        killed
            .settle(Some(&walker()), TreeKillOutcome::NoRoot(ROOT_PID, Some(call)))
            .answer
            .expect_err("a later listing does not vouch for what an earlier walk could not read");
        assert_eq!(standing(&killed), unread(), "{state}: after the call's sweep");
    }
}

/// A process unread leaves one state, whether it is recorded before a kill of the tree settles or after.
///
/// Mutant: the settlement of a complete walk writes `Killed` over a process unread.
#[skuld::test]
fn a_listing_with_a_process_unread_leaves_one_state_before_or_after_a_kill_settles() {
    use super::{TreeKillOutcome, TreeKilled, UnvouchedKind};
    let [before, after] = [true, false].map(|held_first| {
        let killed = TreeKilled::default();
        if held_first {
            killed.hold(unread_listing(), None);
        }
        // Its answer is the call's own: only a listing held before it is told to it.
        let answer = killed.settle(Some(&walker()), TreeKillOutcome::Ran(Ok(()))).answer;
        assert_eq!(answer.is_err(), held_first, "{answer:?}");
        if !held_first {
            killed.record_process_unread();
        }
        standing(&killed)
    });
    assert_eq!(before, Standing::Unvouched(UnvouchedKind::ProcessUnread));
    assert_eq!(after, before);
}

/// A member whose kill by identity succeeds is gone after any outcome: each row asserts that
/// `killed_again` holds the member before it is released, then that its exit is a kill. But only an
/// outcome that walked shows the tree killed: the member ran on after its kill was refused and may
/// have forked, and killing it again does not reach its children. A gone root, a walk not made and a
/// skipped kill each walked nothing, so the answer is the outcome's own (a gone root says the tree
/// could not be walked) and the state is unvouched. Mutants: as the table above; a held member is
/// not killed by an outcome that did not run (`killed_again` lacks it); an outcome that walked
/// nothing settles the tree as killed or as never settled.
#[skuld::test]
fn settle_answers_each_outcome_over_a_tree_left_a_member_that_can_be_killed() {
    use super::{
        SettleOutcome::{Killed, Unvouched},
        UnvouchedKind,
    };
    check_table(
        "left, killable",
        |_| {
            [
                (Ok(Killed), Standing::Killed),
                (Err(vec!["pid 8".to_owned()]), Standing::Left(vec![8])),
                (Err(gone()), Standing::Unvouched(UnvouchedKind::HeldMembersGone)),
                (Err(gone()), Standing::Unvouched(UnvouchedKind::HeldMembersGone)),
                (
                    Ok(Unvouched {
                        kind: UnvouchedKind::HeldMembersGone,
                    }),
                    Standing::Unvouched(UnvouchedKind::HeldMembersGone),
                ),
            ]
        },
        || {
            let (blocker, stdin) = crate::test_child::held_uncontained_blocker(false);
            let id = blocker.id().expect(crate::test_child::IDENTITY_READ);
            let killed = tree_left_with(refused_member(id));
            let after: AfterRow = Box::new(move |row, killed_again| {
                assert_kill_accepted(row, &blocker, killed_again);
                reap_accepted_kill(row, blocker, stdin);
            });
            (killed, id.pid(), after)
        },
    );
}

/// A tree whose walk left a member that a gone root's settlement then killed again: unvouched. The
/// returned closure reaps the member, which is held by `stdin` until then.
fn unvouched_tree() -> (super::TreeKilled, Box<dyn FnOnce()>) {
    use super::TreeKillOutcome;
    let (blocker, stdin) = crate::test_child::held_uncontained_blocker(false);
    let id = blocker.id().expect(crate::test_child::IDENTITY_READ);
    let killed = tree_left_with(refused_member(id));
    let super::Settled { answer, killed_again } =
        killed.settle(Some(&walker()), TreeKillOutcome::NoRoot(ROOT_PID, None));
    answer.expect_err("a gone root walked nothing");
    assert_kill_accepted("the unvouched tree's gone-root settlement", &blocker, &killed_again);
    assert_eq!(
        standing(&killed),
        Standing::Unvouched(super::UnvouchedKind::HeldMembersGone)
    );
    let after: Box<dyn FnOnce()> = Box::new(move || {
        reap_accepted_kill("the unvouched tree's gone-root settlement", blocker, stdin);
    });
    (killed, after)
}

/// A tree whose last kill left its root running and no member to hold: unvouched as
/// `RootSeenRunning`.
fn tree_that_saw_the_root_running() -> super::TreeKilled {
    use super::{TreeKillOutcome, TreeKilled, Unkilled};
    let killed = TreeKilled::default();
    killed
        .settle(
            Some(&walker()),
            TreeKillOutcome::Ran(Err(Unkilled {
                members: Vec::new(),
                root: Some(Box::new(member_left(1))),
                process_unread: false,
            })),
        )
        .answer
        .expect_err("the root is left");
    assert_eq!(
        standing(&killed),
        Standing::Unvouched(super::UnvouchedKind::RootSeenRunning)
    );
    killed
}

/// A tree whose every member a walk left is gone, and no walk since has vouched for it, is
/// unvouched: only a walk that leaves nothing settles it as killed, a member seen running leaves it
/// holding that member, and any other outcome leaves it unvouched, a gone root answering with the
/// honest error each time. Mutants: an outcome that walked nothing settles it as killed or as never
/// settled; a walk that left nothing does not settle it as killed.
#[skuld::test]
fn settle_answers_each_outcome_over_an_unvouched_tree() {
    use super::{
        SettleOutcome::{Killed, Unvouched},
        UnvouchedKind,
    };
    check_table(
        "unvouched",
        |_| {
            [
                (Ok(Killed), Standing::Killed),
                (
                    Err(vec!["pid 8".to_owned()]),
                    Standing::HeldOnUnvouched(vec![8], UnvouchedKind::HeldMembersGone),
                ),
                (Err(gone()), Standing::Unvouched(UnvouchedKind::HeldMembersGone)),
                (Err(gone()), Standing::Unvouched(UnvouchedKind::HeldMembersGone)),
                (
                    Ok(Unvouched {
                        kind: UnvouchedKind::HeldMembersGone,
                    }),
                    Standing::Unvouched(UnvouchedKind::HeldMembersGone),
                ),
            ]
        },
        || {
            let (killed, reap) = unvouched_tree();
            let after: AfterRow = Box::new(move |_, _| reap());
            (killed, 0, after)
        },
    );
}

/// A member whose kill by identity is refused stays left after any outcome. A setuid-root helper
/// refuses the kill of its caller.
#[cfg(unix)]
#[skuld::test]
fn settle_answers_each_outcome_over_a_tree_left_a_member_that_refuses_the_kill(
    #[fixture(setuid)] _group: &crate::test_groups::Group,
) {
    check_table("left, refusing", holding_rows, || {
        let (child, stdin) = crate::test_privilege::spawn_setuid_blocker();
        let id = child.id().expect(crate::test_child::IDENTITY_READ);
        let killed = tree_left_with(refused_member(id));
        let after: AfterRow = Box::new(move |_, _| {
            // The helper exits at EOF: nothing killed it.
            drop(stdin);
            assert!(child.wait().expect("the helper exits on EOF").success());
        });
        (killed, id.pid(), after)
    });
}

/// A handle that is not a `TreeWalk` holds no members, so a kill that runs and leaves a member leaves
/// the tree unvouched (a kill happened, and the member seen running may have forked), whether the tree
/// was killed or never settled. Mutants: the tree stays killed; it stays or goes to never settled,
/// after which a gone root would say nothing was killed.
#[skuld::test]
fn a_kill_that_leaves_a_member_after_a_killed_tree_of_a_handle_that_is_not_a_walk_unvouches_it() {
    use super::{TreeKillOutcome, TreeKilled, Unkilled, UnvouchedKind};
    let killed = TreeKilled::default();
    killed
        .settle(Some(&non_walk()), TreeKillOutcome::Ran(Ok(())))
        .answer
        .expect("a complete kill");
    assert_eq!(standing(&killed), Standing::Killed);

    let left = killed
        .settle(
            Some(&non_walk()),
            TreeKillOutcome::Ran(Err(Unkilled {
                members: vec![unnamed_left().into()],
                root: None,
                process_unread: false,
            })),
        )
        .answer
        .expect_err("a member was left");

    assert!(matches!(left, crate::error::Error::Containment { .. }), "{left:?}");
    assert_eq!(standing(&killed), Standing::Unvouched(UnvouchedKind::Earlier));

    // The same for a skipped kill whose sweep of the holders left a member.
    killed
        .settle(Some(&non_walk()), TreeKillOutcome::Ran(Ok(())))
        .answer
        .expect("a complete kill");
    assert_eq!(standing(&killed), Standing::Killed);
    let skipped_with_a_member = || skipped_kill("walk", Some(Err(unnamed_left())));
    killed
        .settle(Some(&non_walk()), skipped_with_a_member())
        .answer
        .expect_err("a member was left");
    assert_eq!(standing(&killed), Standing::Unvouched(UnvouchedKind::Earlier));

    // Over a tree never settled, the sweep that left the member unvouches it too; a tree that is none
    // or delegated has no mechanism to ask.
    let never = TreeKilled::default();
    never
        .settle(None, skipped_with_a_member())
        .answer
        .expect_err("a member was left");
    assert_eq!(standing(&never), Standing::Unvouched(UnvouchedKind::Earlier));
}

/// Only a tree walk leaves the root alone, so a kill that leaves it over a handle that is not a walk
/// asserts in debug.
///
/// Mutant: the default `kill_left` hands a root left back without the assertion.
#[skuld::test]
#[cfg_attr(debug_assertions, should_panic(expected = "only a tree walk leaves the root alone"))]
fn a_root_left_over_a_handle_that_is_not_a_walk_asserts() {
    _ = crate::containment::mechanism::nothing_held(Err(super::Unkilled {
        members: Vec::new(),
        root: Some(Box::new(member_left(8))),
        process_unread: false,
    }));
}

// What a `TreeWalk` handle remembers of the members a kill left =====

/// A `MemberNotKilled` for `pid`, as a walk reports a member it left.
fn member_left(pid: u32) -> crate::error::Error {
    crate::error::Error::MemberNotKilled {
        pid,
        source: std::sync::Arc::new(crate::error::Error::Unassessable {
            detail: "its identity could not be read".into(),
            source: None,
        }),
    }
}

/// The member `id`, as a walk that read it and could not kill it leaves it.
fn refused_member(id: crate::identity::ProcessId) -> super::MemberLeft {
    super::MemberLeft {
        error: member_left(id.pid()),
        id: Some(id),
    }
}

/// The first member a settlement's answer holds ([`Error::left_members`](crate::error::Error::left_members)).
fn first_left(error: &crate::error::Error) -> &crate::error::Error {
    error.left_members()[0]
}

/// The pid a `MemberNotKilled` names.
fn pid_left(error: &crate::error::Error) -> u32 {
    match error {
        crate::error::Error::MemberNotKilled { pid, .. } => *pid,
        other => panic!("expected MemberNotKilled, got {other:?}"),
    }
}

/// A member no kill reaches stays left: a later kill whose walk finds nothing tries it by its identity,
/// answers with it and marks nothing. A later kill whose own walk read it and left it does not try it
/// again, nor name it twice.
///
/// Mutants: a later walk that finds less settles the tree as killed; the member is forgotten after
/// one report; the member is tried and reported again when the walk left it itself.
#[skuld::test]
fn a_member_no_kill_reaches_is_left_until_a_kill_shows_it_killed() {
    use super::{TreeKillOutcome, TreeKilled, Unkilled};
    // One kill: a third settlement that tried the member again would name it twice, or have no row for it.
    let (walker, id) = walker_and_unreachable_member(1);
    let killed = TreeKilled::default();
    let left = |ids: &[crate::identity::ProcessId]| {
        TreeKillOutcome::Ran(Err(Unkilled {
            members: ids.iter().copied().map(refused_member).collect(),
            root: None,
            process_unread: false,
        }))
    };

    let first = killed
        .settle(Some(&walker), left(&[id]))
        .answer
        .expect_err("a member was left");
    assert_eq!(pid_left(first_left(&first)), id.pid());

    let later = killed
        .settle(Some(&walker), TreeKillOutcome::Ran(Ok(())))
        .answer
        .expect_err("a walk that finds nothing does not show the member killed");
    assert_eq!(
        later.left_members().into_iter().map(pid_left).collect::<Vec<_>>(),
        [id.pid()]
    );
    assert!(!killed.is_set());

    let named_again = killed
        .settle_with_root(
            Some(&walker),
            super::KillReport::from(left(&[id, stated_id(8)])).handling(vec![id, stated_id(8)]),
            None,
        )
        .answer
        .expect_err("two members are left");
    assert_eq!(
        named_again.left_members().into_iter().map(pid_left).collect::<Vec<_>>(),
        [id.pid(), 8]
    );
}

/// Whatever the next kill found, a held member is answered first: a gone root, a walk that could not
/// be made and a skipped kill each leave it reported, and none marks the tree. Mutant: the held
/// members are retried only when the new kill ran.
#[skuld::test]
fn a_held_member_is_answered_first_whatever_the_next_kill_found() {
    use super::{TreeKillOutcome, TreeKilled, Unkilled};
    let skipped = || skipped_kill("walk the process table", None);
    let outcomes: [(&str, &dyn Fn() -> TreeKillOutcome); 3] = [
        ("NoRoot", &|| TreeKillOutcome::NoRoot(ROOT_PID, None)),
        ("Unwalked", &unwalked),
        ("Skipped", &skipped),
    ];
    for (label, outcome) in outcomes {
        let (walker, id) = walker_and_unreachable_member(1);
        let killed = TreeKilled::default();
        killed
            .settle(
                Some(&walker),
                TreeKillOutcome::Ran(Err(Unkilled {
                    members: vec![refused_member(id)],
                    root: None,
                    process_unread: false,
                })),
            )
            .answer
            .expect_err("a member was left");

        let again = killed
            .settle(Some(&walker), outcome())
            .answer
            .expect_err("the member is not shown killed");

        assert_eq!(pid_left(first_left(&again)), id.pid(), "{label}: {again}");
        assert!(!killed.is_set(), "{label}");
    }
}

/// A tree this handle already killed does not excuse a gone root from answering the member a later
/// kill left: the mark shortcut applies only when nothing is held. Mutant: `NoRoot` with the mark set
/// returns `Killed` before the held members are read.
#[skuld::test]
fn a_gone_root_over_a_marked_tree_still_answers_a_held_member() {
    use super::{SettleOutcome, TreeKillOutcome, TreeKilled, Unkilled};
    let (unreaching, id) = walker_and_unreachable_member(1);
    let killed = TreeKilled::default();
    killed
        .settle(Some(&unreaching), TreeKillOutcome::Ran(Ok(())))
        .answer
        .expect("a complete kill");
    assert!(killed.is_set());
    killed
        .settle(
            Some(&unreaching),
            TreeKillOutcome::Ran(Err(Unkilled {
                members: vec![refused_member(id)],
                root: None,
                process_unread: false,
            })),
        )
        .answer
        .expect_err("a later kill left a member");

    let again = killed
        .settle(Some(&unreaching), TreeKillOutcome::NoRoot(ROOT_PID, None))
        .answer
        .expect_err("the member is not shown killed");
    assert_eq!(pid_left(first_left(&again)), id.pid(), "{again}");

    let nothing_held = TreeKilled::default();
    nothing_held
        .settle(Some(&walker()), TreeKillOutcome::Ran(Ok(())))
        .answer
        .expect("a complete kill");
    assert!(matches!(
        nothing_held
            .settle(Some(&walker()), TreeKillOutcome::NoRoot(ROOT_PID, None))
            .answer,
        Ok(SettleOutcome::Killed)
    ));
}

/// A `Child`'s `kill_tree` whose walk was not made answers the walk's own `Unassessable`. What it does
/// follows the handle's own look at the root: a root it sees running, or cannot say has exited, is not
/// killed through its handle and keeps the member for the retry's walk from it (the call waits for
/// nothing); a root it sees exited has no walk that follows, so the call kills it through its handle and
/// the member by identity, and waits for the member. The fake mechanism kills
/// nothing and states that it killed the member again, so the row reads the wait the sweep made of it;
/// the kill itself is the settlement's (`a_settlement_of_a_walk_not_made_kills_the_held_members`). The
/// fake's looks answer on every platform, the exited one included: the rule reads `exited_by`, not a
/// peek.
///
/// Mutants: the sweep kills a root it sees running over an unwalked walk; it answers that walk with
/// another error; it kills the held member whatever the look says, or never kills it; a look that fails
/// is taken as an exit.
#[cfg(unix)]
#[skuld::test]
fn a_child_kill_tree_over_an_unwalked_walk_keeps_the_held_member_unless_its_root_looks_exited() {
    use crate::containment::fake::FakeContains;
    use crate::containment::Containment;
    use crate::error::Error;
    use crate::os_process::fake::Answer;
    use crate::test_child::over_fake::{child_with, live_member, root_looking};
    // What the sweep waits for: the held member only over an exited root.
    let looks = [
        ("running", Answer::Running, false),
        ("unknown", Answer::Err(std::io::ErrorKind::PermissionDenied), false),
        ("exited", Answer::Exited, true),
    ];
    for (root_looks, looks, killed_in_call) in looks {
        let (member, stdin, id) = live_member();
        let (fake, _) = FakeContains::new(Containment::TreeWalk, false);
        let root = root_looking([looks; 4]);
        let child = child_with(&root, fake.unwalked().killing_again([id]));
        child.tree.hold_walked(Sighting::Listing(whole_listing(vec![id])), None);

        let swept = child.kill_tree_after("kill_tree", None, None, crate::child::RootSeen::MayRun);

        let failure = swept.answer.as_ref().expect_err("the walk was not made");
        assert!(matches!(failure, Error::Unassessable { .. }), "{failure:?}");
        let waited_for: &[crate::containment::MemberName] = if killed_in_call { &[id.into()] } else { &[] };
        assert_eq!(
            swept.wait.members(),
            waited_for,
            "a root that looks {root_looks}: the held member is killed in the call only when no walk can reach it"
        );
        let root_kills: &[crate::signal::Sig] = if killed_in_call {
            &[crate::signal::Sig::Kill]
        } else {
            &[]
        };
        assert_eq!(
            root.signal_calls(),
            root_kills,
            "a root that looks {root_looks} is killed through its handle only when no walk follows"
        );
        // Released after the checks: the fake kills nothing, so only the end of the member's stdin ends it.
        drop((swept, stdin));
        member.wait().expect("reap the member");
    }
}

/// A member whose identity was read and whose kill was refused is killed by identity again by the
/// next kill that runs, and the tree is then settled and marked. Mutants: the retry does not kill it;
/// it kills it and still answers with the earlier error.
#[skuld::test]
fn a_member_whose_kill_was_refused_is_killed_again_by_identity_and_then_settled() {
    use super::{TreeKillOutcome, TreeKilled, Unkilled};
    let (blocker, stdin) = crate::test_child::held_uncontained_blocker(false);
    let killed = TreeKilled::default();
    let id = blocker.id().expect(crate::test_child::IDENTITY_READ);

    let first = killed
        .settle(
            Some(&walker()),
            TreeKillOutcome::Ran(Err(Unkilled {
                members: vec![refused_member(id)],
                root: None,
                process_unread: false,
            })),
        )
        .answer
        .expect_err("the member was left");
    assert_eq!(pid_left(first_left(&first)), id.pid());
    assert!(!killed.is_set());

    killed
        .settle(Some(&walker()), TreeKillOutcome::Ran(Ok(())))
        .answer
        .expect("the retry killed the member by its identity");

    assert!(killed.is_set());
    // Released after the kill: a retry that sent nothing lets the member exit on EOF, so the
    // assertion fails instead of the wait hanging.
    drop(stdin);
    crate::test_child::assert_killed("the member", blocker.wait().expect("reap the member"));
}

/// A gone root over members an earlier kill left, which are gone now, says so each time, in the same
/// words: the tree could not be walked, but "nothing was killed" and "killed again" are each false for
/// a member that exited on its own. `exits_on_its_own`: the member exits at EOF before the
/// settlement instead of being killed by it.
fn gone_root_answers_over_gone_members_each_time(exits_on_its_own: bool) {
    use super::{TreeKillOutcome, TreeKilled, Unkilled};
    let (blocker, stdin) = crate::test_child::held_uncontained_blocker(false);
    let killed = TreeKilled::default();
    let id = blocker.id().expect(crate::test_child::IDENTITY_READ);
    killed
        .settle(
            Some(&walker()),
            TreeKillOutcome::Ran(Err(Unkilled {
                members: vec![refused_member(id)],
                root: None,
                process_unread: false,
            })),
        )
        .answer
        .expect_err("the member was left");
    let mut held = Some(stdin);
    if exits_on_its_own {
        drop(held.take());
        blocker.wait().expect("the member exits on its own and is reaped");
    }

    let texts: Vec<String> = (0..2)
        .map(|_| {
            let left = killed
                .settle(Some(&walker()), TreeKillOutcome::NoRoot(ROOT_PID, None))
                .answer
                .expect_err("a gone root walked nothing");
            assert_eq!(left.left_members().len(), 1, "{left}");
            assert_eq!(
                standing(&killed),
                Standing::Unvouched(super::UnvouchedKind::HeldMembersGone)
            );
            first_left(&left).to_string()
        })
        .collect();

    if !exits_on_its_own {
        drop(held.take());
        crate::test_child::assert_killed("the member", blocker.wait().expect("reap the member"));
    }
    assert_eq!(texts[0], texts[1]);
    for text in &texts {
        assert!(text.contains("are gone"), "{text}");
        assert!(!text.contains("nothing was killed"), "{text}");
        assert!(!text.contains("killed again"), "{text}");
    }
}

/// A member a cooperative walk reached is held like one a refused kill left: a gone root's settlement
/// kills it by its identity, and one held twice is held once. Nothing held for an empty list.
///
/// Mutants: the held member is not killed; the second hold adds it again; an empty hold marks the tree
/// left.
#[skuld::test]
fn members_a_cooperative_walk_reached_are_killed_by_identity_when_the_root_is_gone() {
    use super::{TreeKillOutcome, TreeKilled};
    let (blocker, stdin) = crate::test_child::held_uncontained_blocker(false);
    let killed = TreeKilled::default();
    let id = blocker.id().expect(crate::test_child::IDENTITY_READ);

    killed.hold(whole_listing(Vec::new()), None);
    assert_eq!(standing(&killed), Standing::Never);
    killed.hold(whole_listing(vec![id]), None);
    killed.hold(whole_listing(vec![id]), None);
    assert_eq!(standing(&killed), Standing::Left(vec![id.pid()]));

    let settled = killed.settle(Some(&walker()), TreeKillOutcome::NoRoot(ROOT_PID, None));
    settled.answer.expect_err("a gone root walked nothing");
    assert_eq!(settled.killed_again, vec![id], "the held member was killed again");
    assert_eq!(
        standing(&killed),
        Standing::Unvouched(super::UnvouchedKind::HeldMembersGone)
    );
    // Released after the kill: a settlement that sent nothing lets the member exit on EOF, which
    // fails the assertion instead of leaving a wait unbounded.
    drop(stdin);
    crate::test_child::assert_killed("the held member", blocker.wait().expect("reap the member"));
}

/// The report of a kill that left nothing and whose walk tried `member`.
fn report_of_a_walk_that_handled(member: crate::identity::ProcessId) -> super::KillReport {
    crate::containment::TreeKill::of(super::TreeKillOutcome::Ran(Ok(())), &crate::identity::HostKernel)
        .handling(vec![member])
        .split()
        .0
}

/// A held member that the settled call's own kill handled is settled by that kill, whether a `SIGTERM` walk
/// or a refused kill left it: the settlement sends it nothing and hands the wait no second entry for it,
/// and the tree is killed.
///
/// Mutants: the settlement kills every held member; only a `Termed` member is dropped.
#[skuld::test]
fn a_held_member_the_calls_own_kill_handled_is_not_killed_again() {
    use super::{Keeping, TreeKilled};
    for refused_earlier in [false, true] {
        let (member, stdin) = crate::test_child::held_uncontained_blocker(false);
        let id = member.id().expect(crate::test_child::IDENTITY_READ);
        let killed = if refused_earlier {
            tree_left_with(refused_member(id))
        } else {
            let killed = TreeKilled::default();
            killed.hold(whole_listing(vec![id]), None);
            killed
        };

        let settled = killed.settle_for_kill_tree(
            Some(&walker()),
            report_of_a_walk_that_handled(id).root_ended(true),
            Keeping::Nothing,
            None,
        );

        settled.answer.expect("the call's kill handled every member");
        assert_eq!(settled.killed_again, vec![], "refused earlier: {refused_earlier}");
        assert_eq!(
            standing(&killed),
            Standing::Killed,
            "refused earlier: {refused_earlier}"
        );
        // The stated kill sent nothing, so a member the settlement sent nothing to exits on the EOF.
        drop(stdin);
        let status = member.wait().expect("reap the member");
        assert!(status.success(), "refused earlier: {refused_earlier}: {status:?}");
    }
}

/// A process that the call's kill handled is another than the held member when only their pids are the
/// same: the held member is killed by its identity.
///
/// Mutant: the settlement matches the handled processes by pid.
#[skuld::test]
fn a_held_member_is_not_taken_for_a_handled_process_with_its_pid() {
    use super::{Keeping, TreeKilled};
    let (member, stdin) = crate::test_child::held_uncontained_blocker(false);
    let id = member.id().expect(crate::test_child::IDENTITY_READ);
    let namesake = crate::identity::ProcessId::from_parts_for_test(id.pid(), crate::identity::Key::for_test(1));
    let killed = TreeKilled::default();
    killed.hold(whole_listing(vec![id]), None);

    let settled = killed.settle_for_kill_tree(
        Some(&walker()),
        report_of_a_walk_that_handled(namesake).root_ended(true),
        Keeping::Nothing,
        None,
    );

    settled.answer.expect("the held member is killed by identity");
    assert_eq!(settled.killed_again, vec![id]);
    // Released after the kill: a settlement that sent nothing lets the member exit on EOF, which fails the
    // assertion instead of leaving a wait unbounded.
    drop(stdin);
    crate::test_child::assert_killed("the held member", member.wait().expect("reap the member"));
}

/// A settlement of a walk that could not be made, with nothing kept for a walk from a running root,
/// kills the held members, a `SIGTERM` walk's and a refused kill's, by identity, and answers the walk's
/// own `Unassessable`, for a drop's settlement and a `kill_tree` call's alike.
///
/// Mutants: an unmade walk leaves held members running (`Termed` or `Resolved`); it answers none of
/// the walk's error.
#[skuld::test]
fn a_settlement_of_a_walk_not_made_kills_the_held_members() {
    use super::{Keeping, TreeKillOutcome, TreeKilled, Unkilled};
    use crate::error::Error;
    for by_kill_tree in [false, true] {
        let (termed, termed_stdin) = crate::test_child::held_uncontained_blocker(false);
        let termed_id = termed.id().expect(crate::test_child::IDENTITY_READ);
        let (refused, refused_stdin) = crate::test_child::held_uncontained_blocker(false);
        let refused_id = refused.id().expect(crate::test_child::IDENTITY_READ);
        let killed = TreeKilled::default();
        killed
            .settle(
                Some(&walker()),
                TreeKillOutcome::Ran(Err(Unkilled {
                    members: vec![refused_member(refused_id)],
                    root: None,
                    process_unread: false,
                })),
            )
            .answer
            .expect_err("a member was left");
        killed.hold(whole_listing(vec![termed_id]), None);
        let held = Standing::Left(vec![refused_id.pid(), termed_id.pid()]);
        assert_eq!(standing(&killed), held);

        let (error, killed_again) = if by_kill_tree {
            let settled = killed.settle_for_kill_tree(Some(&walker()), unwalked(), Keeping::Nothing, None);
            (settled.answer.expect_err("a walk not made"), settled.killed_again)
        } else {
            let settled = killed.settle(Some(&walker()), unwalked());
            (settled.answer.expect_err("a walk not made"), settled.killed_again)
        };

        assert!(matches!(error, Error::Unassessable { .. }), "{by_kill_tree}: {error:?}");
        assert_eq!(killed_again, vec![refused_id, termed_id], "{by_kill_tree}");
        // Released after the kills: a settlement that sent nothing lets a member exit on EOF, which
        // fails the assertion instead of leaving a wait unbounded.
        drop((termed_stdin, refused_stdin));
        crate::test_child::assert_killed("the termed member", termed.wait().expect("reap the member"));
        crate::test_child::assert_killed("the refused member", refused.wait().expect("reap the member"));
    }
}

/// A tree kill whose walk was not made, in a call no walk follows (a drop's), kills the root through
/// its handle and the members the tree held by identity, and says so for the caller's warn; in a call
/// a walk can follow it kills neither.
///
/// Mutants: the root is not killed when no walk follows; it is killed when one does; the held member
/// is killed when a walk follows; the orphaning goes unsaid.
#[skuld::test]
fn a_tree_kill_over_a_walk_not_made_kills_the_root_only_in_a_call_no_walk_follows() {
    use crate::containment::fake::FakeContains;
    use crate::containment::{Call, Containment, KillTree};
    use crate::signal::Sig;
    use crate::test_child::over_fake::{child_with, live_member, root_looking};
    for walk_follows in [false, true] {
        let (member, stdin, id) = live_member();
        let (fake, _) = FakeContains::new(Containment::TreeWalk, false);
        let root = root_looking([]);
        let child = child_with(&root, fake.unwalked().killing_again([id]));
        child.tree.hold_walked(Sighting::Listing(whole_listing(vec![id])), None);

        let held = child.proc.hold(child.pid());
        let killed = child.tree.kill(
            Some(&held),
            Call {
                walk: None,
                walk_follows: &|| walk_follows,
            },
            KillTree::SendOnly,
        );

        killed.answer.as_ref().expect_err("the walk was not made");
        let (root_sends, members): (&[Sig], &[crate::containment::MemberName]) = if walk_follows {
            (&[], &[])
        } else {
            (&[Sig::Kill], &[id.into()])
        };
        assert_eq!(root.signal_calls(), root_sends, "a walk follows: {walk_follows}");
        assert_eq!(killed.wait.members(), members, "a walk follows: {walk_follows}");
        let unwalked = (!walk_follows).then(|| crate::containment::UnwalkedKill {
            members: vec![id],
            root: true,
        });
        assert_eq!(killed.unwalked, unwalked, "a walk follows: {walk_follows}");
        // Released after the checks: the fake kills nothing, so only the end of the member's stdin ends it.
        drop((killed, held, stdin));
        member.wait().expect("reap the member");
    }
}

/// A settlement of a walk not made that a `Child` keeps for a walk from its running root kills
/// nothing, and still answers every member an earlier kill could not kill beside the walk's own
/// `Unassessable`: the one that still runs. A refused member that is gone is not named, and a member only
/// a `SIGTERM` walk reached was refused by nothing. The state is left as it was.
///
/// Mutants: the answer is the walk's error alone; a refused member that is gone is named; a `Termed`
/// one is named; a member is killed.
#[skuld::test]
fn a_kept_settlement_of_a_walk_not_made_names_the_members_an_earlier_kill_refused() {
    use super::{Keeping, TreeKillOutcome, TreeKilled, Unkilled};
    use crate::error::Error;
    let alive_member = || {
        let (member, stdin) = crate::test_child::held_uncontained_blocker(false);
        let id = member.id().expect(crate::test_child::IDENTITY_READ);
        (member, stdin, id)
    };
    let (refused, refused_stdin, refused_id) = alive_member();
    let (termed, termed_stdin, termed_id) = alive_member();
    let (gone, gone_stdin, gone_id) = alive_member();
    let killed = TreeKilled::default();
    killed
        .settle(
            Some(&walker()),
            TreeKillOutcome::Ran(Err(Unkilled {
                members: vec![refused_member(refused_id), refused_member(gone_id)],
                root: None,
                process_unread: false,
            })),
        )
        .answer
        .expect_err("the members were left");
    killed.hold(whole_listing(vec![termed_id]), None);
    drop(gone_stdin);
    gone.wait().expect("the member exits on its own and is reaped");
    let held = standing(&killed);

    let settled = killed.settle_for_kill_tree(Some(&walker()), unwalked(), Keeping::ForWalkFromRunningRoot, None);

    let error = settled.answer.expect_err("a walk not made");
    assert_eq!(
        members_of(&error).iter().map(|(pid, _)| *pid).collect::<Vec<_>>(),
        [refused_id.pid()],
        "{error}"
    );
    assert!(
        matches!(unwalked_of(&error), Some(Error::Unassessable { detail, .. }) if detail == "the snapshot failed"),
        "{error:?}"
    );
    assert_eq!(settled.killed_again, vec![], "nothing is killed");
    for id in [refused_id, termed_id] {
        assert_eq!(id.is_alive(), crate::identity::Liveness::Alive, "{id:?} is not killed");
    }
    assert_eq!(standing(&killed), held, "the state is kept for the retry");
    drop((refused_stdin, termed_stdin));
    refused.wait().expect("reap the member");
    termed.wait().expect("reap the member");
}

/// A kept settlement of a walk not made asks the kernel its walker holds whether a refused member still
/// runs: where that kernel shows the member gone, it is not named.
///
/// Mutant: the settlement asks the host's kernel, which shows the member running, and names it.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_kept_settlement_asks_the_walkers_kernel_whether_a_refused_member_still_runs() {
    use super::{Keeping, TreeKillOutcome, TreeKilled, Unkilled};
    use crate::identity::{ticks_id, FakeKernel, HostKernel};
    let (member, stdin) = crate::test_child::held_uncontained_blocker(false);
    let id = ticks_id(member.id().expect(crate::test_child::IDENTITY_READ).pid());
    let killed = TreeKilled::default();
    killed
        .settle(
            Some(&walker()),
            TreeKillOutcome::Ran(Err(Unkilled {
                members: vec![refused_member(id)],
                root: None,
                process_unread: false,
            })),
        )
        .answer
        .expect_err("the member was left");
    let gone = FakeKernel::over(&HostKernel)
        .same_view()
        .on_read(&format!("{}/stat", id.pid()), Err(libc::ENOENT))
        .on_signal_probe(
            rustix::process::Pid::from_raw(id.pid() as i32).expect("a live pid"),
            Err(rustix::io::Errno::SRCH),
        );
    let walker_over_gone = crate::containment::mechanism::Mechanism::Walk(crate::containment::treewalk::Walker::over(
        crate::identity::ProcessId::current(),
        gone,
    ));

    let settled = killed.settle_for_kill_tree(
        Some(&walker_over_gone),
        unwalked(),
        Keeping::ForWalkFromRunningRoot,
        None,
    );

    let error = settled.answer.expect_err("a walk not made");
    assert!(
        matches!(
            &error.left_members()[..],
            [crate::error::Error::Unassessable { detail, .. }] if detail == "the snapshot failed"
        ),
        "the member is gone as the walker's kernel shows it, so only the walk's own error is left: {error:?}"
    );
    assert_eq!(
        id.is_alive(),
        crate::identity::Liveness::Alive,
        "the host shows it running"
    );
    drop(stdin);
    member.wait().expect("reap the member");
}

/// A kept settlement of a walk not made names a refused member that the kernel its walker holds shows
/// running, though the host shows it gone.
///
/// Mutant: the settlement asks the host's kernel, which shows the member gone, and does not name it.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_kept_settlement_names_a_refused_member_its_walkers_kernel_shows_running() {
    use super::Keeping;
    use crate::error::Error;
    use crate::identity::{ticks_id, FakeKernel, HostKernel, Liveness};
    let (member, stdin) = crate::test_child::held_uncontained_blocker(false);
    let id = ticks_id(member.id().expect(crate::test_child::IDENTITY_READ).pid());
    let pid = id.pid();
    let stat = std::fs::read(format!("/proc/{pid}/stat")).expect("a live member's stat");
    let killed = tree_left_with(refused_member(id));
    drop(stdin);
    member.wait().expect("reap the member");
    assert_eq!(id.is_alive(), Liveness::Dead, "the host shows it gone");
    let running = FakeKernel::over(&HostKernel)
        .same_view()
        .on_read(&format!("{pid}/stat"), Ok(&stat));
    let walker_over_running = crate::containment::mechanism::Mechanism::Walk(
        crate::containment::treewalk::Walker::over(crate::identity::ProcessId::current(), running),
    );

    let settled = killed.settle_for_kill_tree(
        Some(&walker_over_running),
        unwalked(),
        Keeping::ForWalkFromRunningRoot,
        None,
    );

    let error = settled.answer.expect_err("a walk not made");
    assert!(
        matches!(
            &error.left_members()[..],
            [Error::MemberNotKilled { pid: named, .. }, Error::Unassessable { detail, .. }]
                if *named == pid && detail == "the snapshot failed"
        ),
        "the member runs as the walker's kernel shows it: {error:?}"
    );
}

/// A call whose own complete `SIGTERM` walk reached the held members stands on it when the root has
/// exited: every one gone or killed leaves the tree vouched for and the answer `Ok`; a walk that found
/// nothing is an empty listing. A tree that only another call has listed, a walk from a root whose exit had
/// begun (it still holds and kills what it reached), and a gone root with no call do not vouch.
///
/// Mutants: the token is ignored; another call's list vouches; an empty walk is none; an incomplete walk
/// vouches or does not hold its members.
#[skuld::test]
fn a_gone_root_is_vouched_only_over_a_complete_walk_of_the_calls_own() {
    use super::{TreeKillOutcome, TreeKilled};
    use crate::containment::treewalk::WalkToken;
    let gone_root = |call: Option<WalkToken>| TreeKillOutcome::NoRoot(ROOT_PID, call);

    // An empty complete walk over a tree never settled.
    let killed = TreeKilled::default();
    let call = WalkToken::new();
    killed.hold(whole_listing(Vec::new()), Some(&call));
    killed
        .settle(Some(&walker()), gone_root(Some(call.clone())))
        .answer
        .expect("an empty walk is a listing");
    assert_eq!(standing(&killed), Standing::Killed);
    // No call: the gone root's own answer.
    let killed = TreeKilled::default();
    killed
        .settle(Some(&walker()), gone_root(None))
        .answer
        .expect_err("no call, no walk");
    assert_eq!(standing(&killed), Standing::Never);

    // A held member the call's walk reached is killed by identity, and the tree is vouched for.
    let (named, named_stdin) = crate::test_child::held_uncontained_blocker(false);
    let named_id = named.id().expect(crate::test_child::IDENTITY_READ);
    let killed = TreeKilled::default();
    killed.hold(whole_listing(vec![named_id]), Some(&call));
    let settled = killed.settle(Some(&walker()), gone_root(Some(call.clone())));
    settled.answer.expect("every member the walk reached is killed");
    assert_eq!(settled.killed_again, vec![named_id]);
    assert_eq!(standing(&killed), Standing::Killed);

    // A tree that only another call has listed: its member is killed, and the tree is not vouched for.
    let (other, other_stdin) = crate::test_child::held_uncontained_blocker(false);
    let other_id = other.id().expect(crate::test_child::IDENTITY_READ);
    let killed = TreeKilled::default();
    killed.hold(whole_listing(vec![other_id]), Some(&WalkToken::new()));
    let settled = killed.settle(Some(&walker()), gone_root(Some(call.clone())));
    settled.answer.expect_err("only another call has listed the tree");
    assert_eq!(settled.killed_again, vec![other_id]);
    assert_eq!(
        standing(&killed),
        Standing::Unvouched(super::UnvouchedKind::HeldMembersGone)
    );

    // An incomplete walk holds and kills what it reached, and vouches for nothing.
    let (partial, partial_stdin) = crate::test_child::held_uncontained_blocker(false);
    let partial_id = partial.id().expect(crate::test_child::IDENTITY_READ);
    let killed = TreeKilled::default();
    killed.hold(listing_of_an_exiting_root(vec![partial_id]), Some(&call));
    assert_eq!(standing(&killed), Standing::Left(vec![partial_id.pid()]));
    let settled = killed.settle(Some(&walker()), gone_root(Some(call)));
    settled.answer.expect_err("an incomplete walk cannot vouch");
    assert_eq!(settled.killed_again, vec![partial_id]);

    // Released after the kills: a settlement that sent nothing lets a member exit on EOF, which fails
    // the assertion instead of leaving a wait unbounded.
    drop((named_stdin, other_stdin, partial_stdin));
    crate::test_child::assert_killed("the call's member", named.wait().expect("reap the member"));
    crate::test_child::assert_killed("the other call's member", other.wait().expect("reap the member"));
    crate::test_child::assert_killed("the incomplete walk's member", partial.wait().expect("reap the member"));
}

/// A call whose complete walk follows a kill that was refused a member (`Resolved`), or one whose walk met a
/// process it could not read, does not vouch for the tree. Each held member is killed by identity, and the answer
/// is `Unassessable`.
///
/// Mutants: a `Resolved` member does not keep the call's list out; a process an earlier kill could not read is
/// forgotten.
#[skuld::test]
fn a_call_whose_walk_follows_a_refused_kill_or_an_unread_process_does_not_vouch() {
    use super::{TreeKillOutcome, TreeKilled, Unkilled, UnvouchedKind};
    use crate::containment::treewalk::WalkToken;
    let call = WalkToken::new();
    let mut spawned = Vec::new();
    for other in ["resolved", "unread"] {
        let (own, own_stdin) = crate::test_child::held_uncontained_blocker(false);
        let own_id = own.id().expect(crate::test_child::IDENTITY_READ);
        let (second, second_stdin) = crate::test_child::held_uncontained_blocker(false);
        let second_id = second.id().expect(crate::test_child::IDENTITY_READ);
        let killed = TreeKilled::default();
        let left = |member, process_unread| {
            killed
                .settle(
                    Some(&walker()),
                    TreeKillOutcome::Ran(Err(Unkilled {
                        members: vec![member],
                        root: None,
                        process_unread,
                    })),
                )
                .answer
                .expect_err("a member was left")
        };
        match other {
            "resolved" => _ = left(refused_member(second_id), false),
            _ => _ = left(member_left(8).into(), true),
        }
        killed.hold(whole_listing(vec![own_id]), Some(&call));

        let settled = killed.settle(Some(&walker()), TreeKillOutcome::NoRoot(ROOT_PID, Some(call.clone())));

        let answer = settled.answer.expect_err(other);
        assert!(!killed.is_set(), "{other}: the tree is not vouched for");
        assert!(
            settled.killed_again.contains(&own_id),
            "{other}: the call's member is killed"
        );
        assert!(
            matches!(answer, crate::error::Error::Unassessable { .. }),
            "{other}: {answer}"
        );
        if other == "unread" {
            assert_eq!(
                standing(&killed),
                Standing::Unvouched(UnvouchedKind::ProcessUnread),
                "{other}"
            );
        } else {
            assert_eq!(
                standing(&killed),
                Standing::Unvouched(UnvouchedKind::HeldMembersGone),
                "{other}"
            );
            assert!(
                settled.killed_again.contains(&second_id),
                "{other}: the other member is killed"
            );
        }
        spawned.push((other, own, own_stdin, second, second_stdin));
    }
    // Released after the kills: a settlement that sent nothing lets a member exit on EOF, which fails
    // the assertion instead of leaving a wait unbounded.
    for (other, own, own_stdin, second, second_stdin) in spawned {
        drop((own_stdin, second_stdin));
        crate::test_child::assert_killed("the call's member", own.wait().expect("reap the member"));
        let status = second.wait().expect("reap the member");
        if other == "unread" {
            // Never held (the row's process unread is not it): it only exits on the EOF.
            assert!(status.success(), "{status:?}");
        } else {
            crate::test_child::assert_killed("the other member", status);
        }
    }
}

/// A `kill_tree` from another thread that settles as `report` while a graceful shutdown waits. The root's own
/// kill through its handle failed as `root_left`. Returns the kill's error, and panics if it answered `Ok`.
fn another_kill_settles(
    killed: &super::TreeKilled,
    mechanism: &crate::containment::mechanism::Mechanism,
    report: impl Into<super::KillReport>,
    root_left: Option<crate::error::Error>,
) -> crate::error::Error {
    killed
        .settle_for_kill_tree(Some(mechanism), report, super::Keeping::Nothing, root_left)
        .answer
        .expect_err("the other kill cannot vouch for the tree")
}

/// The report of a kill whose walk tried `member` and was refused.
fn report_of_a_walk_refused_by(member: crate::identity::ProcessId) -> super::KillReport {
    super::KillReport::from(super::TreeKillOutcome::Ran(Err(super::Unkilled {
        members: vec![refused_member(member)],
        root: None,
        process_unread: false,
    })))
    .handling(vec![member])
}

/// The sweep of `call`, a graceful shutdown whose root is gone.
fn swept_by(killed: &super::TreeKilled, call: &crate::containment::treewalk::WalkToken) -> super::Settled {
    killed.settle(
        Some(&walker()),
        super::TreeKillOutcome::NoRoot(ROOT_PID, Some(call.clone())),
    )
}

/// A `kill_tree` from another thread kills the members a graceful shutdown's own walk listed, and answers
/// that it cannot vouch for the tree. The shutdown, whose walk named every member, still can.
///
/// Mutants: a settlement forgets whose lists name the members; a sweep refuses any unvouched tree.
#[skuld::test]
fn a_calls_walk_vouches_for_the_tree_after_another_kill_killed_the_members_it_listed() {
    use super::{TreeKillOutcome, TreeKilled};
    let (first, first_stdin, first_id) = crate::test_child::over_fake::live_member();
    let (second, second_stdin, second_id) = crate::test_child::over_fake::live_member();
    let call = crate::containment::treewalk::WalkToken::new();
    let killed = TreeKilled::default();
    killed.hold(whole_listing(vec![first_id, second_id]), Some(&call));

    let other = killed.settle(Some(&walker()), TreeKillOutcome::NoRoot(ROOT_PID, None));

    let answer = other.answer.expect_err("the other kill made no walk");
    assert!(matches!(answer, crate::error::Error::Unassessable { .. }), "{answer:?}");
    assert_eq!(other.killed_again, vec![first_id, second_id]);
    assert_eq!(
        standing(&killed),
        Standing::Unvouched(super::UnvouchedKind::HeldMembersGone)
    );
    let swept = swept_by(&killed, &call);
    drop((first_stdin, second_stdin));
    crate::test_child::assert_killed("the first member", first.wait().expect("reap the member"));
    crate::test_child::assert_killed("the second member", second.wait().expect("reap the member"));
    swept.answer.expect("the call's own walk listed every member");
    assert_eq!(standing(&killed), Standing::Killed);
}

/// The same, with one member that refused the other kill. It has exited when the shutdown sweeps, or the
/// sweep kills it: its refusal takes nothing from the shutdown's list.
///
/// Mutant: a refused member makes the settlement forget whose lists name the members.
#[skuld::test]
fn a_calls_walk_vouches_for_the_tree_after_a_member_it_listed_refused_another_kill() {
    use super::TreeKilled;
    for exits in [true, false] {
        let (killable, killable_stdin, killable_id) = crate::test_child::over_fake::live_member();
        let (refusing, refusing_stdin, refusing_id) = crate::test_child::over_fake::live_member();
        let call = crate::containment::treewalk::WalkToken::new();
        let killed = TreeKilled::default();
        killed.hold(whole_listing(vec![killable_id, refusing_id]), Some(&call));

        killed.record_root_ended();
        let answer = another_kill_settles(&killed, &walker(), report_of_a_walk_refused_by(refusing_id), None);

        assert_eq!(pid_left(first_left(&answer)), refusing_id.pid(), "exits: {exits}");
        assert_eq!(standing(&killed), Standing::Left(vec![refusing_id.pid()]));
        let mut refusing = Some((refusing, refusing_stdin));
        if exits {
            let (refusing, stdin) = refusing.take().expect("still held");
            drop(stdin);
            refusing.wait().expect("reap the member");
            // On Windows an open handle keeps the pid.
            drop(refusing);
        }
        let swept = swept_by(&killed, &call);
        drop(killable_stdin);
        crate::test_child::assert_killed("the other member", killable.wait().expect("reap the member"));
        if let Some((refusing, stdin)) = refusing {
            drop(stdin);
            crate::test_child::assert_killed("the refusing member", refusing.wait().expect("reap the member"));
        }
        swept
            .answer
            .unwrap_or_else(|left| panic!("exits: {exits}: the call's own walk listed every member: {left:?}"));
        assert_eq!(standing(&killed), Standing::Killed, "exits: {exits}");
    }
}

/// Two graceful shutdowns whose walks each listed the tree whole while the root ran both answer `Ok`,
/// the first to have walked included.
///
/// Mutant: the later walk's call takes the place of the earlier one.
#[skuld::test]
fn two_calls_whose_walks_listed_the_same_members_both_vouch_for_the_tree() {
    use super::TreeKilled;
    use crate::containment::treewalk::WalkToken;
    let (member, stdin, id) = crate::test_child::over_fake::live_member();
    let (first, second) = (WalkToken::new(), WalkToken::new());
    let killed = TreeKilled::default();
    killed.hold(whole_listing(vec![id]), Some(&first));
    killed.hold(whole_listing(vec![id]), Some(&second));

    let answers = [&first, &second].map(|call| swept_by(&killed, call).answer);

    drop(stdin);
    crate::test_child::assert_killed("the member", member.wait().expect("reap the member"));
    for answer in answers {
        answer.expect("the call's own walk listed every member");
    }
    assert_eq!(standing(&killed), Standing::Killed);
}

/// A graceful shutdown that ends without vouching for the tree is remembered no longer than it runs, and
/// takes no other call with it.
///
/// Mutants: the end of a call leaves it in the list; it empties the list.
#[skuld::test]
fn a_graceful_shutdown_leaves_the_calls_that_listed_the_tree_when_it_ends() {
    use super::{ShutdownCall, TreeKilled};
    use crate::containment::treewalk::WalkToken;
    let killed = TreeKilled::default();
    let [runs, ends] = [(); 2].map(|()| ShutdownCall(&killed, WalkToken::new()));
    for call in [&runs, &ends] {
        killed.hold(whole_listing(Vec::new()), Some(&call.1));
    }
    let calls = || {
        let locked = killed.lock();
        locked
            .state
            .listed
            .iter()
            .map(|list| list.call.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(calls(), [runs.1.clone(), ends.1.clone()]);

    drop(ends);

    assert_eq!(calls(), std::slice::from_ref(&runs.1));
}

/// What a call's own walk listed stops naming the whole tree once the tree is known to have a process
/// outside the list: the call's sweep is an error, though another kill settled every member by then.
///
/// Mutant, for each row: the call's list still counts.
#[skuld::test]
fn a_calls_walk_does_not_vouch_for_a_tree_with_a_process_it_did_not_list() {
    use super::{TreeKillOutcome, TreeKilled, Unkilled};
    use crate::containment::treewalk::WalkToken;
    use crate::identity::ProcessId;
    // What happens between the walk of the call, which listed the first member, and its sweep. The second
    // member is not in that list. Where a kill's walk killed the root, or something else ended one that it left,
    // the row records the root's end, as the tree does.
    type Between = fn(&TreeKilled, ProcessId, ProcessId, &WalkToken);
    #[rustfmt::skip]
    let rows: [(&str, Between); 12] = [
        ("another call's walk found a member", |killed, listed, new, _| {
            killed.hold(whole_listing(vec![listed, new]), Some(&WalkToken::new()));
            another_kill_settles(killed, &walker(), TreeKillOutcome::NoRoot(ROOT_PID, None), None);
        }),
        ("a separate terminate_tree found a member", |killed, listed, new, _| {
            killed.hold(whole_listing(vec![listed, new]), None);
            another_kill_settles(killed, &walker(), TreeKillOutcome::NoRoot(ROOT_PID, None), None);
        }),
        ("the call's own later walk, from an exiting root, found a member", |killed, listed, new, call| {
            killed.hold(listing_of_an_exiting_root(vec![listed, new]), Some(call));
            another_kill_settles(killed, &walker(), TreeKillOutcome::NoRoot(ROOT_PID, None), None);
        }),
        ("a kill's walk left the root running", |killed, _, _, _| {
            let left = Unkilled {
                members: Vec::new(),
                root: Some(Box::new(member_left(ROOT_PID))),
                process_unread: false,
            };
            killed.record_root_ended();
            another_kill_settles(killed, &walker(), TreeKillOutcome::Ran(Err(left)), None);
        }),
        ("a kill's walk left the root and a listed member", |killed, listed, _, _| {
            let left = Unkilled {
                members: vec![refused_member(listed)],
                root: Some(Box::new(member_left(ROOT_PID))),
                process_unread: false,
            };
            let report = super::KillReport::from(TreeKillOutcome::Ran(Err(left))).handling(vec![listed]);
            killed.record_root_ended();
            another_kill_settles(killed, &walker(), report, None);
        }),
        ("the root refused its own kill", |killed, _, _, _| {
            let root = Some(member_left(ROOT_PID));
            another_kill_settles(killed, &walker(), TreeKillOutcome::NoRoot(ROOT_PID, None), root);
        }),
        ("a kill's walk was refused a new member", |killed, _, new, _| {
            killed.record_root_ended();
            another_kill_settles(killed, &walker(), report_of_a_walk_refused_by(new), None);
        }),
        ("a kill's walk from an exiting root killed a new member", |killed, _, new, _| {
            let report = super::KillReport::from(TreeKillOutcome::RootExiting(ROOT_PID, None)).handling(vec![new]);
            another_kill_settles(killed, &walker(), report, None);
        }),
        ("a kill's walk killed a new member and could not read the root's exit flag", |killed, _, new, _| {
            let report = super::KillReport::from(TreeKillOutcome::ExitUnread(unnamed_left())).handling(vec![new]);
            killed.record_root_ended();
            another_kill_settles(killed, &walker(), report, None);
        }),
        ("a kill's walk killed a new member and was refused a listed one", |killed, listed, new, _| {
            let left = Unkilled { members: vec![refused_member(listed)], root: None, process_unread: false };
            let report = super::KillReport::from(TreeKillOutcome::Ran(Err(left))).handling(vec![listed, new]);
            killed.record_root_ended();
            another_kill_settles(killed, &walker(), report, None);
        }),
        ("a kill's walk could not read a process", |killed, _, _, _| {
            let left = Unkilled { members: vec![member_left(8).into()], root: None, process_unread: true };
            killed.record_root_ended();
            another_kill_settles(killed, &walker(), TreeKillOutcome::Ran(Err(left)), None);
        }),
        ("a SIGTERM walk could not read a process", |killed, _, _, _| {
            killed.hold(unread_listing(), None);
            another_kill_settles(killed, &walker(), TreeKillOutcome::NoRoot(ROOT_PID, None), None);
        }),
    ];
    let mut vouched = Vec::new();
    for (row, between) in rows {
        let (listed, listed_stdin, listed_id) = crate::test_child::over_fake::live_member();
        let (new, new_stdin, new_id) = crate::test_child::over_fake::live_member();
        let call = WalkToken::new();
        let killed = TreeKilled::default();
        killed.hold(whole_listing(vec![listed_id]), Some(&call));

        between(&killed, listed_id, new_id, &call);
        let swept = swept_by(&killed, &call);

        drop((listed_stdin, new_stdin));
        crate::test_child::assert_killed(row, listed.wait().expect("reap the member"));
        new.wait().expect("reap the member");
        match swept.answer {
            Err(crate::error::Error::Unassessable { .. }) if !killed.is_set() => {}
            other => vouched.push((row, other)),
        }
    }
    assert!(vouched.is_empty(), "each is `Unassessable`: {vouched:?}");
}

/// A kill whose walk met only members that the call's walk had listed takes nothing from the call's list,
/// whatever the kill came to.
///
/// Mutant: any member that a kill's walk tried makes the settlement forget whose lists name the members.
#[skuld::test]
fn a_calls_walk_vouches_for_the_tree_after_another_kills_walk_met_only_members_it_listed() {
    use super::{TreeKillOutcome, TreeKilled};
    for (outcome, root_recorded) in [
        (TreeKillOutcome::RootExiting(ROOT_PID, None), false),
        (TreeKillOutcome::ExitUnread(unnamed_left()), true),
    ] {
        let row = format!("{outcome:?}");
        let (member, stdin, id) = crate::test_child::over_fake::live_member();
        let call = crate::containment::treewalk::WalkToken::new();
        let killed = TreeKilled::default();
        killed.hold(whole_listing(vec![id]), Some(&call));

        if root_recorded {
            killed.record_root_ended();
        }
        let report = super::KillReport::from(outcome).handling(vec![id]);
        another_kill_settles(&killed, &walker(), report, None);
        let swept = swept_by(&killed, &call);

        drop(stdin);
        member.wait().expect("reap the member");
        swept
            .answer
            .unwrap_or_else(|left| panic!("{row}: the call's own walk listed every member: {left:?}"));
        assert_eq!(standing(&killed), Standing::Killed, "{row}");
    }
}

/// The sweep of `call` whose walk began at a root whose exit had begun, and killed `handled`.
fn swept_from_an_exiting_root(
    killed: &super::TreeKilled,
    call: &crate::containment::treewalk::WalkToken,
    handled: Vec<crate::identity::ProcessId>,
) -> Result<(), crate::error::Error> {
    let outcome = super::TreeKillOutcome::RootExiting(ROOT_PID, Some(call.clone()));
    let report = super::KillReport::from(outcome).handling(handled);
    killed
        .settle_for_kill_tree(Some(&walker()), report, super::Keeping::Nothing, None)
        .answer
}

/// A graceful shutdown's own sweep, walking from a root whose exit has begun, vouches for the tree only when
/// the shutdown's `SIGTERM` walk listed every process the sweep met. One that it did not list shows that the
/// tree forked since, and the exit may have moved another such process out of the sweep's reach.
///
/// Mutants: what the sweep handled is ignored; anything it handled refuses it.
#[skuld::test]
fn a_calls_own_sweep_of_an_exiting_root_vouches_only_for_processes_its_walk_listed() {
    use super::TreeKilled;
    // (row, the first member is listed, the sweep handles it, the sweep handles the second, `Ok`)
    let rows = [
        ("a listed member and a new one", true, true, true, false),
        // On Windows no walk finds a root exiting, and this row reaches the arm that says so.
        #[cfg(unix)]
        ("a new member over an empty list", false, false, true, false),
        ("a listed member", true, true, false, true),
    ];
    let mut wrong = Vec::new();
    for (row, lists, handles_listed, handles_new, vouches) in rows {
        let (listed, listed_stdin, listed_id) = crate::test_child::over_fake::live_member();
        let (new, new_stdin, new_id) = crate::test_child::over_fake::live_member();
        let call = crate::containment::treewalk::WalkToken::new();
        let killed = TreeKilled::default();
        killed.hold(
            whole_listing(lists.then_some(listed_id).into_iter().collect()),
            Some(&call),
        );
        let handled = [(handles_listed, listed_id), (handles_new, new_id)]
            .into_iter()
            .filter_map(|(handles, id)| handles.then_some(id));

        let answer = swept_from_an_exiting_root(&killed, &call, handled.collect());

        drop((listed_stdin, new_stdin));
        listed.wait().expect("reap the member");
        new.wait().expect("reap the member");
        let as_stated = match &answer {
            Ok(()) => vouches && killed.is_set(),
            Err(crate::error::Error::Unassessable { .. }) => !vouches && !killed.is_set(),
            Err(_) => false,
        };
        if !as_stated {
            wrong.push((row, answer, standing(&killed)));
        }
    }
    assert!(wrong.is_empty(), "{wrong:?}");
}

/// A sweep that walks from a running root and leaves nothing vouches for the tree by itself: it needs no list,
/// so a process that the shutdown's `SIGTERM` walk did not list takes nothing from it.
///
/// Mutant: an unlisted process refuses every sweep.
#[skuld::test]
fn a_calls_own_sweep_that_left_nothing_vouches_over_a_process_its_walk_did_not_list() {
    use super::{TreeKillOutcome, TreeKilled};
    let (listed, listed_stdin, listed_id) = crate::test_child::over_fake::live_member();
    let (new, new_stdin, new_id) = crate::test_child::over_fake::live_member();
    let call = crate::containment::treewalk::WalkToken::new();
    let killed = TreeKilled::default();
    killed.hold(whole_listing(vec![listed_id]), Some(&call));

    let report = super::KillReport::from(TreeKillOutcome::Ran(Ok(())))
        .handling(vec![listed_id, new_id])
        .in_call(Some(&call));
    let answer = killed
        .settle_for_kill_tree(Some(&walker()), report, super::Keeping::Nothing, None)
        .answer;

    drop((listed_stdin, new_stdin));
    listed.wait().expect("reap the member");
    new.wait().expect("reap the member");
    answer.expect("the sweep's own walk left nothing");
    assert_eq!(standing(&killed), Standing::Killed);
}

/// A listed member that another kill ended is held no more, but the list still names it: a walk that meets it
/// again before it is gone finds nothing new.
///
/// Mutant, for each row: a process is named only while it is held.
#[skuld::test]
fn a_calls_walk_vouches_for_the_tree_after_a_listed_member_that_a_kill_ended_is_met_again() {
    use super::{KillReport, TreeKillOutcome, TreeKilled};
    use crate::containment::treewalk::WalkToken;
    // What meets the member again, and the answer of the call's sweep.
    type Again = fn(&TreeKilled, crate::identity::ProcessId, &WalkToken) -> Result<(), crate::error::Error>;
    #[rustfmt::skip]
    let rows: [(&str, Again); 4] = [
        ("a kill's walk from an exiting root", |killed, listed, call| {
            let report = KillReport::from(TreeKillOutcome::RootExiting(ROOT_PID, None)).handling(vec![listed]);
            another_kill_settles(killed, &walker(), report, None);
            swept_by(killed, call).answer.map(drop)
        }),
        ("a kill's walk that could not read the root's exit flag", |killed, listed, call| {
            let report = KillReport::from(TreeKillOutcome::ExitUnread(unnamed_left())).handling(vec![listed]);
            killed.record_root_ended();
            another_kill_settles(killed, &walker(), report, None);
            swept_by(killed, call).answer.map(drop)
        }),
        ("the call's own sweep of an exiting root", |killed, listed, call| {
            swept_from_an_exiting_root(killed, call, vec![listed])
        }),
        ("another call's SIGTERM walk", |killed, listed, call| {
            killed.hold(whole_listing(vec![listed]), Some(&WalkToken::new()));
            swept_by(killed, call).answer.map(drop)
        }),
    ];
    let mut wrong = Vec::new();
    for (row, again) in rows {
        let (listed, stdin, listed_id) = crate::test_child::over_fake::live_member();
        let call = WalkToken::new();
        let killed = TreeKilled::default();
        killed.hold(whole_listing(vec![listed_id]), Some(&call));
        another_kill_settles(&killed, &walker(), TreeKillOutcome::NoRoot(ROOT_PID, None), None);

        let answer = again(&killed, listed_id, &call);

        drop(stdin);
        crate::test_child::assert_killed(row, listed.wait().expect("reap the member"));
        if answer.is_err() || !killed.is_set() {
            wrong.push((row, answer, standing(&killed)));
        }
    }
    assert!(wrong.is_empty(), "the call's own walk listed every member: {wrong:?}");
}

/// A kill that made no walk ends the held members by identity but may leave the root running, which may start
/// others: the call's list stands only if the root is known to have ended, from this kill's report or an earlier
/// kill's record, or if the kill ended nothing.
///
/// Mutants: the root's end is not asked; every such kill takes the call out; the record is ignored; the
/// settlement asks only the record.
#[skuld::test]
fn a_kill_that_made_no_walk_takes_a_call_out_only_when_it_ended_a_member_under_a_root_that_may_run() {
    use super::{KillReport, TreeKillOutcome, TreeKilled};
    type Outcome = fn() -> TreeKillOutcome;
    let kills: [(&str, Outcome); 2] = [
        ("a skip", || TreeKillOutcome::SkippedHolders(None)),
        ("a walk not made", unwalked),
    ];
    // (a member is held, the root is recorded as ended, the kill's report says it ended, the call's sweep vouches)
    let rows = [
        (true, false, false, false),
        (true, true, false, true),
        (true, false, true, true),
        (false, false, false, true),
    ];
    let mut wrong = Vec::new();
    for (kill, outcome) in kills {
        for (holds, recorded, reported, vouches) in rows {
            let row =
                format!("{kill}, a member held: {holds}, the root recorded as ended: {recorded}, reported: {reported}");
            let (member, stdin, id) = crate::test_child::over_fake::live_member();
            let call = crate::containment::treewalk::WalkToken::new();
            let killed = TreeKilled::default();
            killed.hold(whole_listing(holds.then_some(id).into_iter().collect()), Some(&call));
            if recorded {
                killed.record_root_ended();
            }

            let report = KillReport::from(outcome()).root_ended(reported);
            let ended = killed.settle(Some(&walker()), report).killed_again;
            let answer = swept_by(&killed, &call).answer;

            drop(stdin);
            member.wait().expect("reap the member");
            assert_eq!(ended.contains(&id), holds, "{row}: the kill ends what is held");
            let as_stated = match &answer {
                Ok(_) => vouches && killed.is_set(),
                Err(crate::error::Error::Unassessable { .. }) => !vouches && !killed.is_set(),
                Err(_) => false,
            };
            if !as_stated {
                wrong.push((row, answer, standing(&killed)));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:?}");
}

/// A root that ends only while a kill that made no walk ends the held members may have started others in between:
/// the kill's settlement does not count it as ended, and the call's list does not stand.
///
/// Mutant: the root's record is read after the members are killed.
#[skuld::test]
fn a_root_that_ends_while_a_kill_ends_the_held_members_takes_a_call_out() {
    use super::{TreeKillOutcome, TreeKilled};
    let listed = stated_id(8);
    let call = crate::containment::treewalk::WalkToken::new();
    let killed = TreeKilled::default();
    killed.hold(whole_listing(vec![listed]), Some(&call));
    let (fake, _) = crate::containment::fake::FakeContains::new(crate::containment::Containment::TreeWalk, false);
    let mechanism = crate::containment::Mechanism::Fake(
        fake.killing_again([listed])
            .ending_the_root_at_kill_left(killed.root_ended_record()),
    );

    let settled = killed.settle(Some(&mechanism), TreeKillOutcome::SkippedHolders(None));

    assert_eq!(settled.killed_again, [listed]);
    assert!(killed.root_ended(), "the root ended during the settlement");
    let swept = swept_by(&killed, &call).answer;
    assert!(
        matches!(swept, Err(crate::error::Error::Unassessable { .. })),
        "{swept:?}"
    );
    assert!(!killed.is_set());
}

/// The root refused its own kill beside a member that refused too. Once both are gone, the call's list,
/// made before, does not vouch for what the root forked since.
///
/// Mutant: the root's failed kill counts only where no member is left.
#[skuld::test]
fn a_calls_walk_does_not_vouch_for_a_tree_whose_root_and_member_both_refused_a_kill() {
    use super::{TreeKillOutcome, TreeKilled};
    let (unreaching, id) = walker_and_unreachable_member(1);
    let call = crate::containment::treewalk::WalkToken::new();
    let killed = TreeKilled::default();
    killed.hold(whole_listing(vec![id]), Some(&call));

    another_kill_settles(
        &killed,
        &unreaching,
        TreeKillOutcome::NoRoot(ROOT_PID, None),
        Some(member_left(ROOT_PID)),
    );

    assert_eq!(standing(&killed), Standing::Left(vec![id.pid()]));
    swept_by(&killed, &call)
        .answer
        .expect_err("the root ran on after the call's walk");
    assert!(!killed.is_set());
}

/// A stop action that sends twice walks twice. A member that ended between the two is not in the second
/// list, and one forked between them is not in the first; the call's own walks named both.
///
/// Mutant: the second walk drops the call that made it.
#[skuld::test]
fn a_call_that_walks_twice_vouches_for_the_members_of_both_walks() {
    use super::TreeKilled;
    let (stays, stays_stdin, stays_id) = crate::test_child::over_fake::live_member();
    let (ends, ends_stdin, ends_id) = crate::test_child::over_fake::live_member();
    let (new, new_stdin, new_id) = crate::test_child::over_fake::live_member();
    let call = crate::containment::treewalk::WalkToken::new();
    let killed = TreeKilled::default();

    killed.hold(whole_listing(vec![stays_id, ends_id]), Some(&call));
    drop(ends_stdin);
    ends.wait().expect("reap the member");
    // On Windows an open handle keeps the pid.
    drop(ends);
    killed.hold(whole_listing(vec![stays_id, new_id]), Some(&call));
    let swept = swept_by(&killed, &call);

    drop((stays_stdin, new_stdin));
    crate::test_child::assert_killed("the member that stays", stays.wait().expect("reap the member"));
    crate::test_child::assert_killed("the new member", new.wait().expect("reap the member"));
    swept.answer.expect("the call's own walks listed every member");
    assert_eq!(standing(&killed), Standing::Killed);
}

/// A call whose complete walk names a member that an earlier walk of no call reached may stand on its list;
/// a later walk of no call that finds the same members takes nothing from it. A member held as `Resolved` (a
/// refused kill's leftover) when the call walks stays so, and the call's list does not vouch.
///
/// Mutants: a call's walk counts only over a tree that holds nothing; a walk of no call takes every call
/// out; a `Resolved` member that is listed again counts as a walk's member.
#[skuld::test]
fn a_calls_walk_vouches_for_members_held_before_it_unless_one_refused_a_kill() {
    use super::{TreeKillOutcome, TreeKilled, Unkilled};
    use crate::containment::treewalk::WalkToken;
    let call = WalkToken::new();
    let mut spawned = Vec::new();
    for (label, vouched) in [
        ("tokenless, then the call's", true),
        ("the call's, then tokenless", true),
        ("resolved, then the call's", false),
    ] {
        let (member, stdin) = crate::test_child::held_uncontained_blocker(false);
        let id = member.id().expect(crate::test_child::IDENTITY_READ);
        let killed = TreeKilled::default();
        match label {
            "tokenless, then the call's" => {
                killed.hold(whole_listing(vec![id]), None);
                killed.hold(whole_listing(vec![id]), Some(&call));
            }
            "the call's, then tokenless" => {
                killed.hold(whole_listing(vec![id]), Some(&call));
                killed.hold(whole_listing(vec![id]), None);
            }
            _ => {
                killed
                    .settle(
                        Some(&walker()),
                        TreeKillOutcome::Ran(Err(Unkilled {
                            members: vec![refused_member(id)],
                            root: None,
                            process_unread: false,
                        })),
                    )
                    .answer
                    .expect_err("a member was left");
                killed.hold(whole_listing(vec![id]), Some(&call));
            }
        }
        assert_eq!(standing(&killed), Standing::Left(vec![id.pid()]), "{label}: held once");

        let settled = killed.settle(Some(&walker()), TreeKillOutcome::NoRoot(ROOT_PID, Some(call.clone())));

        assert_eq!(settled.answer.is_ok(), vouched, "{label}");
        assert_eq!(killed.is_set(), vouched, "{label}");
        assert_eq!(settled.killed_again, vec![id], "{label}: killed by identity");
        spawned.push((member, stdin));
    }
    for (member, stdin) in spawned {
        drop(stdin);
        crate::test_child::assert_killed("the held member", member.wait().expect("reap the member"));
    }
}

/// A call's complete walk need not find every member that an earlier walk left held: one that exited since, or
/// that its parent's exit moved out from under the root, is taken into the call's list. The sweep then answers
/// `Ok`, with the one that still runs killed by identity, whether or not another kill settled first.
///
/// Mutants: a held member that the walk missed keeps the call's list out; the list joins without it.
#[skuld::test]
fn a_calls_list_takes_in_the_members_an_earlier_walk_left_held() {
    use super::{TreeKillOutcome, TreeKilled};
    use crate::containment::treewalk::WalkToken;
    let mut wrong = Vec::new();
    for (missed_exits, another_kill) in [(true, false), (true, true), (false, false), (false, true)] {
        let row = format!("the missed member exits: {missed_exits}, another kill settles first: {another_kill}");
        let (missed, missed_stdin, missed_id) = crate::test_child::over_fake::live_member();
        let (found, found_stdin, found_id) = crate::test_child::over_fake::live_member();
        let mut missed = Some((missed, missed_stdin));
        let call = WalkToken::new();
        let killed = TreeKilled::default();
        killed.hold(whole_listing(vec![missed_id, found_id]), Some(&WalkToken::new()));
        if missed_exits {
            let (missed, stdin) = missed.take().expect("still held");
            drop(stdin);
            missed.wait().expect("reap the member");
            // On Windows an open handle keeps the pid.
            drop(missed);
        }

        killed.hold(whole_listing(vec![found_id]), Some(&call));
        if another_kill {
            another_kill_settles(&killed, &walker(), TreeKillOutcome::NoRoot(ROOT_PID, None), None);
        }
        let swept = swept_by(&killed, &call).answer;

        drop(found_stdin);
        crate::test_child::assert_killed(&row, found.wait().expect("reap the member"));
        if let Some((missed, stdin)) = missed {
            drop(stdin);
            crate::test_child::assert_killed(&row, missed.wait().expect("reap the member"));
        }
        if swept.is_err() || !killed.is_set() {
            wrong.push((row, swept, standing(&killed)));
        }
    }
    assert!(wrong.is_empty(), "each is `Ok` over a killed tree: {wrong:?}");
}

/// The error of a gone root is true on the platform: Unix reparents at an exit, Windows never does and
/// says only that the pid names no process of the tree. Both name the pid and that no walk ran.
///
/// Mutant: the Windows text says its descendants were reparented.
#[skuld::test]
fn a_gone_roots_error_names_the_pid_and_says_what_is_true_on_the_platform() {
    let detail = match super::TreeKillOutcome::no_root_error(ROOT_PID) {
        crate::error::Error::Unassessable { detail, .. } => detail,
        other => panic!("expected Unassessable, got {other:?}"),
    };
    assert!(detail.contains(&ROOT_PID.to_string()), "{detail}");
    assert!(detail.contains("no walk ran and nothing was killed"), "{detail}");
    #[cfg(unix)]
    assert!(detail.contains("reparented"), "{detail}");
    #[cfg(not(unix))]
    assert!(
        detail.contains("names no process of this tree") && !detail.contains("reparented"),
        "{detail}"
    );
}

/// A walk on a tree an earlier kill left unvouched holds its members all the same, to be killed by
/// identity, and the tree keeps its kind: the call cannot vouch for what the earlier kill did not, so
/// the answer is `Unassessable`, never `Ok`.
///
/// Mutants: `hold` drops the members of such a tree; `hold` loses the kind; the call's list vouches
/// for an unvouched tree.
#[skuld::test]
fn a_walk_on_an_unvouched_tree_holds_its_members_and_keeps_the_kind() {
    use super::{TreeKillOutcome, UnvouchedKind};
    use crate::containment::treewalk::WalkToken;
    let (blocker, stdin) = crate::test_child::held_uncontained_blocker(false);
    let id = blocker.id().expect(crate::test_child::IDENTITY_READ);
    let killed = tree_that_saw_the_root_running();
    let call = WalkToken::new();

    killed.hold(whole_listing(vec![id]), Some(&call));

    assert_eq!(
        standing(&killed),
        Standing::HeldOnUnvouched(vec![id.pid()], UnvouchedKind::RootSeenRunning)
    );
    let settled = killed.settle(Some(&walker()), TreeKillOutcome::NoRoot(ROOT_PID, Some(call)));
    settled.answer.expect_err("a walk cannot vouch for an unvouched tree");
    assert_eq!(settled.killed_again, vec![id], "the held member was killed by identity");
    assert_eq!(standing(&killed), Standing::Unvouched(UnvouchedKind::RootSeenRunning));
    drop(stdin);
    crate::test_child::assert_killed("the held member", blocker.wait().expect("reap the member"));
}

/// A graceful shutdown whose `SIGTERM` walk comes after a kill that could not vouch for the tree does not vouch for
/// it either, though it lists the tree whole: what the kill did not see is not in that list.
///
/// Mutant: a list joins a tree that a kill left unvouched.
#[skuld::test]
fn a_calls_walk_after_a_kill_left_the_tree_unvouched_does_not_vouch_for_it() {
    use super::{TreeKillOutcome, TreeKilled, UnvouchedKind};
    let mut wrong = Vec::new();
    for kind in [UnvouchedKind::ExitUnread, UnvouchedKind::HeldMembersGone] {
        let (member, stdin, id) = crate::test_child::over_fake::live_member();
        let killed = TreeKilled::default();
        let outcome = if kind == UnvouchedKind::ExitUnread {
            TreeKillOutcome::ExitUnread(unnamed_left())
        } else {
            killed.hold(whole_listing(vec![id]), None);
            TreeKillOutcome::NoRoot(ROOT_PID, None)
        };
        another_kill_settles(&killed, &walker(), outcome, None);
        assert_eq!(standing(&killed), Standing::Unvouched(kind));
        let call = crate::containment::treewalk::WalkToken::new();

        killed.hold(whole_listing(Vec::new()), Some(&call));
        let swept = swept_by(&killed, &call).answer;

        drop(stdin);
        member.wait().expect("reap the member");
        if !matches!(swept, Err(crate::error::Error::Unassessable { .. })) || killed.is_set() {
            wrong.push((kind, swept));
        }
    }
    assert!(wrong.is_empty(), "each is `Unassessable`: {wrong:?}");
}

/// The kind of an unvouched tree survives a held member whose kill by identity is refused and that then
/// exits: `RootSeenRunning`, held, refused, gone, is still `RootSeenRunning`. A setuid-root helper
/// refuses the kill of its caller.
///
/// Mutant: held members that drop out over an unvouched tree name `HeldMembersGone`.
#[cfg(unix)]
#[skuld::test]
fn a_held_member_that_refuses_its_kill_and_then_exits_leaves_the_unvouched_kind_as_it_was(
    #[fixture(setuid)] _group: &crate::test_groups::Group,
) {
    use super::{TreeKillOutcome, UnvouchedKind};
    use crate::containment::treewalk::WalkToken;
    let (child, stdin) = crate::test_privilege::spawn_setuid_blocker();
    let id = child.id().expect(crate::test_child::IDENTITY_READ);
    let killed = tree_that_saw_the_root_running();
    let call = WalkToken::new();
    killed.hold(whole_listing(vec![id]), Some(&call));

    killed
        .settle(Some(&walker()), TreeKillOutcome::NoRoot(ROOT_PID, Some(call)))
        .answer
        .expect_err("the helper refused the kill");
    assert_eq!(
        standing(&killed),
        Standing::HeldOnUnvouched(vec![id.pid()], UnvouchedKind::RootSeenRunning)
    );

    // The helper exits at EOF: nothing killed it.
    drop(stdin);
    assert!(child.wait().expect("the helper exits on EOF").success());
    // The handle's end consumes the zombie, which a wait leaves and a held identity still finds.
    drop(child);
    killed
        .settle(Some(&walker()), TreeKillOutcome::NoRoot(ROOT_PID, None))
        .answer
        .expect_err("the held member is gone, and nothing walked what it forked");
    assert_eq!(standing(&killed), Standing::Unvouched(UnvouchedKind::RootSeenRunning));
}

/// A member is held once by its identity, pid and start together, not by its pid: a later holder of a
/// pid is another member.
///
/// Mutant: held entries are deduped by raw pid.
#[skuld::test]
fn held_members_are_told_apart_by_identity_not_pid() {
    use super::TreeKilled;
    let first = crate::identity::ProcessId::current();
    let reused = first.with_other_value();
    assert_eq!((first.pid(), first == reused), (reused.pid(), false));
    let killed = TreeKilled::default();
    killed.hold(whole_listing(vec![first]), None);
    killed.hold(whole_listing(vec![first]), None);
    assert_eq!(standing(&killed), Standing::Left(vec![first.pid()]));
    killed.hold(whole_listing(vec![reused]), None);
    assert_eq!(standing(&killed), Standing::Left(vec![first.pid(), reused.pid()]));
}

/// Mutant: the answer is `no_root_error`, or says the members were killed again, or changes with the
/// second call.
#[skuld::test]
fn a_gone_root_over_members_killed_by_the_settlement_says_they_are_gone_each_time() {
    gone_root_answers_over_gone_members_each_time(false);
}

/// Mutant: the answer says the members were killed.
#[skuld::test]
fn a_gone_root_over_a_member_that_exited_on_its_own_says_it_is_gone_each_time() {
    gone_root_answers_over_gone_members_each_time(true);
}

/// A kill that ran and killed everything but could not read the root's exit flag leaves the tree
/// unvouched, and a drop over it warns that the root's exit could not be told begun or not: no member
/// was seen running and no kill was skipped, so neither is said.
///
/// Mutants: the tree is `Killed` (no warn); the kind is `Earlier` ("left something running").
#[skuld::test]
fn a_drop_over_a_tree_whose_exit_flag_was_unread_warns_of_the_exit() {
    use super::TreeKillOutcome;
    use crate::test_child::over_fake::{left_by_a_drop, tree_answering};
    let tree = tree_answering([skipped_kill("walk the process table", None)]);
    tree.settle(TreeKillOutcome::ExitUnread(crate::error::Error::Unassessable {
        detail: "the exit flag could not be read".into(),
        source: None,
    }))
    .answer
    .expect_err("the read's error is the answer");

    let warn = left_by_a_drop(&tree).expect("an unvouched tree is warned of").text;

    assert!(warn.contains("could not be vouched for"), "{warn}");
    assert!(warn.contains("whether the root's exit had begun"), "{warn}");
    assert!(!warn.contains("left something running"), "{warn}");
    assert!(!warn.contains("skipped the kill"), "{warn}");
}

/// A drop that skips the kill over a tree it cannot vouch for warns of it, in words true of what
/// the settlements found: held members that are gone now, or, when the cause is no longer known, only that
/// something was left running and no walk has checked what it forked. A tree that was killed, or never
/// settled (a skipped kill has its own warn), says nothing here.
///
/// Mutants: the drop is silent over an unvouched tree; a text speaks of members after a walk left only
/// the root; a text says "no longer tracked" of members known gone.
#[skuld::test]
fn a_drop_over_an_unvouched_tree_warns_of_what_settle_found() {
    use super::{Keeping, TreeKillOutcome, Unkilled};
    use crate::test_child::over_fake::{left_by_a_drop, tree_answering};
    // A tree whose drops skip their kill, settled first as `settled` says.
    let skipping = |settled: Option<(TreeKillOutcome, bool)>| {
        let tree = tree_answering([1, 2].map(|_| skipped_kill("walk the process table", None)));
        let answer = settled.map(|(outcome, root_ended)| {
            let report = super::KillReport::from(outcome).root_ended(root_ended);
            tree.settle_for_kill_tree(report, Keeping::Nothing).answer
        });
        (tree, answer)
    };
    let left = |members, root| {
        TreeKillOutcome::Ran(Err(Unkilled {
            members,
            root,
            process_unread: false,
        }))
    };
    let root_left = || left(Vec::new(), Some(Box::new(member_left(1))));
    let warned = |tree: &crate::containment::Tree| left_by_a_drop(tree).expect("an unvouched tree is warned of").text;

    // Held members that the settlement found gone.
    let (held_gone, _) = skipping(None);
    let id = crate::identity::ProcessId::from_parts_for_test(8, crate::identity::Key::for_test(1));
    held_gone.hold_walked(Sighting::Listing(whole_listing(vec![id])), None);
    let warn = warned(&held_gone);
    assert!(warn.contains("could not be vouched for"), "{warn}");
    assert!(warn.contains("skipped the kill"), "{warn}");
    assert!(warn.contains("are gone"), "{warn}");
    assert!(!warn.contains("no longer tracked"), "{warn}");

    // Something left running that no settlement knows more of: an error that names no member.
    let (earlier, answer) = skipping(Some((left(vec![unnamed_left().into()], None), true)));
    answer.expect("settled").expect_err("a member is running");
    let warn = warned(&earlier);
    assert!(warn.contains("could not be vouched for"), "{warn}");
    assert!(warn.contains("skipped the kill"), "{warn}");
    assert!(warn.contains("left something running that it could not name"), "{warn}");
    assert!(!warn.contains("earlier kill"), "{warn}");
    assert!(!warn.contains("members"), "{warn}");

    // A `SIGTERM` walk that met a process it could not read: true of the tree whatever the drop did.
    let (process_unread, _) = skipping(None);
    process_unread.hold_walked(Sighting::ProcessUnread, None);
    for _ in 0..2 {
        let warn = warned(&process_unread);
        assert!(warn.contains("could not be vouched for"), "{warn}");
        assert!(warn.contains("met a process that it could not read"), "{warn}");
        assert!(!warn.contains("skipped the kill"), "{warn}");
    }

    // A walk that saw the root running and left it, whose end the call did not see: the root was seen
    // running, whatever the kind the tree had.
    let (root_running, answer) = skipping(Some((root_left(), false)));
    answer.expect("settled").expect_err("the root is running");
    let warn = warned(&root_running);
    assert!(warn.contains("found the root running"), "{warn}");
    assert!(!warn.contains("had ended"), "{warn}");
    assert!(!warn.contains("members"), "{warn}");

    // A walk that left only the root, then a `kill_tree` that answered `Ok`: the drop says what that
    // call found, every time, not that it skipped a kill over something an earlier kill left.
    let (root_only, answer) = skipping(Some((root_left(), true)));
    answer.expect("settled").expect("the root ended");
    for _ in 0..2 {
        let warn = warned(&root_only);
        assert!(warn.contains("could not be vouched for"), "{warn}");
        assert!(warn.contains("found the root running"), "{warn}");
        assert!(warn.contains("never looked for"), "{warn}");
        assert!(!warn.contains("had ended"), "{warn}");
        assert!(!warn.contains("members"), "{warn}");
        assert!(!warn.contains("skipped the kill"), "{warn}");
        assert!(!warn.contains("earlier kill"), "{warn}");
    }

    let (killed, answer) = skipping(Some((TreeKillOutcome::Ran(Ok(())), true)));
    answer.expect("settled").expect("a complete kill");
    assert!(left_by_a_drop(&killed).is_none());
    assert!(left_by_a_drop(&skipping(None).0).is_none());
}

/// A walk that saw the root running and left it un-vouches the tree, from any state and whatever
/// ended the root afterwards (the root may have forked between the snapshot and its kill): a kill
/// happened, so a gone root afterwards says the tree could not be walked, not that nothing was
/// killed. The answer follows the root's end: `Ok` once it ended, the root's error while it runs. The
/// kind the state stores is the root seen running, whatever the kind it had and whether or not the
/// root had ended: the latest fact names it, so a gone root afterwards says the root was found running,
/// not that members an earlier kill left are gone.
///
/// Mutants: the state goes to or stays never settled, after which a gone root says nothing was
/// killed; the state stays or becomes killed once the root ended; an unvouched tree keeps
/// its kind over the walk that saw the root running.
#[skuld::test]
fn a_walk_that_saw_the_root_running_unvouches_the_tree_whatever_ended_it_afterwards() {
    use super::{TreeKillOutcome, TreeKilled, Unkilled, UnvouchedKind};
    let root_left = || {
        TreeKillOutcome::Ran(Err(Unkilled {
            members: Vec::new(),
            root: Some(Box::new(member_left(1))),
            process_unread: false,
        }))
    };
    for start in ["never", "killed", "root seen running", "held members gone", "earlier"] {
        for root_ended in [false, true] {
            let label = format!("{start}, root_ended {root_ended}");
            let mut after: Box<dyn FnOnce()> = Box::new(|| {});
            let killed = match start {
                "held members gone" => {
                    let (killed, reap) = unvouched_tree();
                    after = reap;
                    killed
                }
                _ => TreeKilled::default(),
            };
            if matches!(start, "killed") {
                killed
                    .settle(Some(&walker()), TreeKillOutcome::Ran(Ok(())))
                    .answer
                    .expect("a complete kill");
            }
            if start == "root seen running" {
                killed
                    .settle(Some(&walker()), root_left())
                    .answer
                    .expect_err("the root is left");
            }
            if start == "earlier" {
                killed
                    .settle(
                        Some(&non_walk()),
                        TreeKillOutcome::Ran(Err(Unkilled {
                            members: vec![unnamed_left().into()],
                            root: None,
                            process_unread: false,
                        })),
                    )
                    .answer
                    .expect_err("a member is running");
            }
            let want_start = match start {
                "never" => Standing::Never,
                "killed" => Standing::Killed,
                "root seen running" => Standing::Unvouched(UnvouchedKind::RootSeenRunning),
                "held members gone" => Standing::Unvouched(UnvouchedKind::HeldMembersGone),
                _ => Standing::Unvouched(UnvouchedKind::Earlier),
            };
            assert_eq!(standing(&killed), want_start, "{label}: start");

            let answer = killed.settle_with_root(
                Some(&walker()),
                super::KillReport::from(root_left()).root_ended(root_ended),
                None,
            );

            match answer.answer {
                Ok(outcome) => {
                    assert!(root_ended, "{label}: the root is running");
                    assert_eq!(
                        outcome,
                        super::SettleOutcome::Unvouched {
                            kind: super::UnvouchedKind::RootSeenRunning
                        },
                        "{label}"
                    );
                }
                Err(left) => {
                    assert!(!root_ended, "{label}: the root ended");
                    assert_eq!(pid_left(first_left(&left)), 1, "{label}");
                }
            }
            assert_eq!(
                standing(&killed),
                Standing::Unvouched(UnvouchedKind::RootSeenRunning),
                "{label}"
            );

            let want = "found running";
            let mut texts = Vec::new();
            for _ in 0..2 {
                let gone = killed
                    .settle(Some(&walker()), TreeKillOutcome::NoRoot(ROOT_PID, None))
                    .answer
                    .expect_err("a gone root walked nothing");
                let text = first_left(&gone).to_string();
                assert!(!text.contains("nothing was killed"), "{label}: {gone}");
                assert!(!text.contains("members"), "{label}: {gone}");
                assert!(text.contains(want), "{label}: {gone}");
                assert_eq!(
                    standing(&killed),
                    Standing::Unvouched(UnvouchedKind::RootSeenRunning),
                    "{label}"
                );
                texts.push(text);
            }
            assert_eq!(texts[0], texts[1], "{label}");
            after();
        }
    }
}

/// A member whose identity was read and that has exited since stops failing the call: nothing is
/// signalled, and the tree is settled. Mutant: the earlier error is returned whatever became of the
/// member.
#[skuld::test]
fn a_member_that_exited_since_it_was_left_stops_failing_the_call() {
    use super::{TreeKillOutcome, TreeKilled, Unkilled};
    let (blocker, stdin) = crate::test_child::held_uncontained_blocker(false);
    let killed = TreeKilled::default();
    let id = blocker.id().expect(crate::test_child::IDENTITY_READ);
    killed
        .settle(
            Some(&walker()),
            TreeKillOutcome::Ran(Err(Unkilled {
                members: vec![refused_member(id)],
                root: None,
                process_unread: false,
            })),
        )
        .answer
        .expect_err("the member was left");
    drop(stdin);
    blocker.wait().expect("the member exits on its own and is reaped");

    killed
        .settle(Some(&walker()), TreeKillOutcome::Ran(Ok(())))
        .answer
        .expect("a member that is gone is not left");

    assert!(killed.is_set());
}

// fd marker install policy (macOS) =====

/// The install policy, exhaustively: every mode installs a marker for a ROOT spawn, no
/// non-root spawn does (it inherits the root's), no uncontained spawn does, and an
/// elevation-derived spawn does not (its `sudo` wrapper closes every descriptor >= 3).
#[cfg(target_os = "macos")]
#[skuld::test]
fn marker_wanted_installs_for_every_contained_root_and_nothing_else() {
    use crate::containment::fdmarker::marker_wanted;
    use crate::containment::ContainMode;
    for mode in [ContainMode::Strongest, ContainMode::Session, ContainMode::TreeWalk] {
        assert!(
            marker_wanted(Some(mode), true, false),
            "{mode:?} root installs a marker"
        );
        assert!(
            !marker_wanted(Some(mode), false, false),
            "{mode:?} nested inherits, never installs"
        );
        assert!(
            !marker_wanted(Some(mode), true, true),
            "{mode:?} elevated root must not install"
        );
    }
    assert!(
        !marker_wanted(None, true, false),
        "an uncontained spawn installs no marker"
    );
}

/// The marker mechanism is actionable: `kill_tree`/`terminate_tree` act on it.
#[cfg(target_os = "macos")]
#[skuld::test]
fn a_marker_tree_is_actionable() {
    use std::os::fd::{AsFd, AsRawFd};

    use crate::containment::{Containment, Mechanism, Tree};
    let (read, write) = std::io::pipe().expect("pipe");
    let handle = crate::containment::fdmarker::pipe_handle_of(write.as_fd()).expect("handle");
    let prepared = crate::containment::fdmarker::PreparedMarker {
        read: std::os::fd::OwnedFd::from(read),
        handle,
        fd: write.as_fd().as_raw_fd(),
        kernel: crate::identity::spawn_kernel(crate::identity::HostKernel),
    };
    let marker = crate::containment::fdmarker::Marker::new(
        prepared,
        crate::containment::fdmarker::fdmarker_tests::inert_root(),
        None,
    );
    let tree = Tree::contained(Mechanism::Marker(marker));
    assert!(tree.require_contained().is_ok());
    assert_eq!(tree.containment(), Containment::FdMarker);
}

/// The leaf `prepare` creates for a contained Linux root holds the warn threshold its spawn's
/// policy gave it, for the waits of its own teardown (the cgroup lane: a leaf is a real directory).
///
/// Mutants: `prepare` hands `try_create_leaf` no threshold; `try_create_leaf` or `create_leaf_under`
/// stores none.
#[cfg(target_os = "linux")]
#[skuld::test]
fn prepare_creates_the_leaf_with_its_spawns_warn_threshold(#[fixture(cgroup)] _group: &Group) {
    use crate::containment::{ContainMode, ContainRequest, Nesting};

    let threshold = std::time::Duration::from_millis(1234);
    let prepared = super::prepare(
        &mut crate::child::spawn::in_child::InChild::default(),
        &ContainRequest {
            mode: Some(ContainMode::Strongest),
            nesting: Nesting::Mark,
        },
        false,
        &crate::command::flags::FlagsRequest::default(),
        &[],
        false,
        Some(threshold),
        &crate::identity::spawn_kernel(crate::identity::HostKernel),
    )
    .expect("prepare is infallible off Windows");

    let leaf = prepared
        .cgroup_leaf
        .as_ref()
        .expect("a contained Linux root gets a leaf");
    assert_eq!(leaf.warn().0, Some(threshold));
}

/// `prepare` must thread the caller's reserved child fds through to the placement, or a user
/// fd mapping would dup2 over the marker in the child.
#[cfg(target_os = "macos")]
#[skuld::test]
fn prepare_places_the_marker_above_the_callers_reserved_fds() {
    use crate::containment::{ContainMode, ContainRequest, Nesting};
    // `prepare` makes the marker pipe, which a spawn does under `spawn_lock`.
    let _lock = crate::child::spawn::spawn_lock();
    let prepared = super::prepare(
        &mut crate::child::spawn::in_child::InChild::default(),
        &ContainRequest {
            mode: Some(ContainMode::Strongest),
            nesting: Nesting::Mark,
        },
        false,
        &crate::command::flags::FlagsRequest::default(),
        &[3, 4, 5, 6, 7, 8, 9, 10],
        false,
        None,
        &crate::identity::spawn_kernel(crate::identity::HostKernel),
    )
    .expect("prepare is infallible off Windows");
    let marker = prepared.marker.as_ref().expect("a contained macOS root gets a marker");
    assert!(
        marker.fd > 10,
        "prepare placed the marker on fd {}, which a user mapping would dup2 over",
        marker.fd
    );
}

/// `prepare` for a root asking for `mode` whose marker install is made to fail.
#[cfg(target_os = "macos")]
fn prepare_with_a_failing_marker_install(
    mode: crate::containment::ContainMode,
) -> Result<super::Prepared, crate::error::Error> {
    use crate::containment::fdmarker::fault::{set_fault, Fault};
    use crate::containment::{ContainRequest, Nesting};
    set_fault(Some(Fault::Pipe));
    super::prepare(
        &mut crate::child::spawn::in_child::InChild::default(),
        &ContainRequest {
            mode: Some(mode),
            nesting: Nesting::Mark,
        },
        false,
        &crate::command::flags::FlagsRequest::default(),
        &[],
        false,
        None,
        &crate::identity::spawn_kernel(crate::identity::HostKernel),
    )
}

/// A failed install degrades every mode but `Strongest` to the pre-existing mechanism rather than
/// failing the spawn: `BestEffort`, and an explicit `Session` or `TreeWalk`. `prepare` keeps the failure,
/// which [`warn_if_unmarked`](super::Prepared::warn_if_unmarked) says at `warn`.
#[cfg(target_os = "macos")]
#[skuld::test]
fn a_failed_marker_install_leaves_prepare_without_one_unless_strongest() {
    use crate::containment::ContainMode;
    // Held for the whole body: the warn's text has no per-call discriminator, and the `Fault::Pipe`
    // of another test's spawn emits it too (see `lock_for_log_assertion`).
    let _serialize = crate::containment::fdmarker::fault::lock_for_log_assertion();
    crate::log_capture::install();
    for mode in [ContainMode::BestEffort, ContainMode::Session, ContainMode::TreeWalk] {
        let mark = crate::log_capture::mark();
        let mut prepared =
            prepare_with_a_failing_marker_install(mode).unwrap_or_else(|e| panic!("{mode:?} degrades, got {e:?}"));
        assert!(
            prepared.marker.is_none(),
            "{mode:?}: the forced failure must yield no marker"
        );
        assert!(prepared.marker_failure.is_some(), "{mode:?}: the failure is kept");
        prepared.warn_if_unmarked();
        assert!(
            crate::log_capture::contains_since(mark, "fd marker: pipe() failed"),
            "{mode:?}: the fallback is logged"
        );
        assert!(
            crate::log_capture::contains_since(mark, "falling back to the pre-existing containment channel"),
            "{mode:?}: the fallback says what it fell back to"
        );
    }
}

/// `Strongest` has no mechanism below the marker to degrade to: a failed install fails the spawn,
/// naming the marker.
#[cfg(target_os = "macos")]
#[skuld::test]
fn a_failed_marker_install_fails_a_strongest_prepare() {
    let Err(error) = prepare_with_a_failing_marker_install(crate::containment::ContainMode::Strongest) else {
        panic!("a failed marker install must fail a Strongest prepare");
    };
    assert!(
        matches!(error, crate::error::Error::Containment { ref detail, .. } if detail.contains("fd marker")),
        "{error:?}"
    );
}

/// An elevation-derived spawn must not install a marker: `sudo` closes every descriptor >= 3.
#[cfg(target_os = "macos")]
#[skuld::test]
fn prepare_installs_no_marker_for_an_elevation_derived_spawn() {
    use crate::containment::{ContainMode, ContainRequest, Nesting};
    let prepared = super::prepare(
        &mut crate::child::spawn::in_child::InChild::default(),
        &ContainRequest {
            mode: Some(ContainMode::Strongest),
            nesting: Nesting::Mark,
        },
        false,
        &crate::command::flags::FlagsRequest::default(),
        &[],
        true,
        None,
        &crate::identity::spawn_kernel(crate::identity::HostKernel),
    )
    .expect("prepare is infallible off Windows");
    assert!(
        prepared.marker.is_none(),
        "an elevated spawn must not claim marker containment"
    );
}

/// The error of a failed identity read tells an OS refusal from a vanished pid: denial must not read
/// as vanishing, and absence must not read as denial. The reads are by pid, which can be denied.
#[cfg(windows)]
#[skuld::test]
fn spawn_identity_error_distinguishes_a_denied_pid_from_a_vanished_one() {
    let Some(done) = crate::test_own_process::own_process(
        crate::test_own_process::test_path!(spawn_identity_error_distinguishes_a_denied_pid_from_a_vanished_one),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    use crate::child::spawn::spawn_identity_error;
    use windows::Win32::System::Threading::PROCESS_SYNCHRONIZE;
    let child = crate::identity::windows_fixture::spawn_restricted(&done, PROCESS_SYNCHRONIZE.0);
    assert!(child.is_running(), "precondition: the subject must be live");

    let (read, cause) = crate::identity::ProcessId::of_with(&crate::identity::HostKernel, child.pid());
    let denied = spawn_identity_error(read, cause);
    assert!(
        matches!(denied, crate::error::Error::Unassessable { .. }),
        "a pid we may not query must not read as vanished: {denied:?}"
    );

    // Contrast: a pid no process holds.
    let (read, cause) = crate::identity::ProcessId::of_with(&crate::identity::HostKernel, 0xFFFF_FFF0);
    let absent = spawn_identity_error(read, cause);
    assert!(
        matches!(&absent, crate::error::Error::Io(e) if e.to_string().contains("reaped by another party")),
        "absence must not read as denial: {absent:?}"
    );
}

#[cfg(target_os = "macos")]
#[skuld::test]
fn wait_drained_is_unsupported_without_a_marker() {
    // Mirrors `require_contained`: a mechanism that cannot answer says so, rather than
    // implying a guarantee it has not got.
    use crate::containment::Tree;
    for tree in [Tree::none(), Tree::delegated()] {
        let err = tree
            .wait_drained(None)
            .expect_err("a mechanism with no drain edge must be Unsupported");
        assert!(matches!(err, crate::error::Error::Unsupported { .. }), "got {err:?}");
    }
}

#[cfg(target_os = "macos")]
#[skuld::test]
fn wait_drained_reports_members_remain_then_all_markers_closed() {
    use crate::containment::fdmarker::{pipe_handle_of, Marker, PreparedMarker};
    use crate::containment::{Mechanism, Tree, TreeDrain};
    use std::os::fd::{AsFd, OwnedFd};

    // A real holder in a separate process, mirroring marker_eof_tests.rs's
    // spawn_marker_holder: the marker's write end lives in the child, not in-process, so
    // wait_drained observes a genuinely open, then genuinely closed, write end.
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.executable("/bin/sh").args(["sh", "-c", "exec cat >/dev/null"]);
    cmd.fd(0, crate::Stdio::pipe_in()).expect("stdin pipe");
    cmd.fd(3, crate::Stdio::pipe_out()).expect("marker pipe");
    let mut child = cmd.spawn().expect("spawn /bin/sh");
    let marker = child.fd_read_end(3.into()).expect("marker read end");
    let stdin = child.fd_write_end(crate::Fd::STDIN).expect("stdin write end");

    // A drain wait reads no handle: the read end's own stands in for install()'s write-end one.
    let handle = pipe_handle_of(marker.as_fd()).expect("handle");
    let prepared = PreparedMarker {
        read: OwnedFd::from(marker),
        handle,
        fd: 3,
        kernel: crate::identity::spawn_kernel(crate::identity::HostKernel),
    };
    let tree = Tree::contained(Mechanism::Marker(Marker::new(
        prepared,
        crate::containment::fdmarker::fdmarker_tests::inert_root(),
        None,
    )));
    let edge = tree.drain_edge().expect("a marker has a drain edge");

    assert_eq!(
        edge.wait(Some(std::time::Instant::now()))
            .expect("bounded wait while the holder is alive"),
        TreeDrain::MembersRemain
    );

    drop(stdin); // cat's stdin EOFs, so cat exits, closing its inherited marker write end
    child.wait().expect("reap");

    assert_eq!(
        edge.wait(None).expect("unbounded wait after the holder exits"),
        TreeDrain::AllMarkersClosed
    );
}

/// The UAC-elevated attachment bypasses `ConsoleFacts::of` entirely — nothing in the flag matrix
/// covers it — so its fields are pinned here. `elevated`, with no group and no route, not the facts a
/// flagless spawn yields nor those of a suppressed one: a copy-paste of either must fail. What the
/// stop does with the value is `a_prepared_send_refuses_a_child_cosca_did_not_create`, in
/// `src/stop_tests.rs`.
#[cfg(windows)]
#[skuld::test]
fn uac_elevated_attachment_has_no_in_process_route() {
    use super::Attachment;
    use crate::containment::windows::ConsoleFacts;
    use crate::containment::Containment;

    let a = Attachment::uac_elevated();
    assert_eq!(a.tree.containment(), Containment::None);
    assert_eq!(
        a.console,
        ConsoleFacts {
            group: false,
            own_console_flags: false,
            caller_had_console: false,
            elevated: true,
        }
    );
}

// The cgroup placement decision =====
// `attach_tree` decides whether a Strongest root's leaf owns its tree. The child's own
// self-placement report is the oracle: a later `cgroup.procs` read lists only LIVE tasks, so a
// placed child that has already exited reads back as absent. Real filesystem, no cgroupfs: each
// leaf is a temp directory shaped with ordinary files. These tests are about what the decision
// does with a report, not how a child earns one: a failed write is made for real, in-process,
// but `Placed` is stored directly, since a successful write to anything but a real `cgroup.procs`
// is the very false report the live cgroup lane guards against.

/// What the child's placement step reported, if it ran at all.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
enum ChildReport {
    Placed,
    WriteFailed,
    /// The write failed with this errno, which the child reported.
    WriteFailedWith(i32),
    NotReported,
    /// The spawn could not read the child's status channel (this errno), so what the child reported is
    /// not known.
    Unknown(i32),
}

/// Run the decision for a leaf at `leaf_path` whose child reported `report`, for a root that asked
/// for `Strongest`.
#[cfg(target_os = "linux")]
fn decide(leaf_path: &std::path::Path, report: ChildReport) -> crate::containment::Tree {
    decide_for(crate::containment::ContainMode::Strongest, leaf_path, report).expect("attach_tree")
}

/// [`decide`] for a root that asked for `mode`: the decision, which may be a failed attach.
#[cfg(target_os = "linux")]
fn decide_for(
    mode: crate::containment::ContainMode,
    leaf_path: &std::path::Path,
    report: ChildReport,
) -> Result<crate::containment::Tree, super::AttachFailure> {
    decide_holding(
        crate::identity::spawn_kernel(crate::identity::HostKernel),
        mode,
        false,
        leaf_path,
        report,
    )
}

/// [`decide_for`] for a `Prepared` that carries `kernel`, whose child is an elevation front if `front`.
#[cfg(target_os = "linux")]
fn decide_holding(
    kernel: crate::identity::SpawnKernel,
    mode: crate::containment::ContainMode,
    front: bool,
    leaf_path: &std::path::Path,
    report: ChildReport,
) -> Result<crate::containment::Tree, super::AttachFailure> {
    use crate::containment::cgroup::{CgroupLeaf, PlacementReport};

    let mut leaf = CgroupLeaf::for_test_at(leaf_path.to_path_buf());
    match report {
        ChildReport::Placed => leaf.record_placement(PlacementReport::Placed),
        ChildReport::WriteFailed => leaf.record_placement(PlacementReport::WriteFailed(libc::EBADF)),
        ChildReport::WriteFailedWith(errno) => leaf.record_placement(PlacementReport::WriteFailed(errno)),
        ChildReport::Unknown(errno) => leaf.record_placement(PlacementReport::Unknown(errno)),
        ChildReport::NotReported => {}
    }
    let mut prepared = super::Prepared {
        mode: Some(mode),
        is_root: true,
        cgroup_leaf: Some(leaf),
        unplaceable: None,
        front: false,
        kernel,
    };
    if front {
        prepared.watch_front(std::process::id());
    }
    super::attach_tree(
        std::process::id(),
        Ok(crate::identity::ProcessId::current()),
        crate::containment::cgroup::test_support::handle_of(
            std::process::id(),
            &crate::containment::cgroup::test_support::pidfd_of(std::process::id()),
        ),
        prepared,
    )
}

/// A leaf directory whose `cgroup.procs` lists some OTHER pid, never this test's.
#[cfg(target_os = "linux")]
fn leaf_listing_another_pid(dir: &std::path::Path) -> std::path::PathBuf {
    let leaf_path = dir.join("cosca-decision-leaf");
    std::fs::create_dir(&leaf_path).expect("create the leaf");
    let other = std::process::id().wrapping_add(1);
    std::fs::write(leaf_path.join("cgroup.procs"), format!("{other}\n")).expect("write cgroup.procs");
    leaf_path
}

/// A child that reported its write accepted, and has since exited: `cgroup.procs` no longer
/// lists it. Anything it forked is still in the leaf, so the leaf owns the tree.
#[cfg(target_os = "linux")]
#[skuld::test(labels = [crate::test_harness::CGROUP])]
fn a_placed_report_outranks_a_cgroup_procs_that_omits_the_child() {
    let dir = tempfile::tempdir().expect("tempdir");
    let leaf_path = leaf_listing_another_pid(dir.path());

    let tree = decide(&leaf_path, ChildReport::Placed);

    assert_eq!(tree.containment(), crate::containment::Containment::CgroupV2);
    let Some(leaf) = tree.cgroup_leaf_for_test() else {
        panic!("got {tree:?}");
    };
    assert!(
        !leaf.holds_spawn_resources(),
        "a live child's leaf must not hold its cgroup.procs fd or report pipe past the verdict"
    );
    assert!(
        !leaf_path.join("cgroup.kill").exists(),
        "the leaf owns a live tree; nothing may kill it at spawn time"
    );
}

/// Membership that cannot be read is unknown, not absent — and the child's own report already
/// answers it.
#[cfg(target_os = "linux")]
#[skuld::test(labels = [crate::test_harness::CGROUP])]
fn a_placed_report_outranks_an_unreadable_cgroup_procs() {
    let dir = tempfile::tempdir().expect("tempdir");
    let leaf_path = dir.path().join("cosca-decision-leaf");
    std::fs::create_dir(&leaf_path).expect("create the leaf (no cgroup.procs inside)");

    let tree = decide(&leaf_path, ChildReport::Placed);

    assert_eq!(tree.containment(), crate::containment::Containment::CgroupV2);
    assert!(tree.cgroup_leaf_for_test().is_some(), "got {tree:?}");
}

/// A child whose write failed never entered the leaf, so neither did anything it forked: a
/// `BestEffort` spawn degrades and the empty leaf is removed.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_failed_write_degrades_a_best_effort_spawn_and_removes_the_leaf() {
    let dir = tempfile::tempdir().expect("tempdir");
    let leaf_path = dir.path().join("cosca-decision-leaf");
    std::fs::create_dir(&leaf_path).expect("create the leaf");

    let tree = decide_for(
        crate::containment::ContainMode::BestEffort,
        &leaf_path,
        ChildReport::WriteFailed,
    )
    .expect("attach_tree");

    assert_eq!(tree.containment(), crate::containment::Containment::ProcessGroup);
    assert!(tree.signals_a_group_for_test(), "got {tree:?}");
    assert!(!leaf_path.exists(), "the degrade must remove the leaf it created");
}

/// The same child under `Strongest`: the attach fails as a spawn that did not start (the program
/// never ran: the child's report proves it), the error names the leaf and says this layer only, and
/// keeps the placement write's errno as its source, with the unreadable `cgroup.procs` of the diagnosis
/// beside it as a second cause, and the empty leaf is removed. The diagnosis itself goes to the debug
/// log. The failed attach's teardown ends the child.
///
/// Mutants: the detail carries the OS words or the errno; the errno is not the first cause; the
/// failed diagnosis read is dropped; the diagnosis is not logged; the failure is not a not-started
/// one.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_failed_write_fails_a_strongest_attach_and_removes_the_leaf() {
    crate::log_capture::install();
    for errno in [libc::EBADF, libc::EBUSY, libc::EPERM] {
        let dir = tempfile::tempdir().expect("tempdir");
        let leaf_path = dir.path().join("cosca-decision-leaf");
        std::fs::create_dir(&leaf_path).expect("create the leaf");
        let mark = crate::log_capture::mark();

        let failure = decide_for(
            crate::containment::ContainMode::Strongest,
            &leaf_path,
            ChildReport::WriteFailedWith(errno),
        )
        .expect_err("a Strongest root the leaf did not take fails its attach");

        assert!(failure.not_started, "the program never ran: {failure:?}");
        let crate::error::Error::Containment { detail, .. } = &failure.cause else {
            panic!("{failure:?}");
        };
        assert_eq!(
            detail,
            &format!(
                "cgroup v2: the child could not be placed in its leaf cgroup {}, so the program did not run",
                leaf_path.display()
            ),
            "the detail says only this layer: the errno and its words are the source's"
        );
        assert_eq!(crate::error::first_os_code(&failure.cause), Some(errno));
        // The leaf has no `cgroup.procs`, so the diagnosis read failed too: its error is a second
        // cause beside the write's, not lost.
        let causes: Vec<Option<i32>> = failure
            .cause
            .failures_below()
            .into_iter()
            .map(|cause| match cause {
                crate::error::Error::Io(e) => e.raw_os_error(),
                other => panic!("a cause that is not an OS error: {other:?}"),
            })
            .collect();
        assert_eq!(causes, [Some(errno), Some(libc::ENOENT)]);
        let logs = crate::log_capture::records_since_on_current_thread(mark, "is not in the leaf cgroup");
        assert!(
            logs.iter()
                .any(|(level, said)| *level == log::Level::Debug && said.contains("could not be read")),
            "the diagnosis is logged at debug: {logs:?}"
        );
        assert!(!leaf_path.exists(), "the failed attach must remove the leaf it created");
    }
}

/// A child that sent no report never ran the program, whatever the mode: the attach fails as one
/// that did not start, saying that no report came (not that the child "could not be placed"), with
/// no write errno beneath it, and the leaf is removed. The leaf here has no `cgroup.procs`, so the
/// diagnosis read failed: its error is the one cause, as for a failed write.
///
/// Mutants: `BestEffort` degrades it, the text says the placement failed, it has a write errno as a
/// source, or the failed diagnosis read is dropped.
#[cfg(target_os = "linux")]
#[skuld::test]
fn an_unreported_child_fails_the_attach_in_every_mode() {
    for mode in [
        crate::containment::ContainMode::Strongest,
        crate::containment::ContainMode::BestEffort,
    ] {
        let dir = tempfile::tempdir().expect("tempdir");
        let leaf_path = dir.path().join("cosca-decision-leaf");
        std::fs::create_dir(&leaf_path).expect("create the leaf");

        let failure = decide_for(mode, &leaf_path, ChildReport::NotReported)
            .expect_err("a child that sent no report never ran, so the spawn fails");

        assert!(failure.not_started, "{mode:?}: the program never ran: {failure:?}");
        let crate::error::Error::Containment { detail, source } = &failure.cause else {
            panic!("{mode:?}: {failure:?}");
        };
        assert_eq!(
            detail,
            &format!(
                "cgroup v2: the child did not report its placement in leaf cgroup {}, so the program did not run",
                leaf_path.display()
            ),
            "{mode:?}"
        );
        assert!(
            matches!(source.as_deref(), Some(crate::error::Error::Io(e)) if e.raw_os_error() == Some(libc::ENOENT)),
            "{mode:?}: {source:?}"
        );
        assert!(!leaf_path.exists(), "{mode:?}: the failed attach must remove the leaf");
    }
}

/// What an attach that failed on an unread report did, with every group send refused.
#[cfg(target_os = "linux")]
struct UnreadableAttach {
    /// The group sends it made.
    steps: Vec<crate::send_log::GroupStep>,
    /// The ones it had made when it came to write its leaf's `cgroup.kill`, if it did.
    steps_before_leaf_kill: Option<Vec<crate::send_log::GroupStep>>,
    failure: super::AttachFailure,
}

/// The failed attach of a `mode` root, an elevation front if `front`, whose leaf is `leaf_path` and whose report
/// the spawn could not read.
///
/// Asserts what holds in either mode. No containment is built on the child: the attach fails as a spawn that
/// may have started, naming the leaf and keeping the read's errno as its source. The kernel is stated to have
/// `PIDFD_SIGNAL_PROCESS_GROUP`, so a group kill goes through the pidfd on any host.
#[cfg(target_os = "linux")]
fn fail_an_unreadable_attach(
    mode: crate::containment::ContainMode,
    front: bool,
    leaf_path: &std::path::Path,
) -> UnreadableAttach {
    // The test's own process stands in for the child: its group is not sent anything, the kernel's
    // refusal is answered in its place.
    let refused = crate::containment::unix::fault::refuse_group_sends();
    let capture = std::rc::Rc::new(crate::send_log::Capture::start());
    let steps_before_leaf_kill = std::rc::Rc::new(std::cell::RefCell::new(None));
    let before_leaf_kill = crate::containment::cgroup::fault::set_before_kill_write({
        let (capture, steps) = (
            std::rc::Rc::clone(&capture),
            std::rc::Rc::clone(&steps_before_leaf_kill),
        );
        move || *steps.borrow_mut() = Some(capture.group_steps())
    });
    let with_group_signal = crate::identity::FakeKernel::over(&crate::identity::HostKernel).on_pidfd_group_signal(true);
    let failure = decide_holding(
        crate::identity::spawn_kernel(with_group_signal),
        mode,
        front,
        leaf_path,
        ChildReport::Unknown(libc::EISDIR),
    )
    .expect_err("a child whose placement is unknown has no containment built on it");
    let steps = capture.group_steps();
    drop((refused, before_leaf_kill, capture));

    assert!(!failure.not_started, "the program may have run: {failure:?}");
    let crate::error::Error::Containment { detail, .. } = &failure.cause else {
        panic!("{failure:?}");
    };
    assert_eq!(
        detail,
        &format!(
            "cgroup v2: the spawn could not read the child's status channel, so it is not known whether \
             the child entered its leaf cgroup {}; the child is torn down",
            leaf_path.display()
        )
    );
    assert_eq!(crate::error::first_os_code(&failure.cause), Some(libc::EISDIR));
    UnreadableAttach {
        steps,
        steps_before_leaf_kill: steps_before_leaf_kill.take(),
        failure,
    }
}

/// What the `cgroup.kill` of the leaf at `leaf_path` holds.
#[cfg(target_os = "linux")]
fn kill_written(leaf_path: &std::path::Path) -> Vec<u8> {
    std::fs::read(leaf_path.join("cgroup.kill")).expect("read cgroup.kill")
}

/// The OS code of each failure in the `cleanup` of `failure`, in order.
#[cfg(target_os = "linux")]
fn cleanup_codes(failure: &super::AttachFailure) -> Vec<Option<i32>> {
    let failures = failure.cleanup.iter().flat_map(|failures| failures.iter());
    failures.map(|e| crate::error::first_os_code(e.as_ref())).collect()
}

/// A `Strongest` child of unknown placement is in its leaf or never ran the program, so the leaf's kill is
/// the attach's only one: its process group is sent nothing, and no group kill is in the `cleanup`.
///
/// Mutants: the attach builds the cgroup tree on it (`Ok`); the failure is a not-started one; the leaf is
/// not written `cgroup.kill`; the read's errno is lost; the group is killed beside the leaf.
#[cfg(target_os = "linux")]
#[skuld::test(labels = [crate::test_harness::CGROUP])]
fn an_unreadable_report_under_strongest_kills_through_the_leaf_alone() {
    let dir = tempfile::tempdir().expect("tempdir");
    let leaf_path = occupied_leaf_for_test(dir.path(), "cosca-unknown-report-leaf");
    let UnreadableAttach { steps, failure, .. } =
        fail_an_unreadable_attach(crate::containment::ContainMode::Strongest, false, &leaf_path);

    assert_eq!(steps, [], "the child's process group is sent nothing");
    assert_eq!(kill_written(&leaf_path), b"1", "the leaf is killed through");
    assert!(failure.cleanup.is_none(), "{failure:?}");
}

/// The leaf's kill is the only one a `Strongest` attach makes, so when the kernel refuses it a descendant may
/// still run, and the failure's `cleanup` says so. The attach's one warn is of the leaf left behind and does not
/// repeat the refusal. The refusal is final: only the first write is refused, so a second one would show in the
/// file.
///
/// Mutants: the refused kill is dropped; `cgroup.kill` is written again; the warn of the leaf left behind says why
/// the kill failed.
#[cfg(target_os = "linux")]
#[skuld::test(labels = [crate::test_harness::CGROUP])]
fn an_unreadable_report_under_strongest_answers_with_the_leafs_refused_kill() {
    let dir = tempfile::tempdir().expect("tempdir");
    let leaf_path = occupied_leaf_for_test(dir.path(), "cosca-unknown-report-leaf");
    crate::log_capture::install();
    let mark = crate::log_capture::mark();
    let refused = crate::containment::cgroup::fault::fail_next_kill_write();
    let UnreadableAttach { steps, failure, .. } =
        fail_an_unreadable_attach(crate::containment::ContainMode::Strongest, false, &leaf_path);
    drop(refused);

    assert_eq!(steps, [], "the child's process group is sent nothing");
    assert_eq!(cleanup_codes(&failure), [Some(libc::EIO)], "{failure:?}");
    assert_eq!(kill_written(&leaf_path), b"", "the refused write is the only one");
    let warns = crate::log_capture::warns_since(mark, "");
    assert_eq!(warns.len(), 1, "{warns:?}");
    assert!(
        warns[0].contains(&format!("{} was not removed", leaf_path.display())),
        "{warns:?}"
    );
    let refusal = std::io::Error::from_raw_os_error(libc::EIO).to_string();
    assert!(!warns[0].contains(&refusal), "the refusal is in `cleanup`: {warns:?}");
}

/// A `BestEffort` child of unknown placement may have run the program outside its leaf, in its process
/// group, so the group is killed beside the leaf, and its refused kill is the failure's `cleanup`.
///
/// Mutants: the attach degrades to the process group and removes the leaf unkilled; the child's process
/// group is not killed; a refused group kill is dropped instead of going into the `cleanup`.
#[cfg(target_os = "linux")]
#[skuld::test(labels = [crate::test_harness::CGROUP])]
fn an_unreadable_report_under_best_effort_kills_through_the_leaf_and_the_group() {
    let dir = tempfile::tempdir().expect("tempdir");
    let leaf_path = occupied_leaf_for_test(dir.path(), "cosca-unknown-report-leaf");
    let UnreadableAttach { steps, failure, .. } =
        fail_an_unreadable_attach(crate::containment::ContainMode::BestEffort, false, &leaf_path);

    assert_eq!(
        steps,
        [crate::send_log::GroupStep::Group(
            crate::send_log::Route::Pidfd,
            libc::SIGKILL
        )],
        "the child's process group is killed through its pidfd"
    );
    assert_eq!(kill_written(&leaf_path), b"1", "the leaf is killed through");
    assert_eq!(cleanup_codes(&failure), [Some(libc::EPERM)], "{failure:?}");
}

/// A `BestEffort` attach makes two kills, the group's and then the leaf's. When both are refused, both are in
/// the failure's `cleanup`, in that order, and neither is made again.
///
/// Mutants: either refusal is dropped; the leaf is killed before the group; `cgroup.kill` is written again.
#[cfg(target_os = "linux")]
#[skuld::test(labels = [crate::test_harness::CGROUP])]
fn an_unreadable_report_under_best_effort_answers_with_both_refused_kills() {
    let dir = tempfile::tempdir().expect("tempdir");
    let leaf_path = occupied_leaf_for_test(dir.path(), "cosca-unknown-report-leaf");
    let refused = crate::containment::cgroup::fault::fail_next_kill_write();
    let UnreadableAttach {
        steps,
        steps_before_leaf_kill,
        failure,
    } = fail_an_unreadable_attach(crate::containment::ContainMode::BestEffort, false, &leaf_path);
    drop(refused);

    assert_eq!(steps.len(), 1, "the group is sent one kill: {steps:?}");
    assert_eq!(
        steps_before_leaf_kill,
        Some(steps),
        "the group's kill comes before the leaf's"
    );
    assert_eq!(
        cleanup_codes(&failure),
        [Some(libc::EPERM), Some(libc::EIO)],
        "{failure:?}"
    );
    assert_eq!(kill_written(&leaf_path), b"", "the refused write is the only one");
}

/// An elevation front is sent nothing, so a `BestEffort` one of unknown placement is killed through its leaf alone:
/// a kill of its process group would end the front and orphan the program.
///
/// Mutant: the front's process group is killed as any other child's.
#[cfg(target_os = "linux")]
#[skuld::test(labels = [crate::test_harness::CGROUP])]
fn an_unreadable_report_of_a_best_effort_front_sends_its_group_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let leaf_path = occupied_leaf_for_test(dir.path(), "cosca-unknown-report-leaf");
    let UnreadableAttach { steps, failure, .. } =
        fail_an_unreadable_attach(crate::containment::ContainMode::BestEffort, true, &leaf_path);

    assert_eq!(steps, [], "the front's process group is sent nothing");
    assert_eq!(kill_written(&leaf_path), b"1", "the leaf is killed through");
    assert!(failure.cleanup.is_none(), "{failure:?}");
}

/// An empty leaf holds nothing to kill (a `BestEffort` child that runs in its group instead, a program that
/// already exited), so the failed attach removes it and makes no kill through it. A `cgroup.kill` that would be
/// refused is then no failure of the teardown: `cleanup` holds the refused group kill of a `BestEffort` root,
/// and nothing under `Strongest`.
///
/// Mutant: `cgroup.kill` is written whatever the leaf holds.
#[cfg(target_os = "linux")]
#[skuld::test(labels = [crate::test_harness::CGROUP])]
fn an_unreadable_report_with_an_empty_leaf_answers_with_no_leaf_kill() {
    let rows: [(_, &[Option<i32>]); 2] = [
        (crate::containment::ContainMode::Strongest, &[]),
        (crate::containment::ContainMode::BestEffort, &[Some(libc::EPERM)]),
    ];
    for (mode, cleanup) in rows {
        let dir = tempfile::tempdir().expect("tempdir");
        let leaf_path = dir.path().join("cosca-unknown-report-empty-leaf");
        std::fs::create_dir(&leaf_path).expect("create the leaf");

        let refused = crate::containment::cgroup::fault::fail_next_kill_write();
        let UnreadableAttach { failure, .. } = fail_an_unreadable_attach(mode, false, &leaf_path);
        drop(refused);

        assert_eq!(cleanup_codes(&failure), cleanup, "{mode:?}: {failure:?}");
        assert!(!leaf_path.exists(), "{mode:?}: the empty leaf is removed");
    }
}

/// The process group is the containment of a child that may have run the program outside a leaf: one of a
/// spawn with no leaf, in either mode, and a `BestEffort` one of unknown placement. A child the leaf provably
/// holds is the leaf's alone, and so is a `Strongest` one of unknown placement, which is in the leaf or never
/// ran the program.
///
/// Mutants: an unknown placement is taken as the leaf's in either mode, or as the group's in either; a
/// `Strongest` spawn's group is never its containment.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_child_that_may_run_outside_a_leaf_has_its_group_as_containment() {
    use crate::containment::cgroup::{CgroupLeaf, PlacementReport};
    use crate::containment::ContainMode;

    for (mode, report, group_is_containment) in [
        (ContainMode::Strongest, None, true),
        (ContainMode::Strongest, Some(PlacementReport::Placed), false),
        (ContainMode::Strongest, Some(PlacementReport::Unknown(libc::EIO)), false),
        (ContainMode::BestEffort, None, true),
        (ContainMode::BestEffort, Some(PlacementReport::Placed), false),
        (ContainMode::BestEffort, Some(PlacementReport::Unknown(libc::EIO)), true),
    ] {
        let dir = tempfile::tempdir().expect("tempdir");
        let leaf = report.map(|report| {
            let leaf_path = dir.path().join("cosca-group-leaf");
            std::fs::create_dir(&leaf_path).expect("create the leaf");
            let mut leaf = CgroupLeaf::for_test_at(leaf_path);
            leaf.record_placement(report);
            leaf
        });
        let mut prepared = super::Prepared {
            mode: Some(mode),
            is_root: true,
            cgroup_leaf: leaf,
            unplaceable: None,
            front: false,
            kernel: crate::identity::spawn_kernel(crate::identity::HostKernel),
        };
        let pidfd = crate::containment::cgroup::test_support::pidfd_of(std::process::id());
        let handle = crate::containment::cgroup::test_support::handle_of(std::process::id(), &pidfd);
        // This test's own process stands in for the child: the verdict is taken, nothing is signalled.
        prepared.settle_verdict(handle);
        assert_eq!(
            prepared.group_is_containment(),
            group_is_containment,
            "{mode:?}, {report:?}"
        );
    }
}

/// Removing a leaf the child never entered must never write `cgroup.kill`, even when the leaf
/// will not go away: whatever is in it, cosca did not put there. The leaf left behind is
/// reported. A failed write degrades under `BestEffort`; a child that sent no report fails the
/// attach, and its leaf is left alone the same way.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_degrade_never_kills_through_the_leaf() {
    crate::log_capture::install();
    for report in [ChildReport::WriteFailed, ChildReport::NotReported] {
        let dir = tempfile::tempdir().expect("tempdir");
        // A `cgroup.procs` file makes the directory non-empty, so its `rmdir` fails.
        let leaf_path = leaf_listing_another_pid(dir.path());

        let mark = crate::log_capture::mark();
        let decided = decide_for(crate::containment::ContainMode::BestEffort, &leaf_path, report);

        match (report, decided) {
            (ChildReport::WriteFailed, Ok(tree)) => {
                assert_eq!(tree.containment(), crate::containment::Containment::ProcessGroup);
            }
            (ChildReport::NotReported, Err(failure)) => assert!(failure.not_started, "{failure:?}"),
            (_, other) => panic!("not the answer for this report: {other:?}"),
        }
        assert!(
            !leaf_path.join("cgroup.kill").exists(),
            "a degrade wrote cgroup.kill: it would kill a tree cosca had just been asked to contain"
        );
        let left_behind: Vec<String> = crate::log_capture::records_since(mark, &leaf_path.to_string_lossy())
            .into_iter()
            .filter(|record| record.contains("was not removed"))
            .collect();
        assert_eq!(
            left_behind.len(),
            1,
            "the unremoved leaf is reported once: {left_behind:?}"
        );
    }
}

// kill_on_drop's reach into the containment resource =====
// See `Tree::honor_kill_on_drop`.

/// A leaf standing in for a live contained tree: occupied (so `rmdir` fails and `Drop` would
/// reach for `cgroup.kill`) and carrying an empty `cgroup.kill` to read the write back from.
#[cfg(target_os = "linux")]
fn occupied_leaf_for_test(dir: &std::path::Path, name: &str) -> std::path::PathBuf {
    let leaf_path = dir.join(name);
    std::fs::create_dir(&leaf_path).expect("create the leaf");
    std::fs::write(leaf_path.join("occupant"), "").expect("stand in for the live tree");
    std::fs::write(leaf_path.join("cgroup.kill"), b"").expect("create cgroup.kill");
    leaf_path
}

#[cfg(target_os = "linux")]
fn cgroup_tree_for_test(leaf_path: &std::path::Path) -> crate::containment::Tree {
    crate::containment::Tree::contained(crate::containment::Mechanism::Cgroup(
        crate::containment::cgroup::test_support::entered_leaf_at(leaf_path.to_path_buf()),
    ))
}

/// `kill_on_drop(false)` must disarm the cgroup leaf. Without it the handle's own teardown is
/// skipped and the leaf's `Drop` kills the tree anyway — the opposite of the opt-out.
#[cfg(target_os = "linux")]
#[skuld::test(labels = [crate::test_harness::CGROUP])]
fn kill_on_drop_false_disarms_a_cgroup_leaf() {
    let dir = tempfile::tempdir().expect("tempdir");
    let leaf_path = occupied_leaf_for_test(dir.path(), "cosca-kill-on-drop-false-leaf");

    let tree = cgroup_tree_for_test(&leaf_path);
    tree.honor_kill_on_drop(false).expect("disarm");
    drop(tree);

    assert_eq!(
        std::fs::read(leaf_path.join("cgroup.kill")).expect("read cgroup.kill"),
        b"",
        "kill_on_drop(false) opts out of the teardown; a tree it killed anyway is the opposite"
    );
}

/// The same leaf under `kill_on_drop(true)` DOES fire `cgroup.kill`, so the test above pins
/// the disarm rather than an inert path.
#[cfg(target_os = "linux")]
#[skuld::test(labels = [crate::test_harness::CGROUP])]
fn kill_on_drop_true_leaves_a_cgroup_leaf_armed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let leaf_path = occupied_leaf_for_test(dir.path(), "cosca-kill-on-drop-true-leaf");

    let tree = cgroup_tree_for_test(&leaf_path);
    tree.honor_kill_on_drop(true).expect("nothing to disarm");
    drop(tree);

    assert_eq!(
        std::fs::read(leaf_path.join("cgroup.kill")).expect("read cgroup.kill"),
        b"1",
        "the default is still a kill-on-drop teardown"
    );
}

// ===== frozen attach (Windows) =====

#[cfg(windows)]
mod frozen_attach {
    use crate::containment::dispatch::{attach, Attachment, Prepared};
    use crate::containment::windows::fault::{force_next, Step};
    use crate::containment::{ContainMode, Containment};
    use crate::error::Error;
    use crate::test_frozen::{
        assert_not_released, limit_flags, raw, release, spawn_suspended_blocker, spawn_suspended_releasable,
        InitialThread,
    };
    use windows::Win32::System::JobObjects::JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

    const ERROR_ACCESS_DENIED: u32 = 5;
    const ERROR_INVALID_HANDLE: u32 = 6;

    fn prepared(mode: Option<ContainMode>, is_root: bool, frozen: bool) -> Prepared {
        Prepared {
            mode,
            is_root,
            console: crate::containment::windows::ConsoleFacts::of(0, true),
            frozen,
            kernel: crate::identity::spawn_kernel(crate::identity::HostKernel),
        }
    }

    fn attach_suspended(child: &std::process::Child, prepared: Prepared) -> Result<Attachment, Error> {
        let crate::identity::Resolved::Found(id) = crate::identity::ProcessId::of(child.id()) else {
            panic!("the suspended child must be readable");
        };
        attach(Ok(id), raw(child), prepared).map_err(|failure| failure.cause)
    }

    /// The identity read the OS refused, as the spawn hands it to the attach.
    fn refused_identity() -> Error {
        Error::Unassessable {
            detail: "the OS refused to report the spawned child's identity".into(),
            source: None,
        }
    }

    /// A job needs no identity: a Strongest root whose identity could not be read still gets one.
    ///
    /// Mutant: the attach fails early for want of an identity, whatever the mechanism.
    #[skuld::test]
    fn attach_assigns_a_strongest_roots_job_though_its_identity_could_not_be_read() {
        let child = spawn_suspended_blocker();
        let prepared = prepared(Some(ContainMode::Strongest), true, false);

        let attachment = attach(Err(refused_identity()), raw(&child), prepared).expect("attach");

        assert_eq!(attachment.tree.containment(), Containment::JobObject);
        drop(attachment);
    }

    /// A tree walk names its tree by the root's identity, so it fails the attach with the read's error.
    ///
    /// Mutant: the attach succeeds with a tree walk that has no root.
    #[skuld::test]
    fn attach_fails_a_tree_walk_root_with_the_identity_reads_error() {
        let child = spawn_suspended_blocker();

        let err = attach(
            Err(refused_identity()),
            raw(&child),
            prepared(Some(ContainMode::TreeWalk), true, false),
        )
        .err()
        .expect("a tree walk without an identity must fail the attach")
        .cause;

        assert!(matches!(err, Error::Unassessable { source: None, .. }), "got {err:?}");
    }

    /// A frozen Strongest root is assigned its containment job and stays suspended.
    #[skuld::test]
    fn death_watch_attach_frozen_assigns_a_strongest_roots_job_and_leaves_the_thread_suspended() {
        let mut child = spawn_suspended_releasable();
        let thread = InitialThread::of(child.id());

        let attachment = attach_suspended(&child, prepared(Some(ContainMode::Strongest), true, true)).expect("attach");

        assert_eq!(attachment.tree.containment(), Containment::JobObject);
        let Some(job) = attachment.tree.job_for_test() else {
            panic!("expected a job, got {:?}", attachment.tree);
        };
        assert_ne!(
            limit_flags(job).0 & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE.0,
            0,
            "the job must kill on close: the frozen child never runs, so nothing else ends it"
        );
        assert_eq!(thread.suspend_count(), 1, "a frozen attach must not resume");
        drop(attachment);
        // The close's kill ended it. A close that killed nothing leaves a frozen child that never
        // runs, so it is released to run to its end, which `assert_not_released` rejects.
        release(&mut child, &thread);
        assert_not_released("the frozen child", child.wait().expect("reap the frozen child"));
    }

    /// A root's Job Object holds the kernel its `Prepared` carries (the same `Arc`), whether the root is
    /// frozen (`assign_held`) or resumed (`attach_job`).
    ///
    /// Mutant: either arm builds its job over a kernel other than `prepared.kernel`.
    #[skuld::test]
    fn a_job_root_holds_the_kernel_its_prepared_carries() {
        for frozen in [true, false] {
            let kernel = crate::identity::spawn_kernel(crate::identity::HostKernel);
            let mut prepared = prepared(Some(ContainMode::Strongest), true, frozen);
            prepared.kernel = std::sync::Arc::clone(&kernel);
            let child = spawn_suspended_blocker();

            let attachment = attach_suspended(&child, prepared).expect("attach");

            assert_eq!(attachment.tree.containment(), Containment::JobObject);
            assert_eq!(
                std::sync::Arc::strong_count(&kernel),
                2,
                "frozen {frozen}: the caller's and the job's, which took the `Prepared`'s"
            );
            // The close of the job kills the child, frozen or not.
            drop(attachment);
            assert_eq!(
                std::sync::Arc::strong_count(&kernel),
                1,
                "frozen {frozen}: the job held the other"
            );
        }
    }

    /// A frozen root needs its job to be held, so a failed assignment fails the attach instead of
    /// falling back to `TreeWalk`, which would leave nothing to kill it.
    #[skuld::test]
    fn attach_frozen_fails_when_the_strongest_assignment_fails_instead_of_falling_back_to_treewalk() {
        let child = spawn_suspended_blocker();
        let _forced = force_next(Step::Assign, ERROR_ACCESS_DENIED);

        let err = attach_suspended(&child, prepared(Some(ContainMode::Strongest), true, true))
            .err()
            .expect("a frozen attach with no job must fail");

        let Error::Containment { detail, .. } = &err else {
            panic!("got {err:?}");
        };
        assert_eq!(
            crate::error::first_os_code(&err),
            Some(ERROR_ACCESS_DENIED as i32),
            "{err:?}"
        );
        let os_text = std::io::Error::from_raw_os_error(ERROR_ACCESS_DENIED as i32).to_string();
        assert!(!detail.contains(&os_text), "{detail}");
    }

    /// A frozen root whose initial thread cannot be resumed fails the attach with the OS error as the
    /// source, and not in the text.
    #[skuld::test]
    fn attach_whose_resume_fails_has_the_win32_error_as_its_source() {
        let child = spawn_suspended_blocker();
        let _forced = force_next(Step::Resume, ERROR_INVALID_HANDLE);

        let err = attach_suspended(&child, prepared(Some(ContainMode::Strongest), true, false))
            .err()
            .expect("an attach whose resume fails must fail");

        let Error::Containment { detail, .. } = &err else {
            panic!("got {err:?}");
        };
        assert_eq!(
            crate::error::first_os_code(&err),
            Some(ERROR_INVALID_HANDLE as i32),
            "{err:?}"
        );
        let os_text = std::io::Error::from_raw_os_error(ERROR_INVALID_HANDLE as i32).to_string();
        assert!(!detail.contains(&os_text), "{detail}");
    }

    /// The attach of `child`, whose failure is returned whole.
    fn attach_failure_of(
        child: &std::process::Child,
        prepared: Prepared,
    ) -> crate::containment::dispatch::AttachFailure {
        let crate::identity::Resolved::Found(id) = crate::identity::ProcessId::of(child.id()) else {
            panic!("the suspended child must be readable");
        };
        attach(Ok(id), raw(child), prepared)
            .err()
            .expect("the attach was forced to fail")
    }

    /// `Strongest` (and `Session`, which Windows treats as `Strongest`) is a Job Object or an error:
    /// a failed assignment fails the attach as one that proves the program never ran, with the OS
    /// error as the source. The child is not resumed, and the failure holds the proof's suspend (count
    /// 2, the creator's and the proof's) until it is dropped, which resumes nothing: the caller ends the
    /// process while it is still frozen.
    ///
    /// Mutants: the attach resumes the child before it fails, or when the failure is dropped; it falls
    /// back to `TreeWalk`; the failure is not marked not started; the OS error is dropped or goes into
    /// the text.
    #[skuld::test]
    fn attach_fails_a_strict_root_whose_job_assignment_fails_without_resuming_it() {
        for mode in [ContainMode::Strongest, ContainMode::Session] {
            let child = spawn_suspended_blocker();
            let thread = InitialThread::of(child.id());
            let _forced = force_next(Step::Assign, ERROR_ACCESS_DENIED);

            let failure = attach_failure_of(&child, prepared(Some(mode), true, false));

            assert!(failure.not_started, "{mode:?}: the program never ran: {failure:?}");
            assert!(failure.cleanup.is_none(), "{mode:?}: {failure:?}");
            let Error::Containment { detail, .. } = &failure.cause else {
                panic!("{mode:?}: got {:?}", failure.cause);
            };
            assert!(
                detail.contains("Job Object"),
                "{mode:?}: the error names the Job: {detail}"
            );
            assert_eq!(
                crate::error::first_os_code(&failure.cause),
                Some(ERROR_ACCESS_DENIED as i32),
                "{mode:?}: {:?}",
                failure.cause
            );
            let os_text = std::io::Error::from_raw_os_error(ERROR_ACCESS_DENIED as i32).to_string();
            assert!(!detail.contains(&os_text), "{mode:?}: {detail}");
            assert_eq!(
                thread.suspend_count(),
                2,
                "{mode:?}: the child must not be resumed, and the failure holds the proof's suspend"
            );
            drop(failure);
            assert_eq!(
                thread.suspend_count(),
                2,
                "{mode:?}: dropping the failure resumes nothing"
            );
        }
    }

    /// A strict root that something resumed before the failed assignment fails the attach as one that
    /// may have started: not marked not started, nothing held, and the read's suspend undone.
    ///
    /// Mutant: the attach answers not started from the root's state before the read.
    #[skuld::test]
    fn attach_fails_a_strict_root_that_was_resumed_as_one_that_may_have_started() {
        let child = spawn_suspended_blocker();
        let thread = InitialThread::of(child.id());
        assert_eq!(thread.release_one(), 1);
        let _forced = force_next(Step::Assign, ERROR_ACCESS_DENIED);

        let failure = attach_failure_of(&child, prepared(Some(ContainMode::Strongest), true, false));

        assert!(!failure.not_started, "{failure:?}");
        assert!(failure.proven.is_none(), "{failure:?}");
        let Error::Containment { detail, .. } = &failure.cause else {
            panic!("got {:?}", failure.cause);
        };
        assert!(!detail.contains("so the program did not run"), "{detail}");
        assert_eq!(thread.suspend_count(), 0, "the read's suspend was undone");
    }

    /// `BestEffort` is the ordinary attach: it resumes, a failed assignment degrades to `TreeWalk`,
    /// and the degrade is said at `warn`, naming the Job Object and the OS error.
    ///
    /// Mutants: the degrade is silent; the warn leaves the OS error out.
    #[skuld::test]
    fn attach_under_best_effort_resumes_falls_back_to_treewalk_and_warns() {
        crate::log_capture::install();
        let child = spawn_suspended_blocker();
        let thread = InitialThread::of(child.id());
        let _forced = force_next(Step::Assign, ERROR_ACCESS_DENIED);
        let mark = crate::log_capture::mark();

        let attachment =
            attach_suspended(&child, prepared(Some(ContainMode::BestEffort), true, false)).expect("attach");

        assert_eq!(attachment.tree.containment(), Containment::TreeWalk);
        assert_eq!(thread.suspend_count(), 0, "the ordinary attach resumes the child");
        let warns = crate::log_capture::warns_since(mark, "Job Object");
        assert_eq!(warns.len(), 1, "{warns:?}");
        let os_text = std::io::Error::from_raw_os_error(ERROR_ACCESS_DENIED as i32).to_string();
        assert!(warns[0].contains(&os_text), "the warn names the OS error: {warns:?}");
    }

    /// Every shape without a cosca job of its own (`TreeWalk` root, nested member, uncontained) is
    /// left frozen and unjobbed: `attach` adds no job and keeps the containment it would report if
    /// the child were not frozen.
    #[skuld::test]
    fn attach_frozen_gives_treewalk_nested_and_uncontained_shapes_no_job_and_leaves_them_suspended() {
        let shapes = [
            (
                "treewalk root",
                Some(ContainMode::TreeWalk),
                true,
                Containment::TreeWalk,
            ),
            (
                "nested strongest member",
                Some(ContainMode::Strongest),
                false,
                Containment::Delegated,
            ),
            (
                "nested treewalk member",
                Some(ContainMode::TreeWalk),
                false,
                Containment::Delegated,
            ),
            ("uncontained", None, false, Containment::None),
        ];
        for (name, mode, is_root, expected) in shapes {
            let child = spawn_suspended_blocker();
            let thread = InitialThread::of(child.id());

            let attachment = attach_suspended(&child, prepared(mode, is_root, true)).expect(name);

            assert_eq!(attachment.tree.containment(), expected, "{name}");
            assert!(attachment.tree.job_for_test().is_none(), "{name}: no job of its own");
            assert_eq!(thread.suspend_count(), 1, "{name}: a frozen attach must not resume");
            drop(attachment);
        }
    }
}

/// The held members are every one whose identity was read, whichever call reached it: this call's walk, complete or
/// not, another call's, a separate terminate's, and one that a kill was refused. One that was never read has no
/// identity to wait by, and a settled one is held no more.
///
/// Mutants: only this call's members; only those of a complete walk; only those a walk reached, not a refused one.
#[skuld::test]
fn the_held_members_are_every_one_read_whichever_call_reached_it() {
    use super::{TreeKillOutcome, TreeKilled, Unkilled};
    use crate::containment::treewalk::{Listing, WalkToken};
    use crate::identity::{Key, ProcessId};
    // No process has these numbers.
    let ids: Vec<ProcessId> = (0..5)
        .map(|n| ProcessId::from_parts_for_test(0x7fff_fff0 + n, Key::for_test(1)))
        .collect();
    let killed = TreeKilled::default();
    assert_eq!(killed.held_members(), []);
    let refused = TreeKillOutcome::Ran(Err(Unkilled {
        members: vec![refused_member(ids[0]), member_left(7).into()],
        root: None,
        process_unread: true,
    }));
    killed
        .settle(Some(&walker()), refused)
        .answer
        .expect_err("two members were left");
    let (this, other) = (WalkToken::new(), WalkToken::new());

    let unread = Listing {
        unread: true,
        ..whole_listing(vec![ids[1]])
    };
    killed.hold(unread, Some(&this));
    killed.hold(whole_listing(vec![ids[2]]), Some(&this));
    killed.hold(whole_listing(vec![ids[3]]), Some(&other));
    killed.hold(whole_listing(vec![ids[4]]), None);

    let mut held = killed.held_members();
    held.sort_by_key(ProcessId::pid);
    assert_eq!(held, ids);
}

/// A member that a later call killed is settled, and held no more.
///
/// Mutant: the settlement keeps it for the grace.
#[skuld::test]
fn a_settled_member_is_not_among_the_held_ones() {
    use super::{TreeKillOutcome, TreeKilled};
    let (blocker, stdin) = crate::test_child::held_uncontained_blocker(false);
    let id = blocker.id().expect(crate::test_child::IDENTITY_READ);
    let killed = TreeKilled::default();
    killed.hold(whole_listing(vec![id]), None);
    assert_eq!(killed.held_members(), [id]);

    let settled = killed.settle(Some(&walker()), TreeKillOutcome::NoRoot(ROOT_PID, None));

    assert_eq!(settled.killed_again, [id], "{:?}", settled.answer);
    assert_eq!(killed.held_members(), []);
    drop(stdin);
    crate::test_child::assert_killed("the held member", blocker.wait().expect("reap the member"));
}
