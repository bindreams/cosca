//! What a tree's drain edge says once it has drained: whether it proves the tree empty
//! ([`DrainEdge::proves_empty`]; a kill of a tree already killed waits for the edge only where it does), and
//! what it says of its root.

#[cfg(any(target_os = "linux", target_os = "macos"))]
use super::DrainEdge;
use super::EdgeVerdict;
use crate::containment::TreeDrain;

/// What a wait answers for each verdict of its edge, with the root shown and not, and which verdicts let a sweep be
/// skipped.
///
/// Mutants: a closed marker keeps its verdict when the root was not shown; a kernel's count becomes `RootUnmarked` (a
/// root that left its cgroup leaf); a closed marker lets a sweep be skipped.
#[skuld::test]
fn only_a_closed_markers_answer_depends_on_whether_the_root_was_shown() {
    for (verdict, shown, not_shown, skips) in [
        (
            EdgeVerdict::AllMembersExited,
            TreeDrain::AllMembersExited,
            TreeDrain::AllMembersExited,
            true,
        ),
        (
            EdgeVerdict::AllMarkersClosed,
            TreeDrain::AllMarkersClosed,
            TreeDrain::RootUnmarked,
            false,
        ),
        (
            EdgeVerdict::MembersRemain,
            TreeDrain::MembersRemain,
            TreeDrain::MembersRemain,
            false,
        ),
    ] {
        assert_eq!(verdict.tree_drain(true), shown, "{verdict:?}, root shown");
        assert_eq!(verdict.tree_drain(false), not_shown, "{verdict:?}, root not shown");
        assert_eq!(verdict.permits_skipping_sweep(), skips, "{verdict:?}");
    }
}

/// A cgroup leaf's `populated` is kernel-owned membership: its drain proves the leaf empty.
///
/// Mutant: the leaf's edge is advisory.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_cgroup_leafs_drain_proves_it_empty() {
    let dir = tempfile::tempdir().expect("tempdir");
    let leaf = crate::containment::cgroup::CgroupLeaf::for_test_at(dir.path().to_path_buf());

    assert!(DrainEdge::Cgroup(&leaf).proves_empty());
}

/// A Job's membership is kernel-owned, so its drain proves the Job empty; a macOS marker's EOF is
/// advisory, for a live member can close its copy of the marker.
///
/// Mutant: the Job's edge is advisory; the marker's edge proves its tree empty.
#[cfg(any(windows, target_os = "macos"))]
#[skuld::test]
fn a_job_drain_proves_it_empty_and_a_markers_does_not() {
    let (child, writer) = crate::test_child::held_contained_blocker(crate::Stdio::null());

    let proves = child
        .tree
        .drain_edge()
        .expect("a contained tree has an edge")
        .proves_empty();

    let expected = match child.tree.containment() {
        crate::Containment::JobObject => true,
        crate::Containment::FdMarker => false,
        other => panic!("a contained blocker here is a Job or a marker, not {other:?}"),
    };
    assert_eq!(proves, expected);
    drop(writer);
    _ = child.wait();
}

/// macOS: when a marker's drain fires for a root that exits on its own, the marker's edge shows the
/// root (its exit reported, or begun: `P_WEXIT`), never taking it for one that closed its marker and
/// left the tree. macOS 14's order of the exit steps can differ from 15's (see
/// `ProcessId::exit_begun_with`); this measures it on each lane.
#[cfg(target_os = "macos")]
#[skuld::test]
fn marker_a_root_that_exits_on_its_own_is_shown_when_the_drain_fires() {
    const ROOTS: usize = 1000;
    let mut unseen = Vec::new();
    for _ in 0..ROOTS {
        let mut cmd = crate::test_child::command(crate::test_child::Console::Hidden);
        cmd.args(["true"]);
        _ = cmd.contain();
        let child = cmd.spawn().expect("spawn true");
        assert_eq!(child.containment(), crate::Containment::FdMarker);
        let edge = child.tree.drain_edge().expect("a marker has a drain edge");

        edge.wait(None).expect("the marker drains");
        let shown = edge.showed_root(&child.proc);

        if !matches!(shown, Ok(true)) {
            unseen.push((child.pid(), format!("{shown:?}")));
        }
        child.wait().expect("reap true");
    }
    assert!(
        unseen.is_empty(),
        "{} of {ROOTS} roots were not shown when the drain fired: {unseen:?}",
        unseen.len()
    );
}

/// macOS: a root that closed its marker and runs on left the tree, so the marker's edge does not show it.
///
/// Mutant: the marker's edge shows a root whose exit has not begun.
#[cfg(target_os = "macos")]
#[skuld::test]
fn marker_a_root_that_closed_its_marker_is_not_shown() {
    let (child, writer) = crate::test_child::held_unmarked_root();
    let edge = child.tree.drain_edge().expect("a marker has a drain edge");

    edge.wait(None).expect("the marker drains when the root closes it");
    let shown = edge.showed_root(&child.proc);
    drop(writer);
    child.wait().expect("reap the root");

    assert!(matches!(shown, Ok(false)), "a root that left the tree: {shown:?}");
}

/// macOS: where the marker's edge cannot read whether the root's exit has begun, it says so: a marker
/// with no root to read (made `without_root`), and one whose kernel refuses the root's read. The root
/// runs throughout, so no look sees its exit reported.
///
/// Mutant: an unreadable root is taken as shown, or as not shown.
#[cfg(target_os = "macos")]
#[skuld::test]
fn marker_a_root_whose_exit_cannot_be_read_is_unassessable() {
    use crate::containment::fdmarker::{fdmarker_tests, install, Marker};

    let (child, writer) = crate::test_child::held_contained_blocker(crate::Stdio::null());
    let id = child.id.expect("the root's identity");
    let (rootless, refused) = {
        // Each marker's pipe is made under the spawn lock, as every install is.
        let _serialize = crate::child::spawn::spawn_lock();
        let mut steps = crate::child::spawn::in_child::InChild::default();
        let host = crate::identity::spawn_kernel(crate::identity::HostKernel);
        let prepared = install(&mut steps, &[], &host).expect("install a scratch marker");
        drop(steps);
        let refused = fdmarker_tests::marker_without_holders(
            id,
            None,
            crate::identity::spawn_kernel(crate::identity::unreadable(id.pid())),
        );
        (Marker::without_root(prepared), refused)
    };

    let shown = [
        ("no root", DrainEdge::Marker(&rootless).showed_root(&child.proc)),
        ("refused", DrainEdge::Marker(&refused).showed_root(&child.proc)),
    ];
    drop(writer);
    child.wait().expect("reap the blocker");

    for (name, shown) in shown {
        assert!(
            matches!(shown, Err(crate::error::Error::Unassessable { .. })),
            "{name}: {shown:?}"
        );
    }
}

/// Windows: a process cannot leave its Job, so a Job's edge shows the root with no look at it: a running
/// root is shown.
///
/// Mutant: the Job's edge looks at the root's exit.
#[cfg(windows)]
#[skuld::test]
fn a_job_shows_its_root_with_no_look() {
    let (child, writer) = crate::test_child::held_contained_blocker(crate::Stdio::null());
    assert_eq!(child.containment(), crate::Containment::JobObject);

    let shown = child
        .tree
        .drain_edge()
        .expect("a Job has a drain edge")
        .showed_root(&child.proc);
    drop(writer);
    child.wait().expect("reap the blocker");

    assert!(matches!(shown, Ok(true)), "{shown:?}");
}
