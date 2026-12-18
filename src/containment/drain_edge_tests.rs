//! Whether a tree's drain edge proves its members gone ([`DrainEdge::proves_exit`]): a kill of a tree
//! already killed waits for the members the earlier kill reached wherever it does not.

#[cfg(target_os = "linux")]
use super::DrainEdge;

/// A cgroup leaf's `populated` is kernel-owned membership: its drain proves the members gone.
///
/// Mutant: the leaf's edge is advisory.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_cgroup_leafs_drain_proves_its_members_exited() {
    let dir = tempfile::tempdir().expect("tempdir");
    let leaf = crate::containment::cgroup::CgroupLeaf::for_test_at(dir.path().to_path_buf());

    assert!(DrainEdge::Cgroup(&leaf).proves_exit());
}

/// A Job's membership is kernel-owned, so its drain proves the members gone; a macOS marker's EOF is
/// advisory, for a live member can close its copy of the marker.
///
/// Mutant: the Job's edge is advisory; the marker's edge proves its members gone.
#[cfg(any(windows, target_os = "macos"))]
#[skuld::test]
fn a_job_drain_proves_its_members_exited_and_a_markers_does_not() {
    let (child, writer) = crate::test_child::held_contained_blocker(crate::Stdio::null());

    let proves = child
        .tree
        .drain_edge()
        .expect("a contained tree has an edge")
        .proves_exit();

    let expected = match child.tree.containment() {
        crate::Containment::JobObject => true,
        crate::Containment::FdMarker => false,
        other => panic!("a contained blocker here is a Job or a marker, not {other:?}"),
    };
    assert_eq!(proves, expected);
    drop(writer);
    _ = child.wait();
}
