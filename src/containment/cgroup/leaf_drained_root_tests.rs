//! What a drained leaf showed of its root ([`CgroupLeaf::drain_showed_root`]), which decides whether
//! `wait_tree` waits for the root's exit report. No user space can hold the kernel between `populated 0`
//! and that report, so each row states the root's `/proc/<pid>/cgroup` (for a pid the host does not
//! have) and gives it a real pidfd that has, or has not, exited.

use std::os::fd::OwnedFd;

use super::CgroupLeaf;
use crate::child::owned::OwnedChild;
use crate::containment::cgroup::test_support::pidfd_of;
use crate::containment::drain_edge::DrainEdge;
use crate::identity::{spawn_kernel, FakeKernel, HostKernel, Support};
use crate::test_groups::{cgroup, Group};

/// A pid above any `pid_max`: no host process has it.
const STATED: u32 = 2_000_000_000;

/// A real leaf whose unified-hierarchy path is `/leaf`.
fn leaf() -> CgroupLeaf {
    let mut leaf =
        crate::containment::cgroup::try_create_leaf(&spawn_kernel(HostKernel), None).expect("create a real leaf");
    leaf.set_cgroup_path_for_test("/leaf".to_owned());
    leaf
}

/// The pidfd of a child that has exited and been reaped: it polls readable.
fn exited_pidfd() -> OwnedFd {
    let mut child = crate::test_spawn::spawn(&mut std::process::Command::new("true")).expect("spawn true");
    let pidfd = pidfd_of(child.id());
    child.wait().expect("reap true");
    pidfd
}

/// The root `STATED`, named by `pidfd`, whose kernel answers its `/proc/<pid>/cgroup` with `cgroup`
/// and gives no pidfd's cgroup id, so `/proc` places it.
fn root(cgroup: Result<&'static [u8], i32>, pidfd: OwnedFd) -> OwnedChild {
    let kernel = FakeKernel::over(&HostKernel)
        .same_view()
        .on_pidfd_info(Support::Absent)
        .on_read(&format!("{STATED}/cgroup"), cgroup);
    OwnedChild::over_pidfd(spawn_kernel(kernel), Some(STATED), pidfd, None)
}

/// What a drained leaf showed of its root, which `wait_tree` records and then waits for: a root inside
/// the leaf, or a cgroup under it, exited with the rest; one outside left the tree. One `/proc` hides
/// (`ENOENT` under `hidepid=2`, `EACCES` under `hidepid=1`) while it has not exited is counted inside, so
/// its exit is waited for; one whose placement failed because it was reaped was shown too. A read that
/// fails otherwise is the error. The live pidfd is this process's own, which never polls readable.
///
/// Mutants: a hidden root is an error (the hidden rows); a hidden root is outside (the hidden rows); the
/// root is shown wherever it is (the outside row); a failed placement is taken for an exit (the `EIO`
/// row).
#[skuld::test]
fn cgroup_a_drained_leaf_shows_its_root_while_the_root_is_in_the_tree_or_hidden(#[fixture(cgroup)] _group: &Group) {
    struct Row {
        name: &'static str,
        cgroup: Result<&'static [u8], i32>,
        exited: bool,
        shown: Option<bool>,
    }
    let rows = [
        Row {
            name: "in the leaf",
            cgroup: Ok(b"0::/leaf\n"),
            exited: false,
            shown: Some(true),
        },
        Row {
            name: "in a cgroup under the leaf",
            cgroup: Ok(b"0::/leaf/inner\n"),
            exited: false,
            shown: Some(true),
        },
        Row {
            name: "outside the leaf",
            cgroup: Ok(b"0::/elsewhere\n"),
            exited: false,
            shown: Some(false),
        },
        Row {
            name: "hidden (hidepid=2), not exited",
            cgroup: Err(libc::ENOENT),
            exited: false,
            shown: Some(true),
        },
        Row {
            name: "hidden (hidepid=1), not exited",
            cgroup: Err(libc::EACCES),
            exited: false,
            shown: Some(true),
        },
        Row {
            name: "not placed, reaped",
            cgroup: Err(libc::EIO),
            exited: true,
            shown: Some(true),
        },
        Row {
            name: "not placed, not exited",
            cgroup: Err(libc::EIO),
            exited: false,
            shown: None,
        },
    ];
    let leaf = leaf();
    for row in rows {
        let pidfd = if row.exited {
            exited_pidfd()
        } else {
            pidfd_of(std::process::id())
        };
        let root = root(row.cgroup, pidfd);

        let shown = DrainEdge::Cgroup(&leaf).showed_root(&root);

        match (shown, row.shown) {
            (Ok(got), Some(want)) => assert_eq!(got, want, "{}", row.name),
            (Err(_), None) => {}
            (got, want) => panic!("{}: {got:?}, expected {want:?}", row.name),
        }
    }
}

/// A drained leaf whose own cgroup id cannot be read places its root through `/proc`, as the leaf's
/// kill does: the root in the leaf was shown, one outside was not.
///
/// Mutant: the drain places the root only with the leaf's id, so both rows are the id read's error.
#[skuld::test]
fn cgroup_a_drained_leaf_whose_id_cannot_be_read_places_its_root_through_proc(#[fixture(cgroup)] _group: &Group) {
    let leaf = leaf();
    let _id_fails = crate::containment::cgroup::fault::fail_cgroup_id(libc::EOPNOTSUPP);
    for (cgroup, want) in [(&b"0::/leaf\n"[..], true), (&b"0::/elsewhere\n"[..], false)] {
        let root = root(Ok(cgroup), pidfd_of(std::process::id()));

        let shown = DrainEdge::Cgroup(&leaf).showed_root(&root);

        assert_eq!(
            shown.map_err(|e| crate::error::Report(&e).to_string()),
            Ok(want),
            "a root at {:?}",
            String::from_utf8_lossy(cgroup)
        );
    }
}
