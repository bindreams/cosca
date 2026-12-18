use super::*;
use crate::test_groups::{cgroup, unprivileged, Group};

/// [`offered_cgroup`] over an explicit `/proc/self/cgroup` read and cgroup filesystem mount.
fn offered_in(file: io::Result<String>, root: &Path) -> Result<Option<OwnCgroup>, LeafError> {
    offered_from(find_in(file, root))
}

/// An own cgroup `name` under `root`: its directory, and the `cgroup.procs` a cgroup always shows.
fn make_own_cgroup(root: &Path, name: &str) -> PathBuf {
    let own = root.join(name);
    std::fs::create_dir_all(&own).expect("create the own cgroup");
    std::fs::write(own.join("cgroup.procs"), "").expect("create cgroup.procs");
    own
}

/// What a failed leaf creation left in the own cgroup besides its `cgroup.procs`.
fn left_in(own: &Path) -> Vec<std::ffi::OsString> {
    std::fs::read_dir(own)
        .expect("read the own cgroup")
        .map(|entry| entry.expect("read an entry").file_name())
        .filter(|name| name != "cgroup.procs")
        .collect()
}

/// A host with no `/proc/self/cgroup` offers no cgroup; a read that fails any other way is an error.
#[skuld::test]
fn a_missing_proc_self_cgroup_offers_no_cgroup_and_another_read_error_is_an_error() {
    let root = tempfile::tempdir().expect("tempdir");

    let offered = offered_in(Err(io::ErrorKind::NotFound.into()), root.path());
    assert!(matches!(offered, Ok(None)), "{offered:?}");

    let offered = offered_in(Err(io::ErrorKind::PermissionDenied.into()), root.path());
    assert!(
        matches!(offered, Err(LeafError::ReadProcSelfCgroup(ref e)) if e.kind() == io::ErrorKind::PermissionDenied),
        "{offered:?}"
    );
}

/// A cgroup v1 host has no `0::` line: no cgroup is offered, and that is no error.
#[skuld::test]
fn a_file_without_a_unified_line_offers_no_cgroup() {
    let root = tempfile::tempdir().expect("tempdir");

    let offered = offered_in(
        Ok("12:cpu,cpuacct:/user\n1:name=systemd:/user\n".to_owned()),
        root.path(),
    );

    assert!(matches!(offered, Ok(None)), "{offered:?}");
}

/// The own cgroup the file names is the directory a leaf is made under.
#[skuld::test]
fn the_own_cgroup_the_file_names_is_the_directory_a_leaf_is_made_under() {
    let root = tempfile::tempdir().expect("tempdir");
    let own = make_own_cgroup(root.path(), "user.slice/session.scope");

    let offered = offered_in(Ok("0::/user.slice/session.scope\n".to_owned()), root.path());

    let Ok(Some(offered)) = offered else {
        panic!("{offered:?}");
    };
    assert_eq!(offered.dir(), own);
    assert_eq!(offered.rel_path(), "/user.slice/session.scope");
}

/// The own cgroup under a temp directory, as the file names it: a directory whose new leaf has no
/// `cgroup.kill`, as on a kernel before 5.14.
fn offered_under(root: &Path) -> Result<Option<OwnCgroup>, LeafError> {
    make_own_cgroup(root, "own");
    offered_in(Ok("0::/own\n".to_owned()), root)
}

/// An own cgroup the filesystem does not show is the host not offering it (step 1 of
/// [`leaf_if_offered`], `ENOENT`): a process group, no error.
#[skuld::test]
fn an_own_cgroup_the_filesystem_does_not_show_is_a_process_group_for_strongest() {
    let root = tempfile::tempdir().expect("tempdir");
    let offered = offered_in(Ok("0::/not/here\n".to_owned()), root.path());

    let leaf = leaf_if_offered(
        offered,
        &crate::identity::spawn_kernel(crate::identity::HostKernel),
        None,
    );

    assert!(matches!(leaf, Ok(Offer::NoCgroup)), "{leaf:?}");
}

/// An own cgroup with no `cgroup.procs` cannot be opened for the placement write: the same, and
/// no leaf is made.
#[skuld::test]
fn an_own_cgroup_without_a_cgroup_procs_is_a_process_group_for_strongest() {
    let root = tempfile::tempdir().expect("tempdir");
    std::fs::create_dir(root.path().join("own")).expect("create the own cgroup");
    let offered = offered_in(Ok("0::/own\n".to_owned()), root.path());

    let leaf = leaf_if_offered(
        offered,
        &crate::identity::spawn_kernel(crate::identity::HostKernel),
        None,
    );

    assert!(matches!(leaf, Ok(Offer::NoCgroup)), "{leaf:?}");
    assert!(left_in(&root.path().join("own")).is_empty());
}

/// A leaf with no `cgroup.procs` of its own fails the spawn, the leaf removed: `ENOENT` at the
/// leaf's `cgroup.procs` (step 3) is no refusal. A temp directory cannot show one (`cgroup.kill` is
/// the fact it lacks, which the seam supplies), and this is the one outcome that tells "went on to
/// step 3" from a refusal on a directory the mode bits bind or do not.
#[skuld::test]
fn a_leaf_whose_cgroup_procs_is_missing_fails_strongest_and_leaves_no_leaf() {
    let root = tempfile::tempdir().expect("tempdir");
    let offered = offered_under(root.path());
    crate::containment::cgroup::fault::set_force_kill_supported(true);

    let leaf = leaf_if_offered(
        offered,
        &crate::identity::spawn_kernel(crate::identity::HostKernel),
        None,
    );

    let Err(error) = leaf else {
        panic!("a leaf with no cgroup.procs must fail the spawn: {leaf:?}");
    };
    assert!(
        matches!(error, crate::error::Error::Containment { ref detail, .. } if detail.contains("cgroup.procs")),
        "{error:?}"
    );
    assert!(left_in(&root.path().join("own")).is_empty(), "the leaf is removed");
}

/// What the setup calls say of an own cgroup the mode bits bind this process on: a missing
/// permission is a refusal the kernel gives for real, so the host offers none (step 1 or 2) and no
/// leaf is left. A directory this process may write goes on to the leaf's own `cgroup.procs`, which
/// a temp directory lacks: `ENOENT` there is an error. Declares what it needs: a process the mode
/// bits bind, which root is not, so it drops the module's `cgroup` label (the lane runs as root) and
/// only the `unprivileged` group selects it.
#[skuld::test(labels = [])]
fn a_cgroup_this_process_may_not_use_is_a_process_group_for_strongest(#[fixture(unprivileged)] _group: &Group) {
    use std::os::unix::fs::PermissionsExt;

    assert!(
        !nix::unistd::geteuid().is_root(),
        "the mode bits do not bind root: run as an unprivileged user, or set COSCA_TEST_UNPRIVILEGED=0 to opt out"
    );
    // (the directory's mode, `cgroup.procs`'s mode, the host offers the cgroup)
    let cases = [
        (0o700, 0o644, true),
        // A read-only parent: `mkdir` is refused (`EACCES`).
        (0o500, 0o644, false),
        // No search: the own `cgroup.procs` cannot be reached.
        (0o600, 0o644, false),
        // The own `cgroup.procs` cannot be opened for writing.
        (0o700, 0o444, false),
    ];
    for (dir_mode, procs_mode, offered) in cases {
        let root = tempfile::tempdir().expect("tempdir");
        let own = make_own_cgroup(root.path(), "own");
        std::fs::set_permissions(own.join("cgroup.procs"), PermissionsExt::from_mode(procs_mode)).expect("chmod file");
        std::fs::set_permissions(&own, PermissionsExt::from_mode(dir_mode)).expect("chmod dir");
        crate::containment::cgroup::fault::set_force_kill_supported(true);

        let leaf = leaf_if_offered(
            offered_in(Ok("0::/own\n".to_owned()), root.path()),
            &crate::identity::spawn_kernel(crate::identity::HostKernel),
            None,
        );

        // Restored, so the temp directory can be removed.
        std::fs::set_permissions(&own, PermissionsExt::from_mode(0o700)).expect("restore dir");
        crate::containment::cgroup::fault::take_force_kill_supported();
        match (offered, &leaf) {
            (false, Ok(Offer::NoCgroup)) => {}
            (true, Err(_)) => {}
            _ => panic!("directory {dir_mode:o}, cgroup.procs {procs_mode:o}: {leaf:?}"),
        }
        assert!(
            left_in(&own).is_empty(),
            "directory {dir_mode:o}, cgroup.procs {procs_mode:o}: a leaf is left"
        );
    }
}

/// A host whose leaf shows no `cgroup.kill` (a kernel before 5.14) offers no cgroup that can kill a
/// tree: a `Strongest` spawn gets a process group, no error, and the leaf it made is removed. The
/// own cgroup's own directory could not say so: the hierarchy's root never shows `cgroup.kill`.
#[skuld::test]
fn a_leaf_without_cgroup_kill_is_a_process_group_for_strongest_and_leaves_no_leaf() {
    let root = tempfile::tempdir().expect("tempdir");
    let offered = offered_under(root.path());

    let leaf = leaf_if_offered(
        offered,
        &crate::identity::spawn_kernel(crate::identity::HostKernel),
        None,
    );

    assert!(
        matches!(leaf, Ok(Offer::NoCgroup)),
        "a process group, not an error and not a leaf"
    );
    let left = left_in(&root.path().join("own"));
    assert!(left.is_empty(), "the failed leaf is removed: {left:?}");
}

/// Every other failure to set up a cgroup the host offers fails the spawn: here the `cgroup.kill`
/// lookup fails with something other than absence.
#[skuld::test]
fn a_failed_leaf_step_other_than_a_missing_cgroup_kill_fails_strongest() {
    let root = tempfile::tempdir().expect("tempdir");
    let offered = offered_under(root.path());
    crate::containment::cgroup::fault::set_force_kill_check_errno(libc::EACCES);

    let leaf = leaf_if_offered(
        offered,
        &crate::identity::spawn_kernel(crate::identity::HostKernel),
        None,
    );

    let Err(error) = leaf else {
        panic!("a failed cgroup.kill lookup must fail the spawn");
    };
    assert!(
        matches!(error, crate::error::Error::Containment { ref detail, .. } if detail.contains("cgroup.kill")),
        "{error:?}"
    );
}

/// A leaf directory that was made but cannot be held fails the spawn with the errno the kernel
/// gave (`EMFILE`, which is no refusal), and the leaf is removed. The seam stands for an error the
/// kernel gives on demand for no real directory (`EAGAIN` of `cgroup.max.depth` is another).
#[skuld::test]
fn a_leaf_that_cannot_be_held_fails_strongest_and_leaves_no_leaf() {
    let root = tempfile::tempdir().expect("tempdir");
    let offered = offered_under(root.path());
    crate::containment::cgroup::fault::set_force_leaf_open_failure(libc::EMFILE);

    let leaf = leaf_if_offered(
        offered,
        &crate::identity::spawn_kernel(crate::identity::HostKernel),
        None,
    );

    let Err(error) = leaf else {
        panic!("a leaf that cannot be held must fail the spawn: {leaf:?}");
    };
    assert_eq!(crate::error::first_os_code(&error), Some(libc::EMFILE), "{error:?}");
    assert!(left_in(&root.path().join("own")).is_empty(), "the leaf is removed");
}

/// A host that refuses `openat2` (`ENOSYS` before 5.6 or under a seccomp filter, `EPERM` or
/// `ENODEV` under one) offers no cgroup: every step past the leaf's creation, its removal
/// included, goes through it. The hold of the new leaf is the setup call that finds out:
/// `Strongest` gets a process group, and the leaf it made is removed. The error a cgroup that was
/// asked for would get is `Unsupported` naming `openat2`. Mutants: "the leaf is held with plain
/// `openat`" (a leaf is made and kept); "a refused hold fails the spawn"; "the leaf is left behind".
#[skuld::test]
fn a_refused_openat2_offers_no_cgroup_for_strongest_and_leaves_no_leaf() {
    for (errno, _) in crate::test_seccomp::OPENAT2_REFUSALS {
        let root = tempfile::tempdir().expect("tempdir");
        crate::containment::cgroup::fault::set_force_leaf_open_failure(errno);

        let leaf = leaf_if_offered(
            offered_under(root.path()),
            &crate::identity::spawn_kernel(crate::identity::HostKernel),
            None,
        );

        assert!(
            matches!(leaf, Ok(Offer::NoCgroup)),
            "{errno}: a process group, not an error and not a leaf: {leaf:?}"
        );
        let left = left_in(&root.path().join("own"));
        assert!(left.is_empty(), "{errno}: the refused leaf is removed: {left:?}");

        crate::containment::cgroup::fault::set_force_leaf_open_failure(errno);
        let Some(own) = offered_under(root.path()).expect("offered") else {
            panic!("the own cgroup is named");
        };
        let refused = create_leaf_in(&own, &crate::identity::spawn_kernel(crate::identity::HostKernel), None)
            .map(drop)
            .expect_err("a refused hold makes no leaf");
        assert!(matches!(refused, LeafError::HoldLeafDir { .. }), "{errno}: {refused:?}");
        match refused.into_containment() {
            crate::error::Error::Unsupported { ref detail, .. } if detail.contains("openat2") => {}
            other => panic!("{errno}: Unsupported naming openat2: {other:?}"),
        }
        assert!(left_in(&root.path().join("own")).is_empty(), "{errno}: no leaf is left");
    }
}

// A host that cannot place a task =====

/// The leaves this process made that are left under `own`.
fn leaves_left_under(own: &Path) -> Vec<std::ffi::OsString> {
    let ours = format!("cosca-{}-", std::process::id());
    std::fs::read_dir(own)
        .expect("read the own cgroup")
        .map(|entry| entry.expect("read an entry").file_name())
        .filter(|name| name.to_string_lossy().starts_with(&ours))
        .collect()
}

/// `kernel` over this process's real own cgroup: `leaf_if_offered`'s answer, and the error a new
/// leaf's creation gives (`None` when it makes one, which is dropped).
fn offered_over(kernel: crate::identity::SpawnKernel) -> (Result<&'static str, String>, Option<crate::error::Error>) {
    let offered = leaf_if_offered(offered_cgroup(), &kernel, None)
        .map(|offer| match offer {
            Offer::Leaf(_) => "a leaf",
            Offer::NoCgroup => "no cgroup",
            Offer::Unplaceable(_) => "unplaceable",
        })
        .map_err(|e| format!("{e:?}"));
    let own = offered_cgroup().expect("the lane's own cgroup").expect("named");
    let created = create_leaf_in(&own, &kernel, None)
        .err()
        .map(LeafError::into_containment);
    assert!(leaves_left_under(own.dir()).is_empty(), "no leaf is left");
    (offered, created)
}

/// A host whose `/proc` hides other users' processes (`hidepid`), with no `PIDFD_GET_INFO`, still
/// offers a leaf: the check places this process, which `hidepid` never hides from itself (measured on
/// 6.12, dumpable or not), and forks no non-dumpable probe.
///
/// Mutant: the check is the front's, a forked non-dumpable probe (hidden here, so no leaf).
#[skuld::test]
fn cgroup_a_hidepid_host_without_pidfd_info_offers_a_leaf(#[fixture(cgroup)] _group: &Group) {
    let own = std::fs::read(format!("/proc/{}/cgroup", std::process::id())).expect("this process's cgroup");
    let kernel = crate::identity::FakeKernel::hidepid(&crate::identity::HostKernel)
        .on_pidfd_info(crate::identity::Support::Absent)
        .on_read(&format!("{}/cgroup", std::process::id()), Ok(&own));
    let leaf = leaf_if_offered(offered_cgroup(), &crate::identity::spawn_kernel(kernel), None);
    assert!(matches!(leaf, Ok(Offer::Leaf(_))), "{leaf:?}");
}

/// A host that gives no cgroup's id by `name_to_handle_at` (no `CONFIG_FHANDLE`, a filesystem without
/// export operations, a seccomp filter or an LSM) cannot place a task in a leaf: `Strongest` gets a
/// process group and the new leaf is removed; a leaf that was asked for is `Unsupported` naming the call.
///
/// Mutants: the leaf is offered without reading its id; a policy's `EACCES` fails the spawn.
#[skuld::test]
fn cgroup_a_host_that_gives_no_cgroup_id_offers_no_leaf(#[fixture(cgroup)] _group: &Group) {
    for errno in [libc::ENOSYS, libc::EOPNOTSUPP, libc::EPERM, libc::EACCES] {
        let (offered, created) = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    crate::test_seccomp::deny_name_to_handle_at_on_this_thread(errno);
                    offered_over(crate::identity::spawn_kernel(crate::identity::HostKernel))
                })
                .join()
                .expect("the filtered thread")
        });
        assert_eq!(offered, Ok("unplaceable"), "{errno}: a process group");
        match created {
            Some(crate::error::Error::Unsupported { ref detail, .. }) if detail.contains("name_to_handle_at") => {}
            other => panic!("{errno}: Unsupported naming name_to_handle_at: {other:?}"),
        }
    }
}

/// A host with no `PIDFD_GET_INFO` and a `/proc` of an outer pid namespace cannot place a task in a
/// leaf: no leaf is offered, and one that was asked for is `Unsupported` naming the view.
///
/// Mutant: the leaf is offered without placing a task.
#[skuld::test]
fn cgroup_a_host_with_a_foreign_proc_and_no_pidfd_info_offers_no_leaf(#[fixture(cgroup)] _group: &Group) {
    let kernel = crate::identity::FakeKernel::over(&crate::identity::HostKernel)
        .on_pidfd_info(crate::identity::Support::Absent)
        .diverged_view();
    let (offered, created) = offered_over(crate::identity::spawn_kernel(kernel));
    assert_eq!(offered, Ok("unplaceable"), "a process group");
    match created {
        Some(crate::error::Error::Unsupported { ref detail, .. }) if detail.contains("an outer pid namespace's") => {}
        other => panic!("Unsupported naming the view: {other:?}"),
    }
}

/// A host whose `/proc` cannot be checked (`fstatfs` refused by a seccomp filter or an LSM), where
/// `PIDFD_GET_INFO` is refused too, cannot place a task in a leaf: `Strongest` gets a process group,
/// and a leaf that was asked for is `Unsupported` naming the view. The filter stays: it is a state of
/// the host, not a passing failure.
///
/// Mutant: a view that cannot be established without a refusal fails the spawn, whatever its errno.
#[skuld::test]
fn cgroup_a_host_whose_proc_cannot_be_checked_offers_no_leaf(#[fixture(cgroup)] _group: &Group) {
    let (offered, created) = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                crate::test_seccomp::deny_ioctl_on_this_thread(
                    crate::identity::PIDFD_GET_INFO_VER0 as u32,
                    libc::EACCES,
                );
                crate::test_seccomp::deny_fstatfs_on_this_thread(libc::EPERM);
                offered_over(crate::identity::spawn_kernel(crate::identity::HostKernel))
            })
            .join()
            .expect("the filtered thread")
    });
    assert_eq!(offered, Ok("unplaceable"), "a process group");
    match created {
        Some(crate::error::Error::Unsupported { ref detail, .. }) if detail.contains("/proc could not be checked") => {}
        other => panic!("Unsupported naming the view: {other:?}"),
    }
}

/// A root check that fails for a reason that is no refusal (`EMFILE` opening `/proc`) fails the spawn:
/// the host may place tasks, so it is not read as one that offers no leaf. No leaf is left.
///
/// Mutant: such a check is `Unsupported`, and `Strongest` gets a process group.
#[skuld::test]
fn cgroup_a_root_check_that_cannot_open_proc_fails_the_spawn(#[fixture(cgroup)] _group: &Group) {
    let kernel = crate::identity::FakeKernel::over(&crate::identity::HostKernel)
        .on_pidfd_info(crate::identity::Support::Absent)
        .open_proc_fails(rustix::io::Errno::MFILE);
    let (offered, created) = offered_over(crate::identity::spawn_kernel(kernel));
    let offered = offered.expect_err("the spawn fails, not a process group");
    assert!(offered.starts_with("Containment"), "{offered}");
    match created {
        Some(crate::error::Error::Containment { .. }) => {}
        other => panic!("Containment with the check's error as its source: {other:?}"),
    }
}

/// A host whose filter refuses `pidfd_open` and the `clone` that makes a pidfd (`EPERM`) cannot place a
/// task in a leaf: the check's own steps fail by the host's policy, which stays. `Strongest`
/// gets a process group, and a leaf that was asked for is `Unsupported`.
///
/// Mutant: a failure of the check's fork or ask is `Io`, so the spawn fails.
#[skuld::test]
fn cgroup_a_host_whose_filter_refuses_every_pidfd_offers_no_leaf(#[fixture(cgroup)] _group: &Group) {
    let (offered, created) = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                crate::test_seccomp::deny_pidfd_open_on_this_thread(libc::EPERM);
                crate::test_seccomp::deny_pidfd_clones_on_this_thread(libc::EPERM);
                offered_over(crate::identity::spawn_kernel(crate::identity::HostKernel))
            })
            .join()
            .expect("the filtered thread")
    });
    assert_eq!(offered, Ok("unplaceable"), "a process group");
    assert!(
        matches!(created, Some(crate::error::Error::Unsupported { .. })),
        "Unsupported: {created:?}"
    );
}
