//! Placing a task in a leaf's subtree by its cgroup id, and deciding before a spawn whether a front
//! can be placed. Unprivileged: the ids are forced, and the probe reads a child of this process.

use std::os::fd::{AsFd as _, OwnedFd};
use std::sync::Arc;

use super::{dying_in, front_placement, proc_names, CheckFailure, ProcPlace, Subtree, TaskKind};
use super::{ProbeEnd, SetupStep};
use crate::containment::cgroup::fault;
use crate::containment::cgroup::test_support::{alone, kill_record, FakeLeaf};
use crate::identity::{spawn_kernel, FakeKernel, HostKernel, Kernel, ProcDir, ProcOpenFailure, ReadFailure, Support};
use crate::log_capture::warns_since;
use crate::test_groups::{cgroup, pidfd_get_info, Group};
use crate::test_support::descriptors_of;

/// A cgroup id with bits above the low 32, as kernfs gives once its 32-bit counter wraps.
const HIGH: u64 = 0x1_0000_0007;

/// [`front_placement`]'s answer as the error a spawn sees.
fn placement(
    kernel: &crate::identity::SpawnKernel,
    leaf_id: impl FnOnce() -> std::io::Result<u64>,
    kind: TaskKind,
) -> Result<(), crate::error::Error> {
    front_placement(kernel, leaf_id, kind).map_err(CheckFailure::into_error)
}

fn own_pidfd() -> OwnedFd {
    rustix::process::pidfd_open(rustix::process::getpid(), rustix::process::PidfdFlags::empty()).expect("pidfd_open")
}

fn subtree(leaf_id: u64, killed: bool) -> Subtree {
    Subtree::new(
        Some(leaf_id),
        None,
        None,
        crate::containment::cgroup::Swept::default(),
        super::PlacedAtRemoval::default(),
        kill_record(killed),
    )
}

/// A subtree whose leaf directory is a stand-in, an ordinary empty directory with `stat` as its
/// `cgroup.stat` (none: `None`), with a path, so a task it cannot place is placed through `/proc`.
/// The directory is returned to outlive the subtree.
fn stand_in_subtree(stat: Option<&str>) -> (Subtree, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    // A live cgroup's file, which the walk reads to tell its root was not removed.
    std::fs::write(dir.path().join("cgroup.events"), "populated 0\n").expect("write the stand-in cgroup.events");
    if let Some(stat) = stat {
        std::fs::write(dir.path().join("cgroup.stat"), stat).expect("write the stand-in cgroup.stat");
    }
    let fd = rustix::fs::open(
        dir.path(),
        rustix::fs::OFlags::PATH | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .expect("open the stand-in leaf");
    (subtree_of(fd, crate::containment::cgroup::Swept::default()), dir)
}

/// A subtree of the leaf `fd` holds, with a path, killed through.
fn subtree_of(fd: OwnedFd, swept: crate::containment::cgroup::Swept) -> Subtree {
    Subtree::new(
        Some(HIGH),
        Some(Arc::new(fd)),
        Some("/stand-in-leaf".to_owned()),
        swept,
        super::PlacedAtRemoval::default(),
        kill_record(true),
    )
}

/// Whether `leaf` holds this process, read as a task whose pidfd's cgroup id is `id`, with `/proc`
/// hidden: only the id, the sweep's record and the walk may place it.
fn holds_hidden(leaf: &Subtree, id: u64) -> Result<bool, crate::error::Error> {
    let _id = fault::force_pidfd_cgroup_id(id);
    let hiding = FakeKernel::hidepid(&HostKernel);
    let pidfd = own_pidfd();
    leaf.holds(&hiding, std::process::id(), Some(pidfd.as_fd()))
        .and_then(ProcPlace::shown_inside)
}

/// A task is in the leaf only when all 64 bits of its cgroup id are the leaf's: an id equal in
/// its low 32 bits names another cgroup.
#[skuld::test]
fn a_subtree_compares_all_64_bits_of_a_cgroup_id() {
    let pidfd = own_pidfd();
    let pid = std::process::id();
    let leaf = subtree(HIGH, false);
    {
        let _id = fault::force_pidfd_cgroup_id(HIGH);
        assert!(leaf
            .holds(&HostKernel, pid, Some(pidfd.as_fd()))
            .and_then(ProcPlace::shown_inside)
            .expect("a forced id"));
    }
    {
        let _id = fault::force_pidfd_cgroup_id(HIGH & u64::from(u32::MAX));
        assert!(
            !leaf
                .holds(&HostKernel, pid, Some(pidfd.as_fd()))
                .and_then(ProcPlace::shown_inside)
                .expect("a forced id"),
            "an id equal only in its low 32 bits is another cgroup"
        );
    }
    let low = subtree(HIGH & u64::from(u32::MAX), false);
    let _id = fault::force_pidfd_cgroup_id(HIGH);
    assert!(!low
        .holds(&HostKernel, pid, Some(pidfd.as_fd()))
        .and_then(ProcPlace::shown_inside)
        .expect("a forced id"));
}

/// A kill reached a task only if the leaf's own kill landed: a task in the leaf whose kill failed
/// was reached by nothing.
#[skuld::test]
fn a_subtree_reached_a_task_only_once_its_kill_landed() {
    let pidfd = own_pidfd();
    let pid = std::process::id();
    let _id = fault::force_pidfd_cgroup_id(HIGH);
    assert!(subtree(HIGH, false)
        .holds(&HostKernel, pid, Some(pidfd.as_fd()))
        .and_then(ProcPlace::shown_inside)
        .expect("a forced id"));
    assert!(!subtree(HIGH, false)
        .reached_by(&HostKernel, pid, Some(pidfd.as_fd()), None)
        .and_then(ProcPlace::shown_inside)
        .expect("a forced id"));
    assert!(subtree(HIGH, true)
        .reached_by(&HostKernel, pid, Some(pidfd.as_fd()), None)
        .and_then(ProcPlace::shown_inside)
        .expect("a forced id"));
}

/// A kernel over the host's with no `PIDFD_GET_INFO`, as before 6.13: the placement asks, and a task's
/// cgroup is read through `/proc`.
fn without_pidfd_info() -> FakeKernel<'static> {
    FakeKernel::over(&HostKernel).on_pidfd_info(Support::Absent)
}

/// [`FakeKernel::hidepid`] with no `PIDFD_GET_INFO`.
fn hidepid_without_pidfd_info() -> FakeKernel<'static> {
    FakeKernel::hidepid(&HostKernel).on_pidfd_info(Support::Absent)
}

/// With `PIDFD_GET_INFO`, asked on the probe's pidfd, fronts are placeable whatever `/proc` hides: the
/// probe is ended before any `/proc` read.
///
/// Mutant: the placement goes on to the probe's `/proc` read after the kernel answered.
#[skuld::test]
fn with_pidfd_info_a_front_is_placeable_whatever_proc_hides() {
    let hiding = FakeKernel::hidepid(&HostKernel).on_pidfd_info(Support::Present(Ok(HIGH)));
    fault::take_probe_ends();
    placement(&spawn_kernel(hiding), || Ok(HIGH), TaskKind::Front).expect("placeable by a pidfd's cgroup id");
    assert_eq!(
        fault::take_probe_ends(),
        [ProbeEnd::Signal(libc::SIGKILL)],
        "the probe was ended"
    );
}

/// A first ask that answers present places the front where `/proc` does not open
/// (a seccomp profile refusing `openat2`): the probe it asks on needs no `/proc`. Where the kernel
/// has no `PIDFD_GET_INFO`, the open's error refuses the front, once the probe is ended.
///
/// Mutant: the probe needs `/proc` before the ask (the open's error refuses the front the kernel can
/// place).
#[skuld::test]
fn a_first_ask_answering_present_places_the_front_where_proc_does_not_open() {
    let unopened = |info| {
        FakeKernel::over(&HostKernel)
            .open_proc_fails(rustix::io::Errno::NOSYS)
            .on_pidfd_info(info)
    };
    fault::take_probe_ends();
    placement(
        &spawn_kernel(unopened(Support::Present(Ok(HIGH)))),
        || Ok(HIGH),
        TaskKind::Front,
    )
    .expect("placeable by a pidfd's cgroup id");
    assert_eq!(
        fault::take_probe_ends(),
        [ProbeEnd::Signal(libc::SIGKILL)],
        "the probe was ended"
    );

    let err = placement(&spawn_kernel(unopened(Support::Absent)), || Ok(HIGH), TaskKind::Front)
        .expect_err("no /proc to read the probe's cgroup through");
    assert_refused_openat2(&err, libc::ENOSYS);
    assert_eq!(
        fault::take_probe_ends(),
        [ProbeEnd::Signal(libc::SIGKILL)],
        "the probe was ended"
    );
}

/// `f`'s answer on a thread of its own under a seccomp filter `deny` installs: what a host refusing
/// that call gives.
fn on_a_filtered_thread<T: Send>(deny: impl FnOnce() + Send, f: impl FnOnce() -> T + Send) -> T {
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                deny();
                f()
            })
            .join()
            .expect("the filtered thread")
    })
}

/// A task's cgroup id is read through the pidfd the placement holds, so a host that refuses
/// `pidfd_open` (a seccomp filter) reads it as any host does.
///
/// Mutant: the kernel is asked whether it has `PIDFD_GET_INFO` on a `pidfd_open` of this process (the
/// refused open fails the read).
#[skuld::test]
fn a_placement_reads_through_its_pidfd_where_pidfd_open_is_refused() {
    let held = own_pidfd();
    let refused = on_a_filtered_thread(
        || crate::test_seccomp::deny_pidfd_open_on_this_thread(libc::EPERM),
        || super::pidfd_cgroup_id(&HostKernel, held.as_fd()).map_err(|e| e.to_string()),
    );
    let open = super::pidfd_cgroup_id(&HostKernel, held.as_fd()).expect("an unfiltered read");
    assert_eq!(refused, Ok(open));
}

/// A front is placeable on a host that refuses `pidfd_open` (a seccomp filter): the placement opens no
/// pidfd of this process. The kernel is stated to have `PIDFD_GET_INFO`, so the placement asks on its
/// probe's pidfd and reads no `/proc`.
///
/// Mutant: the kernel is asked on a `pidfd_open` of this process (the refused open is the spawn's
/// error).
#[skuld::test]
fn a_front_is_placeable_where_pidfd_open_is_refused() {
    let kernel = FakeKernel::over(&HostKernel).on_pidfd_info(Support::Present(Ok(HIGH)));
    let placement = on_a_filtered_thread(
        || crate::test_seccomp::deny_pidfd_open_on_this_thread(libc::EPERM),
        || placement(&spawn_kernel(kernel), || Ok(HIGH), TaskKind::Front).map_err(|e| format!("{e:?}")),
    );
    assert_eq!(placement, Ok(()));
}

/// Where `pidfd_open` is refused (a seccomp filter) and the kernel has no `PIDFD_GET_INFO`, a leaf's
/// root is placed through `/proc`, as after any absent ask: placeable where `/proc` is this pid
/// namespace's, and `Unsupported` naming the view where it is an outer one's.
///
/// Mutant: a refused `pidfd_open` is the check's error by itself.
#[skuld::test]
fn a_root_is_placed_through_proc_where_pidfd_open_is_refused() {
    let check = |kernel| placement(&spawn_kernel(kernel), || Ok(HIGH), TaskKind::Root).map_err(|e| format!("{e:?}"));
    let (shown, diverged) = on_a_filtered_thread(
        || crate::test_seccomp::deny_pidfd_open_on_this_thread(libc::EPERM),
        || (check(without_pidfd_info()), check(without_pidfd_info().diverged_view())),
    );
    assert_eq!(shown, Ok(()));
    let detail = diverged.expect_err("an outer pid namespace's /proc places nothing");
    assert!(detail.starts_with("Unsupported"), "{detail}");
    assert!(detail.contains("an outer pid namespace's"), "{detail}");
}

/// Where `pidfd_open` is refused, a leaf's root is still placed by `PIDFD_GET_INFO`, asked on a forked
/// probe's pidfd, which needs no `pidfd_open`: a `/proc` of an outer pid namespace does not matter. Where
/// `pidfd_open` is allowed, nothing is forked.
///
/// Mutant: a refused `pidfd_open` goes straight to `/proc` (the outer one places nothing).
#[skuld::test]
fn a_root_is_asked_on_a_probes_pidfd_where_pidfd_open_is_refused() {
    let present = || {
        FakeKernel::over(&HostKernel)
            .on_pidfd_info(Support::Present(Ok(HIGH)))
            .diverged_view()
    };
    let check = |kernel| {
        let placed = placement(&spawn_kernel(kernel), || Ok(HIGH), TaskKind::Root).map_err(|e| format!("{e:?}"));
        (placed, fault::take_probe_ends())
    };
    fault::take_probe_ends();
    let refused = on_a_filtered_thread(
        || crate::test_seccomp::deny_pidfd_open_on_this_thread(libc::EPERM),
        || check(present()),
    );
    assert_eq!(refused, (Ok(()), vec![ProbeEnd::Signal(libc::SIGKILL)]));
    assert_eq!(check(present()), (Ok(()), vec![]), "no fork where pidfd_open answers");
}

/// On a kernel with `PIDFD_GET_INFO` (6.13+) that refuses `pidfd_open`, a leaf's root is placed with a
/// `/proc` of an outer pid namespace: the kernel answers on the probe's pidfd.
///
/// Mutant: a refused `pidfd_open` goes straight to `/proc`.
#[skuld::test]
fn a_root_is_placed_by_the_kernel_where_pidfd_open_is_refused(#[fixture(pidfd_get_info)] _info: &Group) {
    let placed = on_a_filtered_thread(
        || crate::test_seccomp::deny_pidfd_open_on_this_thread(libc::EPERM),
        || {
            placement(
                &spawn_kernel(FakeKernel::over(&HostKernel).diverged_view()),
                || Ok(HIGH),
                TaskKind::Root,
            )
            .map_err(|e| format!("{e:?}"))
        },
    );
    assert_eq!(placed, Ok(()));
}

/// A Root's or a Front's `/proc` view that cannot be established for a passing reason (`EMFILE` at the
/// open, `EIO` reading `self/status`) is an `Io` error, not `Unsupported`: the host may place tasks, so
/// the check failed rather than answered. The rest of the rule is the classifier's table
/// (`check_failure_tests`).
///
/// Mutant: such a view is `Unsupported`, as a diverged one is (the host offers no leaf).
#[skuld::test]
fn a_proc_view_that_fails_for_a_passing_reason_is_an_io_error() {
    for kind in [TaskKind::Root, TaskKind::Front] {
        for kernel in [
            without_pidfd_info().open_proc_fails(rustix::io::Errno::MFILE),
            without_pidfd_info().unreadable_view(),
        ] {
            match placement(&spawn_kernel(kernel), || Ok(HIGH), kind) {
                Err(crate::error::Error::Io(_)) => {}
                other => panic!("{kind:?}: expected Io, got {other:?}"),
            }
        }
    }
}

/// A task's cgroup id is the one the kernel's answer carries: the answer is the read, with no second
/// ioctl. A reaped task's `ESRCH` is that read's error.
///
/// Mutant: the id is read by a second `PIDFD_GET_INFO` once the kernel answers that it has it (the
/// host's own id, or its `ENOTTY` before 6.13).
#[skuld::test]
fn a_tasks_cgroup_id_is_the_one_the_kernels_answer_carries() {
    let held = own_pidfd();
    let read = |answer| {
        super::pidfd_cgroup_id(&FakeKernel::over(&HostKernel).on_pidfd_info(answer), held.as_fd())
            .map_err(|e| e.raw_os_error())
    };
    assert_eq!(read(Support::Present(Ok(HIGH))), Ok(Some(HIGH)));
    assert_eq!(
        read(Support::Present(Err(rustix::io::Errno::SRCH))),
        Err(Some(libc::ESRCH))
    );
    assert_eq!(read(Support::Absent), Ok(None));
}

/// `f`'s answer on a thread whose `PIDFD_GET_INFO` is refused with `EACCES` (a seccomp profile or an
/// LSM).
fn where_pidfd_info_is_refused<T: Send>(f: impl FnOnce() -> T + Send) -> T {
    on_a_filtered_thread(
        || crate::test_seccomp::deny_ioctl_on_this_thread(crate::identity::PIDFD_GET_INFO_VER0 as u32, libc::EACCES),
        f,
    )
}

/// A host whose first `PIDFD_GET_INFO` ask is refused reads `/proc` in its place, one compound
/// placement: where `/proc` shows the probe's cgroup too, the front is placeable, by `/proc`. A
/// precondition, declared by the cgroup group: the lane runs as root, whose `CAP_SYS_PTRACE` reads a
/// non-dumpable child's cgroup through `/proc` whatever its mount options.
///
/// Mutant: a refused ask refuses the front (as before the placement was compound).
#[skuld::test]
fn cgroup_a_refused_first_pidfd_info_ask_places_the_front_through_proc(#[fixture(cgroup)] _group: &Group) {
    let refusing = FakeKernel::over(&HostKernel).on_pidfd_info(Support::Refused(rustix::io::Errno::PERM));
    placement(&spawn_kernel(refusing), || Ok(HIGH), TaskKind::Front)
        .expect("the lane's /proc shows its root every process");
}

/// A host whose first `PIDFD_GET_INFO` ask is refused, and whose `/proc` hides the probe's cgroup,
/// cannot place a front: the spawn is refused before anything is spawned, naming both the ask's refusal
/// and `hidepid`, with the `/proc` failure as its source.
///
/// Mutant: the refused ask refuses the front by itself (the detail does not name `hidepid`), or `/proc`'s
/// failure replaces the ask's refusal in the detail.
#[skuld::test]
fn a_refused_first_pidfd_info_ask_and_a_hidden_proc_refuse_the_front_naming_both() {
    let hiding = FakeKernel::hidepid(&HostKernel).on_pidfd_info(Support::Refused(rustix::io::Errno::ACCESS));
    let err = placement(&spawn_kernel(hiding), || Ok(HIGH), TaskKind::Front).expect_err("a hidden /proc refuses");
    let crate::error::Error::Unsupported { detail, .. } = &err else {
        panic!("expected Unsupported, got {err:?}")
    };
    let refused = format!(
        "PIDFD_GET_INFO was refused ({})",
        std::io::Error::from_raw_os_error(libc::EACCES)
    );
    assert!(detail.contains(&refused), "{detail}");
    assert!(detail.contains("hidepid"), "{detail}");
    assert!(detail.contains("before anything is spawned"), "{detail}");
    assert_eq!(crate::error::first_os_code(&err), Some(libc::ENOENT), "{err:?}");
}

/// Every read of a leaf is the compound, decided by its own answers: a leaf whose first read asked
/// `PIDFD_GET_INFO` and was answered as a kernel without it (a filter on that thread) places a later
/// read by the ioctl when it answers present (another thread's ask showed it).
///
/// Mutant: the first read's answer is kept (the second read is placed by `/proc`, outside the leaf).
#[skuld::test]
fn a_leaf_whose_first_read_was_answered_absent_places_a_later_read_by_the_ioctl_when_it_answers() {
    let kernel = FakeKernel::over(&HostKernel).on_pidfd_info(Support::Absent);
    let (leaf, _dir) = stand_in_subtree(None);
    let pidfd = own_pidfd();
    let pid = std::process::id();
    let first = leaf
        .holds(&kernel, pid, Some(pidfd.as_fd()))
        .and_then(ProcPlace::shown_inside);
    assert!(!first.expect("the first read is placed by /proc"));
    let _shown = kernel.state_pidfd_info(Support::Present(Ok(HIGH)));
    let second = leaf
        .holds(&kernel, pid, Some(pidfd.as_fd()))
        .and_then(ProcPlace::shown_inside);
    assert!(
        second.expect("the ioctl places the second read"),
        "the id is the leaf's"
    );
}

/// A read of a leaf whose id is known, with its ask of `PIDFD_GET_INFO` refused (a filter on this
/// thread), places the task through `/proc` in the same read.
///
/// Mutant: a refused ask is the read's error when the leaf's id is known.
#[skuld::test]
fn a_known_id_leaf_whose_pidfd_info_ask_is_refused_places_by_proc() {
    let (leaf, _dir) = stand_in_subtree(None);
    let held = own_pidfd();
    let pid = std::process::id();
    let placed = where_pidfd_info_is_refused(|| {
        leaf.holds(&HostKernel, pid, Some(held.as_fd()))
            .and_then(ProcPlace::shown_inside)
            .map_err(|e| format!("{e:?}"))
    });
    assert_eq!(placed, Ok(false), "this process is not in the stand-in leaf");
}

/// Without `PIDFD_GET_INFO`, a `/proc` that shows a process this one may not trace makes fronts
/// placeable. The probe is real: a non-dumpable child of this process, read and reaped.
///
/// A precondition, declared by the cgroup group: the lane runs as root, whose `CAP_SYS_PTRACE` reads
/// a non-dumpable child's cgroup through `/proc` whatever its mount options (`hidepid` hides it from
/// anyone else). The refusal where `/proc` hides it is tested by forcing it.
#[skuld::test]
fn cgroup_without_pidfd_info_a_proc_that_shows_untraceable_processes_places_fronts(#[fixture(cgroup)] _group: &Group) {
    placement(&spawn_kernel(without_pidfd_info()), || Ok(HIGH), TaskKind::Front)
        .expect("the lane's /proc shows its root every process");
}

/// Without `PIDFD_GET_INFO`, a `/proc` that hides a process this one may not trace refuses an
/// elevated, contained spawn, naming `hidepid`.
///
/// Mutant: the placement ignores the kernel's answer and places by a pidfd's cgroup id.
#[skuld::test]
fn without_pidfd_info_a_hidepid_proc_refuses_naming_hidepid() {
    let hiding = hidepid_without_pidfd_info();
    match placement(&spawn_kernel(hiding), || Ok(HIGH), TaskKind::Front) {
        Err(err @ crate::error::Error::Unsupported { .. }) => {
            let crate::error::Error::Unsupported { detail, .. } = &err else {
                unreachable!()
            };
            assert!(detail.contains("hidepid"), "{detail}");
            assert!(detail.contains("before anything is spawned"), "{detail}");
            assert_eq!(crate::error::first_os_code(&err), Some(libc::ENOENT), "{err:?}");
            let named = std::io::Error::from_raw_os_error(libc::ENOENT).to_string();
            assert!(!detail.contains(&named), "{detail}");
        }
        other => panic!("expected Unsupported, got {other:?}"),
    }
}

/// Without `PIDFD_GET_INFO`, a `/proc` of an outer pid namespace refuses, naming that, not
/// `hidepid`.
#[skuld::test]
fn without_pidfd_info_a_diverged_proc_view_refuses_naming_the_view() {
    let kernel = without_pidfd_info().diverged_view();
    match placement(&spawn_kernel(kernel), || Ok(HIGH), TaskKind::Front) {
        Err(crate::error::Error::Unsupported { detail, .. }) => {
            assert!(detail.contains("an outer pid namespace's"), "{detail}");
            assert!(!detail.contains("hidepid"), "{detail}");
        }
        other => panic!("expected Unsupported, got {other:?}"),
    }
}

/// The probe's socket lands on whatever descriptors are free, std's own included: with fds 0 and 1
/// closed it still reads, and still refuses where `/proc` hides. Runs in a process of its own:
/// closing 0 and 1 is process-wide. Its precondition is the cgroup group's root, as above.
#[skuld::test]
fn cgroup_the_placement_probe_answers_with_fds_0_and_1_closed(#[fixture(cgroup)] _group: &Group) {
    use crate::test_own_process::{own_process, test_path};
    use crate::test_spawn::spawn;
    use crate::test_stdio::RestoreStdio;

    let Some(done) = own_process(
        test_path!(cgroup_the_placement_probe_answers_with_fds_0_and_1_closed),
        spawn,
    ) else {
        return;
    };
    let restore = RestoreStdio::close(&done, &[0, 1]);
    let shown = placement(&spawn_kernel(without_pidfd_info()), || Ok(HIGH), TaskKind::Front);
    let hidden = placement(
        &spawn_kernel(hidepid_without_pidfd_info()),
        || Ok(HIGH),
        TaskKind::Front,
    );
    drop(restore);
    shown.expect("this test's /proc hides nothing");
    assert!(
        matches!(hidden, Err(crate::error::Error::Unsupported { .. })),
        "{hidden:?}"
    );
}

/// The probe's socket ends are kept off the std slots, as its pidfd is: with 0, 1 and 2 closed, neither
/// the parent's end nor the child's is on one, where a logger's write to stderr would land in it. Runs
/// in a process of its own: closing the std slots is process-wide.
///
/// Mutant: the socket's ends stay where the pair was made (0 and 1).
#[skuld::test]
fn the_probes_socket_ends_are_kept_off_the_std_slots() {
    use std::io::Read as _;
    use std::os::fd::AsRawFd as _;

    use crate::test_own_process::{own_process, test_path};
    use crate::test_spawn::spawn;
    use crate::test_stdio::RestoreStdio;

    let Some(done) = own_process(test_path!(the_probes_socket_ends_are_kept_off_the_std_slots), spawn) else {
        return;
    };
    let parent = rustix::process::getpid().as_raw_nonzero().get();
    let restore = RestoreStdio::close(&done, &[0, 1, 2]);
    let probe = super::fork_probe(None, parent, true, spawn_kernel(HostKernel));
    drop(restore);
    let probe = probe.expect("fork the probe");
    // The child reports once it holds only its own end.
    let mut report = [0u8; 2];
    probe.channel().read_exact(&mut report).expect("the probe reports");
    let parent_end = probe.channel().as_raw_fd();
    let child_holds: Vec<i32> = descriptors_of(probe.pid).into_keys().collect();
    probe.end().expect("end the probe");
    assert!(parent_end >= 3, "the parent's end is on {parent_end}");
    assert!(
        child_holds.iter().all(|&fd| fd >= 3),
        "the child's end is on {child_holds:?}"
    );
}

/// `cgroup.stat`'s count of removed cgroups not yet freed.
#[skuld::test]
fn dying_cgroups_are_read_from_cgroup_stat() {
    assert_eq!(dying_in("nr_descendants 0\nnr_dying_descendants 0\n"), Some(0));
    assert_eq!(
        dying_in("nr_descendants 2\nnr_dying_descendants 1\nnr_subsys_cpu 3\n"),
        Some(1)
    );
    assert_eq!(dying_in("nr_descendants 0\n"), None);
    assert_eq!(dying_in("nr_dying_descendants_x 0\n"), None);
}

/// A task in a cgroup nested under the leaf is in the subtree, found by the walk with no `/proc`.
#[skuld::test]
fn cgroup_a_task_in_a_nested_cgroup_is_found_by_the_walk(#[fixture(cgroup)] _group: &Group) {
    use crate::containment::cgroup::dir_walk_tests::{id_at, Scratch};
    let scratch = Scratch::new("reach-nested");
    let nested = id_at(&scratch.make("a/b/c"));
    scratch.make("d");
    let leaf = subtree_of(scratch.fd(), crate::containment::cgroup::Swept::default());
    assert!(holds_hidden(&leaf, nested).expect("no /proc read"));
}

/// A task in a cgroup the walk finds nowhere, under a leaf with no cgroup removed but not freed,
/// is outside it, read with no `/proc`.
#[skuld::test]
fn a_task_the_walk_finds_nowhere_is_outside() {
    let (leaf, _dir) = stand_in_subtree(Some("nr_descendants 0\nnr_dying_descendants 0\n"));
    assert!(!holds_hidden(&leaf, HIGH + 1).expect("no /proc read"));
}

/// A walk that finds nothing, but cannot show the cgroup is not one removed and not yet freed (the
/// leaf's `cgroup.stat` counts some, holds no count, or cannot be read), says so at `debug`, with the
/// cause; one that proves it says nothing. Mutant: "the unproven absence is silent".
#[skuld::test]
fn a_walk_that_finds_nothing_but_cannot_prove_it_says_why() {
    crate::log_capture::install();
    let says = "so it is not shown to be outside";
    for (stat, cause) in [
        (Some("nr_dying_descendants 2\n"), Some("2 are removed")),
        (Some("nr_descendants 0\n"), Some("an unknown number")),
        (None, Some("cgroup.stat cannot be read")),
        (Some("nr_dying_descendants 0\n"), None),
    ] {
        let (leaf, _dir) = stand_in_subtree(stat);
        let mark = crate::log_capture::mark();
        let held = holds_hidden(&leaf, HIGH + 1);
        let logs = crate::log_capture::records_since_on_current_thread(mark, says);
        match cause {
            Some(cause) => {
                held.expect_err("not shown outside, so placed through the hidden /proc");
                assert_eq!(logs.len(), 1, "{stat:?}: {logs:?}");
                assert_eq!(logs[0].0, log::Level::Debug, "{stat:?}");
                assert!(logs[0].1.contains(cause), "{stat:?}: {logs:?}");
            }
            None => {
                assert!(!held.expect("proven outside"));
                assert_eq!(logs, [], "{stat:?}");
            }
        }
    }
}

/// A task in a cgroup the sweep removed is in the subtree, once the leaf is gone too.
#[skuld::test]
fn cgroup_a_task_in_a_cgroup_the_sweep_removed_is_in_the_subtree(#[fixture(cgroup)] _group: &Group) {
    use crate::containment::cgroup::dir_walk_tests::{id_at, Scratch};
    let scratch = Scratch::new("reach-swept");
    let sub = id_at(&scratch.make("sub"));
    let leaf = crate::containment::cgroup::LeafDir::open_for_test(scratch.path());
    assert_eq!(leaf.remove_children().expect("sweep"), 1);
    leaf.rmdir().expect("remove the scratch leaf");
    let subtree = Subtree::new(
        Some(HIGH),
        Some(leaf.shared()),
        Some("/stand-in-leaf".to_owned()),
        leaf.swept(),
        super::PlacedAtRemoval::default(),
        kill_record(true),
    );
    assert!(holds_hidden(&subtree, sub).expect("no /proc read"));
}

/// A task the walk cannot place, because a cgroup under the leaf is removed but not freed, the
/// leaf's `cgroup.stat` cannot be read, or the walk itself cannot list a cgroup (the stand-in's
/// own directories are no cgroups), is placed through `/proc`, and where that is hidden, not at all.
#[skuld::test]
fn a_task_the_walk_cannot_place_is_placed_through_proc() {
    for (stat, sub) in [
        (Some("nr_dying_descendants 1\n"), false),
        (None, false),
        (Some("nr_dying_descendants 0\n"), true),
    ] {
        let (leaf, dir) = stand_in_subtree(stat);
        if sub {
            std::fs::create_dir(dir.path().join("sub")).expect("mkdir");
        }
        let err = holds_hidden(&leaf, HIGH + 1).expect_err("placed through the hidden /proc");
        let said = crate::error::said(&err);
        assert!(said.contains("maybe one under it"), "{stat:?} {sub}: {said}");
        // What `/proc` answered is the cause, with its code.
        assert_eq!(
            crate::error::first_os_code(&err),
            Some(libc::ENOENT),
            "{stat:?} {sub}: {err:?}"
        );
    }
}

/// A root `/proc` hides is outside only when its pidfd's cgroup id proves it: the leaf's id is known
/// and the walk finds the id nowhere under the leaf. Where the walk cannot tell (a cgroup under the
/// leaf removed but not freed, which may hold the root mid-exit; an unreadable `cgroup.stat`; a
/// directory the walk cannot list) or the leaf's id is unknown, it is counted inside.
///
/// Mutant: a hidden root whose pidfd gave another cgroup than the leaf's is outside, whatever the walk
/// told.
#[skuld::test]
fn a_hidden_root_is_outside_only_where_its_pidfd_proves_it() {
    let (no_dying, dying) = (Some("nr_dying_descendants 0\n"), Some("nr_dying_descendants 1\n"));
    for (row, stat, sub, leaf_id, expected) in [
        ("proven outside", no_dying, false, Some(HIGH), false),
        ("a dying cgroup", dying, false, Some(HIGH), true),
        ("no cgroup.stat", None, false, Some(HIGH), true),
        ("an unlistable cgroup", no_dying, true, Some(HIGH), true),
        ("the leaf's id unknown", no_dying, false, None, true),
    ] {
        let (stand_in, dir) = stand_in_subtree(stat);
        if sub {
            std::fs::create_dir(dir.path().join("sub")).expect("mkdir");
        }
        let leaf = Subtree::new(
            leaf_id,
            stand_in.dir.clone(),
            stand_in.path.clone(),
            crate::containment::cgroup::Swept::default(),
            super::PlacedAtRemoval::default(),
            kill_record(true),
        );
        let _id = fault::force_pidfd_cgroup_id(HIGH + 1);
        let hiding = FakeKernel::hidepid(&HostKernel);
        let pidfd = own_pidfd();

        let inside = leaf
            .holds(&hiding, std::process::id(), Some(pidfd.as_fd()))
            .map(ProcPlace::root_inside);

        assert!(matches!(inside, Ok(i) if i == expected), "{row}: {inside:?}");
    }
}

/// A task whose cgroup id is the one it had when it was found in the subtree is still where it was:
/// it is placed with no walk and no `/proc`. One whose id differs is placed as any other.
///
/// Mutant: the id seen at the listing is ignored, so every task under the leaf is walked for.
#[skuld::test]
fn a_task_still_in_the_cgroup_it_was_seen_in_is_placed_without_a_walk() {
    let (leaf, _dir) = stand_in_subtree(None);
    let _id = fault::force_pidfd_cgroup_id(HIGH + 1);
    let hiding = FakeKernel::hidepid(&HostKernel);
    let pidfd = own_pidfd();
    let pid = std::process::id();

    let (inside, by) = leaf
        .holds_seen(&hiding, pid, Some(pidfd.as_fd()), Some(HIGH + 1))
        .and_then(|(place, by)| Ok((place.shown_inside()?, by)))
        .expect("no walk and no /proc read");
    assert!(inside);
    assert_eq!(
        by,
        Some(HIGH + 1),
        "the cgroup id that placed it is named, for a listing to keep"
    );
    assert!(leaf
        .reached_by(&hiding, pid, Some(pidfd.as_fd()), Some(HIGH + 1))
        .and_then(ProcPlace::shown_inside)
        .expect("no walk and no /proc read"));
    leaf.holds_seen(&hiding, pid, Some(pidfd.as_fd()), Some(HIGH + 2))
        .and_then(|(place, by)| Ok((place.shown_inside()?, by)))
        .expect_err("a task that moved is placed by the walk, which cannot tell here");
    leaf.holds_seen(&hiding, pid, Some(pidfd.as_fd()), None)
        .and_then(|(place, by)| Ok((place.shown_inside()?, by)))
        .expect_err("a task not seen before is placed by the walk");
}

/// A task seen in a cgroup is placed by that id alone, so a leaf whose own id cannot be read (a
/// subtree with none) still places it without a walk or `/proc`; one that moved is placed through
/// `/proc`, hidden here, and so not at all.
///
/// Mutant: the shortcut is taken only when the leaf's id is known.
#[skuld::test]
fn a_task_still_in_the_cgroup_it_was_seen_in_is_placed_without_the_leafs_id() {
    let leaf = Subtree::new(
        None,
        None,
        Some("/stand-in-leaf".to_owned()),
        crate::containment::cgroup::Swept::default(),
        super::PlacedAtRemoval::default(),
        kill_record(true),
    );
    let _id = fault::force_pidfd_cgroup_id(HIGH + 1);
    let hiding = FakeKernel::hidepid(&HostKernel);
    let pidfd = own_pidfd();
    let pid = std::process::id();

    let (inside, by) = leaf
        .holds_seen(&hiding, pid, Some(pidfd.as_fd()), Some(HIGH + 1))
        .and_then(|(place, by)| Ok((place.shown_inside()?, by)))
        .expect("no walk and no /proc read");
    assert!(inside);
    assert_eq!(by, Some(HIGH + 1), "the id that placed it is named");
    assert!(leaf
        .reached_by(&hiding, pid, Some(pidfd.as_fd()), Some(HIGH + 1))
        .and_then(ProcPlace::shown_inside)
        .expect("no walk and no /proc read"));
    leaf.holds_seen(&hiding, pid, Some(pidfd.as_fd()), Some(HIGH + 2))
        .and_then(|(place, by)| Ok((place.shown_inside()?, by)))
        .expect_err("a task that moved is placed through the hidden /proc");
}

/// A task in a cgroup known to be under the leaf is placed by that id alone: a subtree with no leaf
/// id places it without a walk or `/proc`, and places one in no known cgroup through `/proc`,
/// hidden here, and so not at all.
///
/// Mutant: with no leaf id, the set of known cgroups is not asked.
#[skuld::test]
fn cgroup_a_task_in_a_known_cgroup_is_placed_without_the_leafs_id(#[fixture(cgroup)] _group: &Group) {
    use crate::containment::cgroup::dir_walk_tests::{id_at, Scratch};
    let scratch = Scratch::new("reach-known");
    let known_id = id_at(&scratch.make("a"));
    let known = crate::containment::cgroup::Swept::default();
    let (_, failure) = crate::containment::cgroup::procs_under(scratch.fd().as_fd(), &known);
    assert!(failure.is_none(), "{failure:?}");
    let leaf = Subtree::new(
        None,
        None,
        Some("/stand-in-leaf".to_owned()),
        known,
        super::PlacedAtRemoval::default(),
        kill_record(true),
    );
    let hiding = FakeKernel::hidepid(&HostKernel);
    let pidfd = own_pidfd();
    let pid = std::process::id();

    {
        let _id = fault::force_pidfd_cgroup_id(known_id);
        let (inside, by) = leaf
            .holds_seen(&hiding, pid, Some(pidfd.as_fd()), None)
            .and_then(|(place, by)| Ok((place.shown_inside()?, by)))
            .expect("no walk and no /proc read");
        assert!(inside);
        assert_eq!(by, Some(known_id), "the known cgroup's id placed it");
    }
    let _id = fault::force_pidfd_cgroup_id(known_id + 1);
    leaf.holds_seen(&hiding, pid, Some(pidfd.as_fd()), None)
        .and_then(|(place, by)| Ok((place.shown_inside()?, by)))
        .expect_err("a task in no known cgroup is placed through the hidden /proc");
}

/// A task whose cgroup the leaf's set lacks is placed by a walk even when a cgroup under the leaf has
/// an unreadable id: the walk visits the task's cgroup before the unreadable one, and finds it.
///
/// Mutant: an unreadable id anywhere under the leaf skips the walk.
#[skuld::test]
fn cgroup_a_task_is_found_by_the_walk_before_a_cgroup_whose_id_cannot_be_read(#[fixture(cgroup)] _group: &Group) {
    use crate::containment::cgroup::dir_walk_tests::{id_at, Scratch};
    use crate::containment::cgroup::WalkStep;
    let scratch = Scratch::new("reach-unreadable");
    let target = id_at(&scratch.make("a"));
    scratch.make("a/b");
    let leaf = subtree_of(scratch.fd(), crate::containment::cgroup::Swept::default());
    let _refused = fault::fail_walk_step("./a/b", WalkStep::Id, libc::EIO);

    assert!(holds_hidden(&leaf, target).expect("found by the walk, no /proc read"));
}

/// A subtree with no leaf id, asked about a task seen in a cgroup, falls through to `/proc` when its
/// pidfd's cgroup id cannot be read, as it did with no `seen`: the refusal is not the placement's
/// failure. `/proc` is hidden, so the error that comes back is `/proc`'s, not the id's.
///
/// Mutant: an unreadable pidfd id fails the placement of a task seen in a cgroup.
#[skuld::test]
fn an_unreadable_pidfd_id_places_a_seen_task_through_proc_without_the_leafs_id() {
    let leaf = Subtree::new(
        None,
        None,
        Some("/stand-in-leaf".to_owned()),
        crate::containment::cgroup::Swept::default(),
        super::PlacedAtRemoval::default(),
        kill_record(true),
    );
    let _failing = fault::fail_pidfd_info();
    let hiding = FakeKernel::hidepid(&HostKernel);
    let pidfd = own_pidfd();

    let e = leaf
        .holds_seen(&hiding, std::process::id(), Some(pidfd.as_fd()), Some(HIGH))
        .and_then(|(place, by)| Ok((place.shown_inside()?, by)))
        .expect_err("the hidden /proc places nothing");
    assert_eq!(
        crate::error::first_os_code(&e),
        Some(libc::ENOENT),
        "/proc's error, not the id's EIO: {e}"
    );
}

/// A subtree with no leaf id, asked about a task seen in a cgroup, takes `ESRCH` from the pidfd's
/// cgroup id as the task's exit, not a refusal: it propagates, so a caller reads the exit, and
/// `/proc` is not asked.
///
/// Mutant: `ESRCH` from the pidfd's id falls through to `/proc`.
#[skuld::test]
fn an_exited_task_has_no_pidfd_id_and_is_not_placed_through_proc_without_the_leafs_id() {
    let leaf = Subtree::new(
        None,
        None,
        Some("/stand-in-leaf".to_owned()),
        crate::containment::cgroup::Swept::default(),
        super::PlacedAtRemoval::default(),
        kill_record(true),
    );
    let _failing = fault::fail_pidfd_info_with(libc::ESRCH);
    let hiding = FakeKernel::hidepid(&HostKernel);
    let pidfd = own_pidfd();

    let e = leaf
        .holds_seen(&hiding, std::process::id(), Some(pidfd.as_fd()), Some(HIGH))
        .and_then(|(place, by)| Ok((place.shown_inside()?, by)))
        .expect_err("the task's exit is the answer");
    assert_eq!(
        crate::error::first_os_code(&e),
        Some(libc::ESRCH),
        "the id's ESRCH, not /proc's: {e}"
    );
}

/// The id a placement names is the one that placed the task: here the leaf's own.
#[skuld::test]
fn a_placement_by_the_leafs_own_id_names_it() {
    let _id = fault::force_pidfd_cgroup_id(HIGH);
    let pidfd = own_pidfd();

    let (inside, by) = subtree(HIGH, true)
        .holds_seen(&HostKernel, std::process::id(), Some(pidfd.as_fd()), None)
        .and_then(|(place, by)| Ok((place.shown_inside()?, by)))
        .expect("the leaf's own id");
    assert!(inside);
    assert_eq!(by, Some(HIGH), "the leaf's own id placed it");
}

/// `/proc`'s ` (deleted)` after the leaf's own path is the removed leaf or a live namesake beside
/// it: it is answered by the place recorded before the leaf's removal alone, undecidable without
/// one, and never the leaf when the task's pidfd gave another cgroup id. A path under the leaf is
/// under it either way.
#[skuld::test]
fn a_removed_leaf_is_answered_by_the_place_recorded_before_its_removal() {
    use super::names_leaf;
    let unasked = || -> Option<bool> { panic!("not asked") };
    let (leaf, deleted) = ("/a/leaf", "/a/leaf (deleted)");
    assert!(names_leaf(leaf, leaf, false, false, unasked).expect("decided"));
    assert!(names_leaf("/a/leaf/sub (deleted)", leaf, false, true, unasked).expect("decided"));
    assert!(
        names_leaf(deleted, leaf, false, false, || Some(true)).expect("decided"),
        "recorded in the leaf"
    );
    assert!(
        !names_leaf(deleted, leaf, false, false, || Some(false)).expect("decided"),
        "recorded outside"
    );
    names_leaf(deleted, leaf, false, false, || None).expect_err("no record: the leaf or its namesake");
    assert!(
        !names_leaf(deleted, leaf, false, true, unasked).expect("decided"),
        "another cgroup id"
    );
    assert!(!names_leaf("/a/leafx (deleted)", leaf, false, false, unasked).expect("decided"));
}

/// Whether a kill reached this process through `leaf`, read as a task whose `/proc/<pid>/cgroup` is `path` and
/// whose pidfd's cgroup id is `id` (`None`: a kernel without `PIDFD_GET_INFO`).
fn reached_at(leaf: &Subtree, path: &str, id: Option<u64>) -> bool {
    let info = id.map_or(Support::Absent, |id| Support::Present(Ok(id)));
    let kernel = FakeKernel::over(&HostKernel)
        .on_pidfd_info(info)
        .on_every_pid_read("cgroup", Ok(format!("0::{path}\n").as_bytes()));
    leaf.reached_by(&kernel, std::process::id(), Some(own_pidfd().as_fd()), None)
        .and_then(ProcPlace::shown_inside)
        .expect("the stated path places the task")
}

/// `/proc` prints a removed cgroup's path with ` (deleted)`, so once the leaf is gone, its path without the
/// suffix, or one under it, is a live cgroup made in its place, whether or not the kernel gives the task's cgroup id.
/// A removed cgroup under the leaf went with it: a task in one is still the leaf's. While the leaf is there, each
/// path is in it.
///
/// Mutant: the leaf's removal is not looked at, so each path is in the removed leaf.
#[skuld::test]
fn a_live_cgroup_at_a_removed_leafs_path_is_outside() {
    let rows = [
        ("/stand-in-leaf", None, false),
        ("/stand-in-leaf/sub", None, false),
        ("/stand-in-leaf/sub", Some(HIGH + 1), false),
        ("/stand-in-leaf/sub (deleted)", None, true),
    ];
    let (leaf, dir) = stand_in_subtree(None);
    for (path, id, _) in rows {
        assert!(reached_at(&leaf, path, id), "{path} {id:?}, the leaf there");
    }
    FakeLeaf::remove(dir.path());
    for (path, id, inside) in rows {
        assert_eq!(reached_at(&leaf, path, id), inside, "{path} {id:?}, the leaf removed");
    }
}

/// A leaf found gone after the task's path read plainly: the path is read once more, and ` (deleted)` in it says the
/// task was in the leaf, or in a cgroup under it, and went with it. For the leaf's own path the place recorded before
/// the leaf's removal says so.
///
/// Mutant: the second read is dropped, so the first path is taken for a live cgroup's.
#[skuld::test]
fn a_leaf_removed_after_the_tasks_path_was_read_still_holds_the_task() {
    let (leaf, dir) = stand_in_subtree(None);
    let pid = std::process::id();
    leaf.placed.record(pid, true);
    FakeLeaf::remove(dir.path());
    let file = format!("{pid}/cgroup");
    for path in ["/stand-in-leaf", "/stand-in-leaf/sub"] {
        let kernel = FakeKernel::over(&HostKernel)
            .on_pidfd_info(Support::Absent)
            .on_read(&file, Ok(format!("0::{path}\n").as_bytes()))
            .on_read_after(&file, 1, Ok(format!("0::{path} (deleted)\n").as_bytes()));

        let place = leaf.reached_by(&kernel, pid, Some(own_pidfd().as_fd()), None);

        assert!(matches!(place, Ok(ProcPlace::Names(true))), "{path}: {place:?}");
        assert_eq!(kernel.reads_of(&file), 2, "{path}");
    }
}

/// A leaf removed, and a cgroup made at its path, before the leaf is looked at: the task's path reads plainly both
/// times, so the task is in that cgroup. The leaf's path is this process's own, whose cgroup stays, and the first
/// read of it removes the stand-in.
///
/// Mutants: whether the leaf is gone is looked at before the task's path is read; the second path is judged as a live
/// leaf's.
#[skuld::test]
fn a_cgroup_made_at_the_leafs_path_before_the_leaf_is_looked_at_is_outside() {
    let (stand_in, dir) = stand_in_subtree(None);
    let own = std::fs::read_to_string("/proc/self/cgroup").expect("read this process's cgroup");
    let own = crate::containment::cgroup::parse::parse_v2_relative_path(&own).expect("a cgroup v2 host");
    let leaf = Subtree::new(
        None,
        stand_in.dir.clone(),
        Some(own.to_owned()),
        crate::containment::cgroup::Swept::default(),
        super::PlacedAtRemoval::default(),
        kill_record(true),
    );
    let removed_dir = dir.path().to_owned();
    let kernel = AfterCgroupRead {
        after: move |_| {
            if removed_dir.exists() {
                FakeLeaf::remove(&removed_dir);
            }
        },
    };

    let place = leaf.reached_by(&kernel, std::process::id(), Some(own_pidfd().as_fd()), None);

    assert!(!dir.path().exists(), "the first read removed the leaf");
    assert!(matches!(place, Ok(ProcPlace::Names(false))), "{place:?}");
}

/// The task's path is read once while the leaf is there, and once for a path that is not the leaf's, whether or not
/// the leaf is.
///
/// Mutant: the path is always read twice.
#[skuld::test]
fn a_tasks_path_is_read_once_unless_it_is_a_removed_leafs() {
    let (leaf, dir) = stand_in_subtree(None);
    let pid = std::process::id();
    let file = format!("{pid}/cgroup");
    let read_at = |path: &str| {
        let kernel = FakeKernel::over(&HostKernel)
            .on_pidfd_info(Support::Absent)
            .on_read(&file, Ok(format!("0::{path}\n").as_bytes()));
        let inside = leaf
            .reached_by(&kernel, pid, Some(own_pidfd().as_fd()), None)
            .and_then(ProcPlace::shown_inside)
            .expect("the stated path places the task");
        (inside, kernel.reads_of(&file))
    };

    assert_eq!(read_at("/stand-in-leaf"), (true, 1), "the leaf there");
    assert_eq!(read_at("/elsewhere"), (false, 1), "the leaf there");
    FakeLeaf::remove(dir.path());
    assert_eq!(read_at("/elsewhere"), (false, 1), "the leaf removed");
}

/// Only `ENOENT` says the leaf is gone: where its file cannot be opened for another reason (`ELOOP`, from a file
/// that is a link to itself), a task at its path is in it.
///
/// Mutant: any failed open says the leaf is gone.
#[skuld::test]
fn a_leaf_whose_file_cannot_be_opened_is_not_gone() {
    let (leaf, dir) = stand_in_subtree(None);
    let events = dir.path().join("cgroup.events");
    std::fs::remove_file(&events).expect("remove the stand-in cgroup.events");
    std::os::unix::fs::symlink("cgroup.events", &events).expect("link cgroup.events to itself");

    assert!(reached_at(&leaf, "/stand-in-leaf", None));
}

/// A task whose pidfd gives another cgroup id than the leaf's is not in the leaf itself, whatever its path says,
/// though the walk cannot tell (the stand-in has no `cgroup.stat`). It may be in a cgroup under the leaf.
///
/// Mutant: the leaf's own path is in the leaf whatever the pidfd's id.
#[skuld::test]
fn a_task_with_another_cgroup_id_is_not_in_the_leaf_itself() {
    let (leaf, _dir) = stand_in_subtree(None);
    assert!(!reached_at(&leaf, "/stand-in-leaf", Some(HIGH + 1)));
    assert!(reached_at(&leaf, "/stand-in-leaf/sub", Some(HIGH + 1)));
}

/// A record answers only for the task it was made for.
#[skuld::test]
fn a_recorded_place_answers_for_its_own_task_alone() {
    let placed = super::PlacedAtRemoval::default();
    assert_eq!(placed.of(7), None);
    placed.record(7, true);
    assert_eq!((placed.of(7), placed.of(8)), (Some(true), None));
    placed.clear();
    assert_eq!(placed.of(7), None);
}

/// A `/proc` that hides a process this one may not trace with `EPERM` (`hidepid=1`) refuses as one
/// that hides it with `ENOENT`.
#[skuld::test]
fn without_pidfd_info_a_hidepid_1_proc_refuses_naming_hidepid() {
    let hiding = without_pidfd_info().on_every_pid_read("cgroup", Err(libc::EPERM));
    match placement(&spawn_kernel(hiding), || Ok(HIGH), TaskKind::Front) {
        Err(crate::error::Error::Unsupported { detail, .. }) => assert!(detail.contains("hidepid"), "{detail}"),
        other => panic!("expected Unsupported, got {other:?}"),
    }
}

/// A probe child that stays dumpable proves nothing about a front: the probe's protocol failed with no
/// errno, which is a state of the host (`Unsupported`), naming that.
#[skuld::test]
fn a_probe_child_that_stays_dumpable_is_a_host_that_cannot_check() {
    let _dumpable = fault::keep_probe_dumpable();
    match placement(&spawn_kernel(without_pidfd_info()), || Ok(HIGH), TaskKind::Front) {
        Err(e @ crate::error::Error::Unsupported { .. }) => {
            let said = crate::error::Report(&e).to_string();
            assert!(said.contains("non-dumpable"), "{said}");
        }
        other => panic!("expected Unsupported, got {other:?}"),
    }
}

/// A host that gives no cgroup's id by `name_to_handle_at` (`ENOSYS` without `CONFIG_FHANDLE`,
/// `EOPNOTSUPP` without export operations, `EPERM` or `EACCES` from a seccomp filter or an LSM) gives
/// no place to compare with: the spawn is refused as unsupported, with the errno as its source, before
/// anything else. So is a handle that is not a cgroup's (`InvalidData`, no errno).
///
/// Mutant: a policy's `EACCES`, or the errno-less handle, is the spawn's I/O error.
#[skuld::test]
fn a_host_that_gives_no_cgroup_id_refuses_naming_the_errno() {
    let not_kernfs = || std::io::Error::new(std::io::ErrorKind::InvalidData, "not a cgroup's file handle");
    let errnos = [libc::ENOSYS, libc::EOPNOTSUPP, libc::EPERM, libc::EACCES];
    let failures = errnos
        .into_iter()
        .map(|errno| (format!("{errno}"), Some(errno)))
        .chain([("InvalidData".to_owned(), None)]);
    for (name, errno) in failures {
        let failure = || errno.map_or_else(not_kernfs, std::io::Error::from_raw_os_error);
        match placement(&spawn_kernel(HostKernel), || Err(failure()), TaskKind::Front) {
            Err(err @ crate::error::Error::Unsupported { .. }) => {
                let crate::error::Error::Unsupported { detail, .. } = &err else {
                    unreachable!()
                };
                assert!(!detail.contains(&failure().to_string()), "{name}: {detail}");
                assert_eq!(crate::error::first_os_code(&err), errno, "{err:?}");
                assert!(detail.contains("before anything is spawned"), "{name}: {detail}");
            }
            other => panic!("{name}: expected Unsupported, got {other:?}"),
        }
    }
}

/// A Root check whose `pidfd_open` of this process fails for a passing reason (`EMFILE`) is an I/O
/// error that names that step: no `/proc` was read.
///
/// Mutant: the error says the check was reading this process's cgroup through `/proc`.
#[skuld::test]
fn a_roots_passing_pidfd_open_failure_names_the_open() {
    let kernel = FakeKernel::over(&HostKernel).on_pidfd_open(std::process::id(), Err(rustix::io::Errno::MFILE));
    match placement(&spawn_kernel(kernel), || Ok(HIGH), TaskKind::Root) {
        Err(err @ crate::error::Error::Io(_)) => {
            let said = crate::error::said(&err);
            assert!(said.contains("pidfd of this process"), "{said}");
            assert!(!said.contains("/proc"), "{said}");
        }
        other => panic!("expected Io, got {other:?}"),
    }
}

/// A Root check whose `pidfd_open` of this process answers an errno that neither a shortage nor a
/// policy gives (`EBADF`) is an I/O error, in a debug build as in a release one: no assertion, and no
/// claim about the host.
///
/// Mutant: such an errno asserts, or is read as a host that cannot place (no leaf, no error).
#[skuld::test]
fn a_roots_pidfd_open_failing_outside_passing_and_refusing_is_an_io_error() {
    let kernel = FakeKernel::over(&HostKernel).on_pidfd_open(std::process::id(), Err(rustix::io::Errno::BADF));
    match placement(&spawn_kernel(kernel), || Ok(HIGH), TaskKind::Root) {
        Err(err @ crate::error::Error::Io(_)) => {
            assert_eq!(crate::error::first_os_code(&err), Some(libc::EBADF), "{err:?}");
        }
        other => panic!("expected Io, got {other:?}"),
    }
}

/// Any other failure to read the leaf's id is the spawn's I/O error, not a claim about the host.
#[skuld::test]
fn any_other_failure_to_read_the_leaf_id_is_an_io_error() {
    match placement(
        &spawn_kernel(HostKernel),
        || Err(std::io::Error::from_raw_os_error(libc::ENOMEM)),
        TaskKind::Front,
    ) {
        Err(crate::error::Error::Io(e)) => assert!(e.to_string().contains("leaf"), "{e}"),
        other => panic!("expected Io, got {other:?}"),
    }
}

/// A `/proc` view that could not be established fails a read of a task's cgroup with the view's error
/// as its cause, of its kind, with its OS code.
///
/// Mutant: the error keeps the view's kind and drops the error.
#[skuld::test]
fn a_task_read_through_an_unusable_view_has_the_views_error_as_its_cause() {
    let why: crate::identity::ViewUnreadable = ProcOpenFailure::opening(rustix::io::Errno::MFILE).into();
    let kind = std::io::Error::from_raw_os_error(libc::EMFILE).kind();

    let crate::error::Error::Io(err) = super::view_unreadable(7, why) else {
        panic!("a view that is no refusal is an I/O error");
    };

    assert_eq!(err.kind(), kind);
    assert_eq!(crate::error::first_os_code(&err), Some(libc::EMFILE), "{err:?}");
    assert!(err.to_string().contains("pid 7's cgroup cannot be read"), "{err}");
}

/// A kernel whose `/proc` cannot say its namespace: no `NSpid`, and pid 1's `ns/pid` fails `EPERM`
/// beside a checked directory that refuses `self/stat` (`ENOSYS`), so the view is a refusal with the
/// pid's failure beside it.
fn refused_view_kernel() -> FakeKernel<'static> {
    FakeKernel::over(&HostKernel)
        .on_read("self/status", Ok(b"Name:\tcosca\n"))
        .on_read("thread-self/ns/pid", Ok(b"pid:[4026531836]"))
        .on_read("1/ns/pid", Err(libc::EPERM))
        .on_read("self/stat", Err(libc::ENOSYS))
}

/// A refused view's error, wherever the view is read, has the refusal's whole chain below it: the
/// refusing errno and the pid failure it was met beside, not the bare errno. Mutant: "the view's source
/// is the refusing errno alone".
#[skuld::test]
fn a_refused_views_errors_carry_the_refusals_chain() {
    let said_all = |said: String| {
        for errno in [libc::ENOSYS, libc::EPERM] {
            let words = std::io::Error::from_raw_os_error(errno).to_string();
            assert!(said.contains(&words), "names {words:?}: {said}");
        }
        assert!(said.contains("1/ns/pid was refused"), "{said}");
    };
    let kernel = refused_view_kernel();

    let crate::identity::ProcView::Unassessable(why) = crate::identity::proc_view_with(&kernel) else {
        panic!("precondition: the view is refused");
    };
    said_all(crate::error::said(&super::view_unreadable(7, why)));

    let Err(unreadable) = super::probe_placement(&spawn_kernel(kernel.on_pidfd_info(Support::Absent))) else {
        panic!("a refused view reads no cgroup");
    };
    said_all(crate::error::said(
        &super::refusal(TaskKind::Front, unreadable).into_error(),
    ));
}

/// A refused view stays a refusal wherever the view is read: a task's cgroup read is an
/// `Error::Unsupported` and names the requirement, as its cgroup read's refusal is, and the probe's answer
/// is the refusal itself. Mutant: "a refused view is only an unreadable one".
#[skuld::test]
fn a_refused_view_is_a_refusal_where_it_is_read() {
    let kernel = refused_view_kernel();

    let err = proc_names(&kernel, "/leaf", None, 7, || None, false)
        .and_then(ProcPlace::shown_inside)
        .expect_err("a refused view reads no cgroup");
    assert!(matches!(err, crate::error::Error::Unsupported { .. }), "{err:?}");
    assert!(
        crate::error::said(&err).contains("cosca requires openat2"),
        "{}",
        crate::error::said(&err)
    );

    match super::probe_placement(&spawn_kernel(kernel.on_pidfd_info(Support::Absent))) {
        Err(super::Unplaced::Proc(_, super::Unreadable::Refused(refusal))) => {
            assert!(refusal.requirement().contains("requires openat2"), "{refusal:?}");
        }
        other => panic!("a refused view reads no cgroup, and is the refusal: {other:?}"),
    }
}

/// A forked probe, killed and reaped when dropped, so a probe a failing assertion would leave
/// running does not outlive the test.
struct ProbeGuard(OwnedFd);

impl Drop for ProbeGuard {
    fn drop(&mut self) {
        // Already reaped by the test: nothing to signal.
        if rustix::process::pidfd_send_signal(self.0.as_fd(), rustix::process::Signal::KILL).is_ok() {
            _ = rustix::process::waitid(
                rustix::process::WaitId::PidFd(self.0.as_fd()),
                rustix::process::WaitIdOptions::EXITED,
            );
        }
    }
}

impl ProbeGuard {
    fn of(pid: libc::pid_t) -> ProbeGuard {
        ProbeGuard(
            rustix::process::pidfd_open(
                rustix::process::Pid::from_raw(pid).expect("a positive pid"),
                rustix::process::PidfdFlags::empty(),
            )
            .expect("pidfd_open the probe"),
        )
    }
}

/// This test process's own `/proc`.
fn proc_dir() -> crate::identity::ProcDir {
    match crate::identity::proc_view_with(&crate::identity::HostKernel) {
        crate::identity::ProcView::Same(dir) => dir,
        _ => panic!("precondition: this test's /proc is its own pid namespace's"),
    }
}

/// The probe child reports that it is non-dumpable and asks to die with its parent, both before it
/// is read, and dies of `SIGKILL` once the thread that forked it has exited: a supervisor that dies
/// mid-probe leaves no process waiting for good. Mutant: "the probe sets no parent-death signal" (the
/// report names it, so the test fails by assertion before it waits for the death).
#[skuld::test]
fn the_probe_child_dies_with_the_thread_that_forked_it() {
    use std::io::Read as _;

    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
    // `move`: a failing assertion unwinds out of this closure and drops `go_tx` before the scope
    // joins the forking thread, which waits for it.
    std::thread::scope(move |scope| {
        scope.spawn(move || {
            let parent = rustix::process::getpid().as_raw_nonzero().get();
            let probe =
                super::fork_probe(Some(&proc_dir()), parent, false, spawn_kernel(HostKernel)).expect("fork the probe");
            let mut report = [0u8; 2];
            probe.channel().read_exact(&mut report).expect("the probe reports");
            // Kept past this thread's end: the child must die of its parent-death signal, which the
            // probe's own end (a kill) would pre-empt.
            ready_tx.send((probe, report)).expect("report the probe");
            // The thread ends when the test lets it go, or when the test fails and drops `go_tx`.
            _ = go_rx.recv();
        });
        let (probe, report) = ready_rx.recv().expect("the probe");
        let pidfd = ProbeGuard::of(probe.pid);
        assert_eq!(
            report,
            [0, libc::SIGKILL as u8],
            "non-dumpable, and killed with its parent"
        );
        go_tx.send(()).expect("let the forking thread end");
        let status = rustix::process::waitid(
            rustix::process::WaitId::PidFd(pidfd.0.as_fd()),
            rustix::process::WaitIdOptions::EXITED,
        )
        .expect("the probe ends with its forking thread")
        .expect("a blocking waitid returns a status");
        assert_eq!(status.terminating_signal(), Some(libc::SIGKILL));
    });
}

/// A probe whose parent is already gone when it starts (so `getppid` is no longer the pid recorded
/// before the fork) exits without reporting. Mutant: "the probe does not compare its parent".
#[skuld::test]
fn a_probe_whose_parent_is_gone_exits_without_reporting() {
    use std::io::Read as _;

    // Not this process's pid, so the child's `getppid` differs from it, as after a reparenting.
    let not_the_parent = rustix::process::getpid().as_raw_nonzero().get() + 1;
    let probe =
        super::fork_probe(Some(&proc_dir()), not_the_parent, false, spawn_kernel(HostKernel)).expect("fork the probe");
    let pidfd = ProbeGuard::of(probe.pid);
    // The child's end of the socket closes with the child: end of file, with nothing reported. One
    // read, so a probe that reports instead fails the assertion, and does not leave the read
    // waiting for the end of a probe that waits to be killed.
    let mut reported = [0u8; 2];
    let read = probe.channel().read(&mut reported).expect("read the probe's report");
    assert_eq!(read, 0, "the probe reported {reported:?}");
    let status = rustix::process::waitid(
        rustix::process::WaitId::PidFd(pidfd.0.as_fd()),
        rustix::process::WaitIdOptions::EXITED,
    )
    .expect("reap the probe")
    .expect("a blocking waitid returns a status");
    assert_eq!(status.exit_status(), Some(super::ABANDONED));
}

/// What this process's descriptor `fd` names.
fn own_descriptor(fd: &impl std::os::fd::AsRawFd) -> String {
    let target = std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd())).expect("read an own descriptor");
    target.to_string_lossy().into_owned()
}

/// Forks two probes over `proc`, the second while the first's parent end is open here, and checks each
/// child holds only its own socket end. Dumpable, so `/proc/<pid>/fd` is readable without
/// `CAP_SYS_PTRACE`.
fn assert_two_probes_hold_only_their_own(proc: Option<&ProcDir>) {
    use std::io::Read as _;

    let parent = rustix::process::getpid().as_raw_nonzero().get();
    let first = super::fork_probe(proc, parent, true, spawn_kernel(HostKernel)).expect("fork the first probe");
    let second = super::fork_probe(proc, parent, true, spawn_kernel(HostKernel)).expect("fork the second probe");
    // Each child closes what it inherited before it reports.
    let mut report = [0u8; 2];
    first
        .channel()
        .read_exact(&mut report)
        .expect("the first probe reports");
    second
        .channel()
        .read_exact(&mut report)
        .expect("the second probe reports");
    for (name, probe) in [("first", &first), ("second", &second)] {
        let held: Vec<_> = descriptors_of(probe.pid).into_values().collect();
        assert!(
            matches!(held.as_slice(), [one] if one.starts_with("socket:")),
            "the {name} probe's child holds only its end of the socket: {held:?}"
        );
        assert_ne!(
            held[0],
            own_descriptor(probe.channel()),
            "the {name} probe's child holds its parent's end"
        );
    }
    let first_parent_end = own_descriptor(first.channel());
    assert!(
        !descriptors_of(second.pid)
            .values()
            .any(|target| *target == first_parent_end),
        "the second probe's child holds the first's parent end"
    );
}

/// Two concurrent probes' children each hold only their own descriptors, so neither keeps the
/// other's parent end open. Mutant: "the child keeps the descriptors it inherited".
#[skuld::test]
fn concurrent_probes_children_each_hold_only_their_own_descriptors() {
    assert_two_probes_hold_only_their_own(Some(&proc_dir()));
}

/// The same for probes forked with no `/proc` (a first ask for `PIDFD_GET_INFO` where `/proc` does not
/// open): the child closes the rest by `close_range` alone. Mutant: "with no `/proc`, the child keeps
/// the descriptors it inherited".
#[skuld::test]
fn probes_forked_with_no_proc_hold_only_their_own_descriptors() {
    assert_two_probes_hold_only_their_own(None);
}

/// Where `close_range` answers `ENOSYS` (a kernel before 5.9, or a seccomp filter) and there is a
/// `/proc`, the child closes the rest by a walk of its `/proc/self/fd`. Mutants: "no walk after a
/// failed range" (the child exits `ABANDONED` and the probe reports nothing); "the walk closes
/// nothing" (the children keep what they inherited).
#[skuld::test]
fn probes_forked_with_a_proc_close_by_the_walk_where_close_range_is_refused() {
    on_a_filtered_thread(
        || crate::test_seccomp::deny_close_range_on_this_thread(libc::ENOSYS, None),
        || assert_two_probes_hold_only_their_own(Some(&proc_dir())),
    );
}

/// With no `/proc` there is no walk: where `close_range` is refused the probe's child fails, and the
/// placement's answer is still the `/proc` open's refusal, with the child ended and reaped. Mutants:
/// "the probe's child is not ended when the open's error returns" (no end recorded); "the refusal
/// is not the open's" (the error is not `Unsupported` naming `openat2`).
#[skuld::test]
fn a_probe_forked_with_no_proc_where_close_range_is_refused_is_refused_for_the_open_and_ended() {
    // The ends are recorded on the thread that ended the probe, the filtered one.
    let (err, ends) = on_a_filtered_thread(
        || crate::test_seccomp::deny_close_range_on_this_thread(libc::ENOSYS, None),
        || {
            fault::take_probe_ends();
            let unopened = without_pidfd_info().open_proc_fails(rustix::io::Errno::NOSYS);
            let err = placement(&spawn_kernel(unopened), || Ok(HIGH), TaskKind::Front)
                .expect_err("no /proc to read the probe's cgroup through");
            (err, fault::take_probe_ends())
        },
    );
    assert_refused_openat2(&err, libc::ENOSYS);
    // The child's own exit and the probe's kill race to end it; either is the end.
    assert!(
        matches!(
            ends[..],
            [ProbeEnd::Exit(super::ABANDONED) | ProbeEnd::Signal(libc::SIGKILL)]
        ),
        "the probe's child is ended and reaped: {ends:?}"
    );
}

/// Where `close_range` closes the first range and fails the rest, the child still walks its
/// `/proc/self/fd`: the walk's directory was opened before any range closed. Mutant: "the walk's
/// directory is opened after the ranges" (the first range closes the `/proc` handle, so the open
/// fails).
#[skuld::test]
fn probes_forked_with_a_proc_walk_after_a_close_range_that_closed_only_the_first_range() {
    use std::io::Read as _;
    use std::os::fd::AsRawFd as _;

    let proc = proc_dir();
    let parent = rustix::process::getpid().as_raw_nonzero().get();
    let proc_fd = *descriptors_of(parent)
        .iter()
        .find(|(_, names)| names.as_str() == "/proc")
        .expect("this process holds its /proc handle")
        .0;
    let unfiltered = super::fork_probe(Some(&proc), parent, true, spawn_kernel(HostKernel)).expect("fork a probe");
    let mut expected = [0u8; 2];
    unfiltered
        .channel()
        .read_exact(&mut expected)
        .expect("an unfiltered probe reports");
    let (channel_fd, held) = on_a_filtered_thread(
        || crate::test_seccomp::deny_close_range_on_this_thread(libc::EPERM, Some(0)),
        || {
            let probe = super::fork_probe(Some(&proc), parent, true, spawn_kernel(HostKernel)).expect("fork the probe");
            let mut report = [0u8; 2];
            probe.channel().read_exact(&mut report).expect("the probe reports");
            // Before the descriptors are read: a child that failed has already ended.
            assert_eq!(report, expected, "the probe reports as an unfiltered one does");
            let held: Vec<_> = descriptors_of(probe.pid).into_values().collect();
            (probe.channel().as_raw_fd(), held)
        },
    );
    assert!(
        proc_fd < channel_fd,
        "the /proc handle ({proc_fd}) is below the probe's descriptors ({channel_fd}), so the first range closes it"
    );
    assert!(
        matches!(held.as_slice(), [one] if one.starts_with("socket:")),
        "the probe's child holds only its end of the socket: {held:?}"
    );
}

/// The probe's child is killed through its box and reaped through it: one identity-checked send of
/// `SIGKILL`, and an end by that signal. Mutants: "the kill is not made" (the child then exits by
/// itself, unkilled, once released), "the kill is sent twice".
#[skuld::test]
fn the_probe_child_is_killed_through_its_pidfd() {
    let hiding = hidepid_without_pidfd_info();
    fault::take_probe_ends();
    let sends = crate::send_log::Capture::start();
    placement(&spawn_kernel(hiding), || Ok(HIGH), TaskKind::Front).expect_err("a hidden /proc refuses");
    assert_eq!(fault::take_probe_ends(), [ProbeEnd::Signal(libc::SIGKILL)]);
    let sent = sends.entries();
    assert!(
        matches!(sent[..], [(pid, crate::signal::Sig::Kill, _)] if pid > 0),
        "one kill of the probe's child, through its box: {sent:?}"
    );
}

/// Whether no child of this process holds `pid`: a probe's child that was reaped, by anyone.
fn no_child_holds(pid: libc::pid_t) -> Result<bool, rustix::io::Errno> {
    use rustix::process::{waitid, Pid, WaitId, WaitIdOptions};
    let pid = Pid::from_raw(pid).expect("a positive pid");
    match waitid(
        WaitId::Pid(pid),
        WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT,
    ) {
        Err(rustix::io::Errno::CHILD) => Ok(true),
        Err(e) => Err(e),
        Ok(_) => Ok(false),
    }
}

/// A probe's child whose kill through its pidfd is refused is released, exits by itself, and is
/// reaped through the pidfd that still names it. The failed kill is a `warn` naming the child.
/// Mutants: "the failed kill is logged below `warn`", "the child is released only by its socket's
/// close" (it then exits with another status).
#[skuld::test]
fn a_probe_child_whose_pidfd_kill_fails_is_released_and_reaped_through_its_pidfd() {
    crate::log_capture::install();
    let hiding = hidepid_without_pidfd_info();
    let _refused = crate::signal::seams::refuse_kills();
    fault::take_probe_ends();
    let sends = crate::send_log::Capture::start();
    let mark = crate::log_capture::mark();
    placement(&spawn_kernel(hiding), || Ok(HIGH), TaskKind::Front).expect_err("a hidden /proc refuses");
    let sent = sends.entries();
    let [(pid, crate::signal::Sig::Kill, _)] = sent[..] else {
        panic!("the probe's child was sent one kill: {sent:?}")
    };
    let pid = pid as libc::pid_t;
    assert_eq!(fault::take_probe_ends(), [ProbeEnd::Exit(super::RELEASED)]);
    let warns = warns_since(mark, "");
    assert!(
        warns.iter().any(|w| w.contains(&format!("child {pid}"))),
        "a warn names the probe's child {pid}: {warns:?}"
    );
    assert_eq!(no_child_holds(pid), Ok(true), "the probe's child {pid} is left");
}

/// A failed kill of one probe's child is not held up by a second probe's child forked while the
/// first's parent end was open in this process: the first child is released and reaped, while the
/// second still runs. Mutant: "the child keeps the descriptors it inherited, and is released only by
/// its socket's close" (the first's reap would then wait on the second child).
#[skuld::test]
fn a_failed_kill_of_one_probe_is_not_stalled_by_another_probes_child() {
    use std::io::Read as _;

    let refused = crate::signal::seams::refuse_kills();
    let second = std::sync::Arc::new(std::sync::Mutex::new(None));
    // Forked once the first probe's child has reported and its cgroup is read, so the first's parent
    // end is open in this process.
    let kernel = AfterCgroupRead {
        after: {
            let second = std::sync::Arc::clone(&second);
            move |_| {
                let parent = rustix::process::getpid().as_raw_nonzero().get();
                let probe = super::fork_probe(Some(&proc_dir()), parent, false, spawn_kernel(HostKernel))
                    .expect("fork the second probe");
                let mut report = [0u8; 2];
                probe
                    .channel()
                    .read_exact(&mut report)
                    .expect("the second probe reports");
                *second.lock().expect("lock") = Some(probe);
            }
        },
    };
    fault::take_probe_ends();
    // Its verdict is not the point.
    drop(placement(&spawn_kernel(kernel), || Ok(HIGH), TaskKind::Front));
    assert_eq!(fault::take_probe_ends(), [ProbeEnd::Exit(super::RELEASED)]);
    drop(refused);
    let second = second.lock().expect("lock").take().expect("the second probe forked");
    let pid = second.pid;
    assert_eq!(
        no_child_holds(pid),
        Ok(false),
        "the second probe's child {pid} still runs"
    );
    second.end().expect("end the second probe");
    assert_eq!(fault::take_probe_ends(), [ProbeEnd::Signal(libc::SIGKILL)]);
}

/// `SIGCHLD` set to `SIG_IGN` while the guard lives: the kernel reaps every child of this process
/// as it exits, as on a host that ignores `SIGCHLD`.
struct SigchldIgnored(nix::sys::signal::SigAction);

fn ignore_sigchld() -> SigchldIgnored {
    use nix::sys::signal::{sigaction, SaFlags, SigAction, SigHandler, SigSet, Signal};
    let ignore = SigAction::new(SigHandler::SigIgn, SaFlags::empty(), SigSet::empty());
    // SAFETY: installs no handler; the callers run [`alone`], so no other test shares the process.
    SigchldIgnored(unsafe { sigaction(Signal::SIGCHLD, &ignore) }.expect("ignore SIGCHLD"))
}

impl Drop for SigchldIgnored {
    fn drop(&mut self) {
        // SAFETY: restores the disposition `ignore_sigchld` saved.
        _ = unsafe { nix::sys::signal::sigaction(nix::sys::signal::Signal::SIGCHLD, &self.0) };
    }
}

/// A probe's child the kernel reaps itself (`SIGCHLD` ignored) is gone, not a failure: the reap's
/// `ECHILD` keeps the verdict already read, here that `/proc` hides the child. Mutant: "`ECHILD` at
/// the reap fails the probe" (the spawn's error is then `Io`, not the refusal). Run [`alone`]: the
/// disposition is process-wide.
#[skuld::test]
fn a_probe_child_reaped_by_an_ignored_sigchld_keeps_the_verdict() {
    if !alone("containment::cgroup::reach::reach_tests::a_probe_child_reaped_by_an_ignored_sigchld_keeps_the_verdict") {
        return;
    }
    let _ignored = ignore_sigchld();
    let hiding = hidepid_without_pidfd_info();
    fault::take_probe_ends();
    let err = placement(&spawn_kernel(hiding), || Ok(HIGH), TaskKind::Front).expect_err("a hidden /proc refuses");
    assert!(matches!(err, crate::error::Error::Unsupported { .. }), "{err:?}");
    assert_eq!(fault::take_probe_ends(), [ProbeEnd::Elsewhere]);
}

/// A probe's child that dies before it reports, with `SIGCHLD` ignored, is reaped by the kernel as it
/// exits: the probe's error and the record of its reap say so, and do not blame another reaper
/// alone. Mutant: "the words name only another reaper". Run [`alone`]: the disposition is
/// process-wide.
#[skuld::test]
fn a_probe_child_that_dies_early_with_sigchld_ignored_says_so() {
    if !alone("containment::cgroup::reach::reach_tests::a_probe_child_that_dies_early_with_sigchld_ignored_says_so") {
        return;
    }
    crate::log_capture::install();
    let _ignored = ignore_sigchld();
    let _no_dir = fault::fail_probe_setup(SetupStep::OpenFdDir, libc::EMFILE);
    fault::take_probe_ends();
    let mark = crate::log_capture::mark();
    let err = placement(&spawn_kernel(without_pidfd_info()), || Ok(HIGH), TaskKind::Front)
        .expect_err("the probe's child is gone");
    assert_eq!(fault::take_probe_ends().last(), Some(&ProbeEnd::Elsewhere));
    assert!(
        crate::error::said(&err).contains("SIGCHLD"),
        "the error names the ignored SIGCHLD: {err:?}"
    );
    let records = crate::log_capture::records_since_on_current_thread(mark, "was reaped by another reaper");
    assert!(
        records.iter().any(|(_, record)| record.contains("SIGCHLD")),
        "the record names the ignored SIGCHLD: {records:?}"
    );
}

/// A [`Kernel`] over the host's that, once it has read a probe child's `<pid>/cgroup`, runs `after`
/// with the child's pid: the one point where a test acts while the probe's child is live, its
/// parent end open, and its verdict read but not confirmed or ended. It has no `PIDFD_GET_INFO`, so
/// the placement probes.
struct AfterCgroupRead<F> {
    after: F,
}

impl<F: Fn(libc::pid_t) + Sync> Kernel for AfterCgroupRead<F> {
    fn pidfd_open(
        &self,
        target: rustix::process::Pid,
        flags: rustix::process::PidfdFlags,
    ) -> Result<OwnedFd, rustix::io::Errno> {
        HostKernel.pidfd_open(target, flags)
    }

    fn pidfs_ino(&self, fd: std::os::fd::BorrowedFd<'_>) -> Result<Option<u64>, rustix::io::Errno> {
        HostKernel.pidfs_ino(fd)
    }

    fn host_pidfs(&self, fd: std::os::fd::BorrowedFd<'_>) -> Result<bool, rustix::io::Errno> {
        HostKernel.host_pidfs(fd)
    }

    fn pidfs_kept(&self) -> Option<bool> {
        HostKernel.pidfs_kept()
    }

    fn open_proc(&self) -> Result<ProcDir, ProcOpenFailure> {
        HostKernel.open_proc()
    }

    fn read(&self, dir: &ProcDir, path: &str) -> Result<Vec<u8>, ReadFailure> {
        let read = HostKernel.read(dir, path);
        if let Some(pid) = path.strip_suffix("/cgroup").and_then(|pid| pid.parse().ok()) {
            (self.after)(pid);
        }
        read
    }

    fn read_link(&self, dir: &ProcDir, path: &str) -> Result<Vec<u8>, ReadFailure> {
        HostKernel.read_link(dir, path)
    }

    fn pids(&self, dir: &ProcDir) -> Result<Vec<u32>, ReadFailure> {
        HostKernel.pids(dir)
    }

    fn tids(&self, dir: &ProcDir, pid: u32) -> Result<Vec<u32>, ReadFailure> {
        HostKernel.tids(dir, pid)
    }

    fn signal_probe(&self, target: rustix::process::Pid) -> Result<(), rustix::io::Errno> {
        HostKernel.signal_probe(target)
    }

    fn peek(&self, pidfd: std::os::fd::BorrowedFd<'_>) -> Result<Option<crate::identity::Record>, rustix::io::Errno> {
        HostKernel.peek(pidfd)
    }

    fn consume(
        &self,
        pidfd: std::os::fd::BorrowedFd<'_>,
    ) -> Result<Option<crate::identity::Record>, rustix::io::Errno> {
        HostKernel.consume(pidfd)
    }

    fn pidfd_info(&self, _pidfd: std::os::fd::BorrowedFd<'_>) -> crate::identity::Support {
        crate::identity::Support::Absent
    }

    fn send_with_group_flag(
        &self,
        flagged: &mut dyn FnMut() -> crate::identity::GroupSent,
    ) -> Option<crate::identity::GroupSent> {
        HostKernel.send_with_group_flag(flagged)
    }
}

/// A probe's child that exits after its cgroup is read, before the probe confirms through its pidfd
/// that the read named it, is reported as having exited by then, and gives no verdict from the
/// read. Mutant: "the probe does not confirm" (the read stands, and the probe answers with its
/// verdict).
#[skuld::test]
fn a_probe_child_that_exits_before_the_read_is_confirmed_is_reported_gone() {
    let killed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let kernel = AfterCgroupRead {
        after: {
            let killed = std::sync::Arc::clone(&killed);
            move |pid| {
                // SAFETY: `pid` is this test's own unreaped child.
                assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0, "kill the probe's child");
                // Waits for the exit itself, and leaves the zombie for the probe's reap.
                rustix::process::waitid(
                    rustix::process::WaitId::Pid(rustix::process::Pid::from_raw(pid).expect("a positive pid")),
                    rustix::process::WaitIdOptions::EXITED | rustix::process::WaitIdOptions::NOWAIT,
                )
                .expect("wait for the probe's child to exit");
                killed.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        },
    };
    fault::take_probe_ends();
    let err = placement(&spawn_kernel(kernel), || Ok(HIGH), TaskKind::Front).expect_err("the probe's child is gone");
    assert!(
        killed.load(std::sync::atomic::Ordering::SeqCst),
        "the kernel read the child's cgroup and killed the child"
    );
    assert!(
        crate::error::said(&err).contains("had exited by the time its cgroup read was confirmed"),
        "the probe reports its child gone: {err:?}"
    );
    assert_eq!(fault::take_probe_ends().last(), Some(&ProbeEnd::Signal(libc::SIGKILL)));
}

/// A probe's child that another waiter in the process reaped before the probe's end is gone: the
/// kill finds nothing to signal, the reap finds the child collected elsewhere, and the end is
/// [`ProbeEnd::Elsewhere`], not a failure. Mutant: "`ECHILD` at the reap fails the probe".
#[skuld::test]
fn a_probe_child_reaped_by_another_waiter_ends_as_elsewhere() {
    fault::take_probe_ends();
    let parent = rustix::process::getpid().as_raw_nonzero().get();
    let probe = super::fork_probe(Some(&proc_dir()), parent, false, spawn_kernel(HostKernel)).expect("fork the probe");
    let pid = probe.pid;
    // SAFETY: `pid` is this test's own unreaped child.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0, "kill the probe's child");
    crate::test_child::reaped_elsewhere::reap_behind(pid as u32);
    assert!(matches!(probe.end(), Ok(ProbeEnd::Elsewhere)));
    assert_eq!(fault::take_probe_ends(), [ProbeEnd::Elsewhere]);
}

/// The soft `RLIMIT_NOFILE` lowered to leave exactly `spare` (at least 1) descriptor numbers free
/// below it, counting the holes among the descriptors open now; the limit it replaced is put back
/// when the guard drops.
struct NofileLimit(libc::rlimit);

fn limit_nofile(spare: usize) -> NofileLimit {
    let open: std::collections::BTreeSet<i32> = descriptors_of(std::process::id() as libc::pid_t)
        .into_iter()
        // The listing's own directory descriptor is open only while it is read.
        .filter(|(_, target)| !target.ends_with("/fd"))
        .map(|(fd, _)| fd)
        .collect();
    let last_free = (0..)
        .filter(|fd| !open.contains(fd))
        .nth(spare - 1)
        .expect("a free descriptor number");
    let mut before = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `before` is a valid out-pointer.
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut before) },
        0,
        "getrlimit"
    );
    let lowered = libc::rlimit {
        rlim_cur: last_free as libc::rlim_t + 1,
        rlim_max: before.rlim_max,
    };
    // SAFETY: `lowered` is a valid rlimit; the callers run [`alone`], so no other test shares the limit.
    assert_eq!(
        unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &lowered) },
        0,
        "setrlimit"
    );
    NofileLimit(before)
}

impl Drop for NofileLimit {
    fn drop(&mut self) {
        // SAFETY: puts back the limit `limit_nofile` read.
        unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &self.0) };
    }
}

/// The placement probe answers its verdict (here that `/proc` hides the child) with only `spare`
/// descriptor numbers free below the soft limit: its child is killed and reaped through its pidfd,
/// with no `warn`.
fn assert_probe_answers_with_spare_descriptors(spare: usize) {
    crate::log_capture::install();
    let hiding = hidepid_without_pidfd_info();
    let _limit = limit_nofile(spare);
    fault::take_probe_ends();
    let mark = crate::log_capture::mark();
    let err = placement(&spawn_kernel(hiding), || Ok(HIGH), TaskKind::Front).expect_err("a hidden /proc refuses");
    assert!(
        matches!(&err, crate::error::Error::Unsupported { detail, .. } if detail.contains("hides the cgroup")),
        "the refusal is the hidden /proc's: {err:?}"
    );
    assert_eq!(fault::take_probe_ends(), [ProbeEnd::Signal(libc::SIGKILL)]);
    assert_eq!(warns_since(mark, ""), Vec::<String>::new());
}

/// A low `RLIMIT_NOFILE` does not turn the probe's verdict into an `Io` failure: with 4 descriptor
/// numbers free (the `/proc` handle, the socket's two ends, and the child's pidfd, which the clone
/// makes while the child's end is still open), the child still reports: it opens nothing beyond its
/// walk's directory. Mutants: "the child copies its descriptors to the lowest free numbers above its
/// own" (it then needs three more than its parent holds, and dies `ABANDONED`), "this process's own
/// pidfd stays open during the probe" (the clone then fails with `EMFILE`, as the pidfd needs a
/// number too). Run [`alone`]: the limit is process-wide.
#[skuld::test]
fn the_probe_answers_with_the_fewest_descriptors_its_parent_needs() {
    if !alone("containment::cgroup::reach::reach_tests::the_probe_answers_with_the_fewest_descriptors_its_parent_needs")
    {
        return;
    }
    assert_probe_answers_with_spare_descriptors(4);
}

/// One descriptor fewer than that, the clone cannot make the child's pidfd: the probe fails with the
/// clone's errno, `EMFILE`, before anything runs. Mutant: "the child's pidfd is not made at the fork"
/// (3 descriptors then suffice, and the probe answers its verdict). Run [`alone`]: the limit is
/// process-wide.
#[skuld::test]
fn a_probe_with_no_descriptor_for_its_childs_pidfd_fails_with_the_clones_errno() {
    if !alone(
        "containment::cgroup::reach::reach_tests::a_probe_with_no_descriptor_for_its_childs_pidfd_fails_with_the_clones_errno",
    ) {
        return;
    }
    let hiding = hidepid_without_pidfd_info();
    let _limit = limit_nofile(3);
    let err = placement(&spawn_kernel(hiding), || Ok(HIGH), TaskKind::Front).expect_err("the probe cannot fork");
    assert!(matches!(err, crate::error::Error::Io(_)), "{err:?}");
    assert_eq!(crate::error::first_os_code(&err), Some(libc::EMFILE), "{err:?}");
}

/// `keep_only_own` closes the parent's end before it opens the walk's directory, so it needs no
/// free descriptor number: a child whose table is full (its soft limit lowered to its first free
/// number, with both ends below it) still closes everything but its own end. The probe cannot show
/// this: the kernel copies the child's table before it makes the pidfd in the parent, so the probe's
/// child always has one number free. A child of this test has none. Mutant: "`keep_only_own` opens
/// `/proc/self/fd` before it closes `ends.parent`" (the directory then fails to open, and the child
/// answers `false`). Run [`alone`]: the numbers the socket takes must be this process's lowest.
#[skuld::test]
fn keep_only_own_needs_no_free_descriptor_number() {
    use std::os::fd::AsRawFd as _;

    use crate::os_process::linux::fork::{fork_with_pidfd, CloneKind, Fork};

    const KEPT: i32 = 0;
    const WALK_FAILED: i32 = 1;
    const NOT_FULL: i32 = 2;

    if !alone("containment::cgroup::reach::reach_tests::keep_only_own_needs_no_free_descriptor_number") {
        return;
    }
    let proc = proc_dir();
    let (parent_end, child_end) = std::os::unix::net::UnixStream::pair().expect("socketpair");
    let ends = super::Ends {
        child: child_end.as_raw_fd(),
        parent: parent_end.as_raw_fd(),
    };
    let new = {
        let _lock = crate::child::spawn::spawn_lock();
        // SAFETY: this thread holds `spawn_lock`, and the child makes only raw system calls and
        // `keep_only_own`'s, and ends in `_exit`.
        match unsafe { fork_with_pidfd(CloneKind::Plain) }.expect("fork") {
            // SAFETY: this is the forked child.
            Fork::Child => unsafe {
                let mut full: libc::c_int = 0;
                while libc::fcntl(full, libc::F_GETFD) != -1 {
                    full += 1;
                }
                let limit = libc::rlimit {
                    rlim_cur: full as libc::rlim_t,
                    rlim_max: full as libc::rlim_t,
                };
                if ends.child >= full || ends.parent >= full || libc::setrlimit(libc::RLIMIT_NOFILE, &limit) != 0 {
                    libc::_exit(NOT_FULL);
                }
                libc::_exit(if super::keep_only_own(Some(&proc), ends) {
                    KEPT
                } else {
                    WALK_FAILED
                });
            },
            Fork::Parent(new) => new,
        }
    };
    let status = rustix::process::waitid(
        rustix::process::WaitId::PidFd(new.pidfd.as_fd()),
        rustix::process::WaitIdOptions::EXITED,
    )
    .expect("waitid on the child's pidfd")
    .expect("a waitid without NOHANG returns a status");
    assert_eq!(status.exit_status(), Some(KEPT), "{status:?}");
}

/// A probe dropped before it was ended, as by an unwind between its fork and its end, kills and reaps
/// its child. Mutant: "`Probe` has no `Drop`" (the child, exiting by itself on its socket's close, is
/// left a zombie).
#[skuld::test]
fn a_probe_dropped_unended_is_killed_and_reaped() {
    fault::take_probe_ends();
    let parent = rustix::process::getpid().as_raw_nonzero().get();
    let pid = {
        let probe =
            super::fork_probe(Some(&proc_dir()), parent, false, spawn_kernel(HostKernel)).expect("fork the probe");
        probe.pid
    };
    assert_eq!(fault::take_probe_ends(), [ProbeEnd::Signal(libc::SIGKILL)]);
    assert_eq!(no_child_holds(pid), Ok(true), "the probe's child {pid} is left");
}

/// A probe's child whose `/proc/self/fd` open fails for a reason that is no refusal reports the
/// errno and exits `ABANDONED`, whether or not `close_range` works. The probe ends it like any
/// other child, so the kill may land before that exit: the error states the reported cause, carries
/// the errno and describes whichever end the reap returned, and the end is logged at `debug`, never
/// at `warn`. Mutant: "the child's errno is dropped" (the error has no code), "the child's actual
/// end is dropped or rewritten" (the text and the reap disagree).
#[skuld::test]
fn a_probe_child_whose_fd_directory_open_fails_is_reported_with_its_errno_and_its_actual_end() {
    crate::log_capture::install();
    let _no_dir = fault::fail_probe_setup(SetupStep::OpenFdDir, libc::EMFILE);
    fault::take_probe_ends();
    let mark = crate::log_capture::mark();
    let err =
        placement(&spawn_kernel(without_pidfd_info()), || Ok(HIGH), TaskKind::Front).expect_err("the probe fails");
    // The child's own exit and the probe's kill race to end it; either is the end.
    let ends = fault::take_probe_ends();
    let end = match ends[..] {
        [end @ (ProbeEnd::Exit(super::ABANDONED) | ProbeEnd::Signal(libc::SIGKILL))] => end,
        _ => panic!("the probe is killed and reaped, and the child ended by its own exit or the kill: {ends:?}"),
    };
    let ended = match end {
        ProbeEnd::Exit(_) => "it exited ABANDONED (1)",
        _ => "it was killed by signal 9",
    };
    let said = crate::error::said(&err);
    assert!(
        matches!(&err, crate::error::Error::Io(_))
            && said.contains(&format!(
                "the probe's child could not open its /proc/self/fd (it reported the failure); it was ended: {ended}"
            )),
        "the error states the reported cause and the child's actual end ({end:?}): {said}"
    );
    assert!(
        !said.contains("its parent was gone"),
        "the error does not offer the causes of an unreported exit: {said}"
    );
    assert_eq!(
        crate::error::first_os_code(&err),
        Some(libc::EMFILE),
        "the error carries the errno the child reported: {err:?}"
    );
    let records = crate::log_capture::records_since_on_current_thread(mark, "placement probe's child");
    assert!(
        records
            .iter()
            .any(|(level, text)| *level == log::Level::Debug && text.contains(ended)),
        "the end is logged at debug: {records:?}"
    );
    assert!(
        records.iter().all(|(level, _)| *level > log::Level::Warn),
        "the child's reported failure does not warn: {records:?}"
    );
}

/// A probe child whose walk of its `/proc/self/fd` fails (`close_range` refused, `getdents64` answering
/// `EIO`) reports the errno: the spawn's error names the walk and carries the errno. Mutants: the walk's
/// errno is dropped (the error is the unreported `ABANDONED` one, with no code); the report names the
/// open instead; `close_listed` returns `Ok` on a failed listing (the child goes on, the probe places).
#[skuld::test]
fn a_probe_child_whose_walk_fails_is_reported_with_its_errno() {
    let err = on_a_filtered_thread(
        || {
            crate::test_seccomp::deny_close_range_on_this_thread(libc::ENOSYS, None);
            crate::test_seccomp::deny_getdents64_on_this_thread(libc::EIO);
        },
        || placement(&spawn_kernel(without_pidfd_info()), || Ok(HIGH), TaskKind::Front).expect_err("the probe fails"),
    );
    let said = crate::error::said(&err);
    assert!(
        matches!(&err, crate::error::Error::Io(_))
            && said.contains(
                "the probe's child could not close its other descriptors by a walk of its /proc/self/fd (it reported the failure)"
            ),
        "the error names the failed walk: {said}"
    );
    assert_eq!(
        crate::error::first_os_code(&err),
        Some(libc::EIO),
        "the error carries the errno the child reported: {err:?}"
    );
}

/// `err` is the spawn's refusal for an `openat2` that answered `errno`: `Unsupported` naming the
/// requirement, not `hidepid`, with `errno` as its source.
fn assert_refused_openat2(err: &crate::error::Error, errno: i32) {
    let crate::error::Error::Unsupported { op, detail, .. } = err else {
        panic!("{errno}: expected Unsupported, got {err:?}");
    };
    assert_eq!(op, "contain() on an elevated command", "{errno}");
    assert!(detail.contains("requires openat2"), "{errno}: {detail}");
    assert!(!detail.contains("hidepid"), "{errno}: {detail}");
    assert_eq!(crate::error::first_os_code(err), Some(errno), "{err:?}");
}

/// A probe child whose open of its `/proc/self/fd` is refused reports the errno on the probe's
/// channel, and the spawn is refused as `Unsupported`, as for a refused view. Mutant: "the child's
/// errno is dropped" (the spawn's error is the generic `ABANDONED` one); "an errno of the refusal
/// table is missing from the child's mapping".
#[skuld::test]
fn a_probe_childs_refused_openat2_refuses_the_spawn_naming_it() {
    for errno in [libc::ENOSYS, libc::EPERM, libc::ENODEV] {
        let _no_dir = fault::fail_probe_setup(SetupStep::OpenFdDir, errno);
        let err = placement(&spawn_kernel(without_pidfd_info()), || Ok(HIGH), TaskKind::Front)
            .expect_err("the probe's child cannot set up");
        assert_refused_openat2(&err, errno);
    }
}

/// A refused read of the probe child's `<pid>/cgroup` refuses the spawn as `Unsupported` naming
/// `openat2`, not as an I/O error of the probe. Mutant: "only `EPERM` and `ENOENT` are classified".
#[skuld::test]
fn a_refused_cgroup_read_of_the_probes_child_refuses_the_spawn_naming_openat2() {
    for errno in [libc::ENOSYS, libc::ENODEV] {
        let refusing = without_pidfd_info().on_every_pid_read("cgroup", Err(errno));
        let err = placement(&spawn_kernel(refusing), || Ok(HIGH), TaskKind::Front).expect_err("a refused read refuses");
        assert_refused_openat2(&err, errno);
    }
}

/// `EPERM` beside a checked directory that still answers is `hidepid`'s: the refusal says so.
#[skuld::test]
fn an_eperm_cgroup_read_beside_a_proc_directory_that_answers_is_hidepid() {
    let kernel = without_pidfd_info()
        .same_view()
        .on_every_pid_read("cgroup", Err(libc::EPERM));
    match placement(&spawn_kernel(kernel), || Ok(HIGH), TaskKind::Front) {
        Err(crate::error::Error::Unsupported { detail, .. }) => assert!(detail.contains("hidepid"), "{detail}"),
        other => panic!("expected Unsupported, got {other:?}"),
    }
}

/// `EPERM` whose re-check of `self/stat` fails without refusing says nothing about `hidepid`: it is
/// the probe's own failure, not `Unsupported`, in the probe's context, naming the failed re-check
/// and keeping the pid's `EPERM` beside it as a second failure. Mutant: "a failed re-check is
/// `hidepid`'s"; "the pid's `EPERM` is dropped"; "the probe's context is dropped".
#[skuld::test]
fn an_eperm_cgroup_read_whose_recheck_fails_is_an_unknown_not_hidepid() {
    let kernel = without_pidfd_info()
        .same_view()
        .on_every_pid_read("cgroup", Err(libc::EPERM))
        .on_read("self/stat", Err(libc::EIO));
    match placement(&spawn_kernel(kernel), || Ok(HIGH), TaskKind::Front) {
        Err(err @ crate::error::Error::Io(_)) => {
            let said = crate::error::Report(&err).to_string();
            assert!(
                said.starts_with("an I/O operation failed: probing whether /proc shows"),
                "{said}"
            );
            assert!(said.contains("re-check of self/stat failed"), "{said}");
            assert!(!said.contains("hidepid"), "{said}");
            let peer = std::io::Error::from_raw_os_error(libc::EPERM).to_string();
            assert!(said.contains(&peer), "the pid's EPERM is kept: {said}");
        }
        other => panic!("expected Io, got {other:?}"),
    }
}

/// The probe's child is unreaped, so a read that finds it exited (`ESRCH`) is the probe's own protocol
/// failing, with no passing errno: a state of the host (`Unsupported`), keeping the `ESRCH`, and no
/// evidence that `/proc` hides it. Mutant: "an exit is `hidepid`'s".
#[skuld::test]
fn an_exited_answer_to_the_probes_cgroup_read_is_no_hidepid() {
    let exited = without_pidfd_info().on_every_pid_read("cgroup", Err(libc::ESRCH));
    match placement(&spawn_kernel(exited), || Ok(HIGH), TaskKind::Front) {
        Err(err @ crate::error::Error::Unsupported { .. }) => {
            let said = crate::error::Report(&err).to_string();
            assert!(said.contains("the probe's own protocol failed"), "{said}");
            assert!(!said.contains("hidepid"), "{said}");
            assert_eq!(crate::error::first_os_code(&err), Some(libc::ESRCH), "{said}");
        }
        other => panic!("expected Unsupported, got {other:?}"),
    }
}

/// `proc_names` reads the pid's cgroup through the kernel it is given: the host has no such pid (above
/// Linux's `PID_MAX_LIMIT`), so only the stated row can place it.
///
/// Mutant: `proc_names` reads `<pid>/cgroup` through a host kernel of its own.
#[skuld::test]
fn proc_names_reads_the_cgroup_through_the_kernel_it_is_given() {
    let kernel = FakeKernel::over(&HostKernel)
        .same_view()
        .on_every_pid_read("cgroup", Ok(b"0::/leaf/sub\n"));
    assert!(proc_names(&kernel, "/leaf", None, 2_000_000_000, || None, false)
        .and_then(ProcPlace::shown_inside)
        .expect("the row places the pid"));
}

/// `proc_names` keeps the failure that came with the unreadable cgroup: `EPERM` whose re-check
/// failed is the re-check's error with the pid's `EPERM` beside it, as the members of one list in the
/// returned error's chain. Mutant: "the pid's `EPERM` is dropped".
#[skuld::test]
fn proc_names_keeps_the_pids_eperm_beside_a_failed_recheck() {
    let pid = std::process::id();
    let kernel = FakeKernel::over(&HostKernel)
        .same_view()
        .on_read(&format!("{pid}/cgroup"), Err(libc::EPERM))
        .on_read("self/stat", Err(libc::EIO));
    let err = proc_names(&kernel, "/leaf", None, pid, || None, false)
        .and_then(ProcPlace::shown_inside)
        .expect_err("an unreadable cgroup");
    let said = crate::error::Report(&err).to_string();
    let members = crate::error::several_in(&err).unwrap_or_else(|| panic!("a list of both failures: {said}"));
    let codes: Vec<_> = members.iter().map(|m| crate::error::first_os_code(*m)).collect();
    assert_eq!(codes, [Some(libc::EIO), Some(libc::EPERM)], "{said}");
    assert_eq!(
        said.matches(&pid.to_string()).count(),
        1,
        "the pid is named once: {said}"
    );
    assert_eq!(said.matches("/cgroup").count(), 1, "the file is named once: {said}");
}

/// `proc_names` over an unreadable cgroup says the pid and its file once, in the `Unreadable`'s words:
/// no context of its own above them and no second layer of a cosca `Error` (the one is `proc_names`'s
/// own error). Mutant: "the cause is wrapped in a context that names the pid again, or as a second
/// `Error::Io` layer".
#[skuld::test]
fn proc_names_says_an_unreadable_cgroup_once() {
    let pid = std::process::id();
    let kernel = FakeKernel::over(&HostKernel)
        .same_view()
        .on_read(&format!("{pid}/cgroup"), Err(libc::EIO));
    let err = proc_names(&kernel, "/leaf", None, pid, || None, false)
        .and_then(ProcPlace::shown_inside)
        .expect_err("an unreadable cgroup");
    assert!(matches!(err, crate::error::Error::Io(_)), "{err:?}");
    let eio = std::io::Error::from_raw_os_error(libc::EIO);
    assert_eq!(
        crate::error::said(&err),
        format!("an I/O operation failed: {pid}/cgroup could not be read: {eio}")
    );
}

/// The spawn's error for a probe whose child's cgroup read fails (`EIO`) says the pid's file once and
/// has the one `Error::Io` layer of the spawn's own error. Mutant: "the unreadable pid's cause is
/// wrapped as a second `Error::Io` layer".
#[skuld::test]
fn a_probe_whose_cgroup_read_fails_says_the_file_once() {
    let failing = without_pidfd_info().on_every_pid_read("cgroup", Err(libc::EIO));
    let err = placement(&spawn_kernel(failing), || Ok(HIGH), TaskKind::Front)
        .expect_err("an unreadable cgroup fails the probe");
    let said = crate::error::said(&err);
    assert_eq!(said.matches("an I/O operation failed").count(), 1, "{said}");
    assert_eq!(said.matches("/cgroup").count(), 1, "{said}");
    assert!(said.contains("probing whether /proc shows"), "{said}");
}

/// A task's `<pid>/cgroup` read that is refused is an `Error::Unsupported` that says what cosca requires,
/// with the refusing errno as its code, so the placement's callers carry it.
/// Mutant: "the read's error is returned as it is".
#[skuld::test]
fn a_refused_cgroup_read_of_a_task_says_what_cosca_requires() {
    let (leaf, _dir) = stand_in_subtree(None);
    for errno in [libc::ENOSYS, libc::ENODEV] {
        let refusing = FakeKernel::over(&HostKernel).on_every_pid_read("cgroup", Err(errno));
        let err = leaf
            .holds(&refusing, std::process::id(), None)
            .and_then(ProcPlace::shown_inside)
            .expect_err("a refused read");
        assert!(matches!(err, crate::error::Error::Unsupported { .. }), "{errno}: {err}");
        assert_eq!(crate::error::first_os_code(&err), Some(errno), "{err:?}");
        let said = crate::error::Report(&err).to_string();
        assert!(said.contains("requires openat2"), "{errno}: {said}");
    }
}

/// A refusal met in the `/proc` read, after the task's pidfd placed it in a cgroup the walk cannot tell
/// from one under the leaf, is still the refusal: the context that read's other errors get does not bury it.
/// Mutant: "every error of that read is wrapped in the context".
#[skuld::test]
fn a_refused_cgroup_read_after_the_pidfd_placed_the_task_elsewhere_is_still_a_refusal() {
    let (leaf, _dir) = stand_in_subtree(None);
    let _id = fault::force_pidfd_cgroup_id(HIGH + 1);
    let refusing = FakeKernel::over(&HostKernel).on_every_pid_read("cgroup", Err(libc::ENOSYS));
    let pidfd = own_pidfd();
    let err = leaf
        .holds(&refusing, std::process::id(), Some(pidfd.as_fd()))
        .and_then(ProcPlace::shown_inside)
        .expect_err("a refused read");
    assert!(matches!(err, crate::error::Error::Unsupported { .. }), "{err:?}");
    assert!(crate::error::said(&err).contains("requires openat2"), "{err:?}");
}

/// A `<pid>/cgroup` read that is no refusal is not one in the error: a task that is not there for us
/// (`ENOENT`, a task that left; `EPERM` while the checked directory still answers, `hidepid`) is the
/// read's own error, and any other failure (`EIO`) is the unreadable pid, with the errno below it.
#[skuld::test]
fn a_cgroup_read_of_a_task_that_is_no_refusal_is_no_refusal_in_the_error() {
    let (leaf, _dir) = stand_in_subtree(None);
    for errno in [libc::EIO, libc::ENOENT, libc::EPERM] {
        let failing = FakeKernel::over(&HostKernel).on_every_pid_read("cgroup", Err(errno));
        let err = leaf
            .holds(&failing, std::process::id(), None)
            .and_then(ProcPlace::shown_inside)
            .expect_err("a failed read");
        assert!(
            !matches!(err, crate::error::Error::Unsupported { .. }),
            "{errno}: {err:?}"
        );
        assert_eq!(crate::error::first_os_code(&err), Some(errno), "{err:?}");
        assert!(
            !crate::error::Report(&err).to_string().contains("requires"),
            "{errno}: {err}"
        );
    }
}

/// With fds 0 and 1 closed and `close_range` refused, the lowest numbers hold the `/proc` handle, the
/// socket's parent end and the walk's directory, and the walk still closes all but the child's end.
/// Mutant: "the walk skips the entry for descriptor 0". Runs in a process of its own: closing 0 and 1
/// is process-wide.
#[skuld::test]
fn the_walk_closes_the_lowest_descriptors_with_fds_0_and_1_closed() {
    use crate::test_own_process::{own_process, test_path};
    use crate::test_spawn::spawn;
    use crate::test_stdio::RestoreStdio;
    use std::io::Read as _;

    let Some(done) = own_process(
        test_path!(the_walk_closes_the_lowest_descriptors_with_fds_0_and_1_closed),
        spawn,
    ) else {
        return;
    };
    // Declared before `proc`, which takes descriptor 0: it is closed before the restore puts back
    // the standard descriptor there.
    let restore = RestoreStdio::close(&done, &[0, 1]);
    let proc = proc_dir();
    let parent = rustix::process::getpid().as_raw_nonzero().get();
    let held: Vec<_> = on_a_filtered_thread(
        || crate::test_seccomp::deny_close_range_on_this_thread(libc::ENOSYS, None),
        || {
            let probe = super::fork_probe(Some(&proc), parent, true, spawn_kernel(HostKernel)).expect("fork the probe");
            let mut report = [0u8; 2];
            probe.channel().read_exact(&mut report).expect("the probe reports");
            descriptors_of(probe.pid).into_values().collect()
        },
    );
    drop(proc);
    drop(restore);
    assert!(
        matches!(held.as_slice(), [one] if one.starts_with("socket:")),
        "the probe's child holds only its end of the socket: {held:?}"
    );
}

/// The walk closes a long listing: with about 100 descriptors open, two of the low ones freed so the
/// socket lands below the rest, and `close_range` refused, the child still holds only its socket. The
/// listing outgrows one `getdents64` buffer, and each pass closes entries it is reading. Mutant: "the
/// walk stops after its first batch". Run [`alone`]: the descriptor numbers are process-wide.
#[skuld::test]
fn the_walk_closes_a_listing_longer_than_one_batch() {
    use std::io::Read as _;

    if !alone("containment::cgroup::reach::reach_tests::the_walk_closes_a_listing_longer_than_one_batch") {
        return;
    }
    let mut files: Vec<_> = (0..100)
        .map(|_| std::fs::File::open("/dev/null").expect("open /dev/null"))
        .collect();
    drop(files.drain(10..12));
    let parent = rustix::process::getpid().as_raw_nonzero().get();
    let held: Vec<_> = on_a_filtered_thread(
        || crate::test_seccomp::deny_close_range_on_this_thread(libc::ENOSYS, None),
        || {
            let probe =
                super::fork_probe(Some(&proc_dir()), parent, true, spawn_kernel(HostKernel)).expect("fork the probe");
            let mut report = [0u8; 2];
            probe.channel().read_exact(&mut report).expect("the probe reports");
            descriptors_of(probe.pid).into_values().collect()
        },
    );
    assert!(
        matches!(held.as_slice(), [one] if one.starts_with("socket:")),
        "the probe's child holds only its end of the socket: {held:?}"
    );
}

/// A release byte that cannot be sent is a `warn` naming the probe's child. Mutant: "the failed send is
/// ignored".
#[skuld::test]
fn a_release_that_cannot_be_sent_is_a_warn_naming_the_child() {
    crate::log_capture::install();
    // Not a socket: the send fails with `ENOTSOCK`, not the `EPIPE` of a child already gone.
    let not_a_socket =
        std::os::unix::net::UnixStream::from(OwnedFd::from(std::fs::File::open("/dev/null").expect("open /dev/null")));
    let mark = crate::log_capture::mark();
    super::release_probe(4242, not_a_socket);
    let warns = warns_since(mark, "");
    assert!(
        warns.iter().any(|w| w.contains("child 4242")),
        "a warn names the probe's child: {warns:?}"
    );
}

/// The ranges `keep_only_own` closes leave exactly the kept descriptor and the walk's directory open,
/// or the kept descriptor alone where there is no walk, and none is empty, which `close_range`
/// refuses. Mutants: "the first range ends at the lower kept descriptor, not below it"; "with no
/// directory, a range closes the kept descriptor".
#[skuld::test]
fn the_ranges_around_the_kept_descriptors_cover_every_other_number() {
    use super::ranges_around;
    const MAX: u32 = u32::MAX;
    assert_eq!(ranges_around(0, Some(1)), [None, None, Some((2, MAX))]);
    assert_eq!(ranges_around(1, Some(0)), [None, None, Some((2, MAX))]);
    assert_eq!(ranges_around(5, Some(2)), [Some((0, 1)), Some((3, 4)), Some((6, MAX))]);
    assert_eq!(ranges_around(2, Some(5)), [Some((0, 1)), Some((3, 4)), Some((6, MAX))]);
    assert_eq!(ranges_around(0, Some(3)), [None, Some((1, 2)), Some((4, MAX))]);
    assert_eq!(ranges_around(MAX, Some(0)), [None, Some((1, MAX - 1)), None]);
    assert_eq!(ranges_around(0, None), [None, None, Some((1, MAX))]);
    assert_eq!(ranges_around(4, None), [Some((0, 3)), None, Some((5, MAX))]);
    assert_eq!(ranges_around(MAX, None), [Some((0, MAX - 1)), None, None]);
}

/// A subtree or a tree asked about a child with no pid cannot place it, though its kill landed: it has
/// no number to ask `/proc` with, so where the child is, and whether the kill reached it, is unknown,
/// not "no".
///
/// Mutant: the pid-less child is taken for not reached or not held, or asked as pid 0.
#[skuld::test]
fn a_subtree_asked_about_a_pidless_child_cannot_place_it() {
    use crate::child::owned::teardown::Reach;

    let child = crate::child::owned::OwnedChild::new(Box::new(crate::os_process::fake::FakeProcess::new([])), None);
    let subtree = subtree(HIGH, true);
    assert!(subtree.reached(&child).is_err());
    assert!(subtree.would_reach(&child).is_err());
    let tree = crate::containment::Tree::none();
    assert!(Reach::would_reach(&tree, &child).is_err());
}

/// What the probe makes of its child's pidfd peek, which decides whether its cgroup read stands. A
/// peek that fails (the kernel never fails it for our own child, but a seccomp or sandbox policy may
/// answer `waitid` with another errno) is the probe's own failure, with the peek's error as its cause,
/// whatever the read said.
///
/// Mutants: a failed peek keeps the read; an exit or a foreign reap keeps the read; a running child
/// does not.
#[skuld::test]
fn the_probes_read_stands_only_if_its_child_was_shown_running() {
    use super::{confirmed, ProbeRead, Unreadable};
    use crate::os_process::child::{ExitRecord, Foreign, PeekOutcome};

    let read = || Ok(());
    assert!(matches!(
        confirmed(read(), Ok(PeekOutcome::Running)),
        ProbeRead::Answer(Ok(()))
    ));
    for exited in [
        PeekOutcome::Exit(ExitRecord::Status(Default::default())),
        PeekOutcome::Foreign(Foreign::Gone),
    ] {
        assert!(
            matches!(confirmed(read(), Ok(exited)), ProbeRead::Gone(_)),
            "a child that had exited does not confirm the read"
        );
    }
    let failed = crate::error::Error::Io(std::io::Error::other("forced peek failure 5c3a"));
    match confirmed(read(), Err(failed)) {
        ProbeRead::Answer(Err(Unreadable::Probe(e))) => {
            assert!(e.to_string().contains("forced peek failure 5c3a"), "{e}")
        }
        _ => panic!("a failed peek is the probe's own failure, with the peek's error"),
    }
}

/// A wait on the probe's child never hands back an unreadable exit record (a kernel contract), so a
/// debug build asserts it.
///
/// Mutant: the arm answers the release end in a debug build too.
#[cfg(debug_assertions)]
#[skuld::test]
#[should_panic(expected = "which is no exit record")]
fn an_unreadable_record_from_the_probes_wait_asserts_in_debug() {
    let _ = probe_end_of_an_unreadable_record();
}

/// In a release build the same record ends the probe as an exit with code `-1`.
///
/// Mutant: the arm panics, or answers a signal or another code.
#[cfg(not(debug_assertions))]
#[skuld::test]
fn an_unreadable_record_from_the_probes_wait_is_an_exit_of_minus_one_in_release() {
    assert!(matches!(probe_end_of_an_unreadable_record(), ProbeEnd::Exit(-1)));
}

/// `reap_through` over a child whose wait sees an unreadable exit record.
fn probe_end_of_an_unreadable_record() -> ProbeEnd {
    use crate::child::owned::OwnedChild;
    use crate::os_process::child::ExitRecord;
    use crate::os_process::fake::{FakeProcess, ReapAnswer};

    let fake = FakeProcess::new([]).reaps([ReapAnswer::Exited(ExitRecord::Unreadable { si_code: 7 })]);
    let child = OwnedChild::new(Box::new(fake), None);
    super::reap_through(1, &child).expect("the reap answers")
}
