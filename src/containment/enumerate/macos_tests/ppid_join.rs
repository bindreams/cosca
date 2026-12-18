//! The ppid join: `join_edges`, `process_parents`, and `ppid_of`'s failure branches.

use crate::identity::{FakeKernel, HostKernel, Resolved};

use super::super::{join_edges, ppid_of, process_parents, push_denied_sample, snapshot, DENIED_SAMPLE_CAP};

/// The `pid <= 0` filter, pinned deterministically with a synthetic pid list rather than a
/// live one: depending on a live run to happen to contain pid 0 (a kernel-internal fact
/// this filter's correctness should not hinge on to be exercised) would let the test pass
/// vacuously on a host/kernel where it's absent. `getpid()` is a real, live pid guaranteed
/// to resolve (`proc_pidinfo` on SELF is always permitted), so it proves the non-positive
/// entries are what's filtered, not that every entry is.
#[skuld::test]
fn join_edges_filters_non_positive_pids() {
    let me = std::process::id() as libc::c_int;
    // Read before and after, same reasoning as `parents_contains_this_process_edge`:
    // nothing holds this process's real parent fixed across the call.
    let parent_before = std::os::unix::process::parent_id();
    let (out, denied, sample) = join_edges(&HostKernel, &[0, -1, me]);
    let parent_after = std::os::unix::process::parent_id();
    assert_eq!(denied, 0, "0 and -1 must not be counted as denied ppid lookups");
    assert!(
        sample.is_empty(),
        "nothing was attempted-and-denied, so nothing should be sampled"
    );
    assert_eq!(out.len(), 1, "only the real pid should produce an edge");
    let (pid, ppid) = out[0];
    assert_eq!(pid, me as u32, "the filtered edge must be for the real pid");
    assert!(
        ppid == parent_before || ppid == parent_after,
        "edge's ppid ({ppid}) matched neither parent read ({parent_before}, {parent_after})"
    );
}

/// A `Gone` pid (one that can never resolve because it's beyond `PID_MAX`) is a legitimate
/// exclusion, not a denial: it must produce no edge and must NOT be counted in `denied`, no
/// matter how many are batched together.
#[skuld::test]
fn join_edges_does_not_count_gone_pids_as_denied() {
    let unresolvable = vec![libc::c_int::MAX; 8];
    let (out, denied, sample) = join_edges(&HostKernel, &unresolvable);
    assert!(out.is_empty(), "none of these pids can resolve to an edge");
    assert_eq!(denied, 0, "a pid that is simply gone must not be counted as denied");
    assert!(
        sample.is_empty(),
        "a Gone pid must not be sampled either — only Unknown is"
    );
}

/// The denied-sample cap, pinned against [`push_denied_sample`]: `DENIED_SAMPLE_CAP + 2` pushes keep
/// exactly the first `DENIED_SAMPLE_CAP`, not a later window.
#[skuld::test]
fn push_denied_sample_caps_at_the_limit() {
    let mut sample = Vec::new();
    for pid in 0..(DENIED_SAMPLE_CAP as libc::c_int + 2) {
        push_denied_sample(&mut sample, pid);
    }
    assert_eq!(
        sample.len(),
        DENIED_SAMPLE_CAP,
        "the sample must be capped, not grow with every push"
    );
    assert_eq!(
        sample,
        (0..DENIED_SAMPLE_CAP as libc::c_int).collect::<Vec<_>>(),
        "a capped sample must keep the FIRST N pushes, not the last"
    );
}

/// The delivered `(pid, ppid)` snapshot carries this test process's own edge.
///
/// This is the only edge that can be asserted unconditionally: `proc_pidinfo` on SELF is
/// always permitted, so `ppid_of(getpid())` cannot be denied. A broader assertion — every
/// same-uid pid in the listing has an edge — would be flaky, because a same-uid process
/// that exits between the two calls is a legitimate ESRCH drop. Another user's process is
/// `ppid_of_reads_a_different_users_process`.
///
/// `parent_id()` is read both before and after `process_parents()`, and either is accepted:
/// nothing holds this process's real parent fixed across the call, so a single read compared
/// for exact equality would be a race against reparenting (rare, but a real TOCTOU, not a
/// hypothetical one) rather than a pin on the join.
#[skuld::test]
fn parents_contains_this_process_edge() {
    let me = std::process::id();
    let parent_before = std::os::unix::process::parent_id();
    let parents = process_parents(&HostKernel).expect("the process snapshot");
    let parent_after = std::os::unix::process::parent_id();
    assert!(
        parents.contains(&(me, parent_before)) || parents.contains(&(me, parent_after)),
        "own edge missing from a {}-edge snapshot (parent read as {parent_before} before, \
         {parent_after} after)",
        parents.len()
    );
}

/// pid 1 (launchd) is guaranteed to exist and, outside a root process, to be owned by another
/// (root) user, whose flavor-3 record the kernel refuses: its parent is read from flavor 13, which
/// answers for any user. Its real ppid is 0 (the kernel) on every macOS version.
///
/// The precondition assertion is load-bearing: a root run reads every process as its own user's,
/// and would pass without reading another user's process.
#[skuld::test]
fn ppid_of_reads_a_different_users_process() {
    // SAFETY: geteuid takes no arguments and cannot fail.
    assert_ne!(
        unsafe { libc::geteuid() },
        0,
        "this test reads another user's process only without root - re-run as a non-root user"
    );
    assert_eq!(
        ppid_of(&HostKernel, 1),
        Resolved::Found(0),
        "pid 1 (launchd)'s parent is the kernel (ppid 0)"
    );
}

/// The OTHER cause of `ppid_of`'s non-`Found` branch: `Gone`, a pid that does not exist.
/// Triggered deterministically: XNU caps real pids at `PID_MAX` (99999), so `libc::c_int::MAX`
/// can never be live.
#[skuld::test]
fn ppid_of_reports_gone_for_an_unallocatable_pid() {
    assert_eq!(
        ppid_of(&HostKernel, libc::c_int::MAX),
        Resolved::Gone,
        "a pid beyond PID_MAX can never resolve to a ppid, and is not a denial"
    );
}

/// A failed `proc_listallpids` is `Unassessable` naming the call, not an empty snapshot a tree
/// walk would read as "no descendants". Mutants: "a failure becomes an empty list";
/// "`process_parents` lists through the host's kernel" (the row is left, and the listing succeeds).
#[skuld::test]
fn a_failed_pid_listing_is_unassessable_not_an_empty_snapshot() {
    let kernel = FakeKernel::over(&HostKernel).on_pids(Err(libc::EIO));
    match process_parents(&kernel) {
        Err(crate::error::Error::Unassessable { detail, source }) => {
            assert!(detail.contains("proc_listallpids"), "{detail}");
            assert!(source.is_some());
        }
        other => panic!("expected Unassessable, got {other:?}"),
    }
    assert!(kernel.all_rows_taken());
}

/// A pid denied its ppid read leaves its subtree out of the edges, and a walk over them would skip
/// it: `process_parents` is `Unassessable` naming the denied count and a sample. The list is stated
/// (pid 0 and the denied pid), so the refusal is the only row read, and no edge names an absent
/// parent. Mutants: "`denied > 0` still returns `Ok`"; "a persistent refusal is retried" (a second
/// read reaches the host's, which resolves it).
#[skuld::test]
fn a_denied_ppid_read_is_unassessable_naming_the_count_and_a_sample() {
    let me = std::process::id() as libc::c_int;
    let kernel = FakeKernel::over(&HostKernel)
        .on_pids(Ok(&[0, me]))
        .on_record_refused(me as u32);
    match process_parents(&kernel) {
        Err(crate::error::Error::Unassessable { detail, source }) => {
            assert!(detail.contains("1 of 2 pids"), "{detail}");
            assert!(detail.contains(&format!("sample: [{me}]")), "{detail}");
            assert!(source.is_none());
        }
        other => panic!("expected Unassessable, got {other:?}"),
    }
}

/// `snapshot` keeps its own policy for the same denial: it returns the edges it could read and the
/// count, over the stated list of pid 0 and the denied pid. Mutant: "`snapshot` fails like
/// `process_parents`".
#[skuld::test]
fn snapshot_reports_a_denied_ppid_read_as_a_count_not_an_error() {
    let me = std::process::id() as libc::c_int;
    let kernel = FakeKernel::over(&HostKernel)
        .on_pids(Ok(&[0, me]))
        .on_record_refused(me as u32);
    assert_eq!(snapshot(&kernel), (vec![me as u32], Vec::new(), 1));
}

/// A failed listing is an empty table and a zero count, which the fd-marker sweep reads as an
/// incomplete pass. Mutants: "a failed listing returns the host's"; "a failed listing is a list of
/// no edges and a count of the pids".
#[skuld::test]
fn snapshot_is_an_empty_blind_pass_when_the_listing_fails() {
    let kernel = FakeKernel::over(&HostKernel).on_pids(Err(libc::EIO));
    assert_eq!(snapshot(&kernel), (Vec::new(), Vec::new(), 0));
    assert!(kernel.all_rows_taken());
}

/// `process_parents` and `snapshot` join the pids the kernel lists, and only those: a non-positive pid
/// is dropped, and each edge is the parent that a stated row gives a listed pid. The kernel has no
/// other row, so a read of any other pid panics. Pid 100's parent is 0, which the list holds: the
/// kernel's own process is a listed parent like any. Mutants: the listing is read from the host (the
/// row is left, and the host's pids have no rows); a non-positive pid is joined; pid 0 is left out
/// of the listed parents (100 then names an absent parent, a second list is asked for, and the fake
/// panics).
#[skuld::test]
fn the_snapshot_joins_the_list_the_kernel_states() {
    use crate::identity::short_info;
    let listing = [0, -1, 100, 200];
    let stated = || {
        FakeKernel::new()
            .on_pids(Ok(&listing))
            .on_record(100, 1_000, short_info(0, libc::SRUN))
            .on_record(200, 2_000, short_info(100, libc::SRUN))
    };

    let kernel = stated();
    assert_eq!(
        process_parents(&kernel).expect("the stated listing"),
        [(100, 0), (200, 100)]
    );
    assert!(kernel.all_rows_taken());

    let kernel = stated();
    assert_eq!(snapshot(&kernel), (vec![100, 200], vec![(100, 0), (200, 100)], 0));
    assert!(kernel.all_rows_taken());
}

/// A list that lacks a parent some listed process names is a list the kernel cut, or one older than
/// the process: both are taken again, so a walk is not blind to a running process under the missing
/// parent. The first list lacks pid 100, which 200 names; the second holds it. Both consumers answer
/// from the second list, over a kernel stated the same way. Mutants: the list is not taken again
/// (the first list's one edge comes back, and rows are left); `process_parents` or `snapshot` lists
/// without the check.
#[skuld::test]
fn a_process_whose_parent_is_not_listed_is_listed_again() {
    use crate::identity::short_info;
    let stated = || {
        FakeKernel::new()
            .on_pids(Ok(&[0, 200]))
            .on_record(200, 2_000, short_info(100, libc::SRUN))
            .on_pids(Ok(&[0, 200, 100]))
            .on_record(200, 2_000, short_info(100, libc::SRUN))
            .on_record(100, 1_000, short_info(0, libc::SRUN))
    };

    let kernel = stated();
    assert_eq!(
        process_parents(&kernel).expect("the second list"),
        [(200, 100), (100, 0)]
    );
    assert!(kernel.all_rows_taken());

    let kernel = stated();
    assert_eq!(snapshot(&kernel), (vec![200, 100], vec![(200, 100), (100, 0)], 0));
    assert!(kernel.all_rows_taken());
}

/// A parent the list holds is not missing because its own read says it has gone: it was there, and
/// that is the exit race of any list, not a cut. One list is taken: pid 200 names 100, which the list
/// holds and whose unique-id read says `Gone`. Mutant: the parent is looked for in the edges, which
/// lack a process that has gone (a second list is asked for, and the fake panics).
#[skuld::test]
fn a_listed_parent_that_has_gone_does_not_list_again() {
    use crate::identity::{short_info, UniqRead};
    let kernel = FakeKernel::new()
        .on_pids(Ok(&[0, 200, 100]))
        .on_record(200, 2_000, short_info(100, libc::SRUN))
        .on_unique_info(100, UniqRead::Gone);
    assert_eq!(process_parents(&kernel).expect("the one list"), [(200, 100)]);
    assert!(kernel.all_rows_taken());
}
