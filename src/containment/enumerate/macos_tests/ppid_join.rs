//! The ppid join: `join_edges`, `process_parents`, and `ppid_of`'s failure branches.

use crate::identity::{FakeKernel, HostKernel, Resolved};

use super::super::{join_edges, ppid_of, process_parents, snapshot, Denied, Joined, DENIED_SAMPLE_CAP};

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
    let mut joined = Joined::default();
    join_edges(&HostKernel, &[0, -1, me], &mut joined);
    let parent_after = std::os::unix::process::parent_id();
    let Joined { edges: out, denied } = joined;
    assert_eq!(denied.count, 0, "0 and -1 must not be counted as denied ppid lookups");
    assert!(
        denied.sample.is_empty(),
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
    let mut joined = Joined::default();
    join_edges(&HostKernel, &unresolvable, &mut joined);
    let Joined { edges: out, denied } = joined;
    assert!(out.is_empty(), "none of these pids can resolve to an edge");
    assert_eq!(
        denied.count, 0,
        "a pid that is simply gone must not be counted as denied"
    );
    assert!(
        denied.sample.is_empty(),
        "a Gone pid must not be sampled either — only Unknown is"
    );
}

/// The denied-sample cap, pinned against [`Denied::push`]: `DENIED_SAMPLE_CAP + 2` pushes keep
/// exactly the first `DENIED_SAMPLE_CAP`, not a later window.
#[skuld::test]
fn push_denied_sample_caps_at_the_limit() {
    let mut denied = Denied::default();
    for pid in 0..(DENIED_SAMPLE_CAP as libc::c_int + 2) {
        denied.push(pid, Default::default());
    }
    let sample = denied.sample;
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
        ppid_of(&HostKernel, 1).0,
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
        ppid_of(&HostKernel, libc::c_int::MAX).0,
        Resolved::Gone,
        "a pid beyond PID_MAX can never resolve to a ppid, and is not a denial"
    );
}

/// A failed `proc_listallpids` is `Unassessable` naming the call, not an empty snapshot a tree
/// walk would read as "no descendants", and the error is its only report. Mutants: "a failure becomes
/// an empty list"; "`process_parents` lists through the host's kernel" (the row is left, and the listing
/// succeeds); "`process_parents` warns of the failure it returns".
#[skuld::test]
fn a_failed_pid_listing_is_unassessable_not_an_empty_snapshot() {
    crate::log_capture::install();
    let mark = crate::log_capture::mark();
    let kernel = FakeKernel::over(&HostKernel).on_pids(Err(libc::EIO));
    let got = process_parents(&kernel);
    assert_eq!(crate::log_capture::warns_since(mark, ""), Vec::<String>::new());
    match got {
        Err(crate::error::Error::Unassessable { detail, source }) => {
            assert!(detail.contains("proc_listallpids"), "{detail}");
            assert_eq!(
                source.and_then(|e| crate::error::first_os_code(&*e)),
                Some(libc::EIO),
                "the errno is the cause"
            );
        }
        other => panic!("expected Unassessable, got {other:?}"),
    }
    assert!(kernel.all_rows_taken());
}

/// A pid denied its ppid read leaves its subtree out of the edges, and a walk over them would skip
/// it: `process_parents` is `Unassessable` naming the denied count and a sample, with the pid and what
/// failed (the errno, or a partial record's sizes) as its source, and the error is its only report.
/// [`snapshot`], which drops the same failure, says it in its one `debug` line.
/// Mutants: "`denied > 0` still returns `Ok`"; "a persistent refusal is retried" (a second read reaches the
/// host's, which resolves it); "the source is left out"; "`process_parents` warns of the denial it returns".
#[skuld::test]
fn a_denied_ppid_read_is_unassessable_naming_the_count_a_sample_and_the_failed_read() {
    use crate::identity::ReadErr;

    crate::log_capture::install();
    let me = std::process::id() as libc::c_int;
    let refusal = std::io::Error::from_raw_os_error(libc::EPERM).to_string();
    for (failure, said) in [
        (ReadErr::Refused(libc::EPERM), refusal.as_str()),
        (
            ReadErr::Partial {
                wrote: 24,
                expected: 64,
            },
            "24 of 64 bytes",
        ),
    ] {
        let mark = crate::log_capture::mark();
        let got = process_parents(&FakeKernel::over(&HostKernel).on_short_bsd(me as u32, Err(failure)));
        assert_eq!(crate::log_capture::warns_since(mark, ""), Vec::<String>::new());
        match got {
            Err(crate::error::Error::Unassessable { detail, source }) => {
                assert!(detail.contains("1 of "), "{detail}");
                assert!(detail.contains(&format!("sample: [{me}]")), "{detail}");
                let source = crate::error::said(&*source.expect("the failed read is the source"));
                assert!(
                    source.contains(&format!("pid {me}")) && source.contains(said),
                    "{source}"
                );
            }
            other => panic!("expected Unassessable, got {other:?}"),
        }

        let mark = crate::log_capture::mark();
        snapshot(&FakeKernel::over(&HostKernel).on_short_bsd(me as u32, Err(failure)));
        let logged = crate::log_capture::records_since_on_current_thread(mark, said);
        assert!(matches!(logged.as_slice(), [(log::Level::Debug, _)]), "{logged:?}");
    }
}

/// `snapshot` keeps its own policy for the same denial: it returns the edges it could read and the
/// count. Mutant: "`snapshot` fails like `process_parents`".
#[skuld::test]
fn snapshot_reports_a_denied_ppid_read_as_a_count_not_an_error() {
    let me = std::process::id() as libc::c_int;
    let (pids, edges, denied) = snapshot(&FakeKernel::over(&HostKernel).on_record_refused(me as u32));
    assert_eq!(denied, 1);
    assert!(pids.contains(&(me as u32)));
    assert!(!edges.iter().any(|&(pid, _)| pid == me as u32));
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
/// other row, so a read of any other pid panics. Pid 100's parent is 0, which the list holds, so no
/// parent is read by its pid. Mutants: the listing is read from the host (the row is left, and the
/// host's pids have no rows); a non-positive pid is joined.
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

/// A list that lacks a parent some listed process names is a list the kernel cut, or one older than the
/// process. The parent is read by its pid, and so is its parent when that is missing too, so a walk
/// reaches a running process under the missing parent. One list is stated, so a second panics. The list
/// lacks pid 100, which 200 names, and pid 50, which 100 names. Both consumers give the same edges, and
/// `snapshot` lists the added pids. Mutants: the parent is not read; only one level is read; the list is
/// taken again; the added pids are left out of the pids.
#[skuld::test]
fn a_parent_the_list_lacks_is_read_by_its_pid() {
    use crate::identity::short_info;
    let stated = || {
        FakeKernel::new()
            .on_pids(Ok(&[0, 200]))
            .on_record(200, 2_000, short_info(100, libc::SRUN))
            .on_record(100, 1_000, short_info(50, libc::SRUN))
            .on_record(50, 500, short_info(0, libc::SRUN))
    };

    let kernel = stated();
    assert_eq!(
        process_parents(&kernel).expect("the stated list"),
        [(200, 100), (100, 50), (50, 0)]
    );
    assert!(kernel.all_rows_taken());

    let kernel = stated();
    assert_eq!(
        snapshot(&kernel),
        (vec![200, 100, 50], vec![(200, 100), (100, 50), (50, 0)], 0)
    );
    assert!(kernel.all_rows_taken());
}

/// A parent the list holds is not read again because its own read says it has gone: it was there, and
/// that is the exit race of any list, not a cut. Pid 200 names 100, which the list holds and whose
/// unique-id read says `Gone`. Mutant: the parent is looked for in the edges, which lack a process
/// that has gone (100 is read a second time, and the fake panics).
#[skuld::test]
fn a_listed_parent_that_has_gone_is_not_read_again() {
    use crate::identity::{short_info, UniqRead};
    let kernel = FakeKernel::new()
        .on_pids(Ok(&[0, 200, 100]))
        .on_record(200, 2_000, short_info(100, libc::SRUN))
        .on_unique_info(100, UniqRead::Gone);
    assert_eq!(process_parents(&kernel).expect("the one list"), [(200, 100)]);
    assert!(kernel.all_rows_taken());
}

/// A parent the list lacks and that is gone when it is read gets no edge, and is read once. Pid 200
/// names 100, which the list lacks and whose unique-id read says `Gone`. Mutant: the parent is looked
/// for again until it has an edge (100 is read a second time, and the fake panics).
#[skuld::test]
fn an_absent_parent_that_has_gone_is_read_once() {
    use crate::identity::{short_info, UniqRead};
    let kernel = FakeKernel::new()
        .on_pids(Ok(&[0, 200]))
        .on_record(200, 2_000, short_info(100, libc::SRUN))
        .on_unique_info(100, UniqRead::Gone);
    assert_eq!(process_parents(&kernel).expect("the one list"), [(200, 100)]);
    assert!(kernel.all_rows_taken());
}

/// An absent parent denied its read is counted like a listed pid denied one: the added pids are in the
/// total. Pid 200 names 100, which the list lacks and whose unique-id read is refused. `process_parents`
/// is `Unassessable` naming "1 of 3 pids" and the sample `[100]`; `snapshot` counts 1. Mutant: the added
/// reads' denials are dropped.
#[skuld::test]
fn an_absent_parent_denied_its_read_is_counted() {
    use crate::identity::{short_info, UniqRead};
    let stated = || {
        FakeKernel::new()
            .on_pids(Ok(&[0, 200]))
            .on_record(200, 2_000, short_info(100, libc::SRUN))
            .on_unique_info(100, UniqRead::Refused(libc::EPERM))
    };

    let kernel = stated();
    match process_parents(&kernel) {
        Err(crate::error::Error::Unassessable { detail, source }) => {
            assert!(detail.contains("1 of 3 pids"), "{detail}");
            assert!(detail.contains("sample: [100]"), "{detail}");
            assert_eq!(
                source.and_then(|e| crate::error::first_os_code(&*e)),
                Some(libc::EPERM),
                "the errno is the cause"
            );
        }
        other => panic!("expected Unassessable, got {other:?}"),
    }
    assert!(kernel.all_rows_taken());

    let kernel = stated();
    assert_eq!(snapshot(&kernel), (vec![200, 100], vec![(200, 100)], 1));
    assert!(kernel.all_rows_taken());
}

/// A walk reaches a running process through a parent the list lacks. The list is `[0, member]`: it
/// lacks this process, which the member names, and this process's parent, which names this process. The
/// walk from that parent finds this process, then the member. It only reads. Mutant: the parent is not
/// read (nothing names the root, and the answer is empty).
#[skuld::test]
fn a_walk_reaches_a_process_through_a_parent_the_list_lacks() {
    use crate::identity::ProcessId;
    use crate::test_child::{live_exiting_member, release_unsignalled};
    let (child, member) = live_exiting_member();
    let me = ProcessId::current();
    let root = ProcessId::of(std::os::unix::process::parent_id())
        .found()
        .expect("this process's parent is live");
    let kernel = FakeKernel::over(&HostKernel).on_pids(Ok(&[0, member.pid() as libc::c_int]));
    let found = root
        .children_with(&kernel, crate::Recursive::Yes)
        .expect("the walk over the stated list");
    assert_eq!(found, [me, member]);
    assert!(kernel.all_rows_taken());
    release_unsignalled(child);
}
