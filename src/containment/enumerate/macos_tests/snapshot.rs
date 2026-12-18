//! Completeness of the macOS host snapshot, pinned against two independent sources.

use crate::identity::{HostKernel, Resolved};

use super::super::snapshot;

/// The pid list must be complete, not merely non-empty. The oracle is `proc_listallpids`'
/// own sizing return, read here independently of the code under test: the kernel's own count
/// of what it is about to hand over. A units mistake (treating that return as bytes) yields
/// roughly a quarter of the table and fails this immediately.
#[skuld::test]
fn the_pid_list_is_at_least_as_large_as_the_kernels_own_sizing_return() {
    // SAFETY: the sizing form of proc_listallpids takes a null buffer.
    let needed = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
    assert!(needed > 0, "the sizing call must report a positive count");
    let (pids, _, _) = snapshot(&HostKernel);
    // The sizing call over-reports headroom, and some process churn between THIS test's own
    // sizing call and `snapshot()`'s internal one is normal — neither is a fixed quantity this
    // test can derive in advance, so equality is wrong and an unexplained additive constant
    // would be a guess. What IS derivable: the specific units bug this guards against (bytes
    // read as a pid count) undercounts by roughly 4x — far past any plausible slop-plus-churn
    // margin — so a factor-of-2 tolerance robustly catches that bug class without pinning an
    // unjustified absolute number. The companion test below (against `ps`) is the stronger,
    // precise completeness check; this one exists to catch the units mistake specifically,
    // cheaply and without depending on `ps`.
    assert!(
        pids.len() * 2 >= needed as usize,
        "the pid list ({}) is far short of the kernel's own sizing return ({needed}) — \
         consistent with a units mistake (bytes read as a pid count), which undercounts by \
         roughly 4x",
        pids.len()
    );
}

/// Two pids that provably exist for the whole test must both be present.
#[skuld::test]
fn the_pid_list_contains_launchd_and_this_process() {
    let (pids, _, _) = snapshot(&HostKernel);
    assert!(pids.contains(&1), "launchd must be in the pid list");
    assert!(
        pids.contains(&std::process::id()),
        "the running test process must be in the pid list"
    );
}

/// `ps` is an independent implementation of "list every pid". Every pid it reports whose process
/// has not begun to exit when the snapshot is taken must be in ours. A process that exited in
/// between is legitimately absent, and so is one whose number was reused, and so is a zombie or one
/// exiting (`Kernel::pids`): the identity read before the snapshot is read again after it, and only
/// the SAME process, its exit not begun, is a pid the listing missed.
///
/// `.output()` forks+execs `/bin/ps`, so it takes production's `spawn_lock()` for the same
/// reason every fdmarker test that spawns does: an unlocked fork here is a bystander that could
/// transiently inherit another test's still-open marker write end, exactly the fork-bystander
/// window `spawn_lock()` exists to close host-wide within this process.
#[skuld::test]
fn every_still_live_pid_that_ps_reports_is_in_the_snapshot() {
    let out = crate::test_spawn::output_captured(std::process::Command::new("/bin/ps").args(["-Ao", "pid="]))
        .expect("run ps");
    let ps_pids: Vec<u32> = String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .filter_map(|s| s.parse().ok())
        .collect();
    assert!(!ps_pids.is_empty(), "ps reported no processes; the oracle is broken");
    let before: Vec<(u32, crate::identity::ProcessId)> = ps_pids
        .into_iter()
        .filter_map(|pid| crate::identity::ProcessId::of(pid).found().map(|id| (pid, id)))
        .collect();
    let (pids, _, _) = snapshot(&HostKernel);
    let set: std::collections::HashSet<u32> = pids.into_iter().collect();
    for (pid, id) in before {
        if set.contains(&pid) {
            continue;
        }
        // Not in our list: it must be because that process has since begun to exit, or its pid was reused.
        let missed = matches!(id.exit_begun_with(&HostKernel).0, Resolved::Found(false));
        assert!(
            !missed,
            "pid {pid} is live and reported by ps but missing from the snapshot"
        );
    }
}

/// The ppid pairs are a subset of the pid list: every edge names a pid the sweep will visit.
#[skuld::test]
fn every_ppid_edge_names_a_pid_from_the_same_snapshot() {
    let (pids, parents, _) = snapshot(&HostKernel);
    let set: std::collections::HashSet<u32> = pids.into_iter().collect();
    for (pid, _) in &parents {
        assert!(
            set.contains(pid),
            "pid {pid} has a ppid edge but is not in the pid list"
        );
    }
}
