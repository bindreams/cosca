//! The grow loop: `collect_pids` driven with synthetic `fill`/`allocate` seams.

use super::super::{allocate_pids, collect_pids, list_until_uncut, Filled, PidBuffer};

/// A kernel holding `total` pids that fills whatever buffer it is handed and reports how
/// many it wrote — the real `proc_listallpids` contract, including its silence about
/// truncation. Simulated because the host's kernel cannot be made to under-report its own
/// sizing answer on demand; the live pins in `live_pid_list` drive the real syscall.
fn kernel_with(total: usize) -> impl FnMut(&mut PidBuffer) -> std::io::Result<usize> {
    move |buf| {
        let n = total.min(buf.pids.len());
        for (slot, pid) in buf.pids[..n].iter_mut().zip(1..) {
            *slot = pid;
        }
        Ok(n)
    }
}

#[skuld::test]
fn grows_until_the_buffer_is_not_the_limit() {
    // The starting capacity was 4 but 100 pids are there: the first fill saturates, and a
    // saturated answer must not be believed. 4 -> 8 -> ... -> 128 is 6 fills.
    let filled = collect_pids(4, kernel_with(100), allocate_pids).expect("fill succeeds");
    assert_eq!(
        filled.pids.len(),
        100,
        "a saturated answer must not be taken as the whole set"
    );
    assert_eq!(filled.rounds, 6, "each saturated fill doubles the buffer and retries");
}

#[skuld::test]
fn one_round_when_the_first_buffer_has_room() {
    let filled = collect_pids(16, kernel_with(3), allocate_pids).expect("fill succeeds");
    assert_eq!(
        filled.pids,
        [1, 2, 3],
        "the buffer is cut back to what the kernel wrote"
    );
    assert_eq!(filled.rounds, 1, "a buffer with room needs no retry");
}

#[skuld::test]
fn a_failing_fill_is_an_error_not_a_short_list() {
    let err = collect_pids(
        16,
        |_| Err(std::io::Error::from_raw_os_error(libc::EPERM)),
        allocate_pids,
    )
    .expect_err("a denied fill must not look like an empty process table");
    assert_eq!(err.raw_os_error(), Some(libc::EPERM));
}

/// A list the kernel cut short has no pid 0, which it lists last among the processes whose exit has not
/// begun. The first answer here is such a cut; only the second may be returned, and only two were taken.
#[skuld::test]
fn a_listing_without_the_kernels_process_is_taken_again() {
    let mut script = [vec![9, 8], vec![9, 8, 1, 0]].into_iter();
    let mut taken = 0;
    let listed = list_until_uncut(|| {
        taken += 1;
        let pids = script.next().expect("a list was taken that the script does not hold");
        Ok(Filled { pids, rounds: 1 })
    })
    .expect("the second list is whole");
    assert_eq!(listed.pids, [9, 8, 1, 0], "a list without pid 0 must not be returned");
    assert_eq!(taken, 2, "the cut list is taken again, once");
}

/// Proves the size-argument refusal without ever allocating - the ROUND-1 case:
/// `libc::c_int::MAX` pids already overflows the `int` size argument on the very first
/// `allocate_pids` call, before `collect_pids` ever reaches `cap *= 2`. The doubling-then-
/// refusal path is pinned separately, in `doubling_then_refusal_ends_in_an_error`.
#[skuld::test]
fn an_immediate_overflow_ends_in_an_error_without_allocating() {
    let err = collect_pids(libc::c_int::MAX as usize, |buf| Ok(buf.pids.len()), allocate_pids)
        .expect_err("a pid count this large cannot be described in the size argument");
    assert!(
        err.to_string().contains("int size argument"),
        "expected the size-argument refusal, got: {err}"
    );
}

/// A synthetic `allocate` step with a tiny ceiling, so a doubling sequence can be driven to
/// refusal in a few rounds without paying for real allocation anywhere near the true
/// ~536M-pid boundary `size_argument_for` enforces in production.
fn allocate_with_ceiling(limit: usize) -> impl FnMut(usize) -> std::io::Result<PidBuffer> {
    move |cap| {
        if cap > limit {
            return Err(std::io::Error::other(format!(
                "synthetic ceiling of {limit} pids exceeded"
            )));
        }
        allocate_pids(cap)
    }
}

/// The doubling-then-refusal path: several successful grow rounds, THEN a refusal - distinct
/// production control flow from the immediate round-1 overflow above. 4 -> 8 -> 16 -> 32 ->
/// 64 all succeed against the ceiling of 100; 128 does not.
#[skuld::test]
fn doubling_then_refusal_ends_in_an_error() {
    let err = collect_pids(4, |buf| Ok(buf.pids.len()), allocate_with_ceiling(100))
        .expect_err("a ceiling crossed after several successful rounds must still be an error");
    assert!(
        err.to_string().contains("ceiling"),
        "expected the ceiling refusal, got: {err}"
    );
}

/// `collect_pids` must turn an allocation failure into an `Err` it returns, never an abort -
/// pinned directly via the injected `allocate` step, since a real `try_reserve_exact` cannot
/// be made to fail deterministically without genuine memory pressure (see `allocate_pids`'s
/// own doc).
#[skuld::test]
fn a_failing_allocation_is_an_error_not_an_abort() {
    let err = collect_pids(
        16,
        |buf| Ok(buf.pids.len()),
        |_cap| Err(std::io::Error::other("synthetic allocation failure")),
    )
    .expect_err("an allocation failure must be an Err, not an abort");
    assert!(
        err.to_string().contains("synthetic allocation failure"),
        "expected the injected allocation failure, got: {err}"
    );
}

// Broken contracts. A build without the assertion must fail these by assertion, not loop: each
// `fill` stops the loop on its second call.

#[cfg(debug_assertions)]
#[skuld::test]
#[should_panic(expected = "collect_pids needs a nonzero cap")]
fn a_zero_cap_is_a_debug_assertion() {
    let mut fills = 0;
    _ = collect_pids(
        0,
        |_| {
            fills += 1;
            assert_eq!(fills, 1, "a zero cap went round again");
            Ok(0)
        },
        allocate_pids,
    );
}

#[cfg(debug_assertions)]
#[skuld::test]
#[should_panic(expected = "allocate answers a buffer of exactly cap pids")]
fn an_allocate_that_ignores_cap_is_a_debug_assertion() {
    let mut fills = 0;
    _ = collect_pids(
        8,
        |buf| {
            fills += 1;
            Ok(if fills == 1 { buf.pids.len() } else { 0 })
        },
        |_cap| allocate_pids(4),
    );
}

#[cfg(debug_assertions)]
#[skuld::test]
#[should_panic(expected = "pids into a 4-pid buffer")]
fn a_fill_reporting_more_than_the_buffer_holds_is_a_debug_assertion() {
    let mut fills = 0;
    _ = collect_pids(
        4,
        |buf| {
            fills += 1;
            Ok(if fills == 1 { buf.pids.len() + 1 } else { 0 })
        },
        allocate_pids,
    );
}
