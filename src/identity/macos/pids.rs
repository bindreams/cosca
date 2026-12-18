//! The macOS pid listings: `proc_listallpids` (every pid) and `proc_listpids(PROC_PGRP_ONLY)` (one
//! process group's), each sized, filled and grown until the kernel reports fewer pids than the buffer
//! holds. [`host_pids`] and [`host_group_pids`] are `HostKernel`'s reads.
//!
//! The kernel can cut the list of every pid without saying so. It reads the number of processes, adds 20,
//! and only then takes the list lock; if more processes than that start in between, it stops at the
//! number (`proc_listpids`, xnu `bsd/kern/proc_info.c`; seen in 76 of 2,000,000 listings under fork bursts
//! on macOS 26, #75). It lists the processes whose exit has not begun first, newest first, and after them
//! the exiting ones and the zombies. Its own process, pid 0, is the oldest of the first kind. So
//! `fill_all` lists again until pid 0 is in the answer, and then every process whose exit had not begun is
//! in it. This order is not documented; `pids_tests/live_pid_list.rs` pins it.
//!
//! A list with pid 0 can still lack zombies and processes whose exit has begun. They leave no new child
//! running, so there is nothing to kill. A walk does not wait for one it did not see, and does not reach
//! the children still under it, as for any parent that exits during a walk.
//!
//! `proc_listpids(PROC_PGRP_ONLY)` has the same cap, but counts the group's members alone: a cut needs the
//! group to gain more members in that moment than there are other processes, plus 20. A cut answer is
//! never empty.

/// Extra pid slots asked for on top of the kernel's sizing answer, so the common case
/// needs exactly one fill: the process set can grow between the sizing call and the fill.
const HEADROOM: usize = 16;

/// Buffer capacity, in PIDS, for a sizing answer of `needed` pids.
///
/// `proc_listallpids` is one of the libproc wrappers that CONVERTS before returning: it
/// calls `proc_listpids` — which answers in bytes — and divides by `sizeof(int)`. Both its
/// sizing answer and its fill answer are therefore PID COUNTS, unlike `proc_listpids` and
/// `proc_listpidspath`, which answer in bytes.
///
/// `needed` is a count `interpret_written` read from a `c_int`, so the sum cannot overflow.
fn capacity_for(needed: usize) -> usize {
    needed + HEADROOM
}

/// `proc_listallpids`' buffer-size argument — an `int` of BYTES — for a buffer of
/// `pid_count` pids. An error rather than a wrapped cast: a wrapped size would describe an
/// allocation that does not exist.
///
/// A negative `buffersize` is not rejected by `proc_listallpids` itself (measured: it is
/// silently read as a large unsigned byte count) - so callers of this function's output
/// depend on it never producing one. That contract is asserted below, not just documented:
/// `checked_mul` operates on `usize` (never negative) and `c_int::try_from` only succeeds
/// for values in `0..=c_int::MAX`, so the assertion cannot fire without a bug in this
/// function or in `c_int::try_from` itself - it exists to make that invariant loud rather
/// than assumed.
fn size_argument_for(pid_count: usize) -> std::io::Result<libc::c_int> {
    let bytes = pid_count
        .checked_mul(std::mem::size_of::<libc::c_int>())
        .and_then(|bytes| libc::c_int::try_from(bytes).ok())
        .ok_or_else(|| {
            std::io::Error::other(format!(
                "a {pid_count}-pid buffer cannot be described in proc_listallpids' int size argument"
            ))
        })?;
    debug_assert!(
        bytes >= 0,
        "size_argument_for must never return a negative buffersize, got {bytes}"
    );
    Ok(bytes)
}

/// A completed fill. `Debug` so tests can call `.expect_err(..)` on a `Result<Filled, _>`.
#[derive(Debug)]
struct Filled {
    pids: Vec<libc::c_int>,
    /// How many fills it took. `1` means [`capacity_for`] asked for enough room the first
    /// time.
    #[cfg_attr(
        not(test),
        allow(dead_code, reason = "read only by pids_tests' grow_loop/live_pid_list assertions")
    )]
    rounds: usize,
}

/// Interpret `proc_listallpids`' raw return value as a pid count or an error.
///
/// Measured: a genuine kernel failure (a bad buffer pointer, EFAULT) reports as `0`,
/// never negative — so `written <= 0` is the correct failure guard. Narrowing it to
/// `written < 0` would read a real failure as a successful empty pid list. Applies
/// identically to the sizing form's return (also `proc_listallpids`, also measured
/// success-as-positive / failure-as-`0`).
///
/// Must be called immediately after the syscall whose return value it interprets —
/// `last_os_error` reads whatever errno the most recently invoked libc call left behind.
fn interpret_written(written: libc::c_int) -> std::io::Result<usize> {
    if written <= 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(written as usize)
}

/// A pid buffer, as [`allocate_pids`] made it.
#[derive(Debug)]
struct PidBuffer {
    pids: Vec<libc::c_int>,
    /// `pids`' length in bytes, as `proc_listallpids`' size argument ([`size_argument_for`]).
    size_argument: libc::c_int,
}

/// One `proc_listallpids` fill into `buf`, answering in PIDS (see [`capacity_for`]).
fn fill_from_kernel(buf: &mut PidBuffer) -> std::io::Result<usize> {
    // SAFETY: `buf.pids` owns `buf.size_argument` writable bytes (`allocate_pids` computed the
    // size from the length it allocated); proc_listallpids writes c_ints into it and never past
    // the size it is given.
    let written = unsafe { libc::proc_listallpids(buf.pids.as_mut_ptr().cast(), buf.size_argument) };
    interpret_written(written)
}

/// Fill a growing buffer until the kernel's answer proves the buffer was not the limit —
/// until it reports FEWER pids than the buffer could hold.
///
/// The kernel fills whatever buffer it is handed and reports how many pids it wrote; it
/// does NOT report truncation. An answer equal to the capacity is therefore ambiguous —
/// the list may have been cut off at the buffer's edge — and the only way to tell is to
/// ask again with more room. This is why a fixed headroom is not enough: it narrows the
/// window in which the answer is a silent truncation instead of closing it.
///
/// Termination is by real conditions, never a counter. Each round doubles the capacity, so either
/// the kernel's answer fits (the process table is bounded by `maxproc`) or the byte size stops
/// fitting in an `int` and `allocate` errors. The production `allocate_pids` checks the size
/// BEFORE allocating, so the error is reachable without first attempting the allocation it
/// would have rejected, and doubling cannot overflow because `size_argument_for` refuses
/// every capacity above `i32::MAX / 4` first.
///
/// `fill` and `allocate` are both injected: `fill` so the doubling logic can be pinned against
/// an exact, host-independent total and its error branch driven deterministically - a live
/// kernel CAN be forced to saturate on demand by starting from a deliberately small `cap` (see
/// `collect_pids_grows_against_the_live_kernel`), but not to report a specific total or an
/// error; `allocate` so both the doubling-then-refusal path and an allocation failure can be
/// driven deterministically without a real run to the true ~536M-pid boundary or genuine
/// memory pressure. Production passes [`fill_from_kernel`] and [`allocate_pids`]; that exact
/// composition is pinned live in `collect_pids_grows_against_the_live_kernel`.
///
/// Contracts, asserted in debug: `cap` is nonzero, `allocate` answers a buffer of `cap` pids
/// (so each round's is larger than the last), and `fill` writes at most the buffer's length. A
/// zero or non-growing buffer would never end the loop.
fn collect_pids(
    mut cap: usize,
    mut fill: impl FnMut(&mut PidBuffer) -> std::io::Result<usize>,
    mut allocate: impl FnMut(usize) -> std::io::Result<PidBuffer>,
) -> std::io::Result<Filled> {
    debug_assert!(cap > 0, "collect_pids needs a nonzero cap");
    let mut rounds = 0;
    loop {
        rounds += 1;
        let mut buf = allocate(cap)?;
        let n = buf.pids.len();
        debug_assert_eq!(n, cap, "allocate answers a buffer of exactly cap pids");

        let written = fill(&mut buf)?;
        debug_assert!(written <= n, "fill wrote {written} pids into a {n}-pid buffer");
        if written < n {
            buf.pids.truncate(written);
            return Ok(Filled { pids: buf.pids, rounds });
        }
        // The buffer was the limit (or exactly matched it) — ask again with room.
        cap *= 2;
    }
}

/// The production `allocate` step: validate the size argument, then reserve fallibly.
/// `try_reserve_exact`, not `vec![0; cap]`: a failed reservation of this buffer is an `Err`
/// the listing's caller reports (`process_parents`: `Unassessable`; `snapshot`: a blind
/// pass) rather than the abort `handle_alloc_error` would take. `resize` after a
/// successful reservation cannot reallocate, so it cannot abort either.
fn allocate_pids(cap: usize) -> std::io::Result<PidBuffer> {
    let size_argument = size_argument_for(cap)?;
    let mut pids: Vec<libc::c_int> = Vec::new();
    pids.try_reserve_exact(cap).map_err(|e| {
        crate::error::io_context(
            format!("a {cap}-pid buffer could not be allocated"),
            std::io::Error::from(e),
        )
    })?;
    pids.resize(cap, 0);
    Ok(PidBuffer { pids, size_argument })
}

/// The kernel's own process. It never exits and is the oldest, so it is the last process listed whose exit
/// has not begun.
const KERNEL_PID: libc::c_int = 0;

/// Takes `list` again until its answer holds [`KERNEL_PID`]: then every process whose exit had not begun
/// is in it (see the module doc). The contract: the kernel always lists its own process.
fn list_until_uncut(mut list: impl FnMut() -> std::io::Result<Filled>) -> std::io::Result<Filled> {
    loop {
        let listed = list()?;
        if listed.pids.contains(&KERNEL_PID) {
            return Ok(listed);
        }
        log::debug!(
            "the kernel cut its list of every pid at {}; listing again",
            listed.pids.len()
        );
    }
}

/// The two live syscalls wired together. Separate from [`host_pids`] so tests can see the
/// round count and the error.
fn fill_all() -> std::io::Result<Filled> {
    list_until_uncut(|| {
        // The sizing form (null buffer, zero size) answers in PIDS — see `capacity_for`. Its
        // return is interpreted by the same rule as a fill's: `<= 0` is a failure (measured —
        // see `interpret_written`), never a legitimate "0 processes" answer. The kernel always
        // sizes for at least itself and launchd, so a `0` here is unreachable in practice; if it
        // ever fires, `interpret_written` reports it as an `Err` instead of silently proceeding
        // with a zero-sized buffer.
        // SAFETY: the sizing form of proc_listallpids takes a null buffer and a zero size.
        let needed = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
        let needed = interpret_written(needed)?;
        collect_pids(capacity_for(needed), fill_from_kernel, allocate_pids)
    })
}

/// Every pid the real kernel will list, or why it would not: [`HostKernel::pids`](crate::identity::HostKernel)'s read.
pub(super) fn host_pids() -> std::io::Result<Vec<libc::c_int>> {
    fill_all().map(|filled| filled.pids)
}

/// `proc_listpids`' type for the members of one process group (`PROC_PGRP_ONLY`, `proc_info.h`). Not
/// in `libc`.
const PROC_PGRP_ONLY: u32 = 2;

/// Every pid the real kernel lists in process group `pgid`: [`HostKernel::group_pids`](crate::identity::HostKernel)'s
/// read.
///
/// The kernel's `proc_listpids` (`proc_info.c`) answers in BYTES, unlike `proc_listallpids`. Its sizing
/// answer is the whole table's (`(nprocs + 20) * sizeof(int)`), so the first fill has room for any
/// group. It waits on no exec in transit, and it answers for any user's group (`NO_CHECK_SAME_USER`).
/// Each call's answer is read by [`group_listing_count`].
pub(super) fn host_group_pids(pgid: libc::pid_t) -> std::io::Result<Vec<libc::c_int>> {
    // SAFETY: the sizing form takes a null buffer and a zero size.
    let needed = super::clear_errno_and_call(|| unsafe {
        libc::proc_listpids(PROC_PGRP_ONLY, pgid as u32, std::ptr::null_mut(), 0)
    });
    let needed = group_listing_count(needed, last_errno())?;
    debug_assert!(needed > 0, "proc_listpids sized the table at no process");
    let fill = |buf: &mut PidBuffer| {
        // SAFETY: as `fill_from_kernel`'s: `buf.pids` owns `buf.size_argument` writable bytes, and
        // proc_listpids writes c_ints into it and never past that size.
        let written = super::clear_errno_and_call(|| unsafe {
            libc::proc_listpids(
                PROC_PGRP_ONLY,
                pgid as u32,
                buf.pids.as_mut_ptr().cast(),
                buf.size_argument,
            )
        });
        group_listing_count(written, last_errno())
    };
    collect_pids(capacity_for(needed), fill, allocate_pids).map(|filled| filled.pids)
}

/// This thread's `errno`, `0` when none is set.
fn last_errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// How many pids a `proc_listpids` call answered, from the bytes it `written` and the `errno` it left
/// (cleared before the call). libproc's `proc_listpids` (`libproc.c`) answers `0` for a failed call and
/// for a group with no member alike, so `errno` tells them apart. A negative answer is a failure.
fn group_listing_count(written: libc::c_int, errno: i32) -> std::io::Result<usize> {
    let pid_size = std::mem::size_of::<libc::c_int>();
    match (written, errno) {
        (0, 0) => Ok(0),
        (1.., _) => {
            debug_assert!(
                (written as usize).is_multiple_of(pid_size),
                "proc_listpids answered {written} bytes"
            );
            Ok(written as usize / pid_size)
        }
        (_, 0) => Err(std::io::Error::other(format!(
            "proc_listpids answered {written} and set no errno"
        ))),
        (_, errno) => Err(std::io::Error::from_raw_os_error(errno)),
    }
}

#[cfg(test)]
#[path = "pids_tests.rs"]
mod pids_tests;
