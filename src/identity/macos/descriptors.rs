//! The one macOS lister of a process's open descriptors: `proc_pidinfo(PROC_PIDLISTFDS)`, sized,
//! filled and grown until the kernel's answer provably fits the buffer. [`descriptors`] gives every
//! descriptor with its kind; a caller that wants one kind filters.

use super::clear_errno_and_call;
use super::RawPid;

/// The outcome of trying to read `pid`'s descriptors — a tri-state, not a `Vec` alone, because a
/// whole-host sweep and a re-check of a KNOWN candidate need to react to a denial completely
/// differently. See each caller for why.
pub(crate) enum DescriptorsOutcome {
    /// The fd table was read; these are its descriptors (possibly none), each with its kind.
    Found(Vec<libc::proc_fdinfo>),
    /// The pid is gone (`ESRCH`) — expected, never worth logging.
    Gone,
    /// The OS refused the query (measured: `EPERM`, returned as `0` — see [`descriptors`]). Whether
    /// this is worth logging depends on WHO is asking; [`descriptors`] itself stays silent.
    Denied,
}

/// `pid`'s open descriptors, as a [`DescriptorsOutcome`] — see there for what each variant means and
/// why the caller, not this function, decides whether a denial is worth logging.
///
/// **Measured on this host: `PROC_PIDLISTFDS` reports a denial by returning `0` with
/// `errno == EPERM`, NOT a negative value.** `proc_pidinfo(1, PROC_PIDLISTFDS, …)` (pid 1,
/// root-owned, from an unprivileged caller) returns `0`/`EPERM` for both the sizing and fill
/// forms; across the live table, every EPERM-denied pid returned exactly `0`, none returned
/// negative. This matches `identity::macos::pidinfo`'s established handling of the sibling
/// `PROC_PIDTBSDINFO` call: gate on `n <= 0`, then classify by errno. So the failure gate here
/// is `<= 0`, not `< 0` — and because `0` is ALSO the legitimate "successful, empty answer"
/// return (e.g. a zombie with no open fds), `errno` must be cleared immediately before each
/// call (`clear_errno_and_call`) so a `0` return can be told apart from an `EPERM` one: success
/// never touches `errno`, so it reads back as whatever this call just zeroed it to.
///
/// The kernel fills the buffer and reports bytes written with no error on truncation, so a
/// short list is indistinguishable from a complete one unless the buffer was provably larger
/// than the answer. Re-read with a doubled capacity until it is — a truncated fd list means a
/// holder silently missed.
pub(crate) fn descriptors(pid: RawPid) -> DescriptorsOutcome {
    let entry = std::mem::size_of::<libc::proc_fdinfo>();
    let needed = clear_errno_and_call(|| unsafe {
        libc::proc_pidinfo(pid as libc::c_int, libc::PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0)
    });
    if needed <= 0 {
        return classify_pidlistfds_failure();
    }
    let mut cap = needed as usize / entry + 16;
    loop {
        let buf_bytes = match fd_list_buf_bytes(cap, entry) {
            Ok(b) => b,
            Err(e) => {
                // A loud, per-pid denial, not a wrapped cast: matches `collect_pids`'s sibling
                // over-report guard in spirit — a contract this call cannot honor must fail
                // rather than silently truncate. Folded into `Denied` (counted, aggregated by
                // the sweep) rather than propagated as a hard error: one pid with an
                // unenumerable fd table must not abort a whole-host sweep.
                log::warn!(
                    "pid {pid}'s open-fd count cannot be enumerated ({report}); treating \
                     as denied for this pass",
                    report = crate::error::Report(&e)
                );
                return DescriptorsOutcome::Denied;
            }
        };
        let mut fds: Vec<libc::proc_fdinfo> = vec![unsafe { std::mem::zeroed() }; cap];
        // SAFETY: `fds` owns `buf_bytes` writable bytes (`fd_list_buf_bytes` computed it from
        // the SAME `cap`/`entry` that sized `fds`, and failed loudly above rather than wrap);
        // proc_pidinfo writes proc_fdinfo records.
        let written = clear_errno_and_call(|| unsafe {
            libc::proc_pidinfo(
                pid as libc::c_int,
                libc::PROC_PIDLISTFDS,
                0,
                fds.as_mut_ptr() as *mut libc::c_void,
                buf_bytes,
            )
        });
        if written <= 0 {
            return classify_pidlistfds_failure();
        }
        let count = written as usize / entry;
        if count > cap {
            // The over-report guard `collect_pids` has too: the kernel cannot legitimately
            // write more entries than the buffer it was handed. Folding this into "ask again
            // with more room" would silently accept an out-of-contract overwrite past `fds`'s
            // own allocation instead of failing loudly on it.
            log::warn!(
                "pid {pid}'s proc_pidinfo(PROC_PIDLISTFDS) reported {count} entries \
                 into a {cap}-entry buffer; treating as denied for this pass"
            );
            return DescriptorsOutcome::Denied;
        }
        if count == cap {
            cap *= 2;
            continue;
        }
        fds.truncate(count);
        return DescriptorsOutcome::Found(fds);
    }
}

/// The `proc_pidinfo` buffer-size argument for `cap` `proc_fdinfo` entries. Mirrors
/// `size_argument_for` in `identity/macos/pids.rs`, guarding the identical hazard: `cap` doubles
/// unbounded in `descriptors`'s retry loop, and an unchecked `as libc::c_int` cast wraps
/// once `cap * entry` passes `i32::MAX`, producing an arbitrary size that no longer describes
/// the buffer `fds` actually is — the exact correspondence the caller's `// SAFETY:` comment
/// depends on.
fn fd_list_buf_bytes(cap: usize, entry: usize) -> std::io::Result<libc::c_int> {
    cap.checked_mul(entry)
        .and_then(|bytes| libc::c_int::try_from(bytes).ok())
        .ok_or_else(|| {
            std::io::Error::other(format!(
                "a {cap}-entry proc_fdinfo buffer cannot be described in proc_pidinfo's int \
                 size argument"
            ))
        })
}

/// Classifies a `<= 0` `PROC_PIDLISTFDS` return, following a call made through
/// `clear_errno_and_call`. `errno == 0` (never touched) means the call genuinely succeeded with
/// an empty answer; `ESRCH` means gone; anything else (measured: `EPERM` for a cross-user
/// query) is a real denial.
fn classify_pidlistfds_failure() -> DescriptorsOutcome {
    let e = std::io::Error::last_os_error();
    match e.raw_os_error() {
        None | Some(0) => DescriptorsOutcome::Found(Vec::new()), // genuine empty success, not a failure
        Some(libc::ESRCH) => DescriptorsOutcome::Gone,
        _ => DescriptorsOutcome::Denied,
    }
}

#[cfg(test)]
#[path = "descriptors_tests.rs"]
mod descriptors_tests;
