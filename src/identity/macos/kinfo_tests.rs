//! Layout/value oracles for the local kinfo_proc definition. macOS-only at runtime.

use super::*;
use crate::identity::HostKernel;

// The kernel must agree with our struct size exactly: for a real one-record fetch, XNU
// sets the written size to sizeof(struct kinfo_proc). (A NULL-buffer probe is NOT usable
// here — XNU inflates it by KERN_PROCSLOP = 5*sizeof, so it reports 6*sizeof for one pid.)
#[skuld::test]
fn kernel_writes_exactly_our_kinfo_proc_size() {
    let mut buf = [0u8; 2 * std::mem::size_of::<kinfo_proc>()];
    let mut size = buf.len();
    let mut mib = [
        libc::CTL_KERN,
        libc::KERN_PROC,
        libc::KERN_PROC_PID,
        std::process::id() as libc::c_int,
    ];
    // SAFETY: `buf`/`size` describe the buffer; sysctl writes at most `size` bytes. No
    // field is read from `buf`, so its alignment is irrelevant.
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as libc::c_uint,
            buf.as_mut_ptr() as *mut libc::c_void,
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    assert_eq!(rc, 0, "sysctl fetch failed: {}", std::io::Error::last_os_error());
    assert_eq!(
        size,
        std::mem::size_of::<kinfo_proc>(),
        "kernel kinfo_proc record size disagrees with our layout"
    );
}

// Verifies contract_violation's warn is actually captured, not just that debug panics —
// the release lane (no should_panic) asserts the captured record directly.
#[cfg_attr(debug_assertions, should_panic(expected = "synthetic"))]
#[skuld::test]
fn contract_violation_traces_then_trips() {
    crate::log_capture::install();
    let mark = crate::log_capture::mark();
    contract_violation(format_args!("synthetic contract violation (test)"));
    // Only reachable in release (debug panicked above, as expected):
    assert!(
        crate::log_capture::contains_since(mark, "synthetic contract violation (test)"),
        "the warn must have fired before the (compiled-out) tripwire"
    );
}

// Value oracle for `P_SYSTEM`. On this host (and every recent Darwin release checked, up to
// 26.5.2), `kernproc` (pid 0) is the ONLY process carrying the flag — not `launchd`/`initproc`
// (pid 1), which xnu's `killpg1` excludes from a process-group signal by a direct `p ==
// initproc` pointer check, entirely separate from its `P_SYSTEM` test (confirmed against
// xnu's own `bsd/kern/kern_sig.c`). The positive case (pid 0) is cross-checked against a second,
// independently-issued sysctl call reading the WHOLE process table (`KERN_PROC_ALL`, a different
// selector/code path from `Kernel::kinfo`'s own `KERN_PROC_PID`) rather than trusting one query
// alone. The negative case is checked for pid 1 and for this test's own process.
#[skuld::test]
fn p_flag_system_bit_matches_a_second_sysctl_query() {
    // Positive: kernproc (pid 0), read via `Kernel::kinfo` (production code path, KERN_PROC_PID).
    let (crate::identity::Resolved::Found(k), _) = HostKernel.kinfo(0) else {
        panic!("pid 0 (kernproc) resolves via sysctl KERN_PROC_PID");
    };
    assert!(
        k.kp_proc.p_flag & P_SYSTEM != 0,
        "kernproc (pid 0) must be P_SYSTEM-flagged via KERN_PROC_PID"
    );

    // Cross-check: an independently-issued KERN_PROC_ALL scan must agree pid 0 carries the
    // same bit — a different selector/code path from the KERN_PROC_PID query above.
    let mut mib = [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_ALL, 0];
    let mut len: libc::size_t = 0;
    // SAFETY: a size query — null buffer, `len` receives the byte count.
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as libc::c_uint,
            std::ptr::null_mut(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    assert_eq!(
        rc,
        0,
        "KERN_PROC_ALL sizing query failed: {}",
        std::io::Error::last_os_error()
    );
    let record = std::mem::size_of::<kinfo_proc>();
    let mut buf: Vec<kinfo_proc> = Vec::with_capacity(len / record + 8);
    let mut got = buf.capacity() * record;
    // SAFETY: `buf` has room for `got` bytes of records; sysctl writes at most `got`.
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as libc::c_uint,
            buf.as_mut_ptr().cast(),
            &mut got,
            std::ptr::null_mut(),
            0,
        )
    };
    assert_eq!(rc, 0, "KERN_PROC_ALL fetch failed: {}", std::io::Error::last_os_error());
    // SAFETY: sysctl initialised exactly `got / record` whole records.
    unsafe { buf.set_len(got / record) };
    let kernproc = buf
        .iter()
        .find(|k| k.kp_proc.p_pid == 0)
        .expect("pid 0 (kernproc) present in a KERN_PROC_ALL scan");
    assert!(
        kernproc.kp_proc.p_flag & P_SYSTEM != 0,
        "kernproc (pid 0) must be P_SYSTEM-flagged via the independent KERN_PROC_ALL scan too"
    );

    // Negative: neither pid 1 (launchd, root-owned) nor this test process is P_SYSTEM-flagged.
    for pid in [1, std::process::id() as libc::c_int] {
        let (crate::identity::Resolved::Found(k), _) = HostKernel.kinfo(pid as super::super::RawPid) else {
            panic!("pid {pid} resolves via sysctl");
        };
        assert!(
            k.kp_proc.p_flag & P_SYSTEM == 0,
            "pid {pid} must not be P_SYSTEM-flagged via sysctl"
        );
    }
}

// What one sysctl call's result means. Mutants: `EINTR` is not retried; a refusal is a contract
// violation (a sandbox then trips the debug tripwire), or an `ENOMEM` / `EINVAL` is quiet; a record of
// another size is trusted; an empty reply is a violation.
#[skuld::test]
fn a_sysctl_result_is_classified_by_its_errno_and_size() {
    let failed = |errno| std::io::Error::from_raw_os_error(errno);
    let size = std::mem::size_of::<kinfo_proc>();
    assert!(matches!(classify(7, Err(failed(libc::EINTR))), SysctlOutcome::Retry));
    assert!(matches!(classify(7, Err(failed(libc::ESRCH))), SysctlOutcome::Gone));
    assert!(matches!(classify(7, Ok(0)), SysctlOutcome::Gone));
    assert!(matches!(classify(7, Ok(size)), SysctlOutcome::Record));
    for errno in [libc::EPERM, libc::EACCES] {
        match classify(7, Err(failed(errno))) {
            SysctlOutcome::Refused(e) => assert_eq!(e.raw_os_error(), Some(errno)),
            other => panic!("errno {errno} is a refusal, got {other:?}"),
        }
    }
    for errno in [libc::ENOMEM, libc::EINVAL] {
        match classify(7, Err(failed(errno))) {
            SysctlOutcome::Violation { message, error } => {
                assert!(message.contains("sysctl(KERN_PROC_PID, 7) failed"), "{message}");
                assert_eq!(error.raw_os_error(), Some(errno), "the errno stays the read's cause");
            }
            other => panic!("errno {errno} is a contract violation, got {other:?}"),
        }
    }
    for wrote in [size - 1, size + 1] {
        match classify(7, Ok(wrote)) {
            SysctlOutcome::Violation { message, error } => {
                assert_eq!(
                    message,
                    format!("sysctl(KERN_PROC_PID, 7) wrote {wrote} bytes, expected {size}")
                );
                assert_eq!(error.to_string(), message);
            }
            other => panic!("{wrote} bytes is layout drift, got {other:?}"),
        }
    }
}
