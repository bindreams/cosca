//! Layout/value oracles for the local kinfo_proc definition. macOS-only at runtime.

use super::*;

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
