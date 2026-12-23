//! Seatbelt, macOS's sandbox, entered by the calling process.

use crate::test_own_process::Completion;

unsafe extern "C" {
    fn sandbox_init(profile: *const libc::c_char, flags: u64, errorbuf: *mut *mut libc::c_char) -> libc::c_int;
}

/// Denies this process `proc_pidinfo` for the rest of its life, of itself and of any other process. So the
/// test runs in a process of its own (`own_process`).
pub(crate) fn deny_process_info(_own_process: &Completion) {
    let profile = c"(version 1)(allow default)(deny process-info*)";
    let mut error = std::ptr::null_mut();
    // SAFETY: a profile text (flags 0), and a pointer for the error text.
    let entered = unsafe { sandbox_init(profile.as_ptr(), 0, &mut error) };
    assert_eq!(entered, 0, "sandbox_init");
}
