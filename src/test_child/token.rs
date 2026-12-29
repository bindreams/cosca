//! Access tokens for tests: this process's own, a restricted copy of it, and the privileges a token holds.

use std::os::windows::io::{FromRawHandle as _, OwnedHandle};

use windows::core::Owned;
use windows::Win32::Foundation::{HANDLE, LUID};
use windows::Win32::Security::{
    CreateRestrictedToken, GetTokenInformation, TokenPrivileges, DISABLE_MAX_PRIVILEGE, LUID_AND_ATTRIBUTES,
    TOKEN_ACCESS_MASK, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_QUERY,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// This process's token, open for `access`. The caller closes it.
pub(crate) fn open_process_token(access: TOKEN_ACCESS_MASK) -> windows::core::Result<HANDLE> {
    let mut token = HANDLE::default();
    // SAFETY: `GetCurrentProcess` returns a pseudo-handle needing no close; `token` is a valid
    // `&mut` out-param.
    unsafe { OpenProcessToken(GetCurrentProcess(), access, &mut token) }?;
    Ok(token)
}

/// A copy of this process's token without its privileges, `SeChangeNotifyPrivilege` excepted, open for a spawn
/// with it. The user, the groups and the integrity level stay.
pub(crate) fn without_privileges() -> OwnedHandle {
    let own = open_process_token(TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY).expect("OpenProcessToken");
    // SAFETY: a fresh handle, owned from here on.
    let own = unsafe { Owned::new(own) };
    let mut copy = HANDLE::default();
    // SAFETY: `own` is live, and `copy` is a valid out-param.
    unsafe { CreateRestrictedToken(*own, DISABLE_MAX_PRIVILEGE, None, None, None, &mut copy) }
        .expect("CreateRestrictedToken");
    // SAFETY: a fresh handle nothing else owns.
    unsafe { OwnedHandle::from_raw_handle(copy.0) }
}

/// The privileges `token` holds, enabled or not.
pub(crate) fn privileges(token: HANDLE) -> Vec<LUID> {
    let mut needed = 0u32;
    // SAFETY: a null buffer with length 0 is the documented size query; it fails with
    // ERROR_INSUFFICIENT_BUFFER and writes the required size.
    _ = unsafe { GetTokenInformation(token, TokenPrivileges, None, 0, &mut needed) };
    // u32-backed so the `TOKEN_PRIVILEGES` cast below is 4-aligned, as it requires.
    let mut buf = vec![0u32; (needed as usize).div_ceil(4).max(1)];
    // SAFETY: `buf` is at least `needed` bytes.
    unsafe {
        GetTokenInformation(
            token,
            TokenPrivileges,
            Some(buf.as_mut_ptr().cast()),
            (buf.len() * 4) as u32,
            &mut needed,
        )
    }
    .expect("GetTokenInformation(TokenPrivileges)");
    // SAFETY: the kernel wrote a `TOKEN_PRIVILEGES` — a `u32` count followed by that many
    // `LUID_AND_ATTRIBUTES`, both 4-byte types — at the head of a 4-aligned buffer.
    let count = unsafe { *buf.as_ptr().cast::<u32>() } as usize;
    // A hard `assert!`, and against the buffer's real length, not `needed`, which is only what the kernel
    // reported: `from_raw_parts` below reads past `buf` if this does not hold.
    assert!(
        size_of::<u32>() + count * size_of::<LUID_AND_ATTRIBUTES>() <= buf.len() * size_of::<u32>(),
        "GetTokenInformation(TokenPrivileges) reported PrivilegeCount {count} that does not fit \
         in the {}-byte buffer actually allocated",
        buf.len() * size_of::<u32>()
    );
    // SAFETY: `count` is how many `LUID_AND_ATTRIBUTES` the call wrote after the leading `u32` count, which the
    // assertion above confirms fits in `buf`.
    let held = unsafe { std::slice::from_raw_parts(buf.as_ptr().add(1).cast::<LUID_AND_ATTRIBUTES>(), count) };
    held.iter().map(|p| p.Luid).collect()
}

/// The numbers of the privileges this process's token holds, separated by spaces.
pub(crate) fn own_privileges() -> String {
    let own = open_process_token(TOKEN_QUERY).expect("OpenProcessToken");
    // SAFETY: a fresh handle, owned from here on.
    let own = unsafe { Owned::new(own) };
    let numbers = privileges(*own).into_iter().map(|luid| luid.LowPart.to_string());
    numbers.collect::<Vec<_>>().join(" ")
}
