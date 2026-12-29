//! Access tokens for tests: this process's own, restricted copies of it, a token's default DACL and privileges,
//! and this process's user.

use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};

use windows::core::Owned;
use windows::Win32::Foundation::{LocalFree, GENERIC_ALL, HANDLE, HLOCAL, LUID};
use windows::Win32::Security::Authorization::{
    BuildTrusteeWithSidW, SetEntriesInAclW, ACCESS_MODE, EXPLICIT_ACCESS_W, GRANT_ACCESS, SET_ACCESS, TRUSTEE_W,
};
use windows::Win32::Security::{
    CreateRestrictedToken, GetTokenInformation, SetTokenInformation, TokenDefaultDacl, TokenPrivileges, TokenUser, ACL,
    DISABLE_MAX_PRIVILEGE, LUID_AND_ATTRIBUTES, NO_INHERITANCE, PSID, TOKEN_ACCESS_MASK, TOKEN_ADJUST_DEFAULT,
    TOKEN_ASSIGN_PRIMARY, TOKEN_DEFAULT_DACL, TOKEN_DUPLICATE, TOKEN_INFORMATION_CLASS, TOKEN_QUERY, TOKEN_USER,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, OpenProcessToken, PROCESS_ALL_ACCESS, PROCESS_QUERY_INFORMATION,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

/// This process's token, open for `access`. The caller closes it.
pub(crate) fn open_process_token(access: TOKEN_ACCESS_MASK) -> windows::core::Result<HANDLE> {
    let mut token = HANDLE::default();
    // SAFETY: `GetCurrentProcess` returns a pseudo-handle needing no close; `token` is a valid
    // `&mut` out-param.
    unsafe { OpenProcessToken(GetCurrentProcess(), access, &mut token) }?;
    Ok(token)
}

/// The rights a token needs for a spawn with it.
const SPAWN_ACCESS: TOKEN_ACCESS_MASK = TOKEN_ACCESS_MASK(TOKEN_QUERY.0 | TOKEN_DUPLICATE.0 | TOKEN_ASSIGN_PRIMARY.0);

/// A copy of this process's token without its privileges, `SeChangeNotifyPrivilege` excepted, open for a spawn
/// with it. The user, the groups and the integrity level stay.
pub(crate) fn without_privileges() -> OwnedHandle {
    copy_without_privileges(SPAWN_ACCESS)
}

/// [`without_privileges`] whose default DACL, which the process object of a child started with it gets, grants this
/// process's account every process right but the two query rights, and nothing to anyone else. Open for
/// [`admit_own_account`] too.
pub(crate) fn locking_out_this_process() -> OwnedHandle {
    let token = copy_without_privileges(SPAWN_ACCESS | TOKEN_ADJUST_DEFAULT);
    let rights = PROCESS_ALL_ACCESS.0 & !(PROCESS_QUERY_INFORMATION.0 | PROCESS_QUERY_LIMITED_INFORMATION.0);
    set_default_dacl(&token, None, SET_ACCESS, rights);
    token
}

/// Adds to `token`'s default DACL an entry that grants this process's account `GENERIC_ALL`, as the docs of
/// [`Command::token`](crate::Command::token) advise.
pub(crate) fn admit_own_account(token: &OwnedHandle) {
    let buf = token_information(HANDLE(token.as_raw_handle()), TokenDefaultDacl);
    // SAFETY: the kernel wrote a `TOKEN_DEFAULT_DACL` at the head of the 8-aligned buffer, whose ACL is in the
    // buffer too, which lives to the end of this function.
    let current = unsafe { (*buf.as_ptr().cast::<TOKEN_DEFAULT_DACL>()).DefaultDacl };
    assert!(!current.is_null(), "the token has no default DACL to add to");
    set_default_dacl(token, Some(current.cast_const()), GRANT_ACCESS, GENERIC_ALL.0);
}

/// Sets `token`'s default DACL to `old` (`None`: an empty one) with an entry of `mode` for `rights` of this
/// process's account. `old` is live for the call.
fn set_default_dacl(token: &OwnedHandle, old: Option<*const ACL>, mode: ACCESS_MODE, rights: u32) {
    let user = CurrentUserSid::query();
    let mut trustee = TRUSTEE_W::default();
    // SAFETY: `trustee` is a zeroed `TRUSTEE_W`, and `user` outlives its use.
    unsafe { BuildTrusteeWithSidW(&mut trustee, Some(user.sid())) };
    let entry = EXPLICIT_ACCESS_W {
        grfAccessPermissions: rights,
        grfAccessMode: mode,
        grfInheritance: NO_INHERITANCE,
        Trustee: trustee,
    };
    let mut acl: *mut ACL = std::ptr::null_mut();
    // SAFETY: `entry` borrows from `user` alone, and `old` is live for the call.
    unsafe { SetEntriesInAclW(Some(&[entry]), old, &mut acl) }
        .ok()
        .expect("SetEntriesInAclW");
    let dacl = TOKEN_DEFAULT_DACL { DefaultDacl: acl };
    // SAFETY: `dacl` is a `TOKEN_DEFAULT_DACL` with a live ACL, which the call copies into the token.
    let set = unsafe {
        SetTokenInformation(
            HANDLE(token.as_raw_handle()),
            TokenDefaultDacl,
            std::ptr::from_ref(&dacl).cast(),
            size_of::<TOKEN_DEFAULT_DACL>() as u32,
        )
    };
    // SAFETY: `SetEntriesInAclW` allocated `acl`, which nothing else frees.
    unsafe { LocalFree(Some(HLOCAL(acl.cast()))) };
    set.expect("SetTokenInformation(TokenDefaultDacl)");
}

fn copy_without_privileges(access: TOKEN_ACCESS_MASK) -> OwnedHandle {
    let own = open_process_token(access).expect("OpenProcessToken");
    // SAFETY: a fresh handle, owned from here on.
    let own = unsafe { Owned::new(own) };
    let mut copy = HANDLE::default();
    // SAFETY: `own` is live, and `copy` is a valid out-param.
    unsafe { CreateRestrictedToken(*own, DISABLE_MAX_PRIVILEGE, None, None, None, &mut copy) }
        .expect("CreateRestrictedToken");
    // SAFETY: a fresh handle nothing else owns.
    unsafe { OwnedHandle::from_raw_handle(copy.0) }
}

/// What `GetTokenInformation` answers for `class` of `token`: the class's structure at the head of the buffer.
fn token_information(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> Vec<u64> {
    let mut needed = 0u32;
    // SAFETY: a null buffer with length 0 is the documented size query; it fails with
    // ERROR_INSUFFICIENT_BUFFER and writes the required size.
    _ = unsafe { GetTokenInformation(token, class, None, 0, &mut needed) };
    // u64-backed so a cast to the class's structure is 8-aligned, as one with a pointer requires.
    let mut buf = vec![0u64; (needed as usize).div_ceil(8).max(1)];
    // SAFETY: `buf` is at least `needed` bytes.
    unsafe {
        GetTokenInformation(
            token,
            class,
            Some(buf.as_mut_ptr().cast()),
            (buf.len() * 8) as u32,
            &mut needed,
        )
    }
    .unwrap_or_else(|e| panic!("GetTokenInformation({class:?}): {e}"));
    buf
}

/// The privileges `token` holds, enabled or not.
pub(crate) fn privileges(token: HANDLE) -> Vec<LUID> {
    let buf = token_information(token, TokenPrivileges);
    // SAFETY: the kernel wrote a `TOKEN_PRIVILEGES` — a `u32` count followed by that many
    // `LUID_AND_ATTRIBUTES`, both 4-byte types — at the head of the 8-aligned buffer.
    let count = unsafe { *buf.as_ptr().cast::<u32>() } as usize;
    // A hard `assert!`, and against the buffer's real length, not `needed`, which is only what the kernel
    // reported: `from_raw_parts` below reads past `buf` if this does not hold.
    assert!(
        size_of::<u32>() + count * size_of::<LUID_AND_ATTRIBUTES>() <= buf.len() * size_of::<u64>(),
        "GetTokenInformation(TokenPrivileges) reported PrivilegeCount {count} that does not fit \
         in the {}-byte buffer actually allocated",
        buf.len() * size_of::<u64>()
    );
    // SAFETY: `count` is how many `LUID_AND_ATTRIBUTES` the call wrote after the leading `u32` count, which the
    // assertion above confirms fits in `buf`.
    let held =
        unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u32>().add(1).cast::<LUID_AND_ATTRIBUTES>(), count) };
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

// The user =====

/// This process's own user SID, from its own token.
pub(crate) struct CurrentUserSid(Vec<u64>);

impl CurrentUserSid {
    pub(crate) fn query() -> Self {
        let own = open_process_token(TOKEN_QUERY).expect("OpenProcessToken(TOKEN_QUERY)");
        // SAFETY: a fresh handle, owned from here on.
        let own = unsafe { Owned::new(own) };
        CurrentUserSid(token_information(*own, TokenUser))
    }

    /// The `PSID` inside the buffer this owns: a raw pointer, which must not outlive `self`.
    pub(crate) fn sid(&self) -> PSID {
        // A hard `assert!`: reading past `self.0` below would be undefined behaviour.
        assert!(
            self.0.len() * size_of::<u64>() >= size_of::<TOKEN_USER>(),
            "CurrentUserSid holds only {} bytes, too few for a TOKEN_USER",
            self.0.len() * size_of::<u64>()
        );
        // SAFETY: `query`, the only constructor, has the kernel write a `TOKEN_USER` at the head of the
        // 8-aligned buffer, which the assertion confirms is large enough to hold it.
        unsafe { (*self.0.as_ptr().cast::<TOKEN_USER>()).User.Sid }
    }
}
