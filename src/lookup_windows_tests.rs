//! A REAL Windows ACL proof for what [`find`] does at a candidate it cannot examine.
//!
//! The Unix twin is `src/lookup_base_tests.rs`. This file builds an actual deny ACE with the Win32
//! Authorization APIs and checks the policies against it.
//!
//! # Where the deny ACE has to sit
//!
//! `std::fs::metadata` on Windows (`library/std/src/sys/fs/windows.rs`'s `fn metadata`) opens
//! the target via `CreateFileW`, which ends up
//! requesting `SYNCHRONIZE | FILE_READ_ATTRIBUTES` on the handle. A file-level `FILE_GENERIC_READ`
//! deny (which includes `SYNCHRONIZE`) is not enough on its own — measured on this crate's own
//! Windows CI runners: `metadata` still returned `Ok`. `SYNCHRONIZE` has no route around a deny on
//! the file's own security descriptor absent `SeBackupPrivilege` under backup intent (MS-FSA
//! §2.1.5.1 Phase 4, which grants a fixed `BackupAccess` set including `FILE_GENERIC_READ` to a
//! caller with that privilege enabled — `FILE_FLAG_BACKUP_SEMANTICS`, which `metadata` also sets,
//! is what requests backup intent); ordinarily, then, that deny ACE DOES deny the primary
//! `CreateFileW` open. The `Ok` came entirely from `metadata`'s own fallback — taken on exactly
//! `ERROR_ACCESS_DENIED` or `ERROR_SHARING_VIOLATION` — which retries via `FindFirstFileExW` on
//! the same path, a directory-listing operation gated on `FILE_LIST_DIRECTORY` (`0x1`) on the
//! PARENT directory, which a deny ACE on the file cannot reach at all.
//!
//! So the deny ACE below sits on the DIRECTORY instead: `FILE_LIST_DIRECTORY` there closes that
//! `FindFirstFileExW` fallback. It does NOT close a "parent route to `FILE_READ_ATTRIBUTES`" —
//! MS-FSA §2.1.5.1.2.1 ("Algorithm to Check Access to an Existing File") grants
//! `FILE_READ_ATTRIBUTES` if EITHER the file's own security descriptor allows it OR the parent's
//! grants `FILE_LIST_DIRECTORY`, an unconditional OR of two independent checks rather than a
//! fallback gated on the first one failing. The file's DACL is left untouched here and already
//! grants it, so denying `FILE_LIST_DIRECTORY` on the parent cannot remove that grant — denying it
//! there is for the `FindFirstFileExW` fallback alone. What blocks the primary `CreateFileW` open
//! here instead is `FILE_TRAVERSE` (`0x20`, the same bit as `FILE_EXECUTE`, checked in MS-FSA
//! §2.1.5.1 Phase 6): reaching `tool.exe` at all requires traversing `locked` first, a check made
//! before MS-FSA's per-file access algorithm (§2.1.5.1.2.1) ever runs on the file itself — and
//! unaffected by the `SeBackupPrivilege` nuance above only when the token lacks that privilege:
//! Phase 6's `FILE_TRAVERSE` check is skipped when `Open.GrantedAccess.FILE_TRAVERSE` is already
//! set, which Phase 4's `BackupAccess` does too. A parent process can hand this one a token with
//! `SeBackupPrivilege` and `SeRestorePrivilege` enabled (Git bash's MSYS runtime does), so
//! [`ImpersonationGuard`] removes both.
//!
//! `FILE_TRAVERSE` alone is not sufficient either: every ordinary token holds
//! `SeChangeNotifyPrivilege` ("bypass traverse checking") by default — an interactive session
//! included, this is not a CI-runner peculiarity — which skips the ACL check for that bit
//! entirely regardless of what the DACL says. [`ImpersonationGuard`] strips the three privileges
//! from a DUPLICATE of this process's own token and impersonates the CURRENT THREAD with it, so
//! the DACL becomes authoritative for `FILE_TRAVERSE` too, for the probe and the [`find`] call
//! that follow — and nothing else: the strip lives on a thread-scoped impersonation token, never
//! this process's own, so no other thread is affected. See [`ImpersonationGuard`]'s own doc for
//! why a process-wide strip is unsound here.
//!
//! Only the combination above — both bits denied on the directory, the three privileges stripped
//! for the probing thread — was actually measured to work, on GitHub's Windows CI runners.
//! [`locked_then_open`]'s own precondition assertion is what still proves it holds on whichever
//! host runs this test, rather than resting on the reasoning above.

use super::*;
use crate::lookup::env::env_of;
use crate::lookup::lookup_tests::assert_unexamined;
use crate::lookup::windows::{find_with, Host};
use std::marker::PhantomData;
use std::os::windows::ffi::OsStrExt;

use ::windows::core::{Owned, PCWSTR};
use ::windows::Win32::Foundation::{LocalFree, ERROR_NO_TOKEN, HANDLE, HLOCAL, LUID};
use ::windows::Win32::Security::Authorization::{
    BuildTrusteeWithSidW, GetNamedSecurityInfoW, SetEntriesInAclW, SetNamedSecurityInfoW, DENY_ACCESS,
    EXPLICIT_ACCESS_W, SE_FILE_OBJECT, TRUSTEE_W,
};
use ::windows::Win32::Security::{
    AdjustTokenPrivileges, DuplicateTokenEx, GetTokenInformation, LookupPrivilegeValueW, SecurityImpersonation,
    TokenImpersonation, TokenPrivileges, TokenUser, ACL, DACL_SECURITY_INFORMATION, LUID_AND_ATTRIBUTES,
    NO_INHERITANCE, PSECURITY_DESCRIPTOR, PSID, SE_BACKUP_NAME, SE_CHANGE_NOTIFY_NAME, SE_PRIVILEGE_REMOVED,
    SE_RESTORE_NAME, TOKEN_ADJUST_PRIVILEGES, TOKEN_DUPLICATE, TOKEN_IMPERSONATE, TOKEN_PRIVILEGES, TOKEN_QUERY,
    TOKEN_USER,
};
use ::windows::Win32::Storage::FileSystem::{FILE_LIST_DIRECTORY, FILE_TRAVERSE};
use ::windows::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken, SetThreadToken,
};

/// `program` found under `policy`, with no system directories.
fn find_on(program: &OsStr, path_var: &OsStr, policy: &ErrorPolicy) -> Result<Option<PathBuf>, Error> {
    let host = Host {
        process_cwd: &mut || panic!("the base is given"),
        system_dirs: &|| Ok(Vec::new()),
        is_dir: Path::is_dir,
    };
    let env = env_of([("PATH", path_var)]);
    Ok(find_with(program, Some(Path::new(r"C:\")), &env, policy, host)?.map(|target| target.file))
}

/// `tool` searched in `dirs` under `policy`.
fn search_tool(dirs: &[&Path], policy: &ErrorPolicy) -> Result<Option<PathBuf>, Error> {
    // `std::env::join_paths`, not a bare `";"` join: NTFS permits `;` in a directory name, and
    // `split_paths` splits on any unquoted one, so a literal join could tear a
    // directory whose own name contains `;` into two elements. `join_paths` quotes an entry that
    // needs it, matching how this crate's own splitter reads a quoted entry back.
    let path_var = std::env::join_paths(dirs).unwrap();
    find_on(OsStr::new("tool"), &path_var, policy)
}

/// [`OpenProcessToken`] wrapped to return the handle by value instead of through an out-param,
/// so its caller can hand the result straight to [`Owned::new`] without an intermediate
/// `HANDLE::default()` binding of its own.
///
/// Safe: an invalid `TOKEN_ACCESS_MASK` is rejected by the kernel (surfaced as `Err`, not
/// undefined behaviour) — there is no precondition on `access` for a caller to uphold.
fn open_process_token(access: ::windows::Win32::Security::TOKEN_ACCESS_MASK) -> ::windows::core::Result<HANDLE> {
    let mut token = HANDLE::default();
    // SAFETY: `GetCurrentProcess` returns a pseudo-handle needing no close; `token` is a valid
    // `&mut` out-param.
    unsafe { OpenProcessToken(GetCurrentProcess(), access, &mut token) }?;
    Ok(token)
}

/// [`CurrentUserSid`] in its own module so its one field is private to more than just the type:
/// `lookup_windows_tests` at large — the module this file otherwise is — cannot name `.0`, so it
/// cannot construct a `CurrentUserSid` around an arbitrary buffer and call [`CurrentUserSid::sid`]
/// on it. A bare `#[allow]`-free private field on a type defined directly in
/// `lookup_windows_tests` would NOT have achieved that: Rust field privacy is scoped to the
/// DEFINING MODULE, and every function in this whole file lives in that same module, so
/// `CurrentUserSid(vec![]).sid()` compiled there regardless of the field lacking a `pub`.
mod current_user_sid {
    use super::*;

    /// This process's own user SID, from its own token — the trustee for the deny ACE.
    /// `Everyone` would do too, but the current user's SID needs no elevated or domain-joined
    /// runner to be meaningful, and it is what actually issues the `std::fs::metadata` call in
    /// the parent module.
    ///
    /// Owns the raw `TOKEN_USER` buffer the SID in [`Self::sid`] borrows from, and — see the
    /// module doc — the field is reachable only from code inside THIS module, [`Self::query`]
    /// included, so nothing else can construct one around a buffer [`Self::sid`] was not written
    /// for. [`Self::sid`] itself still asserts the buffer is large enough before reading it: a
    /// belt-and-suspenders check against a bug in [`Self::query`] itself, not against outside
    /// code, which the module boundary already rules out.
    pub(super) struct CurrentUserSid(Vec<u64>);

    impl CurrentUserSid {
        pub(super) fn query() -> Self {
            let raw_token = open_process_token(TOKEN_QUERY).expect("OpenProcessToken(TOKEN_QUERY)");
            // SAFETY: `raw_token` was just opened above and is owned by this function from here
            // on.
            let token = unsafe { Owned::new(raw_token) };
            let mut needed = 0u32;
            // SAFETY: a null buffer with length 0 is the documented size query; it fails with
            // ERROR_INSUFFICIENT_BUFFER and writes the required size.
            _ = unsafe { GetTokenInformation(*token, TokenUser, None, 0, &mut needed) };
            // u64-backed so the `TOKEN_USER` cast in `Self::sid` is 8-aligned, as `TOKEN_USER`
            // requires.
            let mut buf = vec![0u64; (needed as usize).div_ceil(8).max(1)];
            // SAFETY: `buf` is at least `needed` bytes.
            unsafe {
                GetTokenInformation(
                    *token,
                    TokenUser,
                    Some(buf.as_mut_ptr().cast()),
                    (buf.len() * 8) as u32,
                    &mut needed,
                )
            }
            .expect("GetTokenInformation(TokenUser)");
            CurrentUserSid(buf)
        }

        /// The `PSID` inside the buffer this owns. Borrows from `self` — a raw pointer, so
        /// nothing in the type system stops it outliving `self`, but every caller in this file
        /// uses it and drops it well within `self`'s own scope.
        pub(super) fn sid(&self) -> PSID {
            // A hard `assert!`, not `debug_assert!`: reading past `self.0` below is undefined
            // behaviour, not merely a wrong answer, if this does not hold.
            assert!(
                self.0.len() * std::mem::size_of::<u64>() >= std::mem::size_of::<TOKEN_USER>(),
                "CurrentUserSid holds only {} bytes, too few for a TOKEN_USER",
                self.0.len() * std::mem::size_of::<u64>()
            );
            // SAFETY: the assertion above just confirmed `self.0` is at least
            // `size_of::<TOKEN_USER>()` bytes; `Self::query` is the only constructor, and it
            // always writes a full `TOKEN_USER` (checked by its own `.expect()`) at the head of
            // an 8-aligned buffer.
            unsafe { (*self.0.as_ptr().cast::<TOKEN_USER>()).User.Sid }
        }
    }
}
use current_user_sid::CurrentUserSid;

/// Report a `Drop` failure without risking a double panic during an unwind: real failures panic
/// (loud, since nothing else would report this), an unwind-time failure — this `Drop` running
/// because a panic elsewhere is already propagating — goes to stderr instead, since a second
/// panic during unwind aborts the process outright rather than reporting either one.
fn panic_or_eprint(msg: String) {
    if std::thread::panicking() {
        eprintln!("{msg}");
    } else {
        panic!("{msg}");
    }
}

/// Impersonates the CURRENT THREAD with a duplicate of this process's own token, missing
/// `SeChangeNotifyPrivilege`, `SeBackupPrivilege` and `SeRestorePrivilege`, so a `FILE_TRAVERSE`
/// deny becomes authoritative for whatever this thread opens while the guard is alive — see the
/// module doc for why those privileges matter here. Reverted on drop.
///
/// `!Send` (via the `PhantomData<*const ()>` field): impersonation is a property of the OS
/// thread that called [`Self::without_bypass_privileges`], not of this Rust value, so the guard must
/// not be movable to another thread, where `Drop` would revert impersonation nobody there set up
/// and leave THIS thread — the one that actually called `SetThreadToken` — impersonating forever.
///
/// Scoped to one thread's impersonation token rather than touching this process's own: the
/// alternative would be a process-wide, temporary DISABLE-then-RE-ENABLE of
/// `SeChangeNotifyPrivilege` on the process token (distinct from the `SE_PRIVILEGE_REMOVED` this
/// function applies to a DUPLICATE below, which is irreversible for whichever token it lands on
/// — re-enabling after THAT is not an option at all). That disable-then-re-enable alternative has
/// its own race: `cargo test` runs every test as a separate thread within ONE process (nextest,
/// which this repo's CI uses, instead gives each test its own process), so under plain
/// `cargo test` a concurrently running test on another thread of that same process
/// would observe the process token with the privilege missing too, for the whole disabled
/// window — a data race on shared, mutable process state. A thread's impersonation token is not
/// shared with any other thread, so touching only it, for only the calling thread's own
/// lifetime, has no such window.
struct ImpersonationGuard(PhantomData<*const ()>);

impl ImpersonationGuard {
    fn without_bypass_privileges() -> Self {
        Self::assert_not_already_impersonating();

        let raw_token = open_process_token(TOKEN_DUPLICATE).expect("OpenProcessToken(TOKEN_DUPLICATE)");
        // SAFETY: `raw_token` was just opened above and is owned by this function from here on —
        // wrapping it immediately means every exit path below, including a panic, closes it.
        let token = unsafe { Owned::new(raw_token) };

        let mut raw_dup = HANDLE::default();
        // SAFETY: `*token` is a live, owned handle with `TOKEN_DUPLICATE` access; `raw_dup` is a
        // valid `&mut` out-param.
        unsafe {
            DuplicateTokenEx(
                *token,
                TOKEN_ADJUST_PRIVILEGES | TOKEN_IMPERSONATE | TOKEN_QUERY,
                None,
                SecurityImpersonation,
                TokenImpersonation,
                &mut raw_dup,
            )
        }
        .expect("DuplicateTokenEx");
        // SAFETY: `raw_dup` was just created above and is owned by this function from here on —
        // same reasoning as `token`.
        let dup = unsafe { Owned::new(raw_dup) };
        drop(token); // the source token is no longer needed once the duplicate exists

        // Each of these skips an ACL check that the tests need to be authoritative: change-notify
        // the traverse check, backup and restore the access check of a backup-intent open.
        for (name, label) in [
            (SE_CHANGE_NOTIFY_NAME, "SeChangeNotifyPrivilege"),
            (SE_BACKUP_NAME, "SeBackupPrivilege"),
            (SE_RESTORE_NAME, "SeRestorePrivilege"),
        ] {
            let mut luid = LUID::default();
            // SAFETY: `name` is a static NUL-terminated wide string.
            unsafe { LookupPrivilegeValueW(None, name, &mut luid) }.expect("LookupPrivilegeValueW");
            let privileges = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                Privileges: [LUID_AND_ATTRIBUTES {
                    Luid: luid,
                    Attributes: SE_PRIVILEGE_REMOVED,
                }],
            };
            // `AdjustTokenPrivileges` succeeds even when the token never held the privilege, so the
            // assert reads the privilege list back instead.
            // SAFETY: `privileges` describes one LUID and `PrivilegeCount` matches; `*dup` is this
            // function's own fresh, owned duplicate.
            unsafe { AdjustTokenPrivileges(*dup, false, Some(&privileges), 0, None, None) }
                .unwrap_or_else(|e| panic!("AdjustTokenPrivileges({label}, SE_PRIVILEGE_REMOVED): {e}"));
            assert!(
                !token_has_privilege(*dup, luid),
                "AdjustTokenPrivileges(SE_PRIVILEGE_REMOVED) reported success, but \
                 {label} is still present on the duplicate token"
            );
        }

        // Build the guard from `SetThreadToken`'s own result BEFORE dropping `dup` below: if
        // `SetThreadToken` succeeded, this thread is now impersonating, and `guard` — once
        // unwrapped — is the only thing whose `Drop` reverts that. Dropping `dup` cannot itself
        // fail (`Owned::drop` swallows `CloseHandle`'s own possible failure, matching every
        // other `HANDLE`'s `Free` impl), so there is no panic window between "impersonating" and
        // "guard exists" for it to open — but building `guard` first keeps that invariant true
        // even if a future edit here made freeing `dup` fallible.
        // SAFETY: `*dup` is a valid, owned impersonation-type token for this same process's own
        // identity, missing only the three privileges just removed.
        let guard = unsafe { SetThreadToken(None, Some(*dup)) }.map(|()| ImpersonationGuard(PhantomData));
        drop(dup);
        guard.expect("SetThreadToken")
    }

    /// `Drop` reverts to NO impersonation at all (`SetThreadToken(None, None)`), which would
    /// discard whatever impersonation the calling thread already had if this were nested inside
    /// it — a precondition worth asserting rather than silently violating.
    fn assert_not_already_impersonating() {
        let mut existing = HANDLE::default();
        // SAFETY: `GetCurrentThread` returns a pseudo-handle needing no close; `existing` is a
        // valid `&mut` out-param.
        match unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, false, &mut existing) } {
            Err(e) if e.code() == ::windows::core::HRESULT::from_win32(ERROR_NO_TOKEN.0) => {} // expected: none yet
            Err(e) => panic!("OpenThreadToken: unexpected error probing for prior impersonation: {e}"),
            Ok(()) => {
                // SAFETY: `existing` is a handle this branch just opened, owned from here on —
                // wrapped so the `panic!` below still closes it.
                let _existing = unsafe { Owned::new(existing) };
                panic!(
                    "this thread is already impersonating — ImpersonationGuard::drop only knows \
                     how to revert to NO impersonation, so nesting would discard the caller's own"
                );
            }
        }
    }
}

impl Drop for ImpersonationGuard {
    fn drop(&mut self) {
        // SAFETY: reverts THIS thread's impersonation token to none, the exact counterpart to
        // `SetThreadToken(None, Some(*dup))` above.
        if let Err(e) = unsafe { SetThreadToken(None, None) } {
            panic_or_eprint(format!("could not revert thread impersonation: {e}"));
        }
    }
}

/// Whether `token` currently holds the privilege named by `luid`, read back via
/// `GetTokenInformation(TokenPrivileges)` — see [`ImpersonationGuard::without_bypass_privileges`]'s
/// call site for why this is checked directly rather than inferred from `AdjustTokenPrivileges`'s
/// own return value.
fn token_has_privilege(token: HANDLE, luid: LUID) -> bool {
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
    // A hard `assert!`, not `debug_assert!`, and checked against `buf.len()` — the buffer's own,
    // guaranteed real size — rather than `needed`, which is merely what the kernel REPORTED
    // needing: `from_raw_parts` below reads past `buf` if this does not hold, which is undefined
    // behaviour, not merely a wrong answer, exactly like `CurrentUserSid::sid`'s own hard assert.
    assert!(
        std::mem::size_of::<u32>() + count * std::mem::size_of::<LUID_AND_ATTRIBUTES>()
            <= buf.len() * std::mem::size_of::<u32>(),
        "GetTokenInformation(TokenPrivileges) reported PrivilegeCount {count} that does not fit \
         in the {}-byte buffer actually allocated",
        buf.len() * std::mem::size_of::<u32>()
    );
    // SAFETY: `count` is exactly how many `LUID_AND_ATTRIBUTES` the same call just wrote
    // immediately after the leading `u32` count, in the same buffer — the assertion just above
    // confirms that fits within `buf`'s own real length.
    let privileges = unsafe { std::slice::from_raw_parts(buf.as_ptr().add(1).cast::<LUID_AND_ATTRIBUTES>(), count) };
    privileges.iter().any(|p| p.Luid == luid)
}

/// Denies `FILE_TRAVERSE`/`FILE_LIST_DIRECTORY` on a single Windows DIRECTORY object for the
/// current user, via `SetNamedSecurityInfoW`, and restores the ORIGINAL DACL on drop (not a
/// guessed default) so `tempfile::TempDir`'s own `Drop` can subsequently delete the tree without
/// an access-denied error of its own.
struct DenyAclGuard {
    /// For the failure message on [`Drop`] — kept separately from `wide` (below) because
    /// formatting `Vec<u16>` with `{:?}` prints raw UTF-16 code units, not a readable path.
    path: PathBuf,
    wide: Vec<u16>,
    /// The whole security descriptor `GetNamedSecurityInfoW` allocated, as an `Owned<HLOCAL>`
    /// FIELD rather than a bare `PSECURITY_DESCRIPTOR` freed by hand: a struct's fields drop in
    /// DECLARATION order, but only after its own `Drop::drop` body has already returned — so
    /// this frees itself automatically, and always AFTER [`DenyAclGuard`]'s `Drop::drop` below
    /// has reapplied the DACL `original_dacl` (which points INTO this buffer) — with no manual
    /// `LocalFree` call needed on any path, `Drop::drop` included, and none of construction's own
    /// early-return panics able to leak it either, since it becomes an owned `Owned` value the
    /// moment `GetNamedSecurityInfoW` returns.
    // Never read after construction — kept alive purely for this `Drop`, which `-D warnings`
    // cannot tell from an accidentally-unused field.
    #[allow(dead_code, reason = "never read after construction; kept alive purely for its Drop")]
    original_sd: Owned<HLOCAL>,
    original_dacl: *mut ACL,
}

impl DenyAclGuard {
    /// `dir` is the directory object to deny — see the module doc for why this must be a
    /// directory in the path, not a file under it.
    fn deny_traversal_and_listing(dir: &Path) -> Self {
        let path = dir.to_path_buf();
        let wide: Vec<u16> = dir.as_os_str().encode_wide().chain(std::iter::once(0)).collect();

        let mut original_dacl: *mut ACL = std::ptr::null_mut();
        let mut raw_sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: `wide` is NUL-terminated; `original_dacl` and `raw_sd` are valid `&mut`
        // out-params that outlive the call.
        unsafe {
            GetNamedSecurityInfoW(
                PCWSTR(wide.as_ptr()),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                None,
                None,
                Some(&mut original_dacl),
                None,
                &mut raw_sd,
            )
        }
        .ok()
        .expect("GetNamedSecurityInfoW");
        // SAFETY: `raw_sd` was just allocated by `GetNamedSecurityInfoW` above and is owned by
        // this function from here on — wrapping it immediately means every exit path below,
        // including the two panics further down, frees it automatically (see the field's own
        // doc on `DenyAclGuard` for why that is also true of `DenyAclGuard`'s own `Drop`).
        let original_sd = unsafe { Owned::new(HLOCAL(raw_sd.0)) };

        let current_sid = CurrentUserSid::query();
        let sid = current_sid.sid();
        let mut trustee = TRUSTEE_W::default();
        // SAFETY: `trustee` is a freshly zeroed, correctly sized `TRUSTEE_W`; `sid` borrows from
        // `current_sid`, which outlives this call.
        unsafe { BuildTrusteeWithSidW(&mut trustee, Some(sid)) };
        let entry = EXPLICIT_ACCESS_W {
            grfAccessPermissions: FILE_TRAVERSE.0 | FILE_LIST_DIRECTORY.0,
            grfAccessMode: DENY_ACCESS,
            grfInheritance: NO_INHERITANCE,
            Trustee: trustee,
        };

        let mut new_dacl: *mut ACL = std::ptr::null_mut();
        // SAFETY: `entry` is fully initialized and borrows only from `current_sid`, alive for
        // this call; `original_dacl` is the live ACL `GetNamedSecurityInfoW` just returned.
        let entries_set = unsafe { SetEntriesInAclW(Some(&[entry]), Some(original_dacl.cast_const()), &mut new_dacl) };
        // `original_sd` (an `Owned<HLOCAL>` local by now) frees itself when this function
        // unwinds past it, so this — unlike `new_dacl`'s own freeing just below — needs no
        // explicit cleanup before panicking.
        entries_set.ok().expect("SetEntriesInAclW");

        // SAFETY: `wide` is NUL-terminated; `new_dacl` is the ACL `SetEntriesInAclW` just built.
        let set = unsafe {
            SetNamedSecurityInfoW(
                PCWSTR(wide.as_ptr()),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                None,
                None,
                Some(new_dacl.cast_const()),
                None,
            )
        };
        // SAFETY: `new_dacl` was allocated by `SetEntriesInAclW` (a `LocalAlloc`-backed ACL);
        // `SetNamedSecurityInfoW` copies it into the object's own security descriptor rather
        // than retaining the pointer, whether that call succeeded or failed, so it is safe to
        // free here either way.
        unsafe { LocalFree(Some(HLOCAL(new_dacl.cast()))) };

        // Build the guard BEFORE checking `set`: `SetNamedSecurityInfoW` can write the new DACL
        // to `dir` and then still fail (e.g. while propagating it to children), so a bare
        // `set.ok().expect(...)` here would panic with no `DenyAclGuard` yet existing to restore
        // the ACE it may have already written — leaving `dir` permanently denied and unremovable.
        // The restore `Drop` performs is idempotent, so building the guard unconditionally costs
        // nothing on the ordinary, successful path.
        let guard = DenyAclGuard {
            path,
            wide,
            original_sd,
            original_dacl,
        };
        set.ok().expect("SetNamedSecurityInfoW");
        guard
    }
}

impl Drop for DenyAclGuard {
    fn drop(&mut self) {
        // SAFETY: `self.wide` is still NUL-terminated; `self.original_dacl` still points into
        // `self.original_sd`'s buffer — `original_sd`'s own `Drop` (a struct FIELD, freed only
        // after this function body returns; see its doc) has not run yet, so the buffer is
        // still valid here regardless of which arm below this call takes.
        let restored = unsafe {
            SetNamedSecurityInfoW(
                PCWSTR(self.wide.as_ptr()),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                None,
                None,
                Some(self.original_dacl.cast_const()),
                None,
            )
        };
        if let Err(e) = restored.ok() {
            panic_or_eprint(format!(
                "could not restore the original ACL on {:?}: {e} — it may be left locked in %TEMP%",
                self.path
            ));
        }
    }
}

/// Everything [`locked_then_open`] builds. Its own `Drop` — not an explicit method a caller could
/// skip — reverts impersonation, restores the ACL, then removes the tree, each step checked and
/// reported (panic, or `eprintln!` if already panicking — see [`panic_or_eprint`]) on failure.
/// `Drop` runs unconditionally at the end of every scope this is bound in, `#[test]` functions
/// included, so nothing here depends on a caller remembering to call anything.
///
/// Reverting impersonation before the ACL is restored is not merely cosmetic: with
/// `SeChangeNotifyPrivilege` still stripped, `SetNamedSecurityInfoW`'s own path resolution down
/// to `locked` would need real `FILE_TRAVERSE` on every ancestor of `locked` (`root` included) —
/// nothing denies any of those today, so restoring the ACL while still impersonating would in
/// fact still work, but reverting first removes the dependency on that staying true. Restoring
/// the ACL before the tree is removed IS unconditionally load-bearing — see [`DenyAclGuard`]'s
/// own doc — since deleting `locked` while it is still denied would fail.
pub(crate) struct LockedThenOpen {
    impersonation: Option<ImpersonationGuard>,
    guard: Option<DenyAclGuard>,
    root: Option<tempfile::TempDir>,
    pub(crate) locked: PathBuf,
    pub(crate) open: PathBuf,
}

impl Drop for LockedThenOpen {
    fn drop(&mut self) {
        // `Option::take` so each piece can be dropped BY VALUE here: `ImpersonationGuard`'s and
        // `DenyAclGuard`'s own `Drop` impls do the actual reverting/restoring, and
        // `TempDir::close` (unlike its own `Drop`) reports removal failure instead of swallowing
        // it — neither of which `&mut self` alone would allow.
        drop(self.impersonation.take());
        drop(self.guard.take());
        if let Some(root) = self.root.take() {
            if let Err(e) = root.close() {
                panic_or_eprint(format!("could not remove the tempdir: {e}"));
            }
        }
    }
}

/// A `PATH` entry whose directory is denied at the Win32 ACL level, followed by one that holds
/// the name.
pub(crate) fn locked_then_open() -> LockedThenOpen {
    let root = tempfile::tempdir().unwrap();
    let locked = root.path().join("locked");
    let open = root.path().join("open");
    std::fs::create_dir(&locked).unwrap();
    std::fs::create_dir(&open).unwrap();
    std::fs::write(open.join("tool.exe"), b"x").unwrap();
    let locked_tool = locked.join("tool.exe");
    std::fs::write(&locked_tool, b"x").unwrap();

    // Denies the DIRECTORY, not `locked_tool` — see the module doc.
    let guard = DenyAclGuard::deny_traversal_and_listing(&locked);
    let impersonation = ImpersonationGuard::without_bypass_privileges();

    // The precondition lives HERE, not in each `#[test]`, so it covers every test: a search that
    // passes over an entry treats an absence code and an undeterminable one alike, so a test that
    // finds the later file would still pass if the ACL produced an absence code instead of code 5 —
    // for the wrong reason, proving nothing about the ACL this file exists to build. It is also the
    // code `ErrorPolicy::PASS_OVER_DENIED` passes over on Windows.
    let probe = std::fs::metadata(&locked_tool).unwrap_err();
    assert_eq!(probe.raw_os_error(), Some(5), "precondition: {probe}");

    LockedThenOpen {
        impersonation: Some(impersonation),
        guard: Some(guard),
        root: Some(root),
        locked,
        open,
    }
}

/// The default policy stops at a candidate a real Windows ACL denies: the entry after it must not win
/// because a check errored with `ERROR_ACCESS_DENIED`.
///
/// [`locked_then_open`]'s own precondition assertion is what proves the ACL built there really
/// does yield raw Windows code 5 on THIS host, not merely a failure that happens to also map to
/// `PermissionDenied` — see the module doc for how easy that is to get wrong on Windows
/// specifically. This test additionally checks the same raw code survives through to
/// [`search`]'s own returned error, via its wrapped `source()`.
///
/// Mutant: the entry is passed over with a warning.
#[skuld::test]
fn stop_ends_at_unexaminable_entry() {
    let fixture = locked_then_open();
    let got = search_tool(&[&fixture.locked, &fixture.open], &ErrorPolicy::STOP);
    assert_unexamined(got, 5, &[&fixture.locked, &fixture.locked.join("tool.exe")]);
}

/// A located name has no `PATH` entry: the error names the candidate alone, not an entry (the empty
/// path of an absolute name, the cwd of a relative one).
///
/// Mutant: the error says `exists in` the entry for a located name too.
#[skuld::test]
fn an_undeterminable_located_candidate_names_no_entry() {
    let fixture = locked_then_open();
    let candidate = fixture.locked.join("tool.exe");
    let report = assert_unexamined(search_located(&candidate, &ErrorPolicy::STOP), 5, &[&candidate]);
    assert!(
        !report.contains(" exists in "),
        "an entry is named for a located name: {report}"
    );
}

/// A located name whose probe fails ends there, whatever the policy: `name.exe` is not tried in its
/// place. The policy is a bare name's.
///
/// Mutants: the failed probe is passed over and `tool.exe` probed next; the policy applies to a located
/// name.
#[skuld::test]
fn windows_located_probe_failure_stops_before_exe() {
    let fixture = locked_then_open();
    let candidate = fixture.locked.join("tool");
    for policy in [ErrorPolicy::STOP, ErrorPolicy::PASS_OVER_ANY] {
        let report = assert_unexamined(search_located(&candidate, &policy), 5, &[&candidate]);
        let exe = fixture.locked.join("tool.exe");
        assert!(!report.contains(&format!("{exe:?}")), "{policy:?}: {report}");
    }
}

/// A passed-over entry is logged at `warn`, naming the candidate skipped.
///
/// Mutants: a passed-over entry still stops the search; it is logged below `warn`, or not at all.
#[skuld::test]
fn pass_over_any_finds_later() {
    let fixture = locked_then_open();
    crate::log_capture::install();
    let mark = crate::log_capture::mark();
    let got = search_tool(&[&fixture.locked, &fixture.open], &ErrorPolicy::PASS_OVER_ANY);
    assert_eq!(got.unwrap(), Some(fixture.open.join("tool.exe")));
    let skipped = format!("{:?}", fixture.locked.join("tool.exe"));
    let levels: Vec<log::Level> = crate::log_capture::records_since_on_current_thread(mark, &skipped)
        .into_iter()
        .map(|(level, _)| level)
        .collect();
    assert_eq!(levels, [log::Level::Warn], "the records naming {skipped}");
}

/// Mutant: `PASS_OVER_DENIED` holds another code than the one a denied ACL gives.
#[skuld::test]
fn pass_over_denied_finds_later() {
    let fixture = locked_then_open();
    let got = search_tool(&[&fixture.locked, &fixture.open], &ErrorPolicy::PASS_OVER_DENIED);
    assert_eq!(got.unwrap(), Some(fixture.open.join("tool.exe")));
}

/// Under `Absent`, a search that passed over an entry and found nothing is a miss.
///
/// Mutant: the passed-over error ends the search whatever the miss.
#[skuld::test]
fn pass_over_any_then_absent() {
    let fixture = locked_then_open();
    assert_eq!(
        search_tool(&[&fixture.locked], &ErrorPolicy::PASS_OVER_ANY).unwrap(),
        None
    );
}

/// Under `FirstError`, a search that passed over two entries and found nothing ends with the first
/// one's error, which is not logged as well; the second one's, which no error holds, is logged once. Both
/// entries are under the denied directory, so neither can be traversed.
///
/// Mutants: the search answers `Ok(None)` whatever the miss; the last passed-over entry is reported; the
/// entry in the error is logged too; the other is not logged.
#[skuld::test]
fn pass_over_denied_then_first_error() {
    let fixture = locked_then_open();
    let (first, second) = (fixture.locked.join("a"), fixture.locked.join("b"));
    let denied = std::fs::metadata(second.join("tool.exe")).unwrap_err();
    assert_eq!(denied.raw_os_error(), Some(5), "precondition: {denied}");
    let empty = fixture.open.join("empty");
    std::fs::create_dir(&empty).unwrap();
    crate::log_capture::install();
    let mark = crate::log_capture::mark();
    let got = search_tool(&[&first, &second, &empty], &ErrorPolicy::PASS_OVER_DENIED);
    let report = assert_unexamined(got, 5, &[&first, &first.join("tool.exe")]);
    assert!(report.contains("no later entry holds the program"), "{report}");
    assert!(!report.contains(&format!("{second:?}")), "{report}");
    let records = |entry: &Path| {
        let candidate = format!("{:?}", entry.join("tool.exe"));
        let records = crate::log_capture::records_since_on_current_thread(mark, &candidate);
        records.into_iter().map(|(level, _)| level).collect::<Vec<_>>()
    };
    assert!(records(&first).is_empty(), "the failure the error holds is logged too");
    assert_eq!(records(&second), [log::Level::Warn], "the failure no error holds");
}

/// A code the policy does not list stops the search as the default does.
///
/// Mutant: any code is passed over.
#[skuld::test]
fn pass_over_unlisted_code_stops() {
    let fixture = locked_then_open();
    // ERROR_SHARING_VIOLATION: a code that is not the denied entry's.
    let got = search_tool(&[&fixture.locked, &fixture.open], &ErrorPolicy::pass_over([32]));
    assert_unexamined(got, 5, &[&fixture.locked, &fixture.locked.join("tool.exe")]);
}

/// `program`, a located name, searched under `policy`.
fn search_located(program: &Path, policy: &ErrorPolicy) -> Result<Option<PathBuf>, Error> {
    find_on(program.as_os_str(), OsStr::new(""), policy)
}
