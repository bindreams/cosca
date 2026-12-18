use super::*;

use crate::lookup::env::Env;
use windows::Win32::Foundation::UNICODE_STRING;

/// A block holding `entries` in order, as `GetEnvironmentStringsW` lays one out.
fn block_of(entries: &[&str]) -> Vec<u16> {
    entries
        .iter()
        .flat_map(|e| e.encode_utf16().chain([0]))
        .chain([0])
        .collect()
}

/// Duplicates, an entry with no `=`, and a drive-cwd entry whose name starts with `=`.
const MESSY: [&str; 6] = ["Path=a", "JUNK", "PATH=b", "=C:=C:\\x", "ß=1", "SS=2"];

#[skuld::test]
fn entries_parse_the_block_as_vars_os_does() {
    let got: Vec<(OsString, OsString)> = entries(&block_of(&MESSY)).collect();
    let want: Vec<(OsString, OsString)> = [("Path", "a"), ("PATH", "b"), ("=C:", "C:\\x"), ("ß", "1"), ("SS", "2")]
        .iter()
        .map(|(k, v)| (k.into(), v.into()))
        .collect();
    assert_eq!(got, want);
}

#[skuld::test]
fn read_block_copies_this_process_block() {
    let block = read_block().unwrap();
    assert!(block.ends_with(&[0, 0]));
    let ours: Vec<_> = entries(&block).collect();
    let std: Vec<_> = std::env::vars_os().collect();
    assert_eq!(ours, std);
}

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn RtlQueryEnvironmentVariable_U(
        environment: *const u16,
        name: *const UNICODE_STRING,
        value: *mut UNICODE_STRING,
    ) -> i32;
}

/// What ntdll's own lookup (the one `GetEnvironmentVariableW` makes) reads from `block`.
fn ntdll_var(block: &[u16], name: &str) -> Option<OsString> {
    let mut name: Vec<u16> = name.encode_utf16().collect();
    let name = UNICODE_STRING {
        Length: (name.len() * 2) as u16,
        MaximumLength: (name.len() * 2) as u16,
        Buffer: windows::core::PWSTR(name.as_mut_ptr()),
    };
    let mut buf = vec![0u16; 4096];
    let mut value = UNICODE_STRING {
        Length: 0,
        MaximumLength: (buf.len() * 2) as u16 - 2,
        Buffer: windows::core::PWSTR(buf.as_mut_ptr()),
    };
    // SAFETY: `block` is double-NUL terminated; both strings point at live buffers of the stated
    // byte lengths.
    let status = unsafe { RtlQueryEnvironmentVariable_U(block.as_ptr(), &name, &mut value) };
    const STATUS_VARIABLE_NOT_FOUND: i32 = 0xC000_0100_u32 as i32;
    match status {
        0 => Some(OsString::from_wide(&buf[..usize::from(value.Length) / 2])),
        STATUS_VARIABLE_NOT_FOUND => None,
        other => panic!("RtlQueryEnvironmentVariable_U({name:?}) returned {other:#x}"),
    }
}

/// [`Env::get`] picks the entry ntdll picks: the first match, names split as ntdll splits them.
#[skuld::test]
fn get_matches_ntdll() {
    let block = block_of(&MESSY);
    let env = Env::from_block(&block);
    for name in ["PATH", "path", "Path", "JUNK", "=C:", "ß", "SS", "ss", "s", "K", "a=b"] {
        assert_eq!(env.get(name).map(OsString::from), ntdll_var(&block, name), "{name:?}");
    }
    assert_eq!(env.get("PATH"), Some("a".as_ref()));
}

/// A `FreeEnvironmentStringsW` failure is `Io` with the plain Win32 code. The call cannot be made
/// to fail on a real block, so the failure is injected at `freed`.
///
/// Mutant: `freed` converts with `.into()`, so the code is `0x80070008`.
#[skuld::test]
fn freed_failure_carries_the_win32_code() {
    use windows::core::HRESULT;
    use windows::Win32::Foundation::ERROR_NOT_ENOUGH_MEMORY;
    let failed = windows::core::Error::from_hresult(HRESULT::from_win32(ERROR_NOT_ENOUGH_MEMORY.0));
    let Err(Error::Io(io)) = freed(Err(failed)) else {
        panic!("expected Io");
    };
    assert_eq!(io.raw_os_error(), Some(ERROR_NOT_ENOUGH_MEMORY.0 as i32), "{io:?}");
}
