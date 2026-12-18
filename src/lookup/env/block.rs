//! An environment block as `GetEnvironmentStringsW` lays one out: `KEY=VAL\0` entries closed by an empty
//! entry.

use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;

use windows::core::PCWSTR;
use windows::Win32::System::Environment::{FreeEnvironmentStringsW, GetEnvironmentStringsW};

use crate::error::{win32_io_error, Error};

/// The result of `FreeEnvironmentStringsW`, its failure with the plain Win32 code.
fn freed(result: windows::core::Result<()>) -> Result<(), Error> {
    result.map_err(|e| Error::Io(win32_io_error(e)))
}

/// This process's block exactly as `GetEnvironmentStringsW` returned it, in the OS's order, except that
/// an empty one (a lone NUL) is a double NUL, which `CreateProcessW` takes as "no variables".
pub(crate) fn read_block() -> Result<Vec<u16>, Error> {
    // SAFETY: no preconditions; the block is freed below.
    let raw = unsafe { GetEnvironmentStringsW() };
    if raw.is_null() {
        return Err(Error::Io(std::io::Error::last_os_error()));
    }
    let mut len = 0;
    // SAFETY: the block is a run of NUL-terminated entries closed by an empty one, so every
    // read up to and including that final NUL is in bounds.
    unsafe {
        while *raw.0.add(len) != 0 {
            while *raw.0.add(len) != 0 {
                len += 1;
            }
            len += 1;
        }
    }
    // SAFETY: `len` units were just read, plus the closing NUL at `len`.
    let mut block = unsafe { std::slice::from_raw_parts(raw.0, len + 1) }.to_vec();
    // SAFETY: `raw` came from `GetEnvironmentStringsW` and is freed once.
    freed(unsafe { FreeEnvironmentStringsW(PCWSTR(raw.0)) })?;
    if block.len() == 1 {
        block.push(0);
    }
    Ok(block)
}

/// The variables of `block`, parsed as `std::env::vars_os` parses them (`library/std/src/sys/env/windows.rs`
/// L33-63): the name runs to the first `=` after its first unit, so `=C:=C:\` names `=C:`, and
/// an entry with no such `=` is skipped. Duplicates are kept, in block order.
pub(super) fn entries(block: &[u16]) -> impl Iterator<Item = (OsString, OsString)> + '_ {
    debug_assert!(
        block.ends_with(&[0, 0]),
        "an environment block ends in an empty entry, and an empty one is a double NUL"
    );
    block
        .split(|&u| u == 0)
        .filter(|entry| !entry.is_empty())
        .filter_map(|entry| {
            let eq = entry[1..].iter().position(|&u| u == u16::from(b'='))? + 1;
            Some((OsString::from_wide(&entry[..eq]), OsString::from_wide(&entry[eq + 1..])))
        })
}

/// This process's variables in order, duplicates kept, by [`entries`].
pub(super) fn process_entries() -> Result<Vec<(OsString, OsString)>, Error> {
    Ok(entries(&read_block()?).collect())
}

#[cfg(test)]
#[path = "block_tests.rs"]
mod block_tests;
