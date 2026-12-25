//! Which boot this is, for the [`Session`].

use std::io;

use windows::Wdk::System::Threading::{NtQueryInformationProcess, ProcessTelemetryIdInformation};
use windows::Win32::System::Threading::GetCurrentProcess;

use super::nt_query::{read_whole, Asked};
use crate::error::Error;
use crate::identity::session::unreadable;
use crate::identity::Session;

const CALL: &str = "NtQueryInformationProcess(ProcessTelemetryIdInformation)";

/// The first buffer, in bytes; a longer answer grows it.
const FIRST_BUFFER: usize = 1 << 10;

/// Where the answer holds `BootId`, a `u32`: `PROCESS_TELEMETRY_ID_INFORMATION`, which the `windows` crate does not
/// have, starts with two 4-byte fields, six 8-byte ones and `SessionId`. Its first field, `HeaderSize`, says where
/// the fixed part ends and data of variable length begins.
const BOOT_ID_AT: usize = 60;

/// The boot is the `BootId` that Windows gives in the telemetry id of a process, here this one's.
pub(in crate::identity) fn session() -> Result<Session, Error> {
    session_from(|buffer, bytes| {
        let mut length = 0;
        // SAFETY: `buffer` is writable for `bytes` bytes, its whole size, and any bytes written into it are valid
        // `usize`s; `length` is an out-parameter; the pseudo-handle of this process has every right.
        let status = unsafe {
            NtQueryInformationProcess(
                GetCurrentProcess(),
                ProcessTelemetryIdInformation,
                buffer.as_mut_ptr().cast(),
                bytes,
                &mut length,
            )
        };
        Asked { status, length }
    })
}

/// [`session`], with the query made by `ask`.
fn session_from(ask: impl FnMut(&mut [usize], u32) -> Asked) -> Result<Session, Error> {
    let boot = read_whole(CALL, FIRST_BUFFER, ask)
        .and_then(|reply| boot_id_in(reply.bytes()))
        .map_err(|e| unreadable("the system's BootId", e))?;
    Ok(Session {
        boot: Some(boot.to_string()),
        ..Session::unscoped()
    })
}

fn boot_id_in(answer: &[u8]) -> io::Result<u32> {
    let header = u32_at(answer, 0).map_or(0, |size| size as usize);
    let fixed = &answer[..header.min(answer.len())];
    u32_at(fixed, BOOT_ID_AT).ok_or_else(|| {
        let ends = format!(
            "the answer of {CALL} ends at byte {}, its header at byte {header}, before its BootId",
            answer.len()
        );
        io::Error::new(io::ErrorKind::InvalidData, ends)
    })
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    let field = bytes.get(at..)?.first_chunk()?;
    Some(u32::from_ne_bytes(*field))
}

#[cfg(test)]
#[path = "boot_tests.rs"]
mod boot_tests;
