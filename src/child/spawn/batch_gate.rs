//! The batch gate: refuse the file a spawn would load when `CreateProcessW` would run cmd.exe on it, as
//! it does for a `.bat`/`.cmd`. This crate does not implement cmd.exe's escaping, so an argument could
//! run a command (CVE-2024-24576).
//!
//! Only a Windows spawn asks it. The rule itself reads nothing of the host, so its tests run on every host.

use std::path::Path;

use crate::error::Error;

/// Refuse `file`, the `lpApplicationName` of a spawn, when it ends in `.bat` or `.cmd`.
///
/// Measured, each name below holding a script: `CreateProcessW` starts cmd.exe on a path that, once Win32
/// has trimmed it, ends in either, in any case, plain or verbatim (`\\?\`). That includes a stream
/// (`y.exe:payload.bat`). It fails, starting nothing, on every other name of a script: `x.bat:s`, `x.bat:`,
/// `x.bat::$DATA`, `x.bat:y.exe`. `tests/windows_batch_launch.rs` checks this on Windows 11 (26100) and on
/// Server 2022.
///
/// `file` must not end in a `.` or `..` component: `x.bat\.` and `x.bat\y\..` start cmd.exe too (the
/// same test), and their ending does not say so. The lookup and the completion of a `raw_executable()` path refuse
/// such a name before this gate.
pub(crate) fn reject_batch_path(file: &Path) -> Result<(), Error> {
    debug_assert!(
        !matches!(file.to_string_lossy().rsplit(['\\', '/']).next(), Some("." | "..")),
        "{file:?} ends in a `.` or `..` component, which the batch gate cannot judge"
    );
    if is_batch_name(&file.to_string_lossy()) {
        return Err(batch_refusal(file));
    }
    Ok(())
}

/// Whether `name` ends in `.bat` or `.cmd`, without the trailing dots and spaces Win32 trims from a plain
/// path. It keeps them in a verbatim one, which is refused all the same: handed such a name in a command
/// line alone, `CreateProcessW` starts cmd.exe on the `x.bat` beside it (measured once,
/// on Windows 11 26100).
pub(crate) fn is_batch_name(name: &str) -> bool {
    let name = name.trim_end_matches([' ', '.']).to_ascii_lowercase();
    name.ends_with(".bat") || name.ends_with(".cmd")
}

/// Why no batch file is run, and how to run one.
pub(crate) const BATCH: &str = "cmd.exe batch escaping is not implemented (CVE-2024-24576); run it through \
    cmd.exe yourself — .executable(\"cmd.exe\") plus a .commandline() you have escaped for cmd.exe";

/// The refusal of `program` as a batch file.
pub(crate) fn batch_refusal(program: &Path) -> Error {
    Error::Unsupported {
        op: format!("running {}", program.display()),
        platform: "windows",
        detail: BATCH.into(),
        source: None,
    }
}

#[cfg(test)]
#[path = "batch_gate_tests.rs"]
mod batch_gate_tests;
