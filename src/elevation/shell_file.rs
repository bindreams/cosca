//! The elevated path's program gate: the program must be a fully qualified `.exe`/`.com` path with no
//! `"` or `%` in it, on no stream of a batch file, and the directory the child runs in
//! (`current_dir()` as completed, which is what `lpDirectory` carries) must hold no `%`. What
//! passes reaches `lpFile` as `raw_executable()` would load it
//! (`lookup::windows::complete_exact`).
//!
//! The launch is `ShellExecuteEx` with `SEE_MASK_CLASSNAME` and `lpClass = "exefile"`, which runs
//! `HKCR\exefile\shell\runas\command` (`"%1" %*`) on `lpFile`: the class branch returns before
//! shell32's lookup and rewrites (Wine `shlexec.c` `SHELL_execute`, `:1790-1802`).
//!
//! What is measured (`tests/windows_shell_execute.rs`, x64 and arm64 runners) is an ELEVATED
//! caller's `exefile` launch: it consults no App Paths registration, finds nothing by a bare name,
//! and takes a `%` in `lpFile` or `lpDirectory` literally. The production route is different: cosca
//! calls `ShellExecuteEx` only when the caller is NOT elevated, and that launch goes through the
//! consent service. That route is unmeasured, so every rule here is conservative until it is: a
//! fully qualified path leaves no lookup to make, an `.exe`/`.com` name leaves no extensionless
//! name for `PATHEXT` to complete, and a `%` is refused rather than trusted to stay literal.
//! Whether `PATHEXT` applies to a name already ending in `.exe` is unmeasured on every route (see
//! [`crate::lookup::windows::reject_unloadable_image`]). The rewrites shell32 makes without a class —
//! quotes stripped, a `file:` URL decoded, `shell:`, `::{CLSID}`, `www`, `%VAR%` — are refused by
//! the same rules, since none of those spellings is a fully qualified image path free of `"` and
//! `%`.

use std::path::Path;

use cosca_path::PurePath;

use crate::child::spawn::{batch_refusal, is_batch_name};
use crate::error::Error;

/// Refuse a program whose file name, or any piece of it between `:`, names a `.bat`/`.cmd`, and one the
/// path grammar cannot read.
///
/// [`reject_elevated_program`] admits no name that ends in either, but it admits a stream of a batch file,
/// `C:\x.bat:y.exe`. `CreateProcessW` starts no cmd.exe on that (`tests/windows_batch_launch.rs`); what
/// `ShellExecuteEx`'s consent launch does with it is unmeasured, so it is refused.
pub(crate) fn reject_batch_piece(program: &Path) -> Result<(), Error> {
    let path = crate::lookup::windows::parse(program.as_os_str())?;
    if path
        .file_name()
        .is_some_and(|name| name.to_string_lossy().split(':').any(is_batch_name))
    {
        return Err(batch_refusal(program));
    }
    Ok(())
}

/// Refuse an elevated program unless it is a fully qualified `.exe`/`.com` path with no `"` or `%`:
/// [`reject_quote`], [`crate::lookup::windows::reject_unloadable_image`], [`reject_percent`] and
/// [`reject_not_fully_qualified`], in that order.
pub(crate) fn reject_elevated_program(program: &Path) -> Result<(), Error> {
    reject_quote(program)?;
    crate::lookup::windows::reject_unloadable_image(program)?;
    reject_percent("program", program, "")?;
    reject_not_fully_qualified(program)
}

/// Refuse an elevated working directory holding a `%`, for [`reject_percent`]'s reason. `dir` is
/// the directory the launch is handed: `written`, the `current_dir()` value, completed. A `%` can
/// come from the completion as from the value, so the error names both and where the completion took
/// its directory from.
pub(crate) fn reject_percent_in_directory(
    written: &Path,
    dir: &crate::lookup::windows::Completed,
) -> Result<(), Error> {
    use crate::lookup::windows::Origin;
    let completed_from = if written == dir.path {
        String::new()
    } else {
        match &dir.origin {
            Origin::Written => format!(", which {written:?} was normalised to"),
            Origin::ProcessCwd => format!(", which {written:?} was completed to from this process's current directory"),
            Origin::DriveVar { var, .. } => format!(", which {written:?} was completed to from the variable {var:?}"),
            Origin::DriveRoot { var } => {
                format!(", which {written:?} was completed to on its drive's root, the variable {var:?} naming no directory")
            }
        }
    };
    reject_percent("working directory", &dir.path, &completed_from)
}

/// Refuse a `%` in `path`, conservatively: shell32 expands `%VAR%` in `lpFile` and `lpDirectory`
/// on a launch without a class, and whether the consent launch cosca makes does is unmeasured. An
/// elevated caller's `exefile` launch takes it literally (measured), but cosca never makes that
/// launch. The string is refused before any search, so `InvalidInput`. `note` ends the message.
fn reject_percent(what: &str, path: &Path, note: &str) -> Result<(), Error> {
    if !path.as_os_str().to_string_lossy().contains('%') {
        return Ok(());
    }
    Err(Error::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        format!(
            "an elevated {what} may not hold a %: ShellExecuteEx may expand it as an environment \
             variable, and whether the consent launch does is unmeasured: {path:?}{note}"
        ),
    )))
}

/// Refuse a program holding a `"`, a deliberate over-refusal: no Win32 file name contains one, and
/// in `exefile`'s `"%1" %*` command it would close the quote around `%1` early, so the command line
/// `CreateProcessW` parses names a file other than the one checked.
fn reject_quote(program: &Path) -> Result<(), Error> {
    if !program.as_os_str().to_string_lossy().contains('"') {
        return Ok(());
    }
    Err(unsupported(
        program,
        "a \" in the program would end the quotes ShellExecuteEx puts around it; no file name holds one",
    ))
}

fn unsupported(program: &Path, detail: &str) -> Error {
    Error::Unsupported {
        op: format!("elevating {}", program.display()),
        platform: "windows",
        detail: detail.into(),
        source: None,
    }
}

/// Refuse an elevated program that is not fully qualified: a drive and a root (`C:\`), or a UNC,
/// verbatim or device prefix (`\\server\share`, `\\?\`, `\\.\`). A relative or bare name
/// leaves ShellExecuteEx a lookup to make — App Paths, `lpDirectory`, `PATH` — and whether the consent launch makes one is
/// unmeasured; an elevated caller's `exefile` launch finds nothing by a bare name (measured). A
/// drive-relative (`C:x.exe`) or rooted (`\x.exe`) token would be resolved against a current
/// directory, so it is refused too.
fn reject_not_fully_qualified(program: &Path) -> Result<(), Error> {
    // The resolver's classifier, which reads separators before a drive as Win32 does: `\:\x` is
    // rooted, not drive `\`.
    if crate::lookup::windows::is_fully_qualified(program) {
        return Ok(());
    }
    Err(unsupported(
        program,
        "an elevated program must be a fully qualified path (C:\\… or \\\\server\\share\\…): a relative or bare \
         name leaves ShellExecuteEx a lookup to make, which could consult App Paths; resolve it first",
    ))
}

#[cfg(test)]
#[path = "shell_file_tests.rs"]
mod shell_file_tests;
