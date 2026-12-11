//! Wide strings handed to Win32, and the checks that they hold no NUL, at which Win32 would end them.

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;

use crate::error::Error;

/// `s` as a NUL-terminated wide string.
pub(crate) fn to_wide_nul(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

/// Reject a string carrying an embedded NUL, which Win32 would silently truncate at.
///
/// Serves the wide strings built out of CALLER INPUT on either Windows launch path: the raw
/// backend's working directory, argv tokens and command line; the elevated
/// launch's directory, verb and class fields (via `elevation::windows::wide_nul`) and its arguments
/// (per element, in `elevation::windows::elevated_params`). `what` names the offending field, so
/// the refusal does not blame one caller's field for another's defect. Shared rather than restated
/// per path — the predicate and the sentence are the same.
///
/// A NUL in the program, on the raw and the elevated route alike, is refused by the batch gate
/// (`reject_batch_path`) instead; see [`debug_assert_no_nul_wide`].
pub(crate) fn ensure_no_nul_wide(what: &str, s: &OsStr) -> Result<(), Error> {
    if s.encode_wide().any(|unit| unit == 0) {
        return Err(Error::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("the {what} contains an embedded NUL, which Win32 would silently truncate"),
        )));
    }
    Ok(())
}

/// Assert that a wide string built from input that was NUL-checked or cannot hold one holds none:
/// the program, the base and the environment's pairs were checked, and `PATH`, the system
/// directories and an environment's `=X:` values are checked or cannot hold one. A NUL here is a
/// broken contract upstream, not a caller defect.
pub(crate) fn debug_assert_no_nul_wide(what: &str, s: &OsStr) {
    debug_assert!(
        !s.encode_wide().any(|unit| unit == 0),
        "the {what} contains an embedded NUL, which Win32 would silently truncate"
    );
}

#[cfg(test)]
#[path = "wide_tests.rs"]
mod wide_tests;
