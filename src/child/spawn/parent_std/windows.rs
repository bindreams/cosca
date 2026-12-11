//! The child end of a slot that inherits this process's std stream, on Windows, and whether a std
//! handle the spawn replaces is non-null.

use std::os::windows::io::{AsHandle, AsRawHandle};

use super::ChildEnd;
use crate::stdio::ResolvedStdio;

/// The child's copy of `stream`'s handle, made as the handle is read: absent for a null handle (a
/// GUI process's or a service's; `std` reports -1 as null).
///
/// A later `SetStdHandle`, or a `CloseHandle` of the handle it replaced, does not reach the copy. A
/// call between `GetStdHandle` and the copy can still change what is copied, as it can for `std`'s
/// own uses of the handle.
pub(super) fn inherit(stream: impl AsHandle) -> std::io::Result<ChildEnd> {
    let h = stream.as_handle();
    if h.as_raw_handle().is_null() {
        return Ok(ChildEnd::absent());
    }
    h.try_clone_to_owned().map(ChildEnd::from)
}

/// Whether this process has a non-null handle for a std slot not configured `Inherit` (`configs`
/// are stdin's, stdout's and stderr's). Such a handle is read, never copied.
pub(super) fn replaced_live(configs: [&ResolvedStdio; 3]) -> bool {
    let live = |config: &ResolvedStdio, stream: &dyn AsHandle| {
        !matches!(config, ResolvedStdio::Inherit) && !stream.as_handle().as_raw_handle().is_null()
    };
    let [cin, cout, cerr] = configs;
    live(cin, &std::io::stdin()) || live(cout, &std::io::stdout()) || live(cerr, &std::io::stderr())
}
