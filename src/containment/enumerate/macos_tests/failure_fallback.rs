//! Failure fallback branches: `listing_or_empty`'s `Err` arm.

use super::super::listing_or_empty;

/// A failed snapshot is an empty listing for `snapshot`'s callers, not a panic or a propagated error.
#[skuld::test]
fn a_failed_listing_is_empty_not_a_panic_when_the_snapshot_fails() {
    let (pids, joined) = listing_or_empty(Err(std::io::Error::from_raw_os_error(libc::EPERM)));
    assert!(
        pids.is_empty() && joined.edges.is_empty() && joined.denied.count == 0,
        "a failed snapshot must produce an empty listing, not propagate the error: {pids:?}, {joined:?}"
    );
}
