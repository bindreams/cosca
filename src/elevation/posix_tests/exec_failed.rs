//! What the errno of a backend's failed exec says of whose failure it is.

use super::super::exec_failed;
use crate::error::{first_os_code, ElevationErrorKind, Error};
use std::path::Path;

/// The error of a backend that could not be executed names it, and has the exec's error as its source.
///
/// Mutants: the detail names no path, or says the cause too; the cause is dropped.
#[skuld::test]
fn a_backend_that_cannot_be_executed_is_named_with_the_exec_as_the_cause() {
    let cause = std::io::Error::from_raw_os_error(libc::EACCES);
    let text = cause.to_string();
    match exec_failed(cause, Path::new("/nonexistent/sudo")) {
        Error::Elevation {
            kind: ElevationErrorKind::BackendUnavailable,
            detail,
            source: Some(source),
        } => {
            assert!(detail.contains("/nonexistent/sudo"), "{detail}");
            assert!(
                !detail.contains(&text),
                "the cause is the source, not the detail: {detail}"
            );
            assert_eq!(first_os_code(&source), Some(libc::EACCES), "{source:?}");
        }
        other => panic!("expected BackendUnavailable with a cause, got {other:?}"),
    }
}

/// A shortage of the host is the bare `Io`, as when the clone meets it: another backend would fail the same.
///
/// Mutant: every failed exec of a backend is `BackendUnavailable`.
#[skuld::test]
fn a_shortage_of_the_host_is_not_the_backends() {
    for errno in [libc::ENOMEM, libc::EAGAIN, libc::EMFILE, libc::ENFILE] {
        match exec_failed(std::io::Error::from_raw_os_error(errno), Path::new("/usr/bin/sudo")) {
            Error::Io(e) => assert_eq!(e.raw_os_error(), Some(errno)),
            other => panic!("{errno}: expected Io, got {other:?}"),
        }
    }
}
