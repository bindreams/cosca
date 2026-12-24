//! What a boot id that cannot be read gives. The live one is read in `session_tests`.

use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, NTSTATUS, STATUS_ACCESS_DENIED, STATUS_SUCCESS};

use super::{session_from, Asked};
use crate::error::{first_os_code, Error, SessionErrorKind};

fn answered(status: NTSTATUS, length: u32) -> Error {
    session_from(|_, _| Asked { status, length }).expect_err("no boot id was answered")
}

/// Mutant: a failed read gives a session with no boot, which would equal that of every other boot.
#[skuld::test]
fn a_refused_query_leaves_the_session_unreadable_with_its_os_code() {
    let e = answered(STATUS_ACCESS_DENIED, 0);
    assert!(
        matches!(
            &e,
            Error::Session {
                kind: SessionErrorKind::Unreadable,
                ..
            }
        ),
        "got {e:?}"
    );
    assert_eq!(first_os_code(&e), Some(ERROR_ACCESS_DENIED.0 as i32), "{e:?}");
}

/// Mutant: the length of the answer is not checked, so the zeroes of the buffer are the boot id.
#[skuld::test]
fn an_answer_that_ends_before_the_boot_id_leaves_the_session_unreadable() {
    let e = answered(STATUS_SUCCESS, 63);
    let Error::Session { kind, source, .. } = &e else {
        panic!("got {e:?}");
    };
    assert_eq!(*kind, SessionErrorKind::Unreadable);
    assert!(
        matches!(source.as_deref(), Some(Error::Io(io)) if io.kind() == std::io::ErrorKind::InvalidData),
        "got {source:?}"
    );
}
