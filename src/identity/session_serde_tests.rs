//! The stored form of a session. The literals are the format, written by hand: stored files hold them, so a later
//! release must still match.

use super::session_tests::{linux_session, refused_kind};
use super::{Boot, Session};
use crate::error::SessionErrorKind;

/// Every platform's form, on every host.
///
/// Mutants: a field is renamed; the two boot fields are swapped; the boot is not flattened; a namespace is written as a
/// string; an absent field is written as `null`.
#[skuld::test]
fn each_platforms_session_has_its_stored_form() {
    let macos = Session {
        platform: "macos".into(),
        boot: Some(Boot::Kernel("8C4F2A51-3E0B-4D6A-9F27-6B1E0C5D7A93".into())),
        pid_ns: None,
        time_ns: None,
        ..linux_session()
    };
    let windows = Session {
        platform: "windows".into(),
        boot: Some(Boot::Kernel("17".into())),
        pid_ns: None,
        time_ns: None,
        ..linux_session()
    };
    let rows = [
        (
            linux_session(),
            r#"{"v":4,"platform":"linux","boot":"36c39237-f06e-4e88-a74d-ea99d42b817c","pid_ns":4026531836,"time_ns":4026531834}"#,
        ),
        (
            Session {
                boot: Some(Boot::Mounted("6edd7c2b-1b9f-4c1a-8a0e-0d3f7a2c9b51".into())),
                ..linux_session()
            },
            r#"{"v":4,"platform":"linux","mounted_boot":"6edd7c2b-1b9f-4c1a-8a0e-0d3f7a2c9b51","pid_ns":4026531836,"time_ns":4026531834}"#,
        ),
        (
            macos,
            r#"{"v":4,"platform":"macos","boot":"8C4F2A51-3E0B-4D6A-9F27-6B1E0C5D7A93"}"#,
        ),
        (windows, r#"{"v":4,"platform":"windows","boot":"17"}"#),
    ];
    for (session, stored) in rows {
        assert_eq!(serde_json::to_string(&session).expect("serialize"), stored);
        assert_eq!(serde_json::from_str::<Session>(stored).expect("deserialize"), session);
    }
}

/// A record of 0.11 and before, which held an id and its session in one, is refused by its version, whichever
/// platform wrote it.
///
/// Mutant: the version is not compared.
#[skuld::test]
fn a_record_of_an_earlier_release_is_a_session_of_an_unknown_version() {
    let records = [
        r#"{"v":3,"platform":"linux","pid":4242,"token":"162431157","boot_id":"36c39237-f06e-4e88-a74d-ea99d42b817c","pid_ns":4026531836,"token_kind":"pidfs"}"#,
        r#"{"v":3,"platform":"macos","pid":4242,"token":"1830442","boot_id":"8C4F2A51-3E0B-4D6A-9F27-6B1E0C5D7A93"}"#,
        r#"{"v":3,"platform":"windows","pid":4242,"token":"134301578477907396"}"#,
        r#"{"v":1,"platform":"linux","pid":4242,"token":"162431157","boot_id":"36c39237-f06e-4e88-a74d-ea99d42b817c","pid_ns":4026531836}"#,
    ];
    for record in records {
        let stored: Session = serde_json::from_str(record).expect("a record decodes as a session");
        let live = Session {
            platform: stored.platform.clone(),
            ..linux_session()
        };
        assert_eq!(
            refused_kind(&stored, &live),
            SessionErrorKind::UnknownVersion,
            "{record}"
        );
    }
}

/// What a later release may add decodes, so that the comparison refuses it by name.
///
/// Mutants: the boot is an enum inside one field, so a new kind of it is a decode error; a boot of an unknown kind is
/// taken for the kernel's; an unknown platform, or an unknown field, is a decode error.
#[skuld::test]
fn what_a_later_release_adds_decodes_and_is_refused_by_name() {
    let rows = [
        (
            r#"{"v":4,"platform":"freebsd","jail":7}"#,
            SessionErrorKind::ForeignPlatform,
        ),
        (
            r#"{"v":5,"platform":"linux","boot":{"container":"x"}}"#,
            SessionErrorKind::UnknownVersion,
        ),
        (
            r#"{"v":5,"platform":"linux","container_boot":"x"}"#,
            SessionErrorKind::UnknownVersion,
        ),
        (
            r#"{"v":4,"platform":"linux","container_boot":"x","pid_ns":4026531836}"#,
            SessionErrorKind::Incomplete,
        ),
        (
            r#"{"v":4,"platform":"linux","boot":17,"pid_ns":4026531836}"#,
            SessionErrorKind::Incomplete,
        ),
    ];
    for (json, kind) in rows {
        let stored: Session = serde_json::from_str(json).expect(json);
        assert_eq!(refused_kind(&stored, &linux_session()), kind, "{json}");
    }
}
