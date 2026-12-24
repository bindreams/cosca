//! The stored form of an id. The literals are the format, written by hand: stored files hold them, so a later
//! release must still match.

use super::UncheckedProcessId;
use crate::identity::{Key, ProcessId, Session};

// `ProcessId` comes back only through `UncheckedProcessId`. Mutant: `Deserialize` is derived on it.
static_assertions::assert_not_impl_any!(ProcessId: serde::de::DeserializeOwned);
static_assertions::assert_not_impl_any!(UncheckedProcessId: serde::Serialize);

/// This platform's keys with their stored form. The numbers are above 2^53, which a JSON number would round.
#[cfg(target_os = "linux")]
fn keys() -> Vec<(Key, &'static str)> {
    vec![
        (Key::Pidfs(134_301_578_477_907_396), r#"{"pidfs":"134301578477907396"}"#),
        (Key::Ticks(u64::MAX), r#"{"ticks":"18446744073709551615"}"#),
        (Key::ThreadTicks(162_431_157), r#"{"thread-ticks":"162431157"}"#),
    ]
}

#[cfg(not(target_os = "linux"))]
fn keys() -> Vec<(Key, &'static str)> {
    vec![
        (Key::from_raw(134_301_578_477_907_396), r#""134301578477907396""#),
        (Key::from_raw(u64::MAX), r#""18446744073709551615""#),
    ]
}

/// Mutants: a kind of key is renamed; the number is written as a JSON number; one kind comes back as another.
#[skuld::test]
fn an_id_has_its_stored_form_and_comes_back_equal_through_both_exits() {
    let session = Session::current().expect("this session");
    for (key, key_form) in keys() {
        let id = ProcessId::from_parts_for_test(4242, key);
        let form = format!(r#"{{"pid":4242,"key":{key_form}}}"#);
        assert_eq!(serde_json::to_string(&id).expect("serialize"), form);
        let stored: UncheckedProcessId = serde_json::from_str(&form).expect("deserialize");
        assert_eq!(stored.assume_current_session(), id);
        assert_eq!(stored.check(&session).expect("this session"), id);
    }
}

/// Mutants: the pid is not checked when an id is decoded; an unknown kind of key is taken for `ticks`.
#[skuld::test]
fn a_damaged_id_is_a_decode_error() {
    let key = keys()[0].1;
    let mut damaged: Vec<String> = vec![
        r#"{"pid":4242}"#.into(),
        r#"{"pid":4242,"key":123}"#.into(),
        // The record of 0.11 and before.
        r#"{"v":3,"platform":"windows","pid":4242,"token":"134301578477907396"}"#.into(),
    ];
    // On macOS pid 0 is `kernel_task`.
    if !cfg!(target_os = "macos") {
        damaged.push(format!(r#"{{"pid":0,"key":{key}}}"#));
    }
    if cfg!(unix) {
        damaged.push(format!(r#"{{"pid":2147483648,"key":{key}}}"#));
    }
    let bad_keys: &[&str] = if cfg!(target_os = "linux") {
        &[
            // Another platform's form.
            r#""123""#,
            r#"{"tsc":"123"}"#,
            r#"{"ticks":123}"#,
            r#"{"ticks":"12x"}"#,
            r#"{"ticks":""}"#,
            r#"{"ticks":"18446744073709551616"}"#,
            r#"{"ticks":"1","pidfs":"1"}"#,
        ]
    } else {
        &[
            r#"{"ticks":"123"}"#,
            r#""12x""#,
            r#""""#,
            r#""-1""#,
            r#""18446744073709551616""#,
        ]
    };
    damaged.extend(bad_keys.iter().map(|key| format!(r#"{{"pid":4242,"key":{key}}}"#)));
    for form in damaged {
        let decoded = serde_json::from_str::<UncheckedProcessId>(&form);
        assert!(decoded.is_err(), "{form} decoded to {decoded:?}");
    }
}

/// A file as a program keeps it: one session and many ids.
#[derive(serde::Serialize, serde::Deserialize)]
struct Stored<Id> {
    session: Session,
    ids: Vec<Id>,
}

#[skuld::test]
fn a_live_batch_comes_back_from_json() {
    let child = crate::test_child::blocker();
    let ids = vec![
        ProcessId::current(),
        ProcessId::of(child.id()).found().expect("the live child resolves"),
    ];
    let written = Stored {
        session: Session::current().expect("this session"),
        ids: ids.clone(),
    };
    let json = serde_json::to_string(&written).expect("serialize");
    let read: Stored<UncheckedProcessId> = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(read.session, written.session);
    let checked: Result<Vec<_>, _> = read.ids.iter().map(|id| id.check(&read.session)).collect();
    assert_eq!(checked.expect("this session's ids"), ids);
}

/// `kernel_task`, pid 0, has an identity like any process, so a batch holding it comes back. Nothing is opened or
/// signalled.
///
/// Mutant: the macOS pid rule is `signal_target`, so the batch does not decode.
#[cfg(target_os = "macos")]
#[skuld::test]
fn a_batch_holding_kernel_tasks_id_comes_back() {
    let kernel_task = ProcessId::of(0).found().expect("macOS resolves pid 0");
    let ids = vec![kernel_task, ProcessId::current()];
    let written = Stored {
        session: Session::current().expect("this session"),
        ids: ids.clone(),
    };
    let json = serde_json::to_string(&written).expect("serialize");
    let read: Stored<UncheckedProcessId> = serde_json::from_str(&json).expect("the batch decodes");
    let checked: Result<Vec<_>, _> = read.ids.iter().map(|id| id.check(&read.session)).collect();
    assert_eq!(checked.expect("this session's ids"), ids);
    let assumed: Vec<_> = read
        .ids
        .iter()
        .map(UncheckedProcessId::assume_current_session)
        .collect();
    assert_eq!(assumed, ids);
}
