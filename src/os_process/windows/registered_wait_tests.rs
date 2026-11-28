use std::future::Future as _;
use std::os::windows::io::{AsHandle, OwnedHandle};
use std::pin::pin;
use std::task::{Context, Waker};

use super::{wait_any, RegisteredWait};
use crate::os_process::windows::test_event::{new_test_event, signal_test_event};

fn event() -> OwnedHandle {
    new_test_event().expect("create an event")
}

/// Mutant: the callback does not complete the oneshot.
#[skuld::test]
async fn a_wait_resolves_once_its_handle_is_signalled() {
    let event = event();
    let mut wait = pin!(RegisteredWait::register(event.as_handle()).expect("register"));
    assert!(
        wait.as_mut().poll(&mut Context::from_waker(Waker::noop())).is_pending(),
        "an unsignalled handle is waited for"
    );
    signal_test_event(&event);
    wait.await;
}

/// A handle signalled before the registration still resolves: the OS runs the callback at once.
#[skuld::test]
async fn a_wait_on_a_signalled_handle_resolves() {
    let event = event();
    signal_test_event(&event);
    RegisteredWait::register(event.as_handle()).expect("register").await;
}

/// The wait owns a handle of its own: it resolves after the caller's handle is closed.
///
/// Mutant: the registration is made on the caller's handle, which the caller may close.
#[skuld::test]
async fn a_wait_outlives_the_handle_it_was_given() {
    let event = event();
    let signaller = event.try_clone().expect("duplicate the event");
    let wait = RegisteredWait::register(event.as_handle()).expect("register");
    drop(event);
    signal_test_event(&signaller);
    wait.await;
}

/// Mutant: the answer is not the signalled handle's.
#[skuld::test]
async fn wait_any_resolves_when_one_of_the_handles_is_signalled() {
    let events = [event(), event(), event()];
    signal_test_event(&events[1]);
    wait_any(events.iter().map(|event| event.as_handle()))
        .await
        .expect("wait");
}

/// A dropped wait leaves its handle waitable again.
#[skuld::test]
async fn a_dropped_wait_leaves_its_handle_waitable() {
    let event = event();
    drop(RegisteredWait::register(event.as_handle()).expect("register"));
    let wait = RegisteredWait::register(event.as_handle()).expect("register again");
    signal_test_event(&event);
    wait.await;
}
