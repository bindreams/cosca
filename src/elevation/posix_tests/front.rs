//! The front the rewrite names on its derived command: the one source a spawn's kill gates read.

use super::cwd::every_backend_host;
use super::rewrite_tests::{elevated_sudo_host, rewrite_on};
use crate::elevation::front::TrackedKind;
use crate::elevation::plan::Host;
use crate::elevation::{Auth, Backend};
use crate::test_child::Console;

/// The name of the front the rewrite of an `id` under `backend` on `host` names, if any.
fn front_named(backend: Backend, host: &Host) -> Option<&'static str> {
    let mut c = crate::test_child::command(Console::Hidden);
    let auth = if backend == Backend::Pkexec {
        Auth::Gui
    } else {
        Auth::NonInteractive
    };
    c.args(["id"]).elevation_backend(backend).elevation_auth(auth);
    let rewrite = rewrite_on(&mut c, host).expect("rewrite");
    TrackedKind::of(rewrite.derived.elevation_report())
        .front()
        .map(|front| front.name())
}

/// sudo and doas leave this process tracking a front; pkexec does not.
#[skuld::test]
fn sudo_and_doas_name_a_front_and_pkexec_does_not() {
    let host = every_backend_host();
    assert_eq!(front_named(Backend::Sudo, &host), Some("sudo"));
    assert_eq!(front_named(Backend::Doas, &host), Some("doas"));
    assert_eq!(front_named(Backend::Pkexec, &host), None);
}

/// An already-elevated caller runs the program itself: no front.
#[skuld::test]
fn an_already_elevated_spawn_names_no_front() {
    assert_eq!(front_named(Backend::Sudo, &elevated_sudo_host()), None);
}
