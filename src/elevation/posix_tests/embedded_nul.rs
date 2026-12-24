//! A NUL in `Auth::Askpass`'s path, on the hosts whose answers for the path differ.

use std::path::PathBuf;

use super::rewrite_tests::{elevated_sudo_host, rewrite_on, sudo_host};
use crate::elevation::plan::FrontState;
use crate::elevation::Auth;
use crate::error::Error;
use crate::test_child::{expect_io, Console};

/// The spawn's check, and after it the rewrite, answer for the NUL on every host: also where the rewrite does
/// not read the path (a root caller), or refuses the request for another reason (no `sudo`). The same request
/// with a good path shows which hosts take it.
///
/// Mutant: the spawn's check leaves `Auth::Askpass` out.
#[skuld::test]
fn a_nul_in_the_askpass_path_is_refused_on_every_host() {
    let mut no_sudo = sudo_host();
    no_sudo.available.sudo = FrontState::Absent;
    for (what, host, taken) in [
        ("sudo is there", sudo_host(), true),
        ("no sudo", no_sudo, false),
        ("a root caller", elevated_sudo_host(), true),
    ] {
        let answer = |askpass: &str| -> Result<(), Error> {
            let mut c = crate::test_child::command(Console::Hidden);
            c.args(["/bin/true"])
                .elevation_auth(Auth::Askpass(PathBuf::from(askpass)));
            crate::child::spawn::ensure_deliverable(&c)?;
            rewrite_on(&mut c, &host).map(drop)
        };
        assert_eq!(answer("/usr/bin/ssh-askpass").is_ok(), taken, "control: {what}");
        let error = answer("/a\0b").expect_err(what);
        let io = expect_io(&error, std::io::ErrorKind::InvalidInput, what);
        assert_eq!(
            io.to_string(),
            "the Auth::Askpass program contains an embedded NUL",
            "{what}"
        );
    }
}
