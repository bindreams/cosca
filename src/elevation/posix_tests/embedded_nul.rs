//! A NUL in what an elevated command is given is refused in the caller's own terms, before the host is
//! looked at: the tool's command line shifts every argument, and writes the program and the directory into
//! words of its own.

use super::setter::backends;
use crate::command::Command;
use crate::test_child::{expect_io, Console};

type Field = (&'static str, fn(&mut Command), &'static str);

const FIELDS: &[Field] = &[
    (
        "the program",
        |c| {
            c.args(["/bin/tr\0ue"]);
        },
        "the program path contains an embedded NUL, so it names no file",
    ),
    (
        "argument 1",
        |c| {
            c.args(["/bin/true", "a\0b"]);
        },
        "argument 1 contains an embedded NUL",
    ),
    (
        "argument 2",
        |c| {
            c.args(["/bin/true", "x", "a\0b"]);
        },
        "argument 2 contains an embedded NUL",
    ),
    (
        "current_dir",
        |c| {
            c.args(["/bin/true"]).current_dir("/a\0b");
        },
        "current_dir() contains an embedded NUL",
    ),
];

/// Every backend, for a root caller and another.
///
/// Mutants: the macOS script reports its quoting error; a field is left to the derived command.
#[skuld::test]
fn a_nul_is_refused_by_the_callers_name_for_it_on_every_backend() {
    for elevated in [false, true] {
        for (name, backend, auth, host, _) in backends(elevated) {
            for (what, set, words) in FIELDS {
                let what = format!("{what} under {name}, elevated={elevated}");
                let mut c = crate::test_child::command(Console::Hidden);
                set(&mut c);
                c.elevation_backend(backend).elevation_auth(auth.clone());
                let rewritten =
                    super::super::rewrite_with(&mut c, host.os, |_| panic!("{what}: the host was looked at"));
                let error = rewritten.map(drop).expect_err(&what);
                let io = expect_io(&error, std::io::ErrorKind::InvalidInput, &what);
                assert_eq!(io.to_string(), *words, "{what}");
            }
        }
    }
}
