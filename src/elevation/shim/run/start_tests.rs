use std::ffi::OsStr;

use super::search_env;
use crate::lookup::env::env_of;

type Pairs<'a> = &'a [(&'a str, &'a str)];

/// The program is looked up on the `PATH` cosca sent, else on the first `PATH` of the environment
/// the program gets, and on none where that has none: this process's environment is not read again.
///
/// Mutants: the lookup reads this process's `PATH` itself; it takes the last `PATH`; it ignores the
/// sent one.
#[skuld::test]
fn the_lookup_reads_the_sent_path_else_the_programs_own() {
    let cases: [(Option<&str>, Pairs, Pairs); 5] = [
        (None, &[("A", "b"), ("PATH", "/program")], &[("PATH", "/program")]),
        (None, &[("PATH", "/first"), ("PATH", "/second")], &[("PATH", "/first")]),
        (None, &[("A", "b")], &[]),
        (Some("/sent"), &[("PATH", "/program")], &[("PATH", "/sent")]),
        (Some(""), &[("PATH", "/program")], &[("PATH", "")]),
    ];
    for (sent, environment, expected) in cases {
        assert_eq!(
            search_env(sent.map(OsStr::new), &env_of(environment.iter().copied())).raw(),
            env_of(expected.iter().copied()).raw(),
            "sent {sent:?}, environment {environment:?}"
        );
    }
}
