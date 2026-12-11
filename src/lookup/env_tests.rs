use super::*;

/// The pairs a child can be given, and each refusal with what its message names.
///
/// Mutants: a row's rule is dropped (its pair accepted); a leading `=` is refused (`=C:` fails); a NUL
/// refusal blames the wrong part.
#[skuld::test]
fn a_pair_is_refused_by_its_name_and_its_nul() {
    let refused = |what: &str| Some(what.to_owned());
    for (key, value, want) in [
        ("PATH", "/bin", None),
        ("K", "a=b", None),
        ("=C:", r"C:\x", None),
        ("=", "x", None),
        ("", "y", refused("environment key is empty")),
        ("PATH=/x", "y", refused("environment key \"PATH=/x\" holds '='")),
        ("==", "y", refused("environment key \"==\" holds '='")),
        ("a\0b", "1", refused("environment key contains a NUL")),
        ("K", "a\0b", refused("environment value contains a NUL")),
    ] {
        let got = ensure_child_pair(OsStr::new(key), OsStr::new(value));
        match (got, want) {
            (Ok(()), None) => {}
            (Err(Error::Io(e)), Some(what)) => {
                assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput, "{key:?}={value:?}: {e}");
                assert!(e.to_string().contains(&what), "{key:?}={value:?}: {e}");
            }
            (got, want) => panic!("{key:?}={value:?}: expected {want:?}, got {got:?}"),
        }
    }
}
