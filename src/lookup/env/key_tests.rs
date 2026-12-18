use super::*;

/// Keys longer than `i32::MAX` units are compared in pieces; small pieces must give the same
/// answer as one whole-string call.
#[skuld::test]
fn chunked_comparison_matches_whole_string_comparison() {
    let keys: Vec<Vec<u16>> = [
        "",
        "a",
        "A",
        "ab",
        "AB",
        "abc",
        "abd",
        "ABCD",
        "b",
        "ß",
        "SS",
        "\u{10428}",
    ]
    .iter()
    .map(|s| s.encode_utf16().collect())
    .collect();
    for a in &keys {
        for b in &keys {
            let whole = cmp_ignore_case(a, b, MAX_CHUNK);
            for chunk in 1..=3 {
                assert_eq!(
                    cmp_ignore_case(a, b, chunk),
                    whole,
                    "{a:?} vs {b:?} in chunks of {chunk}"
                );
            }
        }
    }
}

#[skuld::test]
fn env_key_equality_follows_its_order() {
    assert_eq!(EnvKey::new(OsStr::new("Path")), EnvKey::new(OsStr::new("PATH")));
    assert_ne!(EnvKey::new(OsStr::new("ß")), EnvKey::new(OsStr::new("SS")));
}

/// The order Windows itself places names in, as `SetEnvironmentVariableW` was measured to: `µ` (U+00B5)
/// by its own code unit, after `Z` and before `ß`, not as the U+039C full Unicode upper-cases it to.
///
/// Mutant: the key is compared upper-cased by `str::to_uppercase`, which puts `µ` after `ß`.
#[skuld::test]
fn env_key_order_is_the_one_windows_places_names_in() {
    let names = ["A", "a0", "B", "M", "SystemRoot", "Z", "µ", "ß", "𝔸"];
    for pair in names.windows(2) {
        assert!(
            EnvKey::new(OsStr::new(pair[0])) < EnvKey::new(OsStr::new(pair[1])),
            "{pair:?}"
        );
    }
}
