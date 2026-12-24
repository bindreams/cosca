use super::*;
use std::ffi::OsString;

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

/// The order and the merges are std's, over every non-NUL code unit as a name of its own, and names whose
/// full case mapping is longer than one unit or lies in a surrogate pair, and unpaired surrogates.
///
/// Mutant: names are folded by `str::to_uppercase`.
#[skuld::test]
fn env_key_orders_and_merges_as_std_does() {
    use std::collections::BTreeMap;
    use std::os::windows::ffi::OsStringExt;

    let a = u16::from(b'a');
    let words = ["ss", "SS", "sa", "fi", "FI", "\u{10428}", "\u{10400}", "path", "PATH"];
    let names: Vec<OsString> = (1..=u16::MAX)
        .map(|unit| OsString::from_wide(&[unit]))
        .chain(words.map(OsString::from))
        .chain([[0xD800, a], [0xD800, a - 32], [0xDC00, a]].map(|units| OsString::from_wide(&units)))
        .collect();
    let mut std = std::process::Command::new("unused");
    let mut ours = BTreeMap::new();
    for (i, name) in names.iter().enumerate() {
        std.env(name, i.to_string());
        ours.insert(EnvKey::new(name), i.to_string());
    }
    let std: Vec<_> = std
        .get_envs()
        .map(|(_, value)| value.unwrap().to_str().unwrap())
        .collect();
    let ours: Vec<_> = ours.values().map(String::as_str).collect();
    let differs = ours.iter().zip(&std).position(|(ours, std)| ours != std);
    assert_eq!((ours.len(), differs), (std.len(), None));
}
