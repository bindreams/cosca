use super::*;
use crate::command::EnvOp;
use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;

/// A snapshot holding `base` in order.
fn snapshot(base: &[(OsString, OsString)]) -> EnvSnapshot {
    EnvSnapshot::from_pairs(base.iter().map(|(key, val)| (key, val))).unwrap()
}

fn build_env_block_from(base: &[(OsString, OsString)], ops: &[EnvOp]) -> Result<Vec<u16>, Error> {
    ChildEnv::capture(&snapshot(base), ops).into_block()
}

/// No ops still passes an explicit block, never NULL: the child must get exactly the snapshot its
/// image was resolved against, not whatever this process's environment is at `CreateProcessW`.
#[skuld::test]
fn empty_ops_pass_the_snapshot_explicitly() {
    let block = build_env_block_from(&[(OsString::from("A"), OsString::from("1"))], &[]).unwrap();
    assert_eq!(String::from_utf16(&block).unwrap(), "A=1\0\0");
}
#[skuld::test]
fn set_sorts_ci_and_double_nul() {
    let b = build_env_block_from(
        &[],
        &[
            EnvOp::Set("Zeta".into(), "1".into()),
            EnvOp::Set("alpha".into(), "2".into()),
        ],
    )
    .unwrap();
    assert_eq!(&b[b.len() - 2..], &[0u16, 0u16]);
    let s = String::from_utf16(&b).unwrap();
    assert!(s.find("alpha=").unwrap() < s.find("Zeta=").unwrap(), "{s:?}");
}
#[skuld::test]
fn remove_is_case_insensitive() {
    let b = build_env_block_from(
        &[(OsString::from("SP_R"), OsString::from("x"))],
        &[EnvOp::Remove("sp_r".into())],
    )
    .unwrap();
    assert!(!String::from_utf16(&b).unwrap().to_uppercase().contains("SP_R="));
}
#[skuld::test]
fn clear_then_set_yields_only_the_set_var() {
    let b = build_env_block_from(
        &[(OsString::from("PATH"), OsString::from("x"))],
        &[EnvOp::Clear, EnvOp::Set("ONLYME".into(), "1".into())],
    )
    .unwrap();
    let s = String::from_utf16(&b).unwrap();
    assert!(s.contains("ONLYME=1") && !s.to_uppercase().contains("PATH="));
}
#[skuld::test]
fn embedded_nul_is_rejected() {
    let e = build_env_block_from(&[], &[EnvOp::Set("K".into(), OsString::from("a\u{0}b"))]).unwrap_err();
    assert!(matches!(e, crate::error::Error::Io(_)));
}
#[skuld::test]
fn clear_only_yields_empty_double_nul_block() {
    // An empty environment is a bare double-NUL, never a lone terminator — pins the leading-NUL
    // push.
    let b = build_env_block_from(&[(OsString::from("A"), OsString::from("1"))], &[EnvOp::Clear]).unwrap();
    assert_eq!(b, vec![0u16, 0u16]);
}
#[skuld::test]
fn embedded_nul_in_key_is_rejected_as_invalid_input() {
    let e = build_env_block_from(&[], &[EnvOp::Set(OsString::from("a\u{0}b"), "1".into())]).unwrap_err();
    assert!(
        matches!(e, crate::error::Error::Io(ref io) if io.kind() == std::io::ErrorKind::InvalidInput),
        "{e:?}"
    );
}

/// The NUL refusal must name WHICH field carried it. One checker serves the environment block, the
/// program token, the working directory and every argv token, so a message fixed to "environment
/// key or value" reports a NUL in a PROGRAM PATH as a broken environment.
#[skuld::test]
fn a_nul_refusal_names_the_field_that_carried_it() {
    let said = |e: &crate::error::Error| crate::error::said(e);
    let key = build_env_block_from(&[], &[EnvOp::Set(OsString::from("a\u{0}b"), "1".into())]).unwrap_err();
    assert!(said(&key).contains("environment key"), "{key:?}");

    let val = build_env_block_from(&[], &[EnvOp::Set("K".into(), OsString::from("a\u{0}b"))]).unwrap_err();
    assert!(said(&val).contains("environment value"), "{val:?}");

    // The `what` really is the caller's, not a constant the two legs above happen to share.
    let other = ensure_no_nul_wide("program token", OsStr::new("a\u{0}b")).unwrap_err();
    assert!(said(&other).contains("program token"), "{other:?}");
    assert!(
        !said(&other).contains("environment"),
        "a program token is not the environment: {other:?}"
    );
}

/// [`debug_assert_no_nul_wide`] promises to fail LOUDLY the moment resolution grows a return that
/// is not `is_file`-gated. An assert nobody fires is indistinguishable from an assert whose
/// condition was inverted or dropped, so the promise is worth a probe of its own.
///
/// `debug_assertions`-only: the assert is compiled out of a release build by design, so in CI's
/// `--release --lib` leg the expected panic would never arrive and a working crate would go red.
#[cfg(debug_assertions)]
#[skuld::test]
#[should_panic(expected = "program image contains an embedded NUL")]
fn debug_assert_no_nul_wide_panics_on_an_embedded_nul() {
    debug_assert_no_nul_wide("program image", OsStr::new("a\u{0}b"));
}

// Environment key identity =====

fn wide(units: &[u16]) -> OsString {
    OsString::from_wide(units)
}

/// Split a block into `(key, value)` entries. Splits at the LAST `=`, so a key that is itself `=`
/// parses as long as values carry none.
fn block_entries(block: &[u16]) -> Vec<(OsString, OsString)> {
    block[..block.len() - 1]
        .split(|&u| u == 0)
        .filter(|entry| !entry.is_empty())
        .map(|entry| {
            let eq = entry.iter().rposition(|&u| u == u16::from(b'=')).unwrap();
            (wide(&entry[..eq]), wide(&entry[eq + 1..]))
        })
        .collect()
}

/// Whether setting `b` over an inherited `a` replaces it (the same variable) or adds a second one.
fn same_var(a: &OsStr, b: &OsStr) -> bool {
    let block = build_env_block_from(&[(a.into(), "base".into())], &[EnvOp::Set(b.into(), "op".into())]).unwrap();
    match block_entries(&block).len() {
        1 => true,
        2 => false,
        n => panic!("{a:?} over {b:?} produced {n} entries"),
    }
}

/// Windows folds one UTF-16 code unit to one, so a character whose full uppercase is longer, or
/// lives in a surrogate pair, never names the same variable as that uppercase.
#[skuld::test]
fn full_case_mapping_does_not_merge_env_keys() {
    for (a, b) in [("SS", "ß"), ("FI", "ﬁ"), ("I", "ı"), ("\u{10400}", "\u{10428}")] {
        assert!(
            !same_var(OsStr::new(a), OsStr::new(b)),
            "{a:?} and {b:?} are distinct on Windows"
        );
    }
}

#[skuld::test]
fn simple_case_pairs_are_the_same_env_key() {
    for (a, b) in [("PATH", "path"), ("É", "é")] {
        assert!(
            same_var(OsStr::new(a), OsStr::new(b)),
            "{a:?} and {b:?} are one variable"
        );
    }
}

/// An unpaired surrogate is its own code unit: it matches only itself, and does not stop the rest
/// of the key from folding.
#[skuld::test]
fn unpaired_surrogates_in_env_keys_compare_by_code_unit() {
    let hi = 0xD800;
    let a = u16::from(b'a');
    let upper_a = u16::from(b'A');
    assert!(same_var(&wide(&[hi]), &wide(&[hi])));
    assert!(!same_var(&wide(&[hi]), &wide(&[0xDC00])));
    assert!(same_var(&wide(&[hi, a]), &wide(&[hi, upper_a])));
}

#[skuld::test]
fn setting_eszett_keeps_an_inherited_ss() {
    let block = build_env_block_from(
        &[(OsString::from("SS"), OsString::from("inherited"))],
        &[EnvOp::Set(OsString::from("ß"), OsString::from("set"))],
    )
    .unwrap();
    let mut got = block_entries(&block);
    got.sort();
    assert_eq!(got, [("SS".into(), "inherited".into()), ("ß".into(), "set".into())]);
}

type Entries = Vec<(OsString, OsString)>;

/// The raw block for `ops` over an empty base, next to what std's `Command` holds after the same
/// ops. With nothing inherited, std's block is exactly `get_envs`' set entries, in std's own
/// `EnvKey` order, which is the order std writes its block in. The raw side also takes its names
/// from `get_envs`, so a comparison pins order, merges and values, not naming.
fn block_vs_std(ops: &[EnvOp]) -> (Entries, Entries) {
    let mut std_cmd = std::process::Command::new("unused");
    crate::child::spawn::apply_env(&mut std_cmd, ops);
    let ours = block_entries(&build_env_block_from(&[], ops).unwrap());
    let std = std_cmd
        .get_envs()
        .filter_map(|(k, v)| Some((k.to_os_string(), v?.to_os_string())))
        .collect();
    (ours, std)
}

/// A cleared env followed by one `Set` per key, valued by its index.
fn set_each(keys: &[OsString]) -> Vec<EnvOp> {
    std::iter::once(EnvOp::Clear)
        .chain(
            keys.iter()
                .enumerate()
                .map(|(i, key)| EnvOp::Set(key.clone(), i.to_string().into())),
        )
        .collect()
}

/// `CreateProcessW` expects the block sorted case-insensitively by ordinal, locale-free; std sorts
/// by `CompareStringOrdinal`, so the raw backend must produce the same order and the same merges.
#[skuld::test]
fn env_block_order_and_merges_match_std() {
    let keys: Vec<OsString> = [
        "T",
        "ß",
        "SS",
        "sa",
        "st",
        "_x",
        "a",
        "Z",
        "é",
        "É",
        "ﬁ",
        "FI",
        "ı",
        "I",
        "\u{10428}",
        "\u{10400}",
        "\u{FFFF}",
    ]
    .iter()
    .map(OsString::from)
    .chain([wide(&[0xD800]), wide(&[0xDC00, u16::from(b'a')])])
    .collect();
    let (ours, std) = block_vs_std(&set_each(&keys));
    assert_eq!(ours, std);
}

/// Every non-NUL code unit as a one-unit key: the raw backend and std agree on every merge and on
/// the whole order. The emitted names come from std's own `get_envs` on both sides here, so they
/// are pinned end to end in `tests/windows_env_block.rs` instead.
#[skuld::test]
fn env_block_matches_std_over_every_code_unit() {
    let keys: Vec<OsString> = (1..=u16::MAX).map(|u| wide(&[u])).collect();
    let (ours, std) = block_vs_std(&set_each(&keys));
    assert_eq!(ours.len(), std.len());
    assert!(
        ours == std,
        "first divergence at {:?}",
        ours.iter().zip(&std).position(|(a, b)| a != b)
    );
}

/// Colliding keys emit the name `ChildEnv::capture`'s doc states, which is std's.
#[skuld::test]
fn colliding_keys_keep_std_casing() {
    let set = |k: &str, v: &str| EnvOp::Set(k.into(), v.into());
    let remove = |k: &str| EnvOp::Remove(k.into());
    for (ops, name) in [
        (vec![set("Path", "1"), set("PATH", "2")], "Path"),
        (vec![remove("path"), set("PATH", "1")], "path"),
        (vec![EnvOp::Clear, remove("path"), set("PATH", "1")], "PATH"),
        (vec![set("a", "1"), EnvOp::Clear, set("A", "2")], "A"),
        (vec![EnvOp::Clear, set("a", "1"), remove("A"), set("A", "2")], "A"),
    ] {
        let (ours, std) = block_vs_std(&ops);
        assert_eq!(ours, std, "{ops:?}");
        assert_eq!(ours.len(), 1, "{ops:?}");
        assert_eq!(ours[0].0, name, "{ops:?}");
    }
}

/// With no `Clear`, an inherited variable keeps its inherited name, even when removed and re-set.
#[skuld::test]
fn an_inherited_key_keeps_its_casing() {
    let base = [(OsString::from("Path"), OsString::from("inherited"))];
    for ops in [
        vec![EnvOp::Set("PATH".into(), "x".into())],
        vec![EnvOp::Remove("PATH".into()), EnvOp::Set("pAth".into(), "x".into())],
    ] {
        let block = build_env_block_from(&base, &ops).unwrap();
        assert_eq!(block_entries(&block), [("Path".into(), "x".into())], "{ops:?}");
    }
}

// One environment snapshot per spawn =====

/// `CreateProcessW` keeps duplicate names as given, and `GetEnvironmentVariableW` returns the first.
/// The `PATH` that resolution searches is the one the child reads from its block: the first entry.
#[skuld::test]
fn path_is_the_one_the_child_reads_from_its_block() {
    let base = [
        (OsString::from("PATH"), OsString::from("a")),
        (OsString::from("Path"), OsString::from("b")),
    ];
    for (env, want) in [
        (ChildEnv::inherit(&snapshot(&base)), "a"),
        (ChildEnv::capture(&snapshot(&base), &[]), "b"),
        (
            ChildEnv::capture(&snapshot(&base), &[EnvOp::Set("K".into(), "1".into())]),
            "b",
        ),
    ] {
        let block = EnvSnapshot::from_block(env.into_block().unwrap());
        assert_eq!(block.var(OsStr::new("PATH")).as_deref(), Some(OsStr::new(want)));
    }
}

/// Inheriting gives the child the snapshot byte for byte, as a std child inheriting a NULL block
/// gets this process's: duplicates and entries with no `=` included.
#[skuld::test]
fn inherit_passes_the_snapshot_verbatim() {
    let block: Vec<u16> = ["Path=a", "JUNK", "PATH=b", "=C:=C:\\x"]
        .iter()
        .flat_map(|e| e.encode_utf16().chain([0]))
        .chain([0])
        .collect();
    let env = ChildEnv::inherit(&EnvSnapshot::from_block(block.clone()));
    assert_eq!(env.into_block().unwrap(), block);
}

/// Capturing rebuilds even with no ops: a contained spawn's environment is always the snapshot
/// as std's `capture` rebuilds it, since std cannot pass a block verbatim.
#[skuld::test]
fn capture_rebuilds_even_with_no_ops() {
    let env = ChildEnv::capture(
        &snapshot(&[("Path".into(), "a".into()), ("PATH".into(), "b".into())]),
        &[],
    );
    assert_eq!(block_entries(&env.into_block().unwrap()), [("Path".into(), "b".into())]);
}

/// With ops the base is the snapshot parsed as `vars_os` parses it: `=`-less entries dropped,
/// duplicates merged under their first name with their last value.
#[skuld::test]
fn ops_rebuild_from_the_snapshot_as_std_does() {
    let block: Vec<u16> = ["Path=a", "JUNK", "PATH=b"]
        .iter()
        .flat_map(|e| e.encode_utf16().chain([0]))
        .chain([0])
        .collect();
    let env = ChildEnv::capture(&EnvSnapshot::from_block(block), &[EnvOp::Set("K".into(), "1".into())]);
    let got = block_entries(&env.into_block().unwrap());
    assert_eq!(got, [("K".into(), "1".into()), ("Path".into(), "b".into())]);
}
