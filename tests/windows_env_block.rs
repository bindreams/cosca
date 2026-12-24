//! The environment block a child gets from the raw and std Windows backends.

#[cfg(windows)]
use std::ffi::OsString;
#[cfg(windows)]
use std::os::windows::ffi::OsStringExt;

#[cfg(windows)]
#[path = "common/mod.rs"]
mod common;

#[cfg(windows)]
/// The environment every intermediate process starts with, and so the one both backends inherit.
const INHERITED: [(&str, &str); 4] = [("Path", "inh"), ("SS", "inh"), ("Foo", "inh"), ("zz", "inh")];

#[cfg(windows)]
/// The block a child spawned through `backend` receives.
///
/// The inherited environment is controlled without touching this process's own: an intermediate
/// `cosca_testbin` is started with exactly [`INHERITED`] plus `SystemRoot` (set on the
/// intermediate's `Command`, so nothing here mutates this process's environment and no test can
/// race on it). The intermediate never changes its environment, so both backends' inherited base
/// is identical by construction; it then spawns `dump-env-block` through `backend` with `ops`.
fn child_block(backend: &str, ops: &[String]) -> Vec<OsString> {
    let system_root = std::env::var_os("SystemRoot").expect("SystemRoot");
    let mut cmd = std::process::Command::new(common::testbin());
    cmd.env_clear()
        .envs(INHERITED)
        .env("SystemRoot", system_root)
        .arg("spawn-dump-env-block")
        .arg(backend)
        .args(ops);
    let out = common::output_locked(&mut cmd).expect("spawn intermediate");
    assert!(
        out.status.success(),
        "intermediate failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    parse_block(&out.stdout)
}

#[cfg(windows)]
/// `dump-env-block`'s output: one entry per line, each UTF-16 unit as four hex digits.
fn parse_block(stdout: &[u8]) -> Vec<OsString> {
    std::str::from_utf8(stdout)
        .unwrap()
        .lines()
        .map(|hex| {
            let units: Vec<u16> = (0..hex.len())
                .step_by(4)
                .map(|i| u16::from_str_radix(&hex[i..i + 4], 16).unwrap())
                .collect();
            OsString::from_wide(&units)
        })
        .collect()
}

#[cfg(windows)]
/// Uncontained and contained alike: a contained child's environment is the caller's ops over the
/// inherited one, plus the root marker, so a removed or cleared variable stays out of it.
#[skuld::test]
fn raw_and_std_backends_give_a_child_the_same_environment_block() {
    let system_root = std::env::var("SystemRoot").expect("SystemRoot");
    let set_root = format!("set:SystemRoot={system_root}");
    // Each case: the ops, entries std's block must contain (a control that the case exercises what
    // it names), and inherited entries it must not.
    let cases: [(Vec<&str>, Vec<&str>, Vec<&str>); 6] = [
        (vec!["set:PATH=x"], vec!["Path=x"], vec!["Path=inh"]),
        (vec!["remove:PATH", "set:Path=x"], vec!["Path=x"], vec!["Path=inh"]),
        (vec!["set:ß=x"], vec!["SS=inh", "ß=x"], vec![]),
        (
            vec!["set:foo=1", "set:FOO=2", "set:New=1", "set:NEW=2"],
            vec!["Foo=2", "New=2"],
            vec!["Foo=inh"],
        ),
        (
            vec!["remove:ss", "set:ﬁ=1", "set:FI=2"],
            vec!["FI=2", "ﬁ=1"],
            vec!["SS=inh"],
        ),
        (
            vec![
                "clear", &set_root, "set:a=1", "remove:A", "set:A=2", "set:ß=x", "set:SS=y",
            ],
            vec!["A=2", "SS=y", "ß=x"],
            vec!["Path=inh", "SS=inh", "Foo=inh", "zz=inh"],
        ),
    ];
    for contain in [false, true] {
        for (ops, present, absent) in &cases {
            let mut ops: Vec<String> = ops.iter().copied().map(String::from).collect();
            let mut present = present.clone();
            if contain {
                ops.push("contain".into());
                // The intermediate's environment has no marker, so the child is a root and gets it.
                present.push("__COSCA_GROUP_ROOT=1");
            }
            let std = child_block("std", &ops);
            for entry in present {
                assert!(
                    std.iter().any(|e| e == entry),
                    "{ops:?}: std block lacks {entry:?}: {std:?}"
                );
            }
            for entry in absent {
                assert!(
                    !std.iter().any(|e| e == entry),
                    "{ops:?}: std block has {entry:?}: {std:?}"
                );
            }
            assert_eq!(child_block("raw", &ops), std, "{ops:?}");
        }
    }
}

#[cfg(windows)]
/// With no ops the raw backend passes this process's block on byte for byte, as std's NULL block
/// does: unsorted entries and an `EnvKey`-equal duplicate reach both children unchanged. The
/// intermediate's block is built by `spawn-with-env-block`, since std's `Command` would clean it.
/// No `=`-less entry: `CreateProcessW` refuses one (see `create_process_block_acceptance`), so no
/// parent can hand its child such a block.
#[skuld::test]
fn with_no_ops_both_backends_pass_the_parent_block_verbatim() {
    let system_root = format!("SystemRoot={}", std::env::var("SystemRoot").expect("SystemRoot"));
    let entries = [system_root.as_str(), "Path=a", "zz=1", "PATH=b", "ß=1", "SS=2"];
    let std = block_of_a_child_of(&entries, "std");
    assert_eq!(
        std,
        as_the_os_delivers(&entries),
        "std's child is the control: it must see the parent block, plus only what the OS adds"
    );
    assert_eq!(block_of_a_child_of(&entries, "raw"), std);
}

#[cfg(windows)]
/// `entries` as a child receives them from the OS. On ARM64 Windows the OS prepends
/// `PROCESSOR_ARCHITECTURE=ARM64` to a child's block that lacks it; on x64 it adds nothing.
fn as_the_os_delivers(entries: &[&str]) -> Vec<OsString> {
    let mut want: Vec<OsString> = entries.iter().map(OsString::from).collect();
    let has_arch = entries
        .iter()
        .any(|e| e.to_ascii_uppercase().starts_with("PROCESSOR_ARCHITECTURE="));
    if cfg!(target_arch = "aarch64") && !has_arch {
        want.insert(0, "PROCESSOR_ARCHITECTURE=ARM64".into());
    }
    want
}

#[cfg(windows)]
/// The block a child gets from a process whose own block is exactly `entries`. `dump_args` is the backend
/// and any ops, space-separated.
fn block_of_a_child_of(entries: &[&str], dump_args: &str) -> Vec<OsString> {
    let mut cmd = std::process::Command::new(common::testbin());
    cmd.arg("spawn-with-env-block").arg(dump_args).args(entries);
    let out = common::output_locked(&mut cmd).expect("spawn");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    parse_block(&out.stdout)
}

#[cfg(windows)]
/// A child of a process whose block carries a name twice keeps both entries in their places when an op
/// changes another name, or when the spawn is contained: it reads the first. A set name is changed where it
/// is first, under its spelling there, and its later entries go; a removed one goes whole. The block is not
/// sorted.
///
/// The inherited marker makes the contained spawn nested, so it adds none.
///
/// Mutants: a change merges every duplicated name; the block is sorted; a set keeps the later entries; a
/// removal takes the first entry only.
#[skuld::test]
fn a_change_touches_only_the_name_it_gives() {
    let system_root = format!("SystemRoot={}", std::env::var("SystemRoot").expect("SystemRoot"));
    // Held, or Windows on Arm would add it in front of the entries.
    let arch = format!(
        "PROCESSOR_ARCHITECTURE={}",
        std::env::var("PROCESSOR_ARCHITECTURE").expect("PROCESSOR_ARCHITECTURE")
    );
    let (root, arch) = (system_root.as_str(), arch.as_str());
    let marker = "__COSCA_GROUP_ROOT=1";
    let entries = [root, arch, "Path=a", "zz=1", "PATH=b", marker, "ß=1"];
    for (ops, want) in [
        ("contain", vec![root, arch, "Path=a", "zz=1", "PATH=b", marker, "ß=1"]),
        ("set:ZZ=2", vec![root, arch, "Path=a", "zz=2", "PATH=b", marker, "ß=1"]),
        ("set:PATH=c", vec![root, arch, "Path=c", "zz=1", marker, "ß=1"]),
        ("remove:pATH", vec![root, arch, "zz=1", marker, "ß=1"]),
        (
            "remove:PATH set:pAth=x",
            vec!["pAth=x", root, arch, "zz=1", marker, "ß=1"],
        ),
        ("contain remove:zz", vec![root, arch, "Path=a", "PATH=b", marker, "ß=1"]),
        (
            "set:New=1",
            vec!["New=1", root, arch, "Path=a", "zz=1", "PATH=b", marker, "ß=1"],
        ),
    ] {
        assert_eq!(
            block_of_a_child_of(&entries, &format!("raw {ops}")),
            want.iter().map(OsString::from).collect::<Vec<_>>(),
            "{ops}"
        );
    }
}

#[cfg(windows)]
/// std's `Command` holds one entry of a name. A contained child gets the first, which a raw one reads; an
/// uncontained one gets the last, as std reads its own environment. A name the command sets has that value.
/// The inherited marker makes the contained spawn nested.
///
/// Mutants: an uncontained child is handed the reading's variables; a contained one is handed the calls
/// alone.
#[skuld::test]
fn a_changed_std_child_gets_one_entry_of_a_name_held_twice() {
    let system_root = format!("SystemRoot={}", std::env::var("SystemRoot").expect("SystemRoot"));
    let entries = [
        system_root.as_str(),
        "Path=a",
        "Twice=a",
        "zz=1",
        "PATH=b",
        "TWICE=b",
        "__COSCA_GROUP_ROOT=1",
    ];
    for (ops, path, twice) in [
        ("contain", "a", "a"),
        ("contain set:New=1", "a", "a"),
        ("set:New=1", "b", "b"),
        ("set:PATH=c", "c", "b"),
        ("set:TWICE=c", "b", "c"),
    ] {
        let block = block_of_a_child_of(&entries, &format!("std {ops}"));
        let of = |name: &str| -> Vec<OsString> {
            let prefix = format!("{name}=");
            block
                .iter()
                .filter(|e| e.to_string_lossy().to_ascii_uppercase().starts_with(&prefix))
                .cloned()
                .collect()
        };
        assert_eq!(of("PATH"), [OsString::from(format!("Path={path}"))], "{ops}: {block:?}");
        assert_eq!(
            of("TWICE"),
            [OsString::from(format!("Twice={twice}"))],
            "{ops}: {block:?}"
        );
    }
}

#[cfg(windows)]
/// A name removed and set again keeps its inherited spelling in an uncontained child std starts, else
/// that of the first call that named it: std merges the calls into its own reading. Every other child gets
/// the later spelling.
///
/// Mutants: an uncontained std child is handed the reading with the calls applied; a contained one is handed
/// the calls alone.
#[skuld::test]
fn a_name_removed_and_set_again_is_spelled_as_the_route_merges_it() {
    for (backend, ops, want) in [
        ("std", "remove:PATH set:pAth=x", "Path=x"),
        ("raw", "remove:PATH set:pAth=x", "pAth=x"),
        ("std", "contain remove:PATH set:pAth=x", "pAth=x"),
        ("raw", "contain remove:PATH set:pAth=x", "pAth=x"),
        // Not inherited.
        ("std", "remove:New set:nEw=x", "New=x"),
        ("raw", "remove:New set:nEw=x", "nEw=x"),
        ("std", "contain remove:New set:nEw=x", "nEw=x"),
        ("raw", "contain remove:New set:nEw=x", "nEw=x"),
    ] {
        let args: Vec<String> = ops.split(' ').map(String::from).collect();
        let block = child_block(backend, &args);
        let prefix = format!("{}=", want.split_once('=').unwrap().0).to_ascii_uppercase();
        let got: Vec<_> = block
            .iter()
            .filter(|e| e.to_string_lossy().to_ascii_uppercase().starts_with(&prefix))
            .collect();
        assert_eq!(got, [want], "{backend} {ops}: {block:?}");
    }
}

#[cfg(windows)]
/// What `CreateProcessW` accepts as a child's block, measured: which parent blocks can exist.
#[skuld::test]
fn create_process_block_acceptance() {
    let system_root = format!("SystemRoot={}", std::env::var("SystemRoot").expect("SystemRoot"));
    let probe = |extra: &[&str]| {
        let mut cmd = std::process::Command::new(common::testbin());
        cmd.arg("try-env-block").arg(&system_root).args(extra);
        let out = common::output_locked(&mut cmd).expect("spawn");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    assert_eq!(probe(&[]), "ok", "control");
    assert_eq!(probe(&["Path=a", "zz=1", "PATH=b"]), "ok", "duplicates, unsorted");
    assert_eq!(probe(&["=C:=C:\\x"]), "ok", "a drive-cwd entry");
    assert_eq!(probe(&["JUNK"]), "err=87", "an entry with no `=`");
}

#[path = "../src/test_harness.rs"]
mod test_harness;

fn main() {
    test_harness::run_suite()
}
