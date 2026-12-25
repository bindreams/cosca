//! The environment block a Windows child gets: names, values and order, for a stated inherited
//! environment and env calls.

#[cfg(windows)]
use std::ffi::OsString;
#[cfg(windows)]
use std::os::windows::ffi::OsStringExt;

#[cfg(windows)]
#[path = "common/mod.rs"]
mod common;

#[cfg(windows)]
/// The environment every intermediate process starts with, and so the one its child inherits, beside
/// `SystemRoot` and `PROCESSOR_ARCHITECTURE`.
const INHERITED: [(&str, &str); 4] = [("Path", "inh"), ("SS", "inh"), ("Foo", "inh"), ("zz", "inh")];

#[cfg(windows)]
/// This process's `PROCESSOR_ARCHITECTURE` entry. A test that compares a block states it, since Windows on
/// Arm adds it to a block that lacks it.
fn processor_architecture() -> String {
    format!(
        "PROCESSOR_ARCHITECTURE={}",
        std::env::var("PROCESSOR_ARCHITECTURE").expect("PROCESSOR_ARCHITECTURE")
    )
}

#[cfg(windows)]
/// The block a cosca child receives after `ops`.
///
/// The inherited environment is controlled without touching this process's own: an intermediate
/// `cosca_testbin` is started with exactly [`INHERITED`] plus `SystemRoot` and
/// `PROCESSOR_ARCHITECTURE`, sorted by std (set on the intermediate's `Command`, so nothing here
/// mutates this process's environment and no test can race on it). The intermediate never changes its environment; it then spawns `dump-env-block` with
/// `ops`.
fn child_block(ops: &[String]) -> Vec<OsString> {
    let system_root = std::env::var_os("SystemRoot").expect("SystemRoot");
    let mut cmd = std::process::Command::new(common::testbin());
    cmd.env_clear()
        .envs(INHERITED)
        .env("SystemRoot", system_root)
        .env(
            "PROCESSOR_ARCHITECTURE",
            processor_architecture().split_once('=').unwrap().1,
        )
        .arg("spawn-dump-env-block")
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
/// inherited one, plus the root marker, so a removed or cleared variable stays out of it. The block is
/// compared whole.
///
/// Mutants: `env_clear` keeps an inherited variable; a new name goes last; an entry is given twice.
#[skuld::test]
fn a_child_gets_the_inherited_environment_with_the_calls_applied() {
    let root = format!("SystemRoot={}", std::env::var("SystemRoot").expect("SystemRoot"));
    let set_root = format!("set:{root}");
    let arch = processor_architecture();
    let set_arch = format!("set:{arch}");
    let (root, arch) = (root.as_str(), arch.as_str());
    // The intermediate's environment has no marker, so a contained child is a root and gets it.
    let marker = "__COSCA_GROUP_ROOT=1";
    let path_set = vec!["Foo=inh", "Path=x", arch, "SS=inh", root, "zz=inh", marker];
    // Each case: the ops, and the block of a contained child. An uncontained one's has no marker.
    let cases: [(Vec<&str>, Vec<&str>); 6] = [
        (vec!["set:PATH=x"], path_set.clone()),
        (vec!["remove:PATH", "set:Path=x"], path_set),
        (
            vec!["set:ß=x"],
            vec!["Foo=inh", "Path=inh", arch, "SS=inh", root, "zz=inh", marker, "ß=x"],
        ),
        (
            vec!["set:foo=1", "set:FOO=2", "set:New=1", "set:NEW=2"],
            vec!["Foo=2", "New=2", "Path=inh", arch, "SS=inh", root, "zz=inh", marker],
        ),
        (
            vec!["remove:ss", "set:ﬁ=1", "set:FI=2"],
            vec!["FI=2", "Foo=inh", "Path=inh", arch, root, "zz=inh", marker, "ﬁ=1"],
        ),
        (
            vec![
                "clear", &set_root, &set_arch, "set:a=1", "remove:A", "set:A=2", "set:ß=x", "set:SS=y",
            ],
            vec!["A=2", arch, "SS=y", root, marker, "ß=x"],
        ),
    ];
    for contain in [false, true] {
        for (ops, want) in &cases {
            let mut ops: Vec<String> = ops.iter().copied().map(String::from).collect();
            let mut want = want.clone();
            if contain {
                ops.push("contain".into());
            } else {
                want.retain(|entry| *entry != marker);
            }
            assert_eq!(child_block(&ops), as_the_os_delivers(&want), "{ops:?}");
        }
    }
}

#[cfg(windows)]
/// With no ops the child gets this process's block byte for byte: unsorted entries and an
/// `EnvKey`-equal duplicate reach it unchanged. The
/// intermediate's block is built by `spawn-with-env-block`, since std's `Command` would clean it.
/// No `=`-less entry: `CreateProcessW` refuses one (see `create_process_block_acceptance`), so no
/// parent can hand its child such a block.
#[skuld::test]
fn with_no_ops_a_child_gets_the_parent_block_verbatim() {
    let system_root = format!("SystemRoot={}", std::env::var("SystemRoot").expect("SystemRoot"));
    let entries = [system_root.as_str(), "Path=a", "zz=1", "PATH=b", "ß=1", "SS=2"];
    assert_eq!(block_of_a_child_of(&entries, ""), as_the_os_delivers(&entries));
}

#[cfg(windows)]
/// `entries` as a child receives them from the OS. On ARM64 Windows the OS adds
/// `PROCESSOR_ARCHITECTURE=ARM64` to a child's block that lacks it, before the first entry that sorts after
/// it: at the front of every block compared here without one. On x64 it adds nothing.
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
/// The block a child gets from a process whose own block is exactly `entries`. `ops` are
/// space-separated.
fn block_of_a_child_of(entries: &[&str], ops: &str) -> Vec<OsString> {
    let mut cmd = std::process::Command::new(common::testbin());
    cmd.arg("spawn-with-env-block").arg(ops).args(entries);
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
/// The inherited marker makes the contained spawn nested, so it sets the marker where it already is.
///
/// Mutants: a change merges every duplicated name; the block is sorted; a set keeps the later entries; a
/// removal takes the first entry only.
#[skuld::test]
fn a_change_touches_only_the_name_it_gives() {
    let system_root = format!("SystemRoot={}", std::env::var("SystemRoot").expect("SystemRoot"));
    let arch = processor_architecture();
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
            block_of_a_child_of(&entries, ops),
            want.iter().map(OsString::from).collect::<Vec<_>>(),
            "{ops}"
        );
    }
}

#[cfg(windows)]
/// A name removed and set again is spelled as the later call spells it, inherited or not.
///
/// Mutant: a removal leaves the entry in place, so the set keeps its spelling.
#[skuld::test]
fn a_name_removed_and_set_again_is_spelled_as_the_later_call_spells_it() {
    for (ops, want) in [
        ("remove:PATH set:pAth=x", "pAth=x"),
        ("contain remove:PATH set:pAth=x", "pAth=x"),
        // Not inherited.
        ("remove:New set:nEw=x", "nEw=x"),
        ("contain remove:New set:nEw=x", "nEw=x"),
    ] {
        let args: Vec<String> = ops.split(' ').map(String::from).collect();
        let block = child_block(&args);
        let prefix = format!("{}=", want.split_once('=').unwrap().0).to_ascii_uppercase();
        let got: Vec<_> = block
            .iter()
            .filter(|e| e.to_string_lossy().to_ascii_uppercase().starts_with(&prefix))
            .collect();
        assert_eq!(got, [want], "{ops}: {block:?}");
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
