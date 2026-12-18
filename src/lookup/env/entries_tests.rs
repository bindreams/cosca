use super::*;

/// An environment holding `pairs` as they are, in order, duplicates kept.
pub(crate) fn env_of<K: AsRef<OsStr>, V: AsRef<OsStr>>(pairs: impl IntoIterator<Item = (K, V)>) -> Env {
    let mut env = Env::new();
    env.raw_mut()
        .extend(pairs.into_iter().map(|(k, v)| (k.as_ref().into(), v.as_ref().into())));
    env
}

/// Every entry of `env`, as `NAME=value`.
fn entries(env: &Env) -> Vec<String> {
    env.raw()
        .iter()
        .map(|(k, v)| format!("{}={}", k.to_str().unwrap(), v.to_str().unwrap()))
        .collect()
}

const TWICE: [(&str, &str); 5] = [("Z", "1"), ("K", "a"), ("M", "2"), ("K", "b"), ("K", "c")];

/// Mutant: the last entry is read.
#[skuld::test]
fn get_reads_the_first_entry_of_a_name() {
    let env = env_of(TWICE);
    assert_eq!(env.get("K"), Some(OsStr::new("a")));
    assert_eq!(env.get("absent"), None);
}

/// Mutants: the later entries stay; the entry moves to its sorted place.
#[skuld::test]
fn setting_a_present_name_changes_its_first_entry_and_drops_the_later_ones() {
    let mut env = env_of(TWICE);
    env.set("K", "new");
    assert_eq!(entries(&env), ["Z=1", "K=new", "M=2"]);
    env.set("K", "again");
    assert_eq!(entries(&env), ["Z=1", "K=again", "M=2"]);
}

/// In a list that is not sorted too, as Windows was measured to place a name.
///
/// Mutants: a new name goes last; it goes after the last lesser name.
#[skuld::test]
fn a_new_name_goes_before_the_first_that_sorts_after_it() {
    let mut env = env_of([("Z", "1"), ("A", "1"), ("M", "1")]);
    for name in ["B", "N", "ZZ"] {
        env.set(name, "1");
    }
    assert_eq!(entries(&env), ["B=1", "N=1", "Z=1", "A=1", "M=1", "ZZ=1"]);
}

/// Mutant: only the first entry goes, so the name reads as its next one.
#[skuld::test]
fn removing_a_name_leaves_no_entry_of_it() {
    let mut env = env_of(TWICE);
    env.remove("K");
    assert_eq!(entries(&env), ["Z=1", "M=2"]);
    assert_eq!(env.get("K"), None);
    env.set("K", "back");
    assert_eq!(entries(&env), ["K=back", "Z=1", "M=2"]);
}

/// Mutant: every entry is given.
#[skuld::test]
fn iter_gives_each_name_once_with_the_value_get_reads() {
    let env = env_of(TWICE);
    let got: Vec<_> = env.iter().collect();
    let want = [("Z", "1"), ("K", "a"), ("M", "2")].map(|(k, v)| (OsStr::new(k), OsStr::new(v)));
    assert_eq!(got, want);
}

/// Mutant: the reading is empty.
#[skuld::test]
fn from_process_is_the_environment_of_this_process() {
    let std: Vec<_> = std::env::vars_os().collect();
    assert!(!std.is_empty(), "a test run has variables");
    assert_eq!(Env::from_process().unwrap().raw(), std);
}

/// Mutant: names are compared without regard to case.
#[cfg(unix)]
#[skuld::test]
fn posix_names_that_differ_in_case_are_two_variables() {
    let mut env = env_of([("Path", "a"), ("PATH", "b")]);
    assert_eq!(env.get("PATH"), Some(OsStr::new("b")));
    env.set("PATH", "c");
    assert_eq!(entries(&env), ["Path=a", "PATH=c"]);
    env.remove("Path");
    assert_eq!(entries(&env), ["PATH=c"]);
}

/// Mutants: names are compared exactly; a set name takes the caller's spelling.
#[cfg(windows)]
#[skuld::test]
fn windows_names_that_differ_in_case_are_one_variable_spelled_as_its_first_entry() {
    let both = [("ß", "1"), ("Path", "a"), ("PATH", "b"), ("SS", "2")];
    let mut env = env_of(both);
    assert_eq!(env.get("PATH"), Some(OsStr::new("a")));
    assert_eq!(env.get("ss"), Some(OsStr::new("2")));
    assert_eq!(env.iter().count(), 3);
    env.set("PATH", "c");
    assert_eq!(entries(&env), ["ß=1", "Path=c", "SS=2"]);
    let mut env = env_of(both);
    env.remove("pATH");
    assert_eq!(entries(&env), ["ß=1", "SS=2"]);
}

/// The places `SetEnvironmentVariableW` was measured to put these names in.
///
/// Mutant: a new name is placed by its own units, which puts `a0` after `Z`.
#[cfg(windows)]
#[skuld::test]
fn a_new_windows_name_is_placed_where_windows_places_it() {
    let mut env = env_of([("A", "1"), ("B", "1"), ("SystemRoot", "1"), ("Z", "1")]);
    for name in ["M", "ß", "µ", "𝔸", "a0"] {
        env.set(name, "1");
    }
    let names: Vec<_> = env.iter().map(|(name, _)| name.to_str().unwrap()).collect();
    assert_eq!(names, ["A", "a0", "B", "M", "SystemRoot", "Z", "µ", "ß", "𝔸"]);
}
