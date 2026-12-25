use super::*;
use crate::lookup::env::env_of;
use crate::test_child::expect_io;
use std::ffi::OsString;
use std::path::Path;

/// A `PATH` value in the HOST's syntax, for filesystem tests.
fn path_var(dirs: &[&Path]) -> OsString {
    std::env::join_paths(dirs).unwrap()
}

fn touch(dir: &Path, name: &str) -> std::path::PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, b"x").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    p
}

/// The filename this host's search looks for when it is given the bare name `base`; a located name tries
/// it too.
fn exe_name(base: &str) -> String {
    if cfg!(windows) {
        format!("{base}.exe")
    } else {
        base.to_string()
    }
}

/// `program` looked up by this host's rules, for a child in `cwd` whose `PATH` is `path`.
fn go(program: &str, cwd: &Path, path: Option<&OsStr>) -> Result<Option<PathBuf>, Error> {
    let env = env_of(path.map(|path| ("PATH", path)));
    Ok(find(OsStr::new(program), Some(cwd), &env, &ErrorPolicy::STOP)?.map(|target| target.file))
}

// The current directory is not searched =====

#[skuld::test]
fn bare_name_is_not_resolved_from_the_current_directory() {
    let cwd = tempfile::tempdir().unwrap();
    // `&exe_name("tool")`, not literal `"tool"`: on a Windows host the candidate this resolution
    // actually looks for is `tool.exe`.
    // Planting extensionless `tool` here made this vacuous on the one platform this test exists
    // for — adding `cwd` to the searched directories would still find nothing named
    // `tool.exe` and this would keep passing for the wrong reason.
    touch(cwd.path(), &exe_name("tool"));
    // A miss, not a refusal: the name is fine, the cwd is simply not a place this searches.
    assert_missed("tool", go("tool", cwd.path(), None));
}

#[skuld::test]
fn bare_name_resolves_from_path() {
    let cwd = tempfile::tempdir().unwrap();
    let bin = tempfile::tempdir().unwrap();
    let want = touch(bin.path(), &exe_name("tool"));
    let p = path_var(&[bin.path()]);
    assert_eq!(go("tool", cwd.path(), Some(&p)).unwrap(), Some(want));
}

#[skuld::test]
fn path_wins_over_an_identically_named_file_in_cwd() {
    let cwd = tempfile::tempdir().unwrap();
    let bin = tempfile::tempdir().unwrap();
    touch(cwd.path(), &exe_name("tool"));
    let want = touch(bin.path(), &exe_name("tool"));
    let p = path_var(&[bin.path()]);
    assert_eq!(go("tool", cwd.path(), Some(&p)).unwrap(), Some(want));
}

#[skuld::test]
fn a_name_with_a_separator_resolves_against_cwd() {
    let cwd = tempfile::tempdir().unwrap();
    let want = touch(cwd.path(), &exe_name("tool"));
    let got = go("./tool", cwd.path(), None).unwrap().unwrap();
    assert_eq!(got.canonicalize().unwrap(), want.canonicalize().unwrap());
}

#[skuld::test]
fn empty_path_elements_are_skipped() {
    let cwd = tempfile::tempdir().unwrap();
    touch(cwd.path(), &exe_name("tool"));
    let bin = tempfile::tempdir().unwrap();
    touch(bin.path(), &exe_name("tool"));
    // Positive control: the same lookup DOES succeed with a real element, so the assertion below
    // cannot pass merely because the PATH string was malformed for this host.
    assert!(matches!(
        go("tool", cwd.path(), Some(&path_var(&[bin.path()]))),
        Ok(Some(_))
    ));
    // An empty element means "the current directory" — resolving through it would reopen the
    // binary-planting hole the module doc on the current directory exists to close. This is
    // guarded by the one check that an entry's candidate is absolute: an empty `PATH` element joins
    // to a RELATIVE path, which `is_file` would then stat against the PROCESS's real OS cwd, not the
    // `cwd` parameter `go()` was handed.
    // For that hazard to be live, the process's real cwd must actually BE `cwd.path()` (holding the
    // planted file) for the duration — otherwise deleting that check still finds
    // nothing there and this passes for the wrong reason, on any host. That process must not be
    // THIS one (every other test in this binary shares its cwd), so the check runs in a re-exec'd
    // child spawned with `cwd.path()` as its OS-level cwd instead — see
    // `crate::test_child::run_fixture_with_cwd`.
    crate::test_child::run_fixture_with_cwd(
        crate::test_child::fixture_path!(fixture_empty_path_elements_are_skipped),
        cwd.path(),
        FIXTURE_EMPTY_PATH_ELEMENTS_MARKER,
    );
}

const FIXTURE_EMPTY_PATH_ELEMENTS_MARKER: &str = "COSCA_FIXTURE_EMPTY_PATH_ELEMENTS";

/// The child half of [`empty_path_elements_are_skipped`]: a no-op when picked up by an ordinary,
/// unfiltered suite run ([`FIXTURE_EMPTY_PATH_ELEMENTS_MARKER`] is unset there). Re-executed via
/// `run_fixture_with_cwd`, [`crate::test_child::expected_cwd`] both fetches the directory the
/// parent prepared AND asserts `std::env::current_dir()` here actually IS it.
#[skuld::test]
fn fixture_empty_path_elements_are_skipped() {
    let Some(cwd) = crate::test_child::expected_cwd(FIXTURE_EMPTY_PATH_ELEMENTS_MARKER) else {
        return; // picked up by an ordinary suite run — deliberately inert
    };
    assert!(
        cwd.join(exe_name("tool")).is_file(),
        "the parent must have planted `tool` in this directory: {cwd:?}"
    );
    let empty = if cfg!(windows) { ";;" } else { "::" };
    assert_missed("tool", go("tool", &cwd, Some(OsStr::new(empty))));
}

#[skuld::test]
fn relative_path_elements_are_skipped() {
    let cwd = tempfile::tempdir().unwrap();
    touch(cwd.path(), &exe_name("tool"));
    let bin = tempfile::tempdir().unwrap();
    touch(bin.path(), &exe_name("tool"));
    assert!(
        matches!(go("tool", cwd.path(), Some(&path_var(&[bin.path()]))), Ok(Some(_))),
        "positive control"
    );
    // `.` resolves against the process cwd just as surely as an empty element does — and is
    // rejected by the same check `empty_path_elements_are_skipped` exercises above, not a distinct code
    // path. Same reasoning as there: the process's real OS cwd
    // must actually be `cwd.path()` for this to be a live check, and that process must not be THIS
    // one — see `fixture_empty_path_elements_are_skipped`'s doc.
    crate::test_child::run_fixture_with_cwd(
        crate::test_child::fixture_path!(fixture_relative_path_elements_are_skipped),
        cwd.path(),
        FIXTURE_RELATIVE_PATH_ELEMENTS_MARKER,
    );
}

const FIXTURE_RELATIVE_PATH_ELEMENTS_MARKER: &str = "COSCA_FIXTURE_RELATIVE_PATH_ELEMENTS";

/// The child half of [`relative_path_elements_are_skipped`]; see
/// [`fixture_empty_path_elements_are_skipped`]'s doc for the shared shape.
#[skuld::test]
fn fixture_relative_path_elements_are_skipped() {
    let Some(cwd) = crate::test_child::expected_cwd(FIXTURE_RELATIVE_PATH_ELEMENTS_MARKER) else {
        return; // picked up by an ordinary suite run — deliberately inert
    };
    assert!(
        cwd.join(exe_name("tool")).is_file(),
        "the parent must have planted `tool` in this directory: {cwd:?}"
    );
    assert_missed("tool", go("tool", &cwd, Some(OsStr::new("."))));
}

// The contract every backend depends on =====

#[skuld::test]
fn result_is_always_absolute() {
    let cwd = tempfile::tempdir().unwrap();
    touch(cwd.path(), &exe_name("tool"));
    let got = go("./tool", cwd.path(), None).unwrap().unwrap();
    assert!(
        got.is_absolute(),
        "backends skip their own search only if this is absolute: {got:?}"
    );
}

#[skuld::test]
fn a_relative_cwd_is_applied_to_the_name_once() {
    let tmp = tempfile::tempdir().unwrap();
    let sub = tmp.path().join("sub");
    std::fs::create_dir(&sub).unwrap();
    // Only `cfg(unix)` reads `want` (to set the execute bit) — the fixture below reconstructs the
    // same path independently, so a non-unix build never uses this binding at all.
    #[cfg_attr(
        not(unix),
        allow(unused_variables, reason = "only cfg(unix) reads `want` (to set the execute bit)")
    )]
    let want = touch(&sub, &exe_name("tool"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&want, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    // The relative `cwd` must reach the name once: a caller that completes it (Windows) absolutises it
    // against this process's cwd, and POSIX keeps it relative — see `empty_path_elements_are_skipped`'s
    // doc for why this runs in a re-exec'd child.
    crate::test_child::run_fixture_with_cwd(
        crate::test_child::fixture_path!(fixture_relative_cwd_is_applied_once),
        tmp.path(),
        FIXTURE_RELATIVE_CWD_MARKER,
    );
}

const FIXTURE_RELATIVE_CWD_MARKER: &str = "COSCA_FIXTURE_RELATIVE_CWD";

/// The child half of [`a_relative_cwd_is_applied_to_the_name_once`]; see
/// [`fixture_empty_path_elements_are_skipped`]'s doc for the shared shape. Reconstructs `want`
/// from its own (already-`tmp.path()`) cwd rather than receiving it from the parent, since the two
/// are guaranteed equal by construction.
#[skuld::test]
fn fixture_relative_cwd_is_applied_once() {
    let Some(cwd) = crate::test_child::expected_cwd(FIXTURE_RELATIVE_CWD_MARKER) else {
        return; // picked up by an ordinary suite run — deliberately inert
    };
    let want = cwd.join("sub").join(exe_name("tool"));
    assert!(want.is_file(), "the parent must have planted `tool` here: {want:?}");
    // On Windows `find` completes the relative base against this process's cwd, before the search.
    #[cfg(windows)]
    let got = windows::find(
        OsStr::new("./tool"),
        Some(Path::new("sub")),
        &Env::new(),
        &ErrorPolicy::STOP,
    )
    .unwrap()
    .expect("found")
    .file;
    // POSIX reads the relative base against the directory this process inherited and keeps it
    // relative: it is the child that enters `sub`, so no path of this process's directory is read.
    #[cfg(not(windows))]
    {
        let got = go("./tool", Path::new("sub"), None).unwrap().unwrap();
        assert!(!got.is_absolute(), "{got:?}");
        assert_eq!(got.canonicalize().unwrap(), want.canonicalize().unwrap());
    }
    #[cfg(windows)]
    {
        assert!(got.is_absolute(), "{got:?}");
        assert_eq!(got.canonicalize().unwrap(), want.canonicalize().unwrap());
    }
}

// A miss, a refusal and a stop =====

#[skuld::test]
fn a_directory_named_like_the_program_is_not_returned() {
    // The existence test keys on `is_file()`, not `exists()`: an `exists()`-based check would hand a
    // directory to exec (which answers `EACCES` for one). Both existing gates for this live in the
    // `#[cfg(windows)]` module, which is the wrong platform for the hazard.
    let cwd = tempfile::tempdir().unwrap();
    let bin = tempfile::tempdir().unwrap();
    std::fs::create_dir(bin.path().join(exe_name("tool"))).unwrap();
    let p = path_var(&[bin.path()]);
    // A directory is not a match, so this is an ordinary miss.
    assert_missed("tool", go("tool", cwd.path(), Some(&p)));

    // Positive control: a real file in the same slot DOES resolve, so the assertion above is
    // gating `is_file()` rather than an unrelated lookup failure.
    let bin2 = tempfile::tempdir().unwrap();
    let want = touch(bin2.path(), &exe_name("tool"));
    let p2 = path_var(&[bin2.path()]);
    assert_eq!(go("tool", cwd.path(), Some(&p2)).unwrap(), Some(want));
}

/// A refused name must be refused for its SHAPE, not merely missed by the search. Asserting
/// `is_err()` alone passes vacuously — the file does not exist either — so it would not have
/// caught the planted-sibling case at all. See `lookup`'s module doc for the kind rule.
pub(crate) fn assert_refused_on_shape<T: std::fmt::Debug>(name: &str, got: Result<T, Error>) {
    let what = format!("{name:?} names no file and must be refused on shape");
    let refused = got.expect_err(&what);
    expect_io(&refused, std::io::ErrorKind::InvalidInput, &what);
}

/// `got` is the error of an entry the search could not examine: of the cause's kind, with `code` down
/// its `source()` chain, naming each of `named` (the entry and the candidate). Returns its report.
pub(crate) fn assert_unexamined<T: std::fmt::Debug>(got: Result<T, Error>, code: i32, named: &[&Path]) -> String {
    let io = match got {
        Err(Error::Io(io)) => io,
        other => panic!("the search must end with the entry's error: {other:?}"),
    };
    assert_eq!(io.kind(), std::io::Error::from_raw_os_error(code).kind(), "{io:?}");
    let e = Error::Io(io);
    assert_eq!(crate::error::first_os_code(&e), Some(code), "{e:?}");
    let report = crate::error::Report(&e).to_string();
    for named in named {
        assert!(
            report.contains(&format!("{named:?}")),
            "{named:?} is not named: {report}"
        );
    }
    report
}

/// The other half of the kind rule: the name was ACCEPTED and searched, and nothing matched.
pub(crate) fn assert_missed<T: std::fmt::Debug>(name: &str, got: Result<Option<T>, Error>) {
    match got {
        Ok(None) => {}
        other => panic!("{name:?} was searched and missed, so it must be Ok(None), got {other:?}"),
    }
}

#[skuld::test]
fn a_stemless_program_is_refused() {
    for n in ["", "bin/", ".", "..", "/"] {
        assert_refused_on_shape(n, classify(OsStr::new(n)));
    }
}

/// The lookup words this refusal so that a caller reads it as "my program", not as a generic complaint
/// about some byte string.
#[skuld::test]
fn a_program_with_a_nul_is_refused_as_the_program_path() {
    match classify(OsStr::new("to\0ol")) {
        Err(Error::Io(e)) => {
            assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput);
            assert_eq!(
                e.to_string(),
                "the program path contains an embedded NUL, so it names no file"
            );
        }
        other => panic!("a NUL must be refused as InvalidInput, got {other:?}"),
    }
}

/// The words of the stop are pinned literally, so that swapping the candidate and the entry fails.
///
/// Mutants: the candidate and the entry are swapped; the wording changes.
#[skuld::test]
fn the_stop_names_the_candidate_then_the_entry() {
    assert_eq!(
        unexamined_context(Path::new("/bin/d/tool"), Some(Path::new("/bin/d"))),
        r#"could not tell whether "/bin/d/tool" exists in "/bin/d", so the search stops"#
    );
}

/// Which metadata errors are a definite "not here": absence, a non-directory in the path, or no
/// such drive. A denied or failed check is not.
#[skuld::test]
fn only_definite_misses_count_as_absent() {
    #[cfg(windows)]
    let cases = [
        (2, true),
        (3, true),
        (15, true),
        (123, true),
        (161, true),
        (267, true),
        (5, false),
        (21, false),
        // Unreachable share: std calls it `NotFound`, but it may only be unreachable for now.
        (53, false),
        (67, false),
    ];
    #[cfg(unix)]
    let cases = [
        (libc::ENOENT, true),
        (libc::ENOTDIR, true),
        (libc::EACCES, false),
        (libc::EIO, false),
    ];
    for (code, want) in cases {
        let e = std::io::Error::from_raw_os_error(code);
        assert_eq!(is_absence(&e), want, "{e}");
    }
}
