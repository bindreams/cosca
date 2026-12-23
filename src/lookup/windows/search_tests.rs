use super::*;
use crate::lookup::lookup_tests::{assert_missed, assert_refused_on_shape, assert_unexamined};
use crate::lookup::windows::name::name_tests::{held, TRAILING_DOT_OR_SPACE_NAMES};

/// [`ResolveInput::child_drive_dir`] for a child with no directory on any drive.
pub(crate) fn no_drive_dir(_: &OsStr) -> Option<OsString> {
    None
}

/// [`ResolveInput::normalise`] for a test that probes every candidate as joined.
pub(crate) fn as_written(path: &Path) -> std::io::Result<PathBuf> {
    Ok(path.to_path_buf())
}

/// [`ResolveInput::system_dirs`] for a test with no system directories to search: `PATH` only.
pub(crate) fn no_system_dirs() -> Result<Vec<PathBuf>, Error> {
    Ok(Vec::new())
}

/// `program` searched under the default policy, with no system directories and nothing normalised.
fn go(program: &str, cwd: &Path, path: Option<&OsStr>) -> Result<Option<PathBuf>, Error> {
    search(ResolveInput {
        program: &named(program),
        cwd,
        system_dirs: &no_system_dirs,
        path_var: path,
        policy: &ErrorPolicy::STOP,
        normalise: &as_written,
        child_drive_dir: &no_drive_dir,
    })
}

/// `program`, which a lookup accepts.
pub(crate) fn named(program: &str) -> Name {
    Name::new(OsStr::new(program)).unwrap()
}

fn touch(dir: &Path, name: &str) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, b"x").unwrap();
    p
}

// `PATH` =====

/// A `"` in `PATH` toggles quoting wherever it stands and is never part of a name: a `;` between two of them
/// does not end the element.
///
/// Mutants: `PATH` is split at every `;`; the quotes stay in the element, which is then not fully qualified.
#[skuld::test]
fn a_quoted_path_entry_is_searched_without_its_quotes() {
    let bin = tempfile::tempdir().unwrap();
    let dir = bin.path().join("sub;dir");
    std::fs::create_dir(&dir).unwrap();
    let want = touch(&dir, "tool.exe");
    let bin = bin.path().to_str().unwrap();
    for path in [
        format!(r#""{bin}\sub;dir""#),
        format!(r#"{bin}\sub";"dir"#),
        format!(r#"C:\143-absent;"{bin}\sub;dir";C:\143-absent"#),
    ] {
        let found = go("tool", Path::new(r"C:\"), Some(OsStr::new(&path))).unwrap();
        assert_eq!(found, Some(want.clone()), "{path:?}");
    }
}

/// `tool` searched in the directories `system`, then in `path`, each as spelled, with the level of every
/// record that names `entry`.
fn search_logged(system: &[&str], path: &[&str], entry: &str) -> (Option<PathBuf>, Vec<log::Level>) {
    crate::log_capture::install();
    let mark = crate::log_capture::mark();
    let found = search(ResolveInput {
        program: &named("tool"),
        cwd: Path::new(r"C:\"),
        system_dirs: &|| Ok(system.iter().map(PathBuf::from).collect()),
        path_var: Some(OsStr::new(&path.join(";"))),
        policy: &ErrorPolicy::STOP,
        normalise: &as_written,
        child_drive_dir: &no_drive_dir,
    });
    let records = crate::log_capture::records_since_on_current_thread(mark, &format!("{entry:?}"));
    (found.unwrap(), records.into_iter().map(|(level, _)| level).collect())
}

/// An entry in full form that no launch finds a program in is passed over with one `warn` that names it,
/// on `PATH` and as a system directory, though its normalised path holds the program.
///
/// Mutants: it is passed over in silence; only a verbatim one is logged; only a `PATH` one is.
#[skuld::test]
fn an_entry_no_launch_searches_is_passed_over_with_a_warning() {
    let bin = tempfile::tempdir().unwrap();
    std::fs::create_dir(bin.path().join("a")).unwrap();
    touch(bin.path(), "tool.exe");
    let later = tempfile::tempdir().unwrap();
    let want = touch(later.path(), "tool.exe");
    let (bin, later) = (bin.path().to_str().unwrap(), later.path().to_str().unwrap());
    for entry in [
        format!(r"\\?\{bin}\\"),
        format!(r"\\?\{}", bin.replace('\\', "/")),
        format!(r"\\?\{bin}/"),
        format!(r"\\?\{bin}\a\.."),
        format!(r"\\?\{bin}\."),
        // A device path that names no share.
        r"\\.\UNC".to_owned(),
        r"\\".to_owned(),
    ] {
        for (system, path) in [(&[][..], &[&*entry, later][..]), (&[&*entry][..], &[later][..])] {
            let (found, levels) = search_logged(system, path, &entry);
            assert_eq!(found.as_ref(), Some(&want), "{entry:?}, system {system:?}");
            assert_eq!(levels, [log::Level::Warn], "{entry:?}, system {system:?}");
        }
    }
}

/// A relative or empty element is passed over with no record: it is the ordinary way to name the current
/// directory, which the search never looks in. Nor is one logged that the search looks in.
///
/// Mutant: every entry that is not fully qualified is logged.
#[skuld::test]
fn a_relative_or_empty_entry_is_passed_over_in_silence() {
    let bin = tempfile::tempdir().unwrap();
    let bin = bin.path().to_str().unwrap();
    let verbatim = format!(r"\\?\{bin}\");
    crate::log_capture::install();
    let mark = crate::log_capture::mark();
    let (found, _) = search_logged(&[], &["", ".", r"a\b", "C:", "C:a", r"\a", bin, &verbatim], bin);
    assert_eq!(found, None);
    let records = crate::log_capture::records_since_on_current_thread(mark, "");
    assert!(records.is_empty(), "{records:?}");
}

/// The candidates `tool.exe` has in the directories `system`, then `path`, and the level of every record
/// that names `entry`. Reads no disk and no network.
fn candidates_logged(system: &[&str], path: &[&str], entry: &str) -> (Vec<PathBuf>, Vec<log::Level>) {
    crate::log_capture::install();
    let mark = crate::log_capture::mark();
    let dirs = |dirs: &[&str]| dirs.iter().map(PathBuf::from).collect::<Vec<_>>();
    let found = search_candidates(
        &dirs(system),
        &dirs(path),
        &windows::OsString::from(OsStr::new("tool.exe")),
    )
    .map(|(_, candidate)| candidate)
    .collect();
    let records = crate::log_capture::records_since_on_current_thread(mark, &format!("{entry:?}"));
    (found, records.into_iter().map(|(level, _)| level).collect())
}

/// A search directory in which a filename would be read as the share, or as the device, has no candidate,
/// on `PATH` and as a system directory. The next directory's candidate is the first asked of the disk.
///
/// Mutants: the joined candidate is judged; only a `PATH` entry is judged.
#[skuld::test]
fn a_directory_that_leaves_its_root_to_the_filename_has_no_candidate() {
    let next = r"C:\next";
    let want = [PathBuf::from(r"C:\next\tool.exe")];
    for entry in [
        r"\\server",
        r"\\server\",
        r"\\server\\share\..",
        r"\\?\UNC\srv",
        r"\\.\UNC",
        r"\\.\UNC\srv",
        r"\\.\UNC\srv\shr\..",
        r"\\.\UNC\?",
        r"\\.\UNC.",
        r"\\.\UNC.\srv",
        r"\\.",
        r"\\?",
        r"\\.\C:\..",
    ] {
        for (system, path) in [(&[][..], &[entry, next][..]), (&[entry][..], &[next][..])] {
            let (found, levels) = candidates_logged(system, path, entry);
            assert_eq!(found, want, "{entry:?}, system {system:?}");
            assert_eq!(levels, [log::Level::Warn], "{entry:?}, system {system:?}");
        }
    }
}

/// A directory that names its drive, share or device has its candidate, spelled as the directory is, and
/// is not logged.
///
/// Mutants: a directory with a `..` is skipped; one is judged without its closing separator (Win32 strips
/// the last name `...`, and not an inner one); a verbatim one is resolved (`\\?\UNC.\srv`, whose dot
/// stays); the candidate is spelled as resolved.
#[skuld::test]
fn a_directory_that_names_its_root_has_its_candidate() {
    for (entry, want) in [
        (r"C:\bin", r"C:\bin\tool.exe"),
        (r"C:\bin\", r"C:\bin\tool.exe"),
        (r"C:\bin\..\..", r"C:\bin\..\..\tool.exe"),
        (r"\\server\share", r"\\server\share\tool.exe"),
        (r"\\server\share\", r"\\server\share\tool.exe"),
        (r"\\server\share\..", r"\\server\share\..\tool.exe"),
        (r"\\server\...", r"\\server\...\tool.exe"),
        (r"\\server\\share\bin\..", r"\\server\\share\bin\..\tool.exe"),
        (r"\\?\UNC\srv\shr", r"\\?\UNC\srv\shr\tool.exe"),
        (r"\\.\UNC\srv\shr", r"\\.\UNC\srv\shr\tool.exe"),
        (r"\\?\C:", r"\\?\C:\tool.exe"),
        (r"\\?\UNC.\srv", r"\\?\UNC.\srv\tool.exe"),
        (r"\\.\C:\bin\..", r"\\.\C:\bin\..\tool.exe"),
    ] {
        let (found, levels) = candidates_logged(&[], &[entry], entry);
        assert_eq!(found, [PathBuf::from(want)], "{entry:?}");
        assert!(levels.is_empty(), "{entry:?}: {levels:?}");
    }
}

/// A directory that `GetFullPathNameW` fails on (here, one too long) is not judged: it has its candidate,
/// and no record.
///
/// Mutant: it is skipped.
#[skuld::test]
fn a_directory_that_win32_cannot_resolve_has_its_candidate() {
    for start in [r"C:\", r"\\.\UNC"] {
        let entry = format!("{start}{}", r"\".repeat(40_000));
        assert!(full_path_name(Path::new(&entry)).is_err(), "{start:?}");
        let (found, levels) = candidates_logged(&[], &[&entry], &entry);
        assert!(found == [PathBuf::from(format!("{entry}tool.exe"))], "{start:?}");
        assert!(levels.is_empty(), "{start:?}: {levels:?}");
    }
}

/// The root of `candidate`, read off the text `GetFullPathNameW` gives for it, or off a verbatim one as
/// written: its drive, its server and share, or its device. `None` for one that names none, and for a
/// verbatim one that no launch loads.
fn resolved_root(candidate: &Path) -> Option<String> {
    let full = if candidate.as_os_str().to_str().unwrap().starts_with(r"\\?\") {
        windows::PathBuf::from_std_path(candidate).ok()?;
        candidate.to_owned()
    } else {
        full_path_name(candidate).unwrap()
    };
    let full = full.to_str().unwrap();
    let share = |text: &str| match text.split('\\').collect::<Vec<_>>()[..] {
        [server, share, ..] if !server.is_empty() && !share.is_empty() => Some(format!(r"\\{server}\{share}")),
        _ => None,
    };
    if let Some(device) = full.strip_prefix(r"\\.\").or(full.strip_prefix(r"\\?\")) {
        // One empty name after `\\?\` names nothing.
        match device.strip_prefix('\\').unwrap_or(device).split_once('\\') {
            Some(("UNC", unc)) => share(unc),
            Some((name, _)) => Some(name.to_owned()),
            None => None,
        }
    } else if let Some(unc) = full.strip_prefix(r"\\") {
        share(unc)
    } else {
        Some(full[..3].to_owned())
    }
}

/// Each start of a path in full form, alone and with up to four names after it, separated by `\` and by
/// `/`.
fn directory_spellings() -> Vec<PathBuf> {
    let names = ["", ".", "..", "?", "C:", "UNC", "UNC.", "a"];
    let starts = [r"C:\", r"\\", r"\\?\", r"\\.\", "C:/", "//", "//?/", "//./"];
    let mut dirs = std::collections::BTreeSet::new();
    for separator in ["\\", "/"] {
        let mut tails = vec![String::new()];
        for depth in 0..=4 {
            for tail in &tails {
                dirs.extend(starts.iter().map(|start| format!("{start}{tail}")));
            }
            let separator = if depth == 0 { "" } else { separator };
            tails = tails
                .iter()
                .flat_map(|tail| names.iter().map(move |name| format!("{tail}{separator}{name}")))
                .collect();
        }
    }
    dirs.into_iter().map(PathBuf::from).collect()
}

/// A directory is searched exactly when the root Win32 gives a candidate in it is the directory's own: two
/// filenames give one root. The one exception is skipped though its root is its own: the server `?`
/// (`\\.\UNC\?\a`), a name no server has.
///
/// Mutants: the directory is judged as `cosca_path` resolves it (`\\.\UNC.`); the joined candidate is
/// judged; a verbatim directory is resolved.
#[skuld::test]
fn a_directory_is_searched_exactly_when_no_filename_changes_the_root() {
    let dirs = directory_spellings();
    let filename = |name: &str| windows::OsString::from(OsStr::new(name));
    let (tool, other) = (filename("tool.exe"), filename("other.com"));
    let root_of = |dir: &Path, name: &windows::OsStr| {
        let candidate = append(&windows::OsString::from(dir.as_os_str()), name);
        resolved_root(Path::new(&candidate.to_os_string()))
    };
    // By spelling: `Path` compares `C:/a` and `C:\a` as equal.
    let searched: std::collections::HashSet<&OsStr> = search_candidates(&[], &dirs, &tool)
        .map(|(dir, _)| dir.as_os_str())
        .collect();
    let (mut stray, mut lost) = (Vec::new(), Vec::new());
    for dir in &dirs {
        let own_root = root_of(dir, &tool).filter(|root| root_of(dir, &other).as_ref() == Some(root));
        match (searched.contains(dir.as_os_str()), own_root) {
            (true, None) => stray.push(dir),
            (false, Some(root)) if !root.starts_with(r"\\?\") => lost.push(dir),
            _ => {}
        }
    }
    let some = |dirs: &[&PathBuf]| format!("{}, such as {:?}", dirs.len(), &dirs[..dirs.len().min(10)]);
    assert!(stray.is_empty(), "searched, the root the filename's: {}", some(&stray));
    assert!(lost.is_empty(), "skipped, the root its own: {}", some(&lost));
}

#[skuld::test]
fn the_exe_file_wins_over_an_extensionless_namesake_beside_it() {
    // Named for what it can actually observe. Re-adding an extensionless SECOND candidate for a
    // bare name would NOT fail this test — `tool.exe` is tried first and wins either way — so it
    // cannot gate the one-candidate property despite the directory being set up for it. That
    // property is gated by `bare_extensionless_name_gets_only_the_exe_candidate`, which compares
    // the candidate list directly; this one pins the end-to-end outcome on a real filesystem.
    let cwd = tempfile::tempdir().unwrap();
    let bin = tempfile::tempdir().unwrap();
    touch(bin.path(), "tool"); // must be ignored entirely, not merely lose a preference
    let want = touch(bin.path(), "tool.exe");
    let p = std::env::join_paths([bin.path()]).unwrap();
    assert_eq!(go("tool", cwd.path(), Some(&p)).unwrap(), Some(want));
}

#[skuld::test]
fn an_extensionless_file_no_longer_resolves_even_with_no_exe_on_path() {
    // There is no extensionless fallback candidate, so a bare `tool` with only an extensionless
    // `tool` file on PATH — no `tool.exe` anywhere — must fail to resolve, matching
    // `CreateProcessW`/`cmd.exe`/`pwsh`/`powershell.exe`, all of which refuse to run it (measured
    // on real Windows CI). Catches a two-candidate rule being reintroduced.
    let cwd = tempfile::tempdir().unwrap();
    let bin = tempfile::tempdir().unwrap();
    touch(bin.path(), "tool");
    let p = std::env::join_paths([bin.path()]).unwrap();
    assert_missed("tool", go("tool", cwd.path(), Some(&p)));

    // Positive control: the SAME directory and PATH resolve once `tool.exe` is present, so the
    // miss above is the candidate rule and not a broken `PATH` silently dropping the
    // entry — which would leave this test green for the wrong reason.
    let want = touch(bin.path(), "tool.exe");
    assert_eq!(go("tool", cwd.path(), Some(&p)).unwrap(), Some(want));
}

#[skuld::test]
fn a_dot_run_name_is_searched_for_like_any_other_bare_name() {
    // `...` is a NAME, so the bare rule appends `.exe` to it and
    // the search finds `....exe` exactly as it finds `tool.exe` for `tool`. Not a plantable
    // invention — the candidate is the caller's own bytes plus the documented suffix, and a writer
    // who can drop `....exe` into a searched directory can drop `tool.exe` there just as easily.
    let cwd = tempfile::tempdir().unwrap();
    let bin = tempfile::tempdir().unwrap();
    let planted = touch(bin.path(), "....exe");
    let pv = std::env::join_paths([bin.path()]).unwrap();
    let got = go("...", cwd.path(), Some(&pv))
        .unwrap()
        .expect("`...` names a file and must resolve");
    assert_eq!(got, planted, "{got:?}");
}

#[skuld::test]
fn a_miss_is_none() {
    // A miss is no error: the name was accepted and searched, and nothing matched. (A name that
    // names no file is a REFUSAL, not a miss — see the module doc's kind rule.)
    let cwd = tempfile::tempdir().unwrap();
    let name = "no-such-program-41d9";
    assert_missed(name, go(name, cwd.path(), None));
}

// A located name =====

#[skuld::test]
fn a_located_extensionless_image_resolves_on_windows() {
    // A located name needs no extension. Neither `CreateProcessW` mode requires one: the
    // command-line mode documents "if the file name contains a path, .exe is not appended", and
    // `lpApplicationName` (what this resolver feeds) documents "no default extension is assumed".
    let cwd = tempfile::tempdir().unwrap();
    let want = touch(cwd.path(), "myapp");
    let got = go("./myapp", cwd.path(), None)
        .unwrap()
        .expect("an extensionless pathed image must resolve");
    assert_eq!(got.canonicalize().unwrap(), want.canonicalize().unwrap());
}

#[skuld::test]
fn a_located_image_with_an_unrelated_extension_resolves_on_windows() {
    // Same gate, for the `.bin`/`.dat`/staged-payload shape: the PE/COFF format makes no
    // extension normative, so cosca must not invent one for a file the caller named by path.
    let cwd = tempfile::tempdir().unwrap();
    let want = touch(cwd.path(), "thing.bin");
    let got = go("./thing.bin", cwd.path(), None)
        .unwrap()
        .expect("a .bin image must resolve");
    assert_eq!(got.canonicalize().unwrap(), want.canonicalize().unwrap());
}

#[skuld::test]
fn a_located_name_prefers_the_exact_file_over_the_exe_one() {
    // Candidate ORDER, pinned: with both `myapp` and `myapp.exe` present, the exact name the
    // caller wrote wins, deliberately — "you named this file"
    // is the whole point of the located axis. Flipping the two candidates fails here.
    let cwd = tempfile::tempdir().unwrap();
    let want = touch(cwd.path(), "myapp");
    touch(cwd.path(), "myapp.exe");
    let got = go("./myapp", cwd.path(), None).unwrap().unwrap();
    assert_eq!(got.canonicalize().unwrap(), want.canonicalize().unwrap());
}

#[skuld::test]
fn a_located_name_still_falls_back_to_exe_when_only_that_exists() {
    // The cross-platform ergonomic the `.exe` rule exists for: `executable("bin/my-program")`
    // written once must find `my-program.exe` on Windows without the caller appending it. Losing
    // the second candidate fails here, so neither candidate can be dropped without a red test.
    let cwd = tempfile::tempdir().unwrap();
    let want = touch(cwd.path(), "my-program.exe");
    let got = go("./my-program", cwd.path(), None).unwrap().unwrap();
    assert_eq!(got.canonicalize().unwrap(), want.canonicalize().unwrap());
}

#[skuld::test]
fn a_located_name_never_falls_back_to_a_search() {
    // A name containing a separator resolves against the base with no `system_dirs` or `PATH`
    // search. With one, `executable("./helper")` with no `./helper` present would silently load a
    // `helper.exe` from `PATH`, a file the caller explicitly did not name.
    let cwd = tempfile::tempdir().unwrap();
    let bin = tempfile::tempdir().unwrap();
    // A decoy the search WOULD find, under both located candidate spellings.
    touch(bin.path(), "helper");
    touch(bin.path(), "helper.exe");
    let pv = std::env::join_paths([bin.path()]).unwrap();
    // A miss, not a refusal: `./helper` is a perfectly good name, it just is not there.
    assert_missed("./helper", go("./helper", cwd.path(), Some(&pv)));
}

#[skuld::test]
fn an_accepted_name_that_is_simply_absent_is_a_miss() {
    // The negative control for every refusal in this block, and the other half of the kind rule:
    // each of these IS accepted, IS searched, and merely misses — a different disk (or `PATH`)
    // resolves any of them, so none may be reported as refused.
    let cwd = tempfile::tempdir().unwrap();
    for n in [
        "tool",
        "./missing",
        r"C:\abs\missing.exe",
        // A dot-run INTERIOR component is an ordinary directory name: searched, not refused.
        r"C:\dir\...\tool.exe",
        r"sub\missing",
        "sub/missing",
    ] {
        assert_missed(n, go(n, cwd.path(), None));
    }
}

#[skuld::test]
fn a_name_with_a_trailing_dot_or_space_is_searched_for() {
    let cwd = tempfile::tempdir().unwrap();
    for n in TRAILING_DOT_OR_SPACE_NAMES {
        assert_missed(n, go(n, cwd.path(), None));
    }
}

#[skuld::test]
fn a_name_with_a_stem_still_resolves() {
    // Negative control for the stem refusals: a refusal must key on a MISSING stem, not on
    // a leading dot. `.helper` and `..helper` are ordinary filenames and must survive.
    let cwd = tempfile::tempdir().unwrap();
    let bin = cwd.path().join("bin");
    std::fs::create_dir(&bin).unwrap();
    for n in [".helper", "..helper", "tool.exe"] {
        touch(&bin, n);
        let got = go(&format!("{}/{}", bin.display(), n), cwd.path(), None);
        assert!(
            matches!(got, Ok(Some(_))),
            "{n:?} has a stem and must resolve, got {got:?}"
        );
    }
}

// The system directories precede PATH for a bare name =====

#[skuld::test]
fn bare_name_in_a_system_dir_and_on_path_resolves_from_the_system_dir() {
    // Pins the order, `system_dirs` before `PATH`: the `PATH` copy is a decoy.
    let cwd = tempfile::tempdir().unwrap();
    let sysdir = tempfile::tempdir().unwrap();
    let pathdir = tempfile::tempdir().unwrap();
    // `tool.exe`, not extensionless `tool`: a bare name is only ever looked for as `tool.exe`, so an
    // extensionless file here would be found on neither side.
    let want = touch(sysdir.path(), "tool.exe");
    touch(pathdir.path(), "tool.exe"); // PATH decoy: same name, must lose to the system dir.
    let system_dirs = [sysdir.path().to_path_buf()];
    let system_dirs_fn = || -> Result<Vec<PathBuf>, Error> { Ok(system_dirs.to_vec()) };
    let path = std::env::join_paths([pathdir.path()]).unwrap();
    let got = search(ResolveInput {
        program: &named("tool"),
        cwd: cwd.path(),
        system_dirs: &system_dirs_fn,
        path_var: Some(&path),
        policy: &ErrorPolicy::STOP,
        normalise: &as_written,
        child_drive_dir: &no_drive_dir,
    })
    .unwrap()
    .unwrap();
    assert_eq!(got.canonicalize().unwrap(), want.canonicalize().unwrap());
}

#[skuld::test]
fn bare_name_only_on_path_still_resolves_from_path() {
    // The system directories precede `PATH` and do not replace it.
    let cwd = tempfile::tempdir().unwrap();
    let sysdir = tempfile::tempdir().unwrap(); // present, but has nothing named "tool.exe"
    let pathdir = tempfile::tempdir().unwrap();
    let want = touch(pathdir.path(), "tool.exe");
    let system_dirs = [sysdir.path().to_path_buf()];
    let system_dirs_fn = || -> Result<Vec<PathBuf>, Error> { Ok(system_dirs.to_vec()) };
    let path = std::env::join_paths([pathdir.path()]).unwrap();
    let got = search(ResolveInput {
        program: &named("tool"),
        cwd: cwd.path(),
        system_dirs: &system_dirs_fn,
        path_var: Some(&path),
        policy: &ErrorPolicy::STOP,
        normalise: &as_written,
        child_drive_dir: &no_drive_dir,
    })
    .unwrap()
    .unwrap();
    assert_eq!(got.canonicalize().unwrap(), want.canonicalize().unwrap());
}

#[skuld::test]
fn a_located_name_still_resolves_when_the_system_dirs_query_fails() {
    // `system_dirs` is called only for a bare name (see `ResolveInput::system_dirs`'s own
    // doc), after every shape refusal above it has already passed — a `Located` name (one
    // containing a separator) never reaches that arm at all. So a query that CAN fail (the
    // production caller reaches the OS; see `lookup::windows::windows_system_dirs`) must not
    // be able to break resolving one. Panics, rather than returning `Err`, if `system_dirs` is ever
    // called here: a call that happened to return `Err` and got silently absorbed would pass this
    // test and defeat the point of it.
    let cwd = tempfile::tempdir().unwrap();
    let want = touch(cwd.path(), "myapp");
    let system_dirs_fn =
        || -> Result<Vec<PathBuf>, Error> { panic!("system_dirs must not be queried for a Located name") };
    let got = search(ResolveInput {
        program: &named("./myapp"),
        cwd: cwd.path(),
        system_dirs: &system_dirs_fn,
        path_var: None,
        policy: &ErrorPolicy::STOP,
        normalise: &as_written,
        child_drive_dir: &no_drive_dir,
    })
    .unwrap()
    .unwrap();
    assert_eq!(got.canonicalize().unwrap(), want.canonicalize().unwrap());
}

#[skuld::test]
fn a_bare_name_fails_closed_when_the_system_dirs_query_fails() {
    // The mirror image of the test above: a TRUE bare name (no separator) does reach the
    // bare-name arm, so a failing `system_dirs` query must fail the whole resolution — the
    // specific error the query returns, not a silent fall-through to `PATH` (which would be the
    // same accidental widening `ResolveInput::system_dirs`'s doc describes for a `system_dirs` that
    // returns no directories on purpose) and not a generic `NotFound` that discards which query
    // failed and why. A matching file sits on `PATH` so a pass here could only come from swallowing
    // the error and searching `PATH` anyway, not from an honest miss.
    let cwd = tempfile::tempdir().unwrap();
    let pathdir = tempfile::tempdir().unwrap();
    touch(pathdir.path(), "tool.exe");
    let path = std::env::join_paths([pathdir.path()]).unwrap();
    let system_dirs_fn =
        || -> Result<Vec<PathBuf>, Error> { Err(Error::Io(std::io::Error::other("system_dirs query failed"))) };
    let got = search(ResolveInput {
        program: &named("tool"),
        cwd: cwd.path(),
        system_dirs: &system_dirs_fn,
        path_var: Some(&path),
        policy: &ErrorPolicy::STOP,
        normalise: &as_written,
        child_drive_dir: &no_drive_dir,
    });
    match got {
        Err(Error::Io(e)) => {
            assert_eq!(e.to_string(), "system_dirs query failed", "{e}");
        }
        other => panic!("expected the system_dirs error to propagate verbatim, got {other:?}"),
    }
}

// The base =====

/// A Windows base must be fully qualified: the caller completes it as Win32 does. A relative one is
/// a contract violation.
#[skuld::test]
#[should_panic(expected = "must be fully qualified")]
fn a_relative_windows_base_is_a_contract_violation() {
    _ = search(ResolveInput {
        program: &named(r"sub\tool.exe"),
        cwd: Path::new("rel"),
        system_dirs: &no_system_dirs,
        path_var: None,
        policy: &ErrorPolicy::STOP,
        normalise: &as_written,
        child_drive_dir: &no_drive_dir,
    });
}

/// A candidate made verbatim by its base, not by the caller, is normalised as Win32 completes a
/// relative name against a verbatim cwd, and the normalised path is the one probed and returned.
#[skuld::test]
fn a_candidate_made_verbatim_by_its_base_is_normalised() {
    let dir = tempfile::tempdir().unwrap();
    let tool = dir.path().join("tool.exe");
    std::fs::write(&tool, b"x").unwrap();
    let seen = std::cell::RefCell::new(Vec::new());
    let normalise = |p: &Path| {
        seen.borrow_mut().push(p.to_path_buf());
        Ok(tool.clone())
    };
    let got = search(ResolveInput {
        program: &named(r"sub.\tool.exe"),
        cwd: Path::new(r"\\?\C:\d"),
        system_dirs: &no_system_dirs,
        path_var: None,
        policy: &ErrorPolicy::STOP,
        normalise: &normalise,
        child_drive_dir: &no_drive_dir,
    });
    assert_eq!(got.unwrap().unwrap(), tool);
    assert_eq!(*seen.borrow(), [PathBuf::from(r"\\?\C:\d\sub.\tool.exe")]);
}

/// A name made verbatim by its base is joined as written, `..` included, so `normalise` collapses
/// it with Win32's floor rather than std's: past a verbatim share, not at it.
#[skuld::test]
fn a_candidate_made_verbatim_by_its_base_is_joined_as_written() {
    let seen = std::cell::RefCell::new(Vec::new());
    let normalise = |p: &Path| {
        seen.borrow_mut().push(p.to_path_buf());
        Ok(p.to_path_buf())
    };
    _ = search(ResolveInput {
        program: &named(r"..\..\..\t.exe"),
        cwd: Path::new(r"\\?\UNC\srv\shr\d"),
        system_dirs: &no_system_dirs,
        path_var: None,
        policy: &ErrorPolicy::STOP,
        normalise: &normalise,
        child_drive_dir: &no_drive_dir,
    });
    assert_eq!(*seen.borrow(), [PathBuf::from(r"\\?\UNC\srv\shr\d\..\..\..\t.exe")]);
}

/// A rooted name on a verbatim or device base is refused: Win32 completes it off the base's volume
/// (`\\t.exe`, measured).
///
/// Mutant: only a verbatim base is refused, and the name is joined onto a device base's volume.
#[skuld::test]
fn a_rooted_name_on_a_verbatim_or_device_base_is_refused() {
    let never = |p: &Path| -> std::io::Result<PathBuf> { panic!("{p:?} must not be probed") };
    for cwd in [
        r"\\?\UNC\srv\shr\d",
        r"\\?\C:\d",
        r"\\.\UNC\srv\shr\d",
        r"\\.\C:\d",
        "//./C:/d",
        "//?/C:/d",
    ] {
        let got = check_base(&ResolveInput {
            program: &named(r"\t.exe"),
            cwd: Path::new(cwd),
            system_dirs: &no_system_dirs,
            path_var: None,
            policy: &ErrorPolicy::STOP,
            normalise: &never,
            child_drive_dir: &no_drive_dir,
        });
        match got {
            Err(Error::Io(e)) => assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput, "{cwd:?}: {e}"),
            other => panic!("{cwd:?}: must be refused, got {other:?}"),
        }
    }
}

/// A name written verbatim, or joined onto a plain base, is probed as it stands.
#[skuld::test]
fn only_a_verbatim_base_makes_a_candidate_normalised() {
    let never = |p: &Path| -> std::io::Result<PathBuf> { panic!("{p:?} must not be normalised") };
    for (program, cwd) in [
        (r"\\?\C:\d\sub.\tool.exe", Path::new(r"C:\")),
        (r"sub.\tool.exe", Path::new(r"C:\d")),
    ] {
        let got = search(ResolveInput {
            program: &named(program),
            cwd,
            system_dirs: &no_system_dirs,
            path_var: None,
            policy: &ErrorPolicy::STOP,
            normalise: &never,
            child_drive_dir: &no_drive_dir,
        });
        match got {
            Ok(None) => {}
            other => panic!("{program:?} must miss, got {other:?}"),
        }
    }
}

/// A verbatim `PATH` or system directory is written verbatim by whoever set it, so a candidate under it is
/// spelled as written: `\\?\C:\x\bin.` is the directory `bin.`, never `bin`.
///
/// Mutants: a verbatim system directory is skipped; the trailing dot of a search directory is trimmed.
#[skuld::test]
fn a_verbatim_search_directory_is_taken_as_written() {
    let (found, levels) = candidates_logged(&[r"\\?\C:\a\b."], &[r"\\?\C:\x\bin."], "");
    let want = [r"\\?\C:\a\b.\tool.exe", r"\\?\C:\x\bin.\tool.exe"].map(PathBuf::from);
    assert_eq!(found, want);
    assert!(levels.is_empty(), "{levels:?}");
}

/// A completion that fails is left by [`check_base`] to [`search`], whose error names the candidate and ends
/// the lookup: neither the name as joined nor `name.exe`, both on disk, is taken instead.
///
/// Mutants: `check_base` returns the completion's error; `search` probes the joined name when the completion
/// fails, or goes on to the next candidate.
#[skuld::test]
fn a_failed_completion_ends_the_search_naming_the_candidate() {
    const FILENAME_EXCED_RANGE: i32 = 206;
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("sub")).unwrap();
    touch(&dir.path().join("sub"), "tool");
    touch(&dir.path().join("sub"), "tool.exe");
    let base = PathBuf::from(format!(r"\\?\{}", dir.path().to_str().unwrap()));
    let failing = |_: &Path| Err(std::io::Error::from_raw_os_error(FILENAME_EXCED_RANGE));
    let program = named(r"sub\tool");
    let input = || ResolveInput {
        program: &program,
        cwd: &base,
        system_dirs: &no_system_dirs,
        path_var: None,
        policy: &ErrorPolicy::STOP,
        normalise: &failing,
        child_drive_dir: &no_drive_dir,
    };
    let checked = check_base(&input());
    assert!(checked.is_ok(), "{checked:?}");
    assert_unexamined(search(input()), FILENAME_EXCED_RANGE, &[&base.join(r"sub\tool")]);
}

/// Mutant: the typed error is formatted into the message alone.
#[skuld::test]
fn a_rooted_name_on_a_device_base_holds_why_as_its_source() {
    for cwd in [r"\\?\C:\d", r"\\.\C:\d"] {
        let refused = check_base(&ResolveInput {
            program: &named(r"\t.exe"),
            cwd: Path::new(cwd),
            system_dirs: &no_system_dirs,
            path_var: None,
            policy: &ErrorPolicy::STOP,
            normalise: &crate::lookup::windows::normalise_candidate,
            child_drive_dir: &no_drive_dir,
        })
        .unwrap_err();
        assert_eq!(held(&refused), Some(RootedOnDevice), "{cwd:?}: {refused:?}");
        assert!(
            !refused.to_string().contains(&RootedOnDevice.to_string()),
            "{cwd:?}: {refused}"
        );
        assert_refused_on_shape(cwd, Err::<(), _>(refused));
    }
}

/// A name whose `..` climbs off a device base completes to another device or share, and is refused before the
/// base is probed, as one is that completes to no file on a verbatim base. So is one that completes to the
/// base's bare drive or share root, whose `.exe` sibling would be on another.
///
/// Mutants: the completed name is judged only on a verbatim base; a bare root is accepted.
#[skuld::test]
fn a_name_that_climbs_off_a_device_base_is_refused() {
    const LEFT: &str = "which is not on that directory's drive, share or device";
    for (cwd, program, said) in [
        (r"\\.\C:\d", r"..\..\t.exe", LEFT),
        ("//./C:/d", "../../t.exe", LEFT),
        (r"\\.\C:\d", r"..\..\D:\t.exe", LEFT),
        (r"\\.\UNC\s\h", r"..\t.exe", LEFT),
        (r"\\.\UNC\s\h\d", r"..\..\t.exe", LEFT),
        (r"\\.\UNC\s\h\d", r"..\..\..\..\t.exe", LEFT),
        (r"\\?\C:\d", r"..\..\t.exe", "which names no file"),
        (r"\\.\C:\d", r"..\..\C:", "which names no file"),
        (r"\\.\UNC\s\h", r"..\h", "which names no file"),
    ] {
        let got = check_base(&ResolveInput {
            program: &named(program),
            cwd: Path::new(cwd),
            system_dirs: &no_system_dirs,
            path_var: None,
            policy: &ErrorPolicy::STOP,
            normalise: &crate::lookup::windows::normalise_candidate,
            child_drive_dir: &no_drive_dir,
        });
        let words = format!("{got:?}");
        assert_refused_on_shape(program, got);
        assert!(words.contains(said), "{program:?} on {cwd:?}: {words}");
    }
}

/// A made-verbatim candidate that Win32's completion turns into a share root, or a path on no
/// share, names no file: it is refused as `InvalidInput`, as `raw_executable()` refuses it, not
/// reported as a miss.
#[skuld::test]
fn a_normalised_candidate_that_names_no_file_is_refused() {
    for completed in [r"\\?\UNC\srv\t.exe", r"\\?\UNC\t.exe", r"\\?\t.exe"] {
        let normalise = |_: &Path| Ok(PathBuf::from(completed));
        let got = check_base(&ResolveInput {
            program: &named(r"..\..\t.exe"),
            cwd: Path::new(r"\\?\UNC\srv\shr\d"),
            system_dirs: &no_system_dirs,
            path_var: None,
            policy: &ErrorPolicy::STOP,
            normalise: &normalise,
            child_drive_dir: &no_drive_dir,
        });
        match got {
            Err(Error::Io(e)) => assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput, "{completed:?}: {e}"),
            other => panic!("{completed:?} must be refused, got {other:?}"),
        }
    }
}

/// `CreateProcessW` finds nothing through a verbatim `PATH` entry with a `/`, `.`, `..` or doubled separator
/// in it, though `GetFullPathNameW` would make a directory of it; it does search the other device
/// spellings, and reads through one doubled separator at a local volume's root (measured).
///
/// Mutants: an entry is normalised, or joined, before it is judged; one with a doubled separator at a
/// volume's root is skipped unless the root is a drive.
#[skuld::test]
fn a_verbatim_path_entry_is_searched_as_a_launch_searches_it() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("bin")).unwrap();
    touch(&root.path().join("bin"), "tool.exe");
    let root = root.path().to_str().unwrap();
    let doubled = root.replacen(r":\", r":\\", 1);
    let find = |entry: &str| go("tool", Path::new(r"C:\"), Some(OsStr::new(entry))).unwrap();
    for entry in [
        format!(r"\\?\{root}\bin\\"),
        format!(r"\\?\{root}\\bin"),
        format!(r"\\?\{root}\.\bin"),
        format!(r"\\?\{root}\bin\..\bin"),
        format!(r"\\?\{root}/bin"),
        format!(r"\\?\{root}\bin/"),
        format!(r"\\?\GLOBAL\{root}\\bin"),
    ] {
        assert_eq!(find(&entry), None, "{entry:?}");
    }
    for (entry, separator) in [
        (format!(r"\\?\{root}\bin"), r"\"),
        (format!(r"\\?\{root}\bin\"), ""),
        (format!(r"\\.\{root}\bin"), r"\"),
        (format!(r"//?/{root}\bin"), r"\"),
        (format!(r"{root}\.\bin"), r"\"),
        (format!(r"\\?\{doubled}\bin"), r"\"),
        (format!(r"\\?\GLOBAL\{doubled}\bin"), r"\"),
        (format!(r"\\?\GLOBALROOT\GLOBAL??\{doubled}\bin"), r"\"),
    ] {
        let want = PathBuf::from(format!("{entry}{separator}tool.exe"));
        assert_eq!(find(&entry), Some(want), "{entry:?}");
    }
}

/// A verbatim name with one empty name at its volume's root is probed, and returned, as written, with
/// `.exe` appended where it has no extension.
#[skuld::test]
fn a_verbatim_name_with_an_empty_name_at_the_root_finds_its_file() {
    let dir = tempfile::tempdir().unwrap();
    let file = touch(dir.path(), "tool.exe");
    let file = file.to_str().unwrap();
    let doubled = file.replacen(r":\", r":\\", 1);
    for name in [
        format!(r"\\?\\{file}"),
        format!(r"\\?\{doubled}"),
        format!(r"\\?\GLOBAL\{doubled}"),
        format!(r"\\?\GLOBALROOT\GLOBAL??\{doubled}"),
    ] {
        for written in [&*name, name.strip_suffix(".exe").unwrap()] {
            let got = go(written, Path::new(r"C:\"), None).unwrap();
            assert_eq!(got, Some(PathBuf::from(&name)), "{written:?}");
        }
    }
}

/// What follows a drive is appended to its directory, never read again: `C:C:\t\tool.exe` is no spelling
/// of `C:\t\tool.exe`.
///
/// Mutant: the rest is joined as a path, so its own drive replaces the directory.
#[skuld::test]
fn a_drive_relative_name_does_not_restart_at_a_second_drive() {
    let dir = tempfile::tempdir().unwrap();
    let file = touch(dir.path(), "tool.exe");
    let file = file.to_str().unwrap();
    assert_eq!(
        go(file, dir.path(), None).unwrap(),
        Some(PathBuf::from(file)),
        "control"
    );
    let name = format!("{}{file}", &file[..2]);
    assert_missed(&name, go(&name, dir.path(), None));
}
