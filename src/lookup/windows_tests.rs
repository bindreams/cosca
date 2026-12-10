use super::windows_completion_tests::empty_env;
use super::*;
use crate::child::spawn::windows_raw::env_block::ChildEnv;
use crate::command::EnvOp;
use crate::lookup::lookup_tests::assert_refused_on_shape;
use crate::lookup::{no_system_dirs, ErrorPolicy, Target};
use std::cell::Cell;
use std::ffi::OsString;

/// `system_dirs` for a test whose name is no bare name, so no system directory is queried.
fn no_query() -> Result<Vec<PathBuf>, Error> {
    panic!("system_dirs must not be queried for a name that is not bare")
}

/// A drive letter other than `path`'s.
fn other_drive(path: &Path) -> char {
    match path.to_str().unwrap().chars().next().unwrap().to_ascii_uppercase() {
        'Q' => 'R',
        _ => 'Q',
    }
}

// `find_with`: the base and the program from one reading of this process's state =====

/// Base `D:sub` and program `D:tool`, with `=D:` naming one directory in this process's environment
/// and in the child's: both complete onto it from one probe.
#[skuld::test]
fn drive_dir_probed_once_for_base_and_program() {
    thread_local! {
        static PROBES: Cell<usize> = const { Cell::new(0) };
    }
    fn probe(path: &Path) -> bool {
        PROBES.with(|p| p.set(p.get() + 1));
        path.is_dir()
    }
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("sub")).unwrap();
    std::fs::write(dir.path().join("tool.exe"), b"x").unwrap();
    let d = other_drive(dir.path());
    let pairs = [(format!("={d}:"), dir.path().as_os_str().to_os_string())];
    let process_env = EnvSnapshot::from_pairs(pairs.clone()).unwrap();
    let child_env = EnvSnapshot::from_pairs(pairs).unwrap();
    let got = find_with(
        OsStr::new(&format!("{d}:tool")),
        Some(Path::new(&format!("{d}:sub"))),
        &child_env,
        &ErrorPolicy::STOP,
        Host {
            process_cwd: &mut || Ok(dir.path().to_path_buf()),
            process_env: &process_env,
            system_dirs: &no_query,
            is_dir: probe,
        },
    )
    .unwrap();
    assert_eq!(
        got,
        Some(Target {
            file: dir.path().join("tool.exe"),
            dir: Some(dir.path().join("sub")),
        })
    );
    assert_eq!(PROBES.with(Cell::get), 1);
}

/// With no base, this process's cwd is read once, and is both the directory and the base of a
/// relative name.
#[skuld::test]
fn process_cwd_read_once() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("bin")).unwrap();
    std::fs::write(dir.path().join("bin").join("tool"), b"x").unwrap();
    let reads = Cell::new(0);
    let got = find_with(
        OsStr::new(r"bin\tool"),
        None,
        &empty_env(),
        &ErrorPolicy::STOP,
        Host {
            process_cwd: &mut || {
                reads.set(reads.get() + 1);
                Ok(dir.path().to_path_buf())
            },
            process_env: &empty_env(),
            system_dirs: &no_query,
            is_dir: Path::is_dir,
        },
    )
    .unwrap();
    assert_eq!(reads.get(), 1);
    assert_eq!(
        got,
        Some(Target {
            file: dir.path().join(r"bin\tool"),
            dir: Some(dir.path().to_path_buf()),
        })
    );
}

/// A relative base is completed against this process's cwd, and is not where a bare name is looked
/// for: `PATH` is.
#[skuld::test]
fn relative_base_is_completed() {
    let cwd = tempfile::tempdir().unwrap();
    std::fs::create_dir(cwd.path().join("sub")).unwrap();
    std::fs::write(cwd.path().join("sub").join("tool.exe"), b"x").unwrap();
    let on_path = tempfile::tempdir().unwrap();
    std::fs::write(on_path.path().join("tool.exe"), b"x").unwrap();
    let got = find_with(
        OsStr::new("tool"),
        Some(Path::new("sub")),
        &EnvSnapshot::from_pairs([("PATH", on_path.path())]).unwrap(),
        &ErrorPolicy::STOP,
        Host {
            process_cwd: &mut || Ok(cwd.path().to_path_buf()),
            process_env: &empty_env(),
            system_dirs: &no_system_dirs,
            is_dir: Path::is_dir,
        },
    )
    .unwrap();
    assert_eq!(
        got,
        Some(Target {
            file: on_path.path().join("tool.exe"),
            dir: Some(cwd.path().join("sub")),
        })
    );
}

/// `""` names no directory, whatever the name: the base's own error, before any search.
#[skuld::test]
fn bad_base_is_its_own_error() {
    let on_path = tempfile::tempdir().unwrap();
    std::fs::write(on_path.path().join("tool.exe"), b"x").unwrap();
    let env = EnvSnapshot::from_pairs([("PATH", on_path.path())]).unwrap();
    for program in ["tool", r"bin\tool", r"C:\t\tool.exe"] {
        let got = find_with(
            OsStr::new(program),
            Some(Path::new("")),
            &env,
            &ErrorPolicy::STOP,
            Host {
                process_cwd: &mut || panic!("{program:?}: must not read the cwd"),
                process_env: &empty_env(),
                system_dirs: &no_system_dirs,
                is_dir: Path::is_dir,
            },
        );
        match got {
            Err(Error::Io(e)) => {
                assert_eq!(e.kind(), std::io::ErrorKind::NotFound, "{program:?}: {e}");
                assert_eq!(e.to_string(), "current_dir(\"\") names no directory", "{program:?}");
            }
            other => panic!("{program:?}: expected Io(NotFound), got {other:?}"),
        }
    }
}

/// `got` is the error of `base`, naming it.
fn assert_base_error<T: std::fmt::Debug>(base: &Path, got: Result<T, Error>) {
    match got {
        Err(e) => {
            let report = crate::error::Report(&e).to_string();
            assert!(report.contains(&format!("{base:?}")), "{base:?}: {report}");
        }
        other => panic!("{base:?}: expected the base's error, got {other:?}"),
    }
}

/// A relative name on a base that is missing, or is a file, is the base's error naming the base,
/// not a miss. A bare name and an absolute one are not read against it.
#[skuld::test]
fn unusable_base_is_its_own_error_for_a_relative_name() {
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("file");
    std::fs::write(&file, b"x").unwrap();
    let missing = root.path().join("does-not-exist");
    let bin = tempfile::tempdir().unwrap();
    let tool = bin.path().join("tool.exe");
    std::fs::write(&tool, b"x").unwrap();
    for base in [&missing, &file] {
        assert_base_error(base, find_in(Path::new(r"bin\tool"), base, &no_query, None));
        let pv = bin.path().as_os_str();
        assert_eq!(
            find_in(Path::new("tool"), base, &no_system_dirs, Some(pv)).unwrap(),
            Some(tool.clone())
        );
        assert_eq!(find_in(&tool, base, &no_query, None).unwrap(), Some(tool.clone()));
    }
}

/// A rooted name (`\tool`) is read against its base's drive, so it is a relative name too: on a
/// missing base it is the base's error, not a miss.
#[skuld::test]
fn unusable_base_is_its_own_error_for_a_rooted_name() {
    let root = tempfile::tempdir().unwrap();
    let missing = root.path().join("does-not-exist");
    assert_base_error(
        &missing,
        find_in(Path::new(r"\cosca-1091-tool"), &missing, &no_query, None),
    );
}

/// `got` is `InvalidInput`: refused, not the base's error.
fn assert_invalid_input<T: std::fmt::Debug>(what: &str, got: Result<T, Error>) {
    match got {
        Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::InvalidInput => {}
        other => panic!("{what}: must be refused as InvalidInput, got {other:?}"),
    }
}

/// A rooted name on a verbatim base names no file whatever is on disk (Win32 completes it off the
/// base's volume), so it is refused before the base is probed: a missing base does not turn it
/// into the base's error.
#[skuld::test]
fn a_rooted_name_on_a_missing_verbatim_base_is_refused() {
    let root = tempfile::tempdir().unwrap();
    let missing = PathBuf::from(format!(r"\\?\{}\does-not-exist", root.path().display()));
    assert_invalid_input(
        &format!("{missing:?}"),
        find_in(Path::new(r"\tool.exe"), &missing, &no_query, None),
    );
}

/// A relative name whose `..` climbs past a verbatim share is refused before the base is probed:
/// the made-up server is never looked for on the network.
#[skuld::test]
fn a_climb_past_a_missing_verbatim_share_is_refused() {
    let base = Path::new(r"\\?\UNC\srv\shr\d");
    assert_invalid_input(
        &format!("{base:?}"),
        find_in(Path::new(r"..\..\tool.exe"), base, &no_query, None),
    );
}

/// A name `classify` refuses is `InvalidInput` whatever the base, before the base is completed: a
/// bad base is not looked at, and with none this process's cwd is not read.
#[skuld::test]
fn refused_name_is_refused_before_the_base() {
    for program in ["", "..", r"bin\", r"\\tool.exe", "to\0ol"] {
        for base in [None, Some(Path::new("")), Some(Path::new("sub"))] {
            let got = find_with(
                OsStr::new(program),
                base,
                &empty_env(),
                &ErrorPolicy::STOP,
                Host {
                    process_cwd: &mut || panic!("{program:?} on {base:?}: must not read the cwd"),
                    process_env: &empty_env(),
                    system_dirs: &no_query,
                    is_dir: |path| panic!("{path:?} must not be probed"),
                },
            );
            assert_refused_on_shape(program, got);
        }
    }
}

/// A drive-relative name that names no file is refused before its drive's directory or this
/// process's cwd is read.
#[skuld::test]
fn a_drive_relative_name_that_names_no_file_is_refused_before_anything_is_read() {
    let child_env = EnvSnapshot::from_pairs([("=E:", r"E:\cosca-149\e")]).unwrap();
    for name in ["E:", "E:.", "E:..", r"E:sub\", "D:", "D:."] {
        let got = find_with(
            OsStr::new(name),
            Some(Path::new(r"D:\cosca-149\work")),
            &child_env,
            &ErrorPolicy::STOP,
            Host {
                process_cwd: &mut || panic!("{name:?}: must not read the cwd"),
                process_env: &child_env,
                system_dirs: &no_query,
                is_dir: |path| panic!("{path:?} must not be probed"),
            },
        );
        assert_refused_on_shape(name, got);
    }
}

/// The public `find` refuses a NUL in an environment pair, as a spawn refuses it.
#[skuld::test]
fn find_refuses_a_nul_in_the_environment() {
    match find(OsStr::new("tool"), None, [("PATH", "a\0b")], &ErrorPolicy::STOP) {
        Err(Error::Io(e)) => assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput, "{e}"),
        other => panic!("expected Io(InvalidInput), got {other:?}"),
    }
}

// Lookup rules, through `find_with` =====

/// [`find_with`] over this process's real state, for a child with the environment `env`: the file.
fn find_real(program: &Path, base: Option<&Path>, env: &EnvSnapshot) -> Result<Option<PathBuf>, Error> {
    find_with(
        program.as_os_str(),
        base,
        env,
        &ErrorPolicy::STOP,
        Host {
            process_cwd: &mut || std::env::current_dir().map_err(Error::Io),
            process_env: &EnvSnapshot::read()?,
            system_dirs: &windows_system_dirs,
            is_dir: Path::is_dir,
        },
    )
    .map(|found| found.map(|t| t.file))
}

/// [`find_real`] for a child given `ops` over this process's environment, as a spawn builds it.
fn find_with_ops(program: &Path, base: Option<&Path>, ops: &[EnvOp]) -> Result<Option<PathBuf>, Error> {
    let child = ChildEnv::capture(&EnvSnapshot::read()?, ops).into_block()?;
    find_real(program, base, &EnvSnapshot::from_block(child))
}

/// [`find_with`] from the fully qualified `base`, which reads nothing of this process's, searching
/// `system_dirs` and then `path`: the file.
fn find_in(
    program: &Path,
    base: &Path,
    system_dirs: &dyn Fn() -> Result<Vec<PathBuf>, Error>,
    path: Option<&OsStr>,
) -> Result<Option<PathBuf>, Error> {
    let env = EnvSnapshot::from_pairs(path.map(|p| ("PATH", p)))?;
    find_with(
        program.as_os_str(),
        Some(base),
        &env,
        &ErrorPolicy::STOP,
        Host {
            process_cwd: &mut || panic!("a fully qualified base reads no cwd"),
            process_env: &empty_env(),
            system_dirs,
            is_dir: Path::is_dir,
        },
    )
    .map(|found| found.map(|t| t.file))
}

/// There is no "absolute and exists -> return unchanged" shortcut: an absolute path goes through
/// the ordinary located path — one directory, the exact name tried first — and lands on the same
/// answer by a different route.
///
/// This cannot gate the located `.exe`-appending rule: `current_exe()` ends in `.exe` on Windows,
/// so it takes the already-has-a-loadable-extension branch. The extensionless and
/// unrelated-extension cases are gated in `crate::lookup`'s own tests, which force
/// `windows: true` and so run on every host.
#[skuld::test]
fn resolve_an_absolute_path_to_an_existing_image_yields_that_path() {
    let me = std::env::current_exe().unwrap();
    assert_eq!(find_with_ops(&me, None, &[]).unwrap(), Some(me));
}

/// `shape("")` is a bare name, and the `.exe` rule turned it into the single candidate `.exe`, so
/// `executable("")` resolved to any file literally named `.exe` in a `PATH` or system directory,
/// which is trivially plantable. An empty name names no file; it must fail closed on every axis.
#[skuld::test]
fn an_empty_program_never_resolves() {
    let cwd = tempfile::tempdir().unwrap();
    let bin = tempfile::tempdir().unwrap();
    std::fs::write(bin.path().join(".exe"), b"x").unwrap();
    let pv = bin.path().as_os_str();
    assert_refused_on_shape("", find_in(Path::new(""), cwd.path(), &no_system_dirs, Some(pv)));
    assert_refused_on_shape("", find_in(Path::new(""), cwd.path(), &no_system_dirs, None));
}

/// With `..exe` planted beside it, `C:\t\.` used to resolve to that file. The directory it names is
/// real and the plant is real, so nothing but the stem rule stops this one.
#[skuld::test]
fn a_dot_terminated_name_never_invents_a_planted_sibling() {
    let cwd = tempfile::tempdir().unwrap();
    let dir = cwd.path().join("t");
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(dir.join("..exe"), b"x").unwrap();
    let named = format!("{}/.", dir.display());
    assert_refused_on_shape(&named, find_in(Path::new(&named), cwd.path(), &no_query, None));
}
#[skuld::test]
fn resolve_bare_name_is_not_taken_from_base_cwd() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::copy(std::env::current_exe().unwrap(), dir.path().join("sp_shadow.exe")).unwrap();
    // A bare name searches system directories and then PATH, never the current directory.
    // Resolving it from the current directory is the binary-planting hazard this resolver exists
    // to avoid, so a matching file there with nothing in system_dirs or on PATH must NOT resolve.
    // `system_dirs` is empty here — this test is about base_cwd, not system-directory precedence,
    // which has its own tests in `crate::lookup::lookup_tests`.
    // Explicit base dir — no process-global SetCurrentDirectory, so parallel tests can't race.
    assert_eq!(
        find_in(std::path::Path::new("sp_shadow"), dir.path(), &no_system_dirs, None).unwrap(),
        None
    );
}
#[skuld::test]
fn resolve_bare_extensionless_name_appends_exe() {
    // Pins the `.exe`-append rule only, not which directory supplies the match: `cmd` lives in
    // `System32`, so system-directory search (`crate::lookup::ResolveInput::system_dirs`) may
    // satisfy it before the ambient `PATH` is ever consulted.
    let p = find_with_ops(std::path::Path::new("cmd"), None, &[])
        .unwrap()
        .expect("found");
    assert!(
        p.is_absolute() && p.exists() && p.extension().is_some_and(|e| e.eq_ignore_ascii_case("exe")),
        "{p:?}"
    );
}
// ── The lookup honors the CHILD's PATH, not the ambient one ──────────────────
//
// `path_var`'s own doc (`crate::lookup::ResolveInput::path_var`) promises "the PATH the CHILD
// will see, after env()/env_clear()", so the lookup must search the environment `Command::env_ops()`
// give the child rather than reading `std::env::var_os("PATH")`. cosca's std backend already threads `env_ops`
// onto the child correctly (`apply_env` in `child::spawn.rs`); the raw backend must match it, not
// silently search the PARENT's PATH while the child would see a different one.
#[skuld::test]
fn find_honors_an_env_set_path_override() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::copy(std::env::current_exe().unwrap(), dir.path().join("sp_env_path.exe")).unwrap();
    let want = dir.path().join("sp_env_path.exe");
    // Positive control: with no env ops, the fabricated name is not on the ambient PATH at all, so
    // a pass below cannot be an accident of the ambient PATH already containing it.
    assert_eq!(
        find_with_ops(std::path::Path::new("sp_env_path"), None, &[]).unwrap(),
        None
    );

    let ops = [EnvOp::Set(
        OsString::from("PATH"),
        dir.path().as_os_str().to_os_string(),
    )];
    let got = find_with_ops(std::path::Path::new("sp_env_path"), None, &ops);
    assert_eq!(
        got.unwrap().expect("found").canonicalize().unwrap(),
        want.canonicalize().unwrap()
    );
}
#[skuld::test]
fn find_path_key_match_is_case_insensitive() {
    // Windows env var names are case-insensitive; `Command::env("Path", ...)` must override the
    // same `PATH` the resolver consults, not silently coexist as a distinct key.
    let dir = tempfile::tempdir().unwrap();
    std::fs::copy(std::env::current_exe().unwrap(), dir.path().join("sp_env_path_ci.exe")).unwrap();
    let want = dir.path().join("sp_env_path_ci.exe");
    let ops = [EnvOp::Set(
        OsString::from("Path"),
        dir.path().as_os_str().to_os_string(),
    )];
    let got = find_with_ops(std::path::Path::new("sp_env_path_ci"), None, &ops);
    assert_eq!(
        got.unwrap().expect("found").canonicalize().unwrap(),
        want.canonicalize().unwrap()
    );
}
// A fabricated name, never "cmd" or another well-known system binary, is required by both tests
// below, because the lookup searches Windows system directories ahead of PATH (see
// `crate::lookup::ResolveInput::system_dirs`'s doc). `cmd` genuinely lives in `System32`, so it
// keeps resolving there even with PATH fully cleared or removed, silently masking exactly the
// PATH-defeat regression these two tests exist to catch — measured on real Windows CI, where a
// `cmd`-based version of both tests returned `Ok("C:\\Windows\\system32\\cmd.exe")`. A name that
// lives ONLY in a tempdir set as `PATH` removes that ambiguity.
#[skuld::test]
fn find_env_clear_defeats_ambient_path() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::copy(std::env::current_exe().unwrap(), dir.path().join("sp_env_clear.exe")).unwrap();
    let set = [EnvOp::Set(
        OsString::from("PATH"),
        dir.path().as_os_str().to_os_string(),
    )];
    // Positive control: with PATH pointed at the fabricated name's directory, it resolves — so a
    // failure below is really about env_clear, not merely that this name can never resolve.
    assert!(find_with_ops(std::path::Path::new("sp_env_clear"), None, &set)
        .unwrap()
        .is_some());
    // `Command::env_clear()` means the child sees NO environment at all, PATH included — the
    // resolver must not silently fall back to searching the PARENT's PATH once the child's own is
    // cleared.
    //
    // `[Set(PATH, dir), Clear]`, not bare `[Clear]`: if `Clear` stopped dropping the base, a bare
    // `[Clear]` would leave the AMBIENT `PATH` in force, which never happens to contain this
    // fabricated tempdir — so the miss would hold for the wrong reason. Setting PATH to a
    // directory that WOULD resolve, then clearing it, means Clear must actually discard a PATH that
    // works, mirroring the sibling `..._env_remove_path_defeats_ambient_path` test's shape below.
    let got = find_with_ops(
        std::path::Path::new("sp_env_clear"),
        None,
        &[
            EnvOp::Set(OsString::from("PATH"), dir.path().as_os_str().to_os_string()),
            EnvOp::Clear,
        ],
    );
    assert_eq!(got.unwrap(), None);
}
#[skuld::test]
fn find_env_remove_path_defeats_ambient_path() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::copy(std::env::current_exe().unwrap(), dir.path().join("sp_env_remove.exe")).unwrap();
    let set = [EnvOp::Set(
        OsString::from("PATH"),
        dir.path().as_os_str().to_os_string(),
    )];
    // Positive control, same reasoning as the env_clear test above.
    assert!(find_with_ops(std::path::Path::new("sp_env_remove"), None, &set)
        .unwrap()
        .is_some());
    // `EnvOp::Remove` on the just-`Set` key (case-folded, per `Command::env_remove`'s contract)
    // must take the child's PATH away again — the resolver must not keep searching a directory the
    // env ops explicitly removed.
    let got = find_with_ops(
        std::path::Path::new("sp_env_remove"),
        None,
        &[
            EnvOp::Set(OsString::from("PATH"), dir.path().as_os_str().to_os_string()),
            EnvOp::Remove(OsString::from("path")),
        ],
    );
    assert_eq!(got.unwrap(), None);
}
// ── The lookup's base ────────────────────────────────────────
//
// The lookup reads the CHILD's cwd (`Command::cwd()` when set, else the parent's — see
// `crate::lookup::ResolveInput::cwd`'s doc), so the base must honour a `Command::cwd()`
// override rather than being seeded from `std::env::current_dir()`. Otherwise the documented
// escape hatch breaks: "write `./helper` to reach the current directory explicitly" would land on
// the PARENT's ambient directory, the exact directory this crate exists to stop trusting.
#[skuld::test]
fn find_uses_the_given_base_not_the_process_cwd() {
    // A fully qualified base never reads `std::env::current_dir()` (see `complete_base`), so an
    // explicit base needs no particular process cwd to prove it is honoured. The decoy below proves the given cwd wins over the process's real one, which is
    // wherever the test runner started this binary, almost certainly not `cmd_dir`.
    let cmd_dir = tempfile::tempdir().unwrap();
    let want = std::fs::copy(
        std::env::current_exe().unwrap(),
        cmd_dir.path().join("sp_b1_helper.exe"),
    )
    .map(|_| cmd_dir.path().join("sp_b1_helper.exe"))
    .unwrap();

    // Located name (contains a separator) — resolves against the given cwd with no PATH search.
    let got = find_with_ops(std::path::Path::new("./sp_b1_helper.exe"), Some(cmd_dir.path()), &[]);

    assert_eq!(
        got.unwrap().expect("found").canonicalize().unwrap(),
        want.canonicalize().unwrap()
    );
}
#[skuld::test]
fn find_falls_back_to_the_process_cwd_when_no_base_is_given() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::copy(std::env::current_exe().unwrap(), dir.path().join("sp_b1_fallback.exe")).unwrap();

    // A `None` base mirrors an unset `Command::cwd()` — the doc says that means "the parent's",
    // i.e. the real process cwd, so the `None` fallback must still reach it rather than resolving
    // nothing. See `crate::lookup::lookup_tests::empty_path_elements_are_skipped`'s doc for why
    // exercising that needs a re-exec'd child.
    crate::test_child::run_fixture_with_cwd(
        crate::test_child::fixture_path!(fixture_find_falls_back_to_process_cwd),
        dir.path(),
        FIXTURE_RESOLVE_FALLBACK_MARKER,
    );
}

const FIXTURE_RESOLVE_FALLBACK_MARKER: &str = "COSCA_FIXTURE_RESOLVE_FALLBACK";

/// The child half of [`find_falls_back_to_the_process_cwd_when_no_base_is_given`].
/// Reconstructs `want` from its own (already-`dir.path()`) cwd rather than receiving it from the
/// parent, since the two are guaranteed equal by construction. Mirrors
/// `crate::lookup::lookup_tests::fixture_empty_path_elements_are_skipped`'s shape.
#[skuld::test]
fn fixture_find_falls_back_to_process_cwd() {
    let Some(cwd) = crate::test_child::expected_cwd(FIXTURE_RESOLVE_FALLBACK_MARKER) else {
        return; // picked up by an ordinary suite run — deliberately inert
    };
    let want = cwd.join("sp_b1_fallback.exe");
    assert!(
        want.is_file(),
        "the parent must have planted `sp_b1_fallback.exe` here: {want:?}"
    );
    let got = find_with_ops(std::path::Path::new("./sp_b1_fallback.exe"), None, &[]);

    assert_eq!(
        got.unwrap().expect("found").canonicalize().unwrap(),
        want.canonicalize().unwrap()
    );
}
#[skuld::test]
fn resolve_skips_directory_shadow_and_finds_path_exe() {
    let base = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    // A directory in base_cwd whose name matches the bare program must not
    // shadow the real executable found later on PATH — a directory can never run.
    // The shadow directory lives on PATH, AHEAD of the real executable: base_cwd is no longer
    // searched, so planting it there would no longer exercise the `is_file` guard at all.
    //
    // Named `sp_dirtool.exe`, not extensionless `sp_dirtool`: the bare-name candidate rule (see
    // `crate::lookup`'s `filename_candidates` doc) means the only filename ever tried for a bare
    // `sp_dirtool` is `sp_dirtool.exe`. An extensionless shadow directory is never even looked at,
    // which would make `is_file()` -> `exists()` a silently green one-line mutation here — the
    // shadow has to be named exactly what the search will actually stat.
    let shadow_dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(shadow_dir.path().join("sp_dirtool.exe")).unwrap();
    let path_copy = other.path().join("sp_dirtool.exe");
    std::fs::copy(std::env::current_exe().unwrap(), &path_copy).unwrap();
    let joined = std::env::join_paths([shadow_dir.path(), other.path()]).unwrap();
    let got = find_in(
        std::path::Path::new("sp_dirtool"),
        base.path(),
        &no_system_dirs,
        Some(joined.as_os_str()),
    )
    .unwrap()
    .expect("found");
    assert_eq!(got.canonicalize().unwrap(), path_copy.canonicalize().unwrap());
}
#[skuld::test]
fn resolve_absolute_directory_is_not_returned() {
    let dir = tempfile::tempdir().unwrap();
    // An absolute path naming an existing *directory* is not a runnable program.
    //
    // The directory itself is named `...exe` so `filename_candidates` leaves the name unchanged
    // (its final component already ends in `.exe`) and the joined candidate is exactly this
    // existing directory. Passing `dir.path()` bare would instead produce a candidate of
    // `<tempdir-name>.exe`, which exists under NEITHER `is_file()` NOR `exists()` — making
    // `is_file()` -> `exists()` a silently green one-line mutation, since nothing was ever there to
    // tell the two checks apart.
    let sub = dir.path().join("sp_dir_shadow.exe");
    std::fs::create_dir(&sub).unwrap();
    // The base must be fully qualified; an absolute program never reads it.
    assert_eq!(find_in(&sub, dir.path(), &no_system_dirs, None).unwrap(), None);
}
#[skuld::test]
fn path_wins_over_base_cwd_when_both_have_exe() {
    let base = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    let me = std::env::current_exe().unwrap();
    let base_copy = base.path().join("sp_pref.exe");
    std::fs::copy(&me, &base_copy).unwrap();
    std::fs::copy(&me, other.path().join("sp_pref.exe")).unwrap();
    // base_cwd is not searched for a bare name, so the PATH copy wins even though an identically
    // named file sits in the current directory. `system_dirs` is empty here — this test is about
    // base_cwd vs PATH, not system-directory precedence.
    let got = find_in(
        std::path::Path::new("sp_pref"),
        base.path(),
        &no_system_dirs,
        Some(other.path().as_os_str()),
    )
    .unwrap()
    .expect("found");
    let want = other.path().join("sp_pref.exe");
    assert_eq!(got.canonicalize().unwrap(), want.canonicalize().unwrap());
    assert_ne!(got.canonicalize().unwrap(), base_copy.canonicalize().unwrap());
}
// ── real Windows system directories, end to end ─────────────────────────────────────
//
// The core ordering policy is pinned host-independently in `crate::lookup::lookup_tests` (it takes
// `system_dirs` as fabricated `PathBuf`s, by design, so it can run without Windows at all). These
// tests instead exercise the REAL `GetSystemDirectoryW`/`GetSystemWindowsDirectoryW` wiring in
// `windows_system_dirs` — the one part of this policy a cross-compile cannot validate, because
// `cargo xwin check`/`clippy` only prove the code TYPE-CHECKS for Windows, never that it runs
// correctly there. What a real runner catches here is a wrong Win32 return-value convention and
// `System32` not being where this crate assumes it is — plus, below, that the app directory
// really is excluded end to end, not merely absent from a doc comment.
//
// NOT `grow_wide_buffer`'s grow loop: `System32` and the Windows directory fit the initial
// 260-element buffer on every install, so the loop never runs and no test on any host reaches it.
// Its own `debug_assert!` and the `.max(buf.len() + 1)` that keeps it from spinning are what
// stand in for coverage there.
#[skuld::test]
fn windows_system_dirs_are_real_existing_directories() {
    let dirs = windows_system_dirs().unwrap();
    for dir in &dirs {
        assert!(dir.is_dir(), "{dir:?} is not a real, existing directory");
    }

    // Call each real Win32 accessor directly, not just the aggregate: the exact-list assertion
    // below needs their individual return values to compare `dirs` against, and asserting each is
    // `Ok` here — rather than folding that into the comparison — gives a query failure its own
    // specific message instead of surfacing as a generic list mismatch.
    let sys32 = get_system_directory_via(|buf| {
        // SAFETY: see `windows_system_dirs`'s own closures — identical contract.
        unsafe { GetSystemDirectoryW(buf) }
    });
    let win = get_system_windows_directory_via(|buf| {
        // SAFETY: see `windows_system_dirs`'s own closures — identical contract.
        unsafe { GetSystemWindowsDirectoryW(buf) }
    });
    assert!(
        sys32.is_ok(),
        "GetSystemDirectoryW should succeed under the test runner, got {sys32:?}"
    );
    assert!(
        win.is_ok(),
        "GetSystemWindowsDirectoryW should succeed under the test runner, got {win:?}"
    );
    let (sys32, win) = (sys32.unwrap(), win.unwrap());

    // The list is EXACTLY [System32, Windows dir], in that order, and nothing else. A
    // merely-`contains` assertion would pass even with a stray extra entry present; pinning
    // the full, exact list is what catches that.
    assert_eq!(
        dirs,
        vec![sys32, win],
        "expected exactly [System32, Windows dir], got {dirs:?}"
    );

    // The exact-list pin above only compares `dirs` against a second, independent pair of real
    // Win32 calls, so it cannot catch BOTH sides wrongly returning the app directory. Check
    // independently, against `current_exe()` directly: never the app directory (this crate treats
    // it as a planting vector and must not search it) — see also `the_app_directory_is_not_searched`
    // below, which proves this end to end through `find_with`.
    let app_dir = std::env::current_exe().unwrap().parent().unwrap().to_path_buf();
    assert!(
        !dirs.contains(&app_dir),
        "windows_system_dirs must never include the app directory {app_dir:?}, got {dirs:?}"
    );
}

/// Re-execs a child, never this runner, so the bogus environment reaches no other test.
///
/// Mutants: read `%SystemRoot%` or `%windir%` for the Windows directory.
#[skuld::test]
fn the_system_dirs_ignore_systemroot_and_windir() {
    let real = windows_system_dirs().unwrap();
    let bogus = tempfile::tempdir().unwrap();
    let mut cmd = crate::test_child::fixture_command(crate::test_child::fixture_path!(
        fixture_the_system_dirs_ignore_systemroot_and_windir
    ));
    cmd.env(FIXTURE_SYSTEM_DIRS_MARKER, std::process::id().to_string())
        .env(FIXTURE_SYSTEM_DIRS_EXPECTED, std::env::join_paths(&real).unwrap())
        .env("SystemRoot", bogus.path())
        .env("windir", bogus.path());
    crate::test_child::run_fixture_command(
        crate::test_child::fixture_path!(fixture_the_system_dirs_ignore_systemroot_and_windir),
        cmd,
    );
}

const FIXTURE_SYSTEM_DIRS_MARKER: &str = "COSCA_FIXTURE_SYSTEM_DIRS";
const FIXTURE_SYSTEM_DIRS_EXPECTED: &str = "COSCA_FIXTURE_SYSTEM_DIRS_EXPECTED";

/// The child half of [`the_system_dirs_ignore_systemroot_and_windir`].
#[skuld::test]
fn fixture_the_system_dirs_ignore_systemroot_and_windir() {
    if !crate::test_child::is_marked_fixture_reexec(FIXTURE_SYSTEM_DIRS_MARKER) {
        return; // picked up by an ordinary suite run
    }
    let expected: Vec<PathBuf> = std::env::split_paths(
        &std::env::var_os(FIXTURE_SYSTEM_DIRS_EXPECTED).expect("the driver sets the expectation"),
    )
    .collect();
    assert_eq!(
        expected.len(),
        2,
        "the driver passes System32 and the Windows directory"
    );
    for name in ["SystemRoot", "windir"] {
        let value = PathBuf::from(std::env::var_os(name).unwrap_or_else(|| panic!("the driver sets {name}")));
        assert!(
            !expected.contains(&value),
            "the bogus {name} {value:?} must differ from the real directories {expected:?}"
        );
    }
    assert_eq!(windows_system_dirs().unwrap(), expected);
}

/// A `GetSystemDirectoryW`/`GetSystemWindowsDirectoryW`-shaped call reporting failure (`0`, its only
/// "give up" signal — see `grow_wide_buffer`'s doc) is not silently dropped: `query_wide_dir`
/// propagates it as an `Err` naming which API failed. `windows_system_dirs` then fails the whole
/// resolution on that `Err` rather than dropping the directory and letting `PATH` shadow it — see
/// `windows_system_dirs`'s doc for why a silent drop would be a WIDENING this module treats as no
/// more acceptable than a deliberate one. No real Win32 failure is needed to exercise this:
/// `query_wide_dir` takes the Win32 call as a closure, so a fake one that always reports failure
/// exercises the exact propagation path `get_system_directory_via`/`get_system_windows_directory_via` rely
/// on, on any host that compiles this module.
#[skuld::test]
fn a_system_directory_query_failure_is_not_silently_dropped() {
    let err = query_wide_dir("GetSystemDirectoryW", |_buf| 0).unwrap_err();
    let msg = match err {
        Error::Io(e) => e.to_string(),
        other => panic!("expected Io, got {other:?}"),
    };
    assert!(
        msg.contains("GetSystemDirectoryW"),
        "the error should name which query failed: {msg:?}"
    );
}

/// [`get_system_directory_via`] is the exact function [`windows_system_dirs`] calls, through
/// [`windows_system_dirs_via`]'s `sys` parameter, for `System32` — the real host's
/// chain reaches it through no other path. Forcing failure HERE, rather than through a re-typed
/// `query_wide_dir("...", ...)` call, is what would catch `get_system_directory_via`/
/// `get_system_windows_directory_via` accidentally swapping which literal API name they hand to
/// `query_wide_dir`: asserting the OTHER api string is absent, not just that the right one is
/// present, is what makes a swap fail this test instead of silently passing it (both queries fail
/// identically, so a wrong name would still "contain an API name").
#[skuld::test]
fn get_system_directory_via_names_its_own_api_on_failure() {
    let err = get_system_directory_via(|_buf| 0).unwrap_err();
    let msg = match err {
        Error::Io(e) => e.to_string(),
        other => panic!("expected Io, got {other:?}"),
    };
    assert!(msg.contains("GetSystemDirectoryW"), "{msg:?}");
    assert!(!msg.contains("GetSystemWindowsDirectoryW"), "{msg:?}");
}

/// The [`get_system_windows_directory_via`] mirror of
/// [`get_system_directory_via_names_its_own_api_on_failure`] — see its doc.
#[skuld::test]
fn get_system_windows_directory_via_names_its_own_api_on_failure() {
    let err = get_system_windows_directory_via(|_buf| 0).unwrap_err();
    let msg = match err {
        Error::Io(e) => e.to_string(),
        other => panic!("expected Io, got {other:?}"),
    };
    assert!(msg.contains("GetSystemWindowsDirectoryW"), "{msg:?}");
    assert!(!msg.contains("GetSystemDirectoryW"), "{msg:?}");
}

/// [`find_with`] never queries [`Host::system_dirs`] for a `Located` name (one containing a
/// separator) or an absolute path, proven by a closure that PANICS if called at all, rather than one
/// that merely returns an error a search could recover from by falling through to the next step.
/// This is the windows_raw mirror of `a_located_name_still_resolves_when_the_system_dirs_query_fails`
/// in `crate::lookup::lookup_tests`, exercising the real Windows-specific plumbing
/// (`GetFullPathNameW` via `normalise_candidate`) rather than a fabricated stand-in.
///
/// This does NOT prove that [`find`] and the raw backend pass `&windows_system_dirs` LAZILY, rather
/// than calling `windows_system_dirs()` eagerly: that binding is covered by review, not by a test —
/// see `windows_system_dirs`'s doc for why no portable test can tell the two apart. This test
/// proves only that once inside `find_with`, a `system_dirs` closure is never invoked for either of
/// these two shapes.
#[skuld::test]
fn a_located_and_an_absolute_name_never_query_system_dirs() {
    let panics =
        || -> Result<Vec<PathBuf>, Error> { panic!("system_dirs must not be queried for a Located or absolute name") };
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("sp_via_located.exe");
    std::fs::write(&file, b"x").unwrap();

    // Located: the name contains a separator.
    let located = Path::new(".").join(file.file_name().unwrap());
    let got = find_in(&located, dir.path(), &panics, None).unwrap().expect("found");
    assert_eq!(got.canonicalize().unwrap(), file.canonicalize().unwrap());

    // Absolute.
    let got = find_in(&file, dir.path(), &panics, None).unwrap().expect("found");
    assert_eq!(got.canonicalize().unwrap(), file.canonicalize().unwrap());
}

/// A bare name's resolution error names `GetSystemDirectoryW` when that is the query that fails,
/// through the real chain: [`find_with`] fed [`windows_system_dirs_via`] itself, the exact function `windows_system_dirs` calls, with
/// only its `sys` closure replaced and `win` left real. Unlike
/// `get_system_directory_via_names_its_own_api_on_failure`, which calls
/// [`get_system_directory_via`] directly, this proves the naming survives `windows_system_dirs_via`'s
/// own pairing of closure to api-string too, not just `query_wide_dir`'s. A matching file is planted
/// on `PATH`, so a pass here could only come from swallowing the failure and falling through to it.
#[skuld::test]
fn a_bare_name_names_get_system_directory_w_when_the_system_query_fails() {
    let pathdir = tempfile::tempdir().unwrap();
    std::fs::write(pathdir.path().join("sp_sysfail.exe"), b"x").unwrap();
    let cwd = tempfile::tempdir().unwrap();
    let system_dirs_fn = || {
        windows_system_dirs_via(
            |_buf| 0,
            |buf| {
                // SAFETY: see `windows_system_dirs`'s own closures — identical contract.
                unsafe { GetSystemWindowsDirectoryW(buf) }
            },
        )
    };
    let err = find_in(
        Path::new("sp_sysfail"),
        cwd.path(),
        &system_dirs_fn,
        Some(pathdir.path().as_os_str()),
    )
    .unwrap_err();
    let msg = match err {
        Error::Io(e) => e.to_string(),
        other => panic!("expected Io, got {other:?}"),
    };
    assert!(msg.contains("GetSystemDirectoryW"), "{msg:?}");
    assert!(!msg.contains("GetSystemWindowsDirectoryW"), "{msg:?}");
}

/// The [`a_bare_name_names_get_system_directory_w_when_the_system_query_fails`] mirror, with `win`
/// forced to fail and `sys` left real — see its doc.
#[skuld::test]
fn a_bare_name_names_get_system_windows_directory_w_when_the_system_windows_query_fails() {
    let pathdir = tempfile::tempdir().unwrap();
    std::fs::write(pathdir.path().join("sp_winfail.exe"), b"x").unwrap();
    let cwd = tempfile::tempdir().unwrap();
    let system_dirs_fn = || {
        windows_system_dirs_via(
            |buf| {
                // SAFETY: see `windows_system_dirs`'s own closures — identical contract.
                unsafe { GetSystemDirectoryW(buf) }
            },
            |_buf| 0,
        )
    };
    let err = find_in(
        Path::new("sp_winfail"),
        cwd.path(),
        &system_dirs_fn,
        Some(pathdir.path().as_os_str()),
    )
    .unwrap_err();
    let msg = match err {
        Error::Io(e) => e.to_string(),
        other => panic!("expected Io, got {other:?}"),
    };
    assert!(msg.contains("GetSystemWindowsDirectoryW"), "{msg:?}");
    assert!(!msg.contains("GetSystemDirectoryW"), "{msg:?}");
}

/// [`query_wide_dir`] wraps the Win32 failure through [`crate::error::io_context`] rather than a
/// hand-rolled message, specifically so the original `std::io::Error` — and its `raw_os_error()` —
/// stays reachable down the `Error::Io`'s `source()` chain, where `first_os_code` finds it, as
/// `crate::error_tests::io_context_keeps_the_os_error_as_its_source` pins for `io_context` itself.
/// This test pins that the SAME guarantee survives all the way through `get_system_directory_via`,
/// not just through `io_context` in isolation: a caller catching a specific OS error code (e.g. to
/// distinguish "access denied" from "not found") must still be able to, after this wrap.
#[skuld::test]
fn get_system_directory_via_keeps_the_os_error_reachable() {
    // ERROR_INVALID_PARAMETER
    let code: u32 = 87;
    // SAFETY: `SetLastError` only writes the calling thread's last-error slot.
    unsafe { windows::Win32::Foundation::SetLastError(windows::Win32::Foundation::WIN32_ERROR(code)) };
    let err = get_system_directory_via(|_buf| 0).unwrap_err();
    assert!(matches!(err, Error::Io(_)), "expected Io, got {err:?}");
    assert_eq!(crate::error::first_os_code(&err), Some(code as i32), "{err:?}");
}

/// A copy of this test binary planted directly in the app directory
/// (`std::env::current_exe()`'s parent), under a name unique per call. Built on
/// [`tempfile::NamedTempFile`] rather than a hand-picked name: `tempfile_in` creates the file
/// atomically (`O_EXCL`-equivalent) with a random name, so two of these racing in the same
/// directory — two `cargo nextest run` test-binary processes sharing one `target/.../deps`
/// build-output directory (default-feature and `--features tokio` builds, or overlapping CI jobs)
/// — can never collide on a name or on each other's copy/delete, and a copy that fails partway or
/// a test that panics mid-body still gets cleaned up by the same `Drop`.
struct PlantedInAppDir(tempfile::NamedTempFile);

impl PlantedInAppDir {
    fn new(prefix: &str) -> Self {
        let app_dir = std::env::current_exe().unwrap().parent().unwrap().to_path_buf();
        let mut file = tempfile::Builder::new()
            .prefix(prefix)
            .suffix(".exe")
            .tempfile_in(&app_dir)
            .unwrap();
        let mut src = std::fs::File::open(std::env::current_exe().unwrap()).unwrap();
        std::io::copy(&mut src, file.as_file_mut()).unwrap();
        PlantedInAppDir(file)
    }

    fn dir(&self) -> PathBuf {
        self.0.path().parent().unwrap().to_path_buf()
    }

    fn file_stem(&self) -> String {
        self.0.path().file_stem().unwrap().to_str().unwrap().to_owned()
    }
}

/// The app directory — the directory THIS test binary's own image loaded from — is not searched
/// for a bare name (see `crate::lookup::ResolveInput::system_dirs`'s doc for why), even though
/// `CreateProcessW`'s own NULL-`lpApplicationName` search visits it first. A copy of this very
/// test binary is planted directly in `current_exe()`'s parent under a name that exists nowhere
/// else — not on the `PATH` passed below, not in System32 or the Windows directory — so any
/// resolution of it could only have come from the app directory.
///
/// Control A and the final miss pass an explicit empty-tempdir `PATH` rather than `None`, so the
/// `PATH` step still runs (an empty `PATH` step and a skipped one are the same outcome here, but
/// exercising the real step is the more faithful test). It must be an EMPTY tempdir, not the real
/// ambient `PATH` this process was launched with: cargo and nextest put the `target/.../deps`
/// directory itself, where the planted file lives, on the ambient `PATH` on Windows (it is the
/// dylib search path), which would let an accidentally-real `PATH` satisfy the search on its own
/// and mask a regression in the app-directory step. (`find_with` never reads the ambient `PATH`
/// itself — this is about not accidentally FEEDING it to it.)
/// Control B deliberately puts the app directory ON that `PATH` instead, the one place in this
/// test it is supposed to be found.
#[skuld::test]
fn the_app_directory_is_not_searched() {
    let planted = PlantedInAppDir::new("sp_appdir_decoy");
    let name = planted.file_stem();
    let base = tempfile::tempdir().unwrap();
    let empty_path = tempfile::tempdir().unwrap();

    // Positive control A, with a fabricated `system_dirs`: the decoy DOES resolve when its
    // own directory is listed in `system_dirs` — proving a miss below is really about the app
    // directory being excluded, not an unrelated naming, extension or plumbing mistake that would
    // make the decoy unresolvable everywhere.
    let app_dir_fn = || -> Result<Vec<PathBuf>, Error> { Ok(vec![planted.dir()]) };
    let with_app_dir_searched = find_in(
        Path::new(&name),
        base.path(),
        &app_dir_fn,
        Some(empty_path.path().as_os_str()),
    );
    assert_eq!(
        with_app_dir_searched.unwrap().expect("found").canonicalize().unwrap(),
        planted.0.path().canonicalize().unwrap()
    );

    // Positive control B, with the REAL `windows_system_dirs`: the decoy DOES resolve when its
    // directory is on `PATH` instead. Control A alone would still pass if the real system
    // directories made the search miss unconditionally — this rules that out by proving the real
    // plumbing can find the decoy when nothing excludes it, before the miss below claims that a
    // specific exclusion is why it fails.
    let app_dir_as_path = planted.dir().into_os_string();
    let with_app_dir_on_path = find_in(
        Path::new(&name),
        base.path(),
        &windows_system_dirs,
        Some(app_dir_as_path.as_os_str()),
    );
    assert_eq!(
        with_app_dir_on_path.unwrap().expect("found").canonicalize().unwrap(),
        planted.0.path().canonicalize().unwrap()
    );

    // The real system directories again, this time with the app directory excluded as it is in
    // production: `find` passes `windows_system_dirs`, which — this test's whole
    // point — never includes the app directory, and the app directory is not on `PATH` either.
    let got = find_in(
        Path::new(&name),
        base.path(),
        &windows_system_dirs,
        Some(empty_path.path().as_os_str()),
    );
    assert_eq!(got.unwrap(), None);
}

#[skuld::test]
fn resolve_finds_a_real_system32_binary_through_system_dirs() {
    // `notepad.exe` ships in `System32` on every supported Windows version and is not normally on
    // a dev machine's `PATH`, so successfully resolving the BARE name "notepad" with an empty
    // `PATH` can only have come from `system_dirs` — proving the real wiring end to end, not just
    // that `windows_system_dirs()` returns plausible-looking paths.
    let cwd = tempfile::tempdir().unwrap();
    let got = find_in(std::path::Path::new("notepad"), cwd.path(), &windows_system_dirs, None)
        .unwrap()
        .expect("found");
    assert!(got.to_string_lossy().to_lowercase().contains("system32"), "{got:?}");
}

/// The lookup searches the environment it is given, not a fresh read of this process's.
#[skuld::test]
fn resolution_searches_the_given_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::copy(std::env::current_exe().unwrap(), dir.path().join("sp_snapshot.exe")).unwrap();
    let child = EnvSnapshot::from_pairs([("PATH", dir.path())]).unwrap();
    let got = find_real(Path::new("sp_snapshot"), None, &child).unwrap().unwrap();
    assert_eq!(
        got.canonicalize().unwrap(),
        dir.path().join("sp_snapshot.exe").canonicalize().unwrap()
    );
}

// `absolutise_exact_on`: the `raw_executable()` contract ──────
//
// The cwd is stated: `absolutise_exact_on` reads this process's cwd only through its reader, so
// these need no real directory and run on any Windows runner.

/// `absolutise_exact_on` with `cwd` as this process's cwd and no drive's own directory set.
fn exact_on(program: &Path, cwd: &str) -> Result<PathBuf, Error> {
    let cwd = PathBuf::from(cwd);
    absolutise_exact_on(program, || Ok(cwd), |_| Ok(None)).map(|c| c.path)
}

/// `absolutise_exact_on` that fails the test if it reads any cwd.
fn exact_reading_nothing(program: &Path) -> Result<PathBuf, Error> {
    absolutise_exact_on(
        program,
        || panic!("must not read the process cwd"),
        |_| panic!("must not read a drive's directory"),
    )
    .map(|c| c.path)
}

/// The core promise: ABSOLUTE, but completed rather than searched.
///
/// A bare name must come back as the calling process's current directory joined with that name —
/// which is what `CreateProcessW` would do with the same partial `lpApplicationName`. Kills
/// "replace the body with a passthrough".
#[skuld::test]
fn absolutise_exact_completes_a_bare_name_against_the_processes_cwd() {
    let got = exact_on(Path::new("tool"), r"C:\base").unwrap();
    assert_eq!(got, PathBuf::from(r"C:\base\tool"), "{got:?}");
    assert!(got.is_absolute());
}

/// No extension is invented. `executable("tool")` would look for `tool.exe`; this must not.
#[skuld::test]
fn absolutise_exact_never_appends_an_extension() {
    let got = exact_on(Path::new("tool"), r"C:\base").unwrap();
    assert_eq!(got.file_name().unwrap(), std::ffi::OsStr::new("tool"), "{got:?}");
}

/// No existence check — the file need not exist, per `GetFullPathNameW`'s own contract. A
/// `NotFound` here would mean the resolver was used instead.
#[skuld::test]
fn absolutise_exact_succeeds_for_a_file_that_does_not_exist() {
    let dir = tempfile::tempdir().unwrap();
    let got = exact_on(Path::new("no-such-file-983471.tmp"), dir.path().to_str().unwrap()).unwrap();
    assert!(got.is_absolute(), "{got:?}");
    assert!(!got.exists(), "the probe name must genuinely not exist: {got:?}");
}

/// An already-absolute path is returned as itself, not re-rooted, and reads no cwd.
#[skuld::test]
fn absolutise_exact_leaves_an_absolute_path_absolute() {
    let me = std::env::current_exe().unwrap();
    assert_eq!(exact_reading_nothing(&me).unwrap(), me);
}

/// Empty fails closed: an empty `lpApplicationName` is a pointer to a lone NUL rather than the
/// NULL pointer, and whether `CreateProcessW` treats those alike is undocumented.
#[skuld::test]
fn absolutise_exact_refuses_an_empty_program() {
    match exact_reading_nothing(Path::new("")) {
        Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::InvalidInput => {}
        other => panic!("an empty program must be Io(InvalidInput), got {other:?}"),
    }
}

/// Kills dropping EITHER of the two shape checks (see `check_exact` and `complete_exact`):
/// `C:\t\.` needs the pre-check, while `C:\t\...` and `C:\t\. ` (one trailing space) name no file
/// only after normalisation and need the post-check.
#[skuld::test]
fn absolutise_exact_refuses_a_program_that_names_no_file() {
    for n in [
        r"C:\t\dir\",
        r"C:\t\.",
        r"C:\t\..",
        ".",
        "..",
        r"C:\",
        "C:",
        r"C:\t\...",
        r"C:\t\. ",
    ] {
        match exact_on(Path::new(n), r"C:\base") {
            Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::InvalidInput => {}
            other => panic!("{n:?} names no file and must be Io(InvalidInput), got {other:?}"),
        }
    }
}

/// An INTERIOR NUL fails closed. `PCWSTR` stops at the first NUL, so without this check
/// `raw_executable("C:\\a\\b.exe\0junk")` would silently become `C:\a\b.exe` — a different file
/// than the caller named.
///
/// Note the empty-path guard alone does NOT catch this: the `OsStr` is non-empty.
#[skuld::test]
fn absolutise_exact_refuses_an_interior_nul() {
    use std::os::windows::ffi::OsStringExt;
    for units in [vec![0u16], "a.exe\0b".encode_utf16().collect::<Vec<u16>>()] {
        let p = std::ffi::OsString::from_wide(&units);
        match exact_reading_nothing(Path::new(&p)) {
            Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::InvalidInput => {}
            other => panic!("an interior NUL must be Io(InvalidInput), not truncated: {p:?}, got {other:?}"),
        }
    }
}

/// Kills moving `check_exact`'s NUL check below its shape check (see its comment): `x` + NUL + `\`
/// must be blamed on the NUL.
#[skuld::test]
fn absolutise_exact_reports_an_interior_nul_ahead_of_the_shape() {
    use std::os::windows::ffi::OsStringExt;
    let p = std::ffi::OsString::from_wide(&"x\0\\".encode_utf16().collect::<Vec<u16>>());
    match exact_reading_nothing(Path::new(&p)) {
        Err(Error::Io(e)) => {
            assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput, "{e:?}");
            assert!(e.to_string().contains("embedded NUL"), "the NUL must be named: {e}");
        }
        other => panic!("expected Io(InvalidInput), got {other:?}"),
    }
}
