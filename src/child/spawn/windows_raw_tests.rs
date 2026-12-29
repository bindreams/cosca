//! Unit tests for the Windows spawn's choice of program ([`super::target`]) and command-line builder
//! ([`super::raw_program_and_line`]), which decide what a malformed program token or argument is
//! BLAMED on, and for the refusals `spawn` makes before `CreateProcessW`.

use super::*;
use crate::command::Command;
use crate::error::Error;
use crate::test_child::{expect_io, Console};
use std::ffi::{OsStr, OsString};
use std::os::windows::ffi::OsStringExt;

/// A token carrying an interior NUL — `PCWSTR` truncates at it, so `prefix` is what Win32 acts on.
fn nul_between(prefix: &str, suffix: &str) -> OsString {
    OsString::from_wide(
        &prefix
            .encode_utf16()
            .chain([0])
            .chain(suffix.encode_utf16())
            .collect::<Vec<u16>>(),
    )
}

/// The name was accepted and searched, and nothing matched: the spawn's miss.
fn assert_not_found<T: std::fmt::Debug>(name: &str, got: Result<T, Error>) {
    expect_io(&got.expect_err(name), std::io::ErrorKind::NotFound, name);
}

/// Every way a caller can name a program, in one place: [`target`] reads `executable()` or
/// `raw_executable()` when set and otherwise the argv[0] / command-line first token, so each arm
/// needs its own leg.
fn commands_with_token(token: &OsString) -> Vec<(&'static str, Command)> {
    let mut by_argv = crate::test_child::command(Console::Hidden);
    by_argv.args([token.clone()]);

    // argv[0] is deliberately clean and DIFFERENT from `token`: with the probe in both fields a
    // passing leg would not say which one the gate read.
    let mut by_executable = crate::test_child::command(Console::Hidden);
    by_executable.executable(token).args(["ordinary.exe"]);

    let mut by_raw_executable = crate::test_child::command(Console::Hidden);
    by_raw_executable.raw_executable(token).args(["ordinary.exe"]);

    let mut by_commandline = crate::test_child::command(Console::Hidden);
    let mut line = OsString::from("\"");
    line.push(token);
    line.push("\" --flag");
    by_commandline.commandline(line);

    vec![
        ("argv[0]", by_argv),
        ("executable()", by_executable),
        ("raw_executable()", by_raw_executable),
        ("commandline()", by_commandline),
    ]
}

/// `C:\tools\setup` + NUL + `.bat`. Win32 truncates it to `C:\tools\setup`, which is no batch file
/// at all, so the refusal may not blame CVE-2024-24576 — the caller would be sent to audit a vector
/// they do not carry, over a token that launches a program they did not name.
#[skuld::test]
fn a_nul_before_a_batch_extension_is_diagnosed_as_a_nul_not_a_batch_refusal() {
    let token = nul_between(r"C:\tools\setup", ".bat");
    for (via, c) in commands_with_token(&token) {
        let refused = image(&c).expect_err(via);
        let msg = expect_io(&refused, std::io::ErrorKind::InvalidInput, via).to_string();
        assert!(
            !msg.contains('\0'),
            "{via}: the refusal must not carry a raw NUL into logs: {msg:?}"
        );
    }
}

/// A NUL in the program token is blamed on the program, as every spawn route blames it. A message
/// naming the environment would send the caller to audit `env()` over a defect in `args()` or
/// `executable()`.
#[skuld::test]
fn a_nul_in_the_program_token_is_not_blamed_on_the_environment() {
    let token = nul_between("setup.bat", "junk");
    for (via, c) in commands_with_token(&token) {
        let refused = image(&c).expect_err(via);
        let msg = expect_io(&refused, std::io::ErrorKind::InvalidInput, via).to_string();
        assert!(
            msg.contains("program path"),
            "{via}: must name the program path, got {msg}"
        );
        assert!(
            !msg.contains("environment"),
            "{via}: a program token is not the environment, got {msg}"
        );
    }
}

/// A NUL in a middle argv element must name WHICH element. By the time `CreateProcessW` reads it
/// the command line is one joined string, so an unindexed label leaves the caller to bisect
/// `args([..])` by hand — and `args(["a", "b\0c", "d"])` would name no element at all.
#[skuld::test]
fn a_nul_in_an_argument_is_blamed_on_its_index() {
    let mut c = crate::test_child::command(Console::Hidden);
    c.args([OsString::from("a"), nul_between("b", "c"), OsString::from("d")]);
    let refused = super::raw_program_and_line(&c).map(drop).expect_err("argv");
    let msg = expect_io(&refused, std::io::ErrorKind::InvalidInput, "argv").to_string();
    assert!(msg.contains("argument 1"), "must name the offending element, got {msg}");
}

// ===== `lpApplicationName` is never NULL =====

/// Mutant: `no_program` answers "no program specified" for every input.
#[skuld::test]
fn target_refuses_a_command_with_no_program() {
    let empty = crate::test_child::command(Console::Hidden);
    let mut no_argv = crate::test_child::command(Console::Hidden);
    no_argv.args(Vec::<OsString>::new());
    let mut blank_line = crate::test_child::command(Console::Hidden);
    blank_line.commandline("");
    let mut whitespace_line = crate::test_child::command(Console::Hidden);
    whitespace_line.commandline("   ");
    let blank = "empty or whitespace-only command line with no executable() set";
    for (what, cmd, said) in [
        ("no input", empty, "no program specified"),
        ("an empty argv", no_argv, "empty argv"),
        ("an empty command line", blank_line, blank),
        ("a whitespace-only command line", whitespace_line, blank),
    ] {
        match target(&cmd, &spawn_env(&cmd).unwrap()) {
            Err(Error::Io(e)) => {
                assert_eq!(e.kind(), std::io::ErrorKind::Other, "{what}: {e}");
                assert_eq!(e.to_string(), said, "{what}");
            }
            other => panic!("{what}: no program must be refused, got {other:?}"),
        }
    }
}

/// The control: `executable()` names the image whatever the command line holds.
///
/// Mutant: `target` refuses a command with no program token before it reads `executable()`.
#[skuld::test]
fn target_takes_an_executable_with_a_blank_command_line() {
    let exe = std::env::current_exe().unwrap();
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.executable(exe.clone());
    cmd.commandline("");
    let got = target(&cmd, &spawn_env(&cmd).unwrap()).expect("executable() names the image");
    assert_eq!(got.file, exe);
}

/// `cmd`'s [`SpawnEnv`] where this process's block is `entries`.
fn env_over(cmd: &Command, entries: &[&str]) -> SpawnEnv {
    let block = entries
        .iter()
        .flat_map(|e| e.encode_utf16().chain([0]))
        .chain([0])
        .collect();
    spawn_env_over(cmd, block, || Ok(PathBuf::from(EXACT_CWD))).unwrap()
}

/// The entries of the block a spawn hands its child.
fn block_entries(env: &SpawnEnv) -> Vec<String> {
    let block = String::from_utf16(&env.block).unwrap();
    block
        .strip_suffix("\0\0")
        .unwrap()
        .split('\0')
        .map(str::to_owned)
        .collect()
}

/// A child whose environment nothing changes gets the block as it was read, an entry with no `=` included.
///
/// Mutant: the block is always built from the variables read.
#[skuld::test]
fn an_unchanged_child_gets_the_block_as_it_was_read() {
    let cmd = crate::test_child::command(Console::Hidden);
    let entries = ["Path=a", "JUNK", "PATH=b", r"=C:=C:\x"];
    assert_eq!(block_entries(&env_over(&cmd, &entries)), entries);
}

/// A contained root's child gets the marker, also through `env_clear`, and every other entry as it was; the
/// `PATH` searched is the first, which the child reads.
///
/// Mutants: the marker goes before the calls; adding it merges a duplicated name.
#[skuld::test]
fn a_contained_roots_child_gets_the_marker_after_the_calls_and_every_entry() {
    let entries = ["Path=a", "zz=1", "PATH=b"];
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.contain();
    let env = env_over(&cmd, &entries);
    assert_eq!(
        block_entries(&env),
        ["Path=a", "zz=1", "PATH=b", "__COSCA_GROUP_ROOT=1"]
    );
    assert_eq!(env.child.get("PATH"), Some(OsStr::new("a")));
    cmd.env_clear().env("A", "1");
    assert_eq!(
        block_entries(&env_over(&cmd, &entries)),
        ["A=1", "__COSCA_GROUP_ROOT=1"]
    );
}

/// A nested contained spawn's child has the marker in its block when the spawn marks, also through
/// `env_clear`, and does not when it is opaque, also with no environment calls. A spawn with no environment
/// calls that finds the marker as it would leave it hands the block on as read, an entry with no `=`
/// included. Every other variable stays as it was, a name held twice included. An uncontained spawn's child
/// has what the calls leave.
///
/// Mutants: a nested spawn that marks has its block rebuilt; it leaves the marker cleared, or with another
/// value; an opaque one with no calls is handed the block as it was read, or has it rebuilt with no marker to
/// remove; an uncontained one with calls is handed the block as it was read, or sets the marker again.
#[skuld::test]
fn a_nested_spawns_block_has_the_marker_exactly_when_it_marks() {
    const MARKER: &str = "__COSCA_GROUP_ROOT=1";
    let entries = ["Path=a", "JUNK", MARKER, "zz=1", "PATH=b"];
    let unmarked = ["Path=a", "JUNK", "PATH=b"];
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.contain();
    assert_eq!(block_entries(&env_over(&cmd, &entries)), entries);
    assert_eq!(
        block_entries(&env_over(&cmd, &["__COSCA_GROUP_ROOT=0", "zz=1"])),
        [MARKER, "zz=1"]
    );
    cmd.nesting(crate::containment::Nesting::Opaque);
    assert_eq!(block_entries(&env_over(&cmd, &entries)), ["Path=a", "zz=1", "PATH=b"]);
    assert_eq!(block_entries(&env_over(&cmd, &unmarked)), unmarked);
    cmd.nesting(crate::containment::Nesting::Mark).env_clear().env("A", "1");
    assert_eq!(block_entries(&env_over(&cmd, &entries)), ["A=1", MARKER]);

    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.env_clear().env("A", "1");
    assert_eq!(block_entries(&env_over(&cmd, &entries)), ["A=1"]);
}

// `target`: the Search/Exact distinction, at the one site that applies it ────────────
//
// These run on the Windows CI runner rather than the host, because `target` is inside the
// `cfg(windows)` spawn — the `Exact` arm touches no Win32 API, but it cannot be compiled
// off Windows to be reached.

/// [`target`]'s image, against the environment a spawn of `cmd` would read.
fn image(cmd: &Command) -> Result<PathBuf, Error> {
    Ok(target(cmd, &spawn_env(cmd)?)?.file)
}

/// [`target`]'s image with this process's cwd read as `process_cwd`.
fn image_on(cmd: &Command, process_cwd: &Path) -> Result<PathBuf, Error> {
    let env = spawn_env_with(cmd, || Ok(process_cwd.to_path_buf()))?;
    Ok(target(cmd, &env)?.file)
}

const EXACT_CWD: &str = r"C:\cosca-process-cwd";

#[skuld::test]
fn target_completes_an_exact_program_without_searching_it() {
    // The contract in one assertion: a BARE name, which `executable()` would look up on PATH and
    // append `.exe` to, is only completed against this process's cwd, as the loader would.
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.raw_executable("tool").args(["tool"]);
    let image = image_on(&cmd, Path::new(EXACT_CWD)).expect("an exact program is never searched, so it cannot miss");
    assert_eq!(image, Path::new(r"C:\cosca-process-cwd\tool"));
}

/// The file [`fixture_load_exact_probe`] loads by relative name: a copy of this test binary.
const PROBE: &str = "cosca_exact_cwd_probe.exe";
const FIXTURE_LOAD_EXACT_PROBE_TEST: &str = "child::spawn::windows_raw::windows_raw_tests::fixture_load_exact_probe";
/// The `current_dir()` [`fixture_load_exact_probe`] gives [`PROBE`]. Its presence also marks a
/// deliberate re-exec rather than an ordinary suite run.
const FIXTURE_LOAD_EXACT_PROBE_ENV: &str = "COSCA_FIXTURE_LOAD_EXACT_PROBE_CURRENT_DIR";
/// [`fixture_load_exact_probe`]'s exit codes.
const LOADED: i32 = 0;
const FILE_NOT_FOUND: i32 = 20;
const OTHER_FAILURE: i32 = 21;

/// Inert in an ordinary suite run. Re-executed with [`FIXTURE_LOAD_EXACT_PROBE_ENV`] set, it
/// spawns `raw_executable(PROBE)` with that `current_dir()` from whatever cwd its spawner gave it,
/// and exits with [`LOADED`], [`FILE_NOT_FOUND`] or [`OTHER_FAILURE`]. The spawner sets the cwd,
/// so no process in the test moves its own.
#[skuld::test]
fn fixture_load_exact_probe() {
    let Some(current_dir) = std::env::var_os(FIXTURE_LOAD_EXACT_PROBE_ENV) else {
        return;
    };
    let mut c = crate::test_child::command(Console::Hidden);
    // A filter that matches nothing, so the probe exits 0 without running a test.
    c.raw_executable(PROBE)
        .args([PROBE, "--exact", "__cosca_no_such_test__"])
        .current_dir(current_dir);
    crate::test_reexec::scrub_env(|var| _ = c.env_remove(var));
    c.stdout(crate::stdio::Stdio::null()).expect("stdout null");
    c.stderr(crate::stdio::Stdio::null()).expect("stderr null");
    let image = image(&c).expect("target");
    assert!(image.is_absolute() && image.ends_with(PROBE), "{image:?}");
    let not_found = windows::Win32::Foundation::ERROR_FILE_NOT_FOUND;
    let code = match c.spawn() {
        Ok(child) if child.wait().expect("wait").success() => LOADED,
        Err(Error::Io(e)) if e.raw_os_error() == Some(not_found.0 as i32) => FILE_NOT_FOUND,
        _ => OTHER_FAILURE,
    };
    std::process::exit(code);
}

/// [`fixture_load_exact_probe`]'s exit code when run with `process_cwd` as its cwd.
fn load_exact_probe(process_cwd: &Path, current_dir: &Path) -> Option<i32> {
    let mut c = crate::test_child::command(Console::Hidden);
    c.executable(std::env::current_exe().expect("current_exe"))
        .args(crate::test_child::fixture_argv(FIXTURE_LOAD_EXACT_PROBE_TEST))
        .env(FIXTURE_LOAD_EXACT_PROBE_ENV, current_dir)
        .current_dir(process_cwd);
    crate::test_reexec::scrub_env(|var| _ = c.env_remove(var));
    // The runner (libtest-mimic, under skuld) prints its test lines and summary to fd 1, and skuld
    // its start line to fd 2.
    c.stdout(crate::stdio::Stdio::null()).expect("stdout null");
    c.stderr(crate::stdio::Stdio::null()).expect("stderr null");
    c.spawn().expect("spawn the fixture").wait().expect("wait").code()
}

/// A relative `Exact` image loads from the child's directory: `current_dir()`, whatever this
/// process's cwd is. The Windows counterpart of the POSIX
/// `a_bare_exact_name_loads_the_file_in_the_childs_cwd_not_one_on_path`.
///
/// Mutant: the image is completed against this process's cwd.
#[skuld::test]
fn an_exact_image_is_loaded_from_current_dir_not_the_process_cwd() {
    let (with, without) = (
        tempfile::tempdir().expect("tempdir"),
        tempfile::tempdir().expect("tempdir"),
    );
    std::fs::copy(std::env::current_exe().expect("current_exe"), with.path().join(PROBE)).expect("copy");
    assert_eq!(load_exact_probe(without.path(), with.path()), Some(LOADED));
    assert_eq!(
        load_exact_probe(with.path(), without.path()),
        Some(FILE_NOT_FOUND),
        "the process cwd holds the image but current_dir() does not"
    );
}

#[skuld::test]
fn target_resolves_a_search_program_to_an_absolute_path() {
    // The other half, so the test pair proves a DIFFERENCE rather than one arm in isolation:
    // the same bare name through `executable()` is resolved and absolute. `cmd` is chosen because
    // it lives in the System32 directory the bare-name search visits on any Windows host.
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.executable("cmd").args(["cmd"]);
    let image = image(&cmd).expect("cmd resolves on any Windows host");
    assert!(
        image.is_absolute(),
        "a Search program must be absolute by the time the backend sees it, got {image:?}"
    );
    assert_ne!(image, Path::new("cmd"), "it must actually have been resolved");
}

#[skuld::test]
fn target_rejects_an_empty_exact_program() {
    // An empty `lpApplicationName` is a pointer to a lone NUL, not the NULL pointer, and whether
    // CreateProcessW treats the two alike is undocumented. Fail closed rather than find out.
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.raw_executable("").args(["tool"]);
    let what = "an empty exact program";
    expect_io(&image(&cmd).expect_err(what), std::io::ErrorKind::InvalidInput, what);
}

/// End to end, a name that names no file is the `InvalidInput` that `raw_executable()` and
/// `executable()` document.
#[skuld::test]
fn a_spawn_of_a_program_that_names_no_file_is_invalid_input() {
    for n in [r"C:\t\dir\", ".", "..", "C:", r"x\.."] {
        let mut exact = crate::test_child::command(Console::Hidden);
        exact.raw_executable(n).args(["tool"]);
        let mut search = crate::test_child::command(Console::Hidden);
        search.executable(n).args(["tool"]);
        for (via, mut c) in [("raw_executable", exact), ("executable", search)] {
            let what = format!("{via}({n:?}), which names no file");
            let refused = c.spawn().map(drop).expect_err(&what);
            expect_io(&refused, std::io::ErrorKind::InvalidInput, &what);
        }
    }
}

#[skuld::test]
fn target_rejects_an_exact_program_that_names_no_file() {
    // The `Exact` arm passes the path through untouched, so a directory would reach
    // `lpApplicationName` verbatim. `CreateProcessW` would refuse it anyway, but as an OS error
    // after the spawn is under way; refusing here makes it `InvalidInput`, as on the elevated
    // sink. `C:\t\...` and `C:\t\. ` (one trailing space) name no file only after Win32
    // normalisation, so they pin the post-check.
    for n in [r"C:\t\dir\", r"C:\t\.", ".", "..", "C:", r"C:\t\...", r"C:\t\. "] {
        let mut cmd = crate::test_child::command(Console::Hidden);
        cmd.raw_executable(n).args(["tool"]);
        let what = format!("{n:?}, which names no file");
        expect_io(&image(&cmd).expect_err(&what), std::io::ErrorKind::InvalidInput, &what);
    }
}

#[skuld::test]
fn target_completes_an_exact_program_as_the_loader_does() {
    // Completed by `GetFullPathNameW`'s rules, which the loader applies to `lpApplicationName`:
    // the trailing dot goes, as it would there.
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.raw_executable(r"t\tool.").args(["tool"]);
    assert_eq!(
        image_on(&cmd, Path::new(EXACT_CWD)).unwrap(),
        Path::new(r"C:\cosca-process-cwd\t\tool")
    );
}

/// Negative control: a name that merely contains `.bat` loads, completed.
#[skuld::test]
fn target_completes_an_exact_program_that_is_not_a_batch_file() {
    for n in ["setup.exe", "setup.bat.exe"] {
        let mut cmd = crate::test_child::command(Console::Hidden);
        cmd.raw_executable(n).args(["tool"]);
        assert_eq!(
            image_on(&cmd, Path::new(EXACT_CWD)).unwrap(),
            Path::new(EXACT_CWD).join(n)
        );
    }
}

#[skuld::test]
fn target_falls_back_to_the_program_token_when_no_executable_is_set() {
    // Neither setter was called, so `lpApplicationName` would be NULL without
    // this fallback — and a NULL makes CreateProcessW search, including the calling process's cwd.
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.args(["cmd", "/C", "exit 0"]);
    let image = image(&cmd).expect("argv[0] resolves");
    assert!(image.is_absolute(), "the fallback must resolve too, got {image:?}");
}

// `program_token`: which string is the program when `executable()` is unset =====

/// The argv arm reads `argv.first()`. Probes put the batch name FIRST with clean names after it,
/// and a clean name first with a batch name after it — a lone element cannot tell `first()` from
/// `last()` or from "any".
#[skuld::test]
fn program_token_reads_the_first_argv_element() {
    let mut refused = crate::test_child::command(Console::Hidden);
    refused.args(["x.bat", "ordinary.exe", "tail.exe"]);
    assert_eq!(program_token(&refused), Some(PathBuf::from("x.bat")));

    let mut allowed = crate::test_child::command(Console::Hidden);
    allowed.args(["ordinary.exe", "x.bat", "y.cmd"]);
    assert_eq!(program_token(&allowed), Some(PathBuf::from("ordinary.exe")));
}

/// The command-line arm reads `first_token_wide` — different extraction code from the argv arm,
/// with quoting of its own.
#[skuld::test]
fn program_token_reads_the_first_command_line_token() {
    for (line, token) in [
        ("x.bat --flag", "x.bat"),
        (r#""C:\dir with space\x.bat" --flag"#, r"C:\dir with space\x.bat"),
        (r"\\srv\x.bat\.. & calc", r"\\srv\x.bat\.."),
    ] {
        let mut c = crate::test_child::command(Console::Hidden);
        c.commandline(line);
        assert_eq!(program_token(&c), Some(PathBuf::from(token)), "{line:?}");
    }

    let mut allowed = crate::test_child::command(Console::Hidden);
    allowed.commandline(r#"ordinary.exe x.bat "y.cmd""#);
    assert_eq!(program_token(&allowed), Some(PathBuf::from("ordinary.exe")));
}

// The batch gate =====

/// A directory with a batch file under each name a row below launches.
fn batch_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    for name in [
        "x.bat",
        "x.cmd",
        ".bat",
        "y.exe",
        "y.exe:payload.bat",
        "x.bat:s",
        "x.bat:y.exe",
    ] {
        std::fs::write(dir.path().join(name), b"@echo off\r\n").expect(name);
    }
    dir
}

/// The refusal of a spawn that started nothing.
fn spawn_refusal(what: &str, cmd: &mut Command) -> Error {
    crate::child::spawn::failure::expect_not_started(cmd.spawn().map(drop).expect_err(what))
}

/// Every spelling `CreateProcessW` starts cmd.exe on (`tests/windows_batch_launch.rs`) is refused,
/// however the caller names the program. One that ends in a `.` or `..` component is refused as a name of no file, before the gate.
///
/// Mutants: the gate lets one of the spellings through; `raw_executable()` is not gated;
/// `refuse_nameless` lets a final `.` through.
#[skuld::test]
fn every_name_that_starts_cmd_is_refused_on_every_route() {
    let dir = batch_dir();
    let dir = dir.path().to_str().expect("a UTF-8 temp directory");
    for name in ["x.bat", "X.BAT", "x.cmd", ".bat", "y.exe:payload.bat"] {
        for prefix in ["", r"\\?\", r"\\.\"] {
            let token = OsString::from(format!(r"{prefix}{dir}\{name}"));
            for (via, mut c) in commands_with_token(&token) {
                let what = format!("{via} {token:?}");
                let refused = spawn_refusal(&what, &mut c);
                assert!(matches!(refused, Error::Unsupported { .. }), "{what}: {refused:?}");
            }
        }
    }
    // Win32 completes these to `x.bat`, and their last component does not say so.
    for name in [r"x.bat\.", r"x.bat\y\.."] {
        for prefix in ["", r"\\.\"] {
            let token = OsString::from(format!(r"{prefix}{dir}\{name}"));
            for (via, mut c) in commands_with_token(&token) {
                let what = format!("{via} {token:?}");
                let refused = spawn_refusal(&what, &mut c);
                expect_io(&refused, std::io::ErrorKind::InvalidInput, &what);
            }
        }
    }
    // Win32 trims these to `x.bat`: a trailing dot, one trailing space, both.
    for name in ["x.bat.", "x.bat ", "x.bat. ."] {
        for prefix in ["", r"\\.\"] {
            let token = OsString::from(format!(r"{prefix}{dir}\{name}"));
            for (via, mut c) in commands_with_token(&token) {
                let what = format!("{via} {token:?}");
                let refused = spawn_refusal(&what, &mut c);
                assert!(matches!(refused, Error::Unsupported { .. }), "{what}: {refused:?}");
            }
        }
    }
}

/// The gate judges the file the lookup found, so a missing batch file is a miss. `raw_executable()`
/// looks nothing up: the path it would load is refused as it is.
///
/// Mutants: the gate runs before the lookup; `raw_executable()` is not gated.
#[skuld::test]
fn a_missing_batch_is_not_found_unless_the_program_is_exact() {
    let dir = tempfile::tempdir().expect("tempdir");
    for (via, mut c) in commands_with_token(&dir.path().join("x.bat").into_os_string()) {
        let refused = spawn_refusal(via, &mut c);
        if via == "raw_executable()" {
            assert!(matches!(refused, Error::Unsupported { .. }), "{via}: {refused:?}");
        } else {
            expect_io(&refused, std::io::ErrorKind::NotFound, via);
        }
    }
}

/// The lookup needs the directory the child runs in, so a refused `current_dir` is reported before the
/// script.
///
/// Mutant: `target` asks the gate before the directory.
#[skuld::test]
fn a_script_with_a_refused_directory_is_the_directorys_error() {
    let dir = batch_dir();
    for (via, mut c) in commands_with_token(&dir.path().join("x.bat").into_os_string()) {
        c.current_dir("a\0b");
        let refused = spawn_refusal(via, &mut c);
        let e = expect_io(&refused, std::io::ErrorKind::InvalidInput, via);
        assert!(e.to_string().contains("working directory"), "{via}: {e}");
    }
}

/// A bare script name is searched for as `name.exe`, so the script on `PATH` is not found and the gate
/// never sees it: the miss itself carries the gate's advice. A miss of any other name does not.
///
/// Mutants: the advice is missing; the advice is given for any miss.
#[skuld::test]
fn a_bare_script_name_is_not_found_and_the_error_advises_cmd() {
    let dir = tempfile::tempdir().expect("tempdir");
    for script in ["cosca-gate-probe.bat", "cosca-gate-probe.cmd"] {
        std::fs::write(dir.path().join(script), b"@echo off\r\n").expect(script);
    }
    let names = [
        "cosca-gate-probe.bat",
        "cosca-gate-probe.CMD",
        // Trimmed by Win32 to a script's name, as the gate reads it.
        "cosca-gate-probe.cmd.",
    ];
    let miss = |program: &str| format!("could not resolve executable: {program}");
    let advised = |program: &str| {
        format!(
            "{}: a bare name never finds a script; cmd.exe batch escaping is not implemented (CVE-2024-24576); \
             run it through cmd.exe yourself — .executable(\"cmd.exe\") plus a .commandline() you have escaped \
             for cmd.exe",
            miss(program)
        )
    };
    let located = dir.path().join("missing.bat");
    let located = located.to_str().expect("a UTF-8 temp directory");
    let rows = names.map(|name| (name, advised(name))).into_iter().chain([
        ("cosca-gate-probe.txt", miss("cosca-gate-probe.txt")),
        ("cosca-gate-probe.batch", miss("cosca-gate-probe.batch")),
        // Not searched for, so nothing about a bare name applies.
        (located, miss(located)),
    ]);
    for (program, want) in rows {
        let mut by_argv = crate::test_child::command(Console::Hidden);
        by_argv.args([program]);
        let mut by_executable = crate::test_child::command(Console::Hidden);
        by_executable.executable(program).args(["ordinary.exe"]);
        for (via, mut c) in [("argv[0]", by_argv), ("executable()", by_executable)] {
            c.env("PATH", dir.path());
            let what = format!("{via} {program:?}");
            let refused = spawn_refusal(&what, &mut c);
            let e = expect_io(&refused, std::io::ErrorKind::NotFound, &what);
            assert_eq!(e.to_string(), want, "{what}");
        }
    }
}

/// A bare `tool.bat` is searched for as `tool.bat.exe`, which is no batch file.
///
/// Mutant: the gate judges the token.
#[skuld::test]
fn a_bare_batch_name_runs_the_exe_it_finds() {
    let dir = tempfile::tempdir().expect("tempdir");
    let findstr = image(crate::test_child::command(Console::Hidden).executable("findstr")).expect("findstr");
    std::fs::copy(findstr, dir.path().join("cosca-gate-probe.bat.exe")).expect("copy");
    let mut c = crate::test_child::command(Console::Hidden);
    c.executable("cosca-gate-probe.bat")
        .args(["findstr", "/?"])
        .env("PATH", dir.path());
    c.stdout(crate::Stdio::null()).expect("stdout");
    let child = c.spawn().expect("the .exe found for the name is no batch file");
    child.wait().expect("wait");
}

/// Windows starts nothing for these stream names, whatever they hold: the gate leaves them to
/// `CreateProcessW`, whose own error comes back.
///
/// Mutant: the gate refuses a batch name before a `:`.
#[skuld::test]
fn a_stream_of_a_batch_starts_no_cmd() {
    let dir = batch_dir();
    let dir = dir.path().to_str().expect("a UTF-8 temp directory");
    for name in [
        "x.bat:s",
        "x.bat:",
        "x.bat::$DATA",
        "x.bat:y.exe",
        "y.exe:payload.bat:$DATA",
    ] {
        for prefix in ["", r"\\?\"] {
            let token = format!(r"{prefix}{dir}\{name}");
            let mut c = crate::test_child::command(Console::Hidden);
            c.raw_executable(&token).args(["x"]);
            let refused = spawn_refusal(&token, &mut c);
            assert!(
                crate::error::first_os_code(&refused).is_some(),
                "{token:?}: {refused:?}"
            );
        }
    }
}

/// A share-less UNC `current_dir` is refused with `InvalidInput`, never a panic in the resolver.
#[skuld::test]
fn target_refuses_a_share_less_unc_current_dir() {
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.executable(r".\tool.exe")
        .args([r".\tool.exe"])
        .current_dir(r"\\server");
    match target(&cmd, &spawn_env(&cmd).unwrap()) {
        Err(Error::Io(e)) => assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput, "{e}"),
        Err(other) => panic!("expected Io(InvalidInput), got {other:?}"),
        Ok(_) => panic!("a share-less UNC directory must be refused"),
    }
}

/// `raw_executable()` completes against the child's directory, `current_dir` completed against this
/// process's cwd, which is read once.
///
/// Mutant: the program is completed against this process's cwd.
#[skuld::test]
fn target_completes_an_exact_program_and_its_current_dir_from_one_read() {
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.raw_executable("tool.exe").args(["tool.exe"]).current_dir("sub");
    let reads = std::cell::Cell::new(0);
    let env = spawn_env_with(&cmd, || {
        reads.set(reads.get() + 1);
        Ok(PathBuf::from(EXACT_CWD))
    })
    .unwrap();
    let got = target(&cmd, &env).unwrap();
    assert_eq!(reads.get(), 1);
    assert_eq!(got.dir, Some(Path::new(EXACT_CWD).join("sub")));
    assert_eq!(got.file, Path::new(EXACT_CWD).join("sub").join("tool.exe"));
}

/// A drive-relative `current_dir` on another drive is completed from the child's `=X:`: set, it names
/// the directory; without one the drive's root.
///
/// Mutant: the base is completed from this process's `=X:`, not the child's.
#[skuld::test]
fn a_drive_relative_current_dir_is_completed_from_the_childs_environment() {
    let (dir, _, drive) = tool_in_a_directory();
    std::fs::create_dir(dir.path().join("sub")).unwrap();
    let var = format!("={drive}");
    assert_eq!(
        Env::from_process().unwrap().get(&var),
        None,
        "precondition: this process has no {var}"
    );
    let cwd = std::env::current_dir().unwrap();
    assert!(
        !cwd.to_str().unwrap()[..2].eq_ignore_ascii_case(drive),
        "precondition: this process's cwd {cwd:?} is not on {drive}"
    );
    let command = |child_dir: Option<&Path>| {
        let mut cmd = crate::test_child::command(Console::Hidden);
        cmd.executable(dir.path().join("tool.exe"))
            .args(["tool"])
            .current_dir(format!("{drive}sub"));
        if let Some(child_dir) = child_dir {
            cmd.env(&var, child_dir);
        }
        cmd
    };
    for (cmd, want) in [
        (command(Some(dir.path())), dir.path().join("sub")),
        (command(None), PathBuf::from(format!(r"{drive}\sub"))),
    ] {
        let got = spawn_env(&cmd).and_then(|env| target(&cmd, &env)).map(|t| t.dir);
        assert_eq!(
            got.map_err(|e| e.to_string()),
            Ok(Some(want.clone())),
            "{drive}sub against the child's environment: {want:?}"
        );
    }
}

/// A drive-relative `current_dir` is one directory on every route, whatever the env ops do to its
/// drive's `=X:`. Runs in a re-executed copy of this binary whose own `=Q:` names a directory.
///
/// Mutant: a route completes from this process's `=Q:`.
#[skuld::test]
fn a_drive_relative_current_dir_is_one_directory_on_every_route() {
    let (dir, _, drive) = tool_in_a_directory();
    std::fs::create_dir(dir.path().join("sub")).unwrap();
    let fixture =
        crate::test_child::fixture_path!(fixture_a_drive_relative_current_dir_is_one_directory_on_every_route);
    let mut cmd = crate::test_child::fixture_command(fixture);
    cmd.env(FIXTURE_EVERY_ROUTE_MARKER, dir.path())
        .env(FIXTURE_EVERY_ROUTE_DRIVE, drive)
        .env(format!("={drive}"), dir.path())
        .current_dir(dir.path());
    crate::test_child::run_fixture_command(fixture, cmd);
}

const FIXTURE_EVERY_ROUTE_MARKER: &str = "COSCA_FIXTURE_DRIVE_RELATIVE_EVERY_ROUTE";
const FIXTURE_EVERY_ROUTE_DRIVE: &str = "COSCA_FIXTURE_DRIVE_RELATIVE_EVERY_ROUTE_DRIVE";

/// The child half of [`a_drive_relative_current_dir_is_one_directory_on_every_route`].
#[skuld::test]
fn fixture_a_drive_relative_current_dir_is_one_directory_on_every_route() {
    let Some(dir) = crate::test_child::expected_cwd(FIXTURE_EVERY_ROUTE_MARKER) else {
        return; // picked up by an ordinary suite run: deliberately inert
    };
    let drive = std::env::var(FIXTURE_EVERY_ROUTE_DRIVE).unwrap();
    let var = format!("={drive}");
    let inherited = dir.display().to_string();
    assert_eq!(
        Env::from_process().unwrap().get(&var),
        Some(OsStr::new(&inherited)),
        "precondition: the parent set {var}"
    );
    let other = tempfile::tempdir().unwrap();
    std::fs::create_dir(other.path().join("sub")).unwrap();
    let shell = crate::lookup::windows::windows_system_dirs().unwrap()[0].join("cmd.exe");
    let line = format!("cd&echo.%{var}%");
    let argv = [OsStr::new("cmd"), OsStr::new("/d"), OsStr::new("/c"), OsStr::new(&line)];
    // What a route or a row does to the command.
    type Build<'f> = &'f dyn Fn(&mut Command);
    let only_argv: Build = &|c| {
        c.args([shell.as_os_str()]).args(&argv[1..]);
    };
    let executable: Build = &|c| {
        c.executable(&shell).args(argv);
    };
    let raw_executable: Build = &|c| {
        c.raw_executable(&shell).args(argv);
    };
    let contained: Build = &|c| {
        only_argv(c);
        c.contain();
    };
    #[cfg_attr(not(feature = "tokio"), allow(unused_mut, reason = "only tokio adds a route"))]
    let mut routes: Vec<(&str, Build, Run)> = vec![
        ("argv", only_argv, Run::Output),
        ("executable()", executable, Run::Output),
        ("raw_executable()", raw_executable, Run::Output),
        ("contained", contained, Run::Output),
        ("suspended", only_argv, Run::Suspended),
    ];
    #[cfg(feature = "tokio")]
    routes.push(("tokio", only_argv, Run::Tokio));
    let root = format!("{drive}\\");
    assert!(
        !Path::new(&root).exists(),
        "precondition: this host has no drive {root}"
    );
    // The directory and the `=Q:` the child reports, or the refusal's kind and OS code.
    type Outcome = Result<(String, String), (std::io::ErrorKind, Option<i32>)>;
    let in_dir: Outcome = Ok((dir.join("sub").display().to_string(), inherited.clone()));
    let in_other: Outcome = Ok((
        other.path().join("sub").display().to_string(),
        other.path().display().to_string(),
    ));
    // `Q:\sub` is on no drive: `CreateProcessW` refuses it as `ERROR_DIRECTORY`.
    let refused: Outcome = Err((
        std::io::ErrorKind::NotADirectory,
        Some(windows::Win32::Foundation::ERROR_DIRECTORY.0 as i32),
    ));
    let rows: [(&str, Build, &Outcome); 4] = [
        ("no ops", &|_| {}, &in_dir),
        (
            "an op on another variable",
            &|c| {
                c.env("COSCA_UNRELATED", "1");
            },
            &in_dir,
        ),
        (
            "env",
            &|c| {
                c.env(&var, other.path());
            },
            &in_other,
        ),
        (
            "env_remove",
            &|c| {
                c.env_remove(&var);
            },
            &refused,
        ),
    ];
    for (how, ops, want) in rows {
        for (route, build, run) in &routes {
            let prepare = |cmd: &mut Command| {
                build(cmd);
                cmd.current_dir(format!("{drive}sub"));
                ops(cmd);
            };
            let got: Outcome = match run.output(prepare) {
                Ok(out) => {
                    let out = String::from_utf8_lossy(&out.stdout).into_owned();
                    let mut lines = out.lines().map(str::to_owned);
                    Ok((lines.next().unwrap_or_default(), lines.next().unwrap_or_default()))
                }
                Err(Error::Io(e)) => Err((e.kind(), e.raw_os_error())),
                Err(other) => panic!("{how}, {route}: {other:?}"),
            };
            assert_eq!(&got, want, "{how}, {route}");
        }
    }
}

/// How a route of [`fixture_a_drive_relative_current_dir_is_one_directory_on_every_route`] runs its
/// command to completion.
enum Run {
    /// `Command::output`.
    Output,
    /// `spawn_suspended`, then `resume`.
    Suspended,
    /// The tokio `Command::output`.
    #[cfg(feature = "tokio")]
    Tokio,
}

impl Run {
    /// The output of a command `prepare` configures, run this way.
    fn output(&self, prepare: impl FnOnce(&mut Command)) -> Result<crate::Output, Error> {
        match self {
            Run::Output => {
                let mut cmd = crate::test_child::command(Console::Hidden);
                prepare(&mut cmd);
                cmd.output()
            }
            Run::Suspended => {
                let mut cmd = crate::test_child::command(Console::Hidden);
                prepare(&mut cmd);
                cmd.stdin(crate::Stdio::null())?;
                cmd.stdout(crate::Stdio::pipe())?;
                cmd.stderr(crate::Stdio::pipe())?;
                cmd.spawn_suspended()?.resume()?.communicate(None)
            }
            #[cfg(feature = "tokio")]
            Run::Tokio => {
                let mut cmd = crate::test_child::tokio_command(Console::Hidden);
                prepare(cmd.as_sync_mut());
                ::tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("a current-thread runtime")
                    .block_on(cmd.output())
            }
        }
    }
}

/// A rooted `raw_executable()` with a verbatim `current_dir` loads from that directory's drive or
/// share.
///
/// Mutant: the program is refused as rooted on a verbatim directory.
#[skuld::test]
fn a_rooted_exact_program_with_a_verbatim_current_dir_takes_its_volume() {
    for (dir, want) in [
        (r"\\?\C:\long\path", r"\\?\C:\tools\x.exe"),
        (r"\\?\UNC\srv\shr\long\path", r"\\?\UNC\srv\shr\tools\x.exe"),
    ] {
        let mut cmd = crate::test_child::command(Console::Hidden);
        cmd.raw_executable(r"\tools\x.exe").args(["x"]).current_dir(dir);
        let got = image(&cmd).map_err(|e| e.to_string());
        assert_eq!(got, Ok(PathBuf::from(want)), "{dir:?}");
    }
}

/// A rooted `raw_executable()` with a `current_dir` in a verbatim namespace that is no volume is
/// refused, where it would load from a path off the directory (`\\?\GLOBALROOT\tools\x.exe`).
///
/// Mutant: the program is cut at the namespace and loaded from there.
#[skuld::test]
fn a_rooted_exact_program_with_a_verbatim_current_dir_off_any_volume_is_refused() {
    for dir in [r"\\?\GLOBALROOT\Device\HarddiskVolume3\work", r"\\?\UNC\srv"] {
        let mut cmd = crate::test_child::command(Console::Hidden);
        cmd.raw_executable(r"\tools\x.exe").args(["x"]).current_dir(dir);
        match image(&cmd) {
            Err(Error::Io(e)) => assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput, "{dir:?}: {e}"),
            Err(other) => panic!("{dir:?}: expected Io, got {other:?}"),
            Ok(path) => panic!("{dir:?}: must be refused, got {path:?}"),
        }
    }
}

/// A drive-relative `raw_executable()` on another drive than the child's directory is completed from
/// the child's `=X:`, which `env`, `env_remove` and `env_clear` set, remove and clear.
///
/// Mutant: the program is completed from this process's `=X:`, not the child's.
#[skuld::test]
fn a_drive_relative_exact_program_follows_the_childs_environment() {
    let (dir, _, other) = tool_in_a_directory();
    let cwd = tempfile::tempdir().unwrap();
    let var = format!("={other}");
    let command = |ops: &dyn Fn(&mut Command)| {
        let mut cmd = crate::test_child::command(Console::Hidden);
        cmd.raw_executable(format!("{other}tool.exe"))
            .args(["tool"])
            .current_dir(cwd.path());
        ops(&mut cmd);
        cmd
    };
    let found = command(&|c| {
        c.env(&var, dir.path());
    });
    let removed = command(&|c| {
        c.env(&var, dir.path()).env_remove(&var);
    });
    let cleared = command(&|c| {
        c.env(&var, dir.path()).env_clear();
    });
    for (how, cmd, want) in [
        ("env", found, dir.path().join("tool.exe")),
        ("env_remove", removed, PathBuf::from(format!(r"{other}\tool.exe"))),
        ("env_clear", cleared, PathBuf::from(format!(r"{other}\tool.exe"))),
    ] {
        let got = target(&cmd, &spawn_env(&cmd).unwrap()).map(|t| t.file);
        assert_eq!(got.map_err(|e| e.to_string()), Ok(want), "{other}tool.exe after {how}");
    }
}

/// A `raw_executable()` refused on its shape is named before its `current_dir`, which is refused
/// too: a UNC name with no share, in any spelling, and a name that names no file, as written or
/// only once `GetFullPathNameW` has stripped a final component of dots and spaces.
///
/// Mutants: a share-less UNC name is admitted; the directory is read before the program is judged; a
/// final component of dots and spaces is judged only on the completed name.
#[skuld::test]
fn target_refuses_a_misshapen_exact_program_before_its_current_dir() {
    for (program, said) in [
        (r"\\tool.exe", "names no share"),
        (r"\\?\UNC\\x\t.exe", "names no share"),
        (r"\\?\UNC\srv\\x.exe", "cannot be read as a Windows path"),
        (r"\\.\UNC\\x\t.exe", "names no file"),
        (r"\\.\UNC\t.exe", "names no file"),
        (r"\\.\UNC\srv\\t.exe", "names no file"),
        ("//?/UNC//x/t.exe", "names no file"),
        ("//?/UNC/t.exe", "names no file"),
        (r"\\?/UNC\\x\t.exe", "names no file"),
        (r"C:\t\", "names no file"),
        (r"C:\t\...", "names no file"),
        (r"sub\...", "names no file"),
        (r"C:x\...", "names no file"),
        (r"\t\...", "names no file"),
        (r"tools\...", "names no file"),
        (r"sub\ ", "names no file"),
        (r"sub\. .", "names no file"),
        ("...", "names no file"),
    ] {
        let mut cmd = crate::test_child::command(Console::Hidden);
        cmd.raw_executable(program).args(["tool"]).current_dir("");
        let env = spawn_env_with(&cmd, || panic!("{program:?}: must not read the cwd")).unwrap();
        match target(&cmd, &env) {
            Err(Error::Io(e)) => {
                assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput, "{program:?}: {e}");
                assert!(e.to_string().contains(said), "{program:?}: {e}");
            }
            Err(other) => panic!("{program:?}: expected Io(InvalidInput), got {other:?}"),
            Ok(got) => panic!("{program:?}: must be refused, got {got:?}"),
        }
    }
}

/// A searched program refused on its shape is named before a refused `current_dir` too, set by
/// `executable()` or as `argv[0]`.
///
/// Mutant: the directory is read before the program is judged.
#[skuld::test]
fn target_refuses_a_misshapen_searched_program_before_its_current_dir() {
    for (program, said) in [
        (r"C:\t\", "names no file"),
        (r"\\?\C:\t\.\x.exe", "cannot be read as a Windows path"),
    ] {
        let mut executable = crate::test_child::command(Console::Hidden);
        executable.executable(program).args(["tool"]);
        let mut argv = crate::test_child::command(Console::Hidden);
        argv.args([program]);
        for mut cmd in [executable, argv] {
            cmd.current_dir("");
            let env = spawn_env_with(&cmd, || panic!("{program:?}: must not read the cwd")).unwrap();
            let refused = target(&cmd, &env).expect_err(program);
            let e = expect_io(&refused, std::io::ErrorKind::InvalidInput, program);
            assert!(e.to_string().contains(said), "{program:?}: {e}");
        }
    }
}

/// `current_dir("")` gets one verdict on both arms: it names no directory.
#[skuld::test]
fn an_empty_current_dir_is_refused_on_both_arms() {
    let mut search = crate::test_child::command(Console::Hidden);
    search.executable("tool").args(["tool"]).current_dir("");
    let mut exact = crate::test_child::command(Console::Hidden);
    exact.raw_executable(r"C:\t\tool.exe").args(["tool"]).current_dir("");
    for (arm, cmd) in [("Search", search), ("Exact", exact)] {
        let env = spawn_env_with(&cmd, || panic!("{arm}: must not read the cwd")).unwrap();
        match target(&cmd, &env) {
            Err(Error::Io(e)) => assert_eq!(e.kind(), std::io::ErrorKind::InvalidFilename, "{arm}: {e}"),
            Err(other) => panic!("{arm}: expected Io(InvalidFilename), got {other:?}"),
            Ok(_) => panic!("{arm}: an empty current_dir must be refused"),
        }
    }
}

// The search reads the child's `PATH`, after the command's env ops ----------
//
// Each name is fabricated and lives only in a temp directory: the search tries the system directories
// before `PATH`, so a name such as `cmd` would still be found there with `PATH` cleared or removed.

/// [`image`] of `executable(name)` with `env` applied, `None` for a miss.
fn image_with(name: &str, env: impl FnOnce(&mut Command)) -> Option<PathBuf> {
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.executable(name).args([name]);
    env(&mut cmd);
    match image(&cmd) {
        Ok(file) => Some(file),
        Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(other) => panic!("{name}: {other:?}"),
    }
}

/// A directory holding a copy of this test binary as `<name>.exe`, and that file.
fn planted(name: &str) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join(format!("{name}.exe"));
    std::fs::copy(std::env::current_exe().unwrap(), &file).unwrap();
    (dir, file)
}

/// `env("PATH", ..)` is the `PATH` searched, under any spelling Windows takes as that name.
///
/// Mutant: the search reads this process's `PATH`.
#[skuld::test]
fn an_env_set_path_is_the_one_searched() {
    for (name, key) in [("sp_env_path", "PATH"), ("sp_env_path_ci", "Path")] {
        let (dir, want) = planted(name);
        assert_eq!(image_with(name, |_| {}), None, "{name}: not on this process's PATH");
        assert_eq!(
            image_with(name, |cmd| _ = cmd.env(key, dir.path())),
            Some(want),
            "{key}"
        );
    }
}

/// `env_clear()` and `env_remove("path")` take away a `PATH` an earlier op set, and the search does not
/// fall back to this process's.
///
/// Mutant: a cleared or removed `PATH` leaves the earlier op's, or this process's, in force.
#[skuld::test]
fn a_cleared_or_removed_path_is_not_searched() {
    let (dir, want) = planted("sp_env_gone");
    assert_eq!(
        image_with("sp_env_gone", |cmd| _ = cmd.env("PATH", dir.path())),
        Some(want)
    );
    let cleared = image_with("sp_env_gone", |cmd| _ = cmd.env("PATH", dir.path()).env_clear());
    assert_eq!(cleared, None, "env_clear");
    let removed = image_with("sp_env_gone", |cmd| _ = cmd.env("PATH", dir.path()).env_remove("path"));
    assert_eq!(removed, None, "env_remove");
}

// `executable("X:tool")`: a drive-relative name, completed against the child's own state ----------
//
// The child's `=X:` variables are what `Command::env` sets: the policy reads the child's block, never
// this process's. Every file is in a temp directory built here.

/// A directory holding `tool.exe`, its drive (`T:`), and a drive that is not T.
fn tool_in_a_directory() -> (tempfile::TempDir, String, &'static str) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("tool.exe"), b"x").unwrap();
    let t = dir.path().to_str().unwrap()[..2].to_owned();
    let other = if t.eq_ignore_ascii_case("Q:") { "R:" } else { "Q:" };
    (dir, t, other)
}

/// An existing directory written verbatim, which a drive-relative name treats as on no drive, so
/// the name is completed from its own drive's directory and never against this one.
fn a_directory_on_no_drive() -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    let verbatim = format!(r"\\?\{}", dir.path().display());
    (dir, verbatim)
}

/// On the drive of the child's directory the name is appended to `current_dir`.
#[skuld::test]
fn a_drive_relative_executable_on_the_childs_drive_is_completed_against_its_directory() {
    let (dir, t, _) = tool_in_a_directory();
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.executable(format!("{t}tool"))
        .args(["tool"])
        .current_dir(dir.path());
    assert_eq!(image(&cmd).unwrap(), dir.path().join("tool.exe"));
}

/// On another drive the name is appended to the child's `=X:` directory, which is the child's
/// environment's: `Command::env` sets it, and `env_remove` and `env_clear` take it away, so the file
/// is no longer the one the variable named. A digit is a drive too.
#[skuld::test]
fn a_drive_relative_executable_on_another_drive_follows_the_childs_environment() {
    let (dir, _, other) = tool_in_a_directory();
    let want = dir.path().join("tool.exe");
    let cwd = tempfile::tempdir().unwrap();
    for drive in [other, "1:"] {
        let command = |ops: &dyn Fn(&mut Command)| {
            let mut cmd = crate::test_child::command(Console::Hidden);
            cmd.executable(format!("{drive}tool"))
                .args(["tool"])
                .current_dir(cwd.path());
            ops(&mut cmd);
            cmd
        };
        let var = format!("={drive}");
        let found = command(&|c| {
            c.env(&var, dir.path());
        });
        assert_eq!(image(&found).unwrap(), want, "{drive}");
        let removed = command(&|c| {
            c.env(&var, dir.path()).env_remove(&var);
        });
        assert_not_found(&format!("{drive}tool after env_remove"), image(&removed));
        let cleared = command(&|c| {
            c.env(&var, dir.path()).env_clear();
        });
        assert_not_found(&format!("{drive}tool after env_clear"), image(&cleared));
    }
}

/// An `=X:` value Win32 ignores is no directory, whatever it names: the name falls to the drive's
/// root, as when the variable is missing. A verbatim value and a forward-slash one are two such.
///
/// Mutant: the value is used whenever it is fully qualified and an existing directory.
#[skuld::test]
fn a_drive_relative_executable_ignores_a_drive_variable_win32_ignores() {
    let (dir, t, _) = tool_in_a_directory();
    let (_base, on_no_drive) = a_directory_on_no_drive();
    assert!(
        !Path::new(&format!(r"{t}\tool.exe")).exists(),
        "precondition: the root of {t} holds no tool.exe"
    );
    let var = format!("={t}");
    let dir_slashes = dir.path().to_str().unwrap().replace('\\', "/");
    for value in [format!(r"\\?\{}", dir.path().display()), dir_slashes] {
        let mut cmd = crate::test_child::command(Console::Hidden);
        cmd.executable(format!("{t}tool"))
            .args(["tool"])
            .current_dir(&on_no_drive)
            .env(&var, &value);
        assert_not_found(&format!("{t}tool with =T:={value}"), image(&cmd));
        cmd.env(&var, dir.path());
        assert_eq!(image(&cmd).unwrap(), dir.path().join("tool.exe"));
    }
}

/// A drive-relative name is never resolved through the real cwd of the process: with a `tool.exe`
/// planted in it, and the child's `current_dir` a directory on the same drive that has none, the name
/// is a miss. It runs in a re-executed copy of this binary, whose cwd is the planted directory, and
/// reads that cwd itself, by [`target`].
#[skuld::test]
fn a_drive_relative_executable_is_not_resolved_through_the_real_cwd() {
    let planted = tempfile::tempdir().unwrap();
    std::fs::write(planted.path().join("tool.exe"), b"x").unwrap();
    crate::test_child::run_fixture_with_cwd(
        crate::test_child::fixture_path!(fixture_a_drive_relative_executable_is_not_resolved_through_the_real_cwd),
        planted.path(),
        FIXTURE_REAL_CWD_MARKER,
    );
}

const FIXTURE_REAL_CWD_MARKER: &str = "COSCA_FIXTURE_DRIVE_RELATIVE_REAL_CWD";

/// The child half of [`a_drive_relative_executable_is_not_resolved_through_the_real_cwd`].
#[skuld::test]
fn fixture_a_drive_relative_executable_is_not_resolved_through_the_real_cwd() {
    let Some(cwd) = crate::test_child::expected_cwd(FIXTURE_REAL_CWD_MARKER) else {
        return; // picked up by an ordinary suite run: deliberately inert
    };
    assert!(
        cwd.join("tool.exe").is_file(),
        "the parent plants `tool.exe` here: {cwd:?}"
    );
    let empty = tempfile::tempdir().unwrap();
    let drive = empty.path().to_str().unwrap()[..2].to_owned();
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.executable(format!("{drive}tool"))
        .args(["tool"])
        .current_dir(empty.path());
    assert_not_found(
        "a drive-relative name on a directory with no file",
        target(&cmd, &spawn_env(&cmd).unwrap()).map(|t| t.file),
    );
}

/// `current_dir`, or this process's directory when the program was completed from it, is handed to the child.
/// Otherwise none is, and the child inherits this process's.
///
/// Mutants: a directory is always handed over; none is unless `current_dir` is set; whether it is set is
/// ignored; for a `raw_executable()`, and for a searched program, one is handed over for every relative name,
/// or for none.
#[skuld::test]
fn a_child_is_handed_a_directory_only_when_the_spawn_used_one() {
    let (dir, t, other) = tool_in_a_directory();
    let cwd = dir.path();
    let tool = cwd.join("tool.exe");
    let elsewhere = tempfile::tempdir().unwrap();
    let elsewhere = elsewhere.path();
    let argv = |program: &Path| {
        let mut cmd = crate::test_child::command(Console::Hidden);
        cmd.args([program]);
        cmd
    };
    let raw = |program: &str| {
        let mut cmd = crate::test_child::command(Console::Hidden);
        cmd.raw_executable(program).args(["x"]);
        cmd
    };
    let mut searched = crate::test_child::command(Console::Hidden);
    searched.executable(&tool).args(["x"]);
    let mut bare = argv(Path::new("tool"));
    bare.env("PATH", cwd);
    let mut argv_in = argv(&tool);
    argv_in.current_dir(elsewhere);
    let mut raw_in = raw(tool.to_str().unwrap());
    raw_in.current_dir(elsewhere);
    let mut on_other = argv(Path::new(&format!("{other}tool.exe")));
    on_other.env(format!("={other}"), cwd);
    for (what, cmd, want) in [
        ("absolute argv", argv(&tool), None),
        ("absolute executable()", searched, None),
        ("absolute raw_executable()", raw(tool.to_str().unwrap()), None),
        ("a bare name on PATH", bare, None),
        ("relative argv", argv(Path::new(r".\tool.exe")), Some(cwd)),
        ("raw bare", raw("tool.exe"), Some(cwd)),
        ("raw rooted", raw(r"\tool.exe"), Some(cwd)),
        ("raw on this drive", raw(&format!("{t}tool.exe")), Some(cwd)),
        ("raw on another drive", raw(&format!("{other}tool.exe")), None),
        ("argv on another drive", on_other, None),
        (
            "argv on this drive",
            argv(Path::new(&format!("{t}tool.exe"))),
            Some(cwd),
        ),
        ("argv with current_dir", argv_in, Some(elsewhere)),
        ("raw_executable() with current_dir", raw_in, Some(elsewhere)),
    ] {
        let env = spawn_env_with(&cmd, || Ok(cwd.to_path_buf())).unwrap();
        let got = target(&cmd, &env).unwrap_or_else(|e| panic!("{what}: {e}"));
        assert_eq!(got.dir.as_deref(), want, "{what}");
    }
}

/// A completed name is a located name like any other: `X:rest`, `.\rest` and `<cwd>\rest` give the
/// same image or the same kind of error. `tool.` is included: Win32 would trim its dot to `tool.exe`,
/// which none of the three reads.
#[skuld::test]
fn a_completed_drive_relative_executable_is_read_as_the_located_name_written_out() {
    let (dir, t, _) = tool_in_a_directory();
    let cwd = dir.path();
    std::fs::create_dir(cwd.join("sub")).unwrap();
    std::fs::write(cwd.join("sub").join("tool.exe"), b"x").unwrap();
    let outcome = |name: &str| {
        let mut cmd = crate::test_child::command(Console::Hidden);
        cmd.executable(name).args(["tool"]).current_dir(cwd);
        match image(&cmd) {
            Ok(image) => Ok(image.canonicalize().unwrap()),
            Err(Error::Io(e)) => Err(e.kind()),
            Err(other) => panic!("{name}: {other:?}"),
        }
    };
    for rest in ["tool.", "tool ", "...", "..", "sub.", r"sub.\tool", r"sub\tool", "tool"] {
        let written = [
            format!("{t}{rest}"),
            format!(r".\{rest}"),
            format!(r"{}\{rest}", cwd.display()),
        ];
        let outcomes: Vec<_> = written.iter().map(|w| outcome(w)).collect();
        assert!(
            outcomes.windows(2).all(|pair| pair[0] == pair[1]),
            "{rest:?}: {written:?} gave {outcomes:?}"
        );
    }
    assert_eq!(outcome(&format!("{t}tool.")), Err(std::io::ErrorKind::NotFound));
    assert_eq!(outcome(&format!("{t}..")), Err(std::io::ErrorKind::InvalidInput));
}

// The post-spawn identity read and attach =====

/// A blocker only a kill ends: `more.com` on a pipe whose writer the teardown's kill
/// releases (see [`fault::teardown_blocker_stdin`]), so a teardown that sent no kill reaps a child
/// that exited 0, which `assert_killed` rejects, instead of waiting on it for ever.
fn raw_blocker() -> (Command, crate::child::spawn::fault::TeardownBlocker) {
    let crate::child::spawn::fault::TeardownBlockerParts {
        argv,
        stdin,
        stdout,
        guard,
    } = crate::child::spawn::fault::teardown_blocker_parts();
    let mut c = crate::test_child::command(Console::Hidden);
    c.executable(&argv[0]).args(argv);
    c.stdin(stdin).expect("stdin");
    c.stdout(stdout.expect("a Windows blocker nulls its stdout"))
        .expect("stdout");
    (c, guard)
}

/// A spawn whose attach fails kills and reaps its child, and answers the attach's error.
///
/// Mutant: the teardown is skipped, leaving the child running; or it sends no kill (the child
/// then exits 0 on its released stdin).
#[skuld::test]
fn a_raw_spawn_whose_attach_fails_tears_its_child_down() {
    use crate::child::spawn::fault;
    let (mut c, teardown) = raw_blocker();
    fault::set_force_attach_failure(true);
    let result = c.spawn();
    fault::set_force_attach_failure(false);
    let (err, fate) = crate::child::spawn::failure::expect_may_have_started_with(
        result.expect_err("the forced attach failure fails the spawn"),
    );
    assert!(matches!(err, Error::Containment { .. }), "{err:?}");
    assert_eq!(fate, crate::error::ChildFate::Reaped, "terminated and waited for");
    teardown.assert_killed();
    fault::assert_child_reaped(fault::take_captured().expect("the seam captured the child"));
}

/// A spawn whose `CreateProcessW` fails, here on an image that is not a program (Windows
/// answers `ERROR_BAD_EXE_FORMAT` or `ERROR_EXE_MACHINE_TYPE_MISMATCH`), did not start one.
///
/// Mutant: the `CreateProcessW` failure answers that the program may have started.
#[skuld::test]
fn a_raw_spawn_whose_create_process_fails_did_not_start() {
    let dir = tempfile::tempdir().expect("tempdir");
    let image = dir.path().join("not-a-program.exe");
    std::fs::write(&image, b"not a PE image").expect("write the image");
    let mut c = crate::test_child::command(Console::Hidden);
    c.executable(&image).args(["not-a-program"]);
    let err = crate::child::spawn::failure::expect_not_started(c.spawn().expect_err("a non-PE image fails"));
    assert!(matches!(err, Error::Io(ref e) if e.raw_os_error().is_some()), "{err:?}");
}

// The refusals before `CreateProcessW` =====

/// Every refusal the spawn makes before `CreateProcessW` says the program did not start, and
/// is the refusal's own error: a batch program, a NUL in the working directory or the command line,
/// an fd table over its limit, and `inherit` on fd 3.
///
/// Mutant: any one of those arms answers that the program may have started, or another error.
#[skuld::test]
fn raw_refusals_before_create_process_did_not_start() {
    use crate::child::spawn::failure::{invalid_input, unsupported};
    use crate::stdio::Stdio;
    let dir = tempfile::tempdir().expect("tempdir");
    let bat = dir.path().join("x.bat");
    std::fs::write(&bat, b"@echo off\n").expect("write the batch file");
    let mut batch = crate::test_child::command(Console::Hidden);
    batch.executable(&bat).args(["x.bat"]);
    let mut cwd_nul = crate::test_child::command(Console::Hidden);
    cwd_nul
        .executable("findstr")
        .args(["findstr", "x"])
        .current_dir(std::path::PathBuf::from("a\u{0}b"));
    let mut line_nul = crate::test_child::command(Console::Hidden);
    line_nul.executable("findstr").args(["findstr", "a\u{0}b"]);
    let mut oversized = crate::test_child::command(Console::Hidden);
    oversized.executable("findstr").args(["findstr", "x"]);
    oversized.fd(70_000, Stdio::null()).expect("fd 70000");
    let mut inherit_fd3 = crate::test_child::command(Console::Hidden);
    inherit_fd3.executable("findstr").args(["findstr", "x"]);
    inherit_fd3.fd(3, Stdio::inherit()).expect("fd 3");
    for (what, mut cmd, variant) in [
        ("batch", batch, unsupported as fn(&Error) -> bool),
        ("cwd NUL", cwd_nul, invalid_input),
        ("command-line NUL", line_nul, invalid_input),
        ("oversized fd table", oversized, unsupported),
        ("inherit on fd 3", inherit_fd3, unsupported),
    ] {
        let err = crate::child::spawn::failure::expect_not_started(cmd.spawn().expect_err(what));
        assert!(variant(&err), "{what}: not the refusal's own error: {err:?}");
    }
}

/// A failed `SetHandleInformation` reports the plain Win32 code. A null handle is a real
/// `ERROR_INVALID_HANDLE`.
///
/// Mutant: `set_inherit` converts with the `windows` crate's own `io::Error` conversion, which
/// keeps the HRESULT (`0x80070006`).
#[skuld::test]
fn a_failed_set_inherit_is_reported_as_its_win32_code() {
    let err = set_inherit(HANDLE::default()).expect_err("a null handle cannot be marked inheritable");
    let Error::Io(err) = err else {
        panic!("expected Error::Io, got {err:?}");
    };
    assert_eq!(
        err.raw_os_error(),
        Some(windows::Win32::Foundation::ERROR_INVALID_HANDLE.0 as i32),
        "{err:?}"
    );
}

// Win32 codes of attribute-list failures =====

fn io_code(r: Result<impl std::fmt::Debug, Error>) -> Option<i32> {
    match r {
        Err(Error::Io(e)) => e.raw_os_error(),
        other => panic!("expected Io, got {other:?}"),
    }
}

/// A buffer smaller than the sizing call reported fails to initialize with
/// `ERROR_INSUFFICIENT_BUFFER` (122), not its HRESULT.
///
/// Mutant: `initialize_attribute_list` converts with `.into()`, so the code is `0x8007007A`.
#[skuld::test]
fn initialize_attribute_list_failure_carries_the_win32_code() {
    let code = io_code(initialize_attribute_list(&mut []).map(|_| ()));
    assert_eq!(code, Some(122), "ERROR_INSUFFICIENT_BUFFER expected");
}

/// An empty handle list is not a valid HANDLE_LIST attribute, so `UpdateProcThreadAttribute`
/// fails with `ERROR_BAD_LENGTH`; the error carries the plain Win32 code.
///
/// Mutant: `add_handle_list_or_delete` converts with `.into()`, so the code is `0x80070018`.
#[skuld::test]
fn add_handle_list_failure_carries_the_win32_code() {
    let mut size = 0usize;
    // SAFETY: the null-list form is the documented way to query the buffer size.
    _ = unsafe { InitializeProcThreadAttributeList(None, 1, None, &mut size) };
    let mut buf = vec![0u8; size];
    let list = initialize_attribute_list(&mut buf).expect("a right-sized buffer initializes");
    let code = io_code(add_handle_list_or_delete(list, &[]));
    assert_eq!(code, Some(24), "ERROR_BAD_LENGTH (24) expected");
}

/// A spawn searches under the command's lookup policy, with `executable()` or without: a `PATH` entry a
/// real ACL denies stops the default search, naming the entry, and `PASS_OVER_DENIED` passes over it to the
/// `tool.exe` after it, which runs.
///
/// Mutants: the spawn searches under `STOP`, whatever the command says; with no `executable()` the search
/// passes over the entry, whatever the policy.
#[skuld::test]
fn a_spawn_searches_under_the_commands_lookup_policy() {
    use crate::lookup::ErrorPolicy;
    const CODE: i32 = 42;
    let fixture = crate::lookup::lookup_windows_tests::locked_then_open();
    std::fs::copy(
        crate::test_child::testbin("cosca_testbin"),
        fixture.open.join("tool.exe"),
    )
    .expect("copy the testbin");
    let path = std::env::join_paths([&fixture.locked, &fixture.open]).expect("join");
    let spawn = |by_executable: bool, policy: ErrorPolicy| {
        let mut cmd = crate::test_child::command(Console::Hidden);
        if by_executable {
            cmd.executable("tool.exe");
        }
        cmd.args(["tool", "exit", &CODE.to_string()])
            .env("PATH", &path)
            .on_lookup_error(policy);
        cmd.spawn()
    };

    for by_executable in [true, false] {
        let what = format!("executable(): {by_executable}");
        let stopped = match spawn(by_executable, ErrorPolicy::STOP) {
            Ok(child) => panic!("{what}: the default search ran a program (child {:?})", child.pid()),
            Err(error) => error,
        };
        assert_eq!(crate::error::first_os_code(&stopped), Some(5), "{what}: {stopped:?}");
        let report = crate::error::Report(&stopped).to_string();
        assert!(
            report.contains(&format!("{:?}", fixture.locked)),
            "{what}: the entry is not named: {report}"
        );

        let passed = spawn(by_executable, ErrorPolicy::PASS_OVER_DENIED)
            .unwrap_or_else(|e| panic!("{what}: the entry after the denied one runs: {e}"));
        assert_eq!(passed.wait().expect("wait").code(), Some(CODE), "{what}");
    }
}
