//! M18: what std's spawn does today with an executable file that has no `#!` and is not a binary.
//! A shell fallback (`execvp`'s on `ENOEXEC`) runs it as a script. The test records; it asserts
//! only its preconditions. Writes only in its own temp directory.
//!
//! The `absolute` case records what std does and cosca does not: cosca finds the program itself and makes
//! the fork itself, with no `/bin/sh` fallback. The second test asserts that, through cosca's own spawn.

#[cfg(unix)]
#[path = "common/mod.rs"]
mod common;

/// Runs `script` through std and records whether a shell ran it: its body creates the marker.
/// Three cases, each plain (no `pre_exec`) and with a no-op `pre_exec`:
///
/// - `absolute`: the path.
/// - `bare_set_path`: the name, with `Command::env("PATH", dir)`, which std cannot give
///   `posix_spawnp`.
/// - `bare_inherited`: the name, run by a `cosca_testbin` child whose own `PATH` is `dir`, so std
///   keeps `posix_spawnp`'s `PATH` search.
///
/// Each row starts with `route~`, a label inferred from std's source and not observed: `spawn` is the
/// route std gives to `posix_spawn(p)` where it has one (glibc, macOS); `fork` is fork and
/// `execvp`, which `pre_exec` and a set `PATH` force. A change in std would leave the label wrong
/// while the outcome and marker stay measured. The `os` and `target_env` line says whether std has
/// `posix_spawn(p)` at all.
#[cfg(unix)]
#[skuld::test]
fn m18_std_routes_and_the_shell_fallback() {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::process::CommandExt;

    let dir = tempfile::tempdir().expect("tempdir");
    let marker = dir.path().join("marker");
    let script = dir.path().join("m18-script");
    let body = format!(": > '{}'\n", marker.display());
    std::fs::write(&script, &body).expect("write the script");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("chmod 0755");

    // Preconditions: executable, no `#!`, and not an image the kernel loads.
    let mode = std::fs::metadata(&script).expect("stat").permissions().mode() & 0o777;
    assert_eq!(mode, 0o755, "precondition: the script is mode 0755");
    let head = std::fs::read(&script).expect("read the script");
    assert!(!head.starts_with(b"#!"), "precondition: no #! line");
    assert!(
        !head.starts_with(b"\x7fELF") && !head.starts_with(&[0xcf, 0xfa, 0xed, 0xfe]),
        "precondition: not an ELF or Mach-O image"
    );

    println!("M18 os={} target_env={}", std::env::consts::OS, target_env());
    for case in ["absolute", "bare_set_path", "bare_inherited"] {
        for variant in ["plain", "pre_exec"] {
            if let Err(e) = std::fs::remove_file(&marker) {
                assert_eq!(e.kind(), std::io::ErrorKind::NotFound, "remove {marker:?}: {e}");
            }
            let pre_exec = variant == "pre_exec";
            let route = if pre_exec || case == "bare_set_path" {
                "fork"
            } else {
                "spawn"
            };
            let outcome = if case == "bare_inherited" {
                let mut cmd = std::process::Command::new(common::testbin());
                cmd.args(["std-spawn-bare", "m18-script", variant])
                    .env("PATH", dir.path());
                let out = common::output_locked(&mut cmd).expect("run the testbin");
                assert!(out.status.success(), "precondition: the testbin ran: {:?}", out.status);
                String::from_utf8_lossy(&out.stdout).trim_end().to_owned()
            } else {
                let mut cmd = if case == "absolute" {
                    std::process::Command::new(&script)
                } else {
                    let mut cmd = std::process::Command::new("m18-script");
                    cmd.env("PATH", dir.path());
                    cmd
                };
                if pre_exec {
                    // SAFETY: the closure does nothing, so it is async-signal-safe.
                    unsafe { cmd.pre_exec(|| Ok(())) };
                }
                match common::status_locked(&mut cmd) {
                    Ok(status) => format!("ok,{status}"),
                    Err(e) => format!("err={},{:?}", e.raw_os_error().unwrap_or(-1), e.kind()),
                }
            };
            println!(
                "M18 {case}_{variant}=route~{route},{outcome},marker={}",
                marker.exists()
            );
        }
    }
}

/// The OS errno of a failed spawn whose error is the OS's own, bare (a miss, or a candidate that fails
/// at the exec; not an entry the search could not examine, whose code is down the `source()` chain).
#[cfg(unix)]
fn raw_errno(error: &cosca::error::Error) -> Option<i32> {
    match error {
        cosca::error::Error::Io(e) => e.raw_os_error(),
        other => panic!("expected the OS's own error, got {other:?}"),
    }
}

/// cosca's spawn of a bare name finds the program itself, in the parent, and gives the child its absolute
/// path: the first file on the child's `PATH` is the program, whatever its mode, where std's own `execvp`
/// would skip it for a later executable one. The child makes one exec, so a file with no `#!` and no binary
/// format is `ENOEXEC`, and does not run through `/bin/sh`.
///
/// Mutants: the child searches the `PATH` itself (the first file is skipped for the second); the Linux
/// child retries `ENOEXEC` through `/bin/sh`; the macOS child does.
#[cfg(unix)]
#[skuld::test]
fn a_cosca_spawn_finds_its_program_in_the_parent_and_never_falls_back_to_the_shell() {
    use std::os::unix::fs::PermissionsExt;

    let write = |dir: &std::path::Path, name: &str, body: &str, mode: u32| {
        let path = dir.join(name);
        std::fs::write(&path, body).expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).expect("chmod");
    };

    // The first file is the program, though it cannot be started: not skipped for the second.
    let first = tempfile::tempdir().expect("tempdir");
    let second = tempfile::tempdir().expect("tempdir");
    let ran = second.path().join("ran");
    write(first.path(), "m18-tool", "#!/bin/sh\n", 0o644);
    write(
        second.path(),
        "m18-tool",
        &format!("#!/bin/sh\n: > '{}'\n", ran.display()),
        0o755,
    );
    let mut cmd = common::command(common::Console::Hidden);
    cmd.args(["m18-tool"]).env(
        "PATH",
        std::env::join_paths([first.path(), second.path()]).expect("join"),
    );
    assert_eq!(
        raw_errno(&cmd.spawn().expect_err("the first file on the PATH is the program")),
        Some(libc::EACCES)
    );
    assert!(!ran.exists(), "the second file ran");

    // A file with no `#!` and no binary format.
    let dir = tempfile::tempdir().expect("tempdir");
    let marker = dir.path().join("marker");
    write(
        dir.path(),
        "m18-script",
        &format!(": > '{}'\n", marker.display()),
        0o755,
    );
    let mut cmd = common::command(common::Console::Hidden);
    cmd.args(["m18-script"]).env("PATH", dir.path());
    let error = cmd
        .spawn()
        .expect_err("a file with no `#!` and no binary format is not run through the shell");
    assert_eq!(raw_errno(&error), Some(libc::ENOEXEC), "{error:?}");
    assert!(!marker.exists(), "the script ran");
}

/// A name with a `/` that cannot be started fails with the exec's own errno, relative or absolute. On macOS
/// the start-suspended spawn, whose child starts the program by another call, answers the same.
///
/// Mutant: the parent looks the name up first, and takes the `ENOTDIR` of a name that goes through a file as
/// a missing program (`ENOENT`).
#[cfg(unix)]
#[skuld::test]
fn a_name_with_a_slash_fails_with_the_execs_own_errno() {
    let root = tempfile::tempdir().expect("tempdir");
    std::fs::write(root.path().join("file"), "x").expect("write");
    looping_entry(root.path());
    for (name, errno) in [
        ("missing/m18-tool", libc::ENOENT),
        ("file/m18-tool", libc::ENOTDIR),
        ("loop/m18-tool", libc::ELOOP),
    ] {
        let mut relative = common::command(common::Console::Hidden);
        relative.args([name]).current_dir(root.path());
        let mut absolute = common::command(common::Console::Hidden);
        absolute.args([root.path().join(name)]);
        for (mut cmd, form) in [(relative, "relative"), (absolute, "absolute")] {
            let error = cmd.spawn().expect_err("nothing can be started there");
            assert_eq!(raw_errno(&error), Some(errno), "{form} {name}: {error:?}");
            #[cfg(target_os = "macos")]
            {
                let error = cmd
                    .spawn_suspended_with(cosca::SuspendMode::StartSuspended)
                    .expect_err("nothing can be started there");
                assert_eq!(raw_errno(&error), Some(errno), "suspended, {form} {name}: {error:?}");
            }
        }
    }
}

/// A bare name stops at a `PATH` entry the search cannot examine (a symlink to itself: `ELOOP` for
/// every uid), though a later entry holds the program. The spawn's error is the lookup's: of the
/// cause's kind, with no code of its own, the code down its `source()` chain, and its report names the
/// entry and the candidate.
///
/// Mutants: the spawn skips the entry; it answers the bare OS error (names no entry); it rewraps the
/// error (the code or the kind is lost).
#[cfg(unix)]
#[skuld::test]
fn a_spawn_stops_at_an_unexaminable_path_entry_with_an_error_naming_it() {
    use std::os::unix::fs::PermissionsExt;

    let root = tempfile::tempdir().expect("tempdir");
    let looping = looping_entry(root.path());
    let open = root.path().join("open");
    std::fs::create_dir(&open).expect("mkdir");
    let tool = open.join("m18-tool");
    std::fs::write(&tool, "#!/bin/sh\n").expect("write");
    std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let candidate = looping.join("m18-tool");
    let cause = std::fs::metadata(&candidate).expect_err("precondition: the entry cannot be examined");

    let mut cmd = common::command(common::Console::Hidden);
    cmd.args(["m18-tool"])
        .env("PATH", std::env::join_paths([&looping, &open]).expect("join"));
    let error = cmd.spawn().expect_err("the entry stops the search");
    let cosca::error::Error::Io(e) = &error else {
        panic!("expected an I/O error, got {error:?}")
    };
    assert_eq!(e.raw_os_error(), None, "the code is down the chain: {e:?}");
    assert_eq!(e.kind(), cause.kind(), "{e:?}");
    assert_eq!(cosca::error::first_os_code(&error), Some(libc::ELOOP), "{error:?}");
    let report = cosca::error::Report::new(&error).to_string();
    for named in [&looping, &candidate] {
        assert!(
            report.contains(&format!("{named:?}")),
            "{named:?} is not named: {report}"
        );
    }
}

/// Under `on_lookup_error(PASS_OVER_ANY)` a bare name's search passes over a `PATH` entry it cannot
/// examine, and the program in a later entry runs; the default stops at the entry.
///
/// Mutant: the spawn searches under `STOP`, whatever the command says.
#[cfg(unix)]
#[skuld::test]
fn a_spawn_passes_over_an_unexaminable_entry_when_its_command_says_so() {
    use std::os::unix::fs::PermissionsExt;

    let root = tempfile::tempdir().expect("tempdir");
    let looping = looping_entry(root.path());
    let open = root.path().join("open");
    std::fs::create_dir(&open).expect("mkdir");
    let tool = open.join("m18-tool");
    std::fs::write(&tool, "#!/bin/sh\necho ran\n").expect("write");
    std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let path = std::env::join_paths([&looping, &open]).expect("join");

    let mut stopped = common::command(common::Console::Hidden);
    stopped.args(["m18-tool"]).env("PATH", &path);
    let error = stopped.spawn().expect_err("the default stops at the entry");
    assert_eq!(cosca::error::first_os_code(&error), Some(libc::ELOOP), "{error:?}");

    let mut passing = common::command(common::Console::Hidden);
    passing
        .args(["m18-tool"])
        .env("PATH", &path)
        .on_lookup_error(cosca::lookup::ErrorPolicy::PASS_OVER_ANY);
    let output = passing.output().expect("the program in the later entry runs");
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(output.stdout, b"ran\n", "{output:?}");
}

/// A search that passed over every entry and found nothing ends by the policy's miss: under
/// `FirstError` with the passed-over entry's error, which names it; under `Absent` as a program that is
/// not found, the bare `ENOENT`.
///
/// Mutant: the spawn searches under `STOP`, whatever the command says.
#[cfg(unix)]
#[skuld::test]
fn a_first_error_miss_names_the_entry_that_could_not_be_examined() {
    use cosca::lookup::{ErrorPolicy, MissKind};

    let root = tempfile::tempdir().expect("tempdir");
    let looping = looping_entry(root.path());
    let spawn = |policy: ErrorPolicy| {
        let mut cmd = common::command(common::Console::Hidden);
        cmd.args(["m18-tool"]).env("PATH", &looping).on_lookup_error(policy);
        cmd.spawn().expect_err("no entry holds the program")
    };

    let first = spawn(ErrorPolicy::pass_over([libc::ELOOP]).with_miss(MissKind::FirstError));
    assert_eq!(cosca::error::first_os_code(&first), Some(libc::ELOOP), "{first:?}");
    let report = cosca::error::Report::new(&first).to_string();
    assert!(report.contains("no later entry holds the program"), "{report}");
    assert!(
        report.contains(&format!("{looping:?}")),
        "the entry is not named: {report}"
    );

    let absent = spawn(ErrorPolicy::pass_over([libc::ELOOP]));
    assert_eq!(raw_errno(&absent), Some(libc::ENOENT), "{absent:?}");
}

/// A `PATH` entry no search can examine, whoever runs it (`ELOOP`): a symlink to itself.
#[cfg(unix)]
fn looping_entry(root: &std::path::Path) -> std::path::PathBuf {
    let entry = root.join("loop");
    std::os::unix::fs::symlink("loop", &entry).expect("symlink");
    let cause = std::fs::metadata(entry.join("m18-tool")).expect_err("precondition: the entry cannot be examined");
    assert_eq!(cause.raw_os_error(), Some(libc::ELOOP), "precondition: {cause:?}");
    entry
}

#[cfg(unix)]
fn target_env() -> &'static str {
    if cfg!(target_env = "gnu") {
        "gnu"
    } else if cfg!(target_env = "musl") {
        "musl"
    } else {
        "other"
    }
}

#[path = "../src/test_harness.rs"]
mod test_harness;

fn main() {
    test_harness::run_suite()
}
