//! Runtime-chosen fds can be >= 10. `/bin/sh` on Debian/Ubuntu is dash, whose `<&N` parses only a
//! single digit and fails with "Bad fd number" past 9 — so reads go through `/dev/fd/N`
//! (`read_fd`).

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{PipeReader, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};

use super::install;
use crate::child::spawn::in_child::{exit_code, spawn_sh, InChild};
use crate::test_own_process::{own_process, test_path};
use crate::test_stdio::RestoreStdio;

/// A throwaway file holding `content`, rewound to its start so a child reading it from the
/// beginning sees exactly `content`.
fn file_with(content: &str) -> File {
    let mut f = tempfile::tempfile().expect("tempfile");
    f.write_all(content.as_bytes()).expect("write tempfile");
    f.seek(SeekFrom::Start(0)).expect("seek to start");
    f
}

/// Spawn `/bin/sh -c script` through the ordinary spawn's entry with `mappings` installed exactly as a real
/// `Command::fd()` caller would, and return its captured stdout as a `String`.
fn run_sh(script: &str, mappings: BTreeMap<RawFd, OwnedFd>) -> String {
    let (stdout, steps) = sh_steps(mappings);
    output_of(script, stdout, steps)
}

/// The steps of a child whose stdout is a pipe (its read end is returned) and whose fds are `mappings`.
fn sh_steps(mappings: BTreeMap<RawFd, OwnedFd>) -> (PipeReader, InChild) {
    let (stdout_read, stdout_write) = std::io::pipe().expect("pipe");
    let mut steps = InChild::default();
    steps.map_stdio(super::Plan::stdio(BTreeMap::from([(1, OwnedFd::from(stdout_write))])));
    install(&mut steps, mappings).expect("install");
    (stdout_read, steps)
}

/// What `/bin/sh -c script` with `steps` writes to its stdout, whose read end is `stdout`. The script succeeds.
fn output_of(script: &str, mut stdout: PipeReader, steps: InChild) -> String {
    let started = spawn_sh(script, steps).expect("spawn /bin/sh");
    let mut written = String::new();
    stdout.read_to_string(&mut written).expect("read the stdout");
    assert_eq!(exit_code(&started), Some(0), "child failed");
    written
}

/// A shell snippet that reads `fd` via `/dev/fd/N`, never via `<&N` (see the module docs).
fn read_fd(fd: RawFd) -> String {
    format!("cat /dev/fd/{fd}")
}

// Basic mapping =====

#[skuld::test]
fn a_simple_mapping_lands_the_parent_fd_on_the_requested_child_number() {
    let f = file_with("hello-fd5");
    let out = run_sh(&read_fd(5), BTreeMap::from([(5, f.into())]));
    assert_eq!(out, "hello-fd5");
}

#[skuld::test]
fn empty_mappings_installs_nothing_and_spawns_normally() {
    assert_eq!(run_sh("echo ok", BTreeMap::new()).trim(), "ok");
}

// The "already on the right number" branch: CLOEXEC cleared in place, fd survives exec =====

#[skuld::test]
fn a_mapping_onto_its_own_current_number_clears_cloexec_so_the_fd_survives_exec() {
    let f = file_with("self-mapped");
    let owned: OwnedFd = f.into();
    let raw = owned.as_raw_fd();
    let out = run_sh(&read_fd(raw), BTreeMap::from([(raw, owned)]));
    assert_eq!(out, "self-mapped");
}

// Colliding mappings deliver each file's own content =====

/// Map file A onto file B's current number and file B onto file A's — the swap that, internally,
/// forces a collision-avoiding temporary-fd shuffle (mirrors command-fds' own `swap_mappings`
/// test). This only checks the externally visible outcome (each file's own content, uncorrupted);
/// it does not observe the shuffle itself, since any mechanism that resolves the collision without
/// corrupting either file's content would pass it too.
#[skuld::test]
fn colliding_mappings_deliver_each_files_own_content() {
    let a = file_with("AAA");
    let b = file_with("BBB");
    let a_owned: OwnedFd = a.into();
    let b_owned: OwnedFd = b.into();
    let a_raw = a_owned.as_raw_fd();
    let b_raw = b_owned.as_raw_fd();
    let out = run_sh(
        &format!("{}; {}", read_fd(b_raw), read_fd(a_raw)),
        BTreeMap::from([(b_raw, a_owned), (a_raw, b_owned)]),
    );
    // a's content now lives at b's old number (a -> b_raw), and vice versa.
    assert_eq!(
        out, "AAABBB",
        "the swap must deliver each file's OWN content, uncorrupted"
    );
}

/// Three-way rotation (A->B, B->C, C->A): the simple two-mapping swap above cannot catch a
/// shuffle that only handles ONE collision at a time.
#[skuld::test]
fn a_three_way_rotation_of_colliding_mappings_resolves_correctly() {
    let a = file_with("AAA");
    let b = file_with("BBB");
    let c = file_with("CCC");
    let a_owned: OwnedFd = a.into();
    let b_owned: OwnedFd = b.into();
    let c_owned: OwnedFd = c.into();
    let a_raw = a_owned.as_raw_fd();
    let b_raw = b_owned.as_raw_fd();
    let c_raw = c_owned.as_raw_fd();
    let out = run_sh(
        &format!("{}; {}; {}", read_fd(a_raw), read_fd(b_raw), read_fd(c_raw)),
        BTreeMap::from([(a_raw, c_owned), (b_raw, a_owned), (c_raw, b_owned)]),
    );
    assert_eq!(out, "CCCAAABBB");
}

// preserved_fds equivalent =====

#[cfg(target_os = "macos")]
#[skuld::test]
fn preserve_clears_cloexec_so_the_fd_survives_exec() {
    let f = file_with("preserved");
    let owned: OwnedFd = f.into();
    let raw = owned.as_raw_fd();
    let (stdout, mut steps) = sh_steps(BTreeMap::new());
    steps.preserve(owned);
    assert_eq!(output_of(&read_fd(raw), stdout, steps), "preserved");
}

/// Baseline for the previous test: the identical setup MINUS the preserve step must NOT
/// survive exec (`std`'s `File`/`OwnedFd` is `FD_CLOEXEC` by default) — proves the previous
/// test is actually exercising the CLOEXEC-clearing code path, not passing by accident (e.g.
/// because `/bin/sh` itself happened to inherit the fd some other way).
#[cfg(target_os = "macos")]
#[skuld::test]
fn without_preserve_the_fd_is_closed_at_exec() {
    let f = file_with("not-preserved");
    let owned: OwnedFd = f.into();
    let raw = owned.as_raw_fd();
    let out = run_sh(&format!("{} 2>/dev/null || echo CLOSED", read_fd(raw)), BTreeMap::new());
    drop(owned); // open in the parent across the spawn, as the preserve step's descriptor is
    assert_eq!(out.trim(), "CLOSED");
}

// Very large child fds fail at spawn, not at install =====

/// `child_fd == i32::MAX` must be ACCEPTED by `install` in the parent — its per-mapping
/// `F_DUPFD_CLOEXEC` search starts at 3 and never computes `i32::MAX + 1` at all — and fails only
/// later, in the child, at `dup2`: an ordinary `EBADF`, not a parent-side refusal and not an
/// abort.
#[skuld::test]
fn an_i32_max_child_fd_fails_at_spawn_not_at_install() {
    let f = file_with("x");
    let err = failed_spawn_of_true(BTreeMap::from([(i32::MAX, f.into())]));
    // EBADF (or whatever the target OS reports for an out-of-range dup2 target) — not a crash,
    // not a hang, just a normal io::Error.
    assert!(err.raw_os_error().is_some(), "expected an OS error, got {err:?}");
}

/// The error of the spawn of `true` with `mappings` installed, which must fail.
fn failed_spawn_of_true(mappings: BTreeMap<RawFd, OwnedFd>) -> std::io::Error {
    let (_stdout, steps) = sh_steps(mappings);
    match spawn_sh("true", steps) {
        Err(err) => err,
        Ok(started) => panic!("the spawn succeeded (child {})", started.pid),
    }
}

/// Lowers this process's soft `RLIMIT_NOFILE` to 256, which its children inherit: the limit the tests below
/// need for the child's `dup2`s. For a process of the test's own, which the `Completion` witnesses.
fn lower_the_limit_to_256(_own_process: &crate::test_own_process::Completion) {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: reads and lowers this process's own limit, which only this process's own test uses.
    unsafe {
        assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit), 0);
        limit.rlim_cur = 256;
        assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &limit), 0, "lower the limit");
    }
}

/// An out-of-range but representable child fd (e.g. one far beyond any real process' open-file
/// limit) is NOT a parent-side rejection — `install` accepts it, and the resulting spawn fails
/// at `dup2` in the child instead, surfaced as an ordinary `Err` from `Command::spawn` rather
/// than an abort. This is the process-level regression test; `cosca::Command::fd`-level coverage
/// lives in `tests/spawn_io.rs`.
///
/// The test's own process lowers its `RLIMIT_NOFILE` to 256, which the child inherits, so `1_000_000` is
/// guaranteed out of range for THIS spawn regardless of the host's own ambient `ulimit -n`. Without it, this
/// would depend on the runner: on Linux, a soft limit raised past `1_000_000` is entirely ordinary (see
/// `tests/common::RestoreRlimitNofile`'s doc), so the same `dup2` this test expects to fail could instead
/// succeed.
#[skuld::test]
fn an_out_of_range_but_representable_child_fd_fails_at_spawn_not_at_install() {
    let Some(done) = own_process(
        test_path!(an_out_of_range_but_representable_child_fd_fails_at_spawn_not_at_install),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    lower_the_limit_to_256(&done);
    let err = failed_spawn_of_true(BTreeMap::from([(1_000_000, file_with("x").into())]));
    // EBADF (or whatever the target OS reports for an out-of-range dup2 target) — not a crash,
    // not a hang, just a normal io::Error.
    assert!(err.raw_os_error().is_some(), "expected an OS error, got {err:?}");
}

// One distant child_fd must not inflate every temporary past a tight RLIMIT_NOFILE =====

/// A single distant `child_fd` (here 255) must not push every OTHER mapping's temporary-fd
/// search above it too — even when the collision that actually needs a temporary (the A/B swap
/// below) has plenty of free numbers well below that ceiling. Under a tight `RLIMIT_NOFILE` (256,
/// so fd 255 is the highest valid number), this module's per-mapping `F_DUPFD_CLOEXEC(fd, 3)`
/// search must resolve the swap using a low temporary, independent of the numerically distant
/// 255 target.
#[skuld::test]
fn a_distant_high_target_does_not_inflate_every_other_temporary_past_a_tight_rlimit() {
    // The test's own process lowers its limit, which the child inherits.
    let Some(done) = own_process(
        test_path!(a_distant_high_target_does_not_inflate_every_other_temporary_past_a_tight_rlimit),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let a = file_with("AAA");
    let b = file_with("BBB");
    let c = file_with("CCC");
    let a_owned: OwnedFd = a.into();
    let b_owned: OwnedFd = b.into();
    let c_owned: OwnedFd = c.into();
    let a_raw = a_owned.as_raw_fd();
    let b_raw = b_owned.as_raw_fd();
    let script = format!("{}; {}", read_fd(b_raw), read_fd(a_raw));
    let mappings = BTreeMap::from([
        (b_raw, a_owned),
        (a_raw, b_owned),
        // Numerically distant but still a valid fd under the 256 rlimit (0..255) — must not push
        // the swap's temporary search past the rlimit ceiling.
        (255, c_owned),
    ]);

    lower_the_limit_to_256(&done);
    assert_eq!(
        run_sh(&script, mappings),
        "AAABBB",
        "the swap must still resolve correctly even with a numerically distant child_fd \
         elsewhere in the mapping set"
    );
}

// A parent_fd below fd 3 must not be clobbered by the child's stdio dup2 =====

/// A mapping whose parent-side source starts out sitting at fd 2 — because the current process
/// just closed its own fd 2 and the source is the next thing opened — must not be silently
/// repointed to the stderr pipe the child's stdio plan `dup2`s onto fd 2. That plan runs before the
/// fd map's, so without a parent-side relocation, the map's later `dup2(2, 3)` would duplicate the
/// stderr pipe (now sitting at fd 2) instead of the mapping's actual source. Reproduces the bug
/// measured on tokio: `close(2)`, `stderr(pipe())` + `fd(3, null)` delivered the stderr pipe's bytes
/// through fd 3 instead of the mapping's real source.
///
/// Mutant: the relocation above stdio is dropped.
#[skuld::test]
fn a_source_starting_below_fd_3_is_moved_before_stdio_dup2_can_clobber_it() {
    let Some(done) = own_process(
        test_path!(a_source_starting_below_fd_3_is_moved_before_stdio_dup2_can_clobber_it),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let _restore = RestoreStdio::close(&done, &[2]);
    // The next fd opened lands at 2 (just closed above by `RestoreStdio::close`) — this IS the
    // mapping's source, at the exact number the bug needs to reproduce.
    let owned: OwnedFd = file_with("fd3-token").into();
    assert_eq!(
        owned.as_raw_fd(),
        2,
        "test setup invariant: the source must land exactly at fd 2 to reproduce the bug"
    );
    let (stdout_read, stdout_write) = std::io::pipe().expect("pipe");
    let (mut stderr_read, stderr_write) = std::io::pipe().expect("pipe");
    let mut steps = InChild::default();
    steps.map_stdio(super::Plan::stdio(BTreeMap::from([
        (1, OwnedFd::from(stdout_write)),
        (2, OwnedFd::from(stderr_write)),
    ])));
    install(&mut steps, BTreeMap::from([(3, owned)])).expect("install");

    let script = format!(
        // Without the relocation fd 3 is the stderr pipe, and `cat` on it would block on its own writer.
        "if test -f /dev/fd/3; then {} >&1; else printf %s fd3-is-not-a-regular-file; fi; echo unrelated-stderr >&2",
        read_fd(3)
    );
    let stdout = output_of(&script, stdout_read, steps);
    let mut stderr = String::new();
    stderr_read.read_to_string(&mut stderr).expect("read the stderr");
    assert_ne!(
        stdout, "fd3-is-not-a-regular-file",
        "fd 3 in the child is not a regular file: the relocation is missing and fd 3 is the stderr pipe"
    );
    assert_eq!(
        stdout, "fd3-token",
        "fd 3 in the child must deliver the mapping's OWN source, not whatever the stdio plan later put \
         at the parent-side fd 2 number"
    );
    assert_eq!(
        stderr.trim(),
        "unrelated-stderr",
        "the stderr pipe must carry only the child's own stderr writes, not fd 3's bytes"
    );
}

/// A relocated low `parent_fd`'s ORIGINAL number must stay open (busy) in the parent for as long
/// as the steps that hold it (`std_cmd`'s `pre_exec` closure on macOS) exist — not just until
/// `install` returns. Freeing it any earlier hands that exact number back to the OS right before
/// the spawn does its own internal fd allocation (e.g. its child-to-parent error-reporting pipe, or
/// any piped stdio), which can then claim that same number in the parent and collide with a dup2
/// the child makes before the fd map's step runs — so the freed number ends up serving two
/// different purposes across the fork, corrupting whichever one loses.
#[skuld::test]
fn a_relocated_low_parent_fd_stays_open_in_the_parent_until_its_steps_drop() {
    let Some(done) = own_process(
        test_path!(a_relocated_low_parent_fd_stays_open_in_the_parent_until_its_steps_drop),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let _restore = RestoreStdio::close(&done, &[2]);
    // The next fd opened lands at 2 (just closed above by `RestoreStdio::close`).
    let owned: OwnedFd = file_with("kept-open").into();
    assert_eq!(
        owned.as_raw_fd(),
        2,
        "test setup invariant: the source must land exactly at fd 2 to reproduce the bug"
    );

    let mut steps = InChild::default();
    install(&mut steps, BTreeMap::from([(5, owned)])).expect("install");

    // fd 2, in THIS process, must still be a live descriptor right after `install` returns —
    // freeing it earlier is exactly the bug: it must stay open until `steps` itself (and the
    // Plan it owns) drops.
    let still_open = unsafe { libc::fcntl(2, libc::F_GETFD) } != -1;
    assert!(
        still_open,
        "the original low fd (2) must remain open across install() — it must not be freed \
         back to the OS before the spawn's own fd allocations have run"
    );

    drop(steps); // only now may the retired original actually close

    // Once `steps` (and the `Plan`/`retired` it owned) has dropped, fd 2 must actually be freed —
    // proving `_retired` isn't just leaked open for the life of the process.
    let closed_after_drop = unsafe { libc::fcntl(2, libc::F_GETFD) } == -1;
    assert!(
        closed_after_drop,
        "the retired original fd (2) must be closed once its steps drop, not leaked open"
    );
}
