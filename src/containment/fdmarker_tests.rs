//! Sweep tests. They run against the real host process table with real descriptors, because a
//! sweep fired at a synthetic table proves nothing. A test states `FakeKernel` rows over the host's
//! only to make one read fail or be refused, which the host cannot be made to do on demand; every
//! other read is the host's.
//!
//! Three rules these tests obey, because trials overlap in one process under `--nocapture`
//! with `--test-threads` > 1 (nextest runs each test in its own process):
//! never clear `FD_CLOEXEC` on a descriptor of the test process (a concurrent fork+exec on
//! another thread would leak it into an unrelated child); never key a log assertion on the
//! shared pid alone (every test shares it) — key on the marker handle; and every test that
//! calls `install()` (opening a write-end fd this process holds, CLOEXEC or not) holds
//! `crate::spawn_lock()` for its WHOLE body, WHETHER OR NOT that test itself goes on to spawn.
//! The exposure is not "this test's own fork races its own write end" — it is "ANY sibling
//! test's fork, anywhere in this shared process, can land while THIS test's write end happens
//! to be open" — so the guard is owed by every test that opens one, not only the ones that also
//! fork. Without it, a sibling test's `.spawn()` could fork WHILE this test's marker write end
//! is open, transiently inheriting it; if that sibling is mid-`hard_kill()`/`holders()` at that
//! exact moment, its sweep would find and SIGKILL the bystander child.
//! The two tests that start their child on the spawn core hold it for the install alone, since the
//! core's start takes it: they sweep nothing.
//!
//! The lock excludes every cosca spawn, and every raw spawn of this test binary takes it too.

use crate::child::spawn::in_child::InChild;
use crate::test_child::{await_member_ready, member_command};
use crate::test_groups::{setuid, Group};
use std::io::BufRead;
use std::os::fd::{AsFd, AsRawFd};

use super::{holders, holds_marker, holds_marker_query, pipe_handle_of, MarkerQuery, PipeFdInfo, PROC_PIDFDPIPEINFO};

/// A root no process holds and no process can be a child of (past `PID_MAX`), so the ppid-walk
/// channel finds nothing and a test sees only the channels it is about.
pub(crate) fn inert_root() -> crate::identity::ProcessId {
    crate::identity::ProcessId::from_parts_for_test(0x7FFF_FFF0, crate::identity::Key::for_test(1))
}

/// `install` on `cmd`, as the only step of a std hook, for a test that spawns it as a holder of the marker.
pub(crate) fn install_on(
    cmd: &mut std::process::Command,
    reserved: &[std::os::fd::RawFd],
) -> Result<super::PreparedMarker, crate::error::Error> {
    let mut steps = InChild::default();
    let prepared = super::install(&mut steps, reserved, &host_kernel())?;
    crate::child::spawn::in_child::register_alone(cmd, steps);
    Ok(prepared)
}

/// `prepared`, whose marker's sweeps read through a kernel that refuses every read of `pid`'s record,
/// as the OS can: the identity of `pid` is `Unknown`.
fn refusing_reads_of(prepared: super::PreparedMarker, pid: crate::identity::RawPid) -> super::PreparedMarker {
    reading_through(prepared, crate::identity::unreadable(pid))
}

/// `prepared`, whose marker's sweeps read through `kernel`.
fn reading_through(
    prepared: super::PreparedMarker,
    kernel: impl crate::identity::Kernel + Send + 'static,
) -> super::PreparedMarker {
    super::PreparedMarker {
        kernel: crate::identity::spawn_kernel(kernel),
        ..prepared
    }
}

fn all_pids() -> Vec<crate::identity::RawPid> {
    crate::containment::enumerate::snapshot(&crate::identity::HostKernel).0
}

// No standalone layout test: the layout is guarded at compile time by the
// `const _: () = assert!(…)` trio in the implementation (the crate does not build if it's
// wrong), and at runtime by `a_live_pipe_has_a_nonzero_handle_distinct_per_end` plus the sweep
// tests below (the wrong struct returns `<= 0` and finds nobody — measured fact B's note). A
// test comparing hand-transcribed copies of the same measured-fact table against each other
// would not catch a transcription error either copy shared, so it adds no independent coverage.

/// A real pipe has a readable handle; the two ends are distinct kernel objects with distinct
/// handles, so matching on the write end's handle cannot match a process holding only a read end.
#[skuld::test]
fn a_live_pipe_has_a_nonzero_handle_distinct_per_end() {
    let (r, w) = std::io::pipe().expect("pipe");
    let hw = pipe_handle_of(w.as_fd()).expect("the write end is a pipe");
    let hr = pipe_handle_of(r.as_fd()).expect("the read end is a pipe");
    assert_ne!(hw, 0, "a live pipe's handle must be non-zero");
    assert_ne!(hw, hr, "the two ends of a pipe are distinct kernel objects");
}

/// The mechanism's identity claim needs more than "a released handle isn't reissued while
/// held" — it needs simultaneously-LIVE pipes to never share a handle, or `holders()` could
/// match an unrelated live process by coincidence and get it SIGKILL'd. Measured directly
/// rather than inferred from the `VM_KERNEL_ADDRHASH` name (which suggests a lossy hash): a
/// one-off measurement backing this claim used 20,000 simultaneously-live pipes (40,000
/// handles) on an unconstrained shell (see the final report). THIS test deliberately uses far
/// fewer: macOS's launchd-inherited soft `RLIMIT_NOFILE` defaults to 256 (measured on this host
/// via `launchctl limit maxfiles`), which is what a CI runner gets unless a step raises it, and
/// when trials overlap in one process (`--nocapture` with `--test-threads` > 1) — parking thousands of
/// descriptors here would both risk this test's own `pipe()` calls panicking with `EMFILE` and
/// starve concurrently-running sibling tests' `pipe()`/`File::open` calls into spurious `EMFILE`
/// failures. `N = 50` (100 descriptors) leaves comfortable headroom under even the unraised
/// default while still meaningfully exercising "many simultaneously-live handles, checked
/// pairwise" — weaker statistical power than the one-off 20,000-pipe measurement, but a
/// regression-pinning unit test's job here is to catch a REVERSION of the property (e.g. a
/// kernel/SDK change that reintroduces collisions), not to reproduce the full-scale measurement
/// inside a resource-constrained test process.
#[skuld::test]
fn many_simultaneously_live_pipes_never_share_a_handle() {
    const N: usize = 50;
    let mut pipes = Vec::with_capacity(N);
    for _ in 0..N {
        pipes.push(std::io::pipe().expect("pipe"));
    }
    let mut handles: Vec<u64> = Vec::with_capacity(N * 2);
    for (r, w) in &pipes {
        handles.push(pipe_handle_of(r.as_fd()).expect("read end handle"));
        handles.push(pipe_handle_of(w.as_fd()).expect("write end handle"));
    }
    let unique: std::collections::HashSet<u64> = handles.iter().copied().collect();
    assert_eq!(
        unique.len(),
        handles.len(),
        "{} simultaneously-live pipe handles must all be distinct; found {} unique among {}",
        N,
        unique.len(),
        handles.len()
    );
}

/// A non-pipe descriptor is reported as "not a pipe", never as handle 0.
#[skuld::test]
fn a_non_pipe_descriptor_has_no_pipe_handle() {
    let f = std::fs::File::open("/dev/null").expect("open /dev/null");
    assert!(
        pipe_handle_of(f.as_fd()).is_none(),
        "a character device is not a pipe and must not yield a pipe handle"
    );
}

/// THE MECHANISM'S CENTRAL SAFETY INVARIANT, measured rather than assumed. Once every write
/// end is closed, the kernel frees the pipe pair only if the read end is gone too — so while
/// the supervisor holds the read end, no newly created pipe on this host can ever carry the
/// marker's handle. (With BOTH ends closed the handle is re-issued to the very next pipe,
/// every time, which is why `Marker` owns the read end for its whole life.)
#[skuld::test]
fn holding_the_read_end_keeps_the_handle_from_being_reissued() {
    let (read, write) = std::io::pipe().expect("pipe");
    let handle = pipe_handle_of(write.as_fd()).expect("write end handle");
    drop(write); // the "tree drained" moment: the last write end goes away

    // Churn: allocate and free pipes, looking for the handle to come back.
    for _ in 0..2000 {
        let (r2, w2) = std::io::pipe().expect("churn pipe");
        let h2 = pipe_handle_of(w2.as_fd()).expect("churn handle");
        assert_ne!(
            h2, handle,
            "a new pipe took the marker's handle while the read end was still held — \
             the sweep could match an unrelated process"
        );
        drop((r2, w2));
    }
    drop(read);
}

/// The sweep must find this process, which really does hold the write end.
#[skuld::test]
fn the_sweep_finds_this_process_holding_the_marker() {
    let (_r, w) = std::io::pipe().expect("pipe");
    let handle = pipe_handle_of(w.as_fd()).expect("write end handle");
    let me = std::process::id();
    let found = holders(handle, &all_pids());
    assert!(
        found.iter().any(|h| h.pid == me),
        "the sweep must find pid {me}, which holds the marker; found {found:?}"
    );
    assert!(
        holds_marker(me, handle),
        "the single-pid membership check must agree with the sweep"
    );
}

/// `PROC_PIDFDPIPEINFO` on an fd that is not currently a pipe on the calling process — never
/// opened, already closed, or open but a different fd type — is measured to return `0` with
/// `errno == EBADF` in every case (not `ENOENT`/`EINVAL`/a type-specific code), pinned here so
/// `fd_pipe_info`'s `Absent` classification cannot silently drift from what the kernel actually
/// reports. Measured directly on this host: a never-opened fd, a closed-then-reused-numerically
/// pipe fd, and an open regular-file fd all produced identical `(0, EBADF)`.
#[skuld::test]
fn proc_pidfdinfo_on_a_non_pipe_fd_returns_zero_with_ebadf_not_a_type_specific_code() {
    let me = std::process::id() as libc::c_int;
    let mut info: PipeFdInfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<PipeFdInfo>() as libc::c_int;

    // A regular file is open, valid, and NOT a pipe — this is the case the plan's own
    // `Absent` classification must cover, distinct from a genuinely unopened descriptor.
    let file = std::fs::File::open("/dev/null").expect("open /dev/null");
    // SAFETY: `info`'s pointer and `size` match; `file`'s fd stays valid for this call.
    let n = unsafe {
        *libc::__error() = 0;
        libc::proc_pidfdinfo(
            me,
            file.as_raw_fd(),
            PROC_PIDFDPIPEINFO,
            &mut info as *mut _ as *mut libc::c_void,
            size,
        )
    };
    let e = std::io::Error::last_os_error();
    assert_eq!(
        n, 0,
        "a non-pipe fd is measured to return 0, not a negative value; got {n}"
    );
    assert_eq!(
        e.raw_os_error(),
        Some(libc::EBADF),
        "a non-pipe fd is measured to fail with EBADF specifically (not ENOENT/EINVAL); got {e}"
    );
}

/// `holds_marker_query` must report `Denied`, not `NotHeld`, when the WHOLE-pid fd list read
/// is refused — collapsing the two would silently reclassify "still a member, now unreachable"
/// as "no longer a member" (the exact failure `MarkerQuery` exists to prevent; see its doc
/// comment). pid 1 (launchd, root-owned) is the same real, deterministic, unprivileged-EPERM
/// oracle `proc_pidlistfds_denial_returns_zero_with_eperm_not_negative` already establishes —
/// no fault injection needed for this one, since a real, always-available denial exists. The
/// handle value passed is irrelevant: the denial happens before any per-fd handle comparison.
#[skuld::test]
fn holds_marker_query_reports_denied_not_not_held_for_an_unqueryable_pid() {
    assert_eq!(
        holds_marker_query(1, 0),
        MarkerQuery::Denied,
        "pid 1 must be unqueryable (EPERM) to an unprivileged caller; a Denied fd-list read \
         must not be reported as NotHeld"
    );
}

/// A handle naming no live pipe finds nobody, and must not panic or mis-match. `0` is never a
/// valid `pipe_handle` (established above by `a_live_pipe_has_a_nonzero_handle_distinct_per_end`)
/// and cannot become one through any amount of churn (overlapping trials churn pipes in one
/// process), so this is race-free by
/// construction rather than by timing luck.
#[skuld::test]
fn a_dead_handle_finds_no_holders() {
    assert!(
        !holds_marker(std::process::id(), 0),
        "handle 0 is never a valid pipe_handle and must not be reported as held"
    );
}

// Installing the marker on a spawn =====

/// `fd_map::preserve` only clears FD_CLOEXEC — it does not renumber, so the marker keeps the
/// parent's descriptor NUMBER inside the child. `fd_map`'s user mappings `dup2` onto
/// their `child_fd` numbers in the same forked child, closing whatever occupies them, so a
/// marker on one of those numbers would be silently clobbered and the tree would silently
/// lose membership. `F_DUPFD_CLOEXEC` never overwrites an open descriptor, so only `child_fd`
/// values are hazards; an earlier step `dup2`s the child's stdio onto 0-2, so those are too.
#[skuld::test]
fn the_marker_fd_is_chosen_clear_of_reserved_child_fds_stdio_and_the_conventional_shell_range() {
    use super::{safe_marker_fd, HIGH_FLOOR};
    assert_eq!(
        safe_marker_fd(7, &[]),
        HIGH_FLOOR,
        "even a low, uncontested candidate is raised clear of the conventional shell-\
         redirection range (3-9), not merely clear of stdio"
    );
    assert_eq!(
        safe_marker_fd(HIGH_FLOOR + 3, &[]),
        HIGH_FLOOR + 3,
        "a candidate already above the floor is kept"
    );
    assert!(
        safe_marker_fd(7, &[HIGH_FLOOR]) > HIGH_FLOOR,
        "a candidate colliding with a reserved fd must move up, even above the floor"
    );
    assert!(
        safe_marker_fd(4, &[3, 4, HIGH_FLOOR + 5]) > HIGH_FLOOR + 5,
        "the marker must clear the HIGHEST reserved fd, whether below or above the floor"
    );
    assert!(safe_marker_fd(1, &[]) >= 3, "the marker must never sit on a stdio slot");
    assert!(
        safe_marker_fd(0, &[3]) >= HIGH_FLOOR,
        "the high floor applies regardless of how low the reserved set is"
    );
}

/// The placement contract, asserted on the placed number itself: `install` must move the
/// marker above every reserved child fd it is told about.
///
/// Nothing is spawned here, but `install()` still opens a real, CLOEXEC'd write end in
/// THIS process that stays open for the rest of the test's body (module docs above) — the
/// fork-bystander exposure the lock guards against does not depend on this specific test ever
/// spawning, only on the write end being open while ANY sibling test forks.
#[skuld::test]
fn install_places_the_marker_above_every_reserved_child_fd() {
    let _serialize = crate::spawn_lock();
    let reserved = [3, 4, 5, 6, 7, 8, 9, 10];
    let mut steps = InChild::default();
    let prepared = super::install(&mut steps, &reserved, &host_kernel()).expect("install");
    assert!(
        prepared.fd > 10,
        "the marker landed on fd {}, which a user mapping would dup2 over",
        prepared.fd
    );
}

/// The same contract end to end, against a REAL colliding mapping: the child gets an fd
/// mapping on the number the marker would naturally have taken, and must still be a holder.
#[skuld::test]
fn a_child_with_a_colliding_fd_mapping_still_holds_the_marker() {
    use crate::child::spawn::fd_map;
    use std::collections::BTreeMap;

    let (stdin_read, stdin_write) = std::io::pipe().expect("pipe");
    let (stdout_read, stdout_write) = std::io::pipe().expect("pipe");
    let filler = std::fs::File::open("/dev/null").expect("open /dev/null");
    let mut steps = InChild::default();
    steps.map_stdio(fd_map::Plan::stdio(BTreeMap::from([
        (0, stdin_read.into()),
        (1, stdout_write.into()),
    ])));
    let (natural, prepared) = {
        let _serialize = crate::spawn_lock();
        let (_probe_r, probe_w) = std::io::pipe().expect("probe pipe");
        // The number `install` would pick with nothing reserved.
        let natural = super::safe_marker_fd(probe_w.as_fd().as_raw_fd(), &[]);
        drop(probe_w);
        let prepared = super::install(&mut steps, &[natural], &host_kernel()).expect("install");
        (natural, prepared)
    };
    let handle = prepared.handle;
    fd_map::install(&mut steps, BTreeMap::from([(natural, filler.into())])).expect("unique child fd");
    let started = crate::child::spawn::in_child::spawn_sh("echo $$; read _ignored", steps).expect("spawn sh");
    let mut out = std::io::BufReader::new(stdout_read);
    let mut line = String::new();
    out.read_line(&mut line).expect("read pid line");
    let kid: crate::identity::RawPid = line.trim().parse().expect("child pid");

    assert!(
        holds_marker(kid, handle),
        "a user fd mapping on fd {natural} must not clobber the marker in the child"
    );
    let _keep_alive = prepared.read;

    drop(stdin_write); // EOF releases the child (cleanup, not an assertion)
    _ = crate::child::spawn::in_child::exit_code(&started);
}

/// A real spawn through the real installer: the child must be a holder, and the SUPERVISOR
/// must not be — it hands the write end away, so it is never a member of its own tree.
#[skuld::test]
fn install_hands_the_marker_to_the_child_and_keeps_the_supervisor_out() {
    use crate::child::spawn::fd_map::Plan;
    use std::collections::BTreeMap;

    let (stdin_read, stdin_write) = std::io::pipe().expect("pipe");
    let (stdout_read, stdout_write) = std::io::pipe().expect("pipe");
    let mut steps = InChild::default();
    steps.map_stdio(Plan::stdio(BTreeMap::from([
        (0, stdin_read.into()),
        (1, stdout_write.into()),
    ])));
    let prepared = {
        let _serialize = crate::spawn_lock();
        super::install(&mut steps, &[], &host_kernel()).expect("install")
    };
    let handle = prepared.handle;
    // The spawn drops the steps, which own the write end: that closes the supervisor's copy.
    let started = crate::child::spawn::in_child::spawn_sh("echo $$; read _ignored", steps).expect("spawn sh");

    let mut out = std::io::BufReader::new(stdout_read);
    let mut line = String::new();
    out.read_line(&mut line).expect("read pid line");
    let kid: crate::identity::RawPid = line.trim().parse().expect("child pid");

    let found = holders(handle, &all_pids());
    assert!(
        found.iter().any(|h| h.pid == kid),
        "the child must inherit the marker across exec; found {found:?}"
    );
    assert!(
        !found.iter().any(|h| h.pid == std::process::id()),
        "the supervisor must not hold the marker, or a sweep could signal it; found {found:?}"
    );
    let _keep_alive = prepared.read;

    drop(stdin_write);
    _ = crate::child::spawn::in_child::exit_code(&started);
}

/// A holder whose descriptor survives exec is NOT an imminent membership loss, so no warning
/// is due. The check runs against a spawned child (whose copy `fd_map::preserve` has
/// already un-CLOEXEC'd) rather than by mutating this process's own fd table, which a concurrent
/// fork+exec on another thread would leak. The assertion keys on the per-pid message
/// (`fd marker {handle:#x}: holder pid {kid} will lose the marker…`), not on the handle alone:
/// when trials overlap in one process (`--nocapture` with `--test-threads` > 1), the marker
/// write end is open in that shared process from `install()` until `drop(cmd)` — a SIBLING test's `Command::spawn()` forking in
/// that window transiently inherits this fd into a not-yet-`exec`'d bystander (documented in
/// "Holding the read end is a precondition of soundness"), whose CLOEXEC-armed copy of THIS
/// handle would satisfy a handle-only negative check by accident. Keying on the child's own pid
/// too makes that bystander unable to satisfy or spoil the assertion.
#[skuld::test]
fn a_child_holding_a_non_cloexec_marker_produces_no_exec_warning() {
    let _serialize = crate::spawn_lock();
    crate::log_capture::install();
    let mut cmd = std::process::Command::new("/bin/sh");
    cmd.arg("-c")
        .arg("echo $$; read _ignored")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped());
    let prepared = install_on(&mut cmd, &[]).expect("install");
    let handle = prepared.handle;
    #[allow(
        clippy::disallowed_methods,
        reason = "the test holds spawn_lock for its whole body via `_serialize`"
    )]
    let mut child = cmd.spawn().expect("spawn sh");
    drop(cmd);
    let mut out = std::io::BufReader::new(child.stdout.take().expect("piped stdout"));
    let mut line = String::new();
    out.read_line(&mut line).expect("read pid line");
    let kid: crate::identity::RawPid = line.trim().parse().expect("child pid");

    let mark = crate::log_capture::mark();
    let found = holders(handle, &all_pids());
    let theirs = found.iter().find(|h| h.pid == kid).expect("the child holds the marker");
    assert!(
        !theirs.clexec,
        "fd_map::preserve clears FD_CLOEXEC in the child, so the marker survives its next exec"
    );
    assert!(
        !crate::log_capture::contains_since(
            mark,
            &format!("fd marker {handle:#x}: holder pid {kid} will lose the marker")
        ),
        "no exec warning is due for pid {kid}, whose own descriptor survives exec"
    );
    let _keep_alive = prepared.read;

    drop(child.stdin.take());
    _ = child.wait();
}

/// The complement: a holder whose descriptor is CLOEXEC WILL lose membership at its next exec,
/// and that must be visible one exec in advance via both `Holder.clexec` and a log line.
///
/// Constructed self-referentially against THIS test process, not a spawned child. A live
/// holder whose ONLY copy is CLOEXEC needs to be observed AFTER the exec that starts it, but
/// arming `FD_CLOEXEC` in a `pre_exec` hook closes the descriptor AT the exec that immediately
/// follows — it never survives to be observed as a live holder at all. Setting the flag from
/// WITHIN a live, already-running process is what the real property requires, and nothing
/// available to a unit test (`/bin/sh` has no `fcntl` builtin; a compiled testbin mode is
/// unavailable here — Global Constraints) can do that post-exec. `std::io::pipe()` sets
/// `FD_CLOEXEC` on both ends by default (the reason `install()` needs `F_DUPFD_CLOEXEC` +
/// `fd_map::preserve` to make the write end survive an exec at all), so a bare pipe's write end,
/// right here in this process, IS already the exact state under test — no fd-table mutation
/// needed, so this does not touch the "never clear FD_CLOEXEC on this process's own
/// descriptors" rule (that rule is about CLEARING an existing flag; this relies on the
/// default, never-cleared SET state).
#[skuld::test]
fn a_cloexec_holder_is_reported_and_warned_about() {
    crate::log_capture::install();
    let (_r, w) = std::io::pipe().expect("pipe");
    let handle = pipe_handle_of(w.as_fd()).expect("write end handle");
    let me = std::process::id();

    let mark = crate::log_capture::mark();
    let found = holders(handle, &all_pids());
    let theirs = found
        .iter()
        .find(|h| h.pid == me)
        .expect("this process holds the marker");
    assert!(theirs.clexec, "std::io::pipe() sets FD_CLOEXEC on both ends by default");
    assert!(
        crate::log_capture::contains_since(
            mark,
            &format!("fd marker {handle:#x}: holder pid {me} will lose the marker at its next exec")
        ),
        "an imminent membership loss must leave a log line naming the marker and the pid"
    );
}

/// THE DOCUMENTED ESCAPE, pinned by a test rather than by prose: a child that closes the
/// inherited descriptor leaves the containment set.
///
/// Ordered by a real handshake on BOTH sides of the close, not merely on the print after it:
/// printing `$$` alone orders nothing against the very next statement in the same script, since
/// nothing blocks the child between them — a shell runs its own script far faster than the
/// parent can complete a multi-syscall `holders()` scan, so the first check would otherwise race
/// the close and could observe it already gone (measured: it reliably does, on this host). The
/// child instead blocks on its own `read` immediately after printing `$$`, and only the
/// PARENT'S write releases it into the close — so the first `holds_marker` check is guaranteed
/// to run while the descriptor is still open, not merely likely to.
#[skuld::test]
fn a_child_that_closes_the_marker_leaves_the_holder_set() {
    let _serialize = crate::spawn_lock();
    let mut cmd = high_fd_shell();
    cmd.stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped());
    let prepared = install_on(&mut cmd, &[]).expect("install");
    let (handle, marker_fd) = (prepared.handle, prepared.fd);
    cmd.arg("-c").arg(format!(
        "echo $$; read _go; exec {marker_fd}>&-; echo closed; read _ignored"
    ));
    #[allow(
        clippy::disallowed_methods,
        reason = "the test holds spawn_lock for its whole body via `_serialize`"
    )]
    let mut child = cmd.spawn().expect("spawn bash");
    drop(cmd);

    let mut stdin = child.stdin.take().expect("piped stdin");
    let mut out = std::io::BufReader::new(child.stdout.take().expect("piped stdout"));
    let mut line = String::new();
    out.read_line(&mut line).expect("read pid line");
    let kid: crate::identity::RawPid = line.trim().parse().expect("child pid");
    assert!(
        holds_marker(kid, handle),
        "the child inherited the marker, and must still hold it while blocked before its own close"
    );

    use std::io::Write;
    stdin.write_all(b"go\n").expect("release the child into its close");

    line.clear();
    out.read_line(&mut line).expect("read closed line");
    assert_eq!(
        line.trim(),
        "closed",
        "the child must confirm the close before the second check"
    );
    assert!(
        !holds_marker(kid, handle),
        "close(fd) leaves the containment set — the documented limit"
    );
    let _keep_alive = prepared.read;

    drop(stdin);
    _ = child.wait();
}

/// Each real failure arm of `install` fails with `Error::Containment` naming which step failed
/// (what `prepare` returns for `Strongest` and logs for the modes that degrade). The seams replace
/// the SYSCALL result, so the genuine branch — its own error and its own early return — is what
/// executes.
///
/// **Deliberate, documented exception to this crate's no-mocks rule**, not an oversight: these
/// three syscalls (`pipe()`, `F_DUPFD_CLOEXEC`, and "the marker pipe has no readable handle")
/// are genuinely hard to fail for real inside this suite without collateral damage.
/// `RLIMIT_NOFILE` (the textbook way to force `pipe()`/`fcntl` to fail) is PROCESS-WIDE, and
/// when trials overlap in one process (`--nocapture` with `--test-threads` > 1), lowering it would spuriously
/// fail any concurrently-running sibling test that happens to open a file or pipe at that
/// moment. The third arm (`pipe_handle_of` returning `None`) has no realistic real-world
/// trigger at all on a healthy pipe. The seam exercises exactly the code adjacent to each
/// injection point (each wrapper's own `if fault::take_if(X) { … }` arm), which is what needs
/// covering here; the SYSCALLS themselves (`pipe()`, `F_DUPFD_CLOEXEC`, `proc_pidfdinfo`) are
/// exercised for real, unmocked, by every OTHER test in this file's success paths. **State this
/// plainly rather than implying more:** this test proves `install`'s three early-return arms
/// compile and fail with the right message — it does NOT prove `install` fails correctly under a
/// genuine OS-level `pipe()`/`fcntl`/`proc_pidfdinfo` failure (`EMFILE`, `ENFILE`, …), whose exact
/// errno/shape this seam does not attempt to reproduce.
#[skuld::test]
fn each_install_failure_arm_fails_and_says_which_step_failed() {
    use super::fault::{set_fault, Fault};
    // `install` makes its pipe under `spawn_lock`, as a spawn does.
    let _spawn_lock = crate::spawn_lock();
    for (fault, marker) in [
        (Fault::Pipe, "fd marker: pipe() failed"),
        (Fault::Place, "fd marker: could not place the marker descriptor"),
        (Fault::Handle, "fd marker: the marker pipe has no readable handle"),
    ] {
        set_fault(Some(fault));
        let failed = super::install(&mut InChild::default(), &[], &host_kernel()).err();
        assert!(
            matches!(failed, Some(crate::error::Error::Containment { ref detail, .. }) if detail == marker),
            "a failed {fault:?} step must fail with {marker:?}, got {failed:?}"
        );
        assert!(
            super::fault::take_fault().is_none(),
            "the seam must be consumed by install"
        );
    }
}

// Teardown: one snapshot, three channels =====

/// The sweep must never signal the supervisor or pid 1. Asserted on the filter directly, not
/// inferred from "the test process is still alive" — which would pass by luck if the filter
/// were wrong and the signal merely failed.
#[skuld::test]
fn the_kill_filter_excludes_this_process_and_pid_one() {
    assert!(
        !super::is_signalable(std::process::id()),
        "the supervisor is never a sweep target"
    );
    assert!(!super::is_signalable(1), "pid 1 is never a sweep target");
    assert!(!super::is_signalable(0), "pid 0 is never a sweep target");
    assert!(
        super::is_signalable(std::process::id() + 1),
        "an ordinary pid is signalable"
    );
}

/// The shape the ppid walk structurally cannot reach: a descendant that calls `setsid`,
/// double-forks so its parent exits, is reparented to launchd, and execs — its ppid is 1, but
/// the marker sweep still finds it, and `hard_kill` kills it.
///
/// Deterministic with no timer: `sh` prints the orphan's pid, then exits; `wait()` returning
/// proves `sh` is gone, which is exactly the event that reparents the orphan. Death is proven
/// by EOF on the orphan's OWN inherited stdout, not by re-resolving its identity right after
/// `kill()` returns: `kill(2)` only posts the signal and returns immediately, so checking
/// `ProcessId::of` in the very next line races the kernel's own delivery-and-reap timing — a
/// zombie orphan (signalled, not yet reaped by launchd) still resolves via `proc_pidinfo` with
/// the SAME start token, so that check alone can pass before the kill has actually landed. `sh`
/// backgrounds `cat` without redirecting its stdout, so `cat` inherits `sh`'s piped stdout; once
/// `sh` exits (`child.wait()`, above), the orphaned `cat` is the pipe's ONLY remaining write
/// end, so a blocking read on it returns EOF exactly when `cat` dies — a real event, not a
/// timer.
///
/// The orphan is a `cat` blocked on a held stdin (see `test_child::BLOCKER_ARGV` for the
/// backgrounding idiom), so only `hard_kill()` can end it.
#[skuld::test]
fn hard_kill_reaches_a_setsid_double_forked_orphan_the_ppid_walk_cannot() {
    let _serialize = crate::spawn_lock();
    let mut cmd = std::process::Command::new("/bin/sh");
    // `cat` inherits the marker across sh's fork and its own exec; `echo $!` publishes it.
    cmd.arg("-c")
        .arg("exec 3<&0; cat <&3 3<&- & echo $!")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped());
    // setsid: the orphan leaves this process's session AND process group, so killpg misses it.
    // SAFETY: pre_exec runs post-fork, pre-exec; `libc::setsid` is async-signal-safe.
    unsafe {
        use std::os::unix::process::CommandExt;
        cmd.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let prepared = install_on(&mut cmd, &[]).expect("install");
    #[allow(
        clippy::disallowed_methods,
        reason = "the test holds spawn_lock for its whole body via `_serialize`"
    )]
    let mut child = cmd.spawn().expect("spawn sh");
    drop(cmd);

    // Held past the kill: `child.wait()` closes the child's own stdin, and only `hard_kill()` may
    // end the orphan.
    let mut stdin = child.stdin.take().expect("piped stdin");
    let mut out = std::io::BufReader::new(child.stdout.take().expect("piped stdout"));
    let mut line = String::new();
    out.read_line(&mut line).expect("read orphan pid");
    let orphan: crate::identity::RawPid = line.trim().parse().expect("orphan pid");
    child.wait().expect("reap sh"); // sh's exit is what reparents the orphan

    let (_, parents, _) = crate::containment::enumerate::snapshot(&crate::identity::HostKernel);
    let ppid = parents.iter().find(|(p, _)| *p == orphan).map(|(_, pp)| *pp);
    assert_eq!(ppid, Some(1), "precondition: the orphan must be reparented to launchd");

    // The root is inert: sh is reaped, so ONLY the marker channel can reach the orphan.
    let orphan_id = crate::identity::ProcessId::of(orphan)
        .found()
        .expect("the orphan's identity");
    let marker = super::Marker::new(prepared, inert_root(), None);
    let mut killed = crate::containment::unix::KillReach::default();
    marker
        .hard_kill(
            Some(&crate::test_support::stated_root::StatedRoot::unreaped()),
            &mut killed,
        )
        .expect("hard_kill");
    assert!(
        killed.members().contains(&orphan_id.into()),
        "the orphan is among the members the sweep reached, for the wait: {killed:?}"
    );
    assert!(
        !killed.members().contains(&inert_root().into()),
        "the root is not: its owner waits for it: {killed:?}"
    );

    // If `hard_kill()` missed the orphan, the live `cat` echoes this byte and then exits on the
    // EOF, so `rest` below is non-empty. If the kill landed, this writes to a dead pipe.
    crate::test_child::write_to_possibly_dead_stdin(&mut stdin, b"x");
    drop(stdin);

    // The proof: `cat` is the pipe's sole remaining writer, so EOF fires exactly on its
    // death — a real event, not a timer.
    let mut rest = Vec::new();
    std::io::Read::read_to_end(&mut out, &mut rest).expect("read to EOF on the orphan's stdout");
    assert!(rest.is_empty(), "unexpected trailing output from the orphan: {rest:?}");

    // No liveness assertion follows the EOF, deliberately: `proc_exit` invalidates the fd table
    // (what the EOF above observes) long before it marks the process a zombie, the state
    // `is_alive` reads — so `Alive` is reachable here for an orphan that has already died. Nor is
    // there a sound edge to wait for instead: this orphan belongs to launchd, so `waitid` returns
    // `ECHILD`. The EOF is the proof, and it is the only one available.
}

/// A pid that stopped holding the marker before the sweep must survive a REAL `hard_kill()`,
/// not merely fail the underlying `holds_marker` primitive in isolation (`a_dead_handle_finds_
/// no_holders`, Task 2, already covers that narrower claim) — proving `kill_holder`'s live
/// re-check inside a genuine sweep. The escapee is Task 3's documented `close(fd)` limit: it
/// closes the marker, confirms the close over the SAME pipe (ordering the sweep strictly
/// after, not racing it), then proves it is still alive by echoing back what the
/// test writes to it AFTER `hard_kill()` returns.
#[skuld::test]
fn hard_kill_never_reaches_a_pid_that_closed_the_marker_before_the_sweep() {
    let _serialize = crate::spawn_lock();
    let mut cmd = high_fd_shell();
    cmd.stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped());
    let prepared = install_on(&mut cmd, &[]).expect("install");
    let (handle, marker_fd) = (prepared.handle, prepared.fd);
    cmd.arg("-c").arg(format!(
        r#"echo $$; exec {marker_fd}>&-; echo closed; while read x; do echo "$x"; done"#
    ));
    #[allow(
        clippy::disallowed_methods,
        reason = "the test holds spawn_lock for its whole body via `_serialize`"
    )]
    let mut child = cmd.spawn().expect("spawn bash");
    drop(cmd);
    let mut out = std::io::BufReader::new(child.stdout.take().expect("piped stdout"));
    let mut line = String::new();
    out.read_line(&mut line).expect("read child pid");
    let kid: crate::identity::RawPid = line.trim().parse().expect("child pid");
    line.clear();
    out.read_line(&mut line).expect("read closed confirmation");
    assert_eq!(
        line.trim(),
        "closed",
        "the child must confirm the close before the sweep runs"
    );
    assert!(
        !holds_marker(kid, handle),
        "precondition: the escapee no longer holds the marker"
    );

    let marker = super::Marker::new(prepared, inert_root(), None);
    let mut killed = crate::containment::unix::KillReach::default();
    marker
        .hard_kill(
            Some(&crate::test_support::stated_root::StatedRoot::unreaped()),
            &mut killed,
        )
        .expect("hard_kill");
    assert!(
        killed.members().iter().all(|id| id.pid() != kid),
        "a holder that closed the marker is not among the members the sweep reached: {killed:?}"
    );

    // Alive, proven positively: a line in, the same line back — the sweep must not have
    // touched a pid that was never in its holder set to begin with.
    let mut stdin = child.stdin.take().expect("piped stdin");
    std::io::Write::write_all(&mut stdin, b"still-here\n").expect("write probe line");
    line.clear();
    out.read_line(&mut line).expect("read probe echo");
    assert_eq!(
        line.trim(),
        "still-here",
        "the escapee closed the marker before hard_kill ran and must survive it"
    );

    drop(stdin);
    _ = child.wait();
}

/// A shell for scripts that redirect or close `marker_fd`, which `safe_marker_fd`/`HIGH_FLOOR` in
/// `fdmarker.rs` guarantee is always >= 64: the fd number sits BEFORE the operator, in the
/// IO_NUMBER position, and a dash-family shell only recognizes a single-digit IO_NUMBER there —
/// so `exec 64>&-` parses as plain `exec 64` with stdout closed, and fails with
/// "exec: 64: not found" rather than closing fd 64.
fn high_fd_shell() -> std::process::Command {
    std::process::Command::new("/bin/bash")
}

/// A process group whose leader, dead and unreaped, was its one member at pass 1 of a sweep ([`swept_group`]).
struct SweptGroup {
    leader: std::process::Child,
    pgid: i32,
}

/// Runs pass 1 of a sweep into `state` over a group with one member, its leader, which that pass kills. The leader
/// stays unreaped, a zombie, so its group's number stays its own and a member can still join. The caller holds
/// `crate::spawn_lock()` for its whole body.
fn swept_group(state: &mut super::SweepState<'_>) -> SweptGroup {
    let (leader, scratch) = held_child();
    let pgid = leader.id() as i32;
    let marker = super::Marker::new(scratch, inert_root(), Some(pgid));
    let root = crate::test_support::stated_root::StatedRoot::unreaped();
    let found = marker.sweep_pass(crate::signal::Sig::Kill, state, super::Scope::Full(Some(&root)));
    assert_eq!(
        found, 2,
        "the root, and the leader, which its marker and its group both name"
    );
    crate::test_child::wait_until_zombie(leader.id());
    SweptGroup { leader, pgid }
}

/// Spawns `cmd`, a [`member_command`] of a [`SweptGroup`], and waits until it runs. It joins at its own `setpgid`
/// before its `exec`: a parent may not move a child that has made one.
fn join_group(mut cmd: std::process::Command) -> std::process::Child {
    #[allow(
        clippy::disallowed_methods,
        reason = "the caller holds spawn_lock for its whole body"
    )]
    let mut member = cmd.spawn().expect("spawn the member");
    drop(cmd);
    await_member_ready(&mut member);
    member
}

/// A later pass of a kill lists the group again, whether or not it finds a holder of the marker, and sends its one
/// `SIGKILL` by identity to each process that joined since. Each counts once, one that holds the marker and is in the
/// group too. The group itself is sent nothing more.
///
/// Q holds no marker and is no descendant of the root, so the group's listing alone finds it.
///
/// Mutants: a later pass lists the group only when a holder of the marker is in it (Q lives where it is alone); the
/// listed members are not counted (the sweep ends at that pass), or T is counted twice; a later pass sends the group a
/// second `SIGKILL`; T is sent two.
#[skuld::test]
fn a_later_pass_kills_and_counts_each_new_member_of_the_group_once() {
    use std::os::unix::process::ExitStatusExt as _;

    let _serialize = crate::spawn_lock();
    for with_a_holder in [false, true] {
        let mut reached = crate::containment::unix::KillReach::default();
        let mut state = super::SweepState::new(&mut reached);
        let mut group = swept_group(&mut state);
        // T's marker is installed after pass 1: until T is spawned this process holds its write end, and a sweep
        // that finds its own caller among the holders panics.
        let (holder, marker) = if with_a_holder {
            let mut cmd = member_command(group.pgid);
            let prepared = install_on(&mut cmd, &[]).expect("install the marker on T");
            let marker = super::Marker::new(prepared, inert_root(), Some(group.pgid));
            (Some(join_group(cmd)), marker)
        } else {
            (
                None,
                marker_without_holders(inert_root(), Some(group.pgid), host_kernel()),
            )
        };
        let unmarked = join_group(member_command(group.pgid));
        let mut joined: Vec<_> = holder.into_iter().chain([unmarked]).collect();
        let root = crate::test_support::stated_root::StatedRoot::unreaped();
        let sends = crate::send_log::Capture::start();

        let found = marker.sweep_pass(crate::signal::Sig::Kill, &mut state, super::Scope::Full(Some(&root)));

        let steps = sends.group_steps();
        let mut killed = sends.killed_pids();
        drop(sends);
        let row = format!("with a holder: {with_a_holder}");
        assert_eq!(found, joined.len(), "{row}");
        assert!(
            !steps
                .iter()
                .any(|step| matches!(step, crate::send_log::GroupStep::Group(..))),
            "{row}: a later pass sends the group nothing: {steps:?}"
        );
        killed.sort_unstable();
        let mut pids: Vec<_> = joined.iter().map(std::process::Child::id).collect();
        pids.sort_unstable();
        assert_eq!(killed, pids, "{row}: each new member is sent one kill");
        // `wait` closes the member's stdin first, at which it would exit with no signal.
        for member in &mut joined {
            let status = member.wait().expect("reap the member");
            assert_eq!(status.signal(), Some(libc::SIGKILL), "{row}: {status:?}");
        }
        assert!(state.killed.step.is_none(), "{row}: {:?}", state.killed.step);
        assert!(!state.incomplete, "{row}");
        group.leader.wait().expect("reap the leader");
    }
}

/// A process that the group's listing alone finds is counted once: by the pass that lists it, the first one too, and not
/// by the next, which still lists it as a zombie.
///
/// Q holds no marker and is no descendant of the root.
///
/// Mutant: the kill's first listing is recorded with no members (pass 1 counts 2).
#[skuld::test]
fn a_member_that_the_first_pass_listed_is_counted_by_that_pass_alone() {
    use std::os::unix::process::ExitStatusExt as _;

    let _serialize = crate::spawn_lock();
    let (mut leader, scratch) = held_child();
    let pgid = leader.id() as i32;
    let mut unmarked = join_group(member_command(pgid));
    let marker = super::Marker::new(scratch, inert_root(), Some(pgid));
    let root = crate::test_support::stated_root::StatedRoot::unreaped();
    let mut reached = crate::containment::unix::KillReach::default();
    let mut state = super::SweepState::new(&mut reached);
    let mut pass = || marker.sweep_pass(crate::signal::Sig::Kill, &mut state, super::Scope::Full(Some(&root)));

    assert_eq!(
        pass(),
        3,
        "the root, the leader by its marker, and Q by the group's listing"
    );
    for member in [&leader, &unmarked] {
        crate::test_child::wait_until_zombie(member.id());
    }
    assert_eq!(pass(), 0, "both are zombies of the group, and neither is new");

    assert!(state.killed.step.is_none(), "{:?}", state.killed.step);
    assert!(!state.incomplete);
    let status = unmarked.wait().expect("reap Q");
    assert_eq!(status.signal(), Some(libc::SIGKILL), "{status:?}");
    leader.wait().expect("reap the leader");
}

/// A later pass that finds the root reaped by other code does not list the group again. That is an error where the pass
/// before it met a new member, which may have forked since. It is none where that pass met no one, or was the kill's
/// first: the leader it listed had been sent the group's `SIGKILL` before.
///
/// Mutants: a failed check on a later pass is no error, or always one; the first listing counts as any other.
#[skuld::test]
fn a_later_pass_over_a_root_reaped_elsewhere_fails_only_after_a_new_member() {
    use crate::signal::RootState;
    use crate::test_support::stated_root::StatedRoot;

    let _serialize = crate::spawn_lock();
    // Whether a process joins before the pass between the first one and the failed check. `None`: there is no such pass.
    for between in [None, Some(false), Some(true)] {
        let mut reached = crate::containment::unix::KillReach::default();
        let mut state = super::SweepState::new(&mut reached);
        let mut group = swept_group(&mut state);
        let joins = between == Some(true);
        let mut joined = joins.then(|| join_group(member_command(group.pgid)));
        let marker = marker_without_holders(inert_root(), Some(group.pgid), host_kernel());
        let unreaped = StatedRoot::unreaped();
        let reaped = StatedRoot::with_state(group.leader.id(), || RootState::Reaped);
        let mut pass = |root: &StatedRoot<'_>| {
            marker.sweep_pass(crate::signal::Sig::Kill, &mut state, super::Scope::Full(Some(root)))
        };

        if between.is_some() {
            assert_eq!(pass(&unreaped), usize::from(joins), "the pass between");
        }
        assert_eq!(pass(&reaped), 0, "between: {between:?}");

        match state.killed.step.take() {
            None => assert!(!joins, "a member that joined may have forked"),
            Some(error) => {
                assert!(joins, "between: {between:?}: {error:?}");
                assert!(matches!(error, crate::error::Error::Unassessable { .. }), "{error:?}");
                let said = crate::error::said(&error);
                assert!(
                    said.contains("was reaped elsewhere") && said.contains("not listed again"),
                    "{said}"
                );
            }
        }
        if let Some(member) = &mut joined {
            member.wait().expect("reap the member");
        }
        group.leader.wait().expect("reap the leader");
    }
}

/// `kill_tree` kills a process that joins the tree's group right after its first pass listed it, though the process
/// holds no marker and is no descendant of the root.
///
/// Mutant: a later pass lists the group only when a holder of the marker is in it (`kill_tree` answers `Ok`, and the
/// process lives).
#[skuld::test]
fn kill_tree_kills_an_unmarked_process_that_joins_the_group_after_its_first_listing() {
    use std::os::unix::process::ExitStatusExt as _;

    let (child, stdin) = crate::test_child::held_contained_blocker_without_cgroup(crate::Stdio::null());
    assert_eq!(child.containment(), crate::Containment::FdMarker);
    let pgid = child.pid() as i32;
    let joined = std::rc::Rc::new(std::cell::RefCell::new(None));
    let record = std::rc::Rc::clone(&joined);
    let _armed = crate::containment::unix::fault::set_after_listing(move || {
        let mut member = crate::test_child::StdChild::spawn(&mut member_command(pgid));
        await_member_ready(&mut member);
        *record.borrow_mut() = Some(member);
    });

    child.kill_tree().expect("the tree is down");

    let mut joined = joined
        .borrow_mut()
        .take()
        .expect("the hook ran after the first listing");
    let status = joined.wait().expect("reap the process that joined");
    assert_eq!(status.signal(), Some(libc::SIGKILL), "{status:?}");
    drop(stdin);
    child.wait().expect("reap the root");
}

/// `kill_tree` answers `Ok` where other code reaps the root between the group's listing and the resend to a member that
/// the group's own `SIGKILL` ended: that resend cannot be made, and a look at the member finds it dead.
///
/// Mutants: a failed root check is not followed by a look at the member; a pass's own verdict has the member too.
#[skuld::test]
fn kill_tree_is_ok_where_the_root_is_reaped_before_the_resend_to_a_dead_member() {
    use std::os::unix::process::ExitStatusExt as _;

    let (child, stdin) = crate::test_child::held_contained_blocker_without_cgroup(crate::Stdio::null());
    assert_eq!(child.containment(), crate::Containment::FdMarker);
    let root = child.pid();
    let mut member = crate::test_child::StdChild::spawn(&mut member_command(root as i32));
    await_member_ready(&mut member);
    let pid = member.id();
    let ran = std::rc::Rc::new(std::cell::Cell::new(false));
    let record = std::rc::Rc::clone(&ran);
    let _armed = crate::containment::unix::fault::set_after_listing(move || {
        crate::test_child::wait_until_zombie(pid);
        crate::test_child::reaped_elsewhere::reap_behind(root);
        record.set(true);
    });

    child.kill_tree().expect("the tree is down");

    assert!(ran.get(), "the root was reaped after the first listing");
    let status = member.wait().expect("reap the member");
    assert_eq!(status.signal(), Some(libc::SIGKILL), "{status:?}");
    drop(stdin);
}

/// A process that a pass found and sent nothing, because its send could not be tried or found it outside the tree, and
/// that the group's step of a later pass sends its kill, counts as new to that pass, so another follows: it may have
/// forked meanwhile.
///
/// Mutant: the pass counts only the listed members that no pass had seen.
#[skuld::test]
fn a_process_seen_and_sent_nothing_counts_when_the_groups_step_sends_to_it() {
    use crate::containment::unix::MemberOutcome;

    let _serialize = crate::spawn_lock();
    let untried = || MemberOutcome::not_tried(crate::error::Error::Io(std::io::Error::from_raw_os_error(libc::EIO)));
    for (row, met) in [("not tried", Some(untried())), ("found outside the tree", None)] {
        let mut reached = crate::containment::unix::KillReach::default();
        let mut state = super::SweepState::new(&mut reached);
        let mut group = swept_group(&mut state);
        let mut member = join_group(member_command(group.pgid));
        let id = crate::identity::ProcessId::of(member.id())
            .found()
            .expect("it resolves");
        state.seen.insert(id);
        state.killed.send_to(id.into(), || false, || met);
        let marker = marker_without_holders(inert_root(), Some(group.pgid), host_kernel());
        let root = crate::test_support::stated_root::StatedRoot::unreaped();
        let sends = crate::send_log::Capture::start();
        let mut pass = || marker.sweep_pass(crate::signal::Sig::Kill, &mut state, super::Scope::Full(Some(&root)));

        assert_eq!(pass(), 1, "{row}: the pass that sends to it");
        assert_eq!(sends.killed_pids(), [id.pid()], "{row}");
        member.wait().expect("reap the member");
        assert_eq!(pass(), 0, "{row}: the pass after");
        group.leader.wait().expect("reap the leader");
    }
}

/// A cooperative signal reaches a member of the tree's group that neither the root's walk nor the marker
/// names: the group send is the only channel that finds Q, a member of the group that never held the marker
/// and is no descendant of the root (`inert_root` has no child). P, which holds the marker, is a member of
/// the group too.
/// `SIGUSR1`'s default action ends each member, so its status says the signal was delivered.
///
/// Mutant: the cooperative pass does not signal the group (Q is not sent it).
#[skuld::test]
fn a_cooperative_signal_reaches_a_group_member_only_the_group_send_names() {
    use std::os::unix::process::ExitStatusExt;

    let _serialize = crate::spawn_lock();

    let mut p_cmd = member_command(0); // pgid == P's own pid.
    let prepared = install_on(&mut p_cmd, &[]).expect("install the marker on P");
    #[allow(
        clippy::disallowed_methods,
        reason = "the test holds spawn_lock for its whole body via `_serialize`"
    )]
    let mut p = p_cmd.spawn().expect("spawn P");
    drop(p_cmd);
    await_member_ready(&mut p);
    let pgid = p.id() as i32;

    let mut q_cmd = member_command(pgid);
    #[allow(
        clippy::disallowed_methods,
        reason = "the test holds spawn_lock for its whole body via `_serialize`"
    )]
    let mut q = q_cmd.spawn().expect("spawn Q");
    drop(q_cmd);
    await_member_ready(&mut q);

    let marker = super::Marker::new(prepared, inert_root(), Some(pgid));
    let mut reached = crate::containment::unix::KillReach::default();
    let mut state = super::SweepState::new(&mut reached);
    marker.sweep_pass(
        crate::signal::Sig::Graceful(crate::Signal::Usr1),
        &mut state,
        super::Scope::Full(Some(&crate::test_support::stated_root::StatedRoot::unreaped())),
    );

    assert!(state.group_failure.is_none(), "{:?}", state.group_failure);
    for (name, child) in [("P", &mut p), ("Q", &mut q)] {
        let status = child.wait().expect("reap");
        assert_eq!(status.signal(), Some(libc::SIGUSR1), "{name}: {status:?}");
    }
}

/// A cooperative sweep pass over a marker holder that is exiting: the holder's identity send is refused
/// with `EPERM` (the refused-kills seam) while the kernel states its exit begun (`PROC_FLAG_INEXIT`, not
/// yet a zombie), as the group signal just before it can leave a member that handled the signal by exiting.
/// The holder is no gap (the pass is not `incomplete`, and `finish_sweep` answers `Ok`, not "teardown may
/// be incomplete"), and nothing was delivered to it. The marker has no group, so the identity send is the
/// pass's only send.
///
/// Mutant: the exit is read for a `SIGKILL`'s `EPERM` only (`signal_by_token`'s old `Sig::Kill` guard):
/// the holder reads `Refused`, and the sweep is `incomplete`; or the exiting holder counts as delivered.
#[skuld::test]
fn a_cooperative_pass_over_a_holder_whose_exit_began_is_a_complete_sweep() {
    use crate::identity::{FakeKernel, HostKernel};

    let _serialize = crate::spawn_lock();
    let (holder, prepared) = held_child();
    let pid = holder.id();
    let kernel = FakeKernel::over(&HostKernel)
        .on_every_short_bsd(pid, move || Ok(crate::identity::short_info_with_exit(pid, true)));
    let marker = super::Marker::new(reading_through(prepared, kernel), inert_root(), None);

    let mut reached = crate::containment::unix::KillReach::default();
    let mut state = super::SweepState::new(&mut reached);
    let refused = crate::signal::seams::refuse_kills();
    let found = marker.sweep_pass(
        crate::signal::Sig::Graceful(crate::Signal::Usr1),
        &mut state,
        super::Scope::Full(Some(&crate::test_support::stated_root::StatedRoot::unreaped())),
    );
    drop(refused);

    assert!(found >= 1, "the pass found the holder");
    assert!(!state.delivered, "a holder whose exit began was sent nothing");
    assert!(!state.incomplete, "a holder that is exiting is no gap in the sweep");
    let swept = super::Marker::finish_sweep(marker.handle, Ok(()), state.incomplete, false);
    assert!(swept.is_ok(), "{swept:?}");
    assert!(state.group_failure.is_none(), "{:?}", state.group_failure);
    crate::child::spawn::identity_macos_tests::end_unsignalled_and_reap(pid);
}

/// `kill_holder`'s `MarkerQuery::Denied` arm, end to end: a KNOWN holder that becomes
/// unqueryable at re-check time must be left unsignalled AND reported as a kill not attempted,
/// never silently treated as resolved. `id` names pid 1 (launchd) — the same real,
/// unprivileged-EPERM oracle used throughout this file — fed directly to the private method
/// rather than through a real sweep, since pid 1 can never naturally appear in a real sweep's
/// holder set (it does not hold this marker) or its ppid-walk (the pid 1 launchd walk read
/// would itself be catastrophic — see the `Marker::sweep`-level test below for why root=pid 1
/// is never used there either).
///
/// `ProcessId::of(1)` is asserted to resolve (not skipped if it doesn't): `identity/macos.rs`
/// reads identities through the `proc_pidinfo` flavors that answer for another user's process —
/// a `Resolved::Unknown` here would mean that read regressed, which this test must fail loudly
/// on, not quietly skip past.
#[skuld::test]
fn kill_holder_leaves_a_denied_pid_unsignalled_and_reports_it_not_tried() {
    let _serialize = crate::spawn_lock();
    let mut steps = InChild::default();
    let prepared = super::install(&mut steps, &[], &host_kernel()).expect("install");
    let marker = super::Marker::new(prepared, inert_root(), None);

    let id = match crate::identity::ProcessId::of(1) {
        crate::identity::Resolved::Found(id) => id,
        other => panic!("pid 1 must resolve for this test's oracle to hold; got {other:?}"),
    };

    crate::log_capture::install();
    let mark = crate::log_capture::mark();
    let outcome = marker.kill_holder(id, crate::signal::Sig::Kill);
    assert!(
        matches!(outcome, Some(Err(_))),
        "a Denied re-check on a supposedly-known holder must be a kill not attempted, not silently \
         succeed: {outcome:?}"
    );
    // The fd marker's own record, once, naming the pid: the treewalk's text is for its own members. The kill's error
    // has it, so it is no warn.
    let lines = crate::log_capture::records_since_on_current_thread(mark, "pid 1 (a confirmed holder");
    assert!(
        matches!(&lines[..], [(log::Level::Debug, text)]
            if text.starts_with("fd marker ") && text.contains("not signalled, left running")),
        "{lines:?}"
    );
}

/// The group's step can fail in one pass and, in another way, in a later one: the later failure is the sweep's. Here the
/// group cannot be listed, for one reason and then for another.
///
/// Mutant: the earlier failure is kept beside the later one.
#[skuld::test]
fn a_later_pass_whose_group_step_fails_again_leaves_its_own_failure() {
    use crate::identity::{FakeKernel, HostKernel};
    use std::os::unix::process::ExitStatusExt as _;

    let _serialize = crate::spawn_lock();
    let (mut holder, prepared) = held_child();
    let pgid = holder.id() as i32;
    let kernel = std::sync::Arc::new(
        FakeKernel::over(&HostKernel)
            .on_group_pids(pgid, Err(libc::EIO))
            .on_group_pids(pgid, Err(libc::EMFILE)),
    );
    let marker = super::Marker::new(
        reading_through(prepared, std::sync::Arc::clone(&kernel)),
        inert_root(),
        Some(pgid),
    );
    let root = crate::test_support::stated_root::StatedRoot::unreaped();
    let mut reached = crate::containment::unix::KillReach::default();
    let mut state = super::SweepState::new(&mut reached);

    for _pass in 0..2 {
        marker.sweep_pass(crate::signal::Sig::Kill, &mut state, super::Scope::Full(Some(&root)));
    }

    assert!(kernel.all_rows_taken(), "each pass listed the group");
    let error = state.killed.step.take().expect("both passes failed");
    let said = crate::error::Report(&error).to_string();
    for (code, says) in [(libc::EIO, false), (libc::EMFILE, true)] {
        let why = std::io::Error::from_raw_os_error(code).to_string();
        assert_eq!(said.contains(&why), says, "{why}: {said}");
    }
    let status = holder.wait().expect("reap the holder");
    assert_eq!(status.signal(), Some(libc::SIGKILL), "{status:?}");
}

/// A kill whose group could not be listed in its first pass, and is in its second, answers `Ok`, after one more pass:
/// what was forked while no pass listed the group would be found by that one.
///
/// Mutants: a failed listing stays the kill's error; the pass that lists the group again ends the sweep.
#[skuld::test]
fn a_kill_whose_group_is_listed_again_after_a_failure_takes_one_more_pass_and_is_ok() {
    use crate::identity::{FakeKernel, HostKernel};

    let _serialize = crate::spawn_lock();
    let (mut holder, prepared) = held_child();
    let pgid = holder.id() as i32;
    let kernel = std::sync::Arc::new(
        FakeKernel::over(&HostKernel)
            .on_group_pids(pgid, Err(libc::EIO))
            .on_group_pids(pgid, Ok(&[]))
            .on_group_pids(pgid, Ok(&[])),
    );
    let marker = super::Marker::new(
        reading_through(prepared, std::sync::Arc::clone(&kernel)),
        inert_root(),
        Some(pgid),
    );
    let root = crate::test_support::stated_root::StatedRoot::unreaped();

    let answer = marker.kill_tree(Some(&root)).outcome().into_result();

    assert!(answer.is_ok(), "{answer:?}");
    assert!(kernel.all_rows_taken(), "a third pass listed the group");
    holder.wait().expect("reap the holder");
}

/// A member of the group that the first pass's listing could not read, and that is gone by the end of that pass, is in no
/// error of the kill.
///
/// Mutant: a pid that a listing could not read stays in the error whatever became of it.
#[skuld::test]
fn a_kill_whose_listing_could_not_read_a_pid_that_is_gone_by_the_next_is_ok() {
    use crate::identity::{FakeKernel, HostKernel, UniqRead};

    /// No process holds it here: only the first listing names it.
    const UNREAD: u32 = 2_000_000_000;
    let _serialize = crate::spawn_lock();
    let (mut holder, prepared) = held_child();
    let pgid = holder.id() as i32;
    let kernel = std::sync::Arc::new(
        FakeKernel::over(&HostKernel)
            .on_group_pids(pgid, Ok(&[pgid, UNREAD as i32]))
            .on_unique_info(UNREAD, UniqRead::Refused(libc::EPERM)),
    );
    let marker = super::Marker::new(
        reading_through(prepared, std::sync::Arc::clone(&kernel)),
        inert_root(),
        Some(pgid),
    );
    let root = crate::test_support::stated_root::StatedRoot::unreaped();

    let answer = marker.kill_tree(Some(&root)).outcome().into_result();

    assert!(kernel.all_rows_taken(), "the listing could not read the pid");
    assert!(answer.is_ok(), "{answer:?}");
    holder.wait().expect("reap the holder");
}

/// The first listing of the group fails. A member that no channel names, as its marker cannot be read, forks a child that
/// holds the marker and is outside the group, and exits, after the second pass has looked for holders and before it lists
/// the group. So the second pass finds nobody, and its listing is the first to succeed: a third pass follows it, and kills
/// the child.
///
/// Mutant: the pass whose listing clears the failure of an earlier one counts nothing (the child outlives the kill).
#[skuld::test]
fn a_child_forked_before_the_first_listing_that_succeeds_is_killed_by_the_pass_after_it() {
    use crate::identity::{FakeKernel, HostKernel};
    use crate::signal::RootState;
    use crate::test_support::stated_root::StatedRoot;
    use std::cell::{Cell, RefCell};
    use std::os::unix::process::CommandExt as _;

    let _serialize = crate::spawn_lock();
    let mut leader = join_group(member_command(0));
    let pgid = leader.id() as i32;
    let mut cmd = std::process::Command::new("/bin/bash");
    // Once released it leaves a `cat`, in a group of its own (`set -m`), that echoes what the test writes, and exits.
    cmd.arg("-c")
        .arg("echo $$; exec 3<&0; read _ignored; set -m; cat <&3 3<&- & exit 0")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .process_group(pgid);
    let prepared = install_on(&mut cmd, &[]).expect("install the marker on the member");
    let mut member = join_group(cmd);
    let stdin = RefCell::new(member.stdin.take().expect("piped stdin"));
    let mut out = member.stdout.take().expect("piped stdout");
    drop(leader.stdin.take());
    crate::test_child::wait_until_zombie(leader.id());
    // The first two passes see a process table without the member, so none finds its marker.
    let table = [leader.id() as i32];
    let kernel = std::sync::Arc::new(
        FakeKernel::over(&HostKernel)
            .on_pids(Ok(&table))
            .on_pids(Ok(&table))
            .on_group_pids(pgid, Err(libc::EIO)),
    );
    let marker = super::Marker::new(
        reading_through(prepared, std::sync::Arc::clone(&kernel)),
        inert_root(),
        Some(pgid),
    );
    let member = RefCell::new(member);
    let refused = Cell::new(Some((
        crate::containment::unix::fault::refuse_group_sends(),
        crate::signal::seams::refuse_kills(),
    )));
    let second = Cell::new(false);
    // The second pass checks the root right before it lists the group.
    let root = StatedRoot::with_state(leader.id(), || {
        if second.take() {
            std::io::Write::write_all(&mut *stdin.borrow_mut(), b"\n").expect("release the member");
            member.borrow_mut().wait().expect("reap the member");
            drop(refused.take());
        }
        RootState::Unreaped
    });
    let mut killed = crate::containment::unix::KillReach::default();
    let mut state = super::SweepState::new(&mut killed);

    super::run_passes(|pass| {
        second.set(pass == 2);
        marker.sweep_pass(crate::signal::Sig::Kill, &mut state, super::Scope::Full(Some(&root)))
    });

    assert!(kernel.all_rows_taken(), "two passes did not see the member");
    assert!(refused.take().is_none(), "the member was released");
    // A `cat` that lives echoes this, and exits at the end of its input.
    crate::test_child::write_to_possibly_dead_stdin(&mut *stdin.borrow_mut(), b"x");
    drop(root);
    drop(stdin);
    let mut echoed = Vec::new();
    std::io::Read::read_to_end(&mut out, &mut echoed).expect("read to the end of the child's output");
    assert!(echoed.is_empty(), "the child outlived the kill");
    leader.wait().expect("reap the leader");
}

/// A process that a pass finds, that refuses its one `SIGKILL` and has exited by the end of that pass counts once: it is
/// new to the pass, and its exit adds nothing.
///
/// Two members, as the root's check before the second one's send is the moment after the first one's refusal.
///
/// Mutant: an exit counts whether or not the pass found the process.
#[skuld::test]
fn a_process_that_the_pass_which_found_it_sees_exited_counts_once() {
    use crate::signal::RootState;
    use crate::test_support::stated_root::StatedRoot;

    let _serialize = crate::spawn_lock();
    let mut reached = crate::containment::unix::KillReach::default();
    let mut state = super::SweepState::new(&mut reached);
    let mut group = swept_group(&mut state);
    let mut members = [(); 2].map(|()| join_group(member_command(group.pgid)));
    let stdins = std::cell::RefCell::new(std::collections::HashMap::from(
        members.each_mut().map(|member| (member.id(), member.stdin.take())),
    ));
    let marker = marker_without_holders(inert_root(), Some(group.pgid), host_kernel());
    let sends = crate::send_log::Capture::start();
    let refusing = crate::signal::seams::refuse_kills();
    let exited = std::cell::Cell::new(None);
    let root = StatedRoot::with_state(std::process::id(), || {
        if let (None, [first, ..]) = (exited.get(), &sends.killed_pids()[..]) {
            drop(stdins.borrow_mut().remove(first));
            crate::test_child::wait_until_zombie(*first);
            exited.set(Some(*first));
        }
        RootState::Unreaped
    });

    let found = marker.sweep_pass(crate::signal::Sig::Kill, &mut state, super::Scope::Full(Some(&root)));

    drop(refusing);
    let first = exited.get().expect("the root was checked after a refusal");
    let exits: Vec<_> = state.killed.exits().collect();
    assert_eq!(exits, [first], "the member refused, and its exit was seen");
    assert_eq!(found, 2);
    drop(stdins.take());
    for member in &mut members {
        member.wait().expect("reap the member");
    }
    group.leader.wait().expect("reap the leader");
}

/// A member that a pass listed, and whose one kill it did not try, is sent it by its marker in a later pass. Here the
/// root is reaped elsewhere right after the listing, so the group's step sends nothing more: not to that member, nor in
/// the later pass. The member joined after the first pass had looked for holders, so only the listing found it there.
///
/// Mutant: a listed member counts as seen whether or not its kill was tried (it is never sent one).
#[skuld::test]
fn a_member_that_the_groups_step_did_not_try_is_sent_its_kill_by_its_marker() {
    use crate::signal::RootState;
    use crate::test_support::stated_root::StatedRoot;
    use std::os::unix::process::ExitStatusExt as _;

    let _serialize = crate::spawn_lock();
    let mut reached = crate::containment::unix::KillReach::default();
    let mut state = super::SweepState::new(&mut reached);
    let mut group = swept_group(&mut state);
    let mut cmd = member_command(group.pgid);
    let prepared = install_on(&mut cmd, &[]).expect("install the marker on the member");
    let mut member = join_group(cmd);
    let blind_to_it = marker_without_holders(inert_root(), Some(group.pgid), host_kernel());
    let its_marker = super::Marker::new(prepared, inert_root(), Some(group.pgid));
    let reaped = std::rc::Rc::new(std::cell::Cell::new(false));
    let now = std::rc::Rc::clone(&reaped);
    let root = StatedRoot::with_state(group.leader.id(), move || {
        if now.get() {
            RootState::Reaped
        } else {
            RootState::Unreaped
        }
    });
    let _armed = crate::containment::unix::fault::set_after_listing(move || reaped.set(true));
    let sends = crate::send_log::Capture::start();
    let mut pass = |marker: &super::Marker| {
        let found = marker.sweep_pass(crate::signal::Sig::Kill, &mut state, super::Scope::Full(Some(&root)));
        (found, sends.killed_pids())
    };

    assert_eq!(pass(&blind_to_it), (1, vec![]), "listed, and not tried");
    assert_eq!(pass(&its_marker), (1, vec![member.id()]), "found by its marker");
    assert_eq!(pass(&its_marker), (0, vec![member.id()]), "sent once");

    let status = member.wait().expect("reap the member");
    assert_eq!(status.signal(), Some(libc::SIGKILL), "{status:?}");
    group.leader.wait().expect("reap the leader");
}

/// A marker holder that refuses its kill is sent no second one by the next pass, in the tree's group or not. It is in
/// the kill's error once while it runs, and not at all once it has exited.
///
/// Mutant: a pass does not end with a look at its failures.
#[skuld::test]
fn a_holder_that_refuses_and_then_exits_was_sent_one_kill_and_is_in_no_error() {
    use crate::containment::dispatch::TreeKillOutcome;

    let _serialize = crate::spawn_lock();
    for (grouped, exits) in [(false, false), (false, true), (true, false), (true, true)] {
        let row = format!("in the group: {grouped}, it exits: {exits}");
        let (mut holder, prepared) = held_child();
        let pid = holder.id();
        let marker = super::Marker::new(prepared, inert_root(), grouped.then_some(pid as i32));
        let root = crate::test_support::stated_root::StatedRoot::unreaped();
        let mut reached = crate::containment::unix::KillReach::default();
        let mut state = super::SweepState::new(&mut reached);
        let sends = crate::send_log::Capture::start();
        let group = crate::containment::unix::fault::refuse_group_sends();
        let kills = crate::signal::seams::refuse_kills();

        for pass in 0..2 {
            marker.sweep_pass(crate::signal::Sig::Kill, &mut state, super::Scope::Full(Some(&root)));
            if exits && pass == 0 {
                drop(holder.stdin.take());
                crate::test_child::wait_until_zombie(pid);
            }
        }

        drop((group, kills));
        // The inert root's own kill opens no process, so nothing is sent for it.
        assert_eq!(sends.killed_pids(), [pid], "{row}");
        drop(sends);
        assert!(state.killed.step.is_none(), "{row}: {:?}", state.killed.step);
        drop(state);
        let answer = reached
            .tree_kill(
                TreeKillOutcome::Ran(Ok(())),
                "the tree",
                Some(&root),
                &crate::identity::HostKernel,
            )
            .outcome()
            .into_result();
        assert_eq!(answer.is_ok(), exits, "{row}: {answer:?}");
        if let Err(left) = answer {
            let said = crate::error::Report(&left.into_error()).to_string();
            assert_eq!(said.matches(&format!("pid {pid}:")).count(), 1, "{row}: {said}");
        }
        holder.wait().expect("reap the holder");
    }
}

/// A holder that refuses its kill can leave a child that holds the marker, and exit, after a later pass has listed the
/// tree. Its exit brings another pass, which finds the child and kills it, whether or not the two are in the tree's
/// group. The child is no descendant of the root by then.
///
/// The pass that sees the exits counts them, and the next one counts the child. So the answer is `Ok` where two
/// refusers exit, and that the tree was still changing where one does: the count did not fall.
///
/// Mutants: a pass does not count an exit, seen by the group's step or at its end (the child outlives the kill).
#[skuld::test]
fn a_child_that_a_refuser_leaves_as_it_exits_is_killed_by_the_next_pass() {
    let _serialize = crate::spawn_lock();
    for (grouped, two) in [(true, true), (false, true), (true, false), (false, false)] {
        assert_a_refusers_child_is_killed(grouped, two);
    }
}

/// [`a_child_that_a_refuser_leaves_as_it_exits_is_killed_by_the_next_pass`] for a holder in the tree's group or outside
/// it. `two`: the group's leader refuses and exits as the holder does; else it has exited before the kill.
fn assert_a_refusers_child_is_killed(grouped: bool, two: bool) {
    use crate::containment::unix::fault::{refuse_group_sends, set_after_listing};
    use std::cell::RefCell;
    use std::os::unix::process::CommandExt as _;
    use std::rc::Rc;

    let row = format!("in the group: {grouped}, two refusers exit: {two}");
    let mut leader = join_group(member_command(0));
    let (leader_pid, pgid) = (leader.id(), leader.id() as i32);
    let mut cmd = std::process::Command::new("/bin/sh");
    // Once released it leaves a `cat` that echoes what the test writes, and exits.
    cmd.arg("-c")
        .arg("echo $$; exec 3<&0; read _ignored; cat <&3 3<&- & exit 0")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .process_group(if grouped { pgid } else { 0 });
    let prepared = install_on(&mut cmd, &[]).expect("install the marker on the holder");
    let mut holder = join_group(cmd);
    let holder_pid = holder.id();
    let mut leader_stdin = leader.stdin.take();
    if !two {
        drop(leader_stdin.take());
        crate::test_child::wait_until_zombie(leader_pid);
    }
    let marker = super::Marker::new(prepared, inert_root(), Some(pgid));
    let root = crate::test_support::stated_root::StatedRoot::unreaped();
    let stdin = Rc::new(RefCell::new(holder.stdin.take().expect("piped stdin")));
    let refused = (refuse_group_sends(), crate::signal::seams::refuse_kills());
    let second = Rc::new(RefCell::new(None));
    let _first = set_after_listing({
        let (stdin, second) = (Rc::clone(&stdin), Rc::clone(&second));
        move || {
            let armed = set_after_listing(move || {
                drop(leader_stdin);
                std::io::Write::write_all(&mut *stdin.borrow_mut(), b"\n").expect("release the holder");
                for pid in [leader_pid, holder_pid] {
                    crate::test_child::wait_until_zombie(pid);
                }
                drop(refused);
            });
            *second.borrow_mut() = Some(armed);
        }
    });

    let answer = marker.kill_tree(Some(&root)).outcome().into_result();

    second.borrow().as_ref().expect("a first pass").assert_fired();
    // A `cat` that lives echoes this, and exits at the end of its input.
    crate::test_child::write_to_possibly_dead_stdin(&mut *stdin.borrow_mut(), b"x");
    drop(stdin);
    let mut echoed = Vec::new();
    let mut out = holder.stdout.take().expect("piped stdout");
    std::io::Read::read_to_end(&mut out, &mut echoed).expect("read to the end of the child's output");
    assert!(
        echoed.is_empty(),
        "{row}: the child outlived the kill, which answered {answer:?}"
    );
    match answer {
        Ok(()) => assert!(two, "{row}"),
        Err(left) => {
            assert!(!two, "{row}: {left:?}");
            assert_still_changing(&left.into_error());
        }
    }
    holder.wait().expect("reap the holder");
    leader.wait().expect("reap the leader");
}

/// Asserts that `error` is that of a sweep that stopped on a count that did not fall, and of nothing else.
#[track_caller]
fn assert_still_changing(error: &crate::error::Error) {
    assert!(
        matches!(error, crate::error::Error::Unassessable { source: None, .. }),
        "{error:?}"
    );
    let said = crate::error::said(error);
    assert!(said.contains("the tree was still changing"), "{said}");
}

/// Refusers that exit one in each pass leave a count that does not fall, though none of them forked: the kill answers
/// that the tree was still changing, and names none of them.
///
/// Mutant: a pass does not count an exit (`Ok`).
#[skuld::test]
fn refusers_that_exit_in_successive_passes_end_the_kill_as_still_changing() {
    use crate::containment::unix::fault::{refuse_group_sends, set_after_listing};
    use std::cell::RefCell;
    use std::rc::Rc;

    let _serialize = crate::spawn_lock();
    let mut leader = join_group(member_command(0));
    let pgid = leader.id() as i32;
    let mut refusers = [0; 2].map(|_| join_group(member_command(pgid)));
    // Unreaped, the leader keeps its group's number.
    drop(leader.stdin.take());
    crate::test_child::wait_until_zombie(leader.id());
    let marker = marker_without_holders(inert_root(), Some(pgid), host_kernel());
    let root = crate::test_support::stated_root::StatedRoot::unreaped();
    let [second, third] = refusers.each_mut().map(|refuser| {
        let (pid, stdin) = (refuser.id(), refuser.stdin.take());
        move || {
            drop(stdin);
            crate::test_child::wait_until_zombie(pid);
        }
    });
    let armed = Rc::new(RefCell::new(Vec::new()));
    let _first = set_after_listing({
        let armed = Rc::clone(&armed);
        move || {
            let later = Rc::clone(&armed);
            let guard = set_after_listing(move || {
                second();
                let guard = set_after_listing(third);
                later.borrow_mut().push(guard);
            });
            armed.borrow_mut().push(guard);
        }
    });
    let refused = (refuse_group_sends(), crate::signal::seams::refuse_kills());

    let answer = marker.kill_tree(Some(&root)).outcome().into_result();

    drop(refused);
    let armed = armed.take();
    assert_eq!(armed.len(), 2, "three passes listed the group: {answer:?}");
    armed.iter().for_each(crate::oneshot_hook::Armed::assert_fired);
    assert_still_changing(&answer.expect_err("the count did not fall").into_error());
    for mut child in refusers.into_iter().chain([leader]) {
        child.wait().expect("reap the child");
    }
}

/// `finish_sweep` names what went wrong and no more: the still-changing text appears only for a sweep
/// that stopped on a count that did not fall, and the incomplete text only for an incomplete one.
#[skuld::test]
fn finish_sweep_names_only_the_causes_that_apply() {
    const INCOMPLETE: &str = "could not be assessed or signalled";
    const CHANGING: &str = "still changing";
    let finish = |incomplete, still_forking| super::Marker::finish_sweep(0x1, Ok(()), incomplete, still_forking);
    let message = |result: Result<(), crate::error::Error>| match result {
        Err(crate::error::Error::Unassessable { detail, .. }) => detail,
        other => panic!("expected an Unassessable error; got {other:?}"),
    };

    let incomplete_only = message(finish(true, false));
    assert!(incomplete_only.contains(INCOMPLETE) && !incomplete_only.contains(CHANGING));

    let changing_only = message(finish(false, true));
    assert!(changing_only.contains(CHANGING) && !changing_only.contains(INCOMPLETE));

    let both = message(finish(true, true));
    assert!(both.contains(INCOMPLETE) && both.contains(CHANGING));

    assert!(finish(false, false).is_ok(), "a sweep with neither cause is Ok");
}

/// A sweep that failed twice, a group send and an incomplete pass, returns the group's failure with the
/// incomplete summary as its peer, so the group's OS code is the one `first_os_code` finds.
///
/// Mutant: the incomplete summary comes first, so the code is lost below it.
#[skuld::test]
fn a_sweep_that_failed_twice_leads_with_the_groups_failure() {
    use crate::error::Error;
    let group = Error::Containment {
        detail: "the group could not be signalled".to_owned(),
        source: Some(Error::io_cause(std::io::Error::from_raw_os_error(libc::EPERM))),
    };
    let swept = super::Marker::finish_sweep(0x1, Err(group), true, false).expect_err("both failed");
    assert!(
        matches!(&swept, Error::Containment { detail, .. } if detail.contains("group")),
        "{swept:?}"
    );
    assert_eq!(crate::error::first_os_code(&swept), Some(libc::EPERM));
    let Error::Containment {
        source: Some(source), ..
    } = &swept
    else {
        panic!("{swept:?}");
    };
    assert!(
        matches!(&**source, Error::Several(list) if list.iter().len() == 2),
        "the incomplete summary is the group's peer: {source:?}"
    );
}

/// A pass counts the identities no earlier pass had seen. Two processes hold the marker (`sh`, and
/// the `cat` it forked), `sh` is already in `seen`, so the pass counts and signals `cat` alone.
///
/// Mutant: the count includes an identity already in `seen`.
#[skuld::test]
fn a_pass_counts_only_the_identities_no_earlier_pass_had_seen() {
    let _serialize = crate::spawn_lock();
    let mut cmd = std::process::Command::new("/bin/sh");
    // `cat` inherits the marker across sh's fork; `echo $!` publishes it, and `wait` keeps `sh` alive.
    cmd.arg("-c")
        .arg("exec 3<&0; cat <&3 3<&- & echo $!; wait")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped());
    let prepared = install_on(&mut cmd, &[]).expect("install");
    #[allow(
        clippy::disallowed_methods,
        reason = "the test holds spawn_lock for its whole body via `_serialize`"
    )]
    let mut sh = cmd.spawn().expect("spawn sh");
    drop(cmd);
    let mut out = std::io::BufReader::new(sh.stdout.take().expect("piped stdout"));
    let mut line = String::new();
    out.read_line(&mut line).expect("read cat's pid");
    let cat = crate::identity::ProcessId::of(line.trim().parse().expect("cat's pid"))
        .found()
        .expect("cat resolves");
    let sh_id = crate::identity::ProcessId::of(sh.id()).found().expect("sh resolves");

    let marker = super::Marker::new(prepared, inert_root(), None);
    let mut reached = crate::containment::unix::KillReach::default();
    let mut state = super::SweepState::new(&mut reached);
    state.seen.insert(sh_id);
    let found = marker.sweep_pass(
        crate::signal::Sig::Kill,
        &mut state,
        super::Scope::HoldersOnly { except: None },
    );

    assert_eq!(found, 1, "cat is the only identity no earlier pass had seen");
    assert!(state.seen.contains(&cat));
    drop(state);
    assert_eq!(reached.members(), [cat.into()], "the pass signals cat alone");

    _ = sh.kill();
    _ = sh.wait();
}

/// `Marker::sweep`'s top-level `incomplete`/`Err` return, end to end through the REAL public
/// `hard_kill()` — not a synthetic check of the `incomplete` bool in isolation. Forces a
/// genuinely blind pass by stating a failed pid listing on the kernel the marker reads through, NOT
/// by naming an unkillable real pid as `root`: an unprivileged but real identity like pid 1 cannot
/// be used as `root` here, because the sweep's `treewalk::walk_from` would then walk pid 1's ENTIRE
/// real ppid subtree — every process on the host, launchd being everyone's eventual ancestor — and
/// this sweep would attempt to SIGKILL every one of them.
/// `inert_root()` and `pgid: None` keep every channel this test does not need inert, so the blind
/// pass is the ONLY source of `incomplete` — no real process is signalled by this test at all.
#[skuld::test]
fn hard_kill_reports_err_on_a_genuinely_blind_pass() {
    let _serialize = crate::spawn_lock();
    let mut steps = InChild::default();
    let prepared = super::install(&mut steps, &[], &host_kernel()).expect("install");
    // The write end closes with the steps: pass 1 finds the root, so a second, seeing pass
    // follows, and it must not find this process holding its own marker.
    drop(steps);
    let kernel =
        std::sync::Arc::new(crate::identity::FakeKernel::over(&crate::identity::HostKernel).on_pids(Err(libc::EIO)));
    let marker = super::Marker::new(
        reading_through(prepared, std::sync::Arc::clone(&kernel)),
        inert_root(),
        None,
    );

    let result = marker.hard_kill(
        Some(&crate::test_support::stated_root::StatedRoot::unreaped()),
        &mut crate::containment::unix::KillReach::default(),
    );

    assert!(
        result.is_err(),
        "a sweep whose only pass was blind must report Err, not silently converge as Ok(())"
    );
    assert!(
        kernel.all_rows_taken(),
        "the failed listing was the pass the sweep read"
    );
}

/// A pass whose root's identity cannot be read (its kernel refuses its record, as the OS can) skips
/// the walk channel and is `incomplete`: not observed is not observed absent. The
/// root is already in `seen`, so the pass signals no one, and the walk is the only source of
/// `incomplete`, and no walk is recorded. The warn names the marker handle. Mutants: the unreadable
/// root is `Ok(None)` (a gone root), which walks nothing and reports a complete pass; the walk is
/// recorded before the root is proved.
#[skuld::test]
fn a_pass_whose_root_cannot_be_read_skips_the_walk_and_is_incomplete() {
    let _serialize = crate::spawn_lock();
    crate::log_capture::install();
    let mut steps = InChild::default();
    let prepared = super::install(&mut steps, &[], &host_kernel()).expect("install");
    drop(steps);
    let root = inert_root();
    let marker = super::Marker::new(refusing_reads_of(prepared, root.pid()), root, None);

    let mut reached = crate::containment::unix::KillReach::default();
    let mut state = super::SweepState::new(&mut reached);
    state.seen.insert(root);
    let walks = crate::containment::treewalk::fault::record_walks();
    let mark = crate::log_capture::mark();
    let found = marker.sweep_pass(
        crate::signal::Sig::Kill,
        &mut state,
        super::Scope::Full(Some(&crate::test_support::stated_root::StatedRoot::unreaped())),
    );

    assert!(state.incomplete, "an unreadable root is not a complete walk");
    assert_eq!(found, 0, "nothing was found or signalled");
    assert_eq!(
        walks.walked(),
        Vec::<u32>::new(),
        "no walk began from a root that could not be read"
    );
    let warned = crate::log_capture::records_since_on_current_thread(
        mark,
        &format!(
            "fd marker {:#x}: the root's descendants could not be walked",
            marker.handle
        ),
    );
    assert_eq!(warned.len(), 1, "{warned:?}");
}

/// A pass whose snapshot is denied a pid's parent (its kernel refuses that pid's record, as a sandbox
/// can) is `incomplete`: that pid's subtree is missing from the walk. The pid is a live process outside
/// the tree, and the root is already in `seen`, so nothing else in the pass is a gap.
///
/// Mutant: the snapshot's denial count is left out of `incomplete`.
#[skuld::test]
fn a_pass_whose_snapshot_is_denied_a_parent_is_incomplete() {
    let bystander = crate::test_child::blocker();
    let _serialize = crate::spawn_lock();
    let mut steps = InChild::default();
    let prepared = super::install(&mut steps, &[], &host_kernel()).expect("install");
    drop(steps);
    let root = inert_root();
    let marker = super::Marker::new(refusing_reads_of(prepared, bystander.id()), root, None);

    let mut reached = crate::containment::unix::KillReach::default();
    let mut state = super::SweepState::new(&mut reached);
    state.seen.insert(root);
    let found = marker.sweep_pass(
        crate::signal::Sig::Kill,
        &mut state,
        super::Scope::Full(Some(&crate::test_support::stated_root::StatedRoot::unreaped())),
    );

    assert!(
        state.incomplete,
        "a pid denied its parent is a subtree the walk could not see"
    );
    assert_eq!(found, 0, "nothing was found or signalled");
}

/// A holders-only pass runs no ppid walk, so a parent the snapshot was denied (a live bystander's, which
/// holds no marker) is no gap in it: the pass reached every holder and is complete.
///
/// Mutant: the snapshot's denial count is left in `incomplete` whatever the scope.
#[skuld::test]
fn a_holders_only_pass_is_complete_though_the_snapshot_is_denied_a_parent() {
    let bystander = crate::test_child::blocker();
    let _serialize = crate::spawn_lock();
    let mut steps = InChild::default();
    let prepared = super::install(&mut steps, &[], &host_kernel()).expect("install");
    drop(steps);
    let root = inert_root();
    let marker = super::Marker::new(refusing_reads_of(prepared, bystander.id()), root, None);

    let mut reached = crate::containment::unix::KillReach::default();
    let mut state = super::SweepState::new(&mut reached);
    let found = marker.sweep_pass(
        crate::signal::Sig::Kill,
        &mut state,
        super::Scope::HoldersOnly { except: None },
    );

    assert!(
        !state.incomplete,
        "a parent the pass never walks is not a gap in a holders-only pass"
    );
    assert_eq!(found, 0, "nothing was found or signalled");
}

/// A pass whose walk cannot read a live child of its live root (its kernel refuses the child's
/// record after the snapshot has read it, as the OS can) does not signal it and is `incomplete`: not
/// observed is not observed absent. The root is already in `seen`, so the child is the only candidate
/// and nothing is signalled. The snapshot's read of the child is the kernel's one answered row,
/// asserted taken, so the child has an edge, and the walk's read of it is refused.
///
/// Mutant: the sweep takes the walk's members and ignores `unassessed`: the pass reports complete.
#[skuld::test]
fn a_pass_with_a_child_that_cannot_be_read_does_not_signal_it_and_is_incomplete() {
    use std::io::Read as _;
    use std::os::unix::process::ExitStatusExt as _;

    let _serialize = crate::spawn_lock();
    let mut steps = InChild::default();
    let prepared = super::install(&mut steps, &[], &host_kernel()).expect("install");
    drop(steps);
    // A root `sh` that has announced its pid and forked an `sh` that prints `released` at EOF of its
    // stdin, which the test holds the write end of.
    let mut root_cmd = std::process::Command::new("/bin/sh");
    root_cmd
        .arg("-c")
        .arg("exec 3<&0; sh -c 'read _ignored; echo released' <&3 3<&- & echo $$; wait")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped());
    #[allow(
        clippy::disallowed_methods,
        reason = "the test holds spawn_lock for its whole body via `_serialize`"
    )]
    let mut root_child = root_cmd.spawn().expect("spawn the root");
    crate::test_child::await_member_ready(&mut root_child);
    let root = crate::identity::ProcessId::of(root_child.id())
        .found()
        .expect("the live root resolves");
    let children = root
        .children(crate::Recursive::No)
        .expect("the root's children are readable");
    let [child] = children[..] else {
        panic!("the root has exactly one child, got {children:?}");
    };
    let kernel = std::sync::Arc::new(crate::identity::unreadable_anchor(child.pid()));
    let marker = super::Marker::new(reading_through(prepared, std::sync::Arc::clone(&kernel)), root, None);

    let mut reached = crate::containment::unix::KillReach::default();
    let mut state = super::SweepState::new(&mut reached);
    state.seen.insert(root);
    let found = marker.sweep_pass(
        crate::signal::Sig::Kill,
        &mut state,
        super::Scope::Full(Some(&crate::test_support::stated_root::StatedRoot::unreaped())),
    );

    assert!(
        kernel.all_rows_taken(),
        "the snapshot read the child through the marker's kernel"
    );
    assert!(
        state.incomplete,
        "a child the walk could not read is not a complete walk"
    );
    assert_eq!(found, 0, "nothing was found or signalled");
    drop(root_child.stdin.take());
    let mut printed = String::new();
    root_child
        .stdout
        .take()
        .expect("piped stdout")
        .read_to_string(&mut printed)
        .expect("read to EOF");
    assert_eq!(
        printed, "released\n",
        "the unreadable child must not have been signalled"
    );
    let status = root_child.wait().expect("reap the root");
    assert_eq!((status.signal(), status.code()), (None, Some(0)));
}

/// A [`member_command`] child that holds a marker installed on it, with the marker's parts. The caller
/// holds `crate::spawn_lock()` for its whole body.
fn held_child() -> (std::process::Child, super::PreparedMarker) {
    let mut cmd = member_command(0);
    let prepared = install_on(&mut cmd, &[]).expect("install the marker on the child");
    #[allow(
        clippy::disallowed_methods,
        reason = "the caller holds spawn_lock for its whole body"
    )]
    let mut child = cmd.spawn().expect("spawn the child");
    drop(cmd);
    await_member_ready(&mut child);
    (child, prepared)
}

/// A marker holder that the marker's kernel cannot read (its record is refused after the snapshot has
/// read it, as the OS can, while the host reads it) is not signalled, and the sweep is `incomplete`:
/// the holder's identity is read through the marker's kernel. The snapshot's read of the holder is the
/// kernel's one answered row, asserted taken.
///
/// Mutants: the sweep reads the holder's identity through `HostKernel`: the host finds it and the sweep
/// signals it; the snapshot reads through `HostKernel`: the row is left.
#[skuld::test]
fn a_holder_its_kernel_cannot_read_is_not_signalled_and_the_sweep_is_incomplete() {
    let _serialize = crate::spawn_lock();
    let (holder, prepared) = held_child();
    let pid = holder.id();
    let kernel = std::sync::Arc::new(crate::identity::unreadable_anchor(pid));
    let root = inert_root();
    let marker = super::Marker::new(reading_through(prepared, std::sync::Arc::clone(&kernel)), root, None);

    let mut reached = crate::containment::unix::KillReach::default();
    let mut state = super::SweepState::new(&mut reached);
    state.seen.insert(root);
    let found = marker.sweep_pass(
        crate::signal::Sig::Kill,
        &mut state,
        super::Scope::Full(Some(&crate::test_support::stated_root::StatedRoot::unreaped())),
    );

    assert!(
        kernel.all_rows_taken(),
        "the snapshot read the holder through the marker's kernel"
    );
    assert!(state.incomplete, "a holder that cannot be read is not a complete sweep");
    assert_eq!(found, 0, "nothing was found or signalled");
    crate::child::spawn::identity_macos_tests::end_unsignalled_and_reap(pid);
}

/// A sweep's kill of a member its walk found reads the member's identity through the marker's kernel:
/// a kernel that refuses every unique-id read of the member leaves it unsignalled and the sweep
/// `incomplete`. The root is the member; the walk's reads of it are refused too, which the sweep also
/// counts as `incomplete`, so what pins the kill is that the member was not signalled.
///
/// Mutant: the sweep's kill reads through `HostKernel`: the host finds the member, which is killed.
#[skuld::test]
fn a_sweeps_kill_of_a_walked_member_reads_its_identity_through_the_markers_kernel() {
    use crate::identity::{FakeKernel, HostKernel};

    let _serialize = crate::spawn_lock();
    let (member, prepared) = held_child();
    let pid = member.id();
    let root = crate::identity::ProcessId::of(pid)
        .found()
        .expect("the live member resolves");
    let kernel = std::sync::Arc::new(
        FakeKernel::over(&HostKernel)
            .on_every_unique_info(pid, || crate::child::spawn::identity_macos_tests::REFUSED_KILL_READ),
    );
    let marker = super::Marker::new(reading_through(prepared, std::sync::Arc::clone(&kernel)), root, None);

    let mut reached = crate::containment::unix::KillReach::default();
    let mut state = super::SweepState::new(&mut reached);
    marker.sweep_pass(
        crate::signal::Sig::Kill,
        &mut state,
        super::Scope::Full(Some(&crate::test_support::stated_root::StatedRoot::unreaped())),
    );

    assert!(state.incomplete, "a member that cannot be read is not a complete sweep");
    crate::child::spawn::identity_macos_tests::end_unsignalled_and_reap(pid);
}

/// A root whose exit the call already saw is sent no kill by identity: the sweep is complete and reached the root,
/// though a send here would be refused.
///
/// Mutant: the root is killed by its identity though its exit was seen (its entry is the refusal).
#[skuld::test]
fn a_sweep_sends_nothing_to_a_root_whose_exit_was_seen() {
    use crate::containment::unix::MemberOutcome;

    let _serialize = crate::spawn_lock();
    let (member, prepared) = held_child();
    let pid = member.id();
    let root = crate::identity::ProcessId::of(pid)
        .found()
        .expect("the live member resolves");
    let marker = super::Marker::new(prepared, root, None);
    let stated = crate::test_support::stated_root::StatedRoot::unreaped();
    let seen = crate::containment::Seen::new(&stated, crate::signal::RootState::Reaped);

    let mut reached = crate::containment::unix::KillReach::default();
    let mut state = super::SweepState::new(&mut reached);
    let refused = crate::signal::seams::refuse_kills();
    marker.sweep_pass(crate::signal::Sig::Kill, &mut state, super::Scope::Full(Some(&seen)));
    drop(refused);

    assert!(!state.incomplete, "a root that has exited is no gap in the sweep");
    drop(state);
    assert!(
        matches!(reached.root, Some((of, MemberOutcome::Delivered)) if of == pid),
        "{reached:?}"
    );
    crate::child::spawn::identity_macos_tests::end_unsignalled_and_reap(pid);
}

/// A holder's kill reads its identity through the marker's kernel: a kernel that refuses that read
/// leaves the holder running, and the kill is not attempted. The row is asserted taken.
///
/// Mutant: the holder's kill reads through `HostKernel`: the host finds the holder, which is killed, and
/// the row is left.
#[skuld::test]
fn a_holders_kill_reads_its_identity_through_the_markers_kernel() {
    use crate::identity::{FakeKernel, HostKernel};

    let _serialize = crate::spawn_lock();
    let (holder, prepared) = held_child();
    let pid = holder.id();
    let id = crate::identity::ProcessId::of(pid)
        .found()
        .expect("the live holder resolves");
    let kernel = std::sync::Arc::new(
        FakeKernel::over(&HostKernel).on_unique_info(pid, crate::child::spawn::identity_macos_tests::REFUSED_KILL_READ),
    );
    let marker = super::Marker::new(
        reading_through(prepared, std::sync::Arc::clone(&kernel)),
        inert_root(),
        None,
    );

    let outcome = marker.kill_holder(id, crate::signal::Sig::Kill);

    assert!(
        matches!(
            outcome,
            Some(Ok(crate::containment::treewalk::KillOutcome::NotOpened(_)))
        ),
        "{outcome:?}"
    );
    assert!(
        kernel.all_rows_taken(),
        "the kill read the holder's identity through the marker's kernel"
    );
    crate::child::spawn::identity_macos_tests::end_unsignalled_and_reap(pid);
}

/// A marker's kill is waited for through the marker's kernel: the member the test adds to the wait is
/// a pid the host does not have (above `PID_MAX`), and the stated row refuses its open, where the host
/// finds no such process, which is an exit.
///
/// Mutant: `Marker::kill_tree` builds its kill over a host kernel.
#[skuld::test]
fn a_markers_kill_waits_through_the_kernel_the_marker_holds() {
    use crate::identity::{FakeKernel, HostKernel, Key, ProcessId, UniqRead};

    let _serialize = crate::spawn_lock();
    let member = ProcessId::from_parts_for_test(999_999, Key::for_test(1));
    let kernel =
        std::sync::Arc::new(FakeKernel::over(&HostKernel).on_unique_info(member.pid(), UniqRead::Refused(libc::EPERM)));
    let marker = marker_without_holders(
        inert_root(),
        None,
        crate::identity::spawn_kernel(std::sync::Arc::clone(&kernel)),
    );

    let (_, mut wait) = marker
        .kill_tree(Some(&crate::test_support::stated_root::StatedRoot::unreaped()))
        .split();
    wait.reaching([member]);
    let err = wait.wait(None).expect_err("the stated member's open was refused");

    assert_eq!(crate::error::first_os_code(&err), Some(libc::EPERM), "{err:?}");
    assert!(kernel.all_rows_taken(), "the wait read the row");
}

// Holders-only sweeps (a reaped root) =====

/// A marker nothing was spawned under, its write end closed with the steps, whose sweeps read
/// through `kernel`.
pub(crate) fn marker_without_holders(
    root: crate::identity::ProcessId,
    pgid: Option<i32>,
    kernel: crate::identity::SpawnKernel,
) -> super::Marker {
    let mut steps = InChild::default();
    let prepared = super::install(&mut steps, &[], &host_kernel()).expect("install a scratch marker");
    drop(steps);
    super::Marker::new(super::PreparedMarker { kernel, ..prepared }, root, pgid)
}

/// The kernel of the host, as a spawn starts with it.
fn host_kernel() -> crate::identity::SpawnKernel {
    crate::identity::spawn_kernel(crate::identity::HostKernel)
}

/// A group that cannot be signalled (`pgid` 0, which `signal_group` refuses) means the marker's
/// terminate sent nothing: the tree call says so, so `graceful_shutdown_tree` ends at once.
///
/// Mutant: the refusal folds into `Sent { result: Err(..) }`, which `graceful_shutdown_tree` holds for.
#[skuld::test]
fn a_terminate_whose_group_cannot_be_signalled_says_nothing_was_sent() {
    let _serialize = crate::spawn_lock();
    let marker = marker_without_holders(inert_root(), Some(0), host_kernel());
    let root = crate::test_support::stated_root::StatedRoot::unreaped();
    match marker.terminate_tree(Some(&root), crate::containment::TreeStop::default()) {
        crate::containment::TerminateOutcome::NotSent(crate::error::Error::Unassessable { source: None, .. }, _) => {}
        other => panic!("expected NotSent(Unassessable), got {other:?}"),
    }
}

/// A terminate that sent nothing keeps what else went wrong in the pass: the group's refusal is below
/// the `NotSent` error with the unreadable root's incomplete walk as its peer, as `finish_sweep` says it.
/// A group refusal with no cause of its own leaves the incomplete summary as its whole cause.
///
/// Mutant: `NotSent` carries the group's refusal alone, dropping the members the pass could not reach.
#[skuld::test]
fn a_terminate_that_sent_nothing_keeps_the_members_it_could_not_reach() {
    let _serialize = crate::spawn_lock();
    let root_id = inert_root();
    let marker = marker_without_holders(
        root_id,
        Some(0),
        crate::identity::spawn_kernel(crate::identity::unreadable(root_id.pid())),
    );
    let root = crate::test_support::stated_root::StatedRoot::unreaped();
    match marker.terminate_tree(Some(&root), crate::containment::TreeStop::default()) {
        crate::containment::TerminateOutcome::NotSent(
            crate::error::Error::Unassessable {
                detail,
                source: Some(source),
            },
            _,
        ) => {
            assert!(
                detail.contains("not a valid group id"),
                "the group's failure first: {detail}"
            );
            assert!(
                matches!(&*source, crate::error::Error::Unassessable { detail, .. } if detail.contains("incomplete")),
                "{source:?}"
            );
        }
        other => panic!("expected NotSent(the group's refusal over the incomplete walk), got {other:?}"),
    }
}

/// A group that cannot be signalled is one failed channel, not the end of the pass: a marker holder is
/// still sent the `SIGTERM`, so the signal went out and the answer is `Sent`, with the group's failure
/// among the errors checked after it (`graceful_shutdown_tree` holds the grace and sweeps for it).
///
/// Mutant: the failed group send ends the pass, so the holder is not signalled and the answer is `NotSent`.
#[skuld::test]
fn a_group_send_that_fails_while_a_holder_is_signalled_is_sent() {
    use std::os::unix::process::ExitStatusExt;
    let _serialize = crate::spawn_lock();
    let mut holder_cmd = member_command(0);
    let prepared = install_on(&mut holder_cmd, &[]).expect("install the marker on the holder");
    #[allow(
        clippy::disallowed_methods,
        reason = "the test holds spawn_lock for its whole body via `_serialize`"
    )]
    let mut holder = holder_cmd.spawn().expect("spawn the holder");
    drop(holder_cmd);
    await_member_ready(&mut holder);
    let marker = super::Marker::new(prepared, inert_root(), Some(0));
    let root = crate::test_support::stated_root::StatedRoot::unreaped();

    let outcome = marker.terminate_tree(Some(&root), crate::containment::TreeStop::default());

    let status = holder.wait().expect("reap the holder");
    assert_eq!(status.signal(), Some(libc::SIGTERM), "the holder was sent the SIGTERM");
    match outcome {
        crate::containment::TerminateOutcome::Sent {
            result: Err(crate::error::Error::Unassessable { source: None, .. }),
            ..
        } => {}
        other => panic!("expected Sent with the group's refusal, got {other:?}"),
    }
}

/// A holders-only terminate (a root this process does not pin, or whose number may name another process)
/// of a marker with no holder and no group signalled no process: where the root is merely untrusted the
/// answer is `NoneReached`, and where its number may name another process it is the skip that ends the
/// call, whose outcome says nothing went out.
///
/// Mutant: a pass that signalled no holder reads as `Sent`.
#[skuld::test]
fn a_holders_only_terminate_that_finds_no_holder_sent_nothing() {
    use crate::containment::TerminateOutcome;
    use crate::signal::RootState;
    use crate::stop::SendOutcome;

    let _serialize = crate::spawn_lock();
    let unpinned = crate::test_support::stated_root::StatedRoot::with_state(4242, || RootState::Unpinned);
    let marker = marker_without_holders(
        crate::identity::ProcessId::from_parts_for_test(4242, crate::identity::Key::for_test(1)),
        None,
        host_kernel(),
    );
    let untrusted = marker.terminate_tree(Some(&unpinned), crate::containment::TreeStop::default());
    assert!(
        matches!(untrusted, TerminateOutcome::NoneReached { .. }),
        "no holder was signalled: {untrusted:?}"
    );

    let reaped = crate::test_support::stated_root::StatedRoot::with_state(4242, || RootState::Reaped);
    let skipped = marker.terminate_tree(Some(&reaped), crate::containment::TreeStop::default());
    assert!(
        matches!(&skipped, TerminateOutcome::HoldersOnly(skip) if skip.outcome() == SendOutcome::NotSent),
        "no holder was signalled: {skipped:?}"
    );
}

/// A member or holder whose exit had begun took no signal: a cooperative sweep does not count it as one delivered,
/// but a kill still waits for it.
///
/// Mutant: an exit under way counts as a delivered signal (the pass reads `Sent`), or a kill does not wait
/// for it.
#[skuld::test]
fn a_member_whose_exit_had_begun_is_waited_for_but_is_no_signal_delivered() {
    use super::KillOutcome;
    use crate::signal::Sig;

    let id = crate::identity::ProcessId::from_parts_for_test(4242, crate::identity::Key::for_test(1));
    for (outcome, signal, delivered, waited) in [
        (KillOutcome::Exited, Sig::Kill, false, true),
        (
            KillOutcome::Exited,
            Sig::Graceful(crate::signal::Signal::Term),
            false,
            false,
        ),
        (
            KillOutcome::Terminated,
            Sig::Graceful(crate::signal::Signal::Term),
            true,
            false,
        ),
        (KillOutcome::Terminated, Sig::Kill, false, true),
    ] {
        let mut reached = crate::containment::unix::KillReach::default();
        let mut state = super::SweepState::new(&mut reached);
        let row = format!("{outcome:?} {signal}");
        state.reach(id, signal, false, || false, || Some(Ok(outcome)));
        assert_eq!(state.delivered, delivered, "{row}");
        assert_eq!(!reached.members().is_empty(), waited, "{row}");
    }
}

/// The root's own kill by identity records it as the root, whom its owner waits for, and as no member, whether or not
/// it still holds the marker: delivered when the signal went out or its exit was under way, ended when it was already
/// gone, and refused, or not tried, in its entry alone: the sweep itself missed nothing.
///
/// Mutants: the root is recorded for every kill, or never; a root found already gone is not recorded; the root is a
/// member of the kill's wait; a root that refused, or was not tried, makes the sweep `incomplete` too.
#[skuld::test]
fn the_roots_own_kill_records_the_root_and_names_no_member() {
    use super::KillOutcome;
    use crate::containment::unix::MemberOutcome;
    use crate::signal::Sig;

    let id = crate::identity::ProcessId::from_parts_for_test(4242, crate::identity::Key::for_test(1));
    let eperm = || crate::error::Error::Io(std::io::Error::from_raw_os_error(libc::EPERM));
    for (outcome, expected) in [
        (Ok(KillOutcome::Terminated), "delivered"),
        (Ok(KillOutcome::Exited), "delivered"),
        (Ok(KillOutcome::AlreadyGone), "ended"),
        (Ok(KillOutcome::Refused(eperm())), "refused"),
        (Err(eperm()), "not tried"),
    ] {
        let row = format!("{outcome:?}");
        let mut reached = crate::containment::unix::KillReach::default();
        let mut state = super::SweepState::new(&mut reached);
        state.reach(id, Sig::Kill, true, || false, || Some(outcome));
        assert!(!state.incomplete, "{row}");
        drop(state);
        let (pid, found) = reached.root.as_ref().expect("the root has an entry");
        assert_eq!(*pid, 4242, "{row}");
        let found = match found {
            MemberOutcome::Delivered => "delivered",
            MemberOutcome::Ended => "ended",
            MemberOutcome::Refused(_) => "refused",
            MemberOutcome::NotAssessed(_) => "not assessed",
            MemberOutcome::NotTried(_) => "not tried",
        };
        assert_eq!(found, expected, "{row}");
        assert!(reached.members().is_empty(), "the root is no member: {row}");
    }
}

/// A root that refuses its kill in the group's step is sent no second one by its identity in the same sweep, and is one
/// refusal in the call's error: here the group's own send is refused too, and a second send would have ended it.
///
/// Mutants: the sweep kills the root by its identity whatever its entry says (the root dies); the root's refusal is not
/// in the answer, or is in it twice.
#[skuld::test]
fn a_root_that_refused_the_groups_step_is_sent_no_second_kill_and_is_one_error() {
    use crate::containment::dispatch::{TreeKillOutcome, Unkilled};
    use crate::os_process::fake::failed_signal;

    let (mut child, stdin) = crate::test_child::held_contained_blocker_without_cgroup(crate::Stdio::null());
    let pid = child.pid();
    assert_eq!(child.containment(), crate::Containment::FdMarker);
    let fake = child.proc.script_over(|f| f.signals([failed_signal(libc::EPERM)]));
    let root = child.proc.hold(pid);
    let refusing = crate::containment::unix::fault::refuse_group_sends();
    let sends = crate::send_log::Capture::start();

    let (report, wait) = child.tree.kill_unsettled(Some(&root)).split();

    drop(refusing);
    assert_eq!(fake.signal_calls().len(), 1, "the group's step sent to the root once");
    assert_eq!(sends.entries(), [], "nothing was sent to it by its identity");
    drop(sends);
    let TreeKillOutcome::Ran(Err(unkilled)) = report.outcome else {
        panic!("the root refused: {report:?}");
    };
    let error = Unkilled::into_error(unkilled);
    assert!(matches!(error, crate::error::Error::Containment { .. }), "{error:?}");
    assert_eq!(crate::error::first_os_code(&error), Some(libc::EPERM), "{error:?}");
    let said = crate::error::Report(&error).to_string();
    assert_eq!(said.matches(&format!("pid {pid}:")).count(), 1, "{said}");
    assert_eq!(wait.root_reach(), crate::containment::RootReach::SendFailed);
    drop(stdin);
    assert!(
        child.wait().expect("the root exits on EOF").success(),
        "nothing killed it"
    );
}

/// A marker holder in the tree's group is sent one kill in the whole sweep, by the group's step, whether it takes it or
/// refuses it. Here the group's own send reaches no one.
///
/// Mutants: the marker's kill of a holder does not go by the kill's record; a later pass sends to the refuser again.
#[skuld::test]
fn a_holder_that_the_groups_step_sent_to_is_sent_no_second_kill() {
    let _serialize = crate::spawn_lock();
    for refuses in [false, true] {
        let (mut holder, prepared) = held_child();
        let pid = holder.id();
        let marker = super::Marker::new(prepared, inert_root(), Some(pid as i32));
        let root = crate::test_support::stated_root::StatedRoot::unreaped();
        let sends = crate::send_log::Capture::start();
        let group = crate::containment::unix::fault::refuse_group_sends();
        let kills = refuses.then(crate::signal::seams::refuse_kills);

        let answer = marker.kill_tree(Some(&root)).outcome().into_result();

        drop((group, kills));
        assert_eq!(sends.killed_pids(), [pid], "refuses: {refuses}");
        drop(sends);
        assert_eq!(answer.is_err(), refuses, "{answer:?}");
        if refuses {
            holder.kill().expect("end the holder");
        }
        holder.wait().expect("reap the holder");
    }
}

/// The kill of a root whose state this process cannot read sweeps its marker's holders alone. One that refuses its kill,
/// the root or another process, is in the error of the sweep, once.
///
/// Mutants: the root's error is dropped, or fails the kill's debug check; the root is sent a second kill; another
/// holder's refusal is dropped (`Ok`).
#[skuld::test]
fn a_holder_that_refuses_a_holders_only_sweep_is_in_the_sweeps_error() {
    let _serialize = crate::spawn_lock();
    for is_root in [true, false] {
        assert_refusal_is_in_the_sweeps_error(is_root);
    }
}

/// [`a_holder_that_refuses_a_holders_only_sweep_is_in_the_sweeps_error`] for a holder that is the root, or is not.
fn assert_refusal_is_in_the_sweeps_error(is_root: bool) {
    use crate::containment::dispatch::TreeKillOutcome;
    use crate::containment::RootReach;
    use crate::signal::RootState;

    let (mut child, prepared) = held_child();
    let pid = child.id();
    let id = crate::identity::ProcessId::of(pid).found();
    let root_id = if is_root {
        id.expect("the live child resolves")
    } else {
        inert_root()
    };
    let marker = super::Marker::new(prepared, root_id, None);
    let unread = || RootState::Unknown(std::sync::Arc::new(std::io::Error::other("forced peek failure")));
    let root = crate::test_support::stated_root::StatedRoot::with_state(root_id.pid(), unread);
    let sends = crate::send_log::Capture::start();
    let refusing = crate::signal::seams::refuse_kills();

    let (report, wait) = marker.kill_tree(Some(&root)).split();

    drop(refusing);
    assert_eq!(sends.killed_pids(), [pid]);
    drop(sends);
    let TreeKillOutcome::Skipped(crate::containment::Skip {
        holders: Some(Err(error)),
        ..
    }) = report.outcome
    else {
        panic!("the holder refused the sweep, and is the root: {is_root}: {report:?}");
    };
    assert!(matches!(error, crate::error::Error::Containment { .. }), "{error:?}");
    let said = crate::error::Report(&error).to_string();
    assert_eq!(said.matches(&format!("pid {pid}:")).count(), 1, "{said}");
    let reach = if is_root {
        RootReach::SendFailed
    } else {
        RootReach::NotReached
    };
    assert_eq!(wait.root_reach(), reach);
    child.kill().expect("end the child");
    child.wait().expect("reap the child");
}

/// A drop of a root whose state cannot be read sweeps its marker's holders, the root among them, and sends the root one
/// kill in all, whether that one was delivered or refused.
///
/// Mutant: the drop kills through its handle a root that refused the sweep's send.
#[skuld::test]
fn a_drop_sends_a_root_its_holders_sweep_found_one_kill_delivered_or_refused() {
    use crate::child::owned::teardown::Disposition;
    use crate::containment::dispatch::TeardownCaller;
    use crate::error::ChildFate;

    for refuses in [false, true] {
        let (mut child, stdin) = crate::test_child::held_contained_blocker_without_cgroup(crate::Stdio::null());
        let pid = child.pid();
        assert_eq!(child.containment(), crate::Containment::FdMarker);
        let fake = child
            .proc
            .script_over(|f| f.peeks_always(|| Err(std::io::Error::other("forced peek failure"))));
        let sends = crate::send_log::Capture::start();
        let refusing = refuses.then(crate::signal::seams::refuse_kills);

        let remains = child.tear_down(TeardownCaller::Drop, Disposition::Leave);

        drop(refusing);
        assert_eq!(sends.killed_pids(), [pid], "refuses: {refuses}");
        drop(sends);
        assert_eq!(remains.fate != ChildFate::Reaped, refuses, "{:?}", remains.fate);
        // The real reads come back, and a root still running is ended by the drop.
        _ = fake.no_repeats();
        child.armed = refuses;
        drop(child);
        drop(stdin);
    }
}

/// A kill skipped because the root was reaped elsewhere names what the marker would have done by the
/// root's number: the walk always, and the group only when the mode made one.
#[skuld::test]
fn a_skipped_kill_names_the_walk_and_the_group_only_when_there_is_one() {
    let _serialize = crate::spawn_lock();
    let reaped = crate::test_support::stated_root::StatedRoot::with_state(4242, || crate::signal::RootState::Reaped);
    let skipped = |marker| {
        let kill = crate::containment::Tree::contained(crate::containment::Mechanism::Marker(marker))
            .kill_unsettled(Some(&reaped))
            .outcome();
        let crate::containment::dispatch::TreeKillOutcome::Skipped(skip) = &kill else {
            panic!("the reaped root's kill by its number is skipped");
        };
        let skipped = skip.action.clone();
        kill.into_result().expect("the holders-only sweep");
        skipped
    };

    let root = crate::identity::ProcessId::from_parts_for_test(4242, crate::identity::Key::for_test(1));
    let rooted = skipped(marker_without_holders(root, None, host_kernel()));
    assert!(
        rooted.contains("root pid 4242") && !rooted.contains("pgid"),
        "{rooted:?}"
    );

    let grouped = skipped(marker_without_holders(root, Some(4243), host_kernel()));
    assert!(
        grouped.contains("pgid 4243") && grouped.contains("root pid 4242"),
        "{grouped:?}"
    );
}

/// A kill of a tree with a member that refuses it (a setuid-root root refuses its caller's `SIGKILL`) has the refusal in
/// its error, once, and warns of nothing.
///
/// Mutants: the refusal is warned of too; it is in the error once for each pass or channel that meets the member.
#[skuld::test]
fn a_member_that_refuses_the_kill_is_once_in_the_error_and_is_not_warned_of(#[fixture(setuid)] _group: &Group) {
    use std::io::Read as _;
    crate::log_capture::install();
    let mut cmd = crate::test_privilege::setuid_blocker_command();
    cmd.contain();
    cmd.stdin(crate::Stdio::pipe()).expect("stdin pipe");
    cmd.stdout(crate::Stdio::pipe()).expect("stdout pipe");
    cmd.stderr(crate::Stdio::null()).expect("stderr null");
    let mut child = cmd.spawn().expect("spawn the setuid helper");
    let stdin = child.stdin().expect("piped stdin");
    let mut ready = [0u8; 1];
    child
        .stdout()
        .expect("piped stdout")
        .read_exact(&mut ready)
        .expect("the helper reports ready");
    assert_eq!(ready, *b"+");
    let mark = crate::log_capture::mark();

    let error = child.kill_tree().expect_err("the root refuses the kill");

    assert_eq!(crate::log_capture::warns_since(mark, ""), Vec::<String>::new());
    assert!(matches!(error, crate::error::Error::Containment { .. }), "{error:?}");
    let said = crate::error::Report(&error).to_string();
    assert_eq!(said.matches(&format!("pid {}:", child.pid())).count(), 1, "{said}");
    drop(stdin);
    assert!(child.wait().expect("the helper exits on EOF").success());
}

/// `kill_tree` over a root that takes its kill and a child of it that refuses (a setuid-root helper) ends the root, and
/// its error has the helper's refusal once, though the group's listing and the walk both meet the helper.
///
/// Mutant: the group's step has the helper in its own error too.
#[skuld::test]
fn kill_tree_names_a_setuid_child_that_refuses_once_and_ends_the_root(#[fixture(setuid)] _group: &Group) {
    let (child, stdin) = crate::test_privilege::root_over_setuid_blockers(1, |cmd| {
        cmd.contain();
    });
    assert_eq!(child.containment(), crate::Containment::FdMarker);
    let (_, parents, _) = crate::containment::enumerate::snapshot(&crate::identity::HostKernel);
    let helper = parents
        .iter()
        .find_map(|&(pid, parent)| (parent == child.pid()).then_some(pid))
        .expect("the root's one child is the helper");

    let error = child.kill_tree().expect_err("the helper refuses the kill");

    assert!(matches!(error, crate::error::Error::Containment { .. }), "{error:?}");
    assert_eq!(crate::error::first_os_code(&error), Some(libc::EPERM), "{error:?}");
    let said = crate::error::Report(&error).to_string();
    assert_eq!(said.matches(&format!("pid {helper}:")).count(), 1, "{said}");
    assert!(!said.contains(&format!("pid {}:", child.pid())), "{said}");
    // The helper, and a root that was not killed, end on EOF.
    drop(stdin);
    crate::test_child::assert_killed("the root", child.wait().expect("reap the root"));
}

/// A tree send of a chosen signal that a member of the tree's group refuses (a setuid-root helper under a
/// plain root) answers an error, and the error names that member with the refusal's `EPERM`, as the
/// group's own check does. The helper is also a walked member whose send is refused, so the answer is
/// `incomplete` too, as on every route.
///
/// Mutant: a member whose send was refused is dropped from the report.
#[skuld::test]
fn a_chosen_signal_sent_to_a_tree_names_a_group_member_the_caller_may_not_signal(#[fixture(setuid)] _group: &Group) {
    let (child, stdin) = crate::test_privilege::root_over_setuid_blockers(1, |cmd| {
        cmd.contain();
        cmd.graceful_stop(|target| crate::stop::send_signal(target, crate::Signal::Usr1));
    });
    assert_eq!(child.containment(), crate::Containment::FdMarker);
    let (_, parents, _) = crate::containment::enumerate::snapshot(&crate::identity::HostKernel);
    let helper = parents
        .iter()
        .find_map(|&(pid, parent)| (parent == child.pid()).then_some(pid))
        .expect("the root's one child is the helper");

    let err = child
        .terminate_tree()
        .expect_err("the helper refuses the signal, and the tree send says so");

    assert!(
        matches!(err.error(), crate::error::Error::Containment { .. }),
        "{err:?}"
    );
    assert_eq!(
        err.outcome(),
        crate::stop::SendOutcome::Sent,
        "the signal went out, and the check after it found the helper's refusal"
    );
    assert_eq!(crate::error::first_os_code(&err), Some(libc::EPERM), "{err:?}");
    let said = crate::error::said(&err);
    assert!(said.contains(&format!("pid {helper}: refused the signal")), "{said}");
    drop(stdin);
    child.wait().expect("reap the root");
}
