//! The macOS spawn's identity check. macOS has no handle to pin a pid, so the identity, the unique id
//! the child reported, is checked by `peek_verified`, which reads the pid's unique id.

use std::cell::{Cell, RefCell};

use crate::test_child::Console;
use std::rc::Rc;
use std::sync::Arc;

use crate::child::spawn::fault::{self, SpawnPoint};
use crate::child::spawn::unique_report;
use crate::error::Error;
use crate::identity::{short_info, FakeKernel, HostKernel, Kernel, UniqInfo, UniqRead, LAUNCHD};

/// [`Command::spawn`](crate::Command::spawn) over `kernel`, the one the spawn and its box ask: a test
/// that states rows after the child exists keeps a clone of it.
pub(crate) fn spawn_over(
    cmd: &mut crate::Command,
    kernel: impl Kernel + Send + 'static,
) -> Result<crate::Child, Error> {
    Ok(crate::child::spawn::spawn_with(cmd, kernel)?)
}

/// Waits for `pid` (a child of this test) to exit, then reaps it by pid, as a foreign reaper would.
pub(crate) fn reap_by_pid(pid: u32) {
    let mut status = 0;
    // SAFETY: `pid` is this test's own child.
    let reaped = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) };
    assert_eq!(reaped, pid as libc::pid_t, "{}", std::io::Error::last_os_error());
}

pub(crate) use crate::test_child::has_not_exited;

/// Ends and reaps `pid`, a child of this test the spawn under test left running, and asserts that
/// nothing but this test signalled it. The first fatal signal fixes a process's status, and a
/// signal the spawn under test sent would have been delivered before the spawn returned, so a
/// `SIGUSR1` status shows no earlier signal reached the child. (An exit check cannot: a kill is
/// delivered asynchronously, so the child may not have exited yet when it is looked at.)
pub(crate) fn end_unsignalled_and_reap(pid: u32) {
    // SAFETY: `pid` is this test's own unreaped child.
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGUSR1) }, 0);
    let mut status = 0;
    // SAFETY: `pid` is this test's own child.
    let reaped = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) };
    assert_eq!(reaped, pid as libc::pid_t, "{}", std::io::Error::last_os_error());
    assert!(
        libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGUSR1,
        "something other than the test signalled the child before it did: status {status:#x}"
    );
}

/// The argv of a program that writes `ran` to its stdout if it runs.
pub(crate) const RAN_ARGV: [&str; 2] = ["/bin/echo", "ran"];

/// A stdout for [`RAN_ARGV`], and the read end of the pipe it writes to.
pub(crate) fn ran_marker() -> (crate::stdio::Stdio, std::io::PipeReader) {
    let (reader, writer) = std::io::pipe().expect("pipe");
    let stdout = crate::stdio::Stdio::from_file(std::fs::File::from(std::os::fd::OwnedFd::from(writer)));
    (stdout, reader)
}

/// Asserts the program of `cmd` did not run: nothing is on `reader` once every copy of the write end
/// has closed. `cmd` is dropped first, since it holds one. A program that ran writes and exits, so
/// the read ends.
pub(crate) fn assert_program_did_not_run(cmd: impl Sized, mut reader: std::io::PipeReader) {
    use std::io::Read;
    drop(cmd);
    let mut out = String::new();
    reader.read_to_string(&mut out).expect("read the marker pipe");
    assert!(out.is_empty(), "the program ran: {out:?}");
}

pub(crate) fn vanished(err: &Error) -> bool {
    matches!(err, Error::Io(e) if e.to_string().contains("reaped by another party"))
}

/// A child's unique id that differs from `pid`'s own.
pub(crate) fn other_unique_id(pid: u32) -> UniqRead {
    let UniqRead::Found(info) = HostKernel.unique_info(pid) else {
        panic!("the child's unique id must be readable")
    };
    UniqRead::Found(UniqInfo {
        unique_id: info.unique_id ^ 1,
        ..info
    })
}

pub(crate) fn sync_blocker() -> (crate::Command, crate::PipeWriter) {
    let (stdin, writer) = crate::test_child::held_writer_stdin();
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.args(crate::test_child::BLOCKER_ARGV.iter().copied());
    cmd.stdin(stdin).expect("set stdin");
    (cmd, writer)
}

// The re-read =====

/// The reap lands after the identity read and before its re-read, so only the re-read can tell.
/// `waitpid` really reaps, so the re-read answers `Gone` from the OS, with no forced peek.
///
/// Mutant: `resolve_identity` does not re-read, so the stale read stands and the spawn is `Ok`.
#[skuld::test]
fn macos_sync_spawn_identity_after_a_real_reap_is_gone() {
    let (mut cmd, writer) = sync_blocker();
    let _hook = fault::set_at(SpawnPoint::AfterIdentityRead, move || {
        drop(writer);
        reap_by_pid(fault::spawn_pid());
    });
    let (err, fate) = match cmd.spawn() {
        Ok(child) => panic!("a child reaped before its re-read was adopted: {:?}", child.id()),
        Err(e) => crate::child::spawn::failure::expect_may_have_started_with(e),
    };
    assert!(vanished(&err), "a reaped child is Gone, not Unassessable: {err:?}");
    assert_eq!(fate, crate::error::ChildFate::Gone);
}

/// The pid names a different unique id at the re-read (a reap and a reuse): `Foreign`, so `Gone`, and
/// the teardown that follows sends the pid nothing. The child is really reaped, as the reuse needs:
/// the id the pid then names is a row of the spawn's kernel, the re-read's.
///
/// Mutant: the look at the reaped child's pid takes a different unique id (`Held::Other`) for the
/// child's own, so the spawn is `Ok`.
#[skuld::test]
fn macos_sync_spawn_identity_with_a_different_unique_id_is_gone() {
    let (mut cmd, writer) = sync_blocker();
    let pid = Rc::new(Cell::new(0));
    let kernel = Arc::new(FakeKernel::over(&HostKernel));
    let _hook = fault::set_at(SpawnPoint::AfterIdentityRead, {
        let (pid, kernel) = (Rc::clone(&pid), Arc::clone(&kernel));
        move || {
            pid.set(fault::spawn_pid());
            let other = other_unique_id(pid.get());
            drop(writer);
            reap_by_pid(pid.get());
            kernel.state_unique_info(pid.get(), other);
        }
    });
    let sent = crate::send_log::Capture::start();
    let outcome = spawn_over(&mut cmd, Arc::clone(&kernel));
    assert_ne!(pid.get(), 0, "the hook must have run");
    let (err, fate) = crate::child::spawn::failure::expect_may_have_started_with(
        outcome.expect_err("a pid with another unique id is not the child"),
    );
    assert!(vanished(&err), "another unique id is Gone, not Unassessable: {err:?}");
    assert_eq!(fate, crate::error::ChildFate::Gone);
    assert_eq!(sent.entries(), [], "nothing is sent to a pid that is not the child");
}

/// A re-read the OS refuses (forced: the peek fails) cannot show the child ours, but the spawn does
/// not end it: the uncontained child is kept with no identity, unsignalled and unreaped, and the
/// spawn warns naming the error.
///
/// Mutants: the spawn fails, or leaves the child unadopted; the warn drops the error.
#[skuld::test]
fn macos_sync_spawn_identity_with_a_refused_reread_keeps_the_child_without_an_identity() {
    crate::log_capture::install();
    let (mut cmd, _writer) = sync_blocker();
    let pid = Rc::new(Cell::new(0));
    let kernel = Arc::new(FakeKernel::over(&HostKernel));
    let _hook = fault::set_at(SpawnPoint::AfterIdentityRead, {
        let (pid, kernel) = (Rc::clone(&pid), Arc::clone(&kernel));
        move || {
            pid.set(fault::spawn_pid());
            kernel.state_peek(pid.get(), Err(std::io::Error::other("forced re-read refusal 5d1b")));
        }
    });
    let mark = crate::log_capture::mark();
    let outcome = spawn_over(&mut cmd, Arc::clone(&kernel));
    assert_ne!(pid.get(), 0, "the hook must have run");
    assert!(kernel.all_rows_taken(), "the re-read's peek was the refused one");
    let child = outcome.expect("a refused re-read keeps the child");
    assert_eq!(
        child.id(),
        None,
        "the read could not be checked, so the child has no identity"
    );
    assert_eq!(child.pid(), pid.get(), "the pid is the spawned child's");
    assert!(has_not_exited(pid.get()), "the child must be left running, unreaped");
    // A kept child warns nothing: the failed re-read is logged once, at debug.
    let warns = crate::log_capture::warns_since(mark, "");
    assert!(warns.is_empty(), "{warns:?}");
    let noted = crate::log_capture::records_since_on_current_thread(mark, "forced re-read refusal 5d1b");
    assert!(
        matches!(&noted[..], [(log::Level::Debug, line)]
            if line.contains("could not be checked against its handle (forced re-read refusal 5d1b)")),
        "one debug record names the failed re-read: {noted:?}"
    );
    // A kept child is killed through its handle like any other.
    child.kill().expect("a kept child is killed through its unique id");
    child.wait().expect("a kept child is waited on");
}

/// A contained root names its tree by its identity (the fd marker), so a re-read the OS refuses fails
/// the spawn with the read's own error (`Unassessable`), and the child is killed and reaped through
/// its verified unique id.
///
/// Mutant: the contained spawn is kept without a marker root.
#[skuld::test]
fn macos_sync_spawn_identity_with_a_refused_reread_fails_a_contained_spawn_and_ends_the_child() {
    crate::log_capture::install();
    let (mut cmd, _writer) = sync_blocker();
    cmd.contain_with(crate::ContainMode::Session);
    let pid = Rc::new(Cell::new(0));
    let kernel = Arc::new(FakeKernel::over(&HostKernel));
    let _hook = fault::set_at(SpawnPoint::AfterIdentityRead, {
        let (pid, kernel) = (Rc::clone(&pid), Arc::clone(&kernel));
        move || {
            pid.set(fault::spawn_pid());
            kernel.state_peek(pid.get(), Err(std::io::Error::other("forced re-read refusal 2f9a")));
        }
    });
    let outcome = spawn_over(&mut cmd, Arc::clone(&kernel));
    assert_ne!(pid.get(), 0, "the hook must have run");
    assert!(kernel.all_rows_taken(), "the re-read's peek was the refused one");
    let (err, fate) = crate::child::spawn::failure::expect_may_have_started_with(
        outcome.expect_err("a contained spawn without an identity fails"),
    );
    assert!(
        matches!(err, Error::Unassessable { .. }),
        "a refusal is Unassessable, not a vanish: {err:?}"
    );
    assert_eq!(
        fate,
        crate::error::ChildFate::Reaped,
        "the unique id pins the child, so it is reaped"
    );
}

/// Spawns a blocker contained by `mode`, launched by `front`, whose identity re-read finds the pid
/// holding another unique id (a reap and a reuse), so the child is `Gone`: its pid, and the warns the
/// spawn logged. The child is really reaped, as the reuse needs: the id the pid then names is a row of
/// the spawn's kernel.
fn foreign_reread_warns(
    mode: crate::ContainMode,
    elevation: Option<crate::elevation::ElevationReport>,
) -> (u32, Vec<String>) {
    crate::log_capture::install();
    let (mut cmd, writer) = sync_blocker();
    cmd.contain_with(mode);
    if elevation.is_some() {
        // A front is started with no marker.
        cmd.suppress_fd_marker();
    }
    cmd.set_elevation_report(elevation);
    let pid = Rc::new(Cell::new(0));
    let kernel = Arc::new(FakeKernel::over(&HostKernel));
    let _hook = fault::set_at(SpawnPoint::AfterIdentityRead, {
        let (pid, kernel) = (Rc::clone(&pid), Arc::clone(&kernel));
        move || {
            pid.set(fault::spawn_pid());
            let other = other_unique_id(pid.get());
            drop(writer);
            reap_by_pid(pid.get());
            kernel.state_unique_info(pid.get(), other);
        }
    });
    let mark = crate::log_capture::mark();
    let outcome = spawn_over(&mut cmd, kernel);
    assert_ne!(pid.get(), 0, "the hook must have run");
    let _ = outcome.expect_err("a pid with another unique id fails the spawn");
    (pid.get(), crate::log_capture::warns_since(mark, ""))
}

/// A spawn whose identity re-read finds another process leaves a session root unsignalled. macOS has
/// no exact kill of its process group, so the one warn also says the group's members may be left
/// running.
///
/// Mutant: the group's note is dropped.
#[skuld::test]
fn macos_sync_spawn_identity_failure_of_a_group_root_warns_that_its_members_may_be_left_running() {
    let (pid, warns) = foreign_reread_warns(crate::ContainMode::Session, None);
    assert_eq!(warns.len(), 1, "{warns:?}");
    assert!(
        warns[0].contains(&format!(
            "members of the process group of pid {pid} may be left running"
        )),
        "the one warn says the group's members may be left running: {warns:?}"
    );
}

/// Whether any of `warns` says a process group's members may be left running.
fn notes_a_group(warns: &[String]) -> bool {
    warns.iter().any(|text| text.contains("members of the process group"))
}

/// A tree walk's root leads no group of its own, so the cleanup notes none. Mutant: the note is
/// made for any root.
#[skuld::test]
fn macos_sync_spawn_identity_failure_under_a_tree_walk_notes_no_group() {
    let (_, warns) = foreign_reread_warns(crate::ContainMode::TreeWalk, None);
    assert!(!notes_a_group(&warns), "{warns:?}");
}

/// A nested `Strongest` spawn (the marker is in the environment) leads no group of its own, so the
/// cleanup notes none. Runs in a process of its own, since the marker is process-wide. Mutant: the note
/// is made for a nested spawn.
#[skuld::test]
fn macos_sync_spawn_identity_failure_of_a_nested_member_notes_no_group() {
    use crate::test_own_process::{own_process, test_path};
    use crate::test_spawn::spawn;

    let Some(_done) = own_process(
        test_path!(macos_sync_spawn_identity_failure_of_a_nested_member_notes_no_group),
        spawn,
    ) else {
        return;
    };
    std::env::set_var(crate::containment::NESTED_ENV, "1");
    let (_, warns) = foreign_reread_warns(crate::ContainMode::Strongest, None);
    assert!(!notes_a_group(&warns), "{warns:?}");
}

/// A nested `Session` spawn is a root that leads its own group, so the cleanup notes the group as a root
/// `Session` spawn's does. Runs in a process of its own, since the marker is process-wide. Mutant: the
/// note is made only for a spawn without the marker.
#[skuld::test]
fn macos_sync_spawn_identity_failure_of_a_nested_session_notes_its_group() {
    use crate::test_own_process::{own_process, test_path};
    use crate::test_spawn::spawn;

    let Some(_done) = own_process(
        test_path!(macos_sync_spawn_identity_failure_of_a_nested_session_notes_its_group),
        spawn,
    ) else {
        return;
    };
    std::env::set_var(crate::containment::NESTED_ENV, "1");
    let (_, warns) = foreign_reread_warns(crate::ContainMode::Session, None);
    assert!(notes_a_group(&warns), "{warns:?}");
}

/// An elevation front's group is not its containment, and the front is sent nothing, so the cleanup
/// notes no group. Mutant: the front check before the note is dropped.
#[skuld::test]
fn macos_sync_spawn_identity_failure_of_a_front_notes_no_group() {
    let sudo = crate::child::front_kill_tests::sudo_report();
    assert!(
        crate::elevation::front::TrackedKind::of(sudo.as_ref())
            .front()
            .is_some(),
        "sudo launches a front"
    );
    let (_, warns) = foreign_reread_warns(crate::ContainMode::Session, sudo);
    assert!(!notes_a_group(&warns), "{warns:?}");
}

/// At the re-read the child answers `ECHILD` (the test reaped it) yet its pid still names it, held
/// by launchd (stated): a dead tracer's tracee in transit. That is neither a reap nor ours, so it
/// is `Gone` (it exited, and is not ours to reap) with a warn naming the pid, and the error says its
/// zombie is held.
///
/// Mutant: the launchd hold maps to `Unknown`, so the spawn answers `Unassessable` and a fate that
/// claims the child may be running.
#[skuld::test]
fn macos_sync_spawn_identity_held_by_launchd_is_gone() {
    crate::log_capture::install();
    let (mut cmd, writer) = sync_blocker();
    let pid = Rc::new(Cell::new(0));
    let kernel = Arc::new(FakeKernel::over(&HostKernel));
    let _hook = fault::set_at(SpawnPoint::AfterIdentityRead, {
        let (pid, kernel) = (Rc::clone(&pid), Arc::clone(&kernel));
        move || arm_launchd_hold(&pid, &kernel, writer)
    });
    let mark = crate::log_capture::mark();
    let outcome = spawn_over(&mut cmd, kernel);
    let (err, fate) = crate::child::spawn::failure::expect_may_have_started_with(
        outcome.expect_err("a launchd hold fails the spawn"),
    );
    assert!(
        matches!(&err, Error::Io(e) if e.to_string().contains("zombie is held")),
        "a hold by launchd has exited, and says its zombie is held: {err:?}"
    );
    assert_eq!(fate, crate::error::ChildFate::Gone, "a launchd-held zombie is gone");
    // The hold and the teardown that leaves the child are one event: one warn.
    let warns = crate::log_capture::warns_since(mark, "");
    assert_eq!(warns.len(), 1, "{warns:?}");
    assert!(
        warns[0].contains(&format!("child {}: launchd holds its zombie", pid.get()))
            && warns[0].contains("reaped by someone else"),
        "the one warn names the hold and the pid, and what became of the child: {warns:?}"
    );
}

/// Reaps the child by pid (so the re-read's `waitid` answers `ECHILD`) and states the id and parent
/// reads that follow as saying launchd holds it as a zombie. The pid is reaped, so the host cannot
/// read it: the row states its parent and its `SZOMB` state.
pub(crate) fn arm_launchd_hold(pid: &Rc<Cell<u32>>, kernel: &FakeKernel<'_>, writer: crate::PipeWriter) {
    pid.set(fault::spawn_pid());
    let UniqRead::Found(info) = HostKernel.unique_info(pid.get()) else {
        panic!("the child's unique id must be readable")
    };
    drop(writer);
    reap_by_pid(pid.get());
    kernel.state_unique_info(pid.get(), UniqRead::Found(info));
    kernel.state_short_bsd(pid.get(), Ok(short_info(LAUNCHD, libc::SZOMB)));
    kernel.state_unique_info(pid.get(), UniqRead::Found(info));
}

// The child's own unique-id read =====

/// The spawn takes the child's own report and reads the unique id by pid only for the running
/// check.
///
/// Mutant: the spawn reads the unique id by pid to adopt it, which the count of the kernel's
/// unique-id reads of the child shows.
#[skuld::test]
fn macos_sync_spawn_takes_the_childs_own_unique_id_and_reads_its_unique_id_by_pid_only_in_the_running_peek() {
    let (mut cmd, writer) = sync_blocker();
    let kernel = Arc::new(FakeKernel::over(&HostKernel));
    let child = spawn_over(&mut cmd, Arc::clone(&kernel)).expect("the child's own report needs no by-pid read");
    assert_eq!(
        kernel.unique_info_reads(child.pid()),
        1,
        "the only by-pid read is the identity check's re-read, none to adopt the id"
    );
    drop(writer);
    drop(child);
}

/// The identity a spawn takes is the child's report: its key is the unique id the child reported, and
/// nothing is read by pid beyond the check that the pid still names the child (its peek).
///
/// Mutant: the identity is read by pid (`ProcessId::of_with`), one record read more than the peek makes.
#[skuld::test]
fn macos_resolve_identity_keys_the_child_by_its_report_and_reads_only_its_peek() {
    let (child, unique) = std_blocker_with_unique();
    let (child, stdin) = child.into_parts();
    let pid = child.id();
    let mut shared = None;
    let owned = crate::child::owned::OwnedChild::adopt_over(
        |_, _| {
            let kernel = Arc::new(FakeKernel::over(&HostKernel));
            shared = Some(Arc::clone(&kernel));
            kernel
        },
        child,
        crate::identity::ProcessId::from_parts(pid, unique),
        None,
    )
    .unwrap_or_else(|(e, _)| panic!("adopt: {e}"));
    let kernel = shared.expect("adopt_over builds the kernel");
    let reads = || (kernel.unique_info_reads(pid), kernel.record_reads(pid));

    owned.peek().expect("peek the running child");
    let peek = reads();
    let (read, _, _) = crate::child::spawn::resolve_identity(pid, &owned, unique);
    let after = reads();

    assert!(
        matches!(read, crate::identity::Resolved::Found(id) if id == crate::identity::ProcessId::from_parts(pid, unique)),
        "{read:?}"
    );
    assert_eq!(
        (after.0 - peek.0, after.1 - peek.1),
        peek,
        "the identity reads by pid only what its peek reads"
    );
    drop(stdin);
    _ = owned.signal(crate::signal::Sig::Kill);
    _ = owned.wait(None);
}

/// The child's own read is refused (forced inside the child): the hook fails before `exec`, so the
/// spawn is `Unassessable` and the program did not run.
///
/// Mutant: the hook execs anyway (the spawn still reports the refusal, but a child is left running).
#[skuld::test]
fn macos_sync_spawn_childs_own_read_refused_is_unassessable_and_the_program_does_not_run() {
    let (stdout, reader) = ran_marker();
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.args(RAN_ARGV);
    cmd.stdout(stdout).expect("set stdout");
    let _forced = unique_report::seams::force_child_read_errno(libc::EPERM);
    let err =
        crate::child::spawn::failure::expect_not_started(cmd.spawn().expect_err("a refused own read fails the spawn"));
    assert!(
        matches!(err, Error::Unassessable { .. }),
        "a refusal is Unassessable, not a vanish: {err:?}"
    );
    assert_program_did_not_run(cmd, reader);
}

// A child killed before it reports =====

/// A child killed by a signal before it reports makes std return `Ok`; the spawn must say the child
/// died before exec, with no made-up errno, and must not claim it is left running.
///
/// Mutant: a missing report is read as an errno, so the spawn fails `Unassessable` and warns that
/// the child is left running.
#[skuld::test]
fn macos_sync_spawn_of_a_child_killed_before_its_report_says_it_died_before_exec() {
    crate::log_capture::install();
    let (mut cmd, _writer) = sync_blocker();
    let _forced = unique_report::seams::force_child_killed_before_report();
    let mark = crate::log_capture::mark();
    let err = crate::child::spawn::failure::expect_not_started(
        cmd.spawn().expect_err("a child that never reported cannot be adopted"),
    );
    let Error::Io(e) = &err else {
        panic!("a child that died before exec is an io error, not a refusal: {err:?}")
    };
    assert!(e.to_string().contains("died before exec"), "{e}");
    assert_eq!(e.raw_os_error(), None, "no errno is made up");
    assert!(
        crate::log_capture::contains_since(mark, "died before exec; nothing is signalled or waited on by pid"),
        "a dead child is abandoned as a corpse"
    );
    assert!(
        !crate::log_capture::contains_since(mark, "may still be running"),
        "a dead child is not reported as possibly running"
    );
}

/// The id the spawn adopts is the unique id of the live child: a kill passes the id check, and is
/// sent. The blocker is released only after the kill, so a kill that sent nothing exits `0`.
///
/// Mutant: the spawn adopts another process's id, so the kill finds the pid taken and sends nothing.
#[skuld::test]
fn macos_sync_spawn_adopts_the_live_childs_own_unique_id() {
    let (mut cmd, writer) = sync_blocker();
    let child = cmd.spawn().expect("spawn");
    let sent = crate::send_log::Capture::start();
    child.kill().expect("kill");
    assert_eq!(
        sent.entries(),
        [(child.pid(), crate::signal::Sig::Kill, crate::send_log::Via::Handle)]
    );
    drop(sent);
    drop(writer);
    child.wait().expect("reap the killed child");
}

/// A spawn that fails before its hook reports (here the hook itself fails) keeps std's own error:
/// the report is missing, and it is not the child's refusal.
///
/// Mutant: a missing report on a failed spawn is mapped to the refusal.
#[skuld::test]
fn macos_sync_spawn_failing_before_the_report_keeps_stds_error() {
    let (mut cmd, _writer) = sync_blocker();
    let _forced = unique_report::seams::force_hook_failure_before_report(libc::ENOENT);
    let err = crate::child::spawn::failure::expect_not_started(cmd.spawn().expect_err("the hook fails the spawn"));
    assert!(
        matches!(&err, Error::Io(e) if e.raw_os_error() == Some(libc::ENOENT)),
        "std's error stays: {err:?}"
    );
}

/// The spawn consults the child's report before it attaches the containment: a child that died
/// before exec is that, whatever the attach would have said of its pid (with `SIGCHLD` ignored the
/// tree-walk attach finds the zombie gone).
///
/// Mutant: the spawn attaches first, so the forced attach failure is the error.
#[skuld::test]
fn macos_sync_spawn_consults_the_report_before_attaching() {
    let (mut cmd, _writer) = sync_blocker();
    let _killed = unique_report::seams::force_child_killed_before_report();
    fault::set_force_attach_failure(true);
    let err = crate::child::spawn::failure::expect_not_started(
        cmd.spawn().expect_err("a child that never reported cannot be adopted"),
    );
    fault::set_force_attach_failure(false);
    assert!(
        matches!(&err, Error::Io(e) if e.to_string().contains("died before exec")),
        "the report decides before the attach does: {err:?}"
    );
}

// The attach =====

/// The fd marker's root is the identity the spawn verified: the attach reads nothing by pid, so a
/// foreign reap and reuse of the pid cannot make the marker's root a stranger.
///
/// Mutant: the attach reads the marker's root with `ProcessId::of(pid)`.
#[skuld::test]
fn macos_fdmarker_attach_reads_nothing_by_pid() {
    let (mut cmd, _writer) = sync_blocker();
    cmd.contain();
    let kernel = Arc::new(FakeKernel::over(&HostKernel));
    let reads_before_attach = Rc::new(Cell::new(None));
    let _hook = fault::set_at(SpawnPoint::BeforeAttach, {
        let (reads, kernel) = (Rc::clone(&reads_before_attach), Arc::clone(&kernel));
        move || reads.set(Some(kernel.all_record_reads()))
    });
    let child = spawn_over(&mut cmd, Arc::clone(&kernel)).expect("spawn");
    assert_eq!(
        Some(kernel.all_record_reads()),
        reads_before_attach.get(),
        "nothing from the attach on may read an identity by pid"
    );
    assert_eq!(
        child.test_marker_root(),
        child.id(),
        "the marker's root is the verified identity"
    );
}

// The attach-failure teardown =====
//
// A failed spawn's teardown is `OwnedChild::tear_down` over the child's `MacosChild`, which the
// `owned_tests` and `held_teardown_tests` state through their rows; what is left here is what the
// spawn decides.

/// A `std` blocker and its unique id. A test that hands the child to the code under test takes it
/// out of its guard with `StdChild::into_parts`.
pub(crate) fn std_blocker_with_unique() -> (crate::test_child::StdChild, u64) {
    let child = crate::test_child::blocker();
    let Ok(Some(unique)) = crate::signal::read_identity(&HostKernel, child.id()) else {
        panic!("the blocker's unique id must be readable")
    };
    (child, unique)
}

/// Whether `pid` is still an exit record this process can reap (`ECHILD` once something took it).
pub(crate) fn is_reaped(pid: u32) -> bool {
    let mut status = 0;
    // SAFETY: `pid` is this test's own child; `WNOHANG` never blocks.
    let rc = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, libc::WNOHANG) };
    rc == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD)
}

/// The answer of the id read a kill makes of a child, refused: the kill sends nothing and leaves the
/// child running.
pub(crate) const REFUSED_KILL_READ: UniqRead = UniqRead::Refused(libc::EPERM);

/// A child whose kill is refused, after its attach failed, is handed back in the error, still running,
/// as a Linux child is; the error is the attach's own.
///
/// Mutants: the child is left running with a warn and no hand-back; it is dropped.
#[skuld::test]
fn macos_a_failed_attach_whose_kill_is_refused_hands_the_child_back() {
    let (mut cmd, writer) = sync_blocker();
    let kernel = Arc::new(FakeKernel::over(&HostKernel));
    let _refused = fault::set_at(SpawnPoint::BeforeAttach, {
        let kernel = Arc::clone(&kernel);
        move || kernel.state_unique_info(fault::spawn_pid(), REFUSED_KILL_READ)
    });
    fault::set_force_attach_failure(true);
    let error = spawn_over(&mut cmd, Arc::clone(&kernel)).expect_err("the forced attach failure fails the spawn");
    fault::set_force_attach_failure(false);
    assert!(kernel.all_rows_taken(), "the kill made its id read");
    let (cause, fate, handed_back) = crate::test_child::expect_handed_back(error, writer);
    assert!(matches!(cause, Error::Containment { .. }), "{cause:?}");
    assert!(
        matches!(fate, crate::error::ChildFate::Running { id: Some(_) }),
        "{fate:?}"
    );
    // The handed-back child exits once released, by itself: the refused kill sent nothing.
    let status = handed_back.wait();
    assert!(status.success(), "the child was signalled: {status:?}");
}

/// A non-front child whose attach fails (which only a seam makes it do) is killed and reaped through
/// its verified unique id, and the error is the attach's own.
///
/// Mutant: the arm leaves the child unreaped, as an unverified one is left.
#[skuld::test]
fn macos_a_failed_attach_kills_and_reaps_a_child_that_is_not_a_front() {
    let (mut cmd, _writer) = sync_blocker();
    fault::set_force_attach_failure(true);
    let (err, fate) = crate::child::spawn::failure::expect_may_have_started_with(
        cmd.spawn().expect_err("the forced attach failure fails the spawn"),
    );
    fault::set_force_attach_failure(false);
    assert!(matches!(err, Error::Containment { .. }), "{err:?}");
    assert_eq!(
        fate,
        crate::error::ChildFate::Reaped,
        "killed and reaped through its verified id"
    );
    let Some(crate::identity::Resolved::Found(id)) = fault::take_captured() else {
        panic!("the seam captured the child's identity")
    };
    assert!(is_reaped(id.pid()), "the killed child must have been reaped");
}

/// A tree-walk root without the fd marker is the identity the spawn verified, and the attach reads
/// nothing by pid.
///
/// Mutant: the attach reads the root with `ProcessId::of(pid)`.
#[skuld::test]
fn macos_treewalk_attach_reads_nothing_by_pid() {
    let (mut cmd, _writer) = sync_blocker();
    cmd.contain_with(crate::ContainMode::TreeWalk);
    cmd.suppress_fd_marker();
    let kernel = Arc::new(FakeKernel::over(&HostKernel));
    let reads_before_attach = Rc::new(Cell::new(None));
    let _hook = fault::set_at(SpawnPoint::BeforeAttach, {
        let (reads, kernel) = (Rc::clone(&reads_before_attach), Arc::clone(&kernel));
        move || reads.set(Some(kernel.all_record_reads()))
    });
    let child = spawn_over(&mut cmd, Arc::clone(&kernel)).expect("spawn");
    assert_eq!(
        Some(kernel.all_record_reads()),
        reads_before_attach.get(),
        "nothing from the attach on may read an identity by pid"
    );
    assert_eq!(
        child.test_treewalk_root(),
        child.id(),
        "the walk's root is the verified identity"
    );
}

const REFUSED_KQUEUE_MARKER: &str = "COSCA_TESTCFG_SPAWN_KQUEUE";
// The case a fixture re-exec runs; the tests of one case ignore it.
const REFUSED_KQUEUE_CASE_ENV: &str = "COSCA_TESTCFG_SPAWN_KQUEUE_CASE";

/// The spawn's stated limit: a child whose exit watch cannot be armed (the kqueue is refused,
/// `EMFILE`) has no box. The spawn sends it `SIGKILL` through its unique id, says in a `warn` that it
/// has no handle and is not reaped, and fails with the refusal; the zombie stays until this process
/// reaps it. The descriptor limit is lowered right before the spawn builds its `MacosChild`, once the
/// spawn has closed every descriptor it held for the report, so the first kqueue the box makes is
/// refused; it is process-wide, so the case runs in a fresh re-exec.
///
/// Mutants: the child is left running (it exits cleanly of its stdin's EOF below); the warn is
/// dropped or does not say the tree is not killed; the error is not the refusal.
#[skuld::test]
fn macos_a_spawn_whose_kqueue_is_refused_kills_the_child_by_its_unique_id_and_says_so() {
    if !crate::test_child::is_marked_fixture_reexec(REFUSED_KQUEUE_MARKER) {
        crate::test_child::run_fixture_case(
            crate::test_child::fixture_path!(
                macos_a_spawn_whose_kqueue_is_refused_kills_the_child_by_its_unique_id_and_says_so
            ),
            REFUSED_KQUEUE_MARKER,
            REFUSED_KQUEUE_CASE_ENV,
            "",
        );
        return;
    }
    let (cmd, writer) = sync_blocker();
    let refused = refused_kqueue_spawn(cmd, || (), writer, Refusing::KILLS);
    assert!(refused.warn.contains("its tree was not killed"), "{}", refused.warn);
}

/// The same limit for a contained child with a marker: the spawn also sweeps the marker's holders, by
/// the marker alone, so a descendant that holds it dies, and the warn says that the rest of the tree
/// was not killed.
///
/// Mutants: the marker's holders are not swept (the descendant survives); the warn says nothing of
/// the sweep.
#[skuld::test]
fn macos_a_spawn_whose_kqueue_is_refused_sweeps_the_marker_holders_of_its_tree() {
    if !crate::test_child::is_marked_fixture_reexec(REFUSED_KQUEUE_MARKER) {
        crate::test_child::run_fixture_case(
            crate::test_child::fixture_path!(
                macos_a_spawn_whose_kqueue_is_refused_sweeps_the_marker_holders_of_its_tree
            ),
            REFUSED_KQUEUE_MARKER,
            REFUSED_KQUEUE_CASE_ENV,
            "",
        );
        return;
    }
    let (cmd, tree) = tree_spawn();
    // The grandchild runs, so it holds the marker, before the limit is lowered.
    let refused = refused_kqueue_spawn(cmd, await_grandchild_before(&tree), (), Refusing::KILLS);
    let tree = tree.borrow_mut().take().expect("the tree");
    assert!(!tree.grandchild_survived(), "the marker's holders are swept");
    assert!(
        refused.warn.contains("its marker's holders were killed") && refused.warn.contains("the rest of its tree"),
        "{}",
        refused.warn
    );
}

/// The cases of [`macos_a_spawn_whose_kqueue_is_refused_ends_the_child_as_the_limit_states`], one per
/// fresh re-exec: the descriptor limit is process-wide.
const REFUSED_KQUEUE_CASES: [&str; 5] = [
    "front",
    "late",
    "kill refused",
    "kill finds it gone",
    "holders sweep fails",
];

/// Each way the stated limit's child ends, in fate, cause, `cleanup` and warn: an elevation front is
/// sent nothing and its marker is not swept; a child whose id came late is the late report's error,
/// with the refusal in `cleanup`, and is worded as late; a kill the kernel refuses leaves the child
/// `Running` with the refusal in `cleanup`; a kill that finds the child gone is `Gone` and sent
/// nothing; a holders' sweep that fails leaves its failure in `cleanup` and says so.
///
/// Mutants: a front is killed or its marker swept; the late child is worded as an unlate one, or its
/// refusal is the cause; a refused kill is answered `Killed` or left out of `cleanup`; `Gone` is
/// answered `Killed`; a failed holders' sweep is answered as a clean one.
#[skuld::test]
fn macos_a_spawn_whose_kqueue_is_refused_ends_the_child_as_the_limit_states() {
    if !crate::test_child::is_marked_fixture_reexec(REFUSED_KQUEUE_MARKER) {
        for case in REFUSED_KQUEUE_CASES {
            crate::test_child::run_fixture_case(
                crate::test_child::fixture_path!(
                    macos_a_spawn_whose_kqueue_is_refused_ends_the_child_as_the_limit_states
                ),
                REFUSED_KQUEUE_MARKER,
                REFUSED_KQUEUE_CASE_ENV,
                case,
            );
        }
        return;
    }
    let case = std::env::var(REFUSED_KQUEUE_CASE_ENV).expect("the re-exec names its case");
    match case.as_str() {
        "front" => refused_kqueue_of_a_front(),
        "late" => refused_kqueue_of_a_late_child(),
        "kill refused" => refused_kqueue_whose_kill_is_refused(),
        "kill finds it gone" => refused_kqueue_whose_kill_finds_the_child_gone(),
        "holders sweep fails" => refused_kqueue_whose_holders_sweep_fails(),
        other => panic!("no case {other:?}"),
    }
}

/// The text of each of `errors`, as [`crate::error::said`] has it.
fn said_of(errors: &[&Error]) -> Vec<String> {
    errors.iter().map(|e| crate::error::said(*e)).collect()
}

fn refused_kqueue_of_a_front() {
    let (mut cmd, tree) = tree_spawn();
    cmd.set_elevation_report(crate::child::front_kill_tests::sudo_report());
    let refused = refused_kqueue_spawn(cmd, await_grandchild_before(&tree), (), Refusing::SENDS_NOTHING);
    // The root was sent nothing, and its marker was not swept: the grandchild lives to say so.
    let tree = tree.borrow_mut().take().expect("the tree");
    assert!(tree.grandchild_survived(), "a front's marker is not swept");
    assert_eq!(refused.fate(), crate::error::ChildFate::Running { id: None });
    assert!(
        refused
            .warn
            .contains("it is an elevation front, so nothing was sent to it")
            && refused.warn.contains("its tree was not killed"),
        "{}",
        refused.warn
    );
    assert!(
        refused.detail().is_some_and(|detail| detail.contains("left unreaped")),
        "{:?}",
        refused.detail()
    );
    assert_eq!(said_of(&refused.cleanup()), Vec::<String>::new());
}

fn refused_kqueue_of_a_late_child() {
    let (cmd, tree) = tree_spawn();
    let how = Refusing {
        late: true,
        killed: true,
        kill_read: None,
        listing_fails: false,
    };
    let refused = refused_kqueue_spawn(cmd, await_grandchild_before(&tree), (), how);
    let tree = tree.borrow_mut().take().expect("the tree");
    assert!(!tree.grandchild_survived(), "the marker's holders are swept");
    // The cause is the late report's, not the refusal, which is the teardown's one failure.
    assert!(
        crate::error::said(refused.cause()).contains("exec cannot be confirmed"),
        "{:?}",
        refused.cause()
    );
    assert_eq!(refused.cleanup().len(), 1, "{:?}", refused.cleanup());
    assert!(
        refused.warn.contains("descriptors 0 to 2 were closed")
            && refused.warn.contains(", and its exit could not be watched")
            && refused.warn.contains("its marker's holders were killed"),
        "{}",
        refused.warn
    );
}

fn refused_kqueue_whose_kill_is_refused() {
    let (cmd, writer) = sync_blocker();
    let how = Refusing {
        kill_read: Some(REFUSED_KILL_READ),
        ..Refusing::SENDS_NOTHING
    };
    let refused = refused_kqueue_spawn(cmd, || (), writer, how);
    assert_eq!(refused.fate(), crate::error::ChildFate::Running { id: None });
    assert!(refused.warn.contains("it could not be killed"), "{}", refused.warn);
    let cleanup = said_of(&refused.cleanup());
    assert!(
        cleanup.len() == 1 && cleanup[0].contains("killing the child"),
        "the refused kill is the teardown's one failure: {cleanup:?}"
    );
}

fn refused_kqueue_whose_kill_finds_the_child_gone() {
    let (cmd, writer) = sync_blocker();
    let how = Refusing {
        kill_read: Some(UniqRead::Gone),
        ..Refusing::SENDS_NOTHING
    };
    let refused = refused_kqueue_spawn(cmd, || (), writer, how);
    assert_eq!(refused.fate(), crate::error::ChildFate::Gone);
    assert!(
        refused
            .warn
            .contains("it was gone, or its pid names another process, so nothing was sent"),
        "{}",
        refused.warn
    );
    assert_eq!(said_of(&refused.cleanup()), Vec::<String>::new());
}

fn refused_kqueue_whose_holders_sweep_fails() {
    let (cmd, tree) = tree_spawn();
    let awaited = await_grandchild_before(&tree);
    // The marker has no root, so its sweep takes one pass, which is blind.
    let how = Refusing {
        listing_fails: true,
        ..Refusing::KILLS
    };
    let refused = refused_kqueue_spawn(cmd, awaited, (), how);
    // Released whatever the blind sweep did to it.
    _ = tree.borrow_mut().take().expect("the tree").grandchild_survived();
    assert!(
        refused.warn.contains("its marker's holders were not all killed")
            && refused.warn.contains("and the rest of its tree was not"),
        "{}",
        refused.warn
    );
    let cleanup = said_of(&refused.cleanup());
    assert!(
        cleanup.len() == 1 && cleanup[0].contains("unreadable on at least one pass"),
        "the failed sweep is the teardown's one failure: {cleanup:?}"
    );
}

/// What a refused-kqueue case arranges besides the lowered limit, and expects of the spawn.
#[derive(Clone, Copy)]
struct Refusing {
    /// The child's unique id comes late, as when std's spawn returns before the child's report.
    late: bool,
    /// The spawn kills the child through its unique id; otherwise it sends the child nothing.
    killed: bool,
    /// What the kill's id read of the child answers, a row of the spawn's kernel stated once the
    /// child exists; `None`: the host's.
    kill_read: Option<UniqRead>,
    /// The spawn's one pid listing fails, a row of the spawn's kernel: its marker's sweep is blind.
    listing_fails: bool,
}

impl Refusing {
    const KILLS: Refusing = Refusing {
        late: false,
        killed: true,
        kill_read: None,
        listing_fails: false,
    };
    const SENDS_NOTHING: Refusing = Refusing {
        late: false,
        killed: false,
        kill_read: None,
        listing_fails: false,
    };
}

/// What a spawn whose first kqueue was refused came to: its error (a [`Error::MayHaveStarted`] that
/// hands no child back), and the one warn the spawn said of the child.
struct Refused {
    error: Error,
    warn: String,
}

impl Refused {
    /// The spawn's cause.
    fn cause(&self) -> &Error {
        let Error::MayHaveStarted { source, .. } = &self.error else {
            panic!("a spawn of a child that may have started: {:?}", self.error);
        };
        source
    }

    fn fate(&self) -> crate::error::ChildFate {
        let Error::MayHaveStarted { fate, .. } = &self.error else {
            panic!("a spawn of a child that may have started: {:?}", self.error);
        };
        *fate
    }

    fn detail(&self) -> Option<&str> {
        let Error::MayHaveStarted { detail, .. } = &self.error else {
            panic!("a spawn of a child that may have started: {:?}", self.error);
        };
        detail.as_deref()
    }

    /// The failures of the spawn's teardown, in the order they happened.
    fn cleanup(&self) -> Vec<&Error> {
        let Error::MayHaveStarted { cleanup, .. } = &self.error else {
            panic!("a spawn of a child that may have started: {:?}", self.error);
        };
        cleanup
            .iter()
            .flat_map(|failures| failures.iter())
            .map(|e| &**e)
            .collect()
    }
}

/// Whether `error` is the refusal of a kqueue: `EMFILE`.
fn is_emfile(error: &Error) -> bool {
    matches!(error, Error::Io(e) if e.raw_os_error() == Some(libc::EMFILE))
}

/// Spawns `cmd` with its first kqueue refused, after `before` ran (in the spawn, before the limit is
/// lowered), and `how` says what else is so. The refusal, the one warn naming the child and the
/// child's death (by `SIGKILL` if the spawn kills it, else not by the spawn) are checked, and the
/// zombie reaped. `end` is dropped to let a child that is not killed exit.
fn refused_kqueue_spawn<E>(mut cmd: crate::Command, before: impl Fn() + 'static, end: E, how: Refusing) -> Refused {
    crate::log_capture::install();
    let _report: Box<dyn std::any::Any> = if how.late {
        Box::new(unique_report::seams::find_the_report_unwritten())
    } else {
        Box::new(unique_report::seams::let_the_report_come_first())
    };
    let pid = Rc::new(Cell::new(None));
    let refused = Rc::new(RefCell::new(None));
    let kernel = Arc::new(FakeKernel::over(&HostKernel));
    let _lower = fault::set_at(SpawnPoint::BeforeAdopt, {
        let (pid, refused, kernel) = (Rc::clone(&pid), Rc::clone(&refused), Arc::clone(&kernel));
        move || {
            before();
            pid.set(Some(fault::spawn_pid()));
            if let Some(read) = how.kill_read {
                kernel.state_unique_info(fault::spawn_pid(), read);
            }
            if how.listing_fails {
                kernel.state_pids(Err(libc::EIO));
            }
            *refused.borrow_mut() = Some(crate::test_child::refuse_new_descriptors());
        }
    });
    let mark = crate::log_capture::mark();
    let spawned = spawn_over(&mut cmd, Arc::clone(&kernel));
    drop(refused.borrow_mut().take());
    let error = spawned.expect_err("a refused kqueue fails the spawn");
    assert!(
        kernel.all_rows_taken(),
        "the spawn made every read its rows answer (`kill_read`, `listing_fails`)"
    );
    let pid = pid.get().expect("the first-read hook ran");
    let warns = crate::log_capture::warns_since(mark, "could not be watched");
    assert_eq!(warns.len(), 1, "{warns:?}");
    let refused = Refused {
        error,
        warn: warns[0].clone(),
    };
    let Error::MayHaveStarted { unreaped, .. } = &refused.error else {
        panic!("a spawn of a child that may have started: {:?}", refused.error);
    };
    assert!(unreaped.is_none(), "the spawn hands no child back");
    // The refusal is the spawn's cause, unless the id came late: the cause is then the late report,
    // and the refusal is the teardown's first failure.
    if how.late {
        assert!(
            refused.cleanup().first().is_some_and(|e| is_emfile(e)),
            "{:?}",
            refused.error
        );
    } else {
        assert!(is_emfile(refused.cause()), "{:?}", refused.error);
    }
    assert!(refused.warn.contains(&format!("child {pid}")), "{}", refused.warn);
    if how.killed {
        assert_eq!(
            refused.fate(),
            crate::error::ChildFate::Killed,
            "killed through its unique id"
        );
        assert!(refused.warn.contains("SIGKILL"), "{}", refused.warn);
        // Not the test's own signal: the child dies of the spawn's `SIGKILL`, not of the EOF that ends
        // it otherwise. The zombie is still ours to reap.
        drop(end);
        let mut status = 0;
        // SAFETY: `pid` is this test's own child, which the spawn left unreaped.
        let reaped = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) };
        assert_eq!(reaped, pid as libc::pid_t, "{}", std::io::Error::last_os_error());
        assert!(
            libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGKILL,
            "the child was not killed by the spawn: status {status:#x}"
        );
    } else {
        end_unsignalled_and_reap(pid);
        drop(end);
    }
    refused
}

/// A contained [`TREE_ARGV`](super::late_report_tests::TREE_ARGV) command, and the ends of its tree the
/// test keeps.
fn tree_spawn() -> (crate::Command, Rc<RefCell<Option<super::late_report_tests::Tree>>>) {
    let (tree, ends) = super::late_report_tests::tree_pipes();
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.args(super::late_report_tests::TREE_ARGV).contain();
    for (fd, end) in ends {
        cmd.fd(fd, end).expect("set the fd");
    }
    (cmd, Rc::new(RefCell::new(Some(tree))))
}

/// A hook that blocks until the grandchild of `tree` runs, so it holds the marker.
fn await_grandchild_before(tree: &Rc<RefCell<Option<super::late_report_tests::Tree>>>) -> impl Fn() + 'static {
    let tree = Rc::clone(tree);
    move || tree.borrow_mut().as_mut().expect("the tree").await_grandchild()
}

// The identity check of a contained root with a tree =====

/// A `contain` of [`fail_a_tree_at_its_identity_check`]: as [`tree_spawn`] sets it, so the root has a marker.
fn marked(_: &mut crate::Command) {}

/// A `contain` of [`fail_a_tree_at_its_identity_check`]: a tree walk whose root has no marker.
fn unmarked_tree_walk(cmd: &mut crate::Command) {
    cmd.contain_with(crate::ContainMode::TreeWalk).suppress_fd_marker();
}

/// Spawns a tree ([`tree_spawn`]), contained as `contain` sets, that fails at its identity check: `at_check`
/// gets the root's pid and the spawn's kernel right before the check, once the grandchild runs. Returns the
/// spawn's error, the root's pid, the tree's ends, and the log's mark from before the spawn.
fn fail_a_tree_at_its_identity_check(
    contain: impl FnOnce(&mut crate::Command),
    at_check: impl FnOnce(u32, &Arc<FakeKernel<'static>>) + 'static,
) -> (Error, u32, super::late_report_tests::Tree, usize) {
    crate::log_capture::install();
    let (mut cmd, tree) = tree_spawn();
    contain(&mut cmd);
    let pid = Rc::new(Cell::new(0));
    let kernel = Arc::new(FakeKernel::over(&HostKernel));
    let _hook = fault::set_at(SpawnPoint::AfterIdentityRead, {
        let await_grandchild = await_grandchild_before(&tree);
        let (pid, kernel) = (Rc::clone(&pid), Arc::clone(&kernel));
        move || {
            await_grandchild();
            pid.set(fault::spawn_pid());
            at_check(pid.get(), &kernel);
        }
    });
    let mark = crate::log_capture::mark();
    let error = spawn_over(&mut cmd, kernel).expect_err("a contained spawn that fails its identity check fails");
    assert_ne!(pid.get(), 0, "the hook must have run");
    let tree = tree.borrow_mut().take().expect("the tree");
    (error, pid.get(), tree, mark)
}

/// Refuses the next peek of `pid`, the identity check's.
fn refuse_the_check(pid: u32, kernel: &Arc<FakeKernel<'static>>) {
    kernel.state_peek(pid, Err(std::io::Error::from_raw_os_error(libc::EPERM)));
}

/// A contained root that the check finds gone (killed and reaped by another party) may have left
/// processes that hold its marker: the failed spawn kills them.
///
/// Mutant: the arm tears the root down and sweeps nothing.
#[skuld::test]
fn a_contained_child_found_gone_has_its_markers_holders_killed() {
    let (error, _, tree, _) = fail_a_tree_at_its_identity_check(marked, |pid, _| {
        // SAFETY: `pid` is this test's own unreaped child.
        assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
        reap_by_pid(pid);
    });
    assert!(!tree.grandchild_survived(), "the marker's holders are killed");
    let (cause, fate) = crate::child::spawn::failure::expect_may_have_started_with(error);
    assert!(vanished(&cause), "{cause:?}");
    assert_eq!(fate, crate::error::ChildFate::Gone);
}

/// A contained root whose check is refused fails the spawn with the refusal, which kills the marker's
/// holders and reaps the root. The spawn's one warn says that the process group was sent nothing.
///
/// Mutants: a root with a marker is not one whose tree needs its identity, so the attach fails and
/// sweeps nothing; the group's note is made only for a child found gone; the error is built from the
/// read's cause, and not from the refused check.
#[skuld::test]
fn a_contained_child_whose_identity_is_refused_has_its_markers_holders_killed() {
    let (error, pid, tree, mark) = fail_a_tree_at_its_identity_check(marked, refuse_the_check);
    assert!(!tree.grandchild_survived(), "the marker's holders are killed");
    let (cause, fate) = crate::child::spawn::failure::expect_may_have_started_with(error);
    assert!(matches!(cause, Error::Unassessable { .. }), "{cause:?}");
    assert_eq!(
        crate::error::first_os_code(&cause),
        Some(libc::EPERM),
        "the error carries the refusal: {cause:?}"
    );
    assert_eq!(fate, crate::error::ChildFate::Reaped);
    let warns = crate::log_capture::warns_since(mark, "");
    assert_eq!(warns.len(), 1, "{warns:?}");
    assert!(
        warns[0].contains(&format!(
            "members of the process group of pid {pid} may be left running"
        )),
        "{warns:?}"
    );
}

/// The marker's holders are signalled before the root is ended through its box. The root holds the marker
/// too, so the sweep signals it as one of them.
///
/// Mutant: the root is ended before the sweep.
#[skuld::test]
fn the_holders_of_a_child_that_failed_its_identity_check_are_signalled_before_its_end() {
    use crate::send_log::Via;

    let sent = crate::send_log::Capture::start();
    let (_, _, tree, _) = fail_a_tree_at_its_identity_check(marked, refuse_the_check);
    assert!(!tree.grandchild_survived(), "the marker's holders are killed");
    let vias: Vec<Via> = sent.entries().into_iter().map(|(_, _, via)| via).collect();
    assert_eq!(
        vias.first(),
        Some(&Via::Identity),
        "the sweep signals first: {:?}",
        sent.entries()
    );
    assert!(
        vias.iter()
            .skip_while(|&&via| via == Via::Identity)
            .all(|&via| via == Via::Handle),
        "no holder is signalled after the root's own kill: {:?}",
        sent.entries()
    );
}

/// A nested tree-walk member owns no tree, so its containment does without its identity: a refused check
/// keeps it, with none. Runs in a process of its own, since the nesting variable is process-wide.
///
/// Mutant: a tree walk's member is named as its root is.
#[skuld::test]
fn a_nested_tree_walk_member_whose_identity_is_refused_is_kept_without_one() {
    use crate::test_own_process::{own_process, test_path};
    use crate::test_spawn::spawn;

    let Some(_done) = own_process(
        test_path!(a_nested_tree_walk_member_whose_identity_is_refused_is_kept_without_one),
        spawn,
    ) else {
        return;
    };
    std::env::set_var(crate::containment::NESTED_ENV, "1");
    let (mut cmd, _writer) = sync_blocker();
    cmd.contain_with(crate::ContainMode::TreeWalk);
    let kernel = Arc::new(FakeKernel::over(&HostKernel));
    let _hook = fault::set_at(SpawnPoint::AfterIdentityRead, {
        let kernel = Arc::clone(&kernel);
        move || refuse_the_check(fault::spawn_pid(), &kernel)
    });
    let child = spawn_over(&mut cmd, Arc::clone(&kernel)).expect("a refused check keeps a nested member");
    assert!(kernel.all_rows_taken(), "the check was the refused one");
    assert_eq!(child.id(), None, "the child has no identity");
    assert_eq!(child.containment(), crate::Containment::Delegated);
    child.kill().expect("a kept child is killed through its unique id");
    child.wait().expect("a kept child is waited on");
}

/// A tree walk's root with no marker is named only by its identity too, so a refused check fails the spawn
/// with the check's error. The spawn kills the root's descendants, found by a walk from the root's own
/// unique id, and reaps the root.
///
/// Mutants: only a root with a marker is one whose tree needs its identity; a root with no marker gets no
/// walk.
#[skuld::test]
fn a_tree_walk_root_with_no_marker_whose_identity_is_refused_is_reaped() {
    let (error, _, tree, _) = fail_a_tree_at_its_identity_check(unmarked_tree_walk, refuse_the_check);
    assert!(!tree.grandchild_survived(), "the root's descendants are killed");
    assert!(
        matches!(&error, Error::MayHaveStarted { cleanup: None, .. }),
        "nothing of the teardown failed: {error:?}"
    );
    let (cause, fate) = crate::child::spawn::failure::expect_may_have_started_with(error);
    assert!(matches!(cause, Error::Unassessable { .. }), "{cause:?}");
    assert_eq!(fate, crate::error::ChildFate::Reaped);
}

/// The walk's own kill of the root is refused, and the box's, right after it, is not: the root is reaped, so the
/// error does not name it as not killed. The root ran on after the walk had listed its tree, so the one failure of
/// the `cleanup` says that what it forked since was not looked for. The walk still kills the grandchild.
///
/// The walk opens the root by one read of its unique id, which the test refuses. The reads before it are two
/// for each look at the root: its row of the process table, the proof that it holds its pid, that proof again
/// for its one child, and its exit flag.
///
/// Mutants: the walk's root is settled as not ended; the root the walk left is not told of.
#[skuld::test]
fn a_tree_walk_root_whose_kill_only_the_walk_is_refused_leaves_its_tree_unvouched() {
    use crate::send_log::Via;

    const READS_BEFORE_THE_KILL: usize = 4 * 2;

    let kernel = Rc::new(RefCell::new(None));
    let sent = crate::send_log::Capture::start();
    let (error, pid, tree, _) = fail_a_tree_at_its_identity_check(unmarked_tree_walk, {
        let shared = Rc::clone(&kernel);
        move |pid, kernel| {
            refuse_the_check(pid, kernel);
            for _ in 0..READS_BEFORE_THE_KILL {
                kernel.state_unique_info(pid, HostKernel.unique_info(pid));
            }
            kernel.state_unique_info(pid, REFUSED_KILL_READ);
            *shared.borrow_mut() = Some(Arc::clone(kernel));
        }
    });
    assert!(!tree.grandchild_survived(), "the walk kills the root's descendants");
    let kernel = kernel.borrow_mut().take().expect("the hook must have run");
    assert!(kernel.all_rows_taken(), "the refusal was used");
    assert!(
        sent.entries()
            .iter()
            .all(|&(to, _, via)| to != pid || via == Via::Handle),
        "the walk sent the root nothing: {:?}",
        sent.entries()
    );
    let cleanup: Vec<String> = crate::test_child::cleanup_of(&error)
        .iter()
        .map(|failure| crate::error::said(&**failure))
        .collect();
    assert!(
        cleanup.len() == 1
            && cleanup[0]
                .contains("the walk found the root running, and what the root forked meanwhile was never looked for"),
        "the one failure is the tree's, and the reaped root is not named as left: {cleanup:?}"
    );
    let (_, fate) = crate::child::spawn::failure::expect_may_have_started_with(error);
    assert_eq!(fate, crate::error::ChildFate::Reaped);
}

/// The descendants of a tree walk's root with no marker are reparented when another party ends and reaps
/// the root, so no walk finds them: the walk's failure, which says that nothing was killed, is the one entry
/// of the spawn's `cleanup`, and no warn repeats it.
///
/// Mutant: the walk's answer is dropped.
#[skuld::test]
fn a_tree_walk_root_with_no_marker_found_gone_says_its_tree_was_not_killed() {
    let (error, pid, tree, mark) = fail_a_tree_at_its_identity_check(unmarked_tree_walk, |pid, _| {
        // SAFETY: `pid` is this test's own unreaped child.
        assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
        reap_by_pid(pid);
    });
    // Releases the grandchild, which the walk could not find.
    _ = tree.grandchild_survived();
    let Error::MayHaveStarted { cleanup, .. } = &error else {
        panic!("expected MayHaveStarted, got {error:?}");
    };
    let cleanup: Vec<String> = cleanup
        .iter()
        .flat_map(|failures| failures.iter())
        .map(|failure| crate::error::said(&**failure))
        .collect();
    assert!(
        cleanup.len() == 1
            && cleanup[0].contains(&format!("the root (pid {pid}) has exited"))
            && cleanup[0].contains("nothing was killed"),
        "the walk's answer is the one failure: {cleanup:?}"
    );
    assert_eq!(
        crate::log_capture::warns_since(mark, "nothing was killed"),
        Vec::<String>::new(),
        "a failure the error carries is not also warned"
    );
    let (cause, fate) = crate::child::spawn::failure::expect_may_have_started_with(error);
    assert!(vanished(&cause), "{cause:?}");
    assert_eq!(fate, crate::error::ChildFate::Gone);
}

/// A sweep whose pid listing fails is one failure in the spawn's `cleanup`, and no warn repeats it. Two
/// listings are refused and the sweep makes one: a second sweep would add a second failure.
///
/// Mutants: the sweep's failure is logged and dropped; the holders are swept again after the root's end.
#[skuld::test]
fn a_failed_sweep_of_a_child_that_failed_its_identity_check_is_one_cleanup_failure() {
    let (error, _, tree, mark) = fail_a_tree_at_its_identity_check(marked, |pid, kernel| {
        refuse_the_check(pid, kernel);
        kernel.state_pids(Err(libc::EIO));
        kernel.state_pids(Err(libc::EIO));
    });
    // Releases the grandchild, if the blind sweep left it.
    _ = tree.grandchild_survived();
    let cleanup: Vec<String> = crate::test_child::cleanup_of(&error)
        .iter()
        .map(|failure| crate::error::said(&**failure))
        .collect();
    assert!(
        cleanup.len() == 1 && cleanup[0].contains("unreadable on at least one pass"),
        "the failed sweep is the one failure: {cleanup:?}"
    );
    assert_eq!(
        crate::log_capture::warns_since(mark, "unreadable on at least one pass"),
        Vec::<String>::new(),
        "a failure the error carries is not also warned"
    );
}

// A child with no unique id =====

/// A contained root started by std: `prepare`'s steps over `kernel`, `fds` mapped, in one
/// hook, so it holds a marker its `Prepared` names. `cmd` is built by the test.
fn marked_std_child(
    mut cmd: std::process::Command,
    fds: std::collections::BTreeMap<i32, std::os::fd::OwnedFd>,
    kernel: crate::identity::SpawnKernel,
) -> (crate::test_child::StdChild, crate::containment::Prepared) {
    use crate::containment::{ContainMode, ContainRequest, Nesting};

    let reserved: Vec<i32> = fds.keys().copied().collect();
    let mut steps = crate::child::spawn::in_child::InChild::default();
    crate::child::spawn::fd_map::install(&mut steps, fds).expect("install the mapping");
    let prepared = {
        // The marker's pipe is made under the spawn lock, as every install is.
        let _lock = crate::child::spawn::spawn_lock();
        crate::containment::prepare(
            &mut steps,
            &ContainRequest {
                mode: Some(ContainMode::Strongest),
                nesting: Nesting::Mark,
            },
            false,
            &crate::command::flags::FlagsRequest::default(),
            &reserved,
            false,
            None,
            &kernel,
        )
        .expect("prepare a contained root")
    };
    assert!(prepared.marker.is_some(), "a contained macOS root gets a marker");
    crate::child::spawn::in_child::register_alone(&mut cmd, steps);
    let child = crate::test_child::StdChild::spawn(&mut cmd);
    (child, prepared)
}

/// A marked child that blocks on its stdin.
fn marked_blocker(kernel: crate::identity::SpawnKernel) -> (crate::test_child::StdChild, crate::containment::Prepared) {
    let mut cmd = std::process::Command::new(crate::test_child::BLOCKER_ARGV[0]);
    cmd.args(&crate::test_child::BLOCKER_ARGV[1..])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null());
    marked_std_child(cmd, std::collections::BTreeMap::new(), kernel)
}

/// The error a child with no unique id is left with in these tests.
fn no_id() -> Error {
    Error::Unassessable {
        detail: "the child's unique id could not be read".to_owned(),
        source: None,
    }
}

/// What `leave_child_without_id` answered, and the one warn naming `pid` since `mark`, which must be the
/// last warn: it is said after the sweep, whose own lines come first.
fn left_without_id(failure: super::SpawnFailure, pid: u32, mark: usize) -> Refused {
    let warns = crate::log_capture::warns_since(mark, &format!("child {pid}"));
    assert_eq!(warns.len(), 1, "{warns:?}");
    assert_eq!(
        crate::log_capture::warns_since(mark, "").last(),
        warns.first(),
        "the warn naming the child is said last"
    );
    Refused {
        error: failure.into(),
        warn: warns[0].clone(),
    }
}

/// A contained child with no unique id, and a descendant, both holding its marker: the arm sweeps the
/// marker's holders and waits for them, so neither runs once it returns, and the child, among them,
/// is `Killed`. Every copy of the tree's `out` pipe is then closed, so its read end is readable at
/// once; the root, unreaped, died of the sweep's `SIGKILL`.
///
/// Mutant: the holders are not swept.
#[skuld::test]
fn a_contained_child_with_no_id_is_killed_with_its_markers_holders() {
    use std::io::Read;
    use std::os::fd::{AsFd, OwnedFd};
    use std::os::unix::process::ExitStatusExt;

    crate::log_capture::install();
    let (mut ready, ready_w) = std::io::pipe().expect("pipe");
    let (hold, hold_w) = std::io::pipe().expect("pipe");
    let (out, out_w) = std::io::pipe().expect("pipe");
    let mut cmd = std::process::Command::new("/bin/sh");
    cmd.args(["-c", "(printf r >&3; read x <&4) & wait"])
        .stdin(std::process::Stdio::null());
    let fds = std::collections::BTreeMap::from([
        (3, OwnedFd::from(ready_w)),
        (4, OwnedFd::from(hold)),
        (5, OwnedFd::from(out_w)),
    ]);
    let (child, prepared) = marked_std_child(cmd, fds, crate::identity::spawn_kernel(HostKernel));
    // The grandchild runs, so it holds the marker.
    let mut byte = [0];
    ready.read_exact(&mut byte).expect("the grandchild runs");
    let pid = child.id();

    let mark = crate::log_capture::mark();
    let failure = super::leave_child_without_id(
        pid,
        no_id(),
        super::Unidentified::MayHaveStarted {
            holders: prepared.marker_holders(),
        },
        super::SpawnPolicy::SYNC,
    );
    let left = left_without_id(failure, pid, mark);

    assert_eq!(left.fate(), crate::error::ChildFate::Killed);
    assert_eq!(said_of(&left.cleanup()), Vec::<String>::new());
    assert!(
        crate::os_process::poll::look_readable(out.as_fd()).expect("look at the tree's pipe"),
        "a holder of the marker still runs"
    );
    drop(hold_w);
    let status = child.into_inner().wait().expect("reap the root");
    assert_eq!(status.signal(), Some(libc::SIGKILL), "{status:?}");
}

/// A sweep can succeed without reaching the child: here the child holds no marker (it was spawned
/// apart) and another process does. The holder is killed and waited for, the child still runs, and
/// the fate says so: `Running`, with the warn saying the child was not among the holders.
///
/// Mutant: `Killed` after any successful sweep.
#[skuld::test]
fn a_sweep_that_succeeds_without_the_child_among_its_holders_leaves_the_fate_running() {
    use std::os::unix::process::ExitStatusExt;

    crate::log_capture::install();
    let (holder, prepared) = marked_blocker(crate::identity::spawn_kernel(HostKernel));
    let child = crate::test_child::blocker();
    let pid = child.id();

    let mark = crate::log_capture::mark();
    let failure = super::leave_child_without_id(
        pid,
        no_id(),
        super::Unidentified::MayHaveStarted {
            holders: prepared.marker_holders(),
        },
        super::SpawnPolicy::SYNC,
    );
    let left = left_without_id(failure, pid, mark);

    assert_eq!(left.fate(), crate::error::ChildFate::Running { id: None });
    assert_eq!(said_of(&left.cleanup()), Vec::<String>::new());
    assert!(
        left.warn.contains("was not found among its marker's holders"),
        "{}",
        left.warn
    );
    let status = holder.into_inner().wait().expect("reap the holder");
    assert_eq!(status.signal(), Some(libc::SIGKILL), "the holder was swept: {status:?}");
    assert!(has_not_exited(pid), "the child was not swept");
    drop(child);
}

/// A sweep whose pid listing fails cannot say it killed every holder: its failure is the one `cleanup`
/// entry, the fate is `Running`, and the warn says the holders were not all killed.
///
/// Mutant: the failed sweep is answered as a clean one.
#[skuld::test]
fn a_failed_sweep_of_a_child_with_no_id_is_in_the_failures_cleanup() {
    crate::log_capture::install();
    let kernel = Arc::new(FakeKernel::over(&HostKernel));
    let (child, prepared) = marked_blocker(crate::identity::spawn_kernel(Arc::clone(&kernel)));
    let pid = child.id();
    kernel.state_pids(Err(libc::EIO));

    let mark = crate::log_capture::mark();
    let failure = super::leave_child_without_id(
        pid,
        no_id(),
        super::Unidentified::MayHaveStarted {
            holders: prepared.marker_holders(),
        },
        super::SpawnPolicy::SYNC,
    );
    let left = left_without_id(failure, pid, mark);

    assert!(kernel.all_rows_taken(), "the sweep made its listing");
    assert_eq!(left.fate(), crate::error::ChildFate::Running { id: None });
    let cleanup = said_of(&left.cleanup());
    assert!(
        cleanup.len() == 1 && cleanup[0].contains("unreadable on at least one pass"),
        "the failed sweep is the one failure: {cleanup:?}"
    );
    assert!(
        left.warn.contains("its marker's holders were not all killed"),
        "{}",
        left.warn
    );
    // Ended whatever the blind sweep did to it.
    drop(child);
}

/// The sweep's wait past its threshold warns once, naming the child and its tree's killed members,
/// and goes on waiting: the holder, which nothing killed, is killed at the wait's first unbounded
/// block, so the wait ends by its exit and answers `Ok`. The warn is there at that block.
///
/// Mutant: the wait runs without `wait_warning`, so no warn is there at the block.
#[skuld::test]
fn a_sweep_wait_that_is_still_waiting_at_the_threshold_warns_once_then_finishes() {
    crate::log_capture::install();
    let holder = crate::test_child::blocker();
    let holder_pid = holder.id();
    let crate::identity::Resolved::Found(id) = crate::identity::ProcessId::of(holder_pid) else {
        panic!("the holder's identity must be readable")
    };
    // The child the holders were the marker's of: it names the warn, and nothing reads it.
    let pid = 4242;

    let mark = crate::log_capture::mark();
    let at_block = Rc::new(RefCell::new(None));
    let _hook = crate::wait::block_probe::on_each_block({
        let at_block = Rc::clone(&at_block);
        move |block| {
            if block.armed.is_some() || at_block.borrow().is_some() {
                return;
            }
            *at_block.borrow_mut() = Some(crate::log_capture::warns_since(mark, ""));
            // SAFETY: `holder_pid` is this test's own unreaped child.
            assert_eq!(unsafe { libc::kill(holder_pid as libc::pid_t, libc::SIGKILL) }, 0);
        }
    });
    let mut wait = crate::containment::KillWait::none(&HostKernel);
    wait.reaching([id]);
    super::wait_for_killed_members(wait, pid, super::SpawnPolicy::WARNS_AT_ONCE).expect("the holder exited");

    let warns = at_block.borrow_mut().take().expect("the wait blocked unbounded");
    assert_eq!(warns.len(), 1, "{warns:?}");
    assert!(
        warns[0].contains(&format!("child {pid}")) && warns[0].contains("killed members"),
        "{}",
        warns[0]
    );
    assert_eq!(
        crate::log_capture::warns_since(mark, ""),
        warns,
        "no other warn by the return"
    );
    drop(holder);
}
