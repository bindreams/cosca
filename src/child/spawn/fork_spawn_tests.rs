//! The ordinary Linux spawn's status channel, through the public `Command`: two of fds 0-2 closed, and what a
//! spawn says of each way the child ends.
//!
//! Each row that closes std fds runs in a process of its own.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs::File;
use std::os::fd::{AsRawFd, IntoRawFd as _, RawFd};

use super::channel_number_tests::MISSING;
use super::platform::conclude;
use super::{prepare_hold, start, start_held_via, start_via, OnFailure, Started};
use crate::child::spawn::fork_exec::signal_tests::platform::refusing;
use crate::child::spawn::in_child::InChild;
use crate::child::spawn::policy::SpawnPolicy;
use crate::child::spawn::program::Program;
use crate::child::spawn::SpawnFailure;
use crate::containment::cgroup::test_support::prepared;
use crate::containment::cgroup::{CgroupLeaf, NotEntered, NotPlaced};
use crate::containment::{ContainMode, Prepared};
use crate::error::Error;
use crate::os_process::linux::fork::{fails_with, CloneKind, Fork, ForkFn, NewChild};
use crate::test_child::expect_io;
use crate::test_groups::{cgroup, Group};
use crate::test_own_process::{child_completion, own_process, run, test_filter, test_path};
use crate::test_stdio::RestoreStdio;
use crate::Stdio;

/// The program of the file `path`, found as a spawn finds it, with `argv` and an empty environment, for a
/// spawn through a stand-in clone or a program that is run.
pub(super) fn program_of(path: &str, argv: &[&str]) -> Program {
    let mut cmd = crate::Command::new();
    cmd.executable(path).args(argv);
    crate::test_support::program(&cmd, &crate::Env::new())
}

/// What a case of [`a_failed_exec_is_an_error_with_two_of_fds_0_to_2_closed`] closes: the slots, then how
/// the command's stdio is given.
const SLOTS_ENV: &str = "COSCA_TESTCFG_CLOSED_SLOTS";
const STDIO_ENV: &str = "COSCA_TESTCFG_STDIO";

/// With two of fds 0-2 closed the spawn is still an error for a failed exec, nothing
/// reaches the child's redirected stdout or stderr, and a spawn that works still runs its program with the
/// right stdio. A failed exec is tried with a program named with a `/` and with an exactly named one: a
/// spawn looks neither up, so each reaches the exec. `files`: the command's ends are files opened before the
/// close (numbered above 2); `null`: they are `/dev/null` opened by the spawn itself, which takes the closed
/// numbers.
///
/// Mutant: the channel's ends are not moved above stdio.
#[skuld::test]
fn a_failed_exec_is_an_error_with_two_of_fds_0_to_2_closed() {
    let path = test_path!(a_failed_exec_is_an_error_with_two_of_fds_0_to_2_closed);
    if let Some(done) = child_completion(path) {
        let slots = std::env::var(SLOTS_ENV).expect(SLOTS_ENV);
        let null = std::env::var(STDIO_ENV).expect(STDIO_ENV) == "null";
        let slots: Vec<RawFd> = slots.split(',').map(|s| s.parse().expect("a slot")).collect();
        let dir = tempfile::tempdir().expect("tempdir");
        for (program, exact, what) in [
            (MISSING, false, "a failed exec of a program named with a `/`"),
            (MISSING, true, "a failed exec of an exactly named program"),
            ("/bin/sh", false, "a program that runs"),
        ] {
            let (out, err) = (dir.path().join("out"), dir.path().join("err"));
            let mut cmd = crate::test_child::command(crate::test_child::Console::Hidden);
            if exact {
                cmd.raw_executable(program).arg("missing");
            } else if program == MISSING {
                cmd.args([program]);
            } else {
                cmd.args([program, "-c", "echo out; echo err >&2"]);
            }
            if null {
                cmd.stdin(Stdio::null()).expect("stdin");
                cmd.stdout(Stdio::null()).expect("stdout");
                cmd.stderr(Stdio::null()).expect("stderr");
            } else {
                let file = |path: &std::path::Path| File::create(path).expect("create");
                cmd.stdin(Stdio::from_file(File::open("/dev/null").expect("open")))
                    .expect("stdin");
                cmd.stdout(Stdio::from_file(file(&out))).expect("stdout");
                cmd.stderr(Stdio::from_file(file(&err))).expect("stderr");
            }
            let restore = RestoreStdio::close(&done, &slots);
            let spawned = cmd.spawn();
            let label = format!(
                "{what}, slots {slots:?} closed, stdio {}",
                if null { "null" } else { "files" }
            );
            // Nothing the spawn keeps (the child's pidfd, a status channel) is in a slot the application
            // left closed: it could `dup2` its stdio over it.
            for &slot in &slots {
                // SAFETY: `fcntl` of a number that is open or not; the descriptor is never used.
                let slot_fd = unsafe { rustix::fd::BorrowedFd::borrow_raw(slot) };
                assert!(
                    rustix::io::fcntl_getfd(slot_fd).is_err(),
                    "{label}: the spawn left a descriptor in the closed slot {slot}"
                );
            }
            drop(restore);
            if program == MISSING {
                expect_io(&spawned.expect_err(&label), std::io::ErrorKind::NotFound, &label);
                if !null {
                    assert_eq!(std::fs::read(&out).expect("read"), b"", "{label}: stdout");
                    assert_eq!(std::fs::read(&err).expect("read"), b"", "{label}: stderr");
                }
            } else {
                let status = spawned
                    .unwrap_or_else(|e| panic!("{label}: {e:?}"))
                    .wait()
                    .expect("wait");
                assert!(status.success(), "{label}: {status:?}");
                if !null {
                    assert_eq!(std::fs::read(&out).expect("read"), b"out\n", "{label}: stdout");
                    assert_eq!(std::fs::read(&err).expect("read"), b"err\n", "{label}: stderr");
                }
            }
        }
        return;
    }
    let failures: Vec<String> = ["files", "null"]
        .into_iter()
        .flat_map(|stdio| ["1,2", "0,1", "0,2", "0,1,2"].map(|slots| (slots, stdio)))
        .filter_map(|(slots, stdio)| {
            run(
                test_filter(path),
                &[(SLOTS_ENV, slots), (STDIO_ENV, stdio)],
                crate::test_spawn::spawn,
            )
            .err()
            .map(|failure| format!("slots [{slots}], stdio {stdio}: {failure}"))
        })
        .collect();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

// What a spawn says of each way the child ends ---------------------------------------------------

thread_local! {
    /// The child the stand-in clone of this thread hands over.
    pub(super) static HANDED_OVER: RefCell<Option<NewChild>> = const { RefCell::new(None) };
}

/// A clone that makes no child and answers the child [`HANDED_OVER`] holds, whose status channel the
/// spawn made and closed: it ended with no record.
///
/// # Safety
///
/// As `fork_with_pidfd`; it makes no child, and never returns in one.
pub(super) unsafe fn hand_over(_kind: CloneKind) -> Result<Fork, i32> {
    HANDED_OVER
        .with(|child| child.borrow_mut().take())
        .map(Fork::Parent)
        .ok_or(libc::EAGAIN)
}

/// [`start_via`] over `fork` in the containment `contained`, for a program that is never run.
fn start_over(fork: ForkFn, contained: &mut Prepared) -> Result<Started, SpawnFailure> {
    start_of(fork, &program_of("/bin/true", &["true"]), contained)
}

/// [`start_via`] over `fork` of `program` in the containment `contained`, with no steps.
pub(super) fn start_of(fork: ForkFn, program: &Program, contained: &mut Prepared) -> Result<Started, SpawnFailure> {
    let lock = crate::child::spawn::spawn_lock();
    start_via(
        fork,
        program,
        InChild::default(),
        crate::identity::spawn_kernel(crate::identity::HostKernel),
        OnFailure {
            policy: SpawnPolicy::SYNC,
            elevation: None,
            prepared: contained,
        },
        lock,
    )
}

/// Starts `program` as an ordinary spawn does, through `fork`.
pub(super) fn start_ordinary(fork: ForkFn, program: &Program) -> Result<Started, SpawnFailure> {
    start_of(fork, program, &mut prepared(None, None))
}

/// Makes the stand-in clone hand over a child that has already ended, as one that ended before its
/// `execve` does: its status channel holds no record.
fn hand_over_an_ended_child() -> std::process::Child {
    hand_over_a_child_that_exited_with(0)
}

/// [`hand_over_an_ended_child`], for a child that exited with `code`.
fn hand_over_a_child_that_exited_with(code: i32) -> std::process::Child {
    let mut child = std::process::Command::new("/bin/sh");
    child.args(["-c", &format!("exit {code}")]);
    let child = crate::test_spawn::spawn(&mut child).expect("spawn a child that exits at once");
    let pid = child.id();
    HANDED_OVER.with(|handed| {
        *handed.borrow_mut() = Some(NewChild {
            pid: pid as i32,
            pidfd: crate::containment::cgroup::test_support::pidfd_of(pid),
        });
    });
    child
}

/// A spawn torn down whole: the failure says the child died before its `execve`, and the teardown
/// reaped `pid` through the pidfd it held. Returns what the failure says.
fn assert_torn_down(started: Result<Started, SpawnFailure>, pid: u32) -> String {
    let failure = match started {
        Ok(started) => panic!("a child with no ready record started: pid {}", started.pid),
        Err(failure) => failure,
    };
    let (cause, _fate) = failure.expect_not_started_with_child();
    let said = crate::error::Report(&cause).to_string();
    assert!(said.contains("died before exec"), "{cause:?}");
    // SAFETY: a `waitid` with no output buffer, `WNOWAIT`: it consumes nothing.
    let waited = unsafe {
        libc::waitid(
            libc::P_PID,
            pid as libc::id_t,
            std::ptr::null_mut(),
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        )
    };
    assert_eq!(
        (waited, std::io::Error::last_os_error().raw_os_error()),
        (-1, Some(libc::ECHILD)),
        "the teardown reaped the child it held"
    );
    said
}

/// A child with no record on its status channel, which ended before its ready record, did not start:
/// the spawn tears it down through its pidfd and says so.
///
/// Mutant: a channel that ended with no ready record is read as a started program.
#[skuld::test]
fn a_child_that_ended_before_exec_is_torn_down_and_the_spawn_did_not_start() {
    let child = hand_over_an_ended_child();
    let pid = child.id();
    assert_torn_down(start_over(hand_over, &mut prepared(None, None)), pid);
    drop(child);
}

/// The containment of a root spawned as `mode` says, with a test leaf in `dir`, whose `cgroup.procs` the verdict
/// can read.
fn with_test_leaf(mode: ContainMode, dir: &std::path::Path) -> Prepared {
    let leaf_path = dir.join("cosca-fork-spawn-leaf");
    std::fs::create_dir(&leaf_path).expect("create the leaf");
    std::fs::write(leaf_path.join("cgroup.procs"), "").expect("write cgroup.procs");
    prepared(Some(mode), Some(CgroupLeaf::for_test_at(leaf_path)))
}

/// What the verdict of the leaf of `contained` says of the spawn's child, for any child: `Ok` is a placed one, the error says
/// what it reported.
fn verdict_of(contained: &mut Prepared) -> Result<(), NotEntered> {
    let leaf = contained.placement_leaf().expect("the spawn left the leaf in place");
    let pidfd = crate::containment::cgroup::test_support::pidfd_of(std::process::id());
    leaf.take_placement(crate::containment::cgroup::test_support::handle_of(
        std::process::id(),
        &pidfd,
    ))
    .map_err(|not_placed| match not_placed {
        NotPlaced::Absent { report, .. } | NotPlaced::Unreadable { report, .. } => report,
    })
}

/// A spawn of `/bin/true` through the real clone, whose child runs the placement step on `procs_fd`
/// (`refusing`: a failed write ends it), then `more`'s steps, in the containment `contained`. The parent expects a
/// refusing child of a `Strongest` one.
fn start_placed(
    contained: &mut Prepared,
    procs_fd: RawFd,
    refusing: bool,
    more: impl FnOnce(&mut InChild),
) -> Result<Started, SpawnFailure> {
    let program = program_of("/bin/true", &["true"]);
    let mut steps = InChild::default();
    // SAFETY: `procs_fd` stays open until the spawn has returned.
    unsafe { steps.place(procs_fd, refusing) };
    more(&mut steps);
    let lock = crate::child::spawn::spawn_lock();
    start(
        &program,
        steps,
        crate::identity::spawn_kernel(crate::identity::HostKernel),
        OnFailure {
            policy: SpawnPolicy::SYNC,
            elevation: None,
            prepared: contained,
        },
        lock,
    )
}

/// An fd-map step that fails in the child: a mapping onto a descriptor number no process can have.
fn failing_fd_map(steps: &mut InChild) {
    crate::child::spawn::fd_map::install(
        steps,
        BTreeMap::from([(i32::MAX, File::open("/dev/null").expect("open /dev/null").into())]),
    )
    .expect("install the mapping");
}

/// A child that placed itself in its cgroup leaf and then ended before its `execve` (a later step failed)
/// did not start, whatever its placement report says: only a refused placement hands a child to the
/// attach. The spawn's error is the step's, and the leaf learned that the child entered it.
///
/// Mutants: a child that reported `Placed` is handed to the attach; the report is not recorded on the leaf.
#[skuld::test]
fn a_child_that_placed_itself_and_ended_before_exec_is_torn_down() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut contained = with_test_leaf(ContainMode::Strongest, dir.path());
    let sink = File::options().write(true).open("/dev/null").expect("open /dev/null");
    let failure = match start_placed(&mut contained, sink.as_raw_fd(), true, failing_fd_map) {
        Ok(started) => panic!("a child whose fd map failed started: pid {}", started.pid),
        Err(failure) => failure,
    };
    let (cause, _fate) = failure.expect_not_started_with_child();
    assert!(
        matches!(&cause, Error::Io(e) if e.raw_os_error() == Some(libc::EBADF)),
        "{cause:?}"
    );
    assert_eq!(
        verdict_of(&mut contained),
        Ok(()),
        "the child placed itself before its fd map failed"
    );
}

/// A child whose placement write failed in a slot that does not refuse a failed write goes on, and when a
/// later step then ends it, the failure is that step's, not blamed on the placement; the leaf still learns
/// what the child reported.
///
/// Mutant: a reported failed write is read as the cause of any end before the ready record.
#[skuld::test]
fn a_child_that_reported_a_failed_placement_and_went_on_is_not_blamed_on_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut contained = with_test_leaf(ContainMode::BestEffort, dir.path());
    crate::containment::cgroup::fault::set_force_placement_write_result(
        crate::containment::cgroup::fault::ForcedWrite::FailsWith(libc::EBUSY),
    );
    let failure = match start_placed(&mut contained, -1, false, failing_fd_map) {
        Ok(started) => panic!("a child whose fd map failed started: pid {}", started.pid),
        Err(failure) => failure,
    };
    let (cause, _fate) = failure.expect_not_started_with_child();
    assert!(
        matches!(&cause, Error::Io(e) if e.raw_os_error() == Some(libc::EBADF)),
        "the fd map's EBADF, not the placement's EBUSY: {cause:?}"
    );
    assert_eq!(verdict_of(&mut contained), Err(NotEntered::WriteFailed(libc::EBUSY)));
}

/// A child whose refusing placement failed ended in its placement step: it is handed to the attach as it
/// is, to read the report and say why, and the leaf holds the report.
///
/// Mutants: a refused child is torn down in the spawn (with the step's error, not the attach's); the
/// refused report is not recorded.
#[skuld::test]
fn a_child_whose_placement_was_refused_is_handed_to_the_attach() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut contained = with_test_leaf(ContainMode::Strongest, dir.path());
    crate::containment::cgroup::fault::set_force_placement_write_result(
        crate::containment::cgroup::fault::ForcedWrite::FailsWith(libc::EBUSY),
    );
    let started = start_placed(&mut contained, -1, true, |_| {})
        .unwrap_or_else(|failure| panic!("a refused placement is the attach's to read: {failure:?}"));
    assert_eq!(
        crate::child::spawn::in_child::exit_code(&started),
        Some(super::STEP_EXIT),
        "the refused child ended in its placement step"
    );
    drop(started);
    assert_eq!(verdict_of(&mut contained), Err(NotEntered::WriteFailed(libc::EBUSY)));
}

/// A child that ended in its placement step, with a record that says so, did not start, and the failure
/// names the placement step, as a placement failure is named elsewhere ([`Error::Containment`]), with the
/// step's errno as its source: not the bare `Error::Io` of any other step.
///
/// A step that fails on its report write cannot be made to leave its record here (the record goes through
/// the same write), so a refusing child whose write fails, under a parent that does not expect a refusal
/// (and so does not hand it to the attach), stands in: the child ends in the placement step with the step's
/// own record. Mutants: every step failure is a placement one (a child that ended in a later step, as in
/// `a_child_that_placed_itself_and_ended_before_exec_is_torn_down`, says the step's own `Error::Io`); a
/// placement step's failure is the bare `Error::Io`.
#[skuld::test]
fn a_child_that_ended_in_its_placement_step_says_so() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut contained = with_test_leaf(ContainMode::BestEffort, dir.path());
    crate::containment::cgroup::fault::set_force_placement_write_result(
        crate::containment::cgroup::fault::ForcedWrite::FailsWith(libc::EBUSY),
    );
    let failure = match start_placed(&mut contained, -1, true, |_| {}) {
        Ok(started) => panic!("a child that ended in its placement step started: pid {}", started.pid),
        Err(failure) => failure,
    };
    let (cause, _fate) = failure.expect_not_started_with_child();
    let Error::Containment { detail, source } = &cause else {
        panic!("a placement step's failure is a containment failure: {cause:?}");
    };
    assert!(
        detail.contains("died before exec in its cgroup placement step: the program never ran"),
        "{detail}"
    );
    assert!(
        matches!(source.as_deref(), Some(Error::Io(e)) if e.raw_os_error() == Some(libc::EBUSY)),
        "the step's errno is the source: {source:?}"
    );
}

/// A child that ended before it reported anything, in a spawn with a leaf, is torn down with the generic
/// error, and the leaf is left with no report.
///
/// Mutant: a child with no ready record is handed to the attach whenever it has a leaf; a child with no
/// report is blamed on its placement.
#[skuld::test]
fn a_child_that_ended_before_it_reported_its_placement_is_torn_down() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut contained = with_test_leaf(ContainMode::Strongest, dir.path());
    let child = hand_over_a_child_that_exited_with(1);
    let pid = child.id();
    let said = assert_torn_down(start_over(hand_over, &mut contained), pid);
    assert!(!said.contains("placement"), "{said}");
    assert_eq!(verdict_of(&mut contained), Err(NotEntered::NotReported));
    drop(child);
}

/// A child with a cgroup leaf whose status channel says it reached its `execve` has reported its placement:
/// its placement step writes the report before the ready record. A child that did not (here, one whose steps
/// carry no placement) breaks that, which debug builds assert; release builds go on, and the leaf has no report.
///
/// Mutants: the invariant is not asserted, so a spawn that lost the placement step records no report and goes
/// on (debug); the leaf is given a report of its own (release).
#[skuld::test]
#[cfg_attr(
    debug_assertions,
    should_panic(expected = "reached its execve with no placement report")
)]
fn a_child_with_a_leaf_that_reached_its_exec_without_a_report_asserts() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut contained = with_test_leaf(ContainMode::BestEffort, dir.path());
    let started = start_via_the_real_clone(&mut contained);
    #[cfg(not(debug_assertions))]
    assert_eq!(verdict_of(&mut contained), Err(NotEntered::NotReported));
    drop(started);
}

/// A spawn of `/bin/true` through the real clone with no placement step, in the containment
/// `contained`.
fn start_via_the_real_clone(contained: &mut Prepared) -> Result<Started, SpawnFailure> {
    let program = program_of("/bin/true", &["true"]);
    let lock = crate::child::spawn::spawn_lock();
    start_via(
        crate::os_process::linux::fork::fork_with_pidfd,
        &program,
        InChild::default(),
        crate::identity::spawn_kernel(crate::identity::HostKernel),
        OnFailure {
            policy: SpawnPolicy::SYNC,
            elevation: None,
            prepared: contained,
        },
        lock,
    )
}

/// A status channel the spawn cannot read proves nothing: the spawn goes on as one of a program that may have
/// started (`Ok`), and warns, naming the child. The channel is made here, its read end replaced with a
/// directory (a read of it is `EISDIR`), and handed to the spawn's conclusion with the child. Where the child
/// has a cgroup leaf, its placement is unknown: the leaf records that and the read's errno, and does not
/// take the child as placed (the attach must not build on a proof the spawn does not have), nor as absent (a
/// kill through the leaf is owed, whether or not the child entered).
///
/// Mutants: an unreadable channel fails the spawn, or is taken as "did not start" and the child torn down;
/// the leaf is taken to hold the child as placed, or to hold no child.
#[skuld::test]
fn an_unreadable_status_channel_is_a_started_spawn_with_a_warning() {
    crate::log_capture::install();
    let mark = crate::log_capture::mark();
    let dir = tempfile::tempdir().expect("tempdir");
    let mut contained = with_test_leaf(ContainMode::BestEffort, dir.path());
    let child = hand_over_an_ended_child();
    let pid = child.id();
    let handed = HANDED_OVER
        .with(|handed| handed.borrow_mut().take())
        .expect("a handed-over child");
    let (status, _write) = super::fork_exec::channel(CloneKind::Vfork, &[]).expect("a status channel");
    let read_end = status.as_fd().as_raw_fd();
    let directory = File::open("/").expect("open a directory");
    // SAFETY: `dup2` of an open descriptor onto the channel's read end, which only `status` owns; it stays
    // open for `status`'s drop.
    assert_eq!(unsafe { libc::dup2(directory.as_raw_fd(), read_end) }, read_end);
    let (started, _status) = conclude(
        handed,
        status,
        None,
        None,
        crate::identity::spawn_kernel(crate::identity::HostKernel),
        OnFailure {
            policy: SpawnPolicy::SYNC,
            elevation: None,
            prepared: &mut contained,
        },
    )
    .unwrap_or_else(|failure| panic!("an unreadable status channel failed the spawn: {failure:?}"));
    assert_eq!(started.pid, pid);
    assert_eq!(
        verdict_of(&mut contained),
        Err(NotEntered::Unknown(libc::EISDIR)),
        "the leaf records that the placement is unknown, with the read's errno"
    );
    let warns = crate::log_capture::warns_since(mark, "its status channel is unreadable");
    assert_eq!(warns.len(), 1, "{warns:?}");
    assert!(warns[0].contains(&pid.to_string()), "{warns:?}");
    drop(started);
    drop(child);
}

/// A clone that must not run.
///
/// # Safety
///
/// None to keep: it panics.
unsafe fn no_clone(_: CloneKind) -> Result<Fork, i32> {
    panic!("a clone ran although the status channel was not made")
}

/// The failure of a spawn whose status channel cannot be made says so, and is `errno`'s.
fn assert_no_status_channel(failure: SpawnFailure, errno: i32) {
    let error = failure.expect_not_started();
    assert!(matches!(error, Error::Io(_)), "{error:?}");
    let said = crate::error::Report(&error).to_string();
    assert!(said.contains("status channel (a socketpair)"), "{said}");
    assert_eq!(crate::error::first_os_code(&error), Some(errno), "{error:?}");
}

/// A spawn that is refused `socketpair` makes no clone and no child, and its error names the call.
///
/// Mutants: the error is the bare errno; a pipe is made instead.
#[skuld::test]
fn a_refused_socketpair_is_not_started_naming_it_and_no_child() {
    // The filter is the thread's own: nothing else in this process is refused.
    let spawning = std::thread::spawn(|| {
        assert_eq!(refusing(libc::SYS_socketpair, &[]).install(), Ok(()), "the filter");
        let refused = start_over(no_clone, &mut prepared(None, None)).err();
        assert_no_status_channel(refused.expect("no channel, no spawn"), libc::EPERM);
    });
    if let Err(panic) = spawning.join() {
        std::panic::resume_unwind(panic);
    }
}

/// A spawn that cannot make its status channel (no descriptor to spare) makes no clone and no child, and
/// says the errno: `NotStarted`.
///
/// Mutants: the channel's failure is mapped to a failure that may have started; the clone runs before the
/// channel is made.
#[skuld::test]
fn a_status_channel_that_cannot_be_opened_is_not_started_with_emfile_and_no_child() {
    let Some(done) = own_process(
        test_path!(a_status_channel_that_cannot_be_opened_is_not_started_with_emfile_and_no_child),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let restore = crate::test_child::exhaust_fds(&done);
    let failure = start_over(no_clone, &mut prepared(None, None));
    drop(restore);
    assert_no_status_channel(failure.err().expect("no descriptor, no spawn"), libc::EMFILE);
}

thread_local! {
    /// The pid of the child [`clone_then_refuse_new_descriptors`] made.
    static CLONED: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
    /// The numbers the status channel's read and write ends take, in a spawn whose table is full once its clone
    /// has run ([`start_with_an_unmovable_pidfd`]).
    static CHANNEL: std::cell::Cell<Option<(RawFd, RawFd)>> = const { std::cell::Cell::new(None) };
}

/// The real clone, after which this process takes no descriptor at 3 or above, so the move of the pidfd out
/// of a stdio slot fails. With [`CHANNEL`] set, every number under the descriptor limit is taken, the channel's
/// read end's among them: one closed is free again. Otherwise the limit is 3, and none is.
///
/// # Safety
///
/// As `fork_with_pidfd`.
unsafe fn clone_then_refuse_new_descriptors(kind: CloneKind) -> Result<Fork, i32> {
    // SAFETY: the caller's contract.
    let forked = unsafe { crate::os_process::linux::fork::fork_with_pidfd(kind) }?;
    if let Fork::Parent(child) = &forked {
        CLONED.set(Some(child.pid.unsigned_abs()));
        let stderr = rustix::stdio::stderr();
        let lowered = CHANNEL.get().map_or(3, |(read, write)| {
            let blocks = [read, write].map(|fd| {
                // SAFETY: the spawn holds both ends of its channel across the clone.
                let fd = unsafe { std::os::fd::BorrowedFd::borrow_raw(fd) };
                assert_eq!(
                    rustix::net::sockopt::socket_type(fd),
                    Ok(rustix::net::SocketType::STREAM),
                    "both numbers are the channel's"
                );
                let flags = rustix::fs::fcntl_getfl(fd).expect("the channel is open");
                !flags.contains(rustix::fs::OFlags::NONBLOCK)
            });
            assert_eq!(blocks, [false, true], "the read end does not block, the write end does");
            assert!(read < write, "the channel's read end is under the limit");
            // The pidfd took slot 0. This takes slot 1, as the application may; `RestoreStdio` replaces it.
            let slot = rustix::io::fcntl_dupfd_cloexec(stderr, 0).expect("fill the other stdio slot");
            assert_eq!(slot.into_raw_fd(), 1);
            // The spawn closes the write end next: the limit is its number, so that it does not come free.
            write as libc::rlim_t
        });
        // The hard limit stays, so the test can put the soft one back.
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: reads and lowers this process's own limit.
        unsafe {
            libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit);
            limit.rlim_cur = lowered;
            libc::setrlimit(libc::RLIMIT_NOFILE, &limit);
        }
        assert!(
            rustix::io::fcntl_dupfd_cloexec(stderr, 3).is_err(),
            "every number under the limit is taken"
        );
    }
    Ok(forked)
}

/// A pidfd the spawn cannot move out of a stdio slot (every number under the descriptor limit is taken) is a
/// failed spawn of a child that may be running: the spawn says so, tears the child down through the pidfd it
/// still holds, and leaves nothing of it.
///
/// Mutants: a failed move is ignored and the pidfd is kept in the slot; the child is left running.
#[skuld::test]
fn a_pidfd_that_cannot_be_moved_above_stdio_fails_the_spawn_and_ends_the_child() {
    let Some(done) = own_process(
        test_path!(a_pidfd_that_cannot_be_moved_above_stdio_fails_the_spawn_and_ends_the_child),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let program = program_of("/bin/sleep", &["sleep", "1000"]);
    assert_unmovable_pidfd_ends_the_child(start_with_an_unmovable_pidfd(
        &done,
        &program,
        InChild::default(),
        &mut prepared(None, None),
        None,
    ));
}

/// A child whose pidfd cannot be moved still tells its leaf where it placed itself: the spawn fails, and the
/// leaf the child entered is killed through before the child is torn down. Every descriptor number is taken, so
/// the write of `cgroup.kill` lands only because the status channel is closed first: the test leaf holds no
/// `cgroup.procs` descriptor, whose close would free a second number.
///
/// Mutants: the placement report is read only when the pidfd moved; the leaf is left to its drop; the channel
/// stays open through the teardown.
#[skuld::test]
fn a_child_whose_pidfd_cannot_be_moved_still_tells_its_leaf_where_it_placed_itself() {
    let Some(done) = own_process(
        test_path!(a_child_whose_pidfd_cannot_be_moved_still_tells_its_leaf_where_it_placed_itself),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let dir = tempfile::tempdir().expect("tempdir");
    let mut contained = with_test_leaf(ContainMode::BestEffort, dir.path());
    let leaf_path = contained.placement_leaf().expect("a leaf").path().to_path_buf();
    let sink = File::options().write(true).open("/dev/null").expect("open /dev/null");
    let mut steps = InChild::default();
    // SAFETY: `sink` stays open until the spawn has returned.
    unsafe { steps.place(sink.as_raw_fd(), false) };
    let program = program_of("/bin/sleep", &["sleep", "1000"]);
    let started = start_with_an_unmovable_pidfd(&done, &program, steps, &mut contained, None);
    let (_detail, cleanup) = assert_unmovable_pidfd_ends_the_child(started);
    assert!(cleanup.is_none(), "the leaf's kill was not refused: {cleanup:?}");
    assert_eq!(
        std::fs::read(leaf_path.join("cgroup.kill")).expect("the leaf's kill was written"),
        crate::containment::cgroup::KILL_PAYLOAD
    );
}

/// A child whose pidfd cannot be moved and whose containment is its process group: the group is ended through the
/// unmoved pidfd, before the child. Where nothing kills it (here, a kernel that does not take the flag), the
/// error says that its members may be left running, and why.
///
/// Mutants: the group is not ended; the error does not say that members may be left running.
#[skuld::test]
fn a_child_whose_pidfd_cannot_be_moved_has_its_group_ended_or_said_to_be_left() {
    let Some(done) = own_process(
        test_path!(a_child_whose_pidfd_cannot_be_moved_has_its_group_ended_or_said_to_be_left),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let mut steps = InChild::default();
    steps.session();
    let program = program_of("/bin/sleep", &["sleep", "1000"]);
    let refused = crate::containment::unix::fault::refuse_group_sends();
    let (detail, cleanup) = assert_unmovable_pidfd_ends_the_child(start_with_an_unmovable_pidfd(
        &done,
        &program,
        steps,
        &mut prepared(Some(ContainMode::Session), None),
        None,
    ));
    drop(refused);
    let pid = CLONED.get().expect("the clone ran");
    let detail = detail.expect("the error says what is left");
    assert!(
        detail.contains(&format!(
            "members of the process group of pid {pid} may be left running"
        )),
        "{detail}"
    );
    let cleanup = cleanup.expect("the unkilled group is in the error");
    assert!(
        cleanup.iter().len() == 1
            && crate::error::said(&**cleanup.first()).contains("killing the process group of pid"),
        "{cleanup:?}"
    );
}

/// [`start_via`] over [`clone_then_refuse_new_descriptors`] with stdio slot 0 closed, so the clone's pidfd
/// takes it, and a full descriptor table, so it cannot be moved. The child runs `steps`, in the containment
/// `contained`, launched as `elevation` says. The slots are put back before it returns, over the pidfd of a child
/// still held: see [`start_holding_an_unmovable_pidfd`].
fn start_with_an_unmovable_pidfd(
    done: &crate::test_own_process::Completion,
    program: &Program,
    steps: InChild,
    contained: &mut Prepared,
    elevation: Option<crate::elevation::ElevationReport>,
) -> Result<Started, SpawnFailure> {
    start_holding_an_unmovable_pidfd(done, program, steps, contained, elevation).1
}

/// [`start_with_an_unmovable_pidfd`], for a child the spawn may hand back: it is waited for through the pidfd in
/// slot 0, which the guard's drop puts this process's stdin over.
fn start_holding_an_unmovable_pidfd(
    done: &crate::test_own_process::Completion,
    program: &Program,
    steps: InChild,
    contained: &mut Prepared,
    elevation: Option<crate::elevation::ElevationReport>,
) -> (RestoreStdio, Result<Started, SpawnFailure>) {
    let mut before = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: reads this process's own limit.
    assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut before) }, 0);
    // The channel is made in the two closed slots and moved above them, its read end first; the clone's pidfd
    // then takes slot 0.
    let restore = RestoreStdio::close(done, &[0, 1]);
    let free = [(); 2].map(|()| rustix::io::fcntl_dupfd_cloexec(rustix::stdio::stderr(), 3).expect("a free number"));
    CHANNEL.set(Some((free[0].as_raw_fd(), free[1].as_raw_fd())));
    drop(free);
    let lock = crate::child::spawn::spawn_lock();
    let failure = start_via(
        clone_then_refuse_new_descriptors,
        program,
        steps,
        crate::identity::spawn_kernel(crate::identity::HostKernel),
        OnFailure {
            policy: SpawnPolicy::SYNC,
            elevation,
            prepared: contained,
        },
        lock,
    );
    // SAFETY: puts this process's own soft limit back.
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &before) }, 0);
    (restore, failure)
}

/// A pidfd the spawn could not move is moved (or fails the spawn) before the status channel is read: even a
/// child whose channel says its program does not exist is a failed spawn of a child that may be running,
/// with the failed move as its cause, and is torn down.
///
/// Mutant: the pidfd is moved only after the channel has been read.
#[skuld::test]
fn the_pidfd_is_moved_above_stdio_before_the_status_channel_is_read() {
    let Some(done) = own_process(
        test_path!(the_pidfd_is_moved_above_stdio_before_the_status_channel_is_read),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    // Exactly named, so that no search refuses it before the exec.
    let mut cmd = crate::Command::new();
    cmd.raw_executable(MISSING).arg("missing");
    let program = crate::test_support::program(&cmd, &crate::Env::new());
    assert_unmovable_pidfd_ends_the_child(start_with_an_unmovable_pidfd(
        &done,
        &program,
        InChild::default(),
        &mut prepared(None, None),
        None,
    ));
}

/// An elevation front whose pidfd cannot be moved is sent nothing, whether a leaf or its process group contains it,
/// and is handed back running: the error says why. The leaf is killed through. Its subtree cannot be read, as it is
/// made of ordinary files, and the failed read is in the `cleanup`.
///
/// Mutants: the front is torn down as any other child; its process group is ended; the leaf's subtree is not captured,
/// or its failed read is dropped.
#[skuld::test]
fn a_front_whose_pidfd_cannot_be_moved_is_sent_nothing_and_handed_back() {
    use crate::elevation::front::{what_it_is, Front};
    use std::os::unix::process::ExitStatusExt as _;

    let Some(done) = own_process(
        test_path!(a_front_whose_pidfd_cannot_be_moved_is_sent_nothing_and_handed_back),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let program = program_of("/bin/sleep", &["sleep", "1000"]);
    let sink = File::options().write(true).open("/dev/null").expect("open /dev/null");
    for in_leaf in [true, false] {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut steps = InChild::default();
        let mut contained = if in_leaf {
            // SAFETY: `sink` stays open until the spawn has returned.
            unsafe { steps.place(sink.as_raw_fd(), false) };
            with_test_leaf(ContainMode::BestEffort, dir.path())
        } else {
            steps.session();
            prepared(Some(ContainMode::Session), None)
        };
        let leaf_path = contained.placement_leaf().map(|leaf| leaf.path().to_path_buf());
        let failing = crate::containment::cgroup::fault::fail_subtree(libc::ENOSYS);
        let report = crate::child::front_kill_tests::sudo_report();
        let (_slots, started) = start_holding_an_unmovable_pidfd(&done, &program, steps, &mut contained, report);
        drop(failing);

        let pid = CLONED.get().expect("the clone ran");
        // The first fatal signal is the one a process ends by, so this one shows that none came before it.
        // SAFETY: `kill` of the child this spawn made, which nothing has reaped.
        unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
        let error = match started {
            Ok(_) => panic!("the spawn kept a pidfd in a stdio slot"),
            Err(failure) => Error::from(failure),
        };
        let detail = crate::test_child::detail_of(&error);
        let Error::MayHaveStarted { cleanup, .. } = &error else {
            panic!("the front may be running: {error:?}");
        };
        let failures: Vec<_> = cleanup
            .iter()
            .flat_map(|failures| failures.iter())
            .map(|failure| crate::error::first_os_code(&**failure))
            .collect();
        let (cause, fate, front) = crate::test_child::expect_handed_back(error, ());
        assert_eq!(front.wait().signal(), Some(libc::SIGTERM), "the front was sent nothing");
        assert_eq!(fate, crate::error::ChildFate::Running { id: None }, "{cause:?}");
        let unread = if in_leaf {
            "; its leaf's subtree cannot be read, so it is not known whether it was still in its cgroup"
        } else {
            ""
        };
        assert_eq!(
            detail,
            format!(
                "elevation front pid {pid} is running and unreaped: its spawn failed, and it was sent no kill of its \
                 own, as it is {}; the elevated program may be running{unread}; handed back to the caller in the error",
                what_it_is(Front::Sudo)
            )
        );
        let expected: &[Option<i32>] = if in_leaf { &[Some(libc::ENOSYS)] } else { &[] };
        assert_eq!(failures, expected, "in a leaf: {in_leaf}");
        if let Some(leaf_path) = leaf_path {
            assert_eq!(
                std::fs::read(leaf_path.join("cgroup.kill")).expect("the leaf's kill was written"),
                crate::containment::cgroup::KILL_PAYLOAD
            );
        }
    }
}

/// The same failure of a child in a real leaf, with every descriptor number taken: the leaf is killed, drained and
/// removed, and its child is reaped, an elevation front too, whose place is recorded before the removal.
///
/// Mutants: the leaf's `cgroup.procs` descriptor and the status channel stay open through the teardown, so nothing
/// more opens; the front is not watched, so no place is recorded.
#[skuld::test]
fn cgroup_a_child_whose_pidfd_cannot_be_moved_is_ended_with_its_leaf(#[fixture(cgroup)] _group: &Group) {
    let Some(done) = own_process(
        test_path!(cgroup_a_child_whose_pidfd_cannot_be_moved_is_ended_with_its_leaf),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let program = program_of("/bin/sleep", &["sleep", "1000"]);
    for is_front in [false, true] {
        let kernel = crate::identity::spawn_kernel(crate::identity::HostKernel);
        let leaf = crate::containment::cgroup::try_create_leaf(&kernel, None).expect("create a real leaf");
        let (leaf_path, placed) = (leaf.path().to_path_buf(), leaf.placed_for_test());
        let mut steps = InChild::default();
        // SAFETY: the leaf holds the descriptor until the spawn has its placement verdict.
        unsafe { steps.place(leaf.procs_fd(), true) };
        let mut contained = prepared(Some(ContainMode::Strongest), Some(leaf));
        let report = is_front.then(crate::child::front_kill_tests::sudo_report).flatten();
        let (_slots, started) = start_holding_an_unmovable_pidfd(&done, &program, steps, &mut contained, report);

        let pid = CLONED.get().expect("the clone ran");
        let error = match started {
            Ok(_) => panic!("the spawn kept a pidfd in a stdio slot"),
            Err(failure) => Error::from(failure),
        };
        let said = format!("{error:?}");
        let Error::MayHaveStarted {
            fate,
            detail,
            cleanup,
            unreaped,
            ..
        } = error
        else {
            panic!("the child may be running: {said}");
        };
        if unreaped.is_some() {
            // Its drop waits for it.
            // SAFETY: `kill` of the child this spawn made, which the error holds unreaped.
            unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
        }
        drop(unreaped);
        assert_eq!(fate, crate::error::ChildFate::Reaped, "{said}");
        assert!(cleanup.is_none() && detail.is_none(), "{said}");
        assert!(!leaf_path.exists(), "the leaf is removed: {said}");
        assert_eq!(placed.of(pid), is_front.then_some(true), "{said}");
    }
}

/// The spawn failed as a child that may be running, for the failed move of its pidfd, and the child it made
/// is ended and reaped. Answers the failure's `detail` and `cleanup`.
fn assert_unmovable_pidfd_ends_the_child(
    failure: Result<Started, SpawnFailure>,
) -> (Option<String>, Option<crate::error::Failures>) {
    let failure = match failure {
        Ok(started) => {
            // Ends the child, so the drop of its box that the panic runs does not wait for the sleeper.
            // SAFETY: `kill` of the child this spawn made, which nothing has reaped.
            unsafe { libc::kill(started.pid as libc::pid_t, libc::SIGKILL) };
            panic!("the spawn kept a pidfd in a stdio slot (child {})", started.pid)
        }
        Err(failure) => failure,
    };
    let SpawnFailure::MayHaveStarted { detail, cleanup, .. } = &failure else {
        panic!("the child may be running: {failure:?}");
    };
    let said = (detail.clone(), cleanup.clone());
    let (cause, _fate) = failure.expect_may_have_started_with();
    assert!(
        crate::error::Report(&cause)
            .to_string()
            .contains(super::platform::UNMOVABLE_PIDFD),
        "{cause:?}"
    );
    let pid = CLONED.get().expect("the clone ran");
    // SAFETY: a `waitid` with no output buffer, `WNOWAIT`: it consumes nothing.
    let waited = unsafe {
        libc::waitid(
            libc::P_PID,
            pid as libc::id_t,
            std::ptr::null_mut(),
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        )
    };
    assert_eq!(
        (waited, std::io::Error::last_os_error().raw_os_error()),
        (-1, Some(libc::ECHILD)),
        "the teardown through the unmoved pidfd ended and reaped the child"
    );
    said
}

/// What the spawn says of a clone the kernel refused: `Unsupported` for the two errnos that are a
/// refusal, and the clone's own `Io` for any other. No child, and the program never ran.
///
/// Mutants: `Unsupported` mapped to `Io`; an errno other than `ENOSYS` and `EPERM` mapped to `Unsupported`.
#[skuld::test]
fn a_refused_clone_is_unsupported_and_any_other_is_the_clones_own_io() {
    let refusals: [(ForkFn, &str); 2] = [
        (|_| fails_with(libc::ENOSYS), "ENOSYS"),
        (|_| fails_with(libc::EPERM), "EPERM"),
    ];
    for (fork, name) in refusals {
        let failure = match start_over(fork, &mut prepared(None, None)) {
            Ok(_) => panic!("a refused clone made a child"),
            Err(failure) => failure,
        };
        match failure.expect_not_started() {
            Error::Unsupported { op, detail, .. } => {
                assert_eq!(op, "spawn", "{name}");
                let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").expect("the kernel release");
                assert!(
                    detail.ends_with(&format!("clone answered {name} (kernel {})", release.trim_end())),
                    "{name}: {detail}"
                );
            }
            other => panic!("{name}: expected Unsupported, got {other:?}"),
        }
    }
    let failure = match start_over(|_| fails_with(libc::EAGAIN), &mut prepared(None, None)) {
        Ok(_) => panic!("a failed clone made a child"),
        Err(failure) => failure,
    };
    match failure.expect_not_started() {
        Error::Io(e) => assert_eq!(e.raw_os_error(), Some(libc::EAGAIN), "{e:?}"),
        other => panic!("expected Io, got {other:?}"),
    }
}

/// A step that fails is the spawn's error, with its errno, and the program never runs: the directory
/// the child must enter is not there.
///
/// Mutant: a failed step does not stop the child before its `execve`.
#[skuld::test]
fn a_failing_step_is_the_spawns_error_and_the_program_never_runs() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ran = dir.path().join("ran");
    let mut cmd = crate::test_child::command(crate::test_child::Console::Hidden);
    cmd.args(["/bin/sh".into(), "-c".into(), format!("touch {}", ran.display())])
        .current_dir(dir.path().join("missing"));
    let what = "a child that cannot enter its directory";
    expect_io(&cmd.spawn().expect_err(what), std::io::ErrorKind::NotFound, what);
    assert!(!ran.exists(), "the program ran although its step failed");
}

/// A program the spawn cannot start is a spawn error with the `execve` errno, whichever it is.
#[skuld::test]
fn an_exec_that_fails_is_the_spawns_error_with_its_errno() {
    let dir = tempfile::tempdir().expect("tempdir");
    let denied = dir.path().join("denied");
    std::fs::write(&denied, "#!/bin/sh\n").expect("write");
    let mut cmd = crate::test_child::command(crate::test_child::Console::Hidden);
    cmd.args([denied.as_os_str()]);
    let what = "a file that is not executable";
    expect_io(
        &cmd.spawn().expect_err(what),
        std::io::ErrorKind::PermissionDenied,
        what,
    );
}

// The environment against `std`'s ----------------------------------------------------------------

/// The environment a program started through cosca's `Command` and through `std::process::Command` sees is
/// the same for the same ops: none (this process's, as it is), a removal, and a clear with two variables
/// set. The program prints `/proc/self/environ`; cosca's nesting marker, which std has no counterpart for,
/// is the only entry set aside. A changed one is compared as a set: std sorts it, cosca keeps its order.
///
/// Mutants: the spawn rebuilds an unchanged environment as a sorted map; a removal or a clear is ignored.
#[skuld::test]
fn a_childs_environment_is_the_one_std_gives_for_the_same_ops() {
    let marker = format!("{}=", crate::containment::NESTED_ENV);
    let environ_of_cosca = |ops: &dyn Fn(&mut crate::Command)| {
        let mut cmd = crate::test_child::command(crate::test_child::Console::Hidden);
        cmd.args(["/bin/cat", "/proc/self/environ"]);
        ops(&mut cmd);
        cmd.stdout(Stdio::pipe()).expect("stdout");
        let out = cmd.spawn().expect("spawn").communicate(None).expect("communicate");
        let entries: Vec<Vec<u8>> = out
            .stdout
            .split(|&b| b == 0)
            .filter(|entry| !entry.is_empty() && !entry.starts_with(marker.as_bytes()))
            .map(<[u8]>::to_vec)
            .collect();
        entries
    };
    let environ_of_std = |ops: &dyn Fn(&mut std::process::Command)| {
        let mut cmd = std::process::Command::new("/bin/cat");
        cmd.arg("/proc/self/environ");
        ops(&mut cmd);
        let out = crate::test_spawn::output_captured(&mut cmd).expect("run cat");
        let entries: Vec<Vec<u8>> = out
            .stdout
            .split(|&b| b == 0)
            .filter(|entry| !entry.is_empty())
            .map(<[u8]>::to_vec)
            .collect();
        entries
    };
    let ours = environ_of_cosca(&|_| {});
    assert!(ours.len() > 1, "this process's own environment is inherited: {ours:?}");
    assert_eq!(ours, environ_of_std(&|_| {}), "no op");
    assert!(
        ours.iter().any(|entry| entry.starts_with(b"PATH=")),
        "the test removes a variable that is set"
    );
    let mut removed = environ_of_cosca(&|cmd| {
        cmd.env_remove("PATH");
    });
    removed.sort();
    let mut removed_by_std = environ_of_std(&|cmd| {
        cmd.env_remove("PATH");
    });
    removed_by_std.sort();
    assert_eq!(removed, removed_by_std, "a removal");
    assert_eq!(
        environ_of_cosca(&|cmd| {
            cmd.env_clear().env("B", "2").env("A", "1");
        }),
        environ_of_std(&|cmd| {
            cmd.env_clear().env("B", "2").env("A", "1");
        }),
        "a clear and two variables"
    );
}

/// The child's signal mask is the spawning thread's, as `std` leaves it (its `do_exec` resets `SIGPIPE`'s
/// disposition and never calls `pthread_sigmask`): a program spawned from a thread that blocks `SIGINT` and
/// `SIGTERM` starts with both blocked.
///
/// Mutant: the child clears its signal mask before its `execve`.
#[skuld::test]
fn the_childs_signal_mask_is_the_spawning_threads() {
    let blocked = |signal: i32| 1u64 << (signal - 1);
    // SAFETY: blocks two signals on this thread only, and puts the mask back.
    let previous = unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        let mut previous: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGINT);
        libc::sigaddset(&mut set, libc::SIGTERM);
        assert_eq!(libc::pthread_sigmask(libc::SIG_BLOCK, &set, &mut previous), 0);
        previous
    };
    let mut cmd = crate::test_child::command(crate::test_child::Console::Hidden);
    // Not through `sh`, which clears the mask itself.
    cmd.args(["/bin/grep", "^SigBlk", "/proc/self/status"]);
    cmd.stdout(Stdio::pipe()).expect("stdout");
    let spawned = cmd.spawn();
    // SAFETY: puts this thread's mask back.
    assert_eq!(
        unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &previous, std::ptr::null_mut()) },
        0
    );
    let out = spawned.expect("spawn").communicate(None).expect("communicate");
    let text = String::from_utf8_lossy(&out.stdout);
    let mask = u64::from_str_radix(text.trim().rsplit(char::is_whitespace).next().expect("a mask"), 16)
        .expect("a hexadecimal mask");
    let wanted = blocked(libc::SIGINT) | blocked(libc::SIGTERM);
    assert_eq!(mask & wanted, wanted, "the child's SigBlk {mask:#x} lacks {wanted:#x}");
}

/// The child's `SIGPIPE` is the default, as `std` leaves it, whatever this process (whose Rust runtime
/// ignores it) does.
///
/// Mutant: the `SIGPIPE` step is not run.
#[skuld::test]
fn the_childs_sigpipe_is_the_default() {
    assert!(
        crate::test_support::is_ignored(libc::SIGPIPE),
        "this process ignores SIGPIPE, as a Rust program's runtime does"
    );
    let mut cmd = crate::test_child::command(crate::test_child::Console::Hidden);
    cmd.args(["/bin/sh", "-c", r#"grep '^SigIgn' /proc/$$/status"#]);
    cmd.stdout(Stdio::pipe()).expect("stdout");
    let out = cmd.spawn().expect("spawn").communicate(None).expect("communicate");
    let ignored = String::from_utf8_lossy(&out.stdout);
    let mask = u64::from_str_radix(ignored.trim().rsplit(char::is_whitespace).next().expect("a mask"), 16)
        .expect("a hexadecimal mask");
    assert_eq!(
        mask & (1 << (libc::SIGPIPE - 1)),
        0,
        "the child ignores SIGPIPE: SigIgn {mask:#x}"
    );
}

/// The verdict on a spawn's child is what its wait for the hold and its channel show, over every wait
/// outcome, channel state and refused placement: an ordinary child, or one held or settled before its
/// hold, by its records, as an ordinary spawn's has always been judged; any other held child did not
/// start, whatever its channel says.
///
/// Mutants: a child that exited unmoved with a channel still pending is started; a held child's
/// unreadable gate or channel is taken to have started.
#[skuld::test]
fn the_verdict_of_a_spawn_is_what_its_wait_and_channel_show() {
    use std::io;

    use super::fork_exec::{Failure, Progress};
    use super::platform::{verdict, Verdict};
    use super::DIED_BEFORE_EXEC;
    use crate::child::spawn::moved_channel::{MoveFailed, MoveOutcome};
    use crate::error::{first_os_code, Report};

    const PID: u32 = 4_000_001;
    #[derive(Debug, Clone, Copy)]
    enum Wait {
        Ordinary,
        Holding,
        Settled,
        ExitedUnmoved,
        Failed,
    }
    impl Wait {
        fn outcome(self) -> Option<MoveOutcome> {
            match self {
                Wait::Ordinary => None,
                Wait::Holding => Some(MoveOutcome::Moved),
                Wait::Settled => Some(MoveOutcome::Settled),
                Wait::ExitedUnmoved => Some(MoveOutcome::ExitedUnmoved),
                Wait::Failed => Some(MoveOutcome::Failed(MoveFailed::Unknown(io::Error::from_raw_os_error(
                    libc::EBADF,
                )))),
            }
        }
    }
    #[derive(Debug, Clone, Copy)]
    enum Channel {
        Pending,
        Ready,
        Failed,
        EndedReady,
        EndedUnready,
        Garbled,
    }
    impl Channel {
        fn progress(self) -> io::Result<Progress> {
            match self {
                Channel::Pending => Ok(Progress::Pending),
                Channel::Ready => Ok(Progress::Ready),
                Channel::Failed => Ok(Progress::Failed(Failure::Exec(libc::ENOENT))),
                Channel::EndedReady => Ok(Progress::Ended { ready: true }),
                Channel::EndedUnready => Ok(Progress::Ended { ready: false }),
                Channel::Garbled => Err(io::Error::new(io::ErrorKind::InvalidData, "a short read of 2 bytes")),
            }
        }
    }
    #[derive(Debug)]
    enum Expected {
        Started,
        /// Not started, saying this, with this errno if any.
        NotStarted(&'static str, Option<i32>),
    }
    let expected = |held: Wait, channel: Channel, refused: bool| match held {
        Wait::Failed => Expected::NotStarted("reading the held child's gate or status channel", Some(libc::EBADF)),
        Wait::ExitedUnmoved => match channel {
            Channel::Failed => Expected::NotStarted("", Some(libc::ENOENT)),
            _ => Expected::NotStarted(DIED_BEFORE_EXEC, None),
        },
        Wait::Ordinary | Wait::Holding | Wait::Settled if refused => Expected::Started,
        Wait::Ordinary | Wait::Holding | Wait::Settled => match channel {
            Channel::Failed => Expected::NotStarted("", Some(libc::ENOENT)),
            Channel::EndedUnready => Expected::NotStarted(DIED_BEFORE_EXEC, None),
            // Nothing after a vfork: the child ended before its ready record.
            Channel::Pending if matches!(held, Wait::Ordinary) => Expected::NotStarted(DIED_BEFORE_EXEC, None),
            Channel::Pending | Channel::Ready | Channel::EndedReady | Channel::Garbled => Expected::Started,
        },
    };
    let helds = [
        Wait::Ordinary,
        Wait::Holding,
        Wait::Settled,
        Wait::ExitedUnmoved,
        Wait::Failed,
    ];
    let channels = [
        Channel::Pending,
        Channel::Ready,
        Channel::Failed,
        Channel::EndedReady,
        Channel::EndedUnready,
        Channel::Garbled,
    ];
    for held in helds {
        let kind = match held {
            Wait::Ordinary => CloneKind::Vfork,
            _ => CloneKind::Plain,
        };
        for channel in channels {
            for refused in [false, true] {
                let row = format!("{held:?}, {channel:?}, refused {refused}");
                let want = expected(held, channel, refused);
                let got = verdict(PID, held.outcome(), channel.progress(), kind, refused, None);
                match (want, got) {
                    (Expected::Started, Verdict::Started) => {}
                    (Expected::NotStarted(said, errno), Verdict::NotStarted(cause)) => {
                        let cause = Error::from(cause);
                        let text = Report(&cause).to_string();
                        assert!(text.contains(said), "{row}: {text}");
                        if let Some(errno) = errno {
                            assert_eq!(first_os_code(&cause), Some(errno), "{row}: {cause:?}");
                        }
                    }
                    (want, got) => panic!("{row}: expected {want:?}, got {got:?}"),
                }
            }
        }
    }
}

/// A failed call of the close-inherited step's walk is `Error::Io`, naming `close_fds` and the call, with
/// its errno; a refused `openat2` is `Unsupported`, as the hold's is.
///
/// Mutants: two calls share a kind; a refused `openat2` is `Io`.
#[skuld::test]
fn a_failed_walk_of_close_fds_names_the_step_and_the_call() {
    use super::fork_exec::Failure;
    use super::StepFailure;
    use crate::error::{first_os_code, Report};
    use crate::os_process::linux::fd_walk::{MarkCall, WalkCall};

    let of = |call, errno: i32| {
        let failure = Failure::Step(StepFailure {
            kind: super::platform::mark_kind(call),
            value: errno as u16,
        });
        Error::from(super::failed(4_000_001, failure, None))
    };
    let calls = [
        (MarkCall::Openat2, "openat2"),
        (MarkCall::Walk(WalkCall::Getdents64), "getdents64"),
        (MarkCall::Walk(WalkCall::Lseek), "lseek"),
        (MarkCall::Walk(WalkCall::Fcntl), "fcntl"),
    ];
    for (call, name) in calls {
        let err = of(call, libc::EMFILE);
        assert!(matches!(err, Error::Io(_)), "{err:?}");
        let text = Report(&err).to_string();
        assert!(
            text.contains("Command::close_fds") && text.contains(name),
            "{name}: {text}"
        );
        assert_eq!(first_os_code(&err), Some(libc::EMFILE), "{err:?}");
    }
    match of(MarkCall::Openat2, libc::EPERM) {
        Error::Unsupported { op, detail, .. } => {
            assert_eq!(op, "Command::close_fds");
            assert!(detail.contains("openat2"), "{detail}");
        }
        other => panic!("expected Unsupported, got {other:?}"),
    }
}

/// A failed signal reset in the child, and a signal mask this process could not block, are `Error::Io` that
/// says which of the two failed, with its errno. The errno of a failed `execve` is the error itself, as std's
/// is.
///
/// Mutants: the reset's, or the mask's, error is the bare errno, which reads as the `execve`'s; the
/// `execve`'s errno is wrapped.
#[skuld::test]
fn a_failed_signal_reset_or_mask_block_is_named_and_an_exec_errno_stays_raw() {
    use super::fork_exec::{Failure, SpawnError};
    use crate::error::{first_os_code, Report};

    let of = |failure| Error::from(super::failed(4_000_001, failure, None));
    let rows = [
        (
            of(Failure::Reset(libc::EPERM)),
            "resetting the child's signal actions and mask",
        ),
        (
            super::platform::not_spawned(SpawnError::Mask(libc::EPERM)),
            "blocking the calling thread's signals",
        ),
    ];
    for (err, said) in rows {
        assert!(matches!(err, Error::Io(_)), "{err:?}");
        let text = Report(&err).to_string();
        assert!(text.contains(said), "{text}");
        assert_eq!(first_os_code(&err), Some(libc::EPERM), "{err:?}");
    }
    match of(Failure::Exec(libc::EPERM)) {
        Error::Io(e) => assert_eq!(e.raw_os_error(), Some(libc::EPERM), "{e:?}"),
        other => panic!("expected Io, got {other:?}"),
    }
}

/// The held spawn of `/bin/true` through `fork`, as `spawn` makes it, with no containment.
fn start_held_over(fork: ForkFn) -> Result<(Started, crate::child::spawn::hold::Hold), SpawnFailure> {
    start_held_of(fork, &program_of("/bin/true", &["true"]))
}

/// [`start_held_over`] of `program`.
pub(super) fn start_held_of(
    fork: ForkFn,
    program: &Program,
) -> Result<(Started, crate::child::spawn::hold::Hold), SpawnFailure> {
    let mut steps = InChild::default();
    let gate = prepare_hold(&crate::identity::HostKernel, &mut steps, program).expect("ready the hold");
    GATE.set(gate.as_raw_fd());
    let lock = crate::child::spawn::spawn_lock();
    start_held_via(
        fork,
        program,
        steps,
        gate,
        crate::identity::spawn_kernel(crate::identity::HostKernel),
        OnFailure {
            policy: SpawnPolicy::SYNC,
            elevation: None,
            prepared: &mut prepared(None, None),
        },
        lock,
    )
}

thread_local! {
    /// This process's end of the gate of [`start_held_over`]'s spawn.
    static GATE: std::cell::Cell<RawFd> = const { std::cell::Cell::new(-1) };
}

/// Panics unless the child [`CLONED`] names was reaped.
#[track_caller]
fn assert_cloned_child_reaped() {
    let pid = CLONED.get().expect("the clone ran");
    // SAFETY: a `waitid` with no output buffer, `WNOWAIT`: it consumes nothing.
    let waited = unsafe {
        libc::waitid(
            libc::P_PID,
            pid as libc::id_t,
            std::ptr::null_mut(),
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        )
    };
    assert_eq!(
        (waited, std::io::Error::last_os_error().raw_os_error()),
        (-1, Some(libc::ECHILD)),
        "the spawn ended and reaped its held child"
    );
}

/// A held spawn whose child's gate message comes without its descriptor (`MSG_CTRUNC`: this process is
/// at its descriptor limit, lowered right after the clone) cannot resume its child with confirmation:
/// the spawn fails not started, naming it, and the held child is killed and reaped.
///
/// Mutant: a truncated gate message is taken as a held child (the spawn returns it).
#[skuld::test]
fn a_held_spawn_whose_gate_message_comes_truncated_fails_and_leaves_no_child() {
    let Some(_done) = own_process(
        test_path!(a_held_spawn_whose_gate_message_comes_truncated_fails_and_leaves_no_child),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let mut before = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: reads this process's own limit.
    assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut before) }, 0);
    let failure = start_held_over(clone_then_refuse_new_descriptors);
    // SAFETY: puts this process's own soft limit back.
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &before) }, 0);
    let (cause, _fate) = match failure {
        Ok((started, _hold)) => panic!(
            "a held child with a truncated gate message started: pid {}",
            started.pid
        ),
        Err(failure) => failure.expect_not_started_with_child(),
    };
    let said = crate::error::Report(&cause).to_string();
    assert!(said.contains("MSG_CTRUNC"), "{said}");
    assert_cloned_child_reaped();
}

/// The real clone, after which this thread's `recvmsg` of its end of the gate ([`GATE`]) fails with `EPERM`:
/// a seccomp filter the parent arm installs, which the child, cloned before it, does not have.
///
/// # Safety
///
/// As `fork_with_pidfd`.
unsafe fn clone_then_refuse_the_gate_read(kind: CloneKind) -> Result<Fork, i32> {
    // SAFETY: the caller's contract.
    let forked = unsafe { crate::os_process::linux::fork::fork_with_pidfd(kind) }?;
    if let Fork::Parent(child) = &forked {
        CLONED.set(Some(child.pid.unsigned_abs()));
        assert_eq!(
            refusing(libc::SYS_recvmsg, &[(0, GATE.get() as u64)]).install(),
            Ok(()),
            "install the refusal of the gate's read"
        );
    }
    Ok(forked)
}

/// A held spawn whose gate cannot be read never released its child, which never ran: the spawn fails
/// not started, naming the read, and the child is killed and reaped.
///
/// Mutants: a gate or channel that cannot be read is taken as a held child (the spawn returns it), or as
/// one that may have started.
#[skuld::test]
fn a_held_spawn_whose_gate_cannot_be_read_fails_not_started_and_leaves_no_child() {
    // Its own process: the filter stays on the spawning thread.
    let Some(_done) = own_process(
        test_path!(a_held_spawn_whose_gate_cannot_be_read_fails_not_started_and_leaves_no_child),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let (cause, _fate) = match start_held_over(clone_then_refuse_the_gate_read) {
        Ok((started, _hold)) => panic!("a held child whose gate cannot be read started: pid {}", started.pid),
        Err(failure) => failure.expect_not_started_with_child(),
    };
    let said = crate::error::Report(&cause).to_string();
    assert!(
        said.contains("reading the held child's gate or status channel"),
        "{said}"
    );
    assert_eq!(crate::error::first_os_code(&cause), Some(libc::EPERM), "{cause:?}");
    assert_cloned_child_reaped();
}

thread_local! {
    /// The system call [`refuse_then_clone`] refuses.
    static REFUSED: std::cell::Cell<libc::c_long> = const { std::cell::Cell::new(-1) };
}

/// The real clone, after a seccomp filter on this thread that refuses the call [`REFUSED`] names with
/// `EPERM`: the child inherits it.
///
/// # Safety
///
/// As `fork_with_pidfd`.
unsafe fn refuse_then_clone(kind: CloneKind) -> Result<Fork, i32> {
    assert_eq!(refusing(REFUSED.get(), &[]).install(), Ok(()), "install the refusal");
    // SAFETY: the caller's contract.
    let forked = unsafe { crate::os_process::linux::fork::fork_with_pidfd(kind) }?;
    if let Fork::Parent(child) = &forked {
        CLONED.set(Some(child.pid.unsigned_abs()));
    }
    Ok(forked)
}

/// The held spawn of `touch marker` whose child, and this thread from its clone on, has `call` refused
/// with `EPERM`: the spawn's error, after the child was killed and reaped and its program never ran.
fn held_with_refused(call: libc::c_long) -> Error {
    let dir = tempfile::tempdir().expect("tempdir");
    let marker = dir.path().join("ran");
    let marker_arg = marker.to_str().expect("a UTF-8 temporary path");
    REFUSED.set(call);
    let (cause, _fate) = match start_held_of(refuse_then_clone, &program_of("/usr/bin/touch", &["touch", marker_arg])) {
        Ok((started, _hold)) => panic!("a held child whose {call} was refused started: pid {}", started.pid),
        Err(failure) => failure.expect_not_started_with_child(),
    };
    assert_cloned_child_reaped();
    assert!(!marker.exists(), "the program never ran");
    cause
}

/// A held child whose `openat2` of its own descriptors is refused fails the spawn as this process's own
/// refused `openat2` does: `Unsupported`, naming the call and the held spawn, not started.
///
/// Mutant: the child's refused `openat2` is the spawn's `Io` error.
#[skuld::test]
fn a_held_childs_refused_openat2_is_unsupported_and_not_started() {
    // Its own process: the filter stays on the spawning thread.
    let Some(_done) = own_process(
        test_path!(a_held_childs_refused_openat2_is_unsupported_and_not_started),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let cause = held_with_refused(libc::SYS_openat2);
    let Error::Unsupported { op, detail, .. } = &cause else {
        panic!("expected Unsupported, got {cause:?}");
    };
    assert!(op.contains("HoldBeforeExec"), "{op}");
    assert!(detail.contains("openat2 answered EPERM"), "{detail}");
    assert_eq!(crate::error::first_os_code(&cause), Some(libc::EPERM), "{cause:?}");
}

/// A held child whose `socketpair` or `sendmsg`, which move its channel, is refused fails the spawn with `Io`
/// naming the call, not started.
///
/// Mutant: the hold's failures are written as any step's, so the spawn cannot name the call.
#[skuld::test]
fn a_held_childs_refused_move_is_io_naming_the_call_and_not_started() {
    // Its own process: the filter stays on the spawning thread.
    let Some(_done) = own_process(
        test_path!(a_held_childs_refused_move_is_io_naming_the_call_and_not_started),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    // Each on a thread of its own, which the filter stays on.
    for (call, name) in [(libc::SYS_socketpair, "socketpair"), (libc::SYS_sendmsg, "sendmsg")] {
        let spawning = std::thread::spawn(move || {
            let cause = held_with_refused(call);
            assert!(matches!(cause, Error::Io(_)), "{cause:?}");
            let said = crate::error::Report(&cause).to_string();
            assert!(said.contains(&format!("the held child's {name}")), "{said}");
            assert_eq!(crate::error::first_os_code(&cause), Some(libc::EPERM), "{cause:?}");
        });
        if let Err(panic) = spawning.join() {
            std::panic::resume_unwind(panic);
        }
    }
}

/// A held spawn whose pidfd cannot be moved out of a stdio slot fails not started, naming the move: the
/// child waits for a release that is never sent. It is killed and reaped through the unmoved pidfd.
///
/// Mutant: the held child is taken to have started, as an ordinary one is.
#[skuld::test]
fn a_held_spawn_whose_pidfd_cannot_be_moved_fails_not_started() {
    let Some(done) = own_process(
        test_path!(a_held_spawn_whose_pidfd_cannot_be_moved_fails_not_started),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let mut before = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: reads this process's own limit.
    assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut before) }, 0);
    // The clone's pidfd takes the closed slot.
    let restore = RestoreStdio::close(&done, &[0]);
    let failure = start_held_over(clone_then_refuse_new_descriptors);
    // SAFETY: puts this process's own soft limit back.
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &before) }, 0);
    drop(restore);
    let (cause, _fate) = match failure {
        Ok((started, _hold)) => panic!("a held child with an unmoved pidfd started: pid {}", started.pid),
        Err(failure) => failure.expect_not_started_with_child(),
    };
    let said = crate::error::Report(&cause).to_string();
    assert!(said.contains(super::platform::UNMOVABLE_PIDFD), "{said}");
    assert_cloned_child_reaped();
}

/// Reaps the child [`CLONED`] names unless something already did. Blocks until it ends: a held child
/// ends once its gate is closed.
fn reap_cloned_child() {
    let pid = CLONED.get().expect("the clone ran") as libc::pid_t;
    // SAFETY: a `waitpid` of this process's own child, with no status buffer.
    let waited = unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) };
    assert!(
        waited == pid || std::io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD),
        "reap the held child: {}",
        std::io::Error::last_os_error()
    );
}

thread_local! {
    /// The child of [`clone_then_refuse_polls`] sends nothing until this end is closed.
    static SILENT_UNTIL_CLOSED: RefCell<Option<std::io::PipeWriter>> = const { RefCell::new(None) };
}

/// The real clone, after which this thread's `poll`s fail with `EPERM`: a seccomp filter the parent arm
/// installs, which the child, cloned before it, does not have. The child waits for [`SILENT_UNTIL_CLOSED`]: a
/// message there at the parent's first look would be a start, whatever the look answers.
///
/// # Safety
///
/// As `fork_with_pidfd`.
unsafe fn clone_then_refuse_polls(kind: CloneKind) -> Result<Fork, i32> {
    let (read, write) = std::io::pipe().expect("a pipe");
    let (read_fd, write_fd) = (read.as_raw_fd(), write.as_raw_fd());
    // SAFETY: the caller's contract.
    let forked = unsafe { crate::os_process::linux::fork::fork_with_pidfd(kind) }?;
    if let Fork::Child = &forked {
        let mut byte = 0u8;
        // SAFETY: async-signal-safe, on the child's own copies of the two ends.
        unsafe {
            libc::close(write_fd);
            while libc::read(read_fd, (&raw mut byte).cast(), 1) == -1 && *libc::__errno_location() == libc::EINTR {}
        }
        std::mem::forget((read, write));
        return Ok(forked);
    }
    if let Fork::Parent(child) = &forked {
        CLONED.set(Some(child.pid.unsigned_abs()));
        SILENT_UNTIL_CLOSED.set(Some(write));
        #[cfg(target_arch = "x86_64")]
        let calls = [libc::SYS_ppoll, libc::SYS_poll];
        #[cfg(not(target_arch = "x86_64"))]
        let calls = [libc::SYS_ppoll];
        for call in calls {
            assert_eq!(refusing(call, &[]).install(), Ok(()), "install the refusal of {call}");
        }
    }
    Ok(forked)
}

/// A held spawn that cannot look at its child's pidfd fails not started, naming the look, and its
/// teardown, whose wait on the pidfd fails too, leaves what it cannot collect: the child, never
/// released, ends unrun.
///
/// Mutant: the teardown asserts that the wait on a pidfd does not fail.
#[skuld::test]
fn a_held_spawn_that_cannot_look_at_its_pidfd_fails_not_started_and_never_runs_the_program() {
    // Its own process: the filter stays on the spawning thread.
    let Some(_done) = own_process(
        test_path!(a_held_spawn_that_cannot_look_at_its_pidfd_fails_not_started_and_never_runs_the_program),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let dir = tempfile::tempdir().expect("tempdir");
    let marker = dir.path().join("ran");
    let marker_arg = marker.to_str().expect("a UTF-8 temporary path");
    let (cause, _fate) = match start_held_of(
        clone_then_refuse_polls,
        &program_of("/usr/bin/touch", &["touch", marker_arg]),
    ) {
        Ok((started, _hold)) => panic!(
            "a held child whose pidfd cannot be looked at started: pid {}",
            started.pid
        ),
        Err(failure) => failure.expect_not_started_with_child(),
    };
    let said = crate::error::Report(&cause).to_string();
    assert!(said.contains("looking at the held child's pidfd"), "{said}");
    assert_eq!(crate::error::first_os_code(&cause), Some(libc::EPERM), "{cause:?}");
    drop(SILENT_UNTIL_CLOSED.take());
    reap_cloned_child();
    assert!(!marker.exists(), "the program never ran");
}
