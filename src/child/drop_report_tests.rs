//! One event, one warn: the sync `Child`'s drop and `finish_elevated` report an event once,
//! however many steps (the unsettled root, the refused kill, the failed reap) each had to say. Each
//! test forces the looks it counts on and asserts they were all made.

use crate::log_capture::warns_since;
use crate::test_child::Console;
#[cfg(target_os = "linux")]
use crate::test_groups::{setuid, Group};
use crate::ContainMode;

/// One scripted refusal of a kill: the `EPERM` the kernel answers a signal to another user's process.
fn refused() -> crate::os_process::fake::SignalAnswer {
    crate::os_process::fake::failed_signal(libc::EPERM)
}

/// The OS's words for the `EPERM` that [`refused`] answers: the warn names the refusal as the OS
/// gave it.
fn refusal() -> String {
    std::io::Error::from_raw_os_error(libc::EPERM).to_string()
}

fn contained_blocker(
    mode: ContainMode,
    spawn: fn(&mut crate::Command) -> Result<crate::Child, crate::error::Error>,
) -> (crate::Child, crate::PipeWriter) {
    let (stdin, writer) = crate::test_child::held_writer_stdin();
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.args(crate::test_child::BLOCKER_ARGV.iter().copied());
    cmd.stdin(stdin).expect("set stdin");
    cmd.contain_with(mode);
    (spawn(&mut cmd).expect("spawn"), writer)
}

/// A child with no containment: nothing sweeps it before the root kill under test, on any platform
/// (a macOS fd marker's sweep kills the root, which holds the marker).
fn bare_blocker() -> (crate::Child, crate::PipeWriter) {
    let (stdin, writer) = crate::test_child::held_writer_stdin();
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.args(crate::test_child::BLOCKER_ARGV.iter().copied());
    cmd.stdin(stdin).expect("set stdin");
    (cmd.spawn().expect("spawn"), writer)
}

fn failed_write() -> Result<(), crate::error::Error> {
    Err(crate::error::Error::Elevation {
        kind: crate::error::ElevationErrorKind::PasswordNotDelivered,
        detail: "w".into(),
        source: None,
    })
}

/// An unknown root whose kill the OS refuses: the unknown state and the refusal are one event, so
/// one warn that names both. (macOS: a refused unique-id read on a setuid child spawned without
/// `.elevate()` is this case.)
///
/// Mutant: `tear_down` warns of the refusal on its own, besides the drop's.
#[skuld::test]
fn an_unknown_root_with_a_refused_kill_warns_once() {
    crate::log_capture::install();
    let (mut child, writer) = bare_blocker();
    let mark = crate::log_capture::mark();
    let fake = child.proc.script_over(|f| {
        f.peeks([Err(std::io::Error::other("forced peek failure"))])
            .signals([refused()])
    });

    drop(child);
    drop(writer);

    fake.assert_peeks_exhausted();
    assert_eq!(fake.signal_calls(), [crate::signal::Sig::Kill], "the drop's kill");
    let warns = warns_since(mark, "");
    assert_eq!(warns.len(), 1, "{warns:?}");
    assert!(
        warns[0].starts_with("Child::drop:")
            && warns[0].contains("RootState::Unknown")
            && warns[0].contains(&refusal()),
        "{warns:?}"
    );
}

/// The teardown of a root says what became of it under the caller's own name: a teardown after a
/// failed run leads its `debug` reap line with that name, not a drop's. Only the teardown's own
/// line is read: on macOS the reap's second look logs a line of its own at `debug`.
///
/// Mutant: `Child::tear_down` leads the clause with `TeardownCaller::Drop.label()`, whoever called.
#[skuld::test]
fn a_roots_reap_is_said_under_the_name_of_the_caller_that_tore_it_down() {
    use crate::containment::dispatch::TeardownCaller;

    crate::log_capture::install();
    let (mut child, writer) = bare_blocker();
    let pid = child.pid();
    let mark = crate::log_capture::mark();

    let torn = child.tear_down(
        TeardownCaller::FailedRun,
        crate::child::owned::teardown::Disposition::Leave,
    );

    assert_eq!(torn.fate, crate::error::ChildFate::Reaped);
    assert_eq!(
        crate::log_capture::records_since_on_current_thread(mark, "teardown of child"),
        [(
            log::Level::Debug,
            format!("teardown after a failed run: teardown of child {pid}: reaped it after the kill")
        )]
    );
    drop(writer);
}

/// A failed spawn's cleanup on an unknown root whose reap fails after the kill: the unknown state
/// and the failed reap are one event, so one warn that names both. Spawned as on a kernel without
/// `PIDFD_SIGNAL_PROCESS_GROUP`, so the failed peek skips the group's kill and the root is killed
/// alone through its handle; with the flag the group's kill goes out, and the recorder stops it.
///
/// Mutant: the failed reap warns on its own, besides the unknown state's.
#[skuld::test]
fn finish_elevated_with_an_unknown_root_and_a_failed_reap_warns_once() {
    crate::log_capture::install();
    let _recorder = crate::containment::unix::fault::record_kill_group();
    let (mut child, writer) = contained_blocker(ContainMode::Session, crate::test_child::spawn_without_group_signal);
    let pid = child.pid();
    // Released once the cleanup's kill returned, before its reap (which is scripted to fail): the root
    // must be a zombie that died of `SIGKILL`.
    let _released = crate::child::spawn::fault::set_between_kill_and_wait(move || {
        drop(writer);
        crate::test_child::assert_zombie_sigkilled("the root", pid);
    });
    let mark = crate::log_capture::mark();
    let fake = child.proc.script_over(|f| {
        f.peeks([Err(std::io::Error::other("forced peek failure"))])
            .reaps([crate::os_process::fake::ReapAnswer::Err(std::io::ErrorKind::Other)])
    });

    let failure = crate::child::spawn::finish_elevated(child, failed_write()).expect_err("the spawn fails");

    fake.assert_peeks_exhausted();
    let (_, _, handed_back) = crate::test_child::expect_handed_back(failure.into(), ());
    let warns = warns_since(mark, "");
    assert_eq!(warns.len(), 1, "{warns:?}");
    assert!(
        warns[0].starts_with("finish_elevated:")
            && warns[0].contains("RootState::Unknown")
            && warns[0].contains(&format!("child {pid}: the wait failed")),
        "{warns:?}"
    );
    handed_back.wait();
}

/// A failed password write over a tree whose kill fails: that kill is the cleanup's one kill of the
/// tree, final, so the root it did not end is looked at once and handed back running, and nothing
/// writes the tree's kill again.
///
/// Mutants: the root gets its own kill after the tree's (it is reaped, and nothing is handed back);
/// the handle is left armed, so its drop writes the kill again.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_failed_tree_kill_is_the_cleanups_one_kill_and_the_root_is_handed_back() {
    crate::log_capture::install();
    let (child, writer, _leaf_path, _kill_file, _dir) = child_in_a_leaf_whose_kill_fails();
    let second = std::rc::Rc::new(std::cell::Cell::new(false));
    let armed_second: std::rc::Rc<std::cell::RefCell<Option<crate::oneshot_hook::Armed>>> = std::rc::Rc::default();
    let first = crate::containment::cgroup::fault::set_before_kill_write({
        let (second, armed_second) = (std::rc::Rc::clone(&second), std::rc::Rc::clone(&armed_second));
        move || {
            *armed_second.borrow_mut() = Some(crate::containment::cgroup::fault::set_before_kill_write(move || {
                second.set(true)
            }))
        }
    });

    let failure = crate::child::spawn::finish_elevated(child, failed_write()).expect_err("the spawn fails");

    first.assert_fired();
    assert!(!second.get(), "the tree's kill is written once");
    let error = crate::error::Error::from(failure);
    let cleanup = crate::test_child::cleanup_of(&error);
    let (_, fate, handed_back) = crate::test_child::expect_handed_back(error, writer);
    assert!(matches!(fate, crate::error::ChildFate::Running { .. }), "{fate:?}");
    let codes: Vec<_> = cleanup
        .iter()
        .map(|failure| crate::error::first_os_code(&**failure))
        .collect();
    // First, and once; the fake leaf's unreadable subtree follows it.
    assert_eq!(
        codes.first(),
        Some(&Some(libc::EISDIR)),
        "the tree kill's failure: {cleanup:?}"
    );
    assert_eq!(
        codes.iter().filter(|code| **code == Some(libc::EISDIR)).count(),
        1,
        "{cleanup:?}"
    );
    handed_back.wait();
}

/// Linux (macOS answers a kill of a zombie with success): a real root of another user that has exited and is
/// unreaped keeps its credentials, so the kernel refuses it the drop's kill. The drop reaps it and warns of no
/// failed kill. A group's kill, sent by its number or through the root's pidfd, warns of nothing; a walk that found
/// no root warns that it made no walk, as over any exited root, and says nothing of a refusal.
///
/// Mutants: the refusal is taken as a running root's, so the drop warns and leaves the zombie.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_drop_of_an_exited_root_of_another_user_reaps_it_and_reports_no_failed_kill(#[fixture(setuid)] _group: &Group) {
    crate::log_capture::install();
    for walk in [false, true] {
        let (child, stdin) = crate::test_privilege::spawn_setuid_blocker_in(|cmd| {
            if walk {
                cmd.contain_with(ContainMode::TreeWalk);
            } else {
                crate::test_child::contain_without_cgroup(cmd);
            }
        });
        let pid = child.pid();
        drop(stdin);
        crate::test_child::wait_until_zombie(pid);
        assert_eq!(
            nix::sys::signal::kill(
                nix::unistd::Pid::from_raw(pid as i32),
                nix::sys::signal::Signal::SIGKILL
            ),
            Err(nix::errno::Errno::EPERM),
            "control: the exited root refuses a kill"
        );
        let mark = crate::log_capture::mark();

        drop(child);

        assert!(
            !crate::test_child::is_unreaped_child(pid),
            "walk {walk}: the drop reaped it"
        );
        let warns = warns_since(mark, "");
        if walk {
            assert!(
                matches!(warns.as_slice(), [warn] if warn.contains("no walk ran") && !warn.contains(&refusal())),
                "{warns:?}"
            );
        } else {
            assert!(warns.is_empty(), "{warns:?}");
        }
    }
}

/// A teardown whose walk left only the root, and whose root someone else reaped after the walk's kill
/// of it, does not vouch for the tree: the walk saw the root running. The teardown sends the root no
/// kill of its own, its own warn says so, and the tree is not marked killed.
///
/// Mutants: the root counts as ended only when this handle's own kill ended it (`Reaped`, `Killed`);
/// the tree is marked killed; the teardown is silent.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_walk_that_left_only_the_root_is_settled_by_a_root_someone_else_reaped() {
    use crate::containment::treewalk::fault::LeftBehind;
    crate::log_capture::install();
    let (mut child, writer) = crate::test_child::held_treewalk_blocker_leaving(LeftBehind::Root);
    let exit = crate::test_child::ExitGuard::new(Some(writer), child.id().expect(crate::test_child::IDENTITY_READ));
    let mark = crate::log_capture::mark();
    // The walk's send of the root's kill goes through this handle: it is the only one.
    let fake = child.proc.script_over(|f| {
        f.signals([Ok(crate::signal::Sent::Delivered)])
            .reaps([crate::os_process::fake::ReapAnswer::Foreign(
                crate::os_process::child::Foreign::Gone,
            )])
    });

    let torn = child.tear_down(
        crate::containment::dispatch::TeardownCaller::FailedRun,
        crate::child::owned::teardown::Disposition::Leave,
    );
    child.kill_on_drop = false;

    assert_eq!(fake.signal_calls(), [crate::signal::Sig::Kill], "the walk's kill alone");
    assert_eq!(torn.fate, crate::error::ChildFate::Killed);
    let warns = warns_since(mark, "");
    assert_eq!(warns.len(), 1, "{warns:?}");
    assert!(warns[0].contains("could not be vouched for"), "{warns:?}");
    assert!(!warns[0].contains("members"), "{warns:?}");
    assert!(!child.tree.is_killed(), "the walk saw the root running");
    drop(exit);
}

/// A failed spawn's cleanup whose root kill is refused, and whose root still runs, hands the root
/// back in the error and disarms the handle: the caller owns the root now, and the handle's drop does
/// not retry the kill. The cleanup's one warn is the refusal.
///
/// Mutants: the cleanup leaves the handle armed (the drop retries) and drops the root; the root is
/// not handed back.
#[skuld::test]
fn finish_elevated_hands_back_a_root_whose_kill_was_refused() {
    crate::log_capture::install();
    let (mut child, writer) = bare_blocker();
    let teardowns = crate::child::owned::seams::record_root_teardowns();
    let mark = crate::log_capture::mark();
    let fake = child.proc.script_over(|f| f.signals([refused()]));

    let failure = crate::child::spawn::finish_elevated(child, failed_write()).expect_err("the spawn fails");
    let (_, fate, handed_back) = crate::test_child::expect_handed_back(failure.into(), writer);

    assert!(matches!(fate, crate::error::ChildFate::Running { .. }), "{fate:?}");
    assert_eq!(
        teardowns.count(),
        1,
        "the cleanup's teardown alone: the handle's drop does not retry"
    );
    assert_eq!(fake.signal_calls().len(), 1, "the cleanup's kill alone");
    let warns = warns_since(mark, "");
    assert_eq!(warns.len(), 1, "{warns:?}");
    assert!(warns[0].contains(&refusal()), "{warns:?}");
    let status = handed_back.wait();
    assert!(status.success(), "the root exits on EOF: {status:?}");
}

/// A failed spawn's cleanup whose root kill is refused and whose look then fails: the root is
/// uncollected and the caller's, so it is handed back and the handle disarmed, though its fate is
/// `Unknown`.
///
/// Mutant: only a `Running` fate hands back (the handle's drop then retries and leaks the root).
#[skuld::test]
fn finish_elevated_hands_back_a_root_whose_kill_was_refused_and_look_failed() {
    crate::log_capture::install();
    let (mut child, writer) = bare_blocker();
    let teardowns = crate::child::owned::seams::record_root_teardowns();
    child.proc.script_over(|f| {
        f.signals([refused()])
            .reaps([crate::os_process::fake::ReapAnswer::Err(std::io::ErrorKind::Other)])
    });

    let failure = crate::child::spawn::finish_elevated(child, failed_write()).expect_err("the spawn fails");
    let (_, fate, handed_back) = crate::test_child::expect_handed_back(failure.into(), writer);

    assert_eq!(fate, crate::error::ChildFate::Unknown);
    assert_eq!(
        teardowns.count(),
        1,
        "the cleanup's teardown alone: the handle's drop does not retry"
    );
    let status = handed_back.wait();
    assert!(status.success(), "the root exits on EOF: {status:?}");
}

/// A root whose kill was refused and whose look failed: the look's failure is in the cleanup's one
/// warn and in the error's cleanup, as the refusal is.
///
/// Mutant: the cleanup keeps the fate of the look and drops its error.
#[skuld::test]
fn finish_elevated_names_the_failure_of_the_look_after_a_refused_kill() {
    crate::log_capture::install();
    let (mut child, writer) = bare_blocker();
    let mark = crate::log_capture::mark();
    child.proc.script_over(|f| {
        f.signals([refused()])
            .reaps([crate::os_process::fake::ReapAnswer::Err(std::io::ErrorKind::Other)])
    });

    let failure = crate::child::spawn::finish_elevated(child, failed_write()).expect_err("the spawn fails");
    let error = crate::error::Error::from(failure);
    let cleanup = crate::test_child::cleanup_of(&error);
    let (_, _, handed_back) = crate::test_child::expect_handed_back(error, writer);

    let failed_look = std::io::Error::from(std::io::ErrorKind::Other).to_string();
    let warns = warns_since(mark, "");
    assert_eq!(warns.len(), 1, "{warns:?}");
    assert!(
        warns[0].contains(&format!("the wait failed: {}", crate::error::io_said(&failed_look))),
        "{warns:?}"
    );

    let codes: Vec<_> = cleanup
        .iter()
        .map(|failure| crate::error::first_os_code(&**failure))
        .collect();
    assert_eq!(codes, [Some(libc::EPERM), None], "{cleanup:?}");
    assert!(
        matches!(&**cleanup.iter().nth(1).expect("the failed look"), crate::error::Error::Io(e) if e.kind() == std::io::ErrorKind::Other),
        "{cleanup:?}"
    );
    handed_back.wait();
}

/// A failed spawn's cleanup over a front the rule saw exited: the walk's kill of it is refused, and nothing looks again
/// whether it has exited.
///
/// Mutant: the root of the cleanup's tree kill reads its exit again, though the rule saw it.
#[cfg(unix)]
#[skuld::test]
fn finish_elevated_does_not_look_again_at_a_front_the_rule_saw_exited() {
    use crate::child::front_kill_tests::{cat, spawn_as};
    use crate::elevation::{Backend, ElevatedVia};
    use crate::os_process::child::{ExitRecord, PeekOutcome};
    use crate::os_process::fake::{Answer, ReapAnswer};

    let mut cmd = cat();
    cmd.contain_with(ContainMode::TreeWalk);
    // The marker would kill the root by its identity, not through the handle the script is over.
    #[cfg(target_os = "macos")]
    cmd.suppress_fd_marker();
    let (mut child, stdin) = spawn_as(cmd, ElevatedVia::Wrapped(Backend::Sudo));
    let fake = child.proc.script_over(|f| {
        f.peeks_always(|| Ok(PeekOutcome::Exit(ExitRecord::Status(Default::default()))))
            .signals([refused(), refused(), refused()])
            .exits([Answer::Err(std::io::ErrorKind::InvalidData)])
            .reaps([ReapAnswer::Err(std::io::ErrorKind::InvalidData)])
    });

    let failure = crate::child::spawn::finish_elevated(child, failed_write()).expect_err("the spawn fails");
    let error = crate::error::Error::from(failure);
    let (kills, looks) = (fake.signal_calls().len(), fake.looks());
    let (_, _, handed_back) = crate::test_child::expect_handed_back(error, stdin);

    assert_eq!(
        (kills, looks),
        (1, 1),
        "the walk's kill of the root, and the one look of the wait for it"
    );
    handed_back.wait();
}

/// A root someone else reaped between the delivered kill and its reap is not the cleanup's to hand
/// back: the error carries no child, and the handle is disarmed.
///
/// Mutant: a failed wait hands the root back whatever failed it.
#[skuld::test]
fn finish_elevated_hands_back_nothing_when_the_root_was_reaped_elsewhere_after_the_kill() {
    crate::log_capture::install();
    let (mut child, writer) = bare_blocker();
    let teardowns = crate::child::owned::seams::record_root_teardowns();
    child.proc.script_over(|f| {
        f.signals([Ok(crate::signal::Sent::Delivered)])
            .reaps([crate::os_process::fake::ReapAnswer::Foreign(
                crate::os_process::child::Foreign::Gone,
            )])
    });

    let failure = crate::child::spawn::finish_elevated(child, failed_write()).expect_err("the spawn fails");
    let (_, fate, handed_back) = crate::test_child::expect_may_have_started_parts(failure.into(), writer);

    assert_eq!(fate, crate::error::ChildFate::Killed);
    assert!(handed_back.is_none(), "a root reaped elsewhere is not handed back");
    assert_eq!(
        teardowns.count(),
        1,
        "the cleanup's teardown alone: the handle's drop does not retry"
    );
}

/// A root whose reap someone else made after the kill is not a failed kill or reap: the cleanup says
/// so at `debug` (principle 5) and warns of nothing.
///
/// Mutant: the cleanup lists the foreign reap among the leftovers, which the one warn reports.
#[skuld::test]
fn finish_elevated_logs_a_root_reaped_elsewhere_after_the_kill_at_debug() {
    crate::log_capture::install();
    let (mut child, writer) = bare_blocker();
    let mark = crate::log_capture::mark();
    child.proc.script_over(|f| {
        f.signals([Ok(crate::signal::Sent::Delivered)])
            .reaps([crate::os_process::fake::ReapAnswer::Foreign(
                crate::os_process::child::Foreign::Gone,
            )])
    });

    let failure = crate::child::spawn::finish_elevated(child, failed_write()).expect_err("the spawn fails");
    let (_, _, handed_back) = crate::test_child::expect_may_have_started_parts(failure.into(), writer);

    assert!(handed_back.is_none());
    assert_eq!(warns_since(mark, ""), Vec::<String>::new());
    let debug = crate::log_capture::records_since_on_current_thread(mark, "reaped by someone else");
    assert!(
        debug.len() == 1 && debug[0].0 == log::Level::Debug,
        "one debug record names the foreign reap: {debug:?}"
    );
}

/// A root whose kill was refused and which someone else had reaped when the look came: nothing is
/// handed back, `debug` says so, and the refusal stays in the debug line and in the error's cleanup.
///
/// Mutant: the refusal's note is replaced by the wording of the foreign reap, which has no
/// refusal in it.
#[skuld::test]
fn finish_elevated_keeps_the_refusal_when_the_look_finds_the_root_reaped_elsewhere() {
    crate::log_capture::install();
    let (mut child, writer) = bare_blocker();
    let mark = crate::log_capture::mark();
    child.proc.script_over(|f| {
        f.signals([refused()])
            .reaps([crate::os_process::fake::ReapAnswer::Foreign(
                crate::os_process::child::Foreign::Gone,
            )])
    });

    let failure = crate::child::spawn::finish_elevated(child, failed_write()).expect_err("the spawn fails");
    let error = crate::error::Error::from(failure);
    let cleanup = crate::test_child::cleanup_of(&error);
    let (_, fate, handed_back) = crate::test_child::expect_may_have_started_parts(error, writer);

    assert_eq!(fate, crate::error::ChildFate::Gone);
    assert!(handed_back.is_none());
    assert_eq!(warns_since(mark, ""), Vec::<String>::new());
    assert_eq!(
        crate::error::first_os_code(&**cleanup.first()),
        Some(libc::EPERM),
        "{cleanup:?}"
    );
    let debug = crate::log_capture::records_since_on_current_thread(mark, "reaped by someone else");
    assert!(
        debug.len() == 1 && debug[0].0 == log::Level::Debug && debug[0].1.contains(&refusal()),
        "{debug:?}"
    );
}

/// A root whose kill was refused and whose zombie launchd held when the look came (macOS): the one
/// warn says it is not ours to reap and keeps the refusal, which the error's cleanup has too.
///
/// Mutant: the launchd line replaces the refusal in the warn.
#[skuld::test]
fn finish_elevated_keeps_the_refusal_when_the_look_finds_launchd_holding_the_root() {
    crate::log_capture::install();
    let (mut child, writer) = bare_blocker();
    let mark = crate::log_capture::mark();
    child.proc.script_over(|f| {
        f.signals([refused()])
            .reaps([crate::os_process::fake::ReapAnswer::Foreign(
                crate::os_process::child::Foreign::Orphaned,
            )])
    });

    let failure = crate::child::spawn::finish_elevated(child, failed_write()).expect_err("the spawn fails");
    let error = crate::error::Error::from(failure);
    let cleanup = crate::test_child::cleanup_of(&error);
    let (_, fate, handed_back) = crate::test_child::expect_may_have_started_parts(error, writer);

    assert_eq!(fate, crate::error::ChildFate::Gone);
    assert!(handed_back.is_none());
    assert_eq!(
        crate::error::first_os_code(&**cleanup.first()),
        Some(libc::EPERM),
        "{cleanup:?}"
    );
    let reported = format!(
        "could not be terminated ({}): not ours to reap (launchd",
        crate::error::io_said(refusal())
    );
    let warns = warns_since(mark, "");
    assert_eq!(warns.len(), 1, "{warns:?}");
    assert!(warns[0].contains(&reported), "{warns:?}");
}

/// A root a delivered kill reached whose zombie launchd held when the wait came (macOS): the one
/// warn says it is not ours to reap, led by the root's name, and the root is `Killed`.
///
/// Mutant: the launchd line is not led by the root's name.
#[skuld::test]
fn finish_elevated_names_the_root_when_launchd_holds_it_after_a_delivered_kill() {
    crate::log_capture::install();
    let (mut child, writer) = bare_blocker();
    let pid = child.pid();
    let mark = crate::log_capture::mark();
    child.proc.script_over(|f| {
        f.signals([Ok(crate::signal::Sent::Delivered)])
            .reaps([crate::os_process::fake::ReapAnswer::Foreign(
                crate::os_process::child::Foreign::Orphaned,
            )])
    });

    let failure = crate::child::spawn::finish_elevated(child, failed_write()).expect_err("the spawn fails");
    let (_, fate, handed_back) = crate::test_child::expect_may_have_started_parts(failure.into(), writer);

    assert_eq!(fate, crate::error::ChildFate::Killed);
    assert!(handed_back.is_none());
    let clause = format!("child {pid}: not ours to reap (launchd");
    let warns = warns_since(mark, "");
    assert_eq!(warns.len(), 1, "{warns:?}");
    assert!(warns[0].contains(&clause), "{warns:?}");
}

/// A failed spawn's cleanup whose reap fails after a delivered kill: the root is not shown
/// collected, so it is handed back and the handle is disarmed, and the handle's drop does not retry.
///
/// Mutant: the cleanup leaves the handle armed and drops the root (a retry that fails leaks it).
#[skuld::test]
fn finish_elevated_hands_back_a_root_whose_reap_failed_after_a_delivered_kill() {
    crate::log_capture::install();
    let (mut child, writer) = bare_blocker();
    let teardowns = crate::child::owned::seams::record_root_teardowns();
    let mark = crate::log_capture::mark();
    // The kill is scripted as delivered and sends nothing: the root exits when released, below.
    let fake = child.proc.script_over(|f| {
        f.signals([Ok(crate::signal::Sent::Delivered)])
            .reaps([crate::os_process::fake::ReapAnswer::Err(std::io::ErrorKind::Other)])
    });

    let failure = crate::child::spawn::finish_elevated(child, failed_write()).expect_err("the spawn fails");
    let (_, fate, handed_back) = crate::test_child::expect_handed_back(failure.into(), writer);

    assert_eq!(fate, crate::error::ChildFate::Killed);
    assert_eq!(
        teardowns.count(),
        1,
        "the cleanup's teardown alone: the handle's drop does not retry"
    );
    assert_eq!(fake.signal_calls().len(), 1, "the cleanup's kill alone");
    let warns = warns_since(mark, "");
    assert_eq!(warns.len(), 1, "{warns:?}");
    assert!(
        warns[0].contains(": the wait failed: ") && warns[0].ends_with("handed back to the caller in the error"),
        "{warns:?}"
    );
    let status = handed_back.wait();
    assert!(status.success(), "the root exits on EOF: {status:?}");
}

/// A child in a stand-in cgroup leaf whose first `cgroup.kill` write fails (a write to a directory),
/// with the write end of its stdin, the leaf's path and its `cgroup.kill`. The root is not in the leaf,
/// and the leaf's own `Drop` is disarmed, so only the handle's teardown writes the kill. The directory
/// is returned to outlive them.
#[cfg(target_os = "linux")]
fn child_in_a_leaf_whose_kill_fails() -> (
    crate::Child,
    crate::PipeWriter,
    std::path::PathBuf,
    std::path::PathBuf,
    tempfile::TempDir,
) {
    let dir = tempfile::tempdir().expect("tempdir");
    let leaf_path = dir.path().join("cosca-retry-leaf");
    std::fs::create_dir(&leaf_path).expect("create the leaf");
    std::fs::write(leaf_path.join("occupant"), "").expect("keep the leaf unremovable");
    let kill_file = leaf_path.join("cgroup.kill");
    std::fs::create_dir(&kill_file).expect("make cgroup.kill a directory");
    let (stdin, writer) = crate::test_child::held_writer_stdin();
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.args(crate::test_child::BLOCKER_ARGV.iter().copied());
    cmd.stdin(stdin).expect("set stdin");
    let mut child = crate::child::spawn::spawn_uncommitted(
        &mut cmd,
        crate::child::spawn::policy::SpawnPolicy::SYNC,
        crate::identity::HostKernel,
    )
    .expect("spawn");
    child.tree = crate::containment::Tree::contained(crate::containment::Mechanism::Cgroup(
        crate::containment::cgroup::test_support::entered_leaf_at(leaf_path.clone()),
    ));
    child.tree.disarm().expect("disarm");
    (child, writer, leaf_path, kill_file, dir)
}

/// A tree kill skipped because the root's state is unknown, and a root whose kill is refused and
/// which is handed back: nothing killed the tree, and the error's cleanup says so. The tree is a
/// process group named by the root's number, which an unknown root skips where the root's pidfd
/// cannot name it (below Linux 6.9, refused here). A `TreeWalk` does not skip on Linux: its walk
/// proves its root itself.
///
/// Linux only: a macOS root holds its fd marker whatever the mode, and the skipped kill still sweeps
/// the marker's holders by identity, so the root is dead before its refused kill and nothing is
/// handed back.
///
/// Mutant: a skip settles as `Ok` and adds nothing to the cleanup.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_skipped_tree_kill_is_in_the_cleanup_when_the_root_is_handed_back() {
    crate::log_capture::install();
    let (mut child, writer) = contained_blocker(ContainMode::Session, crate::test_child::spawn_without_group_signal);
    child.proc.script_over(|f| {
        f.peeks([Err(std::io::Error::other("forced peek failure"))])
            .signals([refused()])
    });

    let failure = crate::child::spawn::finish_elevated(child, failed_write()).expect_err("the spawn fails");
    let error = crate::error::Error::from(failure);
    let cleanup = crate::test_child::cleanup_of(&error);
    let (_, _, handed_back) = crate::test_child::expect_handed_back(error, writer);

    assert!(
        cleanup.iter().any(|failure| matches!(
            &**failure,
            crate::error::Error::Unassessable { detail, .. } if detail.contains("process group")
        )),
        "nothing killed the tree: {cleanup:?}"
    );
    handed_back.wait();
}

/// A drop that skipped the tree kill (the root's state is unknown) has not killed the tree, so it
/// does not mark it.
///
/// Mutant: `settle` marks the tree killed for a kill that was skipped.
#[skuld::test]
fn a_teardown_that_skipped_the_tree_kill_does_not_mark_the_tree_killed() {
    crate::log_capture::install();
    let (mut child, writer) = contained_blocker(ContainMode::Session, crate::test_child::spawn_without_group_signal);
    child
        .proc
        .script_over(|f| f.peeks([Err(std::io::Error::other("forced peek failure"))]));

    let torn = child.tear_down(
        crate::containment::dispatch::TeardownCaller::FailedRun,
        crate::child::owned::teardown::Disposition::Leave,
    );

    assert!(
        matches!(
            torn.fate,
            crate::error::ChildFate::Reaped | crate::error::ChildFate::Killed | crate::error::ChildFate::Gone
        ),
        "{:?}",
        torn.fate
    );
    assert!(!child.tree.is_killed(), "a skipped kill does not mark the tree killed");
    drop(writer);
}

/// A handle that could not say, when the root's number shows it reaped: the doubt is not dropped
/// silently. The `debug` record names the caller and the handle's error.
///
/// Mutant: `DropView::read` discards the handle's `Unknown` once the number shows the reap.
#[skuld::test]
fn a_handle_that_could_not_say_is_logged_when_the_number_shows_the_reap() {
    crate::log_capture::install();
    let (mut child, _writer) = contained_blocker(ContainMode::Session, crate::Command::spawn);
    let mark = crate::log_capture::mark();
    let fake = child.proc.script_over(|f| {
        f.peeks([Err(std::io::Error::other("handle doubt 6e2"))])
            .number_reads([(
                crate::identity::Resolved::Gone,
                crate::identity::UnknownCause::default(),
            )])
    });

    let view = crate::containment::DropView::read(
        crate::containment::dispatch::TeardownCaller::FailedRun,
        child.pid(),
        child.id,
        &child.proc,
        &child.tree,
    );

    fake.assert_peeks_exhausted();
    fake.assert_number_reads_exhausted();
    assert!(matches!(view.root, crate::signal::RootState::Reaped), "{:?}", view.root);
    let records = crate::log_capture::records_since_on_current_thread(mark, "handle doubt 6e2");
    assert_eq!(records.len(), 1, "{records:?}");
    assert!(
        records[0].0 == log::Level::Debug && records[0].1.starts_with("teardown after a failed run:"),
        "{records:?}"
    );
}

/// A drop that can read neither the handle nor the root's number says why the number could not be
/// read, when the read knows: the `debug` line carries the failed call's error.
///
/// Mutant: `DropView::read` keeps the read's `Unknown` and drops its cause.
#[cfg(target_os = "linux")]
#[skuld::test]
fn an_unreadable_number_is_logged_with_why() {
    crate::log_capture::install();
    let (mut child, _writer) = contained_blocker(ContainMode::Session, crate::Command::spawn);
    let mark = crate::log_capture::mark();
    let unread = crate::test_support::emfile_number_read(child.pid());
    let fake = child.proc.script_over(|f| {
        f.peeks([Err(std::io::Error::other("handle doubt 8c3"))])
            .number_reads([unread])
    });

    let _view = crate::containment::DropView::read(
        crate::containment::dispatch::TeardownCaller::Drop,
        child.pid(),
        child.id,
        &child.proc,
        &child.tree,
    );

    fake.assert_peeks_exhausted();
    fake.assert_number_reads_exhausted();
    let records = crate::log_capture::records_since_on_current_thread(mark, "could not be read either");
    assert_eq!(records.len(), 1, "{records:?}");
    let emfile = std::io::Error::from_raw_os_error(libc::EMFILE).to_string();
    assert!(records[0].1.contains(&emfile), "{records:?} lacks {emfile}");
}

/// The kill decides on the look the report is worded from: a handle that could not say, whose
/// number shows the reap, is `Reaped` to the mechanism too, not the handle's raw `Unknown`.
///
/// Mutant: `DropView::look` answers the handle's own state, before the number's evidence.
#[skuld::test]
fn the_look_a_kill_decides_on_is_the_one_the_report_is_worded_from() {
    let (mut child, _writer) = contained_blocker(ContainMode::Session, crate::Command::spawn);
    let fake = child.proc.script_over(|f| {
        f.peeks([Err(std::io::Error::other("handle doubt 7a1"))])
            .number_reads([(
                crate::identity::Resolved::Gone,
                crate::identity::UnknownCause::default(),
            )])
    });

    let view = crate::containment::DropView::read(
        crate::containment::dispatch::TeardownCaller::Drop,
        child.pid(),
        child.id,
        &child.proc,
        &child.tree,
    );

    fake.assert_peeks_exhausted();
    fake.assert_number_reads_exhausted();
    assert!(view.leaves_root_alone());
    assert!(
        matches!(view.look(), crate::signal::RootState::Reaped),
        "{:?}",
        view.look()
    );
}

/// A trusted root's number is never untrusted, so nothing asks why: the answer would be a lie. A
/// debug build asserts it.
///
/// Mutant: the `Trusted` arm answers "already reaped".
#[cfg(debug_assertions)] // the contract is a debug assertion: release has none to trigger
#[skuld::test]
fn asking_why_a_trusted_root_is_untrusted_is_a_contract_breach() {
    let view = crate::containment::DropView {
        caller: crate::containment::dispatch::TeardownCaller::Drop,
        root_pid: 1,
        root: crate::signal::RootState::Unreaped,
        tree_killed: false,
    };

    let asked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| view.why_number_untrusted()));

    assert!(asked.is_err(), "a trusted root has no untrusted number to explain");
}
