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
/// and the failed reap are one event, so one warn that names both.
///
/// Mutant: the failed reap warns on its own, besides the unknown state's.
#[skuld::test]
fn finish_elevated_with_an_unknown_root_and_a_failed_reap_warns_once() {
    crate::log_capture::install();
    let _recorder = crate::containment::unix::fault::record_kill_group();
    let (mut child, writer) = contained_blocker(ContainMode::Session, crate::Command::spawn);
    let pid = child.pid();
    // Released once the cleanup's root kill returned, before its reap (the forced failure comes
    // after the reap, which records nothing): the root must be a zombie that died of `SIGKILL`.
    let _released = crate::child::spawn::fault::set_between_kill_and_wait(move || {
        drop(writer);
        crate::test_child::assert_zombie_sigkilled("the root", pid);
    });
    let mark = crate::log_capture::mark();
    let fake = child
        .proc
        .script_over(|f| f.peeks([Err(std::io::Error::other("forced peek failure"))]));
    crate::child::spawn::fault::set_force_reap_failure("cosca-unknown-reap-9d1c");

    let err = crate::child::spawn::finish_elevated(child, failed_write()).expect_err("the spawn fails");

    fake.assert_peeks_exhausted();
    assert!(
        crate::child::spawn::fault::take_force_reap_failure().is_none(),
        "the cleanup consumed the forced failure"
    );
    let warns = warns_since(mark, "");
    assert_eq!(warns.len(), 1, "{warns:?} ({err:?})");
    assert!(
        warns[0].starts_with("finish_elevated:")
            && warns[0].contains("RootState::Unknown")
            && warns[0].contains(&format!("the elevated child pid {pid}: the wait failed")),
        "{warns:?}"
    );
}

/// A failed spawn's cleanup on a `TreeWalk` child whose walk left only the root: the cleanup's own
/// kill of the root ends it, but the walk saw the root running, so the tree is not vouched for. The
/// cleanup says so once, in the error and the warn, and disarms the handle, so its drop does not say
/// it again. A walk that left a descendant is a failed kill: reported, and the handle stays armed to
/// try again. Not on macOS, where `TreeWalk` mode is an fd marker.
///
/// Mutants: the cleanup reports the walk's error before the root's kill; the handle stays armed over
/// an unvouched tree (its drop warns again).
#[cfg(target_os = "linux")]
#[skuld::test]
fn finish_elevated_reports_a_walk_that_left_only_the_root_as_unvouched_once() {
    use crate::containment::treewalk::fault::LeftBehind;
    crate::log_capture::install();
    for (left, failed) in [(LeftBehind::Root, false), (LeftBehind::Descendant, true)] {
        let (child, writer) = crate::test_child::held_treewalk_blocker_leaving(left);
        let mark = crate::log_capture::mark();
        let drop_looks = crate::graceful_hooks::watch_for_a_second_look();

        let failure = crate::child::spawn::finish_elevated(child, failed_write()).expect_err("the spawn fails");
        let error = crate::error::Error::from(failure);
        // A walk that left a descendant failed: its members are the cleanup. One that left only the
        // root is no failure, and has none.
        let cleanup = matches!(&error, crate::error::Error::MayHaveStarted { cleanup: Some(_), .. });
        assert_eq!(cleanup, failed, "{left:?}: {error:?}");
        if failed {
            let cleanup = crate::test_child::cleanup_of(&error);
            assert!(
                matches!(&**cleanup.first(), crate::error::Error::MembersLeft { .. }),
                "{left:?}: {cleanup:?}"
            );
        }
        let detail = crate::test_child::detail_of(&error);
        let (_, fate, _) = crate::test_child::expect_may_have_started_parts(error, writer);

        assert!(fate.not_running(), "{left:?}: {fate:?}");
        // A failed kill leaves the handle armed to try again: the look at the tree when it drops is the
        // armed drop's first act, whatever it then logs. No tree kill is made early over an unvouched tree.
        assert_eq!(drop_looks.seen(), failed, "{left:?}: armed only over a failed kill");
        assert!(detail.starts_with("the elevated child"), "{left:?}: {detail}");
        assert!(
            !detail.contains("its contained tree could not be killed"),
            "{left:?}: {detail}"
        );
        assert_eq!(
            detail.contains("could not be vouched for"),
            !failed,
            "{left:?}: {detail}"
        );
        let warns = warns_since(mark, "");
        let finish_elevated: Vec<_> = warns
            .iter()
            .filter(|warn| warn.starts_with("finish_elevated:"))
            .collect();
        assert_eq!(finish_elevated.len(), 1, "{left:?}: {warns:?}");
        // The cleanup's one warn, and no drop's after it.
        let unvouched = warns
            .iter()
            .filter(|warn| warn.contains("could not be vouched for"))
            .count();
        assert_eq!(unvouched, usize::from(!failed), "{left:?}: {warns:?}");
    }
}

/// A failed spawn's cleanup that hands the root back (its exit was not collected) over a walk that
/// left only the root: an unvouched tree is not a failed kill, so the cleanup makes no early tree
/// kill over it, says once that the tree could not be vouched for, and the handle is disarmed.
///
/// Mutants: the cleanup makes the drop's tree kill early over an unvouched tree and reports it
/// made early or failed too; the warn is not said, or said again by the drop.
#[cfg(target_os = "linux")]
#[skuld::test]
fn finish_elevated_makes_no_early_tree_kill_over_an_unvouched_tree_when_it_hands_the_root_back() {
    use crate::containment::treewalk::fault::LeftBehind;
    crate::log_capture::install();
    let (mut child, writer) = crate::test_child::held_treewalk_blocker_leaving(LeftBehind::Root);
    let teardowns = crate::child::owned::seams::record_root_teardowns();
    let mark = crate::log_capture::mark();
    let drop_looks = crate::graceful_hooks::watch_for_a_second_look();
    child.proc.script_over(|f| {
        f.signals([Ok(crate::signal::Sent::Delivered)])
            .reaps([crate::os_process::fake::ReapAnswer::Err(std::io::ErrorKind::Other)])
    });

    let failure = crate::child::spawn::finish_elevated(child, failed_write()).expect_err("the spawn fails");
    let error = crate::error::Error::from(failure);
    let detail = crate::test_child::detail_of(&error);
    let (_, _, handed_back) = crate::test_child::expect_handed_back(error, writer);

    assert!(detail.contains("could not be vouched for"), "{detail}");
    assert!(
        !detail.contains("made early") && !detail.contains("failed too"),
        "{detail}"
    );
    assert!(!drop_looks.seen(), "the handle is disarmed");
    assert_eq!(teardowns.count(), 0, "the handle is disarmed: its drop does not retry");
    let warns = warns_since(mark, "");
    let unvouched = warns
        .iter()
        .filter(|warn| warn.contains("could not be vouched for"))
        .count();
    assert_eq!(unvouched, 1, "{warns:?}");
    assert!(
        warns
            .iter()
            .all(|warn| !warn.contains("made early") && !warn.contains("failed too")),
        "{warns:?}"
    );
    handed_back.wait();
}

/// A failed spawn's cleanup whose first tree kill left the root running (its own kill of the root was
/// refused) and whose root was reaped by someone else before the drop's tree kill, made early: that
/// kill finds no root to walk, and the one report says what the first walk found, that it saw the
/// root running, not that "something" was left. The handle is disarmed (the root is handed back).
///
/// Mutants: the kind of the unvouched tree is not the latest fact (the root seen running), so the
/// early tree kill's text names an earlier kill's leftovers instead; the handle stays armed, so its
/// drop says it again.
#[cfg(target_os = "linux")]
#[skuld::test]
fn finish_elevated_names_the_root_the_first_walk_saw_running_when_the_early_tree_kill_finds_it_gone() {
    use crate::containment::treewalk::fault::LeftBehind;
    crate::log_capture::install();
    let (mut child, writer) = crate::test_child::held_treewalk_blocker_leaving(LeftBehind::Root);
    let teardowns = crate::child::owned::seams::record_root_teardowns();
    let mark = crate::log_capture::mark();
    // The walk's send of the root's kill goes through this handle: it is answered first, and the
    // cleanup's own kill is the refused one.
    child.proc.script_over(|f| {
        f.signals([Ok(crate::signal::Sent::Delivered), refused()])
            .reaps([crate::os_process::fake::ReapAnswer::Err(std::io::ErrorKind::Other)])
    });
    // The first walk killed the root (its scripted send does not, so the root is ended here): someone
    // else reaps it before the early tree kill, which finds no root.
    let pid = child.pid();
    let _reaped = crate::child::spawn::fault::set_between_kill_and_wait(move || {
        // SAFETY: `pid` is this test's own child, not yet reaped.
        let killed = unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
        assert_eq!(killed, 0, "{}", std::io::Error::last_os_error());
        crate::test_child::wait_until_zombie(pid);
        let mut status = 0;
        // SAFETY: `pid` is this test's own zombie child.
        let reaped = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) };
        assert_eq!(reaped, pid as libc::pid_t, "{}", std::io::Error::last_os_error());
    });

    let failure = crate::child::spawn::finish_elevated(child, failed_write()).expect_err("the spawn fails");
    let error = crate::error::Error::from(failure);
    let cleanup = crate::test_child::cleanup_of(&error);
    let detail = crate::test_child::detail_of(&error);
    let (_, _, handed_back) = crate::test_child::expect_handed_back(error, writer);

    assert!(
        detail.starts_with("the elevated child could not be terminated"),
        "{detail}"
    );
    assert!(
        !detail.contains("its contained tree could not be killed") && !detail.contains("failed too"),
        "{detail}"
    );
    let found = "the root an earlier walk found running is gone";
    assert!(!detail.contains(found), "{detail}");
    assert!(
        cleanup
            .iter()
            .any(|failure| crate::error::said(&**failure).contains(found)),
        "the early tree kill's answer: {cleanup:?}"
    );
    assert!(!detail.contains("left something running"), "{detail}");
    assert_eq!(teardowns.count(), 0, "the handle is disarmed: its drop does not retry");
    let warns = warns_since(mark, "");
    let tree: Vec<_> = warns
        .iter()
        .filter(|warn| warn.starts_with("finish_elevated:"))
        .collect();
    assert_eq!(tree.len(), 1, "{warns:?}");
    assert!(tree[0].contains(found), "{warns:?}");
    // The root was reaped above, so there is nothing for the handed-back child to wait for.
    drop(handed_back);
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

/// A failed spawn's cleanup whose first tree kill left a member that refuses the kill, whose root
/// kill ended the root without collecting its exit (so it is handed back and the drop's tree kill is
/// made early), and whose early tree kill finds the member gone but its walk leaves the root, whose
/// own end the cleanup saw: the early tree kill ends unvouched, not failed. The cleanup's one report
/// says what the first attempt left and that the early tree kill could not vouch for the tree. Needs
/// the `setuid` group: the member is a setuid-root helper.
///
/// Mutant: an early tree kill that ends unvouched is dropped from the report (as a skipped one is).
#[cfg(target_os = "linux")]
#[skuld::test]
fn finish_elevated_reports_an_early_tree_kill_that_ends_unvouched_after_a_member_refused_the_first_kill(
    #[fixture(setuid)] _group: &Group,
) {
    use crate::containment::treewalk::fault::{force_incomplete_once, LeftBehind};
    crate::log_capture::install();
    let (mut child, writer) = crate::test_privilege::root_over_setuid_blockers(1, |cmd| {
        cmd.contain_with(ContainMode::TreeWalk);
    });
    let pid = child.pid();
    let member: u32 = std::fs::read_to_string(format!("/proc/{pid}/task/{pid}/children"))
        .expect("the root lists its children")
        .trim()
        .parse()
        .expect("the root has the one child");
    let teardowns = crate::child::owned::seams::record_root_teardowns();
    let mark = crate::log_capture::mark();
    child.proc.script_over(|f| {
        f.signals([Ok(crate::signal::Sent::Delivered)])
            .reaps([crate::os_process::fake::ReapAnswer::Err(std::io::ErrorKind::Other)])
    });
    // The first walk killed the root and was refused by the member. Let the member exit, and wait until
    // nothing names it, and make the early tree kill's walk leave the root, before that kill.
    let _released = crate::child::spawn::fault::set_between_kill_and_wait(move || {
        drop(writer);
        while std::path::Path::new(&format!("/proc/{member}")).exists() {
            std::thread::yield_now();
        }
        force_incomplete_once(LeftBehind::Root);
    });

    let failure = crate::child::spawn::finish_elevated(child, failed_write()).expect_err("the spawn fails");
    let error = crate::error::Error::from(failure);
    let detail = crate::test_child::detail_of(&error);
    let (_, _, handed_back) = crate::test_child::expect_handed_back(error, ());

    assert!(!detail.contains("its contained tree could not be killed"), "{detail}");
    assert!(
        detail.contains("; on the drop's tree kill, made early, ") && detail.contains("could not be vouched for"),
        "the early tree kill's answer: {detail}"
    );
    assert!(!detail.contains("failed too"), "{detail}");
    assert_eq!(teardowns.count(), 0, "the handle is disarmed: its drop does not retry");
    let warns = warns_since(mark, "");
    let tree: Vec<_> = warns
        .iter()
        .filter(|warn| warn.starts_with("finish_elevated:"))
        .collect();
    assert_eq!(tree.len(), 1, "{warns:?}");
    assert!(
        tree[0].contains("; on the drop's tree kill, made early, ") && tree[0].contains("could not be vouched for"),
        "{warns:?}"
    );
    handed_back.wait();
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
    assert_eq!(teardowns.count(), 0, "the handle is disarmed: its drop does not retry");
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
    assert_eq!(teardowns.count(), 0, "the handle is disarmed: its drop does not retry");
    let status = handed_back.wait();
    assert!(status.success(), "the root exits on EOF: {status:?}");
}

/// A root whose kill was refused and whose look failed: the look's failure is in the cleanup's one
/// warn and in the error's detail, as the refusal is.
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
    let said = crate::test_child::detail_of(&error);
    let (_, _, handed_back) = crate::test_child::expect_handed_back(error, writer);

    let failed_look = std::io::Error::from(std::io::ErrorKind::Other).to_string();
    let warns = warns_since(mark, "");
    assert_eq!(warns.len(), 1, "{warns:?}");
    assert!(
        warns[0].contains(&format!("the wait failed: {}", crate::error::io_said(&failed_look))),
        "{warns:?}"
    );
    assert!(said.contains("the wait failed"), "{said}");
    assert!(!said.contains(&failed_look) && !said.contains(&refusal()), "{said}");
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
        (2, 1),
        "the walk's kill of the root and the root's own, and the one look of the wait for it"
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
    assert_eq!(teardowns.count(), 0, "the handle is disarmed: its drop does not retry");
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
/// handed back, `debug` says so, and the refusal stays in the debug line and in the error.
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
    let detail = crate::test_child::detail_of(&error);
    let (_, fate, handed_back) = crate::test_child::expect_may_have_started_parts(error, writer);

    assert_eq!(fate, crate::error::ChildFate::Gone);
    assert!(handed_back.is_none());
    assert_eq!(warns_since(mark, ""), Vec::<String>::new());
    assert!(
        detail.contains("could not be terminated: reaped by someone else"),
        "{detail}"
    );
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
/// warn and the error's note both say it is not ours to reap, and both keep the refusal.
///
/// Mutants: the launchd line replaces the refusal in the warn; or in the error's note.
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
    let detail = crate::test_child::detail_of(&error);
    let (_, fate, handed_back) = crate::test_child::expect_may_have_started_parts(error, writer);

    assert_eq!(fate, crate::error::ChildFate::Gone);
    assert!(handed_back.is_none());
    assert_eq!(
        crate::error::first_os_code(&**cleanup.first()),
        Some(libc::EPERM),
        "{cleanup:?}"
    );
    let clause = "could not be terminated: not ours to reap (launchd";
    let reported = format!(
        "could not be terminated ({}): not ours to reap (launchd",
        crate::error::io_said(refusal())
    );
    let warns = warns_since(mark, "");
    assert_eq!(warns.len(), 1, "{warns:?}");
    assert!(warns[0].contains(&reported), "{warns:?}");
    assert!(detail.contains(clause), "{detail}");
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
    let error = crate::error::Error::from(failure);
    let detail = crate::test_child::detail_of(&error);
    let (_, fate, handed_back) = crate::test_child::expect_may_have_started_parts(error, writer);

    assert_eq!(fate, crate::error::ChildFate::Killed);
    assert!(handed_back.is_none());
    let clause = format!("the elevated child pid {pid}: not ours to reap (launchd");
    let warns = warns_since(mark, "");
    assert_eq!(warns.len(), 1, "{warns:?}");
    assert!(warns[0].contains(&clause), "{warns:?}");
    assert!(detail.contains(&clause), "{detail}");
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
    assert_eq!(teardowns.count(), 0, "the handle is disarmed: its drop does not retry");
    assert_eq!(fake.signal_calls().len(), 1, "the cleanup's kill alone");
    let warns = warns_since(mark, "");
    assert_eq!(warns.len(), 1, "{warns:?}");
    assert!(
        warns[0].contains("the elevated child pid")
            && warns[0].contains(": the wait failed: ")
            && warns[0].ends_with("handed back to the caller in the error"),
        "{warns:?}"
    );
    let status = handed_back.wait();
    assert!(status.success(), "the root exits on EOF: {status:?}");
}

/// A child in a stand-in cgroup leaf whose first `cgroup.kill` write fails (a write to a directory),
/// with the write end of its stdin, the leaf's path and its `cgroup.kill`. The leaf's own `Drop` is
/// disarmed, so only the handle's drop may make the tree kill again. The directory is returned to outlive them.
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

/// A tree kill that fails in a cleanup that then kills the root: the tree is not settled, so the
/// handle stays armed, and its drop writes the kill again. The drop's kill fails again with what the
/// cleanup already warned of, so the drop's record is `debug`, and the cleanup's is the one warn.
///
/// Mutant: the drop's report warns again of what the cleanup warned of.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_retry_that_only_repeats_the_cleanups_warn_is_debug() {
    use crate::child::spawn::fault;

    crate::log_capture::install();
    let (child, writer, leaf_path, _kill_file, _dir) = child_in_a_leaf_whose_kill_fails();
    // The root is released once killed: a kill that sent nothing exits 0.
    let reaps = fault::record_teardown_reaps();
    let _hook = fault::set_between_kill_and_wait(move || drop(writer));
    let mark = crate::log_capture::mark();

    let err = crate::child::spawn::finish_elevated(child, failed_write()).expect_err("the spawn fails");
    drop(err);

    reaps.assert_killed();
    let marker = crate::child::spawn::teardown_warn_marker(&leaf_path);
    assert_eq!(
        crate::log_capture::levels_since(mark, &marker),
        [log::Level::Warn],
        "the cleanup's warn is the only one"
    );
    let drop_records = crate::log_capture::records_since_on_current_thread(mark, "Child::drop:");
    assert!(
        drop_records
            .iter()
            .any(|(level, text)| *level == log::Level::Debug && text.contains("contained-tree teardown")),
        "the drop made its tree kill and said so at debug: {drop_records:?}"
    );
}

/// A tree kill that fails once, in a cleanup that then kills the root: the tree is not settled, so
/// the handle stays armed and its drop writes the kill again, now that it can succeed. The failed
/// kill is the one warn.
///
/// Mutant: the cleanup disarms the handle whatever became of the tree.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_failed_tree_kill_is_followed_by_the_drops_own_tree_kill() {
    use crate::child::spawn::fault;

    crate::log_capture::install();
    let (child, writer, leaf_path, kill_file, _dir) = child_in_a_leaf_whose_kill_fails();
    // The failure ends once the root is killed: the drop's tree kill finds a file it can write. The
    // root is released there too: a kill that sent nothing exits 0.
    let reaps = fault::record_teardown_reaps();
    let healed = kill_file.clone();
    let _hook = fault::set_between_kill_and_wait(move || {
        std::fs::remove_dir(&healed).expect("remove the directory");
        std::fs::write(&healed, b"").expect("create cgroup.kill");
        drop(writer);
    });
    let mark = crate::log_capture::mark();

    let err = crate::child::spawn::finish_elevated(child, failed_write()).expect_err("the spawn fails");

    assert_eq!(
        std::fs::read(&kill_file).expect("read cgroup.kill"),
        crate::containment::cgroup::KILL_PAYLOAD,
        "the handle's drop must make its tree kill ({err:?})"
    );
    assert_eq!(
        crate::log_capture::levels_since(mark, &crate::child::spawn::teardown_warn_marker(&leaf_path)),
        [log::Level::Warn],
        "the failed kill is reported once, and the drop's tree kill adds nothing"
    );
    reaps.assert_killed();
}

/// A tree kill that fails in a cleanup whose root kill is refused: the root is handed back and the
/// handle disarmed, so no drop makes the tree kill. The cleanup makes the drop's tree kill, early,
/// before it hands the root back.
///
/// Mutant: the cleanup hands the root back without making the drop's tree kill after a failed one.
#[cfg(target_os = "linux")]
#[skuld::test]
fn the_drops_tree_kill_is_made_early_when_a_failed_one_precedes_a_handed_back_root() {
    use crate::child::spawn::fault;

    crate::log_capture::install();
    let (mut child, writer, _leaf_path, kill_file, _dir) = child_in_a_leaf_whose_kill_fails();
    child.proc.script_over(|f| f.signals([refused()]));
    // The failure ends once the root's kill is refused: the early tree kill finds a file it can write.
    let healed = kill_file.clone();
    let _hook = fault::set_between_kill_and_wait(move || {
        std::fs::remove_dir(&healed).expect("remove the directory");
        std::fs::write(&healed, b"").expect("create cgroup.kill");
    });

    let failure = crate::child::spawn::finish_elevated(child, failed_write()).expect_err("the spawn fails");
    let (_, fate, handed_back) = crate::test_child::expect_handed_back(failure.into(), writer);

    assert!(matches!(fate, crate::error::ChildFate::Running { .. }), "{fate:?}");
    assert_eq!(
        std::fs::read(&kill_file).expect("read cgroup.kill"),
        crate::containment::cgroup::KILL_PAYLOAD,
        "the cleanup must make the drop's tree kill"
    );
    handed_back.wait();
}

/// The drop's tree kill, made early, that killed the tree is not reported as a failed teardown: the
/// one warn says the early kill was needed and names the first failure, and the error does not say
/// the tree was not killed.
///
/// Mutant: the warn keeps the first failure's text, or the error keeps its note.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_tree_kill_that_worked_when_made_early_is_reported_as_such_not_as_a_failure() {
    use crate::child::spawn::fault;

    crate::log_capture::install();
    let (mut child, writer, leaf_path, kill_file, _dir) = child_in_a_leaf_whose_kill_fails();
    child.proc.script_over(|f| f.signals([refused()]));
    let healed = kill_file.clone();
    let _hook = fault::set_between_kill_and_wait(move || {
        std::fs::remove_dir(&healed).expect("remove the directory");
        std::fs::write(&healed, b"").expect("create cgroup.kill");
    });
    let mark = crate::log_capture::mark();

    let failure = crate::child::spawn::finish_elevated(child, failed_write()).expect_err("the spawn fails");
    let error = crate::error::Error::from(failure);
    let detail = crate::test_child::detail_of(&error);
    let (_, _, handed_back) = crate::test_child::expect_handed_back(error, writer);

    let first = std::io::Error::from_raw_os_error(libc::EISDIR).to_string();
    let warns = warns_since(mark, "");
    let warn = warns
        .iter()
        .find(|warn| warn.contains(&leaf_path.display().to_string()))
        .unwrap_or_else(|| panic!("no warn names the tree: {warns:?}"));
    assert!(
        warn.contains("needed the drop's tree kill, made early") && warn.contains(&first),
        "the warn says the early tree kill was needed, after: {first}: {warn}"
    );
    assert!(
        !warn.contains(crate::child::spawn::TREE_TEARDOWN_WARN),
        "the tree was killed: {warn}"
    );
    assert!(
        detail.starts_with("the elevated child could not be terminated") && !detail.contains("could not be killed"),
        "the error blames no tree: {detail}"
    );
    handed_back.wait();
}

/// The drop's tree kill, made early, that fails too puts its error in the one warn and in the error,
/// after the first's.
///
/// Mutant: the early kill's error is dropped.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_tree_kill_that_failed_when_made_early_too_names_both_failures() {
    crate::log_capture::install();
    let (mut child, writer, leaf_path, _kill_file, _dir) = child_in_a_leaf_whose_kill_fails();
    child.proc.script_over(|f| f.signals([refused()]));
    // The first write fails with `EIO`, the early tree kill's with `EISDIR` (`cgroup.kill` is a
    // directory).
    let _first = crate::containment::cgroup::fault::fail_next_kill_write();
    let mark = crate::log_capture::mark();

    let failure = crate::child::spawn::finish_elevated(child, failed_write()).expect_err("the spawn fails");
    let error = crate::error::Error::from(failure);
    let cleanup = crate::test_child::cleanup_of(&error);
    let detail = crate::test_child::detail_of(&error);
    let (_, _, handed_back) = crate::test_child::expect_handed_back(error, writer);

    let first = std::io::Error::from_raw_os_error(libc::EIO).to_string();
    let early = std::io::Error::from_raw_os_error(libc::EISDIR).to_string();
    let warns = warns_since(mark, "");
    let warn = warns
        .iter()
        .find(|warn| warn.contains(&leaf_path.display().to_string()))
        .unwrap_or_else(|| panic!("no warn names the tree: {warns:?}"));
    // The warn says the early kill through `Report`. A failed `cgroup.kill` is a `Containment`
    // over the OS error, which `Report` prints whole.
    let report = format!(
        "the drop's tree kill, made early, failed too (process containment failed: the kernel refused the \
         write of {}/cgroup.kill: {})",
        leaf_path.display(),
        crate::error::io_said(&early)
    );
    assert!(
        detail.starts_with("the elevated child could not be terminated"),
        "{detail}"
    );
    assert!(
        !detail.contains("failed too") && !detail.contains("its contained tree could not be killed"),
        "{detail}"
    );
    assert!(
        !detail.contains(&first) && !detail.contains(&early),
        "a failure is in the text: {detail}"
    );
    let codes: Vec<_> = cleanup
        .iter()
        .map(|failure| crate::error::first_os_code(&**failure))
        .collect();
    assert_eq!(
        codes,
        [Some(libc::EIO), Some(libc::EPERM), Some(libc::EISDIR)],
        "the first tree kill's failure, the root's refusal, the early one's: {cleanup:?}"
    );
    assert!(warn.contains(&first), "the first failure: {warn}");
    assert!(warn.contains(&report), "the early kill's Report: {warn}");
    handed_back.wait();
}

/// A tree kill skipped because the root's state is unknown, and a root whose kill is refused and
/// which is handed back: the early tree kill skips again and kills nothing, so the error still says
/// the tree was not killed. The tree is a process group named by the root's number, which an unknown
/// root skips where the root's pidfd cannot name it (below Linux 6.9, refused here). A `TreeWalk` does
/// not skip on Linux: its walk proves its root itself.
///
/// Linux only: a macOS root holds its fd marker whatever the mode, and the skipped kill still sweeps
/// the marker's holders by identity, so the root is dead before its refused kill and nothing is
/// handed back.
///
/// Mutant: the early kill's `Ok` clears the note whether or not it killed the tree.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_skipped_tree_kill_keeps_its_note_when_the_root_is_handed_back() {
    crate::log_capture::install();
    let (mut child, writer) = contained_blocker(ContainMode::Session, crate::test_child::spawn_without_group_signal);
    child.proc.script_over(|f| {
        f.peeks([Err(std::io::Error::other("forced peek failure"))])
            .signals([refused()])
    });

    let failure = crate::child::spawn::finish_elevated(child, failed_write()).expect_err("the spawn fails");
    let error = crate::error::Error::from(failure);
    let detail = crate::test_child::detail_of(&error);
    let (_, _, handed_back) = crate::test_child::expect_handed_back(error, writer);

    assert!(
        detail.contains("its contained tree was not killed"),
        "nothing killed the tree: {detail}"
    );
    handed_back.wait();
}

/// A tree kill skipped because the root's state is unknown has not killed the tree: a failed spawn's
/// cleanup leaves the handle armed, so its drop tries again. A killed root does not change that.
///
/// Mutant: a skipped kill marks the tree killed, which disarms the handle.
#[skuld::test]
fn finish_elevated_leaves_the_handle_armed_after_a_skipped_tree_kill() {
    crate::log_capture::install();
    let (mut child, writer) = contained_blocker(ContainMode::Session, crate::test_child::spawn_without_group_signal);
    child
        .proc
        .script_over(|f| f.peeks([Err(std::io::Error::other("forced peek failure"))]));
    let mark = crate::log_capture::mark();

    let failure = crate::child::spawn::finish_elevated(child, failed_write()).expect_err("the spawn fails");
    let error = crate::error::Error::from(failure);
    let detail = crate::test_child::detail_of(&error);
    let (_, _, _) = crate::test_child::expect_may_have_started_parts(error, writer);

    assert!(
        detail.contains("its contained tree was not killed"),
        "nothing killed the tree: {detail}"
    );
    // An armed handle's drop looks at the tree again, at `debug` at least; a disarmed one says nothing.
    let drops = crate::log_capture::records_since_on_current_thread(mark, "Child::drop:");
    assert!(!drops.is_empty(), "the handle was disarmed by a kill that did not run");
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

    assert!(torn.fate.not_running(), "{:?}", torn.fate);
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
