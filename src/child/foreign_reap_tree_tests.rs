//! `kill_tree` and `terminate_tree` of a group whose root was reaped behind its handle's back. Only
//! the handle can tell: the root's number names nothing, or (macOS) nothing the number shows to be
//! another process. The group recorders stand in for `killpg`.

use crate::containment::unix::fault::{record_kill_group, record_term_group};
use crate::log_capture::warns_since;
#[cfg(target_os = "linux")]
use crate::test_child::reaped_elsewhere::assert_one_untrusted_number_warn;
#[cfg(target_os = "linux")]
use crate::test_child::reaped_elsewhere::ROOT_KILLED_BY_PIDFD;
use crate::test_child::reaped_elsewhere::{assert_one_reaped_elsewhere_warn, foreign_reaped_group_root, session_cat};
use crate::test_groups::{stray_signal, Group};

/// Mutants: `killpg` sent; the decision taken on the number alone (it shows no recycle).
#[skuld::test]
fn kill_tree_after_a_foreign_reap_sends_no_killpg(#[fixture(stray_signal)] _stray: &Group) {
    crate::log_capture::install();
    let recorder = record_kill_group();
    let (child, pgid) = foreign_reaped_group_root(crate::test_child::spawn_without_group_signal);

    let mark = crate::log_capture::mark();
    let err = child
        .kill_tree()
        .expect_err("a group whose root was reaped elsewhere is not assessable");

    assert!(matches!(err, crate::error::Error::Unassessable { .. }), "{err:?}");
    assert_eq!(
        recorder.killed(),
        Vec::<i32>::new(),
        "no killpg by a reaped root's number"
    );
    assert_one_reaped_elsewhere_warn(mark, pgid);
}

/// The twin of [`kill_tree_after_a_foreign_reap_sends_no_killpg`]. Same mutants.
#[skuld::test]
fn terminate_tree_after_a_foreign_reap_sends_no_signal(#[fixture(stray_signal)] _stray: &Group) {
    crate::log_capture::install();
    let recorder = record_term_group();
    let (child, pgid) = foreign_reaped_group_root(crate::test_child::spawn_without_group_signal);

    let mark = crate::log_capture::mark();
    let err = child
        .terminate_tree()
        .expect_err("a group whose root was reaped elsewhere is not assessable");

    assert!(
        matches!(err.error(), crate::error::Error::Unassessable { .. }),
        "{err:?}"
    );
    assert_eq!(
        err.outcome(),
        crate::stop::SendOutcome::NotSent,
        "nothing names the tree, so nothing was sent"
    );
    assert_eq!(
        recorder.termed(),
        Vec::<i32>::new(),
        "no SIGTERM by a reaped root's number"
    );
    assert_one_reaped_elsewhere_warn(mark, pgid);
}

/// A root some other reaper reaped after this handle killed the tree: a later `kill_tree` answers `Ok`
/// and warns nothing. `Ok` is intended: the tree's state is stored, killed by this handle, so the call
/// sends nothing and has no reaped root's number to skip; and that kill caused the root's exit, so its
/// reap elsewhere leaves nothing to answer for.
///
/// Mutant: the later call kills the tree again, which skips the reaped root's group, fails and warns.
#[cfg(target_os = "linux")]
#[skuld::test]
fn kill_tree_after_a_kill_tree_and_a_foreign_reap_answers_ok_from_the_killed_tree() {
    use crate::test_child::reaped_elsewhere::reap_behind_status;
    crate::log_capture::install();
    let mut child = session_cat().spawn().expect("spawn");
    let stdin = child.stdin().expect("stdin pipe");
    child.kill_tree().expect("kill the tree");
    // Released only after the kill: a kill that never came ends the root with status 0.
    drop(stdin);
    crate::test_child::assert_killed("the session root", reap_behind_status(child.pid()));
    let mark = crate::log_capture::mark();

    child
        .kill_tree()
        .expect("a tree this handle killed is sent nothing, and its root's exit was that kill's");

    assert_eq!(warns_since(mark, ""), Vec::<String>::new(), "nothing was skipped");
}

/// A root whose own handle cannot say whether it was reaped: its pid may name another process, so
/// `kill_tree` sends no `killpg`, kills the root through its pidfd, which names it exactly, and
/// answers `Unassessable`. (macOS answers this earlier, through its untrusted-root path.)
///
/// Mutants: a `RootState::Unknown` root's group is signalled; the root is not killed through its
/// pidfd; the warn does not say it was.
#[cfg(target_os = "linux")]
#[skuld::test]
fn kill_tree_of_a_root_its_handle_cannot_read_kills_it_through_its_pidfd_alone() {
    use std::os::unix::process::ExitStatusExt as _;
    crate::log_capture::install();
    let recorder = record_kill_group();
    let mut child = crate::test_child::spawn_without_group_signal(&mut session_cat()).expect("spawn");
    let stdin = child.stdin().expect("stdin pipe");
    let pid = child.pid();

    let mark = crate::log_capture::mark();
    let sends = crate::send_log::Capture::start();
    let fake = child
        .proc
        .script_over(|f| f.peeks([Err(std::io::Error::other("forced peek failure"))]));
    let err = child
        .kill_tree()
        .expect_err("a group whose root nothing can answer for is not assessable");
    fake.assert_peeks_exhausted();

    assert!(matches!(err, crate::error::Error::Unassessable { .. }), "{err:?}");
    assert_eq!(
        recorder.killed(),
        Vec::<i32>::new(),
        "no killpg by a number that may name another process"
    );
    assert_eq!(
        sends.entries(),
        [(pid, crate::signal::Sig::Kill, crate::send_log::Via::Pidfd)],
        "the root is killed through its pidfd, and nothing else is sent"
    );
    assert_one_untrusted_number_warn(mark, pid);
    let warns = warns_since(mark, "");
    assert!(warns[0].contains(ROOT_KILLED_BY_PIDFD), "{warns:?}");
    drop(stdin);
    let status = child.wait().expect("reap the root");
    assert_eq!(status.signal(), Some(libc::SIGKILL), "the pidfd kill ended the root");
}

/// A drop ends and reaps a root whose handle cannot say whether it was reaped, whichever of the drop's reads of it
/// failed. Before the group's send, in the look or in the check right before it, nothing goes by the group's
/// number before the root's own kill, and the one warn says what was not sent. After it, the root is settled by its
/// group, and there is nothing to warn of.
///
/// Linux skips the whole kill for either read, and words both alike. A macOS marker that fails the look skips its walk
/// from the root's pid too; one that fails the check has walked already, so it is the group's kill alone that failed.
///
/// Mutants: a failed check is a failed kill, so the root is left running; the drop's warn is worded from its look
/// alone; a state that cannot be read after the send leaves the root's reach not known, so the drop warns.
#[skuld::test]
fn a_drop_reaps_a_root_its_handle_cannot_read_whichever_read_failed() {
    use crate::os_process::child::PeekOutcome;
    use crate::os_process::fake::PeekAnswer;
    use crate::send_log::{GroupStep, OrderedStep};

    crate::log_capture::install();
    let running = || -> PeekAnswer { Ok(PeekOutcome::Running) };
    let failed = || -> PeekAnswer { Err(std::io::Error::other("forced peek failure")) };
    let skipped = |pid: u32| {
        let walk = if cfg!(target_os = "macos") {
            format!(" or walk the process table from the root's pid (root pid {pid})")
        } else {
            String::new()
        };
        vec![format!(
            "Child::drop: RootState::Unknown: the root's ({pid}) own handle could not say whether it was reaped \
             (forced peek failure), so it does not kill its process group (pgid {pid}){walk}, whose number may belong \
             to an unrelated process"
        )]
    };
    let unsent = |pid: u32| {
        if !cfg!(target_os = "macos") {
            return skipped(pid);
        }
        let failed = crate::error::Error::Unassessable {
            detail: format!(
                "process group {pid}: the root's own handle could not say whether it (pid {pid}) was reaped, so its \
                 number may name another group, and SIGKILL was not sent by it"
            ),
            source: Some(crate::error::shared_io_cause(&std::sync::Arc::new(
                std::io::Error::other("forced peek failure"),
            ))),
        };
        vec![format!(
            "Child::drop: contained-tree teardown did not fully succeed: {}",
            crate::error::Report(&failed)
        )]
    };
    let nothing = |_: u32| Vec::new();
    type Row<'a> = (&'a str, Vec<PeekAnswer>, bool, &'a dyn Fn(u32) -> Vec<String>);
    let rows: [Row<'_>; 3] = [
        ("the look", vec![failed()], false, &skipped),
        (
            "the check before the send",
            vec![running(), running(), failed()],
            false,
            &unsent,
        ),
        (
            "the read after the send",
            vec![running(), running(), running(), failed()],
            true,
            &nothing,
        ),
    ];
    for (row, peeks, group_sent, said) in rows {
        let mut child = crate::test_child::spawn_without_group_signal(&mut session_cat()).expect("spawn");
        let stdin = child.stdin().expect("stdin pipe");
        let pid = child.pid();
        let fake = child.proc.script_over(|f| f.peeks(peeks));
        let mark = crate::log_capture::mark();
        let sends = crate::send_log::Capture::start();

        drop(child);

        assert!(
            !crate::test_child::is_unreaped_child(pid),
            "{row}: the drop reaped the root"
        );
        fake.assert_peeks_exhausted();
        // A macOS marker's later pass kills the group again, and the root through it, while the dying root still
        // holds the marker, so only the sends up to the root's first kill are the same on every run there.
        let steps = sends.ordered_steps();
        let to_group = steps
            .iter()
            .take_while(|step| !matches!(step, OrderedStep::Process(..)))
            .filter(|step| matches!(step, OrderedStep::Group(GroupStep::Group(..))))
            .count();
        assert_eq!(
            to_group,
            usize::from(group_sent),
            "{row}: sends to the group: {steps:?}"
        );
        if !group_sent {
            let mut to_root: Vec<_> = sends.entries().into_iter().map(|(to, sig, _)| (to, sig)).collect();
            if cfg!(target_os = "macos") {
                to_root.dedup();
            }
            assert_eq!(to_root, [(pid, crate::signal::Sig::Kill)], "{row}");
        }
        assert_eq!(warns_since(mark, ""), said(pid), "{row}");
        drop(stdin);
    }
}

/// A root whose own handle cannot say whether it was reaped: `terminate_tree` sends no `SIGTERM` by
/// its number, sends it one through its pidfd, which names it exactly, and answers `Unassessable`.
///
/// Mutants: nothing is sent to the root; a `SIGTERM` goes to its group; the warn does not say it was
/// sent.
#[cfg(target_os = "linux")]
#[skuld::test]
fn terminate_tree_of_a_root_its_handle_cannot_read_terms_it_through_its_pidfd_alone() {
    use crate::test_child::reaped_elsewhere::ROOT_TERMED_BY_PIDFD;
    use std::os::unix::process::ExitStatusExt as _;
    crate::log_capture::install();
    let termed = record_term_group();
    let mut child = crate::test_child::spawn_without_group_signal(&mut session_cat()).expect("spawn");
    let stdin = child.stdin().expect("stdin pipe");
    let pid = child.pid();

    let mark = crate::log_capture::mark();
    let sends = crate::send_log::Capture::start();
    let fake = child
        .proc
        .script_over(|f| f.peeks([Err(std::io::Error::other("forced peek failure"))]));
    let err = child
        .terminate_tree()
        .expect_err("a group whose root nothing can answer for is not assessable");
    fake.assert_peeks_exhausted();

    assert!(
        matches!(err.error(), crate::error::Error::Unassessable { .. }),
        "{err:?}"
    );
    assert_eq!(
        err.outcome(),
        crate::stop::SendOutcome::Sent,
        "the root's SIGTERM went out through its pidfd, though the call's answer is an error"
    );
    assert_eq!(
        termed.termed(),
        Vec::<i32>::new(),
        "no SIGTERM by a number that may name another process"
    );
    assert_eq!(
        sends.entries(),
        [(
            pid,
            crate::signal::Sig::Graceful(crate::signal::Signal::Term),
            crate::send_log::Via::Pidfd
        )],
        "the root is signalled through its pidfd, and nothing else is sent"
    );
    assert_one_untrusted_number_warn(mark, pid);
    let warns = warns_since(mark, "");
    assert!(warns[0].contains(ROOT_TERMED_BY_PIDFD), "{warns:?}");
    drop(stdin);
    let status = child.wait().expect("reap the root");
    assert_eq!(status.signal(), Some(libc::SIGTERM), "the pidfd SIGTERM ended the root");
}

/// A root whose own handle cannot say whether it was reaped and ignores `SIGTERM`:
/// `graceful_shutdown_tree` sends it the `SIGTERM` through its pidfd, and after the grace the kill
/// through its pidfd, and nothing by its number. It ends `Unassessable` with one warn that says so.
///
/// Mutants: nothing is sent to the root; the kill after the grace is not sent; a second `SIGTERM`
/// in its place; a `killpg` or a `SIGTERM` to the group.
#[cfg(target_os = "linux")]
#[skuld::test]
fn graceful_shutdown_tree_of_a_root_its_handle_cannot_read_escalates_through_its_pidfd_alone() {
    use crate::signal::Sig::{Graceful, Kill};
    use crate::signal::Signal::Term;
    use crate::test_child::reaped_elsewhere::{term_ignoring_session_cat, ROOT_TERMED_BY_PIDFD};
    use std::os::unix::process::ExitStatusExt as _;
    crate::log_capture::install();
    let killed = record_kill_group();
    let termed = record_term_group();
    let mut child = crate::test_child::spawn_without_group_signal(&mut term_ignoring_session_cat()).expect("spawn");
    let stdin = child.stdin().expect("stdin pipe");
    let pid = child.pid();
    let mut ready = String::new();
    std::io::BufRead::read_line(
        &mut std::io::BufReader::new(child.stdout().expect("stdout pipe")),
        &mut ready,
    )
    .expect("the root ignores SIGTERM");

    let mark = crate::log_capture::mark();
    let sends = crate::send_log::Capture::start();
    let fake = child
        .proc
        .script_over(|f| f.peeks([Err(std::io::Error::other("forced peek failure"))]));
    // A root that ignores the SIGTERM is alive after any grace, so the kill follows.
    let err = child
        .graceful_shutdown_tree(std::time::Duration::ZERO)
        .expect_err("a group whose root nothing can answer for is not assessable");
    fake.assert_peeks_exhausted();

    assert!(matches!(err, crate::error::Error::Unassessable { .. }), "{err:?}");
    assert_eq!(killed.killed(), Vec::<i32>::new(), "no killpg by the root's number");
    assert_eq!(termed.termed(), Vec::<i32>::new(), "no SIGTERM by the root's number");
    let via_pidfd = crate::send_log::Via::Pidfd;
    assert_eq!(
        sends.entries(),
        [(pid, Graceful(Term), via_pidfd), (pid, Kill, via_pidfd)],
        "the SIGTERM, then the kill, both through the pidfd"
    );
    assert_one_untrusted_number_warn(mark, pid);
    let warns = warns_since(mark, "");
    assert!(warns[0].contains(ROOT_TERMED_BY_PIDFD), "{warns:?}");
    assert!(warns[0].contains(ROOT_KILLED_BY_PIDFD), "{warns:?}");
    drop(stdin);
    let status = child.wait().expect("reap the root");
    assert_eq!(status.signal(), Some(libc::SIGKILL), "the kill ended the root");
}

/// The same root, but it exits on the `SIGTERM`: `graceful_shutdown_tree` sends no kill, and the one
/// warn does not say it did. A hook after the `SIGTERM` checks it went out, releases the root's
/// stdin, then waits for the root to exit, so the grace's one look at the pidfd at expiry finds it
/// readable. A `SIGTERM` that was not delivered lets the release end the root by itself, which shows
/// in its status.
///
/// Mutants: the kill is sent whatever the root did; the warn says it was; the grace wait misses the
/// pidfd's exit.
#[cfg(target_os = "linux")]
#[skuld::test]
fn graceful_shutdown_tree_of_a_root_its_handle_cannot_read_sends_no_kill_to_one_that_exited() {
    use crate::graceful_hooks::{at, HookPoint};
    use crate::signal::Sig::Graceful;
    use crate::signal::Signal::Term;
    use crate::test_child::reaped_elsewhere::ROOT_TERMED_BY_PIDFD;
    use std::os::unix::process::ExitStatusExt as _;
    crate::log_capture::install();
    let mut child = crate::test_child::spawn_without_group_signal(&mut session_cat()).expect("spawn");
    let stdin = child.stdin().expect("stdin pipe");
    let pid = child.pid();

    let mark = crate::log_capture::mark();
    let sends = std::rc::Rc::new(crate::send_log::Capture::start());
    let fake = child
        .proc
        .script_over(|f| f.peeks([Err(std::io::Error::other("forced peek failure"))]));
    let exited_first = at(HookPoint::AfterTerminate, {
        let sends = std::rc::Rc::clone(&sends);
        move || {
            assert_eq!(
                sends.entries(),
                [(pid, Graceful(Term), crate::send_log::Via::Pidfd)],
                "the SIGTERM went out before the grace"
            );
            drop(stdin);
            crate::test_child::wait_until_zombie(pid);
        }
    });
    let err = child
        .graceful_shutdown_tree(std::time::Duration::ZERO)
        .expect_err("a group whose root nothing can answer for is not assessable");
    drop(exited_first);
    fake.assert_peeks_exhausted();

    assert!(matches!(err, crate::error::Error::Unassessable { .. }), "{err:?}");
    assert_eq!(
        sends.entries(),
        [(pid, Graceful(Term), crate::send_log::Via::Pidfd)],
        "only the SIGTERM, through the pidfd"
    );
    assert_one_untrusted_number_warn(mark, pid);
    let warns = warns_since(mark, "");
    assert!(warns[0].contains(ROOT_TERMED_BY_PIDFD), "{warns:?}");
    assert!(!warns[0].contains(ROOT_KILLED_BY_PIDFD), "{warns:?}");
    let status = child.wait().expect("reap the root");
    assert_eq!(status.signal(), Some(libc::SIGTERM), "the SIGTERM ended the root");
}

/// After a foreign reap, `graceful_shutdown_tree` ends `Unassessable` with one warn and no sweep by
/// the root's number, which would warn again and claim a `SIGTERM` was sent. (A macOS fd marker's
/// holders still get their shutdown; here there are none left.)
///
/// Mutant: the `Unassessable` falls through to the grace and the sweep.
#[skuld::test]
fn graceful_shutdown_tree_after_a_foreign_reap_warns_once_and_ends(#[fixture(stray_signal)] _stray: &Group) {
    crate::log_capture::install();
    let killed = record_kill_group();
    let termed = record_term_group();
    let (child, pgid) = foreign_reaped_group_root(crate::test_child::spawn_without_group_signal);

    let mark = crate::log_capture::mark();
    let err = child
        .graceful_shutdown_tree(std::time::Duration::from_secs(1))
        .expect_err("a group whose root was reaped elsewhere is not assessable");

    assert!(matches!(err, crate::error::Error::Unassessable { .. }), "{err:?}");
    assert_eq!(
        killed.killed(),
        Vec::<i32>::new(),
        "no killpg by a reaped root's number"
    );
    assert_eq!(
        termed.termed(),
        Vec::<i32>::new(),
        "no SIGTERM by a reaped root's number"
    );
    assert_one_reaped_elsewhere_warn(mark, pgid);
    let warns = warns_since(mark, "");
    assert_eq!(warns.len(), 1, "exactly one warn: {warns:?}");
    assert!(
        !warns[0].contains("was sent before it"),
        "no SIGTERM was sent: {warns:?}"
    );
}

/// After a foreign reap, an fd marker still kills its holders, by the pipe they hold, including one
/// that left the group. Only what names the tree by the root's number is skipped, so the call is
/// `Unassessable`, with one warn naming the group.
///
/// Mutant: no holders sweep after a foreign reap.
#[cfg(target_os = "macos")]
#[skuld::test]
fn kill_tree_after_a_foreign_reap_kills_a_holder_that_left_the_group(#[fixture(stray_signal)] _stray: &Group) {
    use crate::test_child::reaped_elsewhere::escaped_holder_tree;
    crate::log_capture::install();
    let groups = record_kill_group();
    let walks = crate::containment::treewalk::fault::record_walks();
    let holders = crate::containment::fdmarker::fault::record_holder_kills();
    let (child, mut holder) = escaped_holder_tree(crate::ContainMode::Session, false);
    let pid = child.pid();
    holder.kill_and_reap_behind(&child);

    let mark = crate::log_capture::mark();
    let err = child
        .kill_tree()
        .expect_err("a group whose root was reaped elsewhere is not assessable");

    assert!(matches!(err, crate::error::Error::Unassessable { .. }), "{err:?}");
    assert_eq!(
        groups.killed(),
        Vec::<i32>::new(),
        "no killpg by a reaped root's number"
    );
    assert_eq!(walks.walked(), Vec::<u32>::new(), "no walk from a reaped root's number");
    assert!(
        holders.killed().contains(&holder.pid),
        "the holder that left the group is killed: {:?}",
        holders.killed()
    );
    assert_one_reaped_elsewhere_warn(mark, pid);
    holder.assert_dies();
}

/// After a foreign reap, `graceful_shutdown_tree` still shuts an fd marker's holders down by the
/// pipe they hold: the `SIGTERM`, then, after the grace, a kill of any left. This holder ignores the
/// `SIGTERM`, so only that kill ends it. Nothing goes out by the root's number, and the call is
/// `Unassessable`, with one warn.
///
/// Mutants: no kill after the grace; a second `SIGTERM` in place of the kill. Either fails by
/// assertion before the wait for the holder's death.
#[cfg(target_os = "macos")]
#[skuld::test]
fn graceful_shutdown_tree_after_a_foreign_reap_kills_a_holder_that_ignores_sigterm(
    #[fixture(stray_signal)] _stray: &Group,
) {
    use crate::test_child::reaped_elsewhere::escaped_holder_tree;
    crate::log_capture::install();
    let killed = record_kill_group();
    let termed = record_term_group();
    let walks = crate::containment::treewalk::fault::record_walks();
    let holders = crate::containment::fdmarker::fault::record_holder_kills();
    let (child, mut holder) = escaped_holder_tree(crate::ContainMode::Session, true);
    let pid = child.pid();
    holder.kill_and_reap_behind(&child);

    let mark = crate::log_capture::mark();
    let err = child
        .graceful_shutdown_tree(std::time::Duration::ZERO)
        .expect_err("a group whose root was reaped elsewhere is not assessable");

    assert!(matches!(err, crate::error::Error::Unassessable { .. }), "{err:?}");
    assert_eq!(
        killed.killed(),
        Vec::<i32>::new(),
        "no killpg by a reaped root's number"
    );
    assert_eq!(
        termed.termed(),
        Vec::<i32>::new(),
        "no SIGTERM by a reaped root's number"
    );
    assert_eq!(walks.walked(), Vec::<u32>::new(), "no walk from a reaped root's number");
    assert_eq!(
        holders.signals_to(holder.pid),
        [nix::sys::signal::Signal::SIGTERM, nix::sys::signal::Signal::SIGKILL],
        "the SIGTERM, then the kill"
    );
    assert_one_reaped_elsewhere_warn(mark, pid);
    let warns = warns_since(mark, "");
    assert_eq!(warns.len(), 1, "exactly one warn: {warns:?}");
    holder.assert_dies();
}

/// A `TreeWalk` fd marker has no group, but its sweep walks from the root's pid. After a foreign
/// reap that pid may name another process, so the walk is skipped; the holders are still killed by
/// the pipe they hold. The call is `Unassessable`, with one warn naming the walk.
///
/// Mutant: the root is checked only for a mechanism with a pgid.
#[cfg(target_os = "macos")]
#[skuld::test]
fn kill_tree_of_a_walk_marker_after_a_foreign_reap_walks_nothing_and_kills_the_holder(
    #[fixture(stray_signal)] _stray: &Group,
) {
    use crate::test_child::reaped_elsewhere::{assert_one_reaped_elsewhere_walk_warn, escaped_holder_tree};
    crate::log_capture::install();
    let walks = crate::containment::treewalk::fault::record_walks();
    let holders = crate::containment::fdmarker::fault::record_holder_kills();
    let (child, mut holder) = escaped_holder_tree(crate::ContainMode::TreeWalk, false);
    let pid = child.pid();
    holder.kill_and_reap_behind(&child);

    let mark = crate::log_capture::mark();
    let result = child.kill_tree();

    assert_eq!(walks.walked(), Vec::<u32>::new(), "no walk from a reaped root's number");
    assert!(
        matches!(result, Err(crate::error::Error::Unassessable { .. })),
        "a walk whose root was reaped elsewhere is not assessable: {result:?}"
    );
    assert!(
        holders.killed().contains(&holder.pid),
        "the holder is killed: {:?}",
        holders.killed()
    );
    assert_one_reaped_elsewhere_walk_warn(mark, pid);
    holder.assert_dies();
}
