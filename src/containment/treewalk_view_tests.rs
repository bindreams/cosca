//! A tree walk whose `/proc` view cannot be trusted errors instead of walking an empty snapshot,
//! and never walks from a root that no longer holds its pid. Every read a walk makes, the
//! per-pid ones included, goes through the kernel it is given. Linux only: the view is a
//! [`FakeKernel`]'s `self/status` row.
//!
//! A live root must come out of every failing walk unsignalled: [`release`] proves it by its exit
//! status.

use crate::child::front_cgroup_tests::pidfd_of;
use crate::containment::dispatch::TreeKillOutcome;
use crate::containment::mechanism::Contains;
use crate::error::Error;
use crate::identity::{
    ticks_host, ticks_id, unreadable, FakeKernel, HostKernel, Key, ProcessId, UNREADABLE_STATUS_REASON,
};
use crate::test_child::{
    live_exiting_member as live_member, open_live, release_unsignalled as release, stat_of_a_new_owner, StdChild,
};
use crate::test_groups::{pidfd_group_signal, Group};
use crate::Recursive;

use super::treewalk_pidfs_tests::{children_of, descendants};
use super::treewalk_walks_tests::{children_queries, id_walks, walks, Query};

/// `result` is the error of a walk that left `pid` unkilled because its identity could not be read
/// ([`Error::Unassessable`]), and its message says each of `causes`.
#[track_caller]
fn assert_not_killed(result: Result<(), Error>, pid: u32, causes: &[&str]) {
    // A call's error holds every member left ([`Error::MembersLeft`]); a walk's own is the member.
    let first = match &result {
        Err(Error::MembersLeft { members, .. }) => Some(&**members.first()),
        Err(other) => Some(other),
        Ok(()) => None,
    };
    match first {
        Some(Error::MemberNotKilled { pid: named, source }) => {
            assert_eq!(*named, pid, "the first member left behind");
            assert!(matches!(**source, Error::Unassessable { .. }), "{source:?}");
            let said = source.to_string();
            for cause in causes {
                assert!(said.contains(cause), "the error must name {cause:?}: {said}");
            }
        }
        _ => panic!("expected MemberNotKilled for pid {pid} naming {causes:?}, got {result:?}"),
    }
}

pub(super) fn assert_unassessable_naming(result: Result<(), Error>, causes: &[&str]) {
    match result {
        Err(Error::Unassessable { detail, .. }) => {
            for cause in causes {
                assert!(detail.contains(cause), "the error must name {cause:?}: {detail}");
            }
        }
        other => panic!("expected Unassessable naming {causes:?}, got {other:?}"),
    }
}

/// How a view fails, and what its error names.
#[derive(Clone, Copy)]
enum View {
    Diverged,
    Unreadable,
}

impl View {
    /// `kernel` whose `self/status` reads fail this way from the read that follows `earlier` reads.
    fn fail<'a>(self, kernel: FakeKernel<'a>, earlier: usize) -> FakeKernel<'a> {
        match self {
            View::Diverged => kernel.diverged_view_after(earlier),
            View::Unreadable => kernel.unreadable_view_after(earlier),
        }
    }

    fn cause(self) -> &'static str {
        match self {
            View::Diverged => "outer pid namespace",
            View::Unreadable => UNREADABLE_STATUS_REASON,
        }
    }
}

const VIEWS: [View; 2] = [View::Diverged, View::Unreadable];

// An untrusted view =====

/// Mutant: "`process_parents` yields an empty snapshot when the view is not `Same`", or "signal
/// the root, then return the error": the walk reports success, or kills the root.
#[skuld::test]
fn every_walk_over_an_untrusted_view_errors_and_signals_nothing() {
    for (name, walk) in walks() {
        for view in VIEWS {
            let (child, id) = live_member();
            let kernel = view.fail(FakeKernel::over(&HostKernel), 0);
            let result = walk(&kernel, id);
            assert!(
                matches!(&result, Err(Error::Unassessable { detail, .. }) if detail.contains(view.cause())),
                "{name}: {result:?}"
            );
            release(child);
        }
    }
}

/// The walker's cooperative signal over an untrusted view sent nothing: `NotSent`, with the view's error,
/// so `graceful_shutdown_tree` ends the call. Mutant: the failure is a `Sent { result: Err(..) }`.
#[skuld::test]
fn a_walkers_terminate_over_an_untrusted_view_says_nothing_was_sent() {
    for view in VIEWS {
        let (child, id) = live_member();
        let walker = super::Walker::over(id, view.fail(FakeKernel::over(&HostKernel), 0));
        match walker
            .send_terminate(id.pid(), None, crate::containment::TreeStop::default())
            .0
        {
            crate::containment::TerminateOutcome::NotSent(Error::Unassessable { detail, .. }, _)
                if detail.contains(view.cause()) => {}
            other => panic!("expected NotSent(Unassessable) naming {}, got {other:?}", view.cause()),
        }
        release(child);
    }
}

/// The walker's kill reads the process table through the kernel it holds, as `terminate` does.
///
/// Mutant: the walker's kill reads the host's table, finds the root, and kills it.
#[skuld::test]
fn a_walkers_kill_over_an_untrusted_view_walks_nothing_and_kills_nothing() {
    for view in VIEWS {
        let (child, id) = live_member();
        let walker = super::Walker::over(id, view.fail(FakeKernel::over(&HostKernel), 0));
        match walker.kill(None).outcome() {
            TreeKillOutcome::Unwalked(Error::Unassessable { detail, .. }) if detail.contains(view.cause()) => {}
            other => panic!("expected Unwalked(Unassessable) naming {}, got {other:?}", view.cause()),
        }
        assert_eq!(
            id.is_alive(),
            crate::identity::Liveness::Alive,
            "the walker killed the root over {}",
            view.cause()
        );
        release(child);
    }
}

// The snapshot precedes the anchor =====

/// The snapshot is the first view read, so the anchor that follows it vouches for the pid across
/// the whole snapshot. Mutant: "the anchor is checked before the snapshot" - the failing view lands
/// on the anchor and the error blames the wrong read.
#[skuld::test]
fn children_take_the_snapshot_before_the_anchor() {
    let me = ProcessId::current();
    for (_, query) in children_queries() {
        for view in VIEWS {
            let kernel = view.fail(FakeKernel::over(&HostKernel), 0);
            let result = query(&me, &kernel);
            assert_unassessable_naming(result, &["the process snapshot could not be taken", view.cause()]);
        }
    }
}

/// The anchor failing after a good snapshot names the view that failed it (the one the failing read
/// used, not a second look), and the pid. `parent` reads no snapshot: its first view read is the
/// anchor's. Mutants: "`unqueryable` re-derives the cause" (the view has recovered by then, so the
/// error blames access); "the table read's error is dropped".
#[skuld::test]
fn an_anchor_read_that_fails_names_the_view_that_failed_it() {
    // The `/proc` path: only a `starttime` anchor is read through the view.
    let me = ticks_id(std::process::id());
    let pid = me.pid();
    let parent: (&str, Query) = ("parent", |p, k| p.parent_with(k).map(|_| ()));
    let queries = std::iter::once((parent, 0)).chain(children_queries().map(|query| (query, 1)));
    for ((_, query), snapshot_reads) in queries {
        for view in VIEWS {
            let kernel = view.fail(ticks_host(pid).same_view(), snapshot_reads);
            let result = query(&me, &kernel);
            assert_unassessable_naming(
                result,
                &[&format!("pid {pid} identity could not be read"), view.cause()],
            );
        }
    }
}

// The anchor guards the walk =====

/// A root that no longer holds its pid has no descendants: its pid's new owner's children are not
/// its own, and are never signalled. Every walk is `Unassessable`: the kills killed nothing, and the
/// signal-only walks sent nothing, for a root that has exited says nothing of its tree
/// (`Process::kill_tree` included, which has no handle to settle it). Mutants: "walk without an
/// anchor"; "a kill that found no root is `Ok`"; "a `SIGTERM` that found no root is `Ok`".
#[skuld::test]
fn every_walk_from_a_root_that_lost_its_pid_signals_nothing_and_a_kill_is_unassessable() {
    for (name, walk) in walks() {
        let (child, id) = live_member();
        // The `/proc` path: the root's `stat` shows another start time, as its pid's new owner's.
        let id = ticks_id(id.pid());
        let pid = id.pid();
        let kernel = FakeKernel::over(&HostKernel)
            .live_without_pidfs(pid, pidfd_of(pid))
            .on_read(&format!("{pid}/stat"), Ok(&stat_of_a_new_owner(pid)));
        let result = walk(&kernel, id);
        let said = if name.contains("kill") {
            "no walk ran"
        } else {
            "nothing was sent"
        };
        assert_unassessable_naming(result, &[said]);
        release(child);
    }
}

/// A root whose exit cannot be read, whose walk finds no member, is `Unassessable` with nothing
/// signalled: neither an exit under way nor a running root can be told, and a walk that found nothing
/// says nothing of the tree either way. The root's `stat` is read by the snapshot, by the anchor, and
/// then by the check that the walk's root has not begun to exit, whose proof of the id finds a record
/// it cannot parse. Mutant: an unreadable exit is "not begun".
#[skuld::test]
fn every_id_walk_from_a_root_whose_state_cannot_be_read_is_unassessable_and_signals_nothing() {
    for (name, walk) in id_walks() {
        let (child, id) = live_member();
        let id = ticks_id(id.pid());
        let pid = id.pid();
        let kernel = FakeKernel::over(&HostKernel)
            .live_without_pidfs(pid, pidfd_of(pid))
            .on_read_after(&format!("{pid}/stat"), 2, Ok(&b"not a stat record"[..]));
        let result = walk(&kernel, id);
        assert!(
            matches!(&result, Err(Error::Unassessable { detail, .. }) if detail.contains("exit has begun could not be read")),
            "{name}: {result:?}"
        );
        release(child);
    }
}

/// The error of `answer`, which sent nothing: `Unassessable`, and below it an entry for `unread`, with the
/// `EMFILE` that kept the walk from reading it.
#[track_caller]
pub(super) fn assert_sent_nothing_and_names_the_unread(answer: super::SendAnswer, unread: ProcessId) -> Error {
    assert_eq!(answer.outcome(), crate::stop::SendOutcome::NotSent, "{answer:?}");
    let err = answer
        .into_tree_result()
        .expect_err("the walk could not read a process");
    assert!(matches!(err, Error::Unassessable { .. }), "{err:?}");
    let entry = format!("pid {}: could not be assessed", unread.pid());
    let mut below = err.failures_below();
    below.retain(|failure| failure.to_string().contains(&entry));
    let [named] = below[..] else {
        panic!("one entry names the process: {err:?}");
    };
    assert_eq!(crate::error::first_os_code(named), Some(libc::EMFILE), "{named:?}");
    err
}

/// A root whose exit has begun sends nothing, whether or not the walk could read every candidate: a
/// signal to its zombie reaches no one, and `Ok` would say it reached the tree. The walk tells all the
/// same that it met a process it could not read, and the answer names that process. Mutants: a root that has
/// begun to exit, with an unread candidate, is walked and signalled; the walk tells of nothing; the answer
/// drops what the walk could not read, or says that the walk found no process.
#[skuld::test]
fn terminate_over_an_exited_root_with_an_unreadable_candidate_sends_nothing() {
    let (child, root, descendant, kernel) = root_with_an_unreadable_descendant();
    let kernel = super::treewalk_exiting_tests::with_exiting_root(kernel, root);

    let (answer, sighting) = super::terminate(
        &kernel,
        root,
        &super::ByIdentity::new(&kernel, root),
        crate::containment::TreeStop::default(),
    );

    assert!(matches!(sighting, super::Sighting::ProcessUnread), "{sighting:?}");
    let err = assert_sent_nothing_and_names_the_unread(answer, descendant);
    assert!(err.to_string().contains("has exited"), "{err}");
    assert!(!err.to_string().contains("finds none"), "the walk met one: {err}");
    release(child);
}

/// A root whose pid cannot be queried is an error naming the pid and the view, with nothing
/// signalled. Mutants: "an unqueryable root is treated as gone"; "the anchor is skipped". The
/// `/proc` path: only a `starttime` id is proved through the view; a `pidfs` id is proved by its
/// pidfd, in `treewalk_pidfs_tests`.
#[skuld::test]
fn every_walk_from_a_root_that_cannot_be_queried_errors_and_signals_nothing() {
    for (_, walk) in walks() {
        let (child, host_id) = live_member();
        let id = ticks_id(host_id.pid());
        let kernel = View::Unreadable.fail(
            FakeKernel::over(&HostKernel)
                .live_without_pidfs(id.pid(), pidfd_of(id.pid()))
                .same_view(),
            1,
        );
        let result = walk(&kernel, id);
        assert_unassessable_naming(
            result,
            &[
                &format!("pid {} identity could not be read", id.pid()),
                UNREADABLE_STATUS_REASON,
            ],
        );
        release(child);
    }
}

// A live root missing from the table =====

/// A live root with no row in the table has its children walked and killed: the walk reads only the
/// rows that name the root as their parent, and the root's own row says nothing about them. The
/// table lists the descendant alone, so the walk reaches no other host process. Mutant: "a root
/// absent from the table is `Unassessable`, or walks nothing" (`hard_kill` then leaves the
/// descendant, and the root, running).
#[skuld::test]
fn a_live_root_missing_from_the_table_still_has_its_descendant_walked_and_killed() {
    use std::os::unix::process::ExitStatusExt as _;
    let (mut child, root, descendant) = live_member_with_descendant();
    // The `/proc` path: the walk's ids are `starttime` ids.
    let root = ticks_id(root.pid());
    let kernel = FakeKernel::over(&HostKernel)
        .same_view()
        .on_pids(Ok(&[descendant.pid()]))
        .live_without_pidfs(root.pid(), pidfd_of(root.pid()))
        .live_without_pidfs(descendant.pid(), pidfd_of(descendant.pid()));
    for recursive in [Recursive::No, Recursive::Yes] {
        let members = root.children_with(&kernel, recursive).expect("the root's children");
        let pids: Vec<u32> = members.iter().map(ProcessId::pid).collect();
        assert_eq!(pids, [descendant.pid()], "{recursive:?}");
    }
    super::hard_kill(&kernel, root, &super::ByIdentity::new(&kernel, root))
        .outcome()
        .into_result()
        .expect("the walk ran");
    // Both were killed: the root by its signal, the descendant before it could print.
    let mut printed = String::new();
    std::io::Read::read_to_string(&mut child.stdout.take().expect("piped stdout"), &mut printed).expect("read to EOF");
    assert_eq!(printed, "", "the descendant must have been killed");
    assert_eq!(child.wait().expect("reap the root").signal(), Some(libc::SIGKILL));
}

// The per-pid reads go through the walk's kernel =====

/// A pid the kernel refuses to read is an error, as a pid it cannot find would not be, and the walk
/// itself says nothing of it: its caller reports it, once. Mutant: "`resolve_or_drop` resolves
/// through `HostKernel`"; "`resolve_or_drop` warns" (the first member left behind is then reported
/// twice, by the walk and by the error that names it).
#[skuld::test]
fn a_pid_the_kernel_cannot_read_is_an_error_the_walk_does_not_warn_of() {
    crate::log_capture::install();
    let (child, id) = live_member();
    let kernel = unreadable(id.pid());
    let mark = crate::log_capture::mark();
    let Err(Error::Unassessable { detail, .. }) = super::resolve_or_drop(&kernel, id.pid(), ProcessId::current(), None)
    else {
        panic!("an unreadable pid is Unassessable");
    };
    assert!(
        detail.contains(&format!("pid {} exists but could not be queried", id.pid())),
        "{detail}"
    );
    let warned = crate::log_capture::records_since_on_current_thread(mark, "treewalk:");
    assert_eq!(warned, [], "the walk's caller reports the member");
    release(child);
}

/// The error names why the read failed when the read knows, so an unreadable view is not reported as
/// access. The candidate's own read fails with the view, and its parent is held, so the error names
/// the candidate and its cause.
/// Mutants: "`resolve_or_drop` drops the cause": the error says "access denied?"; "a held parent's
/// proof blames the parent": the error names `ppid`.
#[skuld::test]
fn the_error_for_a_dropped_pid_names_the_cause_of_its_own_read_under_a_held_parent() {
    let (child, id) = live_member();
    let me = ProcessId::current();
    let parent = ProcessId::from_parts_for_test(me.pid(), Key::Pidfs(9));
    let kernel = View::Unreadable.fail(
        FakeKernel::over(&HostKernel)
            .on_pidfd_open(me.pid(), Ok(pidfd_of(me.pid())))
            .on_pidfs_ino(me.pid(), Ok(Some(9))),
        0,
    );
    let Err(Error::Unassessable { detail, .. }) = super::resolve_or_drop(&kernel, id.pid(), parent, None) else {
        panic!("an unreadable pid is Unassessable");
    };
    assert!(
        detail.contains(&format!("pid {} identity could not be read", id.pid())),
        "{detail}"
    );
    assert!(detail.contains(View::Unreadable.cause()), "{detail}");
    assert!(!detail.contains("access denied?"), "{detail}");
    assert!(!detail.contains("ppid") && !detail.contains("reading pid"), "{detail}");
    release(child);
}

/// The view fails every read, the parent's proof too (a `Ticks` id is proved by its `stat`), so the
/// error blames the parent, and says which candidate's read was left unanswered. Mutants:
/// "`resolve_or_drop` drops the cause"; "the error does not name the candidate".
#[skuld::test]
fn the_error_for_a_dropped_pid_names_the_cause_of_its_parents_proof() {
    let (child, id) = live_member();
    let me = ProcessId::current();
    let parent = ticks_id(me.pid());
    let kernel = View::Unreadable.fail(FakeKernel::over(&HostKernel), 0);
    let Err(Error::Unassessable { detail, .. }) = super::resolve_or_drop(&kernel, id.pid(), parent, None) else {
        panic!("an unreadable parent proof is Unassessable");
    };
    assert!(
        detail.contains(&format!("ppid {} identity could not be read", me.pid())),
        "{detail}"
    );
    assert!(detail.contains(&format!("reading pid {}", id.pid())), "{detail}");
    assert!(detail.contains(View::Unreadable.cause()), "{detail}");
    assert!(!detail.contains("access denied?"), "{detail}");
    release(child);
}

/// Mutants: "`descendants` resolves through `HostKernel`", "`children_of` resolves through
/// `HostKernel`": the unreadable child is found.
#[skuld::test]
fn descendants_and_children_the_kernel_cannot_read_are_dropped() {
    let (child, id) = live_member();
    let me = ProcessId::current();
    // `me` has a row, as a live root does in a snapshot.
    let parents = [(me.pid(), 1), (id.pid(), me.pid())];
    let kernel = unreadable(id.pid());
    assert!(descendants(&kernel, me, &parents)
        .expect("a readable anchor")
        .is_empty());
    assert!(children_of(&kernel, me, &parents)
        .expect("a readable anchor")
        .is_empty());
    release(child);
}

/// A kill re-verifies through the kernel: a pid it cannot read is not signalled and counts as
/// not attempted; one it shows with another start time is already gone. The member's own pidfd
/// reads as running, so the `stat` is what the row is about. Mutants:
/// "`kill_by_identity` re-verifies through `HostKernel`": the member is signalled; "the re-verify
/// ignores the start time": `Terminated` for the new owner.
#[skuld::test]
fn kill_by_identity_spares_a_pid_the_kernel_cannot_read_or_shows_as_another_process() {
    let (child, id) = live_member();
    // The `/proc` path: a `starttime` id is re-verified by its `stat`.
    let id = ticks_id(id.pid());
    let pid = id.pid();
    let unreadable_kernel = FakeKernel::over(&HostKernel)
        .live_without_pidfs(pid, pidfd_of(pid))
        .on_read(&format!("{pid}/stat"), Err(libc::EACCES));
    let outcome = super::kill_by_identity(
        &unreadable_kernel,
        id,
        crate::signal::Sig::Graceful(crate::signal::Signal::Term),
    );
    assert!(matches!(outcome, super::KillOutcome::NotOpened(_)), "{outcome:?}");
    let new_owner = FakeKernel::over(&HostKernel)
        .live_without_pidfs(pid, pidfd_of(pid))
        .on_read(&format!("{pid}/stat"), Ok(&stat_of_a_new_owner(pid)));
    let outcome = super::kill_by_identity(
        &new_owner,
        id,
        crate::signal::Sig::Graceful(crate::signal::Signal::Term),
    );
    assert!(matches!(outcome, super::KillOutcome::AlreadyGone), "{outcome:?}");
    release(child);
}

/// The same re-verify of a `pidfs` id asks the kernel's pidfd: a pid it cannot open is not
/// signalled and counts as not attempted; one it opens to another inode is already gone.
#[skuld::test]
fn kill_by_identity_spares_a_pidfs_pid_the_kernel_cannot_open_or_shows_as_another_process(
    #[fixture(pidfd_group_signal)] _group: &Group,
) {
    let (child, id) = live_member();
    let pid = id.pid();
    let ino = id.pidfs_ino().expect("a pidfs host makes pidfs ids");
    let refusing = FakeKernel::over(&HostKernel).on_pidfd_open(pid, Err(rustix::io::Errno::MFILE));
    // The reason is the refusal's own, so an error built from it names the process and why.
    let outcome = super::kill_by_identity(&refusing, id, crate::signal::Sig::Graceful(crate::signal::Signal::Term));
    let super::KillOutcome::NotOpened(why) = outcome else {
        panic!("expected NotOpened, got {outcome:?}");
    };
    // An identity that could not be read is `Unassessable`, with the refusal as its source, and
    // the failed call is named.
    let Error::Unassessable { detail, source } = &why else {
        panic!("expected Unassessable, got {why:?}");
    };
    assert!(detail.contains("pidfd_open"), "{detail}");
    assert!(source.is_some(), "{why:?}");
    assert_eq!(crate::error::first_os_code(&why), Some(libc::EMFILE), "{why:?}");
    let new_owner = FakeKernel::over(&HostKernel).on_pidfs_ino(pid, Ok(Some(ino + 1)));
    let outcome = super::kill_by_identity(
        &new_owner,
        id,
        crate::signal::Sig::Graceful(crate::signal::Signal::Term),
    );
    assert!(matches!(outcome, super::KillOutcome::AlreadyGone), "{outcome:?}");
    release(child);
}

/// The root's `stat` is read four times: by the snapshot, by the anchor, by the proof of the id that
/// ends the check that the walk's root has not begun to exit, and by the kill's re-verify, which finds
/// another start time. Nothing is signalled. The root's own pidfd reads as running, so the
/// `stat` is what the row is about. Mutants: "the walk's kill
/// re-verifies through `HostKernel`"; "the kill ignores a start time that differs".
///
/// Only walks that open their root by identity re-verify it at kill time; a held handle names its
/// root. A descendant's re-verify is pinned by
/// `every_id_walk_re_verifies_a_descendants_kill_through_its_kernel`, through the same loop.
#[skuld::test]
fn every_walk_re_verifies_its_kill_through_its_kernel() {
    for (name, walk) in id_walks() {
        let (child, id) = live_member();
        // The `/proc` path, as above.
        let id = ticks_id(id.pid());
        let kernel = FakeKernel::over(&HostKernel)
            .live_without_pidfs(id.pid(), pidfd_of(id.pid()))
            .on_read_after(&format!("{}/stat", id.pid()), 3, Ok(&stat_of_a_new_owner(id.pid())));
        let result = walk(&kernel, id);
        assert!(result.is_ok(), "{name}: {result:?}");
        release(child);
    }
}

// A descendant's reads go through the walk's kernel =====

/// A live root `sh` that has announced its pid, its identity, and the identity of the `sh` it
/// forked. That descendant prints `released` and exits at the EOF of its stdin, which the test
/// holds the write end of; the root waits for it.
pub(super) fn live_member_with_descendant() -> (StdChild, ProcessId, ProcessId) {
    let mut cmd = std::process::Command::new("/bin/sh");
    cmd.arg("-c")
        .arg("exec 3<&0; sh -c 'read _ignored; echo released' <&3 3<&- & echo $$; wait")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped());
    let mut child = StdChild::spawn(&mut cmd);
    crate::test_child::await_member_ready(&mut child);
    let root = ProcessId::of(child.id()).found().expect("the live root resolves");
    let descendants = root
        .children_with(&HostKernel, Recursive::No)
        .expect("the root's children are readable");
    let [descendant] = descendants[..] else {
        panic!("the root has exactly one child, got {descendants:?}");
    };
    (child, root, descendant)
}

/// The root was signalled with `signo` and the descendant was not: released by EOF, it still
/// prints. A signalled descendant has nothing to print, and the read ends at EOF without it.
pub(super) fn release_with_a_signalled_root(who: &str, mut child: StdChild, signo: i32) {
    use std::io::Read as _;
    use std::os::unix::process::ExitStatusExt as _;
    drop(child.stdin.take());
    let mut printed = String::new();
    child
        .stdout
        .take()
        .expect("piped stdout")
        .read_to_string(&mut printed)
        .expect("read to EOF");
    assert_eq!(
        printed, "released\n",
        "{who}: the descendant must not have been signalled"
    );
    let status = child.wait().expect("reap the root");
    assert_eq!(
        status.signal(),
        Some(signo),
        "{who}: the walk must have signalled the root"
    );
}

/// The descendant's `stat` is read by the snapshot, then by the walk's resolve of it, then by the
/// kill's re-verify, which the kernel refuses or shows as another start time. Only the root is
/// signalled. Each member's own pidfd reads as running, so the `stat` is what the
/// row is about. Mutants: "`descendants` resolves through `HostKernel`" (the re-verify becomes the
/// second read, which the row lets through), "the descendant loop's kill re-verifies through
/// `HostKernel`", "the kill ignores a start time that differs", each in `hard_kill` and in
/// `terminate`: the descendant is signalled.
///
/// A member whose identity cannot be read at kill time is `Unassessable`: `hard_kill` and `terminate`
/// both return an error naming it, and warn of nothing. It refused no signal, so `terminate`'s error is
/// `Unassessable` too. Mutant: "every member `terminate` did not signal is a refusal".
#[skuld::test]
fn every_id_walk_re_verifies_a_descendants_kill_through_its_kernel() {
    crate::log_capture::install();
    for ((name, walk), signo) in id_walks().into_iter().zip([libc::SIGKILL, libc::SIGTERM]) {
        for shows_a_new_owner in [false, true] {
            let (child, root, descendant) = live_member_with_descendant();
            let mark = crate::log_capture::mark();
            // The `/proc` path: the walk's ids are `starttime` ids.
            let root = ticks_id(root.pid());
            let new_owner = stat_of_a_new_owner(descendant.pid());
            let answer = if shows_a_new_owner {
                Ok(new_owner.as_slice())
            } else {
                Err(libc::EACCES)
            };
            let kernel = FakeKernel::over(&HostKernel)
                .live_without_pidfs(root.pid(), pidfd_of(root.pid()))
                .live_without_pidfs(descendant.pid(), pidfd_of(descendant.pid()))
                .on_read_after(&format!("{}/stat", descendant.pid()), 2, answer);
            let result = walk(&kernel, root);
            // A descendant shown as another process is gone, not left behind.
            let warned: Vec<_> = crate::log_capture::warns_since(mark, "treewalk:")
                .into_iter()
                .filter(|said| said.contains(&descendant.pid().to_string()))
                .collect();
            assert_eq!(
                warned,
                Vec::<String>::new(),
                "{name}, new owner {shows_a_new_owner}: an error is the report"
            );
            if shows_a_new_owner {
                assert!(result.is_ok(), "{name}: {result:?}");
            } else if name == "hard_kill" {
                assert_not_killed(result, descendant.pid(), &[]);
            } else {
                let err = result.expect_err("the descendant was not signalled");
                assert!(matches!(err, Error::Unassessable { .. }), "{err:?}");
                let below = err.failures_below();
                assert!(
                    matches!(below[..], [Error::Unassessable { detail, .. }]
                        if detail.starts_with(&format!("pid {}:", descendant.pid()))),
                    "{below:?}"
                );
            }
            release_with_a_signalled_root(name, child, signo);
        }
    }
}

/// A live root with one live descendant, and a kernel in which the descendant's identity cannot be
/// read (`EMFILE` on its pidfd). The `/proc` path: the root's id is a `starttime` id.
fn root_with_an_unreadable_descendant() -> (StdChild, ProcessId, ProcessId, FakeKernel<'static>) {
    let (child, root, descendant) = live_member_with_descendant();
    let root = ticks_id(root.pid());
    let kernel = FakeKernel::over(&HostKernel)
        .live_without_pidfs(root.pid(), pidfd_of(root.pid()))
        .on_pidfd_open(descendant.pid(), Err(rustix::io::Errno::MFILE));
    (child, root, descendant, kernel)
}

/// A descendant the walk cannot read is not signalled, and `hard_kill` and `Process::kill_tree`
/// are an error naming it and why, so a caller does not take the tree for killed. Mutants: "an
/// `Unknown` read is dropped as `Gone`": `Ok`; "`kill_tree` drops the walk's error".
#[skuld::test]
fn a_descendant_that_cannot_be_read_makes_hard_kill_and_kill_tree_err_naming_it() {
    let (child, root, descendant, kernel) = root_with_an_unreadable_descendant();
    let cause = format!("pid {} identity could not be read", descendant.pid());
    let left = super::hard_kill(&kernel, root, &super::ByIdentity::new(&kernel, root))
        .outcome()
        .into_result()
        .expect_err("a descendant was left");
    assert!(!left.members.is_empty(), "a descendant was left, not only the root");
    assert_not_killed(Err(left.into_error()), descendant.pid(), &[&cause]);
    release_with_a_signalled_root("hard_kill", child, libc::SIGKILL);

    let (child, root, descendant, kernel) = root_with_an_unreadable_descendant();
    let cause = format!("pid {} identity could not be read", descendant.pid());
    assert_not_killed(
        open_live(root).kill_tree_with("kill_tree", &kernel, None),
        descendant.pid(),
        &[&cause],
    );
    release_with_a_signalled_root("kill_tree", child, libc::SIGKILL);
}

/// `terminate_tree` signals what the walk read, and is an error naming the descendant it could not
/// read, with why. Mutants: "`terminate` drops the walk's unread candidates": `Ok`; "the outcome is
/// `NotSent`".
#[skuld::test]
fn a_descendant_that_cannot_be_read_makes_terminate_tree_err_naming_it_with_the_signal_sent() {
    let (child, root, descendant, kernel) = root_with_an_unreadable_descendant();

    let err = open_live(root)
        .terminate_tree_with(&kernel)
        .expect_err("a descendant was not read");

    assert_eq!(
        err.outcome(),
        crate::stop::SendOutcome::Sent,
        "the root took it: {err:?}"
    );
    assert!(matches!(err.error(), Error::Unassessable { .. }), "{err:?}");
    let below = err.error().failures_below();
    assert!(
        matches!(below[..], [Error::Unassessable { detail, .. }] if detail.starts_with(&format!("pid {}:", descendant.pid()))),
        "{below:?}"
    );
    let said = crate::error::Report(err.error()).to_string();
    assert!(said.contains("identity could not be read"), "{said}");
    release_with_a_signalled_root("terminate_tree", child, libc::SIGTERM);
}

/// A tree whose root refuses the `SIGTERM` and whose descendant cannot be read: the refusal decides the
/// variant and comes first, the unread descendant is beside it, and nothing was sent. Mutants: "the
/// unread candidate is dropped beside a refusal"; "an unread candidate decides the variant".
#[skuld::test]
fn a_refusal_beside_a_descendant_that_cannot_be_read_is_first_and_nothing_was_sent() {
    let (child, root, descendant, kernel) = root_with_an_unreadable_descendant();
    let process = open_live(root);
    let refused = crate::signal::seams::refuse_kills();

    let answer = process.terminate_tree_with(&kernel);
    drop(refused);

    let err = answer.expect_err("nobody was signalled");
    assert_eq!(err.outcome(), crate::stop::SendOutcome::NotSent, "{err:?}");
    assert!(matches!(err.error(), Error::Containment { .. }), "{err:?}");
    let below = err.error().failures_below();
    let [Error::Containment { detail: refusal, .. }, Error::Unassessable { detail: unread, .. }] = below[..] else {
        panic!("the refusal, then the unread descendant: {below:?}");
    };
    assert!(refusal.starts_with(&format!("pid {}:", root.pid())), "{refusal}");
    assert!(unread.starts_with(&format!("pid {}:", descendant.pid())), "{unread}");
    release(child);
}

/// A member the walk could not read is reported once, wherever it is reported from: through the real
/// `resolve_or_drop`, `hard_kill`, `children` and `terminate` name it in their error and warn of
/// nothing. Mutants: "the walk warns of a candidate it drops" (the error that names it then reports it
/// a second time); "`terminate` warns of it too".
#[skuld::test]
fn a_descendant_that_cannot_be_read_is_reported_once() {
    crate::log_capture::install();
    let warns_naming = |mark, descendant: ProcessId| -> Vec<String> {
        crate::log_capture::warns_since(mark, &format!("pid {}", descendant.pid()))
    };

    let (child, root, descendant, kernel) = root_with_an_unreadable_descendant();
    let mark = crate::log_capture::mark();
    super::hard_kill(&kernel, root, &super::ByIdentity::new(&kernel, root))
        .outcome()
        .into_result()
        .expect_err("a descendant was left");
    assert_eq!(
        warns_naming(mark, descendant),
        Vec::<String>::new(),
        "the error is the report"
    );
    release_with_a_signalled_root("hard_kill", child, libc::SIGKILL);

    let (child, root, descendant, kernel) = root_with_an_unreadable_descendant();
    let mark = crate::log_capture::mark();
    root.children_with(&kernel, Recursive::Yes)
        .expect_err("a descendant was not read");
    assert_eq!(
        warns_naming(mark, descendant),
        Vec::<String>::new(),
        "the error is the report"
    );
    release(child);

    let (child, root, descendant, kernel) = root_with_an_unreadable_descendant();
    let mark = crate::log_capture::mark();
    super::terminate(
        &kernel,
        root,
        &super::ByIdentity::new(&kernel, root),
        crate::containment::TreeStop::default(),
    )
    .0
    .into_tree_result()
    .expect_err("a descendant was not read");
    assert_eq!(
        warns_naming(mark, descendant),
        Vec::<String>::new(),
        "the error is the report"
    );
    release_with_a_signalled_root("terminate", child, libc::SIGTERM);
}

/// Every member left behind is in what `hard_kill` returns, the one that could not be read first, and
/// `hard_kill` warns of none: its caller reports, once. The made-up second member is `fault`'s, as no
/// real second descendant refuses a kill without setuid. Mutants: "`hard_kill` drops every member after
/// the first"; "`hard_kill` warns of the members after the first".
#[skuld::test]
fn every_member_left_behind_is_returned_and_none_is_warned_of() {
    use super::fault::{self, LeftBehind};
    crate::log_capture::install();
    let (child, root, descendant, kernel) = root_with_an_unreadable_descendant();
    let second = root.pid().wrapping_add(1);
    let mark = crate::log_capture::mark();
    fault::force_incomplete_once(LeftBehind::Descendant);
    let left = super::hard_kill(&kernel, root, &super::ByIdentity::new(&kernel, root))
        .outcome()
        .into_result()
        .expect_err("two members were left");
    let warned = crate::log_capture::warns_since(mark, "treewalk:");
    let pids: Vec<u32> =
        left.members
            .iter()
            .map(|member| match member {
                super::MemberLeft::Unread { pid, .. }
                | super::MemberLeft::Other(Error::MemberNotKilled { pid, .. }) => *pid,
                other => panic!("expected a member not killed, got {other:?}"),
            })
            .collect();
    assert_eq!(pids, [descendant.pid(), second], "{left:?}");
    assert!(left.root.is_none(), "{left:?}");
    assert_eq!(warned, Vec::<String>::new(), "the caller reports");
    release_with_a_signalled_root("hard_kill", child, libc::SIGKILL);
}

/// The members an earlier kill left, against a later walk that finds none of them
/// ([`with_earlier`](super::with_earlier)): each is killed by its identity again, and is
/// `MemberNotKilled` again while the kernel still cannot reach it.
///
/// Mutants: a member left is forgotten; it is not killed again.
#[skuld::test]
fn members_an_earlier_kill_left_are_killed_again_by_identity() {
    use super::{with_earlier, Left};
    let sends = crate::send_log::Capture::start();
    let (child, _, descendant, kernel) = root_with_an_unreadable_descendant();

    let again = with_earlier(&kernel, vec![Left::Resolved(descendant)], Ok(()))
        .0
        .expect_err("the kernel still cannot reach the descendant");
    assert_eq!(again.members.len(), 1, "{again:?}");
    assert_not_killed(
        Err(again.into_error()),
        descendant.pid(),
        &["identity could not be read: pidfd_open"],
    );
    assert_eq!(sends.entries(), [], "nothing was sent to it");
    release(child);
}

/// A walk that met a process it could not read leaves a tree that no later walk vouches for, though the
/// later walk reads that process and kills the whole tree. The root's handle sends nothing for the first
/// kill, so the root is there for the second.
///
/// Mutant: `hard_kill` never says that its walk met a process it could not read.
#[skuld::test]
fn a_complete_kill_after_one_that_met_a_process_unread_is_unassessable() {
    use crate::containment::{Mechanism, Tree};
    let (child, root, descendant, kernel) = root_with_an_unreadable_descendant();
    let owner =
        crate::test_support::stated_root::StatedRoot::with_state(root.pid(), || crate::signal::RootState::Unreaped);
    let tree = Tree::contained(Mechanism::Walk(super::Walker::over(root, HostKernel)));

    let first = tree.settle(super::hard_kill(&kernel, root, &owner).outcome()).answer;
    assert_not_killed(first.map(drop), descendant.pid(), &["identity could not be read"]);
    let root = ProcessId::of(root.pid()).found().expect("the root runs on");
    let (report, wait) = super::hard_kill(&HostKernel, root, &super::ByIdentity::new(&HostKernel, root)).split();
    assert!(
        matches!(report.outcome, TreeKillOutcome::Ran(Ok(()))),
        "premise: the later walk is complete: {report:?}"
    );

    let later = tree.settle(report.outcome).answer;

    assert!(matches!(later, Err(Error::Unassessable { .. })), "{later:?}");
    wait.wait(None).expect("the kill reached the descendant");
    assert_eq!(descendant.is_alive(), crate::identity::Liveness::Dead);
    drop(child);
}

/// A member a `SIGTERM` walk read, whose pidfd the kill's walk is refused, against a settlement that can
/// open it again and one that cannot: killed, it is not named as not killed; not killed, it is named once, for
/// its kill's own cause, with what the walk could not read, and why, beside it.
///
/// Mutants: the held member and the process the walk met are not matched; the walk's entry is dropped once an
/// earlier member is left.
#[skuld::test]
fn a_held_member_the_kills_walk_could_not_open_is_one_process_of_the_answer() {
    use crate::containment::{Mechanism, Tree};
    for opens_again in [true, false] {
        let (child, root, descendant, kernel) = root_with_an_unreadable_descendant();
        let owner =
            crate::test_support::stated_root::StatedRoot::with_state(root.pid(), || crate::signal::RootState::Unreaped);
        let settling = if opens_again {
            FakeKernel::over(&HostKernel)
        } else {
            FakeKernel::over(&HostKernel).on_pidfd_open(descendant.pid(), Err(rustix::io::Errno::NFILE))
        };
        let tree = Tree::contained(Mechanism::Walk(super::Walker::over(root, settling)));
        tree.hold_walked(
            super::Sighting::Listing(crate::test_child::over_fake::whole_listing(vec![descendant])),
            None,
        );

        let settled = tree.settle(super::hard_kill(&kernel, root, &owner).outcome());

        let answer = settled.answer.expect_err("what the walk met was never looked below");
        if opens_again {
            assert_eq!(settled.killed_again, [descendant]);
            assert!(matches!(answer, Error::Unassessable { .. }), "{answer:?}");
            assert_eq!(crate::error::first_os_code(&answer), Some(libc::EMFILE), "{answer:?}");
        } else {
            assert_eq!(settled.killed_again, []);
            let Error::MembersLeft { members, others } = &answer else {
                panic!("the member was not killed: {answer:?}");
            };
            assert_eq!(members.iter().count(), 1, "{members:?}");
            assert_eq!(crate::error::first_os_code(&answer), Some(libc::ENFILE), "{answer:?}");
            let beside = others.as_deref().expect("the walk's entry");
            assert!(
                matches!(beside, Error::Unassessable { detail, .. } if detail.contains(&format!("pid {}", descendant.pid()))),
                "{beside:?}"
            );
            assert_eq!(crate::error::first_os_code(beside), Some(libc::EMFILE), "{beside:?}");
            assert_not_killed(Err(answer), descendant.pid(), &["identity could not be read"]);
        }
        release(child);
    }
}

/// A member that is gone when its kill comes was sent nothing, so it is not waited for: opens of its pid
/// that fail from then on fail nothing. Its `stat` shows another start time from the kill's re-verify on.
///
/// Mutant: a member found gone is among those the kill waits for.
#[skuld::test]
fn a_member_gone_when_its_kill_comes_is_not_waited_for() {
    let (child, root, descendant) = live_member_with_descendant();
    let root = ticks_id(root.pid());
    let new_owner = stat_of_a_new_owner(descendant.pid());
    let stat = format!("{}/stat", descendant.pid());
    let kernel = FakeKernel::over(&HostKernel)
        .live_without_pidfs(root.pid(), pidfd_of(root.pid()))
        .live_without_pidfs(descendant.pid(), pidfd_of(descendant.pid()))
        .on_read_after(&stat, 2, Ok(new_owner.as_slice()))
        .on_pidfd_open_after_reads(descendant.pid(), &stat, 3, Err(rustix::io::Errno::MFILE));

    let (report, wait) = super::hard_kill(&kernel, root, &super::ByIdentity::new(&kernel, root)).split();

    report.outcome.into_result().expect("nothing is left");
    wait.wait(None).expect("nothing is waited for");
    release_with_a_signalled_root("hard_kill", child, libc::SIGKILL);
}

/// A member that the `SIGTERM` walk read and could not open for its send is in the walk's listing by its
/// identity, and is no process the walk could not read: the listing is complete, though the answer names
/// the member.
///
/// Mutant: whether the walk met a process unread is taken after the sends.
#[skuld::test]
fn a_member_that_could_not_be_opened_for_its_signal_is_listed_as_read() {
    let (child, root, descendant) = live_member_with_descendant();
    let root = ticks_id(root.pid());
    let kernel = FakeKernel::over(&HostKernel)
        .live_without_pidfs(root.pid(), pidfd_of(root.pid()))
        .live_without_pidfs(descendant.pid(), pidfd_of(descendant.pid()))
        .on_read_after(&format!("{}/stat", descendant.pid()), 2, Err(libc::EACCES));
    let read = ticks_id(descendant.pid());

    let walked = super::terminate(
        &kernel,
        root,
        &super::ByIdentity::new(&kernel, root),
        crate::containment::TreeStop::default(),
    );

    let (super::SendAnswer::Sent(Err(unsent)), super::Sighting::Listing(listing)) = walked else {
        panic!("the root was signalled and the descendant was not");
    };
    assert_eq!(unsent.failures_below().len(), 1, "{unsent:?}");
    assert_eq!(listing.members, [read]);
    assert!(listing.complete(), "{listing:?}");
    release_with_a_signalled_root("terminate", child, libc::SIGTERM);
}

/// `children` of a root with a descendant the walk cannot read is an error naming that pid and why,
/// never the short list. Mutant: "`children` takes the members and ignores `unassessed`".
#[skuld::test]
fn children_of_a_root_with_a_descendant_that_cannot_be_read_is_an_error_naming_it() {
    for recursive in [Recursive::No, Recursive::Yes] {
        let (child, root, descendant, kernel) = root_with_an_unreadable_descendant();
        assert_unassessable_naming(
            root.children_with(&kernel, recursive).map(|_| ()),
            &[&format!("pid {} identity could not be read", descendant.pid())],
        );
        release(child);
    }
}

/// The candidate's own `stat` names its parent, and the walk accepts it only under the parent the
/// snapshot gave it: a pid that exited and was reused since the snapshot, by a process of another
/// parent, is dropped. Mutants: "the resolver ignores the parent", "the resolver always drops".
#[skuld::test]
fn a_candidate_whose_stat_shows_another_parent_is_dropped() {
    const PID: u32 = 4242;
    use crate::identity::Key;

    let stat = crate::identity::stat_parse::stat_fixture("S", 777);
    let kernel = ticks_host(PID)
        .same_view()
        .on_read(&format!("{PID}/stat"), Ok(&stat))
        .on_read("1/stat", Ok(&crate::identity::stat_parse::stat_fixture("S", 5)));
    let parent = |pid| ProcessId::from_parts_for_test(pid, Key::for_test(5));
    // `stat_fixture` shows parent 1.
    assert_eq!(
        super::resolve_or_drop(&kernel, PID, parent(99), None).expect("a read"),
        None
    );
    assert!(super::resolve_or_drop(&kernel, PID, parent(1), None)
        .expect("a read")
        .is_some());
}

/// The kill of a `pidfs` id whose pidfd call failed says what the walk says of the same pid: the
/// error built from the same cause, a refusal included (`Unsupported`, with no `Unassessable` around
/// it). Mutant: "the kill wraps what the open failed with in its own `Unassessable`".
#[skuld::test]
fn a_failed_pidfd_call_is_the_same_error_at_the_kill_and_at_the_walk() {
    use rustix::io::Errno;
    const PID: u32 = 4242;
    let id = ProcessId::from_parts_for_test(PID, Key::Pidfs(100));
    // The writers keep each pidfd stand-in from polling readable.
    let mut writers = Vec::new();
    let mut from_pidfs_ino = |errno| {
        let (reader, writer) = std::io::pipe().expect("a pipe");
        writers.push(writer);
        FakeKernel::new()
            .on_pidfd_open(PID, Ok(reader.into()))
            .on_pidfs_ino(PID, Err(errno))
    };
    // A refusal is `Unsupported`; every other failure is `Unassessable` carrying the raw errno.
    let kernels = [
        ("EPERM", FakeKernel::new().on_pidfd_open(PID, Err(Errno::PERM)), None),
        ("ENOSYS", FakeKernel::new().on_pidfd_open(PID, Err(Errno::NOSYS)), None),
        ("EACCES", FakeKernel::new().on_pidfd_open(PID, Err(Errno::ACCESS)), None),
        ("ENODEV", FakeKernel::new().on_pidfd_open(PID, Err(Errno::NODEV)), None),
        (
            "EMFILE",
            FakeKernel::new().on_pidfd_open(PID, Err(Errno::MFILE)),
            Some(Errno::MFILE),
        ),
        ("EBADF from pidfs_ino", from_pidfs_ino(Errno::BADF), Some(Errno::BADF)),
        ("EPERM from pidfs_ino", from_pidfs_ino(Errno::PERM), Some(Errno::PERM)),
        (
            "ENOSYS from pidfs_ino",
            from_pidfs_ino(Errno::NOSYS),
            Some(Errno::NOSYS),
        ),
    ];
    for (row, kernel, errno) in kernels {
        let (_, cause) = ProcessId::of_with(&kernel, PID);
        let walk = crate::identity::unqueryable(&format!("pid {PID}"), cause);
        let outcome = super::kill_by_identity(&kernel, id, crate::signal::Sig::Graceful(crate::signal::Signal::Term));
        let super::KillOutcome::NotOpened(kill) = outcome else {
            panic!("{row}: expected NotOpened, got {outcome:?}");
        };
        assert_eq!(format!("{kill:?}"), format!("{walk:?}"), "{row}");
        match (errno, &kill) {
            (None, Error::Unsupported { .. }) => {}
            (Some(errno), Error::Unassessable { .. }) => {
                assert_eq!(crate::error::first_os_code(&kill), Some(errno.raw_os_error()), "{row}")
            }
            (_, other) => panic!("{row}: wrong shape: {other:?}"),
        }
    }
}

/// What the kill of a member leaves, when the open finished with an error that is no OS refusal of
/// the signal: `Unassessable` naming the pid and that its pidfd could not be proved to name it, the
/// finished error as the source. Neither a live thread nor a `poll` that reported `POLLERR` is a
/// refusal. Mutant: "a finished open error is the kill's own error".
#[track_caller]
fn assert_unproved(row: &str, outcome: super::KillOutcome, pid: u32) {
    let super::KillOutcome::NotOpened(Error::Unassessable { detail, source }) = outcome else {
        panic!("{row}: expected NotOpened(Unassessable), got {outcome:?}");
    };
    assert!(
        detail.contains(&format!("pid {pid}")) && detail.contains("its pidfd could not be proved to name it"),
        "{row}: {detail}"
    );
    let Some(source) = source else {
        panic!("{row}: the finished error is the source");
    };
    // The source is not repeated in the text.
    assert!(!detail.contains(&source.to_string()), "{row}: {detail}");
}

#[skuld::test]
fn the_kill_of_a_live_thread_that_leads_no_group_is_unassessable_not_a_refusal() {
    use rustix::io::Errno;
    use rustix::process::PidfdFlags;
    const PID: u32 = 4242;
    // The writer keeps the stand-in from polling readable: the thread is live.
    let (reader, _writer) = std::io::pipe().expect("a pipe");
    let kernel = FakeKernel::new()
        .on_pidfd_open_flags(PID, PidfdFlags::empty(), Err(Errno::INVAL))
        .on_pidfd_open_flags(PID, crate::identity::PIDFD_THREAD, Ok(reader.into()))
        .on_pidfs_ino(PID, Ok(Some(100)));
    let id = ProcessId::from_parts_for_test(PID, Key::Pidfs(100));
    let outcome = super::kill_by_identity(&kernel, id, crate::signal::Sig::Graceful(crate::signal::Signal::Term));
    assert_unproved("live thread", outcome, PID);
}

/// `POLLERR` has no errno: a pipe's write end with no reader reports it. Mutant: "a finished open
/// error is the kill's own error".
#[skuld::test]
fn the_kill_of_a_member_whose_poll_reports_pollerr_is_unassessable_not_a_refusal() {
    use rustix::io::Errno;
    use rustix::process::PidfdFlags;
    const PID: u32 = 4242;
    let (reader, writer) = std::io::pipe().expect("a pipe");
    drop(reader);
    let kernel = FakeKernel::new()
        .on_pidfd_open_flags(PID, PidfdFlags::empty(), Err(Errno::INVAL))
        .on_pidfd_open_flags(PID, crate::identity::PIDFD_THREAD, Ok(writer.into()))
        .on_pidfs_ino(PID, Ok(Some(100)));
    let id = ProcessId::from_parts_for_test(PID, Key::Pidfs(100));
    let outcome = super::kill_by_identity(&kernel, id, crate::signal::Sig::Graceful(crate::signal::Signal::Term));
    assert_unproved("POLLERR", outcome, PID);
}

/// A failed inode read says it is the inode read that failed, not `pidfd_open`, and keeps its errno,
/// a refusing one too: only `pidfd_open` is refused.
#[skuld::test]
fn a_failed_inode_read_is_named_by_the_kill() {
    use rustix::io::Errno;
    const PID: u32 = 4242;
    for errno in [Errno::BADF, Errno::PERM, Errno::NOSYS, Errno::ACCESS, Errno::NODEV] {
        let (reader, _writer) = std::io::pipe().expect("a pipe");
        let kernel = FakeKernel::new()
            .on_pidfd_open(PID, Ok(reader.into()))
            .on_pidfs_ino(PID, Err(errno));
        let id = ProcessId::from_parts_for_test(PID, Key::Pidfs(100));
        let outcome = super::kill_by_identity(&kernel, id, crate::signal::Sig::Graceful(crate::signal::Signal::Term));
        let super::KillOutcome::NotOpened(Error::Unassessable { detail, source }) = outcome else {
            panic!("{errno}: expected NotOpened(Unassessable), got {outcome:?}");
        };
        assert!(
            detail.contains("pidfs_ino") && !detail.contains("pidfd_open"),
            "{errno}: {detail}"
        );
        assert_eq!(
            source.and_then(|e| crate::error::first_os_code(&*e)),
            Some(errno.raw_os_error()),
            "{errno}"
        );
    }
}
