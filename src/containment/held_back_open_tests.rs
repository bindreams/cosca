//! A wait whose open of a member is refused so that nothing says who holds the member's number, beside a drain edge
//! that proves the tree empty: the refusal is settled by the drain, and only by it. Each row makes the wait sync and
//! awaited.

use std::time::Duration;

use super::tree_kill_tests::FailingEdge;
use crate::containment::dispatch::TreeKillOutcome;
use crate::containment::drain_edge::DrainEdge;
#[cfg(windows)]
use crate::containment::fake::EdgeOwner;
use crate::containment::fake::{drained_edge, edge_of, undrained_edge};
use crate::containment::kill_remainder::KillRemainder;
use crate::containment::{KillWait, TreeKill};
use crate::error::{said, Error};
use crate::identity::{Kernel, ProcessId};
use crate::stop::Deadline;
use crate::test_child::numbers::{alone, Numbers};
use crate::test_child::over_fake::live_member;

/// The wait of a landed kill that reached `members`, which it takes out of `reached`, and `edge`.
fn wait_for<'a>(
    kernel: &'a dyn Kernel,
    members: &[ProcessId],
    edge: DrainEdge<'a>,
    reached: &'a KillRemainder,
) -> KillWait<'a> {
    reached.record(members.iter().copied(), &[]);
    let (_, mut wait) =
        TreeKill::listed(TreeKillOutcome::Ran(Ok(())), members.to_vec(), Vec::new(), edge, kernel).split_unrooted();
    wait.settles_in(reached);
    wait.without_root()
}

/// Makes a wait, to its end or until the timeout.
type Waiter<'w> = &'w dyn Fn(KillWait<'_>, Option<Duration>) -> Result<(), Error>;

/// Runs `row` with the sync wait and with the awaited one.
fn each_way(row: impl Fn(Waiter<'_>)) {
    row(&|wait, timeout| wait.wait(timeout.and_then(Deadline::real)));
    #[cfg(feature = "tokio")]
    {
        let runtime = ::tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");
        row(&|wait, timeout| runtime.block_on(async { wait.wait_async(timeout.and_then(Deadline::tokio)).await }));
    }
}

/// The drain shows every member gone, so whoever holds the number is no member: the wait is `Ok`, says at `debug` what
/// it dropped, once, and leaves nothing for a later wait to look for.
///
/// Mutants: the refusal joins the answer though the edge drained; it is dropped unlogged; the member stays recorded.
#[skuld::test]
fn a_member_whose_numbers_holder_is_hidden_has_exited_once_the_tree_drained() {
    let done = alone!(a_member_whose_numbers_holder_is_hidden_has_exited_once_the_tree_drained);
    let numbers = Numbers::new();
    let (holder, writer, id) = live_member();
    let id = numbers.name(id);
    numbers.hide(id, &done);
    crate::log_capture::install();

    each_way(|wait| {
        let (_files, edge) = drained_edge();
        let reached = KillRemainder::default();
        let mark = crate::log_capture::mark();

        wait(wait_for(&*numbers.kernel, &[id], edge_of(&edge), &reached), None).expect("the tree drained");

        let dropped = crate::log_capture::records_since_on_current_thread(mark, "the tree has drained");
        assert!(
            matches!(dropped.as_slice(), [(log::Level::Debug, text)] if text.contains(&format!("pid {}", id.pid()))),
            "the dropped refusal is logged once: {dropped:?}"
        );
        assert_eq!(reached.unsettled(), [], "no later wait looks for the member");
    });
    drop(writer);
    _ = holder.wait();
}

/// A tree not seen to drain says nothing of the member: the refusal is below the timeout, and the member is looked for
/// again.
///
/// Mutant: the refusal is dropped though the edge ran out.
#[skuld::test]
fn a_member_whose_numbers_holder_is_hidden_is_named_when_the_drain_is_not_seen_in_time() {
    let done = alone!(a_member_whose_numbers_holder_is_hidden_is_named_when_the_drain_is_not_seen_in_time);
    let numbers = Numbers::new();
    let (holder, writer, id) = live_member();
    let id = numbers.name(id);
    numbers.hide(id, &done);

    each_way(|wait| {
        let (_kept, edge, empty) = undrained_edge();
        let reached = KillRemainder::default();

        let answer = wait(
            wait_for(&*numbers.kernel, &[id], edge_of(&edge), &reached),
            Some(Duration::ZERO),
        );

        let Err(error @ Error::TimedOut { members, .. }) = &answer else {
            panic!("the tree had not drained: {answer:?}");
        };
        assert!(members.is_empty(), "the member was not seen running: {error:?}");
        assert!(
            said(error).contains(&format!("pid {} was killed, but its exit cannot be observed", id.pid())),
            "{error:?}"
        );
        assert_eq!(reached.unsettled(), [id], "a later wait looks for the member");
        empty();
    });
    drop(writer);
    _ = holder.wait();
}

/// An edge that could not be waited on proves nothing: both failures are the answer, the member's first, and the member
/// is looked for again.
///
/// Mutant: the refusal is dropped though the edge failed.
#[skuld::test]
fn a_member_whose_numbers_holder_is_hidden_is_named_when_the_edge_fails() {
    let done = alone!(a_member_whose_numbers_holder_is_hidden_is_named_when_the_edge_fails);
    let numbers = Numbers::new();
    let (holder, writer, id) = live_member();
    let id = numbers.name(id);
    numbers.hide(id, &done);

    each_way(|wait| {
        let failing = FailingEdge::new();
        let reached = KillRemainder::default();

        let answer = wait(wait_for(&*numbers.kernel, &[id], failing.edge(), &reached), None);

        let Err(Error::Unassessable {
            detail,
            source: Some(source),
        }) = &answer
        else {
            panic!("neither the member's exit nor the drain could be observed: {answer:?}");
        };
        assert!(detail.contains(&format!("pid {} was killed", id.pid())), "{detail}");
        let Error::Several(list) = &**source else {
            panic!("the edge's failure is beside the member's: {source:?}");
        };
        assert_eq!(list.iter().len(), 2, "{list:?}");
        assert_eq!(reached.unsettled(), [id], "a later wait looks for the member");
    });
    drop(writer);
    _ = holder.wait();
}

/// An open that failed for any other reason says nothing of who holds the number, and the drain does not settle it.
///
/// Mutant: every failed open is held back.
#[cfg(target_os = "linux")]
#[skuld::test]
fn an_open_that_failed_for_another_reason_is_the_answer_though_the_tree_drained() {
    use crate::identity::{FakeKernel, HostKernel};
    use rustix::io::Errno;

    let (member, writer, id) = live_member();
    let id = crate::identity::ticks_id(id.pid());
    let stat = format!("{}/stat", id.pid());
    let rows = || FakeKernel::over(&HostKernel);
    let cases = [
        ("no pidfd is left", rows().on_pidfd_open(id.pid(), Err(Errno::MFILE))),
        ("/proc cannot be opened", rows().open_proc_fails(Errno::ACCESS)),
        ("the record cannot be read", rows().on_read(&stat, Err(libc::EIO))),
        ("the record is no stat", rows().on_read(&stat, Ok(b"garbled"))),
    ];
    for (case, kernel) in &cases {
        each_way(|wait| {
            let (_files, edge) = drained_edge();
            let reached = KillRemainder::default();

            let answer = wait(wait_for(kernel, &[id], edge_of(&edge), &reached), None);

            assert!(
                matches!(&answer, Err(Error::Unassessable { detail, .. })
                    if detail.contains(&format!("pid {} was killed", id.pid()))),
                "{case}: {answer:?}"
            );
            assert_eq!(reached.unsettled(), [id], "{case}");
        });
    }
    drop(writer);
    _ = member.wait();
}

/// The member itself was opened and only its exit cannot be looked at: that is no doubt about who holds the number, and
/// the drain does not settle it.
///
/// Mutant: a failed look is held back as a refused open is.
#[cfg(windows)]
#[skuld::test]
fn a_member_that_refuses_the_look_is_the_answer_though_the_tree_drained() {
    use crate::identity::HostKernel;

    let done = alone!(a_member_that_refuses_the_look_is_the_answer_though_the_tree_drained);
    let member = crate::identity::windows_fixture::spawn_query_only(&done);
    let id = crate::identity::windows_identity_from_handle_result(&HostKernel, member.handle(), member.pid())
        .expect("the member's identity");

    each_way(|wait| {
        let (_files, edge) = drained_edge();
        let reached = KillRemainder::default();

        let answer = wait(wait_for(&HostKernel, &[id], edge_of(&edge), &reached), None);

        assert!(
            matches!(&answer, Err(Error::Unassessable { detail, .. })
                if detail.contains(&format!("pid {} was killed", id.pid()))),
            "{answer:?}"
        );
        assert_eq!(reached.unsettled(), [id]);
    });
}

/// The member opened and its identity cannot be read: the open failed, and not because its holder is hidden, so the
/// drain does not settle it.
///
/// Mutant: a failed identity read after the open is a hidden holder.
#[cfg(windows)]
#[skuld::test]
fn a_member_whose_identity_cannot_be_read_is_the_answer_though_the_tree_drained() {
    use windows::Win32::Foundation::ERROR_ACCESS_DENIED;

    use crate::identity::{FakeKernel, HostKernel};

    let (member, writer, id) = live_member();

    each_way(|wait| {
        let kernel = FakeKernel::over(&HostKernel).on_creation_token(id.pid(), Err(ERROR_ACCESS_DENIED.to_hresult()));
        let (_files, edge) = drained_edge();
        let reached = KillRemainder::default();

        let answer = wait(wait_for(&kernel, &[id], edge_of(&edge), &reached), None);

        assert!(
            matches!(&answer, Err(Error::Unassessable { detail, .. })
                if detail.contains(&format!("pid {} was killed", id.pid()))),
            "{answer:?}"
        );
        assert_eq!(reached.unsettled(), [id]);
        assert!(kernel.all_rows_taken(), "the open read the identity");
    });
    drop(writer);
    _ = member.wait();
}

/// A Job's list can read empty while a member is still ending. One whose open was refused, and which answers the
/// snapshot's query by then, is waited for by the edge: the wait blocks on it and returns once it has exited.
///
/// Mutant: a held-back member goes in `settled`, so the edge leaves it out.
#[cfg(windows)]
#[skuld::test]
fn a_held_back_member_of_a_job_that_is_off_its_list_and_running_is_waited_for_by_the_edge() {
    use std::cell::Cell;
    use std::rc::Rc;

    use crate::containment::windows::fault::force_job_pid_list;
    use crate::identity::windows_fixture::{allow_every_open_by_pid, spawn_query_only_without_console};
    use crate::identity::{HostKernel, Liveness};

    let done = alone!(a_held_back_member_of_a_job_that_is_off_its_list_and_running_is_waited_for_by_the_edge);
    let numbers = Numbers::new();
    // With no console, so that no console host joins the job beside it.
    let member = Rc::new(spawn_query_only_without_console(&done));
    let id = crate::identity::windows_identity_from_handle_result(&HostKernel, member.handle(), member.pid())
        .expect("the member's identity");
    let (other, other_writer, other_id) = live_member();
    let job = EdgeOwner::create_empty_for_test();
    job.assign_for_test(member.handle().0)
        .expect("assign the member to the job");
    numbers.hide(id, &done);
    let reached = KillRemainder::default();
    let _list = force_job_pid_list(Vec::new());
    // The wait's first block is on the other member. Its second is the edge's, on the member held back.
    let blocks = Rc::new(Cell::new(0));
    let mut other_writer = Some(other_writer);
    let _blocking = crate::wait::block_probe::on_each_block({
        let (blocks, member) = (blocks.clone(), member.clone());
        move |_| {
            blocks.set(blocks.get() + 1);
            if let Some(other_writer) = other_writer.take() {
                allow_every_open_by_pid(id.pid());
                drop(other_writer);
            } else {
                member.terminate();
            }
        }
    });

    let answer = wait_for(&*numbers.kernel, &[id, other_id], edge_of(&job), &reached).wait(None);

    let alive = id.is_alive();
    assert_eq!(
        blocks.get(),
        2,
        "the edge did not wait for the held-back member: {answer:?}"
    );
    answer.expect("every member exited");
    assert_eq!(alive, Liveness::Dead, "the member exited before the wait returned");
    assert_eq!(reached.unsettled(), [], "no later wait looks for either member");
    _ = other.wait();
}
