//! What a later `kill_tree` does about a member an earlier one reached: a member seen to exit is not looked for again,
//! and one that no wait saw exit is.
//!
//! Each row drives a `Child` over a root and a mechanism of stated answers. A member is a real held child, which the
//! test ends and keeps unreaped (Windows: its handle open), so its number names no other process until the test is over.

use std::time::Duration;

#[cfg(target_os = "linux")]
use crate::containment::fake::undrained_edge;
use crate::containment::fake::{drained_edge, EdgeOwner, FakeContains, EDGE_KIND};
use crate::containment::Containment;
use crate::error::Error;
use crate::identity::{Key, ProcessId};
use crate::test_child::numbers::{alone, Numbers};
use crate::test_child::over_fake::{child_with, ended_at_the_block, live_member, root_looking};
use crate::test_own_process::Completion;

/// A `kill_tree` of a tree of `kind`, with the drain edge `edge`, that reached one member twice and sees it exit; then
/// the holder of the member's number is hidden, and the tree is killed again.
fn a_second_kill_after_the_member_was_seen_to_exit(alone: &Completion, kind: Containment, edge: Option<EdgeOwner>) {
    let numbers = Numbers::new();
    let (member, writer, id) = live_member();
    let id = numbers.name(id);
    let root = root_looking([]);
    let (fake, sends) = FakeContains::new(kind, false);
    let fake = fake
        .missing_the_root()
        .reaching([id, id])
        .through(numbers.kernel.clone());
    let child = child_with(
        &root,
        match edge {
            Some(edge) => fake.with_edge(edge),
            None => fake,
        },
    );
    let (_blocking, blocked) = ended_at_the_block(writer);
    child.kill_tree().expect("the member exited");
    assert!(blocked.get(), "the first kill waited for the member");
    numbers.hide(id, alone);
    crate::log_capture::install();
    let mark = crate::log_capture::mark();

    let answer = child.kill_tree();

    answer.expect("the first kill saw every member exit");
    let named = crate::log_capture::records_since(mark, &format!("pid {}", id.pid()));
    assert!(named.is_empty(), "the second kill did not ask for the pid: {named:?}");
    assert_eq!(
        sends.lock().unwrap().as_slice(),
        ["kill"],
        "the killed tree is sent nothing again"
    );
    _ = member.wait();
}

/// A member a `kill_tree` saw exit is over for good: a later one does not look for it, whoever holds its number by then.
///
/// Mutants: an exit seen is not taken out of the record; only one entry of the member is.
#[skuld::test]
fn a_kill_tree_does_not_look_again_for_a_member_an_earlier_one_saw_exit() {
    let done = alone!(a_kill_tree_does_not_look_again_for_a_member_an_earlier_one_saw_exit);
    a_second_kill_after_the_member_was_seen_to_exit(&done, Containment::Session, None);
}

/// [`a_kill_tree_does_not_look_again_for_a_member_an_earlier_one_saw_exit`] for a tree with a drain edge.
#[skuld::test]
fn a_kill_tree_with_an_edge_does_not_look_again_for_a_member_an_earlier_one_saw_exit() {
    let done = alone!(a_kill_tree_with_an_edge_does_not_look_again_for_a_member_an_earlier_one_saw_exit);
    let (_files, edge) = drained_edge();
    a_second_kill_after_the_member_was_seen_to_exit(&done, EDGE_KIND, Some(edge));
}

/// A kill cut short after it saw one member exit and before the other did, by its deadline or by the drop of its
/// future (`cut`), keeps what it saw: a later `kill_tree` looks only for the member still running.
fn a_kill_after_one_cut_short(alone: &Completion, cut: impl FnOnce(crate::Child, ProcessId) -> crate::Child) {
    let numbers = Numbers::new();
    let (gone, gone_writer, gone_id) = live_member();
    let (running, writer, running_id) = live_member();
    let (gone_id, running_id) = (numbers.name(gone_id), numbers.name(running_id));
    drop(gone_writer);
    crate::Process::open(gone_id)
        .expect("the member is openable")
        .expect("an unreaped member holds its number")
        .wait()
        .expect("the member exited");
    let root = root_looking([]);
    let (fake, _) = FakeContains::new(Containment::Session, false);
    let fake = fake.missing_the_root().reaching([gone_id, running_id]);
    let child = child_with(&root, fake.through(numbers.kernel.clone()));

    let child = cut(child, running_id);

    numbers.hide(gone_id, alone);
    let (_blocking, blocked) = ended_at_the_block(writer);
    child
        .kill_tree()
        .expect("the cut kill saw one member exit, and this one the other");
    assert!(blocked.get(), "the later kill waited for the running member");
    _ = gone.wait();
    _ = running.wait();
}

/// Mutant: the exits a wait saw are recorded at its end, and only when it ends well.
#[skuld::test]
fn a_kill_tree_that_ran_out_keeps_the_exits_it_saw() {
    let done = alone!(a_kill_tree_that_ran_out_keeps_the_exits_it_saw);
    a_kill_after_one_cut_short(&done, |child, running| {
        let answer = child.kill_tree_timeout(Duration::ZERO);
        assert!(
            matches!(&answer, Err(Error::TimedOut { members, .. }) if members == &[running]),
            "{answer:?}"
        );
        child
    });
}

/// Mutant: the exits an awaited wait saw are recorded at its end.
#[cfg(feature = "tokio")]
#[skuld::test]
async fn a_kill_tree_whose_future_is_dropped_keeps_the_exits_it_saw() {
    use std::future::Future as _;
    use std::task::{Context, Waker};

    let done = alone!(a_kill_tree_whose_future_is_dropped_keeps_the_exits_it_saw);
    a_kill_after_one_cut_short(&done, |child, _| {
        let child = crate::tokio::Child { inner: child };
        {
            let mut killing = std::pin::pin!(child.kill_tree());
            let polled = killing.as_mut().poll(&mut Context::from_waker(Waker::noop()));
            assert!(polled.is_pending(), "a member is running: {polled:?}");
        }
        child.inner
    });
}

/// A member is taken out by its whole identity: an earlier process with its number, long gone, takes out only itself.
///
/// Mutant: a member is taken out by its pid.
#[skuld::test]
fn an_exit_seen_takes_out_no_other_member_with_its_number() {
    let numbers = Numbers::new();
    let (member, writer, id) = live_member();
    let id = numbers.name(id);
    let earlier = ProcessId::from_parts_for_test(id.pid(), Key::for_test(1));
    let root = root_looking([]);
    let (fake, _) = FakeContains::new(Containment::Session, false);
    let fake = fake.missing_the_root().reaching([id, earlier]);
    let child = child_with(&root, fake.through(numbers.kernel.clone()));
    let cut = child.kill_tree_timeout(Duration::ZERO);
    assert!(
        matches!(&cut, Err(Error::TimedOut { members, .. }) if members == &[id]),
        "only the running member is waited for: {cut:?}"
    );
    let (_blocking, blocked) = ended_at_the_block(writer);

    let answer = child.kill_tree();

    assert!(
        blocked.get(),
        "the later kill returned with the member running: {answer:?}"
    );
    answer.expect("the member exited");
    _ = member.wait();
}

/// A member whose exit no wait saw stays recorded. On a tree with no edge that proves it empty, a later `kill_tree`
/// cannot tell the exit once the holder of the member's number is hidden, and says so each time.
///
/// Mutant: a refused open takes the member out, or is held back, on a tree with no edge.
#[skuld::test]
fn a_member_no_wait_saw_exit_is_looked_for_again() {
    let done = alone!(a_member_no_wait_saw_exit_is_looked_for_again);
    let numbers = Numbers::new();
    let (member, writer, id) = live_member();
    let id = numbers.name(id);
    let root = root_looking([]);
    let (fake, _) = FakeContains::new(Containment::Session, false);
    let fake = fake.missing_the_root().reaching([id]);
    let child = child_with(&root, fake.through(numbers.kernel.clone()));
    let cut = child.kill_tree_timeout(Duration::ZERO);
    assert!(matches!(cut, Err(Error::TimedOut { .. })), "{cut:?}");
    numbers.hide(id, &done);

    let answers = [child.kill_tree(), child.kill_tree()];

    for answer in answers {
        assert!(matches!(answer, Err(Error::Unassessable { .. })), "{answer:?}");
    }
    drop(writer);
    _ = member.wait();
}

/// The same member of a tree whose edge proves it empty has exited once the edge drained: the later `kill_tree` is
/// `Ok`, and the one after it does not look for the member again.
///
/// Mutants: a refused open is the answer though the edge drained; the drain leaves the member recorded.
#[cfg(any(windows, target_os = "linux"))]
#[skuld::test]
fn a_member_no_wait_saw_exit_is_settled_by_the_drain_that_proves_the_tree_empty() {
    let done = alone!(a_member_no_wait_saw_exit_is_settled_by_the_drain_that_proves_the_tree_empty);
    let numbers = Numbers::new();
    let (member, writer, id) = live_member();
    let id = numbers.name(id);
    let (_files, edge) = drained_edge();
    let root = root_looking([]);
    let (fake, _) = FakeContains::new(EDGE_KIND, false);
    let fake = fake.missing_the_root().reaching([id]).with_edge(edge);
    let child = child_with(&root, fake.through(numbers.kernel.clone()));
    let cut = child.kill_tree_timeout(Duration::ZERO);
    assert!(matches!(cut, Err(Error::TimedOut { .. })), "{cut:?}");
    numbers.hide(id, &done);
    crate::log_capture::install();

    child.kill_tree().expect("the tree drained");
    let mark = crate::log_capture::mark();
    child.kill_tree().expect("nothing is left to look for");

    let named = crate::log_capture::records_since(mark, &format!("pid {}", id.pid()));
    assert!(named.is_empty(), "the last call did not ask for the pid: {named:?}");
    drop(writer);
    _ = member.wait();
}

/// Kills a tree with the drain edge `edge` twice. The first call runs out with its member running. By the second, bounded
/// by `timeout`, a hidden thread that leads no group has the member's number: `pidfd_open` answers `errno`, and `/proc`
/// hides the record. `empty` then empties the edge. The member and the second answer.
#[cfg(target_os = "linux")]
fn a_later_kill_over_a_hidden_thread(
    errno: rustix::io::Errno,
    edge: EdgeOwner,
    timeout: Option<Duration>,
    empty: impl FnOnce(),
) -> (ProcessId, Result<(), Error>) {
    use crate::identity::{FakeKernel, HostKernel};

    let (member, writer, id) = live_member();
    let id = crate::identity::ticks_id(id.pid());
    let rows = std::sync::Arc::new(
        FakeKernel::over(&HostKernel)
            .same_view()
            .on_pidfd_open_flags_after_opens(id.pid(), rustix::process::PidfdFlags::empty(), 1, Err(errno)),
    );
    let root = root_looking([]);
    let (fake, _) = FakeContains::new(EDGE_KIND, false);
    let fake = fake.missing_the_root().reaching([id]).with_edge(edge);
    let child = child_with(&root, fake.through(rows.clone()));
    let cut = child.kill_tree_timeout(Duration::ZERO);
    assert!(
        matches!(&cut, Err(Error::TimedOut { members, .. }) if members == &[id]),
        "the first kill saw the member run: {cut:?}"
    );
    rows.state_read(&format!("{}/stat", id.pid()), Err(libc::EACCES));

    let answer = match timeout {
        Some(timeout) => child.kill_tree_timeout(timeout),
        None => child.kill_tree(),
    };

    assert_eq!(rows.pidfds_opened(), 1, "the later kill opened no pidfd");
    empty();
    drop(writer);
    _ = member.wait();
    (id, answer)
}

/// A hidden thread that leads no group holds the member's number: the drain settles it, as it settles a hidden process.
///
/// Mutant: only a hidden record behind an opened pidfd is held back.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_hidden_thread_on_a_members_number_is_settled_by_the_drain_that_proves_the_tree_empty() {
    for errno in [rustix::io::Errno::INVAL, rustix::io::Errno::NOENT] {
        let (_files, edge) = drained_edge();

        let (_, answer) = a_later_kill_over_a_hidden_thread(errno, edge, None, || {});

        assert!(answer.is_ok(), "{errno}: the tree drained: {answer:?}");
    }
}

/// Without the drain nothing says that the member is gone, and the answer names it.
///
/// Mutant: the refusal is dropped though the edge ran out.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_hidden_thread_on_a_members_number_is_named_when_the_drain_is_not_seen_in_time() {
    for errno in [rustix::io::Errno::INVAL, rustix::io::Errno::NOENT] {
        let (_kept, edge, empty) = undrained_edge();

        let (id, answer) = a_later_kill_over_a_hidden_thread(errno, edge, Some(Duration::ZERO), empty);

        let Err(error @ Error::TimedOut { members, .. }) = &answer else {
            panic!("{errno}: the tree had not drained: {answer:?}");
        };
        assert!(
            members.is_empty(),
            "{errno}: the member was not seen running: {error:?}"
        );
        assert!(
            crate::error::said(error)
                .contains(&format!("pid {} was killed, but its exit cannot be observed", id.pid())),
            "{errno}: {error:?}"
        );
    }
}
