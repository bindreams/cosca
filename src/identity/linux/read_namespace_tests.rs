//! The identity reads against a REAL outer procfs, in re-exec'd children (see
//! `test_child::namespaces` for the group's gating).

use super::kernel::HostKernel;
use super::proc_view::{proc_view_with, ProcView};
use crate::identity::{Existence, FakeKernel, Liveness, ProcessId, Resolved};
use crate::test_child::fixture_path;
use crate::test_child::namespaces as ns;
use crate::test_child::pid_reuse::{in_fresh_pid_ns, reuse};
use crate::test_child::Console;
use crate::test_groups::{namespaces, pidfd_group_signal, Group};

/// pid 1 of a new pid namespace whose `/proc` is still the outer one: `/proc/1` is the outer
/// init. Also an inner-namespace child, whose pid the outer `/proc` may not hold or may give
/// to another process, and a spawn, whose child cannot be identified.
///
/// On pidfs (Linux 6.9+) every one of these reads works, since none asks `/proc`.
///
/// Mutants: "`current` reads `/proc/<getpid()>/stat`" - it carries the outer init's token, not a
/// pidfd inode; "`of` reads `/proc`" - `of(1)` resolves the outer init, or a live child is `Gone`
/// or `Unknown`; "a spawn reads its child's identity from `/proc`" - the spawn fails.
#[skuld::test]
fn namespaces_an_outer_procfs_does_not_matter_to_a_pidfs_identity(
    #[fixture(namespaces)] _group: &Group,
    #[fixture(pidfd_group_signal)] _pidfs: &Group,
) {
    ns::run(fixture_path!(fixture_outer_procfs_outer));
}

#[skuld::test]
fn fixture_outer_procfs_outer() {
    if !ns::is_child() {
        return;
    }
    ns::enter_new_pid_ns_for_children();
    ns::run(fixture_path!(fixture_outer_procfs_inner));
}

#[skuld::test]
fn fixture_outer_procfs_inner() {
    if !ns::is_child_in_new_pid_ns() {
        return;
    }
    assert_eq!(
        std::process::id(),
        1,
        "the fixture must be pid 1 of its own pid namespace"
    );
    let view = proc_view_with(&HostKernel);
    assert!(matches!(view, ProcView::Diverged), "got {view:?}");

    // On pidfs a process is told by its pidfd's inode, so the outer `/proc` is never read and the
    // reads that answered `Unknown` below Linux 6.9 (`/proc` rows: `read_tests`) answer.
    let current = ProcessId::current();
    assert_eq!(current.pid(), 1);
    assert!(
        current.pidfs_ino().is_some(),
        "a pidfs host gives current() its pidfd's inode"
    );

    assert_eq!(
        ProcessId::of(1),
        Resolved::Found(current),
        "pid 1 is this process, whatever /proc shows"
    );
    assert_eq!(current.exists(), Existence::Present);
    assert_eq!(current.is_alive(), Liveness::Alive);

    // A live child of the inner namespace: the outer `/proc` may not hold its pid or may give it to
    // another process; its pidfd does not care.
    let mut child = crate::test_child::blocker();
    let got = ProcessId::of(child.id());
    let Resolved::Found(id) = got else {
        panic!("an inner-namespace child: got {got:?}")
    };
    assert_eq!(id.exists(), Existence::Present);
    assert_eq!(id.is_alive(), Liveness::Alive);
    child.kill().expect("kill the child");
    child.wait().expect("reap the child");
    assert_eq!(id.exists(), Existence::Gone);

    // A pid no process can hold is gone whatever `/proc` shows.
    assert!(matches!(
        ProcessId::of(super::read_tests::NO_PROCESS_CAN_HOLD),
        Resolved::Gone
    ));

    // A spawn identifies its child by its pidfd, so it succeeds.
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.args(crate::test_child::BLOCKER_ARGV.iter().copied());
    let (stdin, writer) = crate::test_child::held_writer_stdin();
    cmd.stdin(stdin).expect("set stdin pipe");
    let spawned = cmd.spawn().expect("a spawn needs no /proc view on pidfs");
    // Released after the drop's kill: a kill that sent nothing exits 0.
    let teardown = crate::child::spawn::fault::release_between_kill_and_wait(writer);
    drop(spawned);
    teardown.assert_killed();
}

/// What the fakes state of a pid that changes holder during a `stat` read: the `stat` opened of a process
/// that is then reaped answers `ESRCH`, though another process has its number, and `kill(pid, 0)` answers
/// for that one.
fn a_stat_opened_before_the_pid_was_reused_answers_esrch_body() {
    use std::io::Read as _;

    let mut first = crate::test_child::blocker().into_inner();
    let pid = first.id();
    let mut stat = std::fs::File::open(format!("/proc/{pid}/stat")).expect("open the child's stat");
    first.kill().expect("kill the child");
    first.wait().expect("reap the child");
    let _reuser = reuse(pid);

    let read = stat.read_to_end(&mut Vec::new()).map_err(|e| e.raw_os_error());
    assert_eq!(read, Err(Some(libc::ESRCH)));
    let target = rustix::process::Pid::from_raw(pid as i32).expect("a child's pid is nonzero");
    assert_eq!(rustix::process::test_kill_process(target), Ok(()));
}
in_fresh_pid_ns!(
    namespaces_a_stat_opened_before_the_pid_was_reused_answers_esrch,
    fixture_reused_stat_driver,
    fixture_reused_stat_init,
    a_stat_opened_before_the_pid_was_reused_answers_esrch_body
);

/// A live process of another user under a `hidepid` mount: its `/proc` entry does not exist to this
/// reader (`ENOENT`), and `kill(pid, 0)` refuses it (`EPERM`). Where `/proc` tells processes apart (before
/// Linux 6.9), that is no answer about it: `Unknown`, never `Gone` or `Dead`.
///
/// Mutant: `signal_probe` reads `EPERM` as "no such process".
#[skuld::test]
fn namespaces_another_users_process_behind_hidepid_is_unknown(#[fixture(namespaces)] _group: &Group) {
    ns::run_dropping_to_nobody(fixture_path!(fixture_hidepid_driver));
}

#[skuld::test]
fn fixture_hidepid_driver() {
    if !ns::is_child() {
        return;
    }
    ns::enter_new_pid_ns_for_children();
    ns::run(fixture_path!(fixture_hidepid_reader));
}

#[skuld::test]
fn fixture_hidepid_reader() {
    if !ns::is_child_in_new_pid_ns() {
        return;
    }
    ns::enter_private_mount_ns();
    // `hidepid=invisible`, by the number that kernels before 5.8 take too.
    ns::mount_proc(std::path::Path::new("/proc"), c"hidepid=2");
    // Ended by the end of its stdin: this process may not signal it once it is `nobody`.
    let (mut child, stdin) = crate::test_child::blocker().into_parts();
    let pid = child.id();
    // The one fact stated is that a pidfd has no inode of its own; every refusal is the kernel's.
    let kernel = FakeKernel::over(&HostKernel)
        .on_pidfs_kept(Some(false))
        .on_pidfs_ino(pid, Ok(None));
    let id = ProcessId::of_with(&kernel, pid)
        .0
        .found()
        .expect("root reads its child");

    ns::drop_to_nobody();
    let stat = std::fs::File::open(format!("/proc/{pid}/stat")).map(drop);
    assert_eq!(
        stat.map_err(|e| e.raw_os_error()),
        Err(Some(libc::ENOENT)),
        "precondition: hidepid hides the child's stat"
    );
    let target = rustix::process::Pid::from_raw(pid as i32).expect("a child's pid is nonzero");
    assert_eq!(
        rustix::process::test_kill_process(target),
        Err(rustix::io::Errno::PERM),
        "precondition: kill(pid, 0) refuses the child"
    );

    let (read, _) = ProcessId::of_with(&kernel, pid);
    assert!(matches!(read, Resolved::Unknown), "got {read:?}");
    assert_eq!(id.exists_with(&kernel).0, Existence::Unknown);
    assert_eq!(id.is_alive_with(&kernel), Liveness::Unknown);

    drop(stdin);
    assert!(
        child.wait().expect("reap the child").success(),
        "the child lived until its stdin ended"
    );
}
