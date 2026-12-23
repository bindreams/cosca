//! The blanket `Kernel` impls (a borrow, a `Box` or an `Arc` of a kernel is one), and what the host's
//! `live_parent_id` answers.

use super::fake::FakeKernel;
use super::{HostKernel, Kernel};
use crate::identity::{own_unique_id, ReadErr, UniqInfo, UniqRead};
use crate::test_child::{blocker, wait_until_zombie, StdChild};

fn unique(unique_id: u64) -> UniqRead {
    UniqRead::Found(UniqInfo {
        unique_id,
        id_version: 1,
    })
}

/// A kernel handed over as a borrow, a `Box` or an `Arc` answers as the one it points to.
#[skuld::test]
fn a_pointer_to_a_kernel_is_a_kernel() {
    const PID: u32 = 4242;
    fn unique_of(kernel: impl Kernel) -> UniqRead {
        kernel.unique_info(PID)
    }
    let table = || FakeKernel::new().on_unique_info(PID, unique(5));

    let borrowed = table();
    assert_eq!(unique_of(&borrowed), unique(5));
    assert_eq!(unique_of(Box::new(table())), unique(5));
    assert_eq!(unique_of(std::sync::Arc::new(table())), unique(5));
}

/// A live child, and one that has exited and is not reaped.
fn live_and_zombie() -> (StdChild, StdChild) {
    let (live, mut zombie) = (blocker(), blocker());
    zombie.kill().expect("kill the blocker");
    wait_until_zombie(zombie.id());
    (live, zombie)
}

/// The parent's id tells this process's live child from a process it did not fork, here itself. A pid above the
/// kernel's limit stands in for a reaped one, whose number another process may have taken.
///
/// Mutants: the read returns the process's own id (`p_uniqueid`); it is made with `arg = 1`, which finds the
/// zombie.
#[skuld::test]
fn a_live_childs_parent_id_is_ours_and_a_zombie_or_a_pid_of_no_process_is_gone() {
    let own = own_unique_id().expect("own id");
    let (live, zombie) = live_and_zombie();
    let read = HostKernel.live_parent_id(live.id());
    assert!(matches!(read, Ok(parent) if parent == own), "a running child: {read:?}");
    let read = HostKernel.live_parent_id(std::process::id());
    assert!(matches!(read, Ok(parent) if parent != own), "this process: {read:?}");
    let read = HostKernel.live_parent_id(zombie.id());
    assert!(matches!(read, Err(ReadErr::Gone)), "an unreaped zombie: {read:?}");
    let read = HostKernel.live_parent_id(i32::MAX as u32);
    assert!(matches!(read, Err(ReadErr::Gone)), "a pid no process has: {read:?}");
}

/// Where this process may read nothing about another one, a live child and a zombie still read apart.
///
/// Mutant: a refused read is `Gone`.
#[skuld::test]
fn a_sandbox_that_denies_process_info_does_not_hide_whether_a_child_is_live() {
    let Some(_done) = crate::test_own_process::own_process(
        crate::test_own_process::test_path!(a_sandbox_that_denies_process_info_does_not_hide_whether_a_child_is_live),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let (live, zombie) = live_and_zombie();
    crate::test_support::deny_process_info();
    let read = HostKernel.unique_info(live.id());
    assert!(
        matches!(read, UniqRead::Refused(_)),
        "the precondition: the sandbox refuses the read: {read:?}"
    );
    let read = HostKernel.live_parent_id(live.id());
    assert!(matches!(read, Err(ReadErr::Refused(_))), "a running child: {read:?}");
    let read = HostKernel.live_parent_id(zombie.id());
    assert!(matches!(read, Err(ReadErr::Gone)), "an unreaped zombie: {read:?}");
}
