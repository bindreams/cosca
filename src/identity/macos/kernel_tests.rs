//! The blanket `Kernel` impls (a borrow, a `Box` or an `Arc` of a kernel is one), and what the host's
//! `is_live` answers.

use super::fake::FakeKernel;
use super::{HostKernel, Kernel};
use crate::identity::{UniqInfo, UniqRead};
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

/// A pid above the kernel's limit stands in for a reaped one, whose number another process may have taken.
///
/// Mutant: the read is made with `arg = 1`, which finds the zombie.
#[skuld::test]
fn a_live_child_is_live_and_a_zombie_or_a_pid_of_no_process_is_not() {
    let (live, zombie) = live_and_zombie();
    assert!(HostKernel.is_live(live.id()), "a running child");
    assert!(!HostKernel.is_live(zombie.id()), "an unreaped zombie");
    assert!(!HostKernel.is_live(i32::MAX as u32), "a pid no process has");
}

/// Where this process may read nothing about another one, a live child and a zombie still read apart.
///
/// Mutant: a refused read is a pid that is not live.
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
    assert!(HostKernel.is_live(live.id()), "a running child");
    assert!(!HostKernel.is_live(zombie.id()), "an unreaped zombie");
}
