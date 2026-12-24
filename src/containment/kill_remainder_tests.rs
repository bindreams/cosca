//! The order in which the record hands its members to a later wait.

use super::KillRemainder;
use crate::containment::dispatch::RootEnded;
use crate::containment::tree_kill::Placing;
use crate::identity::{Key, ProcessId};

fn id(pid: u32) -> ProcessId {
    ProcessId::from_parts_for_test(pid, Key::for_test(u64::from(pid)))
}

/// A later wait takes the members in the order they were first recorded, whatever recorded one again since. One that was
/// settled and is recorded anew comes last.
///
/// Mutants: the members are not ordered; a member recorded again moves to the end.
#[skuld::test]
fn a_later_wait_takes_the_members_in_the_order_they_were_first_recorded() {
    let remainder = KillRemainder::default();
    remainder.record([8, 3, 5, 1, 9, 2, 7, 4].map(id), &[]);
    remainder.settle(id(5));
    remainder.record([2, 5, 3].map(id), &[]);

    let earlier = remainder.placed(Placing::default(), &RootEnded::default());

    assert_eq!(earlier.reached, [8, 3, 1, 9, 2, 7, 4, 5].map(id));
}
