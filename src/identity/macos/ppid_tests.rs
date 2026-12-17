//! The ordered read: a refused read is `Unknown`, also when a walk's candidate is read under a parent,
//! and a read of another process than the one expected is `Gone`.
//! The rows for a candidate and its parent that run on every platform are in `identity::tree_tests`.

use crate::identity::{FakeKernel, HostKernel, Key, ProcessId, Resolved};
use crate::test_child::{live_exiting_member, release_unsignalled};

/// A candidate whose record cannot be read for its parent (the read is refused) is `Unknown`,
/// blaming the candidate and not the parent: not `Gone`, which would drop a live process from the
/// walk, and not a match.
///
/// Mutant: `of_ordered_with` reads a refused parent read as `Gone` or as the named parent.
#[skuld::test]
fn a_candidate_whose_parent_read_is_refused_is_unknown() {
    let (child, kid) = live_exiting_member();
    let kernel = FakeKernel::over(&HostKernel).on_record_refused(kid.pid());
    let parent = Some(ProcessId::current());
    let (read, cause) = ProcessId::of_ordered_with(&kernel, kid.pid(), parent, None, None);
    release_unsignalled(child);
    assert_eq!(read, Resolved::Unknown);
    assert_eq!(cause.blamed_parent(), None);
}

/// A record whose key is not the `expected` one is another process's: `Gone`, with or without a
/// parent named. The record with the expected key is found.
///
/// Mutant: `ordered_read` ignores `expected`.
#[skuld::test]
fn a_record_with_another_key_than_the_expected_one_is_gone() {
    let (child, kid) = live_exiting_member();
    let host = &crate::identity::HostKernel;
    let read = |expected: Key, parent| ProcessId::of_ordered_with(host, kid.pid(), parent, Some(expected), None).0;
    let other = kid.with_other_value().key();
    let found = read(kid.key(), None);
    let gone_alone = read(other, None);
    let gone_under = read(other, Some(ProcessId::current()));
    release_unsignalled(child);
    assert!(matches!(found, Resolved::Found(_)), "{found:?}");
    assert_eq!(gone_alone, Resolved::Gone);
    assert_eq!(gone_under, Resolved::Gone);
}
