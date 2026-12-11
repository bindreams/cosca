//! [`ErrorPolicy`]: one value per behaviour, and which errors it passes over.

use super::*;

/// Mutant: the default passes over a code.
#[skuld::test]
fn default_is_stop() {
    assert_eq!(ErrorPolicy::default(), ErrorPolicy::STOP);
}

/// Mutant: an empty code set is kept as a policy of its own.
#[skuld::test]
fn empty_pass_over_is_stop() {
    assert_eq!(ErrorPolicy::pass_over([]), ErrorPolicy::STOP);
}

/// A policy that passes over nothing has no miss to choose: `FirstError` would never be reached.
///
/// Mutant: `with_miss` sets the miss whatever the codes.
#[skuld::test]
fn stop_with_miss_is_stop() {
    assert_eq!(ErrorPolicy::STOP.with_miss(MissKind::FirstError), ErrorPolicy::STOP);
    assert_eq!(
        ErrorPolicy::pass_over([]).with_miss(MissKind::FirstError),
        ErrorPolicy::STOP
    );
}

/// Mutant: the codes are kept as given.
#[skuld::test]
fn pass_over_dedups_and_sorts() {
    assert_eq!(ErrorPolicy::pass_over([5, 2, 5]), ErrorPolicy::pass_over([2, 5]));
}

/// Mutants: a code-less error is passed over by a code set; a code outside the set is passed over.
#[skuld::test]
fn passes_over_by_raw_code() {
    let code = std::io::Error::from_raw_os_error;
    let codeless = || std::io::Error::other("no code");
    for (policy, error, want) in [
        (ErrorPolicy::STOP, code(5), false),
        (ErrorPolicy::pass_over([2, 5]), code(5), true),
        (ErrorPolicy::pass_over([2, 5]), code(3), false),
        (ErrorPolicy::pass_over([5]), codeless(), false),
        (ErrorPolicy::PASS_OVER_ANY, code(3), true),
        (ErrorPolicy::PASS_OVER_ANY, codeless(), true),
    ] {
        assert_eq!(policy.passes_over(&error), want, "{policy:?}, {error}");
    }
}

/// Mutant: `with_miss` ignores its argument.
#[skuld::test]
fn with_miss_sets_the_miss_of_a_pass_over_policy() {
    let policy = ErrorPolicy::pass_over([13]).with_miss(MissKind::FirstError);
    assert_eq!(policy.miss(), MissKind::FirstError);
    assert_ne!(policy, ErrorPolicy::pass_over([13]));
}
