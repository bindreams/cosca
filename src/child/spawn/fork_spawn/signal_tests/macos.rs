//! What macOS's plain fork alone does with a signal.

use super::super::macos_tests::start_ordinary;
use super::{assert_a_stop_signal_before_the_reset, at_its_default};
use crate::test_own_process::{own_process, test_path};

/// A stop signal at its default stops an ordinary spawn's child, as it would the program: a Ctrl-Z stops it with this
/// process. Once it is continued, its program runs, and the spawn returns.
///
/// Mutant: the reset gives a stop signal at its default the child's own handler.
#[skuld::test]
fn a_stop_signal_at_its_default_stops_an_ordinary_spawn_until_it_is_continued() {
    let Some(_done) = own_process(
        test_path!(a_stop_signal_at_its_default_stops_an_ordinary_spawn_until_it_is_continued),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    assert_a_stop_signal_before_the_reset(at_its_default, true, |fork, program| {
        start_ordinary(fork, program).unwrap_or_else(|failure| panic!("the spawn failed: {failure:?}"))
    });
}
