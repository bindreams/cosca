//! A Unix start uses nothing its caller may take away once the start's future is dropped.

use crate::command::Command;

/// `run`, the start of `cmd` that the pool runs. It always runs, and its future holds nothing.
pub(super) fn withdrawable<R>(
    _cmd: &Command,
    _what: &'static str,
    run: impl FnOnce(&mut Command) -> R + Send + 'static,
) -> ((), impl FnOnce(&mut Command) -> Option<R> + Send + 'static) {
    ((), move |cmd: &mut Command| Some(run(cmd)))
}
