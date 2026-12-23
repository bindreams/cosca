//! The one warn of a drop or a failed-spawn cleanup.
//!
//! An event is the drop (or the cleanup) of one handle. Its steps only collect what they found:
//! the root's state, the kill they skipped, a signal the OS refused.
//! [`DropReport`] composes all of it into a single `warn`, or none when nothing is worth one.

use crate::child::owned::teardown::{Remains, TeardownOutcome};
use crate::containment::DropView;
use crate::signal::RootState;

/// What one drop or cleanup found, for its single `warn`.
pub(crate) struct DropReport<'a> {
    /// The look at the root.
    pub(crate) view: &'a DropView,
    /// What the drop did not do because the root's number is untrusted.
    pub(crate) skipped: Option<String>,
    /// The contained tree's teardown failure, if it failed.
    pub(crate) tree: Option<String>,
    /// What the signals could not do: a refused kill, a failed reap.
    pub(crate) left: Vec<String>,
}

impl<'a> DropReport<'a> {
    pub(crate) fn new(view: &'a DropView) -> DropReport<'a> {
        DropReport {
            view,
            skipped: None,
            tree: None,
            left: Vec::new(),
        }
    }

    /// Takes `torn`'s clause into the report, led by the report's caller: a clause the caller warns
    /// becomes a part of the one warn, and any other is logged at its level, led by the same caller
    /// ([`TeardownOutcome::take_warn`]). What is left of `torn` is returned.
    pub(crate) fn fold_clause(&mut self, torn: TeardownOutcome) -> Remains {
        let (warn, remains) = torn.take_warn(self.view.caller);
        self.left.extend(warn);
        remains
    }

    /// Log the report: one `warn`, or nothing when there is nothing to report.
    pub(crate) fn emit(self) {
        let parts = self.parts();
        if !parts.is_empty() {
            log::warn!("{}: {}", self.view.caller.label(), parts.join("; "));
        }
    }

    fn parts(&self) -> Vec<String> {
        let pid = self.view.root_pid;
        let mut parts: Vec<String> = Vec::new();

        if let Some(mut state) = self.state_text(pid) {
            if self.view.unsettled() {
                if let Some(action) = &self.skipped {
                    state.push_str(&format!(
                        ", so it does not {action}, whose number may belong to an unrelated process"
                    ));
                }
            }
            if matches!(self.view.root, RootState::Unpinned) {
                state.push_str("; the root itself is neither signalled nor waited on");
            }
            parts.push(state);
        }
        if let (RootState::Reaped, Some(action)) = (&self.view.root, &self.skipped) {
            let this = self.view.caller.this_event();
            parts.push(format!(
                "the root is already reaped, so {this} does not {action}, whose number may now belong to an \
                 unrelated process. Descendants that outlived the reaped root are not torn down by {this}"
            ));
        }
        parts.extend(self.tree.iter().cloned());
        parts.extend(self.left.iter().cloned());

        parts
    }

    /// The root's state, when it is worth a warn: unsettled.
    fn state_text(&self, pid: u32) -> Option<String> {
        match &self.view.root {
            RootState::Unpinned => Some(format!(
                "RootState::Unpinned: the root ({pid}) is not pinned by this process ({})",
                crate::signal::UNPINNED_WHY
            )),
            RootState::Unknown(e) => Some(format!(
                "RootState::Unknown: the root's ({pid}) own handle could not say whether it was reaped ({})",
                crate::error::Report(e)
            )),
            RootState::Reaped | RootState::Unreaped => None,
        }
    }
}
