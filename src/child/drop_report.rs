//! The one report of a drop or a failed-run cleanup.
//!
//! An event is the drop (or the cleanup) of one handle. Its steps only collect what they found:
//! the root's state, the kill they skipped, a signal the OS refused.
//! [`DropReport`] composes all of it into a single line, or none when nothing is worth one. It logs
//! nothing: the line is a `warn` only where the teardown's result is dropped
//! ([`Remains::warn_dropped`]), and a call that returns the failures says them in its error.

use crate::child::owned::teardown::{Remains, TeardownOutcome};
use crate::containment::DropView;
use crate::error::Error;
use crate::signal::RootState;

/// What one drop or cleanup found, for its single line.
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

    /// Takes `torn`'s clause into the report: a clause worth a warn becomes a part of the line, and
    /// any other is logged at its level, led by the report's caller
    /// ([`TeardownOutcome::take_warn`]). What is left of `torn` is returned.
    pub(crate) fn fold_clause(&mut self, torn: TeardownOutcome) -> Remains {
        let (warn, remains) = torn.take_warn(self.view.caller);
        self.left.extend(warn);
        remains
    }

    /// The report's line, or `None` when there is nothing to report.
    pub(crate) fn line(self) -> Option<String> {
        let parts = self.parts();
        (!parts.is_empty()).then(|| format!("{}: {}", self.view.caller.label(), parts.join("; ")))
    }

    /// What the look at the root says that neither the fate nor a skipped kill's error does, for an
    /// error of the caller's: the words of a root this process does not pin, and the failure of a look
    /// that could not say whether the root was reaped.
    pub(crate) fn root_unsettled(&self) -> (Option<String>, Option<Error>) {
        match &self.view.root {
            RootState::Unpinned => (
                Some(format!(
                    "child {} is not pinned by this process ({}), and is neither signalled nor waited on",
                    self.view.root_pid,
                    crate::signal::UNPINNED_WHY
                )),
                None,
            ),
            // The skip's own error has it as its cause.
            RootState::Unknown(_) if self.skipped.is_some() => (None, None),
            RootState::Unknown(e) => (
                None,
                Some(Error::Unassessable {
                    detail: format!(
                        "the handle of child {} could not say whether it was reaped",
                        self.view.root_pid
                    ),
                    source: Some(crate::error::shared_io_cause(e)),
                }),
            ),
            RootState::Reaped | RootState::Unreaped => (None, None),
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
