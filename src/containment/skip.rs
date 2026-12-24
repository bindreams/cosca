//! What a mechanism that names its tree by the root's number did not send, as the mechanism says it
//! ([`Skip`], in the outcome of its kill and of its terminate), and how a tree call words it
//! ([`SkipCall`]).

use crate::containment::root::Refusal;
use crate::error::Error;
use crate::stop::SendOutcome;

/// What a kill or a terminate skipped because the root's number may not name the root.
#[derive(Debug)]
#[cfg_attr(
    not(unix),
    allow(dead_code, reason = "only a Unix mechanism skips by the root's number")
)]
pub(crate) struct Skip {
    /// What the skip left undone, as an action ("kill its process group (pgid 7)").
    pub(crate) action: String,
    pub(crate) why: Why,
    /// Linux: the root's handle still reaches the root exactly, so the caller sends the call's signal
    /// to the root alone, through its hold.
    pub(crate) root_alone: bool,
    /// macOS: the sweep by identity a fd marker still makes of its holders, which no reuse of a pid
    /// redirects. `None`: the mechanism has none.
    pub(crate) holders: Option<Result<(), Error>>,
    /// macOS: a graceful sweep of the holders reached none, so it sent nothing ([`outcome`](Skip::outcome)):
    /// the marker had none, or those it had were gone, refused or unassessable ([`holders`](Skip::holders)
    /// then holds the failure, if there is one).
    pub(crate) no_holder_reached: bool,
}

impl Skip {
    /// How the graceful sweep of the holders went as a send: [`NotSent`](SendOutcome::NotSent) when it
    /// reached no holder, else [`Sent`](SendOutcome::Sent).
    pub(crate) fn outcome(&self) -> SendOutcome {
        if self.no_holder_reached {
            SendOutcome::NotSent
        } else {
            SendOutcome::Sent
        }
    }
}

#[cfg(unix)]
impl Skip {
    /// Whether the handle already killed the tree and the reason for the skip is one a kill does not
    /// outlive ([`moot_after_kill`](Skip::moot_after_kill)). There is nothing left for the skip to
    /// leave undone.
    pub(crate) fn is_moot(&self, tree: &crate::containment::Tree) -> bool {
        tree.is_killed() && self.moot_after_kill()
    }

    /// Whether the root's handle still reaches the root exactly: a root whose state could not be read
    /// (`Unknown`) is still this process's unreaped child, as far as anything shows. A reaped or an
    /// `Unpinned` root is not this handle's to signal.
    pub(crate) fn root_pinned(&self) -> bool {
        matches!(self.why.root_state(), crate::signal::RootState::Unknown(_))
    }

    /// Whether the reason is one a kill of the tree does not outlive: the root's number cannot be
    /// trusted (macOS). A root reaped by another leaves descendants a kill by number may still owe.
    pub(crate) fn moot_after_kill(&self) -> bool {
        matches!(&self.why, Why::Untrusted { .. })
    }

    /// The error of a sweep that skipped what the root's number names: the holders' sweep's own
    /// error when it failed, else `Unassessable`, which says [`why`](Skip::why), with the error behind it
    /// as its `source`, or a peer of the holders' error's own.
    pub(crate) fn sweep_error(self) -> Error {
        match self.holders {
            Some(Err(e)) => e.with_peers(self.why.cause()),
            _ => Error::Unassessable {
                detail: format!("{}: its tree did not {}", self.why.said(), self.action),
                source: self.why.cause(),
            },
        }
    }
}

/// Why the root's number was not used.
#[derive(Debug)]
#[cfg_attr(
    not(unix),
    allow(dead_code, reason = "only a Unix mechanism skips by the root's number")
)]
pub(crate) enum Why {
    /// macOS: the root is `Unpinned` or `Unknown`; `why` says which, and `cause` is the error of an
    /// `Unknown`, shared with the state it came from: present exactly for an `Unknown`.
    Untrusted {
        why: String,
        cause: Option<std::sync::Arc<std::io::Error>>,
    },
    /// The pid may name another process, for this reason. The second is its cause joined with the error
    /// of the group probe that failed after it, if one did ([`Refusal::cause_after`]).
    MayNameAnother(Refusal, Option<std::sync::Arc<Error>>),
}

#[cfg(unix)]
impl Why {
    /// [`Why::Untrusted`] for `state`, the root's own handle's answer.
    pub(crate) fn untrusted(state: &crate::signal::RootState) -> Why {
        Why::Untrusted {
            why: crate::signal::why_untrusted(state),
            cause: match state {
                crate::signal::RootState::Unknown(e) => Some(std::sync::Arc::clone(e)),
                _ => None,
            },
        }
    }

    /// This reason in words, without the error behind it ([`cause`](Self::cause)).
    fn said(&self) -> String {
        match self {
            Why::Untrusted { why, .. } => why.clone(),
            Why::MayNameAnother(refusal, _) => format!("{refusal}, so its number may name another process"),
        }
    }

    /// Whether every later call is stopped too: the root was reaped elsewhere, so its number is free for good, and its
    /// handle names no group. After a look or a probe that failed, a later one can succeed.
    fn is_final(&self) -> bool {
        match self {
            Why::MayNameAnother(Refusal::ReapedElsewhere(_), None) => true,
            Why::MayNameAnother(Refusal::ReapedElsewhere(_), Some(_))
            | Why::MayNameAnother(Refusal::Unsure(..) | Refusal::Unpinned(_), _)
            | Why::Untrusted { .. } => false,
        }
    }

    /// The error behind this reason, shared ([`crate::error::shared_io`]).
    pub(crate) fn cause(&self) -> Option<std::sync::Arc<Error>> {
        match self {
            Why::Untrusted { cause, .. } => cause.as_ref().map(crate::error::shared_io_cause),
            Why::MayNameAnother(refusal, causes) => causes.clone().or_else(|| refusal.cause()),
        }
    }

    /// The root's state as the read that stopped the send found it.
    pub(crate) fn root_state(&self) -> crate::signal::RootState {
        use crate::signal::RootState;
        match self {
            Why::Untrusted { cause: Some(e), .. } => RootState::Unknown(std::sync::Arc::clone(e)),
            Why::Untrusted { cause: None, .. } => RootState::Unpinned,
            Why::MayNameAnother(refusal, _) => refusal.state(),
        }
    }

    /// The one `warn` of a skipped call: `detail`, then the chain of the error behind this reason.
    pub(crate) fn warn(&self, detail: &str) {
        match self.cause() {
            Some(cause) => log::warn!("{detail}: {}", crate::error::Report(&*cause)),
            None => log::warn!("{detail}"),
        }
    }
}

/// What a mechanism's cooperative signal to its tree did, from one look at the root. A tree call that
/// goes on to wait and sweep (`graceful_shutdown_tree`) acts on it.
#[derive(Debug)]
#[cfg_attr(
    not(unix),
    allow(dead_code, reason = "only a Unix mechanism skips by the root's number")
)]
pub(crate) enum TerminateOutcome {
    /// The signal went out, as usual or to what names the tree by identity, and `result` is what the
    /// check after it found. `earlier` names what a later sweep's error says was sent before it.
    Sent {
        result: Result<(), Error>,
        earlier: Option<String>,
    },
    /// Nothing was sent: the call ends with this error.
    NotSent(Error, UnsentKind),
    /// Nothing was sent: the call's deadline passed while another call was sending to the tree. The mechanism was
    /// not asked.
    #[cfg_attr(
        not(unix),
        allow(dead_code, reason = "only a Unix tree walk's stop waits for another call's sends")
    )]
    DeadlinePassed,
    /// Nothing was sent: the root has exited, so its children were reparented at its exit (Unix: the walk
    /// found no member), or no event can be named to a member that outlived it (Windows).
    RootExited(Error),
    /// The send may have gone out, and its answer cannot say (Windows: the console-event proxy's): `error` is
    /// the answer, and a call that goes on to wait and sweep does, as for [`Sent`](Self::Sent).
    #[cfg_attr(
        not(windows),
        allow(dead_code, reason = "only the Windows console-event proxy's answer is unknown")
    )]
    Unknown { error: Error, earlier: Option<String> },
    /// The send went to no process (the group or the leaf had no member, every send to a member failed or
    /// had no member to reach, or a walk met only processes it could not read): `result` is what the check
    /// after it found, and a call that goes on to wait and sweep does, as for [`Sent`](Self::Sent), with no
    /// earlier send to name.
    #[cfg_attr(
        not(unix),
        allow(dead_code, reason = "only a Unix mechanism's send can reach no process")
    )]
    NoneReached { result: Result<(), Error> },
    /// Nothing is sent by the root's number, and nothing else names the tree: the call ends now.
    End(Skip),
    /// Linux: the root's number may name another process, but its handle names it exactly: the caller
    /// shuts the root alone down through the handle, and the call ends.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code, reason = "only Linux has a pidfd"))]
    RootThroughPidfd(Skip),
    /// macOS: an fd marker's holders alone were signalled, by the pipe they hold (the result is in
    /// [`Skip::holders`]): the caller waits the grace and kills any left, and the call ends. Whether the
    /// signal reached a holder is [`Skip::outcome`]: [`NotSent`](SendOutcome::NotSent) when no holder was
    /// reached (the marker has none, or every one was gone, exiting, refused or unassessable).
    #[cfg_attr(
        not(target_os = "macos"),
        allow(dead_code, reason = "only a macOS fd marker names its tree by identity")
    )]
    HoldersOnly(Skip),
}

impl TerminateOutcome {
    /// The outcome of a stop's send that went as `sent`, as the tree route takes it. `earlier` names
    /// what a later sweep's error says was sent before it.
    pub(crate) fn of(sent: SendAnswer, earlier: Option<String>) -> TerminateOutcome {
        match sent {
            SendAnswer::NotSent(not_sent, kind) => TerminateOutcome::NotSent(not_sent, kind),
            SendAnswer::RootExited(exited) => TerminateOutcome::RootExited(exited),
            SendAnswer::Sent(result) => TerminateOutcome::Sent { result, earlier },
            SendAnswer::Unknown(error) => TerminateOutcome::Unknown { error, earlier },
            // Nothing was sent, so no later error says a stop was sent before it.
            SendAnswer::NoneReached(result) => TerminateOutcome::NoneReached { result },
        }
    }

    /// The outcome as the answer of a send. Not for a skip (`End`, `RootThroughPidfd`, `HoldersOnly`) or a passed
    /// deadline, which no send answers: the caller handles those first.
    pub(crate) fn into_answer(self) -> SendAnswer {
        match self {
            TerminateOutcome::Sent { result, .. } => SendAnswer::Sent(result),
            TerminateOutcome::NotSent(not_sent, kind) => SendAnswer::NotSent(not_sent, kind),
            TerminateOutcome::RootExited(exited) => SendAnswer::RootExited(exited),
            TerminateOutcome::Unknown { error, .. } => SendAnswer::Unknown(error),
            TerminateOutcome::NoneReached { result } => SendAnswer::NoneReached(result),
            TerminateOutcome::End(_) | TerminateOutcome::RootThroughPidfd(_) | TerminateOutcome::HoldersOnly(..) => {
                unreachable!("a skip is no send's answer")
            }
            TerminateOutcome::DeadlinePassed => {
                unreachable!("a deadline that passed before the send is no send's answer")
            }
        }
    }
}

/// Which [`SendOutcome`] a send that sent nothing reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UnsentKind {
    /// [`SendOutcome::NotSent`].
    NotSent,
    /// [`SendOutcome::NotYet`]: the child's console was not set up when the proxy asked; asking again can
    /// succeed. The call ends with the error, as for [`NotSent`](Self::NotSent).
    #[cfg_attr(
        not(windows),
        allow(dead_code, reason = "only the Windows console-event proxy's answer is not yet")
    )]
    NotYet,
}

impl UnsentKind {
    pub(crate) fn outcome(self) -> SendOutcome {
        match self {
            UnsentKind::NotSent => SendOutcome::NotSent,
            UnsentKind::NotYet => SendOutcome::NotYet,
        }
    }
}

/// How a stop's send went: the one statement of what a send hands the call that runs it.
#[derive(Debug)]
pub(crate) enum SendAnswer {
    /// Nothing was sent, for this reason: a refusal, or a failure before the send was made. A root
    /// target records a refusal, and a tree call ends with the error. `UnsentKind` says which
    /// [`SendOutcome`] the stop's error reports.
    NotSent(Error, UnsentKind),
    /// Nothing was sent because the root had exited when cosca looked. A tree call ends as for any
    /// exited root: `terminate_tree` answers the error, and `graceful_shutdown_tree` goes on to its
    /// grace, sweep and reap with nothing sent.
    ///
    /// Unix: the walk found no member and read every process it met: the children were reparented at the
    /// root's exit. Windows: the proxy names a console by a process of the root, so nothing is addressed to a member that
    /// outlived it; `WM_CLOSE` asked no window and the root had exited when cosca looked, the members
    /// the mechanism listed having been asked first. A root target answers `Ok`, as the direct send
    /// answers an exited child.
    RootExited(Error),
    /// The send went out. The `Err` is what a check after it found: a tree call goes on to its grace and
    /// sweep with that error as its cooperative error. Unix: what `verify` or the marker's sweep found.
    Sent(Result<(), Error>),
    /// The send may have gone out, and the answer cannot say: the error is that answer. A tree call goes
    /// on to its grace and sweep with it as its cooperative error, as after [`Sent`](Self::Sent), and a
    /// root target records the send as made, with an outcome of its own
    /// ([`SendOutcome::Unknown`]). Only the Windows console-event proxy gives it.
    #[cfg_attr(
        not(windows),
        allow(dead_code, reason = "only the Windows console-event proxy's answer is unknown")
    )]
    Unknown(Error),
    /// The send was made and went to no process: the group or the leaf it names had no member, every send to
    /// a member failed or found its member gone, or the kernel answered that nothing was there. Or a walk from
    /// a root whose exit had begun met only processes it could not read, and sent nothing. The `Err` is
    /// what the check after it found, and a tree call goes on to its grace and sweep as after
    /// [`Sent`](Self::Sent). Unix: what `verify` or the leaf's sends found.
    #[cfg_attr(
        not(unix),
        allow(dead_code, reason = "only a Unix mechanism's send can reach no process")
    )]
    NoneReached(Result<(), Error>),
}

impl SendAnswer {
    /// Windows: the outcome of a send whose every error says nothing was sent (the direct `CTRL_BREAK`
    /// to a group).
    #[cfg(windows)]
    pub(crate) fn direct(sent: Result<(), Error>) -> SendAnswer {
        match sent {
            Ok(()) => SendAnswer::Sent(Ok(())),
            Err(not_sent) => SendAnswer::NotSent(not_sent, UnsentKind::NotSent),
        }
    }

    /// How the send went, as a stop's own error says it ([`SendOutcome`]).
    pub(crate) fn outcome(&self) -> SendOutcome {
        match self {
            SendAnswer::NotSent(_, kind) => kind.outcome(),
            SendAnswer::RootExited(_) | SendAnswer::NoneReached(_) => SendOutcome::NotSent,
            SendAnswer::Sent(_) => SendOutcome::Sent,
            SendAnswer::Unknown(_) => SendOutcome::Unknown,
        }
    }

    /// The answer of a tree call that makes this send and nothing else (the Unix group send,
    /// `terminate_tree`): `Err` when nothing was sent (not sent, or the root had exited) or the answer is
    /// an error, else what the send answered. Not for a root target: on Windows it answers an exited root
    /// `Ok`. The one flattening: `terminate_tree` of a `Child` and of a foreign `Process` both end in it.
    pub(crate) fn into_tree_result(self) -> Result<(), Error> {
        match self {
            SendAnswer::NotSent(error, _) | SendAnswer::RootExited(error) | SendAnswer::Unknown(error) => Err(error),
            SendAnswer::Sent(result) | SendAnswer::NoneReached(result) => result,
        }
    }
}

/// The cooperative stop a tree route carries out.
///
/// Unix: the signal the route sends to every member it reaches. Windows: the send the stop function
/// already made, by its name (a console event's: `CTRL_BREAK` to the root's console group, or
/// `CTRL_BREAK` or `CTRL_C` through the proxy; or `WM_CLOSE` to the windows of the tree's members),
/// which the route takes with the rest of what it does (the outcome, the tree walk's listing).
#[derive(Debug)]
#[cfg_attr(unix, derive(Clone, Copy))]
pub(crate) struct TreeStop {
    #[cfg(unix)]
    signal: crate::signal::Signal,
    #[cfg(windows)]
    name: &'static str,
    #[cfg(windows)]
    sent: SendAnswer,
}

#[cfg(unix)]
impl Default for TreeStop {
    /// `SIGTERM`.
    fn default() -> TreeStop {
        TreeStop::of(crate::signal::Signal::Term)
    }
}

impl TreeStop {
    #[cfg(unix)]
    pub(crate) fn of(signal: crate::signal::Signal) -> TreeStop {
        TreeStop { signal }
    }

    /// The stop named `name`, whose send came to `sent`.
    #[cfg(windows)]
    pub(crate) fn named(name: &'static str, sent: SendAnswer) -> TreeStop {
        TreeStop { name, sent }
    }

    /// What the send the stop function made came to.
    #[cfg(windows)]
    pub(crate) fn into_sent(self) -> SendAnswer {
        self.sent
    }

    #[cfg(unix)]
    pub(crate) fn signal(&self) -> crate::signal::Signal {
        self.signal
    }

    /// The stop's signal as a [`Sig`](crate::signal::Sig), for the routes a kill shares.
    #[cfg(unix)]
    pub(crate) fn sig(&self) -> crate::signal::Sig {
        crate::signal::Sig::Graceful(self.signal)
    }

    /// The stop's name: "SIGTERM", "CTRL_BREAK", "CTRL_C", "WM_CLOSE".
    pub(crate) fn name(&self) -> &'static str {
        #[cfg(unix)]
        return self.signal.name();
        #[cfg(windows)]
        self.name
    }

    /// [`name`](Self::name) as a sentence fragment: "the SIGTERM".
    pub(crate) fn earlier(&self) -> String {
        earlier_of(self.name())
    }
}

/// A stop's `name` as a sentence fragment: "the SIGTERM". The one wording of what a sweep's error says
/// was sent before it.
pub(crate) fn earlier_of(name: &str) -> String {
    format!("the {name}")
}

#[cfg(all(test, unix))]
#[path = "skip_tests.rs"]
mod skip_tests;

#[cfg(unix)]
pub(crate) use call::{SkipCall, SkippedKill};

#[cfg(unix)]
mod call {
    use super::{Skip, Why};
    use crate::containment::dispatch::{Keeping, KillReport, SettleOutcome, Settled, TreeKillOutcome};
    use crate::containment::Tree;
    use crate::error::Error;
    use crate::signal::{Sent, Sig};
    use std::sync::Arc;

    /// What names the root exactly, in the words of a signal sent through it.
    pub(super) const ROOT_HANDLE: &str = if cfg!(target_os = "linux") { "pidfd" } else { "handle" };

    /// What a skipped call sent, as the warn (each failure in full) and the error (only that it
    /// failed) word it.
    struct Went {
        plain: String,
        full: String,
        /// Nothing at all was sent, so a member killed by identity is all that was.
        nothing: bool,
    }

    impl Went {
        fn of(plain: String, full: String) -> Went {
            Went {
                plain,
                full,
                nothing: false,
            }
        }

        /// The words, with the members this settlement killed by identity (`held`), if it killed any.
        fn said(&self, held: Option<&str>, in_full: bool) -> String {
            let said = if in_full { &self.full } else { &self.plain };
            match held {
                None => said.clone(),
                Some(held) if self.nothing => held.to_owned(),
                Some(held) => format!("{said}; it also {held}"),
            }
        }
    }

    /// A tree call that skipped what the root's number names: which call (`op`, with `earlier`, what
    /// the same operation sent before it, so an error never claims it sent nothing), on which root
    /// (`pid`), sending which signal.
    pub(crate) struct SkipCall<'a> {
        pub(crate) op: &'a str,
        pub(crate) pid: u32,
        pub(crate) signal: Sig,
        pub(crate) earlier: Option<&'a str>,
    }

    /// A call that skipped what the root's number names, settled ([`SkippedKill::settle`]): what its
    /// caller words ([`SkipCall::word`]). The settlement's answer is the caller's, beside it.
    pub(crate) struct SkippedKill {
        /// Its holders' sweep is taken into the settlement.
        skip: Skip,
        /// Whether the mechanism swept the holders by identity.
        swept: bool,
        went: Went,
        /// The failure of the signal to the root through its handle.
        root: Option<Error>,
        killed_again: Vec<crate::identity::ProcessId>,
        /// The tree was already killed when settled.
        over_killed: bool,
    }

    impl SkippedKill {
        /// Settles `skip`, the skip of a call sending `signal`: a `Kill` into `tree`'s state through
        /// [`Tree::settle`], the only writer of it, and a `Graceful` never. Nothing was sent by the
        /// root's number, and what names the tree by identity (a macOS fd marker's holders) was signalled
        /// by the mechanism. `root`: the signal to the root through its handle, if the caller sent one
        /// ([`Skip::root_alone`], [`Skip::root_pinned`]). Logs nothing.
        pub(crate) fn settle(
            tree: &Tree,
            signal: Sig,
            mut skip: Skip,
            root: Option<Result<Sent, Error>>,
        ) -> (Settled<Result<(), Error>>, SkippedKill) {
            let swept = skip.holders.is_some();
            let went = SkipCall::went(signal, &skip.holders, skip.no_holder_reached, &root);
            let root_ended = matches!(root, Some(Ok(_)));
            let (settled, over_killed) = SkipCall::settle_skip(tree, signal, skip.holders.take(), root_ended);
            let skipped = SkippedKill {
                skip,
                swept,
                went,
                root: root.and_then(Result::err),
                killed_again: settled.killed_again.clone(),
                over_killed,
            };
            (settled, skipped)
        }

        pub(crate) fn skip(&self) -> &Skip {
            &self.skip
        }

        /// The skip as a teardown's error ([`Skip::sweep_error`]), and the failure of the signal to the
        /// root through its handle, if one was sent and failed.
        pub(crate) fn into_errors(self) -> (Error, Option<Error>) {
            (self.skip.sweep_error(), self.root)
        }
    }

    impl SkipCall<'_> {
        /// The call's answer to `skip`: its kill, or its terminate that ended there, settled
        /// ([`SkippedKill::settle`]) and worded ([`word`](Self::word)).
        pub(crate) fn answer(
            &self,
            tree: &Tree,
            skip: Skip,
            root: Option<Result<Sent, Error>>,
        ) -> Settled<Result<(), Error>> {
            let (Settled { answer, killed_again }, skipped) = SkippedKill::settle(tree, self.signal, skip, root);
            Settled {
                answer: self.word(answer, skipped),
                killed_again,
            }
        }

        /// The call's answer to a settled skip, whose settlement answered `answer`. One `warn` names what
        /// was skipped and what was sent (a skip over an untrusted root, or of a kill of a killed tree, never warns:
        /// its error says it). The error is the settlement's if it left members, else the root signal's, else
        /// `Unassessable`; the call's other failures join it. `Ok` only for a moot skip ([`Skip::is_moot`]).
        pub(crate) fn word(&self, answer: Result<(), Error>, skipped: SkippedKill) -> Result<(), Error> {
            let SkippedKill {
                skip,
                swept,
                went,
                root,
                killed_again,
                over_killed,
            } = skipped;
            if over_killed && skip.moot_after_kill() {
                self.log_moot(&skip, root.as_ref());
                return answer;
            }
            if over_killed && matches!(self.signal, Sig::Kill) {
                debug_assert!(answer.is_ok(), "a killed tree holds no member to leave");
                return Err(self.unseen_exit(&skip, &went, root));
            }
            let held = (!killed_again.is_empty()).then(|| {
                let pids: Vec<String> = killed_again.iter().map(|id| id.pid().to_string()).collect();
                format!("killed the members it held by identity (pid {})", pids.join(", "))
            });
            let cause = skip.why.cause();
            // The warn says each failure in full; the returned `Unassessable` says only that it
            // failed, for the failure is a peer or a cause of the answer.
            let detail = match &skip.why {
                Why::Untrusted { why, cause: io } => {
                    if swept {
                        self.log_untrusted_sweep(&skip.action, why, io.as_deref());
                    }
                    self.untrusted_detail(&skip.action, why, swept, &went.said(held.as_deref(), false))
                }
                Why::MayNameAnother(..) => {
                    skip.why
                        .warn(&self.skipped_detail(&skip, &went.said(held.as_deref(), true)));
                    self.skipped_detail(&skip, &went.said(held.as_deref(), false))
                }
            };
            // The other failures of the call join the one it returns.
            let answer = match (answer, root) {
                // The skip's words go with the members left: nothing else says it was skipped.
                (Err(left), root) => left.with_peers(
                    root.map(Arc::new)
                        .into_iter()
                        .chain([Arc::new(Error::Unassessable { detail, source: cause })]),
                ),
                // An `Io` is a leaf with no slot: it goes below the call's `Unassessable`.
                (Ok(()), Some(root)) if !swept => root.with_peers_or_unassessable(|| detail, cause, []),
                (Ok(()), root) => Error::Unassessable { detail, source: cause }.with_peers(root.map(Arc::new)),
            };
            Err(answer)
        }

        /// The answer of a kill skipped over a tree this handle already killed. Such a tree is killed again only to find
        /// a member with no identity whose exit no call has seen
        /// ([`TreeKilled::claim`](crate::containment::TreeKilled::claim)), so that exit is what the skip leaves open.
        fn unseen_exit(&self, skip: &Skip, went: &Went, root: Option<Error>) -> Error {
            let reason = Error::Unassessable {
                detail: skip.why.said(),
                source: skip.why.cause(),
            };
            let unseen = if skip.why.is_final() {
                "can no longer be observed"
            } else {
                "could not be looked for in this call"
            };
            Error::Unassessable {
                detail: format!(
                    "{}(): an earlier call killed the tree, and that kill reached a member with no identity, whose \
                     exit was not seen and {unseen}; this call {}{}",
                    self.op,
                    went.said(None, false),
                    self.earlier_said()
                ),
                source: Some(Arc::new(reason)),
            }
            .with_peers(root.map(Arc::new))
        }

        /// What the same operation sent before this call, as the last clause of a detail; empty if nothing.
        fn earlier_said(&self) -> String {
            self.earlier
                .map_or_else(String::new, |sent| format!(", though {sent} was sent before it"))
        }

        /// The one settlement of a skip of a call sending `signal`, whatever its kind; `holders` is the
        /// sweep by identity of the marker holders, and `root_ended` is for a `Kill`: the root's own kill reached it,
        /// or found it ended or gone. `Kill` settles as a drop does: the error holds every
        /// member the tree is left with (a failed holders' sweep, a member an earlier kill refused), and
        /// the members killed again by identity come back with it. `Graceful` settles nothing and answers
        /// the holders' sweep. The `bool`: the tree was already killed when settled, read under the
        /// settlement's lock.
        fn settle_skip(
            tree: &Tree,
            signal: Sig,
            holders: Option<Result<(), Error>>,
            root_ended: bool,
        ) -> (Settled<Result<(), Error>>, bool) {
            match signal {
                Sig::Kill => {
                    let report = KillReport::from(TreeKillOutcome::SkippedHolders(holders)).root_ended(root_ended);
                    let Settled { answer, killed_again } = tree.settle(report);
                    let over_killed = matches!(answer, Ok(SettleOutcome::Skipped { over_killed: true }));
                    (
                        Settled {
                            answer: answer.map(drop),
                            killed_again,
                        },
                        over_killed,
                    )
                }
                Sig::Graceful(_) => {
                    let answer = holders.unwrap_or(Ok(()));
                    let over_killed = answer.is_ok() && tree.is_killed();
                    (Settled::of(answer), over_killed)
                }
            }
        }

        /// What a graceful sweep that reached no holder says: no marker holder was signalled, and `failure`, the
        /// sweep's own, if it failed (in full, or only that it did).
        fn no_holder_signalled(failure: Option<&Error>, in_full: bool) -> String {
            match failure {
                None => "no marker holder was signalled".to_owned(),
                Some(e) if in_full => format!(
                    "no marker holder was signalled, and the sweep of the holders failed ({})",
                    crate::error::Report(e)
                ),
                Some(_) => "no marker holder was signalled, and the sweep of the holders failed".to_owned(),
            }
        }

        /// What a call sending `signal` sent: the holders' sweep by identity, and the signal to the root
        /// through its handle.
        fn went(
            signal: Sig,
            holders: &Option<Result<(), Error>>,
            no_holder_reached: bool,
            root: &Option<Result<Sent, Error>>,
        ) -> Went {
            let (sent_root, failed_root) = match signal {
                Sig::Kill => ("killed the root".to_owned(), "the kill of the root".to_owned()),
                Sig::Graceful(signal) => (
                    format!("sent the {} to the root", signal.name()),
                    format!("the {} to the root", signal.name()),
                ),
            };
            // Every row says only what went to the root or the holders, so it stays true beside the
            // members the settlement killed by identity.
            let same = |text: String| Went::of(text.clone(), text);
            let delivered = matches!(root, Some(Ok(Sent::Delivered)));
            let root = root.as_ref().map(|sent| match sent {
                Ok(Sent::Delivered) => same(format!("{sent_root} through its {ROOT_HANDLE}, which names it exactly")),
                Ok(Sent::Gone | Sent::Exited) => {
                    same(format!("sent nothing to the root: its {ROOT_HANDLE} shows it is gone"))
                }
                Err(e) => {
                    let plain = format!("sent nothing to the root: {failed_root} through its {ROOT_HANDLE} failed");
                    let full = format!("{plain} ({})", crate::error::Report(e));
                    Went::of(plain, full)
                }
            });
            let Some(swept) = holders else {
                return root.unwrap_or_else(|| Went {
                    nothing: true,
                    ..same("sent nothing".to_owned())
                });
            };
            let said = |in_full: bool| {
                let root = root.as_ref().map(|root| root.said(None, in_full));
                // The pass reached no holder: nothing was delivered to one, whatever its check found.
                if no_holder_reached {
                    let none = Self::no_holder_signalled(swept.as_ref().err(), in_full);
                    return match root {
                        None => format!("sent nothing: {none}"),
                        Some(root) if delivered => format!("{root}, and {none}"),
                        Some(root) => format!("sent nothing: {none}, and {root}"),
                    };
                }
                let holders = match swept {
                    Ok(()) => "signalled the marker holders".to_owned(),
                    Err(e) if in_full => format!(
                        "signalled the marker holders, which failed ({})",
                        crate::error::Report(e)
                    ),
                    Err(_) => "signalled the marker holders, which failed".to_owned(),
                };
                root.map_or(holders.clone(), |root| format!("{holders}, and {root}"))
            };
            Went {
                nothing: no_holder_reached && root.is_none(),
                ..Went::of(said(false), said(true))
            }
        }

        /// The detail of a skip whose root's number cannot be trusted (macOS), `why`. It never warns,
        /// so the error holds it.
        fn untrusted_detail(&self, skipped: &str, why: &str, swept: bool, sent: &str) -> String {
            let (root_pid, op, earlier) = (self.pid, self.op, self.earlier_said());
            let because = if swept {
                ""
            } else {
                "its signals to the tree are all named by the root's number, so "
            };
            format!("pid {root_pid}: {why}; {op} {sent}{earlier}: {because}it did not {skipped}")
        }

        /// The debug line of a skip over an untrusted root (`why`, with the error of an `Unknown` as
        /// `cause`) whose marker holders were signalled.
        fn log_untrusted_sweep(&self, skipped: &str, why: &str, cause: Option<&std::io::Error>) {
            let said = cause.map_or_else(
                || why.to_owned(),
                |cause| format!("{why}: {}", crate::error::Report(cause)),
            );
            log::debug!(
                "{}: {said}, so it does not {skipped}; it signals the marker holders",
                self.op
            );
        }

        /// The debug line of a skip that is moot: this handle already killed the tree. `root`: the
        /// failure of the signal to the root, which nothing else reports.
        fn log_moot(&self, skip: &Skip, root: Option<&Error>) {
            let (op, pid, action) = (self.op, self.pid, &skip.action);
            match &skip.why {
                Why::MayNameAnother(refusal, _) => log::debug!(
                    "{op}({pid}): {refusal}, and this handle already killed the tree, so it does not {action}",
                    refusal = crate::error::Report(refusal)
                ),
                Why::Untrusted { why, .. } => {
                    log::debug!("{op}({pid}): {why}, and this handle already killed the tree, so it does not {action}")
                }
            }
            if let Some(root) = root {
                log::debug!(
                    "{op}({pid}): the signal to the root failed, which the killed tree makes moot: {}",
                    crate::error::Report(root)
                );
            }
        }

        /// The one line that says the call skipped what names the tree by the root's number.
        pub(crate) fn skipped_detail(&self, skip: &Skip, sent: &str) -> String {
            debug_assert!(
                matches!(skip.why, Why::MayNameAnother(..)),
                "only a skip that may name another process is worded here"
            );
            format!(
                "{}(): {}; it did not {}, and {sent}{}",
                self.op,
                skip.why.said(),
                skip.action,
                self.earlier_said()
            )
        }

        /// macOS: the end of a call that signalled an fd marker's holders alone ([`Skip::holders`] of
        /// `skip` is their signal), after the grace: `kill` is the kill of any holder left, the
        /// mechanism's own with the same root. One `warn` names what was skipped. The kill's error, or
        /// `Unassessable`, with the signal's failure and the refusal's reason below its variant.
        pub(crate) fn holders_settled(&self, tree: &Tree, skip: Skip, kill: impl Into<KillReport>) -> Settled<Error> {
            let Settled {
                answer: settled,
                killed_again,
            } = tree.settle_for_kill_tree(kill, Keeping::Nothing);
            let name = self.signal;
            // The warn says each failure in full; the returned `Unassessable` says only that it
            // failed, for the failure is a peer of the answer.
            let holders_failure = skip.holders.as_ref().and_then(|h| h.as_ref().err());
            let sent = |with_errors: bool| {
                let said = |failure: Option<&Error>| match failure {
                    None => String::new(),
                    Some(e) if with_errors => format!(", which failed ({})", crate::error::Report(e)),
                    Some(_) => ", which failed".to_owned(),
                };
                let to = if skip.no_holder_reached {
                    format!(
                        "sent no {name}: {}",
                        Self::no_holder_signalled(holders_failure, with_errors)
                    )
                } else {
                    format!("sent the {name} only to the marker holders{}", said(holders_failure))
                };
                format!(
                    "{to}, then killed any left after the grace{}",
                    said(settled.as_ref().err())
                )
            };
            let detail = self.skipped_detail(&skip, &sent(false));
            skip.why.warn(&self.skipped_detail(&skip, &sent(true)));
            // The signal's failure and the refusal's reason are peers of the kill's failure, as they
            // are of any answer of a skip.
            let cause = skip.why.cause();
            let term_failed = skip.holders.and_then(Result::err).map(Arc::new);
            let error = match settled {
                Err(e) => e.with_peers(term_failed.into_iter().chain(cause)),
                Ok(()) => Error::Unassessable { detail, source: cause }.with_peers(term_failed),
            };
            Settled {
                answer: error,
                killed_again,
            }
        }
    }
}
