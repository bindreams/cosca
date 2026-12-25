//! A failed spawn's answer to whether the program could have started.
//!
//! Every spawn, sync and tokio, fails with a [`SpawnFailure`], which the public entry points turn
//! into an [`Error`]: [`Error::MayHaveStarted`] around the cause, or the cause alone.
//!
//! There is deliberately no `From<Error>` (nor `From<io::Error>`) for [`SpawnFailure`], so a `?`
//! on a plain error does not compile in a function that returns one. Every failure point in a
//! spawn names its answer: [`Classify::not_started`] or [`SpawnFailure::started`].

use std::sync::Arc;

use crate::child::drop_teardown::Torn;
use crate::child::owned::teardown::HANDED_BACK;
use crate::error::{ChildFate, Error, Failures};
use crate::Unreaped;

/// Why the program of a child that a spawn made did not start.
#[derive(Debug)]
pub(crate) enum NotStartedCause {
    /// The child's exec failed.
    #[cfg_attr(
        windows,
        allow(
            dead_code,
            reason = "only the fork-exec core has an exec apart from the child's creation"
        )
    )]
    Exec(std::io::Error),
    /// Anything else.
    Other(Error),
}

impl From<NotStartedCause> for Error {
    fn from(cause: NotStartedCause) -> Error {
        match cause {
            NotStartedCause::Exec(e) => Error::Io(e),
            NotStartedCause::Other(e) => e,
        }
    }
}

/// A failed spawn's error, and whether the program could have started.
#[derive(Debug)]
pub(crate) enum SpawnFailure {
    /// The program did not start, and cosca has proved it.
    NotStarted(Error),
    /// As [`NotStarted`](Self::NotStarted), after the spawn created a child it held and dealt with:
    /// `fate` is what became of it. Linux and macOS (a child of the fork-exec core ended before `exec`)
    /// and Windows (a child still suspended) produce it.
    NotStartedWithChild {
        /// What failed.
        cause: NotStartedCause,
        /// What the failed spawn did with the child it held.
        #[cfg_attr(
            windows,
            allow(dead_code, reason = "read by `map_exec`, which no Windows spawn calls, and by tests")
        )]
        fate: ChildFate,
    },
    /// The program may have started: the child reached `exec` (on Windows, `CreateProcess` or
    /// `ShellExecuteEx` succeeded), or cosca cannot prove it did not.
    MayHaveStarted {
        /// What failed. Never itself an [`Error::MayHaveStarted`]. Boxed so that a `Result` of a
        /// `SpawnFailure` stays small (`clippy::result_large_err`).
        cause: Box<Error>,
        /// What the failed spawn did with the child.
        fate: ChildFate,
        /// Whether the child is an elevation front (see [`Error::MayHaveStarted`]).
        wrapper_elevated: bool,
        /// What the spawn did with the child, beyond `fate` (see [`Error::MayHaveStarted`]).
        detail: Option<String>,
        /// The child, when the spawn hands it to the caller (see [`Error::MayHaveStarted`]).
        unreaped: Option<Box<Unreaped>>,
        /// What failed in the teardown the spawn ran on the child (see [`Error::MayHaveStarted`]).
        cleanup: Option<Failures>,
    },
}

impl SpawnFailure {
    /// A failure after which the program may have started, of a child that is not an elevation
    /// front. `unreaped` is the child the spawn hands back, if it does; then `fate` is `Running`
    /// with its identity, or `Unknown` (the look at it failed), or `Killed` (the wait for it failed).
    pub(crate) fn started(cause: Error, fate: ChildFate, unreaped: Option<Unreaped>) -> SpawnFailure {
        SpawnFailure::MayHaveStarted {
            cause: Box::new(cause),
            fate,
            wrapper_elevated: false,
            detail: None,
            unreaped: unreaped.map(Box::new),
            cleanup: None,
        }
    }

    /// This failure with `detail`, what the spawn did with its child beyond its fate, if there is
    /// any. A failure that says the program did not start has no child to say it of.
    pub(crate) fn with_detail(self, detail: Option<String>) -> SpawnFailure {
        let Some(detail) = detail else {
            return self;
        };
        match self {
            SpawnFailure::MayHaveStarted {
                cause,
                fate,
                wrapper_elevated,
                detail: earlier,
                unreaped,
                cleanup,
            } => {
                debug_assert!(
                    earlier.is_none(),
                    "a failure's detail is set once: {earlier:?}, then {detail:?}"
                );
                SpawnFailure::MayHaveStarted {
                    cause,
                    fate,
                    wrapper_elevated,
                    detail: Some(detail),
                    unreaped,
                    cleanup,
                }
            }
            other => {
                debug_assert!(
                    false,
                    "a spawn that did not start has no detail of its child: {other:?}"
                );
                other
            }
        }
    }

    /// This failure with `cleanup`, what failed in the teardown it ran on its child, after any it
    /// has, beside its cause. A failure that says the program did not start has no teardown to
    /// report.
    pub(crate) fn with_cleanup(self, cleanup: Option<Failures>) -> SpawnFailure {
        let Some(cleanup) = cleanup else {
            return self;
        };
        match self {
            SpawnFailure::MayHaveStarted {
                cause,
                fate,
                wrapper_elevated,
                detail,
                unreaped,
                cleanup: earlier,
            } => SpawnFailure::MayHaveStarted {
                cause,
                fate,
                wrapper_elevated,
                detail,
                unreaped,
                cleanup: Failures::merged(earlier, Some(cleanup)),
            },
            other => {
                debug_assert!(false, "a spawn that did not start has no cleanup: {other:?}");
                other
            }
        }
    }

    /// This failure with `f` applied to the error of the child's failed exec. Any other failure is as it was.
    #[cfg(any(test, unix))]
    pub(crate) fn map_exec(self, f: impl FnOnce(std::io::Error) -> Error) -> SpawnFailure {
        match self {
            SpawnFailure::NotStartedWithChild {
                cause: NotStartedCause::Exec(e),
                fate,
            } => SpawnFailure::NotStartedWithChild {
                cause: NotStartedCause::Other(f(e)),
                fate,
            },
            other => other,
        }
    }

    /// This failure, if it says the program may have started, marked as that of an elevation
    /// front, whose elevated program may outlive its fate (see [`Error::MayHaveStarted`]).
    pub(crate) fn behind_front(self) -> SpawnFailure {
        match self {
            SpawnFailure::MayHaveStarted {
                cause,
                fate,
                detail,
                unreaped,
                cleanup,
                ..
            } => SpawnFailure::MayHaveStarted {
                cause,
                fate,
                wrapper_elevated: true,
                detail,
                unreaped,
                cleanup,
            },
            not_started => not_started,
        }
    }
}

/// The error of a run-to-completion helper (`output`, `status`, `read`) that failed after its spawn
/// succeeded: the program may have started, and `torn` says what its teardown left of the child: its
/// fate and what to say beyond it, the child itself if the teardown could not end it (handed back),
/// and what failed in the teardown, which goes beside the cause. `behind_front` is whether the child is an elevation front.
pub(crate) fn after_the_spawn(cause: Error, torn: Torn, behind_front: bool) -> Error {
    Error::from(failed_after_the_spawn(cause, torn, behind_front))
}

/// [`after_the_spawn`], as the [`SpawnFailure`] a spawn returns.
pub(crate) fn failed_after_the_spawn(cause: Error, torn: Torn, behind_front: bool) -> SpawnFailure {
    let failure = failed_after_steps(cause, None, torn);
    if behind_front {
        failure.behind_front()
    } else {
        failure
    }
}

/// The failure of a spawn for `cause`, after which the program may have started, its child torn down as
/// `torn` says. `earlier` is what failed in the steps before that teardown (a kill of its tree), and goes
/// first in the failure's `cleanup`.
pub(crate) fn failed_after_steps(cause: Error, earlier: Option<Failures>, torn: Torn) -> SpawnFailure {
    let Torn {
        fate,
        unreaped,
        detail,
        cleanup,
        // Everything in it is in the failure.
        report: _,
    } = torn;
    SpawnFailure::started(cause, fate, unreaped)
        .with_detail(detail)
        .with_cleanup(earlier)
        .with_cleanup(cleanup)
}

/// [`failed_after_the_spawn`] for a `cause` that called for a teardown of the child, whose result is
/// `torn_down`. `Err(cancelled)` is a teardown that did not run, because the task that was to run it
/// was cancelled and dropped the child instead: the `cause` stays, `cancelled` goes beside it as the
/// teardown's failure, and nothing reports what the drop did, so the fate is [`ChildFate::Unknown`].
/// (`Running { id: None }` would say cosca left the child alone before its identity was read.)
pub(crate) fn failed_after_teardown(cause: Error, behind_front: bool, torn_down: Result<Torn, Error>) -> SpawnFailure {
    let torn = torn_down.unwrap_or_else(|cancelled| Torn {
        cleanup: Failures::collect([Arc::new(cancelled)]),
        ..Torn::left(ChildFate::Unknown)
    });
    failed_after_the_spawn(cause, torn, behind_front)
}

/// The failure of a spawn whose attach failed with `cause` after its child was torn down as `torn`
/// says, which `attach_cleanup` adds to (see [`Error::MayHaveStarted`]). `not_started`:
/// the attach says the program never ran.
///
/// A not-started attach failure is always [`NotStartedWithChild`]: nothing is handed back, and the
/// teardown's failures ([`tear_down_unexecuted`](super::held_teardown::tear_down_unexecuted)) were
/// said in the spawn's warn, which that variant has no place for.
///
/// [`NotStartedWithChild`]: SpawnFailure::NotStartedWithChild
pub(crate) fn failed_attach(
    not_started: bool,
    cause: Error,
    attach_cleanup: Option<Failures>,
    torn: Torn,
) -> SpawnFailure {
    if not_started {
        debug_assert!(
            torn.unreaped.is_none() && torn.detail.is_none() && attach_cleanup.is_none() && torn.cleanup.is_none(),
            "a child that never ran has nothing to hand back, detail or clean up after the attach, and \
             its teardown's failures were said in the spawn's warn"
        );
        return SpawnFailure::NotStartedWithChild {
            cause: NotStartedCause::Other(cause),
            fate: torn.fate,
        };
    }
    failed_after_steps(cause, attach_cleanup, torn)
}

// Only the Unix tests take a `SpawnFailure` apart; the rest read the public `Error`.
#[cfg(all(test, unix))]
impl SpawnFailure {
    /// The error and fate of a failure that answered that the program may have started; panics
    /// otherwise.
    #[track_caller]
    pub(crate) fn expect_may_have_started_with(self) -> (Error, ChildFate) {
        let (cause, fate, unreaped) = self.parts();
        // Dropping a handed-back child would wait for it; a test that gets one takes it apart with
        // `test_child::SpawnFailure::expect_may_have_started_parts`.
        if let Some(unreaped) = unreaped {
            unreaped.leak();
            panic!("the spawn handed a child back ({fate:?}): {cause:?}");
        }
        (cause, fate)
    }

    /// The error, fate and handed-back child (if any) of a failure that answered that the program
    /// may have started; panics otherwise. For `test_child`, which wraps the child in its
    /// `HandedBack`.
    #[track_caller]
    pub(crate) fn parts(self) -> (Error, ChildFate, Option<Unreaped>) {
        match self {
            SpawnFailure::MayHaveStarted {
                cause, fate, unreaped, ..
            } => (*cause, fate, unreaped.map(|unreaped| *unreaped)),
            SpawnFailure::NotStarted(e) => panic!("expected `may have started`, got `not started`: {e:?}"),
            SpawnFailure::NotStartedWithChild { cause, .. } => {
                panic!("expected `may have started`, got `not started`: {cause:?}")
            }
        }
    }

    /// The error and fate of a failure that answered that the program did not start and that the
    /// spawn dealt with a child it held; panics otherwise.
    #[track_caller]
    pub(crate) fn expect_not_started_with_child(self) -> (Error, ChildFate) {
        match self {
            SpawnFailure::NotStartedWithChild { cause, fate } => (cause.into(), fate),
            other => panic!("expected `not started` with a child's fate, got {other:?}"),
        }
    }

    /// The error of a failure that answered that the program did not start; panics otherwise.
    #[track_caller]
    pub(crate) fn expect_not_started(self) -> Error {
        match self {
            SpawnFailure::NotStarted(e) => e,
            SpawnFailure::NotStartedWithChild { cause, .. } => cause.into(),
            SpawnFailure::MayHaveStarted { cause, fate, .. } => {
                panic!("expected `not started`, got `may have started` ({fate:?}): {cause:?}")
            }
        }
    }
}

/// The cause and fate inside an error a public spawn returned, which must say the program may have
/// started.
#[cfg(test)]
#[track_caller]
pub(crate) fn expect_may_have_started_with(error: Error) -> (Error, ChildFate) {
    let (cause, fate, unreaped) = error_parts(error);
    if let Some(unreaped) = unreaped {
        unreaped.leak();
        panic!("the spawn handed a child back ({fate:?}): {cause:?}");
    }
    (cause, fate)
}

/// The cause, fate and handed-back child (if any) inside an error a public spawn returned, which
/// must say the program may have started. For `test_child`, which wraps the child in its
/// `HandedBack`.
#[cfg(test)]
#[track_caller]
pub(crate) fn error_parts(error: Error) -> (Error, ChildFate, Option<Unreaped>) {
    match error {
        Error::MayHaveStarted {
            fate, source, unreaped, ..
        } => (
            std::sync::Arc::try_unwrap(source).expect("a spawn's cause has one owner"),
            fate,
            unreaped.map(|unreaped| *unreaped),
        ),
        other => panic!("expected Error::MayHaveStarted, got {other:?}"),
    }
}

/// Whether `error` is an `Unsupported` refusal.
#[cfg(all(test, windows))]
pub(crate) fn unsupported(error: &Error) -> bool {
    matches!(error, Error::Unsupported { .. })
}

/// Whether `error` is an `Io(InvalidInput)` refusal.
#[cfg(all(test, windows))]
pub(crate) fn invalid_input(error: &Error) -> bool {
    matches!(error, Error::Io(e) if e.kind() == std::io::ErrorKind::InvalidInput)
}

/// An error a public spawn returned, which must say the program did not start.
#[cfg(test)]
#[track_caller]
pub(crate) fn expect_not_started(error: Error) -> Error {
    assert!(
        !matches!(error, Error::MayHaveStarted { .. }),
        "expected an error that says the program did not start, got {error:?}"
    );
    error
}

impl From<SpawnFailure> for Error {
    /// The error a call returns: a child in it is handed back.
    fn from(failure: SpawnFailure) -> Error {
        failure.into_error_placing(HANDED_BACK)
    }
}

impl SpawnFailure {
    /// This failure as an error. If it holds the child, its `detail`, which it then has, ends with `placed`, where
    /// the child goes.
    pub(crate) fn into_error_placing(self, placed: &str) -> Error {
        match self {
            SpawnFailure::NotStarted(error) => {
                debug_assert!(
                    !matches!(error, Error::MayHaveStarted { .. }),
                    "a spawn answered both `not started` and `may have started`: {}",
                    crate::error::Report(&error)
                );
                error
            }
            SpawnFailure::NotStartedWithChild { cause, .. } => {
                let error = Error::from(cause);
                debug_assert!(
                    !matches!(error, Error::MayHaveStarted { .. }),
                    "a spawn answered both `not started` and `may have started`: {}",
                    crate::error::Report(&error)
                );
                error
            }
            SpawnFailure::MayHaveStarted {
                cause,
                fate,
                wrapper_elevated,
                detail,
                unreaped,
                cleanup,
            } => {
                debug_assert!(
                    !matches!(*cause, Error::MayHaveStarted { .. }),
                    "a `may have started` failure's cause is itself `may have started`: {}",
                    crate::error::Report(&*cause)
                );
                debug_assert!(
                    unreaped.as_ref().is_none_or(|child| match fate {
                        ChildFate::Running { id } => id == child.id(),
                        ChildFate::Unknown | ChildFate::Killed => true,
                        _ => false,
                    }),
                    "a child handed back is `Running` with its identity, `Unknown` or `Killed`, got {fate:?}"
                );
                debug_assert!(
                    unreaped.is_none() || detail.is_some(),
                    "a child handed back has no `detail` to say where it goes ({fate:?})"
                );
                let detail = detail.map(|said| if unreaped.is_some() { said + placed } else { said });
                Error::MayHaveStarted {
                    fate,
                    wrapper_elevated,
                    detail,
                    source: std::sync::Arc::new(*cause),
                    unreaped,
                    cleanup,
                }
            }
        }
    }
}

/// The plain errors a spawn's failure points produce. Sealed: a [`SpawnFailure`] is not one, so an
/// answered failure cannot be answered again.
pub(crate) trait PlainError: Into<Error> + sealed::Sealed {}
impl PlainError for Error {}
impl PlainError for std::io::Error {}

mod sealed {
    pub trait Sealed {}
    impl Sealed for crate::error::Error {}
    impl Sealed for std::io::Error {}
}

/// Answers, for a failure point in a spawn, that its error leaves the program not started. A failure
/// that may have started is built with [`SpawnFailure::started`], which takes the fate of the child.
pub(crate) trait Classify<T> {
    /// This failure happens before the program can start.
    fn not_started(self) -> Result<T, SpawnFailure>;
}

impl<T, E: PlainError> Classify<T> for Result<T, E> {
    fn not_started(self) -> Result<T, SpawnFailure> {
        self.map_err(|e| SpawnFailure::NotStarted(e.into()))
    }
}

/// Test seams that fail a run-to-completion helper (`output`, `status`, `read`) after its spawn
/// succeeded.
#[cfg(test)]
pub(crate) mod seams {
    use std::cell::Cell;
    use std::thread::LocalKey;

    use crate::error::Error;

    thread_local! {
        static WAIT: Cell<bool> = const { Cell::new(false) };
        static PUMP: Cell<bool> = const { Cell::new(false) };
    }

    /// The message of the error the seams fail with.
    pub(crate) const FAILURE: &str = "forced failure after the spawn (test seam)";

    #[must_use = "the seam is cleared as soon as the guard is dropped"]
    pub(crate) struct Armed(&'static LocalKey<Cell<bool>>);

    impl Drop for Armed {
        fn drop(&mut self) {
            self.0.with(|f| f.set(false));
        }
    }

    fn arm(flag: &'static LocalKey<Cell<bool>>) -> Armed {
        flag.with(|f| f.set(true));
        Armed(flag)
    }

    /// The next `Child::wait` on this thread fails, before it waits.
    pub(crate) fn fail_the_next_wait() -> Armed {
        arm(&WAIT)
    }

    /// The next `Child::communicate` on this thread fails, before it pumps.
    pub(crate) fn fail_the_next_pump() -> Armed {
        arm(&PUMP)
    }

    fn take(flag: &'static LocalKey<Cell<bool>>) -> Option<Error> {
        flag.with(|f| f.replace(false))
            .then(|| Error::Io(std::io::Error::other(FAILURE)))
    }

    pub(crate) fn take_wait_failure() -> Option<Error> {
        take(&WAIT)
    }

    pub(crate) fn take_pump_failure() -> Option<Error> {
        take(&PUMP)
    }
}

#[cfg(test)]
#[path = "failure_tests.rs"]
mod failure_tests;
