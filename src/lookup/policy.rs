//! What a bare name's search does at a directory it cannot examine.

use std::borrow::Cow;

/// What a bare name's search does at a directory (a `PATH` entry; on Windows also a system directory)
/// it cannot examine, and how a search that passed over one and then found nothing ends. A located
/// name is no search, and stops at its first failed probe whatever the policy.
///
/// Policies that behave the same compare equal: one that passes over no code is [`STOP`](Self::STOP),
/// whatever its miss. Default: `STOP`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ErrorPolicy {
    pass_over: PassOver,
    miss: MissKind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum PassOver {
    /// The raw OS codes passed over, sorted and deduplicated. Empty: none.
    Codes(Cow<'static, [i32]>),
    Any,
}

/// How a search that passed over an entry and then found nothing ends.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MissKind {
    /// `Ok(None)`, as macOS `execvp` answers `ENOENT`.
    #[default]
    Absent,
    /// `Err` with the first passed-over entry's error, naming the entry and the candidate, as glibc
    /// `execvp` answers.
    FirstError,
}

/// The raw code of a probe refused for want of access.
#[cfg(unix)]
const DENIED: i32 = libc::EACCES;
/// The raw code of a probe refused for want of access: `ERROR_ACCESS_DENIED`.
#[cfg(windows)]
const DENIED: i32 = 5;

impl ErrorPolicy {
    /// Pass over nothing: the search ends with the entry's error.
    pub const STOP: Self = Self {
        pass_over: PassOver::Codes(Cow::Borrowed(&[])),
        miss: MissKind::Absent,
    };

    /// Pass over any error, then [`MissKind::Absent`].
    pub const PASS_OVER_ANY: Self = Self {
        pass_over: PassOver::Any,
        miss: MissKind::Absent,
    };

    /// Pass over an entry refused for want of access (`EACCES`; on Windows `ERROR_ACCESS_DENIED`), then
    /// [`MissKind::FirstError`]: glibc `execvp`'s search, with two differences. Unlike glibc `execvpe`,
    /// the search stops at `ESTALE`, `ENODEV` and `ETIMEDOUT`, which [`pass_over`](Self::pass_over)
    /// can list. Unlike glibc, a file without the execute bit is still the match.
    pub const PASS_OVER_DENIED: Self = Self {
        pass_over: PassOver::Codes(Cow::Borrowed(&[DENIED])),
        miss: MissKind::FirstError,
    };

    /// Pass over an error whose raw OS code is one of `codes`, then [`MissKind::Absent`].
    pub fn pass_over(codes: impl IntoIterator<Item = i32>) -> Self {
        let mut codes: Vec<i32> = codes.into_iter().collect();
        codes.sort_unstable();
        codes.dedup();
        Self {
            pass_over: PassOver::Codes(Cow::Owned(codes)),
            miss: MissKind::Absent,
        }
        .normalised()
    }

    /// This policy, ending a search that passed over an entry and found nothing by `miss`.
    pub fn with_miss(self, miss: MissKind) -> Self {
        Self { miss, ..self }.normalised()
    }

    /// Whether a search goes on past a probe that failed with `error`.
    pub(crate) fn passes_over(&self, error: &std::io::Error) -> bool {
        match &self.pass_over {
            PassOver::Codes(codes) => error
                .raw_os_error()
                .is_some_and(|code| codes.binary_search(&code).is_ok()),
            PassOver::Any => true,
        }
    }

    /// How a search that passed over an entry and then found nothing ends.
    pub(crate) fn miss(&self) -> MissKind {
        self.miss
    }

    /// [`STOP`](Self::STOP) for a policy that passes over no code.
    fn normalised(self) -> Self {
        match &self.pass_over {
            PassOver::Codes(codes) if codes.is_empty() => Self::STOP,
            _ => self,
        }
    }
}

impl Default for ErrorPolicy {
    fn default() -> Self {
        Self::STOP
    }
}

#[cfg(test)]
#[path = "policy_tests.rs"]
mod policy_tests;
