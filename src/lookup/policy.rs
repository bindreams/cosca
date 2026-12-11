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

    /// The one argv word that spells this policy: `s` for `STOP`; `a` for any error, or `c` and the codes
    /// in ascending decimal joined by `,` (`c-1,13`); then `/f` for [`MissKind::FirstError`].
    #[cfg(unix)]
    pub(crate) fn to_wire(&self) -> std::ffi::OsString {
        let mut word = match &self.pass_over {
            PassOver::Codes(codes) if codes.is_empty() => return "s".into(),
            PassOver::Codes(codes) => {
                let codes: Vec<String> = codes.iter().map(i32::to_string).collect();
                format!("c{}", codes.join(","))
            }
            PassOver::Any => "a".to_owned(),
        };
        if self.miss == MissKind::FirstError {
            word.push_str("/f");
        }
        word.into()
    }

    /// The policy [`to_wire`](Self::to_wire) spells as `word`. `None` for any other word, a second
    /// spelling of a policy included.
    #[cfg(unix)]
    pub(crate) fn from_wire(word: &std::ffi::OsStr) -> Option<ErrorPolicy> {
        let word = word.to_str()?;
        let (pass_over, miss) = match word.strip_suffix("/f") {
            Some(pass_over) => (pass_over, MissKind::FirstError),
            None => (word, MissKind::Absent),
        };
        let pass_over = match pass_over {
            "s" if miss == MissKind::Absent => return Some(Self::STOP),
            "a" => PassOver::Any,
            _ => {
                let codes = pass_over
                    .strip_prefix('c')?
                    .split(',')
                    .map(|code| code.parse::<i32>().ok().filter(|c| c.to_string() == code))
                    .collect::<Option<Vec<i32>>>()?;
                if !codes.is_sorted_by(|a, b| a < b) {
                    return None;
                }
                PassOver::Codes(Cow::Owned(codes))
            }
        };
        Some(Self { pass_over, miss })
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
