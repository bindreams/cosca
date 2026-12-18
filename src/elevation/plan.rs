//! The PURE elevation planner: plain-data [`Host`] + a syscall-free
//! [`Host::plan`]. A Linux test constructs a Windows-shaped `Host` and asserts
//! the Windows decision — the `Containment` host-testing pattern.

use std::path::PathBuf;

use super::pkexec::Pkexec;
use super::{Auth, Backend, Privilege};
use crate::error::{ElevationErrorKind, Error};

/// Which OS the effect layer will use. Data, not `cfg!`, so `plan` is cross-tested.
// The planner models EVERY platform's decision on ANY host (that is the whole point — a
// Windows-shaped `Host` is planned on Linux and vice versa), so in a non-test single-platform
// build the other platform's variant is never constructed. That is by design, not dead logic.
#[allow(
    dead_code,
    reason = "the other platform's Os variant is never constructed in a single-platform non-test build"
)]
// The enum is named `Os` and `MacOs` names an OS, so the variant unavoidably ends
// with the enum's name. Renaming either to satisfy the lint would make both worse.
#[allow(
    clippy::enum_variant_names,
    reason = "MacOs necessarily ends with the enum's own name Os; renaming either would make both worse"
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Os {
    /// Every POSIX host except macOS and Linux — the BSDs, illumos. Planned as Linux is, except
    /// for what needs Linux itself.
    Unix,
    /// Linux: a Unix whose `/proc` cosca launches pkexec through ([`Backend::Pkexec`]).
    Linux,
    MacOs,
    Windows,
}

/// Is this request the macOS graphical path? Deliberately privilege-free: it is a
/// property of the REQUEST, so the same answer holds for a root and a non-root
/// caller. Every site that needs "is this osascript?" calls THIS — the structural
/// matrix, [`Host::plan`]'s resolution arm, and the effect layer's gate selection.
/// Deriving it inline in three places is how they drift apart.
pub(crate) fn is_macos_gui_auto(os: Os, backend: Backend, auth: &Auth) -> bool {
    os == Os::MacOs && matches!(auth, Auth::Gui) && backend == Backend::Auto
}

/// What the search for one elevation front found: its absolute path (for pkexec, a [`Pkexec`]),
/// nothing, or an entry it could not examine.
#[derive(Debug, Clone, Default)]
pub enum FrontState<F = PathBuf> {
    /// Not there: the search ended without a candidate.
    #[default]
    Absent,
    /// The file the search found. Carrying the ABSOLUTE path is what closes the CWD-hijack hole:
    /// the validated path is exactly the one `argv[0]` emits.
    #[cfg_attr(not(unix), allow(dead_code, reason = "only the POSIX detection finds a front"))]
    Found(F),
    /// The search stopped on an entry it could not examine (`error`), so whether the front is there
    /// is unknown. `error` is the cause of the `BackendUnavailable` the planner reports when the plan
    /// picks this front for a caller that is not elevated, or leaves the request
    /// [`StructuralOutcome::Undecided`].
    #[cfg_attr(
        not(unix),
        allow(dead_code, reason = "only the POSIX detection finds a front it cannot examine")
    )]
    Unexamined(std::sync::Arc<Error>),
}

impl<F: Clone> FrontState<F> {
    /// This state, a found value made into `G` by `found`.
    pub(crate) fn map<G>(&self, found: impl FnOnce(F) -> G) -> FrontState<G> {
        match self {
            FrontState::Absent => FrontState::Absent,
            FrontState::Found(f) => FrontState::Found(found(f.clone())),
            FrontState::Unexamined(error) => FrontState::Unexamined(std::sync::Arc::clone(error)),
        }
    }
}

/// What the search for each elevation front found, filled by `detect` (through
/// [`crate::lookup::find`]) and faked in tests.
#[derive(Debug, Clone, Default)]
pub struct BackendSet {
    pub sudo: FrontState,
    pub doas: FrontState,
    /// The pkexec this request launches: `Absent` when it launches none, or none is on `PATH`.
    pub pkexec: FrontState<Pkexec>,
    /// macOS only: `/usr/bin/osascript`, the graphical elevation front-end. Not a [`Backend`]: it
    /// does not wrap the child, it asks Authorization Services to run the command as root.
    pub osascript: FrontState,
}

impl BackendSet {
    /// The front `backend` runs: the backend itself, its program name and its state. `Backend::Auto`
    /// runs the first of `sudo`, `doas` not absent (an unexamined `sudo` is taken, so `doas` never
    /// replaces it), and `None` when neither is on `PATH`.
    pub(crate) fn resolve(&self, backend: Backend) -> Option<(Backend, &'static str, FrontState<PosixFront>)> {
        match backend {
            Backend::Sudo => Some((Backend::Sudo, "sudo", self.sudo.map(PosixFront::Sudo))),
            Backend::Doas => Some((Backend::Doas, "doas", self.doas.map(PosixFront::Doas))),
            Backend::Pkexec => Some((Backend::Pkexec, "pkexec", self.pkexec.map(PosixFront::Pkexec))),
            Backend::Auto => [Backend::Sudo, Backend::Doas]
                .into_iter()
                .filter_map(|front| self.resolve(front))
                .find(|(_, _, state)| !matches!(state, FrontState::Absent)),
        }
    }
}

/// The POSIX front a plan elevates through, with what its launch execs.
#[derive(Debug)]
#[cfg_attr(not(unix), allow(dead_code, reason = "read only by the POSIX rewrite"))]
pub enum PosixFront {
    Sudo(PathBuf),
    Doas(PathBuf),
    Pkexec(Pkexec),
}

impl PosixFront {
    #[cfg_attr(not(unix), allow(dead_code, reason = "read only by the POSIX rewrite"))]
    pub fn backend(&self) -> Backend {
        match self {
            PosixFront::Sudo(_) => Backend::Sudo,
            PosixFront::Doas(_) => Backend::Doas,
            PosixFront::Pkexec(_) => Backend::Pkexec,
        }
    }
}

/// Ambient privilege facts, resolved once by [`Host::detect`].
#[derive(Debug, Clone)]
pub struct Host {
    pub elevated: bool,
    pub available: BackendSet,
    pub os: Os,
    /// `sysctl kern.argmax` — the exec argument budget, read at detect time
    /// because it has changed across macOS releases and must never be guessed.
    /// `None` when the query failed or the platform has no equivalent; the macOS
    /// length guard is then skipped rather than run against an invented number.
    /// Only the macOS graphical path reads it; it lives here because the planner
    /// is plain data.
    pub arg_max: Option<usize>,
}

/// What the planner reads of one elevation request.
#[derive(Debug, Clone)]
pub struct RequestFacts {
    pub backend: Backend,
    pub auth: Auth,
    /// The request's `.env()`, after the sanitizer, keeps a variable for the backend to forward.
    pub forwards_env: bool,
}

/// The planner's decision. Not `PartialEq` — `Reject` wraps a non-comparable
/// [`Error`]; tests use `matches!` and inspect fields.
// Cross-platform like [`Os`]: the effect arm for the other platform (and its fields) is never
// constructed in a single-platform non-test build, but is exercised by the cross-OS planner tests.
#[allow(
    dead_code,
    reason = "the other platform's effect arm is never constructed in a single-platform non-test build"
)]
#[derive(Debug)]
pub enum Transition {
    RunAsIs,
    ElevatePosix {
        front: PosixFront,
        auth: Auth,
    },
    ElevateWindows {
        auth: Auth,
    },
    ElevateMacosGui {
        /// The absolute path of `/usr/bin/osascript`, carried for the same reason
        /// the POSIX backends carry theirs: the validated path is exactly the one
        /// `argv[0]` emits, so nothing on PATH can be substituted for it.
        osascript: PathBuf,
        /// The detected `kern.argmax`, carried so the effect layer stays pure.
        arg_max: Option<usize>,
    },
    Reject {
        error: Error,
    },
}

impl Host {
    /// The facts for `request`, which decides whether `pkexec` is looked for, opened and probed; the
    /// returned `Host` is planned with that same request. `elevated` is the caller's privilege. Unix
    /// looks for `sudo` and `doas` on `path_var` (`None` finds none) under `policy`, the command's
    /// [`on_lookup_error`](crate::Command::on_lookup_error), and for `pkexec` the same way only when
    /// the request launches it ([`launches_pkexec`]); otherwise `pkexec` is `Absent`. macOS also finds
    /// the fixed `/usr/bin/osascript`. Windows ignores `path_var` and `policy`.
    pub fn detect(
        request: &RequestFacts,
        path_var: Option<&std::ffi::OsStr>,
        policy: &crate::lookup::ErrorPolicy,
        elevated: bool,
    ) -> Host {
        #[cfg(unix)]
        {
            super::posix::detect_with(
                path_var,
                policy,
                super::posix::host_os(),
                elevated,
                request,
                |p| std::fs::canonicalize(p),
                super::posix::run_version_probe,
            )
        }
        #[cfg(windows)]
        {
            let _ = (request, path_var, policy);
            super::windows::detect(elevated)
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (request, path_var, policy);
            Host {
                elevated,
                available: BackendSet::default(),
                os: Os::Unix,
                arg_max: None,
            }
        }
    }

    pub fn plan(&self, target: Privilege, request: RequestFacts) -> Transition {
        match self.route(target, request) {
            Route::Decided(transition) => transition,
            Route::Posix { backend, auth } => self.resolve_posix(backend, auth),
        }
    }

    /// Everything [`Host::plan`] decides before it reads a POSIX front.
    fn route(&self, target: Privilege, request: RequestFacts) -> Route {
        if target != Privilege::Elevated {
            return Route::Decided(Transition::RunAsIs);
        }
        // Runs BEFORE the already-elevated short-circuit, so an impossible request never passes under
        // root and an undecided one is not run as is.
        let structural = match self.os {
            Os::Windows => structural_windows(request.backend, &request.auth),
            os => structural_posix(os, &request, self),
        };
        let RequestFacts { backend, auth, .. } = request;
        let error = match structural {
            StructuralOutcome::Valid => None,
            StructuralOutcome::Invalid(error) => Some(error),
            StructuralOutcome::Undecided { open, error } => Some(undecided_by_front(open, error)),
        };
        if let Some(error) = error {
            return Route::Decided(Transition::Reject { error });
        }
        if self.elevated {
            return Route::Decided(Transition::RunAsIs);
        }
        Route::Decided(match self.os {
            Os::Windows => Transition::ElevateWindows { auth },
            Os::MacOs if is_macos_gui_auto(self.os, backend, &auth) => {
                match &self.available.osascript {
                    FrontState::Found(p) => Transition::ElevateMacosGui {
                        osascript: p.to_path_buf(),
                        arg_max: self.arg_max,
                    },
                    FrontState::Unexamined(error) => Transition::Reject {
                        error: unexamined("/usr/bin/osascript", error),
                    },
                    // /usr/bin/osascript can genuinely be missing.
                    FrontState::Absent => reject_backend_unavailable(
                        "/usr/bin/osascript is missing; macOS graphical elevation needs it",
                        None,
                    ),
                }
            }
            Os::MacOs | Os::Unix | Os::Linux => return Route::Posix { backend, auth },
        })
    }

    fn resolve_posix(&self, backend: Backend, auth: Auth) -> Transition {
        let Some((resolved, program, state)) = self.available.resolve(backend) else {
            return reject_backend_unavailable("no sudo/doas on PATH for Backend::Auto", None);
        };
        match state {
            FrontState::Found(front) => Transition::ElevatePosix { front, auth },
            FrontState::Unexamined(error) => Transition::Reject {
                error: unexamined(program, &error),
            },
            FrontState::Absent => {
                reject_backend_unavailable(&format!("forced backend {resolved:?} is not on PATH"), None)
            }
        }
    }
}

enum Route {
    Decided(Transition),
    /// Elevate through the POSIX front `backend` names (`Backend::Auto` resolves to `sudo` or `doas`).
    Posix {
        backend: Backend,
        auth: Auth,
    },
}

/// Whether a request launches pkexec: whether [`Host::plan`], on `os` with a pkexec on `PATH`, would
/// elevate it through pkexec. It asks the planner's routing step, which reads no front for a pkexec
/// request, so the fronts are left empty.
// Only the POSIX detection calls it.
#[cfg_attr(not(unix), allow(dead_code, reason = "only the POSIX detection calls it"))]
pub(crate) fn launches_pkexec(os: Os, request: &RequestFacts, elevated: bool) -> bool {
    let host = Host {
        elevated,
        available: BackendSet::default(),
        os,
        arg_max: None,
    };
    matches!(
        host.route(Privilege::Elevated, request.clone()),
        Route::Posix {
            backend: Backend::Pkexec,
            ..
        }
    )
}

/// `BackendUnavailable` for the front `program`, which could not be examined (a `PATH` entry, or the
/// real file of the one found): `error` is the cause, and says which file and what failed.
fn unexamined(program: &str, error: &std::sync::Arc<Error>) -> Error {
    backend_unavailable(
        &format!("{program} could not be found or opened"),
        Some(std::sync::Arc::clone(error)),
    )
}

/// The `BackendUnavailable` for an undecided structural outcome; `error` is the cause.
fn undecided_by_front(open: Backend, error: std::sync::Arc<Error>) -> Error {
    let detail = match open {
        Backend::Doas => {
            "Auth::Stdin, Auth::Askpass and a forwarded .env() need sudo, which is not on PATH; \
             whether doas is there could not be told"
        }
        _ => "Auth::Stdin, Auth::Askpass and a forwarded .env() need sudo; whether sudo is on PATH could not be told",
    };
    backend_unavailable(detail, Some(error))
}

fn backend_unavailable(detail: &str, source: Option<std::sync::Arc<Error>>) -> Error {
    Error::Elevation {
        kind: ElevationErrorKind::BackendUnavailable,
        detail: detail.into(),
        source,
    }
}

fn reject_backend_unavailable(detail: &str, source: Option<std::sync::Arc<Error>>) -> Transition {
    Transition::Reject {
        error: backend_unavailable(detail, source),
    }
}

/// What the structural step says of a request, whatever the caller's privilege.
enum StructuralOutcome {
    /// The platform, backend and auth allow it.
    Valid,
    /// They do not, and no front changes that: the `Unsupported` error.
    Invalid(Error),
    /// The request cannot be told valid from invalid because the front `open` (`Sudo` or `Doas`) could
    /// not be examined: `error` is its lookup's. See [`Backend::Auto`]'s table.
    Undecided {
        open: Backend,
        error: std::sync::Arc<Error>,
    },
}

/// The POSIX (backend, auth, forwarded variable) matrix. The verdict is the same for every caller.
fn structural_posix(os: Os, request: &RequestFacts, host: &Host) -> StructuralOutcome {
    let RequestFacts {
        backend,
        ref auth,
        forwards_env,
    } = *request;
    let platform = if os == Os::MacOs { "macos" } else { "unix" };
    let unsupported = |op: String, detail: &str| {
        StructuralOutcome::Invalid(Error::Unsupported {
            op,
            platform,
            detail: detail.into(),
            source: None,
        })
    };
    // polkit is a Linux stack. Saying "not on PATH" on macOS reads as a
    // fixable environment problem on a platform where it will never exist.
    // sudo and doas are NOT in this list: both are portable and do run on macOS.
    if os == Os::MacOs {
        let impossible = match backend {
            Backend::Pkexec => Some(
                "pkexec is a polkit (Linux) program and does not exist on macOS; \
                 use Backend::Auto with Auth::Gui for the macOS authentication dialog",
            ),
            _ => None,
        };
        if let Some(detail) = impossible {
            return unsupported(format!("Backend::{backend:?}"), detail);
        }
    }
    if os == Os::Unix && backend == Backend::Pkexec {
        return unsupported(
            "Backend::Pkexec".into(),
            "cosca launches pkexec through Linux's /proc/self/fd, so that the pkexec it checked is the one \
             it runs; pkexec elevation needs Linux, so use sudo or doas here",
        );
    }
    if matches!(auth, Auth::Gui) {
        if os == Os::MacOs {
            if !is_macos_gui_auto(os, backend, auth) {
                return unsupported(
                    format!("{backend:?} + Auth::Gui"),
                    "macOS graphical elevation goes through Authorization Services, not a \
                     CLI wrapper; pair Auth::Gui with Backend::Auto",
                );
            }
        } else if backend != Backend::Pkexec {
            return unsupported(
                format!("{backend:?} + Auth::Gui"),
                "graphical (Gui) auth is only available through Backend::Pkexec",
            );
        }
    }
    if backend == Backend::Pkexec && !matches!(auth, Auth::Gui) {
        return unsupported(
            "pkexec + non-Gui auth".into(),
            "pkexec is the graphical backend; pair it with Auth::Gui",
        );
    }
    debug_assert!(
        !(forwards_env && is_macos_gui_auto(os, backend, auth)),
        "the macOS graphical gate refuses every .env() before the plan"
    );
    // What only sudo serves.
    let sudo_need = match auth {
        Auth::Askpass(_) => Some((
            "Askpass",
            "askpass auth is sudo-only; doas/pkexec have no askpass mechanism",
        )),
        Auth::Stdin(_) => Some((
            "Stdin",
            "Stdin (sudo -S) auth is sudo-only; doas has no -S and non-sudo targets would leak the password",
        )),
        _ if forwards_env => Some((".env()", "cosca forwards .env() only through sudo")),
        _ => None,
    };
    if let Some((kind, detail)) = sudo_need {
        // The table in `Backend::Auto`'s doc, row by row.
        let refused = match backend {
            Backend::Sudo => None,
            Backend::Auto => match (&host.available.sudo, &host.available.doas) {
                (FrontState::Found(_), _)
                | (FrontState::Absent, FrontState::Absent)
                | (FrontState::Unexamined(_), FrontState::Absent) => None,
                (FrontState::Absent, FrontState::Found(_)) => Some(Backend::Doas),
                (FrontState::Unexamined(error), _) => {
                    return StructuralOutcome::Undecided {
                        open: Backend::Sudo,
                        error: std::sync::Arc::clone(error),
                    }
                }
                (FrontState::Absent, FrontState::Unexamined(error)) => {
                    return StructuralOutcome::Undecided {
                        open: Backend::Doas,
                        error: std::sync::Arc::clone(error),
                    }
                }
            },
            named => Some(named),
        };
        if let Some(eff) = refused {
            let op = if backend == Backend::Auto {
                format!("Auto (resolves to {eff:?}) + {kind}")
            } else {
                format!("{backend:?} + {kind}")
            };
            return unsupported(op, detail);
        }
    }
    StructuralOutcome::Valid
}

/// The Windows (backend, auth) matrix, privilege-independent for the same reason as
/// [`structural_posix`].
fn structural_windows(backend: Backend, auth: &Auth) -> StructuralOutcome {
    if backend != Backend::Auto {
        return StructuralOutcome::Invalid(Error::Unsupported {
            op: format!("elevation backend {backend:?}"),
            platform: "windows",
            detail: "POSIX elevation backends do not exist on Windows; use Backend::Auto (ShellExecuteEx runas)".into(),
            source: None,
        });
    }
    if matches!(auth, Auth::NonInteractive | Auth::Askpass(_) | Auth::Stdin(_)) {
        return StructuralOutcome::Invalid(Error::Unsupported {
            op: "runas + non-interactive/askpass/stdin auth".into(),
            platform: "windows",
            detail: "ShellExecuteEx(runas) has no non-interactive, askpass, or stdin-credential mechanism; \
                     use Auth::Interactive or Auth::Gui (both map to the UAC consent gate)"
                .into(),
            source: None,
        });
    }
    StructuralOutcome::Valid
}

#[cfg(test)]
#[path = "plan_tests.rs"]
mod plan_tests;
