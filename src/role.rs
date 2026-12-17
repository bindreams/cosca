//! What the helper roles a host program is started in share: the elevation shim (Unix) and the
//! console-event proxy. A process is started in a role when [`init_helpers`](crate::init_helpers) finds
//! [`HELPER_ENV`] set; its arguments are then the role's data, and are read for nothing else.
//!
//! Neutral on purpose: the roles' protocol modules import it, and [`init_helpers`](crate::init_helpers),
//! which exits the process, is not for them to import.

use std::borrow::Cow;
use std::ffi::OsStr;
use std::fmt::Arguments;
use std::io::Write;

/// The environment variable that says a process was started as a helper. Cosca sets it on the helper's
/// command; nothing else does. A process that finds it set never runs as the host program.
pub(crate) const HELPER_ENV: &str = "__COSCA_HELPER";
/// The value of [`HELPER_ENV`] that makes the process the console-event proxy; the process's arguments
/// are then the proxy's data.
pub(crate) const CTRL_PROXY: &str = "ctrl-proxy";
/// The value of [`HELPER_ENV`] that makes the process the elevation shim (Unix); the process's arguments
/// are then the shim's data.
#[cfg(unix)]
pub(crate) const ELEVATION_SHIM: &str = "elevation-shim";
/// The values of [`HELPER_ENV`] this build has a role for.
#[cfg(unix)]
pub(crate) const ROLES: &[&str] = &[CTRL_PROXY, ELEVATION_SHIM];
#[cfg(not(unix))]
pub(crate) const ROLES: &[&str] = &[CTRL_PROXY];
/// What a process exits with when [`HELPER_ENV`] names a role this build does not have. It is below the
/// elevation shim's codes (112 to 125), which are below 126 so that no shell reads one as a signal death,
/// and outside the proxy's answers (150 to 159) and its cause codes (bit 29 set), so no protocol reads it
/// as an answer.
pub(crate) const UNKNOWN_HELPER_ROLE: i32 = 100;

/// The name a stderr line carries when the role is not known.
pub(crate) const HELPER: &str = "cosca-helper";

/// A role a process was started in: the name its stderr lines carry, and the value of [`HELPER_ENV`] that
/// started it. [`line`] writes both, so every line a helper writes while playing its role says what made it
/// one.
pub(crate) struct Role<'a> {
    /// The name the role's stderr lines carry.
    pub(crate) name: &'static str,
    /// The value of [`HELPER_ENV`] that started the process.
    value: Cow<'a, str>,
}

/// The elevation shim (Unix).
#[cfg(unix)]
pub(crate) const SHIM: Role<'static> = Role {
    name: "cosca-elevation-shim",
    value: Cow::Borrowed(ELEVATION_SHIM),
};
/// The console-event proxy.
pub(crate) const PROXY: Role<'static> = Role {
    name: "cosca-ctrl-proxy",
    value: Cow::Borrowed(CTRL_PROXY),
};

impl<'a> Role<'a> {
    /// The role `value` names when this build has none: its lines carry the name [`HELPER`].
    pub(crate) fn unknown(value: &'a OsStr) -> Self {
        Role {
            name: HELPER,
            value: value.to_string_lossy(),
        }
    }
}

/// Decimal digits only: no sign, no whitespace, no leading zero, so a number has one encoding. The
/// argv of both roles carries numbers this way.
pub(crate) fn decimal<T: std::str::FromStr>(a: &[u8]) -> Option<T> {
    if a.is_empty() || !a.iter().all(u8::is_ascii_digit) || (a.len() > 1 && a[0] == b'0') {
        return None;
    }
    std::str::from_utf8(a).ok()?.parse().ok()
}

/// Writes `<name>: started with __COSCA_HELPER=<value>: <args>` and a newline to stderr. The value is escaped
/// (a newline is `\n`), so a line is always one line. Every line a process writes while playing `role` goes
/// through here, whatever step of its run wrote it; the one that does not is [`unstarted_line`].
pub(crate) fn line(role: Role<'_>, args: Arguments<'_>) {
    write_line(
        role.name,
        format_args!("started with {HELPER_ENV}={}: {args}", role.value.escape_debug()),
    );
}

/// Writes `<name>: <args>` and a newline to stderr, for a process that was *not* started in `role`: the
/// `cosca-ctrl-proxy` executable run by hand, where the variable is unset and a line saying it started the
/// process would be false.
pub(crate) fn unstarted_line(role: Role<'_>, args: Arguments<'_>) {
    write_line(role.name, args);
}

/// Writes `<name>: <args>` and a newline to stderr. A failure is ignored: whether the caller's stderr
/// still exists is not the role's to decide.
///
/// On Unix a closed pipe must not raise `SIGPIPE`: the shim catches the signals that would end it,
/// and a caught one stops the program. `SIGPIPE` is blocked in this thread for the write. Linux
/// raises it at this thread before the write returns `EPIPE`, so it is pending when the write failed
/// that way, and it is taken off the queue here, whatever the signal's disposition. Windows has no
/// such signal.
#[cfg(unix)]
fn write_line(name: &str, args: Arguments<'_>) {
    // SAFETY: all-zero sets are valid out-parameters; `sigemptyset` and `sigaddset` initialise `pipe`.
    let (pipe, previous) = unsafe {
        let mut pipe: libc::sigset_t = std::mem::zeroed();
        let mut previous: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut pipe);
        libc::sigaddset(&mut pipe, libc::SIGPIPE);
        let blocked = libc::pthread_sigmask(libc::SIG_BLOCK, &pipe, &mut previous);
        debug_assert_eq!(blocked, 0, "pthread_sigmask(SIG_BLOCK)");
        (pipe, previous)
    };
    let written = writeln!(std::io::stderr(), "{name}: {args}");
    if written.is_err_and(|e| e.kind() == std::io::ErrorKind::BrokenPipe) {
        take_pending_sigpipe(&pipe);
    }
    // SAFETY: `previous` is the mask `pthread_sigmask` just returned.
    let restored = unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &previous, std::ptr::null_mut()) };
    debug_assert_eq!(restored, 0, "pthread_sigmask(SIG_SETMASK)");
}

#[cfg(not(unix))]
fn write_line(name: &str, args: Arguments<'_>) {
    _ = writeln!(std::io::stderr(), "{name}: {args}");
}

/// Removes the `SIGPIPE` the failed write raised at this thread. It is pending already, and `SIGPIPE`
/// is blocked, so `sigwait` returns at once rather than waiting.
#[cfg(unix)]
fn take_pending_sigpipe(pipe: &libc::sigset_t) {
    // SAFETY: an all-zero set is a valid out-parameter, and `pending` is valid for the call.
    let pending = unsafe {
        let mut pending: libc::sigset_t = std::mem::zeroed();
        let queried = libc::sigpending(&mut pending);
        debug_assert_eq!(queried, 0, "sigpending");
        pending
    };
    // SAFETY: `pending` is a valid set.
    if unsafe { libc::sigismember(&pending, libc::SIGPIPE) } != 1 {
        return;
    }
    let mut signal = 0;
    // SAFETY: `pipe` is a valid set containing only a blocked, pending signal, and `signal` is valid.
    let waited = unsafe { libc::sigwait(pipe, &mut signal) };
    debug_assert_eq!(waited, 0, "sigwait");
}

#[cfg(all(test, unix))]
#[path = "role_tests.rs"]
mod role_tests;
