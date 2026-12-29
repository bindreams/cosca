//! What a [`Command`] is configured to do, read back: one `get_*` per setting, except
//! [`graceful_stop`](Command::graceful_stop), whose closure cannot be read back. A setting with more than one
//! setter (`arg`/`args`/`commandline`, `executable`/`raw_executable`) is read as one enum.
//!
//! Each answers what the command holds now, as the setters recorded it, never what a spawn would make of
//! it. A spawn takes the descriptors' targets (see [`get_fds`](Command::get_fds)) and leaves the rest.

use std::ffi::OsStr;
use std::path::Path;

use super::{Arguments, Command, EnvOp, ExecutableSpec};
use crate::containment::Nesting;
use crate::elevation::{Auth, AuthKind, Backend, EnvSanitizer};
use crate::lookup::ErrorPolicy;
use crate::stdio::{Fd, StdioKind};

impl Command {
    /// The program and arguments set with [`arg`](Self::arg), [`args`](Self::args) or
    /// [`commandline`](Self::commandline), whichever was called last; [`Empty`](Arguments::Empty) if none
    /// was. [`Argv`](Arguments::Argv) includes `argv[0]`. `args` of nothing is `Argv` and empty.
    pub fn get_arguments(&self) -> &Arguments {
        &self.arguments
    }

    /// The path set with [`executable`](Self::executable) ([`Search`](ExecutableSpec::Search)) or
    /// [`raw_executable`](Self::raw_executable) ([`Exact`](ExecutableSpec::Exact)), whichever was called
    /// last, as written. `None` if neither was called.
    pub fn get_executable(&self) -> Option<&ExecutableSpec> {
        self.executable.as_ref()
    }

    /// Each descriptor set with [`fd`](Self::fd), [`stdin`](Self::stdin), [`stdout`](Self::stdout) or
    /// [`stderr`](Self::stderr) and where it goes, in descriptor order. A descriptor never set is not listed.
    ///
    /// A spawn may take them, since a file is handed to one child and closed here: afterwards this lists what
    /// the command still holds, which is what a spawn of it again would use.
    pub fn get_fds(&self) -> impl Iterator<Item = (Fd, StdioKind)> + '_ {
        self.fds.iter().map(|(&slot, target)| (slot, target.kind()))
    }

    /// Where [`stdin`](Self::stdin) was set to go, or `None` if the command holds no stdin setting: it was
    /// never set, or a spawn took it. See [`get_fds`](Self::get_fds).
    pub fn get_stdin(&self) -> Option<StdioKind> {
        self.fd_kind(Fd::STDIN)
    }

    /// As [`get_stdin`](Self::get_stdin), for stdout.
    pub fn get_stdout(&self) -> Option<StdioKind> {
        self.fd_kind(Fd::STDOUT)
    }

    /// As [`get_stdin`](Self::get_stdin), for stderr.
    pub fn get_stderr(&self) -> Option<StdioKind> {
        self.fd_kind(Fd::STDERR)
    }

    fn fd_kind(&self, slot: Fd) -> Option<StdioKind> {
        self.fds.get(&slot).map(|target| target.kind())
    }

    /// Each variable [`env`](Self::env) or [`envs`](Self::envs) set, with its value, and each that
    /// [`env_remove`](Self::env_remove) removed, with `None`, since the last [`env_clear`](Self::env_clear):
    /// one item per variable set or removed, in call order, so the last of a name is the one that holds. What
    /// the child inherits is not listed; [`get_env_clear`](Self::get_env_clear) says whether it is inherited at
    /// all.
    pub fn get_envs(&self) -> impl Iterator<Item = (&OsStr, Option<&OsStr>)> + '_ {
        let since_clear = self
            .env_ops
            .iter()
            .rposition(|op| matches!(op, EnvOp::Clear))
            .map_or(0, |clear| clear + 1);
        self.env_ops[since_clear..].iter().filter_map(|op| match op {
            EnvOp::Set(name, value) => Some((name.as_os_str(), Some(value.as_os_str()))),
            EnvOp::Remove(name) => Some((name.as_os_str(), None)),
            EnvOp::Clear => None,
        })
    }

    /// Whether [`env_clear`](Self::env_clear) was called: the child then inherits nothing.
    pub fn get_env_clear(&self) -> bool {
        self.env_ops.iter().any(|op| matches!(op, EnvOp::Clear))
    }

    /// The directory set with [`current_dir`](Self::current_dir), as written; `None` if it was not called.
    /// Where the child then runs: see [`current_dir`](Self::current_dir) and [`elevate`](Self::elevate).
    pub fn get_current_dir(&self) -> Option<&Path> {
        self.cwd.as_deref()
    }

    /// Whether [`close_fds`](Self::close_fds) was called.
    pub fn get_close_fds(&self) -> bool {
        self.closes_fds
    }

    /// What [`kill_on_drop`](Self::kill_on_drop) was last given; `true` if it was not called.
    pub fn get_kill_on_drop(&self) -> bool {
        self.kill_on_drop
    }

    /// The policy set with [`on_lookup_error`](Self::on_lookup_error); [`ErrorPolicy::STOP`] if it was not
    /// called.
    pub fn get_on_lookup_error(&self) -> &ErrorPolicy {
        &self.lookup_policy
    }

    /// What [`nesting`](Self::nesting) was last given; [`Nesting::Mark`] if it was not called.
    pub fn get_nesting(&self) -> Nesting {
        self.contain.nesting
    }

    /// Whether [`no_window`](Self::no_window) was called, on Unix too, where it does nothing.
    pub fn get_no_window(&self) -> bool {
        self.flags.no_window
    }

    /// Whether [`detached`](Self::detached) was called.
    #[cfg(windows)]
    pub fn get_detached(&self) -> bool {
        self.flags.detached
    }

    /// Whether [`new_console`](Self::new_console) was called.
    #[cfg(windows)]
    pub fn get_new_console(&self) -> bool {
        self.flags.new_console
    }

    /// The pseudoconsole set with [`pseudoconsole`](Self::pseudoconsole).
    #[cfg(windows)]
    pub fn get_pseudoconsole(&self) -> Option<crate::RawPseudoConsole> {
        self.flags
            .pseudoconsole
            .map(|console| console as crate::RawPseudoConsole)
    }

    /// The token set with [`token`](Self::token).
    #[cfg(windows)]
    pub fn get_token(&self) -> Option<std::os::windows::io::BorrowedHandle<'_>> {
        use std::os::windows::io::AsHandle as _;
        self.token.as_ref().map(|token| token.as_handle())
    }

    /// What [`new_process_group`](Self::new_process_group) was last given. `None` if it was not called: a
    /// contained child then leads a group, unless it is on a pseudoconsole, and an uncontained one does not.
    #[cfg(windows)]
    pub fn get_new_process_group(&self) -> Option<bool> {
        self.flags.process_group
    }

    /// Whether [`breakaway_from_job`](Self::breakaway_from_job) was called.
    #[cfg(windows)]
    pub fn get_breakaway_from_job(&self) -> bool {
        self.flags.breakaway_from_job
    }

    /// The word set with [`creation_flags`](Self::creation_flags), `0` if it was not called. A spawn adds the
    /// bits of the other settings to it.
    #[cfg(windows)]
    pub fn get_creation_flags(&self) -> u32 {
        self.flags.raw
    }

    /// The proxy set with [`ctrl_proxy`](Self::ctrl_proxy);
    /// [`CtrlProxy::HostExecutable`](crate::CtrlProxy::HostExecutable) if it was not called.
    #[cfg(windows)]
    pub fn get_ctrl_proxy(&self) -> &crate::CtrlProxy {
        &self.ctrl_proxy
    }

    /// Whether the command asks to be elevated: [`elevate`](Self::elevate),
    /// [`elevation_backend`](Self::elevation_backend), [`elevation_auth`](Self::elevation_auth) or
    /// [`sanitize_env`](Self::sanitize_env) was called.
    pub fn get_elevate(&self) -> bool {
        self.elevation.enabled
    }

    /// The backend set with [`elevation_backend`](Self::elevation_backend); [`Backend::Auto`] if it was not
    /// called. [`Child::elevation`](crate::Child::elevation) reports what a spawn used.
    pub fn get_elevation_backend(&self) -> Backend {
        self.elevation.backend
    }

    /// The kind of [`Auth`] set with [`elevation_auth`](Self::elevation_auth); [`AuthKind::Interactive`] if it
    /// was not called. The password of an [`Auth::Stdin`] cannot be read back.
    pub fn get_elevation_auth(&self) -> AuthKind<'_> {
        match &self.elevation.auth {
            Auth::Interactive => AuthKind::Interactive,
            Auth::NonInteractive => AuthKind::NonInteractive,
            Auth::Askpass(program) => AuthKind::Askpass(program),
            Auth::Stdin(_) => AuthKind::Stdin,
            Auth::Gui => AuthKind::Gui,
        }
    }

    /// The sanitizer set with [`sanitize_env`](Self::sanitize_env), or the default one; ask it with
    /// [`keeps`](EnvSanitizer::keeps).
    pub fn get_sanitize_env(&self) -> &EnvSanitizer {
        &self.elevation.sanitizer
    }
}

#[cfg(test)]
#[path = "getters_tests.rs"]
mod getters_tests;
