//! The async [`Command`]'s `get_*`, each the sync command's: one `get_*` per setting, except
//! [`graceful_stop`](Command::graceful_stop), whose closure cannot be read back. A setting with more than one setter (`arg`/`args`/`commandline`,
//! `executable`/`raw_executable`) is read as one enum.
//!
//! Each answers what the command holds now, as the setters recorded it, never what a spawn would make of
//! it. A completed spawn takes the descriptors' targets (see [`get_fds`](Command::get_fds)) and leaves the
//! rest. A spawn whose future is dropped after its first poll, or that panics or is cancelled by the
//! runtime's shutdown, leaves the command as [`Command::new`] makes it: see [`spawn`](Command::spawn).

use std::ffi::OsStr;
use std::path::Path;

use super::Command;
use crate::command::{Arguments, ExecutableSpec};
use crate::containment::Nesting;
use crate::elevation::{AuthKind, Backend, EnvSanitizer};
use crate::lookup::ErrorPolicy;
use crate::stdio::{Fd, StdioKind};

impl Command {
    /// As [`Command::get_arguments`](crate::Command::get_arguments).
    pub fn get_arguments(&self) -> &Arguments {
        self.inner.get_arguments()
    }

    /// As [`Command::get_executable`](crate::Command::get_executable).
    pub fn get_executable(&self) -> Option<&ExecutableSpec> {
        self.inner.get_executable()
    }

    /// As [`Command::get_fds`](crate::Command::get_fds).
    pub fn get_fds(&self) -> impl Iterator<Item = (Fd, StdioKind)> + '_ {
        self.inner.get_fds()
    }

    /// As [`Command::get_stdin`](crate::Command::get_stdin).
    pub fn get_stdin(&self) -> Option<StdioKind> {
        self.inner.get_stdin()
    }

    /// As [`Command::get_stdout`](crate::Command::get_stdout).
    pub fn get_stdout(&self) -> Option<StdioKind> {
        self.inner.get_stdout()
    }

    /// As [`Command::get_stderr`](crate::Command::get_stderr).
    pub fn get_stderr(&self) -> Option<StdioKind> {
        self.inner.get_stderr()
    }

    /// As [`Command::get_envs`](crate::Command::get_envs).
    pub fn get_envs(&self) -> impl Iterator<Item = (&OsStr, Option<&OsStr>)> + '_ {
        self.inner.get_envs()
    }

    /// As [`Command::get_env_clear`](crate::Command::get_env_clear).
    pub fn get_env_clear(&self) -> bool {
        self.inner.get_env_clear()
    }

    /// As [`Command::get_current_dir`](crate::Command::get_current_dir).
    pub fn get_current_dir(&self) -> Option<&Path> {
        self.inner.get_current_dir()
    }

    /// As [`Command::get_close_fds`](crate::Command::get_close_fds).
    pub fn get_close_fds(&self) -> bool {
        self.inner.get_close_fds()
    }

    /// As [`Command::get_kill_on_drop`](crate::Command::get_kill_on_drop).
    pub fn get_kill_on_drop(&self) -> bool {
        self.inner.get_kill_on_drop()
    }

    /// As [`Command::get_on_lookup_error`](crate::Command::get_on_lookup_error).
    pub fn get_on_lookup_error(&self) -> &ErrorPolicy {
        self.inner.get_on_lookup_error()
    }

    /// As [`Command::get_nesting`](crate::Command::get_nesting).
    pub fn get_nesting(&self) -> Nesting {
        self.inner.get_nesting()
    }

    /// As [`Command::get_no_window`](crate::Command::get_no_window).
    pub fn get_no_window(&self) -> bool {
        self.inner.get_no_window()
    }

    /// As [`Command::get_detached`](crate::Command::get_detached).
    #[cfg(windows)]
    pub fn get_detached(&self) -> bool {
        self.inner.get_detached()
    }

    /// As [`Command::get_new_console`](crate::Command::get_new_console).
    #[cfg(windows)]
    pub fn get_new_console(&self) -> bool {
        self.inner.get_new_console()
    }

    /// As [`Command::get_pseudoconsole`](crate::Command::get_pseudoconsole).
    #[cfg(windows)]
    pub fn get_pseudoconsole(&self) -> Option<crate::RawPseudoConsole> {
        self.inner.get_pseudoconsole()
    }

    /// As [`Command::get_token`](crate::Command::get_token).
    #[cfg(windows)]
    pub fn get_token(&self) -> Option<std::os::windows::io::BorrowedHandle<'_>> {
        self.inner.get_token()
    }

    /// As [`Command::get_new_process_group`](crate::Command::get_new_process_group).
    #[cfg(windows)]
    pub fn get_new_process_group(&self) -> Option<bool> {
        self.inner.get_new_process_group()
    }

    /// As [`Command::get_breakaway_from_job`](crate::Command::get_breakaway_from_job).
    #[cfg(windows)]
    pub fn get_breakaway_from_job(&self) -> bool {
        self.inner.get_breakaway_from_job()
    }

    /// As [`Command::get_creation_flags`](crate::Command::get_creation_flags).
    #[cfg(windows)]
    pub fn get_creation_flags(&self) -> u32 {
        self.inner.get_creation_flags()
    }

    /// As [`Command::get_ctrl_proxy`](crate::Command::get_ctrl_proxy).
    #[cfg(windows)]
    pub fn get_ctrl_proxy(&self) -> &crate::CtrlProxy {
        self.inner.get_ctrl_proxy()
    }

    /// As [`Command::get_elevate`](crate::Command::get_elevate).
    pub fn get_elevate(&self) -> bool {
        self.inner.get_elevate()
    }

    /// As [`Command::get_elevation_backend`](crate::Command::get_elevation_backend).
    pub fn get_elevation_backend(&self) -> Backend {
        self.inner.get_elevation_backend()
    }

    /// As [`Command::get_elevation_auth`](crate::Command::get_elevation_auth).
    pub fn get_elevation_auth(&self) -> AuthKind<'_> {
        self.inner.get_elevation_auth()
    }

    /// As [`Command::get_sanitize_env`](crate::Command::get_sanitize_env).
    pub fn get_sanitize_env(&self) -> &EnvSanitizer {
        self.inner.get_sanitize_env()
    }
}

#[cfg(test)]
#[path = "getters_tests.rs"]
mod getters_tests;
