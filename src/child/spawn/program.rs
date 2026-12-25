//! The program a unix launch runs. A bare name is found in the parent by [`crate::lookup::find`] over the
//! environment its caller gives, under the command's [policy](crate::Command::on_lookup_error); a failed
//! search is the launch's error, before any clone or child. A name with a `/` is not looked up: the child's
//! `chdir` and exec read it, and their error is the launch's. Either way the child of the fork-exec core only
//! execs the path.
//!
//! [`Exec`] is an invocation whose program is that path, and the only thing a [`Program`] is made from.
//! Every launch takes one. [`Program`] is what the exec of the core's child is given, built in the parent so
//! that the child allocates nothing;
//! `Program::exec` is the exec, in `program/{linux,macos}.rs`. Neither retries an `ENOEXEC` through `/bin/sh`.

use std::ffi::{CString, OsStr};
use std::ops::Deref;
use std::os::unix::ffi::OsStrExt;

use super::Invocation;
use crate::error::Error;
use crate::lookup::{self, ErrorPolicy, NameKind};
use crate::Env;

#[cfg_attr(target_os = "linux", path = "program/linux.rs")]
#[cfg_attr(target_os = "macos", path = "program/macos.rs")]
mod platform;

impl Invocation {
    /// The invocation whose program is the one path the child execs, by the [kind](lookup::classify) of its
    /// name:
    ///
    /// - A bare name is the file [`lookup::find`] finds for a child with the environment `env` under `policy`.
    ///   A spawn passes its child's environment and its command's policy
    ///   ([`on_lookup_error`](crate::Command::on_lookup_error)). `argv[0]` stays the name the caller wrote:
    ///   `arg0` is set to it unless `executable()` set it. `ENOENT` for a miss; otherwise the search's error.
    /// - A name with a `/` stays as written and is not looked up: the child reads it after it enters its
    ///   directory, and it may go through that directory and the child's descriptors, which are not this
    ///   process's.
    ///
    /// `InvalidInput` for a name [`lookup::classify`] refuses. An exactly named program is its own file.
    pub(crate) fn find(mut self, env: &Env, policy: &ErrorPolicy) -> Result<Exec, Error> {
        if self.exact {
            return Ok(Exec(self));
        }
        match lookup::classify(&self.program)? {
            NameKind::Bare => {
                let found = lookup::find(&self.program, self.cwd.as_deref(), env, policy)?;
                let Some(target) = found else {
                    // A spawn's caller branches on the errno.
                    return Err(Error::Io(std::io::Error::from_raw_os_error(libc::ENOENT)));
                };
                let written = std::mem::replace(&mut self.program, target.file.into_os_string());
                self.arg0.get_or_insert(written);
            }
            NameKind::Relative | NameKind::Absolute => {}
        }
        Ok(Exec(self))
    }
}

/// An invocation whose program is the path to exec: the file the one search found for a bare name, or the
/// name as written. Made only by [`Invocation::find`].
pub(crate) struct Exec(Invocation);

impl Deref for Exec {
    type Target = Invocation;

    fn deref(&self) -> &Invocation {
        &self.0
    }
}

/// The program to execute, with everything an exec is given, built before the fork so that the
/// child allocates nothing.
pub(crate) struct Program {
    /// The file the child execs.
    pub(super) path: *const libc::c_char,
    pub(super) argv: Vec<*const libc::c_char>,
    pub(super) envp: Vec<*const libc::c_char>,
    /// Keep the strings the pointers above point into alive.
    _strings: Vec<CString>,
    /// macOS: set when the exec stops the program before its first instruction.
    #[cfg(target_os = "macos")]
    suspended: Option<platform::SpawnAttributes>,
}

// SAFETY: the pointers point into the heap buffers of `_strings`, which the `Program` owns and nothing
// mutates, so moving or sharing it moves or shares only the pointers to them.
unsafe impl Send for Program {}
// SAFETY: as for `Send`.
unsafe impl Sync for Program {}

impl Program {
    /// The exec of `exec`'s file, with its argv and every entry of `env`, in order. None of them
    /// holds a NUL ([`cstring`]).
    pub(crate) fn of(exec: &Exec, env: &Env) -> Program {
        Program::new(&exec.program, &exec.argv(), env)
    }

    /// The file the child execs.
    #[cfg(target_os = "linux")]
    pub(super) fn file(&self) -> &std::ffi::CStr {
        // SAFETY: `path` points into a NUL-terminated string of `_strings`, which `self` owns.
        unsafe { std::ffi::CStr::from_ptr(self.path) }
    }

    /// The file `path`, which the child execs (a name with no `/` is read against the child's directory,
    /// not searched for), `argv` (its first element is `argv[0]`), and every entry of `env`, in
    /// order.
    fn new(path: &OsStr, argv: &[&OsStr], env: &Env) -> Program {
        let path = cstring(path);
        let argv: Vec<CString> = argv.iter().map(|arg| cstring(arg)).collect();
        let env = entries(env);
        let argv_ptrs = null_terminated(&argv.iter().collect::<Vec<_>>());
        let envp = null_terminated(&env.iter().collect::<Vec<_>>());
        let path_ptr = path.as_ptr();
        let mut strings = vec![path];
        strings.extend(argv);
        strings.extend(env);
        Program {
            path: path_ptr,
            argv: argv_ptrs,
            envp,
            _strings: strings,
            #[cfg(target_os = "macos")]
            suspended: None,
        }
    }
}

/// `s` as the C string an exec or a `chdir` is given.
///
/// # Panics
///
/// Panics if `s` holds a NUL: a spawn refuses one in what its caller wrote before it reads the command
/// ([`ensure_deliverable`](super::ensure_deliverable)), and the elevation shim in what it is sent
/// (`ShimArgs::parse`).
pub(super) fn cstring(s: &OsStr) -> CString {
    // Without the value: an environment entry may be a secret, and `NulError` prints its bytes.
    CString::new(s.as_bytes()).unwrap_or_else(|_| panic!("a NUL in what a child is given, past the checks for one"))
}

/// The `KEY=value` strings of `env`, as C strings.
fn entries(env: &Env) -> Vec<CString> {
    env.raw()
        .iter()
        .map(|(name, value)| {
            let mut entry = name.clone();
            entry.push("=");
            entry.push(value);
            cstring(&entry)
        })
        .collect()
}

fn null_terminated(list: &[&CString]) -> Vec<*const libc::c_char> {
    list.iter()
        .map(|s| s.as_ptr())
        .chain(std::iter::once(std::ptr::null()))
        .collect()
}

#[cfg(test)]
#[path = "program_tests.rs"]
mod program_tests;
