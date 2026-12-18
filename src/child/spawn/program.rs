//! The program a unix launch runs, found in the parent by [`crate::lookup::find`] over the environment its
//! caller gives, under the command's [policy](crate::Command::on_lookup_error). The Linux child then only
//! `execve`s the path, and macOS hands std the path (which contains a `/`, so std searches nothing).
//!
//! A failed search is the launch's error, before any clone or child.
//!
//! [`Exec`] is an invocation whose program is that file, and the only thing a [`Program`] is made from.
//! Every launch takes one: the Linux spawn's [`Program`], the macOS std command (`Exec::std_command`), the
//! macOS start-suspended exec (`SuspendedExec::of`, whose `ENOEXEC` retry is `Program::shell_run`) and
//! the elevation shim's [`Program`]. [`Program`] is what the child's exec is given, built in the parent so
//! that the child allocates nothing; `Program::exec` is the exec, in `program/{linux,macos}.rs`.

use std::ffi::{CString, NulError, OsStr, OsString};
use std::ops::Deref;
use std::os::unix::ffi::OsStrExt;

#[cfg(target_os = "macos")]
pub(super) use platform::SpawnAttributes;

use super::Invocation;
use crate::error::Error;
use crate::lookup::{self, ErrorPolicy, NameKind};
use crate::Env;

#[cfg_attr(target_os = "linux", path = "program/linux.rs")]
#[cfg_attr(target_os = "macos", path = "program/macos.rs")]
mod platform;

impl Invocation {
    /// The invocation of the file [`lookup::find`] finds for a child with the environment `env` under
    /// `policy`: the one file the child runs. A spawn passes its child's environment and its command's
    /// policy ([`on_lookup_error`](crate::Command::on_lookup_error)). `argv[0]` stays the name the
    /// caller wrote: `arg0` is set to it unless `executable()` set it.
    ///
    /// A bare name runs the file found. A name with a `/` stays as written, and is read after the child
    /// enters its directory, so no path of this process's own directory is needed: `enter` is set for a
    /// relative one in a child that has a directory.
    ///
    /// An exactly named program is its own file. `ENOENT` for a miss; otherwise the search's error.
    pub(crate) fn find(mut self, env: &[(OsString, OsString)], policy: &ErrorPolicy) -> Result<Exec, Error> {
        if !self.searched {
            return Ok(Exec(self));
        }
        let mut child = Env::new();
        child.raw_mut().extend_from_slice(env);
        let found = lookup::find(&self.program, self.cwd.as_deref(), &child, policy)?;
        let Some(target) = found else {
            // A spawn's caller branches on the errno.
            return Err(Error::Io(std::io::Error::from_raw_os_error(libc::ENOENT)));
        };
        let file = match target.kind {
            NameKind::Bare => target.file.into_os_string(),
            NameKind::Relative | NameKind::Absolute => self.program.clone(),
        };
        self.enter = target.kind == NameKind::Relative && self.cwd.is_some();
        let written = std::mem::replace(&mut self.program, file);
        self.arg0.get_or_insert(written);
        Ok(Exec(self))
    }
}

/// An invocation whose program is the file the one search found, over the environment its caller gave (or
/// the exactly named file, which is not searched): made only by [`Invocation::find`].
pub(crate) struct Exec(Invocation);

impl Deref for Exec {
    type Target = Invocation;

    fn deref(&self) -> &Invocation {
        &self.0
    }
}

impl Exec {
    /// macOS: the `std::process::Command` of this exec, with no environment, directory or stdio set. std
    /// is handed a path with a `/` in it, which it does not search for.
    #[cfg(target_os = "macos")]
    pub(super) fn std_command(&self) -> std::process::Command {
        use std::os::unix::process::CommandExt;
        let mut c = std::process::Command::new(&self.program);
        // std's argv[0] would be the program path, which drops the name `arg0` keeps.
        let argv = self.argv();
        c.arg0(argv[0]);
        c.args(&argv[1..]);
        c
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
    suspended: Option<SpawnAttributes>,
}

// SAFETY: the pointers point into the heap buffers of `_strings`, which the `Program` owns and nothing
// mutates, so moving or sharing it moves or shares only the pointers to them. (macOS hands one to
// std's `pre_exec` hook, which must be `Send + Sync`.)
unsafe impl Send for Program {}
// SAFETY: as for `Send`.
unsafe impl Sync for Program {}

impl Program {
    /// The exec of `exec`'s file, with its argv and exactly the environment `env` names. `InvalidInput` if
    /// any of them holds a NUL.
    pub(crate) fn of(exec: &Exec, env: impl IntoIterator<Item = (OsString, OsString)>) -> Result<Program, Error> {
        Program::new(&exec.program, &exec.argv(), env.into_iter()).map_err(nul)
    }

    /// macOS: the shell run of `exec`'s file, as `execvp` runs a file the exec refuses with `ENOEXEC`:
    /// [`SHELL`] with `["sh", file, argv[1..]]` and exactly the environment `env` names. `InvalidInput` if
    /// any of them holds a NUL.
    #[cfg(target_os = "macos")]
    pub(crate) fn shell_run(
        exec: &Exec,
        env: impl IntoIterator<Item = (OsString, OsString)>,
    ) -> Result<Program, Error> {
        let argv = exec.argv();
        let shell_argv: Vec<&OsStr> = [OsStr::new("sh"), exec.program.as_os_str()]
            .into_iter()
            .chain(argv.iter().skip(1).copied())
            .collect();
        Program::new(OsStr::new(SHELL), &shell_argv, env.into_iter()).map_err(nul)
    }

    /// The file the child execs.
    #[cfg(target_os = "linux")]
    pub(super) fn file(&self) -> &std::ffi::CStr {
        // SAFETY: `path` points into a NUL-terminated string of `_strings`, which `self` owns.
        unsafe { std::ffi::CStr::from_ptr(self.path) }
    }

    /// The file `path`, which the child execs (a name with no `/` is read against the child's directory,
    /// not searched for), `argv` (its first element is `argv[0]`), and exactly the environment `env`
    /// names. `Err` if any of them holds a NUL.
    fn new(
        path: &OsStr,
        argv: &[&OsStr],
        env: impl Iterator<Item = (OsString, OsString)>,
    ) -> Result<Program, NulError> {
        let path = cstring(path)?;
        let (argv, env) = argv_and_env(argv, env)?;
        let argv_ptrs = null_terminated(&argv.iter().collect::<Vec<_>>());
        let envp = null_terminated(&env.iter().collect::<Vec<_>>());
        let path_ptr = path.as_ptr();
        let mut strings = vec![path];
        strings.extend(argv);
        strings.extend(env);
        Ok(Program {
            path: path_ptr,
            argv: argv_ptrs,
            envp,
            _strings: strings,
            #[cfg(target_os = "macos")]
            suspended: None,
        })
    }
}

/// The shell `execvp` runs an `ENOEXEC` file through (`_PATH_BSHELL`).
#[cfg(target_os = "macos")]
const SHELL: &str = "/bin/sh";

fn nul(_: NulError) -> Error {
    Error::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        "nul byte found in provided data",
    ))
}

fn cstring(s: &OsStr) -> Result<CString, NulError> {
    CString::new(s.as_bytes())
}

/// `argv` and the `KEY=value` strings of `env`, as C strings.
fn argv_and_env(
    argv: &[&OsStr],
    env: impl Iterator<Item = (OsString, OsString)>,
) -> Result<(Vec<CString>, Vec<CString>), NulError> {
    let argv = argv.iter().map(|a| cstring(a)).collect::<Result<Vec<_>, _>>()?;
    let env = env
        .map(|(mut k, v)| {
            k.push("=");
            k.push(v);
            cstring(&k)
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok((argv, env))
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
