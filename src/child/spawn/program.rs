//! The program a unix spawn runs, found in the parent: the one search, [`crate::lookup::posix`], over the
//! `PATH` the child will have. The Linux child then only `execve`s the path, and macOS hands std the path
//! (which contains a `/`, so std searches nothing).
//!
//! A failed search is the spawn's error, before any clone or child.
//!
//! [`Program`] is what the child's exec is given, built in the parent so that the child allocates nothing.

use std::ffi::{CString, NulError, OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use super::Invocation;
use crate::error::Error;
use crate::lookup::Candidate;

impl Invocation {
    /// Replaces the program with the file the search finds, for a child whose environment is `env`, and
    /// returns the candidates the launch walks, in order (see [`crate::lookup::posix::Found::into_candidates`]):
    /// the file and then, for a bare name, those after it, each with its `PATH` element. `argv[0]` stays the
    /// name the caller wrote: `arg0` is set to it unless `executable()` set it.
    ///
    /// A relative located name stays as written and is read after the child enters its directory, so
    /// no path of this process's own directory is needed: `enter` is set for a child that has one.
    ///
    /// For an exactly named program, does nothing else: the one candidate is the program, with no element.
    /// `NotFound` for a miss, `InvalidInput` for a name that cannot name a file, the candidate's error
    /// (naming the entry, with the OS code readable by [`first_os_code`](crate::error::first_os_code))
    /// for one that could not be examined, the directory's own for a located name whose directory cannot
    /// be entered; see [`crate::lookup::posix`].
    pub(crate) fn find(&mut self, env: &[(OsString, OsString)]) -> Result<Vec<Candidate>, Error> {
        if !self.searched {
            return Ok(vec![Candidate {
                path: PathBuf::from(&self.program),
                entry: None,
            }]);
        }
        let path = super::child_env::path_of(env);
        let found = crate::lookup::posix::lookup(Path::new(&self.program), self.cwd.as_deref(), path)?;
        self.enter |= !found.path.is_absolute() && self.cwd.is_some();
        let written = std::mem::replace(&mut self.program, found.path.clone().into_os_string());
        self.arg0.get_or_insert(written);
        Ok(found.into_candidates())
    }
}

/// The program to execute, with everything an exec is given, built before the fork so that the
/// child allocates nothing.
pub(crate) struct Program {
    /// The files the child execs, in order.
    pub(super) paths: Vec<*const libc::c_char>,
    pub(super) argv: Vec<*const libc::c_char>,
    pub(super) envp: Vec<*const libc::c_char>,
    /// Keep the strings the pointers above point into alive.
    _strings: Vec<CString>,
}

// SAFETY: the pointers point into the heap buffers of `_strings`, which the `Program` owns and nothing
// mutates, so moving or sharing it moves or shares only the pointers to them. (macOS hands one to
// std's `pre_exec` hook, which must be `Send + Sync`.)
unsafe impl Send for Program {}
// SAFETY: as for `Send`.
unsafe impl Sync for Program {}

impl Program {
    /// The files `paths`, which the child execs in order (a name with no `/` is read against the
    /// child's directory, not searched for: the search is the caller's), `argv` (its first element is
    /// `argv[0]`), and exactly the environment `env` names. `Err` if any of them holds a NUL.
    ///
    /// The first path is the file the caller found. The rest are for a first that is gone at the
    /// `execve`: the Linux child goes on to the next only when the first is no longer there, and the next
    /// is a regular file (`fork_exec`'s `exec_candidates` has the rules); any other failure of an `execve`
    /// is the spawn's error as it is.
    pub(crate) fn new(
        paths: &[&OsStr],
        argv: &[&OsStr],
        env: impl Iterator<Item = (OsString, OsString)>,
    ) -> Result<Program, NulError> {
        debug_assert!(!paths.is_empty(), "a program needs a file to execute");
        let paths = paths.iter().map(|p| cstring(p)).collect::<Result<Vec<_>, _>>()?;
        let (argv, env) = argv_and_env(argv, env)?;
        let argv_ptrs = null_terminated(&argv.iter().collect::<Vec<_>>());
        let envp = null_terminated(&env.iter().collect::<Vec<_>>());
        let path_ptrs = paths.iter().map(|p| p.as_ptr()).collect();
        let mut strings = paths;
        strings.extend(argv);
        strings.extend(env);
        Ok(Program {
            paths: path_ptrs,
            argv: argv_ptrs,
            envp,
            _strings: strings,
        })
    }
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
