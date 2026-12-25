//! The program a unix launch runs. A bare name is found in the parent by [`crate::lookup::find`] over the
//! environment its caller gives, under the command's [policy](crate::Command::on_lookup_error); a failed
//! search is the launch's error, before any clone or child. A name with a `/` is not looked up: the child's
//! `chdir` and exec read it, and their error is the launch's. Either way the child of the fork-exec core only
//! execs the path.
//!
//! [`Invocation`] is the command as its caller wrote it. [`Exec`] is what the child execs, made from it, and the
//! only thing a [`Program`] is made from. Every launch takes one. [`Program`] is what the exec of the core's child is given, built in the parent so
//! that the child allocates nothing;
//! `Program::exec` is the exec, in `program/{linux,macos}.rs`. Neither retries an `ENOEXEC` through `/bin/sh`.

use std::borrow::Cow;
use std::ffi::{CString, OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::Path;

use crate::command::{Arguments, Command, ExecutableSpec};
use crate::error::Error;
use crate::lookup::{self, ErrorPolicy, NameKind};
use crate::Env;

#[cfg_attr(target_os = "linux", path = "program/linux.rs")]
#[cfg_attr(target_os = "macos", path = "program/macos.rs")]
mod platform;

/// What a command's caller wrote of the program and its arguments, read once. It alone says which word is the
/// program and which position an argument has: the spawn's check
/// ([`ensure_deliverable`](super::ensure_deliverable)) and its launch ([`find`](Invocation::find)) take the same
/// reading.
pub(crate) struct Invocation<'a> {
    executable: Option<&'a ExecutableSpec>,
    /// The argv as written, or the words of a `commandline()`: a word's index is its position. For a command
    /// that has none, the error of its launch.
    words: Result<Vec<Cow<'a, OsStr>>, Error>,
    /// `current_dir()` as given.
    cwd: Option<&'a Path>,
}

impl<'a> Invocation<'a> {
    pub(crate) fn of(cmd: &'a Command) -> Invocation<'a> {
        let words = match cmd.get_arguments() {
            Arguments::Empty => Err(no_program("no program specified")),
            Arguments::Argv(argv) => Ok(argv.iter().map(|word| Cow::Borrowed(word.as_os_str())).collect()),
            Arguments::CommandLine(line) => match crate::quote::posix::split(line.as_bytes()) {
                Ok(words) if words.is_empty() => Err(no_program("empty command line")),
                Ok(words) => Ok(words
                    .into_iter()
                    .map(|word| Cow::Owned(OsString::from_vec(word)))
                    .collect()),
                Err(error) => Err(error.into()),
            },
        };
        Invocation {
            executable: cmd.get_executable(),
            words,
            cwd: cmd.get_current_dir(),
        }
    }

    /// The program as written: `executable()`'s or `raw_executable()`'s, else word 0.
    pub(super) fn program(&self) -> Option<Cow<'a, OsStr>> {
        match self.executable {
            Some(executable) => Some(Cow::Borrowed(executable.path().as_os_str())),
            None => self.words.as_ref().ok()?.first().cloned(),
        }
    }

    /// Every word that is not the program, with its position. Beside an `executable()` word 0 is one of them:
    /// it is the child's `argv[0]`.
    pub(super) fn arguments(&self) -> impl Iterator<Item = (usize, &OsStr)> + '_ {
        let first = usize::from(self.executable.is_none());
        self.words
            .iter()
            .flatten()
            .map(|word| word.as_ref())
            .enumerate()
            .skip(first)
    }

    /// The launch of the one path the child execs, by the [kind](lookup::classify) of the program's name:
    ///
    /// - A bare name is the file [`lookup::find`] finds for a child with the environment `env` under `policy`.
    ///   A spawn passes its child's environment and its command's policy
    ///   ([`on_lookup_error`](crate::Command::on_lookup_error)). `ENOENT` for a miss; otherwise the search's
    ///   error.
    /// - A name with a `/` stays as written and is not looked up: the child reads it after it enters its
    ///   directory, and it may go through that directory and the child's descriptors, which are not this
    ///   process's.
    ///
    /// `InvalidInput` for a name [`lookup::classify`] refuses. An exactly named program is its own file, in a
    /// form no exec searches ([`anchor_posix`](lookup::exact::anchor_posix)).
    ///
    /// The child's `argv[0]` is word 0 as written, or the program as written where there are no words.
    pub(crate) fn find(self, env: &Env, policy: &ErrorPolicy) -> Result<Exec<'a>, Error> {
        let written = self.program();
        let mut argv = self.words?;
        let Some(written) = written else {
            return Err(no_program("empty argv"));
        };
        if argv.is_empty() {
            argv.push(written.clone());
        }
        if let Some(ExecutableSpec::Exact(_)) = self.executable {
            let anchored = lookup::exact::anchor_posix(&written, self.cwd)?;
            return Ok(Exec {
                program: Cow::Owned(anchored.program.into_os_string()),
                argv,
                cwd: anchored.cwd.map(Cow::Owned),
            });
        }
        let program = match lookup::classify(&written)? {
            NameKind::Bare => {
                let Some(target) = lookup::find(&written, self.cwd, env, policy)? else {
                    // A spawn's caller branches on the errno.
                    return Err(Error::Io(std::io::Error::from_raw_os_error(libc::ENOENT)));
                };
                Cow::Owned(target.file.into_os_string())
            }
            NameKind::Relative | NameKind::Absolute => written,
        };
        Ok(Exec {
            program,
            argv,
            cwd: self.cwd.map(Cow::Borrowed),
        })
    }
}

/// The error of a command that names no program.
fn no_program(why: &'static str) -> Error {
    Error::Io(std::io::Error::other(why))
}

/// What the child execs, and where. Made only by [`Invocation::find`].
pub(crate) struct Exec<'a> {
    /// The path to exec: the file the one search found for a bare name, else the name as written (an exact
    /// one anchored).
    pub(crate) program: Cow<'a, OsStr>,
    pub(crate) argv: Vec<Cow<'a, OsStr>>,
    /// The directory to run in: `current_dir()` as given.
    pub(super) cwd: Option<Cow<'a, Path>>,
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
    pub(crate) fn of(exec: &Exec<'_>, env: &Env) -> Program {
        Program::new(&exec.program, &exec.argv, env)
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
    fn new(path: &OsStr, argv: &[Cow<'_, OsStr>], env: &Env) -> Program {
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
