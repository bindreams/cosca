//! The `Command` builder: executable/args/commandline input model plus stdio,
//! env, cwd, and kill_on_drop.
//!
//! Note: `Command` does not implement `Clone` because [`ResolvedStdio`] can
//! hold a [`std::fs::File`], which is not `Clone` by design.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crate::command::flags::FlagsRequest;
use crate::containment::{ContainMode, ContainRequest, Nesting};
use crate::error::Error;
use crate::lookup::ErrorPolicy;
use crate::stdio::{Fd, ResolvedStdio, Stdio};

pub(crate) mod flags;
mod getters;

/// A pseudoconsole's `HPCON`, as `CreatePseudoConsole` returned it.
#[cfg(windows)]
pub type RawPseudoConsole = *mut core::ffi::c_void;

/// A process to be configured and (later) spawned.
///
/// # The child's environment
///
/// A child gets this process's environment, read by the spawn, with the [`env`](Command::env) calls
/// applied in order and then the [nesting](Command::nesting) marker, by the rules of [`Env`](crate::Env).
/// Each changes only the name it gives: every other entry stays in its place, those of a name carried twice
/// included, and a child that asks for such a name is given the first. An entry with no `=` after its first
/// character is not passed on: on Unix never, on Windows when the environment is changed.
///
/// A name removed and set again is spelled as the later call spells it.
///
/// # Programs started without cosca
///
/// On macOS and Windows, a program this process starts without cosca while a spawn runs on another
/// thread can inherit the child's pipe ends. Reading such a pipe to its end, as [`output`](Command::output)
/// does, then waits until that program exits. Start such programs through cosca or under
/// [`spawn_lock`](crate::spawn_lock), or not while cosca spawns with piped stdio. See also
/// [the crate's notes](crate#programs-started-without-cosca).
#[derive(Debug)]
pub struct Command {
    arguments: Arguments,
    executable: Option<ExecutableSpec>,
    fds: BTreeMap<Fd, ResolvedStdio>,
    env_ops: Vec<EnvOp>,
    cwd: Option<PathBuf>,
    kill_on_drop: bool,
    contain: ContainRequest,
    /// [`Command::close_fds`] was called.
    closes_fds: bool,
    elevation: crate::elevation::ElevationRequest,
    fd_marker_suppressed: bool,
    /// What an elevation-derived spawn achieved. A failed spawn's teardown reads its front from this
    /// before a `Child` exists; the `Child` then keeps it.
    elevation_report: Option<crate::elevation::ElevationReport>,
    flags: FlagsRequest,
    /// What cosca's own program search does at a directory it cannot examine
    /// ([`Command::on_lookup_error`]).
    lookup_policy: ErrorPolicy,
    /// What the child's cooperative stop does ([`Command::graceful_stop`]).
    stop: crate::stop::StopAction,
    /// Which program the child's stop starts as the console-event proxy ([`Command::ctrl_proxy`]).
    #[cfg(windows)]
    ctrl_proxy: std::sync::Arc<crate::stop::proxy::CtrlProxy>,
    /// The primary token the child starts with ([`Command::token`]).
    #[cfg(windows)]
    token: Option<std::os::windows::io::OwnedHandle>,
    /// Files the spawn needs open until it runs: a pinned elevation backend exec'd through
    /// `/proc/self/fd/N`.
    held: Vec<std::sync::Arc<std::fs::File>>,
}

/// The executable path a [`Command`] was given, and which setter recorded it, as
/// [`Command::get_executable`] reads it back. [`Command::executable`] and
/// [`Command::raw_executable`] replace each other: the last call wins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecutableSpec {
    /// From [`Command::executable`]: cosca searches for a bare name (in `PATH`; on Windows also in the
    /// system directories, with `.exe`). Windows resolves any other name too (completes it, may add `.exe`);
    /// Linux and macOS hand a name with a `/` to the child as written.
    Search(PathBuf),
    /// From [`Command::raw_executable`]: never searched — at most anchored (`./tool`) or
    /// completed to an absolute path, where a sink would otherwise search a relative one.
    Exact(PathBuf),
}

impl ExecutableSpec {
    /// The path as written, whichever setter recorded it.
    pub fn path(&self) -> &Path {
        match self {
            ExecutableSpec::Search(path) | ExecutableSpec::Exact(path) => path,
        }
    }
}

/// An environment variable operation, recorded in order.
#[derive(Debug, Clone)]
pub(crate) enum EnvOp {
    Set(OsString, OsString),
    Remove(OsString),
    Clear,
}

impl Default for Command {
    fn default() -> Command {
        Command {
            arguments: Arguments::Empty,
            executable: None,
            fds: BTreeMap::new(),
            env_ops: Vec::new(),
            cwd: None,
            kill_on_drop: true,
            contain: ContainRequest::default(),
            closes_fds: false,
            elevation: crate::elevation::ElevationRequest::default(),
            fd_marker_suppressed: false,
            elevation_report: None,
            held: Vec::new(),
            flags: FlagsRequest::default(),
            lookup_policy: ErrorPolicy::default(),
            stop: crate::stop::StopAction::default(),
            #[cfg(windows)]
            ctrl_proxy: Default::default(),
            #[cfg(windows)]
            token: None,
        }
    }
}

/// The program and arguments a [`Command`] was given, as [`Command::get_arguments`] reads them
/// back. [`Command::arg`] and [`Command::args`] add to an argv; [`Command::commandline`] replaces
/// it, and either replaces the other.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Arguments {
    /// None of the three setters was called.
    #[default]
    Empty,
    /// From [`Command::arg`] and [`Command::args`]: the whole argv, `argv[0]` included. `args` of
    /// nothing gives an empty one.
    Argv(Vec<OsString>),
    /// From [`Command::commandline`]: the line as written.
    CommandLine(OsString),
}

impl Command {
    /// A fresh command with no arguments. argv is not special: set it via
    /// [`Command::args`]/[`Command::arg`] or [`Command::commandline`].
    pub fn new() -> Command {
        Command::default()
    }

    /// Append one argument, switching to argv mode if a command line was set.
    pub fn arg<S: Into<OsString>>(&mut self, a: S) -> &mut Command {
        match &mut self.arguments {
            Arguments::Argv(v) => v.push(a.into()),
            _ => self.arguments = Arguments::Argv(vec![a.into()]),
        }
        self
    }

    /// Append several arguments, switching to argv mode if a command line was set.
    pub fn args<I, S>(&mut self, args: I) -> &mut Command
    where
        I: IntoIterator<Item = S>,
        S: Into<OsString>,
    {
        let items = args.into_iter().map(Into::into);
        match &mut self.arguments {
            Arguments::Argv(v) => v.extend(items),
            _ => self.arguments = Arguments::Argv(items.collect()),
        }
        self
    }

    /// Set the argument source to a single command-line string (Windows-native
    /// form). Discards any previously set argv.
    ///
    /// # Platform note
    ///
    /// Combining `commandline` with [`executable`](Self::executable) is supported
    /// on both POSIX and Windows. On Windows cosca sets
    /// the loaded image (`lpApplicationName`) independently of the command line
    /// (`lpCommandLine`), so `executable` selects the file that runs while the
    /// child's `argv[0]` is the command line's first token.
    ///
    /// Without `executable`, the loaded image comes from `line`'s own first token instead (see
    /// [`crate::quote::windows::first_token_wide`]'s doc for exactly how that token is
    /// extracted). An UNQUOTED path containing a space fails closed with `NotFound` there rather
    /// than being found via successive whitespace-delimited prefixes the way a NULL
    /// `lpApplicationName` would be by `CreateProcessW` itself — see that doc for why (it is the
    /// classic unquoted-service-path hijack vector, deliberately not replicated). Quote such a
    /// path.
    pub fn commandline<S: Into<OsString>>(&mut self, line: S) -> &mut Command {
        self.arguments = Arguments::CommandLine(line.into());
        self
    }

    /// Override the executable file that the OS loads, independently of `argv[0]`
    /// (e.g. load `/bin/busybox` while `argv[0]` is `sh`).
    ///
    /// # Platform note
    ///
    /// On POSIX, the user's `argv[0]` is preserved via `CommandExt::arg0`, so
    /// `executable("/bin/busybox").args(["sh", "-c", "..."])` correctly loads
    /// busybox while the child sees `"sh"` as its `argv[0]`.
    ///
    /// On Windows, `executable` sets `lpApplicationName` independently of
    /// `lpCommandLine` — so `argv[0]` is preserved, and combining `executable` with
    /// [`commandline`](Self::commandline) is supported. A bare or relative
    /// `executable` is resolved with a deliberate rule (not full `CreateProcessW`
    /// search parity): a name containing a path separator resolves against the
    /// working directory with no search, while a true bare name is looked up in the
    /// system directories (`System32`, then the Windows directory) and then `PATH` —
    /// **never the app directory (the directory this process's own image loaded
    /// from), and never the current directory**. That order, system directories
    /// before `PATH`, is deliberate: it is `CreateProcessW`'s own documented search
    /// order minus the app directory and the current directory (and the 16-bit
    /// system directory — Microsoft's own reference says "There is no function
    /// that obtains the path of this directory", so this crate cannot query it
    /// either), not a fresh rule, so a directory placed early on `PATH` (a dev toolchain install, a
    /// per-user app shim) still cannot shadow e.g. `System32\find.exe`. Searching the
    /// app directory or the current directory is a binary-planting hazard:
    /// `executable("helper")` would load a `helper.exe` dropped next to the running
    /// program's own `.exe`, or in whatever directory the process is running in, or
    /// the child is about to run in ([`current_dir`](Self::current_dir) when set) —
    /// either way, a directory this crate's caller does not necessarily
    /// control. This is a deliberate difference from `CreateProcessW`'s own
    /// NULL-`lpApplicationName` search and from `std::process::Command`, both of
    /// which search the app directory. Write `./helper` to reach the working directory
    /// explicitly (the child's, via [`current_dir`](Self::current_dir) when set — see below), or
    /// `std::env::current_exe()?.with_file_name("helper.exe")` to reach the app directory
    /// explicitly.
    ///
    /// Windows spawns look the program up by these rules, whether `executable`, `argv[0]` or a
    /// [`commandline`](Self::commandline)'s first token names it, except for a
    /// [`raw_executable`](Self::raw_executable) program (completed, never searched for) and a spawn
    /// [`elevate`](Self::elevate) launches through UAC.
    ///
    /// A relative or empty `PATH` element is skipped, as is, with a `warn` in the log, one whose spelling
    /// holds no program: see [`lookup`](crate::lookup).
    ///
    /// The directory resolved against is the one the child runs in: `current_dir`, or this
    /// process's cwd when none is set. It is read once, and handed to `CreateProcessW` completed when the
    /// program was read against it, so a concurrent `set_current_dir` cannot load one directory's file
    /// and run the child in another.
    /// A `current_dir` that is empty is [`std::io::ErrorKind::InvalidFilename`]; one starting with two
    /// separators that names no share (`\\server`) is [`std::io::ErrorKind::InvalidInput`].
    ///
    /// A drive-relative name such as `C:tool` is completed, then resolved as the pathed name it
    /// becomes: no `PATH`, one directory. Any one character before the `:` is a drive (`1:tool` too).
    /// On the drive of the directory the child runs in, the rest is appended to that directory; on
    /// another, to the child's own `=C:` variable (as left by [`env`](Self::env), `env_remove` and
    /// `env_clear`) when it is an existing directory written as a plain drive path (`D:\work`: not
    /// UNC, verbatim or relative, not one Win32 would rewrite such as `D:/work` or `D:\work\.`, and
    /// under 260 UTF-16 units, a limit a long-path-aware child has too), else to the drive's root.
    /// This rule stands in for Win32's own test, which opens the value as a directory, so some
    /// values come out differently. Among them, with `C:\` the root of the name's drive: for a bare
    /// drive (`D:`), Win32 opens no file, while cosca completes onto `C:\`; for a trailing
    /// separator on a directory that is no root (`D:\work\`), Win32 opens no file, while cosca
    /// completes onto `D:\work`; a directory whose name ends in a dot or a space (`D:\work.`, which
    /// only `\\?\` paths can create) Win32 uses, while cosca completes onto `C:\`; a directory this
    /// process can see but is denied opening, such as `C:\Windows\System32\config` for a process
    /// that is not elevated, Win32 passes over for `C:\`, while cosca completes onto it. Whatever
    /// the value, cosca completes onto the directory it names or onto the root of the name's
    /// drive, nowhere else. A missing file is [`std::io::ErrorKind::NotFound`].
    ///
    /// The `.exe` rule is a property of names that get SEARCHED, not of files that get
    /// LOADED, so it differs by shape. If the name's final path component already ends
    /// in `.exe` or `.com` (case-insensitively — `TOOL.EXE` is left alone, never doubled
    /// into `TOOL.EXE.exe`), it is used as-is either way. Otherwise:
    ///
    /// - a **bare name** is checked against `name.exe` and nothing else. There is no
    ///   extensionless fallback candidate — a directory holding only an extensionless
    ///   `tool` will not resolve, matching `CreateProcessW`, `cmd.exe`, and both
    ///   PowerShell editions, all of which refuse to run an extensionless image by bare
    ///   name (measured on real Windows CI). `PATHEXT` cannot express "no extension", so
    ///   there is nothing to be compatible with.
    /// - a **pathed name** is checked against the exact name the caller wrote, first and
    ///   always. `CreateProcessW` documents "no default extension is assumed" for the
    ///   `lpApplicationName` this backend sets, and the PE format makes no extension
    ///   normative, so `executable(r"C:\tools\payload.tmp")` names exactly that file.
    ///   A second `name.exe` candidate follows only when the name carries no extension at
    ///   all, so `tools\thing.bin` has exactly one candidate. Where both `bin\tool` and
    ///   `bin\tool.exe` exist, the extensionless one wins, unless it is a directory. A directory with
    ///   no such file beside it is the program, and Windows refuses to start it
    ///   ([`std::io::ErrorKind::PermissionDenied`], error 5). A name that names no file —
    ///   `tools\thing.bin\`, a root, a bare `\\server\share` — has none: it is refused
    ///   before any candidate is built (see the error kinds below).
    ///
    /// Both bullets read the name AS WRITTEN. Windows trims a path component's trailing
    /// dots and spaces on the way into an API, but that describes the string rather than
    /// what may exist on disk, and this resolver does not reproduce it — so a trailing dot
    /// or space is an ordinary part of a name. A bare `tool.` is therefore searched for as
    /// `tool..exe`, while a pathed `bin\tool.` carries an extension (an empty one) and so
    /// gets no second candidate at all.
    ///
    /// A bare name with a non-`.exe`/`.com` dot, such as `python3.11`, resolves to
    /// `python3.11.exe` — matching how `cmd.exe` and both PowerShell editions use PATHEXT
    /// to resolve it, which `CreateProcessW` itself does not do.
    ///
    /// On Windows, under the default [`on_lookup_error`](Self::on_lookup_error), a system or `PATH`
    /// directory whose candidate cannot be examined (access denied, an unreachable share) ends a bare
    /// name's search with an error that names the candidate and the directory. A pathed name whose
    /// probe fails ends with an error naming the candidate, and `name.exe` is not tried in its place.
    /// Either error takes its [`kind`](std::io::Error::kind) from the OS error down its
    /// [`source()`](std::error::Error::source) chain.
    ///
    /// On Windows the child is started by the plain spelling of its program (`C:\dir\x.exe`), also when it
    /// was given or found as `\\?\C:\dir\x.exe`. It keeps the `\\?\` spelling, which its `current_exe()`
    /// then shows, when the plain one names another file (`x.exe.`), is a device path, or is 260 UTF-16
    /// units or more and this process is not long-path aware.
    ///
    /// Both platforms' lookup rules are those of [`cosca::lookup`](crate::lookup);
    /// [`find`](crate::lookup::find) resolves a name by them without spawning.
    ///
    /// # Lookup on Linux and macOS
    ///
    /// Every spawn resolves its program, `executable` or `argv[0]`, by these rules (they differ from
    /// `execvp`'s):
    ///
    /// - A name with a `/` is neither searched for nor looked at before the child exists: the child enters
    ///   its working directory ([`current_dir`](Self::current_dir) when set) and starts the entry the name
    ///   names there, whether or not this process's own directory has a path. On Linux `/dev/fd/N` is the
    ///   child's own descriptor, the one [`fd`](Self::fd) maps to `N`. The spawn's error is the OS's, with
    ///   its code: `ENOENT` for a missing file, `ENOTDIR` for a name that goes through a file
    ///   (`file/tool`), `EACCES` for a directory, a device or a file without the execute bit, and the
    ///   directory's own errno (`ENOENT`, `ENOTDIR`, `EACCES`) for a `current_dir` that cannot be entered.
    ///   What a spawn refuses before it makes a child, such as a stdio setup, is reported first.
    /// - A bare name is searched for in the parent, before the child exists, in the child's `PATH` (after
    ///   [`env`](Self::env) and [`env_clear`](Self::env_clear)) and nowhere else. A child with no `PATH`
    ///   searches nothing: there is no system default path. An empty or relative element is skipped, never
    ///   the working directory. A name that is not found is `ENOENT` ([`std::io::ErrorKind::NotFound`]).
    /// - The first candidate that exists as a file is the program, whatever its mode: the execute bit is
    ///   not part of the search. If it cannot be started the spawn fails with that error (`EACCES` is
    ///   [`std::io::ErrorKind::PermissionDenied`]), and no later candidate is tried in its place. A file
    ///   removed after the search fails the spawn with `ENOENT`, after the child exists.
    /// - A script whose interpreter is missing fails with `ENOENT`, though the script exists. A file that
    ///   is no executable format and has no `#!` line fails with `ENOEXEC`, and is not handed to
    ///   `/bin/sh`.
    /// - Under the default [`on_lookup_error`](Self::on_lookup_error), a candidate that cannot be
    ///   examined (`EACCES` on a `PATH` directory, `ELOOP`, an I/O error) ends the search with an error
    ///   that names the entry and the candidate. The top [`std::io::Error`] has no OS code of its own
    ///   ([`first_os_code`](crate::error::first_os_code) finds the cause's) and takes its
    ///   [`kind`](std::io::Error::kind) from the cause. Only a definite absence, `ENOENT` or `ENOTDIR`,
    ///   goes on.
    /// - A name that names no file (`""`, `.`, `..`, one ending in `/`) or holds a NUL is
    ///   [`std::io::ErrorKind::InvalidInput`], before any child exists.
    ///
    /// # Error kinds
    ///
    /// The two kinds answer different questions:
    ///
    /// - [`std::io::ErrorKind::InvalidInput`] — the name was NOT ACCEPTED. It was refused on
    ///   its shape and nothing was searched for, so no filesystem result is being reported.
    ///   A name that names no file at all (`C:`, `C:\`, `.`, `tools\dir\`, `\\server\share`)
    ///   is refused this way, and so is one starting with two separators that names no share
    ///   (`\\tool.exe`, `\\?\UNC\\host\tool.exe`), which Win32 reads as a UNC path rather than a
    ///   file on this drive. The name is judged as written, a run of separators counting as one
    ///   where Win32 reads it so: one that only Win32's completion leaves with no file or share
    ///   (`C:\dir\...`) is searched here, and refused by
    ///   [`raw_executable`](Self::raw_executable).
    ///   On Windows, a rooted name (`\bin\tool.exe`) resolved against a verbatim (`\\?\`) or
    ///   device (`\\.\`) working directory is refused too: Win32 completes it to
    ///   `\\bin\tool.exe`, off that directory's volume (measured). So is a relative one whose
    ///   `..` Win32 completes past a verbatim share, to a share root or no share at all, or off a
    ///   device directory's drive, share or device (`..\..\t.exe` on `\\.\C:\d`). `std`
    ///   resolves such a rooted name onto the directory's own volume.
    /// - [`std::io::ErrorKind::NotFound`] — the name was acceptable, and nothing is there: the search
    ///   above ran and nothing matched, or, on Linux and macOS, the OS found nothing at a name with a `/`.
    ///   On Windows [`first_os_code`](crate::error::first_os_code) finds `ERROR_FILE_NOT_FOUND` in it;
    ///   `raw_os_error()` of the top error is `None`.
    ///
    /// The dividing line is whether a different filesystem could make the name succeed: if
    /// no disk ever could, the refusal is a property of the string, and it is `InvalidInput`.
    ///
    /// These are the kinds of resolution's answers, not a promise that no other spawn failure has
    /// them: a failure after resolution carries its OS error's kind, and another refused input (a
    /// `current_dir` or an argument with an embedded NUL) is `InvalidInput` too.
    ///
    /// On Windows a `.bat`/`.cmd` that was found is refused with [`Error::Unsupported`]
    /// (CVE-2024-24576), trailing dots and spaces ignored (`C:\t\setup.bat.`). One that is
    /// missing is [`std::io::ErrorKind::NotFound`]. A bare `setup.bat` never finds a script: it is
    /// searched for as `setup.bat.exe`, so it is `NotFound` even with the script on `PATH`, and the
    /// error says how to run one.
    ///
    /// [`raw_executable`](Self::raw_executable) is the unresolved alternative; calling either
    /// replaces the other.
    ///
    /// # Elevation
    ///
    /// [`elevate`](Self::elevate) refuses a command that sets this, with [`Error::Unsupported`],
    /// on every platform and whether or not the caller is already elevated. An elevated program
    /// is named by `argv[0]` alone, and cosca never searches for it. Pass the program as `argv[0]`
    /// instead; see [`elevate`](Self::elevate) for what each backend is handed and accepts.
    pub fn executable<P: Into<PathBuf>>(&mut self, path: P) -> &mut Command {
        self.executable = Some(ExecutableSpec::Search(path.into()));
        self
    }

    /// Load exactly this file, with **no resolution of any kind** — no `PATH` search, no `.exe`
    /// appending, no existence check.
    ///
    /// This is the underlying primitive that [`executable`](Self::executable) layers a search
    /// over. A relative value is read against the **child's** working directory, as
    /// `executable()`'s is, on both platforms:
    ///
    /// - **Windows:** [`current_dir`](Self::current_dir) when set (itself completed against this
    ///   process's directory if relative), else this process's. cosca completes the name itself
    ///   against that directory, so `raw_executable("helper.exe").current_dir(r"D:\work")` loads
    ///   `D:\work\helper.exe`. (`CreateProcessW`, handed a relative `lpApplicationName`,
    ///   would complete it against this process's directory instead.) Pass an absolute path if
    ///   that could ever matter, and note that a directory the child runs in may be writable by
    ///   someone else, which is the binary-planting shape [`executable`](Self::executable)
    ///   deliberately refuses to walk into.
    /// - **POSIX:** the **child's** working directory — [`current_dir`](Self::current_dir) when
    ///   set (itself read against this process's directory if relative), else this process's. The
    ///   `chdir` happens before the exec, so that is where a relative path lands. A bare `tool`
    ///   is run as `./tool`, never looked up on `PATH`: the child enters its directory and reads
    ///   the name there, both from the cwd it inherits, so no path to this process's cwd is ever
    ///   needed and the file loaded and the directory run in are always the same.
    ///
    /// A drive-relative name (`C:tool`) is honoured rather than refused: it names a file relative
    /// to drive C's own current directory: the child's working directory when that is on C, else
    /// the child's `=C:` variable (as left by [`env`](Self::env), `env_remove` and `env_clear`),
    /// by the rule [`executable`](Self::executable) states, including where that rule differs from
    /// Win32.
    ///
    /// On Windows the child sees the spelling of its program that [`executable`](Self::executable) states.
    ///
    /// A name that names no file — empty, separator-terminated, or a final `.`/`..` — is refused
    /// with [`std::io::ErrorKind::InvalidInput`] on every platform. On Windows so are a relative
    /// one whose `..` Win32 completes past a verbatim share, one Win32 reads as a UNC path with
    /// no share (`\\tool.exe`, or a verbatim `\\?\UNC\\host\tool.exe`), and one Win32's completion
    /// leaves with no file (`C:\dir\...`). A rooted name
    /// (`\bin\tool.exe`) on a verbatim (`\\?\`) directory is put on that directory's drive, share
    /// or volume GUID, verbatim: `current_dir(r"\\?\C:\long")` loads `\\?\C:\bin\tool.exe`; in any
    /// other namespace (`\\?\GLOBALROOT`), or on a device (`\\.\`) directory, it is refused. As on
    /// [`executable`](Self::executable), other spawn failures can be `InvalidInput` too.
    ///
    /// On Windows a `.bat`/`.cmd` is refused with [`Error::Unsupported`] (CVE-2024-24576), whether or
    /// not it exists, judged on the name Win32 loads, so `setup.bat.` and `C:\t\.bat` are refused too.
    ///
    /// # Elevation
    ///
    /// [`elevate`](Self::elevate) refuses a command that sets this, with [`Error::Unsupported`],
    /// on every platform and whether or not the caller is already elevated. Every backend loads
    /// the program `argv[0]` names, and cosca never rewrites argv, so no backend can load a file
    /// named apart from it. What the child then sees as its own `argv[0]` is the backend's:
    /// `pkexec` replaces a bare or relative one with the path it resolved (polkit's `pkexec.c`
    /// assigns it back into `argv`). Pass the program as `argv[0]` instead, absolute:
    /// `args(["/opt/tool", "-x"]).elevate()`.
    pub fn raw_executable<P: Into<PathBuf>>(&mut self, path: P) -> &mut Command {
        self.executable = Some(ExecutableSpec::Exact(path.into()));
        self
    }

    /// What cosca's own search for the program does at a directory it cannot examine, and how a
    /// search that passed over one and found nothing ends. Default [`ErrorPolicy::STOP`]: the search
    /// ends with that directory's error, even if a later directory holds the program.
    ///
    /// It governs the search of a bare name's `PATH` (on Windows also the system directories) that
    /// cosca makes, in the spawn and in [elevation](Self::elevate)'s detection of its front (`sudo`,
    /// `doas`, `pkexec`). A name with a separator is no search, and ignores it. The front
    /// (`sudo`, `doas`, `pkexec`, `osascript`, or the Windows consent launch) looks the elevated program
    /// up itself, and ignores it too.
    pub fn on_lookup_error(&mut self, policy: ErrorPolicy) -> &mut Command {
        self.lookup_policy = policy;
        self
    }

    /// Keep `file` open for as long as this command, so a path through it stays valid until the
    /// spawn.
    #[cfg_attr(
        not(unix),
        allow(
            dead_code,
            reason = "a setter for the POSIX derived command, built only by the unix elevation rewrite; dead off unix"
        )
    )]
    pub(crate) fn hold(&mut self, file: std::sync::Arc<std::fs::File>) {
        self.held.push(file);
    }

    /// Wire descriptor `slot` to `target`. Errors now if the target's direction
    /// is ambiguous for `slot` (a bare `pipe()` on a descriptor >= 3).
    ///
    /// # Platform note
    ///
    /// A descriptor `slot >= 3` is delivered on Windows through
    /// `CreateProcessW`'s MSVCRT `lpReserved2` fd-table, so only a child
    /// linked against the MSVC/UCRT runtime sees it as a numbered fd; a non-MSVCRT
    /// child (foreign or no CRT) cannot recover it — inherent to the CRT-private
    /// table, not a bug. `Stdio::inherit()` on a `slot >= 3` (no defined parent
    /// stream) and a chained merge (a merge whose target is itself a merge) remain
    /// [`Error::Unsupported`](crate::error::Error::Unsupported) on every platform.
    pub fn fd(&mut self, slot: impl Into<Fd>, target: Stdio) -> Result<&mut Command, Error> {
        let slot = slot.into();
        // Refuse a negative descriptor number explicitly, in both debug and release. A
        // negative `Fd` reaching the spawn backends would either be silently filtered out (the
        // `raw() >= 3` collection in `child::spawn`) or, worse, handed to a raw `dup2` as the
        // target fd — undefined by POSIX, and observed to abort the child via a nix bug
        // (nix-rust/nix#2797) rather than fail cleanly. Checked here, once, before the value
        // reaches any of that.
        if slot.raw() < 0 {
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("a file descriptor must be non-negative, got {}", slot.raw()),
            )));
        }
        let resolved = target.resolve(slot)?;
        self.fds.insert(slot, resolved);
        Ok(self)
    }

    pub fn stdin(&mut self, target: Stdio) -> Result<&mut Command, Error> {
        self.fd(Fd::STDIN, target)
    }

    pub fn stdout(&mut self, target: Stdio) -> Result<&mut Command, Error> {
        self.fd(Fd::STDOUT, target)
    }

    pub fn stderr(&mut self, target: Stdio) -> Result<&mut Command, Error> {
        self.fd(Fd::STDERR, target)
    }

    /// Set the child's variable `k` to `v`.
    ///
    /// A spawn refuses a pair no child can read back with
    /// [`std::io::ErrorKind::InvalidInput`], before any child exists: a NUL in `k` or `v`, an empty
    /// `k`, or a `k` with `=` after its first character (a child's name ends at that `=`). A leading
    /// `=` is allowed, because Windows keeps each drive's directory under a name such as `=C:`.
    pub fn env(&mut self, k: impl Into<OsString>, v: impl Into<OsString>) -> &mut Command {
        self.env_ops.push(EnvOp::Set(k.into(), v.into()));
        self
    }

    /// [`env`](Self::env) for each pair, in order.
    pub fn envs<I, K, V>(&mut self, vars: I) -> &mut Command
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<OsString>,
        V: Into<OsString>,
    {
        for (k, v) in vars {
            self.env_ops.push(EnvOp::Set(k.into(), v.into()));
        }
        self
    }

    /// Remove the variable `k` from the child's environment.
    ///
    /// A spawn refuses a `k` that holds a NUL with [`std::io::ErrorKind::InvalidInput`], before any child exists.
    pub fn env_remove(&mut self, k: impl Into<OsString>) -> &mut Command {
        self.env_ops.push(EnvOp::Remove(k.into()));
        self
    }

    pub fn env_clear(&mut self) -> &mut Command {
        self.env_ops.push(EnvOp::Clear);
        self
    }

    /// Give a POSIX child only its stdio (0 to 2), its [`fd`](Self::fd) mappings and, on macOS, its
    /// own fd marker. Every other descriptor is marked close-on-exec in the child and closes at its
    /// `exec`; none is closed in this process. Without it, every descriptor without `FD_CLOEXEC`
    /// reaches the child, as POSIX inherits them.
    ///
    /// - **Windows:** nothing changes. Every child cosca starts itself gets only the handles it is
    ///   handed (`PROC_THREAD_ATTRIBUTE_HANDLE_LIST`), with or without this.
    /// - **Linux:** `close_range(CLOSE_RANGE_CLOEXEC)` (5.11), and where that is refused (an older
    ///   kernel, a seccomp filter), a walk of the child's `/proc/self/fd`. Where the host refuses both,
    ///   the spawn fails with [`Error::Unsupported`] naming both; where `/proc` cannot be used for
    ///   another reason, or the walk fails, with [`Error::Io`] naming what failed. The program does not
    ///   run.
    /// - **macOS:** a walk of `/dev/fd`, opened before the fork; a spawn that cannot open it fails
    ///   with [`Error::Io`] naming it, and no child is made. A walk that fails in the child fails the
    ///   spawn with its OS error, and the program does not run.
    /// - **Elevated:** accepted. A `sudo`, `doas` or `pkexec` front already closes descriptors from 3
    ///   up.
    /// - **A program reached through a descriptor** (`raw_executable("/dev/fd/N")`): map `N` with
    ///   [`fd`](Self::fd). An ordinary spawn's `exec` opens the path before it closes `N`, but a `#!`
    ///   script's interpreter opens it again, after. A held spawn keeps an unmapped `N` only for the
    ///   forms `/proc/self/fd/N`, `/proc/thread-self/fd/N` and `/dev/fd/N`.
    /// - **Containment:** this changes what the child holds, not whose tree it is in:
    ///   [`containment`](crate::Child::containment) answers what it would without it. A child that
    ///   is the root of its own macOS tree keeps its own marker. Inside an enclosing macOS
    ///   fd-marker tree the child drops that tree's marker. That tree then holds it, and everything
    ///   started below it, by its process group, where it has one, and by parent pid from its root.
    ///   A process below it that is in neither is outside the tree: one that called `setsid` and
    ///   whose parent has exited, or, under [`TreeWalk`](crate::ContainMode::TreeWalk), any whose
    ///   parent has exited. So is every one of them once something else has reaped the root. The
    ///   enclosing tree's [`wait_tree`](crate::Child::wait_tree) watches the marker alone, so it
    ///   can answer [`AllMarkersClosed`](crate::containment::TreeDrain::AllMarkersClosed) while
    ///   they run, and the grace of its
    ///   [`graceful_shutdown_tree`](crate::Child::graceful_shutdown_tree) ends when the last
    ///   process with the marker exits. For a tree of its own inside another, use
    ///   [`ContainMode::Session`](crate::ContainMode::Session). On Linux and Windows no containment
    ///   is held by a descriptor in the child.
    pub fn close_fds(&mut self) -> &mut Command {
        self.closes_fds = true;
        self
    }

    /// The directory the child runs in, and the one a relative [`executable`](Self::executable) or
    /// [`raw_executable`](Self::raw_executable) program is read against. With none set it is this
    /// process's. On Windows the child then inherits it as this process has it: in a `\\?\` directory
    /// `cmd` runs in the Windows directory instead. When the program was read against it, it is passed on
    /// as if set here; a drive-relative program on another drive is not read against it.
    ///
    /// On Windows the value is fully qualified from this process's directory and the child's
    /// environment, by the same rule on every route (elevated included): a relative one is appended
    /// to this process's directory, a rooted one takes its drive or share (and is refused when that
    /// directory is verbatim (`\\?\`) or a device path (`\\.\`)), and a drive-relative one
    /// (`E:sub`) on another drive than this process's is appended to the child's `=E:` variable (as
    /// left by [`env`](Self::env), `env_remove` and `env_clear`), else to the root of `E:`. It is
    /// done in the parent, once per spawn. A child started unelevated, or by a caller already
    /// elevated, gets the `=E:` it was completed from; one started through the consent prompt gets
    /// a fresh environment, and only the completed directory carries over. The `=E:` rule is
    /// [`executable`](Self::executable)'s: it stands in for Win32's own test, which opens the
    /// value as a directory, so some hand-written values come out differently.
    ///
    /// The child gets the plain spelling of a `\\?\` directory by the same rule as its program
    /// ([`executable`](Self::executable)). A directory longer than 258 UTF-16 units cannot be entered: the
    /// spawn fails with Windows's error 267, or 87 when it is this process's own and none is set.
    ///
    /// On Windows an empty value is refused at spawn as [`std::io::ErrorKind::InvalidFilename`], on
    /// every route.
    pub fn current_dir(&mut self, dir: impl Into<PathBuf>) -> &mut Command {
        self.cwd = Some(dir.into());
        self
    }

    /// Tear the child down when its handle drops. **On by default**; pass `false` to opt out for
    /// every child of this command, or [`Child::detach`](crate::Child::detach) to opt one out
    /// after the fact.
    ///
    /// What "tear down" means, on both handles: one hard kill, then the root's reap. For a contained
    /// child ([`contain`](Command::contain)) the kill is its tree's, the root included; for any other
    /// it is the root's alone. There is no cooperative signal first; use
    /// [`graceful_shutdown_tree`](crate::Child::graceful_shutdown_tree) before dropping if the
    /// child needs one.
    ///
    /// The mechanism that contains the tree bounds the kill. A root that left its cgroup or process
    /// group is outside it: the drop does not kill or wait for it, and logs a `warn` with its pid if it
    /// still runs. To kill it too, call [`kill`](crate::Child::kill) before the drop.
    ///
    /// **Under [`CgroupV2`](crate::Containment::CgroupV2) the drop waits for the tree to be
    /// gone** before it removes the tree's leaf: it waits while any process remains in the leaf.
    /// That is almost always instant, since every member was just sent `SIGKILL`. It lasts as long
    /// as a member stuck in uninterruptible I/O (D state) stays stuck, and as long as any process
    /// another party (the same uid, or root) moves into the leaf after the kill keeps running:
    /// the kill reaches only the processes in the leaf when it is written. Under every other
    /// mechanism descendants are killed, not waited for. To wait explicitly, call
    /// [`kill_tree`](crate::Child::kill_tree) then [`wait_tree`](crate::Child::wait_tree).
    ///
    /// **The drop is where the root is reaped**, armed or not; see [`Child::wait`](crate::Child::wait)
    /// for what the zombie costs until then. A root that still runs is killed as above (armed) or left
    /// (`kill_on_drop(false)`). On Linux a root that has exited without a `wait` is reaped by the
    /// drop too, armed or not. On macOS the consume is by the root's number, so the handle consumes
    /// only an exit its own wait saw: an armed drop's teardown waits for the root, so it consumes
    /// one that had exited unwaited too, and a disarmed drop leaves such a zombie.
    ///
    /// **A root reaped by someone else is not killed by its number, and the drop logs a `warn`
    /// naming what it skipped.** On Linux 6.9+ a process group is the exception: the root's
    /// pidfd names the group exactly, whoever reaped the root, so the drop kills the group while it
    /// has a member left, and sends nothing and logs no skipped kill once it has none. A root whose
    /// handle cannot say whether it was reaped has its group killed the same way while the group has
    /// a member; once it has none, the drop logs the skipped kill.
    ///
    /// The reaper is one outside the handle: nothing pins the number after its reap, so a `killpg` to
    /// it could hit an unrelated process that reused it. That covers a process group, and a macOS fd
    /// marker's group and its walk from the root's pid; the fd marker still sweeps the descendants
    /// that hold the marker, which it names by identity. A tree walk is its own guard: it proves its
    /// root still holds its pid, so a reaped root walks nothing (on macOS it is skipped for a root
    /// launchd holds or whose handle cannot say). A cgroup and a Job Object name their tree without
    /// the number, and still kill. A descendant that outlived a root reaped elsewhere keeps running.
    /// The evidence is the child's own handle (on Linux its pidfd). If the handle cannot say (a failed
    /// peek), the same kills are skipped and a warning says so; the root itself is still killed through
    /// its handle, and a tree walk walks as usual.
    ///
    /// **On macOS, a root whose zombie launchd holds** (its tracer died, so this process no longer
    /// pins its pid) is neither signalled, waited for nor reaped by the drop, which logs one `warn`
    /// instead: the pid is not this process's, and a signal or reap by it could hit whoever
    /// reuses it. An fd marker's drop still sweeps the descendants that hold the marker, by
    /// identity, but leaves that root out of the sweep.
    ///
    /// **Kernel requirement.** Complete cgroup containment assumes the kernel fix `b69bb476dee9`
    /// ("cgroup: fix race between fork and cgroup.kill"): mainline 6.14 and later, or a stable
    /// kernel that carries it (confirmed in 6.1.129, 6.12.16 and 6.13.4; tagged
    /// `Cc: stable # v5.14+`). On a kernel without it, a child forked while `cgroup.kill` runs can
    /// escape the kill and keep running. [`wait_tree`](crate::Child::wait_tree) then waits for it,
    /// and so does the drop, which waits for that child's whole life (the async drop warns once past
    /// 1 s).
    /// The same holds for a process that migrated into the leaf after a landed kill, or for the root
    /// when it is moved around the read a drain makes of its place (see the limit at
    /// [`wait_tree`](crate::Child::wait_tree)):
    /// [`kill_tree`](crate::Child::kill_tree), [`wait_tree`](crate::Child::wait_tree) and the drop
    /// each wait for it until it exits, though the kill did not reach it. Neither raises
    /// an event cosca could re-kill on: `populated` does not change, and a fork writes no file.
    /// cosca does not probe for the fix, and writes `cgroup.kill` once per teardown.
    ///
    /// **Both handles block until the root is reaped and a cgroup leaf has drained**; only the async
    /// drop warns, once past 1 s. The async `tokio::Child` blocks on the dropping
    /// thread, which may be a tokio worker: a destructor cannot be awaited. The kill
    /// bounds the wait, unless a process stays stuck in uninterruptible I/O (D state) or a foreign
    /// tracer holds the root's zombie. See that `Drop`'s rustdoc. On Windows both terminate the
    /// tree, or the root of an uncontained child, and wait for a root the kill reached.
    ///
    /// An elevated child this process cannot signal is the one case neither handle blocks on: the
    /// teardown gives up rather than wait forever, and the child is left running. So is an elevated
    /// child behind a front outside a cgroup (see [`Child::kill`](crate::Child::kill)), which the
    /// drop also leaves unreaped. Each logs a `warn` naming it. The rest of the tree is still
    /// killed: the drop's cgroup leaf stays armed, and its `cgroup.kill` ends what it holds, a front
    /// among it. The sync drop waits for that and reaps a front that has exited or that the leaf
    /// held, and warns of one still running outside it; so does the async drop. That front stays
    /// unreaped, a zombie once it exits.
    ///
    /// **Under [`CgroupV2`](crate::Containment::CgroupV2), opting out can leave the tree's cgroup
    /// leaf behind.** Dropping the handle still removes the leaf if the whole tree has exited,
    /// but never kills to empty it itself. A tree still running keeps it, and so does one torn
    /// down with [`terminate_tree`](crate::Child::terminate_tree) that has not finished exiting —
    /// a `SIGTERM` is catchable, so the tree may outlive it — which
    /// [`wait_tree`](crate::Child::wait_tree) before the drop is what proves either case is done.
    /// A kill is different: it is atomic, so once any `cgroup.kill` of the leaf has landed (by a
    /// tree call, a sweep's escalation or a front's kill), a disarmed leaf's drop, once the child
    /// entered the leaf, waits for the leaf to drain and removes it, however the call that landed it
    /// ended. Nothing is left to wait for after a [`kill_tree`](crate::Child::kill_tree) that
    /// returned `Ok`, or a [`wait_tree`](crate::Child::wait_tree) that saw the drain. Otherwise (after
    /// [`send_kill_tree`](crate::Child::send_kill_tree), a call that failed after its kill
    /// landed, or a `kill_tree` future dropped mid-wait) the drop does the waiting, the async one
    /// on the dropping thread, warning past 1 s: await `wait_tree` first to keep it off that
    /// thread. A disarmed Job's drop only closes its handle and waits for nothing. cosca does not
    /// come back for a leaf it left: the empty `cosca-*` directory stays until something else
    /// removes it, such as systemd removing a stopped unit's cgroup subtree.
    ///
    /// **On Windows, opting out clears `KILL_ON_JOB_CLOSE` on the child's Job Object, and a spawn
    /// whose OS refuses that fails** (`Error::MayHaveStarted`, the refusal as its cause); the
    /// still-armed child is torn down. A job the spawning process itself runs in is the launcher's
    /// concern; `breakaway_from_job()` (Windows) is the way out of it.
    pub fn kill_on_drop(&mut self, yes: bool) -> &mut Command {
        self.kill_on_drop = yes;
        self
    }

    /// Sets what the child's cooperative stop does: the action [`Child::terminate`](crate::Child::terminate),
    /// [`graceful_shutdown`](crate::Child::graceful_shutdown),
    /// [`terminate_tree`](crate::Child::terminate_tree) and
    /// [`graceful_shutdown_tree`](crate::Child::graceful_shutdown_tree) run to ask the child to stop,
    /// before they wait. Without it the child's stop is [`stop::default`](crate::stop::default).
    ///
    /// The action is given a [`StopTarget`](crate::StopTarget): the root for `terminate` and
    /// `graceful_shutdown`, the contained tree for the two tree calls
    /// ([`covers_tree`](crate::StopTarget::covers_tree)). Compose it from the prepared functions of
    /// [`stop`](crate::stop), each of which does its own sending inside the rules a child's `terminate`
    /// applies, and from [`StopTarget::wait_exit`](crate::StopTarget::wait_exit); or write the stop
    /// yourself (a byte on a control pipe). What the action answers is what the call answers: an error
    /// ends `terminate` and `terminate_tree` with it, and ends the shutdown calls before their grace is
    /// waited, with the child left running for the caller to [`kill`](crate::Child::kill), unless the
    /// action's last prepared send went out, in which case a `graceful_shutdown_tree` goes on to its
    /// grace and sweep and keeps the error as its cooperative error. When the last prepared send met a
    /// cgroup tree's freeze that fell short, and none went out (see `stop::send_signal`), a
    /// `graceful_shutdown_tree` goes straight to its sweep, which kills the tree. A timed shutdown whose timeout
    /// has cut one of the action's waits goes on to its kill whatever the action answers; see
    /// [`graceful_shutdown_timeout`](crate::Child::graceful_shutdown_timeout).
    ///
    /// An action that answers `Ok`, or an error of its own, in place of a prepared function's error is the
    /// only one that knew the cause: return that error, or make it the `source` of yours.
    ///
    /// ```no_run
    /// # #[cfg(unix)] fn demo() -> Result<(), cosca::error::Error> {
    /// use cosca::{stop, Command, Signal};
    ///
    /// let mut command = Command::new();
    /// command.arg("my-service");
    /// // Ask for a clean exit with SIGINT, as an operator at a terminal would.
    /// command.graceful_stop(|target| stop::send_signal(target, Signal::Int));
    /// # Ok(()) }
    /// ```
    pub fn graceful_stop(
        &mut self,
        action: impl Fn(&crate::StopTarget<'_>) -> Result<(), Error> + Send + Sync + 'static,
    ) -> &mut Command {
        self.stop = crate::stop::StopAction::sync(action);
        self
    }

    /// Windows: sets which program [`stop::send_console_event_via_proxy`](crate::stop::send_console_event_via_proxy)
    /// starts as the console-event proxy for this command's child. The default is
    /// [`CtrlProxy::HostExecutable`](crate::CtrlProxy::HostExecutable): the file at the host program's
    /// path when the stop runs, which has called [`cosca::init_helpers()`](crate::init_helpers);
    /// [`CtrlProxy::Executable`](crate::CtrlProxy::Executable) names a program of its own (the
    /// `cosca-ctrl-proxy` executable, for a host that cannot call `init_helpers` or replaces its own image
    /// while it runs).
    ///
    /// The setting is read only when a stop goes through the proxy: [`stop::default`](crate::stop::default)
    /// does for a child outside this process's console, and
    /// [`stop::send_console_event_via_proxy`](crate::stop::send_console_event_via_proxy) always; a child
    /// whose stop never does ignores it. With the default setting, a stop that would start this program as
    /// the proxy panics when the program never called [`cosca::init_helpers()`](crate::init_helpers) (see
    /// [`stop::default`](crate::stop::default#panics)); `CtrlProxy::Executable(..)` needs no call.
    #[cfg(windows)]
    pub fn ctrl_proxy(&mut self, proxy: crate::CtrlProxy) -> &mut Command {
        self.ctrl_proxy = std::sync::Arc::new(proxy);
        self
    }

    /// Contain the child's whole process tree using the strongest mechanism
    /// the host offers, so dropping or `kill_tree`-ing the child tears down every
    /// descendant. See [`crate::Containment`] for the per-OS mechanisms.
    ///
    /// This is [`ContainMode::Strongest`]: where the mechanism the host offers cannot be set up,
    /// the spawn fails with [`Error::Containment`] before the program runs, and never falls back to
    /// a weaker one. `contain_with(ContainMode::BestEffort)` is the request that does. On Windows the
    /// mechanism is a Job Object, which is always offered: a child that cannot be put in it is
    /// terminated and reaped before it runs, and the error names the Job Object. It is an
    /// [`Error::Containment`] when the spawn has proved the program never ran, and the source of an
    /// [`Error::MayHaveStarted`] when it has not (see [`ContainMode::Strongest`]). Under a contained root
    /// that marks its descendants, this spawn is [`Containment::Delegated`](crate::Containment::Delegated),
    /// with no container of its own: see [`ContainMode`].
    ///
    /// # Windows: the child's process group
    /// On Windows a contained child also leads a console process group by default, which lets the
    /// default stop send it Ctrl+Break directly from a caller that has a console; see
    /// `new_process_group`. A contained child with a console of its own (see
    /// [`no_window`](Self::no_window)), or one of a caller with no console, is stopped through the
    /// console-event proxy instead, as [`stop::default`](crate::stop::default) says.
    ///
    /// # A child reaped by something else
    /// [`wait`](crate::Child::wait) reaps nothing: the root stays a zombie, which pins its number,
    /// until its handle drops, so a tree call after `wait` is as exact as before it. Another reaper in
    /// the process (`SIGCHLD` set to `SIG_IGN`, `waitpid(-1, …)`) may reap the
    /// child. A cgroup kill stays exact (only the exit status is lost), and so, on Linux 6.9+, does a
    /// process group's, through the root's pidfd. Below 6.9 and on macOS, kills named by the root's
    /// pid (a process group; a macOS fd marker's group and walk) are skipped on evidence of a
    /// foreign reap,
    /// and [`kill_tree`](crate::Child::kill_tree),
    /// [`terminate_tree`](crate::Child::terminate_tree) and
    /// [`graceful_shutdown_tree`](crate::Child::graceful_shutdown_tree) return
    /// [`Error::Unassessable`](crate::error::Error::Unassessable); see `kill_tree` for the rest.
    /// macOS has no pidfd, so cosca has no exact kill of the root there.
    ///
    /// # Linux: an elevated child behind a front
    /// A `sudo` or `doas` front in a cgroup is killed through the cgroup alone, and whether that kill
    /// reached it is read after it (see [`Child::kill`](crate::Child::kill)): on Linux 6.13 and
    /// later by its pidfd's cgroup id, looked for in the cgroup and the cgroups under it, which the
    /// elevated program may make; by `/proc/<pid>/cgroup` otherwise. Where the spawn finds that
    /// ioctl absent (before 6.13) or refused (a seccomp filter on the spawning thread), it checks
    /// first that `/proc` shows the cgroup of a process this one may not trace, as it may not trace
    /// a front. Where it does not (a `/proc` mounted with `hidepid`, or one of an outer pid
    /// namespace), the spawn returns [`Error::Unsupported`], naming the ioctl's answer too, before
    /// anything is spawned. So it does on any host where no task can be placed in a cgroup leaf,
    /// where a spawn that is not elevated gets a process group (see
    /// [`ContainMode::Strongest`](crate::ContainMode::Strongest)).
    ///
    /// That check forks a probe child and reads how it ended. In a process whose children are reaped
    /// elsewhere (`SIGCHLD` set to `SIG_IGN`, a `waitpid(-1, …)` reaper) the probe's status is lost,
    /// so a probe killed from outside (the OOM killer, a stray `SIGKILL`) is read as a host that
    /// cannot place: that spawn gets the `Unsupported` above, or no cgroup leaf this time, and does
    /// not fail with an I/O error.
    ///
    /// The cgroup kill reaches every process still in the cgroup or under it. A process root moved
    /// out of it (as `sudo systemd-run --scope` does) is not killed, and cosca cannot see it: an
    /// `Ok` says only that the front and everything still in the cgroup were killed. A killed
    /// process keeps its cgroup until it is freed, so a front the kill reached reads as in it.
    ///
    /// A cgroup tree is stopped and killed through its leaf's `cgroup.freeze` and `cgroup.kill`. A
    /// caller that can no longer write them (its credentials changed after the spawn) gets the kernel's
    /// refusal, and nothing is sent.
    ///
    /// An elevated program that moves its front out of the cgroup and back again around the kill
    /// can make that `Ok` false: the kill and a move are serialised, but nothing records which side
    /// of the kill the front was on. [`wait`](crate::Child::wait) stays truthful, and returns once
    /// the program is gone. No other party moves the front back, and cosca makes no promise against
    /// a hostile root program, which could as well trace cosca or rewrite its memory.
    ///
    /// A front no kill is shown to have reached is sent nothing and left unreaped, and the call
    /// says so: [`kill`](crate::Child::kill) returns `Unkillable`, never `Ok`, a drop warns, and a
    /// failed spawn's error carries a note. That is the case when:
    ///
    /// - the `cgroup.kill` write fails (`kill` names the failure);
    /// - someone else moves the front out of the cgroup before its kill, which then does not reach
    ///   it, or after its kill, before it exits: that reads the same, though the front is dying;
    /// - where `/proc` hides the front (`hidepid`) on 6.13 and later, the front is in a cgroup under
    ///   the leaf that the walk of the leaf's cgroups cannot reach: one behind a mount, one this
    ///   process may not read (as after root's `chmod`), one whose path from the leaf is longer than
    ///   `PATH_MAX`, or one someone else removed after the kill.
    pub fn contain(&mut self) -> &mut Command {
        self.contain_with(ContainMode::Strongest)
    }

    /// Contain with a specific [`ContainMode`]: [`BestEffort`](ContainMode::BestEffort) to accept a
    /// weaker mechanism where the strongest cannot be set up.
    pub fn contain_with(&mut self, mode: ContainMode) -> &mut Command {
        self.contain.mode = Some(mode);
        self
    }

    /// The [`ContainMode`] a spawn asks for: `None` if the command is not contained,
    /// [`Strongest`](ContainMode::Strongest) after `contain()`, else the mode given to `contain_with`. This
    /// is the request, not what a spawn got: [`Child::containment`](crate::Child::containment) reports that.
    pub fn get_contain_mode(&self) -> Option<ContainMode> {
        self.contain.mode
    }

    /// Set how this contained spawn marks its descendants (default [`Nesting::Mark`]).
    pub fn nesting(&mut self, nesting: Nesting) -> &mut Command {
        self.contain.nesting = nesting;
        self
    }

    pub(crate) fn contain_request(&self) -> ContainRequest {
        ContainRequest {
            mode: self.get_contain_mode(),
            nesting: self.get_nesting(),
        }
    }

    // ---- creation-flag intents ---------------------------------------

    /// Do not put a console window on the user's screen for this child.
    ///
    /// # The intent sits above the mechanisms
    ///
    /// Windows offers two unrelated launch mechanisms and this request is lowered onto whichever
    /// one a given spawn uses, because a flags-shaped API would honour it on one path and
    /// silently ignore it on the other:
    ///
    /// | Platform / path | Lowered to |
    /// | --- | --- |
    /// | Windows, no [`elevate`](Self::elevate) | `CREATE_NO_WINDOW` in `dwCreationFlags` (nothing with `pseudoconsole`) |
    /// | Windows, `elevate()` from an **already-elevated** caller | `CREATE_NO_WINDOW` — the ordinary backends, unchanged |
    /// | Windows, `elevate()` where a **consent prompt is used** | the launch's show-command becomes `SW_HIDE` |
    /// | Unix | nothing; a documented no-op |
    ///
    /// The request means the same thing everywhere; only how far the closest available mechanism
    /// carries it differs. Where the creation flag carries it, it concerns the child's
    /// **console** and nothing else. Where a consent prompt is used there is no console-only
    /// knob, so the show-command is the shell's initial show state for the whole launched
    /// application — a graphical child's own main window is affected too, and may override it.
    /// Note the condition: an already-elevated caller gets the ordinary creation flag, so
    /// "elevation was requested" is not what selects the wider reach.
    ///
    /// A child that would not have had a console anyway — a windows-subsystem image, for
    /// instance — needs no suppression and is not an error; the request is already satisfied. Nor does one on a
    /// pseudoconsole (`Command::pseudoconsole`), which has no window: no flag is added.
    ///
    /// # Consequence for cooperative shutdown
    ///
    /// The child gets a console of its own rather than joining this process's, so a console event sent
    /// from this process to a group cannot reach it. The default stop therefore does not send it
    /// directly: it asks the console-event proxy, a helper process that attaches to the child's console
    /// and sends Ctrl+Break to it there ([`stop::default`](crate::stop::default)), which reaches every
    /// process on that console. That needs the host program to have called
    /// [`cosca::init_helpers()`](crate::init_helpers) (or `Command::ctrl_proxy` to name a proxy program): see
    /// [`stop::default`](crate::stop::default#panics). A child that would have no console anyway, such as a
    /// windows-subsystem image, has none for the proxy to attach to, and its stop is
    /// [`Error::Unsupported`] naming `Child::kill`, with nothing sent.
    ///
    /// Not requesting this does not establish the reverse: whether a child shares this process's
    /// console also depends on the child image's subsystem and on what the child does with its own
    /// console. The forced ops ([`kill`](crate::Child::kill) / [`kill_tree`](crate::Child::kill_tree)) are
    /// unaffected.
    pub fn no_window(&mut self) -> &mut Command {
        self.flags.no_window = true;
        self
    }

    /// Spawn the child with `DETACHED_PROCESS`: it gets no console at all.
    ///
    /// This removes the child's **console**, not its stdio — with [`Stdio::inherit`] a detached
    /// child still writes to the handles it inherited. It also does not leave a job; that is
    /// [`breakaway_from_job`](Self::breakaway_from_job).
    ///
    /// A console event sent from this process cannot reach such a child directly, and the
    /// console-event proxy has no console of the child's to attach to either. The default stop asks it
    /// anyway, as the child may have allocated or attached a console itself, and finding none answers
    /// [`Error::Unsupported`] naming `Child::kill`, with nothing sent: `terminate` and
    /// `terminate_tree` return it, and `graceful_shutdown` and `graceful_shutdown_tree` end there with the
    /// child running. *Not* detaching establishes nothing about the reverse (see
    /// [`no_window`](Self::no_window)).
    #[cfg(windows)]
    pub fn detached(&mut self) -> &mut Command {
        self.flags.detached = true;
        self
    }

    /// Spawn the child with `CREATE_NEW_CONSOLE`: it gets a console of its own, with a window on the
    /// screen, instead of joining this process's console. The opposite of [`no_window`](Self::no_window),
    /// for a child a person is meant to see and type into.
    ///
    /// # Standard streams
    ///
    /// A standard stream that this process would pass on from its own console (the default, or
    /// [`Stdio::inherit`](crate::Stdio::inherit)) is the new console's instead: the child writes to its
    /// window and reads what is typed there. `std::process::Command` with `CREATE_NEW_CONSOLE` passes the
    /// handle on, and one that was opened as `CONOUT$` or `CONIN$`, as Git Bash does for the programs it
    /// starts, is dead in the child.
    ///
    /// Every other stream goes where the command says: a pipe, a file, the null device, and an inherited
    /// stream that is a pipe or a file here. So a program whose own output is redirected passes that on,
    /// and the window stays empty; the child can still open `CONOUT$` and `CONIN$` itself. A `File` the
    /// caller opened on a console is this process's console, and the child cannot use it.
    ///
    /// # Ctrl+C
    ///
    /// A person can press Ctrl+C in the window, contained or not, unless this process ignores Ctrl+C
    /// itself.
    ///
    /// # Consequence for cooperative shutdown
    ///
    /// As for [`no_window`](Self::no_window): a console event sent from this process cannot reach the
    /// child, so the default stop asks the console-event proxy, which attaches to the child's console
    /// and sends Ctrl+Break there. That needs [`cosca::init_helpers()`](crate::init_helpers); see
    /// [`stop::default`](crate::stop::default#panics).
    ///
    /// # Refused combinations
    ///
    /// With [`no_window`](Self::no_window) or [`detached`](Self::detached), which ask for no visible
    /// console, the spawn is [`Error::Unsupported`], whichever was called first. With
    /// [`elevate`](Self::elevate) it is too, because the consent-prompt launch takes no creation flags.
    /// [`contain`](Self::contain) is allowed. The raw `CREATE_NEW_CONSOLE` bit is refused by
    /// [`creation_flags`](Self::creation_flags), which points here.
    #[cfg(windows)]
    pub fn new_console(&mut self) -> &mut Command {
        self.flags.new_console = true;
        self
    }

    /// Start the child attached to `console`, a pseudoconsole the caller created and owns
    /// (`PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE`).
    ///
    /// cosca only passes the value on: it never closes, resizes, reads or writes the pseudoconsole. One command may
    /// start several children on one pseudoconsole.
    ///
    /// # Safety
    ///
    /// `console` is open until every spawn of this command has ended.
    ///
    /// # After the spawn
    ///
    /// Keep the pseudoconsole open until the child has connected to it. Closing it earlier makes the child fail to
    /// start with exit code `0xC0000142`
    /// ([Creating a Pseudoconsole
    /// session](https://learn.microsoft.com/windows/console/creating-a-pseudoconsole-session)). A
    /// [`spawn_suspended`](Self::spawn_suspended) child connects only after its `resume`.
    ///
    /// # Standard streams
    ///
    /// A standard stream that is unset or [`Stdio::inherit`](crate::Stdio::inherit) is the pseudoconsole's, even
    /// where this process's own stream is a pipe or a file. Every other stream goes where the command says. So
    /// [`output`](Self::output) and [`read`](Self::read) capture through pipes and give the child a null stdin: what
    /// they capture does not reach the pseudoconsole.
    ///
    /// # Ctrl+C
    ///
    /// Ctrl+C typed into the pseudoconsole reaches the child, contained or not, unless this process ignores Ctrl+C
    /// itself. That is why [`contain`](Self::contain) gives such a child no console process group; with
    /// [`new_process_group(true)`](Self::new_process_group) it leads one, and starts with Ctrl+C ignored.
    ///
    /// # Stopping the child
    ///
    /// The child is on another console than this process, so the default stop asks the console-event proxy, which
    /// attaches to the pseudoconsole and sends Ctrl+Break to every process on it. That needs
    /// [`cosca::init_helpers()`](crate::init_helpers); see [`stop::default`](crate::stop::default#panics).
    /// [`graceful_stop`](Self::graceful_stop) can ask in another way: write `\x03` (Ctrl+C) to the pseudoconsole's
    /// input, or [close the pseudoconsole](https://learn.microsoft.com/windows/console/closepseudoconsole), which
    /// sends `CTRL_CLOSE_EVENT` to every process on it.
    ///
    /// The console host behind the pseudoconsole is a child of the process that created it, not of this child, so
    /// [`contain`](Self::contain) does not hold it: closing the pseudoconsole ends it.
    ///
    /// # Combinations
    ///
    /// [`no_window`](Self::no_window) is accepted and adds nothing, as a pseudoconsole has no window.
    /// [`new_console`](Self::new_console) and [`detached`](Self::detached) ask for another console, and the launch of
    /// [`elevate`](Self::elevate) cannot carry a pseudoconsole: with any of the three the spawn is
    /// [`Error::Unsupported`], whichever was called first and whether or not this process is already elevated.
    #[cfg(windows)]
    pub unsafe fn pseudoconsole(&mut self, console: RawPseudoConsole) -> &mut Command {
        self.flags.pseudoconsole = Some(console as isize);
        self
    }

    /// Start the child with `token`, a primary token, in place of this process's own (`CreateProcessAsUserW`).
    ///
    /// The command keeps the handle, so every spawn of it starts with the token. The handle needs the rights
    /// `TOKEN_QUERY`, `TOKEN_DUPLICATE` and `TOKEN_ASSIGN_PRIMARY`. With a null handle the spawn is [`Error::Io`]
    /// (`InvalidInput`): Windows would start the program with this process's own token.
    ///
    /// With [`elevate`](Self::elevate) the spawn is [`Error::Unsupported`], whichever was called first and whether
    /// or not this process is already elevated. Every other setting works as it does without a token, within the
    /// limits the last two sections below give.
    ///
    /// # Which tokens
    ///
    /// A restricted copy of this process's own token (`CreateRestrictedToken`) starts from a standard user and from
    /// an administrator. The token `LogonUserW` returns for another account needs a privilege that neither holds by
    /// default, an elevated administrator included: without it the spawn fails with [`Error::Io`] and
    /// `ERROR_PRIVILEGE_NOT_HELD` (1314). cosca enables no privilege and tries no other call.
    ///
    /// # What does not follow the token
    ///
    /// - **The environment** is still this process's with the [`env`](Self::env) calls applied, not that of the
    ///   token's user.
    /// - **The profile** of the token's user is not loaded.
    /// - **The window station and the desktop** keep their permissions: cosca gives the token's user no access to
    ///   them.
    /// - **The program** is looked up with this process's rights.
    ///
    /// # A token of another session
    ///
    /// Microsoft documents that handles are not inherited across sessions
    /// ([`CreateProcessAsUserW`, `bInheritHandles`](https://learn.microsoft.com/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessasuserw)),
    /// and that all processes of a job are in the job's session
    /// ([`AssignProcessToJobObject`](https://learn.microsoft.com/windows/win32/api/jobapi2/nf-jobapi2-assignprocesstojobobject)).
    /// cosca hands the child its standard streams ([`Stdio::null`](crate::Stdio::null) ones included) and its
    /// [`fd`](Self::fd) descriptors as inherited handles, as it does a `NUL` handle of its own on a
    /// [`pseudoconsole`](Self::pseudoconsole), and [`contain`](Self::contain) puts the child in a job. cosca does not
    /// check the token's session, and what Windows does with such a spawn is untested.
    ///
    /// # The token's default DACL
    ///
    /// The child's process object gets the token's default DACL, which
    /// [may not let this process open it again](https://learn.microsoft.com/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessasuserw).
    /// [`kill`](crate::Child::kill), [`wait`](crate::Child::wait) and the job's kill go by handles cosca holds, and
    /// work. An open by pid, such as [`Process::open`](crate::Process::open) of the child's [`id`](crate::Child::id),
    /// is refused unless the DACL grants this process `PROCESS_QUERY_LIMITED_INFORMATION`. For the processes of the
    /// child's tree, cosca also needs `PROCESS_SYNCHRONIZE` to wait, and `PROCESS_TERMINATE` to kill under
    /// [`TreeWalk`](crate::ContainMode::TreeWalk). Without them:
    ///
    /// - the default stop of a child on another console fails, with nothing sent: the console-event proxy cannot
    ///   open the child;
    /// - under a job, [`kill_tree`](crate::Child::kill_tree) kills the tree and still answers an error that names the
    ///   members it cannot open besides the child. The console host is one, so a child with a console of its own gets
    ///   the error even if it starts nothing. [`wait_tree`](crate::Child::wait_tree) answers an error while any
    ///   member runs, the child itself included;
    /// - under `TreeWalk`, `kill_tree` answers an error and kills nothing, and the drop ends the child but not its
    ///   descendants. `kill` still ends the child; what it started can then be ended only by a process the DACL
    ///   admits. [`contain`](Self::contain) ends the whole tree.
    ///
    /// To avoid all of this, before the spawn add an entry to the token's default DACL that grants this process's
    /// account `GENERIC_ALL`: read the DACL (`GetTokenInformation` with `TokenDefaultDacl`), add the entry
    /// (`SetEntriesInAclW`) and set the result (`SetTokenInformation`, on a handle with `TOKEN_ADJUST_DEFAULT`).
    /// Setting a DACL replaces the old one: without its entries the child may not start. The new entry applies to
    /// every object the child creates without a security descriptor of its own.
    #[cfg(windows)]
    pub fn token(&mut self, token: impl Into<std::os::windows::io::OwnedHandle>) -> &mut Command {
        self.token = Some(token.into());
        self
    }

    /// Whether the child is created with `CREATE_NEW_PROCESS_GROUP`, leading a console process group
    /// of its own.
    ///
    /// The group is what lets a console event be addressed to the child alone:
    /// [`stop::send_ctrl_break_to_group`](crate::stop::send_ctrl_break_to_group), which the default
    /// stop action uses for a child that leads one on this process's console, refuses a child that
    /// leads none with [`Error::Unsupported`], because the event would otherwise reach its spawner's
    /// whole group. Leadership is fixed at creation.
    ///
    /// Unset, the child leads a group when it is contained ([`contain`](Self::contain), root and
    /// nested) and not on a [`pseudoconsole`](Self::pseudoconsole), and none otherwise. `true` gives one to an
    /// uncontained child; `false` takes it from a contained one, which stays contained and is killed as before, and
    /// cannot be sent a console event alone. The default stop refuses such a child while it is on this process's
    /// own console, with the direct send's refusal that names this setter (the event would reach this process too),
    /// and starts no proxy for it; where it has a console of its own, the default sends Ctrl+Break through the
    /// console-event proxy, which reaches it with everything else there.
    ///
    /// A child created with the group starts with `Ctrl+C` ignored, which its descendants inherit
    /// unless one re-enables it. `Ctrl+Break` is the event that reaches such a child. With
    /// [`new_console`](Self::new_console) it does not: the child leads the group, and Ctrl+C reaches it as
    /// it would without one (measured on Windows 11; Microsoft's reference says the group flag is ignored
    /// there, which holds for Ctrl+C only).
    ///
    /// A bit set here is not a request for the raw hatch: [`creation_flags`](Self::creation_flags)
    /// refuses `CREATE_NEW_PROCESS_GROUP`.
    ///
    /// An elevated spawn ([`elevate`](Self::elevate)) refuses either value with
    /// [`Error::Unsupported`], because the consent-prompt launch takes no creation flags.
    /// Unset is accepted.
    #[cfg(windows)]
    pub fn new_process_group(&mut self, group: bool) -> &mut Command {
        self.flags.process_group = Some(group);
        self
    }

    /// Spawn the child with `CREATE_BREAKAWAY_FROM_JOB`, so it starts outside whatever job object
    /// this process belongs to.
    ///
    /// The bit is emitted from the request alone — cosca never reads the ambient job first. A
    /// pre-spawn reading could go stale in the gap, and omitting the bit on a "not in a job"
    /// reading would silently leave the child in a job the caller asked it to escape. Where the
    /// ambient job forbids breakaway the OS refuses the spawn, and that refusal is classified
    /// afterwards as [`Error::Containment`](crate::error::Error::Containment).
    ///
    /// # What it does not promise
    ///
    /// - Breakaway leaves the immediate job and each job up the parent chain **until one forbids
    ///   it**, so under nesting the child can still end up inside an ancestor job. cosca does not
    ///   promise the child ends up in no job at all.
    /// - **It cannot succeed from inside a cosca-contained tree.** cosca's own containment job
    ///   sets neither breakaway limit, and a member process cannot relax the limits of the job
    ///   that holds it — so for a child that was itself spawned by cosca with
    ///   [`contain`](Self::contain), this request can only fail.
    /// - The resulting error names the **first** thing the OS refused. The breakaway denial is
    ///   evaluated before the image is resolved, so removing the request may reveal a different
    ///   failure rather than making the spawn work.
    ///
    /// Combining it with any `contain*()` is [`Error::Unsupported`](crate::error::Error::Unsupported):
    /// a nested contained spawn's containment IS "the child inherits the ancestor's job", and
    /// breaking away from it would leave cosca reporting a teardown owner that no longer owns
    /// anything.
    #[cfg(windows)]
    pub fn breakaway_from_job(&mut self) -> &mut Command {
        self.flags.breakaway_from_job = true;
        self
    }

    /// Add arbitrary bits to this spawn's `dwCreationFlags`, for flags cosca does not name.
    ///
    /// **Replaces, it does not accumulate** — matching
    /// [`std::os::windows::process::CommandExt::creation_flags`]. Calling it twice leaves the
    /// second word, and `creation_flags(0)` is how a word set earlier is cleared. Or-in would
    /// make a bit unclearable, which is the one thing a raw hatch must never do.
    ///
    /// # Reserved bits
    ///
    /// Bits whose consequences cosca must manage are refused at spawn with
    /// [`Error::Unsupported`], naming every offending flag and its replacement. Validation is at
    /// spawn rather than here because a pairwise rule enforced in a setter would give a verdict
    /// that depends on builder call order.
    ///
    /// | Flag | Why reserved | Instead |
    /// | --- | --- | --- |
    /// | `CREATE_SUSPENDED` | cosca suspends and resumes a contained root itself | [`spawn_suspended`](Self::spawn_suspended) |
    /// | `CREATE_NEW_PROCESS_GROUP` | decides whether the child leads a console process group, which `CTRL_BREAK` delivery needs | [`new_process_group`](Self::new_process_group) |
    /// | `CREATE_NEW_CONSOLE` | measured: the child gets its own *visible* console window, overriding a requested window suppression | [`new_console`](Self::new_console) |
    /// | `CREATE_UNICODE_ENVIRONMENT` | every spawn supplies it structurally, so a caller can neither set nor clear it meaningfully | none |
    /// | `EXTENDED_STARTUPINFO_PRESENT` | it announces a structure only the spawn itself can supply | none |
    /// | `DETACHED_PROCESS` | carries a console consequence cosca must record | [`detached`](Self::detached) |
    /// | `CREATE_NO_WINDOW` | same | [`no_window`](Self::no_window) |
    /// | `CREATE_BREAKAWAY_FROM_JOB` | same, plus the failure classification the raw bit would lose | [`breakaway_from_job`](Self::breakaway_from_job) |
    /// | `DEBUG_PROCESS` | makes the spawner a debugger; the child stops on debug events nothing services, so `wait`/`wait_tree` would hang | none |
    /// | `DEBUG_ONLY_THIS_PROCESS` | same | none |
    #[cfg(windows)]
    pub fn creation_flags(&mut self, flags: u32) -> &mut Command {
        self.flags.raw = flags;
        self
    }

    #[cfg_attr(
        not(any(windows, target_os = "macos")),
        allow(
            dead_code,
            reason = "read by the Windows and macOS spawns; elsewhere only the tests do"
        )
    )]
    pub(crate) fn flags_request(&self) -> &FlagsRequest {
        &self.flags
    }

    /// Set the suspension request, which only `spawn_suspended_with` makes, for the duration of one
    /// spawn. Returns the previous value.
    pub(crate) fn set_suspended(&mut self, suspension: Option<crate::Suspension>) -> Option<crate::Suspension> {
        std::mem::replace(&mut self.flags.suspended, suspension)
    }

    /// Run this child elevated (admin/root). Sugar for `Backend::Auto` +
    /// `Auth::Interactive` + the default `EnvSanitizer`. Elevation wraps the
    /// CHILD, never this process.
    ///
    /// On POSIX, `sudo`, `doas` and `pkexec` are started in [`current_dir`](Self::current_dir), or
    /// this process's cwd, and told to run the child there:
    ///
    /// - `sudo` and `doas` keep it by default; a sudoers `runcwd` moves `sudo`'s child —
    ///   measured, sudo 1.9.5–1.9.17 with `runcwd=~` ran it in `/root`.
    /// - `pkexec` is passed `--keep-cwd`, and so requires Linux and polkit 121 or later; see
    ///   [`Backend::Pkexec`](crate::elevation::Backend::Pkexec).
    /// - `osascript` (macOS, [`Auth::Gui`](crate::elevation::Auth::Gui)) does not carry the cwd
    ///   across its trampoline: with no `current_dir()`, the payload runs in the trampoline's
    ///   directory. Pass an absolute `current_dir()` to fix that. Root enters it, after the prompt: a
    ///   directory that is missing or that root cannot enter is a non-zero exit from `wait`, not a
    ///   spawn error.
    ///
    /// The program is `argv[0]`. A command that sets
    /// [`executable`](Self::executable) or [`raw_executable`](Self::raw_executable) is refused with
    /// [`Error::Unsupported`], on every platform and whether or not the caller is already elevated.
    /// What `argv[0]` may be depends on the backend:
    ///
    /// - `sudo`, `doas` and `pkexec` are handed it as written, and resolve a bare name by their own
    ///   lookup (`sudo`'s `secure_path`, for one). `pkexec` has no `--`, so one starting with `-`
    ///   is refused with [`Error::Unsupported`].
    /// - `osascript` (macOS, [`Auth::Gui`](crate::elevation::Auth::Gui)) requires an absolute path,
    ///   since root's shell would search its own `PATH` for anything else.
    /// - On Windows, `ShellExecuteEx` loads it, not cosca's resolver, and can apply `PATHEXT` and
    ///   file associations even to an absolute name (measured without a class; for cosca's
    ///   `exefile` launch on the consent route it is unmeasured). So it must be a fully qualified
    ///   path to an image: a name not ending in `.exe` or `.com` is refused with
    ///   [`std::io::ErrorKind::InvalidInput`], and a bare or relative one such as `whoami.exe` with
    ///   [`Error::Unsupported`]. The launch is handed the name
    ///   [`raw_executable`](Self::raw_executable) would load: Win32's completion of it (runs of
    ///   separators, `/`, `.` and `..` resolved), or the name as written when it is verbatim
    ///   (`\\?\`). One the completion leaves with no file or share is refused with
    ///   [`std::io::ErrorKind::InvalidInput`]. A `%` in it, or in the directory [`current_dir`](Self::current_dir)
    ///   completes to (a relative one against this process's cwd, a drive-relative one against
    ///   that drive's `=X:`), is refused with [`std::io::ErrorKind::InvalidInput`], since whether
    ///   the launch expands it is unmeasured. These hold whether or not the caller is already elevated.
    ///
    /// An already-root caller runs no backend and spawns argv as it would unelevated, whatever the
    /// state of the elevation program or terminal; its `Auth` is never used (an `Auth::Stdin`
    /// password is never read). A request the platform refuses is refused for every caller, and so is
    /// what [`Backend::Auto`](crate::elevation::Backend::Auto) cannot decide under `Auth::Stdin` or
    /// `Auth::Askpass` (see there).
    pub fn elevate(&mut self) -> &mut Command {
        self.elevation.enabled = true;
        self
    }

    /// Force a specific elevation backend (implies `.elevate()`).
    pub fn elevation_backend(&mut self, backend: crate::elevation::Backend) -> &mut Command {
        self.elevation.enabled = true;
        self.elevation.backend = backend;
        self
    }

    /// Choose the elevation auth strategy (implies `.elevate()`).
    pub fn elevation_auth(&mut self, auth: crate::elevation::Auth) -> &mut Command {
        self.elevation.enabled = true;
        self.elevation.auth = auth;
        self
    }

    /// Replace the env sanitizer applied to explicitly-forwarded vars (implies `.elevate()`).
    pub fn sanitize_env(&mut self, sanitizer: crate::elevation::EnvSanitizer) -> &mut Command {
        self.elevation.enabled = true;
        self.elevation.sanitizer = sanitizer;
        self
    }

    /// The requested [`Auth`](crate::elevation::Auth) with its password, which
    /// [`get_elevation_auth`](Self::get_elevation_auth) withholds.
    pub(crate) fn elevation_auth_with_secret(&self) -> &crate::elevation::Auth {
        &self.elevation.auth
    }

    /// Suppress the macOS fd marker for this spawn. Set on a REAL wrapper-spawn command
    /// (`ElevatePosix`'s derived `sudo`/`doas`/`pkexec …`), whose wrapper closes every
    /// descriptor >= 3 before exec, so a marker installed here could never reach the tree.
    /// Not set on `RunAsIs`'s derived command (already elevated): that one spawns the
    /// original program directly, with no wrapper to destroy anything.
    #[cfg_attr(
        not(unix),
        allow(
            dead_code,
            reason = "a setter for the POSIX derived command, built only by the unix elevation rewrite; dead off unix"
        )
    )]
    pub(crate) fn suppress_fd_marker(&mut self) {
        self.fd_marker_suppressed = true;
    }

    #[cfg_attr(
        not(unix),
        allow(dead_code, reason = "read only by the macOS fd-marker install; dead off unix")
    )]
    pub(crate) fn fd_marker_suppressed(&self) -> bool {
        self.fd_marker_suppressed
    }

    /// Record what this command's elevated spawn achieved.
    #[cfg(test)]
    pub(crate) fn set_elevation_report(&mut self, report: Option<crate::elevation::ElevationReport>) {
        self.elevation_report = report;
    }

    pub(crate) fn elevation_report(&self) -> Option<&crate::elevation::ElevationReport> {
        self.elevation_report.as_ref()
    }

    /// The one construction of the command an elevated spawn runs in this one's place: this
    /// command's arguments are replaced by `arguments` (`None` keeps them), its environment by `env_ops`
    /// (each arm sets its own, and the POSIX arms sanitize theirs) and its directory by `cwd` (`None` where
    /// the front does not hand its own directory to the program), and it carries `report`.
    ///
    /// It carries the stdio (moved out of this command: `ResolvedStdio::File` is not `Clone`), the
    /// containment, `close_fds`, the creation flags and the lookup policy. It leaves the elevation request
    /// off, so spawning it cannot elevate again, and the executable, held files and fd-marker suppression
    /// at their defaults (an elevation refuses a caller's `executable`; only a wrapper's command is given the
    /// other two). It has no `token`: an elevation refuses one. Kill-on-drop stays at its default too: the spawn's commit reads this command's.
    pub(crate) fn derive_for_elevation(
        &mut self,
        arguments: Option<Arguments>,
        env_ops: Vec<EnvOp>,
        cwd: Option<PathBuf>,
        report: crate::elevation::ElevationReport,
    ) -> Command {
        #[cfg(windows)]
        debug_assert!(self.token.is_none(), "the elevation gate refuses a token");
        Command {
            arguments: arguments.unwrap_or_else(|| self.arguments.clone()),
            executable: None,
            fds: std::mem::take(&mut self.fds),
            env_ops,
            cwd,
            kill_on_drop: true,
            contain: self.contain,
            closes_fds: self.closes_fds,
            elevation: crate::elevation::ElevationRequest::default(),
            fd_marker_suppressed: false,
            elevation_report: Some(report),
            flags: self.flags,
            lookup_policy: self.lookup_policy.clone(),
            stop: self.stop.clone(),
            #[cfg(windows)]
            ctrl_proxy: std::sync::Arc::clone(&self.ctrl_proxy),
            #[cfg(windows)]
            token: None,
            held: Vec::new(),
        }
    }

    // ---- crate-internal accessors for the spawn engine -------------
    pub(crate) fn fds_mut(&mut self) -> &mut BTreeMap<Fd, ResolvedStdio> {
        &mut self.fds
    }

    pub(crate) fn env_ops(&self) -> &[EnvOp] {
        &self.env_ops
    }

    /// Sets the stop action itself: the async `Command`'s own kind, which the public setter of this
    /// one does not take.
    #[cfg(feature = "tokio")]
    pub(crate) fn set_stop_action(&mut self, stop: crate::stop::StopAction) {
        self.stop = stop;
    }

    /// What the child this command spawns does to stop cooperatively.
    pub(crate) fn stop_action(&self) -> crate::stop::StopAction {
        self.stop.clone()
    }

    /// Which program the child this command spawns has its console events sent through.
    #[cfg(windows)]
    pub(crate) fn ctrl_proxy_setting(&self) -> std::sync::Arc<crate::stop::proxy::CtrlProxy> {
        std::sync::Arc::clone(&self.ctrl_proxy)
    }
}

impl Command {
    /// Set `default` on fd0 UNLESS `Auth::Stdin` already claims it. The three convenience
    /// methods below each force their own stdin default; `Auth::Stdin` needs sole,
    /// unconflicting ownership of fd0 to feed the backend the password, and the elevation
    /// rewrite rejects ANY caller-configured fd0 as ambiguous (real content could be lost).
    /// A convenience method's own default is not a real caller intent to preserve, so it is
    /// skipped here rather than tripping that same rejection.
    fn apply_default_stdin(&mut self, default: crate::Stdio) -> Result<&mut Command, Error> {
        if !matches!(self.elevation.auth, crate::elevation::Auth::Stdin(_)) {
            self.stdin(default)?;
        }
        Ok(self)
    }

    /// Run to completion capturing stdout+stderr (stdin is connected to null).
    ///
    /// Fails as [`spawn`](Self::spawn) does, and with [`Error::MayHaveStarted`] after it. A child
    /// the teardown could not end is in the error's `unreaped`.
    pub fn output(&mut self) -> Result<crate::Output, Error> {
        self.apply_default_stdin(crate::Stdio::null())?;
        self.stdout(crate::Stdio::pipe())?;
        self.stderr(crate::Stdio::pipe())?;
        let mut child = self.spawn()?;
        match child.communicate(None) {
            Ok(output) => Ok(output),
            Err(e) => Err(after_the_spawn(e, child)),
        }
    }

    /// Run to completion with inherited stdio, returning the exit status.
    ///
    /// Fails as [`spawn`](Self::spawn) does, and with [`Error::MayHaveStarted`] after it. A child
    /// the teardown could not end is in the error's `unreaped`.
    pub fn status(&mut self) -> Result<crate::ExitStatus, Error> {
        // Force inherit so a caller who previously called .stdout(pipe()) does
        // not get a pump-free wait() that deadlocks once the pipe buffer fills.
        self.apply_default_stdin(crate::Stdio::inherit())?;
        self.stdout(crate::Stdio::inherit())?;
        self.stderr(crate::Stdio::inherit())?;
        let child = self.spawn()?;
        match child.wait() {
            Ok(status) => Ok(status),
            Err(e) => Err(after_the_spawn(e, child)),
        }
    }

    /// Run to completion capturing stdout as a UTF-8 String (stdin=null,
    /// stderr inherited). Errors on invalid UTF-8; output is verbatim (no trim).
    ///
    /// Fails as [`spawn`](Self::spawn) does, and with [`Error::MayHaveStarted`] after it. A child
    /// the teardown could not end is in the error's `unreaped`.
    pub fn read(&mut self) -> Result<String, Error> {
        self.apply_default_stdin(crate::Stdio::null())?;
        self.stdout(crate::Stdio::pipe())?;
        // stderr left at its default (inherit).
        let mut child = self.spawn()?;
        let out = match child.communicate(None) {
            Ok(out) => out,
            Err(e) => return Err(after_the_spawn(e, child)),
        };
        // `communicate` collected the exit.
        String::from_utf8(out.stdout).map_err(|e| {
            crate::child::spawn::after_the_spawn(
                Error::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, e)),
                crate::child::drop_teardown::Torn::left(crate::error::ChildFate::Reaped),
                child.proc.tracked_kind().front().is_some(),
            )
        })
    }
}

/// The error of a run-to-completion helper that failed after its spawn: the program may have
/// started, and `child` is torn down now as its drop would. The error says what became of it, and
/// carries it when its teardown could not end it.
fn after_the_spawn(error: Error, child: crate::Child) -> Error {
    let behind_front = child.proc.tracked_kind().front().is_some();
    let torn = child.tear_down_or_hand_back(
        crate::containment::dispatch::TeardownCaller::FailedRun,
        crate::child::owned::teardown::Disposition::HandBack,
    );
    crate::child::spawn::after_the_spawn(error, torn, behind_front)
}

#[cfg(test)]
#[path = "command_tests.rs"]
mod command_tests;
