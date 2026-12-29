//! `cosca`: unified cross-platform subprocess management.
//!
//! Build a process with [`Command`] (stdio, env, tree containment, elevation),
//! spawn it into an owned [`Child`], or open an already-running process with
//! [`Process`]. Sync by default; async counterparts live in the `tokio`
//! module behind the `tokio` feature.
//!
//! # Which type do I use?
//!
//! With the `tokio` feature, `cosca::tokio::Command`, `cosca::tokio::Child` and
//! `cosca::tokio::Process` are the async twins of [`Command`], [`Child`] and [`Process`];
//! [`ProcessId`](identity::ProcessId) is shared.
//!
//! ## A process you spawn: [`Command`] and [`Child`]
//!
//! [`Command::spawn`] makes a [`Child`], and the caller is its parent: the child's exit status,
//! its stdio pipes and, with [`contain`](Command::contain), its whole process tree are the handle's.
//! `contain` takes the strongest mechanism the host offers and fails the spawn when it cannot set
//! one up; [`contain_with`](Command::contain_with)(`BestEffort`) takes a weaker one instead
//! ([`ContainMode`]). [`kill_tree`](Child::kill_tree) kills the tree and waits for it. A drop kills
//! the contained tree, or an uncontained child alone, and reaps the child, unless the handle opted out
//! with [`kill_on_drop(false)`](Command::kill_on_drop).
//!
//! ```no_run
//! fn serve() -> Result<(), cosca::error::Error> {
//!     let mut cmd = cosca::run(["my-server", "--port", "8080"]);
//!     let child = cmd.contain().spawn()?;
//!     // ... later:
//!     child.kill_tree()?;
//!     let status = child.wait()?;
//!     println!("my-server exited: {status}");
//!     Ok(())
//! }
//! ```
//!
//! ## A process you did not spawn: [`Process`]
//!
//! [`Process::open_pid`] and [`Process::open`] hold a running process by identity. Once opened,
//! [`kill`](Process::kill), the tree acts such as [`kill_tree`](Process::kill_tree), and
//! [`wait`](Process::wait) reach that process or report it gone, never a later holder of its pid.
//! `Process::wait` reports no exit status; [`Child::wait`] does. A pid whose identity cannot be
//! read is an `Err`, not `Ok(None)`: usually [`Error::Unassessable`](error::Error::Unassessable),
//! and [`Process::open`]'s `# Errors` lists the rest.
//!
//! ```no_run
//! use cosca::error::Report;
//! use cosca::Process;
//!
//! fn stop(pid: u32) {
//!     match Process::open_pid(pid) {
//!         Ok(Some(process)) => {
//!             if let Err(e) = process.kill().and_then(|()| process.wait()) {
//!                 eprintln!("could not stop pid {pid}: {}", Report::new(&e));
//!             }
//!         }
//!         // No process has this pid.
//!         Ok(None) => println!("pid {pid} is not running"),
//!         Err(e) => eprintln!("could not open pid {pid}: {}", Report::new(&e)),
//!     }
//! }
//! ```
//!
//! ## Naming a process exactly: [`ProcessId`](identity::ProcessId)
//!
//! A `ProcessId` is a pid plus a per-process key from the kernel, compared exactly, so the id of a
//! process that has exited does not equal the id of a later holder of its pid (except on Linux
//! below 6.9: see [`ProcessId`](identity::ProcessId)).
//! [`ProcessId::of`](identity::ProcessId::of) reads the id of a pid and answers
//! [`Found`](identity::Resolved::Found), [`Gone`](identity::Resolved::Gone) (no such process) or
//! [`Unknown`](identity::Resolved::Unknown) (the OS refused to say). [`Child::id`] gives a spawned
//! child's, or `None` when the OS refused to report it at spawn. An id is `Copy`, `Eq` and `Hash`.
//! It holds nothing and acts on nothing: [`exists`](identity::ProcessId::exists) and
//! [`is_alive`](identity::ProcessId::is_alive) read the OS at that moment, and [`Process::open`]
//! turns an id into a handle to act through.
//!
//! To keep ids past this process, store them beside the [`Session`](identity::Session) they were read in. With
//! the `serde` feature a `ProcessId` can be written, and it is read back as an
//! [`UncheckedProcessId`](identity::UncheckedProcessId), which becomes a `ProcessId` again in one of two ways:
//! [`check`](identity::UncheckedProcessId::check) refuses an id that means nothing in the current session
//! ([`SessionErrorKind`](error::SessionErrorKind) lists why), and
//! [`assume_current_session`](identity::UncheckedProcessId::assume_current_session) takes your word for it. Neither
//! says whether the process still runs: opening it does.
//!
//! ```no_run
//! # #[cfg(feature = "serde")]
//! # mod example {
//! use cosca::error::{Error as CoscaError, SessionErrorKind};
//! use cosca::identity::{ProcessId, Session, UncheckedProcessId};
//! use cosca::Process;
//! use std::error::Error;
//!
//! // Written with `Id = ProcessId`, read with `Id = UncheckedProcessId`.
//! #[derive(serde::Serialize, serde::Deserialize)]
//! struct Stored<Id> {
//!     session: Session,
//!     ids: Vec<Id>,
//! }
//!
//! // The same file, without the ids: another version or platform may have written ones this build cannot decode.
//! #[derive(serde::Deserialize)]
//! struct Header {
//!     session: Session,
//! }
//!
//! fn load(json: &str) -> Result<Vec<ProcessId>, Box<dyn Error>> {
//!     let Header { session } = serde_json::from_str(json)?;
//!     match session.check() {
//!         Ok(()) => {}
//!         // Another boot: none of these processes runs here.
//!         Err(CoscaError::Session {
//!             kind: SessionErrorKind::ForeignBootSession,
//!             ..
//!         }) => return Ok(Vec::new()),
//!         // They may still run, so the caller must not replace the file.
//!         Err(e) => return Err(e.into()),
//!     }
//!     let stored: Stored<UncheckedProcessId> = serde_json::from_str(json)?;
//!     let ids: Result<Vec<_>, _> = stored.ids.iter().map(|id| id.check(&session)).collect();
//!     Ok(ids?)
//! }
//!
//! // What to write in place of `json`, atomically: a temporary file renamed over the old one.
//! fn append(json: &str, id: ProcessId) -> Result<String, Box<dyn Error>> {
//!     let mut ids = load(json)?;
//!     ids.push(id);
//!     let session = Session::current()?;
//!     Ok(serde_json::to_string(&Stored { session, ids })?)
//! }
//!
//! fn stop_all(json: &str) -> Result<(), Box<dyn Error>> {
//!     for id in load(json)? {
//!         // `None`: that process is gone, and its pid may name another now.
//!         if let Some(process) = Process::open(id)? {
//!             process.kill()?;
//!         }
//!     }
//!     Ok(())
//! }
//! # }
//! ```
//!
//! # Asking a child to stop: [`stop`]
//!
//! [`Child::terminate`], [`graceful_shutdown`](Child::graceful_shutdown) and their `_tree` forms ask the
//! child to stop: `SIGTERM` on Unix, `Ctrl+Break` on Windows, as [`stop::default`] says.
//! [`Command::graceful_stop`] replaces what is sent with an action composed from the functions of the
//! [`stop`] module, whose docs say what a stop reaches on each platform and how to choose one.
//!
//! # Platform requirements
//!
//! **Rust 1.89 or newer** to build.
//!
//! **Linux 5.6 or newer**, with the calls below not blocked by a seccomp profile (a systemd unit's
//! `SystemCallFilter`, a container profile) or an LSM.
//!
//! Each requirement comes from a different syscall:
//!
//! - `pidfd_open` needs 5.3, and cosca requires it to read the identity of any process by its pid,
//!   [`ProcessId::current`](identity::ProcessId::current) included. (Reading the current
//!   [`Session`](identity::Session) and checking a stored id do not need it.) A refusal is
//!   [`Error::Unsupported`](error::Error::Unsupported); a transient failure such as `EMFILE` is
//!   [`Error::Io`](error::Error::Io) naming the syscall (an identity read that meets one is
//!   unknown, and a member of a process group whose pidfd cannot be opened is not signalled).
//!   `ProcessId::current` panics on either.
//! - `clone` with `CLONE_PIDFD` (5.2) makes every child cosca spawns, and gives its pidfd as the
//!   child is made, so no child exists without one. A spawn whose `clone` is refused with `ENOSYS` or
//!   `EPERM` is [`Error::Unsupported`](error::Error::Unsupported) naming `spawn` and the running
//!   kernel, and makes no child. The one exception is a kernel before 5.2 (below the 5.6 floor),
//!   whose `clone` ignores `CLONE_PIDFD`: the spawn is the same `Unsupported` (`ENOSYS`), but the
//!   child runs the program, unsupervised and never reaped.
//! - On Linux 6.9 and newer pidfds have an inode of their own, one per process and never reused,
//!   which is a process's identity: `pidfd_open` by pid, then `fstat`, with no `/proc`. Before 6.9
//!   the identity is the `starttime` in `/proc/<pid>/stat`. cosca finds out which by asking the
//!   pidfd's filesystem, and never parses a kernel version.
//! - `fstatfs` on a pidfd is how 6.9+ is told, and so how an identity is read. A refusal is not
//!   `Unsupported`: [`Process::open`] is [`Error::Io`](error::Error::Io) naming `pidfs_ino`, and an
//!   identity read is unknown, so a spawned child has no [`id`](Child::id) and a containment that
//!   needs one fails the spawn. [`Session::current`](identity::Session::current) asks it of the boot
//!   id's file too, and a refusal there is [`Error::Session`](error::Error::Session) with `Unreadable`.
//! - `pidfd_send_signal` (5.1) makes the kill and terminate of a child or an open process, and the
//!   sends a group's `_tree` forms make through a pidfd. A refused send is never repeated by the
//!   process's number, so the child keeps running. A filter that answers `EPERM` gives the errno
//!   the kernel gives for a process the caller may not signal, and cosca cannot tell the two
//!   apart.
//!   The signal of a process group or a session goes through it too, so a `_tree` call that meets such a refusal
//!   sends the group nothing and fails. A filter that answers `EINVAL` is taken for a kernel before 6.9: the group is
//!   signalled by its number, and the call is still [`Error::Unassessable`](error::Error::Unassessable) while a member
//!   lives, since none can be asked through its pidfd.
//!   A spawn that fails before its program runs, and whose kill of its child is refused with
//!   any errno, returns its error and warns with the child's pid. The child never runs the program:
//!   a suspended spawn's ends at the latest when this process does, any other is ending already.
//!   Once ended it can stay a zombie until this process exits. What is sent, and what a
//!   refusal returns (`Io` is [`Error::Io`](error::Error::Io) with the errno, a [`Child`]'s
//!   `terminate` returning it inside a [`StopError`](stop::StopError); `Unkillable` is
//!   [`ElevationErrorKind::Unkillable`](error::ElevationErrorKind::Unkillable)):
//!
//!   | Call and child | Sent | A refusal returns |
//!   |---|---|---|
//!   | `Child::kill`, a plain child (no elevation, or already elevated) | `pidfd_send_signal` | `Io` |
//!   | `Child::kill`, a `pkexec` child | `pidfd_send_signal` | `EPERM`: `Unkillable`; another errno: `Io` |
//!   | `Child::kill`, a live `sudo` or `doas` front in a cgroup | `cgroup.kill` only | the write failing, or not reaching the front: `Unkillable` |
//!   | `Child::kill`, a live `sudo` or `doas` front not in a cgroup | nothing | `Unkillable` |
//!   | `Child::kill`, a `sudo` or `doas` front that has exited | `pidfd_send_signal` | `EPERM`: `Ok`; another errno: `Io` |
//!   | `Child::terminate`, any of these children | `pidfd_send_signal` to the child, `SIGTERM` | `Io`, never `Unkillable` |
//!   | `Process::kill`, `Process::terminate` | `pidfd_send_signal` | `Io` |
//! - `waitid(P_PIDFD)` needs 5.4, and is how an owned child is waited for and reaped, by its
//!   pidfd and not its pid.
//! - `openat2` with `RESOLVE_BENEATH | RESOLVE_NO_XDEV | RESOLVE_NO_MAGICLINKS` needs 5.6. The
//!   checked `/proc` view uses it to read a process's start time and to list processes, and a
//!   cgroup leaf to reach the leaf and the cgroups under it: a host that refuses it offers no
//!   cgroup, so a [`ContainMode::Strongest`] spawn gets a process group there.
//!   Before Linux 6.9 a refusal (what counts as one is under
//!   [`Error::Unsupported`](error::Error::Unsupported)) is that error naming `openat2`,
//!   from a by-pid identity read, wait or kill, and from a spawn inside
//!   [`Error::MayHaveStarted`](error::Error::MayHaveStarted): a spawn reads the identity once the
//!   child runs. Before 6.9 a file mounted over this process's own `/proc/self/status` leaves the view
//!   unproven, and the open of a running process is [`Error::Unassessable`](error::Error::Unassessable).
//!   Whatever makes `/proc` unreadable there, the open of a process that has exited is `Ok(None)`. On
//!   6.9+ a by-pid identity read, an open and a spawn need no view; listing a
//!   process group or the process table, and a start time (`created_at`), still do.
//!   [`ProcessId::current`](identity::ProcessId::current) needs only a readable `/proc/self/stat`
//!   before 6.9, and on 6.9+ no `/proc` at all.
//! - `ioctl(PIDFD_GET_INFO)` (6.13) reads the cgroup of a process to place it: an elevated command's
//!   front, and each process cosca places in a cgroup (a member it lists or signals, one a
//!   `cgroup.kill` reached). Each read is the ioctl and, where it is answered as a kernel without it
//!   (before 6.13, or a seccomp filter) or refused, the process's `/proc/<pid>/cgroup`: nothing an
//!   earlier read answered is kept. An elevated command's front is checked at spawn the same way: a
//!   `/proc` that fails too refuses the spawn, [`Error::Unsupported`](error::Error::Unsupported) naming
//!   both.
//! - Every spawn needs `socketpair` and `sendto`, for the socket its child reports over until its `execve`.
//!   The child makes its calls under the spawning thread's seccomp filter. A refused `socketpair` is
//!   [`Error::Io`](error::Error::Io) naming it, with no child made. Where `sendto` is refused the child cannot
//!   report that either: it ends before its `execve`, and the spawn fails as for a child that died before
//!   it, with no errno.
//! - A held spawn ([`Command::spawn_suspended_with`] on Linux) also needs `pidfd_open` of this
//!   process and `/proc` (through `openat2`), which a refusal makes
//!   [`Error::Unsupported`](error::Error::Unsupported) with no child made. Its child then calls,
//!   under the spawning thread's seccomp filter, `openat2`, `getdents64`, `fcntl`, `lseek`,
//!   `sendmsg`, `dup3`, `poll` and `recv`. A refused `openat2` there is
//!   [`Error::Unsupported`](error::Error::Unsupported) too, any other refused call is
//!   [`Error::Io`](error::Error::Io) naming the call, and a filter that kills the child fails the
//!   spawn as for a child that died before its `execve`: not started, the program never run. The
//!   child calls `poll` and `recv` after it reports itself held: a refusal or a kill at `recv` fails
//!   [`SuspendedChild::resume`] instead, and one at `poll` fails the spawn or `resume`.
//! - The elevation shim (`cosca::init_helpers`) runs on Linux. macOS has no shim; `init_helpers` reports that
//!   and does not start the program. Windows has none. It needs `/proc` mounted: it reaches cosca's socket through
//!   `/proc/thread-self/fd`. Without it the shim refuses, saying so, and the program is not started.
//!
//! 32-bit Linux is unsupported: cosca does not compile there. Before Linux 6.14 a 32-bit kernel gives
//! only the low 32 bits of a pidfs inode number, so a process's identity (its pidfd's inode on 6.9+)
//! would not be unique.
//!
//! Linux on an architecture other than x86_64, aarch64, riscv64, s390x, powerpc64 and loongarch64 is
//! unsupported too, and cosca does not compile there: its raw `clone`, which gives a child its pidfd
//! from the fork, is checked to return 0 in the child only on those.
//!
//! [`Containment::CgroupV2`] additionally needs `cgroup.kill` (Linux 5.14); without it `CgroupV2`
//! is not used: on an older kernel a spawn gets a process group under both
//! [`ContainMode::Strongest`] and [`ContainMode::BestEffort`], as documented on
//! [`ContainMode`]. It also assumes kernel
//! commit `b69bb476dee9` ("cgroup: fix race between fork and cgroup.kill"), in mainline from 6.14
//! or in a stable kernel that carries it. cosca does not probe for it; the cost of its absence is
//! described under [`Command::kill_on_drop`].
//!
//! Linux 5.6 on its own oopses under systemd 254 or newer: `systemd-udevd` writes a cgroup's
//! `memory.pressure`, and that write dereferences NULL in the 5.6 kernel. cosca does not touch
//! pressure-stall information; the CI guest boots 5.6 with `psi=0` for that reason.
//!
//! **macOS 14.4 or newer**, for `proc_signal_with_audittoken`. It signals a process by an audit token
//! that names its pid and `exec` version, so the kernel never signals a process that took a reused
//! pid. Earlier versions are unsupported, with no fallback.
//!
//! # A console event to a Windows child: the proxy
//!
//! A Windows process can send a console event (Ctrl+C, Ctrl+Break) only to the console it is attached
//! to. `stop::send_console_event_via_proxy` (Windows) reaches a child on another console, or from a
//! caller with none (a service), through a helper process, the proxy, that has no console of its own.
//! The proxy is a role of the host program: call [`init_helpers`] first thing in `main`, and the default
//! (`CtrlProxy::HostExecutable`) starts the file at the host's path, when the stop runs, as the proxy.
//! A host that cannot call `init_helpers`, or that replaces its own image while it runs, installs the
//! `cosca-ctrl-proxy` executable (`cargo install cosca --bin cosca-ctrl-proxy`) and names it with
//! `Command::ctrl_proxy`. A Windows stop that would start the host as the proxy panics in a host that did
//! neither; see [`stop::default`](stop::default#panics).
//!
//! # Programs started without cosca
//!
//! On macOS and Windows, a program this process starts without cosca while a cosca spawn runs on another
//! thread can inherit that spawn's pipe ends: see [`spawn_lock`].
//!
//! ## Windows: what a child of cosca inherits
//!
//! What a child of a cosca spawn inherits from this process, by route. Spawning suspended, and a spawn
//! from async code, take the same routes.
//!
//! | Route | Taken when | The child inherits |
//! | --- | --- | --- |
//! | `CreateProcessW` with a handle list | The command is not elevated, or the caller already is | Only the handles cosca lists: its stdio ends and its descriptors >= 3 |
//! | `ShellExecuteEx(runas)` | The command is elevated and the caller is not | None: the child is created by a system service |
//!
//! An `.elevate()` spawn from an already-elevated process takes no UAC prompt. Elevation refuses
//! descriptors >= 3, so its child inherits its stdio ends alone.
//!
//! # A child under a debugger
//!
//! A debugger that traces a [`Child`] owns its signal delivery: a graceful signal, such as the
//! one [`Child::terminate_tree`] sends, reaches the child only if the debugger passes it on. It
//! cannot cancel the `SIGKILL` of [`Child::kill`], but it can delay the death:
//!
//! - On Linux only if it traces exits (`PTRACE_O_TRACEEXIT`): it then holds the dying child at an
//!   exit stop until it continues it ([ptrace(2)], BUGS). Otherwise the child dies at once.
//! - On macOS a running child stops for the debugger on `SIGKILL` too, and a stopped child just
//!   holds it. Either way the child dies once the debugger resumes it, detaches or exits.
//!
//! [`Child::wait`] returns the child's exit once the debugger lets go of it: when it detaches, when
//! it collects the exit, which hands the child back, or when it exits itself. The debugger's exit
//! kills the child on macOS; on Linux it detaches it, or kills it if the debugger asked to
//! (`PTRACE_O_EXITKILL`).
//!
//! [ptrace(2)]: https://man7.org/linux/man-pages/man2/ptrace.2.html

// `SpawnLockGuard` is `#[must_use]`, but only this lint keeps `let _ = spawn_lock();` (a lock released
// at once) flagged, as rustc's `let_underscore_lock` did when the guard was a `MutexGuard`. Discard a
// result on purpose with `_ = expr;`. Crate-level, not in `[lints]`, which would extend it to the
// tests and test binaries.
#![warn(clippy::let_underscore_must_use)]

#[cfg(all(target_os = "linux", target_pointer_width = "32"))]
compile_error!("cosca does not support 32-bit Linux (see \"Platform requirements\" in the crate docs)");

// The README as the doc of an item only rustdoc's test pass sees, so the doctest step compiles its Rust
// examples.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
mod readme_examples {}

pub mod containment;
pub mod elevation;
pub mod error;
mod graceful;
#[cfg(target_os = "linux")]
pub mod holders;
pub mod identity;
pub mod quote;
pub mod stdio;
pub mod stop;
#[cfg(windows)]
pub use containment::Job;
pub use containment::{ContainMode, Containment};
#[doc(hidden)]
#[cfg(unix)]
pub use elevation::shim::{Gate, Inject, ShimTestHooks};
pub use elevation::{Auth, AuthKind, Backend, ElevatedStdio, ElevatedVia, ElevationReport, EnvSanitizer, Privilege};
#[cfg(unix)]
pub use signal::Signal;
pub use stdio::{Fd, Stdio, StdioKind};
#[cfg(windows)]
pub use stop::proxy::protocol::CtrlEvent;
#[cfg(windows)]
pub use stop::proxy::CtrlProxy;
pub use stop::StopTarget;

mod init;
mod role;
#[doc(hidden)]
pub use init::ctrl_proxy_main;
#[doc(hidden)]
#[cfg(unix)]
pub use init::init_helpers_with_test_hooks;
pub use init::{helpers_initialized, init_helpers};

mod child;
pub use child::spawn::{spawn_lock, SpawnLockGuard};
pub use child::{Child, SuspendMode, SuspendedChild, Suspension, Unreaped};

mod pipe;
pub use pipe::{PipeReader, PipeWriter};

mod secret;
pub use secret::Secret;

// Lets files of `tests/common` that name `cosca::` (`locked.rs`, `raw_spawn.rs`) compile into the lib's tests.
#[cfg(test)]
extern crate self as cosca;

mod command;
pub mod lookup;
pub use command::{Arguments, Command, ExecutableSpec};
pub use lookup::env::Env;

mod wait;

mod os_process;

#[cfg(unix)]
mod above_stdio;

#[cfg(all(test, unix))]
mod send_log;
mod signal;

#[cfg(test)]
mod log_capture;

#[cfg(test)]
mod test_alloc;

#[cfg(test)]
mod graceful_hooks;

#[cfg(test)]
mod oneshot_hook;

#[cfg(test)]
mod relayed_probe;

#[cfg(test)]
mod test_child;

#[cfg(test)]
mod test_groups;

// Declared here, not in `test_groups.rs`: integration roots include that file by `#[path]`.
#[cfg(test)]
#[path = "test_groups_tests.rs"]
mod test_groups_tests;

#[cfg(test)]
mod test_harness;

// Also mounted into `tests/common`.
#[cfg(test)]
mod test_pattern;

#[cfg(test)]
mod test_reexec;
#[cfg(test)]
mod test_reexec_tests;

#[cfg(all(test, unix))]
mod test_privilege;

#[cfg(all(test, unix))]
mod test_own_process;
// Its Windows twin, under the same name.
#[cfg(all(test, windows))]
#[path = "test_own_process_windows.rs"]
mod test_own_process;
#[cfg(test)]
mod test_own_process_gate;
#[cfg(all(test, unix))]
mod test_own_process_tests;
#[cfg(all(test, unix))]
mod test_stdio;
#[cfg(all(test, unix))]
mod test_stdio_tests;
#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
mod test_support;

// The integration tests' seccomp filters, included rather than copied.
#[cfg(all(test, target_os = "linux"))]
#[allow(dead_code, reason = "each user, here and in tests/, takes a subset of the file")]
#[path = "../tests/common/seccomp.rs"]
mod test_seccomp;

#[cfg(test)]
mod test_spawn;

#[cfg(all(test, windows))]
mod test_frozen;

pub mod process;
pub use identity::Recursive;
pub use process::Process;

#[cfg(feature = "tokio")]
pub mod tokio;

pub use std::process::ExitStatus;

/// Captured result of a finished process.
#[derive(Debug)]
pub struct Output {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// How a [`Child::communicate_timeout`] ended.
#[derive(Debug)]
#[must_use = "a timed-out call has only part of the output, and the child runs on"]
pub enum CommunicateOutcome {
    /// The child exited and its pipes ended before the deadline: the whole output.
    Finished(Output),
    /// The deadline passed first. The child was not touched.
    TimedOut(PartialOutput),
}

/// What a [`Child::communicate_timeout`] had moved when its deadline passed. Nothing is lost: output not here
/// is left in the pipe for the next call.
#[derive(Debug)]
pub struct PartialOutput {
    /// What was read of stdout by this call.
    pub stdout: Vec<u8>,
    /// What was read of stderr by this call.
    pub stderr: Vec<u8>,
    /// How many bytes of the input went into the child's stdin pipe.
    pub written: usize,
    /// Whether stdin is still open, so that the next call can take the rest of the input. `false` once all of
    /// the input was written, when the child stopped reading, and when the call was given no input.
    pub stdin_open: bool,
}

/// Start building a command from an argument vector.
pub fn run<I, S>(args: I) -> Command
where
    I: IntoIterator<Item = S>,
    S: Into<std::ffi::OsString>,
{
    let mut c = Command::new();
    c.args(args);
    c
}

/// Start building a command from a single command-line string.
pub fn run_line(line: impl Into<std::ffi::OsString>) -> Command {
    let mut c = Command::new();
    c.commandline(line);
    c
}

#[cfg(all(test, unix))]
#[path = "../testbin/shim_hooks.rs"]
mod shim_env_hooks;

/// The stand-in for the console-event proxy, which the caller side's tests name and read.
#[cfg(all(test, windows))]
#[path = "../testbin/proxy_fixture.rs"]
mod proxy_fixture;

/// Shared with the testbins; the proxy's tests use it.
#[cfg(all(test, windows))]
#[path = "../testbin/ctrl_c_ignored.rs"]
mod ctrl_c_ignored;

#[cfg(test)]
fn main() {
    // This binary is also the elevation shim in the shim's end-to-end tests: a process started with
    // `__COSCA_HELPER=elevation-shim` runs it here and exits.
    #[cfg(unix)]
    shim_env_hooks::init();
    // And the console-event proxy, which the proxy's tests start as a copy of this binary.
    #[cfg(windows)]
    init_helpers();
    // The fixture roles the tests re-run this binary as.
    test_child::fixture_role::run_if_requested();
    test_harness::run_suite()
}
