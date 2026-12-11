//! The steps cosca runs in a POSIX child between `fork` and `exec`.
//!
//! Each module that needs a step adds it here instead of registering a hook of its own. The steps run
//! in a fixed order, whatever order they were added in:
//!
//! 1. Linux: the `dup2`s of stdio (0 to 2);
//! 2. enter the child's directory (`raw_executable()`; see `child::spawn::enter_in_child`; on Linux
//!    the directory of `current_dir` too);
//! 3. Linux: the new process group (`setpgid`), then `SIGPIPE` back to its default, in std's order;
//! 4. `setsid` (session containment);
//! 5. cgroup self-placement (Linux), whose `cgroup.procs` descriptor a later `dup2` could replace: the
//!    write would then miss, silently downgrading `CgroupV2` to a process group, or put a stray "0"
//!    into the caller's descriptor;
//! 6. keep the fd marker open across `exec` (macOS);
//! 7. the fd map's `dup2`s, so they cannot replace a descriptor an earlier step still needs;
//! 8. macOS, a start-suspended spawn only: the exec, last ([`SuspendedExec`]).
//!
//! On Linux the first step that fails is a record on the core's status channel, whose write end is on
//! none of the numbers the fd map `dup2`s onto (`InChild::mapped_fds`); cgroup self-placement reports
//! its outcome as a record on the same channel (see `containment::cgroup::placement_step`).
//! On macOS the steps are one `pre_exec` hook of std's, and a failure goes through std's error channel.
//!
//! On macOS a command with no step gets no hook, so std is free to take its `posix_spawn` route.

#[cfg(target_os = "macos")]
use std::collections::BTreeMap;
use std::ffi::CString;
#[cfg(target_os = "macos")]
use std::ffi::OsStr;
use std::io;
#[cfg(target_os = "macos")]
use std::os::fd::OwnedFd;
#[cfg(target_os = "linux")]
use std::os::fd::RawFd;
#[cfg(not(target_os = "linux"))]
use std::os::unix::process::CommandExt;

use super::fd_map;
#[cfg(target_os = "linux")]
use super::fork_exec::Reporter;
#[cfg(target_os = "macos")]
use super::program::Program;

/// The in-child steps of one spawn. Every field is made in the parent, so running them allocates
/// nothing.
#[derive(Default)]
pub(crate) struct InChild {
    /// Linux: the `dup2`s that put the child's stdio on 0 to 2.
    #[cfg(target_os = "linux")]
    stdio: Option<fd_map::Plan>,
    enter: Option<CString>,
    /// Linux: `setpgid(0, 0)`.
    #[cfg(target_os = "linux")]
    process_group: bool,
    /// Linux: `SIGPIPE` back to its default.
    #[cfg(target_os = "linux")]
    sigpipe_default: bool,
    session: bool,
    /// Linux: the `cgroup.procs` descriptor, and whether a failed write ends the child.
    #[cfg(target_os = "linux")]
    placement: Option<(RawFd, bool)>,
    #[cfg(target_os = "macos")]
    preserved: Vec<OwnedFd>,
    fd_map: Option<fd_map::Plan>,
    #[cfg(target_os = "macos")]
    exec: Option<SuspendedExec>,
}

/// The step of [`InChild::run`] that failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Step {
    #[cfg(target_os = "linux")]
    Stdio,
    Enter,
    #[cfg(target_os = "linux")]
    ProcessGroup,
    #[cfg(target_os = "linux")]
    SigpipeDefault,
    Session,
    #[cfg(target_os = "linux")]
    Placement,
    #[cfg(target_os = "macos")]
    Preserve,
    FdMap,
    #[cfg(target_os = "macos")]
    ExecSuspended,
}

impl Step {
    /// This step's failure with `error`.
    fn failed(self, error: io::Error) -> StepError {
        StepError { step: self, error }
    }
}

/// The failure of a step of [`InChild::run`]: the step, and its error.
#[derive(Debug)]
pub(crate) struct StepError {
    #[cfg_attr(
        not(target_os = "linux"),
        allow(dead_code, reason = "only the Linux spawn reports which step failed")
    )]
    pub(super) step: Step,
    pub(super) error: io::Error,
}

impl InChild {
    /// Linux: put the child's stdio on 0 to 2 by `plan` (a mapping per slot), and set `SIGPIPE` back to its
    /// default after it, as std does unless the binary was built with `-Zon-broken-pipe`.
    #[cfg(target_os = "linux")]
    pub(super) fn map_stdio(&mut self, plan: fd_map::Plan) {
        debug_assert!(self.stdio.is_none(), "a spawn has one stdio plan");
        self.stdio = Some(plan);
        self.sigpipe_default = true;
    }

    /// Linux: the child leads a new process group.
    #[cfg(target_os = "linux")]
    pub(crate) fn process_group(&mut self) {
        debug_assert!(!self.process_group, "a spawn asks for its process group once");
        self.process_group = true;
    }

    /// The descriptor numbers the fd map `dup2`s onto, in the child, ascending.
    #[cfg(target_os = "linux")]
    pub(crate) fn mapped_fds(&self) -> Vec<RawFd> {
        self.fd_map
            .as_ref()
            .map_or_else(Vec::new, |plan| plan.child_fds().to_vec())
    }

    pub(crate) fn enter(&mut self, dir: CString) {
        debug_assert!(self.enter.is_none(), "a spawn enters one directory");
        self.enter = Some(dir);
    }

    pub(crate) fn session(&mut self) {
        debug_assert!(!self.session, "a spawn asks for its session once");
        self.session = true;
    }

    /// Place the child in its cgroup leaf and report it on the status channel; see
    /// `containment::cgroup::placement_step`. `refusing`: a failed write ends the child before its `exec`.
    ///
    /// # Safety
    ///
    /// `procs_fd` must stay open until the command has spawned.
    #[cfg(target_os = "linux")]
    pub(crate) unsafe fn place(&mut self, procs_fd: RawFd, refusing: bool) {
        debug_assert!(self.placement.is_none(), "a spawn places its child once");
        self.placement = Some((procs_fd, refusing));
    }

    /// Keep `fd` open across `exec` at its own number, in the child only.
    #[cfg(target_os = "macos")]
    pub(crate) fn preserve(&mut self, fd: OwnedFd) {
        self.preserved.push(fd);
    }

    /// Apply `plan`'s `dup2`s; see [`fd_map::install`].
    pub(super) fn map_fds(&mut self, plan: fd_map::Plan) {
        debug_assert!(self.fd_map.is_none(), "a spawn has one fd map");
        self.fd_map = Some(plan);
    }

    /// macOS: end the steps with this exec, in place of std's `execvp`.
    #[cfg(target_os = "macos")]
    pub(super) fn exec_suspended(&mut self, exec: SuspendedExec) {
        debug_assert!(self.exec.is_none(), "a spawn execs once");
        self.exec = Some(exec);
    }

    /// Register the hook on `cmd`, unless there is no step. The hook owns every descriptor the steps
    /// hold, so they stay open for as long as `cmd` does. Not the Linux spawn's way: that runs
    /// [`run`](Self::run) in the child of `child::spawn::fork_exec`.
    #[cfg(not(target_os = "linux"))]
    pub(crate) fn register(self, cmd: &mut std::process::Command) {
        if self.is_empty() {
            return;
        }
        let mut steps = self;
        // SAFETY: every step makes only raw syscalls on values made before the fork, and allocates
        // nothing; see `run`.
        unsafe { cmd.pre_exec(move || steps.run().map_err(|failed| failed.error)) };
    }

    #[cfg(not(target_os = "linux"))]
    fn is_empty(&self) -> bool {
        let Self {
            enter,
            session,
            #[cfg(target_os = "macos")]
            preserved,
            fd_map,
            #[cfg(target_os = "macos")]
            exec,
        } = self;
        #[cfg(target_os = "macos")]
        let other = preserved.is_empty() && exec.is_none();
        #[cfg(not(target_os = "macos"))]
        let other = true;
        enter.is_none() && !session && other && fd_map.is_none()
    }

    /// Runs in the forked child: every step in the module's order, stopping at the first failure, which
    /// names its step. Bound by the child's contract in `child::spawn::fork_exec` on Linux, where the steps
    /// report on the core's channel through `reporter`.
    pub(super) fn run(&mut self, #[cfg(target_os = "linux")] reporter: Reporter) -> Result<(), StepError> {
        #[cfg(target_os = "linux")]
        if let Some(plan) = &mut self.stdio {
            plan.apply().map_err(|error| Step::Stdio.failed(error))?;
        }
        if let Some(dir) = &self.enter {
            #[expect(
                clippy::disallowed_methods,
                reason = "this closure runs in the forked child, between fork and exec, so the chdir \
                          moves that child's cwd and never this process's — see `enter_in_child`'s doc"
            )]
            // SAFETY: `chdir` is async-signal-safe, and `dir` was allocated before the fork.
            let status = unsafe { libc::chdir(dir.as_ptr()) };
            if status != 0 {
                return Err(Step::Enter.failed(io::Error::last_os_error()));
            }
        }
        // std's own order: the process group, then `SIGPIPE`.
        // SAFETY: `setpgid` is async-signal-safe.
        #[cfg(target_os = "linux")]
        if self.process_group && unsafe { libc::setpgid(0, 0) } == -1 {
            return Err(Step::ProcessGroup.failed(io::Error::last_os_error()));
        }
        #[cfg(target_os = "linux")]
        if self.sigpipe_default {
            // SAFETY: `signal` of a disposition that is not a handler is async-signal-safe.
            if unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) } == libc::SIG_ERR {
                return Err(Step::SigpipeDefault.failed(io::Error::last_os_error()));
            }
        }
        // EPERM if the child already leads a session.
        // SAFETY: `setsid` is async-signal-safe.
        if self.session && unsafe { libc::setsid() } == -1 {
            return Err(Step::Session.failed(io::Error::last_os_error()));
        }
        #[cfg(target_os = "linux")]
        if let Some((procs_fd, refusing)) = self.placement {
            // SAFETY: this is the forked child, and `place`'s caller keeps the descriptor open.
            unsafe { crate::containment::cgroup::placement_step(procs_fd, refusing, reporter) }
                .map_err(|error| Step::Placement.failed(error))?;
        }
        #[cfg(target_os = "macos")]
        fd_map::preserve(&self.preserved).map_err(|error| Step::Preserve.failed(error))?;
        if let Some(plan) = &mut self.fd_map {
            plan.apply().map_err(|error| Step::FdMap.failed(error))?;
        }
        #[cfg(target_os = "macos")]
        if let Some(exec) = &self.exec {
            // SAFETY: this is the forked child, after every other step.
            return Err(Step::ExecSuspended.failed(unsafe { exec.run() }));
        }
        Ok(())
    }
}

/// macOS: the exec of a start-suspended spawn. `posix_spawn` with `POSIX_SPAWN_SETEXEC |
/// POSIX_SPAWN_START_SUSPENDED` replaces the child's image with the program, stopped before its
/// first instruction, as `execve` replaces it: the same descriptors close, and the signal mask and
/// dispositions carry over. It execs the one file the parent's search found, and a file the exec
/// refuses with `ENOEXEC` runs through `/bin/sh`, as std's `execvp` runs it. Everything the calls are
/// given is made in the parent, and the attributes are destroyed there.
#[cfg(target_os = "macos")]
pub(crate) struct SuspendedExec {
    program: Program,
    /// `/bin/sh` with `["sh", path, argv[1..]]`, the arguments `execvp` gives it.
    shell: Program,
    attributes: SpawnAttributes,
}

#[cfg(target_os = "macos")]
impl SuspendedExec {
    /// A start-suspended child execs the found file itself, as its last in-child step: the program
    /// `invocation`'s find left, with its argv and exactly the environment `env` names.
    /// `InvalidInput` if any of them holds a NUL.
    pub(crate) fn of(
        invocation: &super::Invocation,
        env: &BTreeMap<&OsStr, &OsStr>,
    ) -> Result<SuspendedExec, crate::error::Error> {
        Self::new(&invocation.program, &invocation.argv(), env).map_err(crate::error::Error::Io)
    }

    /// The exec of the file `path` with `argv` (its first element is `argv[0]`) and exactly the
    /// environment `env` names, in its order. `InvalidInput` if any of them holds a NUL.
    fn new(path: &OsStr, argv: &[&OsStr], env: &BTreeMap<&OsStr, &OsStr>) -> io::Result<SuspendedExec> {
        let nul = |_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "the program, an argument or the environment holds a NUL",
            )
        };
        let pairs = || env.iter().map(|(&key, &value)| (key.to_owned(), value.to_owned()));
        let program = Program::new(&[path], argv, pairs()).map_err(nul)?;
        let shell_argv: Vec<&OsStr> = [OsStr::new("sh"), path]
            .into_iter()
            .chain(argv.iter().skip(1).copied())
            .collect();
        let shell = Program::new(&[OsStr::new(SHELL)], &shell_argv, pairs()).map_err(nul)?;
        Ok(SuspendedExec {
            program,
            shell,
            attributes: SpawnAttributes::start_suspended()?,
        })
    }

    /// The exec; returns only if it failed, with its error.
    ///
    /// # Safety
    ///
    /// Called only in the forked child: on success it replaces the image.
    unsafe fn run(&self) -> io::Error {
        let SuspendedExec {
            program,
            shell,
            attributes,
        } = self;
        // SAFETY: the caller's contract; the paths are the programs' own, and the attributes and
        // programs were made before the fork.
        let errno = unsafe {
            match attributes.exec(program.paths[0], program) {
                // `execvp`'s retry.
                libc::ENOEXEC => attributes.exec(shell.paths[0], shell),
                errno => errno,
            }
        };
        io::Error::from_raw_os_error(errno)
    }
}

/// The shell `execvp` runs an `ENOEXEC` file through (`_PATH_BSHELL`).
#[cfg(target_os = "macos")]
const SHELL: &str = "/bin/sh";

/// A `posix_spawnattr_t` with `POSIX_SPAWN_SETEXEC | POSIX_SPAWN_START_SUSPENDED` and nothing else
/// set, destroyed on drop.
#[cfg(target_os = "macos")]
struct SpawnAttributes(libc::posix_spawnattr_t);

// SAFETY: the object is written only by `start_suspended` and `drop`, which own it, and read only by
// a forked child, through its own copy of the memory.
#[cfg(target_os = "macos")]
unsafe impl Send for SpawnAttributes {}
// SAFETY: as for `Send`: nothing writes it through a shared reference.
#[cfg(target_os = "macos")]
unsafe impl Sync for SpawnAttributes {}

#[cfg(target_os = "macos")]
impl SpawnAttributes {
    fn start_suspended() -> io::Result<SpawnAttributes> {
        let mut attributes: libc::posix_spawnattr_t = std::ptr::null_mut();
        // SAFETY: `attributes` is a valid place for the object's pointer.
        let errno = unsafe { libc::posix_spawnattr_init(&mut attributes) };
        if errno != 0 {
            return Err(io::Error::from_raw_os_error(errno));
        }
        // Destroyed from here on, if setting the flags fails too.
        let mut attributes = SpawnAttributes(attributes);
        let flags = libc::POSIX_SPAWN_SETEXEC | libc::POSIX_SPAWN_START_SUSPENDED;
        let flags = libc::c_short::try_from(flags).expect("the posix_spawn flags fit a short");
        // SAFETY: an initialised attributes object.
        let errno = unsafe { libc::posix_spawnattr_setflags(&mut attributes.0, flags) };
        if errno != 0 {
            return Err(io::Error::from_raw_os_error(errno));
        }
        Ok(attributes)
    }

    /// `posix_spawn` of `path` with `program`'s argv and environment and these attributes: returns
    /// only if it failed, with its errno.
    ///
    /// It is safe between fork and exec. In xnu f6217f891ac0bb64f3d375211650a4c1ff8ca1ea,
    /// `libsyscall/wrappers/spawn/posix_spawn.c`, `posix_spawn` (lines 3013-3113), given attributes and
    /// no file actions, fills a descriptor on its stack from the attributes' fields and calls
    /// `__posix_spawn`: it takes no lock and allocates nothing. Its one indirection,
    /// `posix_spawn_with_filter` (lines 53-67), is "Always NULL on customer installs", and `execve`, which
    /// std's own spawn calls at this point, goes through the same kind of hook (`execve_with_filter`,
    /// lines 69-71 and 3115-3125). The allocation is `posix_spawnattr_init`'s (lines 227-239), which
    /// [`start_suspended`](Self::start_suspended) calls before the fork.
    ///
    /// # Safety
    ///
    /// Called only in the forked child, with a NUL-terminated `path`.
    unsafe fn exec(&self, path: *const libc::c_char, program: &Program) -> libc::c_int {
        // SAFETY: the pointers are into `program`'s strings and this object, all made before the
        // fork and alive for the call; `argv` and `envp` are null-terminated.
        unsafe {
            libc::posix_spawn(
                std::ptr::null_mut(),
                path,
                std::ptr::null(),
                &self.0,
                program.argv.as_ptr().cast(),
                program.envp.as_ptr().cast(),
            )
        }
    }
}

#[cfg(target_os = "macos")]
impl Drop for SpawnAttributes {
    fn drop(&mut self) {
        // SAFETY: an initialised attributes object, destroyed once.
        unsafe { libc::posix_spawnattr_destroy(&mut self.0) };
    }
}

/// Register a hook on `cmd` with only the steps `add` adds; returns what `add` returned.
#[cfg(all(test, not(target_os = "linux")))]
pub(crate) fn register_alone<R>(cmd: &mut std::process::Command, add: impl FnOnce(&mut InChild) -> R) -> R {
    let mut steps = InChild::default();
    let added = add(&mut steps);
    steps.register(cmd);
    added
}

/// Linux: `/bin/sh -c script`, spawned through the ordinary spawn's own entry ([`super::fork_spawn::start`]) with
/// `steps` as the child's steps, in this process's environment. The spawn's error is the `io::Error` of its errno.
#[cfg(all(test, target_os = "linux"))]
pub(super) fn spawn_sh(script: &str, steps: &mut InChild) -> io::Result<super::fork_spawn::Started> {
    spawn_sh_placed(script, steps, None)
}

/// [`spawn_sh`] for a child with a cgroup `leaf`, on which the spawn records the child's placement report.
#[cfg(all(test, target_os = "linux"))]
pub(super) fn spawn_sh_placed(
    script: &str,
    steps: &mut InChild,
    leaf: Option<&mut crate::containment::cgroup::CgroupLeaf>,
) -> io::Result<super::fork_spawn::Started> {
    use std::ffi::OsStr;

    let argv = [OsStr::new("sh"), OsStr::new("-c"), OsStr::new(script)];
    let sh = crate::lookup::Candidate {
        path: "/bin/sh".into(),
        entry: None,
    };
    let launch = super::launch::Launch::new(vec![sh], &argv, std::env::vars_os()).expect("no NUL");
    let lock = super::spawn_lock();
    super::fork_spawn::start(
        &launch,
        steps,
        crate::identity::spawn_kernel(crate::identity::HostKernel),
        super::fork_spawn::OnFailure {
            policy: super::policy::SpawnPolicy::SYNC,
            tracked: crate::elevation::front::TrackedKind::Own,
            placement: leaf,
            refusing_placement: false,
        },
        &lock,
    )
    .map_err(|failure| failure.expect_not_started().into_io())
}

/// Linux: waits for a child [`spawn_sh`] started and returns its exit code.
#[cfg(all(test, target_os = "linux"))]
pub(super) fn exit_code(started: &super::fork_spawn::Started) -> Option<i32> {
    use crate::child::owned::ChildWaitOutcome;
    use crate::os_process::child::ExitRecord;

    match started.owned.wait(None).expect("wait") {
        ChildWaitOutcome::Exited(ExitRecord::Status(status)) => status.code(),
        other => panic!("the child did not exit with a status: {other:?}"),
    }
}

#[cfg(test)]
#[path = "in_child_tests.rs"]
mod in_child_tests;
