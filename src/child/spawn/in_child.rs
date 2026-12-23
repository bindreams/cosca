//! The steps cosca runs in a POSIX child between `fork` and `exec`.
//!
//! Each module that needs a step adds it here instead of registering a hook of its own. The steps run
//! in a fixed order, whatever order they were added in:
//!
//! 1. macOS, on the fork-exec core: the move of the status channel, which reads the child's unique id and
//!    sends both over the gate (`fork_spawn`'s `MoveStep`), before any `dup2` can replace the gate. Nothing may
//!    exec before it: until the id has come, the parent knows the child by what an exec changes;
//! 2. on the fork-exec core: the `dup2`s of stdio (0 to 2);
//! 3. enter the child's directory (`raw_executable()`; see `child::spawn::enter_in_child`; on the core
//!    the directory of `current_dir` too);
//! 4. the new process group (`setpgid`), then, on the core, `SIGPIPE` back to its default, in std's order;
//! 5. `setsid` (session containment);
//! 6. cgroup self-placement (Linux), whose `cgroup.procs` descriptor a later `dup2` could replace: the
//!    write would then miss, silently downgrading `CgroupV2` to a process group, or put a stray "0"
//!    into the caller's descriptor;
//! 7. `Command::close_fds`: every descriptor from 3 up close-on-exec, none closed (`FdListing`). The
//!    steps after it clear the flag on exactly what the child keeps (a `dup2` of a descriptor onto its
//!    own number would leave it set);
//! 8. keep the fd marker open across `exec` (macOS);
//! 9. the fd map's `dup2`s, so they cannot replace a descriptor an earlier step still needs;
//! 10. Linux, a held spawn only: the hold, last (`child::spawn::hold`). It closes the close-on-exec
//!     descriptors the `execve` would, so it runs after every step that uses one, and waits for the
//!     release.
//!
//! On the fork-exec core ([`run`](InChild::run)) the first step that fails is a record on the core's status
//! channel, whose write end is on none of the numbers the fd map `dup2`s onto (`InChild::mapped_fds`);
//! cgroup self-placement reports its outcome as a record on the same channel (see
//! `containment::cgroup::placement_step`). On macOS's std route the steps are one `pre_exec` hook of std's
//! (`InChild::register`), and a failure goes through std's error channel; there std does stdio
//! itself, and a command with no step gets no hook, so std is free to take its `posix_spawn` route.

use std::ffi::CString;
use std::io;
#[cfg(target_os = "macos")]
use std::os::fd::OwnedFd;
use std::os::fd::RawFd;
#[cfg(not(target_os = "linux"))]
use std::os::unix::process::CommandExt;

use super::fd_map;
use super::fork_exec::Reporter;
#[cfg(target_os = "macos")]
use super::fork_spawn::{MoveStep, StartCall};
#[cfg(target_os = "linux")]
use super::hold::HoldStep;
#[cfg(target_os = "linux")]
use crate::os_process::linux::fd_walk::SpawnProc;
#[cfg(target_os = "linux")]
pub(crate) use crate::os_process::linux::fd_walk::{FdListing, MarkFailure};
#[cfg(target_os = "macos")]
pub(crate) use crate::os_process::macos::fd_walk::{FdListing, MarkFailure};

/// The in-child steps of one spawn. Every field is made in the parent, so running them allocates
/// nothing.
#[derive(Default)]
pub(crate) struct InChild {
    /// macOS: the move of the status channel, first.
    #[cfg(target_os = "macos")]
    moved: Option<MoveStep>,
    /// On the core: the `dup2`s that put the child's stdio on 0 to 2.
    stdio: Option<fd_map::Plan>,
    enter: Option<CString>,
    /// `setpgid(0, 0)`.
    process_group: bool,
    /// On the core: `SIGPIPE` back to its default.
    sigpipe_default: bool,
    session: bool,
    /// Linux: the `cgroup.procs` descriptor, and whether a failed write ends the child.
    #[cfg(target_os = "linux")]
    placement: Option<(RawFd, bool)>,
    close_inherited: Option<FdListing>,
    #[cfg(target_os = "macos")]
    preserved: Vec<OwnedFd>,
    fd_map: Option<fd_map::Plan>,
    /// Linux: the hold before the `execve`, which owns the child's ends of its descriptors.
    #[cfg(target_os = "linux")]
    hold: Option<HoldStep>,
}

/// The step of [`InChild::run`] that failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Step {
    /// The move of the status channel, in this call.
    #[cfg(target_os = "macos")]
    Move(StartCall),
    Stdio,
    Enter,
    ProcessGroup,
    SigpipeDefault,
    Session,
    #[cfg(target_os = "linux")]
    Placement,
    /// The mark of `Command::close_fds`, which failed so.
    CloseInherited(
        #[cfg_attr(
            not(target_os = "linux"),
            allow(dead_code, reason = "only the Linux spawn reports which step failed")
        )]
        MarkFailure,
    ),
    #[cfg(target_os = "macos")]
    Preserve,
    FdMap,
    /// The hold, in this call.
    #[cfg(target_os = "linux")]
    Hold(super::hold::Call),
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
    pub(super) step: Step,
    pub(super) error: io::Error,
}

impl InChild {
    /// macOS: move the status channel first, as `step` says.
    #[cfg(target_os = "macos")]
    pub(super) fn move_channel(&mut self, step: MoveStep) {
        debug_assert!(self.moved.is_none(), "a spawn moves its channel once");
        self.moved = Some(step);
    }

    /// On the core: put the child's stdio on 0 to 2 by `plan` (a mapping per slot), and set `SIGPIPE` back
    /// to its default after it, as std does unless the binary was built with `-Zon-broken-pipe`.
    pub(crate) fn map_stdio(&mut self, plan: fd_map::Plan) {
        debug_assert!(self.stdio.is_none(), "a spawn has one stdio plan");
        self.stdio = Some(plan);
        self.sigpipe_default = true;
    }

    /// The child leads a new process group.
    pub(crate) fn process_group(&mut self) {
        debug_assert!(!self.process_group, "a spawn asks for its process group once");
        self.process_group = true;
    }

    /// The descriptor numbers the fd map `dup2`s onto, in the child, ascending.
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

    /// Mark every descriptor from 3 up close-on-exec through `listing` (`Command::close_fds`).
    pub(crate) fn close_inherited(&mut self, listing: FdListing) {
        debug_assert!(self.close_inherited.is_none(), "a spawn marks its descriptors once");
        self.close_inherited = Some(listing);
    }

    /// Linux: the close-inherited step's `/proc`, or why it could not be opened. `None` without the
    /// step.
    #[cfg(target_os = "linux")]
    pub(super) fn listing_proc(&self) -> Option<&SpawnProc> {
        self.close_inherited.as_ref().map(FdListing::proc)
    }

    /// Linux: why the close-inherited step cannot walk `/proc/self/fd` where `close_range` is refused:
    /// its `/proc` could not be opened. `None` with a `/proc`, or without the step.
    #[cfg(target_os = "linux")]
    pub(super) fn unlistable(&self) -> Option<&std::sync::Arc<crate::identity::ViewUnreadable>> {
        self.listing_proc()?.as_ref().err()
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

    /// Linux: hold the child before its `execve` until the release, as the last step.
    #[cfg(target_os = "linux")]
    pub(super) fn hold(&mut self, step: HoldStep) {
        debug_assert!(self.hold.is_none(), "a spawn holds its child once");
        self.hold = Some(step);
    }

    /// Register the hook on `cmd`, unless there is no step. The hook owns every descriptor the steps
    /// hold, so they stay open for as long as `cmd` does. Not the core's way: that runs [`run`](Self::run)
    /// in the child of `child::spawn::fork_exec`. The hook has no status channel to move.
    #[cfg(not(target_os = "linux"))]
    pub(crate) fn register(self, cmd: &mut std::process::Command) {
        #[cfg(target_os = "macos")]
        debug_assert!(self.moved.is_none(), "a std hook has no status channel to move");
        if self.is_empty() {
            return;
        }
        let mut steps = self;
        // SAFETY: every step makes only raw syscalls on values made before the fork, and allocates
        // nothing; see `run`.
        unsafe { cmd.pre_exec(move || steps.run_in_hook().map_err(|failed| failed.error)) };
    }

    #[cfg(not(target_os = "linux"))]
    fn is_empty(&self) -> bool {
        let Self {
            #[cfg(target_os = "macos")]
            moved,
            stdio,
            enter,
            process_group,
            sigpipe_default,
            session,
            close_inherited,
            #[cfg(target_os = "macos")]
            preserved,
            fd_map,
        } = self;
        #[cfg(target_os = "macos")]
        let other = moved.is_none() && preserved.is_empty();
        #[cfg(not(target_os = "macos"))]
        let other = true;
        stdio.is_none()
            && enter.is_none()
            && !process_group
            && !sigpipe_default
            && !session
            && close_inherited.is_none()
            && other
            && fd_map.is_none()
    }

    /// Runs in the forked child of the core: every step in the module's order, stopping at the first
    /// failure, which names its step. Bound by the child's contract in `child::spawn::fork_exec`; the steps
    /// report on the core's channel through `reporter`.
    pub(super) fn run(&mut self, reporter: Reporter) -> Result<(), StepError> {
        #[cfg(target_os = "macos")]
        if let Some(step) = &self.moved {
            // SAFETY: this is the forked child, first of all its steps.
            unsafe { step.run(reporter) }
                .map_err(|(call, errno)| Step::Move(call).failed(io::Error::from_raw_os_error(errno)))?;
        }
        self.steps(
            #[cfg(target_os = "linux")]
            reporter,
        )
    }

    /// Runs in the child of std's spawn, as its `pre_exec` hook: [`run`](Self::run)'s steps after the move.
    #[cfg(not(target_os = "linux"))]
    fn run_in_hook(&mut self) -> Result<(), StepError> {
        self.steps()
    }

    /// Every step after the move, in the module's order.
    fn steps(&mut self, #[cfg(target_os = "linux")] reporter: Reporter) -> Result<(), StepError> {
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
        if self.process_group && unsafe { libc::setpgid(0, 0) } == -1 {
            return Err(Step::ProcessGroup.failed(io::Error::last_os_error()));
        }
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
        if let Some(listing) = &self.close_inherited {
            // SAFETY: this is the forked child.
            unsafe { listing.mark_inherited() }
                .map_err(|failed| Step::CloseInherited(failed).failed(io::Error::from_raw_os_error(failed.errno)))?;
        }
        #[cfg(target_os = "macos")]
        fd_map::preserve(&self.preserved).map_err(|error| Step::Preserve.failed(error))?;
        if let Some(plan) = &mut self.fd_map {
            plan.apply().map_err(|error| Step::FdMap.failed(error))?;
        }
        #[cfg(target_os = "linux")]
        if let Some(step) = &self.hold {
            // SAFETY: this is the forked child, after every other step.
            unsafe { super::hold::hold(step, reporter) }
                .map_err(|failed| Step::Hold(failed.call).failed(io::Error::from_raw_os_error(failed.errno)))?;
        }
        Ok(())
    }
}

/// macOS: registers `steps` on `cmd` as a hook of std's, for a test that needs a process that holds a marker and
/// itself holds `spawn_lock`, which the core's start takes. The hook owns every descriptor the steps hold, so
/// they stay open for as long as `cmd` does.
#[cfg(all(test, target_os = "macos"))]
pub(crate) fn register_alone(cmd: &mut std::process::Command, mut steps: InChild) {
    debug_assert!(steps.moved.is_none(), "a std hook has no status channel to move");
    // SAFETY: every step makes only raw system calls on values made before the fork, and allocates nothing.
    unsafe { cmd.pre_exec(move || steps.steps().map_err(|failed| failed.error)) };
}

/// Spawns `program` after `steps` by the platform's own start ([`super::fork_spawn::start`]), with no
/// containment and no elevation. Takes `spawn_lock`.
#[cfg(all(test, target_os = "linux"))]
pub(super) fn start_uncontained(
    program: &super::program::Program,
    steps: InChild,
) -> Result<super::fork_spawn::Started, super::SpawnFailure> {
    start_placed(program, steps, None)
}

/// Spawns `program` after `steps` by the platform's own start ([`super::fork_spawn::start`]), with no
/// containment and no elevation. Takes `spawn_lock`.
#[cfg(all(test, target_os = "macos"))]
pub(super) fn start_uncontained(
    program: &super::program::Program,
    mut steps: InChild,
) -> Result<super::fork_spawn::Started, super::SpawnFailure> {
    let kernel = crate::identity::spawn_kernel(crate::identity::HostKernel);
    let own = super::fork_spawn::own_id(&*kernel).expect("own id");
    let lock = super::spawn_lock();
    let prepared = crate::containment::prepare(
        &mut steps,
        &crate::containment::ContainRequest::default(),
        false,
        &crate::command::flags::FlagsRequest::default(),
        &[],
        false,
        None,
        &kernel,
    )
    .expect("prepare no containment");
    let on_failure = super::fork_spawn::OnFailure {
        policy: super::policy::SpawnPolicy::SYNC,
        elevation: None,
    };
    super::fork_spawn::start(program, steps, prepared, kernel, own, on_failure, lock).map(|(started, _)| started)
}

/// Linux: [`start_uncontained`] for a child with a cgroup `leaf`, on which the spawn records the child's
/// placement report.
#[cfg(all(test, target_os = "linux"))]
fn start_placed(
    program: &super::program::Program,
    steps: InChild,
    leaf: Option<&mut crate::containment::cgroup::CgroupLeaf>,
) -> Result<super::fork_spawn::Started, super::SpawnFailure> {
    let lock = super::spawn_lock();
    super::fork_spawn::start(
        program,
        steps,
        crate::identity::spawn_kernel(crate::identity::HostKernel),
        super::fork_spawn::OnFailure {
            policy: super::policy::SpawnPolicy::SYNC,
            elevation: None,
            placement: leaf,
            refusing_placement: false,
        },
        lock,
    )
}

/// `/bin/sh -c script`, in this process's environment.
#[cfg(all(test, unix))]
fn sh(script: &str) -> super::program::Program {
    let mut cmd = crate::Command::new();
    cmd.executable("/bin/sh").args(["sh", "-c", script]);
    crate::test_support::program(&cmd, std::env::vars_os().collect())
}

/// [`start_uncontained`] of `/bin/sh -c script`, in this process's environment. The spawn's error is the
/// `io::Error` of its errno.
#[cfg(all(test, unix))]
pub(crate) fn spawn_sh(script: &str, steps: InChild) -> io::Result<super::fork_spawn::Started> {
    start_uncontained(&sh(script), steps).map_err(|failure| failure.expect_not_started().into_io())
}

/// Linux: [`spawn_sh`] for a child with a cgroup `leaf`, on which the spawn records the child's placement
/// report.
#[cfg(all(test, target_os = "linux"))]
pub(super) fn spawn_sh_placed(
    script: &str,
    steps: InChild,
    leaf: &mut crate::containment::cgroup::CgroupLeaf,
) -> io::Result<super::fork_spawn::Started> {
    start_placed(&sh(script), steps, Some(leaf)).map_err(|failure| failure.expect_not_started().into_io())
}

/// Waits for a child [`spawn_sh`] started and returns its exit code.
#[cfg(all(test, unix))]
pub(crate) fn exit_code(started: &super::fork_spawn::Started) -> Option<i32> {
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

#[cfg(test)]
#[path = "close_inherited_tests.rs"]
mod close_inherited_tests;
