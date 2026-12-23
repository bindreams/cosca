//! The spawn: resolve the crate's `Stdio` model, wire the program and arguments, and adopt the child into
//! an `OwnedChild`. On Linux the child is made by the fork-exec core (`child::spawn::fork_exec`, through
//! `fork_spawn`); on macOS a start-suspended child is made by it too, and any other is a
//! `std::process::Command`; on Windows the raw backend (`windows_raw`) makes it.

use std::collections::BTreeMap;
#[cfg(not(target_os = "linux"))]
use std::process::Stdio as StdStdio;
#[cfg(target_os = "macos")]
use std::sync::Arc;

#[cfg(unix)]
use crate::child::drop_teardown::Torn;
use crate::child::owned::OwnedChild;
#[cfg(unix)]
pub(crate) use crate::child::spawn::failure::failed_after_the_spawn;
pub(crate) use crate::child::spawn::failure::{after_the_spawn, failed_after_teardown, Classify, SpawnFailure};
use crate::child::spawn::policy::SpawnPolicy;
use crate::child::Child;
use crate::command::{Arguments, Command, EnvOp, ExecutableSpec};
use crate::elevation::front::TrackedKind;
#[cfg(target_os = "macos")]
use crate::error::ChildFate;
use crate::error::Error;
#[cfg(unix)]
use crate::error::Failures;
use crate::identity::ProcessId;
use crate::pipe::ParentEnd;
use crate::stdio::{Direction, Fd, ResolvedStdio};

// A child-side descriptor handed to std via `Stdio::from`.
#[cfg(unix)]
pub(crate) type ChildEnd = std::os::unix::io::OwnedFd;
#[cfg(target_os = "linux")]
use crate::child::owned::teardown::Reach;
#[cfg(windows)]
pub(crate) use windows_child_end::ChildEnd;

pub(crate) fn spawn(cmd: &mut Command) -> Result<Child, SpawnFailure> {
    spawn_with(cmd, crate::identity::HostKernel)
}

/// [`spawn`] asking `kernel`: the one body of the spawn, whatever the kernel. `kernel` is erased
/// once, here, into a [`SpawnKernel`](crate::identity::SpawnKernel); every OS box the spawn builds
/// (the child's, the cgroup leaf's, the placement probe's) owns it or a clone of it, and the spawn's
/// own reads ask it.
pub(crate) fn spawn_with<K: crate::identity::Kernel + Send + 'static>(
    cmd: &mut Command,
    kernel: K,
) -> Result<Child, SpawnFailure> {
    spawn_uncommitted(cmd, SpawnPolicy::SYNC, kernel)?.commit_kill_on_drop()
}

/// [`spawn_with`] up to the handle it returns, whose containment resource still tears the tree down
/// on drop whatever `kill_on_drop` says. `policy` is every teardown's of the child it makes: a
/// failed spawn's, the handle's own, its cgroup leaf's drain, and the `Unreaped` they hand back.
pub(crate) fn spawn_uncommitted<K: crate::identity::Kernel + Send + 'static>(
    cmd: &mut Command,
    policy: SpawnPolicy,
    kernel: K,
) -> Result<Child, SpawnFailure> {
    spawn_over(cmd, policy, crate::identity::spawn_kernel(kernel))
}

/// Checks each pair `cmd` sets in the child's environment, before anything is spawned.
fn ensure_child_pairs(cmd: &Command) -> Result<(), SpawnFailure> {
    for op in cmd.env_ops() {
        if let EnvOp::Set(key, value) = op {
            crate::lookup::env::ensure_child_pair(key, value).not_started()?;
        }
    }
    Ok(())
}

/// [`spawn_uncommitted`] over the erased kernel.
fn spawn_over(
    cmd: &mut Command,
    policy: SpawnPolicy,
    kernel: crate::identity::SpawnKernel,
) -> Result<Child, SpawnFailure> {
    assert_spawn_lock_not_held();
    // Once, before the routes split (elevated or not, then the backends): routes whose search reads
    // no pair would otherwise skip the check.
    ensure_child_pairs(cmd)?;
    let kill_on_drop = cmd.get_kill_on_drop();
    // One reading before the routes split; see `windows_raw::SpawnEnv`.
    #[cfg(windows)]
    let env = windows_raw::spawn_env(cmd).not_started()?;
    // A Unix spawn reads this process's environment once, here: the elevation backend's `PATH`, the
    // nesting marker, the `PATH` searched and the child's environment are all made from this reading,
    // so another thread's `set_var` is either wholly in it or wholly absent. Of a name it carries twice,
    // when nothing changes the environment a Linux child gets every entry and a macOS child the first;
    // when an env op or the nesting marker changes it, each child gets one entry, the last.
    #[cfg(unix)]
    let inherited: Vec<(std::ffi::OsString, std::ffi::OsString)> = std::env::vars_os().collect();
    // Elevation runs BEFORE spawn_unelevated's std::mem::take(cmd.fds_mut()), so the
    // effect layers see/modify cmd's descriptors while they are still there (the honest Windows
    // reject gate and the POSIX derived-command build both depend on it).
    if cmd.get_elevate() {
        #[cfg(windows)]
        {
            return crate::elevation::windows::spawn_elevated(cmd, &env, kill_on_drop, policy, kernel);
        }
        #[cfg(unix)]
        {
            let crate::elevation::posix::PosixRewrite {
                mut derived,
                password_write,
                backend_path,
            } = crate::elevation::posix::rewrite(cmd, crate::lookup::env::path_of(&inherited)).not_started()?;
            // A failure from here is marked as a front's by `spawn_unelevated`, from the report the
            // derived command carries, and by `finish_elevated`, from the report the child carries.
            // The derived program IS the backend; remap an exec failure to
            // BackendUnavailable ONLY when the backend path is the culprit (the bad cwd of a
            // sudo, doas or pkexec yields the same kind and stays a plain Io). An already-elevated derived
            // (sanitized original) has no backend path, so it is never remapped.
            let r = spawn_unelevated(&mut derived, kill_on_drop, policy, kernel, inherited);
            let child = match backend_path.as_deref() {
                Some(bp) => r.map_err(|f| f.map(|e| crate::elevation::remap_derived_spawn_error(e, bp)))?,
                None => r?,
            };
            let written = password_write.map_or(Ok(()), |pw| pw.write_after_spawn());
            // The child already carries the report, so a failed password write's teardown words a
            // front's refused kill as `Unkillable`.
            return finish_elevated(child, written);
        }
        #[cfg(not(any(unix, windows)))]
        {
            return Err(SpawnFailure::NotStarted(Error::Unsupported {
                op: "elevation".into(),
                platform: std::env::consts::OS,
                detail: "no elevation backend on this platform".into(),
                source: None,
            }));
        }
    }
    spawn_unelevated(
        cmd,
        kill_on_drop,
        policy,
        kernel,
        #[cfg(unix)]
        inherited,
        #[cfg(windows)]
        &env,
    )
}

/// Finish a POSIX elevated spawn whose deferred password write returned `written`.
///
/// On a failed write the child is torn down ([`Child::tear_down_refused_commit`]), a
/// `kill_on_drop(false)` child too, since the spawn never committed. The write's failure is the error's
/// cause.
///
/// The backend has run by now, so the program may have started: a backend that needed no password
/// runs it without reading one.
#[cfg(unix)]
pub(crate) fn finish_elevated(child: Child, written: Result<(), Error>) -> Result<Child, SpawnFailure> {
    let Err(write_err) = written else {
        return Ok(child);
    };
    let behind_front = child.proc.tracked_kind().front().is_some();
    let torn = child.tear_down_refused_commit(crate::containment::dispatch::TeardownCaller::FinishElevated);
    Err(failed_after_the_spawn(write_err, torn, behind_front))
}

/// The one authority for Windows backend routing: does `cmd` go to the raw `CreateProcessW`
/// backend rather than std? Its one router is `spawn_reported`, which `cosca::tokio` reaches by
/// running the sync spawn on the blocking pool.
///
/// A `close_fds()` command routes to raw too: std's `CreateProcessW` passes every inheritable
/// handle, and only the raw backend hands the child just the handles it lists.
///
/// **Call it before `std::mem::take(cmd.fds_mut())`.** It reads `cmd.get_fds()`; after the take the
/// map is empty and the fd term silently evaluates false.
///
/// Pinned by `spawn_tests::routes_to_raw_backend_answers_for_executables_and_high_descriptors`,
/// which is also what makes the backend names in `tests/windows_creation_flags.rs` true for its
/// argv legs (an argv-only command reports the same `argv[0]` whichever backend spawned it).
#[cfg(windows)]
pub(crate) fn routes_to_raw_backend(cmd: &Command) -> bool {
    refused_with_elevation(cmd) || cmd.get_close_fds()
}

/// Whether `cmd` asks for what the Windows elevation refuses, so that no command with an elevation
/// report does: `executable()` (`elevated_argv`) or a descriptor >= 3 (`reject_unsupported_config`).
/// It reads `cmd.get_fds()`, as [`routes_to_raw_backend`] does: call it before the take.
#[cfg(windows)]
fn refused_with_elevation(cmd: &Command) -> bool {
    cmd.get_executable().is_some() || cmd.get_fds().any(|(slot, _)| slot.raw() >= 3)
}

/// The non-elevated spawn core: resolve stdio, wire program/args, spawn, attach,
/// read identity, adopt. Shared by the ordinary path and the elevation paths'
/// already-elevated / derived-command continuations (which must spawn without
/// re-entering the elevation branch).
///
/// Every failure says whether the program could have started; see [`SpawnFailure`]. One that
/// says so is marked as a front's when the command's report names one.
///
/// On Unix `inherited` is this process's environment as the spawn read it; the spawn reads no other.
/// On Windows `env` is the spawn's one reading, with `current_dir` completed ([`windows_raw::spawn_env`]).
pub(crate) fn spawn_unelevated(
    cmd: &mut Command,
    kill_on_drop: bool,
    policy: SpawnPolicy,
    kernel: crate::identity::SpawnKernel,
    #[cfg(unix)] inherited: Vec<(std::ffi::OsString, std::ffi::OsString)>,
    #[cfg(windows)] env: &windows_raw::SpawnEnv,
) -> Result<Child, SpawnFailure> {
    // Read now: a failed spawn's teardown needs the front before a `Child` exists.
    let elevation = cmd.elevation_report().cloned();
    let behind_front = TrackedKind::of(elevation.as_ref()).front().is_some();
    spawn_reported(
        cmd,
        kill_on_drop,
        policy,
        elevation,
        kernel,
        #[cfg(unix)]
        inherited,
        #[cfg(windows)]
        env,
        Ordinary,
    )
    .map(|(child, ())| child)
    .map_err(|failure| if behind_front { failure.behind_front() } else { failure })
}

/// Linux: [`spawn_uncommitted`] of `cmd`, which is not elevated, with its child held before its
/// `execve`. Returns the child with its hold; the child is still uncommitted.
#[cfg(target_os = "linux")]
pub(crate) fn spawn_held<K: crate::identity::Kernel + Send + 'static>(
    cmd: &mut Command,
    policy: SpawnPolicy,
    kernel: K,
) -> Result<(Child, hold::Hold), SpawnFailure> {
    assert_spawn_lock_not_held();
    debug_assert!(!cmd.get_elevate(), "a held spawn is never elevated");
    ensure_child_pairs(cmd)?;
    let kill_on_drop = cmd.get_kill_on_drop();
    let elevation = cmd.elevation_report().cloned();
    spawn_reported(
        cmd,
        kill_on_drop,
        policy,
        elevation,
        crate::identity::spawn_kernel(kernel),
        std::env::vars_os().collect(),
        fork_spawn::Held,
    )
}

/// How [`spawn_reported`] starts its child, and what it hands back beside it.
trait Start {
    /// What the spawn hands back beside its child.
    type Hold;

    /// Linux: the child waits before its `execve` until its hold is released, which only `resume`
    /// does, so a failure of the spawn after the start never ran the program.
    #[cfg(target_os = "linux")]
    const HOLDS: bool;

    /// Linux: starts the child of `program` after `steps`, cloned under `guard`, the spawn's `spawn_lock`.
    /// The child's ends of its descriptors (`steps`) are closed, and the lock released, right after the clone.
    #[cfg(target_os = "linux")]
    fn start(
        self,
        program: &program::Program,
        steps: in_child::InChild,
        kernel: crate::identity::SpawnKernel,
        on_failure: fork_spawn::OnFailure<'_>,
        guard: SpawnLockGuard,
    ) -> Result<(fork_spawn::Started, Self::Hold), SpawnFailure>;

    /// What the spawn hands back beside its child, which this platform starts in its own one way.
    #[cfg(not(target_os = "linux"))]
    fn unheld(self) -> Self::Hold;
}

/// The ordinary start, which hands back nothing beside the child.
struct Ordinary;

impl Start for Ordinary {
    type Hold = ();
    #[cfg(target_os = "linux")]
    const HOLDS: bool = false;

    #[cfg(target_os = "linux")]
    fn start(
        self,
        program: &program::Program,
        steps: in_child::InChild,
        kernel: crate::identity::SpawnKernel,
        on_failure: fork_spawn::OnFailure<'_>,
        guard: SpawnLockGuard,
    ) -> Result<(fork_spawn::Started, ()), SpawnFailure> {
        Ok((fork_spawn::start(program, steps, kernel, on_failure, guard)?, ()))
    }

    #[cfg(not(target_os = "linux"))]
    fn unheld(self) {}
}

/// [`spawn_unelevated`] for the report `elevation` the command carries, which the child's box holds,
/// started as `start` says.
fn spawn_reported<S: Start>(
    cmd: &mut Command,
    kill_on_drop: bool,
    policy: SpawnPolicy,
    elevation: Option<crate::elevation::ElevationReport>,
    kernel: crate::identity::SpawnKernel,
    #[cfg(unix)] inherited: Vec<(std::ffi::OsString, std::ffi::OsString)>,
    #[cfg(windows)] env: &windows_raw::SpawnEnv,
    start: S,
) -> Result<(Child, S::Hold), SpawnFailure> {
    #[cfg(unix)]
    let front = TrackedKind::of(elevation.as_ref()).front();
    // Read the routing rule BEFORE the take, which empties the map the rule reads. Evaluated
    // after, it would collapse to "does it have an executable()", and a high-descriptor-only
    // command would take the std path — whose fd >= 3 collection is unix-only, so the
    // descriptors would be dropped with no error and no panic.
    #[cfg(windows)]
    let to_raw_backend = routes_to_raw_backend(cmd);
    #[cfg(windows)]
    if let Some(report) = elevation.as_ref().filter(|_| refused_with_elevation(cmd)) {
        unreachable!("an elevated command with fd >= 3 or `executable()`, which elevation refuses ({report:?})");
    }
    // Taken, not borrowed, so the caller's file closes in this process once the child has its copy.
    let fds = std::mem::take(cmd.fds_mut());

    // Windows routing. The raw `CreateProcessW` backend owns the cases std cannot
    // express: an `executable()` loaded independently of argv[0], and arbitrary descriptors
    // (fd >= 3) via the MSVCRT `lpReserved2` fd-table. It handles both uncontained and
    // CONTAINED children (Job Object / TreeWalk).
    #[cfg(windows)]
    if to_raw_backend {
        // An already-elevated `close_fds()` spawn arrives here with its report.
        return windows_raw::spawn_raw(cmd, env, fds, kill_on_drop, policy, elevation, kernel)
            .map(|child| (child, start.unheld()));
    }
    #[cfg(unix)]
    let mut steps = in_child::InChild::default();
    #[cfg(unix)]
    let (env, marker_present) = child_env::child_env_of(cmd, inherited);
    #[cfg(target_os = "linux")]
    let exec = {
        // Before anything is made (stdio, a cgroup leaf), so a program that is nowhere fails the spawn
        // with nothing to tear down.
        let exec = invocation(cmd)
            .not_started()?
            .find(&env, cmd.get_on_lookup_error())
            .not_started()?;
        if let Some(dir) = &exec.cwd {
            enter_in_child(&mut steps, dir).not_started()?;
        }
        exec
    };
    #[cfg(target_os = "macos")]
    if cmd.get_close_fds() {
        steps.close_inherited(in_child::FdListing::open().map_err(Error::Io).not_started()?);
    }
    #[cfg(windows)]
    let mut std_cmd = build_std_command(cmd, env).not_started()?;

    let reserved = reserved_fds(&fds);

    // Phase 1 (before spawn): root detection + pre-spawn containment setup, whose in-child steps go
    // into `steps` (order and why: see `in_child`). On macOS's std route the hook is registered right
    // before the spawn, after the fd map's step is added.
    //
    // On macOS, `prepare` also clears FD_CLOEXEC on the marker write end for the forked
    // child only (the supervisor's own copy stays CLOEXEC — see `fdmarker::install`'s doc
    // comment). That leaves a real, bounded window — between the clear and this spawn's own
    // `exec` — where a truly concurrent, unrelated `fork()` on another thread of THIS process
    // could transiently inherit the marker fd and carry it past its own `exec`. The shared,
    // process-wide `spawn_lock` (already used to serialize against the Windows raw backend)
    // is widened on macOS to enclose `prepare` through `drop(std_cmd)` on the std route, and through
    // `clone_child`'s `drop(steps)` on the core's, closing that window against every other
    // cosca-originated spawn; `install`'s doc comment names the residual (a spawn racing this one via a
    // path outside cosca's own spawn functions) that no local code can close. It is let go in between
    // only for a spawn that has no marker.
    //
    // A start-suspended child is made by the fork-exec core (`fork_spawn::start_suspended`), which builds
    // its box from the unique id the child sends before its moved channel; any other through std, whose
    // child reports its id before `exec`.
    #[cfg(target_os = "macos")]
    let (mut prepared, pid, owned, unique, parent_ends) =
        if cmd.flags_request().suspended == Some(crate::Suspension::StartSuspended) {
            debug_assert!(elevation.is_none(), "a start-suspended spawn is never elevated");
            // Before anything is made, so a program that is nowhere fails the spawn with nothing to tear down.
            let exec = invocation(cmd)
                .not_started()?
                .find(&env, cmd.get_on_lookup_error())
                .not_started()?;
            if let Some(dir) = &exec.cwd {
                enter_in_child(&mut steps, dir).not_started()?;
            }
            let program = suspended_program(&exec, &env).not_started()?;
            let own = fork_spawn::own_id(&*kernel).not_started()?;
            let mut guard = spawn_lock();
            // Under the lock, which macOS needs to make a pipe (see `pipe::unix::child_pipe`).
            let parent_ends = resolve_into_fork(&mut steps, &fds).not_started()?;
            let mut prepared = crate::containment::prepare(
                &mut steps,
                &cmd.contain_request(),
                marker_present,
                cmd.flags_request(),
                &reserved,
                cmd.fd_marker_suppressed(),
                policy.teardown_warn_after,
                &kernel,
            )
            .not_started()?;
            if prepared.marker_failure.is_some() {
                // As on the std route: there is no marker, and every descriptor made so far is close-on-exec.
                // The start makes its kqueues and gate after this.
                drop(guard);
                prepared.warn_if_unmarked();
                guard = spawn_lock();
            }
            let (child, prepared) = fork_spawn::start_suspended(&program, steps, prepared, kernel, own, policy, guard)?;
            #[cfg(test)]
            fault::run_at(fault::SpawnPoint::BeforeAdopt, child.pid);
            (prepared, child.pid, child.owned, child.unique, parent_ends)
        } else {
            let (mut std_cmd, report) =
                build_std_command_with(cmd, &mut steps, &env, unique_report::register).not_started()?;
            let (prepared, child, unique, parent_ends) = {
                let (prepared, spawned, first, parent_ends) = {
                    let mut guard = spawn_lock();
                    // Under the lock, which macOS needs to make a pipe (see `pipe::unix::child_pipe`).
                    let parent_ends = resolve_into_std(&mut std_cmd, &mut steps, &fds).not_started()?;
                    let mut prepared = crate::containment::prepare(
                        &mut steps,
                        &cmd.contain_request(),
                        marker_present,
                        cmd.flags_request(),
                        &reserved,
                        cmd.fd_marker_suppressed(),
                        policy.teardown_warn_after,
                        &kernel,
                    )
                    .not_started()?;
                    if prepared.marker_failure.is_some() {
                        // Logged with the lock released and no child yet: the logger is the application's code, and
                        // may take the lock or panic. The lock can be let go here: there is no marker, and every
                        // descriptor made so far is close-on-exec.
                        drop(guard);
                        prepared.warn_if_unmarked();
                        guard = spawn_lock();
                    }
                    let report = report.open(&guard).not_started()?;
                    steps.register(&mut std_cmd);

                    #[allow(
                        clippy::disallowed_methods,
                        reason = "spawn_lock is held by `guard`, which lives to the end of this block"
                    )]
                    let (spawned, first) = report.run(|| std_cmd.spawn().map_err(Error::Io), |c| Some(c.id()));
                    drop(std_cmd);
                    (prepared, spawned, first, parent_ends)
                };
                // Outside the lock, which covers only the window before the ends are close-on-exec: the wait
                // for a report the first read missed has no bound.
                let unique = first.finish(&*kernel);
                // std collected the child of a spawn it failed, which never ran the program.
                let c = spawned
                    .map_err(|e| unique_report::failed_spawn_error(e, &unique))
                    .not_started()?;
                (prepared, c, unique, parent_ends)
            };
            // macOS has no handle: the unique id the child reported before `exec` is what the `OwnedChild`
            // names it by, and the identity is checked against. The report decides first: a child that died
            // before `exec` is that, whatever an attach would find of its pid.
            let pid = child.id();
            #[cfg(test)]
            fault::run_at(fault::SpawnPoint::BeforeAdopt, pid);
            let unique = match unique_report::adopted_id(unique, pid) {
                Ok(unique) => unique,
                Err(not_adopted) => return Err(abandon_unadopted(child, not_adopted, elevation, prepared, policy)),
            };
            // A refused kqueue is the one way to fail, and no box exists then ([`leave_unwatched_child`]).
            match crate::os_process::macos::child::MacosChild::new(std::sync::Arc::clone(&kernel), pid, unique) {
                Ok(os) => {
                    drop(child);
                    (
                        prepared,
                        pid,
                        OwnedChild::new(Box::new(os), elevation),
                        unique,
                        parent_ends,
                    )
                }
                Err(refusal) => {
                    return Err(leave_unwatched_child(
                        UnwatchedChild { child, pid, unique },
                        UnwatchedReport {
                            front,
                            prepared,
                            refusal,
                            late: None,
                        },
                    ))
                }
            }
        };
    // Linux clones the child with its pidfd and reads its status channel; see `fork_spawn`. The clone is
    // under `spawn_lock`, the reads are not.
    #[cfg(target_os = "linux")]
    let (mut prepared, pid, owned, parent_ends, hold) = {
        // Before `prepare`, so a refused stdio fails before containment makes a cgroup leaf.
        let parent_ends = resolve_into_fork(&mut steps, &fds).not_started()?;
        if cmd.get_close_fds() {
            // Off the numbers of the fd map, which `steps` holds by now: a hold lists through this
            // `/proc` after the map.
            let listing = in_child::FdListing::open(&*kernel, &steps.mapped_fds());
            steps.close_inherited(listing.map_err(Error::Io).not_started()?);
        }
        let contain = cmd.contain_request();
        let mut prepared = crate::containment::prepare(
            &mut steps,
            &contain,
            marker_present,
            cmd.flags_request(),
            &reserved,
            cmd.fd_marker_suppressed(),
            policy.teardown_warn_after,
            &kernel,
        )
        .not_started()?;
        // A front this host could not place after a cgroup kill is refused before it is spawned,
        // whichever check found it: the leaf's own, or the front's.
        if front.is_some() {
            if let Some(found) = prepared.unplaceable.take() {
                return Err(crate::containment::cgroup::front_refused(found)).not_started();
            }
        }
        if let Some(leaf) = prepared.cgroup_leaf.as_ref().filter(|_| front.is_some()) {
            crate::containment::cgroup::front_placement(
                &kernel,
                || leaf.id(),
                crate::containment::cgroup::TaskKind::Front,
            )
            .map_err(crate::containment::cgroup::CheckFailure::into_error)
            .not_started()?;
        }
        let program = program::Program::of(&exec, env).not_started()?;

        let guard = spawn_lock();
        let refusing_placement = prepared.refuses_failed_placement();
        let on_failure = fork_spawn::OnFailure {
            policy,
            elevation,
            placement: prepared.placement_leaf(),
            refusing_placement,
        };
        let (started, hold) = start.start(&program, steps, kernel, on_failure, guard)?;
        (prepared, started.pid, started.owned, parent_ends, hold)
    };
    #[cfg(windows)]
    let (mut prepared, child, parent_ends) = {
        // Before `prepare`, which mutates this process.
        let parent_ends = resolve_into_std(&mut std_cmd, &fds, cmd.get_new_console()).not_started()?;
        let prepared = crate::containment::prepare(
            &mut std_cmd,
            &cmd.contain_request(),
            env.reading.marker_present,
            cmd.flags_request(),
            &reserved,
            cmd.fd_marker_suppressed(),
            policy.teardown_warn_after,
            &kernel,
        )
        .not_started()?;

        // The std Child is owned here so containment can job-assign + resume it. Serialize the
        // spawn against the raw backend's inheritable-handle window via the shared spawn lock: std's
        // own handle-inheritance marking must not overlap a raw spawn on another thread.
        let c = {
            // Around the lock: it logs, and nothing may log under the lock.
            let spawned = windows_raw::without_error_box(|off| {
                let lock = spawn_lock();
                windows_raw::spawn_std(&mut std_cmd, &lock, off)
            })
            .map_err(Error::Io);
            // Classified at the SYSCALL, not around the whole spawn: an access-denied from stdio
            // resolution or the post-spawn attach has nothing to do with a breakaway request.
            let spawned =
                spawned.map_err(|e| crate::command::flags::classify_spawn_syscall_error(e, *cmd.flags_request()));
            spawned.not_started()?
        };
        (prepared, c, parent_ends)
    };
    // Phase 2 (after spawn, before adopt): attach the mechanism (job/cgroup/...).
    // `prepared` is consumed here: Linux cgroup leaf ownership moves to the tree's cgroup mechanism.
    // Linux holds the child through the box over the pidfd its clone gave it. Every arm below tears
    // down or adopts this one handle.
    // Windows holds it through std's process handle, which becomes the `OwnedChild`'s own.
    #[cfg(windows)]
    let (pid, owned) = {
        let pid = child.id();
        (
            pid,
            OwnedChild::new(
                Box::new(crate::os_process::windows::WindowsProcess::for_child(
                    kernel,
                    std::os::windows::io::OwnedHandle::from(child),
                    pid,
                )),
                elevation,
            ),
        )
    };
    #[cfg(windows)]
    let proc_handle = {
        use std::os::windows::io::AsRawHandle;
        owned.os_handle().as_raw_handle()
    };
    let front = owned.tracked_kind().front();
    // A front's leaf subtree, captured while it exists: a failure arm drops the leaf, killing it.
    #[cfg(target_os = "linux")]
    let subtree = front_subtree(front.and(prepared.cgroup_leaf.as_ref()));
    if front.is_some() {
        prepared.watch_front(pid);
    }
    // Read the identity while the child is still unreaped, and check the read against what the spawn
    // holds of the child: the box's pidfd on Linux; on macOS the identity is the child's reported unique
    // id, checked against what the pid holds now (the pid alone does not say whom it names once
    // something else has reaped the child); on Windows the process handle pins
    // the pid, so the read stands. The attach takes
    // this identity and does not re-read the root's, so a reap and reuse after the check cannot
    // make the containment name a stranger. Nothing here reaps the child, so this is also the
    // identity the adopted `OwnedChild` takes.
    #[cfg(test)]
    fault::run_at(fault::SpawnPoint::BeforeIdentity, pid);
    #[cfg(target_os = "linux")]
    let handle = crate::containment::ChildHandle {
        pid,
        pidfd: owned.os_handle(),
    };
    let (resolved, cause, mut why) = resolve_identity(
        #[cfg(any(target_os = "linux", windows))]
        owned.kernel(),
        pid,
        &owned,
        #[cfg(target_os = "macos")]
        unique,
    );
    #[cfg(windows)]
    let id = windows_identity_or_keep(pid, resolved, cause, &mut why);
    #[cfg(unix)]
    let id = match resolved {
        crate::identity::Resolved::Found(id) => Ok(id),
        // Kept with no identity; see `Child::id`.
        crate::identity::Resolved::Unknown => Err(kept_without_identity(pid, cause, &mut why)),
        // A vanish is not a refusal: the child was reaped by another party.
        other => {
            // Settle the leaf's verdict before any kill, so the kill never races its reads.
            let never_ran = settle_before_teardown(
                &mut prepared,
                #[cfg(target_os = "linux")]
                handle,
            );
            // A child the leaf's verdict says never ran its program (its hook ended it before
            // `exec`) is the attach's not-started failure, whoever reaped it: its zombie is gone,
            // but the verdict is not. So is a held child, never released.
            #[cfg(target_os = "linux")]
            if never_ran.is_some() || S::HOLDS {
                let error = match never_ran {
                    Some(failure) => failure.cause,
                    None => spawn_identity_error(other, cause),
                };
                drop(prepared);
                let torn = held_teardown::tear_down_unexecuted(owned, None, policy, &mut why);
                return Err(failure::failed_attach(true, error, None, None, torn));
            }
            // Only Linux's verdict says so.
            #[cfg(not(target_os = "linux"))]
            let _ = never_ran;
            // Linux, where `PIDFD_SIGNAL_PROCESS_GROUP` is not answered as a kernel without it (before 6.9,
            // or a filter on this thread): the group the root may have left members in, whoever reaped the root.
            #[cfg(target_os = "linux")]
            let group_kill_failure = if front.is_none() {
                kill_group_before_teardown(&prepared, handle, &mut why)
            } else {
                None
            };
            // A front's containment goes first: a cgroup leaf's drop kills it, so the teardown below
            // waits for a contained front that kill reached, and says what became of it.
            #[cfg(target_os = "linux")]
            if front.is_some() {
                drop(prepared);
            }
            #[cfg(target_os = "macos")]
            if front.is_none() {
                note_group_left_running(&prepared, pid, &mut why);
            }
            let error = spawn_identity_error(other, cause);
            // A child the teardown could not end comes back in the error.
            let (
                detail,
                Torn {
                    fate: child_fate,
                    unreaped,
                    cleanup,
                },
            ) = held_teardown::tear_down_held(
                owned,
                held_teardown::HeldTeardown {
                    id: None,
                    #[cfg(target_os = "linux")]
                    reach: subtree.as_ref().map(|subtree| subtree as &dyn Reach),
                    #[cfg(target_os = "macos")]
                    reach: None,
                    disposition: crate::child::owned::teardown::Disposition::HandBack,
                    policy,
                },
                &mut why,
            );
            let failure = SpawnFailure::started(error, child_fate, unreaped).with_detail(detail);
            // The group's refused kill came before the teardown's failures.
            #[cfg(target_os = "linux")]
            let failure = failure.with_cleanup(group_kill_failure);
            return Err(failure.with_cleanup(cleanup));
        }
    };
    #[cfg(test)]
    fault::run_at(fault::SpawnPoint::BeforeAttach, pid);
    // What the attach did not consume of the identity read: what the child becomes, and what the
    // failure arms tear down by.
    let id_read = id.as_ref().ok().copied();
    let attachment = match attach_or_fault(
        #[cfg(unix)]
        pid,
        id,
        #[cfg(target_os = "linux")]
        handle,
        #[cfg(windows)]
        proc_handle,
        prepared,
    ) {
        Ok(v) => v,
        Err(failure) => {
            log::debug!("attach failed: {report}", report = crate::error::Report(&failure.cause));
            #[cfg(target_os = "linux")]
            let failure = if S::HOLDS {
                unreleased(failure, &mut why)
            } else {
                failure
            };
            // Kill + reap, since a dropped handle neither kills nor reaps. A front is the exception:
            // it is sent nothing (on Linux a failed attach has dropped the containment, a cgroup
            // leaf's drop kills it, and the front is waited for): `tear_down_held`.
            #[cfg(target_os = "macos")]
            if id_read.is_some() {
                assert_attach_cannot_fail(&failure.cause);
            }
            #[cfg(unix)]
            return Err(held_teardown::tear_down_after_failed_attach(
                owned,
                id_read,
                failure,
                policy,
                &mut why,
                |owned, why| {
                    held_teardown::tear_down_held(
                        owned,
                        held_teardown::HeldTeardown {
                            id: id_read,
                            #[cfg(target_os = "linux")]
                            reach: subtree.as_ref().map(|subtree| subtree as &dyn Reach),
                            #[cfg(target_os = "macos")]
                            reach: None,
                            disposition: crate::child::owned::teardown::Disposition::HandBack,
                            policy,
                        },
                        why,
                    )
                },
            ));
            #[cfg(windows)]
            return Err(held_teardown::tear_down_after_failed_windows_attach(
                owned, id_read, failure, policy, &mut why,
            ));
        }
    };
    let child = Child::from_parts(
        owned,
        id_read,
        parent_ends,
        kill_on_drop,
        attachment,
        policy,
        cmd.stop_action(),
        #[cfg(windows)]
        cmd.ctrl_proxy_setting(),
    );
    #[cfg(not(target_os = "linux"))]
    let hold = start.unheld();
    Ok((child, hold))
}

/// Linux: the attach `failure` of a held child, which was never released, so never ran: not started.
/// A not-started failure carries no cleanup: each failure of the attach's cleanup is owed to `why`, so
/// the spawn's one warn says it.
#[cfg(target_os = "linux")]
fn unreleased(
    failure: crate::containment::dispatch::AttachFailure,
    why: &mut Diagnosis,
) -> crate::containment::dispatch::AttachFailure {
    for failed in failure.cleanup.iter().flat_map(|failures| failures.iter()) {
        why.add(format_args!(
            "the attach's cleanup failed: {report}",
            report = crate::error::Report(failed.as_ref())
        ));
    }
    crate::containment::dispatch::AttachFailure {
        not_started: true,
        cleanup: None,
        ..failure
    }
}

/// macOS: an attach given a verified identity reads nothing, so it cannot fail.
#[cfg(target_os = "macos")]
pub(crate) fn assert_attach_cannot_fail(error: &Error) {
    #[cfg(test)]
    debug_assert!(
        fault::force_attach_failure(),
        "a macOS attach cannot fail: {}",
        crate::error::Report(error)
    );
    #[cfg(not(test))]
    debug_assert!(false, "a macOS attach cannot fail: {}", crate::error::Report(error));
    let _ = error;
}

/// The one `warn` of a spawn teardown whose wait for the child it killed has passed `after`; the
/// wait goes on.
pub(crate) fn warn_still_waiting(pid: Option<u32>, after: std::time::Duration) {
    let who = pid.map_or_else(
        || "the spawned child (pid unknown)".to_owned(),
        |pid| format!("child {pid}"),
    );
    #[cfg(unix)]
    log::warn!(
        "{who} is not reapable {after:?} after its kill (it is still running, or a tracer holds its exit); still waiting for it to exit"
    );
    #[cfg(windows)]
    log::warn!("{who} has not exited {after:?} after its kill was requested; still waiting for it to exit");
}

/// macOS: `child` could not be adopted, and the spawn fails with `not_adopted.error`. A child that
/// died before `exec` is only a corpse nothing collects, and the program did not start. A child
/// whose id came late may have started the program: it is torn down through a box of its own, with
/// its tree through `prepared` ([`late_child::abandon_late_child`]). A child with no id at all
/// cannot have a box (`MacosChild` is built from the id), so it is left as
/// [`leave_child_without_id`] leaves it, its tree not swept.
#[cfg(target_os = "macos")]
fn abandon_unadopted(
    child: std::process::Child,
    not_adopted: unique_report::NotAdopted,
    elevation: Option<crate::elevation::ElevationReport>,
    prepared: crate::containment::Prepared,
    policy: SpawnPolicy,
) -> SpawnFailure {
    use unique_report::Unadoptable;

    let front = TrackedKind::of(elevation.as_ref()).front();
    let pid = child.id();
    let error = not_adopted.error;
    let left = match (not_adopted.why, front) {
        (Unadoptable::Late(unique), _) => {
            return late_child::abandon_late_child(child, unique, error, elevation, prepared, policy);
        }
        (Unadoptable::DiedBeforeExec, _) => Unidentified::NeverStarted,
        (Unadoptable::Unverified, Some(front)) => Unidentified::BehindFront(front),
        (Unadoptable::Unverified, None) => Unidentified::MayHaveStarted { holders: None },
    };
    // Dropping the `std` `Child` closes our pipe ends only.
    drop(child);
    leave_child_without_id(pid, error, left, policy)
}

/// macOS: what is known of a child that [`leave_child_without_id`] gives up.
#[cfg(target_os = "macos")]
#[allow(
    clippy::large_enum_variant,
    reason = "made once, at the end of a failed spawn, and never stored"
)]
enum Unidentified {
    /// Its program did not start.
    NeverStarted,
    /// It is this elevation front, which is sent nothing, and may have started its program.
    BehindFront(crate::elevation::front::Front),
    /// It may have started its program. `holders` is its marker's tree
    /// ([`Prepared::marker_holders`](crate::containment::Prepared::marker_holders)), if one is to be swept.
    MayHaveStarted { holders: Option<crate::containment::Tree> },
}

/// macOS: gives up the child `pid`, whose unique id never reached this process (its report is not one, or
/// never came), so nothing shows its pid still names it and no `MacosChild` can be built: it is not
/// signalled or waited on by pid, and is left unreaped. The holders `left` names are swept once and waited
/// for, with `policy`'s threshold for the wait's warn. One warn, said last, names the pid and what the
/// sweep did.
///
/// A child that never started its program fails the spawn `NotStarted` with `error`. Any other may have
/// started it, and its fate is `Killed` only when the sweep's kill and wait succeeded with the child
/// among the holders it reached; a failure of either is in the failure's `cleanup`.
#[cfg(target_os = "macos")]
fn leave_child_without_id(pid: u32, error: Error, left: Unidentified, policy: SpawnPolicy) -> SpawnFailure {
    let (front, holders) = match left {
        Unidentified::NeverStarted => {
            log::warn!(
                "child {pid} died before exec; nothing is signalled or waited on by pid, so its status is not \
                 collected"
            );
            return SpawnFailure::NotStarted(error);
        }
        Unidentified::BehindFront(front) => (Some(front), None),
        Unidentified::MayHaveStarted { holders } => (None, holders),
    };
    #[cfg(test)]
    fault::capture(ProcessId::of(pid));
    let swept = holders
        .as_ref()
        .map(|holders| sweep_marker_holders(holders, pid, policy, || ()));
    let (fate, tree, left) = match swept {
        None => (
            ChildFate::Running { id: None },
            ", and it may still be running; its tree, if it started one, was not killed".to_owned(),
            None,
        ),
        Some(MarkerSweep {
            answer,
            waited,
            among,
            between: (),
        }) => {
            let mut tree = format!("; {}", holders_swept(answer.as_ref().err()));
            if let Err(waited) = &waited {
                tree.push_str(&format!(
                    "; their exit could not all be seen ({})",
                    crate::error::Report(waited)
                ));
            }
            let fate = if answer.is_ok() && waited.is_ok() && among {
                ChildFate::Killed
            } else {
                if answer.is_ok() && !among {
                    tree.push_str("; the child was not found among its marker's holders");
                }
                tree.push_str(", and it may still be running");
                ChildFate::Running { id: None }
            };
            let left = [answer.err(), waited.err()].into_iter().flatten().map(Arc::new);
            (fate, tree, Failures::collect(left))
        }
    };
    log::warn!(
        "child {pid} cannot be shown to be ours: its unique id never reached this process ({}); leaving it \
         unreaped, with nothing signalled or waited on by pid{tree}",
        crate::error::Report(&error)
    );
    SpawnFailure::started(error, fate, None)
        .with_detail(FrontFate::LeftUnreaped.detail(front, Some(pid)))
        .with_cleanup(left)
}

/// macOS: what [`sweep_marker_holders`] did.
#[cfg(target_os = "macos")]
struct MarkerSweep<R> {
    /// The kill's answer.
    answer: Result<(), Error>,
    /// The wait's, for the holders it killed.
    waited: Result<(), Error>,
    /// Whether the child was among the holders the kill reached.
    among: bool,
    /// What the caller's step between the two returned.
    between: R,
}

/// macOS: kills the holders of the marker of the unreaped child `pid` (`holders`, a
/// [`Prepared::marker_holders`](crate::containment::Prepared::marker_holders)), runs `between`, and waits for
/// the holders to exit, with `policy`'s threshold for the wait's warn.
///
/// A caller that ends the child itself does so in `between`: the wait makes a kqueue per member still there,
/// and a reaped child needs none.
#[cfg(target_os = "macos")]
fn sweep_marker_holders<R>(
    holders: &crate::containment::Tree,
    pid: u32,
    policy: SpawnPolicy,
    between: impl FnOnce() -> R,
) -> MarkerSweep<R> {
    use crate::containment::{Call, KillTree};

    let killed = holders.kill(
        None,
        Call {
            walk: None,
            walk_follows: &|| false,
        },
        KillTree::Waiting,
    );
    debug_assert!(killed.skipped.is_none(), "a marker with no root skips no root");
    // While the child is unreaped, so that its pid names it.
    let among = killed.wait.members().iter().any(|id| id.pid() == pid);
    let between = between();
    MarkerSweep {
        answer: killed.answer,
        waited: wait_for_killed_holders(killed.wait, pid, policy),
        among,
        between,
    }
}

/// macOS: the wait for the holders a sweep of child `pid`'s marker killed. Past `policy`'s threshold
/// it warns once ([`warn_sweep_still_waiting`]) and goes on waiting, unbounded.
#[cfg(target_os = "macos")]
fn wait_for_killed_holders(wait: crate::containment::KillWait<'_>, pid: u32, policy: SpawnPolicy) -> Result<(), Error> {
    crate::wait::teardown_warn::wait_warning(
        wait,
        crate::wait::teardown_warn::Due::in_(policy.teardown_warn_after),
        |wait, until| wait.members_exited_by(until),
        |after| warn_sweep_still_waiting(pid, after),
        |wait| wait.wait(None),
    )
}

/// macOS: the one `warn` of [`wait_for_killed_holders`] past `after`; the wait goes on.
#[cfg(target_os = "macos")]
fn warn_sweep_still_waiting(pid: u32, after: std::time::Duration) {
    log::warn!(
        "the killed holders of child {pid}'s marker have not all exited {after:?} after their kill; still \
         waiting for them to exit"
    );
}

/// macOS: what a sweep of a child's marker holders did, as its warn says it: `failed` is the sweep's
/// error, `None` when it killed every holder.
#[cfg(target_os = "macos")]
fn holders_swept(failed: Option<&Error>) -> String {
    match failed {
        None => "its marker's holders were killed, and the rest of its tree (its process group, the processes \
                 its pid parents) was not"
            .to_owned(),
        Some(left) => format!(
            "its marker's holders were not all killed ({}), and the rest of its tree was not",
            crate::error::Report(left)
        ),
    }
}

/// macOS: the child [`leave_unwatched_child`] leaves: the `std` handle, its pid and the unique id it
/// reported.
#[cfg(target_os = "macos")]
struct UnwatchedChild {
    child: std::process::Child,
    pid: u32,
    unique: u64,
}

/// macOS: what [`leave_unwatched_child`]'s failure reports of the child's tree and of both refusals.
/// `refusal` is the spawn's error unless the id came `late`, when it goes in the failure's `cleanup`.
#[cfg(target_os = "macos")]
struct UnwatchedReport {
    front: Option<crate::elevation::front::Front>,
    prepared: crate::containment::Prepared,
    refusal: Error,
    late: Option<Error>,
}

/// macOS: abandon a child `MacosChild::new` refused (its kqueue, `EMFILE` and the like). It is a
/// stated limit: the child is sent `SIGKILL` through its unique id (an elevation front is sent
/// nothing), its marker's holders are swept, and it is never waited on, so it stays a zombie until this
/// process exits.
#[cfg(target_os = "macos")]
fn leave_unwatched_child(unwatched: UnwatchedChild, report: UnwatchedReport) -> SpawnFailure {
    let UnwatchedChild { child, pid, unique } = unwatched;
    let UnwatchedReport {
        front,
        prepared,
        refusal,
        late,
    } = report;
    let (fate, said, killing) = unwatched_child_fate(&*prepared.kernel, pid, unique, front.is_some());
    // The containment is no front's to kill: its marker closes with it.
    let holders = if front.is_some() {
        None
    } else {
        prepared.marker_holders()
    };
    let swept = holders.map(|tree| tree.send_kill(None).into_result().or_else(|left| left.unsettled(true)));
    let tree = match &swept {
        None => "its tree was not killed".to_owned(),
        Some(swept) => holders_swept(swept.as_ref().err()),
    };
    let lead = if late.is_some() {
        format!("child {pid} {}, and its exit could not be watched", late_child::LATE)
    } else {
        format!("child {pid}'s exit could not be watched")
    };
    log::warn!(
        "{lead} ({}), so it has no handle and {tree}: {said}; it is not waited for or reaped, so \
         it stays a zombie once it exits",
        crate::error::Report(&refusal)
    );
    drop(child);
    let (cause, refused) = match late {
        Some(late) => (late, Failures::collect([Arc::new(refusal)])),
        None => (refusal, None),
    };
    let left = Failures::collect(swept.and_then(Result::err).map(Arc::new));
    SpawnFailure::started(cause, fate, None)
        .with_detail(FrontFate::LeftUnreaped.detail(front, Some(pid)))
        .with_cleanup(refused)
        .with_cleanup(killing)
        .with_cleanup(left)
}

/// What [`leave_unwatched_child`] does to the child `pid`, whose unique id is `unique`: the fate it
/// answers, the clause that says it, and what failed (a refused kill). Nothing is sent to a `front`.
#[cfg(target_os = "macos")]
fn unwatched_child_fate(
    kernel: &dyn crate::identity::Kernel,
    pid: u32,
    unique: u64,
    front: bool,
) -> (ChildFate, String, Option<Failures>) {
    use crate::signal::{via_audit_token, Sent, Sig};

    if front {
        return (
            ChildFate::Running { id: None },
            "it is an elevation front, so nothing was sent to it".to_owned(),
            None,
        );
    }
    match via_audit_token(kernel, pid, unique, Sig::Kill) {
        Ok(Sent::Delivered | Sent::Exited) => (
            ChildFate::Killed,
            "it was sent SIGKILL, or its exit had begun when the send was made".to_owned(),
            None,
        ),
        Ok(Sent::Gone) => (
            ChildFate::Gone,
            "it was gone, or its pid names another process, so nothing was sent".to_owned(),
            None,
        ),
        Err(kill) => (
            ChildFate::Running { id: None },
            format!("it could not be killed ({})", crate::error::Report(&kill)),
            Failures::collect([Error::io_cause(crate::error::io_context("killing the child", kill))]),
        ),
    }
}

/// Takes the lock every cosca spawn takes, so that a program this process starts without cosca does not
/// inherit a cosca spawn's descriptors or handles.
///
/// A spawn through cosca takes it itself. Take it around a start made any other way
/// (`std::process::Command`, a C library), and drop it once the program has started:
///
/// ```no_run
/// use std::process::{Command, Stdio};
///
/// # fn main() -> std::io::Result<()> {
/// let child = {
///     let _guard = cosca::spawn_lock();
///     Command::new("git").arg("--version").stdout(Stdio::piped()).spawn()?
/// };
/// let output = child.wait_with_output()?;
/// # drop(output);
/// # Ok(())
/// # }
/// ```
///
/// Call `spawn` under it, not `output` or `status`: those wait for the program to exit, and every cosca
/// spawn in the process would wait too.
///
/// # What it prevents
///
/// - **macOS:** a new descriptor is inheritable until a second call marks it close-on-exec. A program
///   started in between keeps it. With a pipe of a child's stdio, the pipe does not close until that
///   program exits, so [`Command::output`] can hang. With the marker of a contained child
///   ([`Containment::FdMarker`](crate::Containment::FdMarker)), the program counts as part of the child's
///   tree, and is killed with it.
/// - **Windows:** the child's pipe ends are inheritable while the child is created. A program started then
///   by a `CreateProcessW` with `bInheritHandles` TRUE and no handle list keeps them, and the pipe does not
///   close until it exits.
/// - **Linux:** nothing. cosca's descriptors are close-on-exec from the moment they exist, so a program
///   started there needs no guard. Do not rely on the guard to hold off a cosca spawn on Linux.
///
/// On macOS and Windows it works the other way too: a descriptor or handle of your own that is inheritable
/// only while you hold the guard is not inherited by a child cosca starts.
///
/// # What it does not prevent
///
/// - Only starts made under the guard are covered. A library that starts programs on its own is not.
/// - A cosca spawn on another thread may be unfinished while you hold the guard. The guard says only that
///   none is at a point where a program started now could inherit its descriptors or handles.
/// - A `fork` that never calls `exec` has a copy of every open descriptor, with the guard or without.
/// - The lock belongs to one copy of cosca. Two incompatible versions in one program have two locks.
///
/// # Waiting
///
/// This blocks while a spawn on another thread holds the lock, which can last until that spawn's child has
/// reached its `exec`. While you hold the guard, every cosca spawn in the process may wait for you, so do
/// not wait for anything under it, above all not for a thread that spawns through cosca.
///
/// In async code, take the guard and start the program in one `tokio::task::spawn_blocking` closure, and do
/// not hold the guard across an `.await`.
///
/// # Panics
///
/// Panics if this thread already holds the guard. So does every cosca spawn on a thread that holds it, and on
/// Windows a stop that sends its console event through the proxy, whether or not the child still runs (see
/// [`stop::default`](crate::stop::default)).
///
/// cosca writes no log message while a spawn of its own holds the lock, so a logger may take the guard or
/// start a program, unless the thread that logs holds the guard already. The global allocator and, on
/// macOS, `pthread_atfork` handlers do run while a cosca spawn holds it: they must do neither.
pub fn spawn_lock() -> SpawnLockGuard {
    acquire_spawn_lock(|| {
        #[cfg(all(test, target_os = "macos"))]
        fault::spawn_lock_contended();
    })
}

// Nothing in cosca logs under this lock: a logger is the application's code, and may take it.
static SPAWN_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Holds [`spawn_lock`]'s lock until dropped. Not `Send`: it is dropped on the thread that took it.
#[derive(Debug)]
#[must_use = "if unused the spawn lock is released immediately; bind the guard for the whole window"]
pub struct SpawnLockGuard {
    _guard: std::sync::MutexGuard<'static, ()>,
}

thread_local! {
    /// Whether THIS thread holds `SPAWN_MUTEX`; set and cleared only by [`SpawnLockGuard`].
    /// `const`-initialized with no destructor, so reading it in a forked child is safe.
    static SPAWN_LOCK_HELD_BY_THIS_THREAD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

impl Drop for SpawnLockGuard {
    fn drop(&mut self) {
        SPAWN_LOCK_HELD_BY_THIS_THREAD.with(|f| f.set(false));
    }
}

/// Panics if this thread holds [`spawn_lock`]'s guard. Called where a spawn starts, before it changes
/// anything, and on tokio before the hop: the pool thread would wait for a guard this thread holds.
#[track_caller]
pub(crate) fn assert_spawn_lock_not_held() {
    assert!(
        !spawn_lock_held_by_this_thread(),
        "spawn_lock re-entered: this thread holds the guard of cosca::spawn_lock(), which is not reentrant \
         and which every cosca spawn takes itself; drop the guard first"
    );
}

/// Takes `SPAWN_MUTEX`. `on_contended` runs first if it is already held, before this blocks.
fn acquire_spawn_lock(on_contended: impl FnOnce()) -> SpawnLockGuard {
    assert_spawn_lock_not_held();
    let guard = match SPAWN_MUTEX.try_lock() {
        Ok(guard) => guard,
        Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
        Err(std::sync::TryLockError::WouldBlock) => {
            on_contended();
            SPAWN_MUTEX.lock().unwrap_or_else(|e| e.into_inner())
        }
    };
    SPAWN_LOCK_HELD_BY_THIS_THREAD.with(|f| f.set(true));
    SpawnLockGuard { _guard: guard }
}

/// Like [`spawn_lock`], but `on_contended` runs first if the lock is already held, before this
/// blocks on it.
#[cfg(all(target_os = "linux", test))]
pub(crate) fn spawn_lock_tracked(on_contended: impl FnOnce()) -> SpawnLockGuard {
    acquire_spawn_lock(on_contended)
}

/// Whether THIS thread currently holds `spawn_lock`'s mutex.
pub(crate) fn spawn_lock_held_by_this_thread() -> bool {
    SPAWN_LOCK_HELD_BY_THIS_THREAD.with(|f| f.get())
}

#[cfg(windows)]
pub(crate) fn build_std_command(cmd: &Command, env: &windows_raw::SpawnEnv) -> Result<std::process::Command, Error> {
    build_std_command_with(cmd, env, |_| ()).map(|(std_cmd, ())| std_cmd)
}

/// `build_std_command`, running `first` on the command before anything else is set on it, so a
/// hook `first` registers runs first in the child. Returns what `first` returned. On Unix this
/// registers no hook: the child's own steps go into `steps`, for the caller to register last; `env` is
/// the child's environment (`child_env::child_env_of`). On Windows `env` is the spawn's one reading
/// of this process's environment, which gives the command the child's
/// (`SpawnEnv::apply_to_std`) and its directory, `current_dir` completed.
#[cfg(not(target_os = "linux"))]
pub(crate) fn build_std_command_with<R>(
    cmd: &Command,
    #[cfg(unix)] steps: &mut in_child::InChild,
    #[cfg(unix)] env: &[(std::ffi::OsString, std::ffi::OsString)],
    #[cfg(windows)] env: &windows_raw::SpawnEnv,
    first: impl FnOnce(&mut std::process::Command) -> R,
) -> Result<(std::process::Command, R), Error> {
    let invocation = invocation(cmd)?;
    // Found here, in the parent, over the `PATH` the child will have.
    #[cfg(unix)]
    let invocation = invocation.find(env, cmd.get_on_lookup_error())?;
    // As on the raw backend, a program refused on its shape is named before a refused directory.
    #[cfg(windows)]
    if let Some(refused) = crate::lookup::refusal(&invocation.program, true) {
        return Err(refused);
    }
    let cwd = cwd_for(&invocation, env)?;
    #[cfg(unix)]
    let env = child_env::one_per_name(env);
    let mut std_cmd = invocation.std_command();
    // std is handed the whole environment, so it reads none of this process's at the spawn.
    #[cfg(unix)]
    {
        std_cmd.env_clear();
        std_cmd.envs(env);
    }
    #[cfg(windows)]
    env.apply_to_std(&mut std_cmd);
    let first = first(&mut std_cmd);
    match cwd {
        #[cfg(unix)]
        Some(dir) if invocation.enter => enter_in_child(steps, dir)?,
        Some(dir) => {
            std_cmd.current_dir(dir);
        }
        None => {}
    }
    Ok((std_cmd, first))
}

/// macOS: the start-suspended program of `exec`, with the environment `env` names, one entry per name, as
/// every macOS child gets it ([`child_env::one_per_name`]).
#[cfg(target_os = "macos")]
pub(crate) fn suspended_program(
    exec: &program::Exec,
    env: &[(std::ffi::OsString, std::ffi::OsString)],
) -> Result<program::Program, Error> {
    let env = child_env::one_per_name(env);
    program::Program::of(
        exec,
        env.iter().map(|(&key, &value)| (key.to_owned(), value.to_owned())),
    )?
    .start_suspended()
}

/// The directory the std route runs the child in: the invocation's.
#[cfg(target_os = "macos")]
fn cwd_for<'a>(
    invocation: &'a Invocation,
    _env: &[(std::ffi::OsString, std::ffi::OsString)],
) -> Result<Option<&'a std::path::Path>, Error> {
    Ok(invocation.cwd.as_deref())
}

/// The directory the std route runs the child in: `current_dir` as the spawn completed it before its
/// routes split.
#[cfg(windows)]
fn cwd_for<'a>(invocation: &Invocation, env: &'a windows_raw::SpawnEnv) -> Result<Option<&'a std::path::Path>, Error> {
    let dir = env.dir()?;
    debug_assert_eq!(
        dir.is_some(),
        invocation.cwd.is_some(),
        "the spawn's reading is of this command"
    );
    Ok(dir.map(|done| done.path.as_path()))
}

/// `chdir` to `dir` in the child, after std's own setup and just before its `execvp`, so a
/// relative program is read against the directory the child runs in, both relative to the cwd it
/// inherited (see `crate::lookup::exact::anchor_posix`).
///
/// This is what std's `current_dir` would mostly do already, and it is done here because std does
/// not promise it: "If the program path is relative (e.g., `"./script.sh"`), it's ambiguous
/// whether it should be interpreted relative to the parent's working directory or relative to
/// `current_dir`. The behavior in this case is platform specific and unstable". std 1.97.1 happens
/// to read it against the new directory on both of its paths — fork/exec (which it takes on
/// Apple for this case) and glibc's `posix_spawn` with `addchdir` — but either could change. std
/// documents `pre_exec` hooks as running in the child just before the exec, so the ordering is
/// pinned. The cost is that a hook rules out `posix_spawn`, for these commands only.
#[cfg(unix)]
fn enter_in_child(steps: &mut in_child::InChild, dir: &std::path::Path) -> Result<(), Error> {
    use std::os::unix::ffi::OsStrExt;
    let dir = std::ffi::CString::new(dir.as_os_str().as_bytes()).map_err(|_| {
        Error::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "current_dir() contains an embedded NUL",
        ))
    })?;
    steps.enter(dir);
    Ok(())
}

/// The program to load and the directory to run it in.
struct Resolved {
    program: std::ffi::OsString,
    /// The directory to run it in, as the platform's [`cwd_for`] reads it.
    cwd: Option<std::path::PathBuf>,
    /// The child enters `cwd` itself; see `crate::lookup::exact::Anchored::enter`.
    #[cfg(unix)]
    enter: bool,
    /// The program is a name to search for ([`Invocation::find`]); `false` for an `Exact` one.
    #[cfg(unix)]
    searched: bool,
}

// Pick the executable file to load (`executable` overrides argv[0]/first-token). On POSIX an
// `Exact` program arrives in a form no exec searches (see `crate::lookup::exact::anchor_posix`);
// on Windows a set executable never reaches this std path, routing to the raw backend instead.
fn resolve_program(cmd: &Command, fallback: std::ffi::OsString) -> Result<Resolved, Error> {
    let as_given = |exe: Option<&std::path::Path>| Resolved {
        program: exe.map_or(fallback, |p| p.as_os_str().to_os_string()),
        cwd: cmd.get_current_dir().map(std::path::Path::to_path_buf),
        #[cfg(unix)]
        enter: false,
        #[cfg(unix)]
        searched: true,
    };
    #[cfg(unix)]
    if let Some(ExecutableSpec::Exact(p)) = cmd.get_executable() {
        let a = crate::lookup::exact::anchor_posix(p.as_os_str(), cmd.get_current_dir())?;
        return Ok(Resolved {
            program: a.program.into_os_string(),
            cwd: a.cwd,
            enter: a.enter,
            searched: false,
        });
    }
    Ok(as_given(cmd.get_executable().map(ExecutableSpec::path)))
}

// Program + the trailing args (argv mode). `executable` overrides the loaded file; argv[0] is the
// conventional program name otherwise — POSIX argv[0] preservation happens at the caller (see
// build_std_command). On Windows a set `executable` never reaches this std path — it routes to
// the raw `CreateProcessW` backend, which preserves argv[0] independently of the loaded image.
fn resolve_program_argv<'a>(
    cmd: &'a Command,
    argv: &'a [std::ffi::OsString],
) -> Result<(Resolved, &'a [std::ffi::OsString]), Error> {
    if argv.is_empty() && cmd.get_executable().is_none() {
        return Err(Error::Io(std::io::Error::other("empty argv")));
    }
    let fallback = if argv.is_empty() {
        std::ffi::OsString::new()
    } else {
        argv[0].clone()
    };
    let program = resolve_program(cmd, fallback)?;
    let rest = if argv.is_empty() { argv } else { &argv[1..] };
    Ok((program, rest))
}

/// What a command runs, resolved the way every spawn through the platform's own launcher needs it: the
/// program to load, the directory to run it in, and the arguments. Made only by [`invocation`].
pub(crate) struct Invocation {
    program: std::ffi::OsString,
    /// POSIX: `argv[0]`, when `executable()` overrides the loaded file: the user's own name for the
    /// program, which the loaded path would otherwise replace. `None`: `argv[0]` is `program`.
    #[cfg(unix)]
    arg0: Option<std::ffi::OsString>,
    /// The arguments after `argv[0]`.
    args: Vec<std::ffi::OsString>,
    /// Windows: the command line after its first token, which std appends as it is.
    #[cfg(windows)]
    raw_args: Option<std::ffi::OsString>,
    /// The directory to run in; see `Resolved::cwd`.
    cwd: Option<std::path::PathBuf>,
    /// The child enters `cwd` itself; see `crate::lookup::exact::Anchored::enter`.
    #[cfg(unix)]
    #[cfg_attr(
        target_os = "linux",
        allow(dead_code, reason = "the Linux child enters every directory itself, asked or not")
    )]
    enter: bool,
    /// POSIX: `program` is a name for [`find`](Invocation::find) to search for; `false` for one the
    /// caller named exactly (`raw_executable`), which is launched as it is.
    #[cfg(unix)]
    searched: bool,
}

impl Invocation {
    /// POSIX: the child's argv: `arg0`, else the program, then the arguments.
    #[cfg(unix)]
    pub(crate) fn argv(&self) -> Vec<&std::ffi::OsStr> {
        let arg0 = self.arg0.as_deref().unwrap_or(self.program.as_os_str());
        std::iter::once(arg0)
            .chain(self.args.iter().map(std::ffi::OsString::as_os_str))
            .collect()
    }

    /// Windows: the `std::process::Command` of this invocation, with no environment, directory or stdio
    /// set. (macOS: `program::Exec::std_command`.)
    #[cfg(windows)]
    fn std_command(&self) -> std::process::Command {
        let mut c = std::process::Command::new(&self.program);
        c.args(&self.args);
        if let Some(raw) = &self.raw_args {
            use std::os::windows::process::CommandExt;
            c.raw_arg(raw); // args only — program is prepended by std
        }
        c
    }
}

/// What `cmd` runs. Rejects .bat/.cmd (BatBadBut) on Windows, and an interior NUL everywhere: this is the
/// std backend's only NUL check, and the default Windows path. Judged on the token WE resolved, not on
/// `std_cmd.get_program()`: std's Unix constructor swaps a NUL-bearing program for a
/// `<string-with-nul>` sentinel, so reading it back would hide the exact token the gate exists to judge
/// (and would make this verdict differ by platform for reasons unrelated to Windows).
pub(crate) fn invocation(cmd: &Command) -> Result<Invocation, Error> {
    let invocation = match cmd.get_arguments() {
        Arguments::Empty => return Err(Error::Io(std::io::Error::other("no program specified"))),
        Arguments::Argv(argv) => {
            let (
                Resolved {
                    program,
                    cwd,
                    #[cfg(unix)]
                    enter,
                    #[cfg(unix)]
                    searched,
                },
                rest,
            ) = resolve_program_argv(cmd, argv)?;
            Invocation {
                program,
                #[cfg(unix)]
                arg0: cmd.get_executable().map(|exe| {
                    argv.first()
                        .map_or(exe.path().as_os_str(), std::ffi::OsString::as_os_str)
                        .to_owned()
                }),
                args: rest.to_vec(),
                #[cfg(windows)]
                raw_args: None,
                cwd,
                #[cfg(unix)]
                enter,
                #[cfg(unix)]
                searched,
            }
        }
        Arguments::CommandLine(line) => invocation_of_commandline(cmd, line)?,
    };
    reject_batch_path(std::path::Path::new(&invocation.program))?;
    Ok(invocation)
}

#[cfg(unix)]
fn invocation_of_commandline(cmd: &Command, line: &std::ffi::OsStr) -> Result<Invocation, Error> {
    use std::ffi::OsString;
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    let words = crate::quote::posix::split(line.as_bytes())?;
    // `OsStringExt::from_vec` already yields an OsString; do NOT wrap it in
    // `OsString::from(..)` (that is redundant and fails type inference).
    let mut argv: Vec<OsString> = words.into_iter().map(OsString::from_vec).collect();
    if argv.is_empty() {
        return Err(Error::Io(std::io::Error::other("empty command line")));
    }
    let Resolved {
        program,
        cwd,
        enter,
        searched,
    } = resolve_program(cmd, argv[0].clone())?;
    // When executable() overrides the loaded file, argv[0] from the command
    // line is the user's intended name.
    let arg0 = cmd.get_executable().map(|_| argv[0].clone());
    let args = argv.split_off(1);
    Ok(Invocation {
        program,
        arg0,
        args,
        cwd,
        enter,
        searched,
    })
}

#[cfg(windows)]
fn invocation_of_commandline(cmd: &Command, line: &std::ffi::OsStr) -> Result<Invocation, Error> {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    // Windows is command-line-native. CRITICAL: std::process always PREPENDS a
    // quoted form of the program to lpCommandLine and then appends raw_arg. So
    // raw_arg must be the ARGS portion only (the line MINUS its first token);
    // passing the whole line would duplicate the program token in the child's
    // argv. We split the first token off with first_token_and_rest_wide.
    //
    // This std path is only reached for a commandline() WITHOUT executable(): a set
    // executable() routes to the raw `CreateProcessW` backend (which sets
    // lpApplicationName independently of lpCommandLine) before `build_std_command`
    // is ever called, on both the sync and async spawn paths.
    let wide: Vec<u16> = line.encode_wide().collect();
    let (first, rest) = crate::quote::windows::first_token_and_rest_wide(&wide)
        .ok_or_else(|| Error::Io(std::io::Error::other("empty command line")))?;
    Ok(Invocation {
        program: std::ffi::OsString::from_wide(&first),
        args: Vec::new(),
        raw_args: Some(std::ffi::OsString::from_wide(&rest)),
        cwd: cmd.get_current_dir().map(std::path::Path::to_path_buf),
    })
}

#[cfg(windows)]
pub(crate) fn apply_env(std_cmd: &mut std::process::Command, ops: &[EnvOp]) {
    for op in ops {
        match op {
            EnvOp::Set(k, v) => {
                std_cmd.env(k, v);
            }
            EnvOp::Remove(k) => {
                std_cmd.env_remove(k);
            }
            EnvOp::Clear => {
                std_cmd.env_clear();
            }
        }
    }
}

/// What [`resolve_stdio`] makes of a spawn's slots.
pub(crate) struct ResolvedStdioEnds {
    /// The child-side end of every slot.
    pub(crate) child_ends: BTreeMap<Fd, ChildEnd>,
    /// The parent end of each piped slot.
    pub(crate) parent_ends: BTreeMap<Fd, ParentEnd>,
    /// Whether this process has a non-null handle for a std slot that does not inherit it. With the
    /// std child ends it decides `STARTF_USESTDHANDLES`.
    #[cfg(windows)]
    pub(crate) replaced_std_live: bool,
}

/// Resolves every slot of a spawn to its child end, and every piped slot to its parent end: 0/1/2
/// (inheriting when unconfigured) and every configured fd >= 3. The per-caller tails (the final
/// `Stdio` assignment, the Windows raw backend's handle table) stay with each spawn.
///
/// On macOS the caller holds `spawn_lock` (see `pipe::unix::child_pipe`).
///
/// On Windows, `new_console` is whether the child gets a console of its own. A stream that would inherit one
/// of this process's console handles is then absent, and the new console's own stream is the child's.
pub(crate) fn resolve_stdio(
    fds: &BTreeMap<Fd, ResolvedStdio>,
    #[cfg(windows)] new_console: bool,
) -> Result<ResolvedStdioEnds, Error> {
    // Each slot's configuration, decided here alone: 0/1/2 inherit when unconfigured, and an fd >= 3
    // has a slot only when configured.
    let std_slots = [Fd::STDIN, Fd::STDOUT, Fd::STDERR].map(|slot| fds.get(&slot).unwrap_or(&ResolvedStdio::Inherit));
    let slots: Vec<(Fd, &ResolvedStdio)> = [Fd::STDIN, Fd::STDOUT, Fd::STDERR]
        .into_iter()
        .zip(std_slots)
        .chain(fds.iter().filter(|(f, _)| f.raw() >= 3).map(|(&f, r)| (f, r)))
        .collect();
    // Reject merge-targeting-a-merge: the two-pass algorithm resolves only one level of
    // indirection. Transitive chaining (a fixpoint loop) is an unsupported design limit — redirect
    // to a concrete slot (pipe/file/null/inherit) instead.
    for &(slot, r) in &slots {
        if let ResolvedStdio::Merge(target) = r {
            if matches!(fds.get(target), Some(ResolvedStdio::Merge(_))) {
                return Err(Error::Unsupported {
                    op: format!("merge {slot} -> {target} -> <another merge>"),
                    platform: std::env::consts::OS,
                    detail: "chained merges (merge-to-merge) are not supported; \
                             redirect to a concrete slot (pipe/file/null/inherit)"
                        .into(),
                    source: None,
                });
            }
        }
    }

    let mut child_ends: BTreeMap<Fd, ChildEnd> = BTreeMap::new();
    let mut parent_ends: BTreeMap<Fd, ParentEnd> = BTreeMap::new();

    // First pass: resolve non-merge slots.
    for &(slot, r) in &slots {
        if matches!(r, ResolvedStdio::Merge(_)) {
            continue; // second pass
        }
        let (child_end, parent) = resolve_non_merge(slot, r)?;
        // A console handle that was opened by name is dead in a child with a console of its own, and the
        // copy would hide the child's own stream. This runs before the merges copy the end.
        #[cfg(windows)]
        let child_end = if new_console && matches!(r, ResolvedStdio::Inherit) && parent_std::is_console(&child_end) {
            ChildEnd::absent()
        } else {
            child_end
        };
        if let Some(p) = parent {
            parent_ends.insert(slot, p);
        }
        child_ends.insert(slot, child_end);
    }

    // Second pass: dup each merge from its already-resolved target.
    for &(slot, r) in &slots {
        if let ResolvedStdio::Merge(target) = r {
            let src = child_ends.get(target).ok_or_else(|| Error::Unsupported {
                op: format!("merge {slot} -> {target}"),
                platform: std::env::consts::OS,
                detail: "merge target descriptor is not configured".into(),
                source: None,
            })?;
            child_ends.insert(slot, dup(src)?);
        }
    }

    Ok(ResolvedStdioEnds {
        #[cfg(windows)]
        replaced_std_live: parent_std::replaced_live(std_slots),
        child_ends,
        parent_ends,
    })
}

/// The fd map's mappings of the child ends above stdio: each `dup2`ed onto its number in the child.
#[cfg(unix)]
fn fd_mappings(child_ends: BTreeMap<Fd, ChildEnd>) -> BTreeMap<std::os::fd::RawFd, ChildEnd> {
    child_ends.into_iter().map(|(fd, end)| (fd.raw(), end)).collect()
}

/// [`resolve_stdio`] for a spawn on the fork-exec core ([`fork_spawn`]): the child's own steps `dup2` each
/// end onto its number, 0/1/2 in a plan of their own that runs first, and each fd >= 3 end in the fd map,
/// which runs last. Returns every parent end. The caller's `prepare` adds its steps after.
#[cfg(unix)]
fn resolve_into_fork(
    steps: &mut in_child::InChild,
    fds: &BTreeMap<Fd, ResolvedStdio>,
) -> Result<BTreeMap<Fd, ParentEnd>, Error> {
    let ResolvedStdioEnds {
        mut child_ends,
        parent_ends,
        ..
    } = resolve_stdio(fds)?;
    let stdio = [Fd::STDIN, Fd::STDOUT, Fd::STDERR]
        .into_iter()
        .map(|slot| {
            let end = child_ends
                .remove(&slot)
                .unwrap_or_else(|| unreachable!("resolve_stdio resolves 0/1/2 always"));
            (slot.raw(), end)
        })
        .collect();
    steps.map_stdio(fd_map::Plan::stdio(stdio));
    fd_map::install(steps, fd_mappings(child_ends)).map_err(Error::Io)?;
    Ok(parent_ends)
}

/// [`resolve_stdio`] for a spawn through `std::process::Command`: 0/1/2 go to `cmd` (std closes its
/// copies at spawn), and on Unix each fd >= 3 child end goes to the fd map in `steps`, whose step
/// `dup2`s it to its number after the fork. Returns every parent end. The caller registers the hook
/// after `prepare` has added its steps.
#[cfg(not(target_os = "linux"))]
pub(crate) fn resolve_into_std(
    cmd: &mut std::process::Command,
    #[cfg(unix)] steps: &mut in_child::InChild,
    fds: &BTreeMap<Fd, ResolvedStdio>,
    #[cfg(windows)] new_console: bool,
) -> Result<BTreeMap<Fd, ParentEnd>, Error> {
    #[cfg(windows)]
    debug_assert!(
        fds.keys().all(|f| f.raw() < 3),
        "an fd >= 3 routes to the raw backend, never the std path"
    );
    let ResolvedStdioEnds {
        mut child_ends,
        parent_ends,
        ..
    } = resolve_stdio(
        fds,
        #[cfg(windows)]
        new_console,
    )?;
    for slot in [Fd::STDIN, Fd::STDOUT, Fd::STDERR] {
        let end = child_ends
            .remove(&slot)
            .unwrap_or_else(|| unreachable!("resolve_stdio resolves 0/1/2 always"));
        let stdio = StdStdio::from(end);
        match slot {
            Fd::STDIN => cmd.stdin(stdio),
            Fd::STDOUT => cmd.stdout(stdio),
            _ => cmd.stderr(stdio),
        };
    }
    // The step runs after every other, so it cannot replace a descriptor one still needs, and std
    // `dup2`s 0/1/2 before any `pre_exec` hook runs, so a mapping never clobbers stdio.
    #[cfg(unix)]
    fd_map::install(steps, fd_mappings(child_ends)).map_err(Error::Io)?;
    #[cfg(not(unix))]
    debug_assert!(child_ends.is_empty(), "the std path on Windows has no fd >= 3 end");
    Ok(parent_ends)
}

/// Every child fd number above stdio that a spawn occupies, so the macOS fd-marker install places
/// its own descriptor above all of them rather than colliding with a user mapping. `prepare` ignores
/// it elsewhere; the std path on Windows has none.
pub(crate) fn reserved_fds(fds: &BTreeMap<Fd, ResolvedStdio>) -> Vec<i32> {
    fds.keys().map(|fd| fd.raw()).filter(|&n| n >= 3).collect()
}

// Resolve a non-merge slot to its child-side end + the parent's pipe end (if any).
pub(crate) fn resolve_non_merge(slot: Fd, r: &ResolvedStdio) -> Result<(ChildEnd, Option<ParentEnd>), Error> {
    match r {
        ResolvedStdio::Inherit => Ok((inherit_end(slot)?, None)),
        ResolvedStdio::Null => Ok((null_end()?, None)),
        ResolvedStdio::File(f) => Ok((file_end(f)?, None)),
        ResolvedStdio::Pipe(dir) => make_pipe(*dir).map(|(child_end, parent_end)| (child_end, Some(parent_end))),
        ResolvedStdio::Merge(_) => unreachable!("merge handled in second pass"),
    }
}

/// The pipe for one piped slot, for every spawn: the child's end and the parent's.
pub(crate) fn make_pipe(dir: Direction) -> Result<(ChildEnd, ParentEnd), Error> {
    let (child_end, parent_end) = crate::pipe::child_pipe(dir).map_err(Error::Io)?;
    Ok((ChildEnd::from(child_end), parent_end))
}

pub(crate) fn dup(end: &ChildEnd) -> Result<ChildEnd, Error> {
    #[cfg(unix)]
    {
        use std::os::fd::AsFd;
        end.as_fd().try_clone_to_owned().map_err(Error::Io)
    }
    #[cfg(windows)]
    {
        end.try_clone().map_err(Error::Io)
    }
}

fn null_end() -> Result<ChildEnd, Error> {
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(if cfg!(windows) { "NUL" } else { "/dev/null" })
        .map_err(Error::Io)?;
    Ok(ChildEnd::from(f))
}

fn file_end(f: &std::fs::File) -> Result<ChildEnd, Error> {
    // Dup the file so the caller's File stays usable.
    let dup = f.try_clone().map_err(Error::Io)?;
    Ok(ChildEnd::from(dup))
}

/// The child end of `slot` inheriting this process's stream: refused for an fd >= 3, which has no
/// parent stream, on every path (the raw backend routes here too).
fn inherit_end(slot: Fd) -> Result<ChildEnd, Error> {
    let end = match slot {
        Fd::STDIN => parent_std::inherit(std::io::stdin()),
        Fd::STDOUT => parent_std::inherit(std::io::stdout()),
        Fd::STDERR => parent_std::inherit(std::io::stderr()),
        other => {
            return Err(Error::Unsupported {
                op: format!("Stdio::inherit() on {other}"),
                platform: std::env::consts::OS,
                detail: "inherit on fd >= 3 has no defined parent stream; \
                         use pipe/file/null instead"
                    .into(),
                source: None,
            })
        }
    };
    end.map_err(Error::Io)
}

/// The error for a spawn whose child could not be identified. `Gone` is an absence;
/// `Unknown` is an OS refusal about a child that may be running fine - never report the
/// second as the first.
///
/// `cause` is what the read that answered `Unknown` found out. An unavailable Linux `/proc` view is
/// named; any other refusal is the OS's.
pub(crate) fn spawn_identity_error(
    outcome: crate::identity::Resolved<ProcessId>,
    cause: crate::identity::UnknownCause,
) -> Error {
    match outcome {
        crate::identity::Resolved::Unknown => {
            cause
                .into_error("the spawned child")
                .unwrap_or_else(|| Error::Unassessable {
                    detail: "the OS refused to report the spawned child's identity".into(),
                    source: None,
                })
        }
        _ => Error::Io(std::io::Error::other(
            "the spawned child exited and was reaped by another party, or its zombie is held by one, before its \
             identity could be read",
        )),
    }
}

/// Read the spawned child's stable identity, then check through `through`, the box held since the
/// spawn (on Unix), that the read named our child.
///
/// - **Linux:** the key is read from the box's pidfd, with no second `pidfd_open` of the pid: on
///   pidfs (6.9+) its inode, else (no inode of its own) the `/proc` `starttime` by pid. Then a peek
///   through the pidfd. `Running` and `Exit` keep the read (a reap is irreversible, so the pid
///   named our child throughout); `Foreign` is `Gone`; a failed peek is `Unknown`, and the child is
///   kept without an identity ([`kept_without_identity`]): the check is logged at debug, and warned
///   only if a failing attach's teardown folds it into its warn. On pidfs the pidfd, not the pid,
///   named the read, so the peek does not check it: it shows whether another party reaped the child.
/// - **macOS:** the key is `unique`, the unique id the child reported before `exec`, which the box
///   carries too; nothing is read by pid for it. The peek then compares the pid's current unique id
///   with it: a mismatch is `Foreign`, an unreadable id is an error (`Unknown`), and `Orphaned`
///   (held by launchd after its tracer died) is `Gone`, as every foreign verdict is.
/// - **Windows:** the read is of the process handle the box holds, not a second open of the pid (an
///   elevated child's can be refused), and the handle pins the pid, so the read stands and there is no
///   check.
///
/// What the check found out, when it could not show the read named our child, comes back as a
/// [`Diagnosis`]: the failed spawn's teardown carries it in its one `warn`, unless the child is kept
/// (see the `Diagnosis` keep rule). The
/// [`UnknownCause`](crate::identity::UnknownCause) is the read's own, for [`spawn_identity_error`].
///
/// A test-only fault seam (`fault`) can force the vanished or unreadable branch in place of the read.
pub(crate) fn resolve_identity(
    #[cfg(any(target_os = "linux", windows))] kernel: &dyn crate::identity::Kernel,
    pid: u32,
    through: &OwnedChild,
    #[cfg(target_os = "macos")] unique: u64,
) -> (
    crate::identity::Resolved<ProcessId>,
    crate::identity::UnknownCause,
    Diagnosis,
) {
    use crate::identity::Resolved;

    #[cfg_attr(not(test), allow(unused_labels, reason = "only a test's seam breaks out"))]
    let (read, cause) = 'read: {
        #[cfg(test)]
        {
            if fault::force_identity_unknown() {
                fault::capture(ProcessId::of(pid));
                break 'read (Resolved::Unknown, Default::default());
            }
            #[cfg(unix)]
            if fault::force_identity_vanished() {
                // Capture the child's real identity for the test to check what became of the child,
                // then simulate a vanish (not a refusal) so `spawn` takes the identity-failure arm.
                fault::capture(ProcessId::of(pid));
                break 'read (Resolved::Gone, Default::default());
            }
        }
        #[cfg(any(target_os = "linux", windows))]
        {
            ProcessId::of_held_with(kernel, pid, through.os_handle())
        }
        #[cfg(target_os = "macos")]
        {
            (
                Resolved::Found(ProcessId::from_parts(pid, unique)),
                crate::identity::UnknownCause::default(),
            )
        }
    };
    let Resolved::Found(_) = read else {
        return (read, cause, Diagnosis::default());
    };
    #[cfg(test)]
    fault::run_at(fault::SpawnPoint::AfterIdentityRead, pid);
    #[cfg(unix)]
    {
        use crate::os_process::child::PeekOutcome;
        match through.peek().map_err(Error::into_io) {
            Ok(PeekOutcome::Running | PeekOutcome::Exit(_)) => (read, cause, Diagnosis::default()),
            // Orphaned: `Gone`, warned.
            Ok(PeekOutcome::Foreign(crate::os_process::child::Foreign::Orphaned)) => (
                Resolved::Gone,
                cause,
                Diagnosis::of(format!(
                    "child {pid}: launchd holds its zombie, so its tracer died; it is not ours to reap"
                )),
            ),
            Ok(PeekOutcome::Foreign(_)) => (Resolved::Gone, cause, Diagnosis::default()),
            Err(e) => (
                Resolved::Unknown,
                cause,
                Diagnosis::of_failed_check(
                    format!(
                        "child {pid}: its identity could not be checked against its handle ({}); it is not shown to be ours",
                        crate::error::Report(&e)
                    ),
                    e,
                ),
            ),
        }
    }
    #[cfg(windows)]
    {
        (read, cause, Diagnosis::default())
    }
}

/// What the identity check found when it could not show the spawned child to be ours, owed to the
/// failed spawn's one `warn`, and the notes the failed spawn's teardown adds.
///
/// The spawn's failure arm hands it to the teardown it runs. A step of that teardown that warns
/// [`fold`](Diagnosis::fold)s it into its text, so the check and the teardown are one record. When
/// no step warns, the diagnosis is logged on its own when it is dropped.
///
/// The keep rule: a child kept without an identity ([`kept_without_identity`]) owes no failure for
/// the check that left it so, so that text is held apart. It leads a fold, and is logged at `debug`
/// if nothing folds it. A note added after the keep is the failure's own, and still warns.
#[derive(Debug, Default)]
pub(crate) struct Diagnosis {
    owed: Option<String>,
    /// The text of the check that left the child kept, taken out of `owed` by the keep.
    kept_check: Option<String>,
    /// The error of the failed check, until [`kept_without_identity`] builds the spawn's error from it.
    failed_check: Option<std::io::Error>,
}

impl Diagnosis {
    /// A diagnosis to carry.
    #[cfg(unix)]
    fn of(text: String) -> Diagnosis {
        Diagnosis {
            owed: Some(text),
            kept_check: None,
            failed_check: None,
        }
    }

    /// A diagnosis of a check that failed with `error`.
    #[cfg(unix)]
    fn of_failed_check(text: String, error: std::io::Error) -> Diagnosis {
        Diagnosis {
            owed: Some(text),
            kept_check: None,
            failed_check: Some(error),
        }
    }

    /// Owe `text` too: the next [`fold`](Diagnosis::fold) leads with it, after what was owed.
    #[cfg(unix)]
    pub(crate) fn add(&mut self, text: impl std::fmt::Display) {
        match &mut self.owed {
            Some(owed) => owed.push_str(&format!("; {text}")),
            None => self.owed = Some(text.to_string()),
        }
    }

    /// Whether the diagnosis is still owed, so a warn that folds it is the event's one warn. The
    /// kept check counts: a teardown only runs for a failed spawn, which it is then part of.
    pub(crate) fn is_owed(&self) -> bool {
        self.owed.is_some() || self.kept_check.is_some()
    }

    /// `text`, led by the kept check and the diagnosis if either is still owed, which they then no
    /// longer are.
    pub(crate) fn fold(&mut self, text: impl std::fmt::Display) -> String {
        [self.kept_check.take(), self.owed.take(), Some(text.to_string())]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join("; ")
    }

    /// The diagnosis owed, as a warn of its own for a teardown with no clause to fold it into: `None`
    /// if none is. The kept check is not taken: with no clause it stays for the drop, at `debug`.
    pub(crate) fn take_owed(&mut self) -> Option<String> {
        self.owed.take()
    }
}

impl Drop for Diagnosis {
    fn drop(&mut self) {
        // Not while unwinding: a logger that panics there would abort.
        if std::thread::panicking() {
            return;
        }
        if let Some(check) = self.kept_check.take() {
            log::debug!("{check}");
        }
        if let Some(diagnosis) = self.owed.take() {
            log::warn!("{diagnosis}");
        }
    }
}

/// The `Unknown` arm of an identity read, for every spawn: the child is kept with no identity, and
/// a containment that needs one fails the attach with the returned error. The error is the failed
/// check's own when the read was `Found` and the check through the handle failed (its error is the
/// source), and the read's `cause` otherwise. The keep is logged at `debug`. The failed check then
/// warns only if a failed attach's teardown folds it in; a note added after the keep warns as usual.
pub(crate) fn kept_without_identity(pid: u32, cause: crate::identity::UnknownCause, why: &mut Diagnosis) -> Error {
    let (error, said) = match why.failed_check.take() {
        // `kept_check` logs the check's error once; this line says only its own layer.
        Some(source) => {
            let error = Error::Unassessable {
                detail: "the spawned child's identity could not be checked against its handle".into(),
                source: Some(Error::io_cause(source)),
            };
            let said = error.to_string();
            (error, said)
        }
        None => {
            let error = spawn_identity_error(crate::identity::Resolved::Unknown, cause);
            let said = crate::error::Report(&error).to_string();
            (error, said)
        }
    };
    log::debug!("child {pid}: {said}; the child is kept without an identity");
    why.kept_check = why.owed.take();
    error
}

/// The identity of a just-spawned Windows child from its handle read, or the keep without one
/// ([`kept_without_identity`], whose error a caller with no containment may drop). Windows is where
/// the read is of a held handle, which finds the child or cannot say, so a `Gone` is a contract
/// violation: a debug build asserts it, and a release build keeps the child as `Unknown` does. Unix
/// tears the child down on `Gone`, so its arm is not served by this.
#[cfg(windows)]
pub(crate) fn windows_identity_or_keep(
    pid: u32,
    read: crate::identity::Resolved<ProcessId>,
    cause: crate::identity::UnknownCause,
    why: &mut Diagnosis,
) -> Result<ProcessId, Error> {
    use crate::identity::Resolved;

    match read {
        Resolved::Found(id) => Ok(id),
        Resolved::Unknown => Err(kept_without_identity(pid, cause, why)),
        Resolved::Gone => {
            debug_assert!(false, "the read of a Windows process handle never says `Gone`");
            Err(kept_without_identity(pid, cause, why))
        }
    }
}

/// `containment::attach` for the child `pid`, whose identity the spawn read (`id`) or could not read
/// (`id` is the read's error, which a containment that needs the identity fails with), with a
/// test-only seam to force its failure.
pub(crate) fn attach_or_fault(
    #[cfg(unix)] pid: u32,
    id: Result<ProcessId, Error>,
    #[cfg(target_os = "linux")] child: crate::containment::ChildHandle<'_>,
    #[cfg(windows)] proc_handle: std::os::windows::io::RawHandle,
    prepared: crate::containment::Prepared,
) -> Result<crate::containment::Attachment, crate::containment::dispatch::AttachFailure> {
    #[cfg(test)]
    if fault::force_attach_failure() {
        // Capture identity for the test to check what became of the child, then simulate an attach
        // failure so `spawn` takes the attach-error arm. The caller still holds the child, so the
        // verdict is taken before `prepared` drops, as a real attach takes it.
        if let Ok(id) = &id {
            fault::capture(crate::identity::Resolved::Found(*id));
        }
        #[cfg(unix)]
        {
            let mut prepared = prepared;
            prepared.settle_verdict(
                #[cfg(target_os = "linux")]
                child,
            );
        }
        // Model a REAL attach failure, which surfaces as `Error::Containment` (not `Error::Io`), so
        // the tests assert production behavior rather than the seam's fabricated variant.
        return Err(Error::Containment {
            detail: "forced attach failure (test seam)".into(),
            source: None,
        }
        .into());
    }
    crate::containment::attach(
        #[cfg(unix)]
        pid,
        id,
        #[cfg(target_os = "linux")]
        child,
        #[cfg(windows)]
        proc_handle,
        prepared,
    )
}

/// `pid {pid}`, or what stands for an unknown one.
#[cfg(unix)]
pub(crate) fn named(pid: Option<u32>) -> String {
    match pid {
        Some(pid) => format!("pid {pid}"),
        None => "the spawned child (pid unknown)".to_string(),
    }
}

/// What a failed spawn's teardown did with its child, when that child is an elevation front (see
/// [`crate::elevation::front`]), which it never signals: a kill of it would orphan the program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FrontFate {
    /// It had exited, or a cgroup leaf's kill ended it, and was reaped.
    Reaped,
    /// It was running, and is left unreaped (it stays a zombie once it exits).
    LeftUnreaped,
    /// It could not be waited on: reaped by someone else, or the wait failed.
    Unaccounted,
    /// Where it is could not be read, so it is not known whether its cgroup's kill ended it. It is
    /// left unreaped.
    #[cfg_attr(
        not(target_os = "linux"),
        allow(dead_code, reason = "only a Linux cgroup leaf places a front")
    )]
    Unplaced,
}

impl FrontFate {
    /// The fate of the front a look ([`OwnedChild::look_at_front`](crate::child::owned::OwnedChild::look_at_front))
    /// found: one that is running, or whose place or subtree could not be read, is left (or handed
    /// back) with the elevated program possibly running.
    #[cfg(unix)]
    pub(crate) fn of_look(look: &crate::child::owned::teardown::LookOutcome) -> FrontFate {
        use crate::child::owned::teardown::LookOutcome;
        match look {
            LookOutcome::Ended(settlement) => settlement.front_fate(),
            LookOutcome::LeftRunning => FrontFate::LeftUnreaped,
            LookOutcome::PlaceUnreadable(_) | LookOutcome::SubtreeUnreadable(_) => FrontFate::Unplaced,
        }
    }

    /// The [`Error::MayHaveStarted`] `detail` for the front `pid`; `None` if the child is not a front.
    #[cfg(unix)]
    pub(crate) fn detail(self, front: Option<crate::elevation::front::Front>, pid: Option<u32>) -> Option<String> {
        self.detailing(front, pid, false)
    }

    /// [`detail`](Self::detail) for a front the failed spawn hands back to the caller, in the error,
    /// where `detail` says it is left unreaped.
    #[cfg(unix)]
    pub(crate) fn detail_handed_back(
        self,
        front: Option<crate::elevation::front::Front>,
        pid: Option<u32>,
    ) -> Option<String> {
        self.detailing(front, pid, true)
    }

    #[cfg(unix)]
    fn detailing(
        self,
        front: Option<crate::elevation::front::Front>,
        pid: Option<u32>,
        handed_back: bool,
    ) -> Option<String> {
        let front = front?;
        let what = crate::elevation::front::describe(front, pid);
        // Where the front goes, in the one wording of every teardown (`Disposition::suffix`).
        use crate::child::owned::teardown::Disposition;
        let left = if handed_back {
            Disposition::HandBack
        } else {
            Disposition::Leave
        }
        .suffix(true);
        let fate = match self {
            FrontFate::Reaped => {
                "it was sent no signal of its own; it had exited, or its cgroup's kill ended it, and it was reaped"
                    .to_owned()
            }
            FrontFate::LeftUnreaped => {
                format!("it was sent nothing, so the elevated program may be running{left}")
            }
            FrontFate::Unaccounted if handed_back => {
                format!("it was sent nothing and could not be waited on, so the elevated program may be running{left}")
            }
            FrontFate::Unaccounted => {
                "it was sent nothing and could not be waited on, so the elevated program may be running".to_owned()
            }
            FrontFate::Unplaced => format!(
                "it was sent nothing, and where it is cannot be read, so the elevated program may be running{left}"
            ),
        };
        Some(format!("{what}; {fate}"))
    }
}

/// Settle `prepared`'s placement verdict in a failure arm after the fork, before the child is torn
/// down, so the teardown never races the verdict's reads. A verdict that says the program never ran
/// comes back as the attach's not-started failure.
#[cfg(unix)]
pub(crate) fn settle_before_teardown(
    prepared: &mut crate::containment::Prepared,
    #[cfg(target_os = "linux")] child: crate::containment::ChildHandle<'_>,
) -> Option<crate::containment::dispatch::AttachFailure> {
    prepared.settle_verdict(
        #[cfg(target_os = "linux")]
        child,
    )
}

/// Linux: kill the process group of a failed spawn's root before its teardown, as
/// [`Prepared::kill_group_before_attach`](crate::containment::Prepared::kill_group_before_attach)
/// decides. A group nothing killed (`PIDFD_SIGNAL_PROCESS_GROUP` answered as a kernel without it, one that could not
/// be asked, a refused kill) is owed to `why`, the teardown's one warn, which says the group's
/// members may be left running, and is a failure of the teardown, returned for the error's
/// `cleanup`. Not for an elevation front, which is sent nothing.
#[cfg(target_os = "linux")]
pub(crate) fn kill_group_before_teardown(
    prepared: &crate::containment::Prepared,
    child: crate::containment::ChildHandle<'_>,
    why: &mut Diagnosis,
) -> Option<Failures> {
    let unkilled = prepared.kill_group_before_attach(child).err()?;
    note_refused_group_kill(Some(child.pid), unkilled, false, why);
    refused_group_kill_failure(child.pid, unkilled)
}

/// The failure of the process group of the root `pid` that nothing killed, for `unkilled`'s reason.
#[cfg(target_os = "linux")]
pub(crate) fn refused_group_kill_failure(
    pid: u32,
    unkilled: crate::containment::dispatch::GroupUnkilled,
) -> Option<Failures> {
    use crate::containment::dispatch::GroupUnkilled;
    let killing = format!("killing the process group of {}", named(Some(pid)));
    let failure = match unkilled {
        GroupUnkilled::NoFlag => std::sync::Arc::new(Error::Unsupported {
            op: killing,
            platform: "linux",
            detail: NO_GROUP_FLAG.to_owned(),
            source: None,
        }),
        GroupUnkilled::Refused(errno) => {
            Error::io_cause(crate::error::io_context(killing, std::io::Error::from(errno)))
        }
    };
    Failures::collect([failure])
}

/// Why a failed spawn's process group was killed by no one: the group send was answered as a kernel
/// without the flag.
#[cfg(target_os = "linux")]
const NO_GROUP_FLAG: &str = "PIDFD_SIGNAL_PROCESS_GROUP was answered as a kernel without it (before Linux 6.9, or a \
                             filter on this thread), so nothing was sent to the group, whose number may name \
                             another group";

/// Owes `why` the process group of `pid`'s root that nothing killed through its pidfd, for
/// `unkilled`'s reason, which says the group's members may be left running. `reaped`: the root was
/// already reaped, so it may never have run the program. A std-collected failed exec cannot be told
/// from a foreign reap (tokio does not report std's failure), so both warn.
#[cfg(target_os = "linux")]
pub(crate) fn note_refused_group_kill(
    pid: Option<u32>,
    unkilled: crate::containment::dispatch::GroupUnkilled,
    reaped: bool,
    why: &mut Diagnosis,
) {
    use crate::containment::dispatch::GroupUnkilled;
    let named = named(pid);
    let reaped = if reaped {
        "; the child was already reaped, so it may never have run the program"
    } else {
        ""
    };
    match unkilled {
        GroupUnkilled::NoFlag => why.add(format!(
            "members of the process group of {named} may be left running: {NO_GROUP_FLAG}{reaped}"
        )),
        GroupUnkilled::Refused(e) => why.add(format!(
            "spawn teardown could not kill the process group of {named} through its pidfd ({}); its \
             members may be left running{reaped}",
            crate::error::Report(&e)
        )),
    }
}

/// macOS: owes `why` that a failed spawn's cleanup sends the process group of the root `pid` nothing,
/// since macOS has no exact kill of a group, so its members may be left running. Only for a root
/// whose group is its containment, which is not an elevation front's.
#[cfg(target_os = "macos")]
pub(crate) fn note_group_left_running(prepared: &crate::containment::Prepared, pid: u32, why: &mut Diagnosis) {
    if prepared.group_is_containment() {
        why.add(format!(
            "members of the process group of pid {pid} may be left running: macOS has no exact kill of a \
             process group, so the group is sent nothing"
        ));
    }
}

/// The subtree of the leaf of an elevation front, captured while the leaf exists: a failure arm
/// drops the leaf, killing it. One that cannot be read leaves the front unplaceable by the arm,
/// which then leaves it unreaped.
#[cfg(target_os = "linux")]
pub(crate) fn front_subtree(
    leaf: Option<&crate::containment::cgroup::CgroupLeaf>,
) -> Option<crate::containment::cgroup::Subtree> {
    match leaf?.subtree() {
        Ok(subtree) => Some(subtree),
        Err(e) => {
            log::debug!(
                "spawn: an elevation front's leaf subtree cannot be read ({report}); its teardown cannot place it",
                report = crate::error::Report(&e)
            );
            None
        }
    }
}

/// Test-only fault injection + assertions for the spawn error-teardown paths, shared by both spawns.
#[cfg(test)]
pub(crate) mod fault {
    use std::cell::Cell;

    use crate::identity::ProcessId;
    use crate::relayed_probe::{self, Probe};

    thread_local! {
        #[cfg(unix)]
        static FORCE_VANISH: Cell<bool> = const { Cell::new(false) };
        static FORCE_UNKNOWN: Cell<bool> = const { Cell::new(false) };
        static FORCE_ATTACH_FAIL: Cell<bool> = const { Cell::new(false) };
        static CAPTURED: Cell<Option<crate::identity::Resolved<ProcessId>>> = const { Cell::new(None) };
        static BETWEEN_KILL_AND_WAIT: crate::oneshot_hook::OneShotHook = const { crate::oneshot_hook::OneShotHook::new() };
        static SPAWN_PID: Cell<Option<u32>> = const { Cell::new(None) };
        static BEFORE_IDENTITY: crate::oneshot_hook::OneShotHook = const { crate::oneshot_hook::OneShotHook::new() };
        static BEFORE_ATTACH: crate::oneshot_hook::OneShotHook = const { crate::oneshot_hook::OneShotHook::new() };
        static AFTER_IDENTITY_READ: crate::oneshot_hook::OneShotHook = const { crate::oneshot_hook::OneShotHook::new() };
        #[cfg(target_os = "macos")]
        static BEFORE_ADOPT: crate::oneshot_hook::OneShotHook = const { crate::oneshot_hook::OneShotHook::new() };
        #[cfg(target_os = "macos")]
        static BEFORE_LATE_TEARDOWN: crate::oneshot_hook::OneShotHook = const { crate::oneshot_hook::OneShotHook::new() };
        #[cfg(target_os = "macos")]
        static BEFORE_LATE_ROOT_KILL: crate::oneshot_hook::OneShotHook = const { crate::oneshot_hook::OneShotHook::new() };
        static TEARDOWN_REAPS: std::cell::RefCell<Option<Vec<TeardownReap>>> = const { std::cell::RefCell::new(None) };
    }

    /// The identity read says another process holds the pid. Unix only: the read of a Windows handle
    /// never says so.
    #[cfg(unix)]
    pub(crate) fn set_force_identity_vanished(on: bool) {
        FORCE_VANISH.with(|f| f.set(on));
    }
    /// As [`set_force_identity_vanished`], but the identity read is refused (`Unknown`).
    #[cfg(unix)]
    pub(crate) fn set_force_identity_unknown(on: bool) {
        FORCE_UNKNOWN.with(|f| f.set(on));
    }
    pub(crate) fn force_identity_unknown() -> bool {
        FORCE_UNKNOWN.with(|f| f.get())
    }
    #[cfg(unix)]
    pub(crate) fn force_identity_vanished() -> bool {
        FORCE_VANISH.with(|f| f.get())
    }
    pub(crate) fn set_force_attach_failure(on: bool) {
        FORCE_ATTACH_FAIL.with(|f| f.set(on));
    }
    pub(crate) fn force_attach_failure() -> bool {
        FORCE_ATTACH_FAIL.with(|f| f.get())
    }
    pub(crate) fn capture(id: crate::identity::Resolved<ProcessId>) {
        CAPTURED.with(|c| c.set(Some(id)));
    }
    pub(crate) fn take_captured() -> Option<crate::identity::Resolved<ProcessId>> {
        CAPTURED.with(|c| c.take())
    }

    /// Run `hook` at the next kill-then-blocking-wait teardown on this thread, once the kill has
    /// returned `Ok` and before the wait, wherever a spawn's own code waits after its kill.
    /// (`OwnedChild::tear_down` runs the hook of
    /// [`HookPoint::AfterDropKill`](crate::graceful_hooks::HookPoint) there instead.) See
    /// [`release_between_kill_and_wait`] and [`record_teardown_reaps`].
    pub(crate) fn set_between_kill_and_wait(hook: impl FnOnce() + 'static) -> ArmedBetweenKillAndWait {
        crate::oneshot_hook::arm(&BETWEEN_KILL_AND_WAIT, hook)
    }
    pub(crate) fn run_between_kill_and_wait() {
        crate::oneshot_hook::fire(&BETWEEN_KILL_AND_WAIT);
    }
    pub(crate) type ArmedBetweenKillAndWait = crate::oneshot_hook::Armed;

    /// What runs when a thread finds `spawn_lock` held, on any thread.
    #[cfg(target_os = "macos")]
    static ON_SPAWN_LOCK_CONTENDED: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>> = std::sync::Mutex::new(None);

    /// Runs `hook` once, on the first thread of this process that then finds `spawn_lock` held, before
    /// that thread blocks on it. The guard drops an unfired hook.
    #[cfg(target_os = "macos")]
    pub(crate) fn on_spawn_lock_contended(hook: impl FnOnce() + Send + 'static) -> ContendedHook {
        let previous = ON_SPAWN_LOCK_CONTENDED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .replace(Box::new(hook));
        debug_assert!(previous.is_none(), "a contention hook is already armed");
        ContendedHook(())
    }

    #[cfg(target_os = "macos")]
    #[must_use = "the hook is dropped as soon as the guard is dropped"]
    pub(crate) struct ContendedHook(());

    #[cfg(target_os = "macos")]
    impl Drop for ContendedHook {
        fn drop(&mut self) {
            ON_SPAWN_LOCK_CONTENDED
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
        }
    }

    #[cfg(target_os = "macos")]
    pub(super) fn spawn_lock_contended() {
        let hook = ON_SPAWN_LOCK_CONTENDED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(hook) = hook {
            hook();
        }
    }

    /// A point in a spawn where a test can run a hook.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum SpawnPoint {
        /// Right before the spawn reads the child's identity.
        BeforeIdentity,
        /// Right before the spawn attaches the containment.
        BeforeAttach,
        /// Right after the spawn read the child's identity, before it checks the read against the
        /// child's handle.
        AfterIdentityRead,
        /// macOS: right before the spawn adopts the unique id its child reported (builds its
        /// `MacosChild`, or abandons a child it cannot adopt, as a late one), after every descriptor
        /// the spawn held for the report is closed. For a start-suspended spawn, whose start adopts
        /// the id itself, this is right after the start returns.
        #[cfg(target_os = "macos")]
        BeforeAdopt,
        /// macOS: right before the teardown of a child whose unique id came late.
        #[cfg(target_os = "macos")]
        BeforeLateTeardown,
        /// macOS: in that teardown, after the first kill of the tree and before the root's kill.
        #[cfg(target_os = "macos")]
        BeforeLateRootKill,
    }

    fn hook_at(point: SpawnPoint) -> &'static std::thread::LocalKey<crate::oneshot_hook::OneShotHook> {
        match point {
            SpawnPoint::BeforeIdentity => &BEFORE_IDENTITY,
            SpawnPoint::BeforeAttach => &BEFORE_ATTACH,
            SpawnPoint::AfterIdentityRead => &AFTER_IDENTITY_READ,
            #[cfg(target_os = "macos")]
            SpawnPoint::BeforeAdopt => &BEFORE_ADOPT,
            #[cfg(target_os = "macos")]
            SpawnPoint::BeforeLateTeardown => &BEFORE_LATE_TEARDOWN,
            #[cfg(target_os = "macos")]
            SpawnPoint::BeforeLateRootKill => &BEFORE_LATE_ROOT_KILL,
        }
    }

    /// Run `hook` once at the next `point` on this thread; the guard clears it on drop.
    #[cfg_attr(
        not(any(all(feature = "tokio", target_os = "linux"), windows)),
        allow(
            dead_code,
            reason = "only the Linux async spawn's and the Windows spawn's tests arm a spawn point"
        )
    )]
    pub(crate) fn set_at(point: SpawnPoint, hook: impl FnOnce() + 'static) -> crate::oneshot_hook::Armed {
        crate::oneshot_hook::arm(hook_at(point), hook)
    }

    /// Which thread ran the spawn, and whom it had forked, at each [`SpawnPoint`] it passed: a
    /// [`relayed_probe`], so it follows the async spawn onto the blocking pool.
    pub(crate) struct Ran;
    impl Probe for Ran {
        type Event = RanAt;
    }

    /// One report of [`Ran`]: the spawn is at `point` on `thread`, with the child `id` names.
    #[cfg_attr(
        not(feature = "tokio"),
        allow(dead_code, reason = "only the async spawn's tests read it")
    )]
    pub(crate) struct RanAt {
        pub(crate) point: SpawnPoint,
        pub(crate) thread: std::thread::ThreadId,
        pub(crate) id: crate::identity::Resolved<ProcessId>,
    }

    /// Install `tx` as this thread's [`Ran`] probe until the guard drops.
    #[cfg_attr(
        not(feature = "tokio"),
        allow(dead_code, reason = "only the async spawn's tests install it")
    )]
    pub(crate) fn install_ran(tx: std::sync::mpsc::Sender<RanAt>) -> relayed_probe::Guard<Ran> {
        relayed_probe::install(tx)
    }

    /// Fire the hook armed for `point`, if any. Called by both spawns with the child's pid, which
    /// the hook reads through [`spawn_pid`].
    pub(crate) fn run_at(point: SpawnPoint, pid: u32) {
        if relayed_probe::is_installed::<Ran>() {
            relayed_probe::notify::<Ran>(RanAt {
                point,
                thread: std::thread::current().id(),
                id: ProcessId::of(pid),
            });
        }
        SPAWN_PID.with(|p| p.set(Some(pid)));
        crate::oneshot_hook::fire(hook_at(point));
        SPAWN_PID.with(|p| p.set(None));
    }

    /// The pid of the child the spawn that fired the running hook has just forked.
    #[cfg_attr(
        not(any(all(feature = "tokio", target_os = "linux"), windows)),
        allow(
            dead_code,
            reason = "only the Linux async spawn's and the Windows spawn's tests arm a spawn point"
        )
    )]
    pub(crate) fn spawn_pid() -> u32 {
        SPAWN_PID.with(Cell::get).expect("spawn_pid is read from a spawn hook")
    }

    /// A reaped teardown child's pid and exit status.
    type TeardownReap = (u32, std::process::ExitStatus);

    /// Record the pid and status of every child the teardowns listed at
    /// [`set_between_kill_and_wait`] wait on for real on this thread until the returned guard
    /// drops. A failed wait records nothing.
    pub(crate) fn record_teardown_reaps() -> TeardownReaps {
        let previous = TEARDOWN_REAPS.with(|r| r.borrow_mut().replace(Vec::new()));
        debug_assert!(previous.is_none(), "teardown reaps are already being recorded");
        TeardownReaps
    }
    pub(crate) fn record_teardown_reap(pid: u32, status: std::process::ExitStatus) {
        TEARDOWN_REAPS.with(|r| {
            if let Some(reaps) = r.borrow_mut().as_mut() {
                reaps.push((pid, status));
            }
        });
    }
    /// Stops the [`record_teardown_reaps`] recording on drop.
    #[must_use]
    pub(crate) struct TeardownReaps;
    impl TeardownReaps {
        /// The `(pid, status)` of each reap recorded so far, oldest first.
        pub(crate) fn recorded(&self) -> Vec<TeardownReap> {
            TEARDOWN_REAPS.with(|r| r.borrow().clone().unwrap_or_default())
        }

        /// At least one child was reaped, and each died of `SIGKILL` (Unix) or exit code 1
        /// (Windows): killed by the teardown, not merely reaped once it exited on its own.
        pub(crate) fn assert_killed(&self) {
            let reaps = self.recorded();
            assert!(!reaps.is_empty(), "the teardown must have reaped the child");
            for (pid, status) in reaps {
                #[cfg(unix)]
                {
                    use std::os::unix::process::ExitStatusExt as _;
                    assert_eq!(
                        status.signal(),
                        Some(libc::SIGKILL),
                        "pid {pid} must be SIGKILLed by its teardown kill, not merely reaped once it exits on its own: {status:?}"
                    );
                }
                #[cfg(windows)]
                assert_eq!(
                    status.code(),
                    Some(1),
                    "pid {pid} must be terminated by its teardown kill (`TerminateProcess` exits 1), not merely reaped once it exits on its own: {status:?}"
                );
            }
        }
    }
    impl Drop for TeardownReaps {
        fn drop(&mut self) {
            let reaps = TEARDOWN_REAPS.with(|r| r.borrow_mut().take());
            drop(reaps);
        }
    }

    /// A stdin for a child only a kill ends, its writer released as [`release_between_kill_and_wait`]
    /// does. Keep the guard alive through the assertion: dropping it clears the hook and recorder.
    ///
    /// The child is a `BLOCKER_ARGV` one, with a null stdout on Windows, because `more` echoes. Use
    /// [`teardown_blocker_parts`] to get the whole child.
    pub(crate) fn teardown_blocker_stdin() -> (crate::stdio::Stdio, TeardownBlocker) {
        let (reader, writer) = std::io::pipe().expect("pipe");
        #[cfg(unix)]
        let reader = std::os::fd::OwnedFd::from(reader);
        #[cfg(windows)]
        let reader = std::os::windows::io::OwnedHandle::from(reader);
        (
            crate::stdio::Stdio::from_file(std::fs::File::from(reader)),
            release_between_kill_and_wait(writer),
        )
    }

    /// [`teardown_blocker_stdin`] for a child a test already spawned; `held` is whatever only a kill
    /// ends the child without (its stdin writer, a control socket). It is dropped between the code
    /// under test's kill and its blocking wait ([`set_between_kill_and_wait`]), so a kill that sent
    /// nothing exits 0 and fails [`TeardownBlocker::assert_killed`] instead of hanging the wait.
    /// The reaps it makes are recorded. Arm it before the code under test runs and keep the guard
    /// through the assertion.
    ///
    /// The kill-then-wait of `OwnedChild::tear_down` runs its release at the root kill's return
    /// ([`release_at_drop_kill`]'s point), so `held` is released there too: whichever point the
    /// teardown reaches first drops it.
    pub(crate) fn release_between_kill_and_wait(held: impl Sized + 'static) -> TeardownBlocker {
        let fired = std::rc::Rc::new(std::cell::Cell::new(false));
        let held = std::rc::Rc::new(std::cell::Cell::new(Some(held)));
        let hook = || {
            let (held, fired) = (std::rc::Rc::clone(&held), std::rc::Rc::clone(&fired));
            move || {
                drop(held.take());
                fired.set(true);
            }
        };
        let between = set_between_kill_and_wait(hook());
        let after_kill = crate::graceful_hooks::at(crate::graceful_hooks::HookPoint::AfterDropKill, hook());
        TeardownBlocker {
            _release: vec![between, after_kill],
            fired,
            reaps: record_teardown_reaps(),
        }
    }

    /// [`release_between_kill_and_wait`] for the sync `Child`'s kill-on-drop teardown, whose root
    /// kill is followed by a blocking wait inside `drop`: `held` is dropped once that kill returned.
    pub(crate) fn release_at_drop_kill(held: impl Sized + 'static) -> TeardownBlocker {
        let fired = std::rc::Rc::new(std::cell::Cell::new(false));
        let release = crate::graceful_hooks::at(
            crate::graceful_hooks::HookPoint::AfterDropKill,
            release_hook(held, &fired),
        );
        TeardownBlocker {
            _release: vec![release],
            fired,
            reaps: record_teardown_reaps(),
        }
    }

    /// Releases the writer in `held` at every point where a sync teardown, a failed spawn's cleanup
    /// or a graceful shutdown waits for a root it has killed: after the drop's kill, before the
    /// shutdown's reap, between a kill and its wait. Once the kill returned, a root held only by
    /// that writer exits by itself, so a kill that sent nothing fails the test's assertion on what
    /// the kill should have ended instead of hanging the wait. Keep the guard through the teardown.
    /// `held` is a shared cell so the test can also release it by hand.
    #[cfg(target_os = "linux")]
    pub(crate) fn release_when_a_teardown_waits<T: 'static>(
        held: &std::rc::Rc<std::cell::Cell<Option<T>>>,
    ) -> Box<dyn std::any::Any> {
        use crate::graceful_hooks::{at, HookPoint};
        let release = || {
            let held = std::rc::Rc::clone(held);
            move || drop(held.take())
        };
        Box::new((
            at(HookPoint::AfterDropKill, release()),
            at(HookPoint::BeforeReap, release()),
            set_between_kill_and_wait(release()),
        ))
    }

    fn release_hook(held: impl Sized + 'static, fired: &std::rc::Rc<std::cell::Cell<bool>>) -> impl FnOnce() + 'static {
        let fired = std::rc::Rc::clone(fired);
        move || {
            drop(held);
            fired.set(true);
        }
    }

    /// Everything a test needs to configure a [`teardown_blocker_stdin`] child on either
    /// `Command` type: apply `argv`, `stdin`, and `stdout` when it is `Some`.
    pub(crate) struct TeardownBlockerParts {
        pub(crate) argv: Vec<std::ffi::OsString>,
        pub(crate) stdin: crate::stdio::Stdio,
        pub(crate) stdout: Option<crate::stdio::Stdio>,
        pub(crate) guard: TeardownBlocker,
    }

    /// The argv and stdio of a [`teardown_blocker_stdin`] child, for the sync and async `Command`.
    pub(crate) fn teardown_blocker_parts() -> TeardownBlockerParts {
        let (stdin, guard) = teardown_blocker_stdin();
        #[cfg(unix)]
        let stdout = None;
        #[cfg(windows)]
        let stdout = Some(crate::stdio::Stdio::null());
        TeardownBlockerParts {
            argv: crate::test_child::BLOCKER_ARGV.iter().map(Into::into).collect(),
            stdin,
            stdout,
            guard,
        }
    }

    /// See [`teardown_blocker_stdin`].
    #[must_use]
    pub(crate) struct TeardownBlocker {
        _release: Vec<crate::oneshot_hook::Armed>,
        fired: std::rc::Rc<std::cell::Cell<bool>>,
        reaps: TeardownReaps,
    }
    impl TeardownBlocker {
        /// The `(pid, status)` of each reap the teardown recorded so far.
        #[cfg(all(target_os = "linux", feature = "tokio"))]
        pub(crate) fn recorded(&self) -> Vec<TeardownReap> {
            self.reaps.recorded()
        }

        /// The teardown's kill fired the release hook, and every child it reaped died of
        /// `SIGKILL` (Unix) or exit code 1 (Windows).
        pub(crate) fn assert_killed(&self) {
            assert!(
                self.fired.get(),
                "the teardown must have reached its release hook (the kill returned)"
            );
            self.reaps.assert_killed();
        }

        /// The release hook fired: the teardown's kill returned. For a teardown whose reap is not
        /// recorded (the kernel's, or forced to fail).
        #[cfg(target_os = "macos")]
        pub(crate) fn assert_released(&self) {
            assert!(
                self.fired.get(),
                "the teardown must have reached its release hook (the kill returned)"
            );
        }

        /// [`assert_killed`](Self::assert_killed) without requiring the release hook to have fired,
        /// for a teardown whose own kill may find the child already dying (a job object's close).
        #[cfg(windows)]
        pub(crate) fn assert_reaps_killed(&self) {
            self.reaps.assert_killed();
        }
    }

    /// Assert the spawned child was fully torn down — reuse-immune, via the child's stable identity
    /// (pid + start token). On Unix a not-yet-reaped zombie keeps that identity (Linux /proc
    /// persists; macOS `proc_pidinfo` with `arg = 1` resolves zombies) → caught on ALL Unix; a reaped pid
    /// resolves to `None` or a *different* identity → passes, so a
    /// recycled pid never false-fails. Windows has no zombies, and its process-object cleanup is not
    /// synchronous with `wait()`, so there we assert only that the child is dead (`!is_alive()`, also
    /// reuse-immune via the start token).
    #[cfg(not(target_os = "macos"))]
    pub(crate) fn assert_child_reaped(captured: crate::identity::Resolved<ProcessId>) {
        let crate::identity::Resolved::Found(captured) = captured else {
            panic!("the seam must capture a resolved identity, got {captured:?}");
        };
        #[cfg(unix)]
        match ProcessId::of(captured.pid()) {
            crate::identity::Resolved::Found(id) => assert_ne!(
                id, captured,
                "a failed spawn must fully reap its child (no lingering zombie at its identity)"
            ),
            crate::identity::Resolved::Gone => {}
            // NOT a panic: once the child is reaped its pid is free host-wide, so a recycle
            // between the failed `/proc` read and the `kill(pid, 0)` probe legitimately
            // yields Unknown. What matters is only that the pid no longer resolves to OUR
            // identity, and an unreadable stranger is not our child either.
            crate::identity::Resolved::Unknown => {}
        }
        #[cfg(windows)]
        assert_eq!(
            captured.is_alive(),
            crate::identity::Liveness::Dead,
            "a failed spawn must leave the child dead"
        );
    }
}

// The `.bat`/`.cmd` refusal every backend runs before it spawns.
#[path = "spawn/batch_gate.rs"]
mod batch_gate;
pub(crate) use batch_gate::reject_batch_path;

// cosca-owned fd mapping (replaces `command-fds` — see the module docs).
#[cfg(unix)]
#[path = "spawn/fd_map.rs"]
pub(crate) mod fd_map;

// The child's environment, program search and exec arguments, all made in the parent.
#[cfg(unix)]
#[path = "spawn/child_env.rs"]
pub(crate) mod child_env;
#[cfg(unix)]
#[path = "spawn/program.rs"]
pub(crate) mod program;

// Every in-child step of a spawn: one `pre_exec` hook on macOS, the steps of the fork-exec core on Linux.
#[cfg(unix)]
#[path = "spawn/in_child.rs"]
pub(crate) mod in_child;

// macOS: the `pre_exec` fd-channel primitive of `unique_report`.
#[cfg(target_os = "macos")]
#[path = "spawn/fd_channel.rs"]
pub(crate) mod fd_channel;

// The one fork that execs, on the OS layer's fork.
#[cfg(unix)]
#[path = "spawn/fork_exec.rs"]
pub(crate) mod fork_exec;

// The status channel's move: the gate it is sent over, and the waits for it and for the exec after it.
#[cfg(unix)]
#[path = "spawn/moved_channel.rs"]
pub(crate) mod moved_channel;

// The spawn on the fork-exec core: on Linux every spawn, on macOS the start-suspended one.
#[cfg(unix)]
#[path = "spawn/fork_spawn.rs"]
pub(crate) mod fork_spawn;

// Linux: the held spawn's hold before the `execve`, an in-child step on the fork-exec core.
#[cfg(target_os = "linux")]
#[path = "spawn/hold.rs"]
pub(crate) mod hold;

// A failed spawn's answer to whether the program could have started.
#[path = "spawn/failure.rs"]
pub(crate) mod failure;

// What a spawn is told about the teardowns of the child it makes.
#[path = "spawn/policy.rs"]
pub(crate) mod policy;

#[path = "spawn/held_teardown.rs"]
pub(crate) mod held_teardown;

#[cfg(target_os = "macos")]
#[path = "spawn/late_child.rs"]
mod late_child;

// Windows raw `CreateProcessW` spawn backend.
#[cfg(windows)]
#[path = "spawn/windows_raw.rs"]
pub(crate) mod windows_raw;

// Windows: a child-side handle that may be absent.
#[cfg(windows)]
#[path = "spawn/windows_child_end.rs"]
mod windows_child_end;

#[cfg_attr(unix, path = "spawn/parent_std/unix.rs")]
#[cfg_attr(windows, path = "spawn/parent_std/windows.rs")]
mod parent_std;

#[cfg(test)]
#[path = "spawn_tests.rs"]
pub(crate) mod spawn_tests;

#[cfg(test)]
#[path = "spawn/spawn_lock_tests.rs"]
mod spawn_lock_tests;

#[cfg(all(test, unix))]
#[path = "spawn/exact_posix_tests.rs"]
mod exact_posix_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "spawn/identity_error_tests.rs"]
mod identity_error_tests;

#[cfg(all(test, target_os = "macos"))]
#[path = "spawn/identity_macos_tests.rs"]
pub(crate) mod identity_macos_tests;

#[cfg(all(test, target_os = "macos"))]
#[path = "spawn/late_report_tests.rs"]
pub(crate) mod late_report_tests;

#[cfg(target_os = "macos")]
#[path = "spawn/unique_report.rs"]
pub(crate) mod unique_report;

#[cfg(all(test, target_os = "linux"))]
#[path = "spawn/held_teardown_tests.rs"]
mod held_teardown_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "spawn/identity_group_tests.rs"]
pub(crate) mod identity_group_tests;
