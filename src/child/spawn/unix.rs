//! The Unix spawn, Linux's and macOS's, on the fork-exec core ([`fork_spawn`]).

use std::collections::BTreeMap;
#[cfg(target_os = "macos")]
use std::sync::Arc;

#[cfg(test)]
use super::fault;
#[cfg(target_os = "linux")]
use super::{assert_spawn_lock_not_held, hold, SpawnLockGuard};
use super::{
    attach_or_fault, child_env, ensure_env_deliverable, failed_after_the_spawn, fd_map, fork_spawn, held_teardown,
    in_child, program, resolve_identity, resolve_stdio, spawn_lock, ChildEnd, Classify, Diagnosis, ResolvedStdioEnds,
    SpawnFailure,
};
#[cfg(target_os = "macos")]
use crate::child::owned::teardown::{joined, LookedAt, NotKilled};
use crate::child::spawn::policy::SpawnPolicy;
use crate::child::Child;
use crate::command::Command;
use crate::containment::mechanism::FrontReach;
use crate::elevation::front::TrackedKind;
#[cfg(target_os = "macos")]
use crate::error::ChildFate;
use crate::error::Error;
use crate::error::Failures;
#[cfg(all(test, target_os = "macos"))]
use crate::identity::ProcessId;
use crate::pipe::ParentEnd;
use crate::stdio::{Fd, ResolvedStdio};
use program::Invocation;

/// The Unix spawn of `cmd`, elevated or not.
pub(super) fn spawn(
    cmd: &mut Command,
    policy: SpawnPolicy,
    kernel: crate::identity::SpawnKernel,
) -> Result<Child, SpawnFailure> {
    // A Unix spawn reads this process's environment once, on the route it takes: the elevation backend's
    // `PATH`, the nesting marker, the `PATH` searched and the child's environment are all made from this
    // reading, so another thread's `set_var` is either wholly in it or wholly absent.
    let read_env = || crate::Env::from_process().not_started();
    // Elevation runs BEFORE the unelevated spawn's std::mem::take(cmd.fds_mut()), so the derived-command
    // build sees cmd's descriptors while they are still there.
    if cmd.get_elevate() {
        ensure_deliverable(cmd, &Invocation::of(cmd)).not_started()?;
        let inherited = read_env()?;
        let rewrite = crate::elevation::posix::rewrite(cmd, inherited.get("PATH"), policy).not_started()?;
        return spawn_derived(rewrite, policy, kernel, inherited);
    }
    with_invocation(cmd, |cmd, fds, invocation| {
        spawn_unelevated(cmd, fds, invocation, policy, kernel, read_env()?)
    })
}

/// Refuses `cmd` if a field its caller wrote cannot be handed to a child, before anything is opened, searched
/// or prepared: its environment calls and a NUL in any other field, by the caller's own name for it (an
/// elevation tool's command line shifts the arguments). In order: the program, the arguments, the environment,
/// `current_dir`, the program of `Auth::Askpass`.
///
/// `invocation` is the reading of `cmd`. A `commandline()` that does not split has no words to check:
/// [`Invocation::find`] refuses it.
pub(crate) fn ensure_deliverable(cmd: &Command, invocation: &Invocation<'_>) -> Result<(), Error> {
    if let Some(program) = invocation.program() {
        crate::lookup::refuse_nul(&program)?;
    }
    for (position, argument) in invocation.arguments() {
        ensure_no_nul(format_args!("argument {position}"), argument)?;
    }
    ensure_env_deliverable(cmd)?;
    if let Some(dir) = cmd.get_current_dir() {
        ensure_no_nul("current_dir()", dir.as_os_str())?;
    }
    if let crate::elevation::Auth::Askpass(program) = cmd.elevation_auth_with_secret() {
        ensure_no_nul("the Auth::Askpass program", program.as_os_str())?;
    }
    Ok(())
}

/// `InvalidInput` saying that `what` holds a NUL, if `value` does.
fn ensure_no_nul(what: impl std::fmt::Display, value: &std::ffi::OsStr) -> Result<(), Error> {
    if value.as_encoded_bytes().contains(&0) {
        return Err(Error::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{what} contains an embedded NUL"),
        )));
    }
    Ok(())
}

/// Unix: hands `spawn` the one reading of `cmd`, once every field its caller wrote is found deliverable
/// ([`ensure_deliverable`]).
///
/// `spawn` gets the descriptors apart, so that it can take them while the reading borrows the command. What it
/// leaves of them stays `cmd`'s.
fn with_invocation<T>(
    cmd: &mut Command,
    spawn: impl FnOnce(&Command, &mut BTreeMap<Fd, ResolvedStdio>, Invocation<'_>) -> Result<T, SpawnFailure>,
) -> Result<T, SpawnFailure> {
    let mut fds = std::mem::take(cmd.fds_mut());
    let invocation = Invocation::of(cmd);
    let spawned = ensure_deliverable(cmd, &invocation)
        .not_started()
        .and_then(|()| spawn(cmd, &mut fds, invocation));
    *cmd.fds_mut() = fds;
    spawned
}

/// Spawns the command an elevated one was rewritten to, and writes its password.
///
/// Its program is the backend, so a failed exec is the error
/// [`exec_failed`](crate::elevation::posix::exec_failed) makes of it. Any other failure, a bad `current_dir`
/// among them, is not the backend's. The command of an already elevated caller has no backend.
pub(crate) fn spawn_derived(
    rewrite: crate::elevation::posix::PosixRewrite,
    policy: SpawnPolicy,
    kernel: crate::identity::SpawnKernel,
    inherited: crate::Env,
) -> Result<Child, SpawnFailure> {
    let crate::elevation::posix::PosixRewrite {
        mut derived,
        password_write,
        backend_path,
    } = rewrite;
    // A failure from here is marked as a front's by `spawn_unelevated`, from the report the
    // derived command carries, and by `finish_elevated`, from the report the child carries.
    let mut fds = std::mem::take(derived.fds_mut());
    let spawned = spawn_unelevated(&derived, &mut fds, Invocation::of(&derived), policy, kernel, inherited);
    let child = match backend_path.as_deref() {
        Some(backend) => spawned.map_err(|f| f.map_exec(|e| crate::elevation::posix::exec_failed(e, backend)))?,
        None => spawned?,
    };
    let written = password_write.map_or(Ok(()), |pw| pw.write_after_spawn());
    // The child already carries the report, so a failed password write's teardown words a
    // front's refused kill as `Unkillable`.
    finish_elevated(child, written)
}

/// Finish a POSIX elevated spawn whose deferred password write returned `written`.
///
/// On a failed write the child is torn down: it never committed, so it is still armed. The write's
/// failure is the error's cause.
///
/// The backend has run by now, so the program may have started: a backend that needed no password
/// runs it without reading one.
pub(crate) fn finish_elevated(child: Child, written: Result<(), Error>) -> Result<Child, SpawnFailure> {
    let Err(write_err) = written else {
        return Ok(child);
    };
    debug_assert!(
        child.armed,
        "finish_elevated takes an uncommitted child, which is still armed"
    );
    let behind_front = child.proc.tracked_kind().front().is_some();
    let torn = child.tear_down_or_hand_back(
        crate::containment::dispatch::TeardownCaller::FinishElevated,
        crate::child::owned::teardown::Disposition::HandBack,
    );
    Err(failed_after_the_spawn(write_err, torn, behind_front))
}

/// The spawn that asks for no elevation, whatever this process already has: resolve stdio, wire
/// program/args, spawn, attach, read identity, adopt. Shared by the ordinary path and the elevation paths'
/// already-elevated / derived-command continuations (which must spawn without re-entering the elevation
/// branch).
///
/// Every failure says whether the program could have started; see [`SpawnFailure`]. One that
/// says so is marked as a front's when the command's report names one.
///
/// `fds` are `cmd`'s descriptors, which the spawn takes, and `invocation` is the reading of `cmd`.
/// `inherited` is this process's environment as the spawn read it; the spawn reads no other.
pub(crate) fn spawn_unelevated(
    cmd: &Command,
    fds: &mut BTreeMap<Fd, ResolvedStdio>,
    invocation: Invocation<'_>,
    policy: SpawnPolicy,
    kernel: crate::identity::SpawnKernel,
    inherited: crate::Env,
) -> Result<Child, SpawnFailure> {
    // Read now: a failed spawn's teardown needs the front before a `Child` exists.
    let behind_front = TrackedKind::of(cmd.elevation_report()).front().is_some();
    spawn_reported(cmd, fds, invocation, policy, kernel, inherited, Ordinary)
        .map(|(child, ())| child)
        .map_err(|failure| if behind_front { failure.behind_front() } else { failure })
}

/// Linux: [`spawn_uncommitted`](super::spawn_uncommitted) of `cmd`, which is not elevated, with its child held before its
/// `execve`. Returns the child with its hold; the child is still uncommitted.
#[cfg(target_os = "linux")]
pub(crate) fn spawn_held<K: crate::identity::Kernel + Send + 'static>(
    cmd: &mut Command,
    policy: SpawnPolicy,
    kernel: K,
) -> Result<(Child, hold::Hold), SpawnFailure> {
    assert_spawn_lock_not_held();
    debug_assert!(!cmd.get_elevate(), "a held spawn is never elevated");
    with_invocation(cmd, |cmd, fds, invocation| {
        spawn_reported(
            cmd,
            fds,
            invocation,
            policy,
            crate::identity::spawn_kernel(kernel),
            crate::Env::from_process().not_started()?,
            fork_spawn::Held,
        )
    })
}

/// How [`spawn_reported`] starts its child, and what it hands back beside it.
pub(super) trait Start {
    /// What the spawn hands back beside its child.
    type Hold;

    /// The child waits before its `execve` until its hold is released, which only `resume`
    /// does, so a failure of the spawn after the start never ran the program. Only Linux has such a start.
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
pub(super) struct Ordinary;

impl Start for Ordinary {
    type Hold = ();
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

/// Unix: [`spawn_unelevated`], started as `start` says. The child's box holds the elevation report the command
/// carries.
pub(super) fn spawn_reported<S: Start>(
    cmd: &Command,
    fds: &mut BTreeMap<Fd, ResolvedStdio>,
    invocation: Invocation<'_>,
    policy: SpawnPolicy,
    kernel: crate::identity::SpawnKernel,
    inherited: crate::Env,
    start: S,
) -> Result<(Child, S::Hold), SpawnFailure> {
    let elevation = cmd.elevation_report().cloned();
    #[cfg(target_os = "linux")]
    let front = TrackedKind::of(elevation.as_ref()).front();
    // Taken, not borrowed, so the caller's file closes in this process once the child has its copy.
    let fds = std::mem::take(fds);

    let mut steps = in_child::InChild::default();
    let child_env::ChildEnvironment {
        env, marker_present, ..
    } = child_env::child_env_of(cmd, inherited);
    let exec = {
        // Before anything is made (stdio, a cgroup leaf), so a bare name that is nowhere fails the spawn
        // with nothing to tear down.
        let exec = invocation.find(&env, cmd.get_on_lookup_error()).not_started()?;
        if let Some(dir) = &exec.cwd {
            enter_in_child(&mut steps, dir);
        }
        exec
    };
    #[cfg(target_os = "macos")]
    if cmd.get_close_fds() {
        steps.close_inherited(in_child::FdListing::open().map_err(Error::Io).not_started()?);
    }

    let reserved = reserved_fds(&fds);

    // Phase 1 (before spawn): root detection + pre-spawn containment setup, whose in-child steps go
    // into `steps` (order and why: see `in_child`).
    //
    // On macOS, `prepare` also clears FD_CLOEXEC on the marker write end for the forked
    // child only (the supervisor's own copy stays CLOEXEC — see `fdmarker::install`'s doc
    // comment). That leaves a real, bounded window — between the clear and this spawn's own
    // `exec` — where a truly concurrent, unrelated `fork()` on another thread of THIS process
    // could transiently inherit the marker fd and carry it past its own `exec`. The shared,
    // process-wide `spawn_lock` is widened on macOS to enclose `prepare` through `clone_child`'s
    // `drop(steps)`, closing that window against every other cosca-originated spawn; `install`'s doc
    // comment names the residual (a spawn racing this one via a path outside cosca's own spawn
    // functions) that no local code can close. It is let go in between only for a spawn that has no
    // marker.
    //
    // The macOS start (`fork_spawn::start`) builds the child's box from the unique id the child sends before
    // its moved channel.
    #[cfg(target_os = "macos")]
    let (mut prepared, pid, owned, unique, parent_ends) = {
        debug_assert!(
            elevation.is_none() || cmd.flags_request().suspended != Some(crate::Suspension::StartSuspended),
            "a start-suspended command has no elevation report"
        );
        let program = program_for(cmd, &exec, &env).not_started()?;
        let own = fork_spawn::own_id(&*kernel).not_started()?;
        let mut guard = spawn_lock();
        // Under the lock, which macOS needs to make a pipe (see `pipe::unix::child_pipe`).
        let parent_ends = resolve_into_fork(&mut steps, &fds).not_started()?;
        let mut prepared = crate::containment::prepare(
            &mut steps,
            &cmd.contain_request(),
            marker_present,
            &reserved,
            cmd.fd_marker_suppressed(),
            policy.teardown_warn_after,
            &kernel,
        )
        .not_started()?;
        if prepared.marker_failure.is_some() {
            // Logged with the lock released and no child yet: the logger is the application's code, and
            // may take the lock or panic. The lock can be let go here: there is no marker, every
            // descriptor made so far is close-on-exec, and the start makes its kqueues and gate after this.
            drop(guard);
            prepared.warn_if_unmarked();
            guard = spawn_lock();
        }
        let on_failure = fork_spawn::OnFailure { policy, elevation };
        let (child, prepared) = fork_spawn::start(&program, steps, prepared, kernel, own, on_failure, guard)?;
        (prepared, child.pid, child.owned, child.unique, parent_ends)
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
            &reserved,
            cmd.fd_marker_suppressed(),
            policy.teardown_warn_after,
            &kernel,
        )
        .not_started()?;
        // A front this host could not place after a cgroup kill is refused before it is spawned,
        // whichever check found it: the leaf's own, or the front's. The error is then its one report.
        prepared.settle_unplaceable(front.is_some()).not_started()?;
        if let Some(leaf) = prepared.cgroup_leaf.as_ref().filter(|_| front.is_some()) {
            crate::containment::cgroup::front_placement(
                &kernel,
                || leaf.id(),
                crate::containment::cgroup::TaskKind::Front,
            )
            .map_err(crate::containment::cgroup::CheckFailure::into_error)
            .not_started()?;
        }
        let program = program::Program::of(&exec, &env);

        let guard = spawn_lock();
        let on_failure = fork_spawn::OnFailure {
            policy,
            elevation,
            prepared: &mut prepared,
        };
        let (started, hold) = start.start(&program, steps, kernel, on_failure, guard)?;
        (prepared, started.pid, started.owned, parent_ends, hold)
    };
    // Phase 2 (after spawn, before adopt): attach the mechanism (job/cgroup/...).
    // `prepared` is consumed here: Linux cgroup leaf ownership moves to the tree's cgroup mechanism.
    // Linux holds the child through the box over the pidfd its clone gave it. Every arm below tears
    // down or adopts this one handle.
    let front = owned.tracked_kind().front();
    // A front's leaf subtree, captured while it exists: a failure arm drops the leaf, killing it.
    #[cfg(target_os = "linux")]
    let reach = front_subtree(front.and(prepared.cgroup_leaf.as_ref()));
    #[cfg(target_os = "macos")]
    let reach = FrontReach::none();
    if front.is_some() {
        prepared.watch_front(pid);
    }
    // Read the identity while the child is still unreaped, and check the read against what the spawn
    // holds of the child: the box's pidfd on Linux; on macOS the identity is the unique id the child
    // sent, checked against what the pid holds now (the pid alone does not say whom it names once
    // something else has reaped the child). The attach takes this identity and does not re-read the
    // root's, so a reap and reuse after the check cannot make the containment name a stranger. Nothing
    // here reaps the child, so this is also the identity the adopted `OwnedChild` takes.
    #[cfg(test)]
    fault::run_at(fault::SpawnPoint::BeforeIdentity, pid);
    let (resolved, cause, mut why) = resolve_identity(
        #[cfg(target_os = "linux")]
        owned.kernel(),
        pid,
        &owned,
        #[cfg(target_os = "macos")]
        unique,
    );
    let (owned, prepared, reach, id) = match resolved {
        crate::identity::Resolved::Found(id) => (owned, prepared, reach, Ok(id)),
        outcome => {
            let check = (outcome, cause);
            let (owned, prepared, reach, error) = fork_spawn::keep_or_tear_down(
                owned,
                pid,
                #[cfg(target_os = "macos")]
                unique,
                prepared,
                check,
                reach,
                S::HOLDS,
                policy,
                &mut why,
            )?;
            (owned, prepared, reach, Err(error))
        }
    };
    #[cfg(target_os = "linux")]
    let handle = crate::containment::ChildHandle {
        pid,
        pidfd: owned.os_handle(),
    };
    #[cfg(test)]
    fault::run_at(fault::SpawnPoint::BeforeAttach, pid);
    // What the attach did not consume of the identity read: what the child becomes, and what the
    // failure arms tear down by.
    let id_read = id.as_ref().ok().copied();
    let attachment = match attach_or_fault(
        pid,
        id,
        #[cfg(target_os = "linux")]
        handle,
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
            assert_attach_cannot_fail(&failure.cause);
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
                            reach,
                            disposition: crate::child::owned::teardown::Disposition::HandBack,
                            policy,
                        },
                        why,
                    )
                },
            ));
        }
    };
    let child = Child::from_parts(owned, id_read, parent_ends, attachment, policy, cmd.stop_action());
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
    owe_failed_kills(failure.cleanup.as_ref(), why);
    crate::containment::dispatch::AttachFailure {
        not_started: true,
        cleanup: None,
        left_running: None,
        ..failure
    }
}

/// Linux: owes `why`, the failed spawn's one warn, each kill of the spawn's containment that `failed`
/// ([`Prepared::tear_down`](crate::containment::Prepared::tear_down)).
#[cfg(target_os = "linux")]
pub(super) fn owe_failed_kills(failed: Option<&Failures>, why: &mut Diagnosis) {
    for failure in failed.into_iter().flat_map(|failures| failures.iter()) {
        why.add(format_args!(
            "a kill of the spawn's tree failed, so its members may be left running: {report}",
            report = crate::error::Report(failure.as_ref())
        ));
    }
}

/// macOS: an attach reads nothing, and one that needs the root's identity is made only with it, so it
/// cannot fail.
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

/// macOS: what is known of a child that [`leave_child_without_id`] gives up.
#[cfg(target_os = "macos")]
#[allow(
    clippy::large_enum_variant,
    reason = "made once, at the end of a failed spawn, and never stored"
)]
pub(super) enum Unidentified {
    /// Its program did not start.
    NeverStarted,
    /// It is this elevation front, which is sent nothing, and may have started its program.
    BehindFront(crate::elevation::front::Front),
    /// It may have started its program. `holders` is its marker's tree
    /// ([`Prepared::marker_holders`](crate::containment::Prepared::marker_holders)), if one is to be swept.
    MayHaveStarted { holders: Option<crate::containment::Tree> },
}

/// macOS: gives up the child `pid`, whose unique id never reached this process, so nothing shows its pid
/// still names it and no `MacosChild` can be built: it is not signalled or waited on by pid, and is left
/// unreaped. The holders `left` names are swept once and waited for, with `policy`'s threshold for the wait's
/// warn.
///
/// A child that never started its program fails the spawn `NotStarted` with `error`, which has no place for
/// the pid: a warn names it. Any other may have started it: the failure's `detail` names the pid and says
/// what the sweep did. Its fate is `Killed` only when the sweep's kill and wait succeeded with the child
/// among the holders it reached; a failure of either is in the failure's `cleanup`.
#[cfg(target_os = "macos")]
pub(super) fn leave_child_without_id(pid: u32, error: Error, left: Unidentified, policy: SpawnPolicy) -> SpawnFailure {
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
    let swept = holders.as_ref().map(|holders| sweep_tree(holders, pid, policy, |_| ()));
    let (fate, tree, left) = match swept {
        None => (
            ChildFate::Running { id: None },
            "; its tree, if it started one, was not killed".to_owned(),
            None,
        ),
        Some(TreeSweep {
            answer,
            waited,
            among,
            between: (),
        }) => {
            let mut tree = format!("; {}", holders_swept(answer.is_ok()));
            if waited.is_err() {
                tree.push_str("; their exit could not all be seen");
            }
            let fate = if answer.is_ok() && waited.is_ok() && among {
                ChildFate::Killed
            } else {
                if answer.is_ok() && !among {
                    tree.push_str("; the child was not found among its marker's holders");
                }
                ChildFate::Running { id: None }
            };
            let left = [answer.err(), waited.err()].into_iter().flatten().map(Arc::new);
            (fate, tree, Failures::collect(left))
        }
    };
    let unshown = format!(
        "child {pid} cannot be shown to be ours: its unique id never reached this process; it is left \
         unreaped, with nothing signalled or waited on by pid{tree}"
    );
    SpawnFailure::started(error, fate, None)
        .with_detail(joined([
            Some(unshown),
            // It was not looked at: nothing shows that its pid is still its own.
            front.map(|front| {
                NotKilled::in_words("nothing shows that the pid is still its own")
                    .reason(Some(pid), LookedAt::Front(front))
            }),
        ]))
        .with_cleanup(left)
}

/// macOS: what [`sweep_tree`] did.
#[cfg(target_os = "macos")]
pub(super) struct TreeSweep<R> {
    /// The kill's answer. In place of a root that the kill left it has an [`Error::Unassessable`], for what the root may
    /// have forked since the kill listed its tree: the root's own failure is `between`'s.
    pub(super) answer: Result<(), Error>,
    /// The wait's, for the members it killed.
    pub(super) waited: Result<(), Error>,
    /// Whether a holder with the child's pid was among those the kill reached, for a child whose identity is not known.
    /// Meaningful only for an unreaped one: a reaped one's pid can name another holder. A tree that knows its root has
    /// what became of it in the [`SweptChild`] that `between` is given.
    pub(super) among: bool,
    /// What the caller's step between the two returned.
    pub(super) between: R,
}

/// macOS: what a kill of its tree did to a child ([`sweep_tree`]), which its owner then ends.
#[cfg(target_os = "macos")]
pub(super) enum SweptChild {
    /// The kill reached it.
    Reached,
    /// The kill sent it nothing, or found it gone at its send: it had ended.
    Ended,
    /// Its one send was tried, and failed: the OS's own error.
    Refused(Error),
    /// It was sent nothing: the kill did not meet it, or, as it has logged, could not try its send.
    NotTried,
}

/// macOS: kills `tree`, the marker's holders or the walk of the child `pid`, reaped or not
/// ([`Prepared::tree_to_kill`](crate::containment::Prepared::tree_to_kill),
/// [`Prepared::marker_holders`](crate::containment::Prepared::marker_holders)), runs `between`, and waits for
/// the members it killed to exit, with `policy`'s threshold for the wait's warn.
///
/// A caller that ends the child itself does so in `between`: the wait makes a kqueue per member still there,
/// and a reaped child needs none. `between` is given what the kill did to the child, which is the tree's root: one whose
/// send was tried is sent no second one. A tree that does not know its root
/// ([`marker_holders`](crate::containment::Prepared::marker_holders)) says [`NotTried`](SweptChild::NotTried).
#[cfg(target_os = "macos")]
pub(super) fn sweep_tree<R>(
    tree: &crate::containment::Tree,
    pid: u32,
    policy: SpawnPolicy,
    between: impl FnOnce(SweptChild) -> R,
) -> TreeSweep<R> {
    use crate::containment::dispatch::TreeKillOutcome;
    use crate::containment::RootReach;

    let (report, wait) = tree.kill_unsettled(None).split_unrooted();
    debug_assert!(
        !matches!(report.outcome, TreeKillOutcome::Skipped(_)),
        "a kill given no root skips none"
    );
    let (root_left, answer) = match report.outcome.into_result() {
        Ok(()) => (None, Ok(())),
        Err(left) => left.beside_the_roots_end(),
    };
    let among = wait.members().iter().any(|id| id.pid() == pid);
    let child = match (wait.root_reach(), root_left) {
        (RootReach::Reached, None) => SweptChild::Reached,
        (RootReach::Ended, None) => SweptChild::Ended,
        (RootReach::SendFailed, Some(Error::MemberNotKilled { source, .. })) => SweptChild::Refused(
            Arc::into_inner(source).expect("the kill's record is gone, so the root's failure has one owner"),
        ),
        (RootReach::NotReached, None) | (RootReach::Unknown, Some(_)) => SweptChild::NotTried,
        (reach @ (RootReach::Reached | RootReach::Ended | RootReach::NotReached), Some(left)) => {
            unreachable!("the kill left a root that is {reach:?}: {left:?}")
        }
        (RootReach::SendFailed, Some(left)) => unreachable!("a failed send that names no process: {left:?}"),
        (reach @ (RootReach::SendFailed | RootReach::Unknown), None) => {
            unreachable!("the kill told no failure of a root that is {reach:?}")
        }
    };
    let between = between(child);
    TreeSweep {
        answer,
        waited: wait_for_killed_members(wait.without_root(), pid, policy),
        among,
        between,
    }
}

/// macOS: the wait for the members a sweep of child `pid`'s tree killed. Past `policy`'s threshold
/// it warns once ([`warn_sweep_still_waiting`]) and goes on waiting, unbounded.
#[cfg(target_os = "macos")]
pub(super) fn wait_for_killed_members(
    wait: crate::containment::KillWait<'_>,
    pid: u32,
    policy: SpawnPolicy,
) -> Result<(), Error> {
    crate::wait::teardown_warn::wait_warning(
        wait,
        crate::wait::teardown_warn::Due::in_(policy.teardown_warn_after),
        |wait, until| wait.members_exited_by(until),
        |after| warn_sweep_still_waiting(pid, after),
        |wait| wait.wait(None),
    )
}

/// macOS: the one `warn` of [`wait_for_killed_members`] past `after`; the wait goes on.
#[cfg(target_os = "macos")]
fn warn_sweep_still_waiting(pid: u32, after: std::time::Duration) {
    log::warn!(
        "the killed members of child {pid}'s tree have not all exited {after:?} after their kill; still \
         waiting for them to exit"
    );
}

/// macOS: what a sweep of a child's marker holders did, for the `detail` of the spawn's error, whose
/// `cleanup` has the sweep's failure. `all`: it killed every holder.
#[cfg(target_os = "macos")]
fn holders_swept(all: bool) -> &'static str {
    if all {
        "its marker's holders were killed, and the rest of its tree (its process group, the processes its pid \
         parents) was not"
    } else {
        "its marker's holders were not all killed, and the rest of its tree was not"
    }
}

/// macOS: the program of `exec` with the environment `env` names, stopped by its exec if `cmd` asks for a
/// start-suspended child.
#[cfg(target_os = "macos")]
fn program_for(cmd: &Command, exec: &program::Exec<'_>, env: &crate::Env) -> Result<program::Program, Error> {
    let program = program::Program::of(exec, env);
    if cmd.flags_request().suspended == Some(crate::Suspension::StartSuspended) {
        program.start_suspended()
    } else {
        Ok(program)
    }
}

/// `chdir` to `dir` in the child, before its exec, so a relative program is read against the
/// directory the child runs in, both relative to the cwd it inherited (see
/// `crate::lookup::exact::anchor_posix`).
fn enter_in_child(steps: &mut in_child::InChild, dir: &std::path::Path) {
    steps.enter(program::cstring(dir.as_os_str()));
}

/// The fd map's mappings of the child ends above stdio: each `dup2`ed onto its number in the child.
fn fd_mappings(child_ends: BTreeMap<Fd, ChildEnd>) -> BTreeMap<std::os::fd::RawFd, ChildEnd> {
    child_ends.into_iter().map(|(fd, end)| (fd.raw(), end)).collect()
}

/// [`resolve_stdio`] for a spawn on the fork-exec core ([`fork_spawn`]): the child's own steps `dup2` each
/// end onto its number, 0/1/2 in a plan of their own that runs first, and each fd >= 3 end in the fd map,
/// which runs last. Returns every parent end. The caller's `prepare` adds its steps after.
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

/// Unix: every child fd number above stdio that a spawn occupies, so the macOS fd-marker install places
/// its own descriptor above all of them rather than colliding with a user mapping. `prepare` ignores
/// it on Linux.
pub(crate) fn reserved_fds(fds: &BTreeMap<Fd, ResolvedStdio>) -> Vec<i32> {
    fds.keys().map(|fd| fd.raw()).filter(|&n| n >= 3).collect()
}

/// Why a failed spawn's cleanup can leave the root's process group unkilled.
#[cfg(target_os = "linux")]
const GROUP_LEFT_BECAUSE: &str = "nothing killed the group";
#[cfg(target_os = "macos")]
const GROUP_LEFT_BECAUSE: &str = "macOS has no exact kill of a process group, so the group is sent nothing";

/// Owes `why` that members of the process group of the root `unkilled` may be left running. `None`: the group is
/// not the containment, or its kill was delivered.
pub(crate) fn note_group_left_running(unkilled: Option<u32>, why: &mut Diagnosis) {
    if let Some(pid) = unkilled {
        why.add(format_args!(
            "members of the process group of pid {pid} may be left running: {GROUP_LEFT_BECAUSE}"
        ));
    }
}

/// What places an elevation front once its `leaf` is gone (`None`: it has none), read while the leaf exists: a
/// failure arm drops the leaf, killing it. A failed read is logged here at `debug`: only a teardown that looks at
/// the front puts it in an error, and a spawn that succeeds makes none.
#[cfg(target_os = "linux")]
pub(crate) fn front_subtree(leaf: Option<&crate::containment::cgroup::CgroupLeaf>) -> FrontReach {
    FrontReach(leaf.map(|leaf| leaf.subtree()).transpose().inspect_err(|unread| {
        log::debug!(
            "spawn: an elevation front's leaf subtree cannot be read ({report}); its teardown cannot place it",
            report = crate::error::Report(unread)
        );
    }))
}

#[cfg(test)]
#[path = "embedded_nul_tests.rs"]
mod embedded_nul_tests;

#[cfg(test)]
#[path = "derived_tests.rs"]
pub(crate) mod derived_tests;
