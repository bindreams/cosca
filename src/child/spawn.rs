//! The spawn: resolve the crate's `Stdio` model, wire the program and arguments, and adopt the child into
//! an `OwnedChild`. On Linux and macOS the child is made by the fork-exec core (`child::spawn::fork_exec`,
//! through `fork_spawn`); on Windows by `CreateProcessW` (`windows_raw`).

use std::collections::BTreeMap;

use crate::child::owned::OwnedChild;
#[cfg(unix)]
pub(crate) use crate::child::spawn::failure::failed_after_the_spawn;
pub(crate) use crate::child::spawn::failure::{
    after_the_spawn, failed_after_teardown, Classify, NotStartedCause, SpawnFailure,
};
use crate::child::spawn::policy::SpawnPolicy;
use crate::child::Child;
use crate::command::{Command, EnvOp};
use crate::error::Error;
use crate::identity::ProcessId;
use crate::pipe::ParentEnd;
use crate::stdio::{Direction, Fd, ResolvedStdio};

// A child-side descriptor, which the child `dup2`s onto its number.
#[cfg(unix)]
pub(crate) type ChildEnd = std::os::unix::io::OwnedFd;
use crate::child::owned::teardown::joined;
#[cfg(unix)]
use program::Invocation;
#[cfg(windows)]
pub(crate) use windows_child_end::ChildEnd;

// What the rest of the crate and the spawn's other modules reach of the Unix spawn.
#[cfg(unix)]
pub(crate) use unix::note_group_left_running;
#[cfg(target_os = "linux")]
pub(crate) use unix::spawn_held;
#[cfg(all(test, target_os = "macos"))]
use unix::wait_for_killed_members;
#[cfg(all(test, unix))]
pub(crate) use unix::{derived_tests, finish_elevated};
#[cfg(unix)]
use unix::{ensure_deliverable, spawn_derived, spawn_unelevated, with_invocation};
#[cfg(target_os = "linux")]
use unix::{front_subtree, owe_failed_kills, Start};
#[cfg(target_os = "macos")]
use unix::{leave_child_without_id, sweep_tree, SweptChild, TreeSweep, Unidentified};
#[cfg(all(test, unix))]
use unix::{spawn_reported, Ordinary};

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
    spawn_committed(cmd, SpawnPolicy::SYNC, kernel)
}

/// The spawn, sync and async: [`spawn_uncommitted`], then [`commit`](Child::commit) with the `kill_on_drop`
/// of `cmd`.
pub(crate) fn spawn_committed<K: crate::identity::Kernel + Send + 'static>(
    cmd: &mut Command,
    policy: SpawnPolicy,
    kernel: K,
) -> Result<Child, SpawnFailure> {
    // Read from the caller's command: an elevation spawns a derived one.
    let kill_on_drop = cmd.get_kill_on_drop();
    spawn_uncommitted(cmd, policy, kernel)?.commit(kill_on_drop)
}

/// [`spawn_committed`] up to its [`commit`](Child::commit): the child is armed whatever `cmd`'s
/// `kill_on_drop` says, so dropping it tears it down. `policy` is every teardown's of the child it makes: a
/// failed spawn's, the handle's own, its cgroup leaf's drain, and the `Unreaped` they hand back.
pub(crate) fn spawn_uncommitted<K: crate::identity::Kernel + Send + 'static>(
    cmd: &mut Command,
    policy: SpawnPolicy,
    kernel: K,
) -> Result<Child, SpawnFailure> {
    spawn_over(cmd, policy, crate::identity::spawn_kernel(kernel))
}

/// Refuses `cmd` if one of its environment calls cannot be handed to a child. Windows checks the other fields
/// where it reads them.
fn ensure_env_deliverable(cmd: &Command) -> Result<(), Error> {
    for op in cmd.env_ops() {
        match op {
            EnvOp::Set(key, value) => crate::lookup::env::ensure_child_pair(key, value)?,
            EnvOp::Remove(key) => crate::lookup::env::ensure_no_nul_key(key)?,
            EnvOp::Clear => {}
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
    // Once, before the routes split (elevated or not).
    #[cfg(windows)]
    ensure_env_deliverable(cmd).not_started()?;
    // One reading before the routes split; see `windows_raw::SpawnEnv`.
    #[cfg(windows)]
    let env = windows_raw::spawn_env(cmd).not_started()?;
    // A Unix spawn reads this process's environment once, on the route it takes: the elevation backend's
    // `PATH`, the nesting marker, the `PATH` searched and the child's environment are all made from this
    // reading, so another thread's `set_var` is either wholly in it or wholly absent.
    #[cfg(unix)]
    let read_env = || crate::Env::from_process().not_started();
    // Elevation runs BEFORE the unelevated spawn's std::mem::take(cmd.fds_mut()), so the
    // effect layers see/modify cmd's descriptors while they are still there (the honest Windows
    // reject gate and the POSIX derived-command build both depend on it).
    if cmd.get_elevate() {
        #[cfg(windows)]
        {
            return crate::elevation::windows::spawn_elevated(cmd, &env, policy, kernel);
        }
        #[cfg(unix)]
        {
            ensure_deliverable(cmd, &Invocation::of(cmd)).not_started()?;
            let inherited = read_env()?;
            let rewrite = crate::elevation::posix::rewrite(cmd, inherited.get("PATH"), policy).not_started()?;
            return spawn_derived(rewrite, policy, kernel, inherited);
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
    #[cfg(unix)]
    return with_invocation(cmd, |cmd, fds, invocation| {
        spawn_unelevated(cmd, fds, invocation, policy, kernel, read_env()?)
    });
    #[cfg(windows)]
    windows_raw::spawn_raw(cmd, &env, policy, kernel)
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
/// This blocks while a spawn on another thread holds the lock. On Linux that can last until that spawn's
/// child has reached its `exec`. While you hold the guard, every cosca spawn in the process may wait for
/// you, so do not wait for anything under it, above all not for a thread that spawns through cosca.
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
/// (inheriting when unconfigured) and every configured fd >= 3. What is done with the ends (the steps of a
/// fork, the handle table of a `CreateProcessW`) stays with each spawn.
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
/// parent stream.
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
///   kept without an identity ([`kept_without_identity`]): the check is logged at debug, and said
///   above it only by a spawn that then fails for another cause. On pidfs the pidfd, not the pid,
///   named the read, so the peek does not check it: it shows whether another party reaped the child.
/// - **macOS:** the key is `unique`, the unique id the child sent before `exec`, which the box
///   carries too; nothing is read by pid for it. The peek then compares the pid's current unique id
///   with it: a mismatch is `Foreign`, an unreadable id is an error (`Unknown`), and `Orphaned`
///   (held by launchd after its tracer died) is `Gone`, as every foreign verdict is.
/// - **Windows:** the read is of the process handle the box holds, not a second open of the pid (an
///   elevated child's can be refused), and the handle pins the pid, so the read stands and there is no
///   check.
///
/// What the check found out, when it could not show the read named our child, comes back as a
/// [`Diagnosis`]: the failed spawn's error or its teardown's `warn` says it, unless the child is kept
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
/// failed spawn's report, and the notes the failed spawn's teardown adds.
///
/// The spawn's failure arm hands it to the teardown it runs. The error of a program that may have started
/// takes it into its `detail` ([`take_owed`](Diagnosis::take_owed)). The error of one that did not start has
/// no place for it: a teardown that warns [`fold`](Diagnosis::fold)s it into its text, so the check and
/// the teardown are one record, and one that does not leaves the diagnosis to be logged on its own when it
/// is dropped.
///
/// The keep rule: a child kept without an identity ([`kept_without_identity`]) owes no failure for
/// the read or check that left it so, and a spawn that fails for the check has it in its error, so that text
/// is held apart. It is owed, ahead of the rest, only for a spawn that failed for another cause
/// ([`owe_carried_check`](Diagnosis::owe_carried_check)), and is otherwise logged at `debug`. A note
/// added after that is the failure's own, and still warns.
#[derive(Debug, Default)]
pub(crate) struct Diagnosis {
    owed: Option<String>,
    /// The text of the read or check that an error carries, until it is owed.
    carried_check: Option<String>,
    /// The error of the failed check, until [`identity_check_error`] builds the spawn's error from it.
    failed_check: Option<std::io::Error>,
}

impl Diagnosis {
    /// A diagnosis to carry.
    #[cfg(unix)]
    fn of(text: String) -> Diagnosis {
        Diagnosis {
            owed: Some(text),
            carried_check: None,
            failed_check: None,
        }
    }

    /// A diagnosis of a check that failed with `error`.
    #[cfg(unix)]
    fn of_failed_check(text: String, error: std::io::Error) -> Diagnosis {
        Diagnosis {
            owed: Some(text),
            carried_check: None,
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

    /// Owes the carried check, ahead of what is owed: for a failed spawn whose cause is not that check.
    pub(crate) fn owe_carried_check(&mut self) {
        self.owed = joined([self.carried_check.take(), self.owed.take()]);
    }

    /// Whether the diagnosis is still owed, so a warn that folds it is the event's one warn.
    pub(crate) fn is_owed(&self) -> bool {
        self.owed.is_some()
    }

    /// `text`, led by the diagnosis if it is still owed, which it then no longer is.
    pub(crate) fn fold(&mut self, text: impl std::fmt::Display) -> String {
        match self.owed.take() {
            Some(owed) => format!("{owed}; {text}"),
            None => text.to_string(),
        }
    }

    /// The diagnosis owed, for the error's `detail`, or as a warn of its own for a teardown with no clause
    /// to fold it into: `None` if none is. The carried check is not taken: it stays for the drop, at `debug`.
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
        if let Some(check) = self.carried_check.take() {
            log::debug!("{check}");
        }
        if let Some(diagnosis) = self.owed.take() {
            log::warn!("{diagnosis}");
        }
    }
}

/// The `Unknown` arm of an identity read, for every spawn that goes on without the identity: the child is
/// kept with none, and a containment that needs one fails the attach with the returned error. The keep is
/// logged at `debug`. The failed read or check is held in `why`, for a spawn that fails after it (see
/// [`Diagnosis`]'s keep rule).
pub(crate) fn kept_without_identity(pid: u32, cause: crate::identity::UnknownCause, why: &mut Diagnosis) -> Error {
    let error = identity_check_error(crate::identity::Resolved::Unknown, cause, why);
    // `carried_check` has the cause; this line says only its own layer.
    log::debug!("child {pid}: {error}; the child is kept without an identity");
    why.carried_check
        .get_or_insert_with(|| format!("child {pid}: {}", crate::error::Report(&error)));
    error
}

/// The error of an identity check that came to `outcome`, which is not `Found`: the failed check's own when
/// the read was `Found` and the check through the handle failed (its error is the source), else
/// [`spawn_identity_error`]'s. In the first case the error carries the check, so `why` holds it as carried.
fn identity_check_error(
    outcome: crate::identity::Resolved<ProcessId>,
    cause: crate::identity::UnknownCause,
    why: &mut Diagnosis,
) -> Error {
    let Some(source) = why.failed_check.take() else {
        return spawn_identity_error(outcome, cause);
    };
    why.carried_check = why.owed.take();
    Error::Unassessable {
        detail: "the spawned child's identity could not be checked against its handle".into(),
        source: Some(Error::io_cause(source)),
    }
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
        #[cfg(target_os = "linux")]
        {
            let mut prepared = prepared;
            prepared.settle_verdict(child);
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
        static SPAWN_PID: Cell<Option<u32>> = const { Cell::new(None) };
        static BEFORE_IDENTITY: crate::oneshot_hook::OneShotHook = const { crate::oneshot_hook::OneShotHook::new() };
        static BEFORE_ATTACH: crate::oneshot_hook::OneShotHook = const { crate::oneshot_hook::OneShotHook::new() };
        static AFTER_IDENTITY_READ: crate::oneshot_hook::OneShotHook = const { crate::oneshot_hook::OneShotHook::new() };
        static TEARDOWN_REAPS: std::cell::RefCell<Option<Vec<TeardownReap>>> = const { std::cell::RefCell::new(None) };
    }

    /// The identity read says another process holds the pid. Unix only: the read of a Windows handle
    /// never says so.
    #[cfg(unix)]
    pub(crate) fn set_force_identity_vanished(on: bool) {
        FORCE_VANISH.with(|f| f.set(on));
    }
    /// The identity read is refused (`Unknown`).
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
    }

    fn hook_at(point: SpawnPoint) -> &'static std::thread::LocalKey<crate::oneshot_hook::OneShotHook> {
        match point {
            SpawnPoint::BeforeIdentity => &BEFORE_IDENTITY,
            SpawnPoint::BeforeAttach => &BEFORE_ATTACH,
            SpawnPoint::AfterIdentityRead => &AFTER_IDENTITY_READ,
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

    /// Record the pid and status of every child whose teardown on this thread reaps it after a kill
    /// ([`TeardownWait`](crate::child::owned::teardown::TeardownWait)), until the returned guard drops.
    /// A failed wait records nothing.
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
    /// under test's kill and its blocking wait
    /// ([`HookPoint::BetweenKillAndWait`](crate::graceful_hooks::HookPoint)), so a kill that sent
    /// nothing exits 0 and fails [`TeardownBlocker::assert_killed`] instead of hanging the wait.
    /// The reaps it makes are recorded. Arm it before the code under test runs and keep the guard
    /// through the assertion.
    pub(crate) fn release_between_kill_and_wait(held: impl Sized + 'static) -> TeardownBlocker {
        let fired = std::rc::Rc::new(std::cell::Cell::new(false));
        let release = crate::graceful_hooks::at(crate::graceful_hooks::HookPoint::BetweenKillAndWait, {
            let fired = std::rc::Rc::clone(&fired);
            move || {
                drop(held);
                fired.set(true);
            }
        });
        TeardownBlocker {
            _release: release,
            fired,
            reaps: record_teardown_reaps(),
        }
    }

    /// Releases the writer in `held` at every point where a sync teardown, a failed spawn's cleanup
    /// or a graceful shutdown waits for a root it has killed. Once the kill returned, a root held only by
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
            at(HookPoint::BetweenKillAndWait, release()),
            at(HookPoint::BeforeReap, release()),
        ))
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
        _release: crate::oneshot_hook::Armed,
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

#[cfg(any(test, windows))]
#[path = "spawn/batch_gate.rs"]
mod batch_gate;
#[cfg(windows)]
pub(crate) use batch_gate::{batch_refusal, is_batch_name, reject_batch_path, BATCH};

// cosca-owned fd mapping (replaces `command-fds` — see the module docs).
#[cfg(unix)]
#[path = "spawn/fd_map.rs"]
pub(crate) mod fd_map;

// The child's environment, program search and exec arguments, all made in the parent.
#[path = "spawn/child_env.rs"]
pub(crate) mod child_env;
#[cfg(unix)]
#[path = "spawn/program.rs"]
pub(crate) mod program;

// Every in-child step of a spawn on the fork-exec core.
#[cfg(unix)]
#[path = "spawn/in_child.rs"]
pub(crate) mod in_child;

// The one fork that execs, on the OS layer's fork.
#[cfg(unix)]
#[path = "spawn/fork_exec.rs"]
pub(crate) mod fork_exec;

// The status channel's move: the gate it is sent over, and the waits for it and for the exec after it.
#[cfg(unix)]
#[path = "spawn/moved_channel.rs"]
pub(crate) mod moved_channel;

// The spawn on the fork-exec core: every spawn on Linux and macOS.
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

// The Unix spawn.
#[cfg(unix)]
#[path = "spawn/unix.rs"]
mod unix;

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

#[cfg(all(test, target_os = "linux"))]
#[path = "spawn/held_teardown_tests.rs"]
mod held_teardown_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "spawn/identity_group_tests.rs"]
pub(crate) mod identity_group_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "spawn/unread_placement_tests.rs"]
mod unread_placement_tests;
