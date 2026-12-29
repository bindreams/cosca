//! The Windows spawn, on `CreateProcessW`, or on `CreateProcessAsUserW` for a command with a token. What is said
//! of the first here holds for both.
//!
//! [`spawn`] is the module's entry. Every spawn that is not launched through UAC goes through [`spawn_unelevated`],
//! which loads an `executable()` file independently of `argv[0]`, and wires the child's std handles via
//! `STARTUPINFOEXW` + a scoped `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, beside which a
//! `PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE` names the pseudoconsole the command asks for.
//! The process-handle + FFI primitives live in [`proc`]; the child's environment block in
//! [`env_block`]; the MSVCRT fd-table encoder (for fd >= 3) in [`crt_fds`].
//! The directory the child runs in is [`SpawnEnv::run_dir`];
//! the program comes from [`crate::lookup::windows::find_in`] over the child's environment (a
//! `raw_executable()` one from [`crate::lookup::windows::exact_in`]), and the NUL
//! checks of every wide string it builds from [`crate::lookup::env`].
//!
//! # Why a handle list
//!
//! A child gets exactly the handles cosca lists, and no other handle of this
//! process. That rests on Microsoft's guidance:
//!
//! - `bInheritHandles` TRUE with no list makes a child inherit every inheritable handle of this
//!   process ([`CreateProcessW`], Remarks), so the inheritable flag alone cannot scope a handle to one
//!   child ([Handle Inheritance] lists the two steps that make a handle inheritable).
//! - `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` names the handles one child inherits; each must be
//!   inheritable, and `bInheritHandles` must be TRUE ([`UpdateProcThreadAttribute`]).
//! - The flag is shared by all threads, so two threads that each mark a handle inheritable and
//!   spawn race; the list is the fix ([Raymond Chen, 2011]).
//!
//! The listed ends are marked inheritable, spawned and closed under [`spawn_lock`]. A list cannot
//! be empty: when `STARTF_USESTDHANDLES` is set and no end is listed, a NUL handle is the list.
//! Without that flag and without ends there is no list, `bInheritHandles` is FALSE and the child
//! inherits nothing.
//!
//! # What the list does not cover
//!
//! The ends are inheritable between the mark and the close. Another spawner in this process
//! that passes `bInheritHandles` TRUE with no list (an application's or library's own
//! `CreateProcessW`, or a `std::process::Command`) can take them in that window unless its caller holds
//! `cosca::spawn_lock` ([Raymond Chen, 2026]). His remedy, which cosca does not adopt, keeps the handles
//! non-inheritable here, duplicates them into a helper process, and creates the child with
//! that helper as its parent (`PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`).
//!
//! [`CreateProcessW`]: https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessw
//! [Handle Inheritance]: https://learn.microsoft.com/en-us/windows/win32/sysinfo/handle-inheritance
//! [`UpdateProcThreadAttribute`]: https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute
//! [Raymond Chen, 2011]: https://devblogs.microsoft.com/oldnewthing/20111216-00/?p=8873
//! [Raymond Chen, 2026]: https://devblogs.microsoft.com/oldnewthing/20260511-00/?p=112313

#[path = "windows/crt_fds.rs"]
mod crt_fds;

#[path = "windows/env_block.rs"]
pub(crate) mod env_block;

#[path = "windows/proc.rs"]
mod proc;

// The exit-status reader, which `wait::exit_only` reads a signalled handle's code through too.
pub(crate) use proc::exit_status;
use proc::{long_paths_enabled, without_error_box};

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, BorrowedHandle, OwnedHandle};
use std::path::{Path, PathBuf};

use windows::Win32::Foundation::{SetHandleInformation, ERROR_FILE_NOT_FOUND, HANDLE, HANDLE_FLAG_INHERIT};
use windows::Win32::System::Threading::{
    DeleteProcThreadAttributeList, InitializeProcThreadAttributeList, UpdateProcThreadAttribute,
    LPPROC_THREAD_ATTRIBUTE_LIST, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
    STARTF_USESTDHANDLES, STARTUPINFOEXW,
};

use crate::child::owned::OwnedChild;
use crate::child::spawn::held_teardown::tear_down_after_failed_windows_attach;
use crate::child::spawn::policy::SpawnPolicy;
use crate::child::spawn::{
    attach_or_fault, child_env, ensure_env_deliverable, is_batch_name, null_end, reject_batch_path, resolve_identity,
    resolve_stdio, spawn_lock, ChildEnd, Classify, ResolvedStdioEnds, SpawnFailure, BATCH,
};
use crate::child::Child;
use crate::command::{Arguments, Command, ExecutableSpec};
use crate::containment::windows::ThreadHandle;
use crate::error::{win32_io_error, Error};
use crate::lookup::env::{debug_assert_no_nul_wide, ensure_no_nul_wide, read_block, to_wide_nul, Env};
use crate::lookup::windows::{
    api_string, complete_base, exact_in, find_in, windows_system_dirs, Completed, DriveDirs, DriveProbes, Found, Name,
};
use crate::lookup::NameKind;
use crate::os_process::windows::WindowsProcess;
use crate::stdio::{Fd, ResolvedStdio};

/// The Windows spawn of `cmd`, elevated or not.
pub(super) fn spawn(
    cmd: &mut Command,
    policy: SpawnPolicy,
    kernel: crate::identity::SpawnKernel,
) -> Result<Child, SpawnFailure> {
    spawn_reported(cmd, policy, kernel).map(|(child, _)| child)
}

/// [`spawn_uncommitted`](super::spawn_uncommitted) of `cmd`, whose suspended request leaves the child
/// suspended. Returns the child with the initial thread that a resume goes through; the child is still
/// uncommitted.
pub(crate) fn spawn_held<K: crate::identity::Kernel + Send + 'static>(
    cmd: &mut Command,
    policy: SpawnPolicy,
    kernel: K,
) -> Result<(Child, Option<ThreadHandle>), SpawnFailure> {
    super::assert_spawn_lock_not_held();
    debug_assert!(!cmd.get_elevate(), "a held spawn is never elevated");
    spawn_reported(cmd, policy, crate::identity::spawn_kernel(kernel))
}

/// [`spawn`], with the initial thread of a child left suspended ([`Attachment::initial_thread`]).
///
/// [`Attachment::initial_thread`]: crate::containment::Attachment::initial_thread
fn spawn_reported(
    cmd: &mut Command,
    policy: SpawnPolicy,
    kernel: crate::identity::SpawnKernel,
) -> Result<(Child, Option<ThreadHandle>), SpawnFailure> {
    // Once, before the routes split (elevated or not).
    ensure_env_deliverable(cmd).not_started()?;
    ensure_token_not_null(cmd).not_started()?;
    // One reading before the routes split; see [`SpawnEnv`].
    let env = spawn_env(cmd).not_started()?;
    // Elevation runs BEFORE `spawn_unelevated`'s std::mem::take(cmd.fds_mut()), so the reject gate sees cmd's
    // descriptors while they are still there.
    if cmd.get_elevate() {
        // An elevated spawn leaves no child suspended.
        return Ok((
            crate::elevation::windows::spawn_elevated(cmd, &env, policy, kernel)?,
            None,
        ));
    }
    spawn_unelevated(cmd, &env, policy, kernel)
}

/// Refuses a null [`token`](Command::token), which an `OwnedHandle` may hold: `CreateProcessAsUserW` takes it for
/// none.
fn ensure_token_not_null(cmd: &Command) -> Result<(), Error> {
    if cmd.get_token().is_some_and(|token| token.as_raw_handle().is_null()) {
        return Err(Error::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "the token's handle is null, and Windows would start the program with this process's own token",
        )));
    }
    Ok(())
}

/// The spawn that asks for no elevation, whatever this process already has: `cmd` via `CreateProcessW`
/// (`CreateProcessAsUserW` with a [`token`](Command::token)), for the ordinary path and an already elevated caller's. Handles descriptors 0/1/2 plus arbitrary fd >= 3
/// (wired through the MSVCRT `lpReserved2` table), contained (Job Object / TreeWalk) or uncontained.
///
/// Everything up to `CreateProcessW` fails before the program could start; everything after may
/// come after it started. The child carries `cmd`'s elevation report, which an already-elevated
/// continuation has. Beside it comes the initial thread of a child left suspended.
pub(crate) fn spawn_unelevated(
    cmd: &mut Command,
    spawn_env: &SpawnEnv,
    policy: SpawnPolicy,
    kernel: crate::identity::SpawnKernel,
) -> Result<(Child, Option<ThreadHandle>), SpawnFailure> {
    let elevation = cmd.elevation_report().cloned();
    // Taken, not borrowed, so the caller's file closes in this process once the child has its copy.
    let fds = std::mem::take(cmd.fds_mut());
    let cmd = &*cmd;

    let target = target(cmd, spawn_env).not_started()?;
    let long_paths = long_paths_enabled();
    let app = ApplicationName::new(&target.file, long_paths).not_started()?;
    let mut cmdline = program_and_line(cmd).not_started()?; // each token NUL-checked
    cmdline.push(0);

    // A Strongest root is spawned CREATE_SUSPENDED, then job-assigned and resumed in `attach_or_fault`.
    let req = cmd.contain_request();
    let request = *cmd.flags_request();
    let plan = crate::command::flags::windows_spawn(&req, request, spawn_env.is_root()).not_started()?;

    let cwd_w = target
        .dir
        .as_deref()
        .map(|dir| api_string(dir, long_paths))
        .transpose()
        .not_started()?
        .map(|dir| to_wide_nul(dir.as_os_str()));

    // Cap the MSVCRT fd-table to the WORD-sized `cbReserved2` field BEFORE allocating anything.
    ensure_fd_table_fits(&fds).not_started()?;

    // Resolve 0/1/2 (always) plus any configured fd >= 3. `resolve_stdio` rejects inherit on fd >= 3.
    let ResolvedStdioEnds {
        child_ends,
        parent_ends,
        replaced_std_live,
    } = resolve_stdio(&fds, request.inherited_stream()).not_started()?;

    // Classify each resolved child end (0/1/2 + fd >= 3) and encode the dense 0..=maxfd MSVCRT
    // fd-table the child CRT reads back from `lpReserved2`.
    let table = build_fd_table(&child_ends).not_started()?;

    // The table (`bytes`) and the attribute list stay alive until after CreateProcessW.
    let startup = startup_info(&child_ends, &table, replaced_std_live, request.pseudoconsole).not_started()?;
    // The listed handles: `table.handles` (the non-null ends among 0/1/2 + fd >= 3, each a distinct
    // dup made for this spawn, its 0/1/2 entries being the hStd* handles) or, when that is
    // empty, the filler. No duplicate reaches the list.
    let all_handles: Vec<HANDLE> = startup.handles(&table).to_vec();
    let flags = plan.creation_flags;
    // This process's console is read once, before the create.
    let console = crate::containment::windows::ConsoleFacts::at_spawn(flags, request.pseudoconsole);

    // UNDER THE LOCK: mark the listed child ends inheritable, spawn, then CLOSE the child ends and
    // the attribute list BEFORE the guard releases on EVERY path.
    let spawned = without_error_box(|off| {
        let _guard = spawn_lock();
        // Rebound after the guard: locals drop in reverse order, so on success, an error or a panic
        // the inheritable ends close before the lock is released.
        let (_child_ends, mut startup) = (child_ends, startup);
        spawn_step(
            off,
            cmd.get_token(),
            &all_handles,
            &app,
            &mut cmdline,
            &mut startup.si,
            &spawn_env.block,
            &cwd_w,
            flags,
            request,
        )
    });
    let (proc, pid, thread) = spawned.not_started()?;

    // Identity read + attach BEFORE building `Child`, with a kill+reap teardown on failure (dropping
    // the OwnedHandle alone neither kills nor reaps on Windows). The `Prepared` carries the REAL
    // mode + is_root computed above, so `attach_or_fault` assigns the Job Object (Strongest root) or
    // the TreeWalk/Delegated mechanism.
    let prepared = crate::containment::Prepared {
        mode: req.mode,
        is_root: spawn_env.is_root(),
        // From the COMPOSED word, which carries the caller's flags as well as the containment
        // decision: a derivation reading only the containment half would report an in-process
        // route for a child this spawn deliberately put in another console.
        console,
        frozen: request.suspended.is_some(),
        initial_thread: Some(thread),
        kernel: std::sync::Arc::clone(&kernel),
    };
    let owned = OwnedChild::new(Box::new(WindowsProcess::for_child(kernel, proc, pid)), elevation);
    let raw_handle = owned.os_handle().as_raw_handle();
    #[cfg(test)]
    crate::child::spawn::fault::run_at(crate::child::spawn::fault::SpawnPoint::BeforeIdentity, pid);
    let (resolved, cause, mut why) = resolve_identity(owned.kernel(), pid, &owned);
    let id = crate::child::spawn::windows_identity_or_keep(pid, resolved, cause, &mut why);
    let id_read = id.as_ref().ok().copied();
    #[cfg(test)]
    crate::child::spawn::fault::run_at(crate::child::spawn::fault::SpawnPoint::BeforeAttach, pid);
    let mut attachment = match attach_or_fault(id, raw_handle, prepared) {
        Ok(v) => v,
        Err(failure) => {
            log::debug!("attach failed: {report}", report = crate::error::Report(&failure.cause));
            return Err(tear_down_after_failed_windows_attach(
                owned, id_read, failure, policy, &mut why,
            ));
        }
    };

    let initial_thread = attachment.initial_thread.take();
    let child = Child::from_parts(
        owned,
        id_read,
        parent_ends,
        attachment,
        policy,
        cmd.stop_action(),
        cmd.ctrl_proxy_setting(),
    );
    Ok((child, initial_thread))
}

/// Reject a descriptor set whose dense MSVCRT fd-table would exceed the WORD-sized `cbReserved2`
/// field, BEFORE any allocation (`encoded_len` is overflow-safe). `maxfd` is the largest configured
/// slot; 0/1/2 always resolve, so the `2` floor covers an empty/low map.
fn ensure_fd_table_fits(fds: &BTreeMap<Fd, ResolvedStdio>) -> Result<(), Error> {
    let maxfd = fds.keys().map(|f| f.raw()).max().unwrap_or(2);
    if !crt_fds::table_fits(crt_fds::encoded_len(maxfd)) {
        return Err(Error::Unsupported {
            op: format!("fd {maxfd}"),
            platform: "windows",
            detail: "descriptor table exceeds the 64KiB cbReserved2 limit".into(),
            source: None,
        });
    }
    Ok(())
}

/// Classify each resolved child end (0/1/2 + fd >= 3) for its CRT device flags, then encode the
/// dense `0..=maxfd` MSVCRT fd-table the child CRT reads back from `lpReserved2`. The returned
/// `handles` are the non-null ends (0/1/2 + fd >= 3, each a distinct fresh dup), so no duplicate
/// reaches the HANDLE_LIST; [`Startup::handles`] says what is listed when there are none. Gate the
/// caller on [`ensure_fd_table_fits`] first.
fn build_fd_table(child_ends: &BTreeMap<Fd, ChildEnd>) -> Result<crt_fds::FdTable, Error> {
    let mut entries: BTreeMap<Fd, (HANDLE, crt_fds::FdKind)> = BTreeMap::new();
    for (&slot, end) in child_ends {
        let h = HANDLE(end.as_raw_handle());
        // A null end is a gap: not open in the child, not inherited. It comes from an inherited
        // null std handle (this process's, e.g. a GUI process's), from an inherited console handle
        // under `new_console()`, from any inherited std stream under `pseudoconsole()`, or from a dup of one:
        // `fd(3, Stdio::merge(Fd::STDOUT))` with a null stdout leaves fd 3 closed in the child, as a null std slot
        // is.
        if h.0.is_null() {
            continue;
        }
        entries.insert(slot, (h, crt_fds::classify(h)?));
    }
    Ok(crt_fds::encode(&entries))
}

/// What a Windows spawn reads of this process once, before its elevated route splits off: the environment,
/// the child's environment made from it, and the directory the child runs in. Both routes take these
/// from here, so no two steps of one spawn see different readings.
pub(crate) struct SpawnEnv {
    /// Whether this spawn is a containment root ([`is_root_spawn`](crate::containment::dispatch::is_root_spawn)).
    is_root: bool,
    /// The child's own environment, as the block the spawn hands it.
    block: Vec<u16>,
    /// The variables of `block`. A read is the child's: the first entry of a name, as
    /// `GetEnvironmentVariableW` reads it.
    pub(crate) child: Env,
    /// Where the child runs: `current_dir` completed by [`complete_base`] against `child`, else this
    /// process's cwd, from this spawn's one read of it. A refusal is reported by each route where it
    /// asks for the directory, after the program's NUL and shape checks. A script is refused after it by an
    /// ordinary spawn, whose lookup needs the directory, and before it by the elevated launch.
    run_dir: Result<Completed, Refusal>,
    /// Whether `current_dir` is set.
    named: bool,
    /// What completing `run_dir` probed, so the program sees the same answers.
    probed: DriveProbes,
}

/// A refusal of the directory, kept so that every route that asks reports it: `Error` is not `Clone`,
/// so the `io::Error` it holds, as its OS code or its kind and message.
enum Refusal {
    Os(i32),
    Other(std::io::ErrorKind, String),
}

impl Refusal {
    fn of(error: Error) -> Self {
        let error = error.into_io();
        match error.raw_os_error() {
            Some(code) => Refusal::Os(code),
            None => Refusal::Other(error.kind(), error.to_string()),
        }
    }

    fn error(&self) -> Error {
        Error::Io(match self {
            Refusal::Os(code) => std::io::Error::from_raw_os_error(*code),
            Refusal::Other(kind, message) => std::io::Error::new(*kind, message.clone()),
        })
    }
}

impl SpawnEnv {
    pub(crate) fn is_root(&self) -> bool {
        self.is_root
    }

    /// `current_dir`, as [`run_dir`](Self::run_dir) completed it.
    pub(crate) fn dir(&self) -> Result<Option<&Completed>, Error> {
        if !self.named {
            return Ok(None);
        }
        self.run_dir.as_ref().map(Some).map_err(Refusal::error)
    }

    /// The directory the child runs in: [`dir`](Self::dir), else this process's cwd.
    pub(crate) fn run_dir(&self) -> Result<&Path, Error> {
        self.run_dir
            .as_ref()
            .map(|done| done.path.as_path())
            .map_err(Refusal::error)
    }

    /// The `=X:` directories of the child's environment, resumed from completing `run_dir`.
    pub(crate) fn drive_dirs(&self) -> DriveDirs<'_> {
        DriveDirs::resumed(&self.child, Path::is_dir, self.probed.clone())
    }
}

/// [`spawn_env_with`] on this process's cwd.
pub(crate) fn spawn_env(cmd: &Command) -> Result<SpawnEnv, Error> {
    spawn_env_with(cmd, || std::env::current_dir().map_err(Error::Io))
}

/// Read this process's environment once and derive `cmd`'s [`SpawnEnv`] from it, with `process_cwd`
/// as the spawn's one read of this process's cwd.
pub(crate) fn spawn_env_with(
    cmd: &Command,
    process_cwd: impl FnOnce() -> Result<PathBuf, Error>,
) -> Result<SpawnEnv, Error> {
    spawn_env_over(cmd, read_block()?, process_cwd)
}

/// `cmd`'s [`SpawnEnv`], where `inherited` is this process's environment block as the spawn read it. The
/// marker is applied here, so the image is resolved against the final environment, marker included.
fn spawn_env_over(
    cmd: &Command,
    inherited: Vec<u16>,
    process_cwd: impl FnOnce() -> Result<PathBuf, Error>,
) -> Result<SpawnEnv, Error> {
    let child_env::ChildEnvironment {
        env: child,
        marker_present,
        changed,
    } = child_env::child_env_of(cmd, Env::from_block(&inherited));
    let is_root = crate::containment::dispatch::is_root_spawn(marker_present, cmd.contain_request().mode);
    // An unchanged child is handed the block as it was read, an entry that names no variable included.
    let block = if changed {
        env_block::block_of(&child)
    } else {
        inherited
    };
    let drive_dirs = DriveDirs::with_probe(&child, Path::is_dir);
    let run_dir = complete_base(cmd.get_current_dir(), process_cwd, &drive_dirs).map_err(Refusal::of);
    let probed = drive_dirs.probed();
    Ok(SpawnEnv {
        is_root,
        block,
        child,
        run_dir,
        named: cmd.get_current_dir().is_some(),
        probed,
    })
}

/// The `lpApplicationName` of a spawn, NUL-terminated: a name the batch gate has passed, and never NULL.
///
/// `proc::create_process` takes an `Option` because it is the thin, faithful Win32 wrapper; the policy
/// that a spawn never passes NULL lives here. See [`target`] for why NULL is a security boundary and not
/// a convenience.
struct ApplicationName(Vec<u16>);

impl ApplicationName {
    /// The name `CreateProcessW` is handed for `file`, the program [`target`] found. The gate judges that
    /// string, which names the file whatever the caller wrote.
    fn new(file: &Path, long_paths: bool) -> Result<Self, Error> {
        debug_assert_no_nul_wide("program image", file.as_os_str());
        let name = api_string(file, long_paths)?;
        reject_batch_path(&name)?;
        Ok(Self(to_wide_nul(name.as_os_str())))
    }
}

/// Mark each listed handle inheritable, then spawn. Returns a Result WITHOUT `?`-ing so the caller
/// can close the child ends + attribute list before releasing the spawn lock on either arm.
// `CreateProcessW`'s own parameter list, plus the request its failure is classified against.
// Bundling them would only rename the same values one call site deep.
#[allow(
    clippy::too_many_arguments,
    reason = "mirrors CreateProcessW's own parameter list plus the request its failure is classified against"
)]
fn spawn_step(
    off: &proc::ErrorBoxOff,
    token: Option<BorrowedHandle<'_>>,
    handles: &[HANDLE],
    app: &ApplicationName,
    cmdline: &mut [u16],
    si: &mut STARTUPINFOEXW,
    env: &[u16],
    cwd: &Option<Vec<u16>>,
    flags: u32,
    request: crate::command::flags::FlagsRequest,
) -> Result<(OwnedHandle, u32, ThreadHandle), Error> {
    debug_assert_eq!(
        handles.is_empty(),
        si.lpAttributeList.0.is_null(),
        "a HANDLE_LIST is attached exactly when there are handles to list"
    );
    for &h in handles {
        set_inherit(h)?;
    }
    // Only the syscall's own Result is classified — the inherit loop above stays outside, since
    // an access-denied from `SetHandleInformation` is not a breakaway denial.
    // `env` is non-optional as `app` is: a NULL block would give the child this process's
    // environment as of NOW, not the snapshot its image was resolved against.
    proc::create_process(off, token, Some(&app.0), cmdline, si, Some(env), cwd, flags)
        .map_err(|e| crate::command::flags::classify_spawn_syscall_error(e, request))
}

/// Which file the spawn will load and where the child runs: [`SpawnTarget::file`] is
/// `lpApplicationName`. [`SpawnTarget::dir`] is `lpCurrentDirectory`: `current_dir`, or this process's
/// directory when the program was completed from it, so both come from one reading. `None` (NULL)
/// otherwise, a drive-relative name on another drive included.
///
/// A command with no program (neither setter, and no `argv[0]` or command-line first token) is
/// refused here, so `lpApplicationName` is never NULL. So is an interior NUL in the program, before
/// anything reads the name: Win32 would stop at it and load another file. A NULL makes `CreateProcessW` search for
/// the image itself, the calling process's current directory included: the binary-planting hole
/// (CWE-426/427) this lookup closes.
///
/// The three arms:
///
/// - `Search` — from `executable()`. Looked up by [`find_in`] in the child's environment, from
///   the child's directory, under the command's policy: the child's `PATH`, the `.exe` rules.
///   Always absolute when found, and a miss is `NotFound`.
/// - `Exact` — from `raw_executable()`. Completed, never searched, by [`exact_in`] against the
///   directory the child runs in and, for a drive-relative name on another drive, the child's `=X:`
///   by [`DriveDirs`]' rule: no `PATH`, no `.exe`, no existence check.
/// - neither setter — [`program_token`] supplies `argv[0]` or the command line's first token, and THAT
///   is looked up as `Search` is.
///
/// The file may be a batch file: [`ApplicationName::new`] refuses it.
pub(crate) fn target(cmd: &Command, env: &SpawnEnv) -> Result<SpawnTarget, Error> {
    let token = cmd
        .get_executable()
        .map(|exe| exe.path().to_path_buf())
        .or_else(|| program_token(cmd))
        .ok_or_else(|| no_program(cmd))?;
    ensure_no_nul_wide("program path", token.as_os_str())?;
    let found = match cmd.get_executable() {
        Some(ExecutableSpec::Exact(_)) => exact_in(&token, || env.run_dir().map(Path::to_path_buf), &env.drive_dirs()),
        Some(ExecutableSpec::Search(_)) | None => search(&token, cmd, env),
    }?;
    // Asked whatever names the program: a refused `current_dir` fails the spawn.
    let dir = env.run_dir()?;
    Ok(SpawnTarget {
        file: found.file,
        dir: (env.named || found.from_dir).then(|| dir.to_path_buf()),
    })
}

/// What `CreateProcessW` is asked to start, and where.
#[derive(Debug)]
pub(crate) struct SpawnTarget {
    pub(crate) file: PathBuf,
    /// `None`: the child inherits this process's directory, also when its name no longer opens.
    pub(crate) dir: Option<PathBuf>,
}

/// The refusal of a command with no `executable()` and no [`program_token`], naming which input
/// has none.
fn no_program(cmd: &Command) -> Error {
    Error::Io(std::io::Error::other(match cmd.get_arguments() {
        Arguments::Empty => "no program specified",
        Arguments::Argv(_) => "empty argv",
        Arguments::CommandLine(_) => "empty or whitespace-only command line with no executable() set",
    }))
}

/// [`find_in`] of a `Search` program of `cmd`, in the child's environment, from the directory the
/// child runs in: a miss is the spawn's `NotFound`. A bare batch name is searched for with `.exe`
/// appended, so the gate never sees a script of that name, and the miss carries its advice.
fn search(program: &Path, cmd: &Command, env: &SpawnEnv) -> Result<Found, Error> {
    // Judged before the directory is asked for.
    let name = Name::new(program.as_os_str())?;
    find_in(
        &name,
        env.run_dir()?,
        &env.child,
        &env.drive_dirs(),
        cmd.get_on_lookup_error(),
        &windows_system_dirs,
    )?
    .ok_or_else(|| {
        let mut message = format!("could not resolve executable: {}", program.display());
        if name.kind() == NameKind::Bare && is_batch_name(&program.to_string_lossy()) {
            message = format!("{message}: a bare name never finds a script; {BATCH}");
        }
        Error::Io(crate::error::io_context(
            message,
            std::io::Error::from_raw_os_error(ERROR_FILE_NOT_FOUND.0 as i32),
        ))
    })
}

/// The `STARTUPINFOEXW` for a spawn, with what it points at.
///
/// Keep it, and the `FdTable` it was built from, alive until after `CreateProcessW`; drop it under
/// the spawn lock, with the child ends.
pub(crate) struct Startup {
    pub(crate) si: STARTUPINFOEXW,
    // Declared before `filler`: the list points into it and is deleted first.
    _attr: Option<AttributeList>,
    filler: Option<Filler>,
}

/// An inheritable-for-this-spawn NUL handle that is the whole HANDLE_LIST when no child end is
/// listed. It is in no std slot and no fd-table entry; the child inherits it and never uses it.
struct Filler {
    _nul: ChildEnd,
    list: Box<[HANDLE; 1]>,
}

impl Startup {
    /// The handles to mark inheritable and list: `table.handles`, or the filler when that is empty.
    pub(crate) fn handles<'a>(&'a self, table: &'a crt_fds::FdTable) -> &'a [HANDLE] {
        listed_handles(&self.filler, table)
    }
}

fn listed_handles<'a>(filler: &'a Option<Filler>, table: &'a crt_fds::FdTable) -> &'a [HANDLE] {
    match filler {
        Some(f) => &*f.list,
        None => &table.handles,
    }
}

/// The `STARTUPINFOEXW` for `child_ends` (0/1/2 + fd >= 3) and their encoded `table`: the std
/// handles, `table` as `lpReserved2` (so the child CRT recovers fd >= 3), and the HANDLE_LIST that
/// scopes inheritance to [`Startup::handles`].
///
/// A null end reaches the child as null, but only through `STARTF_USESTDHANDLES`: without the flag
/// the child gets this process's handle in that slot. So the flag is set whenever a child end or
/// this process's handle for any std slot is non-null, and only when all six are null does the
/// child get the OS default, as with std. Under `CREATE_NEW_CONSOLE` the null end is the new console's own
/// stream. An inheriting slot's handle is non-null exactly where its end is, except under `new_console()`,
/// where a console handle of this process becomes an absent end and all three ends can be absent while
/// this process has three live handles: no flag is set then. `replaced_std_live` answers
/// for the other std slots. Under `pseudoconsole` (its `HPCON`) the flag is always set: without it the child gets
/// this process's redirected streams in place of the pseudoconsole's (measured). The flag requires
/// `bInheritHandles`, which needs a HANDLE_LIST (never blanket inheritance), and a list cannot be empty: when the
/// flag is set and no child end is listed, a NUL handle opened for this spawn is the list. Without the flag and
/// without ends there is no list.
pub(crate) fn startup_info(
    child_ends: &BTreeMap<Fd, ChildEnd>,
    table: &crt_fds::FdTable,
    replaced_std_live: bool,
    pseudoconsole: Option<isize>,
) -> Result<Startup, Error> {
    // resolve_stdio with the 0/1/2 slot list always resolves all three (None -> inherit).
    let std_handle = |slot: Fd| HANDLE(child_ends[&slot].as_raw_handle());
    let mut si = STARTUPINFOEXW::default();
    let (stdin, stdout, stderr) = (std_handle(Fd::STDIN), std_handle(Fd::STDOUT), std_handle(Fd::STDERR));
    if [stdin, stdout, stderr].iter().any(|h| !h.0.is_null()) || replaced_std_live || pseudoconsole.is_some() {
        si.StartupInfo.dwFlags |= STARTF_USESTDHANDLES;
        si.StartupInfo.hStdInput = stdin;
        si.StartupInfo.hStdOutput = stdout;
        si.StartupInfo.hStdError = stderr;
    }
    si.StartupInfo.cbReserved2 = table.bytes.len() as u16; // fits: the caller capped it
    si.StartupInfo.lpReserved2 = table.bytes.as_ptr() as *mut u8;
    let flagged = si.StartupInfo.dwFlags.0 & STARTF_USESTDHANDLES.0 != 0;
    let filler = if flagged && table.handles.is_empty() {
        let nul = null_end()?;
        let list = Box::new([HANDLE(nul.as_raw_handle())]);
        Some(Filler { _nul: nul, list })
    } else {
        None
    };
    let listed = listed_handles(&filler, table);
    debug_assert!(
        pseudoconsole.is_none() || !listed.is_empty(),
        "a pseudoconsole sets the flag, and the flag lists a handle"
    );
    let attr = if listed.is_empty() {
        None
    } else {
        let attr = AttributeList::build(listed, pseudoconsole)?;
        si.lpAttributeList = attr.as_ptr();
        Some(attr)
    };
    Ok(Startup {
        si,
        _attr: attr,
        filler,
    })
}

/// Mark `h` inheritable (`bInheritHandles` + the HANDLE_LIST require it).
fn set_inherit(h: HANDLE) -> Result<(), Error> {
    // SAFETY: `h` is a live child-end handle we own; SetHandleInformation only toggles its flags.
    unsafe { SetHandleInformation(h, HANDLE_FLAG_INHERIT.0, HANDLE_FLAG_INHERIT) }
        .map_err(|e| Error::Io(win32_io_error(e)))
}

/// The program token (`argv[0]` / command-line first token) when `executable()` is unset. `None`
/// for no input, an empty argv, or a `commandline()` with no usable first token (see
/// [`crate::quote::windows::first_token_wide`]'s doc on empty/whitespace-only input), which
/// [`target`] refuses when `executable()` is unset too.
pub(crate) fn program_token(cmd: &Command) -> Option<PathBuf> {
    match cmd.get_arguments() {
        Arguments::Empty => None,
        Arguments::Argv(argv) => argv.first().map(PathBuf::from),
        Arguments::CommandLine(line) => {
            let wide: Vec<u16> = line.encode_wide().collect();
            crate::quote::windows::first_token_wide(&wide).map(|t| PathBuf::from(OsString::from_wide(&t)))
        }
    }
}

/// Build the child's command line, for a command [`target`] found a program for. `argv[0]` is
/// always the user's name (independent of the loaded `executable()`); each token is NUL-checked.
/// `commandline()` is passed through verbatim (the OS parses `argv[0]` as its first token); `argv` is
/// joined via the MSVCRT quoter.
fn program_and_line(cmd: &Command) -> Result<Vec<u16>, Error> {
    debug_assert!(
        cmd.get_executable().is_some() || program_token(cmd).is_some(),
        "the command has no program, and target did not refuse it"
    );
    match cmd.get_arguments() {
        // executable() alone, no argv/commandline: the OS uses lpApplicationName as argv[0].
        Arguments::Empty => Ok(Vec::new()),
        Arguments::Argv(argv) => {
            let mut wides: Vec<Vec<u16>> = Vec::with_capacity(argv.len());
            // Named by argv index: the command line is one joined string, so an unindexed label
            // would leave the caller to find which of `args([..])` carried the NUL. Index 0 is
            // argv[0] even when `executable()` names the loaded image.
            for (i, a) in argv.iter().enumerate() {
                ensure_no_nul_wide(&format!("argument {i}"), a)?;
                wides.push(a.encode_wide().collect());
            }
            let refs: Vec<&[u16]> = wides.iter().map(Vec::as_slice).collect();
            Ok(crate::quote::windows::join_wide(&refs))
        }
        Arguments::CommandLine(line) => {
            ensure_no_nul_wide("command line", line)?;
            Ok(line.encode_wide().collect())
        }
    }
}

/// Initialize `buf` as a `PROC_THREAD_ATTRIBUTE_LIST` of up to `count` attributes. A `buf` smaller than the
/// sizing call reported fails with the plain Win32 code.
fn initialize_attribute_list(buf: &mut [u8], count: u32) -> Result<LPPROC_THREAD_ATTRIBUTE_LIST, Error> {
    let mut size = buf.len();
    let list = LPPROC_THREAD_ATTRIBUTE_LIST(buf.as_mut_ptr().cast());
    // SAFETY: `buf` is `size` bytes; the call fails rather than write past a buffer it finds too small.
    unsafe { InitializeProcThreadAttributeList(Some(list), count, None, &mut size) }
        .map_err(|e| Error::Io(win32_io_error(e)))?;
    Ok(list)
}

/// Put the HANDLE_LIST attribute for `handles` into the initialized `list`. On failure `list` is
/// deleted and the error has the plain Win32 code.
fn add_handle_list_or_delete(list: LPPROC_THREAD_ATTRIBUTE_LIST, handles: &[HANDLE]) -> Result<(), Error> {
    // SAFETY: `list` is initialized; the HANDLE_LIST attribute takes an array of `handles.len()`
    // HANDLEs by pointer (not copied), which the caller keeps alive until the list is deleted.
    unsafe {
        add_attribute_or_delete(
            list,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            handles.as_ptr().cast(),
            std::mem::size_of_val(handles),
        )
    }
}

/// Put the PSEUDOCONSOLE attribute for the `HPCON` `console` into the initialized `list`. On failure as
/// [`add_handle_list_or_delete`].
fn add_pseudoconsole_or_delete(list: LPPROC_THREAD_ATTRIBUTE_LIST, console: isize) -> Result<(), Error> {
    // SAFETY: `list` is initialized; this attribute's value is the `HPCON` itself, not a pointer to it. It is open by
    // the promise of `Command::pseudoconsole`.
    unsafe {
        add_attribute_or_delete(
            list,
            PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
            console as *const core::ffi::c_void,
            size_of::<isize>(),
        )
    }
}

/// Put `attribute` with `value` into the initialized `list`. On failure `list` is deleted and the error has the
/// plain Win32 code.
///
/// # Safety
///
/// `list` is initialized with room for the attribute, and `value` is what the attribute takes, `size` bytes of it,
/// alive until the list is deleted.
unsafe fn add_attribute_or_delete(
    list: LPPROC_THREAD_ATTRIBUTE_LIST,
    attribute: u32,
    value: *const core::ffi::c_void,
    size: usize,
) -> Result<(), Error> {
    // SAFETY: the caller's promise.
    let update = unsafe { UpdateProcThreadAttribute(list, 0, attribute as usize, Some(value), size, None, None) };
    if let Err(e) = update {
        // SAFETY: `list` was initialized by the caller; delete it before its buffer drops.
        unsafe { DeleteProcThreadAttributeList(list) };
        return Err(Error::Io(win32_io_error(e)));
    }
    Ok(())
}

/// RAII owner of a `PROC_THREAD_ATTRIBUTE_LIST` carrying a HANDLE_LIST, and a PSEUDOCONSOLE where the command asks
/// for one. Deletes the list on drop.
/// The slice passed to [`AttributeList::build`] must outlive the list (per
/// `UpdateProcThreadAttribute`): callers keep it alive across both `CreateProcessW` and this drop.
struct AttributeList {
    _buf: Vec<u8>,
    list: LPPROC_THREAD_ATTRIBUTE_LIST,
}

impl AttributeList {
    fn build(handles: &[HANDLE], pseudoconsole: Option<isize>) -> Result<AttributeList, Error> {
        let count = 1 + u32::from(pseudoconsole.is_some());
        let mut size: usize = 0;
        // Sizing call: returns ERROR_INSUFFICIENT_BUFFER and writes the required byte count.
        // SAFETY: the null-list form is the documented way to query the buffer size.
        _ = unsafe { InitializeProcThreadAttributeList(None, count, None, &mut size) };
        let mut buf: Vec<u8> = vec![0u8; size];
        let list = initialize_attribute_list(&mut buf, count)?;
        add_handle_list_or_delete(list, handles)?;
        if let Some(console) = pseudoconsole {
            add_pseudoconsole_or_delete(list, console)?;
        }
        Ok(AttributeList { _buf: buf, list })
    }

    fn as_ptr(&self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.list
    }
}

impl Drop for AttributeList {
    fn drop(&mut self) {
        // SAFETY: `list` was initialized in `build`; Delete is its paired teardown.
        unsafe { DeleteProcThreadAttributeList(self.list) };
    }
}

#[cfg(test)]
#[path = "windows_tests.rs"]
mod windows_tests;

#[cfg(test)]
#[path = "windows/teardown_tests.rs"]
mod teardown_tests;

#[cfg(test)]
#[path = "windows/pseudoconsole_tests.rs"]
mod pseudoconsole_tests;

#[cfg(test)]
#[path = "windows/token_tests.rs"]
mod token_tests;
