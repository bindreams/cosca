//! Windows raw `CreateProcessW` spawn backend.
//!
//! [`spawn_raw`] is the entry point: it loads an `executable()` file
//! independently of `argv[0]` (the case std cannot express on Windows), wiring the
//! child's std handles via `STARTUPINFOEXW` + a scoped `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`.
//! The process-handle + FFI primitives live in [`proc`]; the child's environment block in
//! [`env_block`]; the MSVCRT fd-table encoder (for fd >= 3) in [`crt_fds`].
//! The directory the child runs in is [`SpawnEnv::run_dir`], completed before the spawn's routes split;
//! the program comes from [`crate::lookup::windows::find_in`] over the child's environment (a
//! `raw_executable()` one from [`crate::lookup::windows::exact_in`]), and the NUL
//! checks of every wide string the backend builds from [`crate::lookup::env`].
//!
//! # Why a handle list
//!
//! This backend gives a child exactly the handles cosca lists, and no other handle of this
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
//! - The std route (a command with no `executable()` and no fd >= 3) is `std::process::Command`: it
//!   passes `bInheritHandles` TRUE with no list, so its child inherits every inheritable handle.
//!   That is why `spawn_lock` is held on both routes. A raw child ignores the ends of another cosca spawn because it has a
//!   list; a std-route spawn has none, and would take a raw spawn's ends if it ran in the window
//!   below.
//! - The ends are inheritable between the mark and the close. Another spawner in this process
//!   that passes `bInheritHandles` TRUE with no list (an application's or library's own
//!   `CreateProcessW`) can take them in that window unless its caller holds
//!   `cosca::spawn_lock` ([Raymond Chen, 2026]). His remedy, which cosca does not adopt, keeps the handles
//!   non-inheritable here, duplicates them into a helper process, and creates the child with
//!   that helper as its parent (`PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`).
//!
//! [`CreateProcessW`]: https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessw
//! [Handle Inheritance]: https://learn.microsoft.com/en-us/windows/win32/sysinfo/handle-inheritance
//! [`UpdateProcThreadAttribute`]: https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute
//! [Raymond Chen, 2011]: https://devblogs.microsoft.com/oldnewthing/20111216-00/?p=8873
//! [Raymond Chen, 2026]: https://devblogs.microsoft.com/oldnewthing/20260511-00/?p=112313

#[path = "windows_raw/crt_fds.rs"]
mod crt_fds;

#[path = "windows_raw/env_block.rs"]
pub(crate) mod env_block;

#[path = "windows_raw/proc.rs"]
mod proc;

// The exit-status reader, which `wait::exit_only` reads a signalled handle's code through too.
pub(crate) use proc::exit_status;
// Also used by the std route.
pub(crate) use proc::{spawn_std, without_error_box};

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};

use windows::Win32::Foundation::{SetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT};
use windows::Win32::System::Threading::{
    DeleteProcThreadAttributeList, InitializeProcThreadAttributeList, UpdateProcThreadAttribute,
    LPPROC_THREAD_ATTRIBUTE_LIST, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, STARTF_USESTDHANDLES, STARTUPINFOEXW,
};

use crate::child::owned::OwnedChild;
use crate::child::spawn::held_teardown::tear_down_after_failed_windows_attach;
use crate::child::spawn::policy::SpawnPolicy;
use crate::child::spawn::{
    attach_or_fault, null_end, reject_batch_path, resolve_identity, resolve_stdio, spawn_lock, ChildEnd, Classify,
    ResolvedStdioEnds, SpawnFailure,
};
use crate::child::Child;
use crate::command::{Arguments, Command, EnvOp, ExecutableSpec};
use crate::error::{win32_io_error, Error};
use crate::lookup::env::{debug_assert_no_nul_wide, ensure_no_nul_wide, read_block, to_wide_nul, Env};
use crate::lookup::windows::{
    complete_base, exact_in, find_in, windows_system_dirs, Completed, DriveDirs, DriveProbes, Origin,
};
use crate::lookup::Target;
use crate::os_process::windows::WindowsProcess;
use crate::stdio::{Fd, ResolvedStdio};

/// Spawn `cmd` via raw `CreateProcessW`. Handles descriptors 0/1/2 plus arbitrary fd >= 3 (wired
/// through the MSVCRT `lpReserved2` table), contained (Job Object / TreeWalk) or uncontained.
///
/// Everything up to `CreateProcessW` fails before the program could start; everything after may
/// come after it started. The child carries `elevation`, the report of an already-elevated continuation.
/// `spawn_env` is the spawn's one reading ([`spawn_env`]), made before the routes split.
pub(crate) fn spawn_raw(
    cmd: &Command,
    spawn_env: &SpawnEnv,
    fds: BTreeMap<Fd, ResolvedStdio>,
    kill_on_drop: bool,
    policy: SpawnPolicy,
    elevation: Option<crate::elevation::ElevationReport>,
    kernel: crate::identity::SpawnKernel,
) -> Result<Child, SpawnFailure> {
    // .bat/.cmd rejected on the raw program token BEFORE resolution, so a bad/nonexistent batch
    // path still errors loudly (CVE-2024-24576) rather than surfacing as a spawn failure.
    reject_batch_program(cmd).not_started()?;

    let target = target(cmd, spawn_env).not_started()?;
    debug_assert_no_nul_wide("program image", target.file.as_os_str());
    let mut cmdline = raw_program_and_line(cmd).not_started()?; // each token NUL-checked
    cmdline.push(0);
    let app_name = to_wide_nul(target.file.as_os_str());

    // Containment: mirror `prepare`'s pre-spawn decision on the raw path. An uncontained spawn keeps
    // the defaults (`contain_flags` 0, a `mode: None`/`is_root: false` `Prepared`); a Strongest root
    // spawns CREATE_SUSPENDED and is job-assigned + resumed in `attach_or_fault`.
    let req = cmd.contain_request();
    // Composed and validated, like the stdio below, BEFORE `clear_std_handle_inheritance`, which is
    // a process-global `SetHandleInformation` on THIS process's std handles that nothing undoes: a
    // refused spawn must not have mutated the parent.
    let plan = crate::command::flags::windows_spawn(
        &req,
        *cmd.flags_request(),
        spawn_env.is_root(),
        crate::command::flags::SpawnBackend::Raw,
    )
    .not_started()?;

    // A Windows lookup always answers the directory it completed: a NULL `lpCurrentDirectory` would
    // have `CreateProcessW` read this process's cwd again.
    debug_assert!(
        target.dir.is_some(),
        "a Windows lookup answers its directory: {target:?}"
    );
    let cwd_w = target.dir.as_deref().map(|dir| to_wide_nul(dir.as_os_str()));

    // Cap the MSVCRT fd-table to the WORD-sized `cbReserved2` field BEFORE allocating anything.
    ensure_fd_table_fits(&fds).not_started()?;

    // Resolve 0/1/2 (always) plus any configured fd >= 3. `resolve_stdio` rejects inherit on fd >= 3.
    let ResolvedStdioEnds {
        child_ends,
        parent_ends,
        replaced_std_live,
    } = resolve_stdio(&fds, cmd.get_new_console()).not_started()?;

    // Classify each resolved child end (0/1/2 + fd >= 3) and encode the dense 0..=maxfd MSVCRT
    // fd-table the child CRT reads back from `lpReserved2`.
    let table = build_fd_table(&child_ends).not_started()?;

    // The table (`bytes`) and the attribute list stay alive until after CreateProcessW.
    let startup = startup_info(&child_ends, &table, replaced_std_live).not_started()?;
    // The listed handles: `table.handles` (the non-null ends among 0/1/2 + fd >= 3, each a distinct
    // dup made for this spawn, its 0/1/2 entries being the hStd* handles) or, when that is
    // empty, the filler. No duplicate reaches the list.
    let all_handles: Vec<HANDLE> = startup.handles(&table).to_vec();
    // The complete word, composed above by the ONE function all three backends share — the two
    // structural bits this backend cannot spawn without included. Nothing ORs into it here.
    let flags = plan.creation_flags;
    // This process's console is read once, before the create.
    let console = crate::containment::windows::ConsoleFacts::at_spawn(flags);

    // Nothing above is refused after this point.
    if req.mode.is_some() {
        crate::containment::windows::clear_std_handle_inheritance();
    }

    // UNDER THE LOCK: mark the listed child ends inheritable, spawn, then CLOSE the child ends and
    // the attribute list BEFORE the guard releases on EVERY path.
    let spawned = without_error_box(|off| {
        let _guard = spawn_lock();
        // Rebound after the guard: locals drop in reverse order, so on success, an error or a panic
        // the inheritable ends close before the lock is released.
        let (_child_ends, mut startup) = (child_ends, startup);
        spawn_step(
            off,
            &all_handles,
            &app_name,
            &mut cmdline,
            &mut startup.si,
            &spawn_env.block,
            &cwd_w,
            flags,
            *cmd.flags_request(),
        )
    });
    let (proc, pid) = spawned.not_started()?;

    // Identity read + attach BEFORE building `Child`, with the SAME kill+reap teardown as the std
    // path (dropping the OwnedHandle alone neither kills nor reaps on Windows). The `Prepared`
    // carries the REAL mode + is_root computed above, so `attach_or_fault` assigns the Job Object
    // (Strongest root) or the TreeWalk/Delegated mechanism exactly as the std path does.
    let prepared = crate::containment::Prepared {
        mode: req.mode,
        is_root: spawn_env.is_root(),
        // From the COMPOSED word, which carries the caller's flags as well as the containment
        // decision: a derivation reading only the containment half would report an in-process
        // route for a child this spawn deliberately put in another console.
        console,
        frozen: cmd.flags_request().suspended.is_some(),
        kernel: std::sync::Arc::clone(&kernel),
    };
    let owned = OwnedChild::new(Box::new(WindowsProcess::for_child(kernel, proc, pid)), elevation);
    let raw_handle = owned.os_handle().as_raw_handle();
    let (resolved, cause, mut why) = resolve_identity(owned.kernel(), pid, &owned);
    let id = crate::child::spawn::windows_identity_or_keep(pid, resolved, cause, &mut why);
    let id_read = id.as_ref().ok().copied();
    #[cfg(test)]
    crate::child::spawn::fault::run_at(crate::child::spawn::fault::SpawnPoint::BeforeAttach, pid);
    let attachment = match attach_or_fault(id, raw_handle, prepared) {
        Ok(v) => v,
        Err(failure) => {
            return Err(tear_down_after_failed_windows_attach(
                owned, id_read, failure, policy, &mut why,
            ));
        }
    };

    Ok(Child::from_parts(
        owned,
        id_read,
        parent_ends,
        kill_on_drop,
        attachment,
        policy,
        cmd.stop_action(),
        cmd.ctrl_proxy_setting(),
    ))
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
        // under `new_console()`, or from a dup of either: `fd(3, Stdio::merge(Fd::STDOUT))` with a
        // null stdout leaves fd 3 closed in the child, as a null std slot is.
        if h.0.is_null() {
            continue;
        }
        entries.insert(slot, (h, crt_fds::classify(h)?));
    }
    Ok(crt_fds::encode(&entries))
}

/// What a Windows spawn reads of this process once, before its routes split: the environment, the
/// child's environment made from it, and the directory the child runs in. Every route takes these
/// from here, so no two steps of one spawn see different readings. The uncontained std route, which
/// std hands this process's environment again at `CreateProcessW`, also gets the `=X:` its directory
/// was completed from ([`apply_to_std`](Self::apply_to_std)).
pub(crate) struct SpawnEnv {
    /// The reading the std route builds its child's environment from.
    pub(crate) reading: EnvReading,
    /// The child's own environment, as the block a raw spawn hands it.
    block: Vec<u16>,
    /// The variables of `block`. A read is the child's: the first entry of a name, as
    /// `GetEnvironmentVariableW` reads it.
    pub(crate) child: Env,
    /// Where the child runs: `current_dir` completed by [`complete_base`] against `child`, else this
    /// process's cwd, from this spawn's one read of it. A refusal is reported by each route where it
    /// judges the directory, after the program, so a request with several bad fields names the same
    /// one on every route.
    run_dir: Result<Completed, Refusal>,
    /// Whether `current_dir` is set.
    named: bool,
    /// What completing `run_dir` probed, so the raw route's program sees the same answers.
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
        self.reading.is_root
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

    /// Give the std backend's command the child's environment ([`EnvReading::apply_to_std`]), with
    /// the `=X:` a drive-relative `current_dir` was completed from pinned to this reading's value.
    /// That makes std build the child's block (sorted, as std does) where it would pass this
    /// process's verbatim.
    pub(crate) fn apply_to_std(&self, std_cmd: &mut std::process::Command) {
        self.reading.apply_to_std(std_cmd);
        let pin = match self.dir() {
            Ok(Some(Completed {
                origin: Origin::DriveVar { var, value },
                ..
            })) => EnvOp::Set(var.clone(), value.clone()),
            // The child's value is kept as it is: one naming no directory, or none.
            Ok(Some(Completed {
                origin: Origin::DriveRoot { var },
                ..
            })) => match self.child.get(var) {
                Some(value) => EnvOp::Set(var.clone(), value.to_os_string()),
                None => EnvOp::Remove(var.clone()),
            },
            _ => return,
        };
        crate::child::spawn::apply_env(std_cmd, std::slice::from_ref(&pin));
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
/// as the spawn's one read of this process's cwd. The containment marker decision is made here,
/// early, so the image is resolved against the final environment, marker included.
pub(crate) fn spawn_env_with(
    cmd: &Command,
    process_cwd: impl FnOnce() -> Result<PathBuf, Error>,
) -> Result<SpawnEnv, Error> {
    let reading = EnvReading::read(cmd)?;
    // Verbatim only when nothing reads the environment for a decision: a contained spawn's
    // environment must be the one std would build from the same reading, and std cannot pass a
    // block verbatim.
    let child_env = if reading.ops.is_empty() && !reading.contained {
        env_block::ChildEnv::inherit(&reading.block)
    } else {
        reading.captured()
    };
    let block = child_env.into_block();
    let child = Env::from_block(&block);
    let drive_dirs = DriveDirs::with_probe(&child, Path::is_dir);
    let run_dir = complete_base(cmd.get_current_dir(), process_cwd, &drive_dirs).map_err(Refusal::of);
    let probed = drive_dirs.probed();
    Ok(SpawnEnv {
        reading,
        block,
        child,
        run_dir,
        named: cmd.get_current_dir().is_some(),
        probed,
    })
}

/// One read of this process's environment for a Windows spawn, and the containment marker decision
/// made from it. Both backends build the child's environment from it: the raw one in
/// [`spawn_env_with`], the std one in [`EnvReading::apply_to_std`].
pub(crate) struct EnvReading {
    /// The block as it was read, which an unchanged child is handed.
    block: Vec<u16>,
    env: Env,
    /// Whether `env` carries the nesting marker: this process is inside a contained root's tree.
    pub(crate) marker_present: bool,
    /// Whether this spawn is a containment root ([`is_root_spawn`](crate::containment::dispatch::is_root_spawn)).
    is_root: bool,
    contained: bool,
    /// The command's env ops, then the marker's when this spawn sets it ([`child_ops`]).
    ops: Vec<EnvOp>,
}

impl EnvReading {
    /// Read this process's environment for a spawn of `cmd`.
    fn read(cmd: &Command) -> Result<Self, Error> {
        let block = read_block()?;
        let env = Env::from_block(&block);
        let marker_present = env.get(crate::containment::NESTED_ENV).is_some();
        let req = cmd.contain_request();
        let is_root = crate::containment::dispatch::is_root_spawn(marker_present, req.mode);
        let marker_env = crate::containment::dispatch::windows_contain_setup(&req, is_root).marker_env;
        Ok(Self {
            block,
            env,
            marker_present,
            is_root,
            contained: req.mode.is_some(),
            ops: child_ops(cmd.env_ops(), marker_env),
        })
    }

    /// The reading with the ops applied, rebuilt.
    fn captured(&self) -> env_block::ChildEnv {
        env_block::ChildEnv::capture(&self.env, &self.ops)
    }

    /// Give the std backend's command the child's environment. A contained child gets the whole of
    /// it, from this reading, so std does not read this process's environment again at
    /// `CreateProcessW`. An uncontained child gets this process's environment as of
    /// `CreateProcessW`, with the ops merged in by std.
    pub(crate) fn apply_to_std(&self, std_cmd: &mut std::process::Command) {
        if !self.contained {
            crate::child::spawn::apply_env(std_cmd, &self.ops);
            return;
        }
        std_cmd.env_clear();
        std_cmd.envs(self.captured().captured_vars().expect("a capture is never inherited"));
    }
}

/// `ops`, plus the inherited root marker when `marker_env`. Appended AFTER the user's ops so it
/// survives a user `env_clear()` and is named as std names it.
fn child_ops(ops: &[EnvOp], marker_env: bool) -> Vec<EnvOp> {
    let mut ops = ops.to_vec();
    if marker_env {
        ops.push(EnvOp::Set(
            OsString::from(crate::containment::NESTED_ENV),
            OsString::from("1"),
        ));
    }
    ops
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
    handles: &[HANDLE],
    app: &[u16],
    cmdline: &mut [u16],
    si: &mut STARTUPINFOEXW,
    env: &[u16],
    cwd: &Option<Vec<u16>>,
    flags: u32,
    request: crate::command::flags::FlagsRequest,
) -> Result<(OwnedHandle, u32), Error> {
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
    // `Some`, never `None`: `app` is non-optional here precisely so a NULL `lpApplicationName`
    // cannot be expressed at this layer. `proc::create_process` keeps the `Option` because it is
    // the thin, faithful Win32 wrapper; the policy that this backend never passes NULL lives here.
    // See [`target`] for why NULL is a security boundary and not a convenience. `env` is
    // non-optional for the same reason: a NULL block would give the child this process's
    // environment as of NOW, not the snapshot its image was resolved against.
    proc::create_process(off, Some(app), cmdline, si, Some(env), cwd, flags)
        .map_err(|e| crate::command::flags::classify_spawn_syscall_error(e, request))
}

/// Which file this backend will load and where the child runs: [`Target::file`] is
/// `lpApplicationName` and [`Target::dir`] `lpCurrentDirectory`, [`SpawnEnv::run_dir`].
///
/// A command with no program (neither setter, and no `argv[0]` or command-line first token) is
/// refused here, so `lpApplicationName` is never NULL. A NULL makes `CreateProcessW` search for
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
/// - neither setter — a route here never implies either was called (it can be reached purely by
///   `fd >= 3`, see `routes_to_raw_backend`). [`program_token`] supplies `argv[0]` or the command
///   line's first token, and THAT is looked up as `Search` is.
///
/// No arm is batch-checked here: [`reject_batch_program`] has judged the token by the name Win32
/// normalises it to; the lookup only adds a directory (and may append `.exe`), and Win32 normalises
/// a verbatim result as it did the name, so it never turns an accepted name into a `.bat`/`.cmd`.
pub(crate) fn target(cmd: &Command, env: &SpawnEnv) -> Result<Target, Error> {
    let dir = || env.run_dir().map(Path::to_path_buf);
    let drive_dirs = env.drive_dirs();
    match cmd.get_executable() {
        Some(ExecutableSpec::Search(p)) => search(p, cmd, env, &drive_dirs, dir),
        Some(ExecutableSpec::Exact(p)) => exact_in(p, dir, &drive_dirs),
        None => search(
            &program_token(cmd).ok_or_else(|| no_program(cmd))?,
            cmd,
            env,
            &drive_dirs,
            dir,
        ),
    }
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

/// [`find_in`] of a `Search` program of `cmd`, in the child's environment, run in the directory
/// `dir` gives: a miss is the spawn's `NotFound`.
fn search(
    program: &Path,
    cmd: &Command,
    env: &SpawnEnv,
    drive_dirs: &DriveDirs<'_>,
    dir: impl FnOnce() -> Result<PathBuf, Error>,
) -> Result<Target, Error> {
    find_in(
        program.as_os_str(),
        dir,
        &env.child,
        drive_dirs,
        cmd.get_on_lookup_error(),
        &windows_system_dirs,
    )?
    .ok_or_else(|| {
        Error::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("could not resolve executable: {}", program.display()),
        ))
    })
}

/// The `STARTUPINFOEXW` for a raw spawn, with what it points at.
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
/// for the other std slots. The flag requires `bInheritHandles`, which needs a HANDLE_LIST
/// (never blanket inheritance), and a list cannot be empty: when the flag is set and no child end
/// is listed, a NUL handle opened for this spawn is the list. Without the flag and without ends
/// there is no list.
pub(crate) fn startup_info(
    child_ends: &BTreeMap<Fd, ChildEnd>,
    table: &crt_fds::FdTable,
    replaced_std_live: bool,
) -> Result<Startup, Error> {
    // resolve_stdio with the 0/1/2 slot list always resolves all three (None -> inherit).
    let std_handle = |slot: Fd| HANDLE(child_ends[&slot].as_raw_handle());
    let mut si = STARTUPINFOEXW::default();
    let (stdin, stdout, stderr) = (std_handle(Fd::STDIN), std_handle(Fd::STDOUT), std_handle(Fd::STDERR));
    if [stdin, stdout, stderr].iter().any(|h| !h.0.is_null()) || replaced_std_live {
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
    let attr = if listed.is_empty() {
        None
    } else {
        let attr = AttributeList::build(listed)?;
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

/// Reject a `.bat`/`.cmd` program by the token that determines the loaded image: `executable()` or
/// `raw_executable()` if set, else the `argv[0]` / command-line first token. Runs before resolution.
/// The shared gate refuses an interior NUL in the token too, first.
pub(crate) fn reject_batch_program(cmd: &Command) -> Result<(), Error> {
    let token = cmd
        .get_executable()
        .map(|exe| exe.path().to_path_buf())
        .or_else(|| program_token(cmd));
    if let Some(prog) = token {
        reject_batch_path(&prog)?;
    }
    Ok(())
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
fn raw_program_and_line(cmd: &Command) -> Result<Vec<u16>, Error> {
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

/// Initialize `buf` as a `PROC_THREAD_ATTRIBUTE_LIST` of one attribute. A `buf` smaller than the
/// sizing call reported fails with the plain Win32 code.
fn initialize_attribute_list(buf: &mut [u8]) -> Result<LPPROC_THREAD_ATTRIBUTE_LIST, Error> {
    let mut size = buf.len();
    let list = LPPROC_THREAD_ATTRIBUTE_LIST(buf.as_mut_ptr().cast());
    // SAFETY: `buf` is `size` bytes; the call fails rather than write past a buffer it finds too small.
    unsafe { InitializeProcThreadAttributeList(Some(list), 1, None, &mut size) }
        .map_err(|e| Error::Io(win32_io_error(e)))?;
    Ok(list)
}

/// Put the HANDLE_LIST attribute for `handles` into the initialized `list`. On failure `list` is
/// deleted and the error has the plain Win32 code.
fn add_handle_list_or_delete(list: LPPROC_THREAD_ATTRIBUTE_LIST, handles: &[HANDLE]) -> Result<(), Error> {
    // SAFETY: `list` is initialized; the HANDLE_LIST attribute takes an array of `handles.len()`
    // HANDLEs by pointer (not copied), which the caller keeps alive until the list is deleted.
    let update = unsafe {
        UpdateProcThreadAttribute(
            list,
            0,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
            Some(handles.as_ptr().cast()),
            std::mem::size_of_val(handles),
            None,
            None,
        )
    };
    if let Err(e) = update {
        // SAFETY: `list` was initialized by the caller; delete it before its buffer drops.
        unsafe { DeleteProcThreadAttributeList(list) };
        return Err(Error::Io(win32_io_error(e)));
    }
    Ok(())
}

/// RAII owner of a `PROC_THREAD_ATTRIBUTE_LIST` carrying a HANDLE_LIST. Deletes the list on drop.
/// The slice passed to [`AttributeList::build`] must outlive the list (per
/// `UpdateProcThreadAttribute`): callers keep it alive across both `CreateProcessW` and this drop.
struct AttributeList {
    _buf: Vec<u8>,
    list: LPPROC_THREAD_ATTRIBUTE_LIST,
}

impl AttributeList {
    fn build(handles: &[HANDLE]) -> Result<AttributeList, Error> {
        let mut size: usize = 0;
        // Sizing call: returns ERROR_INSUFFICIENT_BUFFER and writes the required byte count.
        // SAFETY: the null-list form is the documented way to query the buffer size.
        _ = unsafe { InitializeProcThreadAttributeList(None, 1, None, &mut size) };
        let mut buf: Vec<u8> = vec![0u8; size];
        let list = initialize_attribute_list(&mut buf)?;
        add_handle_list_or_delete(list, handles)?;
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
#[path = "windows_raw_tests.rs"]
mod windows_raw_tests;

#[cfg(test)]
#[path = "windows_raw/teardown_tests.rs"]
mod teardown_tests;
