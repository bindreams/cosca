//! POSIX elevation effect layer (`cfg(unix)`): backend detection, pure argv
//! construction and non-destructive command rewrite.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use zeroize::Zeroize;

use super::pkexec::{Pkexec, PkexecVersion};
use super::plan::{launches_pkexec, BackendSet, FrontState, Host, Os, PosixFront, RequestFacts, Transition};
use super::shim::protocol::ShimArgs;
use super::{Auth, Backend, ElevatedStdio, ElevatedVia, ElevationReport, Launch, Privilege};
use crate::child::owned::teardown::with_failures;
use crate::child::spawn::policy::SpawnPolicy;
use crate::child::spawn::{spawn_uncommitted, SpawnFailure};
use crate::command::{Arguments, Command, EnvOp};
use crate::containment::dispatch::TeardownCaller;
use crate::error::{ElevationErrorKind, Error, Failures};
use crate::identity::HostKernel;
use crate::lookup::{entry_kind, EntryKind, ErrorPolicy};
use crate::stdio::{Fd, ResolvedStdio, Stdio};
use crate::Secret;

/// A valid environment variable name: `[A-Za-z_][A-Za-z0-9_]*`, ASCII only. A name
/// with a comma / `=` / non-ASCII byte has no lossless place in `--preserve-env`'s
/// comma-joined list.
fn valid_env_name(k: &OsStr) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let b = k.as_bytes();
    match b.first() {
        Some(&c) if c == b'_' || c.is_ascii_alphabetic() => {}
        _ => return false,
    }
    b.iter().all(|&c| c == b'_' || c.is_ascii_alphanumeric())
}

fn unsupported_env_name(k: &OsStr) -> Error {
    Error::Unsupported {
        op: "forwarding an env var with an unusual name across elevation".into(),
        platform: "unix",
        detail: format!("env var name {k:?} is not [A-Za-z_][A-Za-z0-9_]*; it cannot be forwarded losslessly"),
        source: None,
    }
}

/// `--preserve-env=A,B,…` (values are set in the backend's own env).
fn preserve_env_flag(env: &[(OsString, OsString)]) -> OsString {
    let mut flag = OsString::from("--preserve-env=");
    for (i, (k, _)) in env.iter().enumerate() {
        debug_assert!(valid_env_name(k), "sanitized_env refuses {k:?}");
        if i > 0 {
            flag.push(",");
        }
        flag.push(k);
    }
    flag
}

/// Build the full elevated argv. `argv[0]` is the injected ABSOLUTE `backend_path`.
/// `env` MUST be [`sanitized_env`]'s `kept`. `pkexec` is told to run the program in the directory
/// it is started in, as `sudo` and `doas` do unasked.
pub(crate) fn build_argv(
    backend: Backend,
    backend_path: &OsStr,
    auth: &Auth,
    program: &OsStr,
    args: &[OsString],
    env: &[(OsString, OsString)],
) -> Vec<OsString> {
    let mut argv: Vec<OsString> = vec![backend_path.to_os_string()];
    match backend {
        Backend::Sudo => {
            match auth {
                Auth::NonInteractive => argv.push("-n".into()),
                Auth::Stdin(_) => argv.push("-S".into()),
                Auth::Askpass(_) => argv.push("-A".into()),
                Auth::Interactive | Auth::Gui => {}
            }
            if !env.is_empty() {
                argv.push(preserve_env_flag(env));
            }
        }
        Backend::Doas => {
            debug_assert!(
                env.is_empty(),
                "cosca forwards .env() only through sudo; the planner refuses it for doas"
            );
            if matches!(auth, Auth::NonInteractive) {
                argv.push("-n".into());
            }
        }
        Backend::Pkexec => {
            debug_assert!(
                env.is_empty(),
                "cosca forwards .env() only through sudo; the planner refuses it for pkexec"
            );
            // Fail loud if the graphical agent is missing, instead of a blocking text prompt.
            argv.push("--disable-internal-agent".into());
            // polkit 121 and later; the rewrite refuses an older pkexec ([`super::pkexec`]).
            argv.push("--keep-cwd".into());
            debug_assert!(
                !program_starts_with_dash(program),
                "pkexec has no `--`; the structural gate refuses a leading-dash program"
            );
        }
        Backend::Auto => unreachable!("build_argv received unresolved Backend::Auto; the planner resolves Auto"),
    }
    // Terminate option/assignment parsing before the program — every backend EXCEPT
    // pkexec, whose option loop mis-parses `--` (a leading-dash pkexec program is
    // refused by the structural gate instead).
    if backend != Backend::Pkexec {
        argv.push("--".into());
    }
    argv.push(program.to_os_string());
    argv.extend(args.iter().cloned());
    argv
}

/// The program that sets the helper variable where the tool takes no assignment of its own. A fixed
/// absolute path: root's `PATH` must not choose what runs as root.
const ENV_PROGRAM: &str = "/usr/bin/env";

/// The assignment that makes the process the shim: `__COSCA_HELPER=elevation-shim`.
fn helper_assignment() -> OsString {
    format!("{}={}", crate::role::HELPER_ENV, crate::role::ELEVATION_SHIM).into()
}

/// The words that start the shim (`argv`, executable first) with the helper variable set by
/// [`ENV_PROGRAM`]: `/usr/bin/env __COSCA_HELPER=elevation-shim <argv…>`. `env` takes every word that holds
/// a `=` for an assignment, so it would take a shim executable with one for the assignment and run a later
/// word instead; that executable is refused.
pub(crate) fn env_launch(argv: &[OsString]) -> Result<Vec<OsString>, Error> {
    if argv[0].as_bytes().contains(&b'=') {
        return Err(Error::Unsupported {
            op: "starting the shim through env".into(),
            platform: "unix",
            detail: format!(
                "env would take {:?} for an assignment; choose a shim path without `=`",
                argv[0]
            ),
            source: None,
        });
    }
    let mut line = vec![OsString::from(ENV_PROGRAM), helper_assignment()];
    line.extend_from_slice(argv);
    Ok(line)
}

/// polkit 123 and later cuts the front's command line, when it is over 80 bytes, keeping this many bytes
/// of its head.
const POLKIT_HEAD_CUT: usize = 38;

/// Refuses a non-UTF-8 `shim_exe`, which breaks the command line `pkexec` shows in its dialog. The cut of a
/// long line (byte [`POLKIT_HEAD_CUT`]) falls in [`env_launch`]'s ASCII head, so it cannot split a character
/// of `shim_exe`. From polkit's source, not measured.
fn refuse_polkit_exe(shim_exe: &OsStr) -> Result<(), Error> {
    debug_assert!(
        ENV_PROGRAM.len() + 1 + helper_assignment().len() >= POLKIT_HEAD_CUT,
        "the head of the line must hold the cut"
    );
    if shim_exe.to_str().is_none() {
        return Err(Error::Unsupported {
            op: "pkexec with this shim executable".into(),
            platform: "unix",
            detail: format!(
                "polkit cannot show {shim_exe:?}: it is not valid UTF-8; choose a shim path that is plain ASCII"
            ),
            source: None,
        });
    }
    Ok(())
}

/// The argv that runs the elevation shim (`shim_exe`, told `shim`) through the front, in place of the
/// program, with the helper variable that makes the process the shim. Each tool gets the variable in a form
/// it delivers or refuses ([`Backend`] says what each policy must allow): `sudo` takes the assignment
/// before the `--` that ends its options; `doas` and `pkexec` run [`env_launch`]'s line.
///
/// The shim's own `--` precedes the program, and `shim_exe` is absolute, so `pkexec`, which has no `--`
/// shield, never meets a leading dash.
///
/// The shim's arguments are plain, except under `pkexec` when any holds a byte outside printable
/// ASCII (0x20..=0x7e): then they are hex, because polkit's byte-count cut of the command line breaks
/// multi-byte characters and non-UTF-8 (from polkit's source, not measured). `pkexec` also refuses a
/// `shim_exe` that polkit cannot show ([`refuse_polkit_exe`]), the one word hex cannot protect. `sudo`
/// and `doas` are always plain. Under `doas` and `pkexec`, a `shim_exe` holding `=` is an error
/// ([`env_launch`]). An `env` entry named `__COSCA_HELPER` is an error under every tool: the name is
/// reserved across a shim launch.
#[allow(dead_code, reason = "no caller yet")]
pub(crate) fn build_shim_argv(
    backend: Backend,
    backend_path: &OsStr,
    auth: &Auth,
    shim_exe: &OsStr,
    shim: &ShimArgs,
    env: &[(OsString, OsString)],
) -> Result<Vec<OsString>, Error> {
    debug_assert!(Path::new(shim_exe).is_absolute(), "shim_exe must be absolute");
    debug_assert!(
        shim.search_path.is_none() || backend == Backend::Pkexec,
        "a search path is sent only under pkexec, not {backend:?}"
    );
    if env.iter().any(|(k, _)| k == crate::role::HELPER_ENV) {
        return Err(Error::Unsupported {
            op: "forwarding an env var across the elevation shim".into(),
            platform: "unix",
            detail: format!(
                "{} is reserved for starting the shim, which removes it from the program's environment",
                crate::role::HELPER_ENV
            ),
            source: None,
        });
    }
    let mut argv = shim.to_argv(shim_exe, false);
    if backend == Backend::Pkexec {
        if !argv[1..]
            .iter()
            .all(|a| a.as_bytes().iter().all(|b| (0x20..=0x7e).contains(b)))
        {
            argv = shim.to_argv(shim_exe, true);
        }
        refuse_polkit_exe(shim_exe)?;
    }
    if backend == Backend::Sudo {
        let mut front = build_argv(backend, backend_path, auth, &argv[0], &argv[1..], env);
        let end_of_options = front.iter().position(|a| a == "--").expect(
            "the first `--` is sudo's: argv[0] is an absolute path and the sudo arm's only flags are \
                 -n, -S, -A and --preserve-env=...",
        );
        front.insert(end_of_options, helper_assignment());
        return Ok(front);
    }
    let line = env_launch(&argv)?;
    Ok(build_argv(backend, backend_path, auth, &line[0], &line[1..], env))
}

/// Does `program` begin with `-`? (Only pkexec, which has no `--` shield, cares.)
fn program_starts_with_dash(program: &OsStr) -> bool {
    use std::os::unix::ffi::OsStrExt;
    program.as_bytes().first() == Some(&b'-')
}

pub(super) fn is_elevated() -> bool {
    // SAFETY: geteuid has no preconditions and never fails.
    unsafe { libc::geteuid() == 0 }
}

/// Reads `sysctl kern.argmax` for [`Host::arg_max`]; `None` if the query fails.
#[cfg(target_os = "macos")]
fn kern_argmax() -> Option<usize> {
    let mut mib = [libc::CTL_KERN, libc::KERN_ARGMAX];
    let mut value: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>();
    // SAFETY: a two-element MIB with a matching `c_int` out-buffer and its exact
    // size; a read-only sysctl (null new-value, zero new-length).
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as libc::c_uint,
            &mut value as *mut libc::c_int as *mut libc::c_void,
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || value <= 0 {
        log::debug!("could not read kern.argmax; the elevation length guard is disabled");
        return None;
    }
    Some(value as usize)
}

/// `pkexec --version` on the `pinned` file, with `path` (its canonical path) as `argv[0]`: the command
/// a [`PkexecVersion`] is read from.
pub(crate) fn version_probe(path: &Path, pinned: &File) -> Command {
    let mut probe = Command::new();
    probe
        .raw_executable(pinned_exec_path(pinned))
        .args([path.as_os_str(), OsStr::new("--version")]);
    probe
}

/// `/proc/self/fd/N` for `pinned`: exec'd, it runs the pinned file itself, setuid honoured
/// (measured, polkit 121–127). Resolved before the close-on-exec descriptor closes, so it serves an
/// ELF; a script's interpreter would find it gone. Linux only, as pkexec's `/proc` use is.
fn pinned_exec_path(pinned: &File) -> PathBuf {
    use std::os::fd::AsRawFd;
    PathBuf::from(format!("/proc/self/fd/{}", pinned.as_raw_fd()))
}

/// Open `real` for [`Pkexec::pin`]: `O_PATH` on Linux (exec needs no read permission),
/// read-only elsewhere, close-on-exec, non-blocking (a FIFO renamed in cannot stall the open), not
/// through a symlink, and only a regular file. Moved to 3 or above when it
/// lands lower, so no child's stdio setup can replace it before the exec.
fn pin(real: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    #[cfg(target_os = "linux")]
    let path_only = libc::O_PATH;
    #[cfg(not(target_os = "linux"))]
    let path_only = 0;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(path_only | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(real)?;
    // Linux's `O_PATH | O_NOFOLLOW` opens a symlink as itself rather than failing.
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    Ok(File::from(crate::above_stdio::above_stdio(file.into())?))
}

/// The error of the failed exec of the elevation backend at `backend_path`; `cause`, the exec's, is its source.
///
/// The backend is to blame ([`BackendUnavailable`](ElevationErrorKind::BackendUnavailable)) unless the errno names
/// something else: `E2BIG` the length of the arguments and environment
/// ([`CommandTooLong`](ElevationErrorKind::CommandTooLong)); `ENOMEM`, `EAGAIN`, `EMFILE` and `ENFILE` a shortage of
/// the host, which is the same [`Error::Io`] when the clone meets it.
pub(crate) fn exec_failed(cause: std::io::Error, backend_path: &Path) -> Error {
    let backend = backend_path.display();
    let (kind, detail) = match cause.raw_os_error() {
        Some(libc::ENOMEM | libc::EAGAIN | libc::EMFILE | libc::ENFILE) => return Error::Io(cause),
        Some(libc::E2BIG) => (
            ElevationErrorKind::CommandTooLong,
            format!(
                "the arguments and environment for elevation backend {backend} are over this host's limit for an exec"
            ),
        ),
        _ => (
            ElevationErrorKind::BackendUnavailable,
            format!("elevation backend {backend} could not be executed"),
        ),
    };
    Error::Elevation {
        kind,
        detail,
        source: Some(Error::io_cause(cause)),
    }
}

/// Run `probe`, which execs the pkexec at `path`, with an empty environment and read its stdout as
/// [`super::pkexec::parse`] does. The error is [`probe_failed`]'s, or that of reading its output or its exit.
/// `policy` is that of the elevated spawn that asks: it rules the teardown of the probe's child too.
pub(crate) fn run_version_probe(mut probe: Command, path: &Path, policy: SpawnPolicy) -> Result<PkexecVersion, Error> {
    probe
        .env_clear()
        .stdin(Stdio::null())?
        .stdout(Stdio::pipe())?
        .stderr(Stdio::pipe())?;
    // Not committed, so it stays armed: dropped, it is torn down.
    let mut child = spawn_uncommitted(&mut probe, policy, HostKernel).map_err(|failure| probe_failed(failure, path))?;
    let out = child.communicate(None)?;
    if out.status.success() {
        return Ok(super::pkexec::parse(&out.stdout));
    }
    Ok(PkexecVersion::Failed {
        status: out.status.to_string(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    })
}

/// The error of a request whose version probe of the pkexec at `path` failed to spawn: a failed exec is
/// [`exec_failed`]'s, as the launch's is, and any other failure its cause. Never an
/// [`Error::MayHaveStarted`], which would say that of the caller's program. A child the failed spawn hands back is
/// dropped here, which waits for it or gives it up as the spawn's policy says. What the error has no place for (what
/// failed in the teardown of the probe's child) is one warn, the drop's where there is one.
fn probe_failed(failure: SpawnFailure, path: &Path) -> Error {
    match failure.map_exec(|e| exec_failed(e, path)) {
        SpawnFailure::NotStarted(cause) => cause,
        SpawnFailure::NotStartedWithChild { cause, .. } => cause.into(),
        SpawnFailure::MayHaveStarted {
            cause,
            fate: _,
            wrapper_elevated,
            detail,
            unreaped,
            cleanup,
        } => {
            debug_assert!(
                !wrapper_elevated,
                "the version probe is spawned as itself, with no front"
            );
            debug_assert!(
                detail.is_some() || cleanup.is_none(),
                "a teardown that failed says what became of its child: {cleanup:?}"
            );
            let torn = detail.map(|detail| with_failures(&detail, cleanup.iter().flat_map(Failures::iter)));
            match (unreaped, torn) {
                (Some(child), torn) => child.drop_after(torn),
                (None, Some(torn)) => log::warn!("{}: {torn}", TeardownCaller::FailedSpawn.label()),
                (None, None) => {}
            }
            *cause
        }
    }
}

/// The front `program` on `path_var`, by the public lookup ([`crate::lookup::find`] under `policy`;
/// `None` has no `PATH` and finds nothing): the file it finds, whatever its mode. A miss is
/// [`FrontState::Absent`]; an entry that could not be examined and `policy` does not pass over is the
/// lookup's own error, which is no answer to whether the front is there.
fn find_front(path_var: Option<&OsStr>, program: &str, policy: &ErrorPolicy) -> FrontState {
    let mut env = crate::Env::new();
    if let Some(path) = path_var {
        env.set("PATH", path);
    }
    match crate::lookup::find(OsStr::new(program), None, &env, policy) {
        Ok(Some(target)) => FrontState::Found(target.file),
        Ok(None) => FrontState::Absent,
        Err(error) => FrontState::Unexamined(std::sync::Arc::new(error)),
    }
}

/// The front at the fixed `path`, which no `PATH` entry can stand in for: [`FrontState::Found`] if it
/// is a file, [`FrontState::Absent`] if it is missing or is not one, and [`FrontState::Unexamined`]
/// if it could not be examined.
#[cfg_attr(
    not(any(target_os = "macos", test)),
    allow(dead_code, reason = "only the macOS detection finds a front at a fixed path")
)]
pub(crate) fn find_fixed_front(path: &Path) -> FrontState {
    match entry_kind(path) {
        Ok(Some(EntryKind::File)) => FrontState::Found(path.to_path_buf()),
        Ok(Some(EntryKind::Other) | None) => FrontState::Absent,
        Err(e) => unexamined_io(format!("could not tell whether {path:?} is a file"), e),
    }
}

/// A front that could not be examined, because `e` failed it: `context` says where, `e` is the
/// source.
fn unexamined_io<F>(context: String, e: std::io::Error) -> FrontState<F> {
    FrontState::Unexamined(Error::io_cause(crate::error::io_context(context, e)))
}

/// The [`Os`] this build runs on.
pub(super) fn host_os() -> Os {
    if cfg!(target_os = "macos") {
        Os::MacOs
    } else if cfg!(target_os = "linux") {
        Os::Linux
    } else {
        Os::Unix
    }
}

/// [`Host::detect`]'s unix arm over an explicit `PATH`, lookup policy, OS and privilege. pkexec is
/// looked for only when the request launches it.
pub(crate) fn detect_with(
    path_var: Option<&OsStr>,
    policy: &ErrorPolicy,
    os: Os,
    elevated: bool,
    request: &RequestFacts,
    canonicalize: impl FnOnce(&Path) -> std::io::Result<PathBuf>,
) -> Host {
    let (sudo, doas) = (
        find_front(path_var, "sudo", policy),
        find_front(path_var, "doas", policy),
    );
    let pkexec = if launches_pkexec(os, request, elevated) {
        find_pkexec(path_var, policy, canonicalize)
    } else {
        FrontState::Absent
    };
    Host {
        elevated,
        available: BackendSet {
            sudo,
            doas,
            pkexec,
            // A fixed system path, never PATH-resolved: a PATH lookup would let a
            // shadowing `osascript` earlier on PATH receive an elevation request.
            osascript: {
                #[cfg(target_os = "macos")]
                {
                    find_fixed_front(Path::new("/usr/bin/osascript"))
                }
                #[cfg(not(target_os = "macos"))]
                {
                    FrontState::Absent
                }
            },
        },
        os,
        arg_max: {
            #[cfg(target_os = "macos")]
            {
                kern_argmax()
            }
            #[cfg(not(target_os = "macos"))]
            {
                None
            }
        },
    }
}

/// pkexec on `path_var` under `policy`, resolved to its real file and pinned ([`pin`]). A file that
/// cannot be resolved or pinned is a front that could not be examined.
fn find_pkexec(
    path_var: Option<&OsStr>,
    policy: &ErrorPolicy,
    canonicalize: impl FnOnce(&Path) -> std::io::Result<PathBuf>,
) -> FrontState<Pkexec> {
    let found = match find_front(path_var, "pkexec", policy) {
        FrontState::Found(found) => found,
        FrontState::Absent => return FrontState::Absent,
        FrontState::Unexamined(error) => return FrontState::Unexamined(error),
    };
    let real = match canonicalize(&found) {
        Ok(real) => real,
        Err(e) => {
            return unexamined_io(
                format!("pkexec at {} could not be resolved to its real file", found.display()),
                e,
            )
        }
    };
    match pin(&real) {
        Ok(pinned) => FrontState::Found(Pkexec {
            real,
            pin: std::sync::Arc::new(pinned),
        }),
        Err(e) => unexamined_io(
            format!("pkexec at {} could not be opened as its real file", real.display()),
            e,
        ),
    }
}

// ===== Non-destructive rewrite + deferred password channel =====
//
// The deferred-password chain (`PendingPassword`/`password_line`/`write_*`) and the
// `PosixRewrite` fields are consumed by the sync and async POSIX spawn arms.

/// The `Auth::Stdin` password channel: the pipe write-end plus the secret, written
/// AFTER spawn (the child is then draining via `sudo -S`).
pub(crate) struct PendingPassword {
    writer: std::io::PipeWriter,
    secret: Secret,
}

/// The password line to feed `sudo -S`: the secret plus a trailing newline, in a buffer
/// pre-sized to `secret.len() + 1` so the `push` never reallocates. A realloc would leave
/// an un-zeroized plaintext copy in the freed allocation. Zeroize the returned buffer
/// after use.
fn password_line(secret: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(secret.len() + 1);
    bytes.extend_from_slice(secret);
    bytes.push(b'\n');
    bytes
}

/// Put `writer`'s underlying fd into non-blocking mode so a write cannot block when the
/// backend never reads fd0 (a cached-credential / NOPASSWD sudo). The non-blocking
/// invariant is load-bearing (`write_after_spawn` relies on `WouldBlock`), so an fcntl
/// failure is surfaced via `log::warn!`, never silently swallowed.
fn set_writer_nonblocking(writer: &std::io::PipeWriter) {
    if let Err(e) = crate::pipe::set_nonblocking(writer) {
        log::warn!(
            "could not make the password channel non-blocking: {report}; leaving it blocking",
            report = crate::error::Report(&e)
        );
    }
}

/// Block until `writer` is writable, or report that the reader hung up: `Ok(true)` = writable,
/// `Ok(false)` = hung up or errored (`POLLHUP`/`POLLERR`).
fn wait_writable(writer: &std::io::PipeWriter) -> Result<bool, std::io::Error> {
    use rustix::event::{PollFd, PollFlags};

    loop {
        let mut fds = [PollFd::new(writer, PollFlags::OUT)];
        crate::wait::poll_ready(&mut fds)?;
        let revents = fds[0].revents();
        if revents.intersects(PollFlags::HUP | PollFlags::ERR) {
            return Ok(false);
        }
        if revents.contains(PollFlags::OUT) {
            return Ok(true);
        }
    }
}

/// The password delivery failed as `detail` says.
fn password_not_delivered(detail: impl Into<String>, cause: Option<std::io::Error>) -> Error {
    Error::Elevation {
        kind: ElevationErrorKind::PasswordNotDelivered,
        detail: detail.into(),
        source: cause.map(Error::io_cause),
    }
}

/// Write `bytes` to the non-blocking `writer` with a `write()` LOOP (never `write_all`,
/// which can return `WouldBlock` AFTER a partial write and truncate the password). A
/// WouldBlock/BrokenPipe with ZERO bytes written means the backend never read fd0
/// (cached credentials) → success; the SAME error after a partial write is a real
/// truncation → `PasswordNotDelivered`.
fn write_password_bytes(writer: &mut std::io::PipeWriter, bytes: &[u8]) -> Result<(), Error> {
    use std::io::Write;
    let mut written = 0usize;
    while written < bytes.len() {
        match writer.write(&bytes[written..]) {
            Ok(0) => {
                return if written == 0 {
                    log::debug!("elevation backend did not consume the password (fd0 accepted nothing)");
                    Ok(())
                } else {
                    Err(password_not_delivered(
                        "elevation backend closed the password channel after a partial write",
                        None,
                    ))
                };
            }
            Ok(n) => written += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if written == 0 {
                    log::debug!(
                        "elevation backend did not consume the password (fd0 would block, no read): {report}",
                        report = crate::error::Report(&e)
                    );
                    return Ok(());
                }
                match wait_writable(writer) {
                    Ok(true) => continue,
                    Ok(false) => {
                        return Err(password_not_delivered(
                            "elevation backend closed fd0 after a partial password write",
                            None,
                        ))
                    }
                    Err(pe) => {
                        return Err(password_not_delivered(
                            "waiting to deliver the sudo -S password failed",
                            Some(pe),
                        ))
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {
                if written == 0 {
                    log::debug!(
                        "elevation backend did not consume the password (fd0 closed / EPIPE): {report}",
                        report = crate::error::Report(&e)
                    );
                    return Ok(());
                }
                return Err(password_not_delivered(
                    "elevation backend closed fd0 after a partial password write",
                    Some(e),
                ));
            }
            Err(e) => {
                return Err(password_not_delivered(
                    "could not deliver the sudo -S password",
                    Some(e),
                ))
            }
        }
    }
    Ok(())
}

impl PendingPassword {
    /// Deliver the password + newline, then EOF. RACE-HARDENED: a cached-credential /
    /// NOPASSWD sudo never reads fd0, so the writer is non-blocking and a `BrokenPipe`
    /// (`EPIPE`) or `WouldBlock` with nothing yet written means "the backend did not need
    /// the password" → `log::debug!` + `Ok`, NOT `PasswordNotDelivered`. The buffer is zeroized and
    /// the writer dropped (EOF) on EVERY path. On a genuine failure the CALLER (the spawn
    /// arm) kills and reaps the running child.
    pub(crate) fn write_after_spawn(mut self) -> Result<(), Error> {
        let mut bytes = password_line(self.secret.expose());
        set_writer_nonblocking(&self.writer);
        let result = write_password_bytes(&mut self.writer, &bytes);
        bytes.zeroize();
        drop(self.writer); // EOF after the password line
        result
    }
}

/// Outcome of a POSIX rewrite. `derived` is the command to spawn (the backend wrapper, or
/// — when already elevated — the sanitized original). `password_write` is delivered after spawn.
/// `backend_path` is the resolved `argv[0]`, which the error of a failed exec names
/// (`None` when no backend wraps the child, i.e. already elevated).
pub(crate) struct PosixRewrite {
    pub derived: Command,
    pub password_write: Option<PendingPassword>,
    pub backend_path: Option<PathBuf>,
}

/// The caller's `.env()` through the request's sanitizer, both lists sorted (a later `Set` of a
/// name wins).
pub(crate) struct SanitizedEnv {
    /// The variables the backend forwards.
    kept: Vec<(OsString, OsString)>,
    /// The names it does not.
    stripped: Vec<OsString>,
}

impl SanitizedEnv {
    /// Whether a variable is kept for the backend to forward.
    fn forwards(&self) -> bool {
        !self.kept.is_empty()
    }
}

/// The caller's `.env()` through the request's sanitizer. A kept name that is not
/// `[A-Za-z_][A-Za-z0-9_]*` is `Unsupported` for every caller.
fn sanitized_env(cmd: &Command) -> Result<SanitizedEnv, Error> {
    let mut env = crate::Env::new();
    crate::child::spawn::child_env::apply(&mut env, cmd.env_ops());
    let (kept, stripped) = cmd.get_sanitize_env().apply(env.raw().to_vec());
    if let Some((k, _)) = kept.iter().find(|(k, _)| !valid_env_name(k)) {
        return Err(unsupported_env_name(k));
    }
    Ok(SanitizedEnv { kept, stripped })
}

/// What the planner reads of `cmd`'s request, given its sanitized `.env()`.
fn request_facts(cmd: &Command, env: &SanitizedEnv) -> RequestFacts {
    RequestFacts {
        backend: cmd.get_elevation_backend(),
        auth: cmd.elevation_auth_with_secret().clone(),
        forwards_env: env.forwards(),
    }
}

/// The POSIX backends' words for [`super::elevation_argv`]'s refusals.
pub(crate) const ARGV_REFUSALS: super::ArgvRefusals = super::ArgvRefusals {
    platform: "unix",
    op_prefix: "elevation",
    commandline: "elevation requires an argv command (set .args([...])); a raw command line cannot be \
                  safely wrapped",
    setter: super::SETTER_REFUSAL,
};

/// Structural request-validation, evaluated against the REQUESTED backend so the verdict
/// is privilege-independent. Run BEFORE the already-elevated short-circuit, so an
/// already-elevated caller gets the same rejection.
///
/// Returns the [`Launch`] it accepted. The cwd is `current_dir()` as given, entered by the wrapper at
/// `fork`: `sudo` and `doas` unasked, `pkexec` told `--keep-cwd` ([`build_argv`]).
///
/// Reads nothing: an already-root caller runs no backend, and needs no path to its cwd.
fn posix_structural_launch(cmd: &Command, backend: Backend, auth: &Auth) -> Result<Launch, Error> {
    // executable() / raw_executable() / commandline() / empty.
    let argv = super::elevation_argv(cmd, &ARGV_REFUSALS)?;
    // pkexec has no `--` terminator, so a program starting with `-` would be taken for an option.
    if backend == Backend::Pkexec && program_starts_with_dash(&argv[0]) {
        return Err(Error::Unsupported {
            op: "elevating a leading-dash program under pkexec".into(),
            platform: "unix",
            detail: "pkexec cannot parse a `--` terminator, so a program starting with `-` would be taken \
                     as a pkexec option; use sudo/doas, or a path such as ./-x"
                .into(),
            source: None,
        });
    }
    if cmd.get_fds().any(|(f, _)| f.raw() >= 3) {
        return Err(Error::Unsupported {
            op: "fd >= 3 on an elevated POSIX child".into(),
            platform: "unix",
            detail: "sudo/pkexec closefrom drops fds > 2; fd >= 3 needs the (deferred) broker".into(),
            source: None,
        });
    }
    let ops = cmd.env_ops();
    if ops.iter().any(|o| matches!(o, EnvOp::Remove(_) | EnvOp::Clear)) {
        return Err(Error::Unsupported {
            op: ".env_remove()/.env_clear() + elevate".into(),
            platform: "unix",
            detail: "the backend builds the elevated base environment; the crate can add but not subtract from it"
                .into(),
            source: None,
        });
    }
    if matches!(auth, Auth::Stdin(_)) && cmd.get_stdin().is_some() {
        return Err(Error::Unsupported {
            op: "Auth::Stdin with a caller-configured stdin".into(),
            platform: "unix",
            detail: "Auth::Stdin consumes fd0 to feed sudo -S the password; do not also configure stdin".into(),
            source: None,
        });
    }
    Ok(Launch {
        program: argv[0].clone(),
        args: argv[1..].to_vec(),
    })
}

/// [`rewrite_with`] on this host: its OS and privilege, and the backends on `path_var`, the `PATH` of
/// the spawn's one reading of this process's environment, under `cmd`'s lookup policy.
pub(crate) fn rewrite(
    cmd: &mut Command,
    path_var: Option<&OsStr>,
    spawn_policy: SpawnPolicy,
) -> Result<PosixRewrite, Error> {
    let policy = cmd.get_on_lookup_error().clone();
    rewrite_with(
        cmd,
        host_os(),
        |request| Host::detect(request, path_var, &policy, is_elevated()),
        |probe, path| run_version_probe(probe, path, spawn_policy),
    )
}

/// Structural config gates — privilege-independent, so run before the already-elevated
/// short-circuit. Which gate applies is a property of the REQUEST, not the run — see
/// `is_macos_gui_auto`'s doc and the ambient-privilege invariant `structural_posix` documents.
/// Keying on the resolved `Transition` instead would break it: `plan()` yields `RunAsIs` under
/// root, so the same request would be accepted as root and rejected as a normal user.
fn structural_launch(cmd: &Command, os: Os) -> Result<Launch, Error> {
    let (backend, auth) = (cmd.get_elevation_backend(), cmd.elevation_auth_with_secret());
    if super::plan::is_macos_gui_auto(os, backend, auth) {
        super::macos::gui_structural_launch(cmd)
    } else {
        posix_structural_launch(cmd, backend, auth)
    }
}

/// Gate, detect, plan, and build a DERIVED command. A request refused for its shape on `os` is
/// refused before `detect` runs. `detect` answers the host for the sanitized request, and host state
/// comes only from it. `ask_version` runs the [`version_probe`] it is given, of the pkexec at the path;
/// only a plan that launches that pkexec calls it. The caller's `Command`
/// `arguments`/`env_ops` are left untouched (non-destructive): the caller's fd 0-2 stdio is MOVED into
/// the derived command (`ResolvedStdio::File` is not `Clone`).
pub(crate) fn rewrite_with(
    cmd: &mut Command,
    os: Os,
    detect: impl FnOnce(&RequestFacts) -> Host,
    ask_version: impl FnOnce(Command, &Path) -> Result<PkexecVersion, Error>,
) -> Result<PosixRewrite, Error> {
    let launch = structural_launch(cmd, os)?;
    let env = sanitized_env(cmd)?;
    let request = request_facts(cmd, &env);
    let host = detect(&request);
    debug_assert_eq!(host.os, os, "detection answers for the OS the request was gated on");
    let SanitizedEnv { kept, stripped } = env;

    match host.plan(Privilege::Elevated, request) {
        Transition::Reject { error } => Err(error),
        Transition::ElevateWindows { .. } => unreachable!("planner never yields ElevateWindows on a unix host"),
        Transition::ElevateMacosGui { osascript, arg_max } => {
            let derived =
                super::macos::build_rewrite(cmd, launch, &osascript, arg_max, super::macos::osascript_report())?;
            Ok(PosixRewrite {
                derived,
                password_write: None,
                backend_path: Some(osascript),
            })
        }
        Transition::RunAsIs => {
            // Already elevated: no wrapper, but the sanitizer STILL runs so a dangerous
            // forwarded var never reaches the root child. Build a non-destructive derived
            // command (the ORIGINAL argv, sanitized env, fds MOVED). No backend runs, so the
            // derived command spawns as an unelevated one does.
            let env_ops: Vec<EnvOp> = kept.iter().map(|(k, v)| EnvOp::Set(k.clone(), v.clone())).collect();
            let input = Arguments::Argv(std::iter::once(launch.program).chain(launch.args).collect());
            let derived = cmd.derive_for_elevation(
                Some(input),
                env_ops,
                cmd.get_current_dir().map(ToOwned::to_owned),
                ElevationReport {
                    via: ElevatedVia::AlreadyElevated,
                    stripped_env: stripped,
                    stdio: ElevatedStdio::Passthrough,
                },
            );
            Ok(PosixRewrite {
                derived,
                password_write: None,
                backend_path: None,
            })
        }
        Transition::ElevatePosix { front, auth } => {
            let backend = front.backend();
            // The probe and the launch exec the file detection pinned, not whatever the path names now.
            let (path, pinned) = match front {
                PosixFront::Sudo(path) | PosixFront::Doas(path) => (path, None),
                PosixFront::Pkexec(Pkexec { real, pin }) => {
                    if let Some(refusal) = ask_version(version_probe(&real, &pin), &real)?.refusal() {
                        return Err(refusal);
                    }
                    (real, Some(pin))
                }
            };
            let Launch { program, args } = launch;
            let argv = build_argv(backend, path.as_os_str(), &auth, &program, &args, &kept);

            // --- build the DERIVED command (the caller's Command stays intact) ---
            let mut new_ops: Vec<EnvOp> = Vec::new();
            // sudo preserves these from its OWN env (named in --preserve-env).
            for (k, v) in &kept {
                new_ops.push(EnvOp::Set(k.clone(), v.clone()));
            }
            if let Auth::Askpass(p) = &auth {
                new_ops.push(EnvOp::Set(OsString::from("SUDO_ASKPASS"), p.as_os_str().to_os_string()));
            }
            // Auth::Stdin: a fresh pipe whose read end becomes the derived fd0; the password is
            // written after spawn (the fd0 conflict was rejected in the structural gate). Made
            // before the caller's stdio moves, so a failure leaves the caller's command intact.
            let mut password_write = None;
            let mut password_reader = None;
            if let Auth::Stdin(secret) = &auth {
                let (reader, writer) = {
                    // macOS: `pipe()` then `FD_CLOEXEC`; a cosca fork between the two would inherit an end.
                    #[cfg(target_os = "macos")]
                    let _guard = crate::child::spawn::spawn_lock();
                    crate::pipe::pair().map_err(Error::Io)?
                };
                password_reader = Some(File::from(OwnedFd::from(reader)));
                password_write = Some(PendingPassword {
                    writer,
                    secret: secret.clone(),
                });
            }

            let stdio = if matches!(auth, Auth::Stdin(_)) {
                ElevatedStdio::StdinConsumed
            } else {
                ElevatedStdio::Passthrough
            };
            let mut derived = cmd.derive_for_elevation(
                Some(Arguments::Argv(argv)),
                new_ops,
                cmd.get_current_dir().map(ToOwned::to_owned),
                ElevationReport {
                    via: ElevatedVia::Wrapped(backend),
                    stripped_env: stripped,
                    stdio,
                },
            );
            if let Some(reader) = password_reader {
                derived.fds_mut().insert(Fd::STDIN, ResolvedStdio::File(reader));
            }
            if let Some(pin) = pinned {
                // argv[0] stays the canonical path; `hold` keeps the descriptor open until the spawn.
                derived.raw_executable(pinned_exec_path(&pin));
                derived.hold(pin);
            }
            // Only THIS arm's derived command is a real wrapper spawn (`sudo`/`doas`/`pkexec`
            // …): its `closefrom` destroys an installed marker, so the marker must not be
            // installed on it at all. `RunAsIs` spawns the original program with no wrapper —
            // suppressing there would claim a false justification.
            derived.suppress_fd_marker();
            Ok(PosixRewrite {
                derived,
                password_write,
                backend_path: Some(path),
            })
        }
    }
}

#[cfg(test)]
#[path = "posix_tests.rs"]
mod posix_tests;
