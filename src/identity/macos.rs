//! macOS process-identity backend. A process's key is its unique id (`p_uniqueid`, flavor 17,
//! `PROC_PIDUNIQIDENTIFIERINFO`): never reused within a boot, kept across `exec`. Its parent and state
//! come from flavor 13 (`PROC_PIDT_SHORTBSDINFO`), read between two unique-id reads ([`read_short`]).
//! Both flavors answer for any user's process and for a zombie (`arg = 1`), and neither waits on an
//! exec in transit (see [`pidinfo`]). `sysctl(KERN_PROC_PID)` (the `kinfo` module) is read only for
//! what flavors 13 and 17 do not have: `p_oppid`, by [`origin`] and [`link`].
//!
//! Every call goes through the [`Kernel`].

use std::time::{Duration, SystemTime};

use super::{Candidate, GroupRead, Key, Liveness, OrderedRead, ParentRead, RawPid, Resolved, UnknownCause};
use kernel::Kernel;

#[path = "macos/descriptors.rs"]
pub(crate) mod descriptors;
#[path = "macos/kernel.rs"]
pub(crate) mod kernel;
#[path = "macos/kinfo.rs"]
pub(crate) mod kinfo;
#[path = "macos/pids.rs"]
mod pids;

/// The pid launchd runs as, the parent of every orphan.
pub(crate) const LAUNCHD: RawPid = 1;

/// `PROC_PIDUNIQIDENTIFIERINFO`, `proc_info_private.h`. Private, and read unprivileged: the kernel
/// answers it for any user's process (`NO_CHECK_SAME_USER`, xnu-12377.121.6 `proc_info.c`).
const PROC_PIDUNIQIDENTIFIERINFO: libc::c_int = 17;

// `libc::PROC_PIDT_SHORTBSDINFO` is also `NO_CHECK_SAME_USER`, unlike `PROC_PIDTBSDINFO`, which is
// refused for any process whose effective uid is not ours.

/// `pbsi_flags` bit, `proc_info.h`: `P_SYSTEM`, a system process, which `killpg` does not signal
/// (`kern_sig.c`, `killpg1`). Not in `libc`.
pub(crate) const PROC_FLAG_SYSTEM: u32 = 1;

/// `pbsi_flags` bit, `proc_info.h`: `P_LTRACED`, a tracer holds the process. Not in `libc`.
pub(crate) const PROC_FLAG_TRACED: u32 = 2;

/// `pbsi_flags` bit, `proc_info.h`: `P_LEXIT`, the process's exit has begun. Never cleared. Not in
/// `libc`.
pub(crate) const PROC_FLAG_INEXIT: u32 = 4;

/// `struct proc_uniqidentifierinfo` (`proc_info_private.h`, 56 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
struct ProcUniqIdentifierInfo {
    p_uuid: [u8; 16],
    p_uniqueid: u64,
    p_puniqueid: u64,
    p_idversion: i32,
    p_orig_ppidversion: i32,
    p_reserve2: u64,
    p_reserve3: u64,
}
const _: () = assert!(std::mem::size_of::<ProcUniqIdentifierInfo>() == 56);

/// What `proc_pidinfo(pid, 17, ...)` says of a process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UniqInfo {
    /// The process's 64-bit id, never reused and kept across `exec`.
    pub(crate) unique_id: u64,
    /// `p_idversion`, the audit token's `val[7]`: it changes at `exec`, and the kernel checks it
    /// when it signals by audit token.
    pub(crate) id_version: i32,
}

/// The outcome of a `proc_pidinfo` read by pid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UniqRead {
    Found(UniqInfo),
    /// `ESRCH`. With `arg = 1` a process is resolved from `P_REF_DEAD` until its reap
    /// (`proc_pidinfo` falls back to `proc_find_zombref`, which finds a process that is `P_REF_DEAD`
    /// but not yet reaped: xnu-12377.121.6 `proc_info.c`, `kern_proc.c`), so this means reaped.
    Gone,
    /// Any other errno (`EPERM` from a MACF denial, ...): the read failed.
    Refused(i32),
    /// The call wrote `wrote` of `expected` bytes: a partial record, never trusted.
    Partial {
        wrote: i32,
        expected: i32,
    },
}

impl UniqRead {
    /// The process read, `None` for one that is gone, or why the read failed.
    pub(crate) fn read(self) -> Result<Option<UniqInfo>, PidinfoFailure> {
        match self {
            UniqRead::Found(info) => Ok(Some(info)),
            UniqRead::Gone => Ok(None),
            UniqRead::Refused(errno) => Err(PidinfoFailure::Errno(errno)),
            UniqRead::Partial { wrote, expected } => Err(PidinfoFailure::Partial { wrote, expected }),
        }
    }
}

/// Why a `proc_pidinfo` read of a process that is not known to be gone failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PidinfoFailure {
    /// The errno of the refused call.
    Errno(i32),
    /// The call wrote `wrote` of `expected` bytes.
    Partial { wrote: i32, expected: i32 },
}

impl PidinfoFailure {
    /// Logs this failed read of `pid`'s identity, for an answer that does not carry it. At `debug`: a
    /// sandbox can refuse the read of every process a caller asks about.
    pub(crate) fn log_unread(self, pid: RawPid) {
        log::debug!(
            "pid {pid}: its identity could not be read: {report}",
            report = crate::error::Report(&std::io::Error::from(self))
        );
    }
}

impl From<PidinfoFailure> for std::io::Error {
    fn from(failure: PidinfoFailure) -> std::io::Error {
        match failure {
            PidinfoFailure::Errno(errno) => std::io::Error::from_raw_os_error(errno),
            PidinfoFailure::Partial { wrote, expected } => std::io::Error::other(format!(
                "proc_pidinfo wrote a partial record: {wrote} of {expected} bytes"
            )),
        }
    }
}

/// Runs `proc_pidinfo(pid, flavor, arg, ...)` into `buf`. For the flavors cosca reads, `arg = 1` sees
/// zombies and `arg = 0` does not: a process past `P_REF_DEAD` is then `ESRCH`. It never waits on
/// `P_LINTRANSIT` (`proc_info.c` has no `proc_transwait` at xnu-12377.121.6 or at xnu-10063.101.15,
/// macOS 14.4, the floor; `proc_find` waits only for the brief `P_REF_WILL_EXEC | P_REF_IN_EXEC` switch
/// after exec's point of no return, as `kill(2)` does). `n <= 0` is classified by errno.
fn pidinfo<T>(pid: RawPid, flavor: libc::c_int, arg: u64, buf: &mut T) -> Result<(), ReadErr> {
    let size = std::mem::size_of::<T>() as libc::c_int;
    // SAFETY: proc_pidinfo writes up to `size` bytes into `buf`; pointer and size match.
    let n = unsafe {
        libc::proc_pidinfo(
            pid as libc::c_int,
            flavor,
            arg,
            buf as *mut T as *mut libc::c_void,
            size,
        )
    };
    if n == size {
        return Ok(());
    }
    if n <= 0 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
        return Err(if errno == libc::ESRCH {
            ReadErr::Gone
        } else {
            ReadErr::Refused(errno)
        });
    }
    // 0 < n < size: a partial record, never trusted. Each caller reports it by its own disposition.
    Err(ReadErr::Partial {
        wrote: n,
        expected: size,
    })
}

/// The calling process's own unique id, for a child to report before `exec`. **Async-signal-safe**:
/// no allocation, lock or logging. `Err` is the errno.
pub(crate) fn own_unique_id() -> Result<u64, i32> {
    // SAFETY: all-zero is a valid `ProcUniqIdentifierInfo`.
    let mut info: ProcUniqIdentifierInfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<ProcUniqIdentifierInfo>() as libc::c_int;
    // SAFETY: `getpid` has no preconditions; proc_pidinfo writes up to `size` bytes into `info`.
    let n = unsafe {
        libc::proc_pidinfo(
            libc::getpid(),
            PROC_PIDUNIQIDENTIFIERINFO,
            1,
            (&mut info as *mut ProcUniqIdentifierInfo).cast(),
            size,
        )
    };
    if n == size {
        Ok(info.p_uniqueid)
    } else if n <= 0 {
        Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO))
    } else {
        Err(libc::EIO)
    }
}

/// How far a process's exit has gone, as `PROC_PIDT_SHORTBSDINFO` shows it. `P_LEXIT` shows before the
/// process's children are reparented (measured on macOS 15 and 26), so a read that finds it clear met
/// a process none of whose children its exit had moved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExitState {
    /// `P_LEXIT` is clear and the process is not a zombie.
    Running,
    /// `P_LEXIT` is set (`PROC_FLAG_INEXIT`) and the process is not yet a zombie.
    Exiting,
    /// The state is `SZOMB`: exited and not reaped.
    Zombie,
}

/// What [`held_by`] saw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Held {
    /// The process still has the expected unique id. `ppid` holds it now; `traced` is whether a
    /// tracer holds it ([`PROC_FLAG_TRACED`]); `exit` is how far its exit has gone.
    Parent { ppid: u32, traced: bool, exit: ExitState },
    /// The pid names another process now.
    Other,
    /// Reaped.
    Gone,
    /// A read failed.
    Refused(PidinfoFailure),
}

/// How a read of a pid between two unique-id reads ([`bracketed`]) ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Bracketed<T> {
    /// The process `unique_id` held the pid at both unique-id reads, so `read` is of it: a unique id
    /// is never reused.
    Held { unique_id: u64, read: T },
    /// The pid named another process: at the first unique-id read, than the one expected, or at the
    /// second, than at the first.
    Other,
    /// No process had the pid.
    Gone,
    /// A read failed.
    Refused(PidinfoFailure),
}

impl<T> Bracketed<T> {
    fn map<U>(self, f: impl FnOnce(T) -> U) -> Bracketed<U> {
        match self {
            Bracketed::Held { unique_id, read } => Bracketed::Held {
                unique_id,
                read: f(read),
            },
            Bracketed::Other => Bracketed::Other,
            Bracketed::Gone => Bracketed::Gone,
            Bracketed::Refused(failure) => Bracketed::Refused(failure),
        }
    }
}

/// `read` of `pid`, between two unique-id reads. `expected`: the unique id of the process meant, if
/// the caller has one; a first read of another ends the read there, as [`Bracketed::Other`].
fn bracketed<T>(
    kernel: &dyn Kernel,
    pid: RawPid,
    expected: Option<u64>,
    read: impl FnOnce() -> Result<T, ReadErr>,
) -> Bracketed<T> {
    let unique_id = match kernel.unique_info(pid).read() {
        Ok(Some(info)) if expected.is_none_or(|expected| expected == info.unique_id) => info.unique_id,
        Ok(Some(_)) => return Bracketed::Other,
        Ok(None) => return Bracketed::Gone,
        Err(failure) => return Bracketed::Refused(failure),
    };
    let read = read();
    match kernel.unique_info(pid).read() {
        Ok(Some(again)) if again.unique_id == unique_id => {}
        Ok(Some(_)) => return Bracketed::Other,
        Ok(None) => return Bracketed::Gone,
        Err(failure) => return Bracketed::Refused(failure),
    }
    match read {
        Ok(read) => Bracketed::Held { unique_id, read },
        // A process whose id matched before and after is in the pid hash throughout, and
        // `proc_find` or `proc_find_zombref` finds every such process (xnu-12377.121.6 `kern_proc.c`).
        Err(ReadErr::Gone) => {
            debug_assert!(false, "pid {pid}: a read said ESRCH between two matching id reads");
            Bracketed::Gone
        }
        Err(ReadErr::Refused(errno)) => Bracketed::Refused(PidinfoFailure::Errno(errno)),
        Err(ReadErr::Partial { wrote, expected }) => Bracketed::Refused(PidinfoFailure::Partial { wrote, expected }),
    }
}

/// What a flavor-13 record says of a process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Short {
    ppid: RawPid,
    /// Its process group.
    pgid: RawPid,
    /// A tracer holds it ([`PROC_FLAG_TRACED`]).
    traced: bool,
    /// A system process ([`PROC_FLAG_SYSTEM`]).
    system: bool,
    exit: ExitState,
}

/// The one by-pid read of a process: its flavor-13 record between two unique-id reads
/// ([`bracketed`]). It never waits on an exec in transit (see [`pidinfo`]) and answers for any user's
/// process. Every identity read by pid, [`held_by`] and [`parents`] are this read.
fn read_short(kernel: &dyn Kernel, pid: RawPid, expected: Option<u64>) -> Bracketed<Short> {
    read_short_with(kernel, pid, expected, || ()).map(|(short, ())| short)
}

/// [`read_short`], with `also` read between the same two unique-id reads, after the record.
fn read_short_with<E>(
    kernel: &dyn Kernel,
    pid: RawPid,
    expected: Option<u64>,
    also: impl FnOnce() -> E,
) -> Bracketed<(Short, E)> {
    bracketed(kernel, pid, expected, || {
        kernel.short_bsd(pid).map(|info| (info, also()))
    })
    .map(|(info, also)| {
        (
            Short {
                ppid: info.pbsi_ppid,
                pgid: info.pbsi_pgid,
                traced: info.pbsi_flags & PROC_FLAG_TRACED != 0,
                system: info.pbsi_flags & PROC_FLAG_SYSTEM != 0,
                exit: short_exit_state(&info),
            },
            also,
        )
    })
}

/// [`read_short`] as an identity read: the key and the record, and `Unknown` with the failed read as
/// its cause.
///
/// With an `expected` key, a pid that names another process is `Gone` (the process asked for is
/// gone). With none, the read is of whoever holds the pid: a holder that changed between the two
/// unique-id reads leaves a process holding it, so the read goes on until two unique-id reads agree.
fn read_identity(kernel: &dyn Kernel, pid: RawPid, expected: Option<Key>) -> (Resolved<(Key, Short)>, UnknownCause) {
    loop {
        match read_short(kernel, pid, expected.map(Key::raw)) {
            Bracketed::Held { unique_id, read } => {
                return (
                    Resolved::Found((Key::from_raw(unique_id), read)),
                    UnknownCause::default(),
                );
            }
            Bracketed::Other if expected.is_none() => {
                super::log_read_again(pid, "its two unique-id reads name two processes");
            }
            Bracketed::Other | Bracketed::Gone => return (Resolved::Gone, UnknownCause::default()),
            Bracketed::Refused(failure) => return (Resolved::Unknown, UnknownCause::of_pidinfo(failure)),
        }
    }
}

/// Who holds the process whose unique id is `expected`, and how far its exit has gone ([`read_short`]).
pub(crate) fn held_by(kernel: &dyn Kernel, pid: RawPid, expected: u64) -> Held {
    match read_short(kernel, pid, Some(expected)) {
        Bracketed::Held { read, .. } => Held::Parent {
            ppid: read.ppid,
            traced: read.traced,
            exit: read.exit,
        },
        Bracketed::Other => Held::Other,
        Bracketed::Gone => Held::Gone,
        Bracketed::Refused(failure) => Held::Refused(failure),
    }
}

/// `candidate`, if it is in process group `pgid`: its key, group and `PROC_FLAG_SYSTEM` from one
/// [`read_identity`], so the membership and the key are of the same process. A [`Candidate::Process`]
/// whose pid another process holds is [`GroupRead::Gone`].
pub(crate) fn group_member(kernel: &dyn Kernel, candidate: Candidate, pgid: RawPid) -> GroupRead {
    let pid = candidate.pid();
    match read_identity(kernel, pid, candidate.key()) {
        (Resolved::Found((key, short)), _) if short.pgid == pgid => GroupRead::Member {
            id: super::ProcessId { pid, key },
            system: short.system,
        },
        (Resolved::Found(_), _) => GroupRead::Elsewhere,
        (Resolved::Gone, _) => GroupRead::Gone,
        (Resolved::Unknown, cause) => GroupRead::Unknown(cause),
    }
}

/// Clears this thread's `errno`, then calls `f`: a libproc call that answers `0` both for an empty
/// answer and for a failure (`proc_listpids` in `libproc.c`; `PROC_PIDLISTFDS`, measured in
/// `descriptors`) is told apart by whether `errno` was set. `errno` is thread-local.
pub(crate) fn clear_errno_and_call(f: impl FnOnce() -> libc::c_int) -> libc::c_int {
    // SAFETY: `__error()` returns this thread's own errno cell; writing to it is always defined.
    unsafe {
        *libc::__error() = 0;
    }
    f()
}

/// The [`ExitState`] a flavor-13 record shows. `PROC_FLAG_INEXIT` is `P_LEXIT`
/// (`proc_pidshortbsdinfo` in `proc_info.c`, xnu-12377.121.6).
fn short_exit_state(info: &libc::proc_bsdshortinfo) -> ExitState {
    if info.pbsi_status == libc::SZOMB {
        ExitState::Zombie
    } else if info.pbsi_flags & PROC_FLAG_INEXIT != 0 {
        ExitState::Exiting
    } else {
        ExitState::Running
    }
}

/// What [`parents`] read.
enum Parents {
    /// The process `unique`: `now` holds it, and `at_attach` held it when a tracer attached (0 when
    /// none did).
    Held {
        unique: u64,
        now: RawPid,
        at_attach: RawPid,
    },
    /// Another process took the pid between the unique-id reads.
    Other,
    /// No process has the pid.
    Gone,
    /// A unique-id or flavor-13 read failed.
    Refused(PidinfoFailure),
    /// The `kinfo_proc` read failed with this error.
    Unreadable(std::io::Error),
}

/// `pid`'s parent now, from its flavor-13 record, and at a tracer's attach, `p_oppid` from its
/// `kinfo_proc`, both read between the same two unique-id reads ([`read_short_with`]).
fn parents(kernel: &dyn Kernel, pid: RawPid) -> Parents {
    match read_short_with(kernel, pid, None, || kernel.kinfo(pid)) {
        Bracketed::Held {
            unique_id,
            read: (short, (Resolved::Found(info), _)),
        } => Parents::Held {
            unique: unique_id,
            now: short.ppid,
            at_attach: info.kp_proc.p_oppid as RawPid,
        },
        Bracketed::Held {
            read: (_, (Resolved::Gone, _)),
            ..
        }
        | Bracketed::Gone => Parents::Gone,
        Bracketed::Held {
            read: (_, (Resolved::Unknown, failure)),
            ..
        } => Parents::Unreadable(failure.unwrap_or_else(|| {
            debug_assert!(false, "pid {pid}: an Unknown kinfo_proc read carries its failure");
            std::io::Error::other("the kinfo_proc read failed")
        })),
        Bracketed::Other => Parents::Other,
        Bracketed::Refused(failure) => Parents::Refused(failure),
    }
}

/// What [`origin`] saw.
#[derive(Debug)]
pub(crate) enum Origin {
    /// This process forked it: its parent is this process, or was when a tracer attached.
    /// `parent` holds it now: this process, a tracer, or launchd (a child whose tracer exited while
    /// the child was exiting).
    Ours { parent: RawPid },
    /// Another process's, or not the same process from one read to the next.
    NotOurs,
    /// No process has the pid.
    Gone,
    /// A unique-id or flavor-13 read failed.
    Refused(PidinfoFailure),
    /// The `kinfo_proc` read failed with this error.
    Unreadable(std::io::Error),
}

/// Whether the process `pid` names was forked by this process, for a pid whose unique id is not
/// known yet. A tracer takes a child from its parent: the child's `p_ppid` names the tracer, and
/// `p_oppid` keeps the parent it had at the attach (xnu-12377.121.6 `mach_process.c`, `PT_ATTACH`).
/// So the child is ours when either names this process and its unique id is above this process's
/// own, which excludes a stale `p_oppid` left by an earlier holder of this process's pid: ids are
/// allocated in increasing order and never reused, so only a process created after this one has a
/// higher one. The parents are [`parents`]'.
pub(crate) fn origin(kernel: &dyn Kernel, pid: RawPid) -> Origin {
    let own = match own_unique_id() {
        Ok(own) => own,
        Err(errno) => return Origin::Refused(PidinfoFailure::Errno(errno)),
    };
    match parents(kernel, pid) {
        Parents::Held { unique, now, at_attach } => {
            let me = std::process::id();
            if unique > own && (at_attach == me || now == me) {
                Origin::Ours { parent: now }
            } else {
                Origin::NotOurs
            }
        }
        Parents::Other => Origin::NotOurs,
        Parents::Gone => Origin::Gone,
        Parents::Refused(failure) => Origin::Refused(failure),
        Parents::Unreadable(failure) => Origin::Unreadable(failure),
    }
}

/// What [`link`] saw.
#[derive(Debug)]
pub(crate) enum Link {
    /// The process with unique id `unique`. `parent` holds it now; `at_attach` is its parent when a
    /// tracer attached, or 0 when none did.
    Found {
        unique: u64,
        parent: RawPid,
        at_attach: RawPid,
    },
    /// No process has the pid, or another took it between the reads.
    Gone,
    /// A unique-id or flavor-13 read failed.
    Refused(PidinfoFailure),
    /// The `kinfo_proc` read failed with this error.
    Unreadable(std::io::Error),
}

/// The process `pid` names on a chain of tracers, and its [`parents`]: who holds it now, and who
/// held it when a tracer attached.
pub(crate) fn link(kernel: &dyn Kernel, pid: RawPid) -> Link {
    match parents(kernel, pid) {
        Parents::Held { unique, now, at_attach } => Link::Found {
            unique,
            parent: now,
            at_attach,
        },
        Parents::Other | Parents::Gone => Link::Gone,
        Parents::Refused(failure) => Link::Refused(failure),
        Parents::Unreadable(failure) => Link::Unreadable(failure),
    }
}

/// Why a `proc_pidinfo` read by pid failed: `ESRCH`, any other errno, or a short write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReadErr {
    Gone,
    Refused(i32),
    /// The call wrote `wrote` of `expected` bytes: a partial record, never trusted.
    Partial {
        wrote: i32,
        expected: i32,
    },
}

/// `pid`'s key ([`read_identity`]). A failed read is logged, as a caller of
/// [`ProcessId::of`](super::ProcessId::of) gets `Unknown` without the cause.
pub(super) fn start_token(kernel: &dyn Kernel, pid: RawPid) -> (Resolved<Key>, UnknownCause) {
    let (read, cause) = read_identity(kernel, pid, None);
    if let Some(failure) = cause.pidinfo {
        failure.log_unread(pid);
    }
    (read.map(|(key, _)| key), cause)
}

/// The key, with no order key, and, when `ask_parent`, the parent pid of `pid`, from one
/// [`read_identity`]. `expected`: see [`ProcessId::of_ordered_with`](super::ProcessId::of_ordered_with).
pub(super) fn ordered_read(kernel: &dyn Kernel, pid: RawPid, expected: Option<Key>, ask_parent: bool) -> OrderedRead {
    match read_identity(kernel, pid, None) {
        (Resolved::Found((key, short)), cause) => OrderedRead {
            read: Resolved::Found((key, None)),
            parent: if ask_parent {
                ParentRead::Is(short.ppid)
            } else {
                ParentRead::NotAsked
            },
            cause,
        }
        .against(expected),
        (Resolved::Gone, cause) => OrderedRead::missing(Resolved::Gone, cause, ask_parent),
        (Resolved::Unknown, cause) => OrderedRead::missing(Resolved::Unknown, cause, ask_parent),
    }
}

/// `pid`'s parent pid ([`read_identity`]), of the process that holds the pid when the read ends.
///
/// The kernel's `p_ppid`, never a placeholder for a fork in progress (a flavor-13 lookup does not see
/// a proc before `pinsertchild` sets it); `0` means the parent is the kernel.
pub(crate) fn ppid_of(kernel: &dyn Kernel, pid: RawPid) -> (Resolved<RawPid>, UnknownCause) {
    let (read, cause) = read_identity(kernel, pid, None);
    (read.map(|(_, short)| short.ppid), cause)
}

/// This process's own key.
pub(super) fn current_token() -> Resolved<Key> {
    start_token(&kernel::HostKernel, std::process::id()).0
}

/// Whether the process `key` names is running: not a zombie, and still holding `pid`. A failed read is
/// logged, as `Unknown` does not say why.
pub(super) fn is_running(kernel: &dyn Kernel, pid: RawPid, key: Key) -> Liveness {
    let (read, cause) = read_identity(kernel, pid, Some(key));
    if let Some(failure) = cause.pidinfo {
        failure.log_unread(pid);
    }
    match read {
        Resolved::Found((_, short)) if short.exit == ExitState::Zombie => Liveness::Dead,
        Resolved::Found(_) => Liveness::Alive,
        Resolved::Gone => Liveness::Dead,
        Resolved::Unknown => Liveness::Unknown,
    }
}

/// [`ProcessId::exit_begun_with`](super::ProcessId::exit_begun_with): `PROC_FLAG_INEXIT` or a
/// zombie's state in the process's flavor-13 record. A pid that holds another process, or none, is
/// `Gone`.
pub(super) fn exit_begun(kernel: &dyn Kernel, pid: RawPid, key: Key) -> (Resolved<bool>, UnknownCause) {
    let (read, cause) = read_identity(kernel, pid, Some(key));
    (read.map(|(_, short)| short.exit != ExitState::Running), cause)
}

/// The start time in the process's `proc_bsdinfo` (flavor 3), read between two unique-id reads equal
/// to `key`. `None` when the process is gone or another holds `pid`, and when flavor 3 is refused,
/// as it is for another user's process (`CHECK_SAME_USER`, `proc_pidinfo` in `proc_info.c`). Any other
/// failed read is `None` too, and logged at debug.
pub(super) fn created_at(kernel: &dyn Kernel, pid: RawPid, key: Key) -> Option<SystemTime> {
    match bracketed(kernel, pid, Some(key.raw()), || kernel.bsd_info(pid)) {
        Bracketed::Held { read, .. } => Some(
            SystemTime::UNIX_EPOCH
                + Duration::from_secs(read.pbi_start_tvsec)
                + Duration::from_micros(read.pbi_start_tvusec),
        ),
        Bracketed::Refused(failure) if failure != PidinfoFailure::Errno(libc::EPERM) => {
            log::debug!(
                "pid {pid}: its start time could not be read: {report}",
                report = crate::error::Report(&std::io::Error::from(failure))
            );
            None
        }
        Bracketed::Other | Bracketed::Gone | Bracketed::Refused(_) => None,
    }
}

/// The boot the key is counted in, named by `kern.bootsessionuuid`, a UUID that `launchd` sets once
/// per boot: the unique-id counter restarts at every boot (`forkproc` in `kern_fork.c` increments
/// `nextuniqueid`).
pub(super) fn session_scope() -> Result<super::persist::Scope, super::persist::ScopeReadError> {
    const BOOT_SESSION_SYSCTL: &std::ffi::CStr = c"kern.bootsessionuuid";
    let failed = |source| super::persist::ScopeReadError {
        path: format!("sysctl {}", BOOT_SESSION_SYSCTL.to_string_lossy()),
        source,
    };
    // A UUID's 36 characters and the NUL, with room; a longer value is `ENOMEM`, reported as such.
    let mut buf = [0u8; 64];
    let mut len = buf.len();
    // SAFETY: `buf` holds `len` writable bytes; the name is NUL-terminated.
    let rc = unsafe {
        libc::sysctlbyname(
            BOOT_SESSION_SYSCTL.as_ptr(),
            buf.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return Err(failed(std::io::Error::last_os_error()));
    }
    let boot_id = boot_id_of(&buf[..len.min(buf.len())])
        .map_err(|what| failed(std::io::Error::new(std::io::ErrorKind::InvalidData, what)))?;
    Ok(super::persist::Scope {
        boot_id: Some(boot_id.to_owned()),
        pid_ns: None,
    })
}

/// The boot id in `written`, the bytes the boot-session sysctl wrote: its text up to the first NUL,
/// which must be UTF-8 and not empty. `Err` says what is wrong with it.
fn boot_id_of(written: &[u8]) -> Result<&str, &'static str> {
    let value = std::ffi::CStr::from_bytes_until_nul(written)
        .map_err(|_| "the value is not NUL-terminated")?
        .to_str()
        .map_err(|_| "the value is not UTF-8")?;
    // An empty id would make every record of every boot match, the aliasing the scope exists to prevent.
    if value.is_empty() {
        return Err("the value is empty");
    }
    Ok(value)
}

#[cfg(test)]
#[path = "macos/ppid_tests.rs"]
mod ppid_tests;

#[cfg(test)]
#[path = "macos/read_tests.rs"]
mod read_tests;

#[cfg(test)]
#[path = "macos/origin_tests.rs"]
mod origin_tests;

#[cfg(test)]
#[path = "macos/session_tests.rs"]
mod session_tests;
