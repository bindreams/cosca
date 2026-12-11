//! The macOS frozen spawn: the ordinary spawn, whose last step in the child execs the program
//! stopped before its first instruction (`SuspendedExec`), and a wait for that stop before the spawn
//! returns. `resume` sends `SIGCONT`.

use std::io;

use super::{spawn_frozen, SuspendMode, Suspension};
use crate::child::owned::teardown::Disposition;
use crate::child::owned::OwnedChild;
use crate::child::spawn::policy::SpawnPolicy;
use crate::child::spawn::{failed_after_the_spawn, spawn_uncommitted, SpawnFailure};
use crate::child::{Child, SuspendedChild};
use crate::command::Command;
use crate::error::Error;
use crate::identity::{Kernel, RawPid, ReadErr};
use crate::os_process::child::{ExitRecord, PeekOutcome};
use crate::os_process::drive::{self, RunOutcome, Step, Waitable};
use crate::signal::{Sent, Sig, Signal};

/// How `cmd` is held as `mode` asks, or why it cannot be, before anything of it is touched or any
/// runtime is asked for: both frozen spawns answer with it first.
pub(crate) fn resolve(cmd: &Command, mode: SuspendMode) -> Result<Suspension, Error> {
    let suspension = match mode {
        SuspendMode::StartSuspended => Suspension::StartSuspended,
        SuspendMode::Portable | SuspendMode::HoldBeforeExec => {
            return Err(Error::Unsupported {
                op: format!("spawn_suspended_with(SuspendMode::{mode:?})"),
                platform: "macos",
                detail: "this version of cosca offers SuspendMode::StartSuspended on macOS, and no other mode".into(),
                source: None,
            });
        }
    };
    if cmd.elevation_request().enabled {
        return Err(Error::Unsupported {
            op: format!("spawn_suspended_with(SuspendMode::{mode:?}) with elevate()"),
            platform: "macos",
            detail: "an elevated spawn runs its program through a front (sudo, doas, osascript), and the \
                     exec that holds a child would hold the front, not the program; drop one of the two"
                .into(),
            source: None,
        });
    }
    Ok(suspension)
}

pub(super) fn spawn(cmd: &mut Command, mode: SuspendMode) -> Result<SuspendedChild, Error> {
    spawn_suspended_with_kernel(cmd, mode, crate::identity::HostKernel)
}

/// [`spawn`], asking `kernel`.
pub(crate) fn spawn_suspended_with_kernel<K: Kernel + Send + 'static>(
    cmd: &mut Command,
    mode: SuspendMode,
    kernel: K,
) -> Result<SuspendedChild, Error> {
    let suspension = resolve(cmd, mode)?;
    let (child, wanted_kill_on_drop) =
        spawn_frozen(cmd, suspension, |cmd| spawn_stopped(cmd, SpawnPolicy::SYNC, kernel))?;
    Ok(SuspendedChild {
        child,
        wanted_kill_on_drop,
        suspension,
    })
}

/// The uncommitted spawn of `cmd`, which carries the start-suspended request, returned once the
/// child is seen stopped ([`await_frozen`]). A child that ended first, or is seen running, is torn
/// down, and the spawn fails as one that may have started. The async frozen spawn runs it on the
/// blocking pool.
pub(crate) fn spawn_stopped<K: Kernel + Send + 'static>(
    cmd: &mut Command,
    policy: SpawnPolicy,
    kernel: K,
) -> Result<Child, SpawnFailure> {
    let child = spawn_uncommitted(cmd, policy, kernel)?;
    let Err(cause) = await_frozen(&child.proc) else {
        return Ok(child);
    };
    let behind_front = child.proc.tracked_kind().front().is_some();
    // As after a failed release: a child whose kill is refused may stay stopped, so it is left.
    let torn = child.tear_down_or_hand_back(Disposition::Leave);
    Err(failed_after_the_spawn(cause, torn, behind_front))
}

/// `<sys/proc_info.h>` `pbsi_flags` bit: the process has called exec. Not in `libc`.
pub(crate) const PROC_FLAG_EXEC: u32 = 0x4000;

/// Wait until `child` is stopped at the start of its program. std's spawn returns once the exec has
/// closed the close-on-exec descriptors, which the kernel does before it stops the child, so a
/// `SIGCONT` sent before this wait could arrive before the stop and be lost.
///
/// Re-reads the child's state by its pid, through its kernel, with [`drive`]'s backoff, with no cap.
/// The stop is set inside the exec, not through the signal-stop path a `waitid(WSTOPPED)` sees. The
/// wait is bounded by the child's own progress through its exec, and holds while another process
/// keeps the child stopped before it. The first read that shows the exec done ends it.
///
/// A read by pid proves nothing alone: something else may have reaped the child and its pid named
/// another process by then. So each read is followed by the box's own check of the child's unique
/// id ([`OwnedChild::peek`]). The same id after the read proves the read was the child's, since a
/// unique id is never reused.
///
/// A read that shows the exec done and the child not stopped is decided by the next read. `Err`
/// when that read finds the child not stopped (someone else's `SIGCONT`
/// started the program, and the exec will not stop it again; one continued and stopped again
/// between reads is taken as frozen), when a read finds the child a zombie or gone, or its pid
/// naming another process (something killed it before it stopped), or when a read fails. A child
/// whose exit record the check finds fails with that record ([`ExitBeforeStop`]).
pub(crate) fn await_frozen(child: &OwnedChild) -> Result<(), Error> {
    let pid = child.pid().expect("a macOS child's box holds its pid");
    let mut frozen = Frozen {
        child,
        pid,
        unconfirmed: false,
    };
    match drive::run(&mut frozen, None)? {
        RunOutcome::Done(()) => Ok(()),
        RunOutcome::DeadlinePassed => unreachable!("a wait with no deadline runs until it is done"),
    }
}

/// The child's stop at the start of its program, as a [`Waitable`]: each look is one state read,
/// checked against the child's identity.
struct Frozen<'a> {
    child: &'a OwnedChild,
    pid: RawPid,
    /// The last read showed the exec done and the child not stopped: the next read decides.
    unconfirmed: bool,
}

/// What [`await_frozen`] answers for a child that ended before it was seen stopped.
pub(crate) const ENDED: &str = "the child ended before it was seen stopped at the start of its program";

/// What [`await_frozen`] answers for a child whose program someone else continued before `resume`.
pub(crate) const CONTINUED: &str = "the child's program was continued before resume, by a SIGCONT cosca did not send";

/// [`ENDED`], for a child whose exit record the wait found: how it ended.
#[derive(Debug)]
pub(crate) struct ExitBeforeStop {
    pub(crate) record: ExitRecord,
}

impl std::fmt::Display for ExitBeforeStop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.record {
            ExitRecord::Status(status) => write!(f, "{ENDED}: {status}"),
            ExitRecord::Unreadable { si_code } => write!(f, "{ENDED}: an exit record of si_code {si_code}"),
        }
    }
}

impl std::error::Error for ExitBeforeStop {}

impl Waitable for Frozen<'_> {
    type Output = ();

    fn look(&mut self) -> Result<Step<'_, ()>, Error> {
        let info = match self.child.kernel().short_bsd(self.pid) {
            Ok(info) => info,
            Err(ReadErr::Gone) => return Err(gone()),
            Err(ReadErr::Refused(errno)) => return Err(read_refused(errno)),
            // The host kernel has warned of it.
            Err(ReadErr::Partial { .. }) => return Err(read_refused(libc::EIO)),
        };
        // `Running`: the pid still has the child's unique id, so the read was the child's.
        match self.child.peek()? {
            PeekOutcome::Running => {}
            PeekOutcome::Exit(record) => return Err(Error::Io(io::Error::other(ExitBeforeStop { record }))),
            PeekOutcome::Foreign(_) => return Err(gone()),
        }
        // A zombie the check finds no exit record for: a tracer holds it.
        if info.pbsi_status == libc::SZOMB {
            return Err(Error::Io(io::Error::other(ENDED)));
        }
        // xnu f6217f89. `forkproc` copies a mask of `p_flag` that leaves `P_EXEC` out
        // (bsd/kern/kern_fork.c:1038-1040), so the flag shows only once the child's own exec set it.
        // The writer, `exec_mach_imgact` (bsd/kern/kern_exec.c:2223-2236): it stores `p_stat = SSTOP`
        // under `proc_lock`, then calls `task_suspend_internal`, then sets `P_EXEC` with
        // `OSBitOrAtomic`. The reader, `proc_pidshortbsdinfo` (bsd/kern/proc_info.c:821-857), takes
        // no lock: it loads `p_stat` (line 827) and, about ten loads later, `P_EXEC` (856-857). So
        // one read can pair a `p_stat` loaded before the stop's store with a flag loaded after the
        // flag's: running and exec'd, for a child its exec stopped. A flag that shows proves the
        // store of `SSTOP` came before the read's flag load; the next read loads `p_stat` after
        // that, so it sees `SSTOP`, or what a `SIGCONT` stored since. That read decides: stopped is
        // frozen, anything else continued. The two reads are fixed by the write order; nothing is
        // retried.
        let stopped = info.pbsi_status == libc::SSTOP;
        if self.unconfirmed {
            return if stopped {
                Ok(Step::Done(()))
            } else {
                Err(Error::Io(io::Error::other(CONTINUED)))
            };
        }
        if info.pbsi_flags & PROC_FLAG_EXEC == 0 {
            return Ok(Step::Recheck);
        }
        if stopped {
            return Ok(Step::Done(()));
        }
        self.unconfirmed = true;
        Ok(Step::Recheck)
    }
}

/// [`ENDED`] for a child that was reaped, by something else, before it was seen stopped.
fn gone() -> Error {
    Error::Io(crate::error::io_context(
        ENDED,
        io::Error::from_raw_os_error(libc::ESRCH),
    ))
}

/// A state read of the child that failed with `errno`.
fn read_refused(errno: i32) -> Error {
    Error::Io(crate::error::io_context(
        "reading whether the child has stopped at the start of its program",
        io::Error::from_raw_os_error(errno),
    ))
}

/// Continue the child with `SIGCONT`, through its box's exact send. A send that reached no process
/// (the child had exited or is gone) or failed is the error.
pub(crate) fn release(child: &Child) -> io::Result<()> {
    match child.proc.signal(Sig::Graceful(Signal::Cont)) {
        Ok(Sent::Delivered) => Ok(()),
        Ok(Sent::Exited | Sent::Gone) => Err(crate::error::io_context(
            "SIGCONT reached no process: the child had exited",
            io::Error::from_raw_os_error(libc::ESRCH),
        )),
        Err(e) => Err(e.into_io()),
    }
}
