//! The macOS frozen spawn: the ordinary spawn, whose last step in the child execs the program
//! stopped before its first instruction (`SuspendedExec`), and a wait for that stop before the spawn
//! returns. `resume` sends `SIGCONT`.

use std::io;

use super::{spawn_frozen, SuspendMode, Suspension};
use crate::child::owned::teardown::Disposition;
use crate::child::spawn::policy::SpawnPolicy;
use crate::child::spawn::{failed_after_the_spawn, spawn_uncommitted, SpawnFailure};
use crate::child::{Child, SuspendedChild};
use crate::command::Command;
use crate::error::Error;
use crate::identity::{Kernel, RawPid, ReadErr};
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
    let Err(cause) = await_frozen(child.proc.kernel(), child.pid()) else {
        return Ok(child);
    };
    let behind_front = child.proc.tracked_kind().front().is_some();
    // As after a failed release: a child whose kill is refused may stay stopped, so it is left.
    let torn = child.tear_down_or_hand_back(Disposition::Leave);
    Err(failed_after_the_spawn(cause, torn, behind_front))
}

/// `<sys/proc_info.h>` `pbsi_flags` bit: the process has called exec. Not in `libc`.
pub(crate) const PROC_FLAG_EXEC: u32 = 0x4000;

/// Wait until the child `pid` is stopped at the start of its program. std's spawn returns once the
/// exec has closed the close-on-exec descriptors, which the kernel does before it stops the child,
/// so a `SIGCONT` sent before this wait could arrive before the stop and be lost.
///
/// Re-reads the child's state through `kernel` with [`drive`]'s backoff, with no cap. The stop is
/// set inside the exec, not through the signal-stop path a `waitid(WSTOPPED)` sees. The wait is
/// bounded by the child's own progress through its exec, and holds while another process keeps
/// the child stopped before it. The first read that shows the exec done ends it.
///
/// `Err` when that read finds the child not stopped (someone else's `SIGCONT` started the
/// program, and the exec will not stop it again; one continued and stopped again between reads is
/// taken as frozen), when a read finds the child a zombie or gone (something
/// killed it before it stopped), or when a read fails.
pub(crate) fn await_frozen(kernel: &dyn Kernel, pid: RawPid) -> Result<(), Error> {
    match drive::run(&mut Frozen { kernel, pid }, None)? {
        RunOutcome::Done(()) => Ok(()),
        RunOutcome::DeadlinePassed => unreachable!("a wait with no deadline runs until it is done"),
    }
}

/// The child's stop at the start of its program, as a [`Waitable`]: each look is one state read.
struct Frozen<'a> {
    kernel: &'a dyn Kernel,
    pid: RawPid,
}

/// What [`await_frozen`] answers for a child that ended before it was seen stopped.
const ENDED: &str = "the child ended before it was seen stopped at the start of its program";

/// What [`await_frozen`] answers for a child whose program someone else continued before `resume`.
pub(crate) const CONTINUED: &str = "the child's program was continued before resume, by a SIGCONT cosca did not send";

impl Waitable for Frozen<'_> {
    type Output = ();

    fn look(&mut self) -> Result<Step<'_, ()>, Error> {
        let errno = match self.kernel.short_bsd(self.pid) {
            Ok(info) if info.pbsi_status == libc::SZOMB => return Err(Error::Io(io::Error::other(ENDED))),
            // Once the flag shows, the exec's own stop has been set. XNU f6217f89: `forkproc` copies
            // a mask of `p_flag` that leaves `P_EXEC` out (bsd/kern/kern_fork.c:1038-1040);
            // `exec_mach_imgact` sets the start-suspended stop and then `P_EXEC`, in one call that has
            // not returned to user space (bsd/kern/kern_exec.c:2223-2236); `proc_pidshortbsdinfo`
            // reports `P_EXEC` as this flag (bsd/kern/proc_info.c:856-857). Without the flag, a stop
            // is its sender's to continue; with it, a child not stopped was continued, and its exec
            // will not stop it again.
            Ok(info) if info.pbsi_flags & PROC_FLAG_EXEC != 0 => {
                if info.pbsi_status == libc::SSTOP {
                    return Ok(Step::Done(()));
                }
                return Err(Error::Io(io::Error::other(CONTINUED)));
            }
            Ok(_) => return Ok(Step::Recheck),
            Err(ReadErr::Gone) => {
                return Err(Error::Io(crate::error::io_context(
                    ENDED,
                    io::Error::from_raw_os_error(libc::ESRCH),
                )))
            }
            Err(ReadErr::Refused(errno)) => errno,
            // The host kernel has warned of it.
            Err(ReadErr::Partial { .. }) => libc::EIO,
        };
        Err(Error::Io(crate::error::io_context(
            "reading whether the child has stopped at the start of its program",
            io::Error::from_raw_os_error(errno),
        )))
    }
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
