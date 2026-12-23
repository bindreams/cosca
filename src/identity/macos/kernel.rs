//! What cosca asks Darwin about a process, and nothing else: the counterpart of
//! `identity::linux::kernel`. [`HostKernel`] makes the calls (`waitid`, `proc_pidinfo`,
//! `sysctl(KERN_PROC_PID)`, `proc_listallpids`, `proc_listpids` and the kqueue registration); the test `FakeKernel`
//! answers from a table of stated answers and models no kernel.
//!
//! Every decision stays in a function above the trait, over a `&dyn Kernel` or a kernel the
//! caller owns.

use std::io;

use super::kinfo::{self, kinfo_proc};
use super::{pidinfo, warn_partial, ProcUniqIdentifierInfo, ReadErr, UniqInfo, UniqRead, PROC_PIDUNIQIDENTIFIERINFO};
use crate::identity::{RawPid, Record, Resolved};
use crate::os_process::macos::kqueue::{Kqueue, Subscription};

pub(crate) trait Kernel: Sync {
    /// `waitid(P_PID, pid, WEXITED | WNOHANG | WNOWAIT)`: the record a peek sees, without consuming it.
    fn peek(&self, pid: u32) -> io::Result<Option<Record>>;

    /// `waitid(P_PID, pid, WEXITED | WNOHANG)`: the record this call consumes.
    fn consume(&self, pid: u32) -> io::Result<Option<Record>>;

    /// `proc_pidinfo(PROC_PIDUNIQIDENTIFIERINFO, 1)`: a process's unique id, unprivileged for any
    /// user's process, and it sees zombies.
    fn unique_info(&self, pid: RawPid) -> UniqRead;

    /// `proc_pidinfo(PROC_PIDUNIQIDENTIFIERINFO, 0)`: the unique id of the process that forked the live process
    /// `pid` (`p_puniqueid`). A tracer's attach or detach and a reparenting leave it; an exec takes it again, from
    /// the parent at that moment, a tracer included (`pinsertchild` in `kern_proc.c`). [`ReadErr::Gone`]: the
    /// process is past `P_REF_DEAD` in its exit, a zombie, or gone, whoever holds it. Any other error is of a live
    /// process: the kernel looks the pid up before it asks its security policy (`proc_pidinfo` in `proc_info.c`).
    fn live_parent_id(&self, pid: RawPid) -> Result<u64, ReadErr>;

    /// `proc_pidinfo(PROC_PIDT_SHORTBSDINFO, 1)`.
    fn short_bsd(&self, pid: RawPid) -> Result<libc::proc_bsdshortinfo, ReadErr>;

    /// `proc_pidinfo(PROC_PIDTBSDINFO, 1)`: refused (`EPERM`) for another user's process. Read only
    /// for the start time.
    fn bsd_info(&self, pid: RawPid) -> Result<libc::proc_bsdinfo, ReadErr>;

    /// `sysctl(KERN_PROC_PID)`. It waits, uninterruptibly, on a process whose `exec` is in transit.
    /// `Unknown` folds `EPERM`/`EACCES`, `ENOMEM`/`EINVAL` and a wrong-sized record; the second
    /// element is the failure that left it so (the errno, or the size written), and `None` for every
    /// other answer.
    fn kinfo(&self, pid: RawPid) -> (Resolved<kinfo_proc>, Option<io::Error>);

    /// The registration [`Kqueue::subscribe`] makes, through the kernel: every registration (exit
    /// watch, reap waiter, tracer arm) goes here.
    fn subscribe(&self, kq: &Kqueue, what: Subscription) -> io::Result<()>;

    /// `proc_listallpids`: the kernel's list of every pid, in one answer. The sizing call, the fill, the
    /// growth of the buffer until the kernel reports fewer pids than it holds, and a new listing when the
    /// kernel cut one short are steps of the real kernel's read, behind this one. Every process whose exit
    /// had not begun is in it; a zombie or an exiting process may be missing. The list holds the pids as
    /// the kernel gave them, the kernel process's (not positive) included.
    fn pids(&self) -> io::Result<Vec<libc::c_int>>;

    /// `proc_listpids(PROC_PGRP_ONLY, pgid)`: every pid the kernel lists in process group `pgid`, a
    /// zombie's included, in one answer, grown as [`pids`](Kernel::pids)' is. Empty for a group with
    /// no member.
    fn group_pids(&self, pgid: libc::pid_t) -> io::Result<Vec<libc::c_int>>;
}

/// The real kernel.
pub(crate) struct HostKernel;

impl Kernel for HostKernel {
    fn peek(&self, pid: u32) -> io::Result<Option<Record>> {
        waitid_record(pid, libc::WEXITED | libc::WNOHANG | libc::WNOWAIT)
    }

    fn consume(&self, pid: u32) -> io::Result<Option<Record>> {
        waitid_record(pid, libc::WEXITED | libc::WNOHANG)
    }

    fn unique_info(&self, pid: RawPid) -> UniqRead {
        // SAFETY: all-zero is a valid `ProcUniqIdentifierInfo`.
        let mut info: ProcUniqIdentifierInfo = unsafe { std::mem::zeroed() };
        match pidinfo(pid, PROC_PIDUNIQIDENTIFIERINFO, 1, &mut info) {
            Ok(()) => UniqRead::Found(UniqInfo {
                unique_id: info.p_uniqueid,
                id_version: info.p_idversion,
            }),
            Err(ReadErr::Gone) => UniqRead::Gone,
            Err(ReadErr::Refused(errno)) => UniqRead::Refused(errno),
            Err(partial @ ReadErr::Partial { .. }) => {
                warn_partial(pid, PROC_PIDUNIQIDENTIFIERINFO, &partial);
                UniqRead::Refused(libc::EIO)
            }
        }
    }

    fn live_parent_id(&self, pid: RawPid) -> Result<u64, ReadErr> {
        // SAFETY: all-zero is a valid `ProcUniqIdentifierInfo`.
        let mut info: ProcUniqIdentifierInfo = unsafe { std::mem::zeroed() };
        pidinfo(pid, PROC_PIDUNIQIDENTIFIERINFO, 0, &mut info)
            .inspect_err(|e| warn_partial(pid, PROC_PIDUNIQIDENTIFIERINFO, e))
            .map(|()| info.p_puniqueid)
    }

    fn short_bsd(&self, pid: RawPid) -> Result<libc::proc_bsdshortinfo, ReadErr> {
        // SAFETY: all-zero is a valid `proc_bsdshortinfo`.
        let mut info: libc::proc_bsdshortinfo = unsafe { std::mem::zeroed() };
        pidinfo(pid, libc::PROC_PIDT_SHORTBSDINFO, 1, &mut info)
            .inspect_err(|e| warn_partial(pid, libc::PROC_PIDT_SHORTBSDINFO, e))
            .map(|()| info)
    }

    fn bsd_info(&self, pid: RawPid) -> Result<libc::proc_bsdinfo, ReadErr> {
        // SAFETY: all-zero is a valid `proc_bsdinfo`.
        let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        pidinfo(pid, libc::PROC_PIDTBSDINFO, 1, &mut info)
            .inspect_err(|e| warn_partial(pid, libc::PROC_PIDTBSDINFO, e))
            .map(|()| info)
    }

    fn kinfo(&self, pid: RawPid) -> (Resolved<kinfo_proc>, Option<io::Error>) {
        kinfo::host_kinfo(pid)
    }

    fn subscribe(&self, kq: &Kqueue, what: Subscription) -> io::Result<()> {
        kq.subscribe(what).map_err(crate::error::Error::into_io)
    }

    fn pids(&self) -> io::Result<Vec<libc::c_int>> {
        super::pids::host_pids()
    }

    fn group_pids(&self, pgid: libc::pid_t) -> io::Result<Vec<libc::c_int>> {
        super::pids::host_group_pids(pgid)
    }
}

/// One `waitid(P_PID, pid, options)`. `Ok(None)` when nothing matched: XNU leaves a `siginfo_t`
/// untouched then (the `WNOHANG` return of `waitid_nocancel`, `kern_exit.c` in xnu-12377.121.6), so
/// it is zeroed first and `si_pid == 0` means none.
///
/// `options` must carry `WNOHANG`. A blocking `waitid` sleeps until a child of this process changes
/// state: under `SIGCHLD` set to `SIG_IGN`, where the kernel reaps the child itself, until the child
/// list empties, which a live sibling can postpone for ever.
fn waitid_record(pid: u32, options: libc::c_int) -> io::Result<Option<Record>> {
    debug_assert!(
        options & libc::WNOHANG != 0,
        "a blocking waitid sleeps until the child list empties under SIG_IGN"
    );
    // SAFETY: `siginfo_t` is plain old data; all-zero is a valid value.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    loop {
        // SAFETY: `info` is a valid, writable `siginfo_t` for the whole call.
        let r = unsafe { libc::waitid(libc::P_PID, pid as libc::id_t, &mut info, options) };
        if r == 0 {
            break;
        }
        let e = io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::EINTR) {
            return Err(e);
        }
    }
    if info.si_pid == 0 {
        return Ok(None);
    }
    Ok(Some(Record {
        si_code: info.si_code,
        si_status: info.si_status,
    }))
}

forward_kernel! {
    fn peek(&self, pid: u32) -> io::Result<Option<Record>>;
    fn consume(&self, pid: u32) -> io::Result<Option<Record>>;
    fn unique_info(&self, pid: RawPid) -> UniqRead;
    fn live_parent_id(&self, pid: RawPid) -> Result<u64, ReadErr>;
    fn short_bsd(&self, pid: RawPid) -> Result<libc::proc_bsdshortinfo, ReadErr>;
    fn bsd_info(&self, pid: RawPid) -> Result<libc::proc_bsdinfo, ReadErr>;
    fn kinfo(&self, pid: RawPid) -> (Resolved<kinfo_proc>, Option<io::Error>);
    fn subscribe(&self, kq: &Kqueue, what: Subscription) -> io::Result<()>;
    fn pids(&self) -> io::Result<Vec<libc::c_int>>;
    fn group_pids(&self, pgid: libc::pid_t) -> io::Result<Vec<libc::c_int>>;
}

#[cfg(test)]
#[path = "kernel/fake.rs"]
pub(crate) mod fake;

#[cfg(test)]
#[path = "kernel_tests.rs"]
mod kernel_tests;
