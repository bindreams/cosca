//! What cosca asks the Linux kernel about processes, and nothing else. [`HostKernel`] makes the
//! system calls; the test `FakeKernel` answers from a table of stated facts and models no kernel.
//!
//! The logic lives once, in functions that take `&dyn Kernel`; every production caller passes
//! `&HostKernel`. Reads no test answers for stay raw until a test needs them.

use std::os::fd::{AsRawFd as _, BorrowedFd, OwnedFd};
use std::sync::OnceLock;

use rustix::fs::{fstat, fstatfs};
use rustix::io::Errno;
use rustix::process::{pidfd_open, test_kill_process, waitid, Pid, PidfdFlags, WaitId, WaitIdOptions};

use super::proc_read::{OpenFile, ProcDir, ProcOpenFailure, ReadFailure};
use crate::identity::{RawPid, Record};

/// `PIDFD_THREAD`: open a pidfd for a thread that is not a thread-group leader. rustix has no
/// name for it.
pub(crate) const PIDFD_THREAD: PidfdFlags = PidfdFlags::from_bits_retain(libc::PIDFD_THREAD);

/// The `f_type` of pidfs (`PID_FS_MAGIC`); rustix and libc do not name it.
const PID_FS_MAGIC: i64 = 0x5049_4446;

pub(crate) trait Kernel: Sync {
    /// `pidfd_open(target, flags)`. The caller decides what is a pidfd target; the kernel is asked
    /// only about one.
    fn pidfd_open(&self, target: Pid, flags: PidfdFlags) -> Result<OwnedFd, Errno>;

    /// The inode of the pidfd `fd` on pidfs (Linux 6.9+), where it is one per process: `Some`.
    /// `None` for a pidfd with no inode of its own, which an older kernel hands out. The kind is
    /// [`host_pidfs`](Self::host_pidfs); the inode is then an `fstat`.
    fn pidfs_ino(&self, fd: BorrowedFd<'_>) -> Result<Option<u64>, Errno>;

    /// Whether this host's pidfds are pidfs, as `fstatfs` of the pidfd `fd` names its filesystem. It
    /// reads no inode.
    fn host_pidfs(&self, fd: BorrowedFd<'_>) -> Result<bool, Errno>;

    /// The answer [`host_pidfs`](Self::host_pidfs) keeps for this host, if one is kept. `None`
    /// until an ask is answered. Makes no call.
    fn pidfs_kept(&self) -> Option<bool>;

    /// `ProcDir::open`: `openat2` of `/proc`, proven procfs's root.
    fn open_proc(&self) -> Result<ProcDir, ProcOpenFailure>;

    /// The file at `path` under `dir`: `<pid>/stat`, `<pid>/cgroup`, `self/stat`, `self/status`,
    /// `thread-self/fdinfo/<fd>`, or a thread's `stat`, `fdinfo/<fd>` or `mountinfo`. A failure says
    /// whether the `openat2` or `read(2)` failed.
    fn read(&self, dir: &ProcDir, path: &str) -> Result<Vec<u8>, ReadFailure>;

    /// The target of the symlink at `path` under `dir`: `thread-self/ns/pid`, `<pid>/ns/pid` or a
    /// thread's `exe`. A failure says whether the `openat2` or the `readlinkat` failed.
    fn read_link(&self, dir: &ProcDir, path: &str) -> Result<Vec<u8>, ReadFailure>;

    /// The numeric entries of `dir` (`ProcDir::pids`). A failure says whether the `openat2` of `dir`
    /// or its listing failed.
    fn pids(&self, dir: &ProcDir) -> Result<Vec<u32>, ReadFailure>;

    /// The thread ids of `pid`, the numeric entries of `<pid>/task` under `dir`: each call lists the
    /// directory afresh. A failure says whether the `openat2` of the directory or its listing failed.
    fn tids(&self, dir: &ProcDir, pid: u32) -> Result<Vec<u32>, ReadFailure>;

    /// The descriptor numbers listed in `table`, `<pid>/task/<tid>/fd` under `dir`. A failure says
    /// whether the `openat2` of the directory or its listing failed.
    fn descriptors(&self, dir: &ProcDir, table: &str) -> Result<Vec<u32>, ReadFailure>;

    /// The file behind descriptor `fd` of `table`: `statx` through the link, with
    /// `AT_STATX_DONT_SYNC`. It can still wait for the server of the file's mount, so it is asked only
    /// about a descriptor `/proc`'s text does not rule out. A failure says whether the `openat2` of
    /// `table` or the `statx` failed.
    fn descriptor_file(&self, dir: &ProcDir, table: &str, fd: u32) -> Result<OpenFile, ReadFailure>;

    /// Whether two threads share one descriptor table: `kcmp(KCMP_FILES)`. It needs the right to read
    /// both threads' `fd`. A kernel without it or a seccomp profile (Docker's default one) refuses it,
    /// and a filter that kills on it ends this process. On Linux 5.6 it waits for an `execve` that
    /// either process is in.
    fn share_descriptors(&self, a: RawPid, b: RawPid) -> Result<bool, Errno>;

    /// `kill(target, 0)`. The caller decides what is a kill target (`probe::signal_target`); the
    /// kernel is asked only about one.
    fn signal_probe(&self, target: Pid) -> Result<(), Errno>;

    /// `getpgid(target)`: the process group of the task that holds the number, whether `/proc` shows it or
    /// not; `0` for a group led from outside this pid namespace. `ESRCH`: no task holds it.
    fn process_group(&self, target: Pid) -> Result<libc::pid_t, Errno>;

    /// `waitid(P_PIDFD, pidfd, WEXITED | WNOHANG | WNOWAIT)`: the record a peek of our own child
    /// sees, without consuming it. `Ok(None)`: no record (the child has not exited). Answers only
    /// `ECHILD` (a foreign reap), or `EBADF`/`EINVAL` for a non-pidfd; a sandbox policy may answer
    /// more, which is what a test states a row for.
    fn peek(&self, pidfd: BorrowedFd<'_>) -> Result<Option<Record>, Errno>;

    /// `waitid(P_PIDFD, pidfd, WEXITED | WNOHANG)`: the record this call consumes. `Ok(None)`: nothing
    /// to consume (not exited, or a zombie only its tracer can reap).
    fn consume(&self, pidfd: BorrowedFd<'_>) -> Result<Option<Record>, Errno>;

    /// `pidfd`'s cgroup id by `PIDFD_GET_INFO` (Linux 6.13+), with whether the kernel has the ioctl: the
    /// read is the ask. The host asks on the pidfd the caller reads through, so the ask needs no
    /// `pidfd_open`. Each call is its own ask, and nothing an earlier one showed changes its answer.
    fn pidfd_info(&self, pidfd: BorrowedFd<'_>) -> Support;

    /// Runs `flagged`, a `pidfd_send_signal` with `PIDFD_SIGNAL_PROCESS_GROUP` (6.9+), and returns its
    /// answer; `None` when its `EINVAL` is that of a kernel without the flag (the group then goes by its
    /// number). Each call is its own ask, and nothing an earlier one showed changes its answer.
    fn send_with_group_flag(&self, flagged: &mut dyn FnMut() -> GroupSent) -> Option<GroupSent>;
}

/// The kernel's answer to a send to a process group.
pub(crate) type GroupSent = Result<(), nix::errno::Errno>;

/// What a kernel asked for a capability answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Support {
    /// The kernel has it, and this is the read the ask made: the cgroup id, or `ESRCH` for a task
    /// already reaped.
    Present(Result<u64, Errno>),
    Absent,
    /// The ask was refused with this errno, as by a seccomp profile or an LSM: whether the kernel has
    /// the capability is not known.
    Refused(Errno),
}

/// The real kernel. `pidfd_info` and `send_with_group_flag` keep nothing: a call answered with the errno
/// of a kernel without the capability (`EINVAL`, `ENOTTY`) takes the route of a kernel without it for
/// that call alone, whoever else has shown the capability, since a filter on one thread answers so too.
/// A refusal is that call's answer (a policy may refuse one pidfd and not another).
pub(crate) struct HostKernel;

/// Whether [`HostKernel::pidfs_ino`]'s kernel hands out pidfds on pidfs, once a read answered.
static PIDFS: OnceLock<bool> = OnceLock::new();

/// `PIDFD_GET_INFO` for the first version of `struct pidfd_info` (`PIDFD_INFO_SIZE_VER0` bytes): `_IOWR(PIDFS_IOCTL_MAGIC
/// = 0xFF, 11, ...)` of `linux/pidfd.h`. libc's own `PIDFD_GET_INFO` encodes `size_of::<libc::pidfd_info>()`, which a
/// libc that adds the struct's later fields would change.
pub(crate) const PIDFD_GET_INFO_VER0: libc::Ioctl = libc::_IOWR::<[u8; libc::PIDFD_INFO_SIZE_VER0 as usize]>(0xFF, 11);
const _: () = assert!(size_of::<libc::pidfd_info>() >= libc::PIDFD_INFO_SIZE_VER0 as usize);

/// `PIDFD_GET_INFO` of `pidfd`, asking for the cgroup id: `Ok(None)` for an answer without one.
fn pidfd_info_cgroup_id(pidfd: BorrowedFd<'_>) -> Result<Option<u64>, Errno> {
    // SAFETY: all-zero is a valid `pidfd_info` (plain integers).
    let mut info: libc::pidfd_info = unsafe { std::mem::zeroed() };
    info.mask = u64::from(libc::PIDFD_INFO_CGROUPID);
    // SAFETY: `info` is a valid, writable `struct pidfd_info`, at least as large as the first version the request
    // encodes.
    let rc = unsafe {
        libc::ioctl(
            pidfd.as_raw_fd(),
            PIDFD_GET_INFO_VER0,
            &mut info as *mut libc::pidfd_info,
        )
    };
    if rc != 0 {
        return Err(Errno::from_io_error(&std::io::Error::last_os_error()).unwrap_or(Errno::IO));
    }
    Ok((info.mask & u64::from(libc::PIDFD_INFO_CGROUPID) != 0).then_some(info.cgroupid))
}

/// What `answer`, a [`pidfd_info_cgroup_id`], shows of a kernel's `PIDFD_GET_INFO`. An ioctl it does
/// not know (`ENOTTY`, `EINVAL`: before 6.13) or an answer without the id is `Absent`; `ESRCH`, a task
/// already reaped, is an ioctl it knows; any other errno refused the ask.
pub(super) fn pidfd_info_support(answer: Result<Option<u64>, Errno>) -> Support {
    match answer {
        Ok(Some(id)) => Support::Present(Ok(id)),
        Err(Errno::SRCH) => Support::Present(Err(Errno::SRCH)),
        Ok(None) | Err(Errno::NOTTY | Errno::INVAL) => Support::Absent,
        Err(errno) => Support::Refused(errno),
    }
}

/// `KCMP_FILES` of `linux/kcmp.h`; libc does not name it.
const KCMP_FILES: libc::c_int = 2;

/// `kcmp(a, b, KCMP_FILES)`: 0 is one table, a positive answer orders two.
fn kcmp_files(a: RawPid, b: RawPid) -> Result<bool, Errno> {
    // SAFETY: `kcmp` takes plain integers, and `KCMP_FILES` reads neither index.
    let answer = unsafe { libc::syscall(libc::SYS_kcmp, a, b, KCMP_FILES, 0, 0) };
    match answer {
        0 => Ok(true),
        1.. => Ok(false),
        _ => Err(Errno::from_io_error(&std::io::Error::last_os_error()).unwrap_or(Errno::IO)),
    }
}

/// `pidfd_send_signal(pidfd, signo, NULL, flags)`.
pub(crate) fn pidfd_send_signal(
    pidfd: BorrowedFd<'_>,
    signo: libc::c_int,
    flags: libc::c_uint,
) -> Result<(), nix::errno::Errno> {
    // SAFETY: `pidfd` is a live pidfd for the call's duration, and a null `siginfo_t` asks the kernel
    // to fill in the defaults, as `kill(2)` does.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd.as_raw_fd(),
            signo,
            std::ptr::null::<libc::siginfo_t>(),
            flags,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(nix::errno::Errno::last())
    }
}

/// Whether the kernel takes `PIDFD_SIGNAL_PROCESS_GROUP`, as `answer` shows it: the kernel's answer to a
/// send with the flag, of a valid signal and no `siginfo`, through a pidfd of a process in this
/// process's pid namespace. `pidfd_send_signal` (`kernel/signal.c`, 6.8 and 6.9) checks the flags
/// before it looks up the pidfd, so `EINVAL` is a flag it does not know: `Some(false)`. A send, or
/// `ESRCH` (a group with no member), passed that check: `Some(true)`. Any other errno, a refusal such as
/// `EPERM`, shows nothing: `None`.
pub(super) fn group_flag_shown(answer: GroupSent) -> Option<bool> {
    match answer {
        Ok(()) | Err(nix::errno::Errno::ESRCH) => Some(true),
        Err(nix::errno::Errno::EINVAL) => Some(false),
        Err(_) => None,
    }
}

impl Kernel for HostKernel {
    fn pidfd_open(&self, target: Pid, flags: PidfdFlags) -> Result<OwnedFd, Errno> {
        pidfd_open(target, flags)
    }

    fn pidfs_ino(&self, fd: BorrowedFd<'_>) -> Result<Option<u64>, Errno> {
        if !self.host_pidfs(fd)? {
            return Ok(None);
        }
        Ok(Some(fstat(fd)?.st_ino as u64))
    }

    fn host_pidfs(&self, fd: BorrowedFd<'_>) -> Result<bool, Errno> {
        if let Some(&kept) = PIDFS.get() {
            return Ok(kept);
        }
        let shown = fstatfs(fd)?.f_type as i64 == PID_FS_MAGIC;
        Ok(*PIDFS.get_or_init(|| shown))
    }

    fn pidfs_kept(&self) -> Option<bool> {
        PIDFS.get().copied()
    }

    fn open_proc(&self) -> Result<ProcDir, ProcOpenFailure> {
        ProcDir::open()
    }

    fn read(&self, dir: &ProcDir, path: &str) -> Result<Vec<u8>, ReadFailure> {
        dir.read(path)
    }

    fn read_link(&self, dir: &ProcDir, path: &str) -> Result<Vec<u8>, ReadFailure> {
        dir.read_link(path)
    }

    fn pids(&self, dir: &ProcDir) -> Result<Vec<u32>, ReadFailure> {
        dir.pids()
    }

    fn tids(&self, dir: &ProcDir, pid: u32) -> Result<Vec<u32>, ReadFailure> {
        dir.tids(pid)
    }

    fn descriptors(&self, dir: &ProcDir, table: &str) -> Result<Vec<u32>, ReadFailure> {
        dir.descriptors(table)
    }

    fn descriptor_file(&self, dir: &ProcDir, table: &str, fd: u32) -> Result<OpenFile, ReadFailure> {
        dir.descriptor_file(table, fd)
    }

    fn share_descriptors(&self, a: RawPid, b: RawPid) -> Result<bool, Errno> {
        kcmp_files(a, b)
    }

    fn signal_probe(&self, target: Pid) -> Result<(), Errno> {
        test_kill_process(target)
    }

    fn process_group(&self, target: Pid) -> Result<libc::pid_t, Errno> {
        // nix's: rustix returns a `Pid`, which cannot hold the `0`.
        nix::unistd::getpgid(Some(nix::unistd::Pid::from_raw(target.as_raw_pid())))
            .map(nix::unistd::Pid::as_raw)
            .map_err(|e| Errno::from_raw_os_error(e as i32))
    }

    fn peek(&self, pidfd: BorrowedFd<'_>) -> Result<Option<Record>, Errno> {
        waitid_record(
            pidfd,
            WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT,
        )
    }

    fn consume(&self, pidfd: BorrowedFd<'_>) -> Result<Option<Record>, Errno> {
        waitid_record(pidfd, WaitIdOptions::EXITED | WaitIdOptions::NOHANG)
    }

    fn pidfd_info(&self, pidfd: BorrowedFd<'_>) -> Support {
        let read = pidfd_info_cgroup_id(pidfd);
        let answer = pidfd_info_support(read);
        if answer == Support::Absent {
            log::debug!("PIDFD_GET_INFO answered as a kernel without it ({read:?}): this ask's answer");
        }
        answer
    }

    fn send_with_group_flag(&self, flagged: &mut dyn FnMut() -> GroupSent) -> Option<GroupSent> {
        let sent = flagged();
        if group_flag_shown(sent) == Some(false) {
            log::debug!("the flagged send answered EINVAL: this call goes by number");
            return None;
        }
        Some(sent)
    }
}

/// One `waitid(P_PIDFD, options)`: `Ok(None)` when nothing matched (`si_signo == 0`, rustix
/// zeroes the `siginfo_t` first). `EINTR` retries.
///
/// `options` must carry `NOHANG`: a blocking `waitid` on a zombie its tracer holds sleeps until the
/// tracer lets go.
fn waitid_record(fd: BorrowedFd<'_>, options: WaitIdOptions) -> Result<Option<Record>, Errno> {
    debug_assert!(
        options.contains(WaitIdOptions::NOHANG),
        "a blocking waitid on a zombie a tracer holds sleeps until the tracer lets go"
    );
    loop {
        match waitid(WaitId::PidFd(fd), options) {
            Ok(status) => {
                return Ok(status.map(|st| Record {
                    si_code: st.raw_code(),
                    si_status: st.exit_status().or_else(|| st.terminating_signal()).unwrap_or(0),
                }))
            }
            Err(Errno::INTR) => continue,
            Err(e) => return Err(e),
        }
    }
}

forward_kernel! {
    fn pidfd_open(&self, target: Pid, flags: PidfdFlags) -> Result<OwnedFd, Errno>;
    fn pidfs_ino(&self, fd: BorrowedFd<'_>) -> Result<Option<u64>, Errno>;
    fn host_pidfs(&self, fd: BorrowedFd<'_>) -> Result<bool, Errno>;
    fn pidfs_kept(&self) -> Option<bool>;
    fn open_proc(&self) -> Result<ProcDir, ProcOpenFailure>;
    fn read(&self, dir: &ProcDir, path: &str) -> Result<Vec<u8>, ReadFailure>;
    fn read_link(&self, dir: &ProcDir, path: &str) -> Result<Vec<u8>, ReadFailure>;
    fn pids(&self, dir: &ProcDir) -> Result<Vec<u32>, ReadFailure>;
    fn tids(&self, dir: &ProcDir, pid: u32) -> Result<Vec<u32>, ReadFailure>;
    fn descriptors(&self, dir: &ProcDir, table: &str) -> Result<Vec<u32>, ReadFailure>;
    fn descriptor_file(&self, dir: &ProcDir, table: &str, fd: u32) -> Result<OpenFile, ReadFailure>;
    fn share_descriptors(&self, a: RawPid, b: RawPid) -> Result<bool, Errno>;
    fn signal_probe(&self, target: Pid) -> Result<(), Errno>;
    fn process_group(&self, target: Pid) -> Result<libc::pid_t, Errno>;
    fn peek(&self, pidfd: BorrowedFd<'_>) -> Result<Option<Record>, Errno>;
    fn consume(&self, pidfd: BorrowedFd<'_>) -> Result<Option<Record>, Errno>;
    fn pidfd_info(&self, pidfd: BorrowedFd<'_>) -> Support;
    fn send_with_group_flag(&self, flagged: &mut dyn FnMut() -> GroupSent) -> Option<GroupSent>;
}

#[cfg(test)]
#[path = "kernel/fake.rs"]
pub(crate) mod fake;

#[cfg(test)]
#[path = "kernel_tests.rs"]
mod kernel_tests;
