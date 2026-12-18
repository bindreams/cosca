//! Test-only support shared across the crate's unit tests.

// A `Root` with stated answers.
pub(crate) mod stated_root;

// The debugger stand-in is `ptrace` on macOS.
#[cfg(target_os = "macos")]
pub(crate) mod tracer;

// The foreign tracer: see the module doc.
#[cfg(target_os = "linux")]
pub(crate) mod foreign_tracer;

// The test thread as the tracer of its own child.
#[cfg(target_os = "linux")]
pub(crate) mod own_tracer;

#[cfg(unix)]
pub(crate) fn kill_and_two_graceful_signals() -> [crate::signal::Sig; 3] {
    use crate::signal::{Sig, Signal};

    [Sig::Kill, Sig::Graceful(Signal::Term), Sig::Graceful(Signal::Usr1)]
}

/// The descriptors open in the process `pid`, each with what it names (`readlink`).
#[cfg(target_os = "linux")]
pub(crate) fn descriptors_of(pid: libc::pid_t) -> std::collections::BTreeMap<i32, String> {
    std::fs::read_dir(format!("/proc/{pid}/fd"))
        .unwrap_or_else(|e| panic!("list the descriptors of {pid}: {e}"))
        .map(|entry| {
            let entry = entry.expect("a descriptor entry");
            let fd = entry
                .file_name()
                .to_str()
                .and_then(|n| n.parse().ok())
                .expect("a numbered entry");
            let target = std::fs::read_link(entry.path()).expect("read what the descriptor names");
            (fd, target.to_string_lossy().into_owned())
        })
        .collect()
}

/// The descriptors open in the process `pid`, each with its kind (`proc_fdtype`'s name).
#[cfg(target_os = "macos")]
pub(crate) fn descriptors_of(pid: libc::pid_t) -> std::collections::BTreeMap<i32, String> {
    const ENTRY: usize = std::mem::size_of::<libc::proc_fdinfo>();
    let list = |buf: &mut Vec<libc::proc_fdinfo>| {
        let size = libc::c_int::try_from(buf.len() * ENTRY).expect("the buffer's size fits a c_int");
        // SAFETY: `buf` holds `size` bytes of `proc_fdinfo`; a null buffer of size 0 asks for the size.
        let n = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDLISTFDS,
                0,
                if buf.is_empty() {
                    std::ptr::null_mut()
                } else {
                    buf.as_mut_ptr().cast()
                },
                size,
            )
        };
        let n = usize::try_from(n)
            .unwrap_or_else(|_| panic!("list the descriptors of {pid}: {}", std::io::Error::last_os_error()));
        n / ENTRY
    };
    // The process is held by the test, so its table does not change between the two calls.
    let wanted = list(&mut Vec::new());
    let mut entries = vec![
        libc::proc_fdinfo {
            proc_fd: 0,
            proc_fdtype: 0
        };
        wanted
    ];
    let got = list(&mut entries);
    entries.truncate(got);
    entries
        .into_iter()
        .map(|entry| {
            let kind = match entry.proc_fdtype as libc::c_int {
                libc::PROX_FDTYPE_ATALK => "atalk".to_owned(),
                libc::PROX_FDTYPE_VNODE => "vnode".to_owned(),
                libc::PROX_FDTYPE_SOCKET => "socket".to_owned(),
                libc::PROX_FDTYPE_PSHM => "pshm".to_owned(),
                libc::PROX_FDTYPE_PSEM => "psem".to_owned(),
                libc::PROX_FDTYPE_KQUEUE => "kqueue".to_owned(),
                libc::PROX_FDTYPE_PIPE => "pipe".to_owned(),
                libc::PROX_FDTYPE_FSEVENTS => "fsevents".to_owned(),
                libc::PROX_FDTYPE_NETPOLICY => "netpolicy".to_owned(),
                libc::PROX_FDTYPE_CHANNEL => "channel".to_owned(),
                libc::PROX_FDTYPE_NEXUS => "nexus".to_owned(),
                other => format!("type {other}"),
            };
            (entry.proc_fd, kind)
        })
        .collect()
}

/// Blocks until the spawn core's status has said all it will: a failure record, or the end.
#[cfg(target_os = "linux")]
pub(crate) fn settled(status: &mut crate::child::spawn::fork_exec::Status) -> crate::child::spawn::fork_exec::Progress {
    use crate::child::spawn::fork_exec::Progress;

    loop {
        match status.progress().expect("the status pipe reads") {
            Progress::Pending | Progress::Ready => {
                let fd = status.as_fd();
                let mut fds = [rustix::event::PollFd::new(&fd, rustix::event::PollFlags::IN)];
                crate::wait::poll_ready(&mut fds).expect("poll the status pipe");
            }
            settled => return settled,
        }
    }
}

/// The exec of `cmd` with exactly the environment `env`, made as a spawn makes it: the program is found over
/// `env`'s `PATH`.
#[cfg(target_os = "linux")]
pub(crate) fn program(
    cmd: &crate::Command,
    env: Vec<(std::ffi::OsString, std::ffi::OsString)>,
) -> crate::child::spawn::program::Program {
    use crate::child::spawn::{invocation, program::Program};

    let exec = invocation(cmd)
        .and_then(|invocation| invocation.find(&env, cmd.lookup_policy()))
        .expect("the program is found");
    Program::of(&exec, env).expect("no NUL")
}

/// The exit status of `child`, a clone the spawn core made, reaped through its pidfd.
#[cfg(target_os = "linux")]
pub(crate) fn exit_status(child: &crate::os_process::linux::fork::NewChild) -> i32 {
    use std::os::fd::AsFd;

    let done = rustix::process::waitid(
        rustix::process::WaitId::PidFd(child.pidfd.as_fd()),
        rustix::process::WaitIdOptions::EXITED,
    )
    .expect("waitid on the pidfd")
    .expect("a blocking wait returns a status");
    done.exit_status().unwrap_or_else(|| {
        panic!(
            "the child did not exit: it died of signal {:?}",
            done.terminating_signal()
        )
    }) as i32
}

/// Whether the thread `task` (`/proc/<pid>/task/<tid>`, or `/proc/<pid>` for its main thread) is
/// blocked in one of the system calls `calls`, as the kernel's `syscall` file reports it. `Err` is the
/// file's read error: `EACCES` for a process that is exiting.
#[cfg(target_os = "linux")]
pub(crate) fn blocked_in(task: &str, calls: &[libc::c_long]) -> std::io::Result<bool> {
    let text = std::fs::read_to_string(format!("{task}/syscall"))?;
    let Some(Ok(number)) = text.split_whitespace().next().map(str::parse::<libc::c_long>) else {
        return Ok(false); // `running`
    };
    Ok(calls.contains(&number))
}

/// Closes every descriptor above stdio, the spawn core's status channel among them, which the core's
/// contract forbids a real step: the child's writes to the channel are then `EBADF`. For a step run in
/// the child of a spawn; it makes raw system calls only.
#[cfg(target_os = "linux")]
pub(crate) fn close_every_descriptor_above_stdio() {
    // SAFETY: a raw `close_range` of every descriptor above stdio; where the kernel has none (it is
    // Linux 5.9, above the floor), a `close` of every number below the descriptor limit.
    unsafe {
        if libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 0u32) == -1 {
            let mut limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit);
            for fd in 3..limit.rlim_cur.min(libc::c_int::MAX as u64) as libc::c_int {
                libc::close(fd);
            }
        }
    }
}

/// The read of `pid` a policy test states as "could not be read": the identity read's own answer
/// when its `pidfd_open` is refused with `EMFILE`, cause included.
#[cfg(target_os = "linux")]
pub(crate) fn emfile_number_read(pid: u32) -> crate::identity::NumberRead {
    use crate::identity::{FakeKernel, HostKernel, ProcessId};
    let refused = FakeKernel::over(&HostKernel).on_pidfd_open(pid, Err(rustix::io::Errno::MFILE));
    ProcessId::of_with(&refused, pid)
}
