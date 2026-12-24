//! Test-only support shared across the crate's unit tests.

// A `Root` with stated answers.
pub(crate) mod stated_root;

// A root that exits as its kill is refused.
#[cfg(unix)]
pub(crate) mod exits_refusing;

// The debugger stand-in is `ptrace` on macOS.
#[cfg(target_os = "macos")]
pub(crate) mod tracer;

// A contained root whose grandchild holds its marker.
#[cfg(target_os = "macos")]
pub(crate) mod marked_tree;

// The foreign tracer: see the module doc.
#[cfg(target_os = "linux")]
pub(crate) mod foreign_tracer;

// The test thread as the tracer of its own child.
#[cfg(target_os = "linux")]
pub(crate) mod own_tracer;

// Another thread's fork-without-exec.
#[cfg(unix)]
pub(crate) mod fork_holder;

/// Whether this process ignores `signal`.
#[cfg(unix)]
pub(crate) fn is_ignored(signal: libc::c_int) -> bool {
    // SAFETY: an all-zero `sigaction` is a valid out-parameter, and a null new action only reads.
    unsafe {
        let mut action = std::mem::zeroed::<libc::sigaction>();
        assert_eq!(libc::sigaction(signal, std::ptr::null(), &mut action), 0, "sigaction");
        action.sa_sigaction == libc::SIG_IGN
    }
}

/// Enters, for good, a Seatbelt sandbox that denies this process `process-info*` and nothing else. Only a
/// test that runs in a process of its own may call it.
#[cfg(target_os = "macos")]
pub(crate) fn deny_process_info() {
    enter_sandbox(c"(version 1)(allow default)(deny process-info*)");
}

/// Enters, for good, the Seatbelt sandbox `profile` describes. Only a test that runs in a process of its own may
/// call it.
#[cfg(target_os = "macos")]
pub(crate) fn enter_sandbox(profile: &std::ffi::CStr) {
    unsafe extern "C" {
        fn sandbox_init(profile: *const libc::c_char, flags: u64, errorbuf: *mut *mut libc::c_char) -> libc::c_int;
    }
    let mut error = std::ptr::null_mut();
    // SAFETY: a profile text (flags 0), and a pointer for the error text.
    let entered = unsafe { sandbox_init(profile.as_ptr(), 0, &mut error) };
    assert_eq!(entered, 0, "sandbox_init");
}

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
    use crate::identity::DescriptorsOutcome;

    let entries = match crate::identity::descriptors(pid as crate::identity::RawPid) {
        DescriptorsOutcome::Found(entries) => entries,
        DescriptorsOutcome::Gone => panic!("list the descriptors of {pid}: the process is gone"),
        DescriptorsOutcome::Denied => panic!("list the descriptors of {pid}: the OS refused"),
    };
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
#[cfg(unix)]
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
#[cfg(unix)]
pub(crate) fn program(cmd: &crate::Command, env: &crate::Env) -> crate::child::spawn::program::Program {
    use crate::child::spawn::{invocation, program::Program};

    let exec = invocation(cmd)
        .and_then(|invocation| invocation.find(env, cmd.get_on_lookup_error()))
        .expect("the program is found");
    Program::of(&exec, env)
}

/// The exec of the file `path`, found as a spawn finds it, with `argv` and exactly the environment `env`.
#[cfg(unix)]
pub(crate) fn program_at(path: &str, argv: &[&str], env: &[(&str, &str)]) -> crate::child::spawn::program::Program {
    let mut cmd = crate::Command::new();
    cmd.executable(path).args(argv);
    program(&cmd, &crate::lookup::env::env_of(env.iter().copied()))
}

/// [`program_at`] for `path` with no arguments and an empty environment.
#[cfg(unix)]
pub(crate) fn tool(path: &str) -> crate::child::spawn::program::Program {
    program_at(path, &[path], &[])
}

/// The wait status of `child`, a fork the spawn core made, reaped by its pid.
#[cfg(target_os = "macos")]
fn reaped_status(child: &crate::os_process::macos::fork::NewChild) -> libc::c_int {
    let mut status = 0;
    // SAFETY: `child` is this test's own unreaped child.
    let reaped = unsafe { libc::waitpid(child.pid, &mut status, 0) };
    assert_eq!(reaped, child.pid, "waitpid: {}", std::io::Error::last_os_error());
    status
}

/// The signal `child`, a fork the spawn core made, died of, reaped by its pid.
#[cfg(target_os = "macos")]
pub(crate) fn terminating_signal(child: &crate::os_process::macos::fork::NewChild) -> Option<i32> {
    let status = reaped_status(child);
    libc::WIFSIGNALED(status).then(|| libc::WTERMSIG(status))
}

/// The exit status of `child`, a fork the spawn core made, reaped by its pid.
#[cfg(target_os = "macos")]
pub(crate) fn exit_status(child: &crate::os_process::macos::fork::NewChild) -> i32 {
    let status = reaped_status(child);
    assert!(
        libc::WIFEXITED(status),
        "the child did not exit: it died of signal {}",
        libc::WTERMSIG(status)
    );
    libc::WEXITSTATUS(status)
}

/// The wait status of `child`, a clone the spawn core made, reaped through its pidfd.
#[cfg(target_os = "linux")]
fn reaped_status(child: &crate::os_process::linux::fork::NewChild) -> rustix::process::WaitIdStatus {
    use std::os::fd::AsFd;

    rustix::process::waitid(
        rustix::process::WaitId::PidFd(child.pidfd.as_fd()),
        rustix::process::WaitIdOptions::EXITED,
    )
    .expect("waitid on the pidfd")
    .expect("a blocking wait returns a status")
}

/// The signal `child`, a clone the spawn core made, died of, reaped through its pidfd.
#[cfg(target_os = "linux")]
pub(crate) fn terminating_signal(child: &crate::os_process::linux::fork::NewChild) -> Option<i32> {
    reaped_status(child).terminating_signal()
}

/// The exit status of `child`, a clone the spawn core made, reaped through its pidfd.
#[cfg(target_os = "linux")]
pub(crate) fn exit_status(child: &crate::os_process::linux::fork::NewChild) -> i32 {
    let done = reaped_status(child);
    done.exit_status().unwrap_or_else(|| {
        panic!(
            "the child did not exit: it died of signal {:?}",
            done.terminating_signal()
        )
    })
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
