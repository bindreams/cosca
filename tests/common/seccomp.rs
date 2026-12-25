//! A real seccomp filter on the calling thread, for tests of a syscall a sandbox refuses. A filter
//! holds on the calling thread and every process it forks; an `errno` is a positive `libc` constant.

/// Make `pidfd_open` fail with `errno` (a positive `libc` constant) on the calling thread and
/// every process it forks, as a seccomp-filtered container does. Run the denied code on its own
/// thread to keep the test's own `pidfd_open`.
pub fn deny_pidfd_open_on_this_thread(errno: i32) {
    deny_syscall_on_this_thread(libc::SYS_pidfd_open, errno);
    let denied = rustix::process::pidfd_open(rustix::process::getpid(), rustix::process::PidfdFlags::empty());
    assert_eq!(
        denied.map(drop).map_err(|e| e.raw_os_error()),
        Err(errno),
        "pidfd_open must be denied with the requested errno"
    );
}

/// Make `pidfd_send_signal` fail with `errno` (a positive `libc` constant) on the calling thread and
/// every process it forks, whatever the signal and the flags, as a seccomp profile or LSM that blocks
/// the call does. Run the denied code on its own thread to keep the test's own sends.
pub fn deny_pidfd_send_signal_on_this_thread(errno: i32) {
    deny_syscall_on_this_thread(libc::SYS_pidfd_send_signal, errno);
    let own = rustix::process::pidfd_open(rustix::process::getpid(), rustix::process::PidfdFlags::empty())
        .expect("this process opens");
    // SAFETY: a signal 0 send through a live pidfd, with no `siginfo`, sends nothing; the filter
    // refuses it before that.
    let denied = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            std::os::fd::AsRawFd::as_raw_fd(&own),
            0,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    };
    assert_eq!(
        (denied, std::io::Error::last_os_error().raw_os_error()),
        (-1, Some(errno)),
        "pidfd_send_signal must be denied with the requested errno"
    );
}

/// Make `pidfd_send_signal` answer success and send nothing, on the calling thread and every process it forks.
pub fn swallow_pidfd_signals_on_this_thread() {
    // An errno of 0 is the call's success.
    deny_syscall_on_this_thread(libc::SYS_pidfd_send_signal, 0);
    // SAFETY: the filter answers before the kernel looks at the descriptor.
    let answer = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            -1,
            0,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    };
    assert_eq!(answer, 0, "pidfd_send_signal must be swallowed");
}

/// The refusals of `pidfd_open` a host can answer, as `(errno, its name)`: `ENOSYS` before Linux
/// 5.3, and `EPERM`, `EACCES` or `ENODEV` under a seccomp profile or LSM that blocks it.
pub const PIDFD_OPEN_REFUSALS: [(i32, &str); 4] = [
    (libc::EPERM, "EPERM"),
    (libc::EACCES, "EACCES"),
    (libc::ENODEV, "ENODEV"),
    (libc::ENOSYS, "ENOSYS"),
];

/// The refusals of `openat2` a host can answer, as `(errno, its name)`: `ENOSYS` before Linux 5.6,
/// and `EPERM` or `ENODEV` under a seccomp profile or LSM that blocks it.
pub const OPENAT2_REFUSALS: [(i32, &str); 3] = [
    (libc::ENOSYS, "ENOSYS"),
    (libc::EPERM, "EPERM"),
    (libc::ENODEV, "ENODEV"),
];

/// Make `openat2` fail with `errno` (a positive `libc` constant) on the calling thread and every
/// process it forks, as a kernel before 5.6 (`ENOSYS`) or a seccomp-filtered container does. Run
/// the denied code on its own thread to keep the test's own `openat2`.
pub fn deny_openat2_on_this_thread(errno: i32) {
    use rustix::fs::{openat2, Mode, OFlags, ResolveFlags, CWD};

    deny_syscall_on_this_thread(libc::SYS_openat2, errno);
    let denied = openat2(
        CWD,
        "/proc",
        OFlags::DIRECTORY | OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_MAGICLINKS,
    );
    assert_eq!(
        denied.map(drop).map_err(|e| e.raw_os_error()),
        Err(errno),
        "openat2 must be denied with the requested errno"
    );
}

/// Make `close_range` fail with `errno` (a positive `libc` constant) on the calling thread and every
/// process it forks, as a kernel before 5.9 (`ENOSYS`) or a seccomp-filtered container does. With
/// `allowing_first`, a call whose first descriptor is that number is allowed and every other fails:
/// a profile that lets one range through and refuses the rest.
pub fn deny_close_range_on_this_thread(errno: i32, allowing_first: Option<u32>) {
    match allowing_first {
        None => deny_syscall_on_this_thread(libc::SYS_close_range, errno),
        Some(first) => {
            // `args[0]` low word: offset 16, or 20 on big-endian.
            const FIRST: u32 = if cfg!(target_endian = "big") { 20 } else { 16 };
            install_on_this_thread(&[
                load(0),
                jump(libc::BPF_JEQ, libc::SYS_close_range as u32, 0, 3),
                load(FIRST),
                jump(libc::BPF_JEQ, first, 1, 0),
                ret(libc::SECCOMP_RET_ERRNO | errno as u32),
                ret(libc::SECCOMP_RET_ALLOW),
            ]);
        }
    }
    // A range whose first descriptor is above its last closes nothing where the call is allowed
    // (`EINVAL`); the filter answers before that is looked at.
    // SAFETY: closes no descriptor either way.
    let denied = unsafe {
        libc::syscall(
            libc::SYS_close_range,
            libc::c_uint::MAX,
            0 as libc::c_uint,
            0 as libc::c_uint,
        )
    };
    assert_eq!(
        (denied, std::io::Error::last_os_error().raw_os_error()),
        (-1, Some(errno)),
        "close_range must be denied with the requested errno"
    );
}

/// Make `getdents64` fail with `errno` (a positive `libc` constant) on the calling thread and every
/// process it forks, as a seccomp-filtered container does. Run the denied code on its own thread to
/// keep the test's own directory reads.
pub fn deny_getdents64_on_this_thread(errno: i32) {
    use std::os::fd::AsRawFd;

    deny_syscall_on_this_thread(libc::SYS_getdents64, errno);
    let root = std::fs::File::open("/").expect("open /");
    let mut buf = [0u8; 64];
    // SAFETY: a `getdents64` into a local buffer of the length passed; the filter refuses it first.
    let denied = unsafe { libc::syscall(libc::SYS_getdents64, root.as_raw_fd(), buf.as_mut_ptr(), buf.len()) };
    assert_eq!(
        (denied, std::io::Error::last_os_error().raw_os_error()),
        (-1, Some(errno)),
        "getdents64 must be denied with the requested errno"
    );
}

/// Make `name_to_handle_at` fail with `errno` on the calling thread and every process it forks, as a
/// kernel without `CONFIG_FHANDLE` (`ENOSYS`) or a seccomp profile does.
pub fn deny_name_to_handle_at_on_this_thread(errno: i32) {
    deny_syscall_on_this_thread(libc::SYS_name_to_handle_at, errno);
    // SAFETY: the filter refuses the call before the kernel reads its arguments.
    let denied = unsafe {
        libc::syscall(
            libc::SYS_name_to_handle_at,
            libc::AT_FDCWD,
            c"/".as_ptr(),
            std::ptr::null_mut::<libc::c_void>(),
            std::ptr::null_mut::<libc::c_int>(),
            0,
        )
    };
    assert_eq!(
        (denied, std::io::Error::last_os_error().raw_os_error()),
        (-1, Some(errno)),
        "name_to_handle_at must be denied with the requested errno"
    );
}

/// Make `fstatfs` fail with `errno` on the calling thread and every process it forks, as a seccomp
/// profile or LSM that blocks it does.
pub fn deny_fstatfs_on_this_thread(errno: i32) {
    deny_syscall_on_this_thread(libc::SYS_fstatfs, errno);
    // The filter answers before the descriptor is looked at.
    let denied = rustix::fs::fstatfs(rustix::fs::CWD);
    assert_eq!(
        denied.map(drop).map_err(|e| e.raw_os_error()),
        Err(errno),
        "fstatfs must be denied with the requested errno"
    );
}

/// Make `statx` fail with `errno` on the calling thread and every process it forks, as a seccomp profile
/// older than the call does.
pub fn deny_statx_on_this_thread(errno: i32) {
    deny_syscall_on_this_thread(libc::SYS_statx, errno);
    // Not through rustix, so that the caller's is the first there.
    // SAFETY: the filter refuses the call before the kernel reads its arguments.
    let denied = unsafe {
        libc::syscall(
            libc::SYS_statx,
            libc::AT_FDCWD,
            c"/".as_ptr(),
            0,
            0 as libc::c_uint,
            std::ptr::null_mut::<libc::c_void>(),
        )
    };
    assert_eq!(
        (denied, std::io::Error::last_os_error().raw_os_error()),
        (-1, Some(errno)),
        "statx must be denied with the requested errno"
    );
}

/// Make `ioctl` with the request `request` fail with `errno`, as a seccomp profile or LSM that blocks
/// one request does. Other requests are allowed.
pub fn deny_ioctl_on_this_thread(request: u32, errno: i32) {
    // `seccomp_data`: `nr` at offset 0, `args[1]` (the request) at 24; the kernel reads the request as
    // an `unsigned int`, the low word.
    const REQUEST: u32 = if cfg!(target_endian = "big") { 28 } else { 24 };
    install_on_this_thread(&[
        load(0),
        jump(libc::BPF_JEQ, libc::SYS_ioctl as u32, 0, 3),
        load(REQUEST),
        jump(libc::BPF_JEQ, request, 0, 1),
        ret(libc::SECCOMP_RET_ERRNO | errno as u32),
        ret(libc::SECCOMP_RET_ALLOW),
    ]);
    // The filter answers before the descriptor is looked at.
    // SAFETY: the call is refused before the kernel reads its argument.
    let denied = unsafe { libc::ioctl(-1, request as _, std::ptr::null_mut::<libc::c_void>()) };
    assert_eq!(
        (denied, std::io::Error::last_os_error().raw_os_error()),
        (-1, Some(errno)),
        "the ioctl must be denied with the requested errno"
    );
}

/// Make `pidfd_send_signal` with `PIDFD_SIGNAL_PROCESS_GROUP` fail with `errno`: of the signal `signo`
/// only, or of any signal for `None`. A send without the flag is allowed. `EINVAL` answers as a kernel before 6.9
/// answers the flag, any other errno as a seccomp profile or LSM that blocks the call.
pub fn deny_group_signal_on_this_thread(signo: Option<i32>, errno: i32) {
    // `seccomp_data`: `nr` at offset 0, `args[1]` (the signal) at 24, `args[3]` (the flags) at 40; each
    // is read as the low word.
    const SIGNO: u32 = if cfg!(target_endian = "big") { 28 } else { 24 };
    const FLAGS: u32 = if cfg!(target_endian = "big") { 44 } else { 40 };
    let flag = libc::PIDFD_SIGNAL_PROCESS_GROUP;
    let deny = ret(libc::SECCOMP_RET_ERRNO | errno as u32);
    let allow = ret(libc::SECCOMP_RET_ALLOW);
    match signo {
        None => install_on_this_thread(&[
            load(0),
            jump(libc::BPF_JEQ, libc::SYS_pidfd_send_signal as u32, 0, 3),
            load(FLAGS),
            jump(libc::BPF_JSET, flag, 0, 1),
            deny,
            allow,
        ]),
        Some(signo) => install_on_this_thread(&[
            load(0),
            jump(libc::BPF_JEQ, libc::SYS_pidfd_send_signal as u32, 0, 5),
            load(FLAGS),
            jump(libc::BPF_JSET, flag, 0, 3),
            load(SIGNO),
            jump(libc::BPF_JEQ, signo as u32, 0, 1),
            deny,
            allow,
        ]),
    }
    // SAFETY: the call is refused before the kernel reads its arguments.
    let denied = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            -1,
            signo.unwrap_or(0),
            std::ptr::null::<libc::siginfo_t>(),
            flag,
        )
    };
    assert_eq!(
        (denied, std::io::Error::last_os_error().raw_os_error()),
        (-1, Some(errno)),
        "pidfd_send_signal with the group flag must be denied with the requested errno"
    );
}

/// Install a filter that fails syscall `nr` with `errno` on the calling thread and every process
/// it forks.
fn deny_syscall_on_this_thread(nr: libc::c_long, errno: i32) {
    // `seccomp_data.nr`, the syscall number, is at offset 0.
    install_on_this_thread(&[
        load(0),
        jump(libc::BPF_JEQ, nr as u32, 0, 1),
        ret(libc::SECCOMP_RET_ERRNO | errno as u32),
        ret(libc::SECCOMP_RET_ALLOW),
    ]);
}

/// Make every `clone` that asks for a pidfd (`CLONE_PIDFD`) fail with `errno` on the calling thread and
/// every process it forks, as a seccomp-filtered container does. `clone3` is allowed, so libc still
/// starts threads.
pub fn deny_pidfd_clones_on_this_thread(errno: i32) {
    const CLONE_PIDFD: u32 = 0x0000_1000;
    // `seccomp_data.args[n]` is at 16 + 8n; read its low word. `clone`'s flags are `args[0]`, but `args[1]` on
    // s390x (stack pointer first).
    const FLAGS: u32 = if cfg!(target_arch = "s390x") {
        28
    } else if cfg!(target_endian = "big") {
        20
    } else {
        16
    };
    install_on_this_thread(&[
        load(0),
        jump(libc::BPF_JEQ, libc::SYS_clone as u32, 0, 3),
        load(FLAGS),
        jump(libc::BPF_JSET, CLONE_PIDFD, 0, 1),
        ret(libc::SECCOMP_RET_ERRNO | errno as u32),
        ret(libc::SECCOMP_RET_ALLOW),
    ]);
}

/// Loads the 32-bit word of `seccomp_data` at `offset`.
fn load(offset: u32) -> libc::sock_filter {
    libc::sock_filter {
        code: (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16,
        jt: 0,
        jf: 0,
        k: offset,
    }
}

/// Compares the loaded word with `k` by `op`, and skips `jt` instructions if it holds, else `jf`.
fn jump(op: u32, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    libc::sock_filter {
        code: (libc::BPF_JMP | op | libc::BPF_K) as u16,
        jt,
        jf,
        k,
    }
}

fn ret(k: u32) -> libc::sock_filter {
    libc::sock_filter {
        code: (libc::BPF_RET | libc::BPF_K) as u16,
        jt: 0,
        jf: 0,
        k,
    }
}

fn install_on_this_thread(filter: &[libc::sock_filter]) {
    let program = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_ptr().cast_mut(),
    };
    rustix::thread::set_no_new_privs(true).expect("no_new_privs");
    // SAFETY: `program` and `filter` outlive the call, and the kernel copies them. rustix wraps no
    // seccomp-filter `prctl`; musl reads every argument as `unsigned long`, hence the casts.
    unsafe {
        assert_eq!(
            libc::prctl(
                libc::PR_SET_SECCOMP,
                libc::SECCOMP_MODE_FILTER as libc::c_ulong,
                &program,
                0 as libc::c_ulong,
                0 as libc::c_ulong
            ),
            0,
            "seccomp: {}",
            std::io::Error::last_os_error()
        );
    }
}
