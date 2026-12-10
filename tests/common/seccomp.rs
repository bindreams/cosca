//! A real seccomp filter on the calling thread, for tests of a syscall a sandbox refuses.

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
    // `seccomp_data`: `nr` at offset 0, `args[0]` (`clone`'s flags) at offset 16.
    install_on_this_thread(&[
        load(0),
        jump(libc::BPF_JEQ, libc::SYS_clone as u32, 0, 3),
        load(16),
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
