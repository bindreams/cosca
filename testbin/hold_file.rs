//! The threads of `hold-file` that have a file open where the main thread's `/proc/<pid>/fd` does not show it.

use std::ffi::CString;

/// Opens `path` in a thread with a descriptor table of its own, and returns once it is open. The thread keeps
/// it open for as long as the process runs.
///
/// `clone` without `CLONE_FILES`, not `unshare`, which Docker's default seccomp profile refuses.
pub fn open_in_a_thread_with_its_own_table(path: &str) {
    use std::sync::atomic::{AtomicU32, Ordering};

    const STACK: usize = 64 * 1024;
    static OPEN: AtomicU32 = AtomicU32::new(0);

    /// Runs with the main thread's thread-local storage, so it makes raw calls only. Each one succeeds or
    /// ends the process, as a failure would write the main thread's `errno`.
    extern "C" fn hold(path: *mut libc::c_void) -> libc::c_int {
        // SAFETY: `path` is the leaked C string the caller passed; the futex word is static.
        unsafe {
            let fd = libc::syscall(libc::SYS_openat, libc::AT_FDCWD, path, libc::O_RDONLY | libc::O_CLOEXEC);
            if fd < 0 {
                libc::syscall(libc::SYS_exit_group, 1);
            }
            OPEN.store(1, Ordering::SeqCst);
            libc::syscall(libc::SYS_futex, OPEN.as_ptr(), libc::FUTEX_WAKE, 1);
            loop {
                libc::pause();
            }
        }
    }

    let path = CString::new(path).expect("a path without a NUL").into_raw();
    let stack = Box::leak(vec![0u128; STACK / size_of::<u128>()].into_boxed_slice());
    let flags = libc::CLONE_VM | libc::CLONE_FS | libc::CLONE_SIGHAND | libc::CLONE_THREAD | libc::CLONE_SYSVSEM;
    // SAFETY: the stack is leaked, 16-byte aligned, and used by this thread alone; `hold` never returns.
    let tid = unsafe { libc::clone(hold, stack.as_mut_ptr_range().end.cast(), flags, path.cast()) };
    assert!(tid > 0, "clone: {}", std::io::Error::last_os_error());
    while OPEN.load(Ordering::SeqCst) == 0 {
        // SAFETY: a wait on the static word while it still reads 0; `hold` sets it before it wakes.
        unsafe {
            libc::syscall(
                libc::SYS_futex,
                OPEN.as_ptr(),
                libc::FUTEX_WAIT,
                0,
                std::ptr::null::<libc::timespec>(),
            )
        };
    }
}

/// Ends the calling thread, which is the main one, and runs `then` in another once the kernel shows the
/// main thread as a zombie. The process ends with `then`.
pub fn end_the_main_thread(then: impl FnOnce() + Send + 'static) -> ! {
    let main = format!("/proc/self/task/{}/stat", std::process::id());
    std::thread::spawn(move || {
        // The end makes no event that another thread of the process could wait for: the state is read again.
        while !std::fs::read_to_string(&main)
            .expect("the main thread stays listed")
            .contains(") Z ")
        {
            std::thread::yield_now();
        }
        then();
        std::process::exit(0);
    });
    // SAFETY: ends the calling thread only. No destructor runs, so what it has open stays open.
    unsafe { libc::syscall(libc::SYS_exit, 0) };
    unreachable!("SYS_exit does not return");
}
