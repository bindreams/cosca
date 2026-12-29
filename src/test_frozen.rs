//! Windows fixtures for the frozen-spawn tests: a suspended child, its initial thread's suspend
//! count, and a job's limit flags.
//!
//! The suspend count is a kernel fact, so "this child ran nothing yet" is asserted from it and never
//! from the absence of an event.

use std::os::windows::io::{AsRawHandle, OwnedHandle};

use windows::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
use windows::Win32::System::Diagnostics::Debug::WriteProcessMemory;
use windows::Win32::System::JobObjects::JOB_OBJECT_LIMIT;
use windows::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};
use windows::Win32::System::Memory::{VirtualAllocEx, MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE};
use windows::Win32::System::Threading::{
    CreateRemoteThread, GetThreadId, OpenProcess, ResumeThread, SuspendThread, TerminateProcess, WaitForSingleObject,
    CREATE_SUSPENDED, INFINITE, LPTHREAD_START_ROUTINE, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    PROCESS_TERMINATE,
};

use crate::test_child::{blocker_with_flags, StdChild, StdTree};
use crate::test_spawn::console_flags::Console;

use crate::containment::windows::{JobHandle, ThreadHandle};

/// A blocker child created `CREATE_SUSPENDED` through std, with piped stdin; closing it lets the
/// child exit once it runs.
pub(crate) fn spawn_suspended_blocker() -> StdChild {
    blocker_with_flags(CREATE_SUSPENDED.0, Console::Hidden, |cmd| {
        _ = cmd.stderr(std::process::Stdio::null());
    })
}

/// What [`spawn_suspended_releasable`]'s child exits with when it runs to its end. No kill leaves
/// that code, whichever the kill (`TerminateProcess` gives its own, a job close gives the one the
/// OS picks), so an exit with it means the kill under test sent nothing.
pub(crate) const RELEASED_EXIT_CODE: i32 = 77;

/// [`spawn_suspended_blocker`] for a test whose kill is the behaviour under test, and whose child
/// then has to end without it: once released (see [`release`]) it reads its stdin to EOF and exits
/// with [`RELEASED_EXIT_CODE`]. A kill that sent nothing fails [`assert_not_released`] instead of
/// leaving a wait on a child that never runs.
pub(crate) fn spawn_suspended_releasable() -> StdTree {
    let mut cmd = std::process::Command::new("cmd.exe");
    cmd.args(["/d", "/c"])
        .arg(format!("more >nul & exit {RELEASED_EXIT_CODE}"))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    StdTree::spawn_with(&mut cmd, CREATE_SUSPENDED.0, Console::Hidden)
}

/// Lets a [`spawn_suspended_releasable`] child run to its end by itself: closes its stdin and
/// resumes its initial thread. Call it after the kill under test, which leaves the resume nothing to do.
pub(crate) fn release(child: &mut std::process::Child, thread: &InitialThread) {
    drop(child.stdin.take());
    thread.resume_whatever_the_outcome();
}

/// Fails by assertion when a [`spawn_suspended_releasable`] child ran to its end, that is when the
/// kill under test did not reach it.
pub(crate) fn assert_not_released(who: &str, status: std::process::ExitStatus) {
    assert_ne!(
        status.code(),
        Some(RELEASED_EXIT_CODE),
        "{who} must be killed, not run to its end when released: {status:?}"
    );
}

/// A handle with suspend, query and wait rights on the initial thread of the live process `pid`: its thread that was
/// created first. Panics when two were created at the same clock reading.
fn open_initial_thread(pid: u32) -> OwnedHandle {
    let mut threads: Vec<_> = crate::containment::windows::thread_entries()
        .expect("the thread snapshot")
        .iter()
        .filter(|entry| entry.th32OwnerProcessID == pid)
        .filter_map(|entry| open_thread_of(pid, entry.th32ThreadID))
        .collect();
    threads.sort_by_key(|(created, _)| *created);
    if let [(first, _), (second, _), ..] = &threads[..] {
        assert_ne!(
            first, second,
            "the first two threads of pid {pid} have one creation time"
        );
    }
    let (_, initial) = threads.into_iter().next().expect("a live process has a thread");
    initial
}

/// The thread `tid` and its creation time, or `None` when it has exited and its id is no thread's of `pid`. Panics
/// when the open is refused: the thread may be the one asked for.
fn open_thread_of(pid: u32, tid: u32) -> Option<(u64, OwnedHandle)> {
    use std::os::windows::io::FromRawHandle as _;
    use windows::Win32::Foundation::{ERROR_INVALID_PARAMETER, FILETIME};
    use windows::Win32::System::Threading::{
        GetProcessIdOfThread, GetThreadTimes, OpenThread, THREAD_QUERY_LIMITED_INFORMATION, THREAD_SUSPEND_RESUME,
        THREAD_SYNCHRONIZE,
    };

    let rights = THREAD_SUSPEND_RESUME | THREAD_QUERY_LIMITED_INFORMATION | THREAD_SYNCHRONIZE;
    // SAFETY: a plain open, whose handle is owned below.
    let opened = match unsafe { OpenThread(rights, false, tid) } {
        Ok(opened) => opened,
        Err(e) if e.code() == ERROR_INVALID_PARAMETER.to_hresult() => return None,
        Err(e) => panic!("open thread {tid} of pid {pid}: {e}"),
    };
    // SAFETY: just opened, and owned by nothing else.
    let thread = unsafe { OwnedHandle::from_raw_handle(opened.0) };
    let handle = HANDLE(thread.as_raw_handle());
    // SAFETY: `handle` is live, with query rights.
    if unsafe { GetProcessIdOfThread(handle) } != pid {
        return None;
    }
    let mut created = FILETIME::default();
    let mut other = [FILETIME::default(); 3];
    let [exited, kernel, user] = &mut other;
    // SAFETY: `handle` is live, with query rights; the out-parameters are valid.
    unsafe { GetThreadTimes(handle, &mut created, exited, kernel, user) }.expect("GetThreadTimes");
    let created = (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime);
    Some((created, thread))
}

/// The initial thread of a process that is still alive, by a handle of the test's own with suspend rights
/// ([`open_initial_thread`]). Opened while the caller's own handle on the process pins the pid.
pub(crate) struct InitialThread(OwnedHandle);

impl InitialThread {
    pub(crate) fn of(pid: u32) -> InitialThread {
        InitialThread(open_initial_thread(pid))
    }

    fn raw(&self) -> HANDLE {
        HANDLE(self.0.as_raw_handle())
    }

    /// The thread id.
    pub(crate) fn tid(&self) -> u32 {
        // SAFETY: the handle is live.
        unsafe { GetThreadId(self.raw()) }
    }

    /// Block until the thread has ended.
    pub(crate) fn wait_until_ended(&self) {
        // SAFETY: the handle is live, with `SYNCHRONIZE`.
        let waited = unsafe { WaitForSingleObject(self.raw(), INFINITE) };
        assert_eq!(
            waited,
            WAIT_OBJECT_0,
            "wait for the thread: {}",
            std::io::Error::last_os_error()
        );
    }

    /// The suspend count, read by suspending and resuming once. Only meaningful while the thread
    /// is not running anything that matters (a frozen child), or when the count is the question.
    pub(crate) fn suspend_count(&self) -> u32 {
        let previous = self.suspend_once();
        self.release_one();
        previous
    }

    /// `SuspendThread`: returns the previous count.
    pub(crate) fn suspend_once(&self) -> u32 {
        let previous = unsafe { SuspendThread(self.raw()) };
        assert_ne!(
            previous,
            u32::MAX,
            "SuspendThread failed: {}",
            std::io::Error::last_os_error()
        );
        previous
    }

    /// `ResumeThread`: returns the previous count.
    pub(crate) fn release_one(&self) -> u32 {
        let previous = unsafe { ResumeThread(self.raw()) };
        assert_ne!(
            previous,
            u32::MAX,
            "ResumeThread failed: {}",
            std::io::Error::last_os_error()
        );
        previous
    }
}

impl InitialThread {
    /// `ResumeThread` with its outcome ignored. A frozen child's drop releases the child's holders
    /// with this, so a drop whose kill sent nothing lets the child run to its natural exit (code 0)
    /// and fail the test's exit-code assertion rather than hang on a child that never runs. After a
    /// kill the thread has ended: the call answers a count of 0 and does nothing.
    pub(crate) fn resume_whatever_the_outcome(&self) {
        // SAFETY: the handle is live, with resume rights; resuming an ended thread does nothing.
        unsafe { _ = ResumeThread(self.raw()) };
    }
}

/// Resumes the frozen child's initial thread when dropped: held with the holders a drop's kill
/// releases (see [`InitialThread::resume_whatever_the_outcome`]).
pub(crate) struct ResumeOnDrop(pub(crate) InitialThread);

impl Drop for ResumeOnDrop {
    fn drop(&mut self) {
        self.0.resume_whatever_the_outcome();
    }
}

/// A thread another party started in a child, as an EDR agent or a debugger does: held by handle,
/// closed on drop. It is not the child's initial thread.
pub(crate) struct InjectedThread(HANDLE);

impl InjectedThread {
    /// The suspend count, read by suspending and resuming once; meaningful because the thread is
    /// blocked for good (see [`inject_running_thread`]) and so never changes the count itself.
    pub(crate) fn suspend_count(&self) -> u32 {
        // SAFETY: `self.0` is a live thread handle with suspend/resume rights (the creator's).
        let previous = unsafe { SuspendThread(self.0) };
        assert_ne!(
            previous,
            u32::MAX,
            "SuspendThread failed: {}",
            std::io::Error::last_os_error()
        );
        // SAFETY: as above.
        let resumed = unsafe { ResumeThread(self.0) };
        assert_eq!(resumed, previous + 1, "the thread must be back at the count it had");
        previous
    }
}

impl Drop for InjectedThread {
    fn drop(&mut self) {
        // SAFETY: the handle is owned and closed once.
        unsafe { _ = CloseHandle(self.0) };
    }
}

/// Start a second thread in the process behind `process` (a handle with thread-creation, memory
/// and query rights), released at once: its suspend count is 0 from
/// the moment this returns, and it stays alive, blocked for good on an SRW lock this function
/// writes into the child as already held. It starts in ntdll's `RtlAcquireSRWLockExclusive`,
/// whose address is the same in every process of this boot.
pub(crate) fn inject_running_thread(process: HANDLE) -> InjectedThread {
    let thread = inject_suspended_thread(process);
    // SAFETY: `thread` is a live handle; the new thread was created suspended once.
    assert_eq!(
        unsafe { ResumeThread(thread.0) },
        1,
        "the new thread was created suspended once"
    );
    thread
}

/// Like [`inject_running_thread`], but the thread is left at suspend count 1, as a debugger or an
/// EDR agent that holds a thread of the child suspended leaves it.
pub(crate) fn inject_suspended_thread(process: HANDLE) -> InjectedThread {
    // SAFETY: `process` is a live process handle with the rights above. The lock word is data in
    // memory this function allocates in the child; ntdll is mapped in every process, and
    // `RtlAcquireSRWLockExclusive` takes one pointer, which the thread gets as its argument. The
    // thread handle is owned by the returned value.
    unsafe {
        let lock = VirtualAllocEx(process, None, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        assert!(
            !lock.is_null(),
            "allocate the lock in the child: {}",
            std::io::Error::last_os_error()
        );
        // An SRW lock is held exclusively, with no waiters, when its word is 1.
        let held: usize = 1;
        WriteProcessMemory(process, lock, std::ptr::addr_of!(held).cast(), size_of::<usize>(), None)
            .expect("write the held lock into the child");
        let ntdll = GetModuleHandleA(windows::core::s!("ntdll.dll")).expect("ntdll is loaded");
        let start =
            GetProcAddress(ntdll, windows::core::s!("RtlAcquireSRWLockExclusive")).expect("RtlAcquireSRWLockExclusive");
        let thread = CreateRemoteThread(
            process,
            None,
            0,
            LPTHREAD_START_ROUTINE::Some(std::mem::transmute::<
                unsafe extern "system" fn() -> isize,
                unsafe extern "system" fn(*mut std::ffi::c_void) -> u32,
            >(start)),
            Some(lock),
            CREATE_SUSPENDED.0,
            None,
        )
        .expect("start a thread in the child");
        InjectedThread(thread)
    }
}

/// [`inject_suspended_thread`] into a std child, whose handle has full access.
pub(crate) fn inject_suspended_thread_into_std_child(child: &std::process::Child) -> InjectedThread {
    inject_suspended_thread(HANDLE(raw(child)))
}

/// [`inject_running_thread`] into the live process `pid`, which the caller keeps from being reaped.
pub(crate) fn inject_running_thread_into_pid(pid: u32) -> InjectedThread {
    inject_into_pid(pid, inject_running_thread)
}

/// [`inject_suspended_thread`] into the live process `pid`, which the caller keeps from being reaped.
pub(crate) fn inject_suspended_thread_into_pid(pid: u32) -> InjectedThread {
    inject_into_pid(pid, inject_suspended_thread)
}

fn inject_into_pid(pid: u32, inject: fn(HANDLE) -> InjectedThread) -> InjectedThread {
    use windows::Win32::System::Threading::{
        OpenProcess, PROCESS_CREATE_THREAD, PROCESS_QUERY_INFORMATION, PROCESS_VM_OPERATION, PROCESS_VM_READ,
        PROCESS_VM_WRITE,
    };
    // SAFETY: plain Win32 call; the handle is closed below, after the thread exists.
    let process = unsafe {
        OpenProcess(
            PROCESS_CREATE_THREAD
                | PROCESS_QUERY_INFORMATION
                | PROCESS_VM_OPERATION
                | PROCESS_VM_READ
                | PROCESS_VM_WRITE,
            false,
            pid,
        )
    }
    .expect("open the frozen process");
    let thread = inject(process);
    // SAFETY: owned and closed once; the thread does not depend on this handle.
    unsafe { _ = CloseHandle(process) };
    thread
}

/// The initial thread of the std child `child`, as a spawn of cosca's keeps it.
pub(crate) fn kept_thread(child: &std::process::Child) -> ThreadHandle {
    let thread = InitialThread::of(child.id());
    let tid = thread.tid();
    ThreadHandle::new(thread.0, tid, child.id())
}

/// The limit flags `job` holds now.
pub(crate) fn limit_flags(job: &JobHandle) -> JOB_OBJECT_LIMIT {
    crate::containment::windows::job_limit_flags(job).expect("query the job's limits")
}

/// The raw process handle of a std child, as `attach` takes it.
pub(crate) fn raw(child: &std::process::Child) -> std::os::windows::io::RawHandle {
    child.as_raw_handle()
}

/// An owned handle on a process that can wait for it and end it, opened while the caller still
/// holds the process, so the pid names nothing else.
pub(crate) struct Remote(HANDLE);

impl Remote {
    pub(crate) fn open(pid: u32) -> Remote {
        // SAFETY: plain Win32 call; the handle is closed on drop.
        let handle = unsafe {
            OpenProcess(
                PROCESS_TERMINATE | PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
                false,
                pid,
            )
        }
        .expect("open the child");
        Remote(handle)
    }

    /// The exit code of the process, once it is gone (see [`wait_for_death`](Self::wait_for_death)).
    pub(crate) fn exit_code(&self) -> u32 {
        let mut code = 0u32;
        // SAFETY: `self.0` is live with `PROCESS_QUERY_LIMITED_INFORMATION`; `code` is a valid out-parameter.
        unsafe { windows::Win32::System::Threading::GetExitCodeProcess(self.0, &mut code) }
            .expect("read the exit code");
        code
    }

    /// Block until the process is gone; the process object signals, nothing here is a timer.
    pub(crate) fn wait_for_death(&self) {
        // SAFETY: `self.0` is live.
        unsafe { WaitForSingleObject(self.0, INFINITE) };
    }

    /// Whether the process is gone now. A single non-blocking look, used only after a drop that
    /// kills synchronously, so it is not a bet that enough time has passed.
    pub(crate) fn is_dead_now(&self) -> bool {
        // SAFETY: `self.0` is live.
        unsafe { WaitForSingleObject(self.0, 0) }.0 == 0
    }

    pub(crate) fn end(&self) {
        // SAFETY: `self.0` is live with `PROCESS_TERMINATE`.
        unsafe { TerminateProcess(self.0, 1) }.expect("end the child");
        self.wait_for_death();
    }
}

impl Drop for Remote {
    fn drop(&mut self) {
        // SAFETY: owned, closed once.
        unsafe { _ = CloseHandle(self.0) };
    }
}
