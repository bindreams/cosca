//! The system's own 32-bit program (`SysWOW64\cmd.exe`, on x64 and ARM64 hosts alike) as a child that ends on
//! the EOF of its stdin: the suite builds no 32-bit program.

use std::io::BufRead as _;

use windows::Win32::Foundation::{
    CloseHandle, DBG_CONTINUE, DBG_EXCEPTION_NOT_HANDLED, EXCEPTION_BREAKPOINT, HANDLE, NTSTATUS,
};
use windows::Win32::System::Diagnostics::Debug::{
    ContinueDebugEvent, DebugActiveProcess, DebugActiveProcessStop, WaitForDebugEvent, CREATE_PROCESS_DEBUG_EVENT,
    DEBUG_EVENT, EXCEPTION_DEBUG_EVENT, EXIT_PROCESS_DEBUG_EVENT, EXIT_THREAD_DEBUG_EVENT, LOAD_DLL_DEBUG_EVENT,
};
use windows::Win32::System::Threading::{ResumeThread, TerminateProcess, INFINITE};

/// A command that writes one line and waits on its stdin. It has no console setting: the test chooses one that
/// opens no window.
pub(crate) fn command() -> crate::Command {
    let system = std::env::var_os("SystemRoot").expect("SystemRoot names the Windows directory");
    let image = std::path::Path::new(&system).join("SysWOW64").join("cmd.exe");
    assert!(image.is_file(), "the 32-bit image {image:?} must exist to be run");
    let mut cmd = super::command(super::Console::Asked);
    // `args` is the whole argv, program name included.
    cmd.executable(image)
        .args(["cmd.exe", "/d", "/c", "echo started& set /p held="]);
    cmd.contain();
    cmd.stdin(crate::Stdio::pipe()).expect("stdin pipe");
    cmd.stdout(crate::Stdio::pipe()).expect("stdout pipe");
    cmd.stderr(crate::Stdio::null()).expect("stderr null");
    cmd
}

/// Spawns `cmd` and reads its line, which shows its start-up over. The child runs until the stdin returned
/// closes.
pub(crate) fn started(cmd: &mut crate::Command) -> (crate::Child, crate::PipeWriter) {
    let mut child = cmd.spawn().expect("spawn the 32-bit child");
    let stdin = child.stdin().expect("the child's piped stdin");
    let stdout = child.stdout().expect("the child's piped stdout");
    let mut line = String::new();
    std::io::BufReader::new(stdout)
        .read_line(&mut line)
        .expect("the first line of the child");
    assert_eq!(line.trim_end(), "started");
    (child, stdin)
}

/// Ends a child of [`started`].
pub(crate) fn end(child: crate::Child, stdin: crate::PipeWriter) {
    child.kill().expect("kill the 32-bit child");
    drop(stdin);
    child.wait().expect("reap the 32-bit child");
}

/// The breakpoint a 32-bit loader raises inside the start-up of a process that is being debugged.
const STATUS_WX86_BREAKPOINT: NTSTATUS = NTSTATUS(0x4000_001F);

/// A child stopped inside its start-up by this thread, its debugger. The drop ends the child, and so does the end
/// of this thread (the OS's default). A drop of the child itself would wait for ever while it is stopped.
pub(crate) struct HeldStart<'a>(&'a crate::Child);

impl<'a> HeldStart<'a> {
    /// Attaches to `child`, a [`command`] child that was spawned suspended, resumes it, and lets it run to its 32-bit
    /// loader's breakpoint, where every thread of it stands still.
    ///
    /// The attach starts a thread in the child, which runs the 64-bit loader's part of the start-up and ends. The
    /// initial thread is resumed only then: run beside that thread, it sometimes died of an access violation before
    /// the 32-bit loader began (measured). `SuspendedChild::resume` cannot resume it: a debugged process
    /// with an event waiting is frozen, which counts as a suspension more than the spawn's.
    pub(crate) fn of(child: &'a crate::Child) -> HeldStart<'a> {
        // SAFETY: no preconditions; the child is this test's own.
        unsafe { DebugActiveProcess(child.pid()) }.expect("attach to the child as its debugger");
        let held = HeldStart(child);
        let mut initial = None;
        loop {
            let mut event = DEBUG_EVENT::default();
            // SAFETY: `event` is the buffer the call writes. This thread debugs no other process.
            unsafe { WaitForDebugEvent(&mut event, INFINITE) }.expect("the child's next debug event");
            let mut answer = DBG_CONTINUE;
            // SAFETY: each arm reads the member of the union that the event's code names.
            unsafe {
                match event.dwDebugEventCode {
                    CREATE_PROCESS_DEBUG_EVENT => {
                        close(event.u.CreateProcessInfo.hFile);
                        initial = Some(event.u.CreateProcessInfo.hThread);
                    }
                    EXIT_THREAD_DEBUG_EVENT => {
                        if let Some(thread) = initial.take() {
                            assert_ne!(ResumeThread(thread), u32::MAX, "resume the child's initial thread");
                        }
                    }
                    LOAD_DLL_DEBUG_EVENT => close(event.u.LoadDll.hFile),
                    EXCEPTION_DEBUG_EVENT => match event.u.Exception.ExceptionRecord.ExceptionCode {
                        STATUS_WX86_BREAKPOINT => return held,
                        // The 64-bit loader's.
                        EXCEPTION_BREAKPOINT => {}
                        _ => answer = DBG_EXCEPTION_NOT_HANDLED,
                    },
                    EXIT_PROCESS_DEBUG_EVENT => panic!(
                        "the child exited before its 32-bit loader's breakpoint, with {:#x}",
                        event.u.ExitProcess.dwExitCode
                    ),
                    _ => {}
                }
            }
            // SAFETY: the process and the thread are the event's.
            unsafe { ContinueDebugEvent(event.dwProcessId, event.dwThreadId, answer) }.expect("continue the child");
        }
    }
}

impl Drop for HeldStart<'_> {
    fn drop(&mut self) {
        // Killed first, so that no code of the child runs once it is detached. Printed, not a panic: a test that is
        // failing is unwinding here.
        // SAFETY: the child's own live handle.
        if let Err(err) = unsafe { TerminateProcess(HANDLE(self.0.process_handle()), 1) } {
            eprintln!("could not kill the held child: {err}");
        }
        // SAFETY: no preconditions.
        if let Err(err) = unsafe { DebugActiveProcessStop(self.0.pid()) } {
            eprintln!("could not detach from the held child: {err}");
        }
    }
}

/// Closes the file handle a debug event hands its debugger, which may be null.
fn close(file: HANDLE) {
    if !file.is_invalid() {
        // SAFETY: the event gave this thread the handle, and it is used no more.
        unsafe { CloseHandle(file) }.expect("close the event's file handle");
    }
}
