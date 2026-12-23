//! A child held in its exit: the exit has begun and the kernel has not signalled the process handle.

use windows::Win32::Foundation::{CloseHandle, DBG_CONTINUE, HANDLE};
use windows::Win32::System::Diagnostics::Debug::{
    ContinueDebugEvent, DebugActiveProcess, WaitForDebugEvent, CREATE_PROCESS_DEBUG_EVENT, DEBUG_EVENT,
    EXIT_PROCESS_DEBUG_EVENT, LOAD_DLL_DEBUG_EVENT,
};
use windows::Win32::System::Threading::INFINITE;

/// A killed child that this thread, as its debugger, holds at its exit event. Dropped, it lets the exit finish.
/// Windows ties a debugger to its thread, so the value stays on the thread that made it.
pub(crate) struct HeldExit {
    last: DEBUG_EVENT,
    /// Not `Send`.
    _debugger_thread: std::marker::PhantomData<*const ()>,
}

impl HeldExit {
    /// Attaches to the running process `pid`, ends it with `kill`, and returns once its exit event has come. Every
    /// wait ends with the killed process's next debug event.
    pub(crate) fn of(pid: u32, kill: impl FnOnce()) -> HeldExit {
        // SAFETY: takes a pid by value.
        unsafe { DebugActiveProcess(pid) }.expect("attach to the child as its debugger");
        kill();
        loop {
            let mut event = DEBUG_EVENT::default();
            // SAFETY: `event` is live for the call.
            unsafe { WaitForDebugEvent(&mut event, INFINITE) }.expect("the child's next debug event");
            // SAFETY: the code says which member of the union the event holds.
            let file = match event.dwDebugEventCode {
                EXIT_PROCESS_DEBUG_EVENT => {
                    return HeldExit {
                        last: event,
                        _debugger_thread: std::marker::PhantomData,
                    }
                }
                CREATE_PROCESS_DEBUG_EVENT => unsafe { event.u.CreateProcessInfo.hFile },
                LOAD_DLL_DEBUG_EVENT => unsafe { event.u.LoadDll.hFile },
                _ => HANDLE::default(),
            };
            if !file.is_invalid() {
                // SAFETY: the debugger owns the image file handle of these two events.
                unsafe { CloseHandle(file) }.expect("close the event's image file");
            }
            resume(&event);
        }
    }
}

impl Drop for HeldExit {
    fn drop(&mut self) {
        resume(&self.last);
    }
}

fn resume(event: &DEBUG_EVENT) {
    // SAFETY: takes ids by value.
    unsafe { ContinueDebugEvent(event.dwProcessId, event.dwThreadId, DBG_CONTINUE) }.expect("continue the child");
}
