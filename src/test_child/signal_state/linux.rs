//! A program's signal state on Linux, from `/proc`.

use super::signal_mask;

/// This process's status, of its main thread.
pub(crate) fn state() -> String {
    std::fs::read_to_string("/proc/self/status").expect("read this process's status")
}

/// The signal mask of this thread.
pub(crate) fn thread_mask() -> u64 {
    let status = std::fs::read_to_string("/proc/thread-self/status").expect("read this thread's status");
    signal_mask(&status, "SigBlk:")
}
