//! A program's signal state on macOS, by the calls that read it.

use super::bit;

/// The state, with the pending signals and the mask of this thread. `ShdPnd:` is empty: XNU keeps no pending signals
/// but the threads'.
pub(crate) fn state() -> String {
    // SAFETY: an all-zero set is valid, and is the out-parameter.
    let pending = unsafe {
        let mut pending: libc::sigset_t = std::mem::zeroed();
        assert_eq!(libc::sigpending(&mut pending), 0, "sigpending");
        pending
    };
    let (mut ignored, mut caught) = (0, 0);
    for signal in SIGNALS.filter(|&signal| signal != libc::SIGKILL && signal != libc::SIGSTOP) {
        // SAFETY: an all-zero `sigaction` is valid, and a null new action only reads.
        let handler = unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            assert_eq!(
                libc::sigaction(signal, std::ptr::null(), &mut action),
                0,
                "sigaction({signal})"
            );
            action.sa_sigaction
        };
        match handler {
            libc::SIG_DFL => {}
            libc::SIG_IGN => ignored |= bit(signal),
            _ => caught |= bit(signal),
        }
    }
    format!(
        "SigPnd:\t{:016x}\nShdPnd:\t{:016x}\nSigBlk:\t{:016x}\nSigIgn:\t{ignored:016x}\nSigCgt:\t{caught:016x}\n",
        bits(&pending),
        0,
        thread_mask(),
    )
}

/// The signal mask of this thread.
pub(crate) fn thread_mask() -> u64 {
    // SAFETY: an all-zero set is valid, and is the out-parameter; a null new set only reads.
    let blocked = unsafe {
        let mut blocked: libc::sigset_t = std::mem::zeroed();
        assert_eq!(
            libc::pthread_sigmask(libc::SIG_BLOCK, std::ptr::null(), &mut blocked),
            0
        );
        blocked
    };
    bits(&blocked)
}

/// Every signal of macOS.
const SIGNALS: std::ops::RangeInclusive<libc::c_int> = 1..=31;

fn bits(set: &libc::sigset_t) -> u64 {
    SIGNALS
        // SAFETY: `set` is a valid set, and the number a signal's.
        .filter(|&signal| unsafe { libc::sigismember(set, signal) } == 1)
        .map(bit)
        .sum()
}
