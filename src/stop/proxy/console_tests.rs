//! The parts of [`HostConsole`] a test can reach without sending an event to a console: what [`note`] tells the
//! main thread, the watch that reads it, and the two calls whose doing nothing would leave a real proxy waiting
//! for ever. The calls on real consoles are the `CTRL_PROXY` tests of `run_tests.rs`.
//!
//! No test reaches the arm of [`routine`](super::routine) that blocks: that a thread never returns is no event a
//! test can wait for. On a real console it cannot be told either. Windows ends a proxy whose routine returned from
//! a close, which races the main thread's answer, and one whose routine blocks once a time of its own is up.

use std::sync::atomic::{AtomicIsize, Ordering};

use windows::Win32::Foundation::{ERROR_INVALID_HANDLE, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows::Win32::System::Console::{
    FreeConsole, SetConsoleCtrlHandler, CTRL_BREAK_EVENT, CTRL_CLOSE_EVENT, CTRL_C_EVENT, CTRL_LOGOFF_EVENT,
    CTRL_SHUTDOWN_EVENT,
};
use windows::Win32::System::Threading::{GetCurrentProcess, WaitForSingleObject, RTL_USER_PROCESS_PARAMETERS};

use super::{note, Console, HostConsole, Routine, WaitOutcome, Watch, Watched, CLOSING_EVENT, OWN_COPY};
use crate::identity::{windows_read_peb, PebField};
use crate::stop::proxy::protocol::CtrlEvent;
use crate::test_own_process::{own_process, test_path};

/// The watch the sequence uses, for Ctrl+Break.
fn watch_ctrl_break() -> Box<dyn Watched> {
    HostConsole.watch(CtrlEvent::CtrlBreak).expect("watch the console")
}

/// One look at an event object the routine signals.
fn is_signalled(event: &AtomicIsize) -> bool {
    let event = HANDLE(event.load(Ordering::Acquire) as *mut _);
    // SAFETY: a live event of the test's watch; a zero timeout does not wait.
    match unsafe { WaitForSingleObject(event, 0) } {
        WAIT_OBJECT_0 => true,
        WAIT_TIMEOUT => false,
        other => panic!("the look at the event answered {other:?}"),
    }
}

/// `event` closes the console: the main thread is told, and the routine is to block.
fn assert_closes_the_console(event: u32) {
    let watch = watch_ctrl_break();
    assert!(!watch.closing(), "nothing has closed yet");

    assert_eq!(note(event), Routine::Blocks);

    assert!(watch.closing());
    assert!(is_signalled(&CLOSING_EVENT), "the wait is told");
    assert!(!is_signalled(&OWN_COPY), "a close is no own copy");
    let waited = watch.wait();
    assert!(matches!(waited, WaitOutcome::ConsoleClosed), "{waited:?}");
}

/// Mutants: the close is noted as any other event, so the routine is told to return; the closing event is not
/// signalled; the wait takes the close for the own copy.
#[skuld::test]
fn the_consoles_close_is_told_to_the_main_thread() {
    assert_closes_the_console(CTRL_CLOSE_EVENT);
}

/// Mutant: only the close is told, not the shutdown.
#[skuld::test]
fn a_shutdown_is_told_to_the_main_thread() {
    assert_closes_the_console(CTRL_SHUTDOWN_EVENT);
}

/// Mutants: any event is taken for the own copy; a logoff counts as the console closing; the watch wants
/// the other event; an own copy is not forgotten.
#[skuld::test]
fn only_the_wanted_event_is_the_own_copy_until_it_is_forgotten() {
    let watch = watch_ctrl_break();

    for other in [CTRL_C_EVENT, CTRL_LOGOFF_EVENT] {
        assert_eq!(note(other), Routine::Returns, "event {other}");
        assert!(!is_signalled(&OWN_COPY), "event {other} is not the own copy");
        assert!(!is_signalled(&CLOSING_EVENT), "event {other} closes nothing");
    }
    assert!(!watch.closing());

    assert_eq!(note(CTRL_BREAK_EVENT), Routine::Returns);
    assert!(is_signalled(&OWN_COPY));
    let waited = watch.wait();
    assert!(matches!(waited, WaitOutcome::OwnCopy), "{waited:?}");

    watch.forget_own_copy().expect("reset the event");
    assert!(!is_signalled(&OWN_COPY));
}

/// The event was handed out, whatever became of the console since. Mutant: the wait looks at the close first.
#[skuld::test]
fn an_own_copy_wins_over_a_close() {
    let watch = watch_ctrl_break();

    assert_eq!(note(CTRL_CLOSE_EVENT), Routine::Blocks);
    assert_eq!(note(CTRL_BREAK_EVENT), Routine::Returns);

    assert!(is_signalled(&CLOSING_EVENT) && is_signalled(&OWN_COPY), "both are told");
    let waited = watch.wait();
    assert!(matches!(waited, WaitOutcome::OwnCopy), "{waited:?}");
}

/// A null handle is a wait the OS refuses with `ERROR_INVALID_HANDLE`. Mutant: the failure is taken for the
/// console closing, or its code is lost.
#[skuld::test]
fn a_failed_wait_carries_its_win32_code() {
    let watch = Watch {
        own_copy: HANDLE::default(),
        closing: HANDLE::default(),
    };
    let WaitOutcome::Failed(e) = watch.wait() else {
        panic!("a wait on null handles fails");
    };
    assert_eq!(e.raw_os_error(), Some(ERROR_INVALID_HANDLE.0 as i32));
}

/// Whether this process ignores Ctrl+C: bit 0 of its parameters' `ConsoleFlags`, which a child inherits. The
/// `windows` crate leaves the field unnamed (the second of `Reserved2`).
fn ignores_ctrl_c() -> bool {
    // SAFETY: the pseudohandle of this process; no preconditions.
    let block =
        windows_read_peb(unsafe { GetCurrentProcess() }, PebField::ProcessParameters).expect("read the own PEB");
    // SAFETY: this process's own parameters block, which lives as long as the process.
    let flags = unsafe { (*(block as *const RTL_USER_PROCESS_PARAMETERS)).Reserved2[1] };
    flags as usize & 1 != 0
}

/// The setting is read before and after, so a layout that is not the one read fails the first two assertions.
///
/// Mutant: the re-enable does nothing, or sets the ignore.
#[skuld::test]
fn an_ignored_ctrl_c_is_reenabled() {
    let Some(_done) = own_process(test_path!(an_ignored_ctrl_c_is_reenabled), crate::test_spawn::spawn) else {
        return;
    };
    // SAFETY: a null routine sets or clears this process's ignore; no preconditions.
    let ignore = |on| unsafe { SetConsoleCtrlHandler(None, on) }.expect("set whether Ctrl+C is ignored");
    ignore(false);
    assert!(!ignores_ctrl_c(), "precondition: a cleared ignore is read as one");
    ignore(true);
    assert!(ignores_ctrl_c(), "precondition: a set ignore is read as one");

    HostConsole.reenable_ctrl_c().expect("re-enable Ctrl+C");

    assert!(!ignores_ctrl_c());
}

/// A process with no console is refused, and nothing is sent.
///
/// Mutant: the generate does nothing and answers that it did.
#[skuld::test]
fn a_generate_without_a_console_is_refused() {
    let Some(_done) = own_process(
        test_path!(a_generate_without_a_console_is_refused),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    // SAFETY: no preconditions. The console is this process's own, hidden one.
    unsafe { FreeConsole() }.expect("leave the console");
    let unlisted = HostConsole
        .holds(std::process::id())
        .expect_err("precondition: no console has a process list to read");
    assert_eq!(unlisted.raw_os_error(), Some(ERROR_INVALID_HANDLE.0 as i32));

    for event in [CtrlEvent::CtrlC, CtrlEvent::CtrlBreak] {
        let refused = HostConsole.generate(event).expect_err("there is no console to send to");
        assert_eq!(refused.code(), ERROR_INVALID_HANDLE.to_hresult(), "{event:?}");
    }
}
