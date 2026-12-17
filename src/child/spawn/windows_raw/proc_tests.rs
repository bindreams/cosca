use std::os::windows::ffi::OsStrExt;

use windows::Win32::Foundation::{ERROR_INVALID_HANDLE, HANDLE};
use windows::Win32::System::Threading::{EXTENDED_STARTUPINFO_PRESENT, STARTUPINFOEXW};

use windows::Win32::System::Diagnostics::Debug::{
    GetThreadErrorMode, SetErrorMode, SetThreadErrorMode, SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX,
    THREAD_ERROR_MODE,
};

use super::{create_process, without_error_box};

fn set_thread_mode(mode: u32) {
    // SAFETY: plain thread-state call, no pointers.
    unsafe { SetThreadErrorMode(THREAD_ERROR_MODE(mode), None) }.expect("set the thread error mode");
}

fn thread_mode() -> u32 {
    // SAFETY: plain thread-state call.
    unsafe { GetThreadErrorMode() }
}

/// Inside `without_error_box` the thread's mode holds `SEM_FAILCRITICALERRORS` on top of what it had,
/// and afterwards it is exactly what it was.
///
/// Mutants: no set (inside fails); no restore (row 0 fails); restore to `0` (row
/// `SEM_NOGPFAULTERRORBOX` fails); set without keeping the old bits (row `SEM_NOGPFAULTERRORBOX`
/// fails inside).
#[skuld::test]
fn the_error_box_is_suppressed_inside_and_the_mode_restored_after() {
    for before in [0, SEM_NOGPFAULTERRORBOX.0, SEM_FAILCRITICALERRORS.0] {
        set_thread_mode(before);
        let inside = without_error_box(thread_mode);
        assert_eq!(inside, before | SEM_FAILCRITICALERRORS.0, "inside, from {before:#x}");
        assert_eq!(thread_mode(), before, "after, from {before:#x}");
    }
    set_thread_mode(0);
}

/// A panic in the closure restores the mode too.
///
/// Mutant: the restore runs after `f` returns instead of in `Drop`.
#[skuld::test]
fn the_mode_is_restored_when_f_panics() {
    set_thread_mode(SEM_NOGPFAULTERRORBOX.0);
    let caught = std::panic::catch_unwind(|| without_error_box(|| panic!("f panics")));
    assert!(caught.is_err());
    assert_eq!(thread_mode(), SEM_NOGPFAULTERRORBOX.0);
    set_thread_mode(0);
}

/// The error mode a child starts with is the one a plain `std` spawn gives it, on both routes: the
/// guard changes the calling thread's mode only, so the mode the child derives from its parent does
/// not move. The `error-mode` testbin exits with its own process mode and main-thread mode.
///
/// Mutant: the guard sets the process mode (`SetErrorMode`) instead of the thread's.
#[skuld::test]
fn a_child_starts_with_the_error_mode_a_plain_spawn_gives_it() {
    use std::os::windows::process::CommandExt;
    use windows::Win32::System::Threading::CREATE_NO_WINDOW;

    let testbin = crate::test_child::testbin("cosca_testbin");
    // The process's own mode is set to 0 for the test (each test runs in its own process under nextest),
    // so a child's mode can show whether the spawn added the bit to what the child derives.
    // SAFETY: plain process-state call.
    let process_before = unsafe { SetErrorMode(THREAD_ERROR_MODE(0)) };
    set_thread_mode(0);
    let baseline = crate::test_spawn::status(
        std::process::Command::new(&testbin)
            .arg("error-mode")
            .creation_flags(CREATE_NO_WINDOW.0),
    )
    .expect("spawn the baseline")
    .code()
    .expect("the baseline exits with a code");

    let mut raw = crate::test_child::command(crate::test_child::Console::Hidden);
    raw.executable(&testbin).args(["cosca_testbin", "error-mode"]);
    let raw = raw
        .spawn()
        .expect("spawn on the raw route")
        .wait()
        .expect("wait")
        .code();

    let mut std_route = crate::test_child::command(crate::test_child::Console::Hidden);
    std_route.args([testbin.as_os_str(), "error-mode".as_ref()]);
    let std_route = std_route
        .spawn()
        .expect("spawn on the std route")
        .wait()
        .expect("wait")
        .code();

    // SAFETY: plain process-state call.
    unsafe { SetErrorMode(process_before) };

    assert_eq!(raw, Some(baseline), "raw route vs a plain std spawn");
    assert_eq!(std_route, Some(baseline), "std route vs a plain std spawn");
}

/// A failed `GetExitCodeProcess` reports the plain Win32 code. A null handle is a real
/// `ERROR_INVALID_HANDLE`.
///
/// Mutant: `exit_status` propagates the `windows::core::Error` with `?`, whose `io::Error`
/// conversion keeps the HRESULT.
#[skuld::test]
fn a_failed_exit_status_read_is_reported_as_its_win32_code() {
    let err = super::exit_status(HANDLE::default()).expect_err("a null handle has no exit status");
    assert_eq!(err.raw_os_error(), Some(ERROR_INVALID_HANDLE.0 as i32), "{err:?}");
}

/// `CreateProcessW` refusing a working directory surfaces `ERROR_DIRECTORY`, not its HRESULT.
#[skuld::test]
fn a_refused_cwd_is_reported_as_its_win32_code() {
    let base = tempfile::tempdir().unwrap();
    let missing: Vec<u16> = base
        .path()
        .join("missing")
        .as_os_str()
        .encode_wide()
        .chain([0])
        .collect();
    let mut cmdline: Vec<u16> = "cmd /c exit 0\0".encode_utf16().collect();
    let mut si = STARTUPINFOEXW::default();
    let err = create_process(
        None,
        &mut cmdline,
        &mut si,
        None,
        &Some(missing),
        EXTENDED_STARTUPINFO_PRESENT.0,
    )
    .expect_err("a missing cwd must be refused");
    let crate::error::Error::Io(err) = err else {
        panic!("expected Error::Io, got {err:?}");
    };
    assert_eq!(err.raw_os_error(), Some(267), "{err:?}");
    assert_eq!(err.kind(), std::io::ErrorKind::NotADirectory, "{err:?}");
}
