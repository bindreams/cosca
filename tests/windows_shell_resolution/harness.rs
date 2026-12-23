//! Shared harness for the `ShellExecuteExW` `lpFile`-resolution probes in this folder: the
//! `LaunchOutcome` outcome type, the bounded `ShellExecuteExW` call itself, and the self-report
//! readers every probe module uses. See `tests/windows_shell_resolution.rs`'s module doc for what
//! these probes measure and why.

use std::os::windows::io::{FromRawHandle as _, OwnedHandle};
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use windows::core::{HRESULT, PCWSTR};
use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NO_ASSOCIATION, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows::Win32::System::Threading::{TerminateProcess, WaitForSingleObject};
use windows::Win32::UI::Shell::{
    ShellExecuteExW, SEE_MASK_CLASSNAME, SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS,
    SHELLEXECUTEINFOW,
};
use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;

/// How long each of three external things that might never finish is given: the COM apartment and
/// `ShellExecuteExW` to return (see the module doc for the hang measured there), then the launched
/// process to exit, then that process to be gone after the attempt to terminate it. Reaching it is a
/// failure to measure, never an answer. The worst test makes two calls: two waits of the first plus three
/// of the second, 225 s, below the suite's 300 s kill in `.config/nextest.toml`, so the report says what
/// did not finish.
pub(crate) const SHELL_EXECUTE_BOUND: Duration = Duration::from_secs(45);

fn wide_nul(s: &std::ffi::OsStr) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    s.encode_wide().chain(std::iter::once(0)).collect()
}

/// Write a `.bat` that stamps `marker` with its own path (`%~f0`) — self-reported by the very
/// process that ran, so "did this file run, and was it genuinely this file" are both filesystem
/// questions, not a post-exit OS query (see [`LaunchOutcome::Waited`] for why that query is not
/// used here).
pub(crate) fn plant_batch(path: &Path, marker: &Path) {
    std::fs::write(path, format!("@echo off\r\necho %~f0 > \"{}\"\r\n", marker.display()))
        .unwrap_or_else(|e| panic!("could not plant the probe batch at {}: {e}", path.display()));
}

/// Read a marker a `.bat` planted by [`plant_batch`] wrote with its own path, trimmed of the
/// trailing newline `echo` adds. `None` if the marker was never written — the batch either did not
/// run, or did not get far enough to write it.
pub(crate) fn read_self_report(marker: &Path) -> Option<PathBuf> {
    std::fs::read_to_string(marker).ok().map(|s| PathBuf::from(s.trim()))
}

/// Read a `cosca_testbin_image --report-to` report and extract the `image=` line: the file the OS
/// says the image section was loaded from, queried by the running process itself, on itself, while
/// it was still alive — not by this harness after the fact, which `QueryFullProcessImageNameW`
/// cannot do reliably post-exit (see [`LaunchOutcome::Waited`]). `None` if the report was never
/// written.
pub(crate) fn read_self_report_image(report: &Path) -> Option<PathBuf> {
    std::fs::read_to_string(report)
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix("image="))
        .map(PathBuf::from)
}

/// What `shell_execute` was actually able to measure, distinct from what it launched.
#[derive(Debug)]
pub(crate) enum LaunchOutcome {
    /// The shell launched something, handed back a process handle, and this function waited for it
    /// to exit. Confirming exactly what ran is deliberately NOT this function's job: querying an
    /// already-exited process's image with `QueryFullProcessImageNameW` is unreliable — measured to
    /// intermittently fail post-exit (`0x8007001F`, "a device attached to the system is not
    /// functioning") even though it is documented as safe to call after the process has exited.
    /// Instead, the launched program self-reports its own identity into a marker or report file
    /// WHILE it is still running: a planted `.bat` writes `%~f0` (see `plant_batch`), and a copy of
    /// `cosca_testbin_image` writes an `image=` line via `--report-to`. Callers below read that
    /// self-report, never an OS query taken after the fact.
    Waited,
    /// The shell launched something but `SEE_MASK_NOCLOSEPROCESS` did not yield a process handle to
    /// wait on. This happens when the verb hands off to another process (e.g. a DDE server), and —
    /// measured directly by `does_an_existing_extensionless_file_ever_launch_directly` — also
    /// whenever `lpFile` names an EXTENSIONLESS file, existing or not: `ShellExecuteEx` never runs
    /// an extensionless file as a program itself, only ever handing it to an association/Open-With
    /// handler. Every call sets `SEE_MASK_NOASYNC` (see `launch_and_wait`'s doc), so this
    /// outcome is a SYNCHRONOUS handoff, not a race: `ShellExecuteExW` did not return until the shell
    /// finished invoking whatever it handed `lpFile` off to. What is still unmeasured is what that
    /// handler does with the file AFTERWARD — `SHELLEXECUTEINFOW` carries no PID for it either way,
    /// only the `hProcess` that is exactly what's missing, so there is no handle here to terminate or
    /// wait on for any of its own subsequent behaviour. Most probes below treat this outcome as a
    /// failed measurement, but the ones whose own target is specifically extensionless treat it as
    /// the expected, measured negative — say so explicitly at each such arm. Either way, whatever the
    /// shell hands off to this way can never be contained by cosca: there is no process handle here
    /// to assign to a Job Object.
    LaunchedNoHandle,
    /// The shell reported `ERROR_FILE_NOT_FOUND` (it looked for `lpFile` and found nothing to
    /// launch) or `ERROR_NO_ASSOCIATION` (it found `lpFile`, but — with `SEE_MASK_FLAG_NO_UI`
    /// suppressing the picker that would otherwise ask a human — has no program to hand it to).
    /// Both are genuine negative measurements, carried here so a caller can report them; which one
    /// (or both) is the expected answer differs per probe, since `ERROR_NO_ASSOCIATION` only makes
    /// sense where `lpFile` can actually exist. Any OTHER error means the harness itself could not
    /// even ask the question — `shell_execute` panics on those instead of returning them
    /// mislabelled as this, and callers must still check which of the two codes they actually got
    /// rather than assume.
    NotLaunched(windows::core::Error),
}

/// Launch `lp_file` through `ShellExecuteExW` with the default verb, wait for whatever it started,
/// and report what could be measured. `class`, when set, adds `SEE_MASK_CLASSNAME`/`lpClass` — see
/// `does_shellexecute_search_lpdirectory_for_a_pathless_lpfile_as_exefile` for why that matters.
///
/// A worker thread makes the call and owns the launched process: it waits for the exit, ends a process that
/// still runs [`SHELL_EXECUTE_BOUND`] after the call returned, and closes its handle. This function waits for
/// the call to return under [`SHELL_EXECUTE_BOUND`]; at the bound the error says where the worker was. It then
/// waits for the worker's answer with no bound, so it never gives up on a process the worker holds. The
/// worker answers before it leaves its COM apartment and is not joined, so a teardown that hangs holds no
/// process. A panic of the worker is raised here.
///
/// What can outlive the test: a `ShellExecuteExW` that has not returned at the bound, which Win32 cannot
/// cancel (the worker stays in it, and ends a process it returns later only while this test process still
/// runs); a launch the shell gave no handle to ([`LaunchOutcome::LaunchedNoHandle`]), which nobody here can
/// end or wait for; and a process that was not seen to exit, which the error says.
pub(crate) fn shell_execute(
    lp_file: &Path,
    lp_directory: Option<&Path>,
    lp_parameters: Option<&str>,
    class: Option<&str>,
) -> Result<LaunchOutcome, String> {
    let file = wide_nul(lp_file.as_os_str());
    let directory = lp_directory.map(|d| wide_nul(d.as_os_str()));
    let parameters = lp_parameters.map(|p| wide_nul(p.as_ref()));
    let class = class.map(|c| wide_nul(c.as_ref()));

    let stage = Arc::new(Mutex::new("entering its COM apartment"));
    let worker_stage = Arc::clone(&stage);
    // A rendezvous: a send succeeds only if this function received it, so the worker knows whether anyone
    // still waits.
    let (returned_tx, returned) = mpsc::sync_channel(0);
    let (answer_tx, answer) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        let apartment = crate::windows_probe::in_com_apartment(
            |msg| msg,
            || {
                let outcome = launch_and_wait(
                    &file,
                    directory.as_deref(),
                    parameters.as_deref(),
                    class.as_deref(),
                    &worker_stage,
                    &returned_tx,
                );
                // Before the apartment is left.
                answer_or_print(&answer_tx, outcome);
                Ok(())
            },
        );
        if let Err(e) = apartment {
            answer_or_print(&answer_tx, Err(e));
        }
    });
    // A disconnect is a worker that made no call: its answer, or its panic, is read below.
    if let Err(mpsc::RecvTimeoutError::Timeout) = returned.recv_timeout(SHELL_EXECUTE_BOUND) {
        let stage = *stage.lock().expect("nothing panics holding the stage");
        return Err(format!(
            "no answer within {SHELL_EXECUTE_BOUND:?}: the worker thread was still {stage}"
        ));
    }
    answer.recv().unwrap_or_else(|_| {
        std::panic::resume_unwind(worker.join().expect_err("a worker that did not panic has answered"))
    })
}

/// Send `outcome` to the caller. Where the caller gave up, print it, so an abandoned launch leaves a trace.
fn answer_or_print(answer: &mpsc::Sender<Result<LaunchOutcome, String>>, outcome: Result<LaunchOutcome, String>) {
    if let Err(mpsc::SendError(outcome)) = answer.send(outcome) {
        eprintln!("PROBE shell-execute: the caller had given up on this launch; its outcome: {outcome:?}");
    }
}

/// [`shell_execute`]'s worker, inside its COM apartment. It makes the call, and ends the launched process if
/// it still runs [`SHELL_EXECUTE_BOUND`] after the call returned, or at once if the caller gave up.
///
/// `SEE_MASK_NOASYNC` is always set: Microsoft documents it as REQUIRED for a caller that invokes
/// `ShellExecuteExW` from a thread with no message loop, or that may exit soon after the call returns,
/// which this thread is. Without it, `ShellExecuteExW` may hand the operation off asynchronously and
/// return before it completes, which would make `LaunchedNoHandle` an unreliable race instead of a
/// synchronous, complete fact — see `LaunchOutcome::LaunchedNoHandle`'s doc.
fn launch_and_wait(
    file: &[u16],
    directory: Option<&[u16]>,
    parameters: Option<&[u16]>,
    class: Option<&[u16]>,
    stage: &Mutex<&'static str>,
    returned: &mpsc::SyncSender<()>,
) -> Result<LaunchOutcome, String> {
    let or_null = |s: Option<&[u16]>| s.map_or(PCWSTR::null(), |s| PCWSTR(s.as_ptr()));
    let mut mask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI | SEE_MASK_NOASYNC;
    if class.is_some() {
        mask |= SEE_MASK_CLASSNAME;
    }
    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: mask,
        lpFile: PCWSTR(file.as_ptr()),
        lpDirectory: or_null(directory),
        lpParameters: or_null(parameters),
        lpClass: or_null(class),
        nShow: SW_HIDE.0,
        ..Default::default()
    };

    *stage.lock().expect("nothing panics holding the stage") = "in ShellExecuteExW, which had not returned";
    // SAFETY: every pointer field borrows a NUL-terminated buffer that outlives the call, and `cbSize`
    // matches.
    let launched = unsafe { ShellExecuteExW(&mut info) };
    let caller_waits = returned.send(()).is_ok();
    if let Err(e) = launched {
        // `ERROR_FILE_NOT_FOUND` and `ERROR_NO_ASSOCIATION` are the shell reporting genuine
        // negative measurements — "nothing there" and "something there, but nothing to hand it
        // to" respectively — which are results, not probe-harness failures. Both are handed back
        // as `NotLaunched` for the CALLER to classify: which code (or codes) counts as the
        // expected answer is specific to each probe's target, not to this shared helper. Any other
        // error means the harness could not even ask the question — panic rather than mislabel it
        // as a measured "nothing was launched".
        if e.code() == HRESULT::from_win32(ERROR_FILE_NOT_FOUND.0)
            || e.code() == HRESULT::from_win32(ERROR_NO_ASSOCIATION.0)
        {
            return Ok(LaunchOutcome::NotLaunched(e));
        }
        panic!(
            "PROBE shell-execute: ShellExecuteExW failed with an unexpected error (not \
             ERROR_FILE_NOT_FOUND or ERROR_NO_ASSOCIATION): {e}"
        );
    }
    let process = info.hProcess;
    if process.is_invalid() {
        return Ok(LaunchOutcome::LaunchedNoHandle);
    }
    // SAFETY: `SEE_MASK_NOCLOSEPROCESS` makes this live handle the caller's to close: here, on every return.
    let _close = unsafe { OwnedHandle::from_raw_handle(process.0) };

    let bound = SHELL_EXECUTE_BOUND.as_millis() as u32;
    // SAFETY: `process` is open until `_close` drops.
    let waited = unsafe { WaitForSingleObject(process, if caller_waits { bound } else { 0 }) };
    let reason = match waited {
        WAIT_OBJECT_0 => return Ok(LaunchOutcome::Waited),
        WAIT_TIMEOUT if caller_waits => format!("did not exit within {SHELL_EXECUTE_BOUND:?} of the call's return"),
        WAIT_TIMEOUT => "was running when the call returned, after the caller gave up".to_string(),
        _ => format!("could not be waited for ({})", std::io::Error::last_os_error()),
    };
    // SAFETY: as above.
    let terminated = unsafe { TerminateProcess(process, 1) };
    // Waited for whatever the call answered: it fails on a process that has exited by itself.
    // SAFETY: as above.
    let ended = match (unsafe { WaitForSingleObject(process, bound) }, terminated) {
        (WAIT_OBJECT_0, Ok(())) => "it was ended".to_string(),
        (WAIT_OBJECT_0, Err(e)) => format!("it had exited by itself (TerminateProcess: {e})"),
        (WAIT_TIMEOUT, Ok(())) => "it was terminated, and was not seen to exit".to_string(),
        (WAIT_TIMEOUT, Err(e)) => format!("it was not seen to exit, and TerminateProcess failed: {e}"),
        _ => format!("the wait for it failed ({})", std::io::Error::last_os_error()),
    };
    Err(format!("the launched process {reason}; {ended}"))
}

pub(crate) fn probe_dir(tag: &str) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("probe needs a temp dir");
    let marker = dir.path().join(format!("{tag}-marker.txt"));
    (dir, marker)
}
