//! Windows: `AsHandle` on `Child` and `SuspendedChild`, sync and tokio.

#[cfg(windows)]
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle};

#[cfg(windows)]
#[path = "common/mod.rs"]
mod common;

#[cfg(windows)]
use windows::Win32::Foundation::{HANDLE, WAIT_EVENT, WAIT_OBJECT_0, WAIT_TIMEOUT};
#[cfg(windows)]
use windows::Win32::System::Threading::{
    GetExitCodeProcess, GetProcessId, WaitForSingleObject, INFINITE, PROCESS_ALL_ACCESS,
};

#[cfg(windows)]
const BACKENDS: [&str; 2] = ["argv", "executable"];

#[cfg(windows)]
/// Set `$cmd`, either builder, to a `more.com` blocker on a piped stdin, spawned through `$backend`.
macro_rules! blocker {
    ($cmd:ident, $backend:expr) => {
        let more = common::stdin_blocker_program();
        match $backend {
            "argv" => {
                $cmd.args([more]);
            }
            "executable" => {
                $cmd.executable(more).args(["more"]);
            }
            other => panic!("unknown backend {other}"),
        }
        $cmd.stdin(cosca::Stdio::pipe()).expect("pipe stdin");
        $cmd.stdout(cosca::Stdio::null()).expect("null stdout");
        $cmd.stderr(cosca::Stdio::null()).expect("null stderr");
    };
}

#[cfg(windows)]
fn raw(handle: BorrowedHandle<'_>) -> HANDLE {
    HANDLE(handle.as_raw_handle())
}

#[cfg(windows)]
fn wait_on(handle: BorrowedHandle<'_>, milliseconds: u32) -> WAIT_EVENT {
    // SAFETY: the borrow keeps the handle open for the call.
    unsafe { WaitForSingleObject(raw(handle), milliseconds) }
}

#[cfg(windows)]
/// `handle` names the running process `pid`.
fn assert_names_running(handle: BorrowedHandle<'_>, pid: u32, row: &str) {
    // SAFETY: as in `wait_on`.
    let named = unsafe { GetProcessId(raw(handle)) };
    assert_eq!(named, pid, "{row}: the process the handle names");
    assert_eq!(wait_on(handle, 0), WAIT_TIMEOUT, "{row}: a running child's handle");
}

#[cfg(windows)]
/// `handle` was granted every access right.
fn assert_every_right(handle: BorrowedHandle<'_>, row: &str) {
    // The granted mask, not a `DuplicateHandle` that asks for every right: that asks Windows anew,
    // which may grant more than `handle` holds.
    let granted = common::handle_snapshot::granted_access(raw(handle));
    assert_eq!(granted, PROCESS_ALL_ACCESS.0, "{row}: the lent handle's granted access");
}

#[cfg(windows)]
/// `handle` is signalled, with the exit code cosca reported as `status`.
fn assert_exited_as(handle: BorrowedHandle<'_>, status: std::process::ExitStatus, row: &str) {
    assert_eq!(wait_on(handle, 0), WAIT_OBJECT_0, "{row}: an exited child's handle");
    let mut code = 0;
    // SAFETY: as in `wait_on`; `code` is a valid out-parameter.
    unsafe { GetExitCodeProcess(raw(handle), &mut code) }.expect("read the exit code through the handle");
    assert_eq!(status.code(), Some(code as i32), "{row}");
}

#[cfg(windows)]
/// End `job`, and with it the child `handle` names.
fn end_the_job(job: cosca::Job, handle: BorrowedHandle<'_>, row: &str) {
    job.kill_tree().unwrap_or_else(|e| panic!("{row}: end the job: {e}"));
    // `kill_tree` waits for the members it ends; the child, its stdin open, ends no other way.
    assert_eq!(wait_on(handle, 0), WAIT_OBJECT_0, "{row}: the job's member has exited");
}

#[cfg(windows)]
/// Every backend, uncontained and contained.
fn suspended_rows() -> impl Iterator<Item = (&'static str, bool)> {
    BACKENDS
        .into_iter()
        .flat_map(|backend| [(backend, false), (backend, true)])
}

#[cfg(windows)]
fn containment_of(contained: bool) -> cosca::Containment {
    if contained {
        cosca::Containment::JobObject
    } else {
        cosca::Containment::None
    }
}

#[cfg(windows)]
#[skuld::test]
fn a_childs_handle_names_it_and_can_be_waited_on() {
    for backend in BACKENDS {
        let mut cmd = common::command(common::Console::Hidden);
        blocker!(cmd, backend);
        let mut child = cmd.spawn().expect("spawn");
        let stdin = child.stdin().expect("piped stdin");

        let handle = child.as_handle();
        assert_names_running(handle, child.pid(), backend);
        assert_every_right(handle, backend);
        drop(stdin);
        assert_eq!(wait_on(handle, INFINITE), WAIT_OBJECT_0, "{backend}: the caller's wait");

        // The caller's wait took nothing from cosca's.
        let status = child.wait().expect("wait");
        assert_exited_as(child.as_handle(), status, backend);
    }
}

#[cfg(windows)]
#[skuld::test]
fn a_suspended_childs_handle_names_it_and_a_job_takes_it() {
    for (backend, contained) in suspended_rows() {
        let row = format!("{backend}, contained: {contained}");
        let mut cmd = common::command(common::Console::Hidden);
        blocker!(cmd, backend);
        if contained {
            cmd.contain();
        }
        let frozen = cmd.spawn_suspended().expect("spawn suspended");
        assert_eq!(frozen.containment(), containment_of(contained), "{row}");

        assert_names_running(frozen.as_handle(), frozen.pid(), &row);
        let lent = frozen.as_handle().as_raw_handle();
        // A contained child is in cosca's job already, so this one nests in it.
        let job = cosca::Job::assign(frozen.as_handle()).expect("assign the frozen child");
        let child = frozen.resume().expect("resume");
        assert_eq!(
            child.as_handle().as_raw_handle(),
            lent,
            "{row}: the handle after resume"
        );
        assert_names_running(child.as_handle(), child.pid(), &row);
        end_the_job(job, child.as_handle(), &row);
    }
}

#[cfg(all(windows, feature = "tokio"))]
#[skuld::test]
async fn an_async_childs_handle_names_it_and_can_be_waited_on() {
    for backend in BACKENDS {
        let mut cmd = common::tokio_command(common::Console::Hidden);
        blocker!(cmd, backend);
        let mut child = cmd.spawn().await.expect("spawn");

        assert_names_running(child.as_handle(), child.pid(), backend);
        assert_every_right(child.as_handle(), backend);
        // Closes the untaken stdin, which ends the child.
        let status = child.wait().await.expect("wait");
        assert_exited_as(child.as_handle(), status, backend);
    }
}

#[cfg(all(windows, feature = "tokio"))]
#[skuld::test]
async fn an_async_suspended_childs_handle_names_it_and_a_job_takes_it() {
    for (backend, contained) in suspended_rows() {
        let row = format!("{backend}, contained: {contained}");
        let mut cmd = common::tokio_command(common::Console::Hidden);
        blocker!(cmd, backend);
        if contained {
            cmd.contain();
        }
        let frozen = cmd.spawn_suspended().await.expect("spawn suspended");
        assert_eq!(frozen.containment(), containment_of(contained), "{row}");

        assert_names_running(frozen.as_handle(), frozen.pid(), &row);
        let lent = frozen.as_handle().as_raw_handle();
        // A contained child is in cosca's job already, so this one nests in it.
        let job = cosca::Job::assign(frozen.as_handle()).expect("assign the frozen child");
        let child = frozen.resume().await.expect("resume");
        assert_eq!(
            child.as_handle().as_raw_handle(),
            lent,
            "{row}: the handle after resume"
        );
        assert_names_running(child.as_handle(), child.pid(), &row);
        end_the_job(job, child.as_handle(), &row);
    }
}

#[path = "../src/test_harness.rs"]
mod test_harness;

fn main() {
    #[cfg(windows)]
    common::install_log_capture();
    test_harness::run_suite()
}
