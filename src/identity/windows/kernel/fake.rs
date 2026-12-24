//! A stated-facts [`Kernel`]: the answers its rows hold, and nothing the kernel would do. A call
//! with no row left panics, naming the call, except under [`FakeKernel::over`], which passes it to
//! the real kernel.
//!
//! `creation_token` and `in_job` rows are keyed by the pid of the process handle the call is asked of
//! (`GetProcessId`); an any-pid `creation_token` row is for a pid the test cannot know beforehand.
//! The job handle of an `in_job` call is not part of the key.
//!
//! `terminate`, `start_state` and `processes` rows are keyed by call order, not by handle: each
//! answers one call, in the order stated. `start_state` is asked of a `FakeProcess`'s event handle,
//! which has no pid. A refusing `terminate` row answers without calling `TerminateProcess`: the
//! process stays alive.

use std::collections::VecDeque;
use std::sync::Mutex;

use windows::core::HRESULT;
use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, HANDLE};
use windows::Win32::System::Threading::GetProcessId;

use super::{Kernel, ListedProcess, StartupRead};
use crate::identity::fake_rows::Rows;
use crate::identity::{Key, RawPid};

/// What a `creation_token` row answers; `Err` is the failure's `HRESULT`.
type TokenAnswer = Result<Key, HRESULT>;

pub(crate) struct FakeKernel<'a> {
    /// What answers a call the rows have nothing for. `None`: such a call panics.
    real: Option<&'a dyn Kernel>,
    creation_tokens: Rows<RawPid, TokenAnswer>,
    /// The any-pid `creation_token` answers.
    any_pid_creation_tokens: Rows<(), TokenAnswer>,
    /// The raw handles the `creation_token` calls were asked of, in call order.
    creation_token_handles: Mutex<Vec<isize>>,
    /// The answers of the `terminate` calls, in call order; `Err` is the failure's `HRESULT`.
    terminates: Mutex<VecDeque<Result<(), HRESULT>>>,
    /// The answers of the `start_state` calls, in call order.
    start_states: Mutex<VecDeque<std::io::Result<StartupRead>>>,
    /// The answers of the `processes` calls, in call order.
    process_lists: Mutex<VecDeque<std::io::Result<Vec<ListedProcess>>>>,
    /// The `in_job` answers; `Err` is the failure's `HRESULT`.
    in_jobs: Rows<RawPid, Result<bool, HRESULT>>,
}

/// The refusal `TerminateProcess` gives a process that is exiting, or a handle without
/// `PROCESS_TERMINATE`: `ERROR_ACCESS_DENIED`.
fn access_denied() -> HRESULT {
    HRESULT::from_win32(ERROR_ACCESS_DENIED.0)
}

/// A kernel whose one `terminate` is refused as an exit under way. A second call panics.
pub(crate) fn refusing_the_next_terminate() -> FakeKernel<'static> {
    FakeKernel::new().on_terminate(Err(access_denied()))
}

/// A kernel whose one process list is refused with `ERROR_ACCESS_DENIED`. Any other call panics.
pub(crate) fn refusing_the_process_list() -> FakeKernel<'static> {
    let refused = std::io::Error::from_raw_os_error(ERROR_ACCESS_DENIED.0 as i32);
    FakeKernel::new().on_processes(Err(refused))
}

impl<'a> FakeKernel<'a> {
    pub(crate) fn new() -> Self {
        FakeKernel {
            real: None,
            creation_tokens: Rows::new(),
            any_pid_creation_tokens: Rows::new(),
            creation_token_handles: Mutex::new(Vec::new()),
            terminates: Mutex::new(VecDeque::new()),
            start_states: Mutex::new(VecDeque::new()),
            process_lists: Mutex::new(VecDeque::new()),
            in_jobs: Rows::new(),
        }
    }

    /// A kernel that answers its rows and passes every other call to `real`.
    pub(crate) fn over(real: &'a dyn Kernel) -> Self {
        FakeKernel {
            real: Some(real),
            ..Self::new()
        }
    }

    /// The next `creation_token` call for `pid` answers `answer`, and reads nothing.
    pub(crate) fn on_creation_token(self, pid: RawPid, answer: TokenAnswer) -> Self {
        self.creation_tokens.push(pid, answer);
        self
    }

    /// The next `creation_token` call that no row of its pid answers answers `answer`.
    pub(crate) fn on_any_creation_token(self, answer: TokenAnswer) -> Self {
        self.any_pid_creation_tokens.push((), answer);
        self
    }

    /// The next `terminate` call after the earlier rows answers `answer`, and calls nothing.
    pub(crate) fn on_terminate(mut self, answer: Result<(), HRESULT>) -> Self {
        self.terminates
            .get_mut()
            .expect("no thread holds the rows")
            .push_back(answer);
        self
    }

    /// The next `start_state` call after the earlier rows answers `answer`, and reads nothing.
    pub(crate) fn on_start_state(mut self, answer: std::io::Result<StartupRead>) -> Self {
        self.start_states
            .get_mut()
            .expect("no thread holds the rows")
            .push_back(answer);
        self
    }

    /// The next `processes` call not yet answered gets `answer`.
    pub(crate) fn on_processes(mut self, answer: std::io::Result<Vec<ListedProcess>>) -> Self {
        self.process_lists
            .get_mut()
            .expect("no thread holds the rows")
            .push_back(answer);
        self
    }

    /// The next `in_job` call for `pid` answers `answer`, and reads nothing.
    pub(crate) fn on_in_job(self, pid: RawPid, answer: Result<bool, HRESULT>) -> Self {
        self.in_jobs.push(pid, answer);
        self
    }

    /// The raw handles the `creation_token` calls were asked of, in call order.
    pub(crate) fn creation_token_handles(&self) -> Vec<isize> {
        self.creation_token_handles
            .lock()
            .expect("no thread panics holding the handles")
            .clone()
    }

    /// Whether every row has answered. A row left over is a call the test expected and the code never made.
    pub(crate) fn all_rows_taken(&self) -> bool {
        self.terminates
            .lock()
            .expect("no thread panics holding the rows")
            .is_empty()
            && self.creation_tokens.spent()
            && self.any_pid_creation_tokens.spent()
            && self.in_jobs.spent()
            && self
                .start_states
                .lock()
                .expect("no thread panics holding the rows")
                .is_empty()
            && self
                .process_lists
                .lock()
                .expect("no thread panics holding the rows")
                .is_empty()
    }

    /// The kernel that answers a call no row answers; `asked` says what the call was.
    fn real(&self, asked: std::fmt::Arguments<'_>) -> &'a dyn Kernel {
        self.real
            .unwrap_or_else(|| panic!("the fake kernel has no row left for {asked}"))
    }
}

impl Kernel for FakeKernel<'_> {
    fn creation_token(&self, handle: HANDLE) -> windows::core::Result<Key> {
        self.creation_token_handles
            .lock()
            .expect("no thread panics holding the handles")
            .push(handle.0 as isize);
        let pid = pid_of(handle, "creation_token");
        let row = self
            .creation_tokens
            .take(&pid)
            .or_else(|| self.any_pid_creation_tokens.take(&()));
        match row {
            Some(answer) => answer.map_err(windows::core::Error::from_hresult),
            None => self
                .real(format_args!("creation_token of pid {pid}"))
                .creation_token(handle),
        }
    }

    fn terminate(&self, handle: HANDLE, exit_code: u32) -> windows::core::Result<()> {
        let row = self
            .terminates
            .lock()
            .expect("no thread panics holding the rows")
            .pop_front();
        match row {
            Some(answer) => answer.map_err(windows::core::Error::from_hresult),
            None => self.real(format_args!("terminate")).terminate(handle, exit_code),
        }
    }

    fn start_state(&self, handle: HANDLE) -> std::io::Result<StartupRead> {
        let row = self
            .start_states
            .lock()
            .expect("no thread panics holding the rows")
            .pop_front();
        row.unwrap_or_else(|| self.real(format_args!("start_state")).start_state(handle))
    }

    fn processes(&self) -> std::io::Result<Vec<ListedProcess>> {
        let row = self
            .process_lists
            .lock()
            .expect("no thread panics holding the rows")
            .pop_front();
        row.unwrap_or_else(|| self.real(format_args!("processes")).processes())
    }

    fn in_job(&self, process: HANDLE, job: HANDLE) -> windows::core::Result<bool> {
        let pid = pid_of(process, "in_job");
        match self.in_jobs.take(&pid) {
            Some(answer) => answer.map_err(windows::core::Error::from_hresult),
            None => self.real(format_args!("in_job of pid {pid}")).in_job(process, job),
        }
    }
}

/// The key of a row: the pid of the process `handle` names.
fn pid_of(handle: HANDLE, call: &str) -> RawPid {
    // SAFETY: the caller's handle; the call only reads it. A failed call answers 0: a handle that
    // names no process, or one without a query right.
    let pid = unsafe { GetProcessId(handle) };
    assert_ne!(
        pid,
        0,
        "{call} of a handle GetProcessId cannot read: {}",
        std::io::Error::last_os_error()
    );
    pid
}
