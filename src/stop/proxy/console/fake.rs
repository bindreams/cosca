//! A [`Console`] of stated facts: what the OS answered to each call. It records the calls, so a test that compares the whole list sees a call it did not state.

use std::cell::RefCell;

use windows::core::{Error, Result, HRESULT};
use windows::Win32::Foundation::WAIT_EVENT;

use super::{Console, WaitOutcome, WatchError, Watched};
use crate::stop::proxy::protocol::CtrlEvent;

/// A call of the sequence, with what it named.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Call {
    Free,
    Attach(u32),
    Watch(CtrlEvent),
    ReenableCtrlC,
    Holds(u32),
    ForgetOwnCopy,
    Closing,
    Generate(CtrlEvent),
    Wait,
}

/// The part of [`Console::watch`] a test states as failed, with its Win32 code.
#[derive(Debug, Clone, Copy)]
pub(crate) enum WatchRefusal {
    CreateEvent(u32),
    InstallHandler(u32),
}

/// How a test states the wait ended.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Waited {
    OwnCopy,
    ConsoleClosed,
    /// Failed with this Win32 code.
    Failed(i32),
    /// Returned this value, which is no result of the wait.
    Unexpected(u32),
}

/// What each call answers; an `Err` is the call's Win32 code.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Answers {
    /// The first `FreeConsole`, and each later one.
    pub(crate) free: [std::result::Result<(), u32>; 2],
    pub(crate) attach: std::result::Result<(), u32>,
    pub(crate) watch: std::result::Result<(), WatchRefusal>,
    pub(crate) reenable_ctrl_c: std::result::Result<(), u32>,
    pub(crate) holds: std::result::Result<bool, i32>,
    pub(crate) forget_own_copy: std::result::Result<(), u32>,
    pub(crate) closing: bool,
    pub(crate) generate: std::result::Result<(), u32>,
    pub(crate) wait: Waited,
}

pub(crate) struct FakeConsole {
    answers: Answers,
    calls: RefCell<Vec<Call>>,
}

impl FakeConsole {
    pub(crate) fn new(answers: Answers) -> FakeConsole {
        FakeConsole {
            answers,
            calls: RefCell::new(Vec::new()),
        }
    }

    /// The calls made, in order.
    pub(crate) fn calls(self) -> Vec<Call> {
        self.calls.into_inner()
    }

    fn note(&self, call: Call) {
        self.calls.borrow_mut().push(call);
    }
}

fn win32(code: u32) -> Error {
    Error::from(HRESULT::from_win32(code))
}

impl Console for FakeConsole {
    fn free(&self) -> Result<()> {
        let earlier = usize::from(self.calls.borrow().contains(&Call::Free));
        self.note(Call::Free);
        self.answers.free[earlier].map_err(win32)
    }

    fn attach(&self, target: u32) -> Result<()> {
        self.note(Call::Attach(target));
        self.answers.attach.map_err(win32)
    }

    fn watch(&self, event: CtrlEvent) -> std::result::Result<Box<dyn Watched + '_>, WatchError> {
        self.note(Call::Watch(event));
        match self.answers.watch {
            Ok(()) => Ok(Box::new(FakeWatch(self))),
            Err(WatchRefusal::CreateEvent(code)) => Err(WatchError::CreateEvent(win32(code))),
            Err(WatchRefusal::InstallHandler(code)) => Err(WatchError::InstallHandler(win32(code))),
        }
    }

    fn reenable_ctrl_c(&self) -> Result<()> {
        self.note(Call::ReenableCtrlC);
        self.answers.reenable_ctrl_c.map_err(win32)
    }

    fn holds(&self, pid: u32) -> std::io::Result<bool> {
        self.note(Call::Holds(pid));
        self.answers.holds.map_err(std::io::Error::from_raw_os_error)
    }

    fn generate(&self, event: CtrlEvent) -> Result<()> {
        self.note(Call::Generate(event));
        self.answers.generate.map_err(win32)
    }
}

/// The watch of a [`FakeConsole`]: its answers, and its calls in the same list.
struct FakeWatch<'c>(&'c FakeConsole);

impl Watched for FakeWatch<'_> {
    fn forget_own_copy(&self) -> Result<()> {
        self.0.note(Call::ForgetOwnCopy);
        self.0.answers.forget_own_copy.map_err(win32)
    }

    fn closing(&self) -> bool {
        self.0.note(Call::Closing);
        self.0.answers.closing
    }

    fn wait(&self) -> WaitOutcome {
        self.0.note(Call::Wait);
        match self.0.answers.wait {
            Waited::OwnCopy => WaitOutcome::OwnCopy,
            Waited::ConsoleClosed => WaitOutcome::ConsoleClosed,
            Waited::Failed(code) => WaitOutcome::Failed(std::io::Error::from_raw_os_error(code)),
            Waited::Unexpected(value) => WaitOutcome::Unexpected(WAIT_EVENT(value)),
        }
    }
}
