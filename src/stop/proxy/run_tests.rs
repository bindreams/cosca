//! The proxy's sequence, over a console of stated answers and against real consoles.
//!
//! The tests of the `CTRL_PROXY` group start the proxy for real: this test binary started as the proxy
//! (its `main` calls `init_helpers` first), as cosca starts it, `detached()` with null stdio. A
//! wrong proxy sends Ctrl+C or Ctrl+Break to every process on the console it attached to, so those
//! tests run on CI, and a host runs them only after consenting
//! (`COSCA_TEST_CTRL_PROXY_CONSENT=1`) or turns them off (`COSCA_TEST_CTRL_PROXY=0`).
//!
//! Each asserts the proxy's answer before it reads anything from its target, so a proxy that ANSWERS
//! wrongly fails by assertion; the `Mutant:` line of a test names only mutants its assertions catch.
//! A proxy that never answers, because its `generate` or `reenable_ctrl_c` does nothing, is caught by those
//! calls' own tests in `console_tests.rs`.
//! Targets are the `test_child::ctrl_break` members: a member's ack says which event reached its handler.

use std::io::Read as _;
use std::os::windows::io::AsRawHandle as _;

use windows::core::HRESULT;
use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_INVALID_HANDLE, ERROR_INVALID_PARAMETER, E_FAIL};
use windows::Win32::System::Console::{SetConsoleCtrlHandler, STD_ERROR_HANDLE};

use super::{answer_for_failed_attach, run};
use crate::child::spawn::spawn_tests::StdSwap;
use crate::identity::windows_fixture::{deny_every_open_by_pid, drop_se_debug_privilege};
use crate::identity::{HostKernel, ProcessId, Resolved};
use crate::stop::proxy::console::fake::{Answers, Call, FakeConsole, Waited, WatchRefusal};
use crate::stop::proxy::protocol::{Cause, CtrlEvent, ProxyAnswer, ProxyArgs, ProxyExit, Step};
use crate::test_child::ctrl_break::{
    self, assert_acked_event, assert_in_our_console, connect_reporter, kill_release_reap, report_done, spawn_gui_root,
    spawn_member, spawn_uncontained_member, Handler,
};
use crate::test_child::IDENTITY_READ;
use crate::test_groups::{ctrl_proxy, Group};
use crate::ContainMode;

/// The arguments that name `target` by its identity.
fn args_for(target: ProcessId, event: CtrlEvent, caller: u32) -> ProxyArgs {
    ProxyArgs {
        target: target.pid(),
        target_key: target.key().raw(),
        event,
        caller,
    }
}

/// Starts the proxy as a copy of this test binary with `args`, and returns the answer it exits with.
fn ask_proxy_with(args: ProxyArgs) -> ProxyAnswer {
    match ask_proxy_exit_with(args) {
        ProxyExit::Answer(answer) => answer,
        ProxyExit::Cause(cause) => panic!("the proxy failed a step: {cause:?}"),
    }
}

/// [`ask_proxy_with`], with the exit as it is: the answer, or the cause of a failed step.
fn ask_proxy_exit_with(args: ProxyArgs) -> ProxyExit {
    let exe = std::env::current_exe().expect("current_exe");
    let argv = args.to_argv(exe.as_os_str());
    let mut cmd = crate::test_child::command(crate::test_child::Console::Asked);
    cmd.executable(exe)
        .args(argv)
        .env(crate::role::HELPER_ENV, crate::role::CTRL_PROXY);
    // As cosca starts it: no console of its own, so that it can attach to one.
    cmd.detached();
    cmd.stdin(crate::Stdio::null()).expect("null stdin");
    cmd.stdout(crate::Stdio::null()).expect("null stdout");
    cmd.stderr(crate::Stdio::null()).expect("null stderr");
    crate::test_reexec::scrub_env(|var| _ = cmd.env_remove(var));
    let child = cmd.spawn().expect("start the proxy");
    let status = child.wait().expect("wait for the proxy");
    let code = status
        .code()
        .unwrap_or_else(|| panic!("the proxy ended without a code: {status:?}"));
    ProxyExit::from_code(code)
        .unwrap_or_else(|| panic!("the proxy's exit code {code:#x} is not an exit of its protocol"))
}

/// Asks the proxy to send `event` to `child`'s console, on behalf of this process.
fn ask_proxy(child: &crate::Child, event: CtrlEvent) -> ProxyAnswer {
    ask_proxy_with(args_for(child.id().expect(IDENTITY_READ), event, std::process::id()))
}

/// Mutant: an error code is mapped to another row, or the rows are collapsed. Not in the group: it
/// sends nothing.
#[skuld::test]
fn a_failed_attach_is_answered_by_its_error() {
    let win32 = |code: u32| HRESULT::from_win32(code);
    assert_eq!(
        answer_for_failed_attach(win32(ERROR_INVALID_HANDLE.0)),
        Some(ProxyAnswer::TargetHasNoConsole)
    );
    assert_eq!(
        answer_for_failed_attach(win32(ERROR_ACCESS_DENIED.0)),
        Some(ProxyAnswer::AttachDenied)
    );
    assert_eq!(
        answer_for_failed_attach(win32(ERROR_INVALID_PARAMETER.0)),
        Some(ProxyAnswer::TargetGone)
    );
    // Any other refusal has no answer, and fails a step: not ERROR_NOT_ENOUGH_MEMORY (8), and not an
    // HRESULT of another facility.
    for code in [HRESULT::from_win32(8), HRESULT(0x8000_4005_u32 as i32)] {
        assert_eq!(answer_for_failed_attach(code), None, "{code:?}");
    }
}

/// The cause of a failed Win32 call holds the call's Win32 code, and none for an HRESULT that is no Win32 code.
/// Mutant: the raw HRESULT is passed on (the code 5 is lost: `0x80070005` is outside 16 bits). Not in the
/// group: it sends nothing.
#[skuld::test]
fn a_failed_call_carries_its_win32_code() {
    let win32 = windows::core::Error::from(HRESULT::from_win32(ERROR_ACCESS_DENIED.0));
    assert_eq!(
        super::failed(Step::Generate, "a call", win32),
        Cause::new(Step::Generate, Some(5))
    );
    let other = windows::core::Error::from(E_FAIL);
    let cause = super::failed(Step::Generate, "a call", other);
    assert_eq!(cause, Cause::new(Step::Generate, None));
    assert_eq!(cause.os_code, None);
}

// The sequence, over stated answers -----

/// A pid the arguments name as the caller's, which no test asks the OS about.
const CALLER: u32 = 4242;

/// A Win32 code that no answer of the proxy reads (`ERROR_NOT_ENOUGH_MEMORY`).
const NO_MEMORY: u32 = 8;

/// The answers under which the proxy sends the event: it has no console of its own, and nothing is refused.
const SENDS: Answers = Answers {
    free: [Err(ERROR_INVALID_HANDLE.0), Ok(())],
    attach: Ok(()),
    watch: Ok(()),
    reenable_ctrl_c: Ok(()),
    holds: Ok(false),
    forget_own_copy: Ok(()),
    closing: false,
    generate: Ok(()),
    wait: Waited::OwnCopy,
};

/// Runs the sequence over `answers`, for this process as the target: its exit, and the calls it made.
fn run_over(answers: Answers, event: CtrlEvent) -> (ProxyExit, Vec<Call>) {
    let console = FakeConsole::new(answers);
    let exit = run(&console, &args_for(ProcessId::current(), event, CALLER));
    (exit, console.calls())
}

/// Pid 0 names no process, so it is a target that is gone, and the console is not touched.
///
/// Mutant: the refused pid is answered as a failed step.
#[skuld::test]
fn a_target_of_pid_0_is_gone() {
    let console = FakeConsole::new(SENDS);
    let args = ProxyArgs {
        target: 0,
        ..args_for(ProcessId::current(), CtrlEvent::CtrlC, CALLER)
    };
    assert_eq!(run(&console, &args), ProxyAnswer::TargetGone.into());
    assert_eq!(console.calls(), []);
}

/// The calls of a Ctrl+C that is sent, the longest sequence.
fn ctrl_c_calls() -> Vec<Call> {
    vec![
        Call::Free,
        Call::Attach(std::process::id()),
        Call::Watch(CtrlEvent::CtrlC),
        Call::ReenableCtrlC,
        Call::Holds(CALLER),
        Call::ForgetOwnCopy,
        Call::Closing,
        Call::Generate(CtrlEvent::CtrlC),
        Call::Wait,
        Call::Free,
    ]
}

/// Asserts that a Ctrl+C over `answers` ends in `exit` with `last` as its last call on the console, which the
/// proxy then leaves.
fn assert_ends_at(answers: Answers, last: Call, exit: impl Into<ProxyExit>) {
    let mut calls = ctrl_c_calls();
    let end = calls
        .iter()
        .position(|call| *call == last)
        .expect("a call of the sequence");
    calls.truncate(end + 1);
    calls.push(Call::Free);
    assert_eq!(run_over(answers, CtrlEvent::CtrlC), (exit.into(), calls), "{answers:?}");
}

/// Mutants: the generate is dropped, or made before the routine is installed; Ctrl+C is not re-enabled; the
/// own copy is not forgotten before the generate; the answer is not waited for; the console is not left.
#[skuld::test]
fn a_sent_ctrl_c_makes_every_call_in_order() {
    assert_eq!(
        run_over(SENDS, CtrlEvent::CtrlC),
        (ProxyAnswer::Sent.into(), ctrl_c_calls())
    );
}

/// Mutant: Ctrl+C is re-enabled, or sent, for Ctrl+Break.
#[skuld::test]
fn a_sent_ctrl_break_does_not_touch_ctrl_c() {
    let calls = vec![
        Call::Free,
        Call::Attach(std::process::id()),
        Call::Watch(CtrlEvent::CtrlBreak),
        Call::Holds(CALLER),
        Call::ForgetOwnCopy,
        Call::Closing,
        Call::Generate(CtrlEvent::CtrlBreak),
        Call::Wait,
        Call::Free,
    ];
    assert_eq!(run_over(SENDS, CtrlEvent::CtrlBreak), (ProxyAnswer::Sent.into(), calls));
}

/// A proxy that was started with a console leaves it and goes on. A console it cannot leave after the answer
/// changes no answer.
///
/// Mutant: only a proxy with no console goes on.
#[skuld::test]
fn leaving_a_console_changes_no_answer() {
    for free in [[Ok(()), Ok(())], [Ok(()), Err(NO_MEMORY)]] {
        assert_eq!(
            run_over(Answers { free, ..SENDS }, CtrlEvent::CtrlC),
            (ProxyAnswer::Sent.into(), ctrl_c_calls()),
            "{free:?}"
        );
    }
}

/// A console the proxy cannot leave refuses every attach, so none is tried.
///
/// Mutant: any failure of the first `FreeConsole` is taken for "no console".
#[skuld::test]
fn a_console_that_cannot_be_left_ends_the_sequence_before_the_attach() {
    let answers = Answers {
        free: [Err(NO_MEMORY), Ok(())],
        ..SENDS
    };
    assert_eq!(
        run_over(answers, CtrlEvent::CtrlC),
        (
            Cause::new(Step::FreeConsole, Some(NO_MEMORY as i32)).into(),
            vec![Call::Free]
        )
    );
}

/// A refused attach is answered, or fails its step, and nothing more is called: there is no console to leave.
///
/// Mutant: the sequence goes on, or leaves a console it never attached to.
#[skuld::test]
fn a_refused_attach_ends_the_sequence() {
    let rows: [(u32, ProxyExit); 4] = [
        (ERROR_INVALID_HANDLE.0, ProxyAnswer::TargetHasNoConsole.into()),
        (ERROR_ACCESS_DENIED.0, ProxyAnswer::AttachDenied.into()),
        (ERROR_INVALID_PARAMETER.0, ProxyAnswer::TargetGone.into()),
        (
            NO_MEMORY,
            Cause::new(Step::AttachConsole, Some(NO_MEMORY as i32)).into(),
        ),
    ];
    for (code, exit) in rows {
        let answers = Answers {
            attach: Err(code),
            ..SENDS
        };
        assert_eq!(
            run_over(answers, CtrlEvent::CtrlC),
            (exit, vec![Call::Free, Call::Attach(std::process::id())]),
            "attach refused with {code}"
        );
    }
}

/// Each call that fails before the event is out ends the sequence there, with its own step and code, so
/// nothing is generated.
///
/// Mutants: a failure is ignored; one step's failure is told as another's.
#[skuld::test]
fn a_failed_call_ends_the_sequence_with_its_step_and_code() {
    let no_memory = |step| Cause::new(step, Some(NO_MEMORY as i32));
    let watch = Call::Watch(CtrlEvent::CtrlC);
    let rows = [
        (
            Answers {
                watch: Err(WatchRefusal::CreateEvent(NO_MEMORY)),
                ..SENDS
            },
            watch,
            Step::CreateEvent,
        ),
        (
            Answers {
                watch: Err(WatchRefusal::InstallHandler(NO_MEMORY)),
                ..SENDS
            },
            watch,
            Step::InstallHandler,
        ),
        (
            Answers {
                reenable_ctrl_c: Err(NO_MEMORY),
                ..SENDS
            },
            Call::ReenableCtrlC,
            Step::ReenableCtrlC,
        ),
        (
            Answers {
                holds: Err(NO_MEMORY as i32),
                ..SENDS
            },
            Call::Holds(CALLER),
            Step::ConsoleProcessList,
        ),
        (
            Answers {
                forget_own_copy: Err(NO_MEMORY),
                ..SENDS
            },
            Call::ForgetOwnCopy,
            Step::ResetEvent,
        ),
        (
            Answers {
                generate: Err(NO_MEMORY),
                ..SENDS
            },
            Call::Generate(CtrlEvent::CtrlC),
            Step::Generate,
        ),
    ];
    for (answers, last, step) in rows {
        assert_ends_at(answers, last, no_memory(step));
    }
}

/// Mutant: the caller-console check is missing, or made after the generate.
#[skuld::test]
fn nothing_is_generated_on_the_callers_console() {
    let answers = Answers {
        holds: Ok(true),
        ..SENDS
    };
    assert_ends_at(answers, Call::Holds(CALLER), ProxyAnswer::ConsoleIsCallers);
}

/// Mutant: the closing check is missing, or made after the generate.
#[skuld::test]
fn nothing_is_generated_on_a_console_seen_closing() {
    let answers = Answers { closing: true, ..SENDS };
    assert_ends_at(answers, Call::Closing, Cause::new(Step::ConsoleClosing, None));
}

/// The event was generated, and the console closed before the proxy saw its own copy. Mutant: the close is
/// answered `Sent`, or as a close before the generate.
#[skuld::test]
fn a_console_that_closes_during_the_wait_is_unconfirmed() {
    let answers = Answers {
        wait: Waited::ConsoleClosed,
        ..SENDS
    };
    assert_ends_at(answers, Call::Wait, ProxyAnswer::Unconfirmed);
}

/// Mutant: the failure answers `Unconfirmed`, or the code is lost.
#[skuld::test]
fn a_failed_wait_exits_with_its_step_and_code() {
    let code = ERROR_INVALID_HANDLE.0 as i32;
    let answers = Answers {
        wait: Waited::Failed(code),
        ..SENDS
    };
    assert_ends_at(answers, Call::Wait, Cause::new(Step::WaitForOwnCopy, Some(code)));
}

/// A wait that returns a value it has no meaning for is told apart from a failed one: the line on standard error
/// names the value, and the cause has no code.
///
/// Mutant: the value is told as a failure of the wait.
#[skuld::test]
fn an_unexpected_wait_result_is_told_by_its_value() {
    let Some(done) = crate::test_own_process::own_process(
        crate::test_own_process::test_path!(an_unexpected_wait_result_is_told_by_its_value),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let answers = Answers {
        wait: Waited::Unexpected(0x102),
        ..SENDS
    };
    let (mut told, stderr) = std::io::pipe().expect("make a pipe");
    let swap = StdSwap::new(&done, STD_ERROR_HANDLE);
    swap.set(stderr.as_raw_handle());
    let (exit, _) = run_over(answers, CtrlEvent::CtrlC);
    drop((swap, stderr));

    let mut line = String::new();
    told.read_to_string(&mut line).expect("read what the proxy wrote");
    assert_eq!(
        line,
        "cosca-ctrl-proxy: started with __COSCA_HELPER=ctrl-proxy: \
         WaitForMultipleObjects returned WAIT_EVENT(258)\n"
    );
    assert_eq!(exit, Cause::new(Step::WaitForOwnCopy, None).into());
}

/// Mutant: the console is touched before the target is known to be the process the caller named.
#[skuld::test]
fn a_target_that_is_gone_ends_the_sequence_before_any_console_call() {
    let gone = ProcessId::current().with_other_value();
    let console = FakeConsole::new(SENDS);
    let exit = run(&console, &args_for(gone, CtrlEvent::CtrlBreak, CALLER));
    assert_eq!((exit, console.calls()), (ProxyAnswer::TargetGone.into(), vec![]));
}

// Real consoles -----

/// Ctrl+Break to a contained child with a console of its own, which no group of the caller's
/// reaches. Mutant: the proxy sends Ctrl+C for Ctrl+Break (the ack is `C`), or answers other than
/// `Sent`.
#[skuld::test]
fn the_proxy_delivers_ctrl_break_to_a_contained_no_window_child(#[fixture(ctrl_proxy)] _group: &Group) {
    let (child, mut sock, _) = spawn_member(Handler::AckEvent, None, ContainMode::Strongest, |cmd| {
        _ = cmd.no_window()
    });
    assert_eq!(ask_proxy(&child, CtrlEvent::CtrlBreak), ProxyAnswer::Sent);
    assert_acked_event(&mut sock, "the member", CtrlEvent::CtrlBreak);
    kill_release_reap(&child, sock, false);
}

/// Ctrl+C to a child that was not created in a process group, with a console of its own. Mutant: the
/// proxy sends Ctrl+Break for Ctrl+C (the ack is `B`), or answers other than `Sent`.
#[skuld::test]
fn the_proxy_delivers_ctrl_c_to_an_uncontained_no_window_child(#[fixture(ctrl_proxy)] _group: &Group) {
    let (child, mut sock) = spawn_uncontained_member(Handler::AckEvent, |cmd| _ = cmd.no_window());
    assert_eq!(ask_proxy(&child, CtrlEvent::CtrlC), ProxyAnswer::Sent);
    assert_acked_event(&mut sock, "the member", CtrlEvent::CtrlC);
    kill_release_reap(&child, sock, false);
}

/// A proxy that inherits "Ctrl+C is ignored" still sees its own Ctrl+C, because it re-enables it, and
/// so sends it and answers `Sent`. The launcher is a reporter that ignores Ctrl+C itself (a process
/// inherits that from its parent), as a supervisor run under such a shell is. Mutant: the proxy
/// answers other than `Sent`, or sends the wrong event (the ack is not `C`). A re-enable that is
/// not made is [`a_sent_ctrl_c_makes_every_call_in_order`]'s to catch, and one that does nothing
/// `console_tests`' `an_ignored_ctrl_c_is_reenabled`'s: here the proxy would wait for a copy that never comes.
#[skuld::test]
fn the_proxy_delivers_ctrl_c_when_it_inherits_ctrl_c_ignored(#[fixture(ctrl_proxy)] _group: &Group) {
    ctrl_break::drive_reporter(IGNORING_LAUNCHER_TEST, IGNORING_LAUNCHER_ADDR_ENV, |cmd| {
        _ = cmd.no_window()
    });
}

/// The fully-qualified libtest path of [`fixture_ignoring_launcher_reporter`].
const IGNORING_LAUNCHER_TEST: &str = "stop::proxy::run::run_tests::fixture_ignoring_launcher_reporter";

/// The environment variable carrying the address the launcher reports to.
const IGNORING_LAUNCHER_ADDR_ENV: &str = "COSCA_FIXTURE_IGNORING_LAUNCHER_ADDR";

/// A launcher that ignores Ctrl+C, so the proxy it starts inherits that, and a target with a console
/// of its own that does not ignore it.
#[skuld::test]
fn fixture_ignoring_launcher_reporter() {
    let Some(mut report) = connect_reporter(IGNORING_LAUNCHER_ADDR_ENV) else {
        return;
    };
    // SAFETY: a null routine with `true` makes this process ignore Ctrl+C; no preconditions.
    unsafe { SetConsoleCtrlHandler(None, true) }.expect("ignore Ctrl+C");
    let (child, mut sock) = spawn_uncontained_member(Handler::AckEvent, |cmd| _ = cmd.no_window());
    assert_eq!(ask_proxy(&child, CtrlEvent::CtrlC), ProxyAnswer::Sent);
    assert_acked_event(&mut sock, "the member", CtrlEvent::CtrlC);
    kill_release_reap(&child, sock, false);
    report_done(&mut report);
}

/// The fully-qualified libtest path of [`fixture_callers_console_reporter`].
pub(crate) const REPORTER_TEST: &str = "stop::proxy::run::run_tests::fixture_callers_console_reporter";

/// The environment variable carrying the address the reporter reports to.
pub(crate) const ADDR_ENV: &str = "COSCA_FIXTURE_CALLERS_CONSOLE_ADDR";

/// A caller with a console of its own (it is started `no_window()`) and a child on that console, the
/// proxy being started on the caller's behalf: nothing is sent, so the member's ack is not read.
#[skuld::test]
fn fixture_callers_console_reporter() {
    let Some(mut report) = connect_reporter(ADDR_ENV) else {
        return;
    };
    let (child, sock) = spawn_uncontained_member(Handler::AckEvent, |_| {});
    // The member has no flags: it is on this process's console, which is what makes the answer below
    // about the caller and not about a console that merely looks alike.
    assert_in_our_console(child.pid(), "the member");
    assert_eq!(ask_proxy(&child, CtrlEvent::CtrlBreak), ProxyAnswer::ConsoleIsCallers);
    kill_release_reap(&child, sock, false);
    report_done(&mut report);
}

/// Mutant: the caller-console check is missing, so the proxy answers `Sent` and the event goes to the
/// caller's own console and every process on it, the caller included (the reporter's answer
/// assertion fails, or the event ends it before it reports and the driver reads no report). The
/// caller is a re-exec of this binary with a console of its own, never this test process.
#[skuld::test]
fn the_proxy_refuses_a_child_on_the_callers_console(#[fixture(ctrl_proxy)] _group: &Group) {
    ctrl_break::drive_reporter(REPORTER_TEST, ADDR_ENV, |cmd| _ = cmd.no_window());
}

/// A GUI-subsystem image has no console, whatever its creation flags. Mutant: a failed attach is
/// answered with another row.
#[skuld::test]
fn a_gui_child_has_no_console_to_attach(#[fixture(ctrl_proxy)] _group: &Group) {
    let (child, sock) = spawn_gui_root(|cmd| _ = cmd.no_window());
    assert_eq!(ask_proxy(&child, CtrlEvent::CtrlBreak), ProxyAnswer::TargetHasNoConsole);
    kill_release_reap(&child, sock, false);
}

/// A console image started `detached()` has no console. Mutant: as for the GUI image.
#[skuld::test]
fn a_detached_child_has_no_console_to_attach(#[fixture(ctrl_proxy)] _group: &Group) {
    let (child, sock, _) = spawn_member(Handler::Ack, None, ContainMode::Strongest, |cmd| _ = cmd.detached());
    assert_eq!(ask_proxy(&child, CtrlEvent::CtrlBreak), ProxyAnswer::TargetHasNoConsole);
    kill_release_reap(&child, sock, false);
}

/// An exited process whose handle is still held refuses the attach, differently from a process with
/// no console. Mutant: the refusal is answered `TargetHasNoConsole`, or the proxy takes the exited
/// process for gone.
#[skuld::test]
fn an_exited_child_whose_handle_is_held_is_refused_the_attach(#[fixture(ctrl_proxy)] _group: &Group) {
    let (child, sock, _) = spawn_member(Handler::Default, None, ContainMode::Strongest, |cmd| {
        _ = cmd.no_window()
    });
    child.kill().expect("kill");
    drop(sock);
    // The handle `child` holds keeps the pid from being reused while the proxy runs.
    child.wait().expect("the member's exit");
    assert_eq!(ask_proxy(&child, CtrlEvent::CtrlBreak), ProxyAnswer::AttachDenied);
}

/// A pid that another process holds now is not the target the caller named: the proxy answers
/// before it attaches. The member is live with a console of its own, and a break sent to it would end
/// it. Mutant: the proxy attaches by the bare pid (the answer is `Sent`).
#[skuld::test]
fn a_pid_held_by_another_process_is_gone(#[fixture(ctrl_proxy)] _group: &Group) {
    let (child, sock, _) = spawn_member(Handler::Default, None, ContainMode::Strongest, |cmd| {
        _ = cmd.no_window()
    });
    let other_holder = child.id().expect(IDENTITY_READ).with_other_value();
    assert_eq!(
        ask_proxy_with(args_for(other_holder, CtrlEvent::CtrlBreak, std::process::id())),
        ProxyAnswer::TargetGone
    );
    kill_release_reap(&child, sock, false);
}

/// `AttachConsole` takes `u32::MAX` for "the parent's console", not for a pid: no process has it, so
/// the proxy answers before it attaches. Mutant: the proxy answers a bad pid with another row.
#[skuld::test]
fn a_pid_no_process_has_is_gone(#[fixture(ctrl_proxy)] _group: &Group) {
    let args = ProxyArgs {
        target: u32::MAX,
        target_key: 0,
        event: CtrlEvent::CtrlBreak,
        caller: std::process::id(),
    };
    assert_eq!(ask_proxy_with(args), ProxyAnswer::TargetGone);
}

/// A target that refuses every open by pid exists but cannot be checked, so the proxy answers before
/// it attaches, and nothing is read from it. The target is live with a console of its own, and a break
/// sent to it would be acked. Mutant: the refusal is answered as another row (`TargetGone`), or the
/// proxy goes on without the check (the answer is `Sent`), or answers with no step or with the code of
/// another failure.
#[skuld::test]
fn a_target_that_refuses_every_open_by_pid_is_unreadable(#[fixture(ctrl_proxy)] _group: &Group) {
    let Some(done) = crate::test_own_process::own_process(
        crate::test_own_process::test_path!(a_target_that_refuses_every_open_by_pid_is_unreadable),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    // The proxy this process starts inherits its token: without `SeDebugPrivilege` it is refused too.
    drop_se_debug_privilege(&done);
    let (child, sock) = spawn_uncontained_member(Handler::Ack, |cmd| _ = cmd.no_window());
    let target = child.id().expect(IDENTITY_READ);
    deny_every_open_by_pid(child.pid());
    let (by_pid, _) = ProcessId::of_with(&HostKernel, child.pid());
    assert!(
        matches!(by_pid, Resolved::Unknown),
        "precondition: no open of the member by pid is granted: {by_pid:?}"
    );
    // The open the proxy makes fails the same way here, with a Win32 code the proxy must carry.
    let refused = crate::process::Process::open(target).expect_err("the open is refused");
    let code = crate::error::first_os_code(&refused).expect("the refused open has a Win32 code");
    let expected = Cause::new(Step::OpenTarget, Some(code));
    assert!(
        expected.os_code.is_some(),
        "the code {code} must travel: it is outside 1 to 0xFFFF"
    );
    assert_eq!(
        ask_proxy_exit_with(args_for(target, CtrlEvent::CtrlBreak, std::process::id())),
        ProxyExit::Cause(expected)
    );
    kill_release_reap(&child, sock, false);
}
