//! The console-event proxy: a role of the host program (`cosca::init_helpers()`) or of the
//! `cosca-ctrl-proxy` executable, which a caller starts with the environment variable
//! [`HELPER_ENV`](crate::role::HELPER_ENV) set to `ctrl-proxy`. It attaches to a child's console, sends
//! Ctrl+C or Ctrl+Break to that whole console, and answers by exit code.
//!
//! [`protocol`] is the argv a caller starts it with and the exit codes it answers with; [`run`] is
//! its own sequence, over the console calls of [`console`]; the rest of this file is the caller's side
//! (Windows): the program a stop starts ([`CtrlProxy`]), and [`send`], which starts it, waits for its
//! answer and maps the answer to the stop's result. `send` is written once, over the `StopWaits` that start and wait for the proxy: the sync
//! stop blocks, the async stop awaits.

#[cfg(windows)]
pub(crate) mod console;
pub(crate) mod protocol;
#[cfg(windows)]
pub(crate) mod run;

#[cfg(windows)]
use std::num::NonZeroU16;
#[cfg(windows)]
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::sync::Arc;
#[cfg(windows)]
use std::time::Duration;

#[cfg(windows)]
use protocol::{exit_text, Cause, CtrlEvent, ProxyAnswer, ProxyArgs, ProxyExit, Step, VERSION};
#[cfg(windows)]
use windows::Win32::Foundation::{ERROR_GEN_FAILURE, HANDLE};

#[cfg(windows)]
use super::{
    conclude, refuse, root_exit, root_exited, unsupported, ExitUnknown, RootExit, StopTarget, StopWaits,
    ELEVATED_REFUSAL, REMEDIES,
};
#[cfg(windows)]
use crate::containment::{SendAnswer, UnsentKind};
#[cfg(windows)]
use crate::error::Error;
#[cfg(windows)]
use crate::identity::{ProcessId, StartupRead};

/// Which program a stop starts as the console-event proxy
/// ([`stop::send_console_event_via_proxy`](crate::stop::send_console_event_via_proxy)), as
/// [`Command::ctrl_proxy`](crate::Command::ctrl_proxy) sets it.
///
/// The proxy needs no console of its own, and attaches to the child's. It is cosca's own code, started
/// from a program that carries it: the host program, which plays the role when it is started with
/// `__COSCA_HELPER=ctrl-proxy`, or the `cosca-ctrl-proxy` executable.
#[cfg(windows)]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum CtrlProxy {
    /// The file at the host program's path ([`std::env::current_exe`]) when the stop runs, started as the
    /// proxy. The host must have called [`cosca::init_helpers()`](crate::init_helpers) first thing in
    /// `main`: the copy then plays the proxy and exits instead of running the host's own `main`. A host
    /// that has not called `init_helpers` panics in a stop that would start it as the proxy
    /// ([`stop::default`](crate::stop::default#panics)); [`helpers_initialized`](crate::helpers_initialized)
    /// says whether it has called it. So cosca never starts a second copy of a program that would run as
    /// itself, while the file at that path is the one this process was loaded from: a program that replaces
    /// its own image while it runs sets [`Executable`](CtrlProxy::Executable).
    #[default]
    HostExecutable,
    /// This file, which is the `cosca-ctrl-proxy` executable (`cargo install cosca --bin
    /// cosca-ctrl-proxy`) or another program that calls `cosca::init_helpers()` first thing in `main`. The
    /// host program itself needs no call. It is
    /// loaded exactly as written, as [`Command::raw_executable`](crate::Command::raw_executable) does:
    /// no `PATH` search and no `.exe` appended, and a relative path is read against this process's
    /// working directory.
    Executable(PathBuf),
}

/// The warning for a proxy that has not answered after `after`.
#[cfg(windows)]
fn warn_still_waiting(proxy: Option<u32>, child: u32, event: CtrlEvent, after: Duration) {
    log::warn!(
        "the console-event proxy (pid {}) for child {child} has not answered {after:?} after it was started; \
         still waiting for it to send {}",
        proxy.map_or_else(|| "unknown".to_owned(), |pid| pid.to_string()),
        event.name()
    );
}

#[cfg(windows)]
const NO_IDENTITY_REASON: &str = "this child has no identity (Child::id() is None), and the proxy names its \
     target by identity, so that a pid the system has reused is never sent an event: it cannot be named \
     exactly.";

/// The remedy for a program that is no proxy of this cosca's protocol.
#[cfg(windows)]
const SAME_COSCA_PROXY: &str = "Start a proxy built from the same cosca: CtrlProxy::HostExecutable, or the \
     cosca-ctrl-proxy executable that belongs to it.";

/// [`REMEDIES`] for the answer `TargetHasNoConsole`, whose child may be a GUI program, which has windows to
/// ask instead.
#[cfg(windows)]
const NO_CONSOLE_REMEDIES: &str = "Use Child::kill for a hard teardown, stop::send_wm_close for a GUI child that \
     shows a window, or Command::graceful_stop with a stop of your own.";

/// What cosca's read found for the answer `TargetHasNoConsole` when the child had finished starting without a
/// console. A program can still create or attach one later, so this does not say it never will.
#[cfg(windows)]
const NO_CONSOLE_FINISHED: &str = "The child had finished starting without a console (it was created without \
     one, or gave it up), so it has none to attach to now; a program can create or attach one later.";

/// The possible cause of the answers `AttachDenied` and `TargetGone` for a child that has not exited.
#[cfg(windows)]
const ATTACH_DENIED_CAUSE: &str = "The child may still be running, on a console that refused the proxy.";

/// What `send` would do with a target, decided by the facts fixed at the spawn (so not by the child's
/// timing): the one classification both the missing-hook panic and `send`'s refusals read.
#[cfg(windows)]
enum Plan<'a> {
    /// A child a system service created on a UAC consent.
    RefuseElevated,
    /// A child with no identity to name it by.
    RefuseNoIdentity,
    /// Start this program ([`CtrlProxy::HostExecutable`]) as the proxy for the child `ProcessId` names.
    StartHost(ProcessId),
    /// Start the program a command named ([`CtrlProxy::Executable`]).
    StartExecutable(ProcessId, &'a Path),
}

/// Classifies what `send` would do with `target`.
#[cfg(windows)]
fn plan<'a>(target: &'a StopTarget<'_>) -> Plan<'a> {
    if target.child().console.elevated {
        return Plan::RefuseElevated;
    }
    let Some(id) = target.id() else {
        return Plan::RefuseNoIdentity;
    };
    match target.ctrl_proxy() {
        CtrlProxy::HostExecutable => Plan::StartHost(id),
        CtrlProxy::Executable(exe) => Plan::StartExecutable(id, exe),
    }
}

/// Whether `send` starts a proxy for `target` if the child has not exited and the call has time left.
#[cfg(all(windows, feature = "tokio"))]
pub(crate) fn starts_for(target: &StopTarget<'_>) -> bool {
    match plan(target) {
        Plan::StartHost(_) | Plan::StartExecutable(..) => true,
        Plan::RefuseElevated | Plan::RefuseNoIdentity => false,
    }
}

/// Panics when `plan` starts this program as its own proxy and the program never called
/// `init_helpers`: the copy would run as the program. Other plans pass through. `send` calls it before
/// looking at the child.
#[cfg(windows)]
fn require_helpers_initialized(plan: &Plan<'_>, helpers_initialized: bool) {
    if matches!(plan, Plan::StartHost(_)) && !helpers_initialized {
        panic!(
            "CtrlProxy::HostExecutable starts a copy of this program as the console-event proxy, and this \
             program did not call cosca::init_helpers(), so the copy would run as the program itself. Call \
             cosca::init_helpers() first thing in main, or set Command::ctrl_proxy(CtrlProxy::Executable(..)) \
             to the cosca-ctrl-proxy executable."
        );
    }
}

/// The proxy's send, as [`send_console_event_via_proxy`](crate::stop::send_console_event_via_proxy)
/// documents it, for any [`StopWaits`]: the waits are the driver's.
#[cfg(windows)]
pub(crate) async fn send<D: StopWaits>(driver: &D, target: &StopTarget<'_>, event: CtrlEvent) -> Result<(), Error> {
    let plan = plan(target);
    require_helpers_initialized(&plan, crate::helpers_initialized());
    // Here, not at the start of the proxy: the panic follows the route, not the child's timing.
    if matches!(plan, Plan::StartHost(_) | Plan::StartExecutable(..)) {
        crate::child::spawn::assert_spawn_lock_not_held();
    }
    // An exited child is answered before any refusal. A refusal here starts no proxy whose answer `settle_unsent`
    // would settle, so it asks now whether the exit has begun as well.
    let exit = match plan {
        Plan::RefuseElevated | Plan::RefuseNoIdentity => root_exit(driver, target).await,
        Plan::StartHost(_) | Plan::StartExecutable(..) => driver
            .root_exited(Duration::ZERO)
            .await
            .map(|exited| exited.then_some(RootExit::Exited))
            .map_err(ExitUnknown::Look),
    };
    match exit {
        Ok(None) => {}
        Ok(Some(found)) => {
            return conclude(
                target,
                event.name(),
                SendAnswer::RootExited(root_exited(
                    &format!(
                        "{found} when cosca looked (pid {}), and no console-event proxy was started",
                        target.pid()
                    ),
                    PROXY_CANNOT_REACH_OUTLIVERS,
                )),
            )
        }
        Err(ExitUnknown::Look(look_failed)) => {
            return conclude(
                target,
                event.name(),
                SendAnswer::NotSent(look_failed, UnsentKind::NotSent),
            )
        }
        // Only a refusal reads, and it stays the answer: an elevated child's handle may not allow the read.
        Err(ExitUnknown::Read(unread)) => log::debug!(
            "console event to pid {}, which is refused: {}",
            target.pid(),
            crate::error::Report(&unread)
        ),
    }
    let (id, exe): (ProcessId, std::borrow::Cow<'_, Path>) = match plan {
        Plan::RefuseElevated => return Err(refuse(target, ELEVATED_REFUSAL)),
        Plan::RefuseNoIdentity => return Err(refuse(target, format!("{NO_IDENTITY_REASON} {REMEDIES}"))),
        Plan::StartHost(id) => match std::env::current_exe() {
            Ok(exe) => (id, exe.into()),
            Err(e) => return conclude(target, event.name(), exe_unreadable(e)),
        },
        Plan::StartExecutable(id, exe) => (id, exe.into()),
    };
    conclude(target, event.name(), ask(driver, target, event, &id, &exe).await)
}

/// What an exited root's answer says the proxy cannot do for the root's descendants.
#[cfg(windows)]
const PROXY_CANNOT_REACH_OUTLIVERS: &str = "the proxy cannot reach a member of its tree that outlived it";

/// Starts `exe` as the proxy for `event` to the console of the child `id` names, waits for its
/// answer, and returns what it came to.
#[cfg(windows)]
async fn ask<D: StopWaits>(
    driver: &D,
    target: &StopTarget<'_>,
    event: CtrlEvent,
    id: &ProcessId,
    exe: &Path,
) -> SendAnswer {
    let record = match id.to_record() {
        Ok(record) => record,
        Err(e) => return SendAnswer::NotSent(e, UnsentKind::NotSent),
    };
    debug_assert_eq!(record.pid, target.pid(), "the child's identity names the child");
    // A deadline that has passed before the start refuses the call: nothing is started, so nothing was sent.
    // One that passes during the start is not this: the proxy may have sent, and the wait after it is one look.
    if target.deadline_passed() {
        return SendAnswer::NotSent(
            target.timed_out(
                "the call's timeout had run out before the console-event proxy was started; nothing was sent".into(),
                Vec::new(),
            ),
            UnsentKind::NotSent,
        );
    }
    let args = ProxyArgs {
        target: record.pid,
        target_key: record.token,
        event,
        caller: std::process::id(),
    };
    // From the start the proxy may send, and a dropped call never reaches `conclude`: the record says so
    // until `conclude` replaces it.
    target.note_may_have_sent(event.name());
    // The target borrows the child, which holds its process handle: the pid stays this child's until
    // the call returns, whatever the child does.
    let (proxy_pid, mut proxy) = match driver.start_proxy(exe, &args).await {
        Ok(started) => started,
        Err(e) => return start_failed(exe, e),
    };
    // The wait is the driver's; the warning is this body's policy.
    let status = driver
        .wait_proxy(
            &mut proxy,
            crate::wait::teardown_warn::LATE,
            |after| warn_still_waiting(Some(proxy_pid), record.pid, event, after),
            // The OS measures the proxy's wait on the real clock.
            target
                .deadline()
                .and_then(|deadline| deadline.at_on(super::ClockKind::Real)),
        )
        .await;
    // Dropped before the match so a failed wait, and a deadline that ran out, have ended the proxy before
    // the answer returns.
    drop(proxy);
    let status = match status {
        Ok(Some(status)) => status,
        Ok(None) => return SendAnswer::Unknown(timed_out(target, proxy_pid, event)),
        Err(e) => return wait_failed(proxy_pid, event, e),
    };
    let Some(code) = status.code() else {
        return SendAnswer::Unknown(Error::Unassessable {
            detail: format!(
                "the console-event proxy (pid {proxy_pid}) ended without an exit code ({status}), so whether {} \
                 was sent is unknown",
                event.name()
            ),
            source: None,
        });
    };
    if code == crate::role::UNKNOWN_HELPER_ROLE {
        // The helper refused the role cosca named: it never played one, so nothing was sent.
        return SendAnswer::NotSent(
            unsupported(
                format!(
                    "the program started as the console-event proxy ({}) refused the helper role this cosca named \
             (exit {code}): it knows no `{}` role, so nothing was sent. {SAME_COSCA_PROXY}",
                    exe.display(),
                    crate::role::CTRL_PROXY
                ),
                None,
            ),
            UnsentKind::NotSent,
        );
    }
    let Some(exit) = ProxyExit::from_code(code) else {
        return SendAnswer::Unknown(Error::Unassessable {
            detail: format!(
                "the console-event proxy {} (pid {proxy_pid}) exited with code {}, which is no answer of its \
                 protocol, so whether {} was sent is unknown",
                exe.display(),
                exit_text(code),
                event.name()
            ),
            source: None,
        });
    };
    #[cfg(test)]
    crate::containment::windows::observe::record_ctrl_send(crate::containment::windows::observe::CtrlSend::Proxy {
        target: record.pid,
        event,
        exit,
    });
    result_of(driver, target, event, exe, exit).await
}

/// Sets `command` up to start `exe` as the proxy for `args`: told by the environment that it is the
/// proxy, uncontained, with no console of its own (a process attached to one cannot attach to another),
/// and null standard streams.
#[cfg(windows)]
pub(crate) fn configure_start(command: &mut crate::Command, exe: &Path, args: &ProxyArgs) -> Result<(), Error> {
    command
        .raw_executable(exe)
        .args(args.to_argv(exe.as_os_str()))
        .env(crate::role::HELPER_ENV, crate::role::CTRL_PROXY);
    command.detached();
    command
        .stdin(crate::Stdio::null())?
        .stdout(crate::Stdio::null())?
        .stderr(crate::Stdio::null())?;
    Ok(())
}

/// This program's own path cannot be read, to start it as the proxy.
#[cfg(windows)]
fn exe_unreadable(e: std::io::Error) -> SendAnswer {
    SendAnswer::NotSent(
        Error::Io(crate::error::io_context(
            "nothing was sent: this program's own path cannot be read, to start it as the proxy",
            e,
        )),
        UnsentKind::NotSent,
    )
}

/// The proxy could not be started, as `e` says. A proxy that may have started may have sent, so its error
/// keeps that meaning.
#[cfg(windows)]
fn start_failed(exe: &Path, e: Error) -> SendAnswer {
    match e {
        may_have_started @ Error::MayHaveStarted { .. } => SendAnswer::Unknown(may_have_started),
        not_started => SendAnswer::NotSent(
            not_started.in_step(&format!(
                "nothing was sent: the console-event proxy {} could not be started",
                exe.display()
            )),
            UnsentKind::NotSent,
        ),
    }
}

/// The wait for the proxy `proxy_pid` failed, as `e` says. The proxy's [`Child`](crate::Child) is dropped
/// with the failure, which kills it.
#[cfg(windows)]
fn wait_failed(proxy_pid: u32, event: CtrlEvent, e: Error) -> SendAnswer {
    SendAnswer::Unknown(Error::Unassessable {
        detail: format!(
            "the wait for the console-event proxy (pid {proxy_pid}) failed, so whether {} was sent is \
             unknown; cosca ended the proxy when the wait failed",
            event.name()
        ),
        source: Some(Arc::new(e)),
    })
}

/// The proxy `proxy_pid` had not answered when the call's deadline passed.
#[cfg(windows)]
fn timed_out(target: &StopTarget<'_>, proxy_pid: u32, event: CtrlEvent) -> Error {
    target.timed_out(
        format!(
            "the console-event proxy (pid {proxy_pid}) did not answer within the call's timeout; cosca ended it, \
             so whether {} was sent is unknown",
            event.name()
        ),
        Vec::new(),
    )
}

/// The error of a proxy that sent nothing because a step failed. See [`send_console_event_via_proxy`](crate::stop::send_console_event_via_proxy) for its text, kind
/// and source.
#[cfg(windows)]
fn failed_step(cause: Cause, sent: &str) -> std::io::Error {
    let text = format!(
        "nothing was sent: the console-event proxy failed a step (exit {}), so no {sent} was sent; it \
         failed at {}{}",
        exit_text(cause.code()),
        cause.step.name(),
        cause.no_code_clause()
    );
    crate::error::io_context_or_other(text, cause.os_error())
}

/// The answer for a proxy whose wait for its own copy failed after it generated the event: as for
/// `Unconfirmed`, whether the child received it is unknown, and the failed wait's Win32 code is the
/// `source()`.
#[cfg(windows)]
fn wait_after_generate_failed(cause: Cause, sent: &str) -> SendAnswer {
    debug_assert_eq!(cause.step, Step::WaitForOwnCopy);
    SendAnswer::Unknown(Error::Unassessable {
        detail: format!(
            "the console-event proxy generated the {sent} and failed at {} (exit {}) before it saw its own \
             copy of it{}, so whether the child received it is unknown",
            cause.step.name(),
            exit_text(cause.code()),
            cause.no_code_clause()
        ),
        source: cause.os_error().map(Error::io_cause),
    })
}

/// The proxy's attach was refused as a child on the caller's console refuses it before its console setup is
/// done: the step `AttachConsole`, with Win32 error 31 (`ERROR_GEN_FAILURE`).
#[cfg(windows)]
fn attach_failed_in_setup(cause: Cause) -> bool {
    cause.step == Step::AttachConsole && cause.os_code.map(NonZeroU16::get) == Some(ERROR_GEN_FAILURE.0 as u16)
}

/// One read of the child's start-up state through the process handle this call holds.
#[cfg(windows)]
fn read_start(target: &StopTarget<'_>) -> std::io::Result<StartupRead> {
    let child = target.child();
    child.proc.kernel().start_state(HANDLE(child.process_handle()))
}

/// The answer for a child that had not set its console up when the proxy asked: nothing was sent, and the
/// caller may ask again. `saw` is what the proxy saw.
#[cfg(windows)]
fn not_yet(target: &StopTarget<'_>, saw: &str) -> SendAnswer {
    SendAnswer::NotSent(
        unsupported(
            format!(
                "{saw}, and the child (pid {}) had not set its console up when the console-event proxy asked, so \
                 nothing was sent. Asking again can succeed.",
                target.pid()
            ),
            None,
        ),
        UnsentKind::NotYet,
    )
}

/// The answer when the read of the child failed: cosca cannot tell whether the child had finished starting,
/// so nothing was sent and the failed read is the cause. `saw` is what the proxy saw.
#[cfg(windows)]
fn start_unread(saw: &str, read: std::io::Error) -> SendAnswer {
    SendAnswer::NotSent(
        unsupported(
            format!(
                "{saw}, and cosca could not tell whether the child had finished starting (reading its start-up \
             state failed), so nothing was sent. {NO_CONSOLE_REMEDIES}"
            ),
            Some(Error::io_cause(read)),
        ),
        UnsentKind::NotSent,
    )
}

/// Whether `exit` says that nothing was sent for a reason the child's own exit can be behind. The other answers
/// that sent nothing are about the caller's console or the program started as the proxy.
#[cfg(windows)]
fn exit_can_be_behind(exit: ProxyExit) -> bool {
    match exit {
        ProxyExit::Cause(cause) => !cause.step.event_generated(),
        ProxyExit::Answer(answer) => match answer {
            ProxyAnswer::TargetGone | ProxyAnswer::TargetHasNoConsole | ProxyAnswer::AttachDenied => true,
            ProxyAnswer::Sent
            | ProxyAnswer::Usage
            | ProxyAnswer::VersionMismatch
            | ProxyAnswer::ConsoleIsCallers
            | ProxyAnswer::Unconfirmed
            | ProxyAnswer::NoProxyHere => false,
        },
    }
}

/// Settles an `exit` that sent nothing ([`exit_can_be_behind`]) by the child's own exit: the answer for a child
/// that had exited, or whose exit had begun ([`root_exit`]), else `unsent`. A look or a read that fails is the
/// answer.
#[cfg(windows)]
async fn settle_unsent<D: StopWaits>(
    driver: &D,
    target: &StopTarget<'_>,
    exit: ProxyExit,
    unsent: SendAnswer,
) -> SendAnswer {
    let found = match root_exit(driver, target).await {
        Ok(Some(found)) => found,
        Ok(None) => return unsent,
        Err(ExitUnknown::Look(failed) | ExitUnknown::Read(failed)) => {
            return SendAnswer::NotSent(failed, UnsentKind::NotSent)
        }
    };
    let what = match exit {
        ProxyExit::Answer(answer) => format!("answered {answer:?}"),
        ProxyExit::Cause(cause) => format!(
            "failed at {}{}",
            cause.step.name(),
            cause
                .os_code
                .map_or_else(String::new, |code| format!(" with Win32 error {code}"))
        ),
    };
    SendAnswer::RootExited(root_exited(
        &format!(
            "the console-event proxy for the child (pid {}) {what} (exit {}), and {found} when cosca looked",
            target.pid(),
            exit_text(exit.code())
        ),
        PROXY_CANNOT_REACH_OUTLIVERS,
    ))
}

/// What the proxy's `exit` came to as the stop's send.
#[cfg(windows)]
async fn result_of<D: StopWaits>(
    driver: &D,
    target: &StopTarget<'_>,
    event: CtrlEvent,
    exe: &Path,
    exit: ProxyExit,
) -> SendAnswer {
    // Reads the child's start-up state where the answer needs it. The look and the exit read come after it: an
    // exit that began during the read is then seen.
    let answer = answer_to(target, event, exe, exit);
    if exit_can_be_behind(exit) {
        settle_unsent(driver, target, exit, answer).await
    } else {
        answer
    }
}

/// What the proxy's `exit` says of the send, for a child that has not exited.
#[cfg(windows)]
fn answer_to(target: &StopTarget<'_>, event: CtrlEvent, exe: &Path, exit: ProxyExit) -> SendAnswer {
    let sent = event.name();
    let answer = match exit {
        ProxyExit::Answer(answer) => answer,
        ProxyExit::Cause(cause) if attach_failed_in_setup(cause) => {
            let saw = format!(
                "the console-event proxy's AttachConsole to the child's console failed with Win32 error {} (exit {})",
                ERROR_GEN_FAILURE.0,
                exit_text(exit.code())
            );
            let failed = || SendAnswer::NotSent(Error::Io(failed_step(cause, sent)), UnsentKind::NotSent);
            return match read_start(target) {
                Ok(read) if read.finished_without_console() => failed(),
                Ok(_) => not_yet(target, &saw),
                Err(read) => {
                    log::debug!(
                        "console-event proxy for pid {}: reading the child's start-up state failed: {read}",
                        target.pid()
                    );
                    failed()
                }
            };
        }
        ProxyExit::Cause(cause) if cause.step.event_generated() => return wait_after_generate_failed(cause, sent),
        ProxyExit::Cause(cause) => {
            return SendAnswer::NotSent(Error::Io(failed_step(cause, sent)), UnsentKind::NotSent)
        }
    };
    let code = answer.code();
    let not_sent = |error: Error| SendAnswer::NotSent(error, UnsentKind::NotSent);
    match answer {
        ProxyAnswer::Sent => SendAnswer::Sent(Ok(())),
        ProxyAnswer::TargetGone | ProxyAnswer::AttachDenied | ProxyAnswer::TargetHasNoConsole => {
            let saw = format!(
                "the console-event proxy's attach to the child's console did not succeed (answer {answer:?}, exit \
                 {code})"
            );
            let attach_refused = |looked: &str, cause: &str, remedies: &str| {
                SendAnswer::NotSent(
                    unsupported(format!("{saw}{looked}, so nothing was sent. {cause} {remedies}"), None),
                    UnsentKind::NotSent,
                )
            };
            match answer {
                ProxyAnswer::TargetHasNoConsole => match read_start(target) {
                    Ok(read) if read.finished_without_console() => {
                        attach_refused("", NO_CONSOLE_FINISHED, NO_CONSOLE_REMEDIES)
                    }
                    Ok(_) => not_yet(target, &saw),
                    Err(read) => {
                        log::debug!(
                            "console-event proxy for pid {}: reading the child's start-up state failed: {read}",
                            target.pid()
                        );
                        start_unread(&saw, read)
                    }
                },
                // Given only once the look has found the child running.
                _ => attach_refused(
                    ", and the child had not exited when cosca looked",
                    ATTACH_DENIED_CAUSE,
                    REMEDIES,
                ),
            }
        }
        ProxyAnswer::ConsoleIsCallers => not_sent(unsupported(
            format!(
                "the child's console is this process's own, so an event sent there would reach this process and \
             everything attached to it as well: nothing was sent. {}",
                if target.child().console.group {
                    "The child leads a console process group: send it Ctrl+Break with stop::send_ctrl_break_to_group."
                } else {
                    "Create it with Command::new_process_group(true), and send it Ctrl+Break with \
                 stop::send_ctrl_break_to_group."
                }
            ),
            None,
        )),
        ProxyAnswer::VersionMismatch | ProxyAnswer::Usage => not_sent(unsupported(
            format!(
                "the program started as the console-event proxy ({}) did not accept this cosca's invocation \
             (answer {answer:?}, exit {code}); this cosca speaks proxy protocol version {VERSION}, so \
             nothing was sent. {SAME_COSCA_PROXY}",
                exe.display()
            ),
            None,
        )),
        ProxyAnswer::NoProxyHere => not_sent(unsupported(
            format!(
                "the program started as the console-event proxy ({}) has no proxy here (answer {answer:?}, \
             exit {code}), so nothing was sent",
                exe.display()
            ),
            None,
        )),
        ProxyAnswer::Unconfirmed => SendAnswer::Unknown(Error::Unassessable {
            detail: format!(
                "the console-event proxy generated the {sent} and did not see its own copy of it (answer \
                 {answer:?}, exit {code}), so whether the child received it is unknown"
            ),
            source: None,
        }),
    }
}

#[cfg(all(test, windows))]
#[path = "proxy_tests.rs"]
pub(crate) mod proxy_tests;

#[cfg(all(test, windows))]
#[path = "proxy_real_tests.rs"]
mod proxy_real_tests;
