//! After the answer `A`: the release pipe, the program's resolution, the clone (the spawn core's, with
//! its status channel), the check that cosca is still there, and the supervision loop, ending with the
//! one frame.
//!
//! Cosca's exit or a signal after `A` is seen only by that check, after the clone: a step before the
//! clone that fails meanwhile answers its own failure (117), not 123 or 124.

use std::ffi::{OsStr, OsString};
use std::os::fd::{AsFd, AsRawFd, OwnedFd, RawFd};

use rustix::fs::OFlags;
use rustix::process::{Pid, WaitOptions};

use super::child::{self, Prepared};
use super::fds::replace_stdio;
use super::handshake::Stop;
use super::reap;
use super::run_loop::Loop;
use super::signals;
use super::{Exit, Shim};
use crate::child::spawn::fork_exec::Spawned;
use crate::child::spawn::invocation;
use crate::child::spawn::program::Program;
use crate::elevation::shim::codes;
use crate::elevation::shim::hooks::{Gate, Inject};
use crate::elevation::shim::protocol::{Errno, Frame, NotExecuted, Refusal, ShimArgs};
use crate::elevation::shim::step::{conclude, LoopState};
use crate::lookup::env::path_of;
use crate::os_process::linux::fork::{fails_with, fork_with_pidfd, ForkFn, NewChild};
use crate::Command;

/// A pipe, both ends close-on-exec.
fn pipe() -> std::io::Result<(OwnedFd, OwnedFd)> {
    let (reader, writer) = std::io::pipe()?;
    Ok((reader.into(), writer.into()))
}

/// A host thread of the shim that reaps with `waitpid(-1)` once released (a test hook): `go` releases
/// it, and `done` becomes readable when it has reaped.
struct ReapingThread {
    go: OwnedFd,
    done: OwnedFd,
}

fn spawn_reaping_thread(log_fd: Option<RawFd>) -> std::io::Result<ReapingThread> {
    let (go_rx, go) = pipe()?;
    let (done, done_tx) = pipe()?;
    std::thread::Builder::new()
        .name("cosca-shim-host-reaper".into())
        .spawn(move || {
            let mut released = [0u8; 1];
            _ = rustix::io::read(&go_rx, &mut released);
            let reaped = rustix::process::wait(WaitOptions::empty());
            if let Some(fd) = log_fd {
                let pid = reaped.ok().flatten().map_or(-1, |(pid, _)| pid.as_raw_nonzero().get());
                let line = format!("host thread: reaped pid {pid}\n");
                // SAFETY: the hooks own the log descriptor for the life of the process.
                _ = rustix::io::write(unsafe { std::os::fd::BorrowedFd::borrow_raw(fd) }, line.as_bytes());
            }
            _ = rustix::io::write(&done_tx, b"r");
        })?;
    Ok(ReapingThread { go, done })
}

/// Opens the test hook's loop-failure FIFO, non-blocking. A test that asked for it and gets none
/// would pass without testing, so this panics.
fn open_failure(path: &std::path::Path) -> OwnedFd {
    rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .unwrap_or_else(|e| {
        panic!(
            "the loop-failure seam: cannot open {}: {}",
            path.display(),
            crate::error::Report(&e)
        )
    })
}

/// The environment the program's lookup reads: `PATH` alone, from `search_path` if cosca sent one,
/// else from `environment`. Empty if neither has one.
fn search_env(search_path: Option<&OsStr>, environment: &[(OsString, OsString)]) -> Vec<(OsString, OsString)> {
    let search = search_path.or_else(|| path_of(environment));
    search
        .map(|path| (OsString::from("PATH"), path.to_owned()))
        .into_iter()
        .collect()
}

pub(super) fn start_and_supervise(shim: &mut Shim, args: &ShimArgs, owner: &OwnedFd) -> Result<i32, Exit> {
    let saved_mask = signals::block_all();
    let inherited = shim.inherited.take().expect("the signals are caught before hello");
    // The release pipe, which holds the child until cosca has been seen alive after the clone. The
    // child's report of an `exec` failure, or of a termination before it, is the core's status channel.
    let pipes = (|| -> std::io::Result<_> {
        if shim.injected(Inject::PipeFails) {
            return Err(std::io::Error::from_raw_os_error(libc::EMFILE));
        }
        pipe()
    })();
    let (release_rx, release_tx) = match pipes {
        Ok(pipes) => pipes,
        Err(e) => {
            return Err(shim.not_executed(
                NotExecuted::SetupFailed(Errno(os_error(&e))),
                "cannot create a pipe",
                &e,
            ))
        }
    };
    signals::reset_sigchld();

    // A bare name is found before the clone, by the one search a spawn makes, so that the child's only call
    // is `execve`.
    // One read serves the lookup and the program. Left in, `role::HELPER_ENV` would make the program's
    // own `init_helpers` play the shim.
    let environment: Vec<(OsString, OsString)> = std::env::vars_os()
        .filter(|(name, _)| name != crate::role::HELPER_ENV)
        .collect();
    let search = search_env(args.search_path.as_deref(), &environment);
    let mut cmd = Command::new();
    cmd.arg(&args.program).args(&args.args);
    let exec = match invocation(&cmd).and_then(|invocation| invocation.find(&search, &args.lookup_policy)) {
        Ok(exec) => exec,
        Err(error) => {
            // The wire carries only the errno; the written line keeps the entry.
            let errno = crate::lookup::posix::errno_of(&error);
            let why = args.program.to_string_lossy().into_owned();
            return Err(shim.not_executed(NotExecuted::ExecFailed(Errno(errno)), &why, &error));
        }
    };
    let program = Program::of(&exec, environment).expect("argv carries no NUL: ShimArgs::parse checked");
    let gate_path = shim.hooks.and_then(|h| h.child_gate());
    let prepared = Prepared::new(
        inherited,
        saved_mask,
        (release_rx.as_raw_fd(), release_tx.as_raw_fd()),
        shim.log.fd(),
        gate_path.as_deref().map(|p| p.as_os_str()),
        shim.hooks.is_some_and(|h| h.child_fault()),
        shim.injected(Inject::ChildSetupFails),
    );
    let reaper = if shim.injected(Inject::ReapingHostThread) {
        match spawn_reaping_thread(shim.log.fd()) {
            Ok(reaper) => Some(reaper),
            Err(e) => {
                return Err(shim.not_executed(
                    NotExecuted::SetupFailed(Errno(os_error(&e))),
                    "cannot start the host thread",
                    &e,
                ))
            }
        }
    } else {
        None
    };

    shim.gate(Gate::BeforeClone);
    let fork: ForkFn = if shim.injected(Inject::ForkFails) {
        |_| fails_with(libc::EAGAIN)
    } else {
        fork_with_pidfd
    };
    let spawned = {
        let _lock = crate::child::spawn::spawn_lock();
        child::spawn(&prepared, &program, fork)
    };
    let Spawned { child, mut status } = match spawned {
        Ok(spawned) => spawned,
        Err(error) => {
            let (report, what, errno) = child::not_spawned(error);
            let e = std::io::Error::from_raw_os_error(errno);
            return Err(shim.not_executed(report, what, &e));
        }
    };
    drop(release_rx);
    shim.log.line(format_args!("forked child pid={}", child.pid));
    // The child has its own copy of the blocked mask, and keeps it until its handlers are set up. The
    // shim's own signals are delivered from here on, those that arrived meanwhile first.
    signals::restore(&saved_mask);
    // The child is held before it arms anything. If cosca left, or a signal came, while the shim
    // prepared the start, the program never runs.
    shim.check_owner(owner, &child)?;
    drop(release_tx);
    if let Some(reaper) = &reaper {
        _ = rustix::io::write(&reaper.go, b"g");
    }
    shim.gate(Gate::AfterFork);
    if shim.injected(Inject::DieAfterFork) {
        shim.log.line(format_args!("seam: shim exits after fork"));
        return Err(Exit(codes::SUPERVISION));
    }
    shim.log
        .line(format_args!("program pid={} (possibly started)", child.pid));
    if shim.injected(Inject::StealReap) {
        // A foreign reaper, played by the shim itself.
        _ = Pid::from_raw(child.pid).map(|pid| rustix::process::waitpid(Some(pid), WaitOptions::empty()));
        shim.log.line(format_args!("seam: reaped elsewhere"));
    }
    let failure = shim.hooks.and_then(|h| h.loop_failure()).map(|p| open_failure(&p));
    // The program has fds 0-2; the shim's own go.
    replace_stdio(&shim.log);
    shim.gate(Gate::BeforeLoop);

    let state = LoopState::new(shim.hooks.is_some());
    let finished = Loop {
        log: &shim.log,
        conn: shim.conn().as_fd(),
        owner: owner.as_fd(),
        child: &child,
        wake: shim.wake().rx.as_fd(),
        status: &mut status,
        failure,
        host_reap_done: reaper.as_ref().map(|r| r.done.as_fd()),
        state,
    }
    .run();
    let verdict = conclude(finished.report, finished.reaped, finished.lost);
    match verdict.frame {
        Frame::NotExecuted(n) => shim
            .log
            .line(format_args!("refused 117: the program was not executed ({n:?})")),
        Frame::StatusLost => shim.log.line(format_args!(
            "status lost: the possibly-started program's status was collected by someone else"
        )),
        Frame::Lost(status) => shim.log.line(format_args!(
            "lost: the possibly-started program was killed, status {status}"
        )),
        _ => {}
    }
    if finished.conn_open {
        shim.send(verdict.frame);
    }
    Ok(verdict.exit_code)
}

impl Shim {
    /// Cosca's exit, or a signal to the shim, between the answer and the program's start means never
    /// start. `held` is the program's process, held before `exec`: it is killed and reaped first.
    fn check_owner(&self, owner: &OwnedFd, held: &NewChild) -> Result<(), Exit> {
        let stop = self.why_stop(owner);
        if !matches!(stop, Ok(None)) {
            self.gate(Gate::BeforeAbandon);
            self.abandon(held);
        }
        match stop {
            Ok(None) => Ok(()),
            Ok(Some(Stop::OwnerExited)) => Err(self.refuse_with(Refusal::CoscaGone, "cosca exited before the start")),
            Ok(Some(Stop::Signaled)) => {
                self.log
                    .line(format_args!("a signal reached the shim before the start"));
                Err(self.refuse_with(Refusal::NoAnswer, "a signal reached the shim before the start"))
            }
            Err(e) => Err(self.setup_failed("cannot tell whether cosca is alive", e)),
        }
    }

    /// Kills the held process and collects it. It cannot have reached `exec`, so the program never ran.
    fn abandon(&self, child: &NewChild) {
        reap::kill(child, &self.log);
        let status = reap::reap(child, false, &self.log);
        self.log.line(format_args!("held child reaped status {status:?}"));
    }
}

fn os_error(e: &std::io::Error) -> i32 {
    e.raw_os_error().unwrap_or(libc::EIO)
}

#[cfg(test)]
#[path = "start_tests.rs"]
mod start_tests;
