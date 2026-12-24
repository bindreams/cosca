//! The process that makes a held child and then is killed: the lib's test binary re-run as [`ROLE`] with
//! a marker path and [`Fork`]'s argument. It makes `/usr/bin/touch <marker>` a held child on the
//! fork-exec core whose first step reads its stdin (this process's, which the test holds) to its end,
//! prints `pid=<child> holder=<pid|->` and parks until it is killed. With [`Fork::Holder`] the clone is
//! `fork_holder::holder_then_fork`'s, so a fork that never execs holds copies of this process's
//! descriptors, the gate's end among them.

use std::ffi::{OsStr, OsString};
use std::io::Write as _;
use std::os::fd::AsRawFd as _;

use super::fixture_role::FixtureRole;
use crate::child::spawn::fork_exec::{self, fork_exec_tests, CloneOptions, Handlers, StepFailure};
use crate::child::spawn::fork_spawn::{hold_kind, KIND_STEP, STEP_EXIT};
use crate::child::spawn::hold;
use crate::os_process::linux::fork::{fork_with_pidfd, CloneKind};
use crate::test_support::fork_holder;

pub(crate) const ROLE: FixtureRole = FixtureRole::new("--cosca-held-parent", run);

/// How the fixture clones its held child.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Fork {
    /// `fork_with_pidfd` alone.
    Plain,
    /// A fork that never execs first, which outlives this process.
    Holder,
}

impl Fork {
    pub(crate) fn arg(self) -> &'static OsStr {
        OsStr::new(match self {
            Fork::Plain => "plain",
            Fork::Holder => "holder",
        })
    }
}

fn run(args: &[OsString]) -> ! {
    let [marker, fork] = args else {
        panic!("held_parent takes a marker and a fork: {args:?}")
    };
    let fork: crate::os_process::linux::fork::ForkFn = match fork.to_str() {
        Some("plain") => fork_with_pidfd,
        Some("holder") => fork_holder::holder_then_fork,
        other => panic!("held_parent: no fork {other:?}"),
    };
    let program = fork_exec_tests::program("/usr/bin/touch", &["touch", marker.to_str().expect("UTF-8")], &[]);
    let kernel = crate::identity::HostKernel;
    let (gate, step) = hold::platform::open(
        &kernel,
        crate::os_process::linux::fd_walk::open_spawn_proc(&kernel, &[]).expect("move /proc"),
        &[],
        &program,
        hold_kind(hold::Call::Ready(hold::platform::Call::Dup3)),
    )
    .expect("open the hold");
    let lock = crate::child::spawn::spawn_lock();
    // SAFETY: this thread holds `spawn_lock`; the steps make raw system calls only.
    let spawned = unsafe {
        fork_exec::spawn(
            CloneOptions {
                kind: CloneKind::Plain,
                handlers: Handlers::Reset,
                parent_end: Some(gate.as_raw_fd()),
            },
            fork,
            &program,
            &[],
            None,
            &mut |reporter| {
                let mut byte = 0u8;
                // Its stdin to its end: the test closes it once this process is dead.
                loop {
                    match libc::read(0, (&raw mut byte).cast(), 1) {
                        0 => break,
                        -1 if *libc::__errno_location() != libc::EINTR => {
                            return Err(StepFailure {
                                kind: KIND_STEP,
                                value: *libc::__errno_location() as u16,
                            })
                        }
                        _ => {}
                    }
                }
                hold::hold(&step, reporter).map_err(|failed| StepFailure {
                    kind: hold_kind(failed.call),
                    value: failed.errno as u16,
                })
            },
            STEP_EXIT,
        )
    }
    .expect("the held spawn");
    drop(step);
    drop(lock);
    let holder = fork_holder::holder_pid().map_or_else(|| "-".to_owned(), |pid| pid.to_string());
    let mut out = std::io::stdout().lock();
    writeln!(out, "pid={} holder={holder}", spawned.child.pid).expect("report the pids");
    out.flush().expect("report the pids");
    drop(out);
    // Held until the test kills this process.
    std::mem::forget((gate, spawned));
    loop {
        std::thread::park();
    }
}
