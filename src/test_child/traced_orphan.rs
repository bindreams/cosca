//! A process that asks to be traced and exits, under a parent that exits without waiting for it. The
//! parent is the lib's test binary re-run as [`ROLE`], dispatched from `main` before the runner starts,
//! so it is single-threaded; the process is its fork, so it is no child of the test.
//!
//! Both have the parent's stdin and stdout. The process reads one byte per step. The parent reads only
//! once the process is a zombie, so no byte goes to the wrong one.

use std::ffi::OsString;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::process::{ChildStdout, Stdio};

use super::fixture_role::FixtureRole;
use super::StdChild;
use crate::os_process::fork::{CloneKind, Fork};
use crate::os_process::macos::fork::fork_libc;

pub(crate) const ROLE: FixtureRole = FixtureRole::new("--cosca-traced-orphan-parent", run);

// The lines on the stdout, after the process's pid.
const TRACED: &str = "traced\n";
const ZOMBIE: &str = "zombie\n";

fn run(_: &[OsString]) -> ! {
    let pid = {
        let _lock = crate::child::spawn::spawn_lock();
        // SAFETY: this thread holds `spawn_lock`, and `ask_then_exit` makes system calls only and never
        // returns.
        match unsafe { fork_libc(CloneKind::Plain) }.expect("a fork") {
            Fork::Child => ask_then_exit(),
            Fork::Parent(child) => child.pid as u32,
        }
    };
    let mut out = std::io::stdout();
    writeln!(out, "{pid}").expect("report the process's pid");
    super::wait_until_zombie(pid);
    out.write_all(ZOMBIE.as_bytes()).expect("report the zombie");
    std::io::stdin()
        .read_to_end(&mut Vec::new())
        .expect("read to the end of the stdin");
    std::process::exit(0)
}

/// In the fork: `PT_TRACE_ME` at the first byte, the exit at the second. With a stdin that ended, a
/// refused `ptrace` or a failed report, it exits at once, and the parent's report comes in place of its
/// own.
fn ask_then_exit() -> ! {
    await_step();
    // SAFETY: `PT_TRACE_ME` uses no other argument.
    if unsafe { libc::ptrace(libc::PT_TRACE_ME, 0, std::ptr::null_mut(), 0) } != 0 {
        // SAFETY: a plain system call.
        unsafe { libc::_exit(1) };
    }
    // SAFETY: a write from a constant.
    if unsafe { libc::write(1, TRACED.as_ptr().cast(), TRACED.len()) } != TRACED.len() as isize {
        // SAFETY: a plain system call.
        unsafe { libc::_exit(1) };
    }
    await_step();
    // SAFETY: a plain system call.
    unsafe { libc::_exit(0) }
}

fn await_step() {
    let mut byte = 0u8;
    // SAFETY: a one-byte read into a local.
    if unsafe { libc::read(0, (&raw mut byte).cast(), 1) } != 1 {
        // SAFETY: a plain system call.
        unsafe { libc::_exit(1) };
    }
}

/// The process and its parent, as the test drives them.
pub(crate) struct TracedOrphan {
    parent: StdChild,
    reports: BufReader<ChildStdout>,
    pub(crate) pid: u32,
}

impl TracedOrphan {
    pub(crate) fn spawn() -> TracedOrphan {
        let mut parent = StdChild::spawn(ROLE.command(&[]).stdin(Stdio::piped()).stdout(Stdio::piped()));
        let mut reports = BufReader::new(parent.stdout.take().expect("piped stdout"));
        let pid = next(&mut reports).trim_end().parse().expect("the process's pid");
        TracedOrphan { parent, reports, pid }
    }

    /// Returns once the process has made its `PT_TRACE_ME`.
    pub(crate) fn ask_to_be_traced(&mut self) {
        self.step();
        assert_eq!(next(&mut self.reports), TRACED, "ptrace(PT_TRACE_ME) was refused");
    }

    /// Returns once the process is a zombie, which its parent does not reap.
    pub(crate) fn exit_unreaped(&mut self) {
        self.step();
        assert_eq!(next(&mut self.reports), ZOMBIE);
    }

    /// Ends the parent and reaps it. XNU reaps an exiting parent's zombies before the parent is one
    /// itself, so the process is gone when this returns.
    pub(crate) fn end_parent(mut self) {
        // `wait` closes the piped stdin first.
        let status = self.parent.wait().expect("reap the parent");
        assert!(status.success(), "{status:?}");
    }

    fn step(&mut self) {
        let stdin = self.parent.stdin.as_mut().expect("piped stdin");
        stdin.write_all(b"x").expect("write a step");
    }
}

fn next(reports: &mut BufReader<ChildStdout>) -> String {
    let mut line = String::new();
    reports.read_line(&mut line).expect("read a report");
    line
}
