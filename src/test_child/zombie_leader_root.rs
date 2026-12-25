//! A process whose leader thread has exited while another thread runs, as a process of its own: the
//! lib's test binary re-run as [`ROLE`], dispatched from `main` before the runner starts, so it is
//! single-threaded when it starts. It spawns a `cat` on its own stdin, prints the `cat`'s pid, starts a
//! thread that blocks on the stdin, and ends the leader thread alone (`SYS_exit`, not `pthread_exit`,
//! which would unwind through Rust's frames). The kernel then shows the process as a zombie (`Z`) that
//! still has a live thread, and keeps the `cat`'s parent number at the process's. The thread prints
//! `exited` once the kernel reports the leader's end (see [`LEADER_TID`]). Then, once `/proc/self` shows no
//! time namespace, which the leader's entry stops doing as the leader drops its namespaces, the thread reads
//! the [`Session`] again and prints `session equal`, or both sessions if it differs from the one read while the
//! leader ran. It then blocks on the stdin. Closing the stdin ends the thread and the `cat`, and with them the
//! process.

use std::ffi::OsString;
use std::io::{Read as _, Write as _};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

use super::fixture_role::FixtureRole;
use crate::identity::Session;

pub(crate) const ROLE: FixtureRole = FixtureRole::new("--cosca-zombie-leader-root", run);

/// The leader thread's `clear_child_tid` word: its tid while it runs, and the kernel zeroes it and
/// wakes its waiters as the thread exits. That is a step of the exit, taken before the kernel marks the
/// thread a zombie.
static LEADER_TID: AtomicU32 = AtomicU32::new(0);

/// Blocks until the leader thread has begun to exit: the word reads zero. The futex wait has no
/// timeout, and is woken by the exit this thread's process is about to make.
fn wait_for_the_leader_to_exit() {
    loop {
        let tid = LEADER_TID.load(Ordering::SeqCst);
        if tid == 0 {
            return;
        }
        // SAFETY: `LEADER_TID` is a static word; the wait reads it and sleeps while it still holds `tid`.
        unsafe {
            libc::syscall(
                libc::SYS_futex,
                LEADER_TID.as_ptr(),
                libc::FUTEX_WAIT,
                tid,
                std::ptr::null::<libc::timespec>(),
            )
        };
    }
}

/// Blocks until the process's `ns/time`, which is the leader thread's, is gone: the kernel drops an exiting
/// thread's namespaces some steps after it reports the exit. It reads again with no limit, and no event
/// reports that step. A kernel without time namespaces has no such file at all.
fn wait_for_the_leaders_namespaces_to_go() {
    loop {
        match std::fs::metadata("/proc/self/ns/time") {
            Ok(_) => std::thread::yield_now(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            Err(e) => panic!("stat /proc/self/ns/time: {e}"),
        }
    }
}

fn run(_: &[OsString]) -> ! {
    #[allow(
        clippy::disallowed_methods,
        reason = "no thread has started in this process yet: nothing else forks, so there is no lock to hold"
    )]
    let cat = Command::new("cat")
        .stdin(Stdio::inherit())
        .stdout(Stdio::null())
        .spawn()
        .expect("spawn the cat");
    let mut out = std::io::stdout().lock();
    writeln!(out, "{}", cat.id()).expect("report the cat's pid");
    out.flush().expect("report the cat's pid");
    drop(out);

    // SAFETY: registers the static word as the leader thread's `clear_child_tid`; it returns the tid.
    let tid = unsafe { libc::syscall(libc::SYS_set_tid_address, LEADER_TID.as_ptr()) };
    LEADER_TID.store(u32::try_from(tid).expect("a thread's tid"), Ordering::SeqCst);
    let before = Session::current().expect("the session, while the leader runs");
    let blocked = std::thread::spawn(move || {
        wait_for_the_leader_to_exit();
        let mut out = std::io::stdout().lock();
        writeln!(out, "exited").expect("report the leader's exit");
        out.flush().expect("report the leader's exit");
        drop(out);
        wait_for_the_leaders_namespaces_to_go();
        let after = Session::current();
        let same = matches!(&after, Ok(after) if *after == before);
        let mut out = std::io::stdout().lock();
        // A test that reads no further has closed the pipe, which is no error here.
        _ = if same {
            writeln!(out, "session equal")
        } else {
            writeln!(out, "session read {before:?}, then {after:?}")
        };
        _ = out.flush();
        drop(out);
        _ = std::io::stdin().read(&mut [0u8; 1]);
    });
    // Nothing is dropped after this: the leader thread's end runs no destructor.
    std::mem::forget((cat, blocked));
    // SAFETY: `SYS_exit` ends the calling thread only, which is the leader; the other thread runs on.
    unsafe { libc::syscall(libc::SYS_exit, 0) };
    unreachable!("SYS_exit does not return");
}
