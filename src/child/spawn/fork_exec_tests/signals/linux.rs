//! Linux's half of the reset's tests: what they do by Linux's own calls, and the tests that need `/proc`, a
//! report, a seccomp filter or a signal libc keeps for itself.

use std::os::fd::{AsFd, AsRawFd};
use std::sync::atomic::{AtomicPtr, Ordering};

use super::super::fork_exec_tests::report_failed;
use super::super::platform::{kernel_sigaction, set_thread_mask, KernelSigAction};
use super::super::test_support::{held_until_released, reset, start_with, started_with, STEP_EXIT};
use super::super::{CloneOptions, Failure, Handlers, Progress, SpawnError};
use super::{block, catch, fork_raising, ran_in_a_child, set_action, write_own_pid, CAUGHT, RAISE_FAILED};
use crate::os_process::linux::fork::{fork_with_pidfd, CloneKind, Fork, NewChild};
use crate::test_child::signal_state::{bit, signal_mask, thread_mask};
use crate::test_own_process::{own_process, test_path};
use crate::test_support::{blocked_in, exit_status, settled, terminating_signal, tool};

/// Every way the core clones a child.
pub(super) const KINDS: &[CloneKind] = &[CloneKind::Vfork, CloneKind::Plain];

/// A program that does nothing and exits 0.
pub(super) const TRUE: &str = "/bin/true";

/// Raises `signal` on the calling thread, by a raw `tgkill`, which the child of a clone may call. A refused one ends the
/// child with [`RAISE_FAILED`].
pub(super) fn raise(signal: libc::c_int) {
    // SAFETY: raw system calls.
    unsafe {
        let pid = libc::syscall(libc::SYS_getpid);
        let tid = libc::syscall(libc::SYS_gettid);
        if libc::syscall(libc::SYS_tgkill, pid, tid, signal) != 0 {
            libc::_exit(RAISE_FAILED);
        }
    }
}

/// [`catch`], with the pipe's write end inheritable, so a child that runs the handler, held or past
/// `execve`, writes to it.
pub(crate) fn catch_in_children(signal: libc::c_int) -> std::io::PipeReader {
    let caught = catch(signal);
    // SAFETY: `CAUGHT` is the write end `catch` keeps open for the rest of the process.
    let write = unsafe { std::os::fd::BorrowedFd::borrow_raw(CAUGHT.load(Ordering::Relaxed)) };
    rustix::io::fcntl_setfd(write, rustix::io::FdFlags::empty()).expect("clear FD_CLOEXEC on the handler's pipe");
    caught
}

/// [`catch`] for a signal libc's `sigaction` refuses: the action libc sets for `SIGUSR2` (with the
/// restorer it adds) is copied to `signal` by a raw `rt_sigaction`.
fn catch_past_libc(signal: libc::c_int) -> std::io::PipeReader {
    let caught = catch(libc::SIGUSR2);
    let mut record: KernelSigAction = [0; 4];
    // SAFETY: a read into a valid record, and a set from it.
    let copied = unsafe {
        kernel_sigaction(libc::SIGUSR2, std::ptr::null(), &mut record)
            .and_then(|()| kernel_sigaction(signal, &record, std::ptr::null_mut()))
    };
    assert_eq!(copied, Ok(()), "copying SIGUSR2's action to {signal}");
    caught
}

/// Sends `signal` to `child` through its pidfd, by number: rustix's `Signal` names none of libc's own.
pub(super) fn send(child: &NewChild, signal: libc::c_int) {
    crate::identity::pidfd_send_signal(child.pidfd.as_fd(), signal, 0)
        .unwrap_or_else(|e| panic!("pidfd_send_signal({signal}): {e}"));
}

/// The call [`held_until_released`] holds a child at.
const READ: &[libc::c_long] = &[libc::SYS_read];

/// Waits until the unreaped child `pid`, held at one of `calls`, has taken the `signal` sent to it: the
/// signal has left its pending sets, and the child is blocked in one of `calls` again or has ended. A call
/// that wakes to a signal returns the release, not `EINTR`, if that is there by then, so the release waits
/// for this.
pub(crate) fn taken(pid: libc::pid_t, signal: libc::c_int, calls: &[libc::c_long]) {
    // A `poll` that was stopped and continued goes on as `restart_syscall`.
    let calls = [calls, &[libc::SYS_restart_syscall]].concat();
    loop {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
        if status
            .lines()
            .any(|line| line.starts_with("State:") && line.contains('Z'))
        {
            return;
        }
        let pending = signal_mask(&status, "SigPnd:") | signal_mask(&status, "ShdPnd:");
        // `EACCES` is a child that began to exit after its status was read: the next status shows it.
        let blocked = match blocked_in(&format!("/proc/{pid}"), &calls) {
            Ok(blocked) => blocked,
            Err(e) if e.raw_os_error() == Some(libc::EACCES) => false,
            Err(e) => panic!("read the child's syscall: {e}"),
        };
        if pending & bit(signal) == 0 && blocked {
            return;
        }
        std::thread::yield_now();
    }
}

/// The seccomp filter [`fork_refusing`]'s child installs. The test that stores it keeps it alive
/// across its spawns.
static REFUSAL: AtomicPtr<libc::sock_fprog> = AtomicPtr::new(std::ptr::null_mut());

/// The exit code of a child whose filter could not be installed.
const FILTER_FAILED: i32 = 118;

/// A fork whose child installs the filter of [`REFUSAL`] as it enters the core, or exits with
/// [`FILTER_FAILED`].
unsafe fn fork_refusing(kind: CloneKind) -> Result<Fork, i32> {
    // SAFETY: the caller's contract.
    let fork = unsafe { fork_with_pidfd(kind) }?;
    if matches!(fork, Fork::Child) {
        // SAFETY: a filter the parent keeps alive; raw system calls only.
        if unsafe { install(REFUSAL.load(Ordering::Relaxed)) }.is_err() {
            // SAFETY: the child ends here.
            unsafe { libc::_exit(FILTER_FAILED) };
        }
    }
    Ok(fork)
}

/// Installs the seccomp `filter` on the calling thread, and on what it clones from then on, by raw
/// `prctl`s. `Err` is the errno.
///
/// # Safety
///
/// `filter` points to a valid program.
pub(crate) unsafe fn install(filter: *const libc::sock_fprog) -> Result<(), i32> {
    // SAFETY: raw `prctl`s on the caller's valid program; the calling thread's errno.
    unsafe {
        if libc::syscall(libc::SYS_prctl, libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
            || libc::syscall(libc::SYS_prctl, libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, filter) != 0
        {
            return Err(*libc::__errno_location());
        }
    }
    Ok(())
}

/// A seccomp filter that fails with `EPERM` the system call `nr` made with every `(index, value)` of
/// `args`, and lets every other call through.
pub(crate) fn refusing(nr: libc::c_long, args: &[(u32, u64)]) -> Vec<libc::sock_filter> {
    // `struct seccomp_data`: the call's number at 0, its arguments from 16, eight bytes each.
    let (low, high) = if cfg!(target_endian = "little") { (0, 4) } else { (4, 0) };
    let mut words = vec![(0, nr as u32)];
    for &(index, value) in args {
        let at = 16 + 8 * index;
        words.push((at + low, value as u32));
        words.push((at + high, (value >> 32) as u32));
    }
    let instruction = |code: u32, k: u32, jf: usize| libc::sock_filter {
        code: code as u16,
        jt: 0,
        jf: u8::try_from(jf).expect("a short filter"),
        k,
    };
    let mut filter = Vec::new();
    for (i, &(at, value)) in words.iter().enumerate() {
        filter.push(instruction(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, at, 0));
        // A mismatch skips the later words' two instructions each and the refusal, to the allow.
        let to_allow = 2 * (words.len() - i - 1) + 1;
        filter.push(instruction(
            libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
            value,
            to_allow,
        ));
    }
    filter.push(instruction(
        libc::BPF_RET | libc::BPF_K,
        libc::SECCOMP_RET_ERRNO | libc::EPERM as u32,
        0,
    ));
    filter.push(instruction(libc::BPF_RET | libc::BPF_K, libc::SECCOMP_RET_ALLOW, 0));
    filter
}

/// A signal whose default is to ignore it, caught by this process and sent to a held child whose
/// handlers were reset, neither runs this process's handler nor ends the child: the program runs once
/// released.
///
/// Mutants: the reset's own handler is set without libc's restorer (the child dies of `SIGSEGV` on
/// x86_64); the reset keeps this process's handler; the reset's own handler does not restart the hold's
/// `read`.
#[skuld::test]
fn a_caught_default_ignored_signal_sent_to_a_reset_child_runs_no_handler_of_this_process() {
    let Some(_done) = own_process(
        test_path!(a_caught_default_ignored_signal_sent_to_a_reset_child_runs_no_handler_of_this_process),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let caught = catch(libc::SIGWINCH);
    let (release_read, release_write) = std::io::pipe().unwrap();
    let held = held_until_released(&release_read, &release_write);
    let mut spawned = started_with(reset(CloneKind::Plain), &tool("/bin/true"), &|_| held());
    // The signal must find the hold's `read` under way, or there is nothing for it to interrupt.
    while !blocked_in(&format!("/proc/{}", spawned.child.pid), READ).expect("read the child's syscall") {
        std::thread::yield_now();
    }
    send(&spawned.child, libc::SIGWINCH);
    taken(spawned.child.pid, libc::SIGWINCH, READ);
    drop(release_write);
    assert_eq!(
        settled(&mut spawned.status),
        Progress::Ended { ready: true },
        "the signal interrupted the hold"
    );
    assert_eq!(exit_status(&spawned.child), 0);
    assert!(!ran_in_a_child(&caught), "the child ran this process's handler");
}

/// A signal libc keeps for itself (glibc's 32), caught in this process, kills a child it reaches before the
/// `execve`, as it would kill the program: libc's `sigaction` refuses the signal, and the reset still
/// leaves it at `SIG_DFL`.
///
/// Mutant: the reset reads and sets each action through libc's `sigaction`, which refuses signal 32 and
/// leaves this process's handler (the child runs it and goes on to `/bin/true`).
#[skuld::test]
fn a_signal_libc_refuses_kills_a_reset_child() {
    const LIBCS_OWN: libc::c_int = 32;
    let Some(_done) = own_process(
        test_path!(a_signal_libc_refuses_kills_a_reset_child),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    // SAFETY: an all-zero `sigaction` is valid, and a null `act` only reads.
    let refused = unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        libc::sigaction(LIBCS_OWN, std::ptr::null(), &mut action) == -1
    };
    assert!(
        refused && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL),
        "this libc's sigaction accepts signal {LIBCS_OWN}: the test needs one it refuses"
    );
    let caught = catch_past_libc(LIBCS_OWN);
    for &kind in KINDS {
        let spawned = start_with(reset(kind), fork_raising::<LIBCS_OWN>, &tool("/bin/true"), &|_| Ok(()))
            .unwrap_or_else(|e| panic!("the spawn of a {kind:?} child failed: {e:?}"));
        assert_eq!(terminating_signal(&spawned.child), Some(LIBCS_OWN), "{kind:?}");
        assert!(
            !ran_in_a_child(&caught),
            "{kind:?}: the child ran this process's handler"
        );
    }
}

/// The steps of a child whose handlers were reset run with them reset and with the spawning thread's
/// mask: a signal that arrives while they run acts as it would on the program.
///
/// Mutant: the reset and the mask's restore run after the steps.
#[skuld::test]
fn a_reset_childs_steps_run_with_the_handlers_reset_and_the_spawning_threads_mask() {
    let Some(_done) = own_process(
        test_path!(a_reset_childs_steps_run_with_the_handlers_reset_and_the_spawning_threads_mask),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let _caught = catch(libc::SIGTERM);
    block(libc::SIGUSR1);
    let mask = thread_mask();
    for &kind in KINDS {
        let mut spawned = started_with(reset(kind), &tool("/bin/true"), &|reporter| {
            // SAFETY: an all-zero `sigaction` is valid, and a null `act` only reads.
            let default = unsafe {
                let mut action: libc::sigaction = std::mem::zeroed();
                libc::sigaction(libc::SIGTERM, std::ptr::null(), &mut action);
                action.sa_sigaction == libc::SIG_DFL
            };
            let spawning = set_thread_mask(libc::SIG_BLOCK, 0) == Ok(mask);
            // SAFETY: in the child, which is where steps run.
            unsafe { reporter.report(u16::from(default) | u16::from(spawning) << 1) }.map_err(report_failed)
        });
        assert_eq!(
            settled(&mut spawned.status),
            Progress::Ended { ready: true },
            "{kind:?}"
        );
        assert_eq!(
            spawned.status.reported(),
            Some(0b11),
            "{kind:?}: bit 0: SIGTERM is at SIG_DFL in the steps; bit 1: they have the spawning thread's mask"
        );
        assert_eq!(exit_status(&spawned.child), 0, "{kind:?}");
    }
}

/// A call of the reset that fails is the child's failure record, and the program never runs: no
/// handler of this process survives a refused call into the program. Each row refuses one call by a
/// seccomp filter in the child.
///
/// Mutants: the reset discards the result of the read of an action, of a set to `SIG_DFL`, of libc's
/// `sigaction` setting the child's own handler (for a caught signal, or for a stop signal at its default),
/// or of the mask's restore.
#[skuld::test]
fn a_refused_reset_is_the_childs_failure_and_the_program_never_runs() {
    let Some(_done) = own_process(
        test_path!(a_refused_reset_is_the_childs_failure_and_the_program_never_runs),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let null = 0;
    let rows: [(&str, &[CloneKind], Vec<libc::sock_filter>); 5] = [
        (
            "the read of SIGTERM's action",
            KINDS,
            refusing(libc::SYS_rt_sigaction, &[(0, libc::SIGTERM as u64), (1, null)]),
        ),
        (
            "SIGTERM's SIG_DFL",
            KINDS,
            refusing(libc::SYS_rt_sigaction, &[(0, libc::SIGTERM as u64), (2, null)]),
        ),
        (
            "SIGWINCH's handler of the child's own",
            KINDS,
            refusing(libc::SYS_rt_sigaction, &[(0, libc::SIGWINCH as u64), (2, null)]),
        ),
        (
            "the child's own handler for a SIGTSTP at its default",
            &[CloneKind::Vfork],
            refusing(libc::SYS_rt_sigaction, &[(0, libc::SIGTSTP as u64), (2, null)]),
        ),
        (
            "the mask's restore",
            KINDS,
            refusing(libc::SYS_rt_sigprocmask, &[(0, libc::SIG_SETMASK as u64)]),
        ),
    ];
    let _term = catch(libc::SIGTERM);
    let _winch = catch(libc::SIGWINCH);
    set_action(libc::SIGTSTP, libc::SIG_DFL);
    for (refused, kinds, mut filter) in rows {
        let program = libc::sock_fprog {
            len: filter.len() as u16,
            filter: filter.as_mut_ptr(),
        };
        REFUSAL.store((&raw const program).cast_mut(), Ordering::Relaxed);
        for &kind in kinds {
            let mut spawned = start_with(reset(kind), fork_refusing, &tool("/bin/true"), &|_| Ok(()))
                .unwrap_or_else(|e| panic!("{refused}: the spawn of a {kind:?} child failed: {e:?}"));
            assert_eq!(exit_status(&spawned.child), STEP_EXIT, "{kind:?}, {refused}");
            assert_eq!(
                settled(&mut spawned.status),
                Progress::Failed(Failure::Reset(libc::EPERM)),
                "{kind:?}, {refused}"
            );
        }
    }
}

/// A reset spawn in a thread that cannot block its signal mask makes no child: it fails before the
/// clone with the refusal's errno, and leaves the thread's mask as it found it.
///
/// Mutant: the parent clones with an empty spawning mask when the block is refused.
#[skuld::test]
fn a_reset_spawn_that_cannot_block_the_mask_fails_before_the_clone() {
    // The filter is the thread's own: nothing else in this process is refused.
    let spawning = std::thread::spawn(|| {
        block(libc::SIGUSR1);
        let before = thread_mask();
        let mut filter = refusing(libc::SYS_rt_sigprocmask, &[]);
        let program = libc::sock_fprog {
            len: filter.len() as u16,
            filter: filter.as_mut_ptr(),
        };
        // SAFETY: `program` and its `filter` outlive the call.
        let installed = unsafe { install(&program) };
        assert_eq!(installed, Ok(()), "the filter");
        for &kind in KINDS {
            let refused = start_with(reset(kind), |_| panic!("the spawn forked"), &tool("/bin/true"), &|_| {
                Ok(())
            })
            .err();
            assert!(
                matches!(refused, Some(SpawnError::Mask(libc::EPERM))),
                "{kind:?}: {refused:?}"
            );
            assert_eq!(thread_mask(), before, "{kind:?}");
        }
    });
    if let Err(panic) = spawning.join() {
        std::panic::resume_unwind(panic);
    }
}

/// A child cloned with its handlers kept, as the elevation shim's is, runs with this process's.
///
/// Mutant: the reset runs whatever the option.
#[skuld::test]
fn a_kept_child_runs_with_this_processs_handlers() {
    let Some(_done) = own_process(
        test_path!(a_kept_child_runs_with_this_processs_handlers),
        crate::test_spawn::spawn,
    ) else {
        return;
    };
    let _caught = catch(libc::SIGTERM);
    let shims = CloneOptions {
        handlers: Handlers::Kept,
        ..reset(CloneKind::Plain)
    };
    let mut spawned = started_with(shims, &tool("/bin/true"), &|reporter| {
        // SAFETY: an all-zero `sigaction` is valid, and a null `act` only reads.
        let ours = unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            libc::sigaction(libc::SIGTERM, std::ptr::null(), &mut action);
            action.sa_sigaction == write_own_pid as *const () as libc::sighandler_t
        };
        // SAFETY: in the child, which is where steps run.
        unsafe { reporter.report(u16::from(ours)) }.map_err(report_failed)
    });
    assert_eq!(settled(&mut spawned.status), Progress::Ended { ready: true });
    assert_eq!(
        spawned.status.reported(),
        Some(1),
        "the child's SIGTERM action is not this process's"
    );
    assert_eq!(exit_status(&spawned.child), 0);
}

/// The parent's descriptor the options name is closed in the child before its steps run.
///
/// Mutant: `parent_end` is not closed.
#[skuld::test]
fn the_parent_end_is_closed_in_the_child_before_its_steps() {
    let (_read, write) = std::io::pipe().unwrap();
    let fd = write.as_raw_fd();
    let options = CloneOptions {
        parent_end: Some(fd),
        ..reset(CloneKind::Plain)
    };
    let mut spawned = started_with(options, &tool("/bin/true"), &|reporter| {
        // SAFETY: `fcntl` of a descriptor number, and the calling thread's errno.
        let closed = unsafe { libc::fcntl(fd, libc::F_GETFD) == -1 && *libc::__errno_location() == libc::EBADF };
        // SAFETY: in the child, which is where steps run.
        unsafe { reporter.report(u16::from(closed)) }.map_err(report_failed)
    });
    assert_eq!(settled(&mut spawned.status), Progress::Ended { ready: true });
    assert_eq!(
        spawned.status.reported(),
        Some(1),
        "the child's steps found the parent's end open"
    );
    assert_eq!(exit_status(&spawned.child), 0);
}
