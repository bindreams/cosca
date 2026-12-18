//! `pidfd_open` refused by a real seccomp filter is `Unsupported` in the policy's message shape.
//! The unit tests state the errno on a `FakeKernel`; these tests make the kernel answer it.

#[cfg(target_os = "linux")]
use std::time::Duration;

#[cfg(target_os = "linux")]
use cosca::error::Error;

#[cfg(target_os = "linux")]
#[path = "common/mod.rs"]
mod common;

#[cfg(target_os = "linux")]
use common::seccomp::PIDFD_OPEN_REFUSALS as REFUSALS;

#[cfg(target_os = "linux")]
fn assert_refused(result: Result<impl std::fmt::Debug, Error>, op: &str, (code, errno): (i32, &str)) {
    match result {
        Err(e @ Error::Unsupported { .. }) => {
            assert_eq!(
                e.to_string(),
                format!(
                    "{op} is not supported on linux: cosca requires pidfd_open (Linux \u{2265} 5.3), \
                     refused here: pidfd_open answered {errno}"
                )
            );
            assert_eq!(
                cosca::error::first_os_code(&e),
                Some(code),
                "{op} under {errno}: the errno is the source"
            );
        }
        other => panic!("{op} under a pidfd_open answering {errno} must be Unsupported, got {other:?}"),
    }
}

/// The refusal fails the open, once, naming it, for every way of opening a process.
///
/// Mutants: an errno missing from the refusals; an op named as another; the message shape;
/// `Process::current` built without an open.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_seccomp_refused_pidfd_open_fails_the_open_naming_process_open() {
    for (code, name) in REFUSALS {
        let (child, control) = common::spawn_blocker();
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    common::seccomp::deny_pidfd_open_on_this_thread(code);
                    assert_refused(cosca::Process::open_pid(child.pid()), "process open", (code, name));
                    assert_refused(
                        cosca::Process::open(child.id().expect("the spawn read the child's identity")),
                        "process open",
                        (code, name),
                    );
                    assert_refused(cosca::Process::current(), "process open", (code, name));
                })
                .join()
                .expect("the filtered thread");
        });
        common::kill_release_reap(&child, control);
    }
}

/// An owned `Child` terminates through its own handle, so it needs no `pidfd_open` and meets no
/// refusal: the `SIGTERM` lands. The control socket is released only after `terminate` returns, so
/// a `terminate` that sent nothing leaves an exit 0.
///
/// Mutant: `Child::terminate` routed through `pidfd_open`, or sending nothing.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_child_terminates_through_its_own_handle_under_a_refused_pidfd_open() {
    for (code, _) in REFUSALS {
        let (child, control) = common::spawn_blocker();
        std::thread::scope(|scope| {
            let child = &child;
            scope
                .spawn(move || {
                    common::seccomp::deny_pidfd_open_on_this_thread(code);
                    child.terminate().expect("Child::terminate needs no pidfd_open");
                    drop(control);
                })
                .join()
                .expect("the filtered thread");
        });
        let status = child.wait().expect("reap the terminated child");
        assert_eq!(
            std::os::unix::process::ExitStatusExt::signal(&status),
            Some(libc::SIGTERM),
            "the child dies of the terminate sent through its own handle: {status:?}"
        );
    }
}

/// An owned `Child` shuts down gracefully and kills through its own handle under a refused
/// `pidfd_open`.
///
/// Mutant: `Child::graceful_shutdown` or `Child::kill` (or the grace wait) routed through
/// `pidfd_open`.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_child_shuts_down_and_kills_through_its_own_handle_under_a_refused_pidfd_open() {
    for (code, _) in REFUSALS {
        let (child, control) = common::spawn_blocker();
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    common::seccomp::deny_pidfd_open_on_this_thread(code);
                    child
                        .graceful_shutdown(Duration::ZERO)
                        .expect("Child::graceful_shutdown needs no pidfd_open");
                    child.kill().expect("Child::kill needs no pidfd_open");
                })
                .join()
                .expect("the filtered thread");
        });
        drop(control);
        let status = child.wait().expect("reap the ended child");
        assert!(
            std::os::unix::process::ExitStatusExt::signal(&status).is_some(),
            "the child was ended by a signal: {status:?}"
        );
    }
}

/// A refused `pidfd_send_signal` fails `Child::kill` as `Error::Io` with the errno, and the child
/// keeps running: the kill sends nothing by the child's number. The control socket is released only
/// afterwards, so a child that was sent `SIGKILL` anyway does not exit 0.
///
/// Mutant: `kill` falls back to `kill(2)` by pid on `EPERM` (the call is `Ok` and the child dies of
/// `SIGKILL`).
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_seccomp_refused_pidfd_send_signal_fails_child_kill_and_leaves_the_child() {
    let (child, control) = common::spawn_blocker();
    let result = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                common::seccomp::deny_pidfd_send_signal_on_this_thread(libc::EPERM);
                child.kill()
            })
            .join()
            .expect("the filtered thread")
    });
    match result {
        Err(e @ Error::Io(_)) => assert_eq!(
            cosca::error::first_os_code(&e),
            Some(libc::EPERM),
            "the refusing errno is the source: {e:?}"
        ),
        other => panic!("a refused pidfd_send_signal must fail the kill as Io, got {other:?}"),
    }
    drop(control);
    let status = child.wait().expect("reap the released child");
    assert_eq!(status.code(), Some(0), "the child was not killed: {status:?}");
}

/// An open made before the filter serves every act after it: no act opens a second pidfd.
///
/// Mutant: an act re-opens the process by its identity.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_held_process_needs_no_second_pidfd_open() {
    for (code, _) in REFUSALS {
        let (child, control) = common::spawn_blocker();
        let process = cosca::Process::open_pid(child.pid()).expect("open").expect("running");
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    common::seccomp::deny_pidfd_open_on_this_thread(code);
                    assert!(!process
                        .wait_timeout(Duration::ZERO)
                        .expect("a look needs no pidfd_open"));
                    process.kill().expect("a held kill needs no pidfd_open");
                    process.terminate().expect("a held terminate needs no pidfd_open");
                    process.wait().expect("a held wait needs no pidfd_open");
                })
                .join()
                .expect("the filtered thread");
        });
        common::kill_release_reap(&child, control);
    }
}

/// The root-only grace wait of a graceful shutdown looks through the handle the child holds: with
/// `pidfd_open` refused from before the `SIGTERM`, it still sees the exit. The child is contained
/// without a cgroup, so only its root is watched. The group's sweep after it lists the group, which
/// needs a pidfd for each member's identity, and says so: `Unsupported` naming the refusal. The
/// control socket is released only afterwards, so a shutdown that sent no `SIGTERM` ends in the
/// escalation's `SIGKILL`, not in the assertion's `SIGTERM`.
///
/// Mutant: the grace wait re-opens the child by its identity (the error then comes from the wait).
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_root_only_graceful_shutdown_needs_no_pidfd_open_to_see_the_root_exit() {
    use std::os::unix::process::ExitStatusExt;

    for (code, name) in REFUSALS {
        let (child, control) = common::spawn_control("control-block", &["R"], true);
        assert_eq!(
            child.containment(),
            common::contain_without_cgroup_gives(),
            "{name}: the fixture must watch the root only"
        );
        let result = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    common::seccomp::deny_pidfd_open_on_this_thread(code);
                    child.graceful_shutdown_tree(Duration::from_secs(30))
                })
                .join()
                .expect("the filtered thread")
        });
        drop(control);
        let err = result.expect_err("a group that cannot be listed must fail");
        let Error::Unsupported { op, detail, .. } = &err else {
            panic!("{name}: expected the group sweep to be Unsupported, got {err:?}");
        };
        assert!(op.starts_with("listing process group"), "{name}: {op}");
        let requirement =
            format!("cosca requires pidfd_open (Linux \u{2265} 5.3), refused here: pidfd_open answered {name}");
        assert!(
            detail.starts_with(&format!("{requirement}; "))
                && detail.ends_with(
                    " was sent to the group, and the check of its members, any resend to them and the wait for them could not be made"
                ),
            "{name}: {detail}"
        );
        assert_eq!(
            cosca::error::first_os_code(&err),
            Some(code),
            "{name}: the errno is the source"
        );
        let status = child.wait().expect("reap the root");
        assert_eq!(status.signal(), Some(libc::SIGTERM), "{name}: {status:?}");
    }
}

/// [`a_seccomp_refused_pidfd_open_fails_the_open_naming_process_open`] for the async `Process`.
#[cfg(target_os = "linux")]
#[cfg(feature = "tokio")]
#[skuld::test]
fn a_seccomp_refused_pidfd_open_fails_the_async_open_naming_process_open() {
    for (code, name) in REFUSALS {
        let (child, control) = common::spawn_blocker();
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    common::seccomp::deny_pidfd_open_on_this_thread(code);
                    assert_refused(
                        cosca::tokio::Process::open_pid(child.pid()),
                        "process open",
                        (code, name),
                    );
                    assert_refused(
                        cosca::tokio::Process::open(child.id().expect("the spawn read the child's identity")),
                        "process open",
                        (code, name),
                    );
                    assert_refused(cosca::tokio::Process::current(), "process open", (code, name));
                })
                .join()
                .expect("the filtered thread");
        });
        common::kill_release_reap(&child, control);
    }
}

/// Run `act` on a child of an async `control-block` fixture, on a current-thread runtime entered on
/// a thread whose `pidfd_open` is refused with `code`. The runtime is built and the child spawned
/// before the filter lands. The control socket is released only afterwards, so the returned status
/// is a clean exit unless `act` ended the child. Returns the result of `act` and the child's status.
#[cfg(target_os = "linux")]
#[cfg(feature = "tokio")]
fn async_act_under_refusal<T: std::fmt::Debug + Send>(
    code: i32,
    contain: bool,
    act: impl FnOnce(&tokio::runtime::Runtime, &mut cosca::tokio::Child) -> Result<T, Error> + Send,
) -> (Result<T, Error>, std::process::ExitStatus) {
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("a current-thread runtime");
                let _entered = runtime.enter();
                let (mut child, control) =
                    runtime.block_on(common::spawn_control_async("control-block", &["R"], contain));
                common::seccomp::deny_pidfd_open_on_this_thread(code);
                let result = act(&runtime, &mut child);
                drop(control);
                let status = runtime.block_on(child.wait()).expect("reap the child");
                (result, status)
            })
            .join()
            .expect("the filtered thread")
    })
}

/// The async `Child::terminate` signals through the pidfd the child holds, so a refused
/// `pidfd_open` changes nothing: the `SIGTERM` is sent. The control socket is released only
/// afterwards, so a `terminate` that sent nothing ends in a clean exit, not in the `SIGTERM`.
///
/// Mutant: `terminate` signals by the child's identity (the open then fails `Unsupported`).
#[cfg(target_os = "linux")]
#[cfg(feature = "tokio")]
#[skuld::test]
fn the_async_terminate_needs_no_pidfd_open() {
    use std::os::unix::process::ExitStatusExt;

    for (code, name) in REFUSALS {
        let (result, status) = async_act_under_refusal(code, false, |runtime, child| {
            runtime.block_on(child.terminate()).map_err(cosca::error::Error::from)
        });
        result.unwrap_or_else(|e| panic!("{name}: terminate needs no pidfd_open: {e}"));
        assert_eq!(status.signal(), Some(libc::SIGTERM), "{name}: {status:?}");
    }
}

/// The async `graceful_shutdown` sends its `SIGTERM` and watches the exit through the pidfd the
/// child holds, so a refused `pidfd_open` changes nothing: the child ends of the `SIGTERM` within
/// the grace, and is not killed.
///
/// Mutants: the signal or the grace watch opens the child by its identity (the open then fails
/// `Unsupported`, or the watch ends in the escalation's `SIGKILL`).
#[cfg(target_os = "linux")]
#[cfg(feature = "tokio")]
#[skuld::test]
fn the_async_graceful_shutdown_needs_no_pidfd_open() {
    use std::os::unix::process::ExitStatusExt;

    for (code, name) in REFUSALS {
        let (result, status) = async_act_under_refusal(code, false, |runtime, child| {
            runtime.block_on(child.graceful_shutdown(Duration::from_secs(30)))
        });
        let shutdown = result.unwrap_or_else(|e| panic!("{name}: graceful_shutdown needs no pidfd_open: {e}"));
        assert_eq!(shutdown.signal(), Some(libc::SIGTERM), "{name}: {shutdown:?}");
        assert_eq!(status.signal(), Some(libc::SIGTERM), "{name}: {status:?}");
    }
}

/// The async `graceful_shutdown_tree` of a child contained as a process group ends the child, then
/// cannot list the group, because a member's identity is made by opening its pidfd: with
/// `pidfd_open` refused it surfaces `Unsupported` naming the refusal, never "no member left".
///
/// Mutant: the sweep treats a group it could not list as empty (`Ok`).
#[cfg(target_os = "linux")]
#[cfg(feature = "tokio")]
#[skuld::test]
fn a_refused_pidfd_open_fails_the_async_graceful_shutdown_trees_group_sweep_naming_the_refusal() {
    for (code, name) in REFUSALS {
        let (result, _status) = async_act_under_refusal(code, true, |runtime, child| {
            assert_eq!(
                child.containment(),
                common::contain_without_cgroup_gives(),
                "{name}: the fixture must watch the root only"
            );
            runtime.block_on(child.graceful_shutdown_tree(Duration::from_secs(30)))
        });
        match result {
            Err(err @ Error::Unsupported { .. }) => {
                let Error::Unsupported { op, detail, .. } = &err else {
                    unreachable!("matched above")
                };
                assert!(op.starts_with("listing process group"), "{name}: {op}");
                let requirement =
                    format!("cosca requires pidfd_open (Linux \u{2265} 5.3), refused here: pidfd_open answered {name}");
                assert!(
                    detail.starts_with(&format!("{requirement}; "))
                        && detail.ends_with(
                            " was sent to the group, and the check of its members, any resend to them and the wait for them could not be made"
                        ),
                    "{name}: {detail}"
                );
            }
            other => panic!("{name}: expected Unsupported, got {other:?}"),
        }
    }
}

/// `spawn` gets its child's pidfd from the clone, so it needs no `pidfd_open`: with it refused by a
/// seccomp filter the spawn still succeeds, and the child is ended through its own handle.
///
/// Mutant: the spawn calls `pidfd_open`.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_seccomp_refused_pidfd_open_does_not_fail_a_spawn() {
    for (code, name) in REFUSALS {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().unwrap().to_string();
        let mut cmd = common::command(common::Console::Hidden);
        cmd.executable(common::testbin())
            .args(["cosca_testbin", "control-block", addr.as_str(), "R"]);
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    common::seccomp::deny_pidfd_open_on_this_thread(code);
                    let child = cmd
                        .spawn()
                        .unwrap_or_else(|e| panic!("{name}: a spawn needs no pidfd_open: {e:?}"));
                    child.kill().expect("kill through the handle the clone gave");
                    child.wait().expect("reap");
                })
                .join()
                .expect("the filtered thread");
        });
    }
}

/// A held spawn opens a pidfd of this process, for its child to watch, which `spawn` does not: a refused
/// `pidfd_open` fails it `Unsupported`, naming the request, before any child is made. No child is
/// left, not even a zombie, and the program never ran.
///
/// Mutants: the hold's refused `pidfd_open` is the bare `Io`; the hold opens it after the clone.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_seccomp_refused_pidfd_open_fails_a_held_spawn_unsupported() {
    for (code, name) in REFUSALS {
        let dir = tempfile::tempdir().expect("tempdir");
        let marker = dir.path().join("ran");
        let mut cmd = common::command(common::Console::Hidden);
        cmd.arg("/usr/bin/touch").arg(&marker);
        let (result, waited) = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    common::seccomp::deny_pidfd_open_on_this_thread(code);
                    let result = cmd.spawn_suspended();
                    (result, common::own_children_of_this_thread())
                })
                .join()
                .expect("the filtered thread")
        });
        assert_refused(
            result,
            "spawn_suspended_with(SuspendMode::HoldBeforeExec)",
            (code, name),
        );
        assert_eq!(waited, (-1, Some(libc::ECHILD)), "{name}: no child, not even a zombie");
        assert!(!marker.exists(), "{name}: the program never ran");
    }
}

/// The errnos [`assert_clone_refused`] has `clone(CLONE_PIDFD)` answer, with each one's name and whether
/// it is a refusal.
#[cfg(target_os = "linux")]
const CLONE_ROWS: [(i32, &str, bool); 3] = [
    (libc::EPERM, "EPERM", true),
    (libc::ENOSYS, "ENOSYS", true),
    (libc::EAGAIN, "EAGAIN", false),
];

/// A spawn whose `clone(CLONE_PIDFD)` is refused is `Unsupported` naming `spawn`, for the two errnos
/// that are refusals (`ENOSYS`, `EPERM`), and makes no child: this thread has none, live or zombie, and
/// the program never ran. Any other errno is the clone's own failure, `Io`. `build` makes the command
/// that writes `ran` to the file; `spawn` spawns it, on the filtered thread.
///
/// Mutants: the refusal is mapped to `Io`; an errno other than the two is a refusal.
#[cfg(target_os = "linux")]
fn assert_clone_refused<C: Send, T: std::fmt::Debug + Send>(
    build: impl Fn(std::fs::File) -> C,
    spawn: impl Fn(&mut C) -> Result<T, Error> + Send + Sync,
) {
    use std::io::Read;

    for (code, name, refusal) in CLONE_ROWS {
        let (mut reader, writer) = std::io::pipe().expect("pipe");
        let mut cmd = build(std::fs::File::from(std::os::fd::OwnedFd::from(writer)));
        let (result, waitid) = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    common::seccomp::deny_pidfd_clones_on_this_thread(code);
                    let result = spawn(&mut cmd);
                    (result, common::own_children_of_this_thread())
                })
                .join()
                .expect("the filtered thread")
        });
        match result {
            Err(e @ Error::Unsupported { .. }) if refusal => {
                let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").expect("the kernel release");
                assert_eq!(
                    e.to_string(),
                    format!(
                        "spawn is not supported on linux: cosca requires a clone that returns the child's \
                         pidfd (clone with CLONE_PIDFD; Linux \u{2265} 5.2), refused here: \
                         clone answered {name} (kernel {})",
                        release.trim_end()
                    )
                );
                assert_eq!(
                    cosca::error::first_os_code(&e),
                    Some(code),
                    "{name}: the errno is the source"
                );
            }
            Err(Error::Io(e)) if !refusal => assert_eq!(e.raw_os_error(), Some(code), "{name}: {e:?}"),
            other => panic!("a clone answering {name}: unexpected {other:?}"),
        }
        assert_eq!(waitid, (-1, Some(libc::ECHILD)), "{name}: no child, not even a zombie");
        drop(cmd);
        let mut out = String::new();
        reader.read_to_string(&mut out).expect("read to EOF");
        assert_eq!(out, "", "{name}: the program must not have run");
    }
}

#[cfg(target_os = "linux")]
#[skuld::test]
fn a_refused_clone_fails_the_spawn_unsupported_with_no_child() {
    assert_clone_refused(
        |stdout| {
            let mut cmd = common::command(common::Console::Hidden);
            cmd.args(["sh", "-c", "echo ran"]);
            cmd.stdout(cosca::Stdio::from_file(stdout)).expect("set stdout");
            cmd
        },
        |cmd| cmd.spawn(),
    );
}

/// [`a_refused_clone_fails_the_spawn_unsupported_with_no_child`] for the async spawn. `tokio::Command::spawn`
/// refuses outside a runtime, so the filtered thread enters one.
#[cfg(target_os = "linux")]
#[cfg(feature = "tokio")]
#[skuld::test]
fn a_refused_clone_fails_the_async_spawn_unsupported_with_no_child() {
    assert_clone_refused(
        |stdout| {
            let mut cmd = common::tokio_command(common::Console::Hidden);
            cmd.args(["sh", "-c", "echo ran"]);
            cmd.stdout(cosca::Stdio::from_file(stdout)).expect("set stdout");
            cmd
        },
        |cmd| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("a current-thread runtime");
            // The pool thread the spawn runs on is made by this thread, so it has the filter too.
            runtime.block_on(cmd.spawn())
        },
    );
}

#[path = "../src/test_harness.rs"]
mod test_harness;

fn main() {
    #[cfg(target_os = "linux")]
    common::install_log_capture();
    #[cfg(target_os = "linux")]
    common::temp_root::apply();
    let mut runner = skuld::TestRunner::new();
    runner.libtest_names();
    runner.require_known_labels();
    runner.run()
}
