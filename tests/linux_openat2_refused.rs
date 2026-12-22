//! `openat2` refused by a real seccomp filter: `ProcessId::current` still works, and a by-pid read
//! is `Unknown`, or `Gone` for a pid no process can hold. The unit tests state the refusal through
//! a `Kernel` fake; these tests make the kernel answer it.

#[cfg(target_os = "linux")]
use cosca::identity::{Existence, Liveness, ProcessId, Resolved};

#[cfg(target_os = "linux")]
#[path = "common/mod.rs"]
mod common;

#[cfg(target_os = "linux")]
use common::seccomp::OPENAT2_REFUSALS as REFUSALS;

#[cfg(target_os = "linux")]
use common::test_groups::{pidfd_group_signal, Group};

/// Above `PID_MAX_LIMIT` (2^22) yet a valid positive `kill` target, so `kill(pid, 0)` answers `ESRCH`.
#[cfg(target_os = "linux")]
const NO_PROCESS_CAN_HOLD: u32 = i32::MAX as u32;

/// Runs `f` on a thread with `openat2` refused with `errno`. A filter is per-thread and ends with
/// it, so the test's own thread keeps `openat2`.
#[cfg(target_os = "linux")]
fn with_openat2_refused<T: Send>(errno: i32, f: impl FnOnce() -> T + Send) -> T {
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                common::seccomp::deny_openat2_on_this_thread(errno);
                f()
            })
            .join()
            .expect("the filtered thread")
    })
}

/// A host where `openat2` is unavailable still has `/proc`, and `current()` reads `self/stat`
/// without it.
///
/// Mutant: `current_token` opens the checked `/proc` (it panics on the filtered thread).
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_seccomp_refused_openat2_leaves_current_working() {
    let ordinary = ProcessId::current();
    for (errno, _) in REFUSALS {
        with_openat2_refused(errno, || assert_eq!(ProcessId::current(), ordinary, "{errno}"));
    }
}

/// On pidfs (Linux 6.9+) a process is told by its pidfd, which needs no `/proc` view: a by-pid read
/// of a live pid, and the existence and liveness of an identity, answer without `openat2`, and a pid
/// no process can hold is `Gone`. (Below 6.9 the same reads are `Unknown` without `openat2`; the
/// unit rows in `identity::linux::read_tests` state that host.)
///
/// Mutants: a pidfs read asks the `/proc` view; an unavailable `openat2` hides an `ESRCH`.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_seccomp_refused_openat2_leaves_pidfs_by_pid_reads_working(#[fixture(pidfd_group_signal)] _group: &Group) {
    let id = ProcessId::current();
    for (errno, _) in REFUSALS {
        with_openat2_refused(errno, || {
            assert_eq!(ProcessId::of(std::process::id()), Resolved::Found(id), "{errno}");
            assert_eq!(id.exists(), Existence::Present, "{errno}");
            assert_eq!(id.is_alive(), Liveness::Alive, "{errno}");
            assert!(matches!(ProcessId::of(NO_PROCESS_CAN_HOLD), Resolved::Gone), "{errno}");
        });
    }
}

/// On pidfs the pidfd proves the identity, so an open needs no `/proc` view: it opens under a
/// refused `openat2`. (Below 6.9 it is `Unsupported` naming `openat2`; the unit rows in
/// `os_process::linux::open_tests` state that host.)
///
/// Mutant: the pidfs path reads the fdinfo or a `stat` through the `/proc` dirfd.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_seccomp_refused_openat2_leaves_a_pidfs_open_working(#[fixture(pidfd_group_signal)] _group: &Group) {
    let id = ProcessId::current();
    for (errno, _) in REFUSALS {
        let opened = with_openat2_refused(errno, || cosca::Process::open(id));
        assert!(matches!(opened, Ok(Some(_))), "{errno}: {opened:?}");
    }
}

/// A live worker thread's tid is no thread-group leader: on pidfs it opens only with
/// `PIDFD_THREAD`, which proves it, and the open then names the thread, with no `/proc` view.
///
/// Mutant: the thread arm decides by the `/proc` view.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_seccomp_refused_openat2_leaves_the_open_of_a_live_non_leader_tid_not_a_leader(
    #[fixture(pidfd_group_signal)] _group: &Group,
) {
    let (tid_tx, tid_rx) = std::sync::mpsc::channel();
    let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
    let worker = std::thread::spawn(move || {
        // SAFETY: SYS_gettid takes no arguments and always succeeds.
        tid_tx.send(unsafe { libc::syscall(libc::SYS_gettid) } as u32).unwrap();
        _ = stop_rx.recv();
    });
    let tid = tid_rx.recv().expect("the worker reports its tid");
    let id = ProcessId::of(tid).found().expect("the live worker's tid resolves");
    for (errno, _) in REFUSALS {
        let opened = with_openat2_refused(errno, || cosca::Process::open(id));
        assert!(
            matches!(opened, Err(cosca::error::Error::NotThreadGroupLeader { .. })),
            "{errno}: {opened:?}"
        );
    }
    drop(stop_tx);
    worker.join().expect("the worker ends");
}

// The scans, the walks and the teardowns =====

/// What an `Unsupported` that names the refusal says.
#[cfg(target_os = "linux")]
fn refused_detail(errno: &str) -> String {
    format!("cosca requires openat2 (Linux \u{2265} 5.6), refused here: openat2 answered {errno}")
}

/// `result` is `Unsupported` carrying exactly the refusal `(errno, its name)` and the errno as its
/// source, for the call `what`. Returns its `op`.
#[cfg(target_os = "linux")]
fn assert_unsupported_naming(result: Result<(), cosca::error::Error>, refusal: (i32, &str), what: &str) -> String {
    assert_unsupported_saying(result, refusal, what, &refused_detail(refusal.1))
}

/// [`assert_unsupported_naming`] for an `Unsupported` whose `detail` is `expected`.
#[cfg(target_os = "linux")]
fn assert_unsupported_saying(
    result: Result<(), cosca::error::Error>,
    refusal: (i32, &str),
    what: &str,
    expected: &str,
) -> String {
    let (errno, name) = refusal;
    let err = result.expect_err(&format!("{what} under an openat2 answering {name} must fail"));
    let cosca::error::Error::Unsupported { op, detail, .. } = &err else {
        panic!("{what} under an openat2 answering {name} must be Unsupported, got {err:?}");
    };
    assert_eq!(detail, expected, "{what} under {name}");
    assert_eq!(
        cosca::error::first_os_code(&err),
        Some(errno),
        "{what} under {name}: the errno is the source"
    );
    op.clone()
}

/// A child blocked on its control socket, walked by identity (`ContainMode::TreeWalk`).
#[cfg(target_os = "linux")]
fn spawn_treewalk_blocker() -> (cosca::Child, std::net::TcpStream) {
    let (child, control) = common::spawn_control_with("control-block", &["R"], false, |cmd| {
        cmd.contain_with(cosca::ContainMode::TreeWalk);
    });
    assert_eq!(child.containment(), cosca::Containment::TreeWalk);
    (child, control)
}

/// `parent` says the refusal on its own read of the process, and every query that takes the process
/// snapshot says it and warns of it: never "no parent", never "no children".
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_seccomp_refused_openat2_makes_parent_and_children_unsupported_naming_openat2_and_warned() {
    use cosca::identity::Recursive;

    let me = ProcessId::current();
    for (errno, name) in REFUSALS {
        let mark = common::log_mark();
        let results = with_openat2_refused(errno, || {
            [
                ("parent", me.parent().map(drop)),
                ("children(No)", me.children(Recursive::No).map(drop)),
                ("children(Yes)", me.children(Recursive::Yes).map(drop)),
            ]
        });
        for (call, result) in results {
            let op = assert_unsupported_naming(result, (errno, name), call);
            let expected = match call {
                "parent" => format!("identifying pid {}", me.pid()),
                _ => "listing the process table".to_owned(),
            };
            assert_eq!(op, expected, "{call} under {name}");
        }
        // Scoped to the snapshot's own emitter, so no other record carrying the text counts.
        let warned = format!(
            "enumerate::process_parents: listing the process table is not supported on linux: {}",
            refused_detail(name)
        );
        let warns = common::levels_since(mark, &warned)
            .into_iter()
            .filter(|level| *level == log::Level::Warn)
            .count();
        assert_eq!(
            warns, 2,
            "{name}: one warn each for children(No) and children(Yes), none for parent"
        );
    }
}

/// Another refusal of `openat2` is not the requirement: it is `Unassessable`.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_seccomp_refused_openat2_with_another_errno_is_not_unsupported_for_the_snapshot() {
    use cosca::identity::Recursive;

    let me = ProcessId::current();
    let result = with_openat2_refused(libc::ENOENT, || me.children(Recursive::No).map(drop));
    assert!(
        matches!(result, Err(cosca::error::Error::Unassessable { .. })),
        "{result:?}"
    );
}

/// An `openat2` answering `EACCES` is not the requirement: `Unassessable` carrying `EACCES`.
///
/// Mutant: the refusal set of `openat2` includes `EACCES`, or the errno is dropped.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_seccomp_refused_openat2_with_eacces_is_unassessable_carrying_eacces_for_the_snapshot() {
    use cosca::identity::Recursive;

    let me = ProcessId::current();
    let result = with_openat2_refused(libc::EACCES, || me.children(Recursive::No).map(drop));
    let err = result.expect_err("a /proc that cannot be opened cannot be listed");
    assert!(matches!(err, cosca::error::Error::Unassessable { .. }), "{err:?}");
    assert_eq!(cosca::error::first_os_code(&err), Some(libc::EACCES), "{err:?}");
}

/// A `Process` kills and terminates its tree by walking the snapshot, so both say the refusal and
/// signal nothing: the child leaves clean when its control socket is released.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_seccomp_refused_openat2_makes_process_kill_tree_and_terminate_tree_unsupported_naming_openat2() {
    for (errno, name) in REFUSALS {
        let (child, control) = common::spawn_blocker();
        let process = cosca::Process::open(child.id().expect("the spawn read the child's identity"))
            .expect("open")
            .expect("the child is running");
        let (killed, terminated) = with_openat2_refused(errno, || (process.kill_tree(), process.terminate_tree()));
        assert_unsupported_naming(killed, (errno, name), "kill_tree");
        let terminated = terminated.expect_err("terminate_tree: the refusal is the call's error");
        assert_eq!(
            terminated.outcome(),
            cosca::stop::SendOutcome::NotSent,
            "{name}: terminate_tree sent nothing: {terminated:?}"
        );
        assert_unsupported_naming(Err(terminated.into()), (errno, name), "terminate_tree");
        drop(control);
        let status = child.wait().expect("reap the child");
        assert!(
            status.success(),
            "{name}: nothing was sent, yet the child ended {status:?}"
        );
    }
}

/// A `Session` child lists its group through `/proc`: `kill_tree` and `terminate_tree` say the
/// refusal, as a wait or a spawn does, and not `Unassessable` with the kind buried in `source`. The
/// group's signal went out before the listing, and the detail says so.
///
/// Mutant: the detail claims nothing of the signal, as if nothing had been sent.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_seccomp_refused_openat2_makes_kill_tree_and_terminate_tree_of_a_session_unsupported_naming_openat2() {
    for (errno, name) in REFUSALS {
        let (child, control) = common::spawn_control("control-block", &["R"], true);
        // `setsid` makes the child its own group leader.
        let pgid = child.pid();
        let results = with_openat2_refused(errno, || {
            [
                ("kill_tree", "SIGKILL", child.kill_tree()),
                (
                    "terminate_tree",
                    "SIGTERM",
                    child.terminate_tree().map_err(cosca::error::Error::from),
                ),
            ]
        });
        for (call, signal, result) in results {
            let detail = format!(
                "{}; {signal} was sent to the group, and the check of its members, any resend to them and the wait for \
                 them could not be made",
                refused_detail(name)
            );
            let op = assert_unsupported_saying(result, (errno, name), call, &detail);
            assert_eq!(op, format!("listing process group {pgid}"), "{call} under {name}");
        }
        common::kill_tree_release_reap(&child, control);
    }
}

/// A `Session` child's `kill_tree` and `terminate_tree`, each of a fresh child, on a thread where `openat2`
/// is refused and the group's own send (`pidfd_send_signal` with `PIDFD_SIGNAL_PROCESS_GROUP`) answers
/// `group_errno`: the call's answer, by call and signal name.
#[cfg(target_os = "linux")]
fn tree_calls_with_group_send_answering(
    group_errno: i32,
) -> Vec<(&'static str, &'static str, Result<(), cosca::error::Error>)> {
    let (errno, _) = REFUSALS[0];
    let calls: [(&str, &str); 2] = [("kill_tree", "SIGKILL"), ("terminate_tree", "SIGTERM")];
    calls
        .into_iter()
        .map(|(call, signal)| {
            let (child, control) = common::spawn_control("control-block", &["R"], true);
            let result = std::thread::scope(|scope| {
                scope
                    .spawn(|| {
                        common::seccomp::deny_openat2_on_this_thread(errno);
                        common::seccomp::deny_group_signal_on_this_thread(None, group_errno);
                        match call {
                            "kill_tree" => child.kill_tree(),
                            _ => child.terminate_tree().map_err(cosca::error::Error::from),
                        }
                    })
                    .join()
                    .expect("the filtered thread")
            });
            // The leader's own send may have ended it already (`SIGTERM`), so how it ended is not asserted.
            child.kill_tree().expect("kill_tree");
            drop(control);
            child.wait().expect("reap the child");
            (call, signal, result)
        })
        .collect()
}

/// A group's send that reached no process (`ESRCH`), then a refused listing: the `Unsupported` says the
/// group's own signal reached none of its members, not that it was sent. (`kill_tree` then resends to the root.)
///
/// Mutant: the group's `ESRCH` is read as a send that reached the group.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_refused_listing_after_a_group_send_that_reached_nobody_says_so(#[fixture(pidfd_group_signal)] _group: &Group) {
    let (errno, name) = REFUSALS[0];
    for (call, signal, result) in tree_calls_with_group_send_answering(libc::ESRCH) {
        let detail = format!(
            "{}; the group's own {signal} reached none of its members, and the check of its members, any resend \
             to them and the wait for them could not be made",
            refused_detail(name)
        );
        assert_unsupported_saying(result, (errno, name), call, &detail);
    }
}

/// A group's send refused whole (`EPERM`), then a refused listing: the `Unsupported` says a `SIGTERM` reached the
/// leader alone, by its own send, and that the group's own `SIGKILL`, which no such send follows, reached no member.
///
/// Mutant: the leader's fallback is read as a send that reached the group.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_refused_listing_after_a_send_that_reached_the_leader_alone_says_so(#[fixture(pidfd_group_signal)] _group: &Group) {
    let (errno, name) = REFUSALS[0];
    for (call, signal, result) in tree_calls_with_group_send_answering(libc::EPERM) {
        let reached = match call {
            "kill_tree" => format!("the group's own {signal} reached none of its members"),
            _ => format!("{signal} was refused for the group and reached its leader alone"),
        };
        let detail = format!(
            "{}; {reached}, and the check of its members, any resend to them and the wait for them could not be made",
            refused_detail(name)
        );
        assert_unsupported_saying(result, (errno, name), call, &detail);
    }
}

/// Another refusal is not the requirement: a group that cannot be listed keeps its own error and
/// does not claim `openat2` is missing.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_seccomp_refused_openat2_with_another_errno_is_not_unsupported_for_a_group_listing() {
    let (child, control) = common::spawn_control("control-block", &["R"], true);
    let result = with_openat2_refused(libc::ENOENT, || child.kill_tree());
    match result {
        Err(cosca::error::Error::Unsupported { detail, .. }) => panic!("Unsupported: {detail}"),
        Err(e) => assert!(!e.to_string().contains("cosca requires openat2"), "{e}"),
        Ok(()) => panic!("a group that cannot be listed was reported as killed"),
    }
    common::kill_tree_release_reap(&child, control);
}

/// A `Session` child's group listing that fails on `EACCES` is `Unassessable` carrying `EACCES`:
/// the errno survives the listing's `io::Error`.
///
/// Mutant: the listing builds `io::Error::other(message)` and drops the errno.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_seccomp_refused_openat2_with_eacces_is_unassessable_carrying_eacces_for_a_session_kill_tree() {
    let (child, control) = common::spawn_control("control-block", &["R"], true);
    let result = with_openat2_refused(libc::EACCES, || child.kill_tree());
    let err = result.expect_err("a group that cannot be listed was reported as killed");
    assert!(matches!(err, cosca::error::Error::Unassessable { .. }), "{err:?}");
    assert_eq!(cosca::error::first_os_code(&err), Some(libc::EACCES), "{err:?}");
    common::kill_tree_release_reap(&child, control);
}

/// The walk could not find the descendants, and killing the root first would reparent them out of
/// any retry's reach: nothing is killed, the root included, and the error is returned.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_seccomp_refused_openat2_leaves_a_treewalk_roots_kill_tree_an_error_and_the_root_alive() {
    for (errno, name) in REFUSALS {
        let (child, control) = spawn_treewalk_blocker();
        let result = with_openat2_refused(errno, || child.kill_tree());
        assert_unsupported_naming(result, (errno, name), "kill_tree");
        drop(control);
        let status = child.wait().expect("reap the root");
        assert!(
            status.success(),
            "{name}: the root must not have been killed: {status:?}"
        );
    }
}

/// A retry once `openat2` answers again finds the tree and kills it.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_seccomp_refused_openat2_then_recovered_lets_kill_tree_retry() {
    for (errno, _) in REFUSALS {
        let (child, control) = spawn_treewalk_blocker();
        with_openat2_refused(errno, || child.kill_tree()).expect_err("the first attempt fails");
        common::kill_tree_release_reap(&child, control);
    }
}

/// The async twin of the `kill_tree` row above. The runtime is built and the child spawned before
/// the filter lands.
#[cfg(all(target_os = "linux", feature = "tokio"))]
#[skuld::test]
fn a_seccomp_refused_openat2_leaves_an_async_treewalk_roots_kill_tree_an_error_and_the_root_alive() {
    for (errno, name) in REFUSALS {
        // A thread of its own: the filter is per-thread, and lands after the spawn.
        let (result, status) = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .expect("a current-thread runtime");
                    let _entered = runtime.enter();
                    let (mut child, control) = runtime.block_on(common::spawn_control_async_with(
                        "control-block",
                        &["R"],
                        false,
                        |cmd| {
                            cmd.contain_with(cosca::ContainMode::TreeWalk);
                        },
                    ));
                    assert_eq!(child.containment(), cosca::Containment::TreeWalk);
                    common::seccomp::deny_openat2_on_this_thread(errno);
                    let result = runtime.block_on(child.kill_tree());
                    drop(control);
                    let status = runtime.block_on(child.wait()).expect("reap the root");
                    (result, status)
                })
                .join()
                .expect("the filtered thread")
        });
        assert_unsupported_naming(result, (errno, name), "kill_tree");
        assert!(
            status.success(),
            "{name}: the root must not have been killed: {status:?}"
        );
    }
}

/// A held spawn opens `/proc`, through which its child lists the descriptors it closes, which `spawn`
/// does not: with `openat2` refused, it fails `Unsupported`, naming the request and the refusal, before
/// any child is made. No child is left, not even a zombie, and the program never ran.
///
/// Mutant: the hold's refused `/proc` is the bare `Io`.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_refused_openat2_fails_a_held_spawn_before_any_child() {
    for (errno, name) in REFUSALS {
        let dir = tempfile::tempdir().expect("tempdir");
        let marker = dir.path().join("ran");
        let mut cmd = common::command(common::Console::Hidden);
        cmd.arg("/usr/bin/touch").arg(&marker);
        let (result, waited) = with_openat2_refused(errno, || {
            let result = cmd.spawn_suspended().map(drop);
            (result, common::own_children_of_this_thread())
        });
        let op = assert_unsupported_naming(result, (errno, name), "a held spawn");
        assert_eq!(op, "spawn_suspended_with(SuspendMode::HoldBeforeExec)", "{name}");
        assert_eq!(waited, (-1, Some(libc::ECHILD)), "{name}: no child, not even a zombie");
        assert!(!marker.exists(), "{name}: the program never ran");
    }
}

/// A drop whose group listing is refused warns of the refusal once, in its teardown warn: the listing does
/// not warn of it too. Only warns are counted: below Linux 6.9 the drop also reads the root's number
/// through `/proc` and says at debug that it could not.
///
/// Mutant: the listing warns of the refusal as well (two warns name it).
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_seccomp_refused_openat2_is_logged_once_by_a_session_childs_drop() {
    for (errno, name) in REFUSALS {
        let (child, control) = common::spawn_control("control-block", &["R"], true);
        let mark = common::log_mark();
        with_openat2_refused(errno, move || drop(child));
        let warns: Vec<_> = common::levels_since(mark, &refused_detail(name))
            .into_iter()
            .filter(|level| *level == log::Level::Warn)
            .collect();
        assert_eq!(warns, [log::Level::Warn], "{name}: one warn names the refusal");
        drop(control);
    }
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
