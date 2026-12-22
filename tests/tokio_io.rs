//! Async (tokio) I/O integration tests.

#[cfg(feature = "tokio")]
#[path = "common/mod.rs"]
mod common;
#[cfg(all(feature = "tokio", target_os = "linux"))]
use common::test_groups::{cgroup, Group};

#[cfg(feature = "tokio")]
#[skuld::test]
async fn async_spawn_status_reports_exit_code() {
    let mut cmd = common::tokio_command(common::Console::Hidden);
    cmd.executable(common::testbin()).args(["cosca_testbin", "exit", "7"]);
    assert_eq!(cmd.status().await.expect("status").code(), Some(7));
}

#[cfg(feature = "tokio")]
#[skuld::test]
async fn async_id_is_a_real_stable_identity() {
    // id() returns the stored ProcessId — a real, resolvable identity that survives wait.
    use std::io::Write as _;
    let (mut child, mut sock) = common::spawn_blocker_async().await;
    let id = child.id().expect("the spawn read the child's identity");
    let p = cosca::Process::open(id).expect("open").expect("the child is running");
    assert_eq!(p.id(), id);
    assert_eq!(
        id.exists(),
        cosca::identity::Existence::Present,
        "id() is a resolvable identity"
    );
    sock.write_all(b"x").expect("release");
    child.wait().await.expect("wait");
    assert_eq!(child.id(), Some(id), "id() stays the stable ProcessId after wait");
}

#[cfg(feature = "tokio")]
#[skuld::test]
async fn async_try_wait_is_none_before_exit_then_some_after() {
    // A blocker child is structurally wedged on its never-written socket → still running.
    let (mut child, mut sock) = common::spawn_blocker_async().await;
    assert!(
        child.try_wait().expect("try_wait").is_none(),
        "wedged child must be running"
    );
    use std::io::Write as _;
    sock.write_all(b"x").expect("release the child");
    child.wait().await.expect("wait"); // sync point: the exit, not a timer
    assert!(
        child.try_wait().expect("try_wait").is_some(),
        "reaped child reports Some"
    );
}

#[cfg(feature = "tokio")]
#[skuld::test]
async fn async_env_reaches_child() {
    let mut cmd = common::tokio_command(common::Console::Hidden);
    cmd.executable(common::testbin())
        .args(["cosca_testbin", "env", "SP_PLAN8"])
        .env("SP_PLAN8", "async");
    let out = cmd.output().await.expect("output");
    assert_eq!(out.stdout, b"SP_PLAN8=async\n");
}

#[cfg(feature = "tokio")]
#[skuld::test]
async fn async_output_captures_streams() {
    let mut cmd = common::tokio_command(common::Console::Hidden);
    cmd.executable(common::testbin())
        .args(["cosca_testbin", "emit", "5", "3"]);
    let out = cmd.output().await.expect("output");
    assert_eq!(out.stdout, vec![b'o'; 5]);
    assert_eq!(out.stderr, vec![b'e'; 3]);
    assert!(out.status.success());
}

#[cfg(feature = "tokio")]
#[skuld::test]
async fn async_communicate_is_deadlock_free() {
    // tee-both copies stdin to BOTH stdout and stderr; a non-concurrent reader would deadlock
    // once a pipe buffer fills. Concurrent try_join! must complete with all bytes on both.
    let mut cmd = common::tokio_command(common::Console::Hidden);
    cmd.executable(common::testbin()).args(["cosca_testbin", "tee-both"]);
    cmd.stdin(cosca::Stdio::pipe()).unwrap();
    cmd.stdout(cosca::Stdio::pipe()).unwrap();
    cmd.stderr(cosca::Stdio::pipe()).unwrap();
    let mut child = cmd.spawn().await.expect("spawn");
    let payload = common::test_pattern::pattern_bytes(4 * 1024 * 1024);
    let out = child.communicate(Some(payload.clone())).await.expect("communicate");
    assert_eq!(out.stdout, payload);
    assert_eq!(out.stderr, payload);
}

#[cfg(feature = "tokio")]
#[skuld::test]
async fn async_communicate_tolerates_early_stdin_close() {
    // A child that exits without reading all of stdin closes the pipe early; write_all then
    // yields BrokenPipe. communicate must treat that as EOF and still return captured output.
    let mut cmd = common::tokio_command(common::Console::Hidden);
    cmd.executable(common::testbin())
        .args(["cosca_testbin", "emit", "2", "0"]); // never reads stdin
    cmd.stdin(cosca::Stdio::pipe()).unwrap();
    cmd.stdout(cosca::Stdio::pipe()).unwrap();
    let mut child = cmd.spawn().await.expect("spawn");
    // 4 MiB > any pipe buffer, so write_all is still in flight when `emit` exits and closes its
    // stdin read end — deterministically forcing the BrokenPipe the tolerance branch handles.
    let out = child
        .communicate(Some(common::test_pattern::pattern_bytes(4 * 1024 * 1024)))
        .await
        .expect("communicate tolerates BrokenPipe");
    assert_eq!(out.stdout, vec![b'o'; 2]);
    assert!(out.status.success());
}

#[cfg(feature = "tokio")]
#[skuld::test]
async fn async_communicate_none_with_piped_stdin_signals_eof() {
    // Piped stdin + no input: the write future takes `Some(writer)`, skips the write, and drops the
    // writer to signal EOF. `tee-both` reads stdin to EOF, so with no input it must complete rather
    // than hang waiting on a stdin that never closes.
    let mut cmd = common::tokio_command(common::Console::Hidden);
    cmd.executable(common::testbin()).args(["cosca_testbin", "tee-both"]);
    cmd.stdin(cosca::Stdio::pipe()).unwrap();
    cmd.stdout(cosca::Stdio::pipe()).unwrap();
    cmd.stderr(cosca::Stdio::pipe()).unwrap();
    let mut child = cmd.spawn().await.expect("spawn");
    let out = child
        .communicate(None)
        .await
        .expect("communicate completes once EOF is signaled");
    assert!(
        out.stdout.is_empty() && out.stderr.is_empty(),
        "no input → tee-both emits nothing"
    );
    assert!(out.status.success());
}

/// Input for a child whose stdin is not piped is an `InvalidInput` error, and the piped stdout is
/// left in place for the next call.
///
/// Mutant: the bytes are dropped and `communicate` returns `Ok`.
#[cfg(feature = "tokio")]
#[skuld::test]
async fn async_communicate_input_without_a_piped_stdin_is_invalid_input() {
    let mut cmd = common::tokio_command(common::Console::Hidden);
    cmd.executable(common::testbin())
        .args(["cosca_testbin", "emit", "3", "0"]);
    cmd.stdin(cosca::Stdio::null()).unwrap();
    cmd.stdout(cosca::Stdio::pipe()).unwrap();
    let mut child = cmd.spawn().await.expect("spawn");
    let error = child
        .communicate(Some(b"x".to_vec()))
        .await
        .expect_err("input has nowhere to go");
    assert!(
        matches!(&error, cosca::error::Error::Io(e) if e.kind() == std::io::ErrorKind::InvalidInput),
        "{error:?}"
    );
    let out = child.communicate(None).await.expect("the pipes were not taken");
    assert_eq!(out.stdout, b"ooo");
}

#[cfg(feature = "tokio")]
#[skuld::test]
async fn async_read_errors_on_invalid_utf8() {
    let mut cmd = common::tokio_command(common::Console::Hidden);
    cmd.executable(common::testbin())
        .args(["cosca_testbin", "emit-raw", "61", "ff", "62"]);
    let err = cmd.read().await.expect_err("invalid utf-8 must error");
    let cosca::error::Error::MayHaveStarted { source, fate, .. } = &err else {
        panic!("expected MayHaveStarted, got {err:?}");
    };
    assert_eq!(*fate, cosca::error::ChildFate::Reaped, "`read` collected the exit");
    assert!(matches!(**source, cosca::error::Error::Io(ref e) if e.kind() == std::io::ErrorKind::InvalidData));
}

#[cfg(feature = "tokio")]
#[skuld::test] // NOT #[tokio::test] — verifies the no-runtime guard returns Err (not panic / deferred failure)
fn async_spawn_outside_runtime_errors() {
    let mut cmd = common::tokio_command(common::Console::Hidden);
    cmd.executable(common::testbin()).args(["cosca_testbin", "exit", "0"]);
    // No runtime to run it on: the first poll refuses.
    let mut spawn = std::pin::pin!(cmd.spawn());
    let std::task::Poll::Ready(refused) = std::future::Future::poll(
        spawn.as_mut(),
        &mut std::task::Context::from_waker(std::task::Waker::noop()),
    ) else {
        panic!("a spawn outside a tokio runtime must be refused on its first poll");
    };
    let err = refused.expect_err("spawn outside a tokio runtime must Err");
    assert!(matches!(err, cosca::error::Error::Io(_)), "got {err:?}");
}

// The async child's waits register with the reactor, so on Unix the spawn succeeds on a runtime
// without the IO driver and the child's first wait panics, as tokio does. The child is still torn
// down by its drop (see `Command::spawn`'s Runtime docs).
#[cfg(feature = "tokio")]
#[cfg(unix)]
#[skuld::test]
fn async_spawn_on_io_disabled_runtime_panics_at_the_first_wait_on_unix() {
    // Build the runtime OUTSIDE the observed region, so only the wait's panic — not the
    // runtime `.build().expect()` — can satisfy this test.
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("build an IO-disabled current-thread runtime");
    let pid = std::sync::atomic::AtomicU32::new(0);
    // The blocker reads a pipe this test holds the write end of (cosca owns no stdin end, so `wait`
    // closes none): it ends only by a kill, so the panic is the only way the wait can end.
    let (reader, _held_open) = std::io::pipe().expect("stdin pipe");
    let payload = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        rt.block_on(async {
            let mut cmd = common::tokio_command(common::Console::Hidden);
            cmd.args([common::stdin_blocker_program()]);
            cmd.stdin(cosca::Stdio::from_file(std::fs::File::from(
                std::os::fd::OwnedFd::from(reader),
            )))
            .unwrap();
            let mut child = cmd.spawn().await.expect("the spawn does not need the IO driver");
            pid.store(child.pid(), std::sync::atomic::Ordering::Relaxed);
            let _ = child.wait().await;
        })
    }))
    .expect_err("the first wait on an IO-disabled runtime must panic on Unix (it needs the IO driver)");
    let pid = pid.load(std::sync::atomic::Ordering::Relaxed);
    assert_ne!(pid, 0, "the spawn must have succeeded before the panic");
    // Gone, not a zombie: the drop that ran as the panic unwound reaped the child. `kill(pid, 0)`
    // sends nothing and answers `0` for a zombie too.
    // SAFETY: signal 0 only checks that the pid exists.
    let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    assert!(
        rc == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH),
        "the child must be torn down and reaped by its drop"
    );
    // Pin tokio's specific driver-absent panic, not merely "something, somewhere, panicked".
    let msg = payload
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| payload.downcast_ref::<&str>().copied())
        .unwrap_or("");
    assert!(
        msg.contains("IO is disabled"),
        "expected tokio's driver-absent panic, got: {msg:?}"
    );
}

#[cfg(feature = "tokio")]
#[cfg(windows)]
#[skuld::test]
fn async_spawn_on_io_disabled_runtime_succeeds_on_windows() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("build an IO-disabled current-thread runtime");
    let spawned = rt.block_on(async {
        let mut cmd = common::tokio_command(common::Console::Hidden);
        cmd.executable(common::testbin()).args(["cosca_testbin", "exit", "0"]);
        cmd.spawn().await.is_ok()
    });
    assert!(
        spawned,
        "on Windows, spawn does not require the IO driver at spawn time"
    );
}

#[cfg(feature = "tokio")]
#[skuld::test]
async fn async_chained_merge_is_unsupported() {
    // A merge whose target is itself a merge → Unsupported (mirrors the sync chained-merge test):
    // stderr -> stdout, and stdout -> stdin, so stdout's resolved kind is Merge.
    let mut cmd = common::tokio_command(common::Console::Hidden);
    cmd.executable(common::testbin()).args(["cosca_testbin", "exit", "0"]);
    cmd.stdout(cosca::Stdio::merge(cosca::Fd::STDIN)).unwrap();
    cmd.stderr(cosca::Stdio::merge(cosca::Fd::STDOUT)).unwrap();
    let err = cmd.spawn().await.expect_err("chained merges are unsupported");
    assert!(matches!(err, cosca::error::Error::Unsupported { .. }), "got {err:?}");
}

// A failed exec =====

/// A program no `PATH` holds fails the spawn before it could start: the error says so and carries
/// the OS's own.
#[cfg(feature = "tokio")]
#[skuld::test]
async fn an_async_spawn_of_a_missing_program_reports_that_nothing_started() {
    let mut cmd = common::tokio_command(common::Console::Hidden);
    cmd.args(["cosca-no-such-program-964"]);
    let err = cmd.spawn().await.expect_err("a missing program fails the spawn");
    assert_eq!(err.fate(), None, "the program never ran: {err:?}");
    let cosca::error::Error::Io(io_err) = &err else {
        panic!("expected the OS's own error, got {err:?}");
    };
    assert_eq!(io_err.kind(), std::io::ErrorKind::NotFound, "{io_err:?}");
    #[cfg(unix)]
    assert_eq!(io_err.raw_os_error(), Some(libc::ENOENT), "{io_err:?}");
}

/// A file without the execute bit fails the spawn before it could start, with `EACCES`.
#[cfg(all(unix, feature = "tokio"))]
#[skuld::test]
async fn an_async_spawn_of_a_non_executable_file_reports_that_nothing_started() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().expect("scratch directory");
    let file = dir.path().join("not-executable");
    std::fs::write(&file, b"not a program").expect("write the file");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).expect("drop the execute bits");
    let mut cmd = common::tokio_command(common::Console::Hidden);
    cmd.executable(&file).args(["not-executable"]);
    let err = cmd
        .spawn()
        .await
        .expect_err("a file without the execute bit fails the spawn");
    assert_eq!(err.fate(), None, "the program never ran: {err:?}");
    let cosca::error::Error::Io(io_err) = &err else {
        panic!("expected the OS's own error, got {err:?}");
    };
    assert_eq!(io_err.raw_os_error(), Some(libc::EACCES), "{io_err:?}");
}

#[cfg(feature = "tokio")]
#[skuld::test]
async fn async_run_builds_command_from_args() {
    // `run([...])` derives the program from the first arg (mirrors the sync run free fn).
    let s = cosca::tokio::run([common::testbin(), "echo-argv", "world"])
        .no_window()
        .read()
        .await
        .expect("read");
    assert_eq!(s, "world\n");
}

#[cfg(feature = "tokio")]
#[skuld::test]
async fn async_run_line_round_trips() {
    // `run_line(line)` routes through `.commandline()`: POSIX splits via shlex, Windows passes the
    // line through and derives the program from the first token (mirrors the sync round-trip test).
    let line = format!(r#""{}" echo-argv hello"#, common::testbin());
    let s = cosca::tokio::run_line(line).no_window().read().await.expect("read");
    assert_eq!(s, "hello\n");
}

// Windows only: an armed drop waits for the root on Linux and macOS, which this binary holds until
// after the drop, so a drop whose kills sent nothing would hang there. Their cases are
// `a_drop_kills_a_cgroup_root_and_its_members_and_removes_the_leaf`,
// `a_drop_kills_a_session_root_and_the_members_of_its_group` (Linux) and
// `a_drop_kills_an_fd_marker_root_and_the_members_of_its_tree` (macOS) in `src/tokio/child_drop_tests.rs`.
#[cfg(feature = "tokio")]
#[cfg(windows)]
#[skuld::test]
async fn async_drop_tears_down_a_contained_tree() {
    let (child, root, grand) = common::spawn_released_tree_async().await;
    // The containment assert guards the teardown below from passing for unrelated reasons.
    assert_eq!(
        child.containment(),
        cosca::Containment::JobObject,
        "Windows Strongest => JobObject"
    );
    drop(child);
    // No post-drop liveness assertion: the drop waits for neither root nor Job Object here; each
    // member's death is proven by how it ended.
    common::assert_members_torn_down(vec![(root, "the root"), (grand, "the grandchild")]);
}

// The mechanisms that still kill after the root has exited and its wait returned: a macOS fd
// marker's holder sweep and a Windows Job Object. This binary cannot reach the seams that release
// the tree at the kill, and a drop that killed nothing waits for it for ever.
#[cfg(feature = "tokio")]
#[cfg(any(windows, target_os = "macos"))]
#[skuld::test]
async fn async_drop_after_wait_still_tears_down_the_tree() {
    drop_after_wait_still_tears_down_the_tree().await;
}

#[cfg(feature = "tokio")]
#[cfg(any(windows, target_os = "macos"))]
async fn drop_after_wait_still_tears_down_the_tree() {
    // After awaiting the root's exit the drop has no root left to signal,
    // so the tree teardown must come from attached.hard_kill() — proven by how the grandchild ended.
    // The drop stays the killer: `wait_tree` never kills, so waiting on it first would hang.
    common::install_log_capture();
    let (mut child, root, grand) = common::spawn_released_tree_async().await;
    assert_eq!(
        child.containment(),
        common::contain_without_cgroup_gives(),
        "contained spawn must engage the mechanism it asked for"
    );
    let root_id = child.id().expect("the spawn read the child's identity");
    // The echoing root leaves only when its socket closes.
    root.sock
        .shutdown(std::net::Shutdown::Both)
        .expect("release the root so it exits");
    child.wait().await.expect("wait sees the root exit");
    assert_eq!(root_id.is_alive(), cosca::identity::Liveness::Dead, "root exited");
    drop(child); // root already exited → nothing to signal; attached.hard_kill must still kill the grandchild
    drop(root);
    common::assert_members_torn_down(vec![(grand, "the grandchild, after the root was waited")]);
}

#[cfg(feature = "tokio")]
/// `kill_tree()` before `wait()` is how a process-group tree is ended when the root will be waited
/// on: the group kill happens while the live root still pins its number. Both members give EOF (or
/// a reset) once killed and echo a byte otherwise, so a probe proves the teardown with no wait on a
/// signal's delivery.
#[cfg(unix)]
#[skuld::test]
async fn async_kill_tree_before_wait_tears_down_the_tree() {
    let common::AsyncEchoTree {
        mut child,
        mut root,
        mut grand,
        ..
    } = common::spawn_echo_tree_async_configured("spawn-grandchild-echo", |cmd| {
        cmd.contain_with(cosca::ContainMode::Session);
    })
    .await;
    let grand_id = common::last_reported_grandchild_id().expect("the grandchild's identity");
    child.kill_tree().await.expect("kill_tree");
    common::assert_exited(grand_id, "the grandchild");
    // The root still holds its socket, so a kill that did not come leaves it alive and the wait
    // below unbounded: prove both members dead first.
    common::assert_dead(&mut root, "the root after kill_tree");
    common::assert_dead(&mut grand, "the grandchild not torn down by kill_tree before wait");
    child.wait().await.expect("wait reaps the killed root");
    drop(child);
}

#[cfg(feature = "tokio")]
#[skuld::test]
async fn async_detach_leaves_the_tree_running() {
    use std::io::{Read as _, Write as _};
    let (mut child, mut root, grand) =
        common::spawn_grandchild_async(|cmd| _ = common::contain_without_cgroup_async(cmd)).await;
    assert_eq!(
        child.containment(),
        common::contain_without_cgroup_gives(),
        "contained spawn must engage the mechanism it asked for"
    );
    let root_id = child.id().expect("the spawn read the child's identity");
    child.detach().expect("detach");
    drop(child); // detached → Drop must NOT kill
                 // Positive liveness (no race — we never signaled it): a buggy detach that let Drop kill the
                 // root would make this false.
    assert_eq!(
        root_id.is_alive(),
        cosca::identity::Liveness::Alive,
        "detach must leave the root running after the handle drops"
    );
    // Release it and observe a CLEAN voluntary exit (Ok(0) EOF), distinct from a kill's reset.
    root.write_all(b"x").expect("release the live root");
    let mut buf = [0u8; 1];
    assert!(
        matches!(root.read(&mut buf), Ok(0)),
        "released root exits cleanly (EOF)"
    );
    drop(grand); // its socket closes → the reparented grandchild exits
}

#[cfg(feature = "tokio")]
#[skuld::test]
async fn async_kill_on_drop_false_leaves_the_root_running() {
    // `kill_on_drop(false)` disarms the drop, so the teardown (hard_kill + the root's kill) must
    // not run and the root stays alive. Proven by positive liveness on the
    // never-signaled root (race-free, mirroring async_detach_leaves_the_tree_running).
    // UNCONTAINED on purpose: `Tree::None` isolates the early-return itself from the
    // containment resource's own drop, which
    // `async_kill_on_drop_false_leaves_a_contained_tree_running` covers separately.
    use std::io::{Read as _, Write as _};
    let (child, mut root, _grand) = common::spawn_grandchild_async_with(|_| {}, false).await;
    let root_id = child.id().expect("the spawn read the child's identity");
    drop(child); // kill_on_drop(false) → Drop early-returns; teardown must NOT run
    assert_eq!(
        root_id.is_alive(),
        cosca::identity::Liveness::Alive,
        "kill_on_drop(false) must leave the root running after the handle drops"
    );
    // Release it and observe a CLEAN voluntary exit (Ok(0) EOF), best-effort tearing the tree down.
    // `_grand` drops here too → its socket closes → the reparented grandchild exits.
    root.write_all(b"x").expect("release the live root");
    let mut buf = [0u8; 1];
    assert!(
        matches!(root.read(&mut buf), Ok(0)),
        "released root exits cleanly (EOF)"
    );
}

#[cfg(feature = "tokio")]
#[skuld::test]
async fn async_kill_on_drop_false_leaves_a_contained_tree_running() {
    // The spawn disarms the resource (see `Tree::honor_kill_on_drop`). On Linux this is a process
    // group, whose disarm is a no-op;
    // `linux_cgroup_v2_async_kill_on_drop_false_leaves_the_tree_running` pins the leaf's.
    use std::io::{Read as _, Write as _};
    let (child, mut root, grand) =
        common::spawn_grandchild_async_with(|cmd| _ = common::contain_without_cgroup_async(cmd), false).await;
    assert_eq!(
        child.containment(),
        common::contain_without_cgroup_gives(),
        "contained spawn must engage the mechanism it asked for"
    );
    let root_id = child.id().expect("the spawn read the child's identity");
    drop(child); // contained + kill_on_drop(false) → nothing may kill the tree
    assert_eq!(
        root_id.is_alive(),
        cosca::identity::Liveness::Alive,
        "kill_on_drop(false) must leave a CONTAINED tree running after the handle drops"
    );
    root.write_all(b"x").expect("release the live root");
    let mut buf = [0u8; 1];
    assert!(
        matches!(root.read(&mut buf), Ok(0)),
        "released root exits cleanly (EOF)"
    );
    drop(grand); // its socket closes → the reparented grandchild exits
}

#[cfg(feature = "tokio")]
/// `detach()` must leave a cgroup-contained tree running: `CgroupLeaf::drop` kills an occupied
/// leaf unless the detach disarmed it. Proven by a byte round trip through both members.
#[cfg(target_os = "linux")]
#[skuld::test]
async fn linux_cgroup_v2_async_detach_leaves_the_tree_running(#[fixture(cgroup)] _group: &Group) {
    assert_async_opted_out_tree_survives(true, |mut child| child.detach().expect("detach")).await;
}

#[cfg(feature = "tokio")]
/// `kill_on_drop(false)` must leave a cgroup-contained tree running, as `detach()` does (see
/// `Tree::honor_kill_on_drop`).
#[cfg(target_os = "linux")]
#[skuld::test]
async fn linux_cgroup_v2_async_kill_on_drop_false_leaves_the_tree_running(#[fixture(cgroup)] _group: &Group) {
    assert_async_opted_out_tree_survives(false, drop).await;
}

#[cfg(feature = "tokio")]
/// Async twin of `linux_cgroup_v2_kill_on_drop_false_send_kill_tree_still_waits_for_the_leaf_to_drain`
/// in `spawn_io.rs`, with the wait made explicit: the async `Drop` of an opted-out handle that
/// killed its tree waits for the drain on the dropping thread, so this pins the path that never
/// blocks, where the caller awaited the drain first and the drop has nothing left to wait for.
///
/// `kill_tree().await` (which awaits the drain itself), `wait()` for the root, and
/// `wait_tree().await` once more. After it the leaf reads `populated 0`, so the drop's one `rmdir`
/// removes it, and nothing is warned.
#[cfg(target_os = "linux")]
#[skuld::test]
async fn linux_cgroup_v2_async_kill_tree_then_wait_tree_then_drop_leaves_no_leaf(#[fixture(cgroup)] _group: &Group) {
    common::install_log_capture();
    let common::AsyncEchoTree {
        mut child,
        mut root,
        mut grand,
        grand_pid,
    } = common::spawn_echo_tree_async(false).await;
    assert_eq!(child.containment(), cosca::Containment::CgroupV2);
    let leaf = common::cgroup::cgroup_of(grand_pid);
    let _leaf_cleanup = common::cgroup::LeafGuard::new(leaf.clone());

    let grand_id = cosca::identity::ProcessId::of(grand_pid)
        .found()
        .expect("the live grandchild's identity");

    let mark = common::log_mark();
    child.kill_tree().await.expect("kill_tree");
    common::assert_exited(grand_id, "the grandchild");
    common::assert_dead(&mut root, "the root after kill_tree");
    common::assert_dead(&mut grand, "the grandchild after kill_tree");
    child.wait().await.expect("reap the root");
    child.wait_tree().await.expect("wait_tree");
    drop(child);

    assert!(
        !leaf.exists(),
        "a drop after wait_tree must find the leaf drained and remove it: {}",
        leaf.display()
    );
    assert_eq!(
        common::levels_since(mark, &leaf.display().to_string()),
        Vec::<log::Level>::new(),
        "a leaf that was removed must not be warned about"
    );
    drop((root, grand));
}

#[cfg(feature = "tokio")]
/// Shared body of the two async cgroup opt-out tests: assert the tree got `CgroupV2`, release
/// the handle through `opt_out`, prove both members alive, then remove the leaf the tree keeps.
#[cfg(target_os = "linux")]
async fn assert_async_opted_out_tree_survives(kill_on_drop: bool, opt_out: impl FnOnce(cosca::tokio::Child)) {
    let common::AsyncEchoTree {
        child,
        mut root,
        mut grand,
        grand_pid,
    } = common::spawn_echo_tree_async(kill_on_drop).await;
    assert_eq!(
        child.containment(),
        cosca::Containment::CgroupV2,
        "a process group's disarm is a no-op, so only CgroupV2 tests the leaf's"
    );
    let leaf = common::cgroup::cgroup_of(grand_pid);
    let _leaf_cleanup = common::cgroup::LeafGuard::new(leaf.clone());
    assert!(
        leaf.file_name()
            .is_some_and(|n| n.to_string_lossy().starts_with("cosca-")),
        "the tree must be in a cosca leaf, got {}",
        leaf.display()
    );

    opt_out(child);

    common::assert_echoes(&mut root, "the opted-out root");
    common::assert_echoes(&mut grand, "the opted-out grandchild");

    // Release both: each read returns Ok(0) and the member exits on its own.
    drop(root);
    drop(grand);
    common::cgroup::drain_and_remove_leaf(&leaf);
}

// The zombie check for a dropped root is `tokio_armed_drop_reaps_before_returning` in the library's
// tests: the armed drop reaps the root before it returns (`docs/principles.md`, principle 3).

// Arbitrary fd (n>=3) — Unix only, wired via fd_map (async mirror of spawn_io.rs) =====

#[cfg(feature = "tokio")]
/// Async twin of sync `unix_fd3_pipe_round_trips`: the testbin's `fd3-echo` mode reads fd 3
/// and copies it to stdout. Write a known payload into the parent write end, close it (EOF),
/// read stdout to EOF — no timers, fully deterministic.
#[cfg(unix)]
#[skuld::test]
async fn async_unix_fd3_pipe_round_trips() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut cmd = common::tokio_command(common::Console::Hidden);
    cmd.executable(common::testbin()).args(["cosca_testbin", "fd3-echo"]);
    cmd.stdout(cosca::Stdio::pipe()).expect("stdout pipe");
    cmd.fd(3, cosca::Stdio::pipe_in()).expect("fd 3 pipe_in");
    let mut child = cmd.spawn().await.expect("spawn with fd 3");
    let mut stdout = child.stdout().expect("stdout reader");
    let mut fd3_writer = child.fd_write_end(cosca::Fd::from(3)).expect("fd 3 writer");

    fd3_writer.write_all(b"hello fd3").await.expect("write to fd 3");
    drop(fd3_writer); // EOF on the child's fd 3 read end

    let mut buf = Vec::new();
    stdout.read_to_end(&mut buf).await.expect("read stdout");
    drop(stdout);
    let _ = child.wait().await;

    assert_eq!(buf, b"hello fd3");
}

#[cfg(feature = "tokio")]
/// Async twin of sync `unix_fd3_null_is_accepted`: fd 3 as `Stdio::null()` spawns, the child
/// reads immediate EOF from /dev/null and produces no output, exiting cleanly.
#[cfg(unix)]
#[skuld::test]
async fn async_unix_fd3_null_is_accepted() {
    use tokio::io::AsyncReadExt;
    let mut cmd = common::tokio_command(common::Console::Hidden);
    cmd.executable(common::testbin()).args(["cosca_testbin", "fd3-echo"]);
    cmd.stdout(cosca::Stdio::pipe()).expect("stdout pipe");
    cmd.fd(3, cosca::Stdio::null()).expect("fd 3 null");
    let mut child = cmd.spawn().await.expect("spawn with null fd 3");
    let mut stdout = child.stdout().expect("stdout reader");
    let mut buf = Vec::new();
    stdout.read_to_end(&mut buf).await.expect("read stdout");
    let status = child.wait().await.expect("reap");
    assert!(buf.is_empty(), "null fd 3 is immediate EOF — no echo, got {buf:?}");
    assert_eq!(status.code(), Some(0));
}

// Windows fd >= 3 routes through the async raw `CreateProcessW` backend (Plan 12 Task 8): the
// MSVCRT fd-table wires the descriptor and the parent end is the overlapped pipe tokio adopts.
// Its round-trips (both directions) + contained twin live in `tests/raw_windows_async.rs`,
// alongside the rest of the raw-backend proofs.

#[cfg(feature = "tokio")]
/// fd 3 as pipe_out: the testbin's `fd3-write` mode writes a token to fd 3; the parent
/// reads it back via the reactor-registered `fd_read_end`.
#[cfg(unix)]
#[skuld::test]
async fn async_unix_fd3_pipe_out_delivers_child_bytes() {
    use tokio::io::AsyncReadExt;
    let mut cmd = common::tokio_command(common::Console::Hidden);
    cmd.executable(common::testbin())
        .args(["cosca_testbin", "fd3-write", "fd3-token"]);
    cmd.fd(3, cosca::Stdio::pipe_out()).expect("fd 3 pipe_out");
    let mut child = cmd.spawn().await.expect("spawn with fd 3 out");
    let mut fd3_reader = child.fd_read_end(cosca::Fd::from(3)).expect("fd 3 reader");
    let mut buf = Vec::new();
    fd3_reader.read_to_end(&mut buf).await.expect("read fd 3");
    let _ = child.wait().await;
    assert_eq!(buf, b"fd3-token");
}

#[cfg(feature = "tokio")]
/// Async twin of sync `unix_fd_out_of_range_fails_spawn_cleanly_not_abort`: an out-of-range but
/// syscall-representable child fd (far beyond any real process' open-file limit) must fail the
/// SPAWN with an ordinary `Err` — never `Ok` followed by the child dying of SIGABRT.
///
/// Deliberately NOT `i32::MAX` (that's `async_unix_fd_i32_max_fails_spawn_cleanly_not_abort`,
/// the pathological edge that used to overflow `command-fds`' own arithmetic): this test's own
/// `child_fd`, 100_000, only fails because `RestoreRlimitNofile` deterministically lowers this
/// process' `RLIMIT_NOFILE` first — see the sync twin's doc for why a fixed large value alone is
/// runner-dependent on Linux.
#[cfg(unix)]
#[skuld::test]
async fn async_unix_fd_out_of_range_fails_spawn_cleanly_not_abort() {
    let Some(done) = common::test_own_process::own_process(
        common::test_own_process::test_path!(async_unix_fd_out_of_range_fails_spawn_cleanly_not_abort),
        common::spawn_locked,
    ) else {
        return;
    };
    let _rlimit_guard = common::RestoreRlimitNofile::lower_to(&done, 256);

    let mut cmd = common::tokio_command(common::Console::Hidden);
    cmd.executable(common::testbin())
        .args(["cosca_testbin", "exit", "0"])
        .fd(100_000, cosca::Stdio::null())
        .expect("fd() itself accepts an out-of-range but representable number");
    let err = cmd
        .spawn()
        .await
        .expect_err("dup2 onto an unachievable fd number must fail the spawn with Err, not abort");
    let cosca::error::Error::Io(io_err) = err else {
        panic!("expected a plain Io error (propagated via the child's error pipe), got {err:?}");
    };
    assert_eq!(
        io_err.raw_os_error(),
        Some(libc::EBADF),
        "dup2 onto an out-of-range target must fail with EBADF specifically, got {io_err:?}"
    );
}

#[cfg(feature = "tokio")]
/// Async twin of sync `unix_fd_i32_max_fails_spawn_cleanly_not_abort`: `fd(i32::MAX, ...)` must
/// fail — never abort the child — with an ordinary `Err` from `spawn()`. `Command::fd()` itself
/// accepts `i32::MAX`; the failure happens post-fork, at `dup2`, exactly like any other
/// out-of-range child fd (`EBADF`).
#[cfg(unix)]
#[skuld::test]
async fn async_unix_fd_i32_max_fails_spawn_cleanly_not_abort() {
    let mut cmd = common::tokio_command(common::Console::Hidden);
    cmd.executable(common::testbin())
        .args(["cosca_testbin", "exit", "0"])
        .fd(i32::MAX, cosca::Stdio::null())
        .expect("fd() itself accepts i32::MAX — install() does too");
    let err = cmd
        .spawn()
        .await
        .expect_err("dup2 onto i32::MAX must fail the spawn with Err, not abort");
    let cosca::error::Error::Io(io_err) = err else {
        panic!("expected a plain Io error (propagated via the child's error pipe), got {err:?}");
    };
    assert_eq!(
        io_err.raw_os_error(),
        Some(libc::EBADF),
        "dup2 onto i32::MAX must fail with EBADF specifically, got {io_err:?}"
    );
}

#[cfg(feature = "tokio")]
/// Async twin of sync `a_mapped_fd_does_not_leak_into_a_stderr_pipe_when_fd2_is_closed`: with
/// this process' own fd 2 closed and freed, a plain `fd(3, null)` mapping must not end up
/// readable as the child's stderr just because `install()`'s own bookkeeping happens to source
/// or park something at that exact number. `sh -c 'echo LEAK >&3'` writes to the child's fd 3;
/// the parent's stderr pipe must receive nothing.
#[cfg(unix)]
#[skuld::test]
async fn async_a_mapped_fd_does_not_leak_into_a_stderr_pipe_when_fd2_is_closed() {
    use tokio::io::AsyncReadExt;

    let Some(done) = common::test_own_process::own_process(
        common::test_own_process::test_path!(async_a_mapped_fd_does_not_leak_into_a_stderr_pipe_when_fd2_is_closed),
        common::spawn_locked,
    ) else {
        return;
    };

    let _restore = common::test_stdio::RestoreStdio::close(&done, &[2]);

    let mut cmd = common::tokio_command(common::Console::Hidden);
    cmd.executable("/bin/sh").args(["sh", "-c", "echo LEAK >&3"]);
    cmd.stderr(cosca::Stdio::pipe()).expect("stderr pipe");
    cmd.fd(3, cosca::Stdio::null()).expect("fd 3 null");
    let mut child = cmd.spawn().await.expect("spawn");
    let mut stderr = child.stderr().expect("stderr reader");
    let mut buf = Vec::new();
    stderr.read_to_end(&mut buf).await.expect("read stderr");
    let _ = child.wait().await;

    assert!(
        buf.is_empty(),
        "the stderr pipe must not receive fd 3's bytes ('LEAK'), got {buf:?}"
    );
}

#[cfg(feature = "tokio")]
/// Async twin of sync `relocating_a_low_parent_fd_keeps_spawn_errors_reported`: with this
/// process' own fd 1 and fd 2 closed, `.stdout(Stdio::from_file(...))` and
/// `.stderr(Stdio::from_file(...))`'s `try_clone`s land their dup'd targets at 3 or above (the
/// from_file source files are already open at some higher number before `spawn()` even starts
/// resolving anything). What lands at fd 1 and fd 2 instead are the `fd(5, null)` and `fd(6,
/// null)` mappings' own null sources — the lowest numbers free at the point each is opened —
/// followed by an always-invalid `fd(i32::MAX, null)` mapping (`i32::MAX` exceeds Linux's
/// `nr_open` ceiling, so it fails `dup2` regardless of the runner's own `ulimit -n`; the exact
/// numeric value isn't otherwise significant here — only that it reliably fails). Relocating a
/// low mapping source out of `install()` must not free that exact number back to the OS before
/// `std_cmd.spawn()`'s own internal fd allocation (its child-to-parent error-reporting pipe) is
/// done with it — see `fd_map::install`'s module docs. The spawn must fail cleanly (`Err`), and
/// the stderr file must receive nothing (no leaked exec-error-pipe bytes).
#[cfg(unix)]
#[skuld::test]
async fn async_relocating_a_low_parent_fd_keeps_spawn_errors_reported() {
    use std::io::{Read, Seek, SeekFrom};

    let Some(done) = common::test_own_process::own_process(
        common::test_own_process::test_path!(async_relocating_a_low_parent_fd_keeps_spawn_errors_reported),
        common::spawn_locked,
    ) else {
        return;
    };

    let out_f = tempfile::tempfile().expect("tempfile for stdout target");
    let mut err_f = tempfile::tempfile().expect("tempfile for stderr target");

    let _restore = common::test_stdio::RestoreStdio::close(&done, &[1, 2]);

    let mut cmd = common::tokio_command(common::Console::Hidden);
    cmd.executable("/bin/sh").args(["sh", "-c", "true"]);
    cmd.stdout(cosca::Stdio::from_file(out_f.try_clone().expect("clone stdout target")))
        .expect("stdout from_file");
    cmd.stderr(cosca::Stdio::from_file(err_f.try_clone().expect("clone stderr target")))
        .expect("stderr from_file");
    cmd.fd(5, cosca::Stdio::null()).expect("fd 5 null");
    cmd.fd(6, cosca::Stdio::null()).expect("fd 6 null");
    cmd.fd(i32::MAX, cosca::Stdio::null()).expect("fd i32::MAX null");

    let err = cmd
        .spawn()
        .await
        .expect_err("a relocated low parent fd must fail the spawn cleanly, not corrupt it into Ok");

    let mut buf = Vec::new();
    err_f.seek(SeekFrom::Start(0)).expect("seek stderr target");
    err_f.read_to_end(&mut buf).expect("read stderr target");

    assert!(
        matches!(err, cosca::error::Error::Io(_)),
        "expected a plain Io error, got {err:?}"
    );
    assert!(
        buf.is_empty(),
        "the stderr target file must receive nothing — no leaked exec-error-pipe bytes, got {buf:?}"
    );
}

#[cfg(feature = "tokio")]
/// A wrong-direction accessor must NOT consume the stashed end (the put-back arm): after
/// the mismatched take returns `None`, the correctly-directioned accessor still yields a
/// WORKING end — proven by a full round-trip, both directions.
#[cfg(unix)]
#[skuld::test]
async fn async_fd3_wrong_direction_take_puts_the_end_back() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // pipe_in: the read-accessor first (wrong) must not lose the write end.
    let mut cmd = common::tokio_command(common::Console::Hidden);
    cmd.executable(common::testbin()).args(["cosca_testbin", "fd3-echo"]);
    cmd.stdout(cosca::Stdio::pipe()).expect("stdout pipe");
    cmd.fd(3, cosca::Stdio::pipe_in()).expect("fd 3 pipe_in");
    let mut child = cmd.spawn().await.expect("spawn");
    assert!(
        child.fd_read_end(cosca::Fd::from(3)).is_none(),
        "wrong direction is None"
    );
    let mut w = child
        .fd_write_end(cosca::Fd::from(3))
        .expect("the write end survives the wrong-direction take");
    w.write_all(b"put-back").await.expect("write");
    drop(w);
    let mut buf = Vec::new();
    child
        .stdout()
        .expect("stdout")
        .read_to_end(&mut buf)
        .await
        .expect("read");
    let _ = child.wait().await;
    assert_eq!(buf, b"put-back");

    // pipe_out: the write-accessor first (wrong) must not lose the read end.
    let mut cmd = common::tokio_command(common::Console::Hidden);
    cmd.executable(common::testbin())
        .args(["cosca_testbin", "fd3-write", "still-here"]);
    cmd.fd(3, cosca::Stdio::pipe_out()).expect("fd 3 pipe_out");
    let mut child = cmd.spawn().await.expect("spawn");
    assert!(
        child.fd_write_end(cosca::Fd::from(3)).is_none(),
        "wrong direction is None"
    );
    let mut r = child
        .fd_read_end(cosca::Fd::from(3))
        .expect("the read end survives the wrong-direction take");
    let mut buf = Vec::new();
    r.read_to_end(&mut buf).await.expect("read fd 3");
    let _ = child.wait().await;
    assert_eq!(buf, b"still-here");
}

// Merge into a piped target (all platforms; our-owned pipes) =====

#[cfg(feature = "tokio")]
#[skuld::test]
async fn async_merge_stderr_onto_stdout_combines_output() {
    use tokio::io::AsyncReadExt;
    let mut cmd = common::tokio_command(common::Console::Hidden);
    // Same scenario as sync merge_stderr_onto_stdout_combines_output (tests/spawn_io.rs):
    // emit 3 bytes to stdout, 2 to stderr; merged, all 5 arrive on the one stdout pipe.
    cmd.executable(common::testbin())
        .args(["cosca_testbin", "emit", "3", "2"]);
    cmd.stdout(cosca::Stdio::pipe()).expect("stdout pipe");
    cmd.stderr(cosca::Stdio::merge(cosca::Fd::STDOUT))
        .expect("stderr merge");
    let mut child = cmd.spawn().await.expect("spawn merged");
    let mut reader = child.stdout().expect("merged stdout reader");
    let mut buf = Vec::new();
    reader.read_to_end(&mut buf).await.expect("read merged");
    drop(reader);
    let _ = child.wait().await;
    // All 5 bytes arrive; order between stdout/stderr is unspecified, but the COUNTS are
    // exact — a regression that drops stderr and doubles stdout cannot pass.
    assert_eq!(
        buf.len(),
        5,
        "expected 5 bytes (3 stdout + 2 stderr merged), got {buf:?}"
    );
    assert_eq!(
        buf.iter().filter(|&&b| b == b'o').count(),
        3,
        "3 stdout bytes, got {buf:?}"
    );
    assert_eq!(
        buf.iter().filter(|&&b| b == b'e').count(),
        2,
        "2 stderr bytes, got {buf:?}"
    );
}

#[cfg(feature = "tokio")]
#[skuld::test]
async fn async_merge_into_unpiped_targets_still_works() {
    // Regression: merge into null stays on the existing (non-owned) path.
    let mut cmd = common::tokio_command(common::Console::Hidden);
    cmd.executable(common::testbin())
        .args(["cosca_testbin", "emit", "3", "2"]);
    cmd.stdout(cosca::Stdio::null()).expect("stdout null");
    cmd.stderr(cosca::Stdio::merge(cosca::Fd::STDOUT))
        .expect("stderr merge");
    let mut child = cmd.spawn().await.expect("spawn");
    let status = child.wait().await.expect("reap");
    assert_eq!(status.code(), Some(0));
}

#[cfg(feature = "tokio")]
#[skuld::test]
async fn async_communicate_reads_a_merged_stream() {
    let mut cmd = common::tokio_command(common::Console::Hidden);
    cmd.executable(common::testbin())
        .args(["cosca_testbin", "emit", "3", "2"]);
    cmd.stdout(cosca::Stdio::pipe()).expect("stdout pipe");
    cmd.stderr(cosca::Stdio::merge(cosca::Fd::STDOUT))
        .expect("stderr merge");
    let mut child = cmd.spawn().await.expect("spawn");
    let out = child.communicate(None).await.expect("communicate");
    assert_eq!(
        out.stdout.len(),
        5,
        "merged bytes arrive on stdout, got {:?}",
        out.stdout
    );
    assert!(out.stderr.is_empty(), "stderr was merged away");
}

#[cfg(feature = "tokio")]
#[skuld::test]
async fn async_merged_stream_accessor_has_take_semantics() {
    // stdout() as a piped merge target: first take yields the reader, second is None.
    let mut cmd = common::tokio_command(common::Console::Hidden);
    cmd.executable(common::testbin())
        .args(["cosca_testbin", "emit", "3", "2"]);
    cmd.stdout(cosca::Stdio::pipe()).expect("stdout pipe");
    cmd.stderr(cosca::Stdio::merge(cosca::Fd::STDOUT))
        .expect("stderr merge");
    let mut child = cmd.spawn().await.expect("spawn");
    let first = child.stdout();
    assert!(first.is_some(), "first stdout() take yields the merged reader");
    assert!(
        child.stdout().is_none(),
        "second stdout() take must be None (take semantics)"
    );
    // The MERGING slot (stderr) has no pipe of its own, so no stream.
    assert!(child.stderr().is_none(), "a merged-away slot yields no stream");
    drop(first); // close the parent end so the child's writes cannot block forever
    let _ = child.wait().await;
}

#[cfg(feature = "tokio")]
#[skuld::test]
async fn async_non_merged_stream_accessor_has_take_semantics() {
    // Without a merge, stdin/stdout/stderr keep plain take-semantics: each piped slot's parent end
    // is held in the child's `pipes` map until taken.
    let mut cmd = common::tokio_command(common::Console::Hidden);
    cmd.executable(common::testbin())
        .args(["cosca_testbin", "emit", "5", "0"]);
    cmd.stdin(cosca::Stdio::pipe()).expect("stdin pipe");
    cmd.stdout(cosca::Stdio::pipe()).expect("stdout pipe");
    cmd.stderr(cosca::Stdio::null()).expect("stderr null");
    let mut child = cmd.spawn().await.expect("spawn");

    assert!(child.stdin().is_some(), "first stdin() take");
    assert!(child.stdin().is_none(), "second stdin() take is None");
    assert!(child.stdout().is_some(), "first stdout() take");
    assert!(child.stdout().is_none(), "second stdout() take is None");
    assert!(child.stderr().is_none(), "stderr is null, so takes are always None");

    let _ = child.wait().await;
}

#[cfg(feature = "tokio")]
/// In-direction merge target on ALL platforms: stdin is piped and stderr merges into it. The
/// child's `stdin-split-echo` mode reads EXACTLY 3 bytes from fd 0, then fd 2 to EOF: dup'd
/// descriptors share ONE pipe, so `abc|def` proves the merging slot's handle is a LIVE dup
/// of that pipe — a silently skipped dup could not produce the tail. Parent writes through the
/// `stdin()` writer, EOF by drop.
#[skuld::test]
async fn async_merge_into_piped_stdin_feeds_the_merged_child() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut cmd = common::tokio_command(common::Console::Hidden);
    cmd.executable(common::testbin())
        .args(["cosca_testbin", "stdin-split-echo", "3"]);
    cmd.stdin(cosca::Stdio::pipe()).expect("stdin pipe");
    cmd.stdout(cosca::Stdio::pipe()).expect("stdout pipe");
    cmd.stderr(cosca::Stdio::merge(cosca::Fd::STDIN))
        .expect("stderr merges into stdin");
    let mut child = cmd.spawn().await.expect("spawn merged-stdin child");
    let mut stdin = child.stdin().expect("stdin writer");
    stdin.write_all(b"abcdef").await.expect("write");
    drop(stdin); // buffered data is delivered first, then EOF (verified teardown order)
    let mut buf = Vec::new();
    child
        .stdout()
        .expect("stdout reader")
        .read_to_end(&mut buf)
        .await
        .expect("read echo");
    let _ = child.wait().await;
    assert_eq!(buf, b"abc|def");
}

#[cfg(feature = "tokio")]
/// fd >= 3 as a merge SOURCE into a piped Out target: `resolve_stdio` makes fd 3 a dup of stdout's
/// child end, which the fd map installs (never silently dropped). testbin's `fd3-write` emits its
/// token on fd 3, so it arrives on the stdout reader.
#[cfg(unix)]
#[skuld::test]
async fn async_fd3_source_merges_into_piped_stdout() {
    use tokio::io::AsyncReadExt;
    let mut cmd = common::tokio_command(common::Console::Hidden);
    cmd.executable(common::testbin())
        .args(["cosca_testbin", "fd3-write", "fd3-merged"]);
    cmd.stdout(cosca::Stdio::pipe()).expect("stdout pipe");
    cmd.fd(3, cosca::Stdio::merge(cosca::Fd::STDOUT))
        .expect("fd 3 merges into stdout");
    let mut child = cmd.spawn().await.expect("spawn");
    let mut buf = Vec::new();
    child
        .stdout()
        .expect("stdout reader")
        .read_to_end(&mut buf)
        .await
        .expect("read");
    let _ = child.wait().await;
    assert_eq!(buf, b"fd3-merged");
}

#[cfg(feature = "tokio")]
/// fd >= 3 as a merge SOURCE into a piped In target (one parent writer, several child read
/// fds — the user-decided shape): fd 3 is a dup of stdin's read end; testbin's
/// `fd3-echo` copies fd 3 to stdout, so the parent's stdin writes round-trip through the DUP.
#[cfg(unix)]
#[skuld::test]
async fn async_fd3_source_merges_into_piped_stdin() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut cmd = common::tokio_command(common::Console::Hidden);
    cmd.executable(common::testbin()).args(["cosca_testbin", "fd3-echo"]);
    cmd.stdin(cosca::Stdio::pipe()).expect("stdin pipe");
    cmd.stdout(cosca::Stdio::pipe()).expect("stdout pipe");
    cmd.fd(3, cosca::Stdio::merge(cosca::Fd::STDIN))
        .expect("fd 3 merges into stdin");
    let mut child = cmd.spawn().await.expect("spawn");
    let mut stdin = child.stdin().expect("stdin writer");
    stdin.write_all(b"via-the-dup").await.expect("write");
    drop(stdin); // the parent writer is the ONLY write end — drop is EOF for the child
    let mut buf = Vec::new();
    child
        .stdout()
        .expect("stdout reader")
        .read_to_end(&mut buf)
        .await
        .expect("read");
    let _ = child.wait().await;
    assert_eq!(buf, b"via-the-dup");
}

// Death-watched accept =====

#[cfg(feature = "tokio")]
/// Awaits `fut` on this test's own thread and returns the message it panicked with. The runtime is
/// `current_thread`, so a spawned task runs on this thread and the thread-local
/// `common::last_reported_grandchild` is visible to the test.
async fn panic_message_of<T: Send + 'static>(fut: impl std::future::Future<Output = T> + Send + 'static) -> String {
    let join_err = match ::tokio::spawn(fut).await {
        Ok(_) => panic!("the future returned instead of panicking"),
        Err(e) => e,
    };
    assert!(join_err.is_panic(), "expected the task to panic, got: {join_err:?}");
    common::panic_message(join_err.into_panic())
}

#[cfg(feature = "tokio")]
fn assert_died_before_connecting(message: &str, pid: u32) {
    assert!(
        message.contains(&format!("the control target (pid {pid}) died before it connected")),
        "expected pid {pid} to be reported as died before it connected, got: {message:?}"
    );
}

#[cfg(feature = "tokio")]
/// Async sibling of the sync `death_watch_spawn_control_panics_if_its_death_watch_is_ever_reverted_to_a_plain_accept`
/// regression in `tests/process.rs` — same mutant coverage, for `spawn_control_async`.
#[skuld::test]
async fn death_watch_spawn_control_async_panics_if_its_death_watch_is_ever_reverted_to_a_plain_accept() {
    let message = panic_message_of(common::spawn_control_async("--not-a-real-mode", &[], false)).await;
    assert!(message.contains("died before it connected"), "got: {message:?}");
}

#[cfg(feature = "tokio")]
/// Async sibling of `death_watch_spawn_tree_panics_if_its_death_watch_is_ever_reverted_to_a_plain_accept`.
#[skuld::test]
async fn death_watch_spawn_tree_async_panics_if_its_death_watch_is_ever_reverted_to_a_plain_accept() {
    let message = panic_message_of(common::spawn_tree_async("--not-a-real-mode", |_| {})).await;
    assert!(message.contains("died before it connected"), "got: {message:?}");
}

#[cfg(feature = "tokio")]
async fn bind_and_spawn(args: &[&str], ack: bool) -> (::tokio::net::TcpListener, cosca::tokio::Child) {
    let (listener, addr) = common::bind_async_listener();
    let mut cmd = common::tokio_command(common::Console::Hidden);
    let mut argv = vec![common::testbin().to_string()];
    argv.extend(args.iter().map(|a| a.replace("{addr}", &addr)));
    cmd.args(argv);
    if ack {
        cmd.env(common::ACK_ENV, "1");
    }
    (listener, cmd.spawn().await.expect("spawn"))
}

#[cfg(feature = "tokio")]
/// A target that dies before connecting makes `accept_or_die_async` panic naming it, not hang.
#[skuld::test]
async fn death_watch_accept_or_die_async_panics_loudly_when_the_target_dies_first() {
    let (listener, mut child) = bind_and_spawn(&["--not-a-real-mode"], false).await;
    let pid = child.pid();
    let message = panic_message_of(async move { common::accept_or_die_async(&listener, &mut child).await }).await;
    assert_died_before_connecting(&message, pid);
}

#[cfg(feature = "tokio")]
/// A target that connects and exits without waiting for the ack is dead whether or not its
/// connection reached the accept queue. The child has exited first (unreaped on Unix).
#[skuld::test]
async fn death_watch_accept_or_die_async_reports_a_target_that_connected_and_exited_without_the_ack_as_dead() {
    let (listener, mut child) = bind_and_spawn(&["control-once", "{addr}", "R"], false).await;
    let pid = child.pid();
    #[cfg(unix)]
    let status = common::zombie_exit_status(pid);
    #[cfg(windows)]
    let status = child.wait().await.expect("wait for the target to exit");
    assert!(status.success(), "control-once should exit 0, got {status}");
    let message = panic_message_of(async move { common::accept_or_die_async(&listener, &mut child).await }).await;
    assert_died_before_connecting(&message, pid);
}

#[cfg(feature = "tokio")]
/// An opted-in target sends its tag only after `accept_or_die_async` wrote the ack.
#[skuld::test]
async fn death_watch_accept_or_die_async_acks_the_connection_it_accepts() {
    use std::io::{Read as _, Write as _};
    let (listener, mut child) = bind_and_spawn(&["control-block", "{addr}", "R"], true).await;
    let mut sock = common::accept_or_die_async(&listener, &mut child).await;
    let mut tag = [0u8; 1];
    sock.read_exact(&mut tag).expect("the acked target sends its tag");
    assert_eq!(&tag, b"R");
    sock.write_all(b"x").expect("release");
    child.wait().await.expect("reap");
}

#[cfg(feature = "tokio")]
/// Async twin of `death_watch_accept_or_die_also_reports_a_gone_descendant_as_dead`.
#[skuld::test]
async fn death_watch_accept_or_die_async_also_reports_a_gone_descendant_as_dead() {
    use std::process::Stdio;
    let (listener, _addr) = common::bind_async_listener();
    let mut cmd = common::tokio_command(common::Console::Hidden);
    // Alive and silent until its stdin closes: the target must outlive the accept below, and
    // `hold-until-stdin-eof` ends only when its stdin closes (the panic's unwind closes it).
    cmd.args([common::testbin().to_string(), "hold-until-stdin-eof".to_string()]);
    cmd.stdin(cosca::Stdio::pipe()).expect("stdin pipe");
    let mut target = cmd.spawn().await.expect("spawn the live target");
    let target_stdin = target.stdin().expect("the target's piped stdin");
    let mut gone = common::spawn_locked(
        std::process::Command::new(common::testbin())
            .arg("hold-until-stdin-eof")
            .stdin(Stdio::piped()),
    )
    .expect("spawn the descendant");
    let gone_id = cosca::identity::ProcessId::of(gone.id())
        .found()
        .expect("the live descendant resolves");
    drop(gone.stdin.take());
    gone.wait().expect("reap the descendant: its identity is now Gone");
    drop(gone); // Windows: closing the handle is what makes `OpenProcess` fail for the pid

    // `target_stdin` is declared after `target`, so the unwind closes it first and `target`'s waiting
    // drop can reap.
    let message = panic_message_of(async move {
        let (mut target, _release) = (target, target_stdin);
        common::accept_or_die_async_also(&listener, &mut target, Some(gone_id)).await
    })
    .await;
    assert_died_before_connecting(&message, gone_id.pid());
}

#[cfg(feature = "tokio")]
/// Only the GRANDCHILD dies (root alive, connected): the panic names the grandchild the root
/// reported.
#[skuld::test]
async fn death_watch_spawn_tree_async_panics_when_the_grandchild_dies_before_connecting_while_the_root_lives() {
    let message = panic_message_of(common::spawn_tree_async("spawn-grandchild-dies", |_| {})).await;
    // The async `Child` was dropped by the unwind before `panic_message_of` returned; the drop only
    // sends the kill.
    common::wait_for_last_async_root();
    let grandchild = common::last_reported_grandchild().expect("the root reported its grandchild");
    assert_died_before_connecting(&message, grandchild);
}

#[cfg(feature = "tokio")]
/// [`spawn_echo_tree_async`]'s twin of the test above.
#[skuld::test]
async fn death_watch_spawn_echo_tree_async_panics_when_the_grandchild_dies_before_connecting_while_the_root_lives() {
    let message = panic_message_of(common::spawn_echo_tree_async_mode("spawn-grandchild-echo-dies", true)).await;
    common::wait_for_last_async_root();
    let grandchild = common::last_reported_grandchild().expect("the root reported its grandchild");
    assert_died_before_connecting(&message, grandchild);
}

#[cfg(feature = "tokio")]
/// The root reports a live grandchild, then exits without connecting: the main loop fails on the
/// root.
#[skuld::test]
async fn death_watch_spawn_tree_async_panics_when_the_root_dies_after_reporting_before_connecting() {
    async_root_dies_after_reporting().await;
}

#[cfg(feature = "tokio")]
/// The test above with the root's exit complete before the harness first looks at it.
#[skuld::test]
async fn death_watch_spawn_tree_async_panics_when_the_root_dies_after_reporting_before_the_harness_looks() {
    let seam = common::reapable_after_release();
    let message = async_root_dies_after_reporting().await;
    assert_died_before_connecting(&message, seam.root().expect("the seam waited on the released root"));
}

#[cfg(feature = "tokio")]
/// Returns the helper's panic message. The tree is contained; the helper ends it before unwinding
/// where it can (a cgroup or a process group), and the unwind's drop kills it otherwise. The unwind drops the `Child`
/// before `panic_message_of` returns, but the drop only sends the kill, so wait for the exit by
/// identity.
async fn async_root_dies_after_reporting() -> String {
    common::install_log_capture();
    let mark = common::log_mark();
    let message = panic_message_of(common::spawn_tree_async_ending_a_failure(
        "spawn-grandchild-report-then-exit",
    ))
    .await;
    assert!(message.contains("died before it connected"), "got: {message:?}");
    common::wait_for_the_dropped_trees_grandchild(mark, &message);
    common::wait_for_last_async_root();
    let grandchild = common::last_reported_grandchild().expect("the root reported before it exited");
    assert!(
        !message.contains(&format!("(pid {grandchild})")),
        "the live grandchild must not be the one blamed: {message:?}"
    );
    message
}

#[cfg(feature = "tokio")]
/// The root connects to the report address and exits without reporting.
#[skuld::test]
async fn death_watch_spawn_tree_async_panics_when_the_root_dies_before_reporting_the_grandchild_pid() {
    let message = panic_message_of(common::spawn_tree_async("spawn-grandchild-report-eof", |_| {})).await;
    common::wait_for_last_async_root();
    assert!(
        message.contains("died before it reported the grandchild pid"),
        "got: {message:?}"
    );
}

#[cfg(feature = "tokio")]
/// The async twin of the sync test of the same name in `process.rs`.
#[skuld::test]
async fn death_watch_spawn_tree_ending_a_failure_ends_a_tree_whose_root_reported_no_grandchild() {
    let message = panic_message_of(common::spawn_tree_async_ending_a_failure("spawn-grandchild-report-eof")).await;
    common::wait_for_last_async_root();
    assert!(
        message.contains("died before it reported the grandchild pid"),
        "got: {message:?}"
    );
}

#[path = "../src/test_harness.rs"]
mod test_harness;

fn main() {
    #[cfg(feature = "tokio")]
    common::temp_root::apply();
    let mut runner = skuld::TestRunner::new();
    runner.libtest_names();
    runner.require_known_labels();
    runner.run()
}

/// The async twin of `calls_cut_short_lose_and_repeat_nothing`: however often the deadline cuts the call, every
/// byte goes in once and comes out once, in order. The first call is a zero poll, and the input is larger than
/// the pipes, so one cut at least is certain.
///
/// Mutants: a cut loses or repeats bytes, or closes a pipe; the deadline is ignored.
#[cfg(feature = "tokio")]
#[skuld::test]
async fn async_calls_cut_short_lose_and_repeat_nothing() {
    use cosca::{CommunicateOutcome, Stdio};

    let input = common::test_pattern::pattern_bytes(4 << 20);
    let mut cmd = common::tokio_command(common::Console::Hidden);
    cmd.executable(common::testbin()).args(["cosca_testbin", "tee-both"]);
    cmd.stdin(Stdio::pipe()).expect("stdin");
    cmd.stdout(Stdio::pipe()).expect("stdout");
    cmd.stderr(Stdio::pipe()).expect("stderr");
    let mut child = cmd.spawn().await.expect("spawn");
    let (mut rest, mut stdin_open) = (&input[..], true);
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let mut cuts = 0;
    let status = loop {
        let timeout = std::time::Duration::from_millis(if cuts == 0 { 0 } else { 1 });
        match child
            .communicate_timeout(stdin_open.then(|| rest.to_vec()), timeout)
            .await
            .expect("communicate_timeout")
        {
            CommunicateOutcome::Finished(last) => {
                stdout.extend(last.stdout);
                stderr.extend(last.stderr);
                break last.status;
            }
            CommunicateOutcome::TimedOut(partial) => {
                cuts += 1;
                stdout.extend(partial.stdout);
                stderr.extend(partial.stderr);
                rest = &rest[partial.written..];
                stdin_open = partial.stdin_open;
            }
        }
    };
    assert!(cuts > 0, "no call was cut");
    assert!(status.success());
    assert!(stdout == input, "stdout");
    assert!(stderr == input, "stderr");
}
