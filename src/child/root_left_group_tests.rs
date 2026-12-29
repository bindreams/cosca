//! A process group's kill and a root that moved itself to another group: the kill neither reaches it
//! nor waits for it, and a root that stayed is waited for. The root is this test binary, re-executed
//! as [`fixture_root_leaves_its_group`], since only the root can move itself once it has `exec`ed.

use std::io::BufRead as _;
use std::os::unix::process::ExitStatusExt as _;

use crate::child::spawn::identity_group_tests::Container;
use crate::containment::{Call, KillTree};
use crate::identity::{HostKernel, ProcessId};
use crate::test_child::Console;

/// The group the fixture moves itself to, or [`STAY`]. Its presence also tells the fixture it was
/// re-executed on purpose.
const JOIN_ENV: &str = "COSCA_FIXTURE_ROOT_JOINS_PGID";
const STAY: &str = "stay";
/// The fixture's line naming its member, once it has moved.
const MEMBER_LINE: &str = "COSCA_ROOT_MEMBER";

/// A contained root, the member it left in its group, and what keeps both running.
struct Spawned {
    child: crate::Child,
    member: ProcessId,
    /// Both block reading it; dropping it ends them.
    _writer: crate::PipeWriter,
    /// Kept open, so a late write of the fixture's harness finds a reader.
    _stdout: std::io::BufReader<crate::PipeReader>,
}

/// A root contained by a process group, which starts a member in its group and then, given `join`,
/// moves itself to the group `join`.
fn spawn_root(join: Option<i32>) -> Spawned {
    let (stdin, writer) = crate::test_child::held_writer_stdin();
    let mut cmd = crate::test_child::command(Console::Hidden);
    cmd.executable(std::env::current_exe().expect("current_exe"))
        .args(crate::test_child::fixture_argv(crate::test_child::fixture_path!(
            fixture_root_leaves_its_group
        )));
    crate::test_reexec::scrub_env(|var| _ = cmd.env_remove(var));
    cmd.env(JOIN_ENV, join.map_or_else(|| STAY.to_owned(), |pgid| pgid.to_string()));
    cmd.stdin(stdin).expect("set stdin");
    cmd.stdout(crate::Stdio::pipe()).expect("set stdout");
    let mut child = {
        let (mode, _forced) = Container::Leafless.arm();
        cmd.contain_with(mode);
        cmd.spawn().expect("spawn the root")
    };
    assert_eq!(child.containment(), crate::Containment::ProcessGroup);
    let mut stdout = std::io::BufReader::new(child.stdout().expect("piped stdout"));
    let member = loop {
        let mut line = String::new();
        let read = stdout.read_line(&mut line).expect("read the fixture");
        assert_ne!(read, 0, "the fixture ended before naming its member");
        if let Some(pid) = line.trim().strip_prefix(MEMBER_LINE) {
            let pid: u32 = pid.trim().parse().expect("the member's pid");
            break ProcessId::of(pid).found().expect("the member's identity");
        }
    };
    // SAFETY: a read of a pid this process has not reaped.
    let pgid = unsafe { libc::getpgid(child.pid() as i32) };
    assert_eq!(pgid, join.unwrap_or(child.pid() as i32), "control: the root's group");
    Spawned {
        child,
        member,
        _writer: writer,
        _stdout: stdout,
    }
}

/// Whether the root has exited, by one look that reaps nothing.
fn root_exited(child: &crate::Child) -> bool {
    child
        .proc
        .exited_by(crate::wait::deadline_from(std::time::Duration::ZERO))
        .expect("look at the root")
}

/// The group this test process is in, of this session: one a root may join.
fn own_group() -> i32 {
    // SAFETY: no arguments.
    unsafe { libc::getpgrp() }
}

/// What the tree's one kill says of the root (`Tree::kill`), with nothing waited for.
fn kill_reports_root_killed(child: &crate::Child) -> bool {
    let root = child.proc.hold(child.pid());
    let call = Call {
        walk: None,
        walk_follows: &|| true,
    };
    let killed = child.tree.kill(Some(&root), call, KillTree::Waiting);
    killed.answer.expect("the group's kill completed");
    child.proc.exit().is_certain()
}

/// Kills `root` through its pid, which this handle pins unreaped, and reaps it.
fn kill_and_reap(child: &crate::Child) {
    // SAFETY: the root is this handle's unreaped child, so its pid names it.
    assert_eq!(
        unsafe { libc::kill(child.pid() as i32, libc::SIGKILL) },
        0,
        "kill the root"
    );
    let status = child.wait().expect("reap the root");
    assert_eq!(status.signal(), Some(libc::SIGKILL), "{status:?}");
}

/// The group's kill does not report a root that moved to another group as killed, so nothing waits for
/// it.
///
/// Mutant: a kill that completed is taken to have ended the root.
#[skuld::test]
fn a_group_kill_does_not_report_a_root_that_moved_to_another_group() {
    let root = spawn_root(Some(own_group()));

    assert!(!kill_reports_root_killed(&root.child), "the moved root was not reached");

    assert!(
        crate::containment::tree_kill::wait_for_member(&HostKernel, root.member, None).expect("wait for the member"),
        "the member that stayed in the group was killed"
    );
    assert!(!root_exited(&root.child), "the moved root was not killed");
    kill_and_reap(&root.child);
}

/// The group's kill reports a root that stayed in its group as killed.
///
/// Mutant: the group reports no root.
#[skuld::test]
fn a_group_kill_reports_a_root_that_stayed_in_its_group() {
    let root = spawn_root(None);

    assert!(
        kill_reports_root_killed(&root.child),
        "the root in the group was reached"
    );

    let status = root.child.wait().expect("reap the root");
    assert_eq!(status.signal(), Some(libc::SIGKILL), "{status:?}");
}

/// A send-only group kill records a root that stayed in its group as ended, and one that moved to
/// another group as not: a later `kill_tree` or tree shutdown decides its wait for the root by it.
///
/// Mutant: the send-only kill drops the group's word that it reached the root.
#[skuld::test]
fn a_send_only_group_kill_records_whether_it_reached_the_root() {
    let stayed = spawn_root(None);
    stayed.child.send_kill_tree().expect("the group's kill");
    assert!(
        stayed.child.proc.exit().is_certain(),
        "the root in the group was reached"
    );
    let status = stayed.child.wait().expect("reap the root");
    assert_eq!(status.signal(), Some(libc::SIGKILL), "{status:?}");

    let moved = spawn_root(Some(own_group()));
    moved.child.send_kill_tree().expect("the group's kill");
    assert!(!moved.child.proc.exit().is_certain(), "the moved root was not reached");
    kill_and_reap(&moved.child);
}

/// `kill_tree` returns without waiting for a root that moved to another group: the member that stayed is
/// dead, and the root runs until the test kills it. The call's answer is read only after that kill, so
/// a call that waited for the root ends all the same.
///
/// Mutant: `kill_tree` fails, or its kill reaches the moved root.
#[skuld::test]
fn kill_tree_leaves_a_root_that_moved_to_another_group_running() {
    let root = spawn_root(Some(own_group()));
    let (sent, answered) = std::sync::mpsc::channel();

    std::thread::scope(|scope| {
        scope.spawn(|| sent.send(root.child.kill_tree()).expect("send the answer"));
        assert!(
            crate::containment::tree_kill::wait_for_member(&HostKernel, root.member, None)
                .expect("wait for the member"),
            "the member that stayed in the group was killed"
        );
        assert!(!root_exited(&root.child), "the moved root was not killed");
        // SAFETY: the root is this handle's unreaped child, so its pid names it.
        assert_eq!(unsafe { libc::kill(root.child.pid() as i32, libc::SIGKILL) }, 0);
        answered.recv().expect("the call answered").expect("kill_tree");
    });
    let status = root.child.wait().expect("reap the root");
    assert_eq!(status.signal(), Some(libc::SIGKILL), "{status:?}");
}

/// `kill_tree` waits for a root that stayed in its group: it has exited when the call returns.
///
/// Mutant: the group's kill does not report the root it reached, so the call returns before it exits.
#[skuld::test]
fn kill_tree_waits_for_a_root_that_stayed_in_its_group() {
    let root = spawn_root(None);

    root.child.kill_tree().expect("kill_tree");

    assert!(root_exited(&root.child), "the root was waited for");
    assert!(
        crate::containment::tree_kill::wait_for_member(&HostKernel, root.member, Some(std::time::Instant::now()))
            .expect("look at the member"),
        "the member was waited for"
    );
    let status = root.child.wait().expect("reap the root");
    assert_eq!(status.signal(), Some(libc::SIGKILL), "{status:?}");
}

/// A drop whose group could not be listed after its kill (no descriptor is left to open `/proc` with) reaps the
/// root, which the kill reached through its handle. Its one warn is the listing's, for the members nothing
/// looked at; it says nothing of the root.
///
/// Mutant: a failed listing leaves the root's reach not known, so the drop warns of it and does not wait for it.
#[skuld::test]
fn a_drop_whose_group_could_not_be_listed_reaps_the_root() {
    if !crate::containment::cgroup::test_support::alone(crate::test_child::fixture_path!(
        a_drop_whose_group_could_not_be_listed_reaps_the_root
    )) {
        return;
    }
    crate::log_capture::install();
    let root = spawn_root(None);
    let pid = root.child.pid();
    let mark = crate::log_capture::mark();

    let refused = crate::test_child::refuse_new_descriptors();
    drop(root.child);
    drop(refused);

    let warns = crate::log_capture::warns_since(mark, "");
    assert!(
        matches!(warns.as_slice(), [warn] if warn.contains("could not be listed after SIGKILL")
            && !warn.contains("is not known to have reached")),
        "{warns:?}"
    );
    assert!(!crate::test_child::is_unreaped_child(pid), "the drop reaped the root");
}

/// `graceful_shutdown_tree` of a root that moved to another group answers at once that its kill did not reach
/// the root, which runs on with the handle, instead of reaping it; with a timeout too, instead of waiting it out.
/// The timed call runs first: a call that reaps the root answers `TimedOut` there, by assertion, before the
/// untimed call, which would wait for ever.
///
/// Mutant: the root is reaped after the sweep whatever the sweep reached.
#[skuld::test]
fn graceful_shutdown_tree_answers_at_once_for_a_root_that_moved_to_another_group() {
    type Call = fn(&crate::Child) -> Result<std::process::ExitStatus, crate::error::Error>;
    let calls: [(&str, Call); 2] = [
        ("graceful_shutdown_tree_timeout", |child| {
            child.graceful_shutdown_tree_timeout(std::time::Duration::ZERO, std::time::Duration::from_secs(30))
        }),
        ("graceful_shutdown_tree", |child| {
            child.graceful_shutdown_tree(std::time::Duration::ZERO)
        }),
    ];
    for (name, call) in calls {
        let root = spawn_root(Some(own_group()));

        let error = call(&root.child).expect_err(name);

        assert!(
            matches!(&error, crate::error::Error::Containment { detail, .. }
                if detail.contains("the kill did not find the root in the tree; its status is on the handle")),
            "{name}: {error:?}"
        );
        assert!(
            crate::containment::tree_kill::wait_for_member(&HostKernel, root.member, None)
                .expect("wait for the member"),
            "{name}: the member that stayed in the group was killed"
        );
        assert!(!root_exited(&root.child), "{name}: the moved root was not killed");
        kill_and_reap(&root.child);
    }
}

/// The root: a no-op in an ordinary suite run ([`JOIN_ENV`] is unset there). Re-executed with it set,
/// it starts a member in its own group, moves itself to the group it names (or stays), names the
/// member on stdout, and blocks on stdin, which the member reads too.
#[skuld::test]
fn fixture_root_leaves_its_group() {
    use std::io::{Read as _, Write as _};

    let Some(join) = std::env::var_os(JOIN_ENV) else {
        return; // picked up by an ordinary suite run: deliberately inert
    };
    let mut cmd = std::process::Command::new("/bin/sh");
    cmd.args(["-c", "read _"]).stdout(std::process::Stdio::null());
    let mut member = crate::test_spawn::spawn(&mut cmd).expect("spawn the member");
    if join != STAY {
        let pgid: i32 = join.to_str().and_then(|j| j.parse().ok()).expect("a pgid");
        // SAFETY: moves this process alone, to a group of its session.
        let moved = unsafe { libc::setpgid(0, pgid) };
        assert_eq!(moved, 0, "join group {pgid}: {}", std::io::Error::last_os_error());
    }
    let mut stdout = std::io::stdout();
    // On a line of its own: libtest has written `test <name> ... ` with no newline before this body ran.
    write!(stdout, "\n{MEMBER_LINE} {}\n", member.id()).expect("name the member");
    stdout.flush().expect("flush");
    _ = std::io::stdin().read(&mut [0u8; 1]);
    // The member reads the same stdin, so it has ended too.
    _ = member.wait();
}
