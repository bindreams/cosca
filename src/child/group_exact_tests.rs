//! Linux: a tree call on a process group whose root is reaped. On 6.9+ the root's pidfd names the
//! group exactly, whoever reaped the root; below 6.9 the root's own handle decides what goes out by
//! the group's number.

use std::io::Read as _;

use crate::test_child::{Console, StdChild};

use crate::send_log::{Capture, GroupStep, Route};
use crate::test_child::member::{await_started, Member, RELEASE_FD, ROOT_WITH_A_MEMBER};
use crate::test_child::reaped_elsewhere::{foreign_reaped_group_root, kill_own_child, reap_behind};
use crate::test_groups::{pidfd_group_signal, stray_signal, Group};

/// A [`ROOT_WITH_A_MEMBER`] spawn, once its member exists.
pub(crate) fn root_with_a_member(
    spawn: impl FnOnce(&mut crate::Command) -> Result<crate::Child, crate::error::Error>,
) -> (crate::Child, Member) {
    let (stdio, started, member) = Member::pipes();
    let child = {
        let mut cmd = crate::test_child::command(Console::Hidden);
        cmd.args(ROOT_WITH_A_MEMBER);
        cmd.contain_with(crate::ContainMode::Session);
        cmd.stdin(stdio.stdin).expect("set stdin");
        cmd.stdout(stdio.stdout).expect("set stdout");
        cmd.stderr(stdio.stderr).expect("set stderr");
        cmd.fd(RELEASE_FD, stdio.release).expect("set the release fd");
        spawn(&mut cmd).expect("spawn")
    };
    await_started(started);
    (child, member)
}

/// Ends `member` when a graceful shutdown on this thread reaches the end of its `SIGTERM`, before
/// any sweep, and keeps what it said.
pub(crate) struct EndedAtTheSigterm {
    said: std::rc::Rc<std::cell::RefCell<Option<String>>>,
    hook: crate::oneshot_hook::Armed,
}

impl EndedAtTheSigterm {
    pub(crate) fn new(member: Member) -> EndedAtTheSigterm {
        let said = std::rc::Rc::new(std::cell::RefCell::new(None));
        let hook = crate::graceful_hooks::at(crate::graceful_hooks::HookPoint::AfterTerminate, {
            let said = said.clone();
            move || *said.borrow_mut() = Some(member.end())
        });
        EndedAtTheSigterm { said, hook }
    }

    /// Asserts the `SIGTERM` killed the member: a sweep after it cannot. Without the hook's run, the
    /// member is ended here and the assertion fails.
    #[track_caller]
    pub(crate) fn assert_killed_by_the_sigterm(self) {
        let EndedAtTheSigterm { said, hook } = self;
        drop(hook);
        let said = said.take().expect("the shutdown reached the end of its SIGTERM");
        assert!(
            !said.contains("survived"),
            "the group's member outlived the SIGTERM: {said:?}"
        );
    }
}

/// 6.9+: a root reaped by another reaper still names its group through its pidfd, so `kill_tree`
/// kills the members left.
#[skuld::test]
fn kill_tree_kills_the_group_of_a_root_reaped_elsewhere(#[fixture(pidfd_group_signal)] _group: &Group) {
    let (child, member) = root_with_a_member(crate::Command::spawn);
    let pid = child.pid();
    kill_own_child(pid);
    reap_behind(pid);
    let capture = Capture::start();
    let result = child.kill_tree();
    let steps = capture.group_steps();
    result.expect("the group is killed through the root's pidfd");
    assert_eq!(
        steps.first(),
        Some(&GroupStep::Group(Route::Pidfd, libc::SIGKILL)),
        "{steps:?}"
    );
    member.assert_killed();
}

/// 6.9+: a root reaped by another reaper whose group has no member left has no tree to kill:
/// `kill_tree` sends nothing and succeeds. Mutants: "a group with no member left is still
/// unassessable", "it is signalled through the pidfd regardless".
#[skuld::test]
fn kill_tree_of_a_root_reaped_elsewhere_with_no_member_left_sends_nothing(
    #[fixture(pidfd_group_signal)] _group: &Group,
    #[fixture(stray_signal)] _stray: &Group,
) {
    let (child, _pgid) = foreign_reaped_group_root(crate::Command::spawn);
    let capture = Capture::start();
    let result = child.kill_tree();
    let steps = capture.group_steps();
    result.expect("an empty group is killed already");
    assert_eq!(steps, [], "nothing was sent");
}

/// Below 6.9, after this handle's wait, the root is still a zombie of its own, so its pid still names
/// its group: `kill_tree` kills the members left by the group's number, and the member dies.
///
/// Mutant: a wait consumes the zombie, so the number is unproven below 6.9 and nothing is sent.
#[skuld::test]
fn kill_tree_below_6_9_after_wait_kills_the_group_left_behind() {
    let (child, member) = root_with_a_member(crate::test_child::spawn_without_group_signal);
    kill_own_child(child.pid());
    child.wait().expect("this handle sees the root exit");
    let capture = Capture::start();
    let result = child.kill_tree();
    let steps = capture.group_steps();
    result.expect("the group is killed by its number: the root's zombie still holds it");
    assert!(
        steps.contains(&GroupStep::Group(Route::Number, libc::SIGKILL)),
        "the group was signalled by its number: {steps:?}"
    );
    member.assert_killed();
}

/// 6.9+: after this handle's wait, `kill_tree` signals the group through the root's pidfd, which
/// names it exactly, whatever the root's number reads (here forced to name no process, as after a
/// foreign reap).
///
/// Mutant: the group is signalled by its number once the handle's wait has seen the exit.
#[skuld::test]
fn kill_tree_after_this_handles_wait_kills_the_group_through_the_pidfd_whatever_the_number_reads(
    #[fixture(pidfd_group_signal)] _group: &Group,
) {
    let (mut child, member) = root_with_a_member(crate::Command::spawn);
    kill_own_child(child.pid());
    child.wait().expect("this handle's wait sees the root exit");
    child.proc.number_reads_always(crate::identity::Resolved::Gone);
    let capture = Capture::start();
    let result = child.kill_tree();
    let steps = capture.group_steps();
    result.expect("the group is killed through the root's pidfd");
    assert_eq!(
        steps.first(),
        Some(&GroupStep::Group(Route::Pidfd, libc::SIGKILL)),
        "{steps:?}"
    );
    member.assert_killed();
}

/// 6.9+: a root whose handle cannot say whether it was reaped still names its group exactly through
/// its pidfd, so `kill_tree` kills the group as usual. Mutant: "only a reaped root's group is
/// decided by the pidfd".
#[skuld::test]
fn kill_tree_of_a_root_its_handle_cannot_read_kills_its_group_through_the_pidfd(
    #[fixture(pidfd_group_signal)] _group: &Group,
) {
    let (mut child, member) = root_with_a_member(crate::Command::spawn);
    let capture = Capture::start();
    let fake = child
        .proc
        .script_over(|f| f.peeks([Err(std::io::Error::other("forced peek failure"))]));
    let result = child.kill_tree();
    fake.assert_peeks_exhausted();
    let steps = capture.group_steps();
    result.expect("the group is killed through the root's pidfd");
    assert_eq!(
        steps.first(),
        Some(&GroupStep::Group(Route::Pidfd, libc::SIGKILL)),
        "{steps:?}"
    );
    member.assert_killed();
}

/// A session root reaped elsewhere whose group keeps one member, and a process of this test that
/// leads a group of its own. Armed, the group's own send is refused, the member then leaves the
/// group, which leaves it empty, and the other group stands in for one that took its number before
/// `converge` lists it.
pub(crate) struct EmptiedGroup {
    root: crate::Child,
    stdin: crate::PipeWriter,
    stdout: crate::PipeReader,
    stderr: crate::PipeReader,
    other: StdChild,
}

impl EmptiedGroup {
    pub(crate) fn new() -> EmptiedGroup {
        use crate::test_child::{await_member_ready, member_command};
        // The member waits for a line on stdin, then leaves the group by `setsid`, says so, and holds
        // stderr's write end until stdin's EOF. The root, `exec cat`, reads the same stdin: nothing is
        // written to it until the root is dead, so no byte reaches the root instead of the member.
        let mut cmd = crate::test_child::command(Console::Hidden);
        cmd.args([
            "sh",
            "-c",
            r#"exec 3<&0; sh -c 'read _ <&3; exec setsid sh -c "echo left; exec cat <&3 3<&- >/dev/null"' & echo started; exec cat 3<&- 2>/dev/null"#,
        ]);
        cmd.contain_with(crate::ContainMode::Session);
        cmd.stdin(crate::Stdio::pipe_in()).expect("stdin pipe");
        cmd.stdout(crate::Stdio::pipe_out()).expect("stdout pipe");
        cmd.stderr(crate::Stdio::pipe_out()).expect("stderr pipe");
        let mut root = cmd.spawn().expect("spawn the root");
        let mut stdout = root.stdout().expect("stdout pipe");
        let mut started = [0u8; 8];
        stdout.read_exact(&mut started).expect("read `started`");
        assert_eq!(&started, b"started\n");
        let (stdin, stderr) = (root.stdin().expect("stdin pipe"), root.stderr().expect("stderr pipe"));
        let pid = root.pid();
        kill_own_child(pid);
        reap_behind(pid);
        let mut other = StdChild::spawn(&mut member_command(0));
        await_member_ready(&mut other);
        EmptiedGroup {
            root,
            stdin,
            stdout,
            stderr,
            other,
        }
    }

    /// Arms the refusal, the listing of the other group, and the member's leaving right after the
    /// listing. Returns the root, and what ends the test ([`Armed::finish`]).
    pub(crate) fn arm(self) -> (crate::Child, Armed) {
        use std::io::Write as _;
        let EmptiedGroup {
            root,
            stdin,
            mut stdout,
            stderr,
            other,
        } = self;
        let refused = crate::containment::unix::fault::refuse_group_sends();
        let listed = crate::containment::unix::fault::list_instead(other.id() as i32);
        let mut tell = stdin.try_clone().expect("clone stdin");
        let left = crate::containment::unix::fault::set_after_listing(move || {
            tell.write_all(b"\n").expect("tell the member to leave");
            let mut left = [0u8; 5];
            stdout.read_exact(&mut left).expect("read `left`");
            assert_eq!(&left, b"left\n");
        });
        let armed = Armed {
            guard: Box::new((refused, listed, left)),
            stdin,
            stderr,
            other,
        };
        (root, armed)
    }
}

/// An armed [`EmptiedGroup`] without its root.
pub(crate) struct Armed {
    guard: Box<dyn std::any::Any>,
    stdin: crate::PipeWriter,
    stderr: crate::PipeReader,
    other: StdChild,
}

impl Armed {
    /// Disarms, asserts the other group's leader was sent nothing and ends it, and ends the member
    /// that left the group.
    pub(crate) fn finish(self) {
        use std::os::unix::process::ExitStatusExt as _;
        let Armed {
            guard,
            stdin,
            mut stderr,
            other,
        } = self;
        drop(guard);
        // It exits at its stdin's EOF, so a signal that ended it shows in its status.
        let mut other = other;
        drop(other.stdin.take());
        let status = other.wait().expect("reap the other group's leader");
        drop(stdin);
        let mut rest = Vec::new();
        stderr.read_to_end(&mut rest).expect("read stderr to the member's end");
        assert_eq!(
            status.signal(),
            None,
            "the other group's leader was signalled: {status:?}"
        );
    }
}

/// 6.9+: a process listed by the number of a group the root's pidfd shows has no member left is in
/// another group that took the number: it is sent nothing, and `kill_tree` succeeds. Mutant: "a
/// group with no member left leaves the listed process unassessable".
#[skuld::test]
fn kill_tree_leaves_alone_a_group_that_took_the_number_of_its_emptied_group(
    #[fixture(pidfd_group_signal)] _group: &Group,
) {
    let (child, armed) = EmptiedGroup::new().arm();
    let root = child.pid();
    let capture = Capture::start();
    let result = child.kill_tree();
    let sent = capture.by_identity();
    armed.finish();
    result.expect("the tree is gone");
    assert!(
        sent.iter().all(|&(pid, _)| pid == root),
        "nothing was resent to a member: {sent:?}"
    );
}

/// 6.9+: a process listed by the number of a group the root's pidfd shows has no member left is in
/// another group that took the number: one that refuses `terminate_tree`'s probe does not fail the
/// call. Mutant: "the probe asks no root check".
#[skuld::test]
fn terminate_tree_leaves_alone_a_group_that_took_the_number_of_its_emptied_group(
    #[fixture(pidfd_group_signal)] _group: &Group,
) {
    let (child, armed) = EmptiedGroup::new().arm();
    let refusing = crate::containment::unix::fault::refuse_probes();
    let result = child.terminate_tree();
    drop(refusing);
    armed.finish();
    result.expect("the tree is gone");
}

/// What `graceful_shutdown_tree` returns once the tree of a root reaped elsewhere is down.
pub(crate) const STATUS_REAPED_ELSEWHERE: &str = "exit status cannot be collected: the root was reaped elsewhere";

/// Asserts `result` is the answer of a shutdown that brought the tree down but could not collect the
/// root's status, and that it warned of nothing left behind but, for an async handle, tokio's own
/// handle of the root reaped elsewhere.
#[track_caller]
pub(crate) fn assert_down_without_status(result: Result<std::process::ExitStatus, crate::error::Error>, mark: usize) {
    match result {
        Err(crate::error::Error::Unassessable {
            detail,
            source: Some(cause),
        }) => {
            assert!(detail.contains(STATUS_REAPED_ELSEWHERE), "{detail}");
            assert_eq!(crate::error::first_os_code(&*cause), Some(libc::ECHILD), "{cause:?}");
        }
        other => panic!("expected the tree down without the root's status, got {other:?}"),
    }
    let mut warns = crate::log_capture::warns_since(mark, "");
    warns.retain(|warn| !warn.contains("forgetting tokio's handle for it leaks"));
    assert_eq!(warns, Vec::<String>::new(), "nothing was left behind");
}

/// 6.9+: `terminate_tree` of a root reaped elsewhere still signals its group through the root's
/// pidfd. Mutants: "the pidfd decides only `kill_tree`", "the send through the pidfd carries signal
/// 0", "it is recorded and not made".
#[skuld::test]
fn terminate_tree_signals_the_group_of_a_root_reaped_elsewhere(#[fixture(pidfd_group_signal)] _group: &Group) {
    let (child, member) = root_with_a_member(crate::Command::spawn);
    let pid = child.pid();
    kill_own_child(pid);
    reap_behind(pid);
    let capture = Capture::start();
    let result = child.terminate_tree();
    let steps = capture.group_steps();
    result.expect("the group is signalled through the root's pidfd");
    assert_eq!(
        steps.first(),
        Some(&GroupStep::Group(Route::Pidfd, libc::SIGTERM)),
        "{steps:?}"
    );
    member.assert_killed();
}

/// 6.9+: `terminate_tree` of a root reaped elsewhere whose group has no member left sends nothing and
/// succeeds, and the send's own record says nothing went out. Mutants: "a group with no member left is
/// still unassessable", "it is signalled through the pidfd regardless", "the empty group's send is
/// recorded as `Sent`".
#[skuld::test]
fn terminate_tree_of_a_root_reaped_elsewhere_with_no_member_left_sends_nothing(
    #[fixture(pidfd_group_signal)] _group: &Group,
    #[fixture(stray_signal)] _stray: &Group,
) {
    use crate::stop::{StopTarget, TreeCall};

    let (child, _pgid) = foreign_reaped_group_root(crate::Command::spawn);
    let capture = Capture::start();
    let result = child.terminate_tree();
    let target = StopTarget::tree(&child, TreeCall::SignalOnly);
    let sent = crate::stop::send_signal(&target, crate::Signal::Term);
    let steps = capture.group_steps();
    result.expect("an empty group has nothing to signal");
    sent.expect("an empty group has nothing to signal");
    assert_eq!(steps, [], "nothing was sent");
    assert_eq!(
        target.into_tree_record().map(|record| record.outcome()),
        Some(crate::stop::SendOutcome::NotSent)
    );
}

/// 6.9+: `graceful_shutdown_tree` of a root reaped elsewhere shuts its group down through the root's
/// pidfd, then answers that the root's status went to the other reaper. Mutants: "only the root is
/// shut down through its pidfd", "the shutdown ends on the root's lost status", "graceful sends no
/// `SIGTERM`".
#[skuld::test]
fn graceful_shutdown_tree_shuts_down_the_group_of_a_root_reaped_elsewhere(
    #[fixture(pidfd_group_signal)] _group: &Group,
) {
    crate::log_capture::install();
    let (child, member) = root_with_a_member(crate::Command::spawn);
    let pid = child.pid();
    kill_own_child(pid);
    reap_behind(pid);
    let mark = crate::log_capture::mark();
    let ended = EndedAtTheSigterm::new(member);
    let capture = Capture::start();
    let result = child.graceful_shutdown_tree(std::time::Duration::from_secs(1));
    let steps = capture.group_steps();
    assert_eq!(
        steps.first(),
        Some(&GroupStep::Group(Route::Pidfd, libc::SIGTERM)),
        "{steps:?}"
    );
    ended.assert_killed_by_the_sigterm();
    assert_down_without_status(result, mark);
}

/// 6.9+: `graceful_shutdown_tree` of a root reaped elsewhere whose group has no member left sends
/// nothing, and answers that the root's status went to the other reaper. Mutants: "a group with no
/// member left ends the call unassessable", "it is signalled through the pidfd regardless".
#[skuld::test]
fn graceful_shutdown_tree_of_a_root_reaped_elsewhere_with_no_member_left_sends_nothing(
    #[fixture(pidfd_group_signal)] _group: &Group,
    #[fixture(stray_signal)] _stray: &Group,
) {
    crate::log_capture::install();
    let (child, _pgid) = foreign_reaped_group_root(crate::Command::spawn);
    let mark = crate::log_capture::mark();
    let capture = Capture::start();
    let result = child.graceful_shutdown_tree(std::time::Duration::from_secs(1));
    let steps = capture.group_steps();
    assert_eq!(steps, [], "nothing was sent");
    assert_down_without_status(result, mark);
}
