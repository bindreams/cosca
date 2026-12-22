//! A `SIGCONT` to a process group with a setuid-root member (the `SETUID` group): signal 0 alone does
//! not say whether the member refused it.

use std::io::{Read as _, Write as _};

use nix::errno::Errno;
use nix::unistd::{getsid, Pid};

use super::members;
use crate::containment::unix::term_group_sent;
use crate::error::Error;
use crate::identity::HostKernel;
use crate::test_groups::{setuid, Group};
use crate::{Containment, Signal};

/// Where the root's process group is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum In {
    CallersSession,
    SessionOfItsOwn,
}

/// A root `sh` that leads a process group holding one setuid-root member.
struct WithSetuidMember {
    child: crate::Child,
    stdin: crate::PipeWriter,
    /// Where the member acknowledges its commands.
    stdout: crate::PipeReader,
    /// The member's stderr: `C` for each `SIGCONT` it took.
    member_said: std::io::PipeReader,
    member: u32,
}

impl WithSetuidMember {
    fn spawn(session: In, configure: impl FnOnce(&mut crate::Command)) -> Self {
        #[cfg(target_os = "linux")]
        let (mode, _forced, containment) = {
            use crate::child::spawn::identity_group_tests::Container;
            let (container, containment) = match session {
                In::CallersSession => (Container::Leafless, Containment::ProcessGroup),
                In::SessionOfItsOwn => (Container::Session, Containment::Session),
            };
            let (mode, forced) = container.arm();
            (mode, forced, containment)
        };
        // A contained macOS root gets the fd marker, and leads a process group as well.
        #[cfg(target_os = "macos")]
        let (mode, containment) = match session {
            In::CallersSession => (crate::ContainMode::Strongest, Containment::FdMarker),
            In::SessionOfItsOwn => (crate::ContainMode::Session, Containment::FdMarker),
        };

        let (member_said, stderr) = std::io::pipe().expect("pipe");
        let (child, stdin, stdout) = crate::test_privilege::root_over_setuid_blockers_with_stdout(1, |cmd| {
            cmd.contain_with(mode);
            cmd.stderr(crate::Stdio::from_file(std::fs::File::from(
                std::os::fd::OwnedFd::from(stderr),
            )))
            .expect("set stderr");
            configure(cmd);
        });
        assert_eq!(child.containment(), containment);

        let listed = members(&HostKernel, child.pid() as i32)
            .expect("list the group")
            .members;
        let member = listed
            .iter()
            .map(|member| member.id.pid())
            .find(|&pid| pid != child.pid())
            .unwrap_or_else(|| panic!("the helper is in the root's group: {listed:?}"));
        let raw = Pid::from_raw(member as i32);
        assert_eq!(
            nix::sys::signal::kill(raw, None),
            Err(Errno::EPERM),
            "precondition: signal 0 to the member is refused"
        );
        assert_eq!(
            getsid(Some(raw)) == getsid(None),
            session == In::CallersSession,
            "precondition: the member's session"
        );
        Self {
            child,
            stdin,
            stdout,
            member_said,
            member,
        }
    }

    /// Sends `signal` to the group and answers what the check after the send found.
    fn send(&self, signal: Signal) -> Result<(), Error> {
        let pid = self.child.pid();
        let root = self.child.proc.hold(pid);
        term_group_sent(pid as i32, Some(&root), signal).into_tree_result()
    }

    /// Ends the tree and returns all the member wrote on stderr. A signal sent before this call is
    /// pending before the member's stdin closes, so its handler has run by the member's exit.
    fn end(mut self) -> String {
        drop(self.stdin);
        let mut said = String::new();
        self.member_said.read_to_string(&mut said).expect("read to the end");
        self.child.wait().expect("reap the root");
        said
    }
}

#[track_caller]
fn assert_took_a_sigcont(said: &str) {
    assert!(!said.is_empty() && said.bytes().all(|byte| byte == b'C'), "{said:?}");
}

#[track_caller]
fn assert_named_refuser(error: &Error, member: u32) {
    assert!(matches!(error, Error::Containment { .. }), "{error:?}");
    assert_eq!(crate::error::first_os_code(error), Some(libc::EPERM), "{error:?}");
    let said = crate::error::said(error);
    assert!(said.contains(&format!("pid {member}: refused the signal")), "{said}");
}

/// Mutant: `probe_member` does not compare the member's session with the caller's, so the member is
/// reported as refusing.
#[skuld::test]
fn a_sigcont_to_a_group_in_the_callers_session_reports_no_refuser(#[fixture(setuid)] _group: &Group) {
    let tree = WithSetuidMember::spawn(In::CallersSession, |_| {});

    tree.send(Signal::Cont).expect("the member takes the signal");

    assert_took_a_sigcont(&tree.end());
}

/// Mutant: as for the group send above.
#[skuld::test]
fn terminate_tree_with_a_sigcont_stop_reports_no_refuser_in_the_callers_session(#[fixture(setuid)] _group: &Group) {
    let tree = WithSetuidMember::spawn(In::CallersSession, |cmd| {
        cmd.graceful_stop(|target| crate::stop::send_signal(target, Signal::Cont));
    });

    tree.child.terminate_tree().expect("the member takes the signal");

    assert_took_a_sigcont(&tree.end());
}

/// Mutant: every `EPERM` after a `SIGCONT` counts as reached.
#[skuld::test]
fn a_sigcont_to_a_group_in_another_session_names_the_refuser(#[fixture(setuid)] _group: &Group) {
    let tree = WithSetuidMember::spawn(In::SessionOfItsOwn, |_| {});

    let error = tree.send(Signal::Cont).expect_err("the member refuses the signal");

    assert_named_refuser(&error, tree.member);
    assert_eq!(tree.end(), "", "the member took no SIGCONT");
}

/// Mutant: the session exception ignores which signal was sent.
#[skuld::test]
fn a_sigterm_to_a_group_in_the_callers_session_names_the_refuser(#[fixture(setuid)] _group: &Group) {
    let tree = WithSetuidMember::spawn(In::CallersSession, |_| {});

    let error = tree.send(Signal::Term).expect_err("the member refuses the signal");

    assert_named_refuser(&error, tree.member);
    tree.end();
}

/// The member takes the signal, then leads a session of its own before any member is judged.
/// Mutant: the second look at a named refuser asks only whether it runs.
#[skuld::test]
fn a_member_that_leaves_the_session_after_taking_a_sigcont_is_not_named(#[fixture(setuid)] _group: &Group) {
    let tree = WithSetuidMember::spawn(In::CallersSession, |_| {});
    let mut commands = tree.stdin.try_clone().expect("clone the stdin");
    let mut acks = tree.stdout.try_clone().expect("clone the stdout");
    let member = Pid::from_raw(tree.member as i32);
    let left = super::fault::set_after_listing(move || {
        commands.write_all(b"s").expect("ask the member to leave");
        let mut ack = [0u8; 1];
        acks.read_exact(&mut ack).expect("the member acknowledges");
        assert_eq!(ack, *b"S");
        assert_ne!(
            getsid(Some(member)),
            getsid(None),
            "precondition: the member left the session"
        );
    });

    tree.send(Signal::Cont).expect("the member takes the signal");

    left.assert_fired();
    assert_took_a_sigcont(&tree.end());
}
