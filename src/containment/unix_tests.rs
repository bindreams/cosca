// Unit tests for the Unix process-group signal wrappers.
// Substantive end-to-end coverage is in the integration test
// (`unix_kill_tree_reaps_the_grandchild` in `tests/spawn_io.rs`).

use super::term_group;
use crate::identity::HostKernel;
use crate::test_child::blocker_with;
use crate::test_groups::{stray_signal, Group};
use crate::test_support::stated_root::StatedRoot;

// This file deliberately has NO "absent group" test that calls kill_group/term_group on a
// scanned-forward or freshly-reaped pgid. Once these functions unconditionally verify (this
// task's note above), they always list whatever pgid they are given and SIGNAL whatever
// `converge` finds there — so aiming one at a guessed-empty pgid is a check-then-act race
// against the kernel's own pid allocator (which favors exactly the small, recently-used
// numbers such a guess would produce) and against this crate's own sibling tests, several of
// which spawn `process_group(0)` children (pgid == pid). A collision would deliver a REAL
// SIGKILL to an unrelated process. That coverage is not missing: `converge`'s "empty result
// list ⇒ Cleared" path is identical whether the listing found zero members or one member
// `classify_member` immediately drops as `Ended`, and `kill_group_on_an_all_zombie_group_is_ok`/
// `term_group_on_an_all_zombie_group_is_ok` below exercise that exact shape through the real
// public API, end to end, without ever risking a signal to a pgid this test does not own.

/// One pass of [`kill_group`](super::kill_group), and the failure of its step, which leaves the record: a pass after it
/// answers for itself.
pub(super) fn kill_group_pass(
    kernel: &dyn crate::identity::Kernel,
    pgid: i32,
    root: Option<&dyn crate::containment::Root>,
    killed: &mut super::KillReach,
) -> Result<(), crate::error::Error> {
    super::kill_group(kernel, pgid, root, killed);
    killed.step.take().map_or(Ok(()), Err)
}

// Block until `pid` has exited WITHOUT reaping it, so it stays a zombie the
// kernel still lists in its process group. Nothing here is timed. Retries on
// EINTR, matching the `waitid(WEXITED | WNOWAIT)` idiom `reap_now` uses in
// `src/tokio/child.rs`, so a stray signal to the test process fails the wait,
// not the test.
fn await_zombie(pid: u32) {
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    loop {
        // SAFETY: a well-formed `waitid` call; `info` is a valid, owned, zeroed
        // `siginfo_t` the kernel fills in. WNOWAIT leaves the child reapable.
        let rc = unsafe { libc::waitid(libc::P_PID, pid as libc::id_t, &mut info, libc::WEXITED | libc::WNOWAIT) };
        if rc == 0 {
            return;
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        panic!("waitid failed: {err}");
    }
}

/// `pgid <= 0` must be rejected before any signal is sent — 0 addresses the CALLER's own
/// process group (POSIX), and a negative value is the broadcast/double-negation hazard this
/// plan's Background measures. Safe to test directly: no real process or process group is
/// involved, and a correct implementation never reaches the `killpg`/`signal_direct` calls
/// this guards, so there is nothing to signal even if the test is wrong.
#[skuld::test]
fn kill_group_and_term_group_reject_non_positive_pgid(#[fixture(stray_signal)] _stray: &Group) {
    for pgid in [0, -1, i32::MIN] {
        let kill_err = kill_group_pass(
            &HostKernel,
            pgid,
            Some(&StatedRoot::unreaped()),
            &mut super::KillReach::default(),
        )
        .expect_err("kill_group_pass(non-positive) must be Err");
        assert!(
            matches!(kill_err, crate::error::Error::Unassessable { .. }),
            "got {kill_err:?}"
        );
        let term_err =
            term_group(pgid, Some(&StatedRoot::unreaped())).expect_err("term_group(non-positive) must be Err");
        assert!(
            matches!(term_err, crate::error::Error::Unassessable { .. }),
            "got {term_err:?}"
        );
    }
}

/// A `pgid <= 0` refusal is a terminate that sent nothing: the tree call ends with it, with no grace.
///
/// Mutant: the refusal is a `Sent { result: Err(..) }`, which `graceful_shutdown_tree` holds for.
#[skuld::test]
fn term_group_tree_of_a_non_positive_pgid_says_nothing_was_sent(#[fixture(stray_signal)] _stray: &Group) {
    for pgid in [0, -1, i32::MIN] {
        match super::term_group_tree(
            pgid,
            Some(&StatedRoot::unreaped()),
            crate::containment::TreeStop::default(),
        ) {
            crate::containment::TerminateOutcome::NotSent(
                crate::error::Error::Unassessable { source: None, .. },
                _,
            ) => {}
            other => panic!("pgid {pgid}: expected NotSent(Unassessable), got {other:?}"),
        }
    }
}

/// kill_group on a real owned process group succeeds, and really did kill it.
#[skuld::test]
fn kill_group_on_owned_group_succeeds() {
    use std::os::unix::process::CommandExt;
    use std::os::unix::process::ExitStatusExt as _;
    // Spawn a child in its own private group (pgid == child pid) so we can
    // SIGKILL it without disturbing the test runner's own group.
    let mut child = blocker_with(|cat| {
        cat.process_group(0);
    });
    // Closed right after the kill: a `kill_group` that signals nothing exits 0.
    let stdin = child.stdin.take().expect("piped stdin");
    let pgid = child.id() as i32;
    assert!(
        kill_group_pass(
            &HostKernel,
            pgid,
            Some(&StatedRoot::unreaped_leading(child.id())),
            &mut super::KillReach::default()
        )
        .is_ok(),
        "kill_group on owned group must succeed"
    );
    drop(stdin);
    let status = child.wait().expect("wait after kill_group");
    assert_eq!(
        status.signal(),
        Some(libc::SIGKILL),
        "kill_group must have actually killed the leader, got {status:?}"
    );
}

/// A group's kill is waited for through the kernel its spawn started with: the member the test adds
/// to the wait is a pid the host does not have (above `pid_max`), and the stated row refuses its
/// open, where the host answers `ESRCH`, which is an exit.
///
/// Mutant: `kill_group_tree` builds its kill over a host kernel.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_groups_kill_waits_through_the_kernel_its_spawn_started_with() {
    use std::os::unix::process::{CommandExt, ExitStatusExt as _};

    use crate::containment::Contains as _;
    use crate::identity::{spawn_kernel, FakeKernel, HostKernel, Key, ProcessId};

    const STATED: u32 = 2_000_000_000;
    let mut child = blocker_with(|cat| {
        cat.process_group(0);
    });
    let stdin = child.stdin.take().expect("piped stdin");
    let kernel = FakeKernel::over(&HostKernel).on_pidfd_open(STATED, Err(rustix::io::Errno::MFILE));
    let group = super::Group::process_group(child.id() as i32, spawn_kernel(kernel));

    let (sent, mut wait) = group.kill(Some(&StatedRoot::unreaped_leading(child.id()))).split();
    sent.outcome.into_result().expect("the group's kill");
    wait.reaching([ProcessId::from_parts_for_test(STATED, Key::Pidfs(1))]);
    let err = wait.wait(None).expect_err("the stated member's open was refused");

    drop(stdin);
    let status = child.wait().expect("reap the leader");
    assert_eq!(status.signal(), Some(libc::SIGKILL), "got {status:?}");
    let said = crate::error::said(&err);
    assert!(
        said.contains(&format!("pid {STATED} was killed, but its exit cannot be observed")),
        "{said}"
    );
    assert_eq!(crate::error::first_os_code(&err), Some(libc::EMFILE), "{err:?}");
}

/// `kill_group`'s `killpg` dooms the group BEFORE `converge` lists it: a member cannot fork once
/// its `SIGKILL` is pending, so the process the listing never saw is never created. Without that
/// first `killpg`, `converge`'s per-member resend is the only delivery, and a member that forks
/// in the window between the listing and its own signal leaves a survivor no one signals.
///
/// The leader is a shell that forks a process, writing `spawned`, for each line it reads. The
/// hook, fired in `converge` right after the listing, feeds it one line and reads one back from a
/// stdout only the group holds. With the first `killpg` the shell is already dead, so the write
/// finds no reader (`EPIPE`, ignored) and the read is EOF: empty. Without it the shell forks, and
/// the read returns `spawned`.
///
/// Linux only: `fork` refuses once a fatal signal is pending; no such guarantee is asserted elsewhere.
#[cfg(target_os = "linux")]
#[skuld::test]
fn kill_group_dooms_the_group_before_it_is_listed() {
    use std::io::BufRead as _;
    use std::os::unix::process::CommandExt;
    use std::os::unix::process::ExitStatusExt as _;

    let mut child = crate::test_child::StdChild::spawn(
        std::process::Command::new("sh")
            .arg("-c")
            .arg("while read x; do (echo spawned; exec cat) & done")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .process_group(0),
    );
    let mut stdin = child.stdin.take().expect("piped stdin");
    let mut stdout = std::io::BufReader::new(child.stdout.take().expect("piped stdout"));
    let pgid = child.id() as i32;

    let seen = std::rc::Rc::new(std::cell::RefCell::new(None::<String>));
    let record = seen.clone();
    let _armed = super::group::fault::set_after_listing(move || {
        crate::test_child::write_to_possibly_dead_stdin(&mut stdin, b"x\n");
        let mut line = String::new();
        stdout.read_line(&mut line).expect("read to a line or EOF");
        *record.borrow_mut() = Some(line);
    });
    kill_group_pass(
        &HostKernel,
        pgid,
        Some(&StatedRoot::unreaped_leading(child.id())),
        &mut super::KillReach::default(),
    )
    .expect("kill_group on an owned group");

    let status = child.wait().expect("reap the leader");
    let line = seen.borrow_mut().take().expect("the hook ran in converge");
    assert_eq!(
        line, "",
        "a member forked after the listing: the first killpg did not doom the group"
    );
    assert_eq!(status.signal(), Some(libc::SIGKILL), "got {status:?}");
}

/// `term_group` on a real owned, LIVE (non-zombie) group succeeds, and the leader really did
/// exit because of the delivered `SIGTERM` — not merely because it stayed reachable.
/// Previously undertested (review): the only prior `term_group` coverage besides the
/// pgid-guard test was the all-zombie case; the actual real-delivery half of `term_group` —
/// the initial `killpg(pgid, SIGTERM)` inside `signal_group`, which is the ONLY place a real
/// SIGTERM is ever sent (`converge`'s own SIGTERM path deliberately only probes,
/// never resends) — had no test proving delivery landed. Without this, a broken initial
/// `killpg` call (wrong signal constant, call removed, argument order swapped) would still
/// pass every other `term_group` test: the probe would confirm the leader is reachable,
/// `converge` would report `Cleared`, and `term_group` would return `Ok(())` while the leader
/// stayed alive — exactly the false-`Ok` class #61 exists to close, on the one path with no
/// closer until now.
#[skuld::test]
fn term_group_on_owned_group_succeeds() {
    use std::os::unix::process::{CommandExt, ExitStatusExt as _};
    // `cat` installs no SIGTERM handler of its own, so a delivered SIGTERM actually ends it —
    // distinguishing "exited because of the signal" from "merely stayed reachable". Its stdin is
    // closed right after the call: a `term_group` that delivers nothing exits 0.
    let mut child = blocker_with(|cat| {
        cat.process_group(0);
    });
    let stdin = child.stdin.take().expect("piped stdin");
    let pgid = child.id() as i32;
    assert!(
        term_group(pgid, Some(&StatedRoot::unreaped())).is_ok(),
        "term_group on owned group must succeed"
    );
    drop(stdin);
    let status = child.wait().expect("wait after term_group");
    assert_eq!(
        status.signal(),
        Some(libc::SIGTERM),
        "term_group must have actually delivered SIGTERM and ended the leader, got {status:?}"
    );
}

/// The benign half of the bug. A group whose only member is an unreaped zombie
/// has nothing left to kill, so teardown of it is honestly `Ok`.
///
/// On macOS this is the arm that made the bug hard: xnu excludes zombies from
/// the pgrp iteration before counting, so `killpg` reports EPERM for what is
/// really an empty group. The assertion below pins that, so the test cannot
/// quietly stop exercising the interesting path.
#[skuld::test]
fn kill_group_on_an_all_zombie_group_is_ok() {
    use std::os::unix::process::CommandExt;
    let child = crate::test_spawn::spawn(std::process::Command::new("true").process_group(0)).expect("spawn true");
    let pid = child.id();
    await_zombie(pid);

    #[cfg(target_os = "macos")]
    assert_eq!(
        nix::sys::signal::killpg(nix::unistd::Pid::from_raw(pid as i32), None),
        Err(nix::errno::Errno::EPERM),
        "macOS reports EPERM for an all-zombie group; if this changed, the arm under test moved"
    );

    assert!(
        kill_group_pass(
            &HostKernel,
            pid as i32,
            Some(&StatedRoot::unreaped_leading(pid)),
            &mut super::KillReach::default()
        )
        .is_ok(),
        "a group holding only a zombie is already down"
    );
    let mut child = child;
    child.wait().expect("reap");
}

/// Same, for the graceful signal. Same arm-pinning assertion as
/// `kill_group_on_an_all_zombie_group_is_ok` above, for the same reason: without it, a
/// future change to macOS's zombie-exclusion behavior (or a Linux-vs-macOS divergence
/// change) could leave this test passing on `term_group`'s own answer alone while silently
/// no longer exercising the branch it documents.
#[skuld::test]
fn term_group_on_an_all_zombie_group_is_ok() {
    use std::os::unix::process::CommandExt;
    let child = crate::test_spawn::spawn(std::process::Command::new("true").process_group(0)).expect("spawn true");
    let pid = child.id();
    await_zombie(pid);

    #[cfg(target_os = "macos")]
    assert_eq!(
        nix::sys::signal::killpg(
            nix::unistd::Pid::from_raw(pid as i32),
            nix::sys::signal::Signal::SIGTERM
        ),
        Err(nix::errno::Errno::EPERM),
        "macOS reports EPERM for an all-zombie group; if this changed, the arm under test moved"
    );
    #[cfg(target_os = "linux")]
    assert_eq!(
        nix::sys::signal::killpg(
            nix::unistd::Pid::from_raw(pid as i32),
            nix::sys::signal::Signal::SIGTERM
        ),
        Ok(()),
        "Linux reports Ok for an all-zombie group (no live member to refuse); if this changed, \
         the arm under test moved"
    );

    assert!(
        term_group(pid as i32, Some(&StatedRoot::unreaped())).is_ok(),
        "a group holding only a zombie is already down"
    );
    let mut child = child;
    child.wait().expect("reap");
}

// What a group's kill and terminate decide on one look at the root -----

mod group_kill_and_terminate {
    use super::super::{fault, kill_group_tree, term_group_tree};
    use crate::containment::dispatch::TreeKillOutcome;
    use crate::containment::{Refusal, TerminateOutcome, Why};
    use crate::signal::RootState;
    use crate::test_support::stated_root::StatedRoot;

    /// Above the kernel's `PID_MAX_LIMIT` (4194304), so no process holds it: the recorders stand in for the group's
    /// sends, and what follows a kill's is real.
    const PGID: i32 = 2_000_000_000;

    /// What the root's own handle says, for a row.
    #[derive(Clone, Copy, Debug)]
    enum Root {
        Unreaped,
        ReapedElsewhere,
        Unknown,
    }

    fn stated(root: Root) -> StatedRoot<'static> {
        StatedRoot::with_state(PGID as u32, move || match root {
            Root::Unreaped => RootState::Unreaped,
            Root::ReapedElsewhere => RootState::Reaped,
            Root::Unknown => RootState::Unknown(std::sync::Arc::new(std::io::Error::other("a failed peek"))),
        })
    }

    /// What a skipped kill or terminate says it did not do, and why.
    fn assert_skip(skip: &crate::containment::Skip, verb: &str, root: Root) {
        assert_eq!(
            skip.action,
            format!("{verb} its process group (pgid {PGID})"),
            "{root:?}"
        );
        assert!(skip.holders.is_none(), "a group has no holders: {root:?}");
        match (&skip.why, root) {
            (Why::MayNameAnother(Refusal::ReapedElsewhere(_), _), Root::ReapedElsewhere) => {
                assert!(!skip.root_alone, "{root:?}");
            }
            (Why::MayNameAnother(Refusal::Unsure(..), _), Root::Unknown) => {
                assert_eq!(skip.root_alone, cfg!(target_os = "linux"), "{root:?}");
            }
            // macOS trusts no number its root's handle cannot answer for.
            (Why::Untrusted { .. }, Root::Unknown) if cfg!(target_os = "macos") => {}
            (why, _) => panic!("{root:?} was skipped for {why:?}"),
        }
    }

    /// The kill: sent as usual while the root's number names it, and skipped, nothing sent by the
    /// number, when the number may name another process.
    #[skuld::test]
    fn a_group_kill_sends_or_skips_by_the_roots_state() {
        for root in [Root::Unreaped, Root::ReapedElsewhere, Root::Unknown] {
            let recorder = fault::record_kill_group();
            let outcome = kill_group_tree(&crate::identity::HostKernel, PGID, Some(&stated(root))).outcome();
            let sent = recorder.killed();
            match (root, outcome) {
                (Root::Unreaped, TreeKillOutcome::Ran(Ok(()))) => assert_eq!(sent, [PGID], "{root:?}"),
                (_, TreeKillOutcome::Skipped(skip)) => {
                    assert_eq!(sent, Vec::<i32>::new(), "{root:?}");
                    assert_skip(&skip, "kill", root);
                }
                (_, outcome) => panic!("{root:?} was answered {outcome:?}"),
            }
        }
    }

    /// A kill whose check right before its send fails is the skip of a look that read the same, whichever of the
    /// two reads failed.
    ///
    /// Mutant: a failed check is a failed kill ([`TreeKillOutcome::Ran`]).
    #[skuld::test]
    fn a_group_kill_whose_check_fails_is_the_skip_of_a_look_that_fails() {
        for root in [Root::ReapedElsewhere, Root::Unknown] {
            for reads_before in [0, 1] {
                let left = std::cell::Cell::new(reads_before);
                let late = StatedRoot::with_state(PGID as u32, || match left.get() {
                    0 => crate::containment::Root::state(&stated(root)),
                    n => {
                        left.set(n - 1);
                        RootState::Unreaped
                    }
                });
                let sends = crate::send_log::Capture::start();

                let outcome = kill_group_tree(&crate::identity::HostKernel, PGID, Some(&late)).outcome();

                let sent = sends
                    .group_steps()
                    .into_iter()
                    .filter(|step| !matches!(step, crate::send_log::GroupStep::Check))
                    .count();
                assert_eq!(sent, 0, "{root:?} after {reads_before}");
                let TreeKillOutcome::Skipped(skip) = outcome else {
                    panic!("{root:?} after {reads_before} was answered {outcome:?}");
                };
                assert_skip(&skip, "kill", root);
            }
        }
    }

    /// The terminate: the same decisions, with a skip ending the call, and on Linux, for a root its
    /// handle cannot answer for, leaving the root alone to the caller through its handle.
    #[skuld::test]
    fn a_group_terminate_sends_or_skips_by_the_roots_state() {
        for root in [Root::Unreaped, Root::ReapedElsewhere, Root::Unknown] {
            let recorder = fault::record_term_group();
            let outcome = term_group_tree(PGID, Some(&stated(root)), crate::containment::TreeStop::default());
            let sent = recorder.termed();
            match (root, outcome) {
                (
                    Root::Unreaped,
                    TerminateOutcome::Sent {
                        result: Ok(()),
                        earlier: Some(ref earlier),
                        ..
                    },
                ) if earlier == "the SIGTERM" => assert_eq!(sent, [PGID], "{root:?}"),
                // Only Linux has a pidfd to name the root with.
                (Root::Unknown, TerminateOutcome::RootThroughPidfd(skip)) if cfg!(target_os = "linux") => {
                    assert_eq!(sent, Vec::<i32>::new(), "{root:?}");
                    assert_skip(&skip, "signal", root);
                }
                (_, TerminateOutcome::End(skip)) => {
                    assert_eq!(sent, Vec::<i32>::new(), "{root:?}");
                    assert_skip(&skip, "signal", root);
                }
                (_, outcome) => panic!("{root:?} was answered {outcome:?}"),
            }
        }
    }
}

/// A group's send refused because its root's handle could not say whether the root was reaped is
/// `Unassessable` with the handle's error as its `source()`, so the OS code is reachable, and not in
/// the `detail`. Nothing is sent: the check fails first.
///
/// Mutant: the error is folded into the text and no source is kept.
#[skuld::test]
fn a_send_refused_for_an_unsure_root_has_the_handles_error_as_its_source() {
    use super::term_group;
    use crate::error::Error;
    use crate::signal::RootState;

    let os_error = std::io::Error::from_raw_os_error(libc::EPERM).to_string();
    let root = StatedRoot::with_state(999_999, || {
        RootState::Unknown(std::sync::Arc::new(std::io::Error::from_raw_os_error(libc::EPERM)))
    });

    let refused = term_group(999_999, Some(&root)).expect_err("a root that cannot say is no check that passes");

    let Error::Unassessable { detail, .. } = &refused else {
        panic!("got {refused:?}");
    };
    assert_eq!(crate::error::first_os_code(&refused), Some(libc::EPERM), "{refused:?}");
    assert!(!detail.contains(&os_error), "{detail}");
}

/// A skip over an untrusted root (macOS reads it; the answer is built on every Unix) answers
/// `Unassessable` with the handle's error as its `source()`, and not in the `detail`.
#[skuld::test]
fn a_skip_over_an_untrusted_root_has_the_handles_error_as_its_source() {
    use super::skipped_group;
    use crate::containment::root::NumberLook;
    use crate::containment::{SkipCall, Tree};
    use crate::error::Error;
    use crate::signal::RootState;
    use crate::signal::Sig;

    let os_error = std::io::Error::from_raw_os_error(libc::EPERM).to_string();
    let call = SkipCall {
        op: "skip_untrusted_probe_4c2",
        pid: 999_999,
        signal: Sig::Graceful(crate::signal::Signal::Term),
        earlier: None,
    };
    let skip = skipped_group(
        999_999,
        "kill",
        NumberLook::Untrusted(RootState::Unknown(std::sync::Arc::new(
            std::io::Error::from_raw_os_error(libc::EPERM),
        ))),
    );

    let answer = call
        .answer(&Tree::none(), skip, None)
        .answer
        .expect_err("a skipped call is no success");

    let Error::Unassessable { detail, .. } = &answer else {
        panic!("got {answer:?}");
    };
    assert_eq!(crate::error::first_os_code(&answer), Some(libc::EPERM), "{answer:?}");
    assert!(!detail.contains(&os_error), "{detail}");
}

/// The handle's error of an untrusted root (macOS: `RootState::Unknown`, whose error is an
/// `io_context` over the OS error) keeps its OS code in the copy the skip holds, so the answer's
/// `source()` reaches it.
///
/// Mutant: the copy reads the code of the outer error only.
#[skuld::test]
fn a_skip_over_an_untrusted_root_with_a_context_error_keeps_its_os_code() {
    use super::skipped_group;
    use crate::containment::root::NumberLook;
    use crate::containment::{SkipCall, Tree};
    use crate::signal::RootState;
    use crate::signal::Sig;

    let call = SkipCall {
        op: "skip_untrusted_context_probe",
        pid: 999_999,
        signal: Sig::Graceful(crate::signal::Signal::Term),
        earlier: None,
    };
    let handle_error = crate::error::io_context(
        "the root could not be peeked",
        std::io::Error::from_raw_os_error(libc::EPERM),
    );
    let skip = skipped_group(
        999_999,
        "kill",
        NumberLook::Untrusted(RootState::Unknown(std::sync::Arc::new(handle_error))),
    );

    let answer = call
        .answer(&Tree::none(), skip, None)
        .answer
        .expect_err("a skipped call is no success");

    assert_eq!(crate::error::first_os_code(&answer), Some(libc::EPERM), "{answer:?}");
}

// What a group that was not cleared answers =====

/// A member's cause: the OS error `code`.
fn member_cause(code: i32) -> crate::error::Error {
    crate::error::Error::Io(std::io::Error::from_raw_os_error(code))
}

/// The members an error holds as its `source`, one alone or several in a `Several`, as `(pid named, OS code)`.
pub(super) fn members_below(error: &crate::error::Error) -> Vec<(String, Option<i32>)> {
    use std::error::Error as _;
    let member = |member: &crate::error::Error| (member.to_string(), crate::error::first_os_code(member));
    match error.source().and_then(|s| s.downcast_ref::<crate::error::Error>()) {
        Some(crate::error::Error::Several(list)) => list.iter().map(|one| member(one)).collect(),
        Some(one) => vec![member(one)],
        None => panic!("expected a member below the variant: {error:?}"),
    }
}

/// A group with refusers and unassessable members answers `Containment`, with each member's own
/// cause as a member of the `Several` below it, the refusers first, and none of their words in the
/// detail.
///
/// Mutants: the members are reduced to a list of pids; the unassessable members are dropped when a
/// refuser settles the verdict; a cause is put in the detail.
#[skuld::test]
fn a_group_with_refusers_answers_containment_with_every_members_cause() {
    use super::group::GroupState;
    use crate::error::Error;

    let answer = super::answer_of(
        GroupState::Refused {
            refused: vec![
                (7, member_cause(libc::EPERM).into()),
                (8, member_cause(libc::EACCES).into()),
            ],
            unassessable: vec![(9, member_cause(libc::EIO).into())],
        },
        "process group 42",
        nix::sys::signal::Signal::SIGKILL,
        super::Reach::Group,
    )
    .expect_err("the group was not cleared");

    let Error::Containment { detail, .. } = &answer else {
        panic!("{answer:?}");
    };
    assert!(detail.contains("SIGKILL") && detail.contains("42"), "{detail}");
    assert!(
        !detail.contains(&std::io::Error::from_raw_os_error(libc::EPERM).to_string()),
        "{detail}"
    );
    let members = members_below(&answer);
    let codes: Vec<_> = members.iter().map(|(_, code)| *code).collect();
    assert_eq!(codes, [Some(libc::EPERM), Some(libc::EACCES), Some(libc::EIO)]);
    for ((said, _), pid) in members.iter().zip([7, 8, 9]) {
        assert!(said.contains(&format!("pid {pid}")), "{said}");
    }
}

/// One member that refused is the whole cause: no list of one.
#[skuld::test]
fn a_group_with_one_refuser_has_that_member_as_its_cause() {
    use super::group::GroupState;
    use crate::error::Error;
    use std::error::Error as _;

    let answer = super::answer_of(
        GroupState::Refused {
            refused: vec![(7, member_cause(libc::EPERM).into())],
            unassessable: vec![],
        },
        "process group 42",
        nix::sys::signal::Signal::SIGTERM,
        super::Reach::Group,
    )
    .expect_err("the group was not cleared");

    let source = answer.source().and_then(|s| s.downcast_ref::<Error>());
    assert!(
        matches!(source, Some(Error::Containment { detail, .. }) if detail.contains("pid 7")),
        "{answer:?}"
    );
    assert_eq!(crate::error::first_os_code(&answer), Some(libc::EPERM));
}

/// A group whose members could only not be assessed answers `Unassessable`, with each member's cause.
#[skuld::test]
fn a_group_with_only_unassessable_members_answers_unassessable_with_every_cause() {
    use super::group::GroupState;
    use crate::error::Error;

    let answer = super::answer_of(
        GroupState::Unassessed {
            members: vec![
                (5, member_cause(libc::EIO).into()),
                (6, member_cause(libc::EACCES).into()),
            ],
        },
        "process group 42",
        nix::sys::signal::Signal::SIGKILL,
        super::Reach::Group,
    )
    .expect_err("the group was not cleared");

    let Error::Unassessable { detail, .. } = &answer else {
        panic!("{answer:?}");
    };
    assert!(
        !detail.contains(&std::io::Error::from_raw_os_error(libc::EIO).to_string()),
        "{detail}"
    );
    let codes: Vec<_> = members_below(&answer).iter().map(|(_, code)| *code).collect();
    assert_eq!(codes, [Some(libc::EIO), Some(libc::EACCES)]);
}

/// What each send state is said as, after a listing that failed: the words after the listing's own detail.
const SAID: [(super::Reach, &str); 3] = [
    (super::Reach::Group, "SIGKILL was sent to the group"),
    (
        super::Reach::LeaderAlone,
        "SIGKILL was refused for the group and reached its leader alone",
    ),
    (
        super::Reach::Nobody,
        "the group's own SIGKILL reached none of its members",
    ),
];

/// A group whose listing is refused answers `Unsupported` naming the listing and the requirement, as a
/// wait, a spawn or the process snapshot does, and says what the kill reached before it (the group, its
/// leader alone, or nobody) and what the listing would have served.
///
/// Mutants: a refused listing is an unassessable group; the detail says "sent" whatever the send reached.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_group_whose_listing_is_refused_says_what_the_send_reached() {
    use rustix::io::Errno;

    use super::group::{GroupState, ListingFailure, RefusedListing};
    use crate::error::Error;

    let refusal = crate::identity::FailedCall::openat2(Errno::PERM)
        .refusal()
        .expect("an openat2 answering EPERM is a refusal");
    for (reach, said) in SAID {
        let answer = super::answer_of(
            GroupState::Unlistable {
                detail: "process group 42 could not be listed".to_owned(),
                source: ListingFailure::Unsupported(RefusedListing {
                    op: "listing process group 42".to_owned(),
                    platform: "linux",
                    detail: refusal.requirement().to_owned(),
                    source: Some(std::sync::Arc::new(refusal.cause())),
                }),
            },
            "process group 42",
            nix::sys::signal::Signal::SIGKILL,
            reach,
        )
        .expect_err("the group was not cleared");
        let Error::Unsupported { op, detail, .. } = &answer else {
            panic!("{reach:?}: {answer:?}");
        };
        assert_eq!(op, "listing process group 42");
        assert_eq!(
            detail,
            &format!(
                "{}; {said}, and the check of its members, any resend to them and the wait for them could not be made",
                refusal.requirement()
            ),
            "{reach:?}"
        );
        assert_eq!(crate::error::first_os_code(&answer), Some(libc::EPERM), "{reach:?}");
    }
}

/// A group whose listing failed answers `Unassessable` with the failure as its source, and says what the
/// kill reached before it, as a refused listing does.
///
/// Mutant: the failed listing's detail says nothing of the send.
#[skuld::test]
fn a_group_whose_listing_failed_says_what_the_send_reached() {
    use super::group::{GroupState, ListingFailure};
    use crate::error::Error;

    for (reach, said) in SAID {
        let answer = super::answer_of(
            GroupState::Unlistable {
                detail: "process group 42 could not be listed".to_owned(),
                source: ListingFailure::Failed(std::io::Error::from_raw_os_error(libc::EIO)),
            },
            "process group 42",
            nix::sys::signal::Signal::SIGKILL,
            reach,
        )
        .expect_err("the group was not cleared");
        let Error::Unassessable { detail, .. } = &answer else {
            panic!("{reach:?}: {answer:?}");
        };
        assert_eq!(
            detail,
            &format!(
                "process group 42 could not be listed; {said}, and the check of its members, any resend to them \
                 and the wait for them could not be made"
            ),
            "{reach:?}"
        );
        assert_eq!(crate::error::first_os_code(&answer), Some(libc::EIO), "{reach:?}");
    }
}

/// A group whose listing shows nobody and that has a hidden refuser, or that could not be asked for one, answers
/// `Unassessable` with the errno as its source. It says what the send reached, and claims no failed listing.
///
/// Mutant: either answer is worded as a listing that failed.
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_group_with_a_hidden_refuser_or_not_asked_for_one_says_so_and_what_the_send_reached() {
    use super::group::GroupState;
    use crate::error::Error;

    for (reach, said) in SAID {
        let refuser = GroupState::HiddenRefuser {
            errno: nix::errno::Errno::EPERM,
        };
        let unasked = GroupState::Unasked {
            why: "signal 0 to it failed".to_owned(),
            cause: Some(Error::io_cause(std::io::Error::from_raw_os_error(libc::EIO))),
        };
        for (state, detail_before, errno) in [
            (
                refuser,
                "process group 42 has a member that refuses signals, and the listing does not show it",
                libc::EPERM,
            ),
            (
                unasked,
                "the listing of process group 42 shows nobody, and whether a member is hidden from it is not known: \
                 signal 0 to it failed",
                libc::EIO,
            ),
        ] {
            let answer = super::answer_of(state, "process group 42", nix::sys::signal::Signal::SIGKILL, reach)
                .expect_err("the group was not cleared");
            let Error::Unassessable { detail, .. } = &answer else {
                panic!("{reach:?}: {answer:?}");
            };
            assert_eq!(detail, &format!("{detail_before}; {said}"), "{reach:?}");
            assert_eq!(crate::error::first_os_code(&answer), Some(errno), "{reach:?}");
        }
    }
}

/// A listing that failed is no refusal, whatever its error's kind: std maps `ENOSYS` to `Unsupported`,
/// and a listing that answers `ENOSYS` of its own is an unassessable group. Mutant: "an `io::Error` of
/// kind `Unsupported` is a refusal".
#[skuld::test]
fn a_group_whose_listing_failed_with_an_enosys_of_its_own_answers_unassessable() {
    use super::group::{GroupState, ListingFailure};
    use crate::error::Error;

    let source = std::io::Error::from_raw_os_error(libc::ENOSYS);
    assert_eq!(
        source.kind(),
        std::io::ErrorKind::Unsupported,
        "std maps ENOSYS to Unsupported"
    );
    let answer = super::answer_of(
        GroupState::Unlistable {
            detail: "process group 42 could not be listed".to_owned(),
            source: ListingFailure::Failed(source),
        },
        "process group 42",
        nix::sys::signal::Signal::SIGKILL,
        super::Reach::Group,
    )
    .expect_err("the group was not cleared");
    assert!(matches!(answer, Error::Unassessable { .. }), "{answer:?}");
    assert_eq!(crate::error::first_os_code(&answer), Some(libc::ENOSYS));
}

/// End to end, from a `/proc` listing: `members`, `state` and `answer_of` answer `Unassessable` carrying
/// the errno. Mutant: "a failure after the open that std maps to `Unsupported` is a refusal".
#[cfg(target_os = "linux")]
#[skuld::test]
fn a_listing_that_fails_after_its_open_with_enosys_answers_unassessable() {
    use crate::error::Error;
    use crate::identity::{FakeKernel, HostKernel};

    let kernel = FakeKernel::over(&HostKernel)
        .same_view()
        .on_pids_failing_after_open(libc::ENOSYS);
    let signal = nix::sys::signal::Signal::SIGKILL;
    let answer = super::answer_of(
        super::group::state(
            &kernel,
            42,
            signal,
            super::group::Delivery {
                reach: super::Reach::Group,
                session: None,
            },
            None,
            &mut super::KillReach::default(),
        ),
        "process group 42",
        signal,
        super::Reach::Group,
    )
    .expect_err("a group that cannot be listed is not cleared");
    assert!(matches!(answer, Error::Unassessable { .. }), "{answer:?}");
    assert_eq!(crate::error::first_os_code(&answer), Some(libc::ENOSYS), "{answer:?}");
}

/// End to end on macOS, from the kernel's group listing: a refused listing is `Unassessable` carrying the
/// errno, and says what the kill reached before it.
///
/// Mutant: the failed listing's detail says nothing of the send.
#[cfg(target_os = "macos")]
#[skuld::test]
fn a_refused_macos_group_listing_says_what_the_send_reached() {
    use crate::error::Error;
    use crate::identity::FakeKernel;

    let signal = nix::sys::signal::Signal::SIGKILL;
    for (reach, said) in SAID {
        let kernel = FakeKernel::new().on_group_pids(42, Err(libc::EPERM));
        let answer = super::answer_of(
            super::group::state(
                &kernel,
                42,
                signal,
                super::group::Delivery {
                    reach: super::Reach::Group,
                    session: None,
                },
                None,
                &mut super::KillReach::default(),
            ),
            "process group 42",
            signal,
            reach,
        )
        .expect_err("a group that cannot be listed is not cleared");
        let Error::Unassessable { detail, .. } = &answer else {
            panic!("{reach:?}: {answer:?}");
        };
        assert!(
            detail.ends_with(&format!(
                "; {said}, and the check of its members, any resend to them and the wait for them could not be made"
            )),
            "{reach:?}: {detail}"
        );
        assert_eq!(crate::error::first_os_code(&answer), Some(libc::EPERM), "{reach:?}");
        assert!(kernel.all_rows_taken(), "{reach:?}");
    }
}

/// What a kill's record allows of one process, by its entry: how often it is looked at for an exit and sent to, and the
/// entry after. A send tried is final but for an exit seen later; an entry of nothing tried gives way to a send. It
/// holds for a member and for the root. An error that gives way is one debug line naming the pid.
///
/// Mutants: a refuser, or a process whose send failed, is sent to again; an exited one keeps its failure; one that was
/// reached is looked at, or sent to, again; a process not tried is never sent to; a process with no entry is looked at
/// before its send; a send that found the process outside the tree clears, or makes, an entry; the error that gives way
/// is not logged.
#[skuld::test]
fn a_process_is_sent_to_once_and_a_send_tried_is_final_but_for_an_exit() {
    use super::MemberOutcome::{self, Delivered, Ended, NotAssessed, NotTried, Refused};
    use std::cell::Cell;

    crate::log_capture::install();
    let own = std::process::id();
    let id = crate::identity::ProcessId::of(own).found();
    let name = id.expect("this process resolves").into();
    let refused = |code| Some(Refused(member_cause(code).into()));
    let unassessed = |code| Some(NotAssessed(member_cause(code).into()));
    let untried = |code| Some(NotTried(member_cause(code).into()));
    // The error's code tells the entry before the send from what the send answers.
    let kind = |outcome: &Option<MemberOutcome>| match outcome {
        None => ("none", None),
        Some(Delivered) => ("delivered", None),
        Some(Ended) => ("ended", None),
        Some(Refused(why)) => ("refused", crate::error::first_os_code(why)),
        Some(NotAssessed(why)) => ("not assessed", crate::error::first_os_code(why)),
        Some(NotTried(why)) => ("not tried", crate::error::first_os_code(why)),
    };
    struct Row {
        earlier: Option<MemberOutcome>,
        exited: bool,
        send: Option<MemberOutcome>,
        looks: u32,
        sends: u32,
        after: (&'static str, Option<i32>),
    }
    let row = |earlier, exited, send, looks, sends, after| Row {
        earlier,
        exited,
        send,
        looks,
        sends,
        after,
    };
    let rows = || {
        [
            row(None, true, Some(Delivered), 0, 1, ("delivered", None)),
            row(None, true, Some(Ended), 0, 1, ("ended", None)),
            row(None, true, refused(2), 0, 1, ("refused", Some(2))),
            row(None, true, unassessed(2), 0, 1, ("not assessed", Some(2))),
            row(None, true, untried(2), 0, 1, ("not tried", Some(2))),
            row(None, true, None, 0, 1, ("none", None)),
            row(untried(1), true, Some(Delivered), 0, 1, ("delivered", None)),
            row(untried(1), true, refused(2), 0, 1, ("refused", Some(2))),
            row(untried(1), true, untried(2), 0, 1, ("not tried", Some(2))),
            row(untried(1), true, None, 0, 1, ("not tried", Some(1))),
            row(refused(1), false, Some(Delivered), 1, 0, ("refused", Some(1))),
            row(refused(1), true, Some(Delivered), 1, 0, ("ended", None)),
            row(unassessed(1), false, Some(Delivered), 1, 0, ("not assessed", Some(1))),
            row(unassessed(1), true, Some(Delivered), 1, 0, ("ended", None)),
            row(Some(Delivered), true, refused(2), 0, 0, ("delivered", None)),
            row(Some(Ended), true, refused(2), 0, 0, ("ended", None)),
        ]
    };
    for (number, is_root) in (0..rows().len()).flat_map(|number| [(number, false), (number, true)]) {
        let row = rows().into_iter().nth(number).expect("a row");
        let said = format!("{:?}, exited: {}, root: {is_root}", row.earlier, row.exited);
        let gives_way = kind(&row.earlier).1.filter(|_| kind(&row.earlier) != row.after);
        let mut killed = super::KillReach::default();
        if is_root {
            killed.root = row.earlier.map(|outcome| (own, outcome));
        } else {
            *killed.entry(name) = row.earlier;
        }
        let (looks, sends) = (Cell::new(0), Cell::new(0));
        let look = || {
            looks.set(looks.get() + 1);
            row.exited
        };
        let send = || {
            sends.set(sends.get() + 1);
            row.send
        };
        let mark = crate::log_capture::mark();

        let found = if is_root {
            killed.send_to_root(own, look, send)
        } else {
            killed.send_to(name, look, send)
        };

        assert_eq!((looks.get(), sends.get()), (row.looks, row.sends), "{said}");
        let lines = crate::log_capture::records_since_on_current_thread(mark, "");
        match gives_way {
            None => assert!(lines.is_empty(), "{said}: {lines:?}"),
            Some(code) => {
                let error = std::io::Error::from_raw_os_error(code).to_string();
                assert!(
                    matches!(lines.as_slice(), [(log::Level::Debug, line)]
                        if line.contains(&format!("pid {own} ")) && line.contains(&error)),
                    "{said}: {lines:?}"
                );
            }
        }
        let entry = if is_root {
            assert_eq!(killed.members(), [], "{said}: the root is no member");
            killed.root.map(|(_, outcome)| outcome)
        } else {
            assert_eq!(
                killed.members().len(),
                usize::from(row.after.0 == "delivered"),
                "{said}"
            );
            killed.entry(name).clone()
        };
        assert_eq!(kind(&entry), row.after, "{said}");
        // A send that found the process outside the tree says nothing of it, whatever its entry holds.
        let told = if row.sends == 1 && matches!(kind(&found).0, "none") {
            matches!(row.after.0, "none" | "not tried")
        } else {
            kind(&found) == row.after
        };
        assert!(told, "{said}: {found:?}");
    }
}

/// Each member has an entry of its own: what a later pass finds of one is not taken for another's, and the kill's
/// wait waits for every member that was reached, in the order they were first seen.
///
/// Mutant: every name shares the first entry (the second member is not waited for).
#[skuld::test]
fn two_members_of_two_passes_keep_an_entry_each() {
    use super::MemberOutcome::{Delivered, NotTried};
    use crate::containment::MemberName;

    let child = crate::test_child::StdChild::spawn(&mut crate::test_child::member_command(0));
    let [first, second]: [MemberName; 2] = [std::process::id(), child.id()].map(|pid| {
        let id = crate::identity::ProcessId::of(pid).found();
        id.expect("a live process resolves").into()
    });
    let untried = || NotTried(member_cause(libc::EIO).into());
    let mut killed = super::KillReach::default();
    for (name, outcome) in [
        (first, untried()),
        (second, untried()),
        (first, Delivered),
        (second, Delivered),
    ] {
        killed.send_to(name, || false, || Some(outcome));
    }

    assert_eq!(killed.members(), [first, second], "{killed:?}");
}

/// The error of a kill whose mechanism found no failure of its own, or of its holders' sweep where the kill was skipped.
fn error_of_the_record(
    killed: super::KillReach,
    skipped: bool,
    root: Option<&dyn crate::containment::Root>,
) -> (Option<crate::error::Error>, crate::containment::RootReach) {
    use crate::containment::dispatch::{TreeKillOutcome, Unkilled};
    use crate::containment::{Skip, Why};

    let outcome = if skipped {
        TreeKillOutcome::Skipped(Skip {
            action: "kill its process group (pgid 42)".to_owned(),
            why: Why::untrusted(&crate::signal::RootState::Unpinned),
            root_alone: false,
            holders: Some(Ok(())),
            no_holder_reached: false,
        })
    } else {
        TreeKillOutcome::Ran(Ok(()))
    };
    let (report, wait) = killed.tree_kill(outcome, "process group 42", root, &HostKernel).split();
    let error = match report.outcome {
        TreeKillOutcome::Ran(ran) => ran.err().map(Unkilled::into_error),
        TreeKillOutcome::Skipped(Skip {
            holders: Some(swept), ..
        }) => swept.err(),
        other => panic!("{other:?}"),
    };
    (error, wait.root_reach())
}

/// The error of a kill, or of a skipped kill's holders' sweep, has every process that the kill left, a member and the
/// root alike, once each though two passes found it, below one heading that counts them and names the group. It is
/// `Containment` where any refused, else `Unassessable`. A process that was reached is not in it.
///
/// Mutants: the members' entries are left out, for either kind of kill (`Ok`); the root's is; a process that was not
/// tried is no failure.
#[skuld::test]
fn a_kills_error_has_each_process_that_it_left_once() {
    use super::MemberOutcome::{self, Delivered, Ended, NotAssessed, NotTried, Refused};
    use crate::test_child::{member_command, StdChild};
    use libc::{EIO, EMFILE, EPERM};

    const ROOT: u32 = 7;
    const REFUSED: &str = "SIGKILL did not clear 1 member(s) of process group 42; the tree is still up";
    let children = [0; 2].map(|_| StdChild::spawn(&mut member_command(0)));
    let ids = children
        .each_ref()
        .map(|child| crate::identity::ProcessId::of(child.id()).found().expect("it resolves"));
    let refused = || Refused(member_cause(EPERM).into());
    let unassessed = || NotAssessed(member_cause(EMFILE).into());
    let untried = || NotTried(member_cause(EIO).into());
    // The two members' entries, the root's, and the error's heading with the errors below it, in order.
    type Expected = Option<(&'static str, Vec<(u32, i32)>)>;
    type Row = ([MemberOutcome; 2], MemberOutcome, Expected);
    let [first, second] = ids.map(|id| id.pid());
    let rows: [Row; 5] = [
        ([Delivered, Ended], Delivered, None),
        (
            [untried(), refused()],
            Ended,
            Some((REFUSED, vec![(second, EPERM), (first, EIO)])),
        ),
        (
            [unassessed(), untried()],
            Delivered,
            Some((
                "2 member(s) of process group 42 could not be assessed after SIGKILL",
                vec![(first, EMFILE), (second, EIO)],
            )),
        ),
        (
            [Delivered, unassessed()],
            refused(),
            Some((REFUSED, vec![(ROOT, EPERM), (second, EMFILE)])),
        ),
        (
            [Ended, untried()],
            untried(),
            Some((
                "2 member(s) of process group 42 could not be assessed after SIGKILL",
                vec![(second, EIO), (ROOT, EIO)],
            )),
        ),
    ];
    for ((members, root, expected), skipped) in rows.iter().flat_map(|row| [(row, false), (row, true)]) {
        let row = format!("{members:?}, the root: {root:?}, skipped: {skipped}");
        let mut killed = super::KillReach::default();
        for _pass in 0..2 {
            for (id, outcome) in ids.iter().zip(members) {
                killed.send_to((*id).into(), || false, || Some(outcome.clone()));
            }
            killed.send_to_root(ROOT, || false, || Some(root.clone()));
        }

        let (error, _) = error_of_the_record(killed, skipped, Some(&StatedRoot::unreaped()));

        let Some((heading, below)) = expected else {
            assert!(error.is_none(), "{row}: {error:?}");
            continue;
        };
        let error = error.unwrap_or_else(|| panic!("{row}: no error"));
        assert_eq!(
            matches!(error, crate::error::Error::Containment { .. }),
            *heading == REFUSED,
            "{row}: {error:?}"
        );
        assert!(error.to_string().contains(heading), "{row}: {error}");
        let named = members_below(&error);
        assert_eq!(named.len(), below.len(), "{row}: {named:?}");
        for ((said, code), (pid, expected)) in named.iter().zip(below) {
            assert!(said.contains(&format!("pid {pid}:")), "{row}: {named:?}");
            assert_eq!(*code, Some(*expected), "{row}: {named:?}");
        }
    }
}

/// A plain group is listed once, so a member that refused its kill stays a refuser though it exits after that pass:
/// what it forked since the listing was not looked for.
///
/// Mutant: the kill looks at its failures once more after its last pass.
#[skuld::test]
fn a_member_that_refuses_and_exits_after_the_pass_of_a_groups_kill_is_still_its_refuser() {
    use crate::test_child::{await_member_ready, member_command, StdChild};

    let mut leader = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut leader);
    let pgid = leader.id() as i32;
    let mut member = StdChild::spawn(&mut member_command(pgid));
    await_member_ready(&mut member);
    let root = StatedRoot::unreaped_leading(leader.id());
    let mut killed = super::KillReach::default();
    let refused = (super::fault::refuse_group_sends(), crate::signal::seams::refuse_kills());

    // `kill_group_tree`, with the member's exit between its two steps.
    kill_group_pass(&HostKernel, pgid, Some(&root), &mut killed).expect("the member's failure is in the record");
    drop(member.stdin.take());
    await_zombie(member.id());
    let (error, _) = error_of_the_record(killed, false, Some(&root));

    drop(refused);
    let error = error.expect("the member refused, and the group was not listed again");
    assert!(matches!(error, crate::error::Error::Containment { .. }), "{error:?}");
    let said = crate::error::Report(&error).to_string();
    assert_eq!(said.matches(&format!("pid {}:", member.id())).count(), 1, "{said}");
}

/// A plain group's kill answers `Ok` where other code reaps the root between the group's listing and the resend to a
/// member that the group's own `SIGKILL` ended: that resend cannot be made, and a look at the member finds it dead.
///
/// Mutant: a resend that the root's check stopped is not followed by a look at the member (`Unassessable`).
#[skuld::test]
fn a_groups_kill_is_ok_where_its_root_is_reaped_before_the_resend_to_a_dead_member() {
    use crate::signal::RootState;
    use crate::test_child::{await_member_ready, member_command, StdChild};
    use std::os::unix::process::ExitStatusExt as _;

    let mut leader = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut leader);
    let pgid = leader.id() as i32;
    let mut member = StdChild::spawn(&mut member_command(pgid));
    await_member_ready(&mut member);
    let pid = member.id();
    let reaped = std::rc::Rc::new(std::cell::Cell::new(false));
    let now = std::rc::Rc::clone(&reaped);
    let root = StatedRoot::with_state(leader.id(), move || {
        if now.get() {
            RootState::Reaped
        } else {
            RootState::Unreaped
        }
    });
    let armed = super::fault::set_after_listing(move || {
        await_zombie(pid);
        reaped.set(true);
    });
    let sends = crate::send_log::Capture::start();

    let answer = super::kill_group_tree(&HostKernel, pgid, Some(&root))
        .outcome()
        .into_result();

    armed.assert_fired();
    assert_eq!(sends.killed_pids(), [0; 0], "the root's check stopped the resend");
    assert!(answer.is_ok(), "the member is dead: {answer:?}");
    let status = member.wait().expect("reap the member");
    assert_eq!(status.signal(), Some(libc::SIGKILL), "{status:?}");
    leader.wait().expect("reap the leader");
}

/// A process that the kill had met and sent nothing, because its send could not be tried or found it outside the tree,
/// and that a pass over the group sends its `SIGKILL`, is new to that pass, so that another listing follows it: it may
/// have forked meanwhile. One that was sent its kill before is not new, and none is new to the pass after.
///
/// Mutants: a member counts as new only where the pass met it first; every member of the record is new to each pass.
#[skuld::test]
fn a_member_met_before_is_new_to_the_pass_that_first_sends_to_it() {
    use super::MemberOutcome::{Delivered, NotTried};
    use crate::test_child::{await_member_ready, member_command, StdChild};

    let mut leader = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut leader);
    let pgid = leader.id() as i32;
    let root = StatedRoot::unreaped_leading(leader.id());
    let members = [0; 3].map(|_| {
        let mut member = StdChild::spawn(&mut member_command(pgid));
        await_member_ready(&mut member);
        member
    });
    let [untried, outside, sent] = members.each_ref().map(|member| {
        crate::identity::ProcessId::of(member.id())
            .found()
            .expect("it resolves")
    });
    let mut killed = super::KillReach::default();
    for (id, outcome) in [
        (untried, Some(NotTried(member_cause(libc::EIO).into()))),
        (outside, None),
        (sent, Some(Delivered)),
    ] {
        killed.send_to(id.into(), || false, || outcome);
    }

    for (pass, new) in [
        ("the first pass", vec![(untried, true), (outside, true)]),
        ("the second pass", vec![]),
    ] {
        kill_group_pass(&HostKernel, pgid, Some(&root), &mut killed).expect(pass);
        assert_eq!(killed.newly_listed().collect::<Vec<_>>(), new, "{pass}");
        // Unreaped, the leader keeps its group's number.
        await_zombie(leader.id());
    }
}

/// A later pass of a kill sends the group no second signal: it sends one `SIGKILL` by identity to a member that joined
/// the group after the first pass, which dies of it, and nothing to one that the record already has.
///
/// Mutants: a later pass sends the group its `SIGKILL` again; a later pass sends nothing; it lists the group without the
/// root's check.
#[skuld::test]
fn a_later_pass_of_a_kill_sends_the_group_nothing_and_a_new_member_one_kill() {
    use crate::send_log::{Capture, GroupStep};
    use crate::test_child::{await_member_ready, member_command, StdChild};
    use std::os::unix::process::ExitStatusExt as _;

    let mut leader = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut leader);
    let pgid = leader.id() as i32;
    let root = StatedRoot::unreaped_leading(leader.id());
    let mut killed = super::KillReach::default();
    let sends = Capture::start();
    kill_group_pass(&HostKernel, pgid, Some(&root), &mut killed).expect("the first pass");
    // Unreaped, the leader keeps its group's number.
    await_zombie(leader.id());
    let mut joined = StdChild::spawn(&mut member_command(pgid));
    await_member_ready(&mut joined);

    for pass in ["the second pass", "the third pass"] {
        kill_group_pass(&HostKernel, pgid, Some(&root), &mut killed).expect(pass);
    }

    let steps = sends.group_steps();
    let to_the_group = |step: &&GroupStep| matches!(step, GroupStep::Group(_, libc::SIGKILL));
    assert_eq!(steps.iter().filter(to_the_group).count(), 1, "{steps:?}");
    assert_eq!(sends.killed_pids(), [joined.id()]);
    let member = crate::identity::ProcessId::of(joined.id()).found();
    assert_eq!(killed.members(), [member.expect("unreaped, so it resolves").into()]);
    let status = joined.wait().expect("reap the member");
    assert_eq!(status.signal(), Some(libc::SIGKILL), "{status:?}");
}

/// A group's `SIGKILL` that was refused is not sent again by a later pass: it was tried, and the members get their own.
///
/// Mutant: only a `SIGKILL` that the group took counts as its one send.
#[skuld::test]
fn a_refused_kill_of_the_group_is_not_sent_again_by_a_later_pass() {
    use crate::send_log::{Capture, GroupStep};
    use crate::test_child::{await_member_ready, member_command, StdChild};

    let mut leader = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut leader);
    let pgid = leader.id() as i32;
    let root = StatedRoot::unreaped_leading(leader.id());
    let mut killed = super::KillReach::default();
    let sends = Capture::start();
    let _refused = super::fault::refuse_group_sends();

    for pass in ["the first pass", "the second pass"] {
        kill_group_pass(&HostKernel, pgid, Some(&root), &mut killed).expect(pass);
    }

    let steps = sends.group_steps();
    let to_the_group = |step: &&GroupStep| matches!(step, GroupStep::Group(_, libc::SIGKILL));
    assert_eq!(steps.iter().filter(to_the_group).count(), 1, "{steps:?}");
}

/// A member that refuses its one `SIGKILL` is named once in the kill's error, however many passes meet it running, and is
/// sent no second one. Where it has exited by a later pass, that pass finds it ended, and the kill is clean.
///
/// Mutants: each pass sends a refuser its kill again; a later pass does not look at it for an exit.
#[skuld::test]
fn a_refuser_is_sent_one_kill_over_three_passes_and_named_once_unless_it_exits() {
    use super::MemberOutcome::{Ended, Refused};
    use crate::send_log::Capture;
    use crate::test_child::{await_member_ready, member_command, StdChild};

    for exits in [false, true] {
        let mut leader = StdChild::spawn(&mut member_command(0));
        await_member_ready(&mut leader);
        let pgid = leader.id() as i32;
        let mut member = StdChild::spawn(&mut member_command(pgid));
        await_member_ready(&mut member);
        let id = crate::identity::ProcessId::of(member.id())
            .found()
            .expect("it resolves");
        let root = StatedRoot::unreaped_leading(leader.id());
        let mut killed = super::KillReach::default();
        let sends = Capture::start();
        let refused = super::fault::refuse_group_sends();
        let refusing = crate::signal::seams::refuse_kills();

        kill_group_pass(&HostKernel, pgid, Some(&root), &mut killed).expect("the member's failure is in the record");
        if exits {
            drop(member.stdin.take());
            await_zombie(member.id());
        }
        for pass in ["the second pass", "the third pass"] {
            kill_group_pass(&HostKernel, pgid, Some(&root), &mut killed).expect(pass);
            let entry = killed.entry(id.into());
            assert!(
                matches!((exits, &*entry), (false, Some(Refused(_))) | (true, Some(Ended))),
                "{pass}, it exits: {exits}: {entry:?}"
            );
        }

        drop((refused, refusing));
        assert_eq!(sends.killed_pids(), [member.id()], "it exits: {exits}");
        let (error, _) = error_of_the_record(killed, false, Some(&root));
        assert_eq!(error.is_none(), exits, "it exits: {exits}: {error:?}");
        let said = error.map(|error| crate::error::Report(&error).to_string());
        let name = format!("pid {}:", member.id());
        assert_eq!(
            said.as_deref().unwrap_or_default().matches(&name).count(),
            usize::from(!exits),
            "it exits: {exits}: {said:?}"
        );
    }
}

/// A later pass whose root's check fails does not list the group, whose number may name another. Where the pass before it
/// met a new member, in a listing after the kill's first, that member may have forked since: that is an error, once. So
/// is one that the kill had met and sent nothing before that pass. The members of the first listing are not new: the
/// group was sent its `SIGKILL` before it. Whichever listing met a member, one that the kill had not reached ran on, and
/// may have forked until it exited: its exit since the last listing is an error too.
///
/// Mutants: an exit since the last listing is ignored (always, after the first listing, or unless it was a refusal); an
/// earlier exit is an error; the failed pass lists the group; it is never or always an error; every member is new to
/// each listing; the first listing counts as any other, or every listing as first.
#[skuld::test]
fn a_later_pass_whose_roots_check_fails_is_an_error_only_after_a_new_member() {
    use super::MemberOutcome::{self, NotTried};
    use crate::test_child::{await_member_ready, member_command, StdChild};
    use Step::{Exit, Fail, Join, List, Meet, Unchecked, Untried};

    enum Step {
        /// A new process joins the group.
        Join,
        /// A new process joins the group, and another route of the kill meets it and answers this for it.
        Meet(fn() -> Option<MemberOutcome>),
        /// A pass whose root's check passes.
        List,
        /// A new process joins the group, and a pass lists it, whose kill of it fails with this errno. The group's own
        /// kill, if this pass makes it, is refused.
        Fail(i32),
        /// As `Fail`, but the root's check fails right after the listing, so the process is sent nothing.
        Untried,
        /// The process of the last `Fail` or `Untried` exits, and the pass ends with its look.
        Exit,
        /// A first pass whose root's check fails: an error, and nothing is sent or listed.
        Unchecked,
    }
    // What comes before the pass whose check fails, and whether that pass is an error.
    let rows: [(&str, &[Step], bool); 11] = [
        ("nobody joins", &[List, List], false),
        ("a member of the first listing", &[Join, List], false),
        (
            "a member of the second pass, the first to list",
            &[Unchecked, Join, List],
            false,
        ),
        ("a member of a later listing", &[List, Join, List], true),
        (
            "a member met before, whose send was not tried",
            &[List, Meet(|| Some(NotTried(member_cause(libc::EIO).into()))), List],
            true,
        ),
        (
            "a member met before, found outside the tree",
            &[List, Meet(|| None), List],
            true,
        ),
        (
            "a refuser of the first listing exits after it",
            &[Fail(libc::EPERM), Exit],
            true,
        ),
        (
            "a member of the first listing whose send failed otherwise exits after it",
            &[Fail(libc::EIO), Exit],
            true,
        ),
        (
            "a member of the first listing whose send was not tried exits after it",
            &[Untried, Exit],
            true,
        ),
        (
            "a member whose send failed exits after a later listing, which met nobody",
            &[List, Fail(libc::EIO), List, Exit],
            true,
        ),
        (
            "a refuser exits before the last listing",
            &[Fail(libc::EPERM), Exit, List],
            false,
        ),
    ];
    for (row, steps, fails) in rows {
        let mut leader = StdChild::spawn(&mut member_command(0));
        await_member_ready(&mut leader);
        let pgid = leader.id() as i32;
        let unreaped = StatedRoot::unreaped_leading(leader.id());
        let reaped = StatedRoot::with_state(leader.id(), || crate::signal::RootState::Reaped);
        let gone = std::rc::Rc::new(std::cell::Cell::new(false));
        let reaped_later = StatedRoot::with_state(leader.id(), || {
            if gone.get() {
                crate::signal::RootState::Reaped
            } else {
                crate::signal::RootState::Unreaped
            }
        });
        let mut killed = super::KillReach::default();
        let pass = |root: &StatedRoot<'_>, killed: &mut super::KillReach| {
            let answer = kill_group_pass(&HostKernel, pgid, Some(root), killed);
            (answer, killed.newly_listed().collect::<Vec<_>>())
        };
        let join = || {
            let mut member = StdChild::spawn(&mut member_command(pgid));
            await_member_ready(&mut member);
            member
        };
        let mut members = Vec::new();
        let mut joined = Vec::new();
        for step in steps {
            match step {
                Join | Meet(_) => {
                    let member = join();
                    let id = crate::identity::ProcessId::of(member.id())
                        .found()
                        .expect("it resolves");
                    if let Meet(met) = step {
                        killed.send_to(id.into(), || false, met);
                    }
                    joined.push((id, true));
                    members.push(member);
                }
                List => {
                    let (answer, listed) = pass(&unreaped, &mut killed);
                    answer.expect(row);
                    assert_eq!(listed, std::mem::take(&mut joined), "{row}");
                    // Unreaped, the leader keeps its group's number.
                    await_zombie(leader.id());
                }
                Fail(_) | Untried => {
                    let errno = if let Fail(errno) = step { Some(*errno) } else { None };
                    let member = join();
                    let id = crate::identity::ProcessId::of(member.id()).found();
                    members.push(member);
                    let refused = (
                        super::fault::refuse_group_sends(),
                        errno.map(crate::signal::seams::fail_kills_with),
                    );
                    let (answer, listed) = if errno.is_some() {
                        pass(&unreaped, &mut killed)
                    } else {
                        let now = std::rc::Rc::clone(&gone);
                        let armed = super::fault::set_after_listing(move || now.set(true));
                        let passed = pass(&reaped_later, &mut killed);
                        armed.assert_fired();
                        passed
                    };
                    drop(refused);
                    answer.expect(row);
                    assert_eq!(listed, [(id.expect("it resolves"), errno.is_some())], "{row}");
                    leader.kill().expect("end the leader, which this pass did not");
                    await_zombie(leader.id());
                }
                Exit => {
                    let member = members.last_mut().expect("a member to exit");
                    drop(member.stdin.take());
                    await_zombie(member.id());
                    killed.settle_exits(Some(&unreaped), None, &HostKernel);
                }
                Unchecked => {
                    let (answer, listed) = pass(&reaped, &mut killed);
                    answer.expect_err(row);
                    assert_eq!(listed, [], "{row}");
                }
            }
        }
        // Joins after the last listing: a pass that lists the group in spite of its check would kill it.
        let mut late = join();

        let (unchecked, listed) = pass(&reaped, &mut killed);

        assert_eq!(listed, [], "{row}");
        assert_eq!(unchecked.is_err(), fails, "{row}: {unchecked:?}");
        if let Err(error) = unchecked {
            assert!(
                matches!(error, crate::error::Error::Unassessable { .. }),
                "{row}: {error:?}"
            );
            let said = error.to_string();
            assert!(
                said.contains("was reaped elsewhere") && said.contains("not listed again"),
                "{row}: {said}"
            );
        }
        let (again, _) = pass(&reaped, &mut killed);
        again.expect("the failed check is said once");
        assert_eq!(
            late.wait().expect("reap the last one").code(),
            Some(1),
            "{row}: it was sent nothing"
        );
        for mut member in members {
            member.wait().expect("reap the member");
        }
    }
}

/// A host on which the group `pgid` is listed as `listed` says: its members, or the errno that the listing fails with.
fn listing(pgid: i32, listed: Result<&[u32], i32>) -> crate::identity::FakeKernel<'static> {
    let kernel = crate::identity::FakeKernel::over(&HostKernel);
    #[cfg(target_os = "linux")]
    {
        let _ = pgid;
        kernel.on_pids(listed)
    }
    #[cfg(target_os = "macos")]
    {
        let listed = listed.map(|pids| pids.iter().map(|&pid| pid as i32).collect::<Vec<_>>());
        kernel.on_group_pids(pgid, listed.as_deref().map_err(|&errno| errno))
    }
}

/// A host whose listing of a group cannot read the member `pid`, for `errno`.
fn not_reading(pid: u32, errno: i32) -> crate::identity::FakeKernel<'static> {
    let kernel = crate::identity::FakeKernel::over(&HostKernel);
    #[cfg(target_os = "linux")]
    {
        kernel
            .on_read(&format!("{pid}/stat"), Err(errno))
            .on_process_group(pid, Err(rustix::io::Errno::ACCESS))
    }
    #[cfg(target_os = "macos")]
    {
        kernel.on_every_unique_info(pid, move || crate::identity::UniqRead::Refused(errno))
    }
}

/// A pid that a listing could not read is in the kill's error, once and with the cause of its last read, until a listing
/// reads it as a member, another route of the kill has an entry for it, or it has exited. A listing that does not have
/// it shows no exit, as it may have left the group, and one that failed shows nothing.
///
/// Mutants: a listing that reads the pid leaves its failure; one that does not have it, or that fails, takes it out; its
/// first cause stands; its entry does not speak for it; its exit is not looked for, or not noted; it is in no error.
#[skuld::test]
fn a_pid_that_a_listing_could_not_read_is_in_the_error_until_the_kill_learns_what_became_of_it() {
    use crate::test_child::{await_member_ready, member_command, StdChild};
    use libc::{EIO, EMFILE, EPERM};
    use Step::{Absent, Exit, Failed, List, Look, Refuse, Send, Unread};

    enum Step {
        /// A pass whose listing names the pid and cannot read it.
        Unread(i32),
        /// A pass that lists the group as it is.
        List,
        /// As `List`, and the process refuses its kill.
        Refuse,
        /// A pass whose listing has the leader alone.
        Absent,
        /// A pass whose listing fails.
        Failed,
        /// Another route of the kill sends the process its `SIGKILL`.
        Send,
        /// The process exits.
        Exit,
        /// The look that ends a pass.
        Look,
    }
    // What the kill's error says of the process, and whether its exit was noted.
    let rows: [(&[Step], Option<i32>, bool); 8] = [
        (&[Unread(EMFILE), List], None, false),
        (&[Unread(EMFILE), Refuse], Some(EPERM), false),
        (&[Refuse, Unread(EMFILE), Look], Some(EPERM), false),
        (&[Unread(EMFILE), Send, Look], None, false),
        (&[Unread(EMFILE), Exit, Look], None, true),
        (&[Unread(EMFILE), Look, Absent, Look], Some(EMFILE), false),
        (&[Unread(EMFILE), Failed, Absent, Look], Some(EMFILE), false),
        (&[Unread(EMFILE), Unread(EIO), Look], Some(EIO), false),
    ];
    for (row, (steps, left, exits)) in rows.into_iter().enumerate() {
        let mut leader = StdChild::spawn(&mut member_command(0));
        await_member_ready(&mut leader);
        let pgid = leader.id() as i32;
        let mut member = StdChild::spawn(&mut member_command(pgid));
        await_member_ready(&mut member);
        let pid = member.id();
        let root = StatedRoot::unreaped_leading(leader.id());
        let mut killed = super::KillReach::default();
        // So that no pass but one that reads the process sends to it.
        let _refused = super::fault::refuse_group_sends();

        for step in steps {
            let pass = |kernel: &dyn crate::identity::Kernel, killed: &mut super::KillReach| {
                super::kill_group(kernel, pgid, Some(&root), killed);
            };
            match step {
                Unread(errno) => pass(&not_reading(pid, *errno), &mut killed),
                List => pass(&HostKernel, &mut killed),
                Refuse => {
                    let _refusing = crate::signal::seams::refuse_kills();
                    pass(&HostKernel, &mut killed);
                }
                Absent => pass(&listing(pgid, Ok(&[leader.id()])), &mut killed),
                Failed => pass(&listing(pgid, Err(EIO)), &mut killed),
                Send => {
                    let id = crate::identity::ProcessId::of(pid).found().expect("it resolves");
                    killed.send_to(id.into(), || false, || Some(super::MemberOutcome::Delivered));
                }
                Exit => {
                    drop(member.stdin.take());
                    await_zombie(pid);
                }
                Look => killed.settle_exits(Some(&root), None, &HostKernel),
            }
        }

        assert!(killed.step.is_none(), "row {row}: {:?}", killed.step);
        let noted: Vec<_> = killed.exits().collect();
        assert_eq!(noted, if exits { vec![pid] } else { vec![] }, "row {row}");
        let (error, _) = error_of_the_record(killed, false, Some(&root));
        let named = error.as_ref().map_or_else(Vec::new, members_below);
        assert_eq!(named.len(), usize::from(left.is_some()), "row {row}: {named:?}");
        for (said, code) in &named {
            assert!(said.contains(&format!("pid {pid}:")), "row {row}: {named:?}");
            assert_eq!(*code, left, "row {row}: {named:?}");
        }
    }
}

/// The failure of the group's step is that of its last pass, and a listing that succeeds clears it and says so, once, for
/// another pass to follow. A pass whose root's check fails and that knows of no process forked since lists nothing, so
/// it clears nothing.
///
/// Mutants: an earlier failure stands, beside a later one or in its place; it outlives a listing; a failed check clears
/// it; a listing that clears it does not say so, or each listing says so.
#[skuld::test]
fn the_failure_of_a_groups_step_is_its_latest_until_a_listing_succeeds() {
    use crate::test_child::{await_member_ready, member_command, StdChild};

    let mut leader = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut leader);
    let pgid = leader.id() as i32;
    let unreaped = StatedRoot::unreaped_leading(leader.id());
    let reaped = StatedRoot::with_state(leader.id(), || crate::signal::RootState::Reaped);
    let mut killed = super::KillReach::default();
    let fails = |errno| listing(pgid, Err(errno));
    // The pass, and what it leaves: whether it cleared a failure, and the failure's errno.
    type Pass<'a> = (
        &'a str,
        &'a dyn crate::identity::Kernel,
        &'a StatedRoot<'a>,
        bool,
        Option<i32>,
    );
    let passes: [Pass<'_>; 7] = [
        ("a failed listing", &fails(libc::EIO), &unreaped, false, Some(libc::EIO)),
        ("another", &fails(libc::EMFILE), &unreaped, false, Some(libc::EMFILE)),
        ("a failed check", &HostKernel, &reaped, false, Some(libc::EMFILE)),
        ("a listing", &HostKernel, &unreaped, true, None),
        ("the listing after it", &HostKernel, &unreaped, false, None),
        (
            "a failed listing later",
            &fails(libc::EIO),
            &unreaped,
            false,
            Some(libc::EIO),
        ),
        ("a listing later", &HostKernel, &unreaped, true, None),
    ];
    for (pass, kernel, root, clears, left) in passes {
        let cleared = super::kill_group(kernel, pgid, Some(root), &mut killed);

        assert_eq!(cleared, clears, "{pass}");
        let step = killed.step.as_ref();
        assert_eq!(step.is_some(), left.is_some(), "{pass}: {step:?}");
        assert_eq!(
            step.and_then(|why| crate::error::first_os_code(why)),
            left,
            "{pass}: {step:?}"
        );
        let said = step.map_or_else(String::new, |why| crate::error::Report(why).to_string());
        for code in [libc::EIO, libc::EMFILE] {
            let why = std::io::Error::from_raw_os_error(code).to_string();
            assert_eq!(said.contains(&why), left == Some(code), "{pass}, {why}: {said}");
        }
        // Unreaped, the leader keeps its group's number.
        await_zombie(leader.id());
    }
}

/// The look that ends a pass makes a failure `Ended` where its process has exited by then, says so once
/// ([`KillReach::exits`](super::KillReach::exits)), and leaves any other: the process runs, or cannot be looked at. A
/// member is asked by its identity, and the root through its handle alone, or, with none, by its identity, if the
/// mechanism knows it.
///
/// Mutants: one kind of failure is not looked at; the root is not looked at, or not by its identity; its identity is
/// asked beside its handle; a root that cannot be looked at has exited; an exit is not noted, or is noted twice.
#[skuld::test]
fn the_look_that_ends_a_pass_settles_the_failures_of_exited_processes() {
    use super::MemberOutcome::{Ended, NotAssessed, NotTried, Refused};
    use crate::test_child::{member_command, StdChild};

    type Look = fn() -> Result<bool, crate::error::Error>;
    /// Whom the entry is of, and what the look has to ask.
    #[derive(Clone, Copy)]
    enum Of {
        Member,
        Root { handle: Option<Look>, known: bool },
    }
    let kinds: [fn(std::sync::Arc<crate::error::Error>) -> super::MemberOutcome; 3] = [Refused, NotAssessed, NotTried];
    let handled = |look: Look| Of::Root {
        handle: Some(look),
        known: true,
    };
    // Whether the entry is settled where the process runs, and where it has exited.
    let rows: [(&str, Of, [bool; 2]); 6] = [
        ("a member", Of::Member, [false, true]),
        (
            "a root by its identity",
            Of::Root {
                handle: None,
                known: true,
            },
            [false, true],
        ),
        (
            "a root nobody can ask",
            Of::Root {
                handle: None,
                known: false,
            },
            [false, false],
        ),
        (
            "a root whose handle says it runs",
            handled(|| Ok(false)),
            [false, false],
        ),
        ("a root whose handle says it exited", handled(|| Ok(true)), [true, true]),
        (
            "a root whose handle fails",
            handled(|| Err(member_cause(libc::EIO))),
            [false, false],
        ),
    ];
    let mut child = StdChild::spawn(&mut member_command(0));
    let id = crate::identity::ProcessId::of(child.id()).found().expect("it resolves");
    for exited in [false, true] {
        if exited {
            child.kill().expect("end the process");
            await_zombie(child.id());
        }
        for ((what, of, settled), (kind, failure)) in rows
            .iter()
            .flat_map(|row| kinds.iter().enumerate().map(move |kind| (row, kind)))
        {
            let row = format!("{what}, failure {kind}, it has exited: {exited}");
            let failed = || Some(failure(member_cause(libc::EPERM).into()));
            let mut killed = super::KillReach::default();
            let (root, root_id) = match *of {
                Of::Member => {
                    killed.send_to(id.into(), || false, failed);
                    (None, None)
                }
                Of::Root { handle, known } => {
                    killed.send_to_root(id.pid(), || false, failed);
                    (
                        handle.map(|look| StatedRoot::unreaped().exiting(look)),
                        known.then_some(id),
                    )
                }
            };
            let root = root.as_ref().map(|root| root as &dyn crate::containment::Root);

            for _pass in 0..2 {
                killed.settle_exits(root, root_id, &HostKernel);
            }

            let settled = settled[usize::from(exited)];
            let exits: Vec<_> = killed.exits().collect();
            assert_eq!(exits, if settled { vec![id.pid()] } else { vec![] }, "{row}");
            let entry = match of {
                Of::Member => killed.entry(id.into()).clone(),
                Of::Root { .. } => killed.root.map(|(_, outcome)| outcome),
            };
            assert_eq!(matches!(entry, Some(Ended)), settled, "{row}: {entry:?}");
            assert!(entry.is_some(), "{row}: the entry stays");
        }
    }
}

/// What the passes of a kill found of its root makes one entry, and that is the kill's answer: a root reached is in no
/// error, and one not reached is one error beside the mechanism's own failure, a refusal first. The root is no member
/// of the kill's wait. A pass here is a look for the root's exit and the answer of a send, which the entry may not allow.
///
/// Mutants: each pass leaves an error of its own; a send after a refusal replaces it; a root not tried, or one that
/// refused and then exited, stays an error; the root's error is dropped; a root not tried is reached; one whose send
/// failed reads as one not tried, or not in the tree; the mechanism's
/// failure is answered before the refusal; the root is a member of the kill's wait.
#[skuld::test]
fn what_a_kill_left_of_its_root_is_in_its_answer_once() {
    use super::MemberOutcome::{self, Delivered, Ended, NotAssessed, NotTried, Refused};
    use crate::containment::dispatch::{TreeKillOutcome, Unkilled};
    use crate::containment::RootReach::{self, NotReached, Reached, SendFailed, Unknown};
    use crate::error::{first_os_code, Error};
    use libc::{EACCES, EINVAL, EIO, EMFILE, EPERM};

    // `Ended` alone names the entry's outcome here.
    const GONE: RootReach = RootReach::Ended;

    let refused = |code| (false, Refused(member_cause(code).into()));
    let unread = |code| (false, NotAssessed(member_cause(code).into()));
    let untried = |code| (false, NotTried(member_cause(code).into()));
    let exited = || (true, Refused(member_cause(EACCES).into()));
    // The passes, whether the mechanism failed (`EMFILE`), the reach, and the codes of the answer, its own first.
    type Passes = Vec<(bool, MemberOutcome)>;
    let rows: Vec<(Passes, bool, RootReach, &[i32])> = vec![
        (vec![], false, NotReached, &[]),
        (vec![refused(EPERM)], true, SendFailed, &[EPERM, EMFILE]),
        (vec![unread(EIO)], false, SendFailed, &[EIO]),
        (vec![unread(EIO)], true, SendFailed, &[EMFILE, EIO]),
        (vec![untried(EIO)], false, Unknown, &[EIO]),
        (vec![untried(EIO), untried(EINVAL)], false, Unknown, &[EINVAL]),
        (vec![refused(EPERM), refused(EACCES)], false, SendFailed, &[EPERM]),
        (
            vec![untried(EIO), refused(EPERM), refused(EACCES)],
            false,
            SendFailed,
            &[EPERM],
        ),
        (
            vec![refused(EPERM), untried(EIO), refused(EACCES)],
            false,
            SendFailed,
            &[EPERM],
        ),
        (vec![unread(EIO), refused(EPERM)], false, SendFailed, &[EIO]),
        (vec![untried(EIO), (false, Delivered)], false, Reached, &[]),
        (vec![untried(EIO), (false, Ended)], false, GONE, &[]),
        (vec![refused(EPERM), exited()], false, GONE, &[]),
        (vec![unread(EIO), exited()], false, GONE, &[]),
        (vec![(false, Delivered), refused(EPERM)], false, Reached, &[]),
        (vec![(false, Ended), refused(EPERM)], false, GONE, &[]),
        (vec![untried(EIO), (false, Delivered)], true, Reached, &[EMFILE]),
    ];
    for (passes, failed, reach, codes) in rows {
        let row = format!("{passes:?}, the mechanism failed: {failed}");
        let mut killed = super::KillReach::default();
        for (exited, outcome) in passes {
            killed.send_to_root(7, || exited, || Some(outcome));
        }
        assert_eq!(killed.members(), [], "{row}");
        let ran = if failed {
            Err(Unkilled::from(Error::Unassessable {
                detail: "the mechanism failed".to_owned(),
                source: Some(std::sync::Arc::new(member_cause(libc::EMFILE))),
            }))
        } else {
            Ok(())
        };
        let (report, wait) = killed
            .tree_kill(
                TreeKillOutcome::Ran(ran),
                "process group 7",
                Some(&StatedRoot::unreaped()),
                &HostKernel,
            )
            .split();

        assert_eq!(wait.root_reach(), reach, "{row}");
        let TreeKillOutcome::Ran(answer) = report.outcome else {
            panic!("{row}: {report:?}");
        };
        let answer = answer.map_err(Unkilled::into_error);
        assert_eq!(answer.is_ok(), codes.is_empty(), "{row}: {answer:?}");
        let Err(error) = answer else { continue };
        assert_eq!(first_os_code(&error), codes.first().copied(), "{row}: {error:?}");
        assert_eq!(
            matches!(error, Error::Containment { .. }),
            codes[0] == EPERM,
            "{row}: {error:?}"
        );
        let said = crate::error::Report(&error).to_string();
        assert_eq!(
            said.matches("pid 7:").count(),
            usize::from(!matches!(reach, Reached | GONE)),
            "{row}: {said}"
        );
        for code in [EIO, EINVAL, EPERM, EACCES, EMFILE] {
            let text = std::io::Error::from_raw_os_error(code).to_string();
            assert_eq!(said.contains(&text), codes.contains(&code), "{row}: {said}");
        }
    }
}

/// A kill whose caller gives it no root to ask has what it left of the root apart from its error for the members, once:
/// that caller ends the root itself. A root that it reached, or that had ended, is not left.
///
/// Mutants: the root is in the members' error; it is in no error.
#[skuld::test]
fn what_a_kill_given_no_root_left_of_its_root_is_apart_from_its_members_error() {
    use super::MemberOutcome::{self, Delivered, Ended, NotAssessed, NotTried, Refused};
    use crate::containment::dispatch::{MemberLeft, TreeKillOutcome, Unkilled};
    use crate::containment::RootReach::{self, Reached, SendFailed, Unknown};
    use crate::error::{first_os_code, said, Error};
    use crate::test_child::{member_command, StdChild};
    use libc::{EIO, EMFILE, EPERM};

    const ROOT: u32 = 7;
    let member = StdChild::spawn(&mut member_command(0));
    let id = crate::identity::ProcessId::of(member.id())
        .found()
        .expect("it resolves");
    let rows: [(MemberOutcome, RootReach, Option<i32>); 5] = [
        (Delivered, Reached, None),
        (Ended, RootReach::Ended, None),
        (Refused(member_cause(EPERM).into()), SendFailed, Some(EPERM)),
        (NotAssessed(member_cause(EMFILE).into()), SendFailed, Some(EMFILE)),
        (NotTried(member_cause(EIO).into()), Unknown, Some(EIO)),
    ];
    for ((outcome, reach, code), with_member) in rows.iter().flat_map(|row| [(row, false), (row, true)]) {
        let row = format!("{outcome:?}, a member left: {with_member}");
        let mut killed = super::KillReach::default();
        killed.send_to_root(ROOT, || false, || Some(outcome.clone()));
        if with_member {
            killed.send_to(id.into(), || false, || Some(Refused(member_cause(libc::EACCES).into())));
        }

        let (report, wait) = killed
            .tree_kill(TreeKillOutcome::Ran(Ok(())), "process group 7", None, &HostKernel)
            .split();

        assert_eq!(wait.root_reach(), *reach, "{row}");
        let TreeKillOutcome::Ran(ran) = report.outcome else {
            panic!("{row}: {report:?}");
        };
        assert_eq!(ran.is_ok(), code.is_none() && !with_member, "{row}: {ran:?}");
        let Err(Unkilled { members, root }) = ran else {
            continue;
        };
        assert_eq!(
            root.as_deref().and_then(|root| first_os_code(root)),
            *code,
            "{row}: {root:?}"
        );
        assert!(
            root.as_deref()
                .is_none_or(|root| matches!(root, Error::MemberNotKilled { pid: ROOT, .. })),
            "{row}: {root:?}"
        );
        assert_eq!(members.len(), usize::from(with_member), "{row}: {members:?}");
        for left in members.into_iter().map(MemberLeft::into_error) {
            assert_eq!(first_os_code(&left), Some(libc::EACCES), "{row}: {left:?}");
            assert!(!said(&left).contains(&format!("pid {ROOT}:")), "{row}: {left:?}");
        }
    }
}

/// A kill that skipped what the root's number names, and whose holders' sweep found the root, has the root's failure in
/// that sweep's error, once, a refusal before the sweep's own failure.
///
/// Mutants: the root's error is dropped; it is answered after the sweep's own.
#[skuld::test]
fn a_root_that_a_holders_sweep_left_is_in_the_sweeps_error() {
    use super::MemberOutcome::{NotAssessed, Refused};
    use crate::containment::dispatch::TreeKillOutcome;
    use crate::containment::{Skip, Why};
    use crate::error::{first_os_code, Error};
    use libc::{EIO, EMFILE, EPERM};

    let own_failure = || Error::Unassessable {
        detail: "the sweep failed".to_owned(),
        source: Some(std::sync::Arc::new(member_cause(EMFILE))),
    };
    for (left, swept, first) in [
        (Refused(member_cause(EPERM).into()), Ok(()), EPERM),
        (Refused(member_cause(EPERM).into()), Err(own_failure()), EPERM),
        (NotAssessed(member_cause(EIO).into()), Ok(()), EIO),
    ] {
        let row = format!("{left:?}, {swept:?}");
        let sweep_failed = swept.is_err();
        let mut killed = super::KillReach::default();
        killed.send_to_root(7, || false, || Some(left));
        let skip = Skip {
            action: "kill its process group (pgid 7)".to_owned(),
            why: Why::untrusted(&crate::signal::RootState::Unpinned),
            root_alone: false,
            holders: Some(swept),
            no_holder_reached: false,
        };

        let (report, _) = killed
            .tree_kill(
                TreeKillOutcome::Skipped(skip),
                "process group 7",
                Some(&StatedRoot::unreaped()),
                &HostKernel,
            )
            .split();

        let TreeKillOutcome::Skipped(Skip {
            holders: Some(Err(error)),
            ..
        }) = report.outcome
        else {
            panic!("{row}: {report:?}");
        };
        assert_eq!(first_os_code(&error), Some(first), "{row}: {error:?}");
        let said = crate::error::Report(&error).to_string();
        assert_eq!(said.matches("pid 7:").count(), 1, "{row}: {said}");
        assert_eq!(said.contains("the sweep failed"), sweep_failed, "{row}: {said}");
    }
}
