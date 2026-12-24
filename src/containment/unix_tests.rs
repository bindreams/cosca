// Unit tests for the Unix process-group signal wrappers.
// Substantive end-to-end coverage is in the integration test
// (`unix_kill_tree_reaps_the_grandchild` in `tests/spawn_io.rs`).

use super::{kill_group, term_group};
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
// `classify_member` immediately drops as `Ended` (the pure
// `classify_member_is_total_over_liveness` test proves the classification directly, with no
// listing involved at all), and `kill_group_on_an_all_zombie_group_is_ok`/
// `term_group_on_an_all_zombie_group_is_ok` below exercise that exact shape through the real
// public API, end to end, without ever risking a signal to a pgid this test does not own.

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
        let kill_err = kill_group(pgid, Some(&StatedRoot::unreaped()), &mut super::KillReach::default())
            .expect_err("kill_group(non-positive) must be Err");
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
        kill_group(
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
    kill_group(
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
        kill_group(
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

    /// A pgid no test process holds: the recorders stand in for the sends.
    const PGID: i32 = 999_999;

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

/// The members of the `Several` an error holds as its `source`, as `(pid named, OS code)`.
pub(super) fn members_below(error: &crate::error::Error) -> Vec<(String, Option<i32>)> {
    use std::error::Error as _;
    let source = error.source().and_then(|s| s.downcast_ref::<crate::error::Error>());
    let Some(crate::error::Error::Several(list)) = source else {
        panic!("expected a Several below the variant: {error:?}");
    };
    list.iter()
        .map(|member| (member.to_string(), crate::error::first_os_code(&**member)))
        .collect()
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
        42,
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
        42,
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
        42,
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
            42,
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
            42,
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
            let answer = super::answer_of(state, 42, nix::sys::signal::Signal::SIGKILL, reach)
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
        42,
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
        42,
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
            42,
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

/// What two passes of one kill find of a member makes one outcome, whatever pair it is: a pass that could not assess
/// the member changes nothing an earlier one told, any other tells what holds now, and a delivered kill and an exit
/// are final: the wait looks for the exit after a delivered kill, and an exit cannot be undone. The error of the pass
/// that gives way is one debug line, which names the member; a row with no such error logs nothing.
///
/// Mutants: a later "not assessed" overwrites each of the others; a later outcome never replaces "not assessed"; a
/// member found ended after its kill was delivered is not waited for; a refusal, or a delivered kill, replaces an exit;
/// the dropped error is not logged; the kept one is logged.
#[skuld::test]
fn two_passes_make_one_outcome_of_a_member() {
    use super::MemberOutcome::{self, Delivered, Ended, NotAssessed, Refused};

    crate::log_capture::install();
    let own = std::process::id();
    let name = crate::identity::ProcessId::of(own)
        .found()
        .expect("this process resolves")
        .into();
    let refused = |code| Refused(member_cause(code).into());
    let unassessed = |code| NotAssessed(member_cause(code).into());
    // The error's code tells the first pass's refusal from the second's.
    let kind = |outcome: &MemberOutcome| match outcome {
        Delivered => ("delivered", None),
        Ended => ("ended", None),
        Refused(why) => ("refused", crate::error::first_os_code(why)),
        NotAssessed(why) => ("not assessed", crate::error::first_os_code(why)),
    };
    let (first, second) = (Some(1), Some(2));
    // The last column: the code of the error that gives way.
    let rows = [
        (Delivered, Delivered, ("delivered", None), None),
        (Delivered, Ended, ("delivered", None), None),
        (Delivered, refused(2), ("delivered", None), second),
        (Delivered, unassessed(2), ("delivered", None), second),
        (Ended, Delivered, ("ended", None), None),
        (Ended, Ended, ("ended", None), None),
        (Ended, refused(2), ("ended", None), second),
        (Ended, unassessed(2), ("ended", None), second),
        (refused(1), Delivered, ("delivered", None), first),
        (refused(1), Ended, ("ended", None), first),
        (refused(1), refused(2), ("refused", second), first),
        (refused(1), unassessed(2), ("refused", first), second),
        (unassessed(1), Delivered, ("delivered", None), first),
        (unassessed(1), Ended, ("ended", None), first),
        (unassessed(1), refused(2), ("refused", second), first),
        (unassessed(1), unassessed(2), ("not assessed", second), first),
    ];
    for (earlier, later, expected, gave_way) in rows {
        let row = format!("{earlier:?}, then {later:?}");
        let mut killed = super::KillReach::default();
        let mark = crate::log_capture::mark();
        killed.record(name, earlier);
        killed.record(name, later);

        let lines = crate::log_capture::records_since_on_current_thread(mark, "");
        match gave_way {
            None => assert!(lines.is_empty(), "{row}: {lines:?}"),
            Some(code) => {
                let said = std::io::Error::from_raw_os_error(code).to_string();
                assert!(
                    matches!(lines.as_slice(), [(log::Level::Debug, line)]
                        if line.contains(&format!("pid {own} ")) && line.contains(&said)),
                    "{row}: {lines:?}"
                );
            }
        }

        let found: Vec<_> = killed.outcomes.iter().map(|(_, outcome)| kind(outcome)).collect();
        assert_eq!(found, [expected], "{row}");
        assert_eq!(killed.members().len(), usize::from(expected.0 == "delivered"), "{row}");
    }
}

/// Each member has an outcome of its own: what a later pass finds of one is not taken for another's, and the kill's
/// wait waits for every member that was reached, in the order they were first seen.
///
/// Mutant: every name shares the first entry (the second member is not waited for).
#[skuld::test]
fn two_members_of_two_passes_keep_an_outcome_each() {
    use super::MemberOutcome::{Delivered, Ended, NotAssessed};
    use crate::containment::MemberName;

    let child = crate::test_child::StdChild::spawn(&mut crate::test_child::member_command(0));
    let [first, second]: [MemberName; 2] = [std::process::id(), child.id()].map(|pid| {
        let id = crate::identity::ProcessId::of(pid).found();
        id.expect("a live process resolves").into()
    });
    let mut killed = super::KillReach::default();
    killed.record(first, Delivered);
    killed.record(second, NotAssessed(member_cause(libc::EIO).into()));
    killed.record(first, Ended);
    killed.record(second, Delivered);

    assert_eq!(killed.members(), [first, second], "{killed:?}");
}

/// What the passes of a kill found of its root makes one outcome, as for a member, and that is the kill's answer: a root
/// reached is in no error, and one not reached is one error beside the mechanism's own failure, a refusal first. The
/// root is no member of the kill's wait.
///
/// Mutants: each look leaves an error of its own; a later "not assessed" replaces a refusal; a refusal, or a failed
/// look, outlives the send that reached the root; the root's error is dropped; the mechanism's failure is answered
/// before the refusal; the root is a member of the kill's wait.
#[skuld::test]
fn what_a_kill_left_of_its_root_is_in_its_answer_until_a_send_reaches_the_root() {
    use super::MemberOutcome::{self, Delivered, Ended, NotAssessed, Refused};
    use crate::containment::dispatch::{TreeKillOutcome, Unkilled};
    use crate::containment::RootReach::{self, NotReached, Reached, Unknown};
    use crate::error::{first_os_code, Error};
    use libc::{EACCES, EINVAL, EIO, EMFILE, EPERM};

    let refused = |code| Refused(member_cause(code).into());
    let unread = |code| NotAssessed(member_cause(code).into());
    // What was found of the root in order, whether the mechanism failed (`EMFILE`), the reach, and the codes of the
    // answer, its own first.
    let rows: Vec<(Vec<MemberOutcome>, bool, RootReach, &[i32])> = vec![
        (vec![], false, NotReached, &[]),
        (vec![refused(EPERM)], true, NotReached, &[EPERM, EMFILE]),
        (vec![unread(EIO)], false, Unknown, &[EIO]),
        (vec![unread(EIO)], true, Unknown, &[EMFILE, EIO]),
        (vec![refused(EPERM), refused(EACCES)], false, NotReached, &[EACCES]),
        (vec![unread(EIO), refused(EPERM)], false, NotReached, &[EPERM]),
        (vec![refused(EPERM), unread(EIO)], false, NotReached, &[EPERM]),
        (vec![unread(EIO), unread(EINVAL)], false, Unknown, &[EINVAL]),
        (vec![unread(EIO), Delivered], false, Reached, &[]),
        (vec![unread(EIO), Ended], false, Reached, &[]),
        (vec![refused(EPERM), Delivered], false, Reached, &[]),
        (vec![refused(EPERM), Ended], false, Reached, &[]),
        (vec![Delivered, refused(EPERM)], false, Reached, &[]),
        (vec![Ended, refused(EPERM)], false, Reached, &[]),
        (vec![unread(EIO), Delivered], true, Reached, &[EMFILE]),
    ];
    for (found, failed, reach, codes) in rows {
        let row = format!("{found:?}, the mechanism failed: {failed}");
        let mut killed = super::KillReach::default();
        for outcome in found {
            killed.record_root(7, outcome);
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
            .tree_kill(TreeKillOutcome::Ran(ran), &crate::identity::HostKernel)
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
            reach == NotReached,
            "{row}: {error:?}"
        );
        let said = crate::error::Report(&error).to_string();
        assert_eq!(
            said.matches("pid 7:").count(),
            usize::from(reach != Reached),
            "{row}: {said}"
        );
        for code in [EIO, EINVAL, EPERM, EACCES, EMFILE] {
            let text = std::io::Error::from_raw_os_error(code).to_string();
            assert_eq!(said.contains(&text), codes.contains(&code), "{row}: {said}");
        }
    }
}
