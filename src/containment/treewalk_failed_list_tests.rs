//! A tree walk over a process list that failed errors and terminates nothing, and never walks from
//! a root that no longer holds its pid.

use windows::Win32::Foundation::ERROR_ACCESS_DENIED;

use crate::error::Error;
use crate::identity::{refusing_the_process_list, FakeKernel, Kernel, ProcessId};
use crate::test_child::{live_findstr_blocker as live_member, open_live, release_findstr_unterminated as release};
use crate::Recursive;

fn assert_names_the_list(kernel: &FakeKernel, result: Result<(), Error>, what: &str) {
    match result {
        Err(Error::Unassessable { detail, .. }) => {
            assert!(
                detail.contains("the process list could not be read"),
                "{what}: {detail}"
            )
        }
        other => panic!("{what}: expected Unassessable, got {other:?}"),
    }
    assert!(kernel.all_rows_taken(), "{what} did not read the kernel's list");
}

/// Mutants: "the walk reads an empty snapshot for a failed one" (`Ok`); "terminate the root, then
/// return the error"; "the snapshot warns of the failure the error holds".
#[skuld::test]
fn every_walk_over_a_failed_list_errors_and_terminates_nothing() {
    type Walk = fn(&dyn Kernel, &crate::Process) -> Result<(), Error>;
    let walks: [(&str, Walk); 2] = [
        ("hard_kill", |k, p| {
            super::hard_kill(k, p.id(), &super::ByIdentity::new(k, p.id()))
                .outcome()
                .into_result()
                .map_err(crate::containment::dispatch::Unkilled::into_error)
        }),
        ("kill_tree", |k, p| p.kill_tree_with("kill_tree", k, None)),
    ];
    for (name, walk) in walks {
        let (child, id) = live_member();
        let process = open_live(id);
        let kernel = refusing_the_process_list();
        crate::log_capture::install();
        let mark = crate::log_capture::mark();
        let result = walk(&kernel, &process);
        assert_names_the_list(&kernel, result, name);
        assert_eq!(
            crate::log_capture::warns_since(mark, ""),
            Vec::<String>::new(),
            "{name}"
        );
        release(child);
    }
}

/// Mutants: "`children` maps the snapshot's error to `Ok(vec![])`"; "the snapshot warns of the failure
/// the error holds".
#[skuld::test]
fn children_over_a_failed_list_are_unassessable() {
    crate::log_capture::install();
    let me = ProcessId::current();
    for (name, recursive) in [("children(No)", Recursive::No), ("children(Yes)", Recursive::Yes)] {
        let kernel = refusing_the_process_list();
        let mark = crate::log_capture::mark();
        let result = me.children_with(&kernel, recursive).map(|_| ());
        assert_names_the_list(&kernel, result, name);
        assert_eq!(
            crate::log_capture::warns_since(mark, ""),
            Vec::<String>::new(),
            "{name}"
        );
    }
}

/// The drop of a `TreeWalk` child returns no error, so it says what its walk met: one `warn`, with the
/// list's own failure. The drop's kill of the root is a stated `terminate` that ends nothing, and the root
/// exits by its closed stdin.
///
/// Mutants: the snapshot warns too; the drop leaves the failure out.
#[skuld::test]
fn a_drop_over_a_failed_list_warns_once_with_the_lists_failure() {
    use std::sync::Arc;

    use crate::identity::Key;

    crate::log_capture::install();
    let refused = std::io::Error::from_raw_os_error(ERROR_ACCESS_DENIED.0 as i32);
    let said = refused.to_string();
    let kernel = Arc::new(
        FakeKernel::new()
            .on_any_creation_token(Ok(Key::from_raw(1)))
            .on_processes(Err(refused))
            .on_terminate(Ok(())),
    );
    let (stdin, writer) = crate::test_child::held_writer_stdin();
    let mut cmd = crate::test_child::command(crate::test_child::Console::Hidden);
    cmd.args(crate::test_child::BLOCKER_ARGV.iter().copied());
    // The raw backend: `CreateProcessW`, not std's spawn.
    cmd.executable(crate::test_child::BLOCKER_ARGV[0]);
    cmd.stdin(stdin).expect("set stdin");
    cmd.contain_with(crate::ContainMode::TreeWalk);
    let child = crate::child::spawn::spawn_with(&mut cmd, Arc::clone(&kernel)).expect("spawn");
    drop(writer);
    let mark = crate::log_capture::mark();

    drop(child);

    assert!(kernel.all_rows_taken(), "the drop walked, then killed the root");
    let warns = crate::log_capture::warns_since(mark, "");
    assert!(
        matches!(warns.as_slice(), [warn] if warn.starts_with("Child::drop")
            && warn.contains("the process list could not be read")
            && warn.contains(&said)),
        "{warns:?}"
    );
}

/// A root that no longer holds its pid has no descendants: its pid's new owner's children are not
/// its own. Mutant: "walk without an anchor".
#[skuld::test]
fn a_walk_from_a_root_that_lost_its_pid_terminates_nothing() {
    let me = ProcessId::current();
    let stale = me.with_other_value();
    let (child, _) = live_member();
    assert!(
        matches!(
            super::hard_kill(
                &crate::identity::HostKernel,
                stale,
                &super::ByIdentity::new(&crate::identity::HostKernel, stale)
            )
            .outcome(),
            crate::containment::dispatch::TreeKillOutcome::NoRoot(..)
        ),
        "a root that lost its pid is nothing to do"
    );
    release(child);
}

/// The `Unassessable` source of a failed list is the list's own error with its Win32 code, so `kind()`
/// classifies it. Mutant: the source is dropped, or is a new error with the failure's text.
#[skuld::test]
fn a_failed_list_is_unassessable_with_its_win32_code() {
    let me = ProcessId::current();
    let result = me.children_with(&refusing_the_process_list(), Recursive::No);
    let Err(Error::Unassessable {
        detail,
        source: Some(source),
    }) = result
    else {
        panic!("expected Unassessable with a source, got {result:?}");
    };
    let Error::Io(source) = &*source else {
        panic!("expected an Io source, got {source:?}");
    };
    assert_eq!(
        detail,
        "the process snapshot could not be taken: the process list could not be read"
    );
    assert_eq!(source.raw_os_error(), Some(ERROR_ACCESS_DENIED.0 as i32), "{source:?}");
    assert_eq!(source.kind(), std::io::ErrorKind::PermissionDenied, "{source:?}");
}

/// A walk names the members of its tree for a send that reaches each by itself: the descendants a walk from
/// the root's identity finds. The root is left out: the send asks it by the handle that holds it.
///
/// Mutants: the root is listed; the descendants are left out.
#[skuld::test]
fn a_walks_member_ids_are_the_roots_descendants() {
    use crate::containment::treewalk::Walker;
    use crate::containment::Contains as _;
    use crate::test_child::ctrl_break::{kill_release_reap, spawn_member, Handler};

    let (child, sock, grand) = spawn_member(
        Handler::Ignore,
        Some(Handler::Ignore),
        crate::ContainMode::TreeWalk,
        |_| {},
    );
    let grand = grand.expect("a grandchild was asked for");
    let root = child.id().expect("the root's identity");
    let descendants = root.children(Recursive::Yes).expect("the descendants of the root");
    assert!(!descendants.is_empty(), "the grandchild is a descendant");

    let members = Walker::over(root, crate::identity::HostKernel)
        .member_ids(root.pid())
        .expect("the walk lists its members");

    assert_eq!(members.named, descendants, "{members:?}");
    drop(grand);
    kill_release_reap(&child, sock, false);
}

/// A walk anchors on the root's held handle, so it still finds the descendants of a root that has
/// exited and is held, and names them.
///
/// Mutant: a root that has exited lists nothing.
#[skuld::test]
fn a_walks_member_ids_keep_the_descendants_of_a_root_that_has_exited() {
    use crate::containment::treewalk::Walker;
    use crate::containment::Contains as _;
    use crate::identity::Liveness;
    use crate::test_child::ctrl_break::{spawn_member, Handler};

    let (child, sock, grand) = spawn_member(
        Handler::Ignore,
        Some(Handler::Ignore),
        crate::ContainMode::TreeWalk,
        |_| {},
    );
    let grand = grand.expect("a grandchild was asked for");
    let root = child.id().expect("the root's identity");
    let descendants = root.children(Recursive::Yes).expect("the descendants of the root");
    assert!(!descendants.is_empty(), "the grandchild is a descendant");
    child.kill().expect("kill the root alone");
    child.wait().expect("the root has exited, and the child still holds it");
    assert_eq!(root.is_alive(), Liveness::Dead, "premise: the root has exited");

    let members = Walker::over(root, crate::identity::HostKernel)
        .member_ids(root.pid())
        .expect("the walk lists its members");

    assert_eq!(members.named, descendants);
    drop(sock);
    drop(grand);
}

/// A root whose pid names another process now names no member: a walk from it finds nothing, though that
/// process has a live child. The pid here is this process's, with an identity it does not have.
///
/// Mutant: the walk starts from the pid's current holder (the live child is named).
#[skuld::test]
fn a_walks_member_ids_are_none_for_a_root_whose_pid_names_another_process() {
    use crate::containment::treewalk::Walker;
    use crate::containment::Contains as _;
    use crate::identity::Key;

    let (child, _) = live_member();
    let another = ProcessId::from_parts_for_test(std::process::id(), Key::for_test(1));

    let members = Walker::over(another, crate::identity::HostKernel)
        .member_ids(another.pid())
        .expect("a root whose pid names another process lists nothing");

    assert!(members.named.is_empty(), "{members:?}");
    assert!(members.unnamed.is_empty(), "{members:?}");
    release(child);
}
