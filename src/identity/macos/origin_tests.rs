//! `origin`: whether a pid was forked by this process, before its unique id is known.

use super::{origin, Origin};
use crate::identity::{short_info_held_by, FakeKernel, HostKernel};
use crate::test_child::blocker;

/// A child of this process, untraced, is ours by its parent.
///
/// Mutant: the parent is not read, only the parent at a tracer's attach.
#[skuld::test]
fn a_child_of_this_process_is_ours() {
    let child = blocker();
    let origin = origin(&HostKernel, child.id());
    assert!(
        matches!(origin, Origin::Ours { parent } if parent == std::process::id()),
        "{origin:?}"
    );
}

/// This process's own parent was not forked by it.
///
/// Mutant: every live pid is ours.
#[skuld::test]
fn the_parent_of_this_process_is_not_ours() {
    // SAFETY: `getppid` has no preconditions.
    let parent = unsafe { libc::getppid() } as u32;
    let origin = origin(&HostKernel, parent);
    assert!(matches!(origin, Origin::NotOurs), "{origin:?}");
}

/// A process created before this one is not ours, though its `p_oppid` names this process's pid: an
/// earlier holder of the pid left it. This process's parent is stated to show it.
///
/// Mutant: `origin` does not compare unique ids.
#[skuld::test]
fn a_stale_parent_at_attach_does_not_make_an_older_process_ours() {
    // SAFETY: `getppid` has no preconditions.
    let parent = unsafe { libc::getppid() } as u32;
    // The record keeps this process's pid as the parent at the attach, and states launchd as the
    // parent now.
    let kernel = FakeKernel::over(&HostKernel)
        .on_short_bsd(parent, Ok(short_info_held_by(parent, crate::identity::LAUNCHD, 0)))
        .on_kinfo(
            parent,
            super::kinfo::kinfo_proc::of_host_attached(parent, std::process::id() as libc::pid_t),
        );
    let origin = origin(&kernel, parent);
    assert!(matches!(origin, Origin::NotOurs), "{origin:?}");
}

/// The parent now is the flavor-13 record's, read between the unique-id reads: a child of this
/// process whose record names a tracer is ours, held by that tracer, for `origin`, and links to it,
/// for `link`.
///
/// Mutant: the parent now is read from the `kinfo_proc` (`e_ppid`), which names this process.
#[skuld::test]
fn the_parent_now_is_the_flavor_13_records() {
    use super::{link, Link};
    let child = blocker();
    let pid = child.id();
    let tracer = blocker();
    let tracer_pid = tracer.id();
    let me = std::process::id();
    // The tracer attached to this process's child: `p_oppid` keeps this process.
    let attached = || super::kinfo::kinfo_proc::of_host_attached(pid, me as libc::pid_t);
    let kernel = FakeKernel::over(&HostKernel)
        .on_short_bsd(pid, Ok(short_info_held_by(pid, tracer_pid, 0)))
        .on_kinfo(pid, attached())
        .on_short_bsd(pid, Ok(short_info_held_by(pid, tracer_pid, 0)))
        .on_kinfo(pid, attached());
    let origin = origin(&kernel, pid);
    assert!(
        matches!(origin, Origin::Ours { parent } if parent == tracer_pid),
        "{origin:?}"
    );
    let link = link(&kernel, pid);
    assert!(
        matches!(link, Link::Found { parent, at_attach, .. } if parent == tracer_pid && at_attach == me),
        "{link:?}"
    );
    assert!(kernel.all_rows_taken(), "both reads took the stated rows");
}

/// A pid whose unique-id read finds no process is `Gone`, for `origin` and for `link`.
///
/// Mutant: a vanished pid is `NotOurs` (`origin`) or `Unreadable` (`link`).
#[skuld::test]
fn a_pid_with_no_process_is_gone() {
    use super::{link, Link, UniqRead};
    let child = blocker();
    let pid = child.id();
    // `origin` takes the first row, `link` the second.
    let kernel = FakeKernel::over(&HostKernel)
        .on_unique_info(pid, UniqRead::Gone)
        .on_unique_info(pid, UniqRead::Gone);
    let (origin, link) = (origin(&kernel, pid), link(&kernel, pid));
    assert!(matches!(origin, Origin::Gone), "{origin:?}");
    assert!(matches!(link, Link::Gone), "{link:?}");
}

/// A refused unique-id read is `Refused` with its errno, for `origin` and for `link`.
///
/// Mutant: a refusal is `Gone`.
#[skuld::test]
fn a_refused_unique_id_read_is_refused() {
    use super::{link, Link, PidinfoFailure, UniqRead};
    let child = blocker();
    let pid = child.id();
    let kernel = FakeKernel::over(&HostKernel)
        .on_unique_info(pid, UniqRead::Refused(libc::EPERM))
        .on_unique_info(pid, UniqRead::Refused(libc::EPERM));
    let (origin, link) = (origin(&kernel, pid), link(&kernel, pid));
    let refused = PidinfoFailure::Errno(libc::EPERM);
    assert!(
        matches!(origin, Origin::Refused(failure) if failure == refused),
        "{origin:?}"
    );
    assert!(matches!(link, Link::Refused(failure) if failure == refused), "{link:?}");
}

/// A refused `kinfo_proc` read is `Unreadable`, with the read's error, for `origin` and for `link`.
///
/// Mutants: a refused `kinfo_proc` read is `Gone`; its errno is dropped.
#[skuld::test]
fn a_refused_kinfo_read_is_unreadable_with_its_error() {
    use super::{link, Link};
    let child = blocker();
    let pid = child.id();
    let kernel = FakeKernel::over(&HostKernel)
        .on_kinfo_refused(pid, libc::EPERM)
        .on_kinfo_refused(pid, libc::EPERM);
    let (origin, link) = (origin(&kernel, pid), link(&kernel, pid));
    assert!(
        matches!(&origin, Origin::Unreadable(e) if e.raw_os_error() == Some(libc::EPERM)),
        "{origin:?}"
    );
    assert!(
        matches!(&link, Link::Unreadable(e) if e.raw_os_error() == Some(libc::EPERM)),
        "{link:?}"
    );
}

/// An untraced child of this process links to this process, with no parent at an attach.
///
/// Mutant: `link` reads `p_oppid` as the parent now.
#[skuld::test]
fn an_untraced_child_links_to_this_process() {
    use super::{link, Kernel as _, Link, UniqRead};
    let child = blocker();
    let UniqRead::Found(info) = HostKernel.unique_info(child.id()) else {
        panic!("the child's unique id must be readable")
    };
    let link = link(&HostKernel, child.id());
    assert!(
        matches!(link, Link::Found { unique, parent, at_attach: 0 }
            if unique == info.unique_id && parent == std::process::id()),
        "{link:?}"
    );
}
