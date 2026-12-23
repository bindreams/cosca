//! `link`: a process's parent now, and at a tracer's attach.

use super::{link, Link, PidinfoFailure, UniqRead};
use crate::identity::{short_info_held_by, FakeKernel, HostKernel, Kernel as _};
use crate::test_child::blocker;

/// The parent now is the flavor-13 record's, read between the unique-id reads: a child of this
/// process whose record names a tracer links to that tracer.
///
/// Mutant: the parent now is read from the `kinfo_proc` (`e_ppid`), which names this process.
#[skuld::test]
fn the_parent_now_is_the_flavor_13_records() {
    let child = blocker();
    let pid = child.id();
    let tracer = blocker();
    let tracer_pid = tracer.id();
    let me = std::process::id();
    // The tracer attached to this process's child: `p_oppid` keeps this process.
    let attached = super::kinfo::kinfo_proc::of_host_attached(pid, me as libc::pid_t);
    let kernel = FakeKernel::over(&HostKernel)
        .on_short_bsd(pid, Ok(short_info_held_by(pid, tracer_pid, 0)))
        .on_kinfo(pid, attached);
    let link = link(&kernel, pid);
    assert!(
        matches!(link, Link::Found { parent, at_attach, .. } if parent == tracer_pid && at_attach == me),
        "{link:?}"
    );
    assert!(kernel.all_rows_taken(), "the read took the stated rows");
}

/// A pid whose unique-id read finds no process is `Gone`.
///
/// Mutant: a vanished pid is `Unreadable`.
#[skuld::test]
fn a_pid_with_no_process_is_gone() {
    let child = blocker();
    let pid = child.id();
    let kernel = FakeKernel::over(&HostKernel).on_unique_info(pid, UniqRead::Gone);
    let link = link(&kernel, pid);
    assert!(matches!(link, Link::Gone), "{link:?}");
}

/// A refused unique-id read is `Refused` with its errno.
///
/// Mutant: a refusal is `Gone`.
#[skuld::test]
fn a_refused_unique_id_read_is_refused() {
    let child = blocker();
    let pid = child.id();
    let kernel = FakeKernel::over(&HostKernel).on_unique_info(pid, UniqRead::Refused(libc::EPERM));
    let link = link(&kernel, pid);
    let refused = PidinfoFailure::Errno(libc::EPERM);
    assert!(matches!(link, Link::Refused(failure) if failure == refused), "{link:?}");
}

/// A refused `kinfo_proc` read is `Unreadable`, with the read's error.
///
/// Mutants: a refused `kinfo_proc` read is `Gone`; its errno is dropped.
#[skuld::test]
fn a_refused_kinfo_read_is_unreadable_with_its_error() {
    let child = blocker();
    let pid = child.id();
    let kernel = FakeKernel::over(&HostKernel).on_kinfo_refused(pid, libc::EPERM);
    let link = link(&kernel, pid);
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
