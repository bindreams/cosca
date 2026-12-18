use std::os::fd::AsRawFd;

use super::*;

/// `PROC_PIDLISTFDS` denial is measured to return `0` with `errno == EPERM`, not a negative
/// value — pinned here (independent of `descriptors`/`clear_errno_and_call`, which this fact
/// drives) so the `<= 0` failure gate cannot silently regress to the wrong assumption. pid 1
/// (launchd, root-owned) queried directly is the oracle; this crate's CI and dev hosts run
/// unprivileged, matching every other test here that assumes pid 1 is launchd and unreachable
/// as a signal target.
#[skuld::test]
fn proc_pidlistfds_denial_returns_zero_with_eperm_not_negative() {
    // SAFETY: the sizing form takes a null buffer; `__error()` returns this thread's own errno
    // cell, which writing 0 into is always defined.
    let n = unsafe {
        *libc::__error() = 0;
        libc::proc_pidinfo(1, libc::PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0)
    };
    let e = std::io::Error::last_os_error();
    assert_eq!(
        n, 0,
        "an EPERM denial from PROC_PIDLISTFDS is measured to return 0 on this platform, not a \
         negative value — a `< 0` failure gate would silently miss it"
    );
    assert_eq!(
        e.raw_os_error(),
        Some(libc::EPERM),
        "pid 1 (launchd, root-owned) must be denied to an unprivileged caller with EPERM; got {e}"
    );
}

/// The lister answers for every kind of descriptor, not for pipes alone: this process opens a regular
/// file and a pipe, and all three of its new descriptors come back with their own kind.
#[skuld::test]
fn every_kind_of_open_descriptor_is_listed() {
    let file = std::fs::File::open(std::env::current_exe().expect("this program's path")).expect("open a file");
    let (reader, writer) = std::io::pipe().expect("pipe");

    let DescriptorsOutcome::Found(listed) = descriptors(std::process::id()) else {
        panic!("a process may always list its own descriptors");
    };
    let kind_of = |fd: i32| listed.iter().find(|d| d.proc_fd == fd).map(|d| d.proc_fdtype);

    assert_eq!(
        kind_of(file.as_raw_fd()),
        Some(libc::PROX_FDTYPE_VNODE as u32),
        "the regular file's descriptor, as a vnode; listed: {:?}",
        listed.iter().map(|d| (d.proc_fd, d.proc_fdtype)).collect::<Vec<_>>()
    );
    assert_eq!(
        kind_of(reader.as_raw_fd()),
        Some(libc::PROX_FDTYPE_PIPE as u32),
        "the pipe's read end, as a pipe"
    );
    assert_eq!(
        kind_of(writer.as_raw_fd()),
        Some(libc::PROX_FDTYPE_PIPE as u32),
        "the pipe's write end, as a pipe"
    );
}
