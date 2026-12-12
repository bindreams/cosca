use std::os::fd::{AsFd as _, OwnedFd};

use rustix::io::Errno;
use rustix::process::{getpid, Pid, PidfdFlags};

use super::{group_flag_shown, pidfd_info_cgroup_id, pidfd_info_support, GroupSent, HostKernel, Kernel, Support};
use crate::test_child::{await_member_ready, member_command, StdChild};

/// A child leading a group of its own, held on its stdin, and its pidfd: what a capability's call
/// on a child's pidfd is made on.
fn group_leader() -> (StdChild, OwnedFd) {
    let mut leader = StdChild::spawn(&mut member_command(0));
    await_member_ready(&mut leader);
    let pidfd = crate::containment::cgroup::test_support::pidfd_of(leader.id());
    (leader, pidfd)
}

// Capabilities -----

/// This process's own pidfd: a pidfd that no identity read has asked about.
fn own_pidfd() -> OwnedFd {
    HostKernel
        .pidfd_open(getpid(), PidfdFlags::empty())
        .expect("this process opens")
}

/// What `fstatfs` says of `pidfd`, asked directly: whether it is on pidfs.
fn on_pidfs(pidfd: &OwnedFd) -> bool {
    rustix::fs::fstatfs(pidfd).expect("fstatfs of a pidfd").f_type as i64 == super::PID_FS_MAGIC
}

/// `ask` on a thread whose `fstatfs` answers `errno`.
fn with_fstatfs_denied<T: Send>(errno: i32, ask: impl FnOnce() -> T + Send) -> T {
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                crate::test_seccomp::deny_fstatfs_on_this_thread(errno);
                ask()
            })
            .join()
            .expect("the filtered thread")
    })
}

/// `HostKernel::pidfs_ino` on a thread whose `fstatfs` answers `errno`.
fn pidfs_ino_with_fstatfs_denied(pidfd: &OwnedFd, errno: i32) -> Result<Option<u64>, Errno> {
    with_fstatfs_denied(errno, || HostKernel.pidfs_ino(pidfd.as_fd()))
}

/// `HostKernel::host_pidfs` on a thread whose `fstatfs` answers `errno`.
fn host_pidfs_with_fstatfs_denied(pidfd: &OwnedFd, errno: i32) -> Result<bool, Errno> {
    with_fstatfs_denied(errno, || HostKernel.host_pidfs(pidfd.as_fd()))
}

/// The host keeps whether its pidfds are pidfs from the first read of one, as `fstatfs` says it; the
/// inode is the pidfd's own.
///
/// Mutants: the answer is not kept; the host keeps a constant.
#[skuld::test]
fn the_first_pidfs_read_keeps_whether_the_hosts_pidfds_are_pidfs() {
    let pidfd = own_pidfd();
    assert_eq!(HostKernel.pidfs_kept(), None, "no read has been made");
    let read = HostKernel.pidfs_ino(pidfd.as_fd()).expect("a pidfd reads");
    let expected = on_pidfs(&pidfd).then(|| rustix::fs::fstat(&pidfd).expect("fstat").st_ino as u64);
    assert_eq!(read, expected);
    assert_eq!(HostKernel.pidfs_kept(), Some(on_pidfs(&pidfd)));
}

/// The kind ask answers what `fstatfs` says and keeps it. A refusal is that ask's own answer and
/// keeps nothing. Once the kind is kept, `pidfs_ino` reads the inode under a filter that refuses
/// `fstatfs`: the ask and the read share the one store.
///
/// Mutants: the ask is not kept; a refusal is kept; `pidfs_ino` keeps a store of its own.
#[skuld::test]
fn the_kind_ask_answers_by_fstatfs_and_keeps_it_and_a_refusal_keeps_nothing() {
    let pidfd = own_pidfd();
    assert_eq!(host_pidfs_with_fstatfs_denied(&pidfd, libc::EACCES), Err(Errno::ACCESS));
    assert_eq!(HostKernel.pidfs_kept(), None, "a refusal keeps nothing");
    assert_eq!(HostKernel.host_pidfs(pidfd.as_fd()), Ok(on_pidfs(&pidfd)));
    assert_eq!(HostKernel.pidfs_kept(), Some(on_pidfs(&pidfd)));
    let ino = pidfs_ino_with_fstatfs_denied(&pidfd, libc::EACCES).expect("the kept kind needs no fstatfs");
    assert_eq!(ino.is_some(), on_pidfs(&pidfd));
}

/// A host that refuses `fstatfs` (a seccomp filter) answers the refusal for that read and keeps
/// nothing: a later read where `fstatfs` is allowed gets the kernel's own answer, and keeps it.
///
/// Mutants: a refusal reads as a pidfd with no inode; a refusal is kept.
#[skuld::test]
fn a_refused_pidfs_read_answers_its_errno_and_is_not_kept() {
    let pidfd = own_pidfd();
    assert_eq!(pidfs_ino_with_fstatfs_denied(&pidfd, libc::EACCES), Err(Errno::ACCESS));
    assert_eq!(HostKernel.pidfs_kept(), None, "a refusal keeps nothing");
    HostKernel.pidfs_ino(pidfd.as_fd()).expect("a pidfd reads");
    assert_eq!(HostKernel.pidfs_kept(), Some(on_pidfs(&pidfd)));
}

/// Once the host keeps whether its pidfds are pidfs, a read asks no `fstatfs`: a thread that refuses
/// it reads what the first read did.
///
/// Mutant: every read asks `fstatfs` (the kept answer is not read).
#[skuld::test]
fn a_kept_answer_needs_no_fstatfs() {
    let pidfd = own_pidfd();
    let first = HostKernel.pidfs_ino(pidfd.as_fd()).expect("a pidfd reads");
    assert_eq!(pidfs_ino_with_fstatfs_denied(&pidfd, libc::EACCES), Ok(first));
}

/// An ioctl the kernel does not know (`ENOTTY`, `EINVAL`), or an answer without the cgroup id, is a
/// kernel without `PIDFD_GET_INFO`; an id, or `ESRCH` (the task is reaped), one with it. Any other
/// errno refused the ask, which carries it.
///
/// Mutants: any error reads as missing; an answer without the id reads as present; a refusal reads as
/// present.
#[skuld::test]
fn pidfd_info_is_absent_for_an_unknown_ioctl_and_refused_for_any_other_errno() {
    let answers = [
        (Ok(Some(7)), Support::Present(Ok(7))),
        (Err(Errno::SRCH), Support::Present(Err(Errno::SRCH))),
        (Ok(None), Support::Absent),
        (Err(Errno::NOTTY), Support::Absent),
        (Err(Errno::INVAL), Support::Absent),
        (Err(Errno::PERM), Support::Refused(Errno::PERM)),
        (Err(Errno::ACCESS), Support::Refused(Errno::ACCESS)),
    ];
    for (answer, support) in answers {
        assert_eq!(pidfd_info_support(answer), support, "{answer:?}");
    }
}

/// The host's answer, asked on a child's pidfd, is what the ioctl says on that pidfd, the cgroup id
/// included, on the first ask and on one after the answer is kept.
///
/// Mutant: the host answers a constant.
#[skuld::test]
fn host_pidfd_info_is_what_a_childs_pidfd_says() {
    let (_leader, pidfd) = group_leader();
    let on_the_child = pidfd_info_support(pidfd_info_cgroup_id(pidfd.as_fd()));
    assert_eq!(HostKernel.pidfd_info(pidfd.as_fd()), on_the_child, "the first ask");
    assert_eq!(HostKernel.pidfd_info(pidfd.as_fd()), on_the_child, "an ask once kept");
}

/// A host that refuses `PIDFD_GET_INFO` (a seccomp filter) answers the refusal for that ask, and does
/// not keep it: a later ask where the ioctl is allowed gets the kernel's own answer.
///
/// Mutants: a refusal reads as present or absent; a refusal is kept as the host's answer.
#[skuld::test]
fn a_refused_pidfd_info_ask_answers_its_errno_and_is_not_kept() {
    let (_leader, pidfd) = group_leader();
    let refused = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                crate::test_seccomp::deny_ioctl_on_this_thread(super::PIDFD_GET_INFO_VER0 as u32, libc::EACCES);
                HostKernel.pidfd_info(pidfd.as_fd())
            })
            .join()
            .expect("the filtered thread")
    });
    assert_eq!(refused, Support::Refused(Errno::ACCESS));
    let on_the_child = pidfd_info_support(pidfd_info_cgroup_id(pidfd.as_fd()));
    assert_eq!(HostKernel.pidfd_info(pidfd.as_fd()), on_the_child);
}

/// Once a host keeps a kernel with `PIDFD_GET_INFO`, an ask answered `ENOTTY` or `EINVAL` (a seccomp
/// filter on the asking thread) is refused with that errno, and the kept answer stands.
///
/// Mutant: the errno reads as a kernel without the ioctl (`Absent`).
#[skuld::test]
fn once_pidfd_info_is_kept_an_unknown_ioctl_answer_is_that_asks_refusal() {
    let (_leader, pidfd) = group_leader();
    let ask_answered = |errno: i32| {
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    crate::test_seccomp::deny_ioctl_on_this_thread(super::PIDFD_GET_INFO_VER0 as u32, errno);
                    HostKernel.pidfd_info(pidfd.as_fd())
                })
                .join()
                .expect("the filtered thread")
        })
    };
    // `ESRCH`, a task already reaped, is an answer only a kernel with the ioctl gives.
    assert_eq!(ask_answered(libc::ESRCH), Support::Present(Err(Errno::SRCH)));
    assert_eq!(HostKernel.pidfd_info_kept(), Some(true));
    assert_eq!(ask_answered(libc::ENOTTY), Support::Refused(Errno::NOTTY));
    assert_eq!(ask_answered(libc::EINVAL), Support::Refused(Errno::INVAL));
    assert_eq!(HostKernel.pidfd_info_kept(), Some(true));
}

/// A host that keeps a kernel without `PIDFD_GET_INFO` says so once, at debug: a later ask reads the
/// kept answer and logs nothing.
///
/// Mutants: nothing is logged; each answer read as absent is logged.
#[skuld::test]
fn keeping_a_kernel_without_pidfd_info_is_logged_once_at_debug() {
    crate::log_capture::install();
    let (_leader, pidfd) = group_leader();
    let mark = crate::log_capture::mark();
    let answers = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                // What a kernel before 6.13 answers.
                crate::test_seccomp::deny_ioctl_on_this_thread(super::PIDFD_GET_INFO_VER0 as u32, libc::ENOTTY);
                [
                    HostKernel.pidfd_info(pidfd.as_fd()),
                    HostKernel.pidfd_info(pidfd.as_fd()),
                ]
            })
            .join()
            .expect("the filtered thread")
    });
    assert_eq!(answers, [Support::Absent, Support::Absent]);
    assert_eq!(
        crate::log_capture::levels_since(mark, "PIDFD_GET_INFO"),
        [log::Level::Debug],
        "{:?}",
        crate::log_capture::records_since(mark, "PIDFD_GET_INFO")
    );
}

/// A host that keeps a kernel without `PIDFD_SIGNAL_PROCESS_GROUP` says so once, at debug: a refusal
/// keeps nothing and logs nothing, and a later send reads the kept answer.
///
/// Mutants: nothing is logged; each answer read as absent is logged.
#[skuld::test]
fn keeping_a_kernel_without_the_group_flag_is_logged_once_at_debug() {
    use nix::errno::Errno as Nix;
    crate::log_capture::install();
    let mark = crate::log_capture::mark();
    assert_eq!(
        host_group_sends(&[Err(Nix::EPERM), Err(Nix::EINVAL), Ok(())]),
        [(true, Some(Err(Nix::EPERM))), (true, None), (false, None)]
    );
    assert_eq!(
        crate::log_capture::levels_since(mark, "PIDFD_SIGNAL_PROCESS_GROUP"),
        [log::Level::Debug],
        "{:?}",
        crate::log_capture::records_since(mark, "PIDFD_SIGNAL_PROCESS_GROUP")
    );
}

/// `EINVAL`, a flag the kernel does not know, shows a kernel without `PIDFD_SIGNAL_PROCESS_GROUP`; a
/// send, or `ESRCH` (a group with no member), one with it. Any other errno shows nothing.
///
/// Mutants: any error reads as missing; `ESRCH` reads as missing; a refusal reads as present.
#[skuld::test]
fn the_group_flag_is_shown_absent_by_einval_present_by_a_send_or_esrch_and_not_by_a_refusal() {
    use nix::errno::Errno as Nix;
    let answers = [
        (Ok(()), Some(true)),
        (Err(Nix::ESRCH), Some(true)),
        (Err(Nix::EINVAL), Some(false)),
        (Err(Nix::EPERM), None),
        (Err(Nix::EACCES), None),
    ];
    for (answer, shown) in answers {
        assert_eq!(group_flag_shown(answer), shown, "{answer:?}");
    }
}

/// `HostKernel::send_with_group_flag` once per answer, each send answering the next of `answers`:
/// whether each call made its send, and what it gave.
fn host_group_sends(answers: &[GroupSent]) -> Vec<(bool, Option<GroupSent>)> {
    answers
        .iter()
        .map(|&answer| {
            let mut sent = false;
            let got = HostKernel.send_with_group_flag(&mut || {
                sent = true;
                answer
            });
            (sent, got)
        })
        .collect()
}

/// The host keeps what the first send that shows it says: a refused send is its own answer and keeps
/// nothing; a send the kernel answers `EINVAL` keeps a kernel without the flag, and is `None`; from
/// then on no send is made.
///
/// Mutants: a refusal is kept as a kernel without the flag; the `EINVAL` is that send's own answer; the
/// kernel's answer is not kept.
#[skuld::test]
fn a_first_group_send_answered_einval_keeps_the_kernel_without_the_flag_and_a_refusal_keeps_nothing() {
    use nix::errno::Errno as Nix;
    assert_eq!(
        host_group_sends(&[Err(Nix::EPERM), Err(Nix::EINVAL), Ok(())]),
        [(true, Some(Err(Nix::EPERM))), (true, None), (false, None)]
    );
}

/// Once a send showed the flag, each send is made and its answer is its own, an `EINVAL` included.
///
/// Mutants: the answer is not kept (the `EINVAL` keeps a kernel without the flag); a kept flag still
/// reads an `EINVAL` as a kernel without it.
#[skuld::test]
fn once_a_group_send_showed_the_flag_each_sends_answer_is_its_own() {
    use nix::errno::Errno as Nix;
    assert_eq!(
        host_group_sends(&[Err(Nix::ESRCH), Err(Nix::EINVAL), Ok(())]),
        [
            (true, Some(Err(Nix::ESRCH))),
            (true, Some(Err(Nix::EINVAL))),
            (true, Some(Ok(())))
        ]
    );
}

#[skuld::test]
fn host_kernel_reads_a_file_under_the_proc_it_opens() {
    let dir = HostKernel.open_proc().expect("/proc opens");
    let stat = HostKernel.read(&dir, "self/stat").expect("self/stat reads");
    let text = String::from_utf8(stat).expect("stat is UTF-8");
    assert!(
        text.starts_with(&format!("{} ", std::process::id())),
        "self/stat names this process: {text:?}"
    );
}

#[skuld::test]
fn host_pids_lists_this_process() {
    let dir = HostKernel.open_proc().expect("/proc opens");
    let pids = HostKernel.pids(&dir).expect("/proc lists");
    assert!(pids.contains(&std::process::id()), "{pids:?}");
}

#[skuld::test]
fn host_signal_probe_is_ok_for_this_process_and_esrch_for_i32_max() {
    assert_eq!(HostKernel.signal_probe(getpid()), Ok(()));
    assert_eq!(
        HostKernel.signal_probe(Pid::from_raw(i32::MAX).expect("a positive number")),
        Err(Errno::SRCH)
    );
}

/// A kernel handed over as a borrow, a `Box` or an `Arc` answers as the one it points to.
#[skuld::test]
fn a_pointer_to_a_kernel_is_a_kernel() {
    fn probes_itself(kernel: impl Kernel) -> Result<(), Errno> {
        kernel.signal_probe(getpid())
    }
    assert_eq!(probes_itself(&HostKernel), Ok(()));
    assert_eq!(probes_itself(Box::new(HostKernel)), Ok(()));
    assert_eq!(probes_itself(std::sync::Arc::new(HostKernel)), Ok(()));
}

/// A peek of the pidfd of a process that is not this one's child answers `ECHILD`, as a foreign reap
/// does.
///
/// Mutant: `HostKernel::peek` answers `Ok(None)` (running) for an error.
#[skuld::test]
fn host_peek_of_a_pidfd_that_is_not_our_child_is_echild() {
    use std::os::fd::AsFd as _;
    let pidfd = HostKernel
        .pidfd_open(getpid(), PidfdFlags::empty())
        .expect("this process opens");
    assert_eq!(HostKernel.peek(pidfd.as_fd()), Err(Errno::CHILD));
}

#[skuld::test]
fn host_pidfd_open_opens_this_process_and_says_esrch_for_i32_max() {
    assert!(HostKernel.pidfd_open(getpid(), PidfdFlags::empty()).is_ok());
    assert_eq!(
        HostKernel
            .pidfd_open(Pid::from_raw(i32::MAX).expect("a positive number"), PidfdFlags::empty())
            .map(drop),
        Err(Errno::SRCH)
    );
}
